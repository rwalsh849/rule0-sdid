"""Governed Cross-Component & Cross-Team Contracts, Breaking-Change Classifier, and Cross-Repo Lockfiles (`CAP-005`, `DEC-004`, `rwalsh849/rule0-sdid#13`).

Pure Python standard library (`0s` startup). Supports:
1. Zero-migration implicit cross-node blast radius for plain-Markdown `CONTRACT-*.md` files.
2. Opt-in structured YAML frontmatter on `CONTRACT-*.md` with SemVer, producer/consumer ownership,
   producer & consumer verification test parity, optional expand-and-contract deprecations, and
   contract-level anti-contracts (`forbidden_consumers` + behavioral `anti_specs`).
3. Mechanical JSON Schema & behavioral section breaking-change classifier (`--check-contracts --base-ref <ref>`)
   enforcing Option A (major SemVer bump + producer/consumer test updates + explicit `consumer_acks`).
4. Cross-repo IP-safe, SHA-256 content-addressed `contracts.lock.json` export & consumer CI verification.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_parity import validate_verification_test_refs
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    parse_yaml_subset_frontmatter,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
)
from sdid.config import ProjectConfig

CONTRACT_LOCK_SCHEMA_VERSION = "1.0"
_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")

VALID_CONTRACT_STATUSES: frozenset[str] = frozenset({"draft", "active", "deprecated", "retired"})
VALID_CONTRACT_COMPATIBILITY: frozenset[str] = frozenset(
    {"backward_compatible", "forward_compatible", "full", "expand_contract"}
)
CONTRACT_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "version",
    "status",
    "producer_node",
    "consumer_nodes",
    "schemas",
    "compatibility",
)
CONTRACT_ALLOWED_FRONTMATTER_KEYS: frozenset[str] = frozenset(
    {
        *CONTRACT_REQUIRED_FRONTMATTER_KEYS,
        "producer_team",
        "consumer_teams",
        "producer_verification_tests",
        "consumer_verification_tests",
        "deprecations",
        "consumer_acks",
        "forbidden_consumers",
        "anti_specs",
        "source_issues",
        "source_prs",
    }
)
BEHAVIORAL_SECTION_HEADINGS: frozenset[str] = frozenset(
    {
        "## Behavioral Invariants",
        "## Ordering & Idempotency",
        "## Error Semantics",
        "## Error & Failure Semantics",
        "## Fail-Closed Invariants",
    }
)


def parse_semver(raw: str) -> Optional[Tuple[int, int, int]]:
    m = _SEMVER_RE.fullmatch(str(raw or "").strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def _is_finite_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _extract_behavioral_sections(body: str) -> Dict[str, str]:
    """Extract normalized Markdown text under recognized behavioral contract headings."""
    sections: Dict[str, List[str]] = {}
    current_heading: Optional[str] = None
    for ln in body.splitlines():
        stripped = ln.strip()
        if stripped.startswith("## "):
            current_heading = stripped if stripped in BEHAVIORAL_SECTION_HEADINGS else None
            if current_heading is not None:
                sections.setdefault(current_heading, [])
            continue
        if current_heading is not None:
            sections[current_heading].append(ln.rstrip())
    return {k: "\n".join(v).strip() for k, v in sections.items() if "\n".join(v).strip()}


def _has_yaml_frontmatter(raw_text: str) -> bool:
    cleaned = raw_text[1:] if raw_text.startswith("\ufeff") else raw_text
    lines = cleaned.splitlines()
    return bool(lines) and lines[0].rstrip() == "---"


def _validate_owner_ref(ref: str, nodes: Mapping[str, Any]) -> bool:
    clean = ref.strip()
    if not clean:
        return False
    if clean.startswith("external:"):
        return len(clean) > len("external:")
    return clean in nodes


def validate_governed_contracts(
    spec_dir: Path,
    repo_root: Path,
    spec_rel: str,
    nodes: Mapping[str, Any],
    schemas: Mapping[str, Any],
    caps: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Validate opt-in structured `CONTRACT-*.md` frontmatter and compute implicit/governed blast radius.

    Plain-Markdown `CONTRACT-*.md` files without YAML frontmatter pass with zero errors and
    still participate in implicit cross-node blast-radius derivation via `CAP-*.md` references.
    """
    governed: Dict[str, Dict[str, Any]] = {}
    contracts_dir = spec_dir / "contracts"

    # Collect all known contract relpaths (directory scan + CAP-* references)
    contract_paths: Set[str] = set()
    if contracts_dir.is_dir():
        for cf in sorted(contracts_dir.glob("CONTRACT-*.md")):
            try:
                _res_cf, rel_cf = ensure_path_inside_root(cf, repo_root, source=f"{spec_rel}/contracts/{cf.name}")
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")
                continue
            contract_paths.add(rel_cf)
    for cap in caps.values():
        for c_rel in cap.get("contracts") or ():
            if isinstance(c_rel, str) and c_rel.strip():
                contract_paths.add(c_rel.strip())

    # Build implicit CAP-* ownership map for every contract
    implicit_nodes_by_contract: Dict[str, Set[str]] = {c: set() for c in contract_paths}
    implicit_caps_by_contract: Dict[str, Set[str]] = {c: set() for c in contract_paths}
    implicit_schemas_by_contract: Dict[str, Set[str]] = {c: set() for c in contract_paths}
    for cid, cap in sorted(caps.items()):
        owner = str(cap.get("owner_node") or "").strip()
        cap_schemas = [str(s) for s in (cap.get("schemas") or ()) if str(s).strip()]
        for c_rel in cap.get("contracts") or ():
            c_key = str(c_rel).strip()
            if not c_key:
                continue
            implicit_caps_by_contract.setdefault(c_key, set()).add(cid)
            if owner:
                implicit_nodes_by_contract.setdefault(c_key, set()).add(owner)
            implicit_schemas_by_contract.setdefault(c_key, set()).update(cap_schemas)

    for rel in sorted(contract_paths):
        try:
            resolved = resolve_inside_root(rel, repo_root, field="contracts", source="Contracts")
        except SpecGuardError as exc:
            errors.append(f"[Contracts] {exc}")
            continue
        if not resolved.is_file():
            continue
        try:
            raw_text = resolved.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"[Contracts] {rel}: failed reading file: {exc}")
            continue

        # Zero-migration baseline: plain Markdown contracts without frontmatter stay 100% valid
        if not _has_yaml_frontmatter(raw_text):
            continue

        try:
            parsed = parse_yaml_subset_frontmatter(raw_text, source=rel)
        except SpecGuardError as exc:
            errors.append(f"[Contracts] {exc}")
            continue

        fm = parsed.frontmatter
        unknown = sorted(set(fm.keys()) - CONTRACT_ALLOWED_FRONTMATTER_KEYS)
        if unknown:
            errors.append(f"[Contracts] {rel}: unknown frontmatter keys {unknown}")
        missing = [k for k in CONTRACT_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing:
            errors.append(f"[Contracts] {rel}: missing required frontmatter keys {missing}")
            continue

        try:
            cid = require_nonempty_str(fm["id"], field="id", source=rel)
            title = require_nonempty_str(fm["title"], field="title", source=rel)
            version = require_nonempty_str(fm["version"], field="version", source=rel)
            status = require_nonempty_str(fm["status"], field="status", source=rel)
            producer_node = require_nonempty_str(fm["producer_node"], field="producer_node", source=rel)
            consumer_nodes = require_str_list(fm["consumer_nodes"], field="consumer_nodes", source=rel)
            schema_refs = require_str_list(fm["schemas"], field="schemas", source=rel)
            compatibility = require_nonempty_str(fm["compatibility"], field="compatibility", source=rel)
        except SpecGuardError as exc:
            errors.append(f"[Contracts] {exc}")
            continue

        if cid != resolved.stem:
            errors.append(f"[Contracts] {rel}: id {cid!r} must match filename stem {resolved.stem!r}")
        if cid in governed:
            errors.append(f"[Contracts] {rel}: duplicate contract id {cid!r}")
            continue
        if parse_semver(version) is None:
            errors.append(f"[Contracts] {rel}: version {version!r} must be valid SemVer (X.Y.Z)")
        if status not in VALID_CONTRACT_STATUSES:
            errors.append(f"[Contracts] {rel}: invalid status {status!r}; allowed={sorted(VALID_CONTRACT_STATUSES)}")
        if compatibility not in VALID_CONTRACT_COMPATIBILITY:
            errors.append(
                f"[Contracts] {rel}: invalid compatibility {compatibility!r}; allowed={sorted(VALID_CONTRACT_COMPATIBILITY)}"
            )
        if not _validate_owner_ref(producer_node, nodes):
            errors.append(f"[Contracts] {rel}: unknown producer_node {producer_node!r} (must be in system_graph.json or 'external:<name>')")
        for cn in consumer_nodes:
            if not _validate_owner_ref(cn, nodes):
                errors.append(f"[Contracts] {rel}: unknown consumer_node {cn!r} (must be in system_graph.json or 'external:<name>')")

        norm_schemas: List[str] = []
        for s_ref in schema_refs:
            try:
                s_res = resolve_inside_root(s_ref, repo_root, field="schemas", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")
                continue
            s_rel = s_res.relative_to(repo_root.resolve()).as_posix()
            if s_rel not in schemas:
                errors.append(f"[Contracts] {rel}: schema {s_ref!r} is not a validated spec schema")
            norm_schemas.append(s_rel)

        producer_team = ""
        if "producer_team" in fm and fm["producer_team"] is not None:
            try:
                producer_team = require_nonempty_str(fm["producer_team"], field="producer_team", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")

        consumer_teams: List[str] = []
        if "consumer_teams" in fm and fm["consumer_teams"] is not None:
            try:
                consumer_teams = require_str_list(fm["consumer_teams"], field="consumer_teams", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")

        forbidden_consumers: List[str] = []
        if "forbidden_consumers" in fm and fm["forbidden_consumers"] is not None:
            try:
                forbidden_consumers = require_str_list(fm["forbidden_consumers"], field="forbidden_consumers", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")

        anti_specs: List[str] = []
        if "anti_specs" in fm and fm["anti_specs"] is not None:
            try:
                anti_specs = require_str_list(fm["anti_specs"], field="anti_specs", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")

        # Validate producer/consumer verification tests (AST-verified parity)
        prod_tests: List[str] = []
        if "producer_verification_tests" in fm and fm["producer_verification_tests"] is not None:
            try:
                raw_pt = require_str_list(fm["producer_verification_tests"], field="producer_verification_tests", source=rel)
                prod_tests = validate_verification_test_refs(
                    raw_pt,
                    repo_root=repo_root,
                    rel=rel,
                    prefix="[Contracts]",
                    field="producer_verification_tests",
                    errors=errors,
                )
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")

        cons_tests: List[str] = []
        if "consumer_verification_tests" in fm and fm["consumer_verification_tests"] is not None:
            try:
                raw_ct = require_str_list(fm["consumer_verification_tests"], field="consumer_verification_tests", source=rel)
                cons_tests = validate_verification_test_refs(
                    raw_ct,
                    repo_root=repo_root,
                    rel=rel,
                    prefix="[Contracts]",
                    field="consumer_verification_tests",
                    errors=errors,
                )
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")

        # Optional deprecations & consumer_acks (list of flat dicts)
        deprecations: List[Dict[str, str]] = []
        if "deprecations" in fm and fm["deprecations"] is not None:
            raw_dep = fm["deprecations"]
            if not isinstance(raw_dep, list) or not all(isinstance(d, dict) for d in raw_dep):
                errors.append(f"[Contracts] {rel}: 'deprecations' must be a list of flat mappings")
            else:
                for idx, item in enumerate(raw_dep):
                    clean_d = {str(k): str(v).strip() for k, v in item.items() if str(v).strip()}
                    if not (clean_d.get("field") or clean_d.get("target") or clean_d.get("behavior")):
                        errors.append(f"[Contracts] {rel}: deprecations[{idx}] requires 'field', 'target', or 'behavior'")
                    if not clean_d.get("sunset_version") or parse_semver(clean_d["sunset_version"]) is None:
                        errors.append(f"[Contracts] {rel}: deprecations[{idx}] requires valid SemVer 'sunset_version'")
                    deprecations.append(clean_d)

        consumer_acks: List[Dict[str, str]] = []
        if "consumer_acks" in fm and fm["consumer_acks"] is not None:
            raw_acks = fm["consumer_acks"]
            if not isinstance(raw_acks, list) or not all(isinstance(a, dict) for a in raw_acks):
                errors.append(f"[Contracts] {rel}: 'consumer_acks' must be a list of flat mappings")
            else:
                for idx, item in enumerate(raw_acks):
                    clean_a = {str(k): str(v).strip() for k, v in item.items() if str(v).strip()}
                    if not clean_a.get("consumer") or not clean_a.get("version"):
                        errors.append(f"[Contracts] {rel}: consumer_acks[{idx}] requires non-empty 'consumer' and 'version'")
                    elif parse_semver(clean_a["version"]) is None:
                        errors.append(f"[Contracts] {rel}: consumer_acks[{idx}].version must be valid SemVer")
                    consumer_acks.append(clean_a)

        # Contract-level anti-contract enforcement ([SpecContractForbiddenConsumer])
        forb_set = set(forbidden_consumers)
        if producer_node in forb_set:
            errors.append(
                f"[SpecContractForbiddenConsumer] {rel} ({cid}): producer_node {producer_node!r} cannot appear in forbidden_consumers"
            )
        overlap_nodes = sorted(set(consumer_nodes) & forb_set)
        if overlap_nodes:
            errors.append(
                f"[SpecContractForbiddenConsumer] {rel} ({cid}): consumer_nodes {overlap_nodes} violate forbidden_consumers"
            )
        overlap_teams = sorted(set(consumer_teams) & forb_set)
        if overlap_teams:
            errors.append(
                f"[SpecContractForbiddenConsumer] {rel} ({cid}): consumer_teams {overlap_teams} violate forbidden_consumers"
            )
        cap_forb_nodes = sorted(implicit_nodes_by_contract.get(rel, set()) & forb_set)
        if cap_forb_nodes:
            errors.append(
                f"[SpecContractForbiddenConsumer] {rel} ({cid}): CAP-* owned by forbidden node(s) {cap_forb_nodes} references forbidden contract"
            )
        # Cross-consistency with system_graph.json forbidden_deps: if a forbidden_consumer node declares depends_on producer_node
        if producer_node in nodes:
            for fn in sorted(forb_set):
                if fn in nodes and producer_node in (nodes[fn].get("depends_on") or ()):
                    errors.append(
                        f"[SpecContractForbiddenConsumer] {rel} ({cid}): forbidden consumer node {fn!r} declares depends_on producer {producer_node!r} in system_graph.json"
                    )

        governed[cid] = {
            "id": cid,
            "path": rel,
            "title": title,
            "version": version,
            "status": status,
            "producer_node": producer_node,
            "consumer_nodes": sorted(set(consumer_nodes)),
            "producer_team": producer_team,
            "consumer_teams": sorted(set(consumer_teams)),
            "schemas": sorted(set(norm_schemas)),
            "compatibility": compatibility,
            "producer_verification_tests": prod_tests,
            "consumer_verification_tests": cons_tests,
            "deprecations": deprecations,
            "consumer_acks": consumer_acks,
            "forbidden_consumers": sorted(forb_set),
            "anti_specs": anti_specs,
            "contract_sha256": _sha256_text(raw_text),
        }

    # Build unified blast-radius map covering BOTH plain-Markdown and governed contracts
    governed_by_path = {c["path"]: c for c in governed.values()}
    blast_radius: Dict[str, Dict[str, Any]] = {}
    for rel in sorted(contract_paths):
        gov = governed_by_path.get(rel)
        impl_nodes = sorted(implicit_nodes_by_contract.get(rel, set()))
        impl_caps = sorted(implicit_caps_by_contract.get(rel, set()))
        impl_schemas = sorted(implicit_schemas_by_contract.get(rel, set()))
        if gov is not None:
            blast_radius[rel] = {
                "path": rel,
                "id": gov["id"],
                "governed": True,
                "version": gov["version"],
                "status": gov["status"],
                "producer_node": gov["producer_node"],
                "consumer_nodes": gov["consumer_nodes"],
                "producer_team": gov["producer_team"],
                "consumer_teams": gov["consumer_teams"],
                "schemas": gov["schemas"],
                "referencing_nodes": sorted(set(impl_nodes) | {gov["producer_node"]} | set(gov["consumer_nodes"])),
                "referencing_caps": impl_caps,
                "forbidden_consumers": gov["forbidden_consumers"],
                "anti_specs": gov["anti_specs"],
            }
        else:
            blast_radius[rel] = {
                "path": rel,
                "id": Path(rel).stem,
                "governed": False,
                "referencing_nodes": impl_nodes,
                "referencing_caps": impl_caps,
                "schemas": impl_schemas,
                "is_cross_node": len(impl_nodes) > 1,
                "forbidden_consumers": [],
                "anti_specs": [],
            }
    return governed, blast_radius


def classify_schema_diff(old_schema: Mapping[str, Any], new_schema: Mapping[str, Any], *, pointer: str = "$") -> Dict[str, Any]:
    """Classify a JSON Schema diff as `none`, `additive`, or `breaking` using pure stdlib."""
    breaking: List[str] = []
    additive: List[str] = []

    def _norm_types(node: Mapping[str, Any]) -> Optional[Set[str]]:
        t = node.get("type")
        if isinstance(t, str):
            return {t}
        if isinstance(t, list):
            return {str(x) for x in t}
        return None

    old_types = _norm_types(old_schema)
    new_types = _norm_types(new_schema)
    if old_types is not None and new_types is not None and old_types != new_types:
        removed_t = sorted(old_types - new_types)
        added_t = sorted(new_types - old_types)
        if removed_t:
            breaking.append(f"{pointer}: narrowed type (removed {removed_t})")
        elif added_t:
            additive.append(f"{pointer}: widened type (added {added_t})")

    if "const" in old_schema and old_schema.get("const") != new_schema.get("const"):
        breaking.append(f"{pointer}: changed const from {old_schema.get('const')!r} to {new_schema.get('const')!r}")

    if isinstance(old_schema.get("enum"), list) and isinstance(new_schema.get("enum"), list):
        old_enum = list(old_schema["enum"])
        new_enum = list(new_schema["enum"])
        removed_enum = [v for v in old_enum if v not in new_enum]
        added_enum = [v for v in new_enum if v not in old_enum]
        if removed_enum:
            breaking.append(f"{pointer}: removed enum value(s) {removed_enum}")
        if added_enum:
            additive.append(f"{pointer}: added enum value(s) {added_enum}")

    # Numeric bounds & SI unit tightening/changes
    old_min = old_schema.get("minimum") if _is_finite_num(old_schema.get("minimum")) else None
    new_min = new_schema.get("minimum") if _is_finite_num(new_schema.get("minimum")) else None
    if old_min is not None and new_min is not None and float(new_min) > float(old_min):
        breaking.append(f"{pointer}: tightened minimum from {old_min} to {new_min}")
    elif old_min is None and new_min is not None:
        breaking.append(f"{pointer}: added minimum bound {new_min}")
    elif old_min is not None and new_min is not None and float(new_min) < float(old_min):
        additive.append(f"{pointer}: widened minimum from {old_min} to {new_min}")

    old_max = old_schema.get("maximum") if _is_finite_num(old_schema.get("maximum")) else None
    new_max = new_schema.get("maximum") if _is_finite_num(new_schema.get("maximum")) else None
    if old_max is not None and new_max is not None and float(new_max) < float(old_max):
        breaking.append(f"{pointer}: tightened maximum from {old_max} to {new_max}")
    elif old_max is None and new_max is not None:
        breaking.append(f"{pointer}: added maximum bound {new_max}")
    elif old_max is not None and new_max is not None and float(new_max) > float(old_max):
        additive.append(f"{pointer}: widened maximum from {old_max} to {new_max}")

    old_unit = old_schema.get("x-si-unit") or old_schema.get("unit")
    new_unit = new_schema.get("x-si-unit") or new_schema.get("unit")
    if old_unit and new_unit and str(old_unit).strip() != str(new_unit).strip():
        breaking.append(f"{pointer}: changed unit from {old_unit!r} to {new_unit!r}")

    # additionalProperties tightening
    old_ap = old_schema.get("additionalProperties", True)
    new_ap = new_schema.get("additionalProperties", True)
    if old_ap is not False and new_ap is False:
        breaking.append(f"{pointer}: tightened additionalProperties to false")
    elif old_ap is False and new_ap is not False:
        additive.append(f"{pointer}: relaxed additionalProperties")

    # required fields
    old_req = set(old_schema.get("required") or ()) if isinstance(old_schema.get("required"), list) else set()
    new_req = set(new_schema.get("required") or ()) if isinstance(new_schema.get("required"), list) else set()
    added_req = sorted(new_req - old_req)
    removed_req = sorted(old_req - new_req)
    if added_req:
        breaking.append(f"{pointer}: added required field(s) {added_req}")
    if removed_req:
        additive.append(f"{pointer}: made field(s) optional {removed_req}")

    # properties
    old_props = old_schema.get("properties") if isinstance(old_schema.get("properties"), dict) else {}
    new_props = new_schema.get("properties") if isinstance(new_schema.get("properties"), dict) else {}
    for prop in sorted(set(old_props) - set(new_props)):
        breaking.append(f"{pointer}.properties.{prop}: removed property")
    for prop in sorted(set(new_props) - set(old_props)):
        if prop not in added_req:
            additive.append(f"{pointer}.properties.{prop}: added optional property")
    for prop in sorted(set(old_props) & set(new_props)):
        if isinstance(old_props[prop], dict) and isinstance(new_props[prop], dict):
            sub = classify_schema_diff(old_props[prop], new_props[prop], pointer=f"{pointer}.properties.{prop}")
            breaking.extend(sub["breaking_reasons"])
            additive.extend(sub["additive_reasons"])

    # items
    if isinstance(old_schema.get("items"), dict) and isinstance(new_schema.get("items"), dict):
        sub_i = classify_schema_diff(old_schema["items"], new_schema["items"], pointer=f"{pointer}.items")
        breaking.extend(sub_i["breaking_reasons"])
        additive.extend(sub_i["additive_reasons"])

    classification = "breaking" if breaking else ("additive" if additive else "none")
    return {"classification": classification, "breaking_reasons": breaking, "additive_reasons": additive}


def _git_show_at_rev(root: Path, rev: str, rel_posix: str) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{rev}:{rel_posix}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _git_diff_entries(root: Path, base_ref: str) -> Tuple[Optional[str], List[Tuple[str, str]], Optional[str]]:
    try:
        mb = subprocess.run(
            ["git", "-C", str(root), "merge-base", base_ref, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, [], f"git merge-base failed: {exc}"
    if mb.returncode != 0 or not mb.stdout.strip():
        return None, [], f"Cannot resolve merge-base against {base_ref!r}"
    merge_base = mb.stdout.strip()
    try:
        diff_proc = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-status", merge_base],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return merge_base, [], f"git diff failed: {exc}"
    if diff_proc.returncode != 0:
        return merge_base, [], f"git diff --name-status failed: {diff_proc.stderr.strip()}"
    entries: List[Tuple[str, str]] = []
    for ln in diff_proc.stdout.splitlines():
        parts = ln.strip().split("\t")
        if len(parts) >= 2:
            entries.append((parts[0], parts[-1].replace("\\", "/")))
    return merge_base, entries, None


def _test_ref_file(ref: str) -> str:
    return ref.split("::", 1)[0].strip().replace("\\", "/")


def audit_contracts_diff(
    repo_root: Path,
    *,
    base_ref: str,
    governed_contracts: Mapping[str, Mapping[str, Any]],
    blast_radius: Mapping[str, Mapping[str, Any]],
) -> Dict[str, Any]:
    """Audit changed governed contracts & linked schemas against `base_ref` (Option A breaking-change gate)."""
    root = Path(repo_root).resolve()
    merge_base, entries, git_err = _git_diff_entries(root, base_ref)
    if git_err is not None or merge_base is None:
        return {"ok": False, "errors": [f"[SpecContracts] {git_err}"], "impacted_contracts": []}

    touched_paths = {p for _st, p in entries}
    violations: List[str] = []
    impacted: List[Dict[str, Any]] = []

    for cid, contract in sorted(governed_contracts.items()):
        c_rel = str(contract["path"])
        c_schemas = list(contract.get("schemas") or ())
        c_touched = c_rel in touched_paths
        touched_schemas = [s for s in c_schemas if s in touched_paths]
        if not c_touched and not touched_schemas:
            continue

        old_c_text = _git_show_at_rev(root, merge_base, c_rel)
        if old_c_text is None or not _has_yaml_frontmatter(old_c_text):
            # Newly governed contract in this diff
            impacted.append(
                {
                    "id": cid,
                    "path": c_rel,
                    "classification": "new",
                    "version": contract["version"],
                    "consumer_nodes": contract["consumer_nodes"],
                    "consumer_teams": contract["consumer_teams"],
                }
            )
            continue

        try:
            old_parsed = parse_yaml_subset_frontmatter(old_c_text, source=f"{merge_base[:12]}:{c_rel}")
            new_text = (root / c_rel).read_text(encoding="utf-8")
            new_parsed = parse_yaml_subset_frontmatter(new_text, source=c_rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            violations.append(f"[SpecContracts] {c_rel}: failed diffing contract frontmatter: {exc}")
            continue

        old_ver_str = str(old_parsed.frontmatter.get("version") or "").strip()
        old_ver = parse_semver(old_ver_str)
        new_ver = parse_semver(str(contract["version"]))
        if old_ver is None or new_ver is None:
            continue

        # 1. Classify JSON Schema diffs
        breaking_reasons: List[str] = []
        additive_reasons: List[str] = []
        for s_rel in touched_schemas:
            old_s_text = _git_show_at_rev(root, merge_base, s_rel)
            if old_s_text is None:
                additive_reasons.append(f"{s_rel}: added schema")
                continue
            try:
                old_s = json.loads(old_s_text)
                new_s = json.loads((root / s_rel).read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):  # rule0-ok: schema JSON validity enforced by validate_schemas
                continue
            if isinstance(old_s, dict) and isinstance(new_s, dict):
                s_diff = classify_schema_diff(old_s, new_s, pointer=s_rel)
                breaking_reasons.extend(s_diff["breaking_reasons"])
                additive_reasons.extend(s_diff["additive_reasons"])

        # 2. Classify behavioral section edits
        old_beh = _extract_behavioral_sections(old_parsed.body)
        new_beh = _extract_behavioral_sections(new_parsed.body)
        changed_beh_sections = sorted(
            h for h in (set(old_beh) | set(new_beh)) if old_beh.get(h, "") != new_beh.get(h, "")
        )

        classification = "breaking" if breaking_reasons else ("behavioral" if changed_beh_sections else ("additive" if additive_reasons else "none"))
        impacted.append(
            {
                "id": cid,
                "path": c_rel,
                "classification": classification,
                "old_version": old_ver_str,
                "new_version": contract["version"],
                "breaking_reasons": breaking_reasons,
                "additive_reasons": additive_reasons,
                "changed_behavioral_sections": changed_beh_sections,
                "consumer_nodes": contract["consumer_nodes"],
                "consumer_teams": contract["consumer_teams"],
            }
        )

        prod_test_files = {_test_ref_file(t) for t in (contract.get("producer_verification_tests") or ())}
        cons_test_files = {_test_ref_file(t) for t in (contract.get("consumer_verification_tests") or ())}

        # Option A Breaking-Change Gate
        if breaking_reasons:
            sample = "; ".join(breaking_reasons[:3])
            if new_ver[0] <= old_ver[0]:
                violations.append(
                    f"[SpecContractBreakingChange] {c_rel} ({cid}): breaking schema change ({sample}) requires a major SemVer bump (currently {old_ver_str} -> {contract['version']})"
                )
            if prod_test_files and not (prod_test_files & touched_paths):
                violations.append(
                    f"[SpecContractBreakingChange] {c_rel} ({cid}): breaking change requires updating producer_verification_tests ({sorted(prod_test_files)})"
                )
            if cons_test_files and not (cons_test_files & touched_paths):
                violations.append(
                    f"[SpecContractBreakingChange] {c_rel} ({cid}): breaking change requires updating consumer_verification_tests ({sorted(cons_test_files)})"
                )
            expected_consumers = set(contract.get("consumer_nodes") or ()) | set(contract.get("consumer_teams") or ())
            acked_consumers = {
                a["consumer"]
                for a in (contract.get("consumer_acks") or ())
                if a.get("version") == contract["version"]
            }
            missing_acks = sorted(expected_consumers - acked_consumers)
            if missing_acks:
                violations.append(
                    f"[SpecContractBreakingChange] {c_rel} ({cid}): breaking bump to {contract['version']} is missing explicit consumer_acks for {missing_acks}"
                )
        elif changed_beh_sections:
            if new_ver <= old_ver:
                violations.append(
                    f"[SpecContractBehaviorChange] {c_rel} ({cid}): modified behavioral section(s) {changed_beh_sections} without bumping contract version ({old_ver_str} -> {contract['version']})"
                )
            all_test_files = prod_test_files | cons_test_files
            if all_test_files and not (all_test_files & touched_paths):
                violations.append(
                    f"[SpecContractBehaviorChange] {c_rel} ({cid}): modified behavioral section(s) {changed_beh_sections} without updating contract verification tests ({sorted(all_test_files)})"
                )
        elif additive_reasons:
            if (new_ver[0], new_ver[1]) <= (old_ver[0], old_ver[1]):
                sample = "; ".join(additive_reasons[:3])
                violations.append(
                    f"[SpecContractVersionBump] {c_rel} ({cid}): additive schema change ({sample}) requires at least a minor SemVer bump ({old_ver_str} -> {contract['version']})"
                )

    # Also record implicit touched plain-Markdown shared contracts for blast-radius visibility
    for rel, br in sorted(blast_radius.items()):
        if br.get("governed"):
            continue
        if rel in touched_paths or any(s in touched_paths for s in (br.get("schemas") or ())):
            impacted.append(
                {
                    "id": br["id"],
                    "path": rel,
                    "classification": "implicit_shared" if br.get("is_cross_node") else "implicit",
                    "referencing_nodes": br.get("referencing_nodes") or [],
                }
            )

    return {"ok": not violations, "errors": violations, "impacted_contracts": impacted}


def _write_lock_atomic(root: Path, output_arg: str | Path, content: str) -> Path:
    raw_str = str(output_arg).strip()
    if not raw_str or "\x00" in raw_str:
        raise SpecGuardError("[SpecContractLock] --output must be a non-empty file path")
    raw_p = Path(raw_str)
    target = raw_p if raw_p.is_absolute() else (root / raw_p)
    if target.is_symlink():
        raise SpecGuardError(f"[SpecContractLock] Refusing to overwrite symlink --output path: {output_arg!r}")
    if target.exists() and target.is_dir():
        raise SpecGuardError(f"[SpecContractLock] --output path is a directory: {output_arg!r}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target.parent),
            prefix=".contract_lock_",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if target.is_symlink():
            raise SpecGuardError(f"[SpecContractLock] Refusing to overwrite symlink --output path: {output_arg!r}")
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    except OSError as exc:
        raise SpecGuardError(f"[SpecContractLock] Failed writing lockfile {output_arg!r}: {exc}") from exc
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()
    return target


def export_contract_lock(
    repo_root: Path,
    *,
    governed_contracts: Mapping[str, Mapping[str, Any]],
    contract_ids: Sequence[str] = (),
    output_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Export an IP-safe, content-addressed `contracts.lock.json` for cross-repo consumer pinning."""
    root = Path(repo_root).resolve()
    wanted = set(contract_ids) if contract_ids else set(governed_contracts.keys())
    missing = sorted(wanted - set(governed_contracts.keys()))
    if missing:
        return {"ok": False, "errors": [f"[SpecContractLock] Unknown governed contract id(s): {missing}"]}

    lock_entries: List[Dict[str, Any]] = []
    for cid in sorted(wanted):
        c = governed_contracts[cid]
        schema_digests: List[Dict[str, str]] = []
        for s_rel in sorted(c.get("schemas") or ()):
            sp = resolve_inside_root(s_rel, root, field="schemas", source="ContractLock")
            schema_digests.append({"name": sp.name, "sha256": _sha256_text(sp.read_text(encoding="utf-8"))})
        lock_entries.append(
            {
                "id": cid,
                "version": str(c["version"]),
                "status": str(c["status"]),
                "compatibility": str(c["compatibility"]),
                "contract_sha256": str(c["contract_sha256"]),
                "schemas": schema_digests,
                "deprecations": list(c.get("deprecations") or ()),
                "forbidden_consumers": list(c.get("forbidden_consumers") or ()),
                "anti_specs": list(c.get("anti_specs") or ()),
            }
        )

    payload: Dict[str, Any] = {
        "schema_version": CONTRACT_LOCK_SCHEMA_VERSION,
        "contracts": lock_entries,
    }
    json_text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    if output_path is not None:
        try:
            _write_lock_atomic(root, output_path, json_text)
        except SpecGuardError as exc:
            return {"ok": False, "errors": [str(exc)]}
    return {"ok": True, "errors": [], "lock": payload, "json_text": json_text}


def verify_contract_lock(
    repo_root: Path,
    lock_path: str | Path,
    *,
    governed_contracts: Mapping[str, Mapping[str, Any]],
    consumer_id: Optional[str] = None,
    spec_dir: str = "spec",
) -> Dict[str, Any]:
    """Verify a pinned `contracts.lock.json` fail-closed against local contracts/schemas and consumer identity."""
    root = Path(repo_root).resolve()
    raw_p = Path(str(lock_path))
    lp = raw_p.resolve() if raw_p.is_absolute() else (root / raw_p).resolve()
    if not lp.is_file():
        return {"ok": False, "errors": [f"[SpecContractLock] Lockfile does not exist: {lock_path!r}"]}
    try:
        data = json.loads(lp.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:  # rule0-ok: fail-closed structured error dict
        return {"ok": False, "errors": [f"[SpecContractLock] Failed reading lockfile {lock_path!r}: {exc}"]}
    if not isinstance(data, dict) or data.get("schema_version") != CONTRACT_LOCK_SCHEMA_VERSION:
        return {"ok": False, "errors": [f"[SpecContractLock] Invalid lockfile schema_version in {lock_path!r}"]}
    entries = data.get("contracts")
    if not isinstance(entries, list):
        return {"ok": False, "errors": [f"[SpecContractLock] Lockfile {lock_path!r} missing 'contracts' list"]}

    errors: List[str] = []
    schemas_dir = (root / spec_dir / "schemas").resolve()
    contracts_dir = (root / spec_dir / "contracts").resolve()
    eff_consumer = str(consumer_id or "").strip()

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"[SpecContractLock] contracts[{idx}] must be an object")
            continue
        cid = str(entry.get("id") or "").strip()
        pinned_ver = str(entry.get("version") or "").strip()
        pinned_sha = str(entry.get("contract_sha256") or "").strip()
        if not cid or parse_semver(pinned_ver) is None or not re.fullmatch(r"[0-9a-f]{64}", pinned_sha):
            errors.append(f"[SpecContractLock] contracts[{idx}] ({cid or 'unknown'}) has malformed id/version/contract_sha256")
            continue

        forb = {str(x).strip() for x in (entry.get("forbidden_consumers") or ()) if str(x).strip()}
        if eff_consumer and eff_consumer in forb:
            errors.append(
                f"[SpecContractForbiddenConsumer] Consumer {eff_consumer!r} is explicitly listed in forbidden_consumers for pinned contract {cid}"
            )

        # Verify against local governed contract or mirrored contract file if present
        local_gov = governed_contracts.get(cid)
        local_contract_file = (root / local_gov["path"]) if local_gov else (contracts_dir / f"{cid}.md")
        if local_contract_file.is_file():
            actual_sha = _sha256_text(local_contract_file.read_text(encoding="utf-8"))
            if actual_sha != pinned_sha:
                errors.append(
                    f"[SpecContractLockDrift] {cid}: local contract SHA-256 ({actual_sha[:12]}) does not match pinned lock ({pinned_sha[:12]})"
                )
            if local_gov is not None:
                loc_v = parse_semver(str(local_gov["version"]))
                pin_v = parse_semver(pinned_ver)
                if loc_v and pin_v and loc_v[0] != pin_v[0]:
                    errors.append(
                        f"[SpecContractBreakingChange] {cid}: major version drift between local ({local_gov['version']}) and pinned lock ({pinned_ver})"
                    )
        else:
            errors.append(f"[SpecContractLockDrift] {cid}: pinned contract file not found at {spec_dir}/contracts/{cid}.md")

        for s_item in entry.get("schemas") or ():
            if not isinstance(s_item, dict):
                continue
            s_name = str(s_item.get("name") or "").strip()
            s_sha = str(s_item.get("sha256") or "").strip()
            local_s = schemas_dir / s_name
            if not local_s.is_file():
                errors.append(f"[SpecContractLockDrift] {cid}: pinned schema {s_name!r} missing under {spec_dir}/schemas/")
            else:
                actual_s_sha = _sha256_text(local_s.read_text(encoding="utf-8"))
                if actual_s_sha != s_sha:
                    errors.append(
                        f"[SpecContractLockDrift] {cid}: schema {s_name!r} SHA-256 ({actual_s_sha[:12]}) does not match pinned lock ({s_sha[:12]})"
                    )

    return {"ok": not errors, "errors": errors, "verified_contracts": len(entries)}
