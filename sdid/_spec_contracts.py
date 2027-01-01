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

import ast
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
from sdid._spec_pending import GIT_EMPTY_TREE_SHAS, resolve_empty_tree_base_ref
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    parse_yaml_subset_frontmatter,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, load_config

CONTRACT_LOCK_SCHEMA_VERSION = "1.0"
_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_SAFE_CONTRACT_ID_RE = re.compile(r"^CONTRACT-[A-Za-z0-9._-]+$")
_SAFE_SCHEMA_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.json$")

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
        "pattern_archetypes",
        "design_pattern",
        "rejected_antipattern",
        "language_feature_or_stdlib",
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
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _effective_lower(node: Mapping[str, Any]) -> Tuple[Optional[int | float], bool]:
    low: Optional[int | float] = None
    excl = False
    if "minimum" in node and _is_finite_num(node["minimum"]):
        low = node["minimum"]
        excl = False
    if "exclusiveMinimum" in node and _is_finite_num(node["exclusiveMinimum"]):
        ex_v = node["exclusiveMinimum"]
        if low is None or ex_v > low or (ex_v == low and not excl):
            low = ex_v
            excl = True
    return low, excl


def _effective_upper(node: Mapping[str, Any]) -> Tuple[Optional[int | float], bool]:
    high: Optional[int | float] = None
    excl = False
    if "maximum" in node and _is_finite_num(node["maximum"]):
        high = node["maximum"]
        excl = False
    if "exclusiveMaximum" in node and _is_finite_num(node["exclusiveMaximum"]):
        ex_v = node["exclusiveMaximum"]
        if high is None or ex_v < high or (ex_v == high and not excl):
            high = ex_v
            excl = True
    return high, excl


def _extract_behavioral_sections(body: str) -> Dict[str, str]:
    """Extract normalized Markdown text under recognized behavioral contract headings (skipping fenced code blocks)."""
    sections: Dict[str, List[str]] = {}
    current_heading: Optional[str] = None
    fence_char: Optional[str] = None
    fence_len = 0
    for ln in body.splitlines():
        stripped = ln.strip()
        if fence_char is None:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                ch = stripped[0]
                run = 0
                while run < len(stripped) and stripped[run] == ch:
                    run += 1
                fence_char = ch
                fence_len = run
                if current_heading is not None:
                    sections[current_heading].append(ln.rstrip())
                continue
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char).strip() == "":
                fence_char = None
                fence_len = 0
            if current_heading is not None:
                sections[current_heading].append(ln.rstrip())
            continue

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

        if cid != resolved.stem or not _SAFE_CONTRACT_ID_RE.fullmatch(cid):
            errors.append(f"[Contracts] {rel}: id {cid!r} must match filename stem {resolved.stem!r} and start with CONTRACT-")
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
        if "pattern_archetypes" in fm and fm["pattern_archetypes"] is not None:
            try:
                pa_list = require_str_list(fm["pattern_archetypes"], field="pattern_archetypes", source=rel)
                if pa_list:
                    governed[cid]["pattern_archetypes"] = pa_list
            except SpecGuardError as exc:
                errors.append(f"[Contracts] {exc}")
        for pat_key in ("design_pattern", "rejected_antipattern", "language_feature_or_stdlib"):
            if pat_key in fm and fm[pat_key] is not None:
                raw_pv = fm[pat_key]
                if isinstance(raw_pv, str) and raw_pv.strip():
                    governed[cid][pat_key] = raw_pv.strip()
                elif isinstance(raw_pv, list) and all(isinstance(x, str) and x.strip() for x in raw_pv) and raw_pv:
                    governed[cid][pat_key] = [x.strip() for x in raw_pv]
                else:
                    errors.append(
                        f"[Contracts] {rel}: '{pat_key}' must be a non-empty string or list of non-empty strings"
                    )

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
    """Classify a JSON Schema diff as `none`, `additive`, or `breaking` across properties, defs, combinators, and exclusive bounds."""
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
    if old_types is None and new_types is not None:
        breaking.append(f"{pointer}: added type constraint {sorted(new_types)}")
    elif old_types is not None and new_types is None:
        additive.append(f"{pointer}: removed type constraint")
    elif old_types is not None and new_types is not None and old_types != new_types:
        removed_t = sorted(old_types - new_types)
        added_t = sorted(new_types - old_types)
        if removed_t:
            breaking.append(f"{pointer}: narrowed type (removed {removed_t})")
        elif added_t:
            additive.append(f"{pointer}: widened type (added {added_t})")

    if "const" in old_schema:
        if "const" not in new_schema:
            additive.append(f"{pointer}: removed const constraint")
        elif old_schema.get("const") != new_schema.get("const"):
            breaking.append(f"{pointer}: changed const from {old_schema.get('const')!r} to {new_schema.get('const')!r}")
    elif "const" in new_schema:
        breaking.append(f"{pointer}: added const constraint {new_schema.get('const')!r}")

    old_enum = old_schema.get("enum") if isinstance(old_schema.get("enum"), list) else None
    new_enum = new_schema.get("enum") if isinstance(new_schema.get("enum"), list) else None
    if old_enum is None and new_enum is not None:
        breaking.append(f"{pointer}: added enum constraint {new_enum}")
    elif old_enum is not None and new_enum is None:
        additive.append(f"{pointer}: removed enum constraint")
    elif old_enum is not None and new_enum is not None:
        removed_enum = [v for v in old_enum if v not in new_enum]
        added_enum = [v for v in new_enum if v not in old_enum]
        if removed_enum:
            breaking.append(f"{pointer}: removed enum value(s) {removed_enum}")
        if added_enum:
            additive.append(f"{pointer}: added enum value(s) {added_enum}")

    # Effective lower & upper bounds (covering both inclusive minimum/maximum and exclusiveMinimum/exclusiveMaximum)
    old_min, old_min_excl = _effective_lower(old_schema)
    new_min, new_min_excl = _effective_lower(new_schema)
    if old_min is None and new_min is not None:
        breaking.append(f"{pointer}: added lower bound {new_min} (exclusive={new_min_excl})")
    elif old_min is not None and new_min is None:
        additive.append(f"{pointer}: removed lower bound")
    elif old_min is not None and new_min is not None:
        if new_min > old_min or (new_min == old_min and new_min_excl and not old_min_excl):
            breaking.append(
                f"{pointer}: tightened lower bound from {old_min} (excl={old_min_excl}) to {new_min} (excl={new_min_excl})"
            )
        elif new_min < old_min or (new_min == old_min and not new_min_excl and old_min_excl):
            additive.append(
                f"{pointer}: widened lower bound from {old_min} (excl={old_min_excl}) to {new_min} (excl={new_min_excl})"
            )

    old_max, old_max_excl = _effective_upper(old_schema)
    new_max, new_max_excl = _effective_upper(new_schema)
    if old_max is None and new_max is not None:
        breaking.append(f"{pointer}: added upper bound {new_max} (exclusive={new_max_excl})")
    elif old_max is not None and new_max is None:
        additive.append(f"{pointer}: removed upper bound")
    elif old_max is not None and new_max is not None:
        if new_max < old_max or (new_max == old_max and new_max_excl and not old_max_excl):
            breaking.append(
                f"{pointer}: tightened upper bound from {old_max} (excl={old_max_excl}) to {new_max} (excl={new_max_excl})"
            )
        elif new_max > old_max or (new_max == old_max and not new_max_excl and old_max_excl):
            additive.append(
                f"{pointer}: widened upper bound from {old_max} (excl={old_max_excl}) to {new_max} (excl={new_max_excl})"
            )

    old_unit = old_schema.get("x-si-unit") or old_schema.get("unit")
    new_unit = new_schema.get("x-si-unit") or new_schema.get("unit")
    if old_unit and not new_unit:
        breaking.append(f"{pointer}: removed unit {old_unit!r}")
    elif old_unit and new_unit and str(old_unit).strip() != str(new_unit).strip():
        breaking.append(f"{pointer}: changed unit from {old_unit!r} to {new_unit!r}")

    old_ap = old_schema.get("additionalProperties", True)
    new_ap = new_schema.get("additionalProperties", True)
    if old_ap is not False and new_ap is False:
        breaking.append(f"{pointer}: tightened additionalProperties to false")
    elif old_ap is False and new_ap is not False:
        additive.append(f"{pointer}: relaxed additionalProperties")

    old_req = set(old_schema.get("required") or ()) if isinstance(old_schema.get("required"), list) else set()
    new_req = set(new_schema.get("required") or ()) if isinstance(new_schema.get("required"), list) else set()
    added_req = sorted(new_req - old_req)
    removed_req = sorted(old_req - new_req)
    if added_req:
        breaking.append(f"{pointer}: added required field(s) {added_req}")
    if removed_req:
        additive.append(f"{pointer}: made field(s) optional {removed_req}")

    # Recursive mapping sections (`properties`, `patternProperties`, `$defs`, `definitions`)
    for map_key in ("properties", "patternProperties", "$defs", "definitions"):
        old_map = old_schema.get(map_key) if isinstance(old_schema.get(map_key), dict) else {}
        new_map = new_schema.get(map_key) if isinstance(new_schema.get(map_key), dict) else {}
        for prop in sorted(set(old_map) - set(new_map)):
            breaking.append(f"{pointer}.{map_key}.{prop}: removed entry")
        for prop in sorted(set(new_map) - set(old_map)):
            if map_key != "properties" or prop not in added_req:
                additive.append(f"{pointer}.{map_key}.{prop}: added entry")
        for prop in sorted(set(old_map) & set(new_map)):
            if isinstance(old_map[prop], dict) and isinstance(new_map[prop], dict):
                sub = classify_schema_diff(old_map[prop], new_map[prop], pointer=f"{pointer}.{map_key}.{prop}")
                breaking.extend(sub["breaking_reasons"])
                additive.extend(sub["additive_reasons"])

    # `items` (dict or tuple list) & `prefixItems`
    for seq_key in ("items", "prefixItems"):
        old_it = old_schema.get(seq_key)
        new_it = new_schema.get(seq_key)
        if isinstance(old_it, dict) and isinstance(new_it, dict):
            sub_i = classify_schema_diff(old_it, new_it, pointer=f"{pointer}.{seq_key}")
            breaking.extend(sub_i["breaking_reasons"])
            additive.extend(sub_i["additive_reasons"])
        elif isinstance(old_it, list) and isinstance(new_it, list):
            for idx in range(min(len(old_it), len(new_it))):
                if isinstance(old_it[idx], dict) and isinstance(new_it[idx], dict):
                    sub_i = classify_schema_diff(old_it[idx], new_it[idx], pointer=f"{pointer}.{seq_key}[{idx}]")
                    breaking.extend(sub_i["breaking_reasons"])
                    additive.extend(sub_i["additive_reasons"])
            if len(new_it) < len(old_it):
                breaking.append(f"{pointer}.{seq_key}: shrank tuple items from {len(old_it)} to {len(new_it)}")
            elif len(new_it) > len(old_it):
                additive.append(f"{pointer}.{seq_key}: expanded tuple items from {len(old_it)} to {len(new_it)}")

    # Combinators (`allOf`, `anyOf`, `oneOf`)
    for comb_key in ("allOf", "anyOf", "oneOf"):
        old_c = old_schema.get(comb_key) if isinstance(old_schema.get(comb_key), list) else None
        new_c = new_schema.get(comb_key) if isinstance(new_schema.get(comb_key), list) else None
        if old_c is None and new_c is not None:
            breaking.append(f"{pointer}: added {comb_key} constraint")
        elif old_c is not None and new_c is None:
            additive.append(f"{pointer}: removed {comb_key} constraint")
        elif old_c is not None and new_c is not None:
            if comb_key == "allOf" and len(new_c) > len(old_c):
                breaking.append(f"{pointer}.allOf: added branch ({len(old_c)} -> {len(new_c)})")
            elif comb_key in ("anyOf", "oneOf") and len(new_c) < len(old_c):
                breaking.append(f"{pointer}.{comb_key}: removed branch ({len(old_c)} -> {len(new_c)})")
            elif comb_key in ("anyOf", "oneOf") and len(new_c) > len(old_c):
                additive.append(f"{pointer}.{comb_key}: added branch ({len(old_c)} -> {len(new_c)})")
            for idx in range(min(len(old_c), len(new_c))):
                if isinstance(old_c[idx], dict) and isinstance(new_c[idx], dict):
                    sub_c = classify_schema_diff(old_c[idx], new_c[idx], pointer=f"{pointer}.{comb_key}[{idx}]")
                    breaking.extend(sub_c["breaking_reasons"])
                    additive.extend(sub_c["additive_reasons"])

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


def _git_diff_entries(
    root: Path,
    base_ref: str,
    *,
    head_ref: Optional[str] = None,
) -> Tuple[Optional[str], List[Tuple[str, str, str]], Optional[str]]:
    """Return `(merge_base, [(status, old_path, new_path), ...], error)` with `-c core.quotepath=false`."""
    target_rev = head_ref if head_ref else "HEAD"
    if base_ref.strip().lower() in GIT_EMPTY_TREE_SHAS and head_ref is None:
        empty_sha, empty_err = resolve_empty_tree_base_ref(root, base_ref)
        if empty_err is not None or empty_sha is None:
            return None, [], empty_err or f"Cannot resolve merge-base against {base_ref!r}"
        merge_base = empty_sha
    else:
        try:
            mb = subprocess.run(
                ["git", "-C", str(root), "merge-base", base_ref, target_rev],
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
    diff_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-status", "-M", merge_base]
    if head_ref:
        diff_cmd.append(head_ref)
    try:
        diff_proc = subprocess.run(
            diff_cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return merge_base, [], f"git diff failed: {exc}"
    if diff_proc.returncode != 0:
        return merge_base, [], f"git diff --name-status failed: {diff_proc.stderr.strip()}"
    entries: List[Tuple[str, str, str]] = []
    for ln in diff_proc.stdout.splitlines():
        parts = ln.strip().split("\t")
        if not parts:
            continue
        st = parts[0]
        if (st.startswith("R") or st.startswith("C")) and len(parts) >= 3:
            entries.append((st, parts[1].replace("\\", "/"), parts[2].replace("\\", "/")))
        elif len(parts) >= 2:
            p = parts[1].replace("\\", "/")
            entries.append((st, p, p))
    return merge_base, entries, None


def _test_ref_file(ref: str) -> str:
    return ref.split("::", 1)[0].strip().replace("\\", "/")


def _read_current_text(root: Path, rel_posix: str, head_ref: Optional[str]) -> Optional[str]:
    if head_ref:
        return _git_show_at_rev(root, head_ref, rel_posix)
    fp = (root / rel_posix).resolve()
    if not fp.is_file():
        return None
    try:
        return fp.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def audit_contracts_diff(
    repo_root: Path,
    *,
    base_ref: str,
    governed_contracts: Mapping[str, Mapping[str, Any]],
    blast_radius: Mapping[str, Mapping[str, Any]],
    head_ref: Optional[str] = None,
    spec_rel: str = "spec",
) -> Dict[str, Any]:
    """Audit changed/deleted governed contracts & linked schemas against `base_ref` (Option A breaking-change gate)."""
    root = Path(repo_root).resolve()
    merge_base, entries, git_err = _git_diff_entries(root, base_ref, head_ref=head_ref)
    if git_err is not None or merge_base is None:
        return {"ok": False, "errors": [f"[SpecContracts] {git_err}"], "impacted_contracts": []}

    touched_paths = {new_p for _st, _old_p, new_p in entries}
    old_path_by_new = {new_p: old_p for _st, old_p, new_p in entries}
    violations: List[str] = []
    impacted: List[Dict[str, Any]] = []
    governed_paths = {str(c["path"]) for c in governed_contracts.values()}

    # 0. Catch deleted or downgraded (frontmatter stripped) governed contracts from merge_base!
    contract_prefix = f"{spec_rel.rstrip('/')}/contracts/CONTRACT-"
    for st, old_p, new_p in entries:
        if not (old_p.startswith(contract_prefix) and old_p.endswith(".md")):
            continue
        old_txt = _git_show_at_rev(root, merge_base, old_p)
        if old_txt is None or not _has_yaml_frontmatter(old_txt):
            continue
        if st == "D":
            violations.append(
                f"[SpecContractBreakingChange] {old_p}: governed contract was deleted without consumer migration/retirement"
            )
            impacted.append({"id": Path(old_p).stem, "path": old_p, "classification": "breaking", "breaking_reasons": ["contract deleted"]})
        elif new_p not in governed_paths:
            violations.append(
                f"[SpecContractBreakingChange] {new_p}: governed contract frontmatter was removed/downgraded from {old_p}"
            )
            impacted.append({"id": Path(new_p).stem, "path": new_p, "classification": "breaking", "breaking_reasons": ["frontmatter stripped"]})

    for cid, contract in sorted(governed_contracts.items()):
        c_rel = str(contract["path"])
        old_c_rel = old_path_by_new.get(c_rel, c_rel)
        c_schemas = list(contract.get("schemas") or ())
        c_touched = c_rel in touched_paths
        touched_schemas = [s for s in c_schemas if s in touched_paths]
        if not c_touched and not touched_schemas:
            continue

        old_c_text = _git_show_at_rev(root, merge_base, old_c_rel)
        if old_c_text is None or not _has_yaml_frontmatter(old_c_text):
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
            old_parsed = parse_yaml_subset_frontmatter(old_c_text, source=f"{merge_base[:12]}:{old_c_rel}")
            new_text = _read_current_text(root, c_rel, head_ref)
            if new_text is None:
                raise SpecGuardError(f"Unable to read current contract {c_rel}")
            new_parsed = parse_yaml_subset_frontmatter(new_text, source=c_rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            violations.append(f"[SpecContracts] {c_rel}: failed diffing contract frontmatter: {exc}")
            continue

        old_ver_str = str(old_parsed.frontmatter.get("version") or "").strip()
        old_ver = parse_semver(old_ver_str)
        new_ver = parse_semver(str(contract["version"]))
        if old_ver is None or new_ver is None:
            violations.append(
                f"[SpecContracts] {c_rel} ({cid}): invalid SemVer across diff (old={old_ver_str!r}, new={contract['version']!r})"
            )
            continue

        # 1. Classify JSON Schema diffs (including schemas removed from contract.schemas and renamed schemas)
        breaking_reasons: List[str] = []
        additive_reasons: List[str] = []

        old_schema_refs = set(
            str(s).strip() for s in (old_parsed.frontmatter.get("schemas") or ()) if str(s).strip()
        )
        new_schema_refs = set(c_schemas)
        # Account for renamed schemas so a pure rename isn't misreported as removal
        renamed_old_schemas = {old_path_by_new.get(ns, ns) for ns in new_schema_refs}
        for removed_s in sorted(old_schema_refs - renamed_old_schemas):
            breaking_reasons.append(f"{removed_s}: removed schema from contract")

        for s_rel in touched_schemas:
            old_s_rel = old_path_by_new.get(s_rel, s_rel)
            old_s_text = _git_show_at_rev(root, merge_base, old_s_rel)
            if old_s_text is None:
                additive_reasons.append(f"{s_rel}: added schema")
                continue
            new_s_text = _read_current_text(root, s_rel, head_ref)
            if new_s_text is None:
                violations.append(f"[SpecContracts] {c_rel} ({cid}): failed reading current schema {s_rel}")
                continue
            try:
                old_s = json.loads(old_s_text)
                new_s = json.loads(new_s_text)
            except json.JSONDecodeError as exc:
                violations.append(f"[SpecContracts] {c_rel} ({cid}): malformed JSON in schema {s_rel}: {exc}")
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
        if changed_beh_sections:
            breaking_reasons.append(f"modified behavioral section(s): {changed_beh_sections}")

        classification = "breaking" if breaking_reasons else ("additive" if additive_reasons else "none")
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

        # Option A Breaking-Change Gate (applies to breaking schema changes AND behavioral contract changes)
        if breaking_reasons:
            tag = "[SpecContractBehaviorChange]" if (changed_beh_sections and len(breaking_reasons) == 1) else "[SpecContractBreakingChange]"
            sample = "; ".join(breaking_reasons[:3])
            if new_ver[0] <= old_ver[0]:
                violations.append(
                    f"{tag} {c_rel} ({cid}): breaking contract change ({sample}) requires a major SemVer bump (currently {old_ver_str} -> {contract['version']})"
                )
            if not prod_test_files:
                violations.append(
                    f"{tag} {c_rel} ({cid}): breaking change requires declared and updated producer_verification_tests"
                )
            elif not (prod_test_files & touched_paths):
                violations.append(
                    f"{tag} {c_rel} ({cid}): breaking change requires updating producer_verification_tests ({sorted(prod_test_files)})"
                )
            if not cons_test_files:
                violations.append(
                    f"{tag} {c_rel} ({cid}): breaking change requires declared and updated consumer_verification_tests"
                )
            elif not (cons_test_files & touched_paths):
                violations.append(
                    f"{tag} {c_rel} ({cid}): breaking change requires updating consumer_verification_tests ({sorted(cons_test_files)})"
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
                    f"{tag} {c_rel} ({cid}): breaking bump to {contract['version']} is missing explicit consumer_acks for {missing_acks}"
                )
        elif additive_reasons:
            if (new_ver[0], new_ver[1]) <= (old_ver[0], old_ver[1]):
                sample = "; ".join(additive_reasons[:3])
                violations.append(
                    f"[SpecContractVersionBump] {c_rel} ({cid}): additive schema change ({sample}) requires at least a minor SemVer bump ({old_ver_str} -> {contract['version']})"
                )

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
    if not wanted:
        return {"ok": False, "errors": ["[SpecContractLock] No governed contracts found to export"]}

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
    """Verify a pinned `contracts.lock.json` fail-closed with strict repo-root path confinement."""
    root = Path(repo_root).resolve()
    try:
        confined_spec = resolve_inside_root(spec_dir, root, field="spec_dir", source="ContractLock")
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[SpecContractLock] {exc}"]}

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
    if not isinstance(entries, list) or not entries:
        return {"ok": False, "errors": [f"[SpecContractLock] Lockfile {lock_path!r} must contain a non-empty 'contracts' list"]}

    errors: List[str] = []
    schemas_dir = (confined_spec / "schemas").resolve()
    contracts_dir = (confined_spec / "contracts").resolve()
    eff_consumer = str(consumer_id or "").strip()

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"[SpecContractLock] contracts[{idx}] must be an object")
            continue
        cid = str(entry.get("id") or "").strip()
        pinned_ver = str(entry.get("version") or "").strip()
        pinned_sha = str(entry.get("contract_sha256") or "").strip()
        if (
            not cid
            or not _SAFE_CONTRACT_ID_RE.fullmatch(cid)
            or parse_semver(pinned_ver) is None
            or not re.fullmatch(r"[0-9a-f]{64}", pinned_sha)
        ):
            errors.append(
                f"[SpecContractLock] contracts[{idx}] ({cid or 'unknown'}) has malformed id/version/contract_sha256"
            )
            continue

        raw_forb = entry.get("forbidden_consumers", [])
        if not isinstance(raw_forb, list) or not all(isinstance(x, str) for x in raw_forb):
            errors.append(f"[SpecContractLock] {cid}: 'forbidden_consumers' must be a list of strings")
            continue
        forb = {x.strip() for x in raw_forb if x.strip()}
        if eff_consumer and eff_consumer in forb:
            errors.append(
                f"[SpecContractForbiddenConsumer] Consumer {eff_consumer!r} is explicitly listed in forbidden_consumers for pinned contract {cid}"
            )

        local_gov = governed_contracts.get(cid)
        cand_contract = (root / local_gov["path"]) if local_gov else (contracts_dir / f"{cid}.md")
        try:
            local_contract_file, _rel_c = ensure_path_inside_root(cand_contract, root, source="ContractLock")
        except SpecGuardError as exc:
            errors.append(f"[SpecContractLock] {cid}: {exc}")
            continue

        if local_contract_file.is_file():
            try:
                actual_sha = _sha256_text(local_contract_file.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(f"[SpecContractLock] {cid}: failed reading local contract: {exc}")
                continue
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

        raw_schemas = entry.get("schemas", [])
        if not isinstance(raw_schemas, list):
            errors.append(f"[SpecContractLock] {cid}: 'schemas' must be a list of objects")
            continue
        for s_idx, s_item in enumerate(raw_schemas):
            if not isinstance(s_item, dict):
                errors.append(f"[SpecContractLock] {cid}: schemas[{s_idx}] must be an object")
                continue
            s_name = str(s_item.get("name") or "").strip()
            s_sha = str(s_item.get("sha256") or "").strip()
            if not _SAFE_SCHEMA_NAME_RE.fullmatch(s_name) or not re.fullmatch(r"[0-9a-f]{64}", s_sha):
                errors.append(f"[SpecContractLock] {cid}: schemas[{s_idx}] has invalid name {s_name!r} or sha256")
                continue
            try:
                local_s, _rel_s = ensure_path_inside_root(schemas_dir / s_name, root, source="ContractLock")
            except SpecGuardError as exc:
                errors.append(f"[SpecContractLock] {cid}: {exc}")
                continue
            if not local_s.is_file():
                errors.append(f"[SpecContractLockDrift] {cid}: pinned schema {s_name!r} missing under {spec_dir}/schemas/")
            else:
                try:
                    actual_s_sha = _sha256_text(local_s.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError) as exc:
                    errors.append(f"[SpecContractLock] {cid}: failed reading local schema {s_name!r}: {exc}")
                    continue
                if actual_s_sha != s_sha:
                    errors.append(
                        f"[SpecContractLockDrift] {cid}: schema {s_name!r} SHA-256 ({actual_s_sha[:12]}) does not match pinned lock ({s_sha[:12]})"
                    )

    return {"ok": not errors, "errors": errors, "verified_contracts": len(entries)}


_COMPANION_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
_COMPANION_REF_PATH_RE = re.compile(r"(?<![A-Za-z0-9_./-])([A-Za-z0-9_./-]*CONTRACT-[A-Za-z0-9._-]+-REF\.md)(?![A-Za-z0-9_.-])")
_UPPER_CONST_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")


def _is_symlink_or_junction_contract(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _has_symlink_or_junction_component_contract(raw_path: Path, *, stop_at: Path) -> bool:
    """Walk every path component from ``raw_path`` up to ``stop_at`` BEFORE resolving symlinks."""
    stop_res = stop_at.resolve()
    cur = Path(os.path.normpath(str(raw_path)))
    while True:
        if cur == stop_res:
            break
        if _is_symlink_or_junction_contract(cur):
            return True
        try:
            if cur.exists() and cur.resolve() == stop_res:
                break
        except OSError:
            return True
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return False


def resolve_contract_companion_refs(
    repo_root: Path,
    contract_rel: str,
    *,
    spec_rel: str = "spec",
) -> List[Path]:
    """Return directly linked `spec/references/CONTRACT-*-REF.md` companion files for ``contract_rel`` (`#73`).

    Refuses symlinks/junctions (including intermediate directories) and path escapes outside ``repo_root``.
    """
    root = Path(repo_root).resolve()
    if Path(contract_rel).is_absolute():
        return []
    raw_contract = root / contract_rel
    if _has_symlink_or_junction_component_contract(raw_contract, stop_at=root):
        return []
    try:
        contract_fp = resolve_inside_root(contract_rel, root, field="contract_path", source="BehaviorCoverage")
    except SpecGuardError:
        return []
    if not contract_fp.is_file():
        return []
    try:
        raw_text = contract_fp.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return []

    raw_refs_dir = root / spec_rel.rstrip("/") / "references"
    if _has_symlink_or_junction_component_contract(raw_refs_dir, stop_at=root):
        return []
    try:
        refs_dir = raw_refs_dir.resolve()
    except OSError:
        return []
    if not refs_dir.is_relative_to(root) or not refs_dir.is_dir():
        return []

    found: List[Path] = []
    seen: Set[Path] = set()

    def _try_add(cand: Path) -> None:
        if _has_symlink_or_junction_component_contract(cand, stop_at=root):
            return
        if not cand.is_file():
            return
        try:
            resolved = cand.resolve()
        except OSError:
            return
        if not resolved.is_relative_to(refs_dir):
            return
        if not (resolved.name.startswith("CONTRACT-") and resolved.name.endswith("-REF.md")):
            return
        if resolved not in seen:
            seen.add(resolved)
            found.append(resolved)

    for m in _COMPANION_MD_LINK_RE.finditer(raw_text):
        raw_target = m.group(1).strip()
        if raw_target.startswith("<") and ">" in raw_target:
            raw_target = raw_target[1 : raw_target.index(">")].strip()
        else:
            raw_target = raw_target.split()[0].strip() if raw_target else ""
        path_part = raw_target.split("#", 1)[0].split("?", 1)[0].strip()
        if not path_part or path_part.startswith(("http://", "https://", "mailto:", "#")):
            continue
        if Path(path_part).is_absolute():
            continue
        _try_add(contract_fp.parent / path_part)

    for m in _COMPANION_REF_PATH_RE.finditer(raw_text):
        tok = m.group(1).strip()
        if not tok or Path(tok).is_absolute():
            continue
        _try_add(root / tok)
        _try_add(contract_fp.parent / tok)

    return sorted(found, key=lambda p: p.as_posix())


def _extract_python_public_symbols(py_path: Path) -> List[str]:
    try:
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.as_posix())
    except (OSError, UnicodeDecodeError, SyntaxError):
        return []
    syms: List[str] = []
    seen: Set[str] = set()

    def _add(name: str) -> None:
        if name not in seen:
            seen.add(name)
            syms.append(name)

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not stmt.name.startswith("_"):
                _add(stmt.name)
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and _UPPER_CONST_RE.match(tgt.id):
                    _add(tgt.id)
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and _UPPER_CONST_RE.match(stmt.target.id):
                _add(stmt.target.id)
    return syms


def _doc_mentions_symbol(text: str, symbol: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(symbol)}(?![A-Za-z0-9_])", text))


def audit_contract_behavior_coverage(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    spec_dir: Optional[str] = None,
    required_symbols_by_contract: Optional[Mapping[str, Sequence[str]]] = None,
    validated: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Audit public-symbol behavior coverage in `CONTRACT-*.md` with opt-in companion `*-REF.md` policy (`#73`).

    - When `spec.behavior_coverage_include_companion_refs` is `True`, directly linked
      `spec/references/CONTRACT-*-REF.md` companions satisfy symbol coverage alongside `CONTRACT-*.md`.
    - When `False` (default), symbols moved into `spec/references/CONTRACT-*-REF.md` fail closed with
      `[BehaviorCoverageUndocumented]` and an actionable hint explaining that AST-tracked public symbols
      must remain in `CONTRACT-*.md` while tables/derivations/citations move to `spec/references/*-REF.md`
      (or opt into `behavior_coverage_include_companion_refs: true`).
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="BehaviorCoverage")
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[BehaviorCoverageUndocumented] {exc}"], "checked_contracts": []}
    spec_rel = spec_path.relative_to(root).as_posix()
    include_refs = bool(getattr(cfg.spec, "behavior_coverage_include_companion_refs", False))

    symbols_map: Dict[str, List[str]] = {}
    if required_symbols_by_contract is not None:
        for c_rel, syms in sorted(required_symbols_by_contract.items()):
            norm_c = str(c_rel).replace("\\", "/").removeprefix("./").strip()
            symbols_map[norm_c] = [str(s).strip() for s in syms if str(s).strip()]
    else:
        if validated is None:
            from sdid.spec import validate_spec as validate_spec_fn

            validated = validate_spec_fn(root, spec_dir=eff_spec_dir, config=cfg)
        nodes_by_id = validated.get("nodes") or {}
        caps_by_id = validated.get("capabilities") or {}
        gov_contracts = validated.get("governed_contracts") or {}
        from sdid._spec_brownfield import match_module_glob

        contract_nodes: Dict[str, Set[str]] = {}
        for _cid, gov in gov_contracts.items():
            c_rel = str(gov.get("path") or "").strip()
            prod = str(gov.get("producer_node") or "").strip()
            if c_rel and prod in nodes_by_id:
                contract_nodes.setdefault(c_rel, set()).add(prod)
        for cap in caps_by_id.values():
            owner = str(cap.get("owner_node") or "").strip()
            if owner not in nodes_by_id:
                continue
            for c_rel in cap.get("contracts") or ():
                c_key = str(c_rel).strip()
                if c_key and Path(c_key).name.startswith("CONTRACT-") and c_key.endswith(".md"):
                    contract_nodes.setdefault(c_key, set()).add(owner)

        skip_dirs = set(cfg.rule0.skip_dirs)
        src_files: List[Tuple[str, Path]] = []
        for raw_dir in cfg.rule0.strict_src_dirs:
            base = (root / raw_dir).resolve()
            if not base.is_dir():
                continue
            for dp, dnames, fnames in os.walk(base, followlinks=False):
                cur = Path(dp)
                dnames[:] = sorted(d for d in dnames if d not in skip_dirs and not _is_symlink_or_junction_contract(cur / d))
                for fn in sorted(fnames):
                    is_py = fn.endswith(".py") and fn != "__init__.py"
                    is_rs = fn.endswith(".rs")
                    if not (is_py or is_rs):
                        continue
                    fp = cur / fn
                    if _is_symlink_or_junction_contract(fp) or not fp.is_file():
                        continue
                    try:
                        src_files.append((fp.resolve().relative_to(root).as_posix(), fp.resolve()))
                    except ValueError:
                        continue

        from sdid._spec_rust import extract_rust_public_symbols

        for c_rel, nids in sorted(contract_nodes.items()):
            syms: List[str] = []
            seen_s: Set[str] = set()
            for nid in sorted(nids):
                globs = tuple(nodes_by_id[nid].get("module_globs") or ())
                for rel_src, abs_src in src_files:
                    if any(match_module_glob(rel_src, g) for g in globs):
                        extracted = (
                            extract_rust_public_symbols(abs_src)
                            if rel_src.endswith(".rs")
                            else _extract_python_public_symbols(abs_src)
                        )
                        for sym in extracted:
                            if sym not in seen_s:
                                seen_s.add(sym)
                                syms.append(sym)
            symbols_map[c_rel] = syms

    errors: List[str] = []
    checked: List[Dict[str, Any]] = []
    for c_rel, req_syms in sorted(symbols_map.items()):
        if Path(c_rel).is_absolute():
            errors.append(f"[BehaviorCoverageUndocumented] {c_rel}: contract path must be repo-relative")
            continue
        if _has_symlink_or_junction_component_contract(root / c_rel, stop_at=root):
            errors.append(f"[BehaviorCoverageUndocumented] {c_rel}: refusing symlinked contract or parent directory")
            continue
        try:
            c_fp = resolve_inside_root(c_rel, root, field="contract_path", source="BehaviorCoverage")
        except SpecGuardError as exc:
            errors.append(f"[BehaviorCoverageUndocumented] {exc}")
            continue
        if not c_fp.is_file():
            errors.append(f"[BehaviorCoverageUndocumented] {c_rel}: contract file does not exist")
            continue
        c_text = c_fp.read_text(encoding="utf-8-sig")
        companion_paths = resolve_contract_companion_refs(root, c_rel, spec_rel=spec_rel)
        companion_texts: Dict[str, str] = {}
        for ref_p in companion_paths:
            ref_rel = ref_p.relative_to(root).as_posix()
            try:
                companion_texts[ref_rel] = ref_p.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeDecodeError):
                continue

        undocumented: List[str] = []
        for sym in req_syms:
            if _doc_mentions_symbol(c_text, sym):
                continue
            ref_hit = next((r_rel for r_rel, r_txt in companion_texts.items() if _doc_mentions_symbol(r_txt, sym)), None)
            if include_refs and ref_hit is not None:
                continue
            undocumented.append(sym)
            if ref_hit is not None:
                errors.append(
                    f"[BehaviorCoverageUndocumented] {c_rel}: public symbol `{sym}` is undocumented in {c_rel} "
                    f"(found only in companion `{ref_hit}`); AST-tracked public symbols must remain in "
                    f"`CONTRACT-*.md` while tables/derivations/citations move to `spec/references/*-REF.md`, "
                    "or opt into `spec.behavior_coverage_include_companion_refs: true`"
                )
            else:
                errors.append(
                    f"[BehaviorCoverageUndocumented] {c_rel}: public symbol `{sym}` is undocumented in {c_rel} "
                    "(keep AST-tracked public symbols in `CONTRACT-*.md` while tables/derivations/citations move "
                    "to `spec/references/*-REF.md`, or opt into `spec.behavior_coverage_include_companion_refs: true`)"
                )
        checked.append(
            {
                "contract": c_rel,
                "companion_refs": sorted(companion_texts.keys()),
                "include_companion_refs": include_refs,
                "undocumented_symbols": undocumented,
            }
        )

    return {
        "ok": not errors,
        "errors": errors,
        "include_companion_refs": include_refs,
        "checked_contracts": checked,
    }
