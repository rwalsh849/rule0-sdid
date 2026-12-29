"""Cross-repo Abstract Base & Concrete Specialization SDID primitives (`CAP-007`, `DEC-005`).

Pure Python standard library (`0s` startup). Implements:
1. Abstract base repository metadata (`repo_role: "abstract"`, `component_id`, `inheritance` modifiers,
   `abstract_slots`, `overridable_envelopes`, `deprecations`) and zero-leak structural purity checks
   (`--check-abstract-purity`, forbidding committed concrete denylists via `[SpecAbstractDenylistLeak]`).
2. Immutable, content-addressed `base_spec.lock.json` export (`--export-base-spec`) with multi-level
   transitive inheritance propagation (`abstract -> abstract -> concrete`).
3. Concrete specialization manifest & lockfile verification (`--check-specialization`, auto-activated
   when `spec/specializations/` exists): 100% abstract-slot exhaustiveness, polyglot `handler_ref`
   verification, Liskov envelope narrowing (`narrow_only`/`subset_only`), non-overridable `final`
   invariants/hazards/anti-specs, conformance suite wiring, and `--verify-installed-base` version parity.
4. Software-engineering upgrade-diff classifier (`--diff-base-upgrade`), upstream SemVer release gate
   (`--check-base-release --base-ref <ref>`), and inverted private-side leak audit
   (`--audit-base-leaks --forbid-terms-file <path>`).
5. Inherited base context projection into `--context-for` and compiled `spec_graph.json` / `SPEC_INDEX.md`
   (100% opt-in; zero byte change for classic standalone repos).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_assurance import load_forbid_terms_file, write_assurance_brief_atomic
from sdid._spec_parity import validate_verification_test_refs
from sdid._spec_snapshot import (
    check_working_tree_dirty,
    compute_spec_tree_sha256,
    parse_semver,
    resolve_commit_sha,
)
from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    ensure_path_inside_root,
    load_json_object,
    parse_yaml_subset_frontmatter,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, load_config
from sdid.external_contracts import verify_handler_ref
from sdid.machines import check_locked_machines_match

BASE_SPEC_LOCK_SCHEMA_VERSION = "1.0"
VALID_REPO_ROLES: Tuple[str, ...] = ("standalone", "abstract", "concrete")
VALID_INHERITANCE_MODES: Tuple[str, ...] = ("final", "abstract", "overridable")
VALID_OVERRIDE_POLICIES: Tuple[str, ...] = ("narrow_only", "subset_only", "replace_within_envelope")
FORBIDDEN_ABSTRACT_DENYLIST_KEYS: frozenset[str] = frozenset(
    {"forbidden_domain_terms", "banned_domain_terms", "concrete_domain_denylist"}
)

_SLOT_ID_RE = re.compile(r"^SLOT-[A-Z0-9][A-Z0-9._-]{1,63}$")
_COMPONENT_ID_RE = re.compile(r"^[a-z][a-z0-9._-]{1,63}$")
_SAFE_BASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SPECIALIZATION_ID_RE = re.compile(r"^SPEC-[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LEAK_SCAN_SUFFIXES: frozenset[str] = frozenset(
    {
        ".py", ".rs", ".md", ".json", ".toml", ".yaml", ".yml",
        ".ts", ".tsx", ".js", ".jsx", ".go", ".c", ".cpp", ".h", ".hpp",
        ".proto", ".sh", ".txt", ".rst", ".xml", ".sql", ".cfg", ".ini",
    }
)

SPEC_MANIFEST_REQUIRED_KEYS: Tuple[str, ...] = (
    "id",
    "base_component",
    "base_repo",
    "pinned_lock",
    "pinned_package_version",
    "slot_bindings",
    "conformance_tests",
)
SPEC_MANIFEST_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        *SPEC_MANIFEST_REQUIRED_KEYS,
        "pinned_spec_version",
        "envelope_overrides",
        "machine_locks",
        "notes",
        "source_issues",
        "source_prs",
    }
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _validate_base_id(base_id: str) -> str:
    clean = str(base_id or "").strip()
    if not clean or ".." in clean or "/" in clean or "\\" in clean or not _SAFE_BASE_ID_RE.fullmatch(clean):
        raise SpecGuardError(f"Invalid base_id {base_id!r} (must match {_SAFE_BASE_ID_RE.pattern} without path separators)")
    return clean


def _git_proc(repo_root: Path, args: Sequence[str], *, timeout_s: float = 15.0) -> Optional[subprocess.CompletedProcess[str]]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def load_repo_inheritance_header(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Any]:
    """Read optional top-level inheritance metadata from `system_graph.json` fail-closed.

    100% opt-in: standalone repositories that only declare `spec_version` (without any
    inheritance metadata keys) return `{}` so compiled `spec_graph.json` stays byte-identical.
    """
    graph_path = spec_path / "architecture" / "system_graph.json"
    if not graph_path.is_file():
        return {}
    try:
        resolved, rel = ensure_path_inside_root(
            graph_path, repo_root, source=f"{spec_rel}/architecture/system_graph.json"
        )
        raw = load_json_object(resolved, source=rel)
    except SpecGuardError:
        return {}

    bad_denylists = sorted(set(raw.keys()) & FORBIDDEN_ABSTRACT_DENYLIST_KEYS)
    if bad_denylists:
        errors.append(
            f"[SpecAbstractDenylistLeak] {rel}: committing downstream concrete denylist key(s) {bad_denylists} "
            "inside spec/ is forbidden; run concrete-side '--audit-base-leaks --forbid-terms-file <private_path>' instead."
        )
    if isinstance(raw.get("nodes"), list):
        for idx, node in enumerate(raw["nodes"]):
            if isinstance(node, Mapping):
                nbad = sorted(set(node.keys()) & FORBIDDEN_ABSTRACT_DENYLIST_KEYS)
                if nbad:
                    errors.append(
                        f"[SpecAbstractDenylistLeak] {rel} nodes[{idx}]: committing downstream concrete denylist key(s) {nbad} "
                        "inside spec/ is forbidden; run concrete-side '--audit-base-leaks --forbid-terms-file <private_path>' instead."
                    )

    out: Dict[str, Any] = {}
    if "repo_role" in raw and raw["repo_role"] is not None:
        role = str(raw["repo_role"]).strip()
        if role not in VALID_REPO_ROLES:
            errors.append(
                f"[Specialization] {rel}: repo_role {role!r} must be one of {VALID_REPO_ROLES}"
            )
        else:
            out["repo_role"] = role
    if "component_id" in raw and raw["component_id"] is not None:
        cid = str(raw["component_id"]).strip()
        if not _COMPONENT_ID_RE.fullmatch(cid):
            errors.append(
                f"[Specialization] {rel}: component_id {cid!r} must match {_COMPONENT_ID_RE.pattern}"
            )
        else:
            out["component_id"] = cid
    for opt_k in ("package_name", "base_repo"):
        if opt_k in raw and raw[opt_k] is not None:
            val = str(raw[opt_k]).strip()
            if not val:
                errors.append(f"[Specialization] {rel}: {opt_k!r} must be a non-empty string")
            else:
                out[opt_k] = val
    if "package_version" in raw and raw["package_version"] is not None:
        val = str(raw["package_version"]).strip()
        if parse_semver(val) is None:
            errors.append(f"[Specialization] {rel}: 'package_version' {val!r} must be valid SemVer (X.Y.Z)")
        else:
            out["package_version"] = val
    if "overridable_envelopes" in raw and raw["overridable_envelopes"] is not None:
        env_raw = raw["overridable_envelopes"]
        if not isinstance(env_raw, dict):
            errors.append(f"[Specialization] {rel}: 'overridable_envelopes' must be a JSON object")
        else:
            out["overridable_envelopes"] = _validate_overridable_envelopes(env_raw, source=rel, errors=errors)
    if "deprecations" in raw and raw["deprecations"] is not None:
        dep_raw = raw["deprecations"]
        if not isinstance(dep_raw, list):
            errors.append(f"[Specialization] {rel}: 'deprecations' must be a list")
        else:
            out["deprecations"] = [dict(d) for d in dep_raw if isinstance(d, Mapping)]
    # Only carry `spec_version` into `repo_inheritance` when the repo actually opted into inheritance metadata
    if out and "spec_version" in raw and raw["spec_version"] is not None:
        val = str(raw["spec_version"]).strip()
        if parse_semver(val) is not None:
            out["spec_version"] = val
    return out


def _validate_overridable_envelopes(
    raw: Mapping[str, Any],
    *,
    source: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    cleaned: Dict[str, Dict[str, Any]] = {}
    for key, spec in sorted(raw.items()):
        k_str = str(key).strip()
        if not k_str:
            errors.append(f"[Specialization] {source}: empty overridable_envelopes key")
            continue
        if not isinstance(spec, Mapping):
            errors.append(f"[Specialization] {source}: overridable_envelopes[{k_str!r}] must be an object")
            continue
        policy = str(spec.get("policy") or "narrow_only").strip()
        if policy not in VALID_OVERRIDE_POLICIES:
            errors.append(
                f"[Specialization] {source}: overridable_envelopes[{k_str!r}].policy {policy!r} "
                f"must be one of {VALID_OVERRIDE_POLICIES}"
            )
            continue
        entry: Dict[str, Any] = {"policy": policy}
        if policy == "subset_only":
            allowed_vals = spec.get("allowed_values")
            if not isinstance(allowed_vals, list) or not allowed_vals:
                errors.append(
                    f"[Specialization] {source}: overridable_envelopes[{k_str!r}] with policy='subset_only' "
                    "requires non-empty 'allowed_values' list"
                )
                continue
            entry["allowed_values"] = [str(v) for v in allowed_vals]
        else:
            lo = spec.get("min")
            hi = spec.get("max")
            if not _is_finite_number(lo) or not _is_finite_number(hi) or float(lo) > float(hi):
                errors.append(
                    f"[Specialization] {source}: overridable_envelopes[{k_str!r}] requires finite numeric "
                    f"min <= max (got min={lo!r}, max={hi!r})"
                )
                continue
            entry["min"] = float(lo)
            entry["max"] = float(hi)
            if spec.get("unit") is not None:
                entry["unit"] = str(spec["unit"]).strip()
        cleaned[k_str] = entry
    return cleaned


def collect_abstract_declarations(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
    *,
    hazards_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan `CAP-*.md`, `DEC-*.md`, and `HAZ-*.md` for opt-in `inheritance` & `abstract_slots` declarations."""
    abstract_slots: Dict[str, Dict[str, Any]] = {}
    final_invariants: List[Dict[str, Any]] = []
    conformance_suites: Set[str] = set()

    caps_dir = spec_path / "capabilities"
    if caps_dir.is_dir():
        for cf in sorted(caps_dir.glob("CAP-*.md")):
            try:
                res_cf, rel = ensure_path_inside_root(cf, repo_root, source=f"{spec_rel}/capabilities/{cf.name}")
                parsed = parse_yaml_subset_frontmatter(res_cf.read_text(encoding="utf-8"), source=rel)
            except (SpecGuardError, OSError, UnicodeDecodeError):
                continue
            fm = parsed.frontmatter
            bad_keys = sorted(set(fm.keys()) & FORBIDDEN_ABSTRACT_DENYLIST_KEYS)
            if bad_keys:
                errors.append(f"[SpecAbstractDenylistLeak] {rel}: forbidden denylist keys {bad_keys} in spec")
            inh = fm.get("inheritance")
            if inh is not None:
                inh_s = str(inh).strip()
                if inh_s not in VALID_INHERITANCE_MODES:
                    errors.append(
                        f"[Specialization] {rel}: inheritance {inh_s!r} must be one of {VALID_INHERITANCE_MODES}"
                    )
                    continue
                if inh_s == "final":
                    final_invariants.append(
                        {
                            "kind": "capability",
                            "id": str(fm.get("id") or cf.stem),
                            "title": str(fm.get("title") or "").strip(),
                            "sha256": _sha256_text(res_cf.read_text(encoding="utf-8")),
                        }
                    )
            raw_slots = fm.get("abstract_slots")
            if raw_slots is not None:
                if not isinstance(raw_slots, list):
                    errors.append(f"[Specialization] {rel}: 'abstract_slots' must be a list of mappings")
                    continue
                for idx, item in enumerate(raw_slots):
                    sctx = f"{rel} abstract_slots[{idx}]"
                    if not isinstance(item, Mapping):
                        errors.append(f"[Specialization] {sctx}: entry must be a mapping")
                        continue
                    slot_id = str(item.get("slot_id") or "").strip()
                    if not _SLOT_ID_RE.fullmatch(slot_id):
                        errors.append(
                            f"[Specialization] {sctx}: slot_id {slot_id!r} must match {_SLOT_ID_RE.pattern}"
                        )
                        continue
                    if slot_id in abstract_slots:
                        errors.append(f"[Specialization] {rel}: duplicate abstract_slot {slot_id!r}")
                        continue
                    req_proto = str(item.get("required_protocol") or "").strip()
                    req_schema = str(item.get("required_schema") or "").strip()
                    if not req_proto and not req_schema:
                        errors.append(
                            f"[Specialization] {sctx}: slot {slot_id!r} requires 'required_protocol' or 'required_schema'"
                        )
                        continue
                    schema_sha: Optional[str] = None
                    if req_schema:
                        try:
                            s_path = resolve_inside_root(req_schema, repo_root, field="required_schema", source=sctx)
                        except SpecGuardError as exc:
                            errors.append(f"[Specialization] {sctx}: {exc}")
                            continue
                        if not s_path.is_file():
                            errors.append(
                                f"[Specialization] {sctx}: required_schema does not exist: {req_schema}"
                            )
                            continue
                        schema_sha = _sha256_text(s_path.read_text(encoding="utf-8"))
                    raw_req = item.get("required", True)
                    if isinstance(raw_req, str):
                        raw_req = raw_req.strip().lower() not in ("false", "0", "no")
                    if not isinstance(raw_req, bool):
                        errors.append(f"[Specialization] {sctx}: 'required' must be boolean")
                        continue
                    conf_suite = str(item.get("conformance_suite") or "").strip()
                    if conf_suite:
                        conformance_suites.add(conf_suite)
                    slot_entry: Dict[str, Any] = {
                        "slot_id": slot_id,
                        "owner_cap": str(fm.get("id") or cf.stem),
                        "required": raw_req,
                    }
                    if req_proto:
                        slot_entry["required_protocol"] = req_proto
                    if req_schema:
                        slot_entry["required_schema"] = req_schema
                        slot_entry["required_schema_sha256"] = schema_sha
                    if conf_suite:
                        slot_entry["conformance_suite"] = conf_suite
                    if item.get("description"):
                        slot_entry["description"] = str(item["description"]).strip()
                    abstract_slots[slot_id] = slot_entry

    haz_dir: Optional[Path] = None
    if hazards_dir:
        try:
            haz_dir = resolve_inside_root(hazards_dir, repo_root, field="hazards_dir", source="AbstractDeclarations")
        except SpecGuardError:
            haz_dir = None
    else:
        haz_dir = spec_path / "hazards"
    if haz_dir is not None and haz_dir.is_dir():
        for hf in sorted(haz_dir.glob("HAZ-*.md")):
            try:
                res_hf, rel = ensure_path_inside_root(hf, repo_root, source=f"{spec_rel}/hazards/{hf.name}")
                parsed = parse_yaml_subset_frontmatter(
                    res_hf.read_text(encoding="utf-8"),
                    source=rel,
                    structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
                )
            except (SpecGuardError, OSError, UnicodeDecodeError):
                continue
            hfm = parsed.frontmatter
            hbad = sorted(set(hfm.keys()) & FORBIDDEN_ABSTRACT_DENYLIST_KEYS)
            if hbad:
                errors.append(f"[SpecAbstractDenylistLeak] {rel}: forbidden denylist keys {hbad} in spec")
            inh = hfm.get("inheritance")
            if inh is not None:
                if str(inh).strip() != "final":
                    errors.append(
                        f"[SpecFinalInvariantTamper] {rel}: hazards are always non-overridable ('final'); got inheritance={inh!r}"
                    )
                else:
                    final_invariants.append(
                        {
                            "kind": "hazard",
                            "id": str(hfm.get("id") or hf.stem),
                            "title": str(hfm.get("title") or "").strip(),
                            "sha256": _sha256_text(res_hf.read_text(encoding="utf-8")),
                        }
                    )

    decs_dir = spec_path / "decisions"
    if decs_dir.is_dir():
        for df in sorted(decs_dir.glob("DEC-*.md")):
            try:
                res_df, rel = ensure_path_inside_root(df, repo_root, source=f"{spec_rel}/decisions/{df.name}")
                parsed = parse_yaml_subset_frontmatter(
                    res_df.read_text(encoding="utf-8"),
                    source=rel,
                    flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
                    structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
                )
            except (SpecGuardError, OSError, UnicodeDecodeError):
                continue
            fm = parsed.frontmatter
            bad_keys = sorted(set(fm.keys()) & FORBIDDEN_ABSTRACT_DENYLIST_KEYS)
            if bad_keys:
                errors.append(f"[SpecAbstractDenylistLeak] {rel}: forbidden denylist keys {bad_keys} in spec")
            inh = fm.get("inheritance")
            if inh is not None:
                inh_s = str(inh).strip()
                if inh_s not in VALID_INHERITANCE_MODES:
                    errors.append(
                        f"[Specialization] {rel}: inheritance {inh_s!r} must be one of {VALID_INHERITANCE_MODES}"
                    )
                elif inh_s == "final":
                    final_invariants.append(
                        {
                            "kind": "decision",
                            "id": str(fm.get("id") or df.stem),
                            "title": str(fm.get("title") or "").strip(),
                            "sha256": _sha256_text(res_df.read_text(encoding="utf-8")),
                        }
                    )

    return {
        "abstract_slots": [abstract_slots[k] for k in sorted(abstract_slots)],
        "final_invariants": sorted(final_invariants, key=lambda x: (x["kind"], x["id"])),
        "conformance_suites": sorted(conformance_suites),
    }


def _validate_base_lock_doc(obj: Mapping[str, Any], *, source: str) -> Dict[str, Any]:
    if not isinstance(obj, Mapping):
        raise SpecGuardError(f"{source}: base_spec.lock payload must be a JSON object")
    if obj.get("schema_version") != BASE_SPEC_LOCK_SCHEMA_VERSION:
        raise SpecGuardError(
            f"{source}: unsupported base_spec.lock schema_version {obj.get('schema_version')!r} "
            f"(expected {BASE_SPEC_LOCK_SCHEMA_VERSION!r})"
        )
    for req_k in ("component_id", "base_repo", "package_name", "package_version", "spec_tree_sha256"):
        if not isinstance(obj.get(req_k), str) or not str(obj[req_k]).strip():
            raise SpecGuardError(f"{source}: missing or empty required field {req_k!r}")
    if not _HEX64_RE.fullmatch(str(obj["spec_tree_sha256"]).strip()):
        raise SpecGuardError(f"{source}: invalid spec_tree_sha256")
    if parse_semver(str(obj["package_version"]).strip()) is None:
        raise SpecGuardError(f"{source}: invalid package_version SemVer {obj['package_version']!r}")
    if obj.get("spec_version") is not None:
        if not isinstance(obj["spec_version"], str) or parse_semver(obj["spec_version"].strip()) is None:
            raise SpecGuardError(f"{source}: invalid spec_version SemVer {obj['spec_version']!r}")
    for list_k in ("abstract_slots", "final_invariants", "inherited_hazards", "inherited_anti_specs", "conformance_suites", "deprecations"):
        val = obj.get(list_k)
        if val is not None and not isinstance(val, list):
            raise SpecGuardError(f"{source}: field {list_k!r} must be a list")
    for idx, slot in enumerate(obj.get("abstract_slots") or ()):
        if not isinstance(slot, Mapping) or not isinstance(slot.get("slot_id"), str) or not slot["slot_id"].strip():
            raise SpecGuardError(f"{source}: abstract_slots[{idx}] must be an object with non-empty 'slot_id'")
    for idx, fin in enumerate(obj.get("final_invariants") or ()):
        if not isinstance(fin, Mapping) or not isinstance(fin.get("kind"), str) or not isinstance(fin.get("id"), str):
            raise SpecGuardError(f"{source}: final_invariants[{idx}] must be an object with 'kind' and 'id'")
    for idx, haz in enumerate(obj.get("inherited_hazards") or ()):
        if not isinstance(haz, Mapping) or not isinstance(haz.get("id"), str):
            raise SpecGuardError(f"{source}: inherited_hazards[{idx}] must be an object with 'id'")
    for idx, suite in enumerate(obj.get("conformance_suites") or ()):
        if not isinstance(suite, str) or not suite.strip():
            raise SpecGuardError(f"{source}: conformance_suites[{idx}] must be a non-empty string")
    raw_env = obj.get("overridable_envelopes")
    if raw_env is not None:
        if not isinstance(raw_env, Mapping):
            raise SpecGuardError(f"{source}: 'overridable_envelopes' must be an object")
        env_errs: List[str] = []
        _validate_overridable_envelopes(raw_env, source=source, errors=env_errs)
        if env_errs:
            raise SpecGuardError("; ".join(env_errs))
    raw_machines = obj.get("machines")
    if raw_machines is not None:
        if not isinstance(raw_machines, Mapping):
            raise SpecGuardError(f"{source}: 'machines' must be an object mapping machine_id -> {{path, version, sha256}}")
        for mid, mdef in raw_machines.items():
            if not isinstance(mid, str) or not mid.strip():
                raise SpecGuardError(f"{source}: invalid empty machine id in 'machines'")
            if not isinstance(mdef, Mapping):
                raise SpecGuardError(f"{source}: machines[{mid!r}] must be an object")
            for mk in ("path", "version", "sha256"):
                if not isinstance(mdef.get(mk), str) or not str(mdef[mk]).strip():
                    raise SpecGuardError(f"{source}: machines[{mid!r}] missing or empty field {mk!r}")
            if not _HEX64_RE.fullmatch(str(mdef["sha256"]).strip()):
                raise SpecGuardError(f"{source}: machines[{mid!r}] has invalid sha256")
    return dict(obj)


def _load_base_lock_file(lock_path: Path, *, source: str) -> Dict[str, Any]:
    obj = load_json_object(lock_path, source=source)
    return _validate_base_lock_doc(obj, source=source)


def _validate_specialization_machine_locks(
    manifest: Mapping[str, Any],
    lock_doc: Mapping[str, Any],
    local_machines: Mapping[str, Mapping[str, Any]],
    *,
    rel_md: str,
    errors: List[str],
) -> None:
    """Enforce fail-closed machine SHA-256 parity across `lock_doc`, `manifest.machine_locks`, and `local_machines`."""
    lock_machines = lock_doc.get("machines") if isinstance(lock_doc.get("machines"), Mapping) else {}
    declared_lock_ids: Set[str] = set()
    for midx, mlock in enumerate(manifest.get("machine_locks") or ()):
        mctx = f"{rel_md} machine_locks[{midx}]"
        if not isinstance(mlock, Mapping):
            errors.append(f"[SpecMachineLockMismatch] {mctx}: entry must be a mapping with 'id' and 'sha256'")
            continue
        mid = str(mlock.get("id") or "").strip()
        msha = str(mlock.get("sha256") or "").strip()
        if not mid or not _HEX64_RE.fullmatch(msha):
            errors.append(f"[SpecMachineLockMismatch] {mctx}: requires non-empty 'id' and 64-hex 'sha256'")
            continue
        declared_lock_ids.add(mid)
        if mid not in lock_machines:
            errors.append(
                f"[SpecMachineLockMismatch] {mctx}: machine {mid!r} is not declared in pinned lock {manifest['pinned_lock']}"
            )
            if mid not in local_machines:
                errors.append(
                    f"[SpecMachineLockMismatch] {mctx}: required locked machine {mid!r} is missing from spec/machines/"
                )
        elif str(lock_machines[mid].get("sha256") or "").strip() != msha:
            errors.append(
                f"[SpecMachineLockMismatch] {mctx}: pinned sha256={msha[:12]}... for {mid!r} "
                f"does not match base lock sha256={str(lock_machines[mid].get('sha256') or '')[:12]}..."
            )
        if mid in local_machines and str(local_machines[mid].get("sha256") or "").strip() != msha:
            errors.append(
                f"[SpecMachineLockMismatch] {mctx}: local machine {mid!r} sha256="
                f"{str(local_machines[mid].get('sha256') or '')[:12]}... does not match pinned sha256={msha[:12]}..."
            )
    if lock_machines:
        check_locked_machines_match(
            lock_machines,
            local_machines,
            source=f"{rel_md} ({manifest['pinned_lock']})",
            errors=errors,
            required_ids=declared_lock_ids,
        )


def audit_specialization_machine_locks(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    local_machines: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> None:
    """Verify SHA-256 parity between pinned specialization `base_spec.lock.json` machines and `local_machines`."""
    specs_dir = spec_path / "specializations"
    if not specs_dir.exists() and not specs_dir.is_symlink():
        return
    try:
        resolved_dir, _ = ensure_path_inside_root(specs_dir, repo_root, source=f"{spec_rel}/specializations")
    except SpecGuardError as exc:
        errors.append(f"[SpecMachineLockMismatch] {exc}")
        return
    if not resolved_dir.is_dir():
        return
    for md_file in sorted(resolved_dir.glob("*.md")):
        try:
            res_md, rel_md = ensure_path_inside_root(
                md_file, repo_root, source=f"{spec_rel}/specializations/{md_file.name}"
            )
        except SpecGuardError as exc:
            errors.append(f"[SpecMachineLockMismatch] {exc}")
            continue
        parse_errs: List[str] = []
        manifest = _parse_specialization_manifest(res_md, repo_root, rel_md, parse_errs)
        if parse_errs:
            errors.extend(parse_errs)
        if manifest is None:
            continue
        try:
            lock_fp = resolve_inside_root(manifest["pinned_lock"], repo_root, field="pinned_lock", source=rel_md)
            if not lock_fp.is_file():
                errors.append(
                    f"[SpecMachineLockMismatch] {rel_md}: pinned_lock does not exist: {manifest['pinned_lock']}"
                )
                continue
            lock_doc = _load_base_lock_file(lock_fp, source=manifest["pinned_lock"])
        except SpecGuardError as exc:
            errors.append(f"[SpecMachineLockMismatch] {exc}")
            continue
        _validate_specialization_machine_locks(
            manifest,
            lock_doc,
            local_machines,
            rel_md=rel_md,
            errors=errors,
        )


def _parse_specialization_manifest(
    md_path: Path,
    repo_root: Path,
    rel: str,
    errors: List[str],
) -> Optional[Dict[str, Any]]:
    try:
        raw_text = md_path.read_text(encoding="utf-8")
        parsed = parse_yaml_subset_frontmatter(raw_text, source=rel)
    except (SpecGuardError, OSError, UnicodeDecodeError) as exc:
        errors.append(f"[Specialization] {exc}")
        return None
    fm = parsed.frontmatter
    unknown = sorted(set(fm.keys()) - SPEC_MANIFEST_ALLOWED_KEYS)
    if unknown:
        errors.append(f"[Specialization] {rel}: unknown frontmatter keys {unknown}")
    missing = [k for k in SPEC_MANIFEST_REQUIRED_KEYS if k not in fm]
    if missing:
        errors.append(f"[Specialization] {rel}: missing required frontmatter keys {missing}")
        return None
    try:
        sid = require_nonempty_str(fm["id"], field="id", source=rel)
        base_comp = require_nonempty_str(fm["base_component"], field="base_component", source=rel)
        base_repo = require_nonempty_str(fm["base_repo"], field="base_repo", source=rel)
        pinned_lock = require_nonempty_str(fm["pinned_lock"], field="pinned_lock", source=rel)
        pinned_pkg_ver = require_nonempty_str(fm["pinned_package_version"], field="pinned_package_version", source=rel)
        conf_tests = require_str_list(fm["conformance_tests"], field="conformance_tests", source=rel)
    except SpecGuardError as exc:
        errors.append(f"[Specialization] {exc}")
        return None

    if not _SPECIALIZATION_ID_RE.fullmatch(sid):
        errors.append(f"[Specialization] {rel}: id {sid!r} must match {_SPECIALIZATION_ID_RE.pattern}")
    if parse_semver(pinned_pkg_ver) is None:
        errors.append(f"[Specialization] {rel}: pinned_package_version {pinned_pkg_ver!r} must be SemVer")
    pinned_spec_ver: Optional[str] = None
    if fm.get("pinned_spec_version") is not None:
        psv = str(fm.get("pinned_spec_version") or "").strip()
        if psv:
            if parse_semver(psv) is None:
                errors.append(f"[Specialization] {rel}: pinned_spec_version {psv!r} must be SemVer")
            else:
                pinned_spec_ver = psv

    raw_bindings = fm.get("slot_bindings")
    if not isinstance(raw_bindings, list):
        errors.append(f"[Specialization] {rel}: 'slot_bindings' must be a list of mappings")
        return None
    raw_overrides = fm.get("envelope_overrides")
    if raw_overrides is not None and not isinstance(raw_overrides, list):
        errors.append(f"[Specialization] {rel}: 'envelope_overrides' must be a list of mappings")
        return None
    raw_machine_locks = fm.get("machine_locks")
    if raw_machine_locks is not None and not isinstance(raw_machine_locks, list):
        errors.append(f"[Specialization] {rel}: 'machine_locks' must be a list of mappings")
        return None

    return {
        "id": sid,
        "path": rel,
        "base_id": md_path.stem,
        "base_component": base_comp,
        "base_repo": base_repo,
        "pinned_lock": pinned_lock,
        "pinned_package_version": pinned_pkg_ver,
        "pinned_spec_version": pinned_spec_ver,
        "slot_bindings": raw_bindings,
        "envelope_overrides": list(raw_overrides or ()),
        "machine_locks": list(raw_machine_locks or ()),
        "conformance_tests": conf_tests,
    }


def validate_specializations(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    nodes_by_id: Mapping[str, Any],
    caps: Mapping[str, Any],
    decs: Mapping[str, Any],
    errors: List[str],
    *,
    repo_role: str = "standalone",
    verify_installed_base: bool = False,
    installed_versions_override: Optional[Mapping[str, str]] = None,
    local_machines: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Validate all `spec/specializations/*.md` manifests and pinned `base_spec.lock.json` files fail-closed."""
    specs_dir = spec_path / "specializations"
    if not specs_dir.exists() and not specs_dir.is_symlink():
        return {}
    try:
        resolved_dir, _ = ensure_path_inside_root(specs_dir, repo_root, source=f"{spec_rel}/specializations")
    except SpecGuardError as exc:
        errors.append(f"[Specialization] {exc}")
        return {}
    if not resolved_dir.is_dir():
        return {}

    validated_specs: Dict[str, Dict[str, Any]] = {}
    for md_file in sorted(resolved_dir.glob("*.md")):
        try:
            res_md, rel_md = ensure_path_inside_root(
                md_file, repo_root, source=f"{spec_rel}/specializations/{md_file.name}"
            )
        except SpecGuardError as exc:
            errors.append(f"[Specialization] {exc}")
            continue
        manifest = _parse_specialization_manifest(res_md, repo_root, rel_md, errors)
        if manifest is None:
            continue

        try:
            lock_fp = resolve_inside_root(
                manifest["pinned_lock"], repo_root, field="pinned_lock", source=rel_md
            )
        except SpecGuardError as exc:
            errors.append(f"[SpecSpecializationLock] {rel_md}: {exc}")
            continue
        if not lock_fp.is_file():
            errors.append(
                f"[SpecSpecializationLock] {rel_md}: pinned_lock does not exist: {manifest['pinned_lock']}"
            )
            continue
        try:
            lock_doc = _load_base_lock_file(lock_fp, source=manifest["pinned_lock"])
        except SpecGuardError as exc:
            errors.append(f"[SpecSpecializationLock] {exc}")
            continue

        if lock_doc["component_id"] != manifest["base_component"]:
            errors.append(
                f"[SpecSpecializationLock] {rel_md}: base_component {manifest['base_component']!r} "
                f"does not match lock component_id {lock_doc['component_id']!r}"
            )
        if lock_doc["base_repo"] != manifest["base_repo"]:
            errors.append(
                f"[SpecSpecializationLock] {rel_md}: base_repo {manifest['base_repo']!r} "
                f"does not match lock base_repo {lock_doc['base_repo']!r}"
            )
        if lock_doc["package_version"] != manifest["pinned_package_version"]:
            errors.append(
                f"[SpecBaseVersionSkew] {rel_md}: pinned_package_version {manifest['pinned_package_version']!r} "
                f"does not match lock package_version {lock_doc['package_version']!r}"
            )
        if manifest.get("pinned_spec_version") and lock_doc.get("spec_version") != manifest["pinned_spec_version"]:
            errors.append(
                f"[SpecBaseVersionSkew] {rel_md}: pinned_spec_version {manifest['pinned_spec_version']!r} "
                f"does not match lock spec_version {lock_doc.get('spec_version')!r}"
            )

        if verify_installed_base:
            pkg_name = str(lock_doc["package_name"])
            installed_ver: Optional[str] = None
            if installed_versions_override is not None:
                installed_ver = installed_versions_override.get(pkg_name)
            else:
                try:
                    installed_ver = importlib.metadata.version(pkg_name)
                except importlib.metadata.PackageNotFoundError:
                    installed_ver = None
            if installed_ver is None:
                errors.append(
                    f"[SpecBaseVersionSkew] {rel_md}: base package {pkg_name!r} "
                    f"(pinned {lock_doc['package_version']!r}) is not installed in active environment"
                )
            elif installed_ver != lock_doc["package_version"]:
                errors.append(
                    f"[SpecBaseVersionSkew] {rel_md}: installed {pkg_name}=={installed_ver} "
                    f"does not match pinned base_spec.lock version {lock_doc['package_version']}"
                )

        # Verify slot bindings exhaustiveness (100% of required abstract_slots in concrete repos)
        lock_slots = {
            str(s["slot_id"]): s for s in (lock_doc.get("abstract_slots") or ()) if isinstance(s, Mapping) and s.get("slot_id")
        }
        bound_slots: Dict[str, Dict[str, Any]] = {}
        for idx, b in enumerate(manifest["slot_bindings"]):
            bctx = f"{rel_md} slot_bindings[{idx}]"
            if not isinstance(b, Mapping):
                errors.append(f"[Specialization] {bctx}: binding must be a mapping")
                continue
            sid = str(b.get("slot_id") or "").strip()
            if not sid:
                errors.append(f"[Specialization] {bctx}: missing 'slot_id'")
                continue
            if sid not in lock_slots:
                errors.append(
                    f"[SpecSpecializationStaleBinding] {bctx}: slot_id {sid!r} does not exist in pinned lock {manifest['pinned_lock']}"
                )
                continue
            if sid in bound_slots:
                errors.append(f"[Specialization] {bctx}: duplicate binding for slot_id {sid!r}")
                continue
            ccap = str(b.get("concrete_cap") or "").strip()
            cnode = str(b.get("concrete_node") or "").strip()
            href = str(b.get("handler_ref") or "").strip()
            if ccap not in caps:
                errors.append(f"[SpecAbstractUnimplemented] {bctx}: unknown concrete_cap {ccap!r} for slot {sid}")
            if cnode not in nodes_by_id:
                errors.append(f"[SpecAbstractUnimplemented] {bctx}: unknown concrete_node {cnode!r} for slot {sid}")
            if not href:
                errors.append(f"[SpecAbstractUnimplemented] {bctx}: slot {sid} requires non-empty 'handler_ref'")
            else:
                errors.extend(verify_handler_ref(repo_root, href, context=f"{rel_md}:{sid}"))
            v_tests = b.get("verification_tests")
            n_tests = b.get("negative_verification_tests")
            if isinstance(v_tests, str):
                v_list = [v_tests]
            elif isinstance(v_tests, list) and all(isinstance(x, str) for x in v_tests):
                v_list = list(v_tests)
            else:
                v_list = []
                if v_tests is not None:
                    errors.append(
                        f"[SpecAbstractUnimplemented] {bctx}: slot {sid} 'verification_tests' must be a list of strings"
                    )
            if isinstance(n_tests, str):
                n_list = [n_tests]
            elif isinstance(n_tests, list) and all(isinstance(x, str) for x in n_tests):
                n_list = list(n_tests)
            else:
                n_list = []
                if n_tests is not None:
                    errors.append(
                        f"[SpecAbstractUnimplemented] {bctx}: slot {sid} 'negative_verification_tests' must be a list of strings"
                    )
            if not v_list:
                errors.append(
                    f"[SpecAbstractUnimplemented] {bctx}: slot {sid} requires non-empty 'verification_tests'"
                )
            else:
                validate_verification_test_refs(
                    v_list,
                    repo_root=repo_root,
                    rel=rel_md,
                    prefix="[SpecAbstractUnimplemented]",
                    errors=errors,
                    field="verification_tests",
                )
            if not n_list:
                errors.append(
                    f"[SpecAbstractUnimplemented] {bctx}: slot {sid} requires non-empty 'negative_verification_tests'"
                )
            else:
                validate_verification_test_refs(
                    n_list,
                    repo_root=repo_root,
                    rel=rel_md,
                    prefix="[SpecAbstractUnimplemented]",
                    errors=errors,
                    field="negative_verification_tests",
                    require_node_id=True,
                    require_negative_assertion=True,
                )
            bound_slots[sid] = dict(b)

        # In concrete (or standalone) repos, 100% of required abstract_slots MUST be bound.
        # In intermediate abstract repos (`repo_role == "abstract"`), unbound slots pass down transitively.
        if repo_role != "abstract":
            for sid, slot_def in sorted(lock_slots.items()):
                if bool(slot_def.get("required", True)) and sid not in bound_slots:
                    errors.append(
                        f"[SpecAbstractUnimplemented] {rel_md}: required abstract slot {sid!r} "
                        f"from {lock_doc['base_repo']}@{lock_doc['package_version']} is not bound"
                    )

        # Verify envelope overrides strictly obey Liskov narrowing and never tamper with final invariants
        lock_envelopes = lock_doc.get("overridable_envelopes") or {}
        final_ids = {str(x.get("id")) for x in (lock_doc.get("final_invariants") or ()) if isinstance(x, Mapping)}
        final_ids.update(
            str(h.get("id")) for h in (lock_doc.get("inherited_hazards") or ()) if isinstance(h, Mapping)
        )
        seen_override_keys: Set[str] = set()
        for idx, ov in enumerate(manifest["envelope_overrides"]):
            octx = f"{rel_md} envelope_overrides[{idx}]"
            if not isinstance(ov, Mapping):
                errors.append(f"[SpecOverrideOutOfEnvelope] {octx}: override entry must be a mapping")
                continue
            key = str(ov.get("key") or "").strip()
            if not key:
                errors.append(f"[SpecOverrideOutOfEnvelope] {octx}: missing 'key'")
                continue
            if key in seen_override_keys:
                errors.append(f"[SpecOverrideOutOfEnvelope] {octx}: duplicate envelope_overrides entry for key {key!r}")
                continue
            seen_override_keys.add(key)
            if key in final_ids:
                errors.append(
                    f"[SpecFinalInvariantTamper] {octx}: cannot override final base invariant/hazard {key!r}"
                )
                continue
            if key not in lock_envelopes:
                errors.append(
                    f"[SpecFinalInvariantTamper] {octx}: key {key!r} is not declared in base overridable_envelopes"
                )
                continue
            base_env = lock_envelopes[key]
            policy = str(base_env.get("policy") or "narrow_only")
            if policy == "subset_only":
                allowed_base = set(str(v) for v in (base_env.get("allowed_values") or ()))
                raw_vals = ov.get("specialized_values")
                if not isinstance(raw_vals, list) or not raw_vals:
                    errors.append(
                        f"[SpecOverrideOutOfEnvelope] {octx}: key {key!r} (subset_only) requires non-empty 'specialized_values'"
                    )
                    continue
                extra = sorted(set(str(v) for v in raw_vals) - allowed_base)
                if extra:
                    errors.append(
                        f"[SpecOverrideOutOfEnvelope] {octx}: key {key!r} adds values outside base allowlist: {extra}"
                    )
            else:
                b_min = float(base_env["min"])
                b_max = float(base_env["max"])
                s_min = ov.get("specialized_min")
                s_max = ov.get("specialized_max")
                if not _is_finite_number(s_min) or not _is_finite_number(s_max):
                    errors.append(
                        f"[SpecOverrideOutOfEnvelope] {octx}: key {key!r} requires finite numeric "
                        f"specialized_min and specialized_max (got {s_min!r}, {s_max!r})"
                    )
                    continue
                sf_min, sf_max = float(s_min), float(s_max)
                if sf_min > sf_max:
                    errors.append(
                        f"[SpecOverrideOutOfEnvelope] {octx}: key {key!r} has specialized_min ({sf_min}) > specialized_max ({sf_max})"
                    )
                elif sf_min < b_min or sf_max > b_max:
                    errors.append(
                        f"[SpecOverrideOutOfEnvelope] {octx}: key {key!r} specialized [{sf_min}, {sf_max}] "
                        f"widens base envelope [{b_min}, {b_max}]"
                    )
            dec_ref = str(ov.get("dec_ref") or "").strip()
            if dec_ref and dec_ref not in decs:
                errors.append(f"[Specialization] {octx}: unknown dec_ref {dec_ref!r}")

        # Verify conformance tests exist & cover declared base conformance suites
        req_suites = list(lock_doc.get("conformance_suites") or ())
        if repo_role != "abstract":
            if not manifest["conformance_tests"]:
                errors.append(
                    f"[SpecConformanceMissing] {rel_md}: concrete specialization must declare non-empty 'conformance_tests'"
                )
            else:
                validate_verification_test_refs(
                    manifest["conformance_tests"],
                    repo_root=repo_root,
                    rel=rel_md,
                    prefix="[SpecConformanceMissing]",
                    errors=errors,
                    field="conformance_tests",
                )
                if req_suites:
                    combined_sources: List[str] = []
                    for tref in manifest["conformance_tests"]:
                        fpath = tref.split("::", 1)[0].strip()
                        try:
                            tf = resolve_inside_root(fpath, repo_root, field="conformance_tests", source=rel_md)
                            if tf.is_file():
                                combined_sources.append(tf.read_text(encoding="utf-8", errors="ignore"))
                        except SpecGuardError:
                            continue
                    joined = "\n".join(combined_sources)
                    for suite in req_suites:
                        if suite not in joined:
                            errors.append(
                                f"[SpecConformanceMissing] {rel_md}: required base conformance suite {suite!r} "
                                "is not referenced by any test file in conformance_tests"
                            )

        # Verify declarative state machine SHA-256 locks (`#105`).
        _validate_specialization_machine_locks(
            manifest,
            lock_doc,
            local_machines or {},
            rel_md=rel_md,
            errors=errors,
        )

        validated_specs[manifest["base_id"]] = {
            **manifest,
            "lock": lock_doc,
            "bound_slot_ids": sorted(bound_slots),
            "unbound_slot_ids": sorted(set(lock_slots) - set(bound_slots)),
        }

    return validated_specs


def build_base_spec_lock_payload(
    repo_root: Path,
    validated: Mapping[str, Any],
    *,
    package_name: Optional[str] = None,
    package_version: Optional[str] = None,
    base_repo: Optional[str] = None,
    spec_version: Optional[str] = None,
    allow_dirty: bool = False,
) -> Dict[str, Any]:
    """Assemble deterministic, allowlist-projected `base_spec.lock.json` payload for an abstract repo."""
    root = Path(repo_root).resolve()
    header = validated.get("repo_inheritance") or {}
    role = str(header.get("repo_role") or "standalone")
    if role != "abstract":
        raise SpecGuardError(
            f"[SpecBaseExportRole] Cannot export base_spec.lock.json: system_graph.json repo_role is {role!r} (expected 'abstract')"
        )
    git_dirty_lines: Optional[List[str]] = None
    git_err: Optional[str] = None
    try:
        git_dirty_lines = check_working_tree_dirty(root)
    except SpecGuardError as exc:
        git_err = str(exc)
    dirty = bool(git_dirty_lines) or git_err is not None
    if dirty and not allow_dirty:
        detail = git_err if git_err is not None else "working tree has uncommitted changes"
        raise SpecGuardError(
            f"[SpecBaseExportDirtyTree] Refusing to export base_spec.lock.json ({detail}; pass --allow-dirty for uncertified preview)"
        )
    try:
        commit_sha = resolve_commit_sha(root, "HEAD")
    except SpecGuardError as exc:
        if not allow_dirty:
            raise SpecGuardError(f"[SpecBaseExportDirtyTree] Cannot resolve HEAD commit SHA: {exc}") from exc
        commit_sha = "0" * 40
        dirty = True

    eff_comp = str(header.get("component_id") or "").strip()
    if not eff_comp:
        raise SpecGuardError("[SpecBaseExport] system_graph.json requires 'component_id' when repo_role == 'abstract'")
    eff_pkg = (package_name or header.get("package_name") or "").strip()
    eff_ver = (package_version or header.get("package_version") or "").strip()
    eff_repo = (base_repo or header.get("base_repo") or "").strip()
    eff_spec_ver = (spec_version or header.get("spec_version") or eff_ver).strip()
    if not eff_pkg or not eff_ver or not eff_repo:
        raise SpecGuardError(
            "[SpecBaseExport] package_name, package_version, and base_repo must be set in system_graph.json or CLI flags"
        )
    if parse_semver(eff_ver) is None or parse_semver(eff_spec_ver) is None:
        raise SpecGuardError(
            f"[SpecBaseExport] package_version ({eff_ver!r}) and spec_version ({eff_spec_ver!r}) must be valid SemVer"
        )

    spec_rel = str(validated.get("spec_dir") or "spec")
    resolve_inside_root(spec_rel, root, field="spec_dir", source="BaseSpecExport")
    tree_sha = str(
        compute_spec_tree_sha256(root, spec_dir=spec_rel, extra_excludes={"base_spec.lock.json"})["spec_tree_sha256"]
    )

    decl = validated.get("abstract_declarations") or {}
    slots_by_id: Dict[str, Dict[str, Any]] = {
        s["slot_id"]: dict(s) for s in (decl.get("abstract_slots") or ())
    }
    finals_by_key: Dict[Tuple[str, str, str], Dict[str, Any]] = {
        (eff_repo, f["kind"], f["id"]): {**dict(f), "source_repo": eff_repo}
        for f in (decl.get("final_invariants") or ())
    }
    envelopes: Dict[str, Dict[str, Any]] = {
        k: dict(v) for k, v in (header.get("overridable_envelopes") or {}).items()
    }
    conformance_suites: Set[str] = set(decl.get("conformance_suites") or ())
    deprecations: List[Dict[str, Any]] = list(header.get("deprecations") or ())
    locked_machines: Dict[str, Dict[str, str]] = {}
    for mid, mobj in sorted((validated.get("machines") or {}).items()):
        if isinstance(mobj, Mapping) and mobj.get("sha256"):
            locked_machines[str(mid)] = {
                "path": str(mobj.get("path") or ""),
                "version": str(mobj.get("version") or ""),
                "sha256": str(mobj["sha256"]),
            }

    explicit_final_hazards = {f["id"] for f in (decl.get("final_invariants") or ()) if f.get("kind") == "hazard"}
    explicit_final_decisions = {f["id"] for f in (decl.get("final_invariants") or ()) if f.get("kind") == "decision"}

    inherited_hazards: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for hid, haz in sorted((validated.get("hazards") or {}).items()):
        if explicit_final_hazards and hid not in explicit_final_hazards:
            continue
        inherited_hazards[(eff_repo, hid)] = {
            "id": hid,
            "severity": str(haz.get("severity") or ""),
            "status": str(haz.get("status") or ""),
            "title": str(haz.get("title") or ""),
            "source_repo": eff_repo,
        }

    inherited_anti_specs: Set[Tuple[str, str, str]] = set()
    for did, dec in sorted((validated.get("decisions") or {}).items()):
        if explicit_final_decisions and did not in explicit_final_decisions:
            continue
        if dec.get("status") in ("accepted", "provisional"):
            for anti in dec.get("anti_specs") or ():
                inherited_anti_specs.add((eff_repo, did, str(anti)))

    # Multi-level inheritance: transitively propagate parent abstract locks fail-closed (preserving Liskov narrowing)
    parent_locks: List[Dict[str, str]] = []
    for base_id, spec_info in sorted((validated.get("specializations") or {}).items()):
        plock = spec_info["lock"]
        parent_repo = str(plock["base_repo"])
        parent_locks.append(
            {
                "base_id": base_id,
                "base_repo": parent_repo,
                "package_version": str(plock["package_version"]),
                "spec_tree_sha256": str(plock["spec_tree_sha256"]),
            }
        )
        parent_final_ids = {str(pf["id"]) for pf in (plock.get("final_invariants") or ())}
        parent_final_ids.update(str(ph["id"]) for ph in (plock.get("inherited_hazards") or ()))
        for ek in sorted(envelopes):
            if ek in parent_final_ids:
                raise SpecGuardError(
                    f"[SpecFinalInvariantTamper] Intermediate abstract repo cannot re-declare parent final invariant/hazard {ek!r} as overridable"
                )
        bound_here = set(spec_info.get("bound_slot_ids") or ())
        for ps in plock.get("abstract_slots") or ():
            psid = str(ps["slot_id"])
            if psid not in bound_here:
                if psid in slots_by_id:
                    raise SpecGuardError(
                        f"[SpecFinalInvariantTamper] Intermediate abstract repo cannot redefine inherited unbound slot {psid!r}"
                    )
                slots_by_id[psid] = dict(ps)
        for pf in plock.get("final_invariants") or ():
            pf_repo = str(pf.get("source_repo") or parent_repo)
            finals_by_key[(pf_repo, str(pf["kind"]), str(pf["id"]))] = {**dict(pf), "source_repo": pf_repo}
        for ph in plock.get("inherited_hazards") or ():
            ph_repo = str(ph.get("source_repo") or parent_repo)
            inherited_hazards[(ph_repo, str(ph["id"]))] = {**dict(ph), "source_repo": ph_repo}
        for pa in plock.get("inherited_anti_specs") or ():
            inherited_anti_specs.add(
                (str(pa.get("source_repo") or parent_repo), str(pa["decision_id"]), str(pa["anti_spec"]))
            )
        # Apply intermediate envelope_overrides & enforce Liskov narrowing against parent envelopes
        mid_overrides = {
            str(ov["key"]): ov for ov in (spec_info.get("envelope_overrides") or ()) if isinstance(ov, Mapping) and ov.get("key")
        }
        for ek, ev in sorted((plock.get("overridable_envelopes") or {}).items()):
            eff_env = dict(ev)
            pol = str(eff_env.get("policy") or "narrow_only")
            if ek in mid_overrides:
                mov = mid_overrides[ek]
                if pol == "subset_only":
                    eff_env["allowed_values"] = [str(v) for v in (mov.get("specialized_values") or ())]
                else:
                    eff_env["min"] = float(mov["specialized_min"])
                    eff_env["max"] = float(mov["specialized_max"])
            if ek in envelopes:
                child_env = envelopes[ek]
                if str(child_env.get("policy") or "narrow_only") != pol:
                    raise SpecGuardError(
                        f"[SpecOverrideOutOfEnvelope] Intermediate abstract repo cannot change envelope policy for {ek!r}"
                    )
                if pol == "subset_only":
                    if set(str(v) for v in (child_env.get("allowed_values") or ())) - set(str(v) for v in (eff_env.get("allowed_values") or ())):
                        raise SpecGuardError(
                            f"[SpecOverrideOutOfEnvelope] Intermediate abstract repo widens parent subset_only envelope {ek!r}"
                        )
                else:
                    if float(child_env["min"]) < float(eff_env["min"]) or float(child_env["max"]) > float(eff_env["max"]):
                        raise SpecGuardError(
                            f"[SpecOverrideOutOfEnvelope] Intermediate abstract repo widens parent envelope {ek!r}"
                        )
            else:
                envelopes[str(ek)] = eff_env
        conformance_suites.update(str(s) for s in (plock.get("conformance_suites") or ()))
        for pmid, pmdef in sorted((plock.get("machines") or {}).items()):
            if not isinstance(pmdef, Mapping):
                continue
            if pmid in locked_machines:
                if locked_machines[pmid].get("sha256") != pmdef.get("sha256"):
                    raise SpecGuardError(
                        f"[SpecMachineLockMismatch] Intermediate abstract repo machine {pmid!r} sha256 "
                        f"conflicts with inherited parent lock from {parent_repo}"
                    )
            else:
                locked_machines[str(pmid)] = {
                    "path": str(pmdef.get("path") or ""),
                    "version": str(pmdef.get("version") or ""),
                    "sha256": str(pmdef.get("sha256") or ""),
                }

    payload: Dict[str, Any] = {
        "schema_version": BASE_SPEC_LOCK_SCHEMA_VERSION,
        "certified": not dirty,
        "component_id": eff_comp,
        "base_repo": eff_repo,
        "package_name": eff_pkg,
        "package_version": eff_ver,
        "spec_version": eff_spec_ver,
        "git_commit_sha": commit_sha,
        "spec_tree_sha256": tree_sha,
        "final_invariants": [finals_by_key[k] for k in sorted(finals_by_key)],
        "inherited_hazards": [inherited_hazards[k] for k in sorted(inherited_hazards)],
        "inherited_anti_specs": [
            {"source_repo": r, "decision_id": d, "anti_spec": a}
            for (r, d, a) in sorted(inherited_anti_specs)
        ],
        "abstract_slots": [slots_by_id[k] for k in sorted(slots_by_id)],
        "overridable_envelopes": {k: envelopes[k] for k in sorted(envelopes)},
        "conformance_suites": sorted(conformance_suites),
        "deprecations": deprecations,
    }
    if locked_machines:
        payload["machines"] = {k: locked_machines[k] for k in sorted(locked_machines)}
    if parent_locks:
        payload["parent_bases"] = parent_locks
    return payload


def audit_abstract_purity(
    repo_root: Path,
    validated: Mapping[str, Any],
) -> Dict[str, Any]:
    """Positive structural purity audit for abstract repos (zero committed concrete denylists)."""
    root = Path(repo_root).resolve()
    errors: List[str] = []
    header = validated.get("repo_inheritance") or {}
    role = str(header.get("repo_role") or "standalone")
    if not validated.get("ok"):
        errors.extend(str(e) for e in (validated.get("errors") or ()))
    if role != "abstract":
        return {"ok": not errors, "repo_role": role, "checked_slots": 0, "errors": errors}

    spec_rel = str(validated.get("spec_dir") or "spec")
    spec_path = resolve_inside_root(spec_rel, root, field="spec_dir", source="AbstractPurity")

    # Reject any committed denylist files or keys inside spec/
    graph_path = spec_path / "architecture" / "system_graph.json"
    if graph_path.is_file():
        raw_graph = load_json_object(graph_path, source=f"{spec_rel}/architecture/system_graph.json")
        bad = sorted(set(raw_graph.keys()) & FORBIDDEN_ABSTRACT_DENYLIST_KEYS)
        if bad:
            errors.append(
                f"[SpecAbstractDenylistLeak] {spec_rel}/architecture/system_graph.json: "
                f"committed concrete denylist keys {bad} are forbidden in abstract repos"
            )

    decl = validated.get("abstract_declarations") or {}
    slots = list(decl.get("abstract_slots") or ())
    if not slots:
        errors.append(
            f"[SpecAbstractPurityViolation] Abstract repo ({header.get('component_id')}) declares 0 abstract_slots; "
            "an abstract repo must expose at least one abstract extension slot"
        )
    for slot in slots:
        req_schema = slot.get("required_schema")
        if req_schema:
            try:
                sp = resolve_inside_root(str(req_schema), root, field="required_schema", source="AbstractPurity")
                sobj = load_json_object(sp, source=str(req_schema))
            except SpecGuardError as exc:
                errors.append(f"[SpecAbstractPurityViolation] {slot['slot_id']}: {exc}")
                continue
            if "const" in sobj:
                errors.append(
                    f"[SpecAbstractPurityViolation] {slot['slot_id']}: top-level 'const' in {req_schema} "
                    "hardcodes a concrete value inside an abstract slot schema"
                )

    return {
        "ok": not errors,
        "repo_role": role,
        "checked_slots": len(slots),
        "errors": errors,
    }


def _classify_lock_pair_changes(
    old_lock: Mapping[str, Any],
    new_lock: Mapping[str, Any],
    *,
    local_manifest: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    breaking: List[Dict[str, Any]] = []
    minor: List[Dict[str, Any]] = []
    patch: List[Dict[str, Any]] = []

    old_slots = {str(s["slot_id"]): s for s in (old_lock.get("abstract_slots") or ()) if isinstance(s, Mapping)}
    new_slots = {str(s["slot_id"]): s for s in (new_lock.get("abstract_slots") or ()) if isinstance(s, Mapping)}
    local_bound = {
        str(b.get("slot_id"))
        for b in ((local_manifest or {}).get("slot_bindings") or ())
        if isinstance(b, Mapping) and b.get("slot_id")
    }

    for sid, ns in sorted(new_slots.items()):
        if sid not in old_slots:
            if bool(ns.get("required", True)):
                if local_manifest is None or sid not in local_bound:
                    breaking.append(
                        {
                            "kind": "new_required_abstract_slot",
                            "slot_id": sid,
                            "detail": f"New required abstract slot {sid!r} must be implemented and bound",
                        }
                    )
            else:
                minor.append(
                    {"kind": "new_optional_abstract_slot", "slot_id": sid, "detail": f"Optional slot {sid!r} added"}
                )
        else:
            os_def = old_slots[sid]
            if not bool(os_def.get("required", True)) and bool(ns.get("required", True)):
                if local_manifest is None or sid not in local_bound:
                    breaking.append(
                        {
                            "kind": "slot_became_required",
                            "slot_id": sid,
                            "detail": f"Previously optional slot {sid!r} is now required",
                        }
                    )
            if os_def.get("required_schema_sha256") != ns.get("required_schema_sha256"):
                breaking.append(
                    {
                        "kind": "slot_schema_changed",
                        "slot_id": sid,
                        "detail": f"Required schema digest changed for slot {sid!r}",
                    }
                )
            if os_def.get("required_protocol") != ns.get("required_protocol"):
                breaking.append(
                    {
                        "kind": "slot_protocol_changed",
                        "slot_id": sid,
                        "detail": f"Required protocol changed for slot {sid!r}: "
                        f"{os_def.get('required_protocol')!r} -> {ns.get('required_protocol')!r}",
                    }
                )

    for sid in sorted(set(old_slots) - set(new_slots)):
        if local_manifest is None or sid in local_bound:
            breaking.append(
                {
                    "kind": "removed_abstract_slot",
                    "slot_id": sid,
                    "detail": f"Abstract slot {sid!r} was removed from base spec",
                }
            )

    # Envelopes comparison
    old_env = old_lock.get("overridable_envelopes") or {}
    new_env = new_lock.get("overridable_envelopes") or {}
    local_overrides = {
        str(ov.get("key")): ov
        for ov in ((local_manifest or {}).get("envelope_overrides") or ())
        if isinstance(ov, Mapping) and ov.get("key")
    }
    for ek, nv in sorted(new_env.items()):
        if ek not in old_env:
            minor.append({"kind": "new_overridable_envelope", "key": ek, "detail": f"Added overridable envelope {ek!r}"})
            continue
        ov_old = old_env[ek]
        pol = str(nv.get("policy") or "narrow_only")
        if pol != str(ov_old.get("policy") or "narrow_only"):
            breaking.append({"kind": "envelope_policy_changed", "key": ek, "detail": f"Policy changed for {ek!r}"})
        elif pol == "subset_only":
            old_set = set(str(v) for v in (ov_old.get("allowed_values") or ()))
            new_set = set(str(v) for v in (nv.get("allowed_values") or ()))
            removed_vals = sorted(old_set - new_set)
            added_vals = sorted(new_set - old_set)
            if removed_vals:
                if local_manifest is None or ek not in local_overrides:
                    breaking.append(
                        {"kind": "envelope_narrowed", "key": ek, "detail": f"Removed allowlist values {removed_vals} from {ek!r}"}
                    )
                else:
                    raw_used = local_overrides[ek].get("specialized_values")
                    if not isinstance(raw_used, list) or not raw_used:
                        breaking.append(
                            {"kind": "local_override_invalidated", "key": ek, "detail": f"Local override for {ek!r} is missing specialized_values"}
                        )
                    else:
                        viol = sorted(set(str(v) for v in raw_used) - new_set)
                        if viol:
                            breaking.append(
                                {
                                    "kind": "local_override_invalidated",
                                    "key": ek,
                                    "detail": f"Local override for {ek!r} uses removed values {viol}",
                                }
                            )
            if added_vals:
                minor.append({"kind": "envelope_widened", "key": ek, "detail": f"Added allowlist values to {ek!r}"})
        else:
            o_min, o_max = float(ov_old["min"]), float(ov_old["max"])
            n_min, n_max = float(nv["min"]), float(nv["max"])
            if n_min > o_min or n_max < o_max:
                if local_manifest is None or ek not in local_overrides:
                    breaking.append(
                        {
                            "kind": "envelope_narrowed",
                            "key": ek,
                            "detail": f"Envelope {ek!r} tightened [{o_min}, {o_max}] -> [{n_min}, {n_max}]",
                        }
                    )
                else:
                    raw_smin = local_overrides[ek].get("specialized_min")
                    raw_smax = local_overrides[ek].get("specialized_max")
                    if not _is_finite_number(raw_smin) or not _is_finite_number(raw_smax):
                        breaking.append(
                            {
                                "kind": "local_override_invalidated",
                                "key": ek,
                                "detail": f"Local override for {ek!r} has invalid specialized_min/specialized_max",
                            }
                        )
                    else:
                        s_min, s_max = float(raw_smin), float(raw_smax)
                        if s_min < n_min or s_max > n_max:
                            breaking.append(
                                {
                                    "kind": "local_override_invalidated",
                                    "key": ek,
                                    "detail": f"Local override [{s_min}, {s_max}] now violates base [{n_min}, {n_max}]",
                                }
                            )
            if n_min < o_min or n_max > o_max:
                minor.append(
                    {"kind": "envelope_widened", "key": ek, "detail": f"Envelope {ek!r} widened to [{n_min}, {n_max}]"}
                )
    for ek in sorted(set(old_env) - set(new_env)):
        if local_manifest is None or ek in local_overrides:
            breaking.append(
                {"kind": "envelope_removed", "key": ek, "detail": f"Overridable envelope {ek!r} removed (now final)"}
            )

    # Final invariants, hazards & anti-specs changes
    old_finals = {(f.get("source_repo") or old_lock.get("base_repo", ""), f["kind"], f["id"]): f.get("sha256") for f in (old_lock.get("final_invariants") or ())}
    new_finals = {(f.get("source_repo") or new_lock.get("base_repo", ""), f["kind"], f["id"]): f.get("sha256") for f in (new_lock.get("final_invariants") or ())}
    for k, sha in sorted(new_finals.items()):
        if k not in old_finals:
            breaking.append(
                {"kind": "new_final_invariant", "id": k[2], "detail": f"New final base {k[1]} {k[2]!r}"}
            )
        elif old_finals[k] != sha:
            breaking.append(
                {"kind": "final_invariant_changed", "id": k[2], "detail": f"Final base {k[1]} {k[2]!r} modified"}
            )
    for k in sorted(set(old_finals) - set(new_finals)):
        minor.append({"kind": "final_invariant_removed", "id": k[2], "detail": f"Final base {k[1]} {k[2]!r} retired"})

    old_haz = {(h.get("source_repo") or old_lock.get("base_repo", ""), h["id"]): h for h in (old_lock.get("inherited_hazards") or ())}
    new_haz = {(h.get("source_repo") or new_lock.get("base_repo", ""), h["id"]): h for h in (new_lock.get("inherited_hazards") or ())}
    for hk, hval in sorted(new_haz.items()):
        if hk not in old_haz:
            breaking.append({"kind": "new_inherited_hazard", "id": hk[1], "detail": f"New base hazard {hk[1]!r} inherited"})
        elif (
            old_haz[hk].get("severity") != hval.get("severity")
            or old_haz[hk].get("status") != hval.get("status")
            or old_haz[hk].get("title") != hval.get("title")
        ):
            breaking.append({"kind": "inherited_hazard_changed", "id": hk[1], "detail": f"Base hazard {hk[1]!r} modified"})
    for hk in sorted(set(old_haz) - set(new_haz)):
        minor.append({"kind": "inherited_hazard_removed", "id": hk[1], "detail": f"Base hazard {hk[1]!r} retired"})

    old_anti = {
        (str(a.get("source_repo") or old_lock.get("base_repo", "")), str(a.get("decision_id") or ""), str(a.get("anti_spec") or ""))
        for a in (old_lock.get("inherited_anti_specs") or ())
        if isinstance(a, Mapping)
    }
    new_anti = {
        (str(a.get("source_repo") or new_lock.get("base_repo", "")), str(a.get("decision_id") or ""), str(a.get("anti_spec") or ""))
        for a in (new_lock.get("inherited_anti_specs") or ())
        if isinstance(a, Mapping)
    }
    for ak in sorted(new_anti - old_anti):
        breaking.append({"kind": "new_inherited_anti_spec", "decision_id": ak[1], "detail": f"New base anti-spec from {ak[1]}: {ak[2]}"})
    for ak in sorted(old_anti - new_anti):
        minor.append({"kind": "removed_inherited_anti_spec", "decision_id": ak[1], "detail": f"Retired base anti-spec from {ak[1]}"})

    old_suites = set(str(s) for s in (old_lock.get("conformance_suites") or ()))
    new_suites = set(str(s) for s in (new_lock.get("conformance_suites") or ()))
    for s in sorted(new_suites - old_suites):
        breaking.append(
            {"kind": "new_conformance_suite", "suite": s, "detail": f"New base conformance suite {s!r} required"}
        )

    old_machines = old_lock.get("machines") if isinstance(old_lock.get("machines"), Mapping) else {}
    new_machines = new_lock.get("machines") if isinstance(new_lock.get("machines"), Mapping) else {}
    for mid, nm in sorted(new_machines.items()):
        if mid not in old_machines:
            minor.append({"kind": "new_state_machine", "machine_id": mid, "detail": f"Added state machine {mid!r}"})
        elif isinstance(nm, Mapping) and isinstance(old_machines[mid], Mapping):
            if old_machines[mid].get("sha256") != nm.get("sha256"):
                breaking.append(
                    {
                        "kind": "state_machine_sha_changed",
                        "machine_id": mid,
                        "detail": f"State machine {mid!r} SHA-256 changed",
                    }
                )
    for mid in sorted(set(old_machines) - set(new_machines)):
        breaking.append(
            {"kind": "removed_state_machine", "machine_id": mid, "detail": f"State machine {mid!r} was removed"}
        )

    old_deps = len(old_lock.get("deprecations") or ())
    new_deps = len(new_lock.get("deprecations") or ())
    if new_deps > old_deps:
        minor.append({"kind": "new_deprecations", "detail": f"Base deprecations increased ({old_deps} -> {new_deps})"})

    if not breaking and not minor:
        if old_lock.get("package_version") != new_lock.get("package_version") or old_lock.get(
            "git_commit_sha"
        ) != new_lock.get("git_commit_sha"):
            patch.append(
                {
                    "kind": "patch_metadata_update",
                    "detail": f"{old_lock.get('package_version')} -> {new_lock.get('package_version')}",
                }
            )

    classification = "major_breaking" if breaking else ("minor_compatible" if minor else "patch_safe")
    return {
        "classification": classification,
        "breaking_changes": breaking,
        "minor_changes": minor,
        "patch_changes": patch,
    }


def diff_base_upgrade(
    repo_root: Path,
    base_id: str,
    candidate_path: Path | str,
    *,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Fail-closed software-engineering upgrade diff between pinned base lock and candidate lockfile."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        safe_id = _validate_base_id(base_id)
        spec_path = resolve_inside_root(eff_spec, root, field="spec_dir", source="UpgradeDiff")
        manifest_fp, manifest_rel = ensure_path_inside_root(
            spec_path / "specializations" / f"{safe_id}.md",
            root,
            source=f"{eff_spec}/specializations/{safe_id}.md",
        )
    except SpecGuardError as exc:
        return {"ok": False, "base_id": base_id, "classification": "error", "errors": [f"[SpecUpgradeDiff] {exc}"]}
    if not manifest_fp.is_file():
        return {
            "ok": False,
            "base_id": safe_id,
            "classification": "error",
            "errors": [f"[SpecUpgradeDiff] Specialization manifest not found: {manifest_rel}"],
        }
    errs: List[str] = []
    manifest = _parse_specialization_manifest(manifest_fp, root, manifest_rel, errs)
    if manifest is None or errs:
        return {"ok": False, "base_id": safe_id, "classification": "error", "errors": errs}

    try:
        pinned_fp = resolve_inside_root(manifest["pinned_lock"], root, field="pinned_lock", source="UpgradeDiff")
    except SpecGuardError as exc:
        return {"ok": False, "base_id": safe_id, "classification": "error", "errors": [f"[SpecUpgradeDiff] {exc}"]}
    cand_raw = Path(candidate_path)
    cand_fp = cand_raw.resolve() if cand_raw.is_absolute() else (root / cand_raw).resolve()
    if not cand_fp.is_file():
        return {
            "ok": False,
            "base_id": safe_id,
            "classification": "error",
            "errors": [f"[SpecUpgradeDiff] Candidate lockfile does not exist: {candidate_path}"],
        }
    try:
        old_lock = _load_base_lock_file(pinned_fp, source=manifest["pinned_lock"])
        new_lock = _load_base_lock_file(cand_fp, source=str(candidate_path))
    except SpecGuardError as exc:
        return {"ok": False, "base_id": safe_id, "classification": "error", "errors": [f"[SpecUpgradeDiff] {exc}"]}

    if old_lock["component_id"] != new_lock["component_id"]:
        return {
            "ok": False,
            "base_id": safe_id,
            "classification": "error",
            "errors": [
                f"[SpecUpgradeDiff] Candidate component_id {new_lock['component_id']!r} "
                f"does not match pinned {old_lock['component_id']!r}"
            ],
        }

    diff_res = _classify_lock_pair_changes(old_lock, new_lock, local_manifest=manifest)
    out_errors: List[str] = []
    if diff_res["classification"] == "major_breaking":
        for item in diff_res["breaking_changes"]:
            out_errors.append(f"[SpecUpgradeBreaking] {safe_id}: {item['detail']}")
    return {
        "ok": not out_errors,
        "base_id": safe_id,
        "from_version": old_lock["package_version"],
        "to_version": new_lock["package_version"],
        **diff_res,
        "errors": out_errors,
    }


def check_base_release_diff(
    repo_root: Path,
    base_ref: str,
    validated: Mapping[str, Any],
    *,
    base_lock_relpath: Optional[str] = None,
) -> Dict[str, Any]:
    """Fail-closed upstream SemVer gate comparing current abstract repo against `base_ref`."""
    root = Path(repo_root).resolve()
    if not validated.get("ok"):
        return {
            "ok": False,
            "classification": "error",
            "errors": [str(e) for e in (validated.get("errors") or ())]
            or ["[SpecBaseSemverViolation] Spec validation failed"],
        }
    try:
        resolved_base_sha = resolve_commit_sha(root, base_ref)
    except SpecGuardError as exc:
        return {"ok": False, "classification": "error", "errors": [f"[SpecBaseSemverViolation] {exc}"]}
    try:
        current_lock = build_base_spec_lock_payload(root, validated, allow_dirty=True)
    except SpecGuardError as exc:
        return {"ok": False, "classification": "error", "errors": [str(exc)]}

    spec_rel = str(validated.get("spec_dir") or "spec").strip("/")
    eff_relpath = base_lock_relpath if base_lock_relpath is not None else f"{spec_rel}/base_spec.lock.json"
    # Distinguish genuine missing file at valid base_ref commit vs git error fail-closed
    ls_proc = _git_proc(root, ["ls-tree", "-r", "--name-only", resolved_base_sha, "--", eff_relpath])
    if ls_proc is None or ls_proc.returncode != 0:
        detail = (ls_proc.stderr.strip() if ls_proc is not None else "git execution failed") or "git ls-tree failed"
        return {
            "ok": False,
            "classification": "error",
            "errors": [f"[SpecBaseSemverViolation] Failed inspecting {eff_relpath} at {base_ref}: {detail}"],
        }
    if not ls_proc.stdout.strip():
        return {
            "ok": True,
            "classification": "initial_release",
            "to_version": current_lock["package_version"],
            "errors": [],
        }

    show_proc = _git_proc(root, ["show", f"{resolved_base_sha}:{eff_relpath}"])
    if show_proc is None or show_proc.returncode != 0:
        detail = (show_proc.stderr.strip() if show_proc is not None else "git execution failed") or "git show failed"
        return {
            "ok": False,
            "classification": "error",
            "errors": [f"[SpecBaseSemverViolation] Failed reading {eff_relpath} at {base_ref}: {detail}"],
        }
    errors: List[str] = []
    old_lock: Optional[Dict[str, Any]] = None
    try:
        parsed_old = json.loads(show_proc.stdout)
        old_lock = _validate_base_lock_doc(parsed_old, source=f"{base_ref}:{eff_relpath}")
    except (json.JSONDecodeError, SpecGuardError) as exc:
        errors.append(f"[SpecBaseSemverViolation] Invalid base lock at {base_ref}:{eff_relpath}: {exc}")
    if old_lock is None:
        return {"ok": False, "classification": "error", "errors": errors}

    diff_res = _classify_lock_pair_changes(old_lock, current_lock, local_manifest=None)
    old_v = parse_semver(str(old_lock.get("package_version") or ""))
    new_v = parse_semver(str(current_lock.get("package_version") or ""))
    if old_v is None or new_v is None:
        errors.append(
            f"[SpecBaseSemverViolation] Invalid SemVer comparing base={old_lock.get('package_version')!r} "
            f"to current={current_lock.get('package_version')!r}"
        )
    else:
        if new_v < old_v:
            errors.append(
                f"[SpecBaseSemverViolation] SemVer downgrade is forbidden "
                f"(base={old_lock.get('package_version')}, current={current_lock.get('package_version')})"
            )
        cls = diff_res["classification"]
        if cls == "major_breaking" and new_v[0] <= old_v[0]:
            errors.append(
                f"[SpecBaseSemverViolation] Breaking abstract base spec change requires MAJOR SemVer bump "
                f"(base={old_lock.get('package_version')}, current={current_lock.get('package_version')})"
            )
        elif cls == "minor_compatible" and (new_v[0], new_v[1]) <= (old_v[0], old_v[1]):
            errors.append(
                f"[SpecBaseSemverViolation] Additive abstract base spec change requires at least MINOR SemVer bump "
                f"(base={old_lock.get('package_version')}, current={current_lock.get('package_version')})"
            )
    return {
        "ok": not errors,
        "from_version": old_lock.get("package_version"),
        "to_version": current_lock.get("package_version"),
        **diff_res,
        "errors": errors,
    }


def audit_base_leaks(
    repo_root: Path,
    forbid_terms_file: Path | str,
    *,
    base_id: Optional[str] = None,
    target_base_dir: Optional[Path | str] = None,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Inverted private-side leak audit: checks that confidential concrete terms never leaked into the abstract base."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    raw_tf = Path(forbid_terms_file)
    terms_fp = raw_tf.resolve() if raw_tf.is_absolute() else (root / raw_tf).resolve()
    # Refuse if caller placed a forbid-terms file inside an abstract repo's spec/ or inside target_base_dir
    graph_fp = root / eff_spec / "architecture" / "system_graph.json"
    if graph_fp.is_file():
        try:
            gobj = load_json_object(graph_fp, source=f"{eff_spec}/architecture/system_graph.json")
            if gobj.get("repo_role") == "abstract":
                spec_abs = (root / eff_spec).resolve()
                if terms_fp.is_relative_to(spec_abs):
                    return {
                        "ok": False,
                        "checked_files": 0,
                        "errors": [
                            f"[SpecAbstractDenylistLeak] Refusing --forbid-terms-file inside abstract repo spec/: {forbid_terms_file}"
                        ],
                    }
        except SpecGuardError:
            pass
    if target_base_dir is not None:
        raw_tbd = Path(target_base_dir)
        base_root = raw_tbd.resolve() if raw_tbd.is_absolute() else (root / raw_tbd).resolve()
        if terms_fp.is_relative_to(base_root):
            return {
                "ok": False,
                "checked_files": 0,
                "errors": [
                    f"[SpecAbstractDenylistLeak] Refusing --forbid-terms-file stored inside abstract target_base_dir: {forbid_terms_file}"
                ],
            }
    else:
        base_root = None

    try:
        terms = load_forbid_terms_file(root, terms_fp)
    except SpecGuardError as exc:
        return {"ok": False, "checked_files": 0, "errors": [f"[SpecAbstractConcreteLeak] {exc}"]}
    if not terms:
        return {
            "ok": False,
            "checked_files": 0,
            "errors": [f"[SpecAbstractConcreteLeak] --forbid-terms-file contains 0 active terms: {forbid_terms_file}"],
        }

    # Substring case-insensitive matching (catches snake_case / camelCase identifiers just like assurance_brief)
    patterns = [(t, hashlib.sha256(t.lower().encode("utf-8")).hexdigest()[:12], t.lower()) for t in terms]
    scan_files: List[Tuple[str, Path]] = []

    if base_root is not None:
        if not base_root.is_dir():
            return {
                "ok": False,
                "checked_files": 0,
                "errors": [f"[SpecAbstractConcreteLeak] target_base_dir does not exist: {target_base_dir}"],
            }
        skip = {
            ".git",
            "__pycache__",
            ".venv",
            ".local_env",
            ".pytest_cache",
            ".ruff_cache",
            "node_modules",
            "build",
            "dist",
            "target",
        }
        for dp, dnames, fnames in os.walk(base_root, followlinks=False):
            dnames[:] = sorted(d for d in dnames if d not in skip and not (Path(dp) / d).is_symlink())
            for fn in sorted(fnames):
                if Path(fn).suffix.lower() in _LEAK_SCAN_SUFFIXES:
                    fp = Path(dp) / fn
                    if fp.is_symlink():
                        continue
                    try:
                        res_fp, rel_fp = ensure_path_inside_root(fp, base_root, source=fn)
                    except SpecGuardError:
                        continue
                    scan_files.append((rel_fp, res_fp))
    else:
        try:
            spec_path = resolve_inside_root(eff_spec, root, field="spec_dir", source="BaseLeakAudit")
            specs_dir, _ = ensure_path_inside_root(
                spec_path / "specializations", root, source=f"{eff_spec}/specializations"
            )
            if specs_dir.is_dir():
                if base_id is not None:
                    safe_id = _validate_base_id(base_id)
                    cand, rel_c = ensure_path_inside_root(
                        specs_dir / f"{safe_id}.lock.json",
                        root,
                        source=f"{eff_spec}/specializations/{safe_id}.lock.json",
                    )
                    if cand.is_file():
                        scan_files.append((rel_c, cand))
                else:
                    for lf in sorted(specs_dir.glob("*.lock.json")):
                        res_lf, rel_lf = ensure_path_inside_root(lf, root, source=f"{eff_spec}/specializations/{lf.name}")
                        if res_lf.is_file():
                            scan_files.append((rel_lf, res_lf))
        except SpecGuardError as exc:
            return {"ok": False, "checked_files": 0, "errors": [f"[SpecAbstractConcreteLeak] {exc}"]}

    if not scan_files:
        return {
            "ok": False,
            "checked_files": 0,
            "terms_checked": len(terms),
            "errors": [
                "[SpecAbstractConcreteLeak] Refusing fail-open leak audit: 0 base files matched "
                f"(base_id={base_id!r}, target_base_dir={target_base_dir!r})"
            ],
        }

    errors: List[str] = []
    for rel, fp in scan_files:
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lowered = text.lower()
        for _orig, term_hash, needle in patterns:
            if needle in lowered:
                # Redact confidential concrete term in logs/JSON using deterministic SHA-256 prefix
                errors.append(
                    f"[SpecAbstractConcreteLeak] Confidential concrete term (sha256:{term_hash}, len={len(needle)}) "
                    f"leaked into base artifact {rel}"
                )

    return {
        "ok": not errors,
        "checked_files": len(scan_files),
        "terms_checked": len(terms),
        "errors": errors,
    }


def build_inherited_context_entries(validated: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Build deterministic inherited-base summaries for `--context-for` and `SPEC_INDEX.md`."""
    specs = validated.get("specializations") or {}
    if not specs:
        return []
    out: List[Dict[str, Any]] = []
    for base_id, info in sorted(specs.items()):
        lock = info["lock"]
        out.append(
            {
                "base_id": base_id,
                "base_repo": lock["base_repo"],
                "component_id": lock["component_id"],
                "package_name": lock["package_name"],
                "package_version": lock["package_version"],
                "spec_tree_sha256": lock["spec_tree_sha256"],
                "final_invariants": list(lock.get("final_invariants") or ()),
                "inherited_hazards": list(lock.get("inherited_hazards") or ()),
                "inherited_anti_specs": list(lock.get("inherited_anti_specs") or ()),
                "overridable_envelopes": dict(lock.get("overridable_envelopes") or {}),
                "bound_slot_ids": list(info.get("bound_slot_ids") or ()),
            }
        )
    return out


def render_inherited_context_markdown(inherited_bases: Sequence[Mapping[str, Any]]) -> List[str]:
    """Render inherited base invariants, hazards, and anti-specs for `--context-for` Markdown output."""
    if not inherited_bases:
        return []
    lines: List[str] = []
    for base in inherited_bases:
        lines.append("")
        lines.append(
            f"## Inherited Base Invariants, Hazards & Anti-Specs "
            f"({base['base_id']}@{base['package_version']} — {base['base_repo']})"
        )
        lines.append("")
        for haz in base.get("inherited_hazards") or ():
            lines.append(f"- **Hazard `{haz['id']}` (`{haz['severity']}`/{haz['status']}):** {haz['title']}")
        for fin in base.get("final_invariants") or ():
            lines.append(f"- **Final `{fin['id']}` (`{fin['kind']}`):** {fin['title']}")
        for anti in base.get("inherited_anti_specs") or ():
            lines.append(f"- **Base Anti-Spec (`{anti['decision_id']}`):** {anti['anti_spec']}")
    return lines


def register_specialization_cli_args(parser: argparse.ArgumentParser) -> None:
    """Register Phase 1 cross-repo specialization CLI flags on `sdid spec`'s ArgumentParser."""
    parser.add_argument(
        "--export-base-spec",
        "--lock-base",
        dest="export_base_spec",
        action="store_true",
        help="Export content-addressed base_spec.lock.json for an abstract repository (repo_role='abstract')",
    )
    parser.add_argument(
        "--check-specialization",
        action="store_true",
        help="Validate spec/specializations/*.md & pinned base_spec.lock.json exhaustiveness, envelopes, and conformance",
    )
    parser.add_argument(
        "--verify-installed-base",
        action="store_true",
        help="With --check or --check-specialization, fail closed if installed base package version differs from pinned lock",
    )
    parser.add_argument(
        "--check-abstract-purity",
        action="store_true",
        help="Run positive structural purity checks on an abstract repo and reject committed concrete denylists",
    )
    parser.add_argument(
        "--check-base-release",
        action="store_true",
        help="With --base-ref, enforce SemVer bump discipline on abstract base_spec.lock.json changes",
    )
    parser.add_argument(
        "--diff-base-upgrade",
        metavar="BASE_ID",
        default=None,
        help="With --candidate, classify an upstream base_spec.lock.json upgrade (patch_safe|minor_compatible|major_breaking)",
    )
    parser.add_argument(
        "--audit-base-leaks",
        action="store_true",
        help="With --forbid-terms-file, run private-side leak audit against pinned base locks or --target-base-dir",
    )
    parser.add_argument(
        "--target-base-dir",
        metavar="PATH",
        default=None,
        help="With --audit-base-leaks, local directory of the abstract base repo/package to scan for leaked terms",
    )
    parser.add_argument(
        "--base-id",
        metavar="BASE_ID",
        default=None,
        help="With --audit-base-leaks, restrict lockfile scan to a single base_id",
    )


def has_specialization_action(args: argparse.Namespace) -> bool:
    return any(
        [
            getattr(args, "export_base_spec", False),
            getattr(args, "check_specialization", False),
            getattr(args, "check_abstract_purity", False),
            getattr(args, "check_base_release", False),
            getattr(args, "diff_base_upgrade", None) is not None,
            getattr(args, "audit_base_leaks", False),
        ]
    )


def validate_specialization_cli_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if getattr(args, "check_base_release", False) and not getattr(args, "base_ref", None):
        parser.error("--check-base-release requires --base-ref")
    if getattr(args, "diff_base_upgrade", None) is not None and not getattr(args, "candidate", None):
        parser.error("--diff-base-upgrade requires --candidate")
    if getattr(args, "audit_base_leaks", False) and not getattr(args, "forbid_terms_file", None):
        parser.error("--audit-base-leaks requires --forbid-terms-file")
    if getattr(args, "target_base_dir", None) is not None and not getattr(args, "audit_base_leaks", False):
        parser.error("--target-base-dir requires --audit-base-leaks")
    if getattr(args, "base_id", None) is not None and not getattr(args, "audit_base_leaks", False):
        parser.error("--base-id requires --audit-base-leaks")
    if getattr(args, "verify_installed_base", False) and not (
        getattr(args, "check", False) or getattr(args, "check_specialization", False)
    ):
        parser.error("--verify-installed-base requires --check or --check-specialization")


def dispatch_specialization_cli(
    args: argparse.Namespace,
    *,
    repo_root: Path,
    cfg: ProjectConfig,
    spec_dir: Optional[str],
    json_payload: Dict[str, Any],
    validate_spec_fn: Any,
) -> int:
    """Execute specialization CLI commands, populating unified `json_payload` when `--json` is set."""
    if not has_specialization_action(args):
        return 0

    exit_code = 0

    if getattr(args, "diff_base_upgrade", None) is not None:
        res = diff_base_upgrade(
            repo_root,
            args.diff_base_upgrade,
            args.candidate,
            spec_dir=spec_dir,
            config=cfg,
        )
        if args.json:
            json_payload["diff_base_upgrade"] = res
        else:
            print(
                f"Upgrade diff {res.get('base_id')}: {res.get('from_version')} -> {res.get('to_version')} "
                f"[{res.get('classification')}]"
            )
            for err in res.get("errors") or ():
                print(f"ERROR: {err}")
            for item in res.get("minor_changes") or ():
                print(f"MINOR: {item.get('detail')}")
        if not res.get("ok"):
            exit_code = 1

    if getattr(args, "audit_base_leaks", False):
        res = audit_base_leaks(
            repo_root,
            args.forbid_terms_file,
            base_id=getattr(args, "base_id", None),
            target_base_dir=getattr(args, "target_base_dir", None),
            spec_dir=spec_dir,
            config=cfg,
        )
        if args.json:
            json_payload["audit_base_leaks"] = res
        else:
            if res["ok"]:
                print(f"OK: 0 confidential concrete terms leaked across {res['checked_files']} base file(s)")
            else:
                for err in res["errors"]:
                    print(f"ERROR: {err}")
        if not res["ok"]:
            exit_code = 1

    if (
        getattr(args, "export_base_spec", False)
        or getattr(args, "check_specialization", False)
        or getattr(args, "check_abstract_purity", False)
        or getattr(args, "check_base_release", False)
    ):
        validated = validate_spec_fn(
            repo_root,
            spec_dir=spec_dir,
            hazards_dir=getattr(args, "hazards_dir", None),
            ledger_paths=getattr(args, "ledger_path", ()),
            verify_ledger=bool(getattr(args, "verify_ledger", False)),
            config=cfg,
            use_cache=not bool(getattr(args, "no_cache", False)),
            verify_installed_base=bool(getattr(args, "verify_installed_base", False)),
        )
        if getattr(args, "check_specialization", False):
            spec_summary = {
                "ok": validated["ok"],
                "specializations": sorted((validated.get("specializations") or {}).keys()),
                "errors": validated.get("errors") or [],
            }
            if args.json:
                json_payload["check_specialization"] = spec_summary
            else:
                if validated["ok"]:
                    print(
                        f"OK: {len(validated.get('specializations') or {})} specialization(s) verified in {validated['spec_dir']}"
                    )
                else:
                    for err in validated.get("errors") or ():
                        print(f"ERROR: {err}")
            if not validated["ok"]:
                exit_code = 1

        if getattr(args, "check_abstract_purity", False):
            pres = audit_abstract_purity(repo_root, validated)
            if args.json:
                json_payload["check_abstract_purity"] = pres
            else:
                if pres["ok"]:
                    print(f"OK: abstract purity verified ({pres['checked_slots']} abstract slot(s))")
                else:
                    for err in pres["errors"]:
                        print(f"ERROR: {err}")
            if not pres["ok"]:
                exit_code = 1

        if getattr(args, "check_base_release", False):
            rres = check_base_release_diff(repo_root, args.base_ref, validated)
            if args.json:
                json_payload["check_base_release"] = rres
            else:
                if rres["ok"]:
                    print(f"OK: base release SemVer check passed [{rres['classification']}]")
                else:
                    for err in rres["errors"]:
                        print(f"ERROR: {err}")
            if not rres["ok"]:
                exit_code = 1

        if getattr(args, "export_base_spec", False):
            if not validated["ok"]:
                errs = list(validated.get("errors") or ())
                if args.json:
                    json_payload["export_base_spec"] = {"ok": False, "errors": errs}
                else:
                    for err in errs:
                        print(f"ERROR: {err}")
                exit_code = 1
            else:
                try:
                    payload = build_base_spec_lock_payload(
                        repo_root,
                        validated,
                        allow_dirty=bool(getattr(args, "allow_dirty", False)),
                    )
                    rendered = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
                    out_arg = getattr(args, "assurance_output", None)
                    if out_arg:
                        written = write_assurance_brief_atomic(repo_root, out_arg, rendered)
                        if args.json:
                            json_payload["export_base_spec"] = {
                                "ok": True,
                                "output": written.as_posix(),
                                "spec_tree_sha256": payload["spec_tree_sha256"],
                            }
                        else:
                            print(f"Exported base_spec.lock.json to {written}")
                    else:
                        if args.json:
                            json_payload["export_base_spec"] = payload
                        else:
                            print(rendered, end="")
                except SpecGuardError as exc:
                    if args.json:
                        json_payload["export_base_spec"] = {"ok": False, "errors": [str(exc)]}
                    else:
                        print(f"ERROR: {exc}")
                    exit_code = 1

    return exit_code
