"""IP-Safe Requirements Assurance Brief & Allowlist Redaction Engine (`CAP-004`, `DEC-003`, `rwalsh849/rule0-sdid#8`).

Pure Python standard library (`0s` startup). Projects strictly from typed per-tier allowlists
(`public` | `partner` | `auditor`) — never denylist-scrubbing a full `SDID_SNAPSHOT` — binds
every brief cryptographically to `spec_tree_sha256`, and enforces a fail-closed post-render
`[AssuranceLeakGuard]` before emitting Markdown or JSON.
"""

from __future__ import annotations

import glob as globlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid import __version__ as SDID_VERSION
from sdid._spec_evals import WEAK_RELEASE_GROUNDING, analyze_design_maturity
from sdid._spec_numeric import audit_schema_numeric_bounds_and_units
from sdid._spec_snapshot import (
    check_working_tree_dirty,
    compute_spec_tree_sha256,
    resolve_commit_sha,
)
from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    ensure_path_inside_root,
    parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, load_config

ASSURANCE_SCHEMA_VERSION = "1.0"
VALID_REDACTION_LEVELS: Tuple[str, ...] = ("public", "partner", "auditor")
VALID_ASSURANCE_FORMATS: Tuple[str, ...] = ("md", "json")


def _build_static_template_tokens() -> frozenset[str]:
    """Collect lowercase identifier tokens already present in the static brief template.

    Auto-inferred short schema/node identifiers that coincide with our own fixed Markdown
    headings or JSON schema keys (e.g. ``coverage``, ``architecture``, ``integrity``) must
    not cause false-positive self-collisions, while caller ``--forbid-terms-file`` entries,
    paths, titles, anti-specs, and proprietary field names remain strictly fail-closed.
    """
    empty_brief: Dict[str, Any] = {
        "schema_version": ASSURANCE_SCHEMA_VERSION,
        "redaction_level": "auditor",
        "certified": True,
        "dirty": False,
        "sdid_version": "0.0.0",
        "cryptographic_binding": {"spec_tree_sha256": "0" * 64, "spec_version": "0.0", "git_commit_sha": "0" * 40},
        "gate_receipt": {
            "spec_valid": True,
            "index_fresh": True,
            "graph_imports_clean": True,
            "probe_isolation_clean": True,
            "module_coverage_clean": True,
            "zero_blocking_release_decisions": True,
            "numeric_bounds_enforced": True,
            "si_units_enforced": True,
            "numeric_audit_clean": True,
        },
        "architecture": {
            "node_count": 0,
            "nodes_by_tier": {},
            "nodes_by_track": {},
            "schema_count": 0,
            "contract_count": 0,
            "governed_contract_count": 0,
            "contracts_with_consumer_tests_pct": 100.0,
            "active_deprecations_count": 0,
            "dependency_edges": 0,
            "forbidden_edges": 0,
            "probe_isolation_enabled": True,
        },
        "requirements_and_decisions": {
            "capability_count": 0,
            "capabilities_by_status": {},
            "capabilities_by_tier": {},
            "decision_count": 0,
            "decisions_by_status": {},
            "decisions_by_resolution_mode": {},
            "three_way_parity": {
                "capabilities_with_verification_tests": 0,
                "capabilities_with_negative_tests": 0,
                "decisions_with_verification_tests": 0,
                "decisions_with_negative_tests": 0,
                "capability_parity_pct": 100.0,
                "decision_parity_pct": 100.0,
            },
            "decisions_with_reopen_triggers": 0,
            "alternatives_considered_count": 0,
            "open_blocking_decisions": {"preprod": 0, "release": 0},
        },
        "safety_and_bounds": {
            "hazard_count": 0,
            "hazards_by_severity": {},
            "hazards_by_status": {},
            "hazard_mitigation_pct": 100.0,
            "enforce_numeric_bounds": True,
            "enforce_si_units": True,
            "numeric_schema_properties_checked": 0,
        },
        "empirical_evaluation": {
            "eval_contract_count": 0,
            "evals_by_kind": {},
            "evals_by_grounding": {},
            "weak_grounding_count": 0,
            "hard_case_slice_count": 0,
            "empirically_verified_decisions": 0,
            "assumption_only_decisions": 0,
            "non_empirical_only_decisions": 0,
            "cascade_counts": {},
            "ledger_present": True,
            "ledger_files_checked": 0,
            "ledger_verified_runs": 0,
            "split_audit_verified_runs": 0,
            "ledger_integrity_clean": True,
        },
        "domain_summaries": [{"scope": "subsystem", "tier": "core", "track": "engineering", "status": "active", "public_summary": ""}],
        "inventory": {
            "capabilities": [{"id": "CAP-0", "status": "active", "tier": "core", "has_verification_tests": True, "has_negative_tests": True}],
            "decisions": [{"id": "DEC-0", "status": "accepted", "resolution_mode": "human_choice", "has_verification_tests": True, "has_negative_tests": True, "has_empirical_evidence": True}],
            "hazards": [{"id": "HAZ-0", "severity": "low", "status": "mitigated", "has_negative_tests": True}],
            "evals": [{"id": "EVAL-0", "eval_kind": "metric", "grounding": "empirical", "hard_case_slice_count": 0}],
        },
    }
    sample = json.dumps(empty_brief, sort_keys=True, allow_nan=False) + "\n" + render_assurance_brief_markdown(empty_brief)
    return frozenset(re.findall(r"[a-z0-9_]+", sample.lower()))


_STATIC_TEMPLATE_TOKENS: Optional[frozenset[str]] = None


def _get_static_template_tokens() -> frozenset[str]:
    global _STATIC_TEMPLATE_TOKENS
    if _STATIC_TEMPLATE_TOKENS is None:
        _STATIC_TEMPLATE_TOKENS = _build_static_template_tokens()
    return _STATIC_TEMPLATE_TOKENS


def _count_by(items: Sequence[Mapping[str, Any]], key: str, default: str = "unspecified") -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        val = str(item.get(key) or default).strip() or default
        counts[val] = counts.get(val, 0) + 1
    return dict(sorted(counts.items()))


def _pct(num: int, denom: int) -> float:
    if denom <= 0:
        return 100.0
    return round((float(num) / float(denom)) * 100.0, 1)


def load_forbid_terms_file(root: Path, terms_file: Optional[Path | str]) -> List[str]:
    """Load optional caller-supplied confidential terms (one per line, `#` comments ignored)."""
    if terms_file is None:
        return []
    raw_str = str(terms_file).strip()
    if not raw_str:
        raise SpecGuardError("[AssuranceLeakGuard] --forbid-terms-file must be a non-empty file path")
    raw_p = Path(raw_str)
    path = raw_p.resolve() if raw_p.is_absolute() else (root / raw_p).resolve()
    if not path.is_file():
        raise SpecGuardError(f"[AssuranceLeakGuard] --forbid-terms-file does not exist: {terms_file!r}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SpecGuardError(f"[AssuranceLeakGuard] Failed reading --forbid-terms-file {terms_file!r}: {exc}") from exc
    terms: List[str] = []
    seen: Set[str] = set()
    for line in raw_text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        low = clean.lower()
        if low not in seen:
            seen.add(low)
            terms.append(clean)
    return terms


def write_assurance_brief_atomic(root: Path, output_arg: str | Path, content: str) -> Path:
    """Atomically write an assurance brief while rejecting empty paths and symlink targets."""
    raw_str = str(output_arg).strip()
    if not raw_str or "\x00" in raw_str:
        raise SpecGuardError("[AssuranceBrief] --output must be a non-empty file path")
    raw_p = Path(raw_str)
    target = raw_p if raw_p.is_absolute() else (root / raw_p)
    if target.is_symlink():
        raise SpecGuardError(f"[AssuranceBrief] Refusing to overwrite symlink --output path: {output_arg!r}")
    if target.exists() and target.is_dir():
        raise SpecGuardError(f"[AssuranceBrief] --output path is a directory, not a file: {output_arg!r}")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(parent),
            prefix=".assurance_brief_",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if target.is_symlink():
            raise SpecGuardError(f"[AssuranceBrief] Refusing to overwrite symlink --output path: {output_arg!r}")
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    except OSError as exc:
        raise SpecGuardError(f"[AssuranceBrief] Failed writing --output {output_arg!r}: {exc}") from exc
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()
    return target


def _discover_confined_ledger_files(
    root: Path,
    cfg: ProjectConfig,
    *,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
) -> Tuple[List[Path], List[str]]:
    """Resolve repo-confined ledger files without escaping ``root``."""
    errors: List[str] = []
    candidates: List[Path] = []
    seen: Set[Path] = set()

    explicit_specs: List[Tuple[str | Path, bool]] = []
    if ledger_path is not None:
        explicit_specs.append((ledger_path, True))
    for lp in ledger_paths:
        explicit_specs.append((lp, True))

    if explicit_specs:
        raw_specs = explicit_specs
    else:
        raw_specs = [(lp, False) for lp in cfg.spec.ledger_paths]
        if not raw_specs and cfg.ledger.default_ledger_relpath:
            raw_specs.append((cfg.ledger.default_ledger_relpath, False))

    for raw, must_exist in raw_specs:
        raw_s = str(raw).strip()
        if not raw_s:
            continue
        confine_to_root = not must_exist
        if any(ch in raw_s for ch in ("*", "?", "[")):
            pattern = raw_s if os.path.isabs(raw_s) else str(root / raw_s)
            matches = sorted(Path(p) for p in globlib.glob(pattern, recursive=True) if Path(p).is_file())
            if must_exist and not matches:
                errors.append(f"[AssuranceLedger] Explicit ledger glob matched no files: {raw_s!r}")
            for fp in matches:
                resolved_fp = fp.resolve()
                if confine_to_root or not os.path.isabs(raw_s):
                    try:
                        ensure_path_inside_root(resolved_fp, root, source="AssuranceBrief")
                    except SpecGuardError as exc:
                        errors.append(str(exc))
                        continue
                if resolved_fp.is_file() and resolved_fp not in seen:
                    seen.add(resolved_fp)
                    candidates.append(resolved_fp)
        else:
            cand = Path(raw_s)
            resolved_fp = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
            if confine_to_root or not cand.is_absolute():
                try:
                    ensure_path_inside_root(resolved_fp, root, source="AssuranceBrief")
                except SpecGuardError as exc:
                    errors.append(str(exc))
                    continue
            if resolved_fp.is_file():
                if resolved_fp not in seen:
                    seen.add(resolved_fp)
                    candidates.append(resolved_fp)
            elif must_exist:
                errors.append(f"[AssuranceLedger] Explicit ledger file does not exist: {raw_s!r}")
    return candidates, errors


def _collect_ledger_assurance_counts(
    root: Path,
    cfg: ProjectConfig,
    candidates: Sequence[Path],
) -> Tuple[Dict[str, Any], List[str]]:
    """Collect purely aggregate ledger & verified split-audit counts (zero run IDs, paths, or metrics)."""
    from sdid.ledger import audit_ledger_split_provenance, load_ledger_entries, verify_ledger_file
    from sdid.split_audit import verify_split_audit_block

    if not candidates:
        return (
            {
                "ledger_present": False,
                "ledger_files_checked": 0,
                "ledger_verified_runs": 0,
                "split_audit_verified_runs": 0,
                "ledger_integrity_clean": True,
            },
            [],
        )

    total_runs = 0
    split_verified = 0
    integrity_clean = True
    ledger_errors: List[str] = []

    for lp in candidates:
        try:
            ver = verify_ledger_file(
                lp,
                check_prf1=cfg.ledger.check_prf1_consistency,
                require_env_provenance_for_promoted=cfg.ledger.require_env_provenance_for_promoted,
                forbid_dirty_tree_for_promoted=cfg.ledger.forbid_dirty_tree_for_promoted,
            )
            if not ver.get("ok", False):
                integrity_clean = False
            rows = load_ledger_entries(lp)
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            integrity_clean = False
            ledger_errors.append(f"[AssuranceLedger] Ledger verification failed: {type(exc).__name__}")
            continue

        total_runs += len(rows)
        for row in rows:
            sa = row.get("split_audit")
            if isinstance(sa, dict) and not verify_split_audit_block(sa, require_verified=True):
                split_verified += 1

        try:
            if cfg.ledger.require_split_audit_for_promoted:
                sp_issues = audit_ledger_split_provenance(
                    lp,
                    legacy_run_ids=cfg.ledger.split_audit_legacy_run_ids,
                    required_phases=cfg.ledger.split_audit_required_phases,
                    exempt_phases=cfg.ledger.split_audit_exempt_phases,
                    required_run_kinds=cfg.ledger.split_audit_required_run_kinds,
                    exempt_run_kinds=cfg.ledger.split_audit_exempt_run_kinds,
                )
                if sp_issues:
                    integrity_clean = False
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            integrity_clean = False
            ledger_errors.append(f"[AssuranceLedger] Split-audit provenance verification failed: {type(exc).__name__}")

    return (
        {
            "ledger_present": True,
            "ledger_files_checked": len(candidates),
            "ledger_verified_runs": total_runs,
            "split_audit_verified_runs": split_verified,
            "ledger_integrity_clean": integrity_clean,
        },
        ledger_errors,
    )


def _collect_sensitive_leak_corpus(
    root: Path,
    validated: Mapping[str, Any],
    *,
    redaction_level: str,
    forbid_terms: Sequence[str] = (),
) -> List[Tuple[str, str]]:
    """Build `(category, needle)` pairs that must NEVER appear in the rendered assurance brief."""
    corpus: List[Tuple[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    template_tokens = _get_static_template_tokens()

    def _add(category: str, value: str) -> None:
        clean = str(value or "").strip()
        if not clean:
            return
        key = (category, clean.lower())
        if key not in seen:
            seen.add(key)
            corpus.append((category, clean))

    # 1. Caller-supplied confidential terms (always forbidden at every redaction level)
    for term in forbid_terms:
        _add("forbid_term", term)

    # 2. Repo absolute path, module_globs, watch_paths, node/schema/eval identifiers (always screened across all tiers)
    _add("repo_root_path", str(root.resolve()))
    nodes = validated.get("nodes") or {}
    caps = validated.get("capabilities") or {}
    decs = validated.get("decisions") or {}
    hazards = validated.get("hazards") or {}
    evals = validated.get("evals") or {}
    schemas = validated.get("schemas") or {}
    contracts = validated.get("contracts") or ()

    for nid, node in sorted(nodes.items()):
        for g in node.get("module_globs") or ():
            _add("module_glob", str(g))
        if len(nid) >= 6 and nid.lower() not in template_tokens:
            _add("node_id", nid)
        node_name = str(node.get("name") or "").strip()
        if len(node_name) >= 10 and node_name.lower() not in template_tokens:
            _add("node_name", node_name)
        purpose = str(node.get("purpose") or "").strip()
        if len(purpose) >= 24:
            _add("node_purpose", purpose)

    for sp, sch in sorted(schemas.items()):
        _add("schema_path", sp)
        sch_title = str(sch.get("title") or "").strip()
        if len(sch_title) >= 8 and sch_title.lower() not in template_tokens:
            _add("schema_title", sch_title)
        for prop in sch.get("properties") or ():
            prop_s = str(prop).strip()
            if len(prop_s) >= 8 and prop_s.lower() not in template_tokens:
                _add("schema_property", prop_s)

    for ctr in contracts:
        ctr_rel = str(ctr).strip()
        if not ctr_rel:
            continue
        _add("contract_path", ctr_rel)
        fp = resolve_inside_root(ctr_rel, root, field="contract_path", source="AssuranceLeakGuard")
        try:
            ctr_text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise SpecGuardError(f"[AssuranceLeakGuard] Cannot read contract for leak screening: {ctr_rel}") from exc
        for ln in ctr_text.splitlines():
            cleaned = ln.strip().lstrip("-*# ").strip()
            if len(cleaned) >= 32 and not cleaned.startswith("|"):
                _add("contract_body_prose", cleaned)

    for ev in evals.values():
        _add("eval_path", str(ev.get("path") or ""))
        for wp in ev.get("watch_paths") or ():
            _add("watch_path", str(wp))
        for anti in ev.get("anti_specs") or ():
            if len(str(anti).strip()) >= 16:
                _add("eval_anti_spec", str(anti))
        suite = str(ev.get("eval_suite") or "").strip()
        if len(suite) >= 6 and suite.lower() not in template_tokens:
            _add("eval_suite", suite)
        for sl in ev.get("hard_case_slices") or ():
            sl_s = str(sl).strip()
            if len(sl_s) >= 6 and sl_s.lower() not in template_tokens:
                _add("hard_case_slice", sl_s)

    # 3. Document IDs (at public/partner), paths, titles, anti_specs, project_goals, reopen_triggers, and body prose
    all_docs: List[Tuple[str, str, Mapping[str, Any]]] = [
        *[("cap", cid, c) for cid, c in sorted(caps.items())],
        *[("dec", did, d) for did, d in sorted(decs.items())],
        *[("haz", hid, h) for hid, h in sorted(hazards.items())],
        *[("eval", eid, e) for eid, e in sorted(evals.items())],
    ]
    for kind, doc_id, doc in all_docs:
        if redaction_level in ("public", "partner"):
            _add(f"{kind}_id", doc_id)
        rel = str(doc.get("path") or "").strip()
        if rel:
            _add(f"{kind}_path", rel)
        title = str(doc.get("title") or "").strip()
        if len(title) >= 12:
            _add(f"{kind}_title", title)
        for anti in doc.get("anti_specs") or ():
            if len(str(anti).strip()) >= 16:
                _add(f"{kind}_anti_spec", str(anti))
        for rt in doc.get("reopen_triggers") or ():
            if len(str(rt).strip()) >= 20:
                _add(f"{kind}_reopen_trigger", str(rt))
        for goal in doc.get("project_goals") or ():
            if len(str(goal).strip()) >= 12:
                _add(f"{kind}_project_goal", str(goal))
        if kind == "dec":
            op_env = doc.get("operating_envelope")
            if isinstance(op_env, Mapping):
                for ek, ev_val in sorted(op_env.items()):
                    ek_s = str(ek).strip()
                    if len(ek_s) >= 8 and ek_s.lower() not in template_tokens:
                        _add("dec_operating_envelope_key", ek_s)
                    if isinstance(ev_val, str):
                        ev_s = ev_val.strip()
                        if len(ev_s) >= 8 and ev_s.lower() not in template_tokens:
                            _add("dec_operating_envelope_val", ev_s)
            bsf = doc.get("best_so_far")
            if isinstance(bsf, Mapping):
                for bk, bv in sorted(bsf.items()):
                    bk_s = str(bk).strip().lower()
                    if bk_s == "status":
                        continue
                    bv_s = str(bv).strip()
                    min_len = 6 if bk_s == "run_id" else 10
                    if len(bv_s) >= min_len and bv_s.lower() not in template_tokens:
                        _add(f"dec_best_so_far_{bk_s}", bv_s)
            reg_grad = doc.get("regime_graduation")
            if isinstance(reg_grad, Sequence) and not isinstance(reg_grad, (str, bytes, bytearray)):
                for item in reg_grad:
                    if not isinstance(item, Mapping):
                        continue
                    sl_s = str(item.get("slice") or "").strip()
                    if len(sl_s) >= 6 and sl_s.lower() not in template_tokens:
                        _add("dec_regime_slice", sl_s)
                    for rk, rv in sorted(item.items()):
                        rk_s = str(rk).strip().lower()
                        if rk_s in ("slice", "status"):
                            continue
                        rv_s = str(rv).strip()
                        if len(rv_s) >= 12 and rv_s.lower() not in template_tokens:
                            _add(f"dec_regime_{rk_s}", rv_s)
        if rel:
            fp = resolve_inside_root(rel, root, field="doc_path", source="AssuranceLeakGuard")
            flat_keys = DEC_FLAT_MAPPING_KEYS if kind == "dec" else ()
            struct_keys = SIM_COVERAGE_STRUCTURED_KEYS if kind in ("dec", "haz") else ()
            try:
                parsed = parse_yaml_subset_frontmatter(
                    fp.read_text(encoding="utf-8"),
                    source=rel,
                    flat_mapping_keys=flat_keys,
                    structured_mapping_keys=struct_keys,
                )
            except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
                raise SpecGuardError(f"[AssuranceLeakGuard] Cannot read spec document for leak screening: {rel}") from exc
            for ln in parsed.body.splitlines():
                cleaned = ln.strip().lstrip("-*# ").strip()
                if len(cleaned) >= 32 and not cleaned.startswith("|"):
                    _add(f"{kind}_body_prose", cleaned)

    return corpus


def audit_assurance_brief_for_leaks(
    rendered_texts: Sequence[str],
    *,
    sensitive_corpus: Sequence[Tuple[str, str]],
) -> List[str]:
    """Fail closed with `[AssuranceLeakGuard]` if any sensitive corpus item appears in rendered text."""
    violations: List[str] = []
    seen: Set[Tuple[str, str]] = set()
    forbid_idx = 0
    for text in rendered_texts:
        lower_text = text.lower()
        for category, needle in sensitive_corpus:
            low_needle = needle.lower()
            if not low_needle:
                continue
            # Use token boundaries for short identifiers (< 12 chars) to prevent substring false positives
            if len(low_needle) < 12 and category != "forbid_term":
                matched = bool(re.search(rf"(?<![a-z0-9_]){re.escape(low_needle)}(?![a-z0-9_])", lower_text))
            else:
                matched = low_needle in lower_text
            if matched and (category, low_needle) not in seen:
                seen.add((category, low_needle))
                if category == "forbid_term":
                    forbid_idx += 1
                    violations.append(
                        f"[AssuranceLeakGuard] Blocked IP leak (forbid_term): prohibited caller term #{forbid_idx} detected in rendered brief (redacted from log)"
                    )
                else:
                    violations.append(
                        f"[AssuranceLeakGuard] Blocked IP leak ({category}): prohibited internal spec content detected in rendered brief"
                    )
    return violations


def build_requirements_assurance_brief(
    repo_root: Path,
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    check_index_fresh_fn: Callable[..., Any],
    audit_spec_graph_imports_fn: Callable[..., List[str]],
    audit_spec_module_coverage_fn: Callable[..., List[str]],
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    redaction_level: str = "public",
    allow_dirty: bool = False,
    forbid_terms: Sequence[str] = (),
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """Build a strict allowlist-projected, IP-safe Requirements Assurance Brief bound to `spec_tree_sha256`."""
    root = Path(repo_root).resolve()
    if not root.is_dir():
        return {"ok": False, "errors": [f"[AssuranceBrief] Repository root does not exist: {repo_root!r}"]}
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    if redaction_level not in VALID_REDACTION_LEVELS:
        return {
            "ok": False,
            "errors": [
                f"[AssuranceBrief] Invalid redaction_level {redaction_level!r}; "
                f"expected one of {VALID_REDACTION_LEVELS}"
            ],
        }

    # Check git cleanliness & HEAD SHA fail-closed (never silently mark certified=True on git errors)
    is_git_repo = (root / ".git").exists()
    dirty = False
    git_clean_verified = False
    commit_sha: Optional[str] = None
    if is_git_repo:
        try:
            dirty_entries = check_working_tree_dirty(root)
            git_clean_verified = True
        except SpecGuardError as exc:
            if not allow_dirty:
                return {"ok": False, "errors": [f"[AssuranceDirtyTree] {exc}"]}
            dirty_entries = ["git_status_unverifiable"]
        dirty = bool(dirty_entries)
        if dirty and not allow_dirty:
            return {
                "ok": False,
                "errors": [
                    f"[AssuranceDirtyTree] Refusing to certify assurance brief on a dirty working tree "
                    f"({len(dirty_entries)} modified/untracked path(s)). Commit/stash changes or pass --allow-dirty."
                ],
            }
        try:
            commit_sha = resolve_commit_sha(root, "HEAD")
        except SpecGuardError as exc:
            if not allow_dirty:
                return {"ok": False, "errors": [f"[AssuranceGitError] {exc}"]}
            commit_sha = None

    ledger_candidates, ledger_path_errors = _discover_confined_ledger_files(
        root,
        cfg,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
    )
    if ledger_path_errors:
        return {"ok": False, "errors": ledger_path_errors}

    eff_verify_ledger = bool(verify_ledger or ledger_candidates)
    validate_kwargs: Dict[str, Any] = {
        "spec_dir": eff_spec_dir,
        "hazards_dir": hazards_dir,
        "ledger_path": ledger_path,
        "ledger_paths": ledger_paths,
        "verify_ledger": eff_verify_ledger,
        "config": cfg,
        "use_cache": use_cache,
    }
    validated = validate_spec_fn(root, **validate_kwargs)
    if not validated.get("ok"):
        return {"ok": False, "errors": list(validated.get("errors") or ())}

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="AssuranceBrief")
        spec_rel = spec_path.relative_to(root).as_posix()
        spec_tree_sha = str(compute_spec_tree_sha256(root, spec_dir=eff_spec_dir, config=cfg)["spec_tree_sha256"])
    except SpecGuardError as exc:
        return {"ok": False, "errors": [str(exc)]}

    # Read optional spec_version from system_graph.json (fail-closed on malformed JSON)
    spec_version: Optional[str] = None
    graph_file = spec_path / "architecture" / "system_graph.json"
    if graph_file.is_file():
        try:
            raw_graph = json.loads(graph_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:  # rule0-ok: fail-closed structured error dict
            return {"ok": False, "errors": [f"[AssuranceBrief] Failed reading system_graph.json: {type(exc).__name__}"]}
        if isinstance(raw_graph, dict) and isinstance(raw_graph.get("spec_version"), str) and raw_graph["spec_version"].strip():
            spec_version = raw_graph["spec_version"].strip()

    index_res = check_index_fresh_fn(root, **validate_kwargs)
    index_fresh = bool(index_res.get("ok")) if isinstance(index_res, Mapping) else (not index_res)
    import_errs = audit_spec_graph_imports_fn(root, spec_dir=eff_spec_dir, config=cfg)
    probe_leak_errs = [e for e in import_errs if "[SpecProbeImportLeak]" in e]
    graph_import_errs = [e for e in import_errs if "[SpecProbeImportLeak]" not in e]

    nodes_map: Mapping[str, Mapping[str, Any]] = validated.get("nodes") or {}
    caps_map: Mapping[str, Mapping[str, Any]] = validated.get("capabilities") or {}
    decs_map: Mapping[str, Mapping[str, Any]] = validated.get("decisions") or {}
    hazards_map: Mapping[str, Mapping[str, Any]] = validated.get("hazards") or {}
    evals_map: Mapping[str, Mapping[str, Any]] = validated.get("evals") or {}
    schemas_map: Mapping[str, Mapping[str, Any]] = validated.get("schemas") or {}
    contracts_list: Sequence[str] = validated.get("contracts") or ()
    governed_contracts_map: Mapping[str, Mapping[str, Any]] = validated.get("governed_contracts") or {}
    pending_list: Sequence[Mapping[str, Any]] = validated.get("pending_decisions") or ()

    has_module_globs = any(bool(n.get("module_globs")) for n in nodes_map.values())
    cov_errs = audit_spec_module_coverage_fn(root, spec_dir=eff_spec_dir, config=cfg) if has_module_globs else []

    maturity = analyze_design_maturity(root, validated, cfg)
    dec_maturity_by_id = {d["id"]: d for d in maturity.get("decisions") or ()}

    # Aggregate numeric bounds / SI unit telemetry if enabled
    numeric_errs: List[str] = []
    numeric_stats = audit_schema_numeric_bounds_and_units(spec_path, root, spec_rel, cfg, numeric_errs)

    nodes_list = list(nodes_map.values())
    caps_list = list(caps_map.values())
    decs_list = list(decs_map.values())
    hazards_list = list(hazards_map.values())
    evals_list = list(evals_map.values())

    nodes_by_track: Dict[str, int] = {}
    for n in nodes_list:
        tr = str(n.get("development_track") or "engineering").strip()
        nodes_by_track[tr] = nodes_by_track.get(tr, 0) + 1

    caps_with_vtests = sum(1 for c in caps_list if c.get("verification_tests"))
    caps_with_neg = sum(1 for c in caps_list if c.get("negative_verification_tests"))
    decs_with_vtests = sum(1 for d in decs_list if d.get("verification_tests"))
    decs_with_neg = sum(1 for d in decs_list if d.get("negative_verification_tests"))
    decs_with_reopen = sum(1 for d in decs_list if d.get("reopen_triggers"))
    alts_count = sum(len(d.get("alternatives_considered") or ()) for d in decs_list)

    blocking_preprod = sum(1 for p in pending_list if p.get("blocking_for") == "preprod")
    blocking_release = sum(1 for p in pending_list if p.get("blocking_for") == "release")

    mitigated_hazards = sum(1 for h in hazards_list if str(h.get("status") or "") == "mitigated")
    weak_grounding_count = sum(1 for e in evals_list if str(e.get("grounding") or "") in WEAK_RELEASE_GROUNDING)
    hard_case_slice_count = sum(len(e.get("hard_case_slices") or ()) for e in evals_list)

    emp_verified_decs = sum(1 for d in dec_maturity_by_id.values() if d.get("empirical_refs"))
    assumption_only_decs = sum(
        1 for d in dec_maturity_by_id.values() if d.get("assumption_refs") and not d.get("empirical_refs")
    )
    non_empirical_only_decs = sum(
        1 for d in dec_maturity_by_id.values() if d.get("non_empirical_refs") and not d.get("empirical_refs")
    )

    ledger_counts, _ledger_errs = _collect_ledger_assurance_counts(root, cfg, ledger_candidates)

    crypto_binding: Dict[str, Any] = {"spec_tree_sha256": spec_tree_sha}
    if spec_version is not None:
        crypto_binding["spec_version"] = spec_version
    if redaction_level in ("partner", "auditor") and commit_sha is not None:
        crypto_binding["git_commit_sha"] = commit_sha

    certified = bool(is_git_repo and git_clean_verified and not dirty and commit_sha is not None)
    brief: Dict[str, Any] = {
        "schema_version": ASSURANCE_SCHEMA_VERSION,
        "redaction_level": redaction_level,
        "certified": certified,
        "dirty": dirty,
        "sdid_version": SDID_VERSION,
        "cryptographic_binding": crypto_binding,
        "gate_receipt": {
            "spec_valid": True,
            "index_fresh": index_fresh,
            "graph_imports_clean": not graph_import_errs,
            "probe_isolation_clean": not probe_leak_errs,
            "module_coverage_clean": not cov_errs,
            "zero_blocking_release_decisions": blocking_release == 0,
            "numeric_bounds_enforced": bool(getattr(cfg.spec, "enforce_numeric_bounds", False)),
            "si_units_enforced": bool(getattr(cfg.spec, "enforce_si_units", False)),
            "numeric_audit_clean": not numeric_errs,
        },
        "architecture": {
            "node_count": len(nodes_list),
            "nodes_by_tier": _count_by(nodes_list, "tier"),
            "nodes_by_track": dict(sorted(nodes_by_track.items())),
            "schema_count": len(schemas_map),
            "contract_count": len(contracts_list),
            "governed_contract_count": len(governed_contracts_map),
            "contracts_with_consumer_tests_pct": _pct(
                sum(1 for c in governed_contracts_map.values() if c.get("consumer_verification_tests")),
                len(governed_contracts_map),
            ),
            "active_deprecations_count": sum(len(c.get("deprecations") or ()) for c in governed_contracts_map.values()),
            "dependency_edges": sum(len(n.get("depends_on") or ()) for n in nodes_list),
            "forbidden_edges": sum(len(n.get("forbidden_deps") or ()) for n in nodes_list),
            "probe_isolation_enabled": bool(getattr(cfg.spec, "probe_dirs", ())),
        },
        "requirements_and_decisions": {
            "capability_count": len(caps_list),
            "capabilities_by_status": _count_by(caps_list, "status"),
            "capabilities_by_tier": _count_by(caps_list, "tier"),
            "decision_count": len(decs_list),
            "decisions_by_status": _count_by(decs_list, "status"),
            "decisions_by_resolution_mode": _count_by(decs_list, "resolution_mode", default="human_choice"),
            "three_way_parity": {
                "capabilities_with_verification_tests": caps_with_vtests,
                "capabilities_with_negative_tests": caps_with_neg,
                "decisions_with_verification_tests": decs_with_vtests,
                "decisions_with_negative_tests": decs_with_neg,
                "capability_parity_pct": _pct(caps_with_vtests, len(caps_list)),
                "decision_parity_pct": _pct(decs_with_vtests, len(decs_list)),
            },
            "decisions_with_reopen_triggers": decs_with_reopen,
            "alternatives_considered_count": alts_count,
            "open_blocking_decisions": {
                "preprod": blocking_preprod,
                "release": blocking_release,
            },
        },
        "safety_and_bounds": {
            "hazard_count": len(hazards_list),
            "hazards_by_severity": _count_by(hazards_list, "severity"),
            "hazards_by_status": _count_by(hazards_list, "status"),
            "hazard_mitigation_pct": _pct(mitigated_hazards, len(hazards_list)),
            "enforce_numeric_bounds": bool(getattr(cfg.spec, "enforce_numeric_bounds", False)),
            "enforce_si_units": bool(getattr(cfg.spec, "enforce_si_units", False)),
            "numeric_schema_properties_checked": int(numeric_stats.get("checked_properties", 0)),
        },
        "empirical_evaluation": {
            "eval_contract_count": len(evals_list),
            "evals_by_kind": _count_by(evals_list, "eval_kind"),
            "evals_by_grounding": _count_by(evals_list, "grounding"),
            "weak_grounding_count": weak_grounding_count,
            "hard_case_slice_count": hard_case_slice_count,
            "empirically_verified_decisions": emp_verified_decs,
            "assumption_only_decisions": assumption_only_decs,
            "non_empirical_only_decisions": non_empirical_only_decs,
            "cascade_counts": dict(maturity.get("cascade_counts") or {}),
            **ledger_counts,
        },
    }

    # Tier 2 (partner): strictly opt-in `public_summary` entries only (zero fallback to internal titles/bodies)
    if redaction_level in ("partner", "auditor"):
        domain_summaries: List[Dict[str, str]] = []
        for nid in sorted(nodes_map):
            ps = str(nodes_map[nid].get("public_summary") or "").strip()
            if ps:
                domain_summaries.append(
                    {
                        "scope": "subsystem",
                        "tier": str(nodes_map[nid].get("tier") or ""),
                        "track": str(nodes_map[nid].get("development_track") or "engineering"),
                        "public_summary": ps,
                    }
                )
        for cid in sorted(caps_map):
            ps = str(caps_map[cid].get("public_summary") or "").strip()
            if ps:
                domain_summaries.append(
                    {
                        "scope": "capability",
                        "tier": str(caps_map[cid].get("tier") or ""),
                        "status": str(caps_map[cid].get("status") or ""),
                        "public_summary": ps,
                    }
                )
        brief["domain_summaries"] = domain_summaries

    # Tier 3 (auditor): opaque ID/status/parity inventory (still zero titles, bodies, paths, globs, thresholds)
    if redaction_level == "auditor":
        brief["inventory"] = {
            "capabilities": [
                {
                    "id": cid,
                    "status": str(caps_map[cid].get("status") or ""),
                    "tier": str(caps_map[cid].get("tier") or ""),
                    "has_verification_tests": bool(caps_map[cid].get("verification_tests")),
                    "has_negative_tests": bool(caps_map[cid].get("negative_verification_tests")),
                }
                for cid in sorted(caps_map)
            ],
            "decisions": [
                {
                    "id": did,
                    "status": str(decs_map[did].get("status") or ""),
                    "resolution_mode": str(decs_map[did].get("resolution_mode") or "human_choice"),
                    "has_verification_tests": bool(decs_map[did].get("verification_tests")),
                    "has_negative_tests": bool(decs_map[did].get("negative_verification_tests")),
                    "has_empirical_evidence": bool(dec_maturity_by_id.get(did, {}).get("empirical_refs")),
                }
                for did in sorted(decs_map)
            ],
            "hazards": [
                {
                    "id": hid,
                    "severity": str(hazards_map[hid].get("severity") or ""),
                    "status": str(hazards_map[hid].get("status") or ""),
                    "has_negative_tests": bool(hazards_map[hid].get("negative_verification_tests")),
                }
                for hid in sorted(hazards_map)
            ],
            "evals": [
                {
                    "id": eid,
                    "eval_kind": str(evals_map[eid].get("eval_kind") or ""),
                    "grounding": str(evals_map[eid].get("grounding") or ""),
                    "hard_case_slice_count": len(evals_map[eid].get("hard_case_slices") or ()),
                }
                for eid in sorted(evals_map)
            ],
        }

    # Post-render fail-closed leak verification over BOTH JSON and Markdown representations
    rendered_json = json.dumps(brief, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
    rendered_md = render_assurance_brief_markdown(brief)
    try:
        corpus = _collect_sensitive_leak_corpus(
            root,
            validated,
            redaction_level=redaction_level,
            forbid_terms=forbid_terms,
        )
    except SpecGuardError as exc:
        return {"ok": False, "errors": [str(exc)]}
    leak_errors = audit_assurance_brief_for_leaks([rendered_json, rendered_md], sensitive_corpus=corpus)
    if leak_errors:
        return {"ok": False, "errors": leak_errors}

    return {
        "ok": True,
        "errors": [],
        "brief": brief,
        "markdown": rendered_md,
        "json_text": rendered_json + "\n",
    }


def _fmt_map(counts: Mapping[str, Any]) -> str:
    if not counts:
        return "none"
    return ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))


def render_assurance_brief_markdown(brief: Mapping[str, Any]) -> str:
    """Deterministically render an IP-safe Requirements Assurance Brief to executive Markdown."""
    cb = brief.get("cryptographic_binding") or {}
    gate = brief.get("gate_receipt") or {}
    arch = brief.get("architecture") or {}
    reqs = brief.get("requirements_and_decisions") or {}
    parity = reqs.get("three_way_parity") or {}
    safety = brief.get("safety_and_bounds") or {}
    emp = brief.get("empirical_evaluation") or {}

    cert_label = "CERTIFIED (clean tree)" if brief.get("certified") else "UNCERTIFIED (dirty or non-git tree)"
    lines: List[str] = [
        "# Requirements Assurance Brief (IP-Safe)",
        "",
        f"- **Redaction Level:** `{brief.get('redaction_level', 'public')}` *(strict allowlist projection — zero code, paths, thresholds, or spec prose)*",
        f"- **Certification Status:** `{cert_label}`",
        f"- **Cryptographic Commitment (`spec_tree_sha256`):** `{cb.get('spec_tree_sha256', '')}`",
    ]
    if cb.get("spec_version"):
        lines.append(f"- **Spec Version:** `{cb['spec_version']}`")
    if cb.get("git_commit_sha"):
        lines.append(f"- **Git Commit SHA:** `{cb['git_commit_sha']}`")
    lines.append(f"- **Generated by:** `rule0-sdid` `{brief.get('sdid_version', '')}`")

    lines.extend(
        [
            "",
            "## Mechanical Gate Verification Receipt",
            "",
            "| Gate | Status |",
            "| :--- | :--- |",
            f"| Spec Schema & Cross-Link Integrity | `{'PASS' if gate.get('spec_valid') else 'FAIL'}` |",
            f"| Compiled Index Freshness | `{'PASS' if gate.get('index_fresh') else 'FAIL'}` |",
            f"| Architectural Import Boundaries | `{'PASS' if gate.get('graph_imports_clean') else 'FAIL'}` |",
            f"| Probe Apparatus Isolation | `{'PASS' if gate.get('probe_isolation_clean') else 'FAIL'}` |",
            f"| Module Ownership Coverage | `{'PASS' if gate.get('module_coverage_clean') else 'FAIL'}` |",
            f"| Zero Release-Blocking Decisions | `{'PASS' if gate.get('zero_blocking_release_decisions') else 'FAIL'}` |",
            f"| Numeric Bounds & SI Unit Audit | `{'PASS' if gate.get('numeric_audit_clean', True) else 'FAIL'}` |",
            "",
            "## 1. Architecture & Boundary Rigor",
            "",
            f"- **Subsystems (Nodes):** `{arch.get('node_count', 0)}` (by tier: `{_fmt_map(arch.get('nodes_by_tier') or {})}`; by track: `{_fmt_map(arch.get('nodes_by_track') or {})}`)",
            f"- **Formal Schemas & Contracts:** `{arch.get('schema_count', 0)}` JSON Schemas, `{arch.get('contract_count', 0)}` Interface Contracts",
            f"- **Topology Boundaries:** `{arch.get('dependency_edges', 0)}` declared dependencies, `{arch.get('forbidden_edges', 0)}` mechanically forbidden cross-layer edges",
            f"- **Exploratory Probe Isolation (`probe_dirs`):** `{'enabled' if arch.get('probe_isolation_enabled') else 'not configured'}`",
            "",
            "## 2. Requirements & Decision Comprehensiveness",
            "",
            f"- **Capabilities (`CAP-*`):** `{reqs.get('capability_count', 0)}` (status: `{_fmt_map(reqs.get('capabilities_by_status') or {})}`; tier: `{_fmt_map(reqs.get('capabilities_by_tier') or {})}`)",
            f"- **Architecture Decision Records (`DEC-*`):** `{reqs.get('decision_count', 0)}` (status: `{_fmt_map(reqs.get('decisions_by_status') or {})}`; mode: `{_fmt_map(reqs.get('decisions_by_resolution_mode') or {})}`)",
            f"- **3-Way Test Parity:** Capabilities `{parity.get('capabilities_with_verification_tests', 0)}/{reqs.get('capability_count', 0)}` (`{parity.get('capability_parity_pct', 0.0)}%`, negative tests: `{parity.get('capabilities_with_negative_tests', 0)}`); Decisions `{parity.get('decisions_with_verification_tests', 0)}/{reqs.get('decision_count', 0)}` (`{parity.get('decision_parity_pct', 0.0)}%`, negative tests: `{parity.get('decisions_with_negative_tests', 0)}`)",
            f"- **Decision Rigor:** `{reqs.get('decisions_with_reopen_triggers', 0)}` decisions carry falsifiable reopen triggers; `{reqs.get('alternatives_considered_count', 0)}` documented trade-off alternatives evaluated",
            f"- **Open Blocking Decisions:** `preprod={((reqs.get('open_blocking_decisions') or {}).get('preprod', 0))}`, `release={((reqs.get('open_blocking_decisions') or {}).get('release', 0))}`",
            "",
            "## 3. Safety, Hazard & Physical Bounds Posture",
            "",
            f"- **FMEA Hazards (`HAZ-*`):** `{safety.get('hazard_count', 0)}` (severity: `{_fmt_map(safety.get('hazards_by_severity') or {})}`; status: `{_fmt_map(safety.get('hazards_by_status') or {})}`; mitigated: `{safety.get('hazard_mitigation_pct', 100.0)}%`)",
            f"- **Numeric `[min, max]` Bounds Gate:** `{'enabled' if safety.get('enforce_numeric_bounds') else 'disabled'}` | **SI Unit Gate:** `{'enabled' if safety.get('enforce_si_units') else 'disabled'}` (checked properties: `{safety.get('numeric_schema_properties_checked', 0)}`)",
            "",
            "## 4. Empirical Evaluation & Epistemic Maturity",
            "",
            f"- **Governed Evaluators (`EVAL-*`):** `{emp.get('eval_contract_count', 0)}` (kind: `{_fmt_map(emp.get('evals_by_kind') or {})}`; grounding: `{_fmt_map(emp.get('evals_by_grounding') or {})}`; weak grounding: `{emp.get('weak_grounding_count', 0)}`)",
            f"- **Hard-Case Evaluation Slices:** `{emp.get('hard_case_slice_count', 0)}` declared slices",
            f"- **Evidence Grounding:** `{emp.get('empirically_verified_decisions', 0)}` empirically verified (`run:`/`test:`), `{emp.get('assumption_only_decisions', 0)}` assumption-only, `{emp.get('non_empirical_only_decisions', 0)}` non-empirical-only",
            f"- **Experiment Ledger & Split-Leakage Audit:** ledger=`{'present' if emp.get('ledger_present') else 'absent'}`, runs=`{emp.get('ledger_verified_runs', 0)}`, split-audit verified=`{emp.get('split_audit_verified_runs', 0)}`, integrity=`{'PASS' if emp.get('ledger_integrity_clean') else 'FAIL'}`",
        ]
    )

    if brief.get("domain_summaries"):
        lines.extend(["", "## 5. Public Domain Summaries (`partner`+)", ""])
        for item in brief["domain_summaries"]:
            meta = f"{item.get('scope', '')}, tier={item.get('tier', '')}"
            if item.get("track"):
                meta += f", track={item['track']}"
            if item.get("status"):
                meta += f", status={item['status']}"
            lines.append(f"- **({meta})** {item.get('public_summary', '')}")

    inv = brief.get("inventory")
    if isinstance(inv, dict):
        lines.extend(["", "## 6. Opaque Compliance Inventory (`auditor`)", ""])
        if inv.get("capabilities"):
            lines.extend(["### Capabilities", "| ID | Status | Tier | Verification Tests | Negative Tests |", "| :--- | :--- | :--- | :--- | :--- |"])
            for c in inv["capabilities"]:
                lines.append(f"| `{c['id']}` | `{c['status']}` | `{c['tier']}` | `{c['has_verification_tests']}` | `{c['has_negative_tests']}` |")
            lines.append("")
        if inv.get("decisions"):
            lines.extend(["### Decisions", "| ID | Status | Resolution Mode | Verification Tests | Negative Tests | Empirical Evidence |", "| :--- | :--- | :--- | :--- | :--- | :--- |"])
            for d in inv["decisions"]:
                lines.append(
                    f"| `{d['id']}` | `{d['status']}` | `{d['resolution_mode']}` | `{d['has_verification_tests']}` | `{d['has_negative_tests']}` | `{d['has_empirical_evidence']}` |"
                )
            lines.append("")
        if inv.get("hazards"):
            lines.extend(["### Hazards", "| ID | Severity | Status | Negative Tests |", "| :--- | :--- | :--- | :--- |"])
            for h in inv["hazards"]:
                lines.append(f"| `{h['id']}` | `{h['severity']}` | `{h['status']}` | `{h['has_negative_tests']}` |")
            lines.append("")
        if inv.get("evals"):
            lines.extend(["### Governed Evaluators", "| ID | Kind | Grounding | Hard-Case Slices |", "| :--- | :--- | :--- | :--- |"])
            for e in inv["evals"]:
                lines.append(f"| `{e['id']}` | `{e['eval_kind']}` | `{e['grounding']}` | `{e['hard_case_slice_count']}` |")

    return "\n".join(lines).rstrip() + "\n"
