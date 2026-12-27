"""Twin-Loop Design Development primitives for `sdid` (Layer 7 `EVAL-*`, 4-mode decision resolution, cascade staleness, and epistemic maturity).

Pure Python standard library (`0s` startup). All primitives are 100% opt-in per directory
(`spec.probe_dirs`), per architecture node (`development_track`), and per decision (`DEC-*`
optional fields / `spec/evals/EVAL-*.md`) so classic SDID repositories remain byte-identical.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_brownfield import match_module_glob
from sdid._spec_parity import validate_optional_test_field, validate_verification_test_refs
from sdid._spec_yaml import (
    SpecGuardError,
    collect_field,
    ensure_path_inside_root,
    parse_yaml_subset_frontmatter,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, strip_leading_dot_slash


def _req_str(val: Any, field: str, rel: str, errors: List[str], prefix: str) -> str:
    _ok, out = collect_field(
        require_nonempty_str,
        val,
        field=field,
        source=rel,
        errors=errors,
        prefix=prefix,
        default="",
    )
    return str(out)


def _req_list(
    val: Any,
    field: str,
    rel: str,
    errors: List[str],
    prefix: str,
    *,
    allow_empty: bool = True,
) -> List[str]:
    _ok, out = collect_field(
        require_str_list,
        val,
        field=field,
        source=rel,
        allow_empty=allow_empty,
        errors=errors,
        prefix=prefix,
        default=[],
    )
    return list(out)

EVAL_ID_RE = re.compile(r"^EVAL-[A-Z0-9]+(?:-[A-Z0-9]+)*$")
DEC_ID_RE = re.compile(r"^DEC-[A-Za-z0-9]+(?:-[A-Za-z0-9_]+)*$")
GOAL_CONSTRAINT_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.-]*)\s*(>=|<=|>|<)\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?)\s*$")
OBJECTIVE_RE = re.compile(r"^\s*(maximize|minimize)\s*:\s*([A-Za-z][A-Za-z0-9_.-]*)\s*$")

VALID_DEVELOPMENT_TRACKS: Tuple[str, ...] = ("engineering", "research")
VALID_EVAL_KINDS: Tuple[str, ...] = (
    "ml_dataset",
    "simulation",
    "bench_hardware",
    "human_rubric",
    "formal_check",
    "production_telemetry",
)
VALID_EVAL_GROUNDING: Tuple[str, ...] = (
    "synthetic",
    "uncalibrated_sim",
    "calibrated_sim",
    "bench_hardware",
    "offline_real_data",
    "production_live",
)
WEAK_RELEASE_GROUNDING: frozenset[str] = frozenset({"synthetic", "uncalibrated_sim"})
NON_EMPIRICAL_REF_PREFIXES: Tuple[str, ...] = ("assumption:", "estimate:", "datasheet:")
VALID_RESOLUTION_MODES: Tuple[str, ...] = (
    "human_choice",
    "needs_data",
    "metric_then_human",
    "auto_by_metric",
)
VALID_BEST_SO_FAR_STATUSES: Tuple[str, ...] = ("meets_goal", "below_goal", "unverified", "pareto_split")
VALID_REGIME_STATUSES: Tuple[str, ...] = ("graduated", "below_goal", "unverified")

EVAL_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "eval_suite",
    "eval_kind",
    "grounding",
    "valid_for",
    "invalid_for",
    "measures_metrics",
    "watch_paths",
    "anti_specs",
)
EVAL_REQUIRED_HEADINGS: Tuple[str, ...] = (
    "## Protocol & Grounding",
    "## Anti-Specs (How Not to Measure)",
)


def parse_goal_constraint(raw: str) -> Optional[Tuple[str, str, float]]:
    """Parse a structured flat goal constraint `<metric> >=|<=|>|< <finite_number>` without `eval()`."""
    if not isinstance(raw, str):
        return None
    m = GOAL_CONSTRAINT_RE.match(raw)
    if not m:
        return None
    metric, op, num_str = m.group(1), m.group(2), m.group(3)
    try:
        threshold = float(num_str)
    except ValueError:
        return None
    if not math.isfinite(threshold):
        return None
    return metric, op, threshold


def evaluate_goal_constraint(actual: float, op: str, threshold: float) -> bool:
    if not math.isfinite(actual) or not math.isfinite(threshold):
        return False
    if op == ">=":
        return actual >= threshold
    if op == "<=":
        return actual <= threshold
    if op == ">":
        return actual > threshold
    if op == "<":
        return actual < threshold
    return False


def parse_objective_spec(raw: str) -> Optional[Tuple[str, str]]:
    """Parse `<maximize|minimize>:<metric>` without `eval()`."""
    if not isinstance(raw, str):
        return None
    m = OBJECTIVE_RE.match(raw)
    if not m:
        return None
    return m.group(1), m.group(2)


_WATCH_PATH_SKIP_DIRS: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".git",
        "node_modules",
    }
)
_WATCH_PATH_SKIP_SUFFIXES: frozenset[str] = frozenset({".pyc", ".pyo"})


def _iter_watch_dir_files(target: Path) -> List[Path]:
    """Return sorted non-cache files beneath a watched directory, pruning cache/bytecode dirs."""
    matched: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in _WATCH_PATH_SKIP_DIRS)
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            child = cur_dir / fname
            if child.suffix.lower() in _WATCH_PATH_SKIP_SUFFIXES:
                continue
            if child.is_file():
                matched.append(child)
    return sorted(matched)


def compute_watch_paths_sha256(root: Path, watch_paths: Sequence[str]) -> Optional[str]:
    """Compute a deterministic SHA-256 digest over existing files/directories listed in `watch_paths`."""
    resolved_root = Path(root).resolve()
    hasher = hashlib.sha256()
    file_count = 0
    for rel in sorted(str(p).strip() for p in watch_paths if str(p).strip()):
        try:
            target = resolve_inside_root(rel, resolved_root, field="watch_paths", source="eval")
        except SpecGuardError:
            return None
        if target.is_file():
            rel_posix = target.relative_to(resolved_root).as_posix()
            hasher.update(rel_posix.encode("utf-8") + b"\x00")
            hasher.update(target.read_bytes() + b"\x00")
            file_count += 1
        elif target.is_dir():
            for child in _iter_watch_dir_files(target):
                rel_posix = child.relative_to(resolved_root).as_posix()
                hasher.update(rel_posix.encode("utf-8") + b"\x00")
                hasher.update(child.read_bytes() + b"\x00")
                file_count += 1
    if file_count == 0:
        return None
    return hasher.hexdigest()


def resolve_evals_dir(
    root: Path,
    spec_path: Path,
    cfg: ProjectConfig,
    errors: List[str],
) -> Optional[Path]:
    """Resolve optional Layer 7 `spec/evals/` directory (auto-discovered only when present)."""
    explicit = getattr(cfg.spec, "evals_dir", None)
    if explicit is not None and str(explicit).strip():
        try:
            ep = resolve_inside_root(str(explicit), root, field="spec.evals_dir", source="config")
        except SpecGuardError as exc:
            errors.append(f"[Evals] {exc}")
            return None
        if not ep.is_dir():
            errors.append(f"[Evals] Configured spec.evals_dir '{explicit}' does not exist")
            return None
        return ep
    default_dir = spec_path / "evals"
    if default_dir.exists() or default_dir.is_symlink():
        try:
            ensure_path_inside_root(default_dir, root, source="spec/evals")
        except SpecGuardError as exc:
            errors.append(f"[Evals] {exc}")
            return None
        if default_dir.is_dir():
            return default_dir
    return None


def validate_evals(
    root: Path,
    spec_path: Path,
    cfg: ProjectConfig,
    errors: List[str],
    *,
    use_cache: bool = True,
) -> Dict[str, Dict[str, Any]]:
    """Validate optional Layer 7 governed evaluation contracts (`EVAL-*.md`)."""
    evals_dir = resolve_evals_dir(root, spec_path, cfg, errors)
    if evals_dir is None:
        return {}

    evals_by_id: Dict[str, Dict[str, Any]] = {}
    for fp in sorted(evals_dir.glob("EVAL-*.md")):
        rel = fp.relative_to(root).as_posix()
        try:
            ensure_path_inside_root(fp, root, source=rel)
            raw_text = fp.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(raw_text, source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Evals] {rel}: {exc}")
            continue

        fm = parsed.frontmatter
        missing = [k for k in EVAL_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing:
            errors.append(f"[Evals] {rel}: missing required frontmatter keys {missing}")
            continue

        eid = _req_str(fm["id"], "id", rel, errors, "[Evals]")
        if eid and not EVAL_ID_RE.match(eid):
            errors.append(f"[Evals] {rel}: id {eid!r} must match {EVAL_ID_RE.pattern}")
        if eid and eid != fp.stem:
            errors.append(f"[Evals] {rel}: frontmatter id {eid!r} does not match filename stem {fp.stem!r}")
        if eid in evals_by_id:
            errors.append(f"[Evals] Duplicate eval id {eid!r} in {rel}")
            continue

        title = _req_str(fm["title"], "title", rel, errors, "[Evals]")
        eval_suite = _req_str(fm["eval_suite"], "eval_suite", rel, errors, "[Evals]")
        eval_kind = _req_str(fm["eval_kind"], "eval_kind", rel, errors, "[Evals]")
        if eval_kind and eval_kind not in VALID_EVAL_KINDS:
            errors.append(f"[Evals] {rel}: eval_kind {eval_kind!r} must be one of {VALID_EVAL_KINDS}")

        grounding = _req_str(fm["grounding"], "grounding", rel, errors, "[Evals]")
        if grounding and grounding not in VALID_EVAL_GROUNDING:
            errors.append(f"[Evals] {rel}: grounding {grounding!r} must be one of {VALID_EVAL_GROUNDING}")

        valid_for = _req_list(fm["valid_for"], "valid_for", rel, errors, "[Evals]", allow_empty=False)
        invalid_for = _req_list(fm["invalid_for"], "invalid_for", rel, errors, "[Evals]", allow_empty=True)
        scope_overlap = sorted(set(valid_for) & set(invalid_for))
        if scope_overlap:
            errors.append(
                f"[Evals] {rel}: valid_for and invalid_for must be disjoint; overlapping scope(s): {scope_overlap}"
            )

        measures_metrics = _req_list(
            fm["measures_metrics"], "measures_metrics", rel, errors, "[Evals]", allow_empty=False
        )
        watch_paths = _req_list(fm["watch_paths"], "watch_paths", rel, errors, "[Evals]", allow_empty=True)
        for wp in watch_paths:
            try:
                resolve_inside_root(wp, root, field="watch_paths", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Evals] {rel}: {exc}")

        anti_specs = _req_list(fm["anti_specs"], "anti_specs", rel, errors, "[Evals]", allow_empty=False)

        req_split_raw = fm.get("requires_split_audit")
        if req_split_raw is None:
            requires_split_audit = eval_kind == "ml_dataset"
        elif isinstance(req_split_raw, bool):
            requires_split_audit = req_split_raw
        else:
            errors.append(f"[Evals] {rel}: requires_split_audit must be boolean when provided")
            requires_split_audit = False

        hard_case_slices: List[str] = []
        if "hard_case_slices" in fm and fm["hard_case_slices"] is not None:
            hard_case_slices = _req_list(
                fm["hard_case_slices"], "hard_case_slices", rel, errors, "[Evals]", allow_empty=True
            )

        hard_negative_metrics: Optional[List[str]] = None
        if "hard_negative_metrics" in fm and fm["hard_negative_metrics"] is not None:
            hard_negative_metrics = _req_list(
                fm["hard_negative_metrics"], "hard_negative_metrics", rel, errors, "[Evals]", allow_empty=False
            )
            for m_name in hard_negative_metrics:
                if m_name not in measures_metrics:
                    errors.append(
                        f"[Evals] {rel}: hard_negative_metrics entry {m_name!r} is not in measures_metrics ({sorted(measures_metrics)})"
                    )

        positive_anchor_metrics: Optional[List[str]] = None
        if "positive_anchor_metrics" in fm and fm["positive_anchor_metrics"] is not None:
            positive_anchor_metrics = _req_list(
                fm["positive_anchor_metrics"], "positive_anchor_metrics", rel, errors, "[Evals]", allow_empty=False
            )
            for m_name in positive_anchor_metrics:
                if m_name not in measures_metrics:
                    errors.append(
                        f"[Evals] {rel}: positive_anchor_metrics entry {m_name!r} is not in measures_metrics ({sorted(measures_metrics)})"
                    )

        if hard_negative_metrics and positive_anchor_metrics:
            hn_overlap = sorted(set(hard_negative_metrics) & set(positive_anchor_metrics))
            if hn_overlap:
                errors.append(
                    f"[Evals] {rel}: hard_negative_metrics and positive_anchor_metrics must be disjoint; overlapping: {hn_overlap}"
                )

        max_anchor_regression: Optional[float] = None
        if "max_anchor_regression" in fm and fm["max_anchor_regression"] is not None:
            raw_mar = fm["max_anchor_regression"]
            try:
                mar_val = float(raw_mar) if not isinstance(raw_mar, bool) else float("nan")
            except (TypeError, ValueError):
                mar_val = float("nan")
            if not math.isfinite(mar_val) or mar_val < 0.0:
                errors.append(
                    f"[Evals] {rel}: max_anchor_regression must be a finite number >= 0, got {raw_mar!r}"
                )
            else:
                max_anchor_regression = mar_val

        requires_hard_negative_audit: Optional[bool] = None
        if "requires_hard_negative_audit" in fm and fm["requires_hard_negative_audit"] is not None:
            if isinstance(fm["requires_hard_negative_audit"], bool):
                requires_hard_negative_audit = fm["requires_hard_negative_audit"]
            else:
                errors.append(f"[Evals] {rel}: requires_hard_negative_audit must be boolean when provided")

        requires_fp_error_audit: Optional[bool] = None
        if "requires_fp_error_audit" in fm and fm["requires_fp_error_audit"] is not None:
            if isinstance(fm["requires_fp_error_audit"], bool):
                requires_fp_error_audit = fm["requires_fp_error_audit"]
            else:
                errors.append(f"[Evals] {rel}: requires_fp_error_audit must be boolean when provided")

        reject_noop_warmstart_export: Optional[bool] = None
        if "reject_noop_warmstart_export" in fm and fm["reject_noop_warmstart_export"] is not None:
            if isinstance(fm["reject_noop_warmstart_export"], bool):
                reject_noop_warmstart_export = fm["reject_noop_warmstart_export"]
            else:
                errors.append(f"[Evals] {rel}: reject_noop_warmstart_export must be boolean when provided")

        selection_metric_allowlist: Optional[List[str]] = None
        if "selection_metric_allowlist" in fm and fm["selection_metric_allowlist"] is not None:
            selection_metric_allowlist = _req_list(
                fm["selection_metric_allowlist"],
                "selection_metric_allowlist",
                rel,
                errors,
                "[Evals]",
                allow_empty=False,
            )

        primary_metric: Optional[str] = None
        if "primary_metric" in fm and fm["primary_metric"] is not None:
            pm = _req_str(fm["primary_metric"], "primary_metric", rel, errors, "[Evals]")
            if pm:
                if pm not in measures_metrics:
                    errors.append(
                        f"[Evals] {rel}: primary_metric {pm!r} is not in measures_metrics ({sorted(measures_metrics)})"
                    )
                primary_metric = pm

        supersedes = ""
        if "supersedes" in fm and fm["supersedes"] is not None:
            supersedes = _req_str(fm["supersedes"], "supersedes", rel, errors, "[Evals]")
            if supersedes and not EVAL_ID_RE.match(supersedes):
                errors.append(f"[Evals] {rel}: supersedes {supersedes!r} must be a valid EVAL-* ID")

        decisions: List[str] = []
        if "decisions" in fm and fm["decisions"] is not None:
            decisions = _req_list(fm["decisions"], "decisions", rel, errors, "[Evals]", allow_empty=True)

        calibration_evidence: List[str] = []
        if "calibration_evidence" in fm and fm["calibration_evidence"] is not None:
            calibration_evidence = _req_list(
                fm["calibration_evidence"], "calibration_evidence", rel, errors, "[Evals]", allow_empty=True
            )

        verification_tests = (
            validate_optional_test_field(
                fm,
                field="verification_tests",
                repo_root=root,
                rel=rel,
                prefix="[Evals]",
                errors=errors,
            )
            or []
        )
        negative_verification_tests = (
            validate_optional_test_field(
                fm,
                field="negative_verification_tests",
                repo_root=root,
                rel=rel,
                prefix="[Evals]",
                errors=errors,
                require_negative_assertion=True,
            )
            or []
        )

        for heading in EVAL_REQUIRED_HEADINGS:
            if heading not in parsed.body:
                errors.append(f"[Evals] {rel}: missing required Markdown section {heading!r}")

        ev_entry: Dict[str, Any] = {
            "id": eid,
            "title": title,
            "path": rel,
            "eval_suite": eval_suite,
            "eval_kind": eval_kind,
            "grounding": grounding,
            "requires_split_audit": requires_split_audit,
            "valid_for": valid_for,
            "invalid_for": invalid_for,
            "measures_metrics": measures_metrics,
            "watch_paths": watch_paths,
            "watch_paths_sha256": compute_watch_paths_sha256(root, watch_paths),
            "anti_specs": anti_specs,
            "hard_case_slices": hard_case_slices,
            "calibration_evidence": calibration_evidence,
            "supersedes": supersedes or None,
            "decisions": decisions,
            "verification_tests": verification_tests,
            "negative_verification_tests": negative_verification_tests,
        }
        if hard_negative_metrics is not None:
            ev_entry["hard_negative_metrics"] = hard_negative_metrics
        if positive_anchor_metrics is not None:
            ev_entry["positive_anchor_metrics"] = positive_anchor_metrics
        if max_anchor_regression is not None:
            ev_entry["max_anchor_regression"] = max_anchor_regression
        if requires_hard_negative_audit is not None:
            ev_entry["requires_hard_negative_audit"] = requires_hard_negative_audit
        if requires_fp_error_audit is not None:
            ev_entry["requires_fp_error_audit"] = requires_fp_error_audit
        if reject_noop_warmstart_export is not None:
            ev_entry["reject_noop_warmstart_export"] = reject_noop_warmstart_export
        if selection_metric_allowlist is not None:
            ev_entry["selection_metric_allowlist"] = selection_metric_allowlist
        if primary_metric is not None:
            ev_entry["primary_metric"] = primary_metric
        evals_by_id[eid] = ev_entry

    # Validate supersedes targets within evals_by_id
    for eid, ev in sorted(evals_by_id.items()):
        sup = ev.get("supersedes")
        if sup:
            if sup == eid:
                errors.append(f"[Evals] {ev['path']}: EVAL cannot supersede itself ({eid!r})")
            elif sup not in evals_by_id:
                errors.append(f"[Evals] {ev['path']}: supersedes references unknown eval {sup!r}")

    return evals_by_id


def parse_and_validate_decision_design_dev_fields(
    fm: Mapping[str, Any],
    *,
    rel: str,
    dec_status: str,
    errors: List[str],
    ledger_outcomes: Optional[Mapping[str, Set[str]]] = None,
) -> Dict[str, Any]:
    """Parse optional Twin-Loop Design Development fields on a `DEC-*.md` document.

    Returns an empty dict when none of the optional Design Development fields are used so
    classic SDID `DEC-*` records remain byte-identical in `spec_graph.json`.
    """
    present_keys = [
        k
        for k in (
            "resolution_mode",
            "eval_ref",
            "project_goals",
            "objective",
            "tie_breaker",
            "min_margin",
            "best_so_far",
            "regime_graduation",
        )
        if k in fm and fm[k] is not None
    ]
    if not present_keys:
        return {}

    out: Dict[str, Any] = {}
    resolution_mode = "human_choice"
    if "resolution_mode" in fm and fm["resolution_mode"] is not None:
        resolution_mode = _req_str(fm["resolution_mode"], "resolution_mode", rel, errors, "[Decisions]")
        if resolution_mode and resolution_mode not in VALID_RESOLUTION_MODES:
            errors.append(
                f"[Decisions] {rel}: resolution_mode {resolution_mode!r} must be one of {VALID_RESOLUTION_MODES}"
            )
        out["resolution_mode"] = resolution_mode

    eval_ref = ""
    if "eval_ref" in fm and fm["eval_ref"] is not None:
        eval_ref = _req_str(fm["eval_ref"], "eval_ref", rel, errors, "[Decisions]")
        if eval_ref and not EVAL_ID_RE.match(eval_ref):
            errors.append(f"[Decisions] {rel}: eval_ref {eval_ref!r} must match {EVAL_ID_RE.pattern}")
        out["eval_ref"] = eval_ref

    if resolution_mode in ("metric_then_human", "auto_by_metric") and not eval_ref:
        errors.append(
            f"[Decisions] {rel}: resolution_mode={resolution_mode!r} requires non-empty eval_ref (EVAL-*)"
        )

    parsed_goals: List[str] = []
    if "project_goals" in fm and fm["project_goals"] is not None:
        raw_goals = _req_list(fm["project_goals"], "project_goals", rel, errors, "[Decisions]", allow_empty=False)
        for g in raw_goals:
            if parse_goal_constraint(g) is None:
                errors.append(
                    f"[Decisions] {rel}: invalid project_goals constraint {g!r} "
                    "(expected '<metric> >=|<=|>|< <finite_number>')"
                )
            else:
                parsed_goals.append(g)
        out["project_goals"] = parsed_goals

    if resolution_mode == "auto_by_metric" and not parsed_goals and "objective" not in fm:
        errors.append(
            f"[Decisions] {rel}: resolution_mode='auto_by_metric' requires project_goals and/or objective"
        )

    if "objective" in fm and fm["objective"] is not None:
        obj_raw = _req_str(fm["objective"], "objective", rel, errors, "[Decisions]")
        if obj_raw and parse_objective_spec(obj_raw) is None:
            errors.append(
                f"[Decisions] {rel}: invalid objective {obj_raw!r} (expected 'maximize:<metric>' or 'minimize:<metric>')"
            )
        out["objective"] = obj_raw

    if "tie_breaker" in fm and fm["tie_breaker"] is not None:
        tb_raw = _req_str(fm["tie_breaker"], "tie_breaker", rel, errors, "[Decisions]")
        if tb_raw and parse_objective_spec(tb_raw) is None:
            errors.append(
                f"[Decisions] {rel}: invalid tie_breaker {tb_raw!r} (expected 'maximize:<metric>' or 'minimize:<metric>')"
            )
        out["tie_breaker"] = tb_raw

    if "min_margin" in fm and fm["min_margin"] is not None:
        raw_mm = fm["min_margin"]
        try:
            mm_val = float(raw_mm) if not isinstance(raw_mm, bool) else float("nan")
        except (TypeError, ValueError):
            mm_val = float("nan")
        if not math.isfinite(mm_val) or mm_val < 0.0:
            errors.append(f"[Decisions] {rel}: min_margin must be a finite number >= 0, got {raw_mm!r}")
        else:
            out["min_margin"] = mm_val

    best_so_far_status = ""
    if "best_so_far" in fm and fm["best_so_far"] is not None:
        raw_bsf = fm["best_so_far"]
        if isinstance(raw_bsf, dict):
            bsf_clean = {str(k): str(v) for k, v in raw_bsf.items()}
            st = bsf_clean.get("status", "").strip()
            if st and st not in VALID_BEST_SO_FAR_STATUSES:
                errors.append(
                    f"[Decisions] {rel}: best_so_far.status {st!r} must be one of {VALID_BEST_SO_FAR_STATUSES}"
                )
            best_so_far_status = st
            out["best_so_far"] = bsf_clean
        elif isinstance(raw_bsf, str) and raw_bsf.strip():
            out["best_so_far"] = {"run_id": raw_bsf.strip()}
        else:
            errors.append(f"[Decisions] {rel}: best_so_far must be a flat mapping or non-empty run_id string")

    regime_graduation: List[Dict[str, str]] = []
    if "regime_graduation" in fm and fm["regime_graduation"] is not None:
        raw_rg = fm["regime_graduation"]
        if not isinstance(raw_rg, list) or not all(isinstance(item, dict) for item in raw_rg):
            errors.append(f"[Decisions] {rel}: regime_graduation must be a list of flat mappings")
        else:
            for idx, entry in enumerate(raw_rg):
                sl = str(entry.get("slice") or "").strip()
                st = str(entry.get("status") or "").strip()
                if not sl:
                    errors.append(f"[Decisions] {rel}: regime_graduation[{idx}] missing non-empty 'slice'")
                if st not in VALID_REGIME_STATUSES:
                    errors.append(
                        f"[Decisions] {rel}: regime_graduation[{idx}].status {st!r} must be one of {VALID_REGIME_STATUSES}"
                    )
                item_clean = {str(k): str(v) for k, v in entry.items()}
                regime_graduation.append(item_clean)
            out["regime_graduation"] = regime_graduation

    if (
        resolution_mode == "auto_by_metric"
        and dec_status == "accepted"
        and best_so_far_status == "below_goal"
        and not any(r.get("status") == "graduated" for r in regime_graduation)
    ):
        errors.append(
            f"[Decisions] {rel}: auto_by_metric decision with best_so_far.status='below_goal' "
            "cannot be marked 'accepted' without per-regime graduation or explicit human ratification"
        )

    if ledger_outcomes is not None and isinstance(out.get("best_so_far"), dict):
        bsf_rid = str(out["best_so_far"].get("run_id") or "").strip()
        if bsf_rid and best_so_far_status != "unverified":
            if bsf_rid not in ledger_outcomes:
                errors.append(
                    f"[Decisions] {rel}: best_so_far.run_id {bsf_rid!r} not found in ledger(s)"
                )
            elif (
                best_so_far_status == "meets_goal"
                and ledger_outcomes[bsf_rid]
                and ledger_outcomes[bsf_rid] <= {"rejected_dead_end"}
            ):
                errors.append(
                    f"[Decisions] {rel}: best_so_far.run_id {bsf_rid!r} with status='meets_goal' "
                    "cites a rejected_dead_end ledger run"
                )

    return out


def validate_eval_decision_cross_links(
    decs_by_id: Mapping[str, Mapping[str, Any]],
    evals_by_id: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> None:
    """Validate cross-links, metric consistency, and release-grounding guardrails between `DEC-*` and `EVAL-*`."""
    for eid, ev in sorted(evals_by_id.items()):
        for did in ev.get("decisions") or ():
            if did not in decs_by_id:
                errors.append(f"[CrossLink] Eval {eid!r} ({ev['path']}) references unknown decision {did!r}")

    for did, dec in sorted(decs_by_id.items()):
        eval_ref = dec.get("eval_ref")
        if not eval_ref:
            continue
        if eval_ref not in evals_by_id:
            errors.append(
                f"[CrossLink] Decision {did!r} ({dec['path']}) references unknown eval_ref {eval_ref!r}"
            )
            continue
        ev = evals_by_id[eval_ref]
        measured = set(ev.get("measures_metrics") or ())
        for g in dec.get("project_goals") or ():
            parsed_g = parse_goal_constraint(g)
            if parsed_g and parsed_g[0] not in measured:
                errors.append(
                    f"[CrossLink] Decision {did!r} project_goals metric {parsed_g[0]!r} is not in "
                    f"{eval_ref!r} measures_metrics ({sorted(measured)})"
                )
        for field_name in ("objective", "tie_breaker"):
            raw_obj = dec.get(field_name)
            if raw_obj:
                parsed_obj = parse_objective_spec(raw_obj)
                if parsed_obj and parsed_obj[1] not in measured:
                    errors.append(
                        f"[CrossLink] Decision {did!r} {field_name} metric {parsed_obj[1]!r} is not in "
                        f"{eval_ref!r} measures_metrics ({sorted(measured)})"
                    )

        # Fail-closed grounding guard: auto_by_metric cannot auto-close release-blocking items on weak grounding
        if dec.get("resolution_mode") == "auto_by_metric":
            has_release_oq = any(
                str(oq.get("blocking_for") or "") == "release" for oq in (dec.get("open_questions") or ())
            )
            if (has_release_oq or dec.get("status") == "accepted") and ev.get("grounding") in WEAK_RELEASE_GROUNDING:
                errors.append(
                    f"[EvalGrounding] Decision {did!r} ({dec['path']}) uses resolution_mode='auto_by_metric' "
                    f"with {eval_ref!r} grounding={ev.get('grounding')!r}; synthetic/uncalibrated_sim evaluators "
                    "cannot auto-close accepted or release-blocking decisions"
                )


def _extract_metric_value(metrics: Any, metric_name: str) -> Optional[float]:
    """Lookup a finite numeric metric directly or via flattened nested keys."""
    if not isinstance(metrics, dict):
        return None
    direct = metrics.get(metric_name)
    if isinstance(direct, (int, float)) and not isinstance(direct, bool) and math.isfinite(float(direct)):
        return float(direct)
    from sdid.ledger import flatten_numeric_metrics

    flat = flatten_numeric_metrics(metrics)
    val = flat.get(metric_name)
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
        return float(val)
    return None


def _load_ledger_index(
    root: Path,
    cfg: ProjectConfig,
    *,
    warnings: Optional[List[str]] = None,
    extra_ledger_paths: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Load and index all configured JSONL ledgers by `run_id`, `eval_suite`/`suite`, and `phase`."""
    from sdid.ledger import load_ledger_entries

    resolved_root = root.resolve()
    candidates: List[Path] = []
    seen: Set[Path] = set()
    for extra in extra_ledger_paths or ():
        fp = Path(extra).resolve()
        if fp.is_file() and fp not in seen:
            seen.add(fp)
            candidates.append(fp)
    raw_paths = list(cfg.spec.ledger_paths)
    if cfg.ledger.default_ledger_relpath:
        raw_paths.append(cfg.ledger.default_ledger_relpath)
    for raw in raw_paths:
        if any(ch in raw for ch in ("*", "?", "[")):
            for fp in sorted(root.glob(raw)):
                if fp.is_file() and fp.resolve() not in seen:
                    seen.add(fp.resolve())
                    candidates.append(fp.resolve())
        else:
            fp = (root / raw).resolve()
            if fp.is_file() and fp not in seen:
                seen.add(fp)
                candidates.append(fp)

    by_run_id: Dict[str, Dict[str, Any]] = {}
    rows_by_suite: Dict[str, List[Dict[str, Any]]] = {}
    rows_by_phase: Dict[str, List[Dict[str, Any]]] = {}
    all_rows: List[Dict[str, Any]] = []

    for lp in candidates:
        try:
            rows = load_ledger_entries(lp)
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            try:
                lp_rel = lp.relative_to(resolved_root).as_posix()
            except ValueError:
                lp_rel = str(lp)
            err_msg = f"[SpecLedgerUnreadable] {lp_rel}: unreadable or corrupt ledger ({exc})"
            if warnings is not None:
                warnings.append(err_msg)
            else:
                print(f"WARNING: {err_msg}", file=sys.stderr)
            continue
        for row in rows:
            rid = str(row.get("run_id") or "").strip()
            if rid:
                by_run_id[rid] = row
            suite = str(row.get("eval_suite") or row.get("suite") or "").strip()
            if suite:
                rows_by_suite.setdefault(suite, []).append(row)
            phase = str(row.get("phase") or "").strip()
            if phase:
                rows_by_phase.setdefault(phase, []).append(row)
            all_rows.append(row)

    return {
        "by_run_id": by_run_id,
        "rows_by_suite": rows_by_suite,
        "rows_by_phase": rows_by_phase,
        "all_rows": all_rows,
    }


def validate_eval_warmstart_exports(
    root: Path,
    decs_by_id: Mapping[str, Mapping[str, Any]],
    evals_by_id: Mapping[str, Mapping[str, Any]],
    cfg: ProjectConfig,
    errors: List[str],
    *,
    explicit_ledger_files: Optional[Sequence[Path]] = None,
) -> None:
    """Fail closed in `sdid spec --check` for `EVAL-*` contracts with `reject_noop_warmstart_export: true`."""
    gated_evals = {eid: ev for eid, ev in sorted(evals_by_id.items()) if ev.get("reject_noop_warmstart_export") is True}
    if not gated_evals:
        return

    from sdid._ledger_hill_climb import check_warmstart_noop_export

    ledger_warnings: List[str] = []
    ledger_index = _load_ledger_index(
        root,
        cfg,
        warnings=ledger_warnings,
        extra_ledger_paths=explicit_ledger_files,
    )
    errors.extend(ledger_warnings)
    by_run_id: Mapping[str, Dict[str, Any]] = ledger_index["by_run_id"]
    rows_by_suite: Mapping[str, List[Dict[str, Any]]] = ledger_index["rows_by_suite"]
    rows_by_phase: Mapping[str, List[Dict[str, Any]]] = ledger_index["rows_by_phase"]

    for eid, ev in gated_evals.items():
        suite = str(ev.get("eval_suite") or "").strip()
        seen_rids: Set[str] = set()
        scoped_rows: List[Dict[str, Any]] = []
        for row in (*(rows_by_suite.get(suite) or ()), *(rows_by_phase.get(suite) or ())):
            rid = str(row.get("run_id") or "").strip()
            if rid and rid not in seen_rids:
                seen_rids.add(rid)
                scoped_rows.append(row)
        for dec in decs_by_id.values():
            if dec.get("eval_ref") != eid:
                continue
            bsf = dec.get("best_so_far") if isinstance(dec.get("best_so_far"), Mapping) else {}
            bsf_rid = str(bsf.get("run_id") or "").strip()
            if bsf_rid and bsf_rid in by_run_id and bsf_rid not in seen_rids:
                seen_rids.add(bsf_rid)
                scoped_rows.append(by_run_id[bsf_rid])
        for row in scoped_rows:
            rid = str(row.get("run_id") or "").strip()
            status = str(row.get("status") or "").strip()
            ctx = f"{eid} ({ev['path']}) run {rid!r}"
            ws_warn, ws_errs = check_warmstart_noop_export(row, row_label=ctx)
            errors.extend(ws_errs)
            if ws_warn is not None and status != "rejected_dead_end":
                errors.append(ws_warn["message"])


def _select_active_run_from_rows(rows: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Select the latest promoted run, falling back to latest non-rejected_dead_end run, then latest row."""
    if not rows:
        return None
    for row in reversed(rows):
        if str(row.get("status") or "").strip() == "promoted":
            return row
    for row in reversed(rows):
        if str(row.get("status") or "").strip() != "rejected_dead_end":
            return row
    return rows[-1]


def _load_latest_ledger_runs_by_suite(
    root: Path,
    cfg: ProjectConfig,
    *,
    warnings: Optional[List[str]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Load the active champion/non-rejected ledger entry per `eval_suite`/`suite` (with `phase` fallback)."""
    index = _load_ledger_index(root, cfg, warnings=warnings)
    by_suite: Dict[str, Dict[str, Any]] = {}
    for phase, p_rows in index["rows_by_phase"].items():
        chosen = _select_active_run_from_rows(p_rows)
        if chosen is not None:
            by_suite[phase] = chosen
    for suite, s_rows in index["rows_by_suite"].items():
        chosen = _select_active_run_from_rows(s_rows)
        if chosen is not None:
            by_suite[suite] = chosen
    return by_suite


def _resolve_decision_champion_and_track(
    dec: Mapping[str, Any],
    ev: Optional[Mapping[str, Any]],
    ledger_index: Mapping[str, Any],
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Return `(champion_run, track_rows, newer_promoted_run)` for a Design Development decision."""
    by_run_id: Mapping[str, Dict[str, Any]] = ledger_index["by_run_id"]
    rows_by_suite: Mapping[str, List[Dict[str, Any]]] = ledger_index["rows_by_suite"]
    rows_by_phase: Mapping[str, List[Dict[str, Any]]] = ledger_index["rows_by_phase"]

    suite = str(ev.get("eval_suite") or "").strip() if ev else ""
    track_rows: List[Dict[str, Any]] = []
    if suite and suite in rows_by_suite:
        track_rows = list(rows_by_suite[suite])
    elif suite and suite in rows_by_phase:
        track_rows = list(rows_by_phase[suite])

    bsf = dec.get("best_so_far") if isinstance(dec.get("best_so_far"), dict) else {}
    bsf_run_id = str(bsf.get("run_id") or "").strip()
    bsf_row = by_run_id.get(bsf_run_id) if bsf_run_id else None

    if bsf_row is not None and not track_rows:
        bsf_suite = str(bsf_row.get("eval_suite") or bsf_row.get("suite") or "").strip()
        bsf_phase = str(bsf_row.get("phase") or "").strip()
        if bsf_suite and bsf_suite in rows_by_suite:
            track_rows = list(rows_by_suite[bsf_suite])
        elif bsf_phase and bsf_phase in rows_by_phase:
            track_rows = list(rows_by_phase[bsf_phase])
        else:
            track_rows = [bsf_row]

    champion_run = bsf_row if bsf_row is not None else _select_active_run_from_rows(track_rows)

    newer_promoted: Optional[Dict[str, Any]] = None
    if bsf_row is not None and track_rows:
        bsf_idx = -1
        for idx, r in enumerate(track_rows):
            if str(r.get("run_id") or "").strip() == bsf_run_id:
                bsf_idx = idx
        if bsf_idx >= 0:
            for r in reversed(track_rows[bsf_idx + 1 :]):
                if str(r.get("status") or "").strip() == "promoted":
                    newer_promoted = r
                    break

    return champion_run, track_rows, newer_promoted


def _decision_nodes(dec: Mapping[str, Any], caps_by_id: Mapping[str, Mapping[str, Any]]) -> Set[str]:
    nodes: Set[str] = set()
    for cid in dec.get("capabilities") or ():
        cap = caps_by_id.get(cid)
        if not cap:
            continue
        owner_single = cap.get("owner_node")
        if isinstance(owner_single, str) and owner_single.strip():
            nodes.add(owner_single.strip())
        for n in cap.get("owning_nodes") or ():
            if str(n).strip():
                nodes.add(str(n).strip())
    return nodes


def analyze_stale_decisions(
    root: Path,
    validated: Mapping[str, Any],
    cfg: ProjectConfig,
    *,
    node_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Mechanically classify decisions into `blocked_upstream`, `below_goal`, `stale`, `ready_to_eval`, and `resolved`."""
    decs_by_id: Mapping[str, Mapping[str, Any]] = validated.get("decisions") or {}
    evals_by_id: Mapping[str, Mapping[str, Any]] = validated.get("evals") or {}
    caps_by_id: Mapping[str, Mapping[str, Any]] = validated.get("capabilities") or {}
    nodes_by_id: Mapping[str, Mapping[str, Any]] = validated.get("nodes") or {}

    if node_filter and node_filter not in nodes_by_id:
        raise SpecGuardError(f"Unknown --node {node_filter!r}; valid nodes: {sorted(nodes_by_id)}")

    superseded_evals: Dict[str, str] = {}
    for eid, ev in evals_by_id.items():
        sup = ev.get("supersedes")
        if sup:
            superseded_evals[str(sup)] = eid

    ledger_warnings: List[str] = []
    ledger_index = _load_ledger_index(root, cfg, warnings=ledger_warnings)

    # First pass: compute intrinsic per-decision state (below_goal, stale, provisional/needs_data)
    intrinsic: Dict[str, Dict[str, Any]] = {}
    for did, dec in sorted(decs_by_id.items()):
        owning_nodes = sorted(_decision_nodes(dec, caps_by_id))
        if node_filter and node_filter not in owning_nodes:
            continue
        status = str(dec.get("status") or "provisional")
        res_mode = str(dec.get("resolution_mode") or "human_choice")
        eval_ref = dec.get("eval_ref")
        reasons: List[str] = []
        goal_gaps: List[Dict[str, Any]] = []
        state = "resolved"

        # 1. Check eval staleness (superseded EVAL-*, newer promoted run, or env_world_sha256 drift)
        stale_reasons: List[str] = []
        ev = evals_by_id.get(eval_ref) if (eval_ref and eval_ref in evals_by_id) else None
        latest_run, _track_rows, newer_promoted = _resolve_decision_champion_and_track(dec, ev, ledger_index)
        if ev is not None:
            if eval_ref in superseded_evals:
                stale_reasons.append(f"eval_ref {eval_ref} was superseded by {superseded_evals[eval_ref]}")
            cur_watch_sha = ev.get("watch_paths_sha256")
            if latest_run and cur_watch_sha:
                env_prov = latest_run.get("env_provenance")
                recorded_sha = (
                    str(env_prov.get("env_world_sha256") or "").strip()
                    if isinstance(env_prov, dict)
                    else ""
                )
                if recorded_sha and recorded_sha != cur_watch_sha:
                    stale_reasons.append(
                        f"EVAL watch_paths hash drifted ({recorded_sha[:12]} -> {cur_watch_sha[:12]}) since run {latest_run.get('run_id')}"
                    )
        if newer_promoted is not None:
            bsf_dict = dec.get("best_so_far") if isinstance(dec.get("best_so_far"), dict) else {}
            stale_reasons.append(
                f"best_so_far ({bsf_dict.get('run_id', 'unspecified')}) superseded by newer promoted run {newer_promoted.get('run_id')}"
            )

        # 2. Check upstream superseded decisions
        for up_id in dec.get("extends") or ():
            up_dec = decs_by_id.get(up_id)
            if up_dec and str(up_dec.get("status") or "") == "superseded":
                stale_reasons.append(f"upstream decision {up_id} is superseded")

        # 3. Check goal gaps against best_so_far and active champion ledger run metrics
        bsf = dec.get("best_so_far") if isinstance(dec.get("best_so_far"), dict) else {}
        if bsf.get("status") == "below_goal":
            reasons.append(f"best_so_far ({bsf.get('run_id', 'unspecified')}) marked below_goal")
        if latest_run and dec.get("project_goals"):
            metrics = latest_run.get("metrics") if isinstance(latest_run.get("metrics"), dict) else {}
            for g in dec.get("project_goals") or ():
                parsed_g = parse_goal_constraint(g)
                if not parsed_g:
                    continue
                m_name, op, thresh = parsed_g
                actual = _extract_metric_value(metrics, m_name)
                if actual is not None and not evaluate_goal_constraint(actual, op, thresh):
                    goal_gaps.append(
                        {
                            "metric": m_name,
                            "op": op,
                            "threshold": thresh,
                            "actual": actual,
                            "delta": round(actual - thresh, 6),
                            "run_id": latest_run.get("run_id"),
                        }
                    )

        if goal_gaps or bsf.get("status") == "below_goal":
            state = "below_goal"
            for gg in goal_gaps:
                reasons.append(
                    f"{gg['metric']}={gg['actual']} misses goal {gg['op']} {gg['threshold']} (run {gg['run_id']})"
                )
        elif stale_reasons:
            state = "stale"
            reasons.extend(stale_reasons)
        elif status == "provisional" and res_mode in ("needs_data", "metric_then_human", "auto_by_metric"):
            state = "ready_to_eval"
            reasons.append(f"provisional decision with resolution_mode={res_mode!r}")
        elif status == "provisional":
            state = "provisional"
            reasons.append("provisional human_choice decision")

        intrinsic[did] = {
            "id": did,
            "title": dec.get("title", ""),
            "status": status,
            "resolution_mode": res_mode,
            "eval_ref": eval_ref,
            "owning_nodes": owning_nodes,
            "state": state,
            "reasons": reasons,
            "goal_gaps": goal_gaps,
        }

    # Second pass: promote to blocked_upstream if any upstream extends target is unresolved/below_goal
    unresolved_states = {"provisional", "ready_to_eval", "below_goal", "blocked_upstream"}
    changed = True
    while changed:
        changed = False
        for did, item in intrinsic.items():
            if item["state"] in ("resolved", "stale"):
                continue
            dec = decs_by_id[did]
            blockers = [
                up_id
                for up_id in (dec.get("extends") or ())
                if up_id in intrinsic and intrinsic[up_id]["state"] in unresolved_states
            ]
            if blockers and item["state"] != "blocked_upstream":
                item["state"] = "blocked_upstream"
                item["reasons"].insert(0, f"blocked by upstream decision(s): {', '.join(sorted(blockers))}")
                changed = True

    buckets: Dict[str, List[Dict[str, Any]]] = {
        "blocked_upstream": [],
        "below_goal": [],
        "stale": [],
        "ready_to_eval": [],
        "provisional": [],
        "resolved": [],
    }
    for did in sorted(intrinsic):
        item = intrinsic[did]
        buckets.setdefault(item["state"], []).append(item)

    return {
        "ok": True,
        "node_filter": node_filter,
        "counts": {k: len(v) for k, v in buckets.items()},
        "decisions": [intrinsic[did] for did in sorted(intrinsic)],
        "buckets": buckets,
        "warnings": ledger_warnings,
    }


def analyze_design_maturity(
    root: Path,
    validated: Mapping[str, Any],
    cfg: ProjectConfig,
    *,
    node_filter: Optional[str] = None,
    fail_on_unverified_assumptions: bool = False,
) -> Dict[str, Any]:
    """Compute epistemic design maturity across decisions, evaluators, and `development_track` nodes."""
    decs_by_id: Mapping[str, Mapping[str, Any]] = validated.get("decisions") or {}
    evals_by_id: Mapping[str, Mapping[str, Any]] = validated.get("evals") or {}
    caps_by_id: Mapping[str, Mapping[str, Any]] = validated.get("capabilities") or {}
    nodes_by_id: Mapping[str, Mapping[str, Any]] = validated.get("nodes") or {}

    if node_filter and node_filter not in nodes_by_id:
        raise SpecGuardError(f"Unknown --node {node_filter!r}; valid nodes: {sorted(nodes_by_id)}")

    staleness = analyze_stale_decisions(root, validated, cfg, node_filter=node_filter)
    stale_by_id = {d["id"]: d for d in staleness["decisions"]}

    unverified_accepted: List[Dict[str, Any]] = []
    decision_reports: List[Dict[str, Any]] = []

    for did, dec in sorted(decs_by_id.items()):
        owning_nodes = sorted(_decision_nodes(dec, caps_by_id))
        if node_filter and node_filter not in owning_nodes:
            continue
        ev_refs = [str(r) for r in (dec.get("evidence_refs") or ())]
        assumptions = [r for r in ev_refs if r.startswith("assumption:")]
        estimates = [r for r in ev_refs if r.startswith("estimate:")]
        datasheets = [r for r in ev_refs if r.startswith("datasheet:")]
        non_empirical = [r for r in ev_refs if r.startswith(NON_EMPIRICAL_REF_PREFIXES)]
        empirical = [r for r in ev_refs if r.startswith(("run:", "test:"))]
        eval_ref = dec.get("eval_ref")
        ev = evals_by_id.get(eval_ref) if eval_ref else None
        grounding = ev.get("grounding") if ev else None
        hard_cases = list(ev.get("hard_case_slices") or ()) if ev else []
        open_blocking = [
            {"id": oq.get("id"), "blocking_for": oq.get("blocking_for")}
            for oq in (dec.get("open_questions") or ())
            if oq.get("blocking_for") in ("preprod", "release")
        ]
        st_info = stale_by_id.get(did, {})
        report = {
            "id": did,
            "title": dec.get("title", ""),
            "status": dec.get("status", "provisional"),
            "resolution_mode": dec.get("resolution_mode", "human_choice"),
            "cascade_state": st_info.get("state", "resolved"),
            "owning_nodes": owning_nodes,
            "assumption_refs": assumptions,
            "estimate_refs": estimates,
            "datasheet_refs": datasheets,
            "non_empirical_refs": non_empirical,
            "empirical_refs": empirical,
            "eval_ref": eval_ref,
            "grounding": grounding,
            "hard_case_slices": hard_cases,
            "blocking_open_questions": open_blocking,
        }
        decision_reports.append(report)

        if dec.get("status") == "accepted" and assumptions and not empirical:
            unverified_accepted.append(
                {
                    "id": did,
                    "kind": "assumption_only",
                    "reason": f"accepted decision relies on assumption-only evidence {assumptions}",
                }
            )
        elif dec.get("status") == "accepted" and non_empirical and not empirical:
            unverified_accepted.append(
                {
                    "id": did,
                    "kind": "non_empirical_only",
                    "reason": f"accepted decision relies on non-empirical evidence without run:/test: verification {non_empirical}",
                }
            )
        if (
            dec.get("status") == "accepted"
            and grounding in WEAK_RELEASE_GROUNDING
            and dec.get("resolution_mode") in ("metric_then_human", "auto_by_metric")
        ):
            unverified_accepted.append(
                {
                    "id": did,
                    "kind": "weak_grounding",
                    "reason": f"accepted decision relies on weak evaluator grounding {grounding!r} ({eval_ref})",
                }
            )

    nodes_summary: List[Dict[str, Any]] = []
    for nid, node in sorted(nodes_by_id.items()):
        if node_filter and nid != node_filter:
            continue
        track = str(node.get("development_track") or "engineering")
        node_decs = [d for d in decision_reports if nid in d["owning_nodes"]]
        nodes_summary.append(
            {
                "id": nid,
                "tier": node.get("tier", ""),
                "development_track": track,
                "decision_count": len(node_decs),
                "below_goal_count": sum(1 for d in node_decs if d["cascade_state"] == "below_goal"),
                "stale_count": sum(1 for d in node_decs if d["cascade_state"] == "stale"),
                "assumption_only_count": sum(
                    1 for d in node_decs if d["assumption_refs"] and not d["empirical_refs"]
                ),
                "non_empirical_only_count": sum(
                    1 for d in node_decs if d["non_empirical_refs"] and not d["empirical_refs"]
                ),
            }
        )

    ok = not (fail_on_unverified_assumptions and bool(unverified_accepted))
    return {
        "ok": ok,
        "node_filter": node_filter,
        "probe_dirs": list(cfg.spec.probe_dirs),
        "eval_count": len(evals_by_id),
        "cascade_counts": staleness["counts"],
        "unverified_accepted": unverified_accepted,
        "nodes": nodes_summary,
        "decisions": decision_reports,
    }


def render_stale_decisions_markdown(report: Mapping[str, Any]) -> str:
    lines = ["# SDID Decision Cascade & Staleness Report", ""]
    if report.get("node_filter"):
        lines.append(f"- Node Filter: `{report['node_filter']}`")
    counts = report.get("counts") or {}
    lines.append(
        "- Summary: "
        + ", ".join(f"{k}={counts.get(k, 0)}" for k in ("below_goal", "stale", "blocked_upstream", "ready_to_eval", "provisional", "resolved"))
    )
    lines.append("")
    for bucket_name in ("below_goal", "stale", "blocked_upstream", "ready_to_eval", "provisional", "resolved"):
        items = (report.get("buckets") or {}).get(bucket_name) or []
        if not items:
            continue
        lines.append(f"## `{bucket_name}` ({len(items)})")
        for item in items:
            reason_str = "; ".join(item.get("reasons") or ()) or "ok"
            lines.append(
                f"- **{item['id']}** (`{item['status']}`, mode=`{item['resolution_mode']}`): {item['title']} — {reason_str}"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_design_maturity_markdown(report: Mapping[str, Any]) -> str:
    lines = ["# SDID Epistemic Design Maturity Report", ""]
    if report.get("node_filter"):
        lines.append(f"- Node Filter: `{report['node_filter']}`")
    if report.get("probe_dirs"):
        lines.append(f"- Probe Dirs (Apparatus): `{', '.join(report['probe_dirs'])}`")
    lines.append(f"- Governed Evaluators (`EVAL-*`): `{report.get('eval_count', 0)}`")
    lines.append("")
    lines.append("## Nodes by Development Track")
    for n in report.get("nodes") or ():
        lines.append(
            f"- `{n['id']}` (`track={n['development_track']}`, `tier={n['tier']}`): "
            f"decisions={n['decision_count']}, below_goal={n['below_goal_count']}, "
            f"stale={n['stale_count']}, assumption_only={n['assumption_only_count']}, "
            f"non_empirical_only={n.get('non_empirical_only_count', n['assumption_only_count'])}"
        )
    lines.append("")
    if report.get("unverified_accepted"):
        lines.append("## Unverified Accepted Assumptions")
        for item in report["unverified_accepted"]:
            lines.append(f"- **{item['id']}**: {item['reason']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _evaluate_candidate_improvement(
    cand_metrics: Mapping[str, Any],
    champ_metrics: Optional[Mapping[str, Any]],
    *,
    objective: Optional[str],
    tie_breaker: Optional[str],
    min_margin: float,
    champion_had_goal_gaps: bool,
) -> Tuple[bool, Optional[float]]:
    """Return `(is_improvement, objective_delta)` comparing a goal-passing candidate against champion."""
    if objective:
        parsed_obj = parse_objective_spec(objective)
        if not parsed_obj:
            return False, None
        direction, obj_metric = parsed_obj
        cand_val = _extract_metric_value(cand_metrics, obj_metric)
        if cand_val is None:
            return False, None
        champ_val = _extract_metric_value(champ_metrics, obj_metric) if champ_metrics is not None else None
        if champ_val is None:
            return True, None
        raw_delta = round(cand_val - champ_val, 6)
        gain = (cand_val - champ_val) if direction == "maximize" else (champ_val - cand_val)
        if min_margin > 0.0:
            if gain >= min_margin:
                return True, raw_delta
        elif gain > 0.0:
            return True, raw_delta
        if abs(gain) <= max(min_margin, 1e-12) and tie_breaker:
            parsed_tb = parse_objective_spec(tie_breaker)
            if parsed_tb:
                tb_dir, tb_metric = parsed_tb
                c_tb = _extract_metric_value(cand_metrics, tb_metric)
                b_tb = _extract_metric_value(champ_metrics, tb_metric) if champ_metrics is not None else None
                if c_tb is not None and b_tb is not None:
                    tb_gain = (c_tb - b_tb) if tb_dir == "maximize" else (b_tb - c_tb)
                    if tb_gain > 0.0:
                        return True, raw_delta
        return False, raw_delta
    return bool(champion_had_goal_gaps), None


def analyze_hill_climbing(
    root: Path,
    validated: Mapping[str, Any],
    cfg: ProjectConfig,
    *,
    node_filter: Optional[str] = None,
    stagnation_threshold: int = 5,
    fail_on_goal_gap: bool = False,
) -> Dict[str, Any]:
    """Mechanically evaluate Design Development hill-climbing tracks against configured ledgers."""
    from sdid._ledger_hill_climb import check_selection_metric_alignment, check_warmstart_noop_export
    from sdid._spec_advise import detect_unmined_fp_gap_for_track, row_has_valid_fp_error_audit, track_has_warmstart_runs
    from sdid.split_audit import verify_hard_negative_audit_block, verify_split_audit_block

    if isinstance(stagnation_threshold, bool) or not isinstance(stagnation_threshold, int) or stagnation_threshold < 1:
        raise SpecGuardError(f"stagnation_threshold must be an integer >= 1, got {stagnation_threshold!r}")

    decs_by_id: Mapping[str, Mapping[str, Any]] = validated.get("decisions") or {}
    evals_by_id: Mapping[str, Mapping[str, Any]] = validated.get("evals") or {}
    caps_by_id: Mapping[str, Mapping[str, Any]] = validated.get("capabilities") or {}
    nodes_by_id: Mapping[str, Mapping[str, Any]] = validated.get("nodes") or {}

    if node_filter and node_filter not in nodes_by_id:
        raise SpecGuardError(f"Unknown --node {node_filter!r}; valid nodes: {sorted(nodes_by_id)}")

    ledger_warnings: List[str] = []
    ledger_index = _load_ledger_index(root, cfg, warnings=ledger_warnings)

    tracks: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {
        "total_tracks": 0,
        "meets_goal": 0,
        "below_goal": 0,
        "unverified": 0,
        "ready_to_promote": 0,
        "capacity_wall_warnings": 0,
        "status_contradictions": 0,
        "env_drift_candidates": 0,
        "recall_collapse_candidates": 0,
        "hard_negative_audit_failures": 0,
        "warmstart_noop_warnings": 0,
        "selection_metric_warnings": 0,
        "unmined_fp_gap_advisories": 0,
    }

    for did, dec in sorted(decs_by_id.items()):
        if not (dec.get("eval_ref") or dec.get("project_goals") or dec.get("objective") or dec.get("best_so_far")):
            continue
        owning_nodes = sorted(_decision_nodes(dec, caps_by_id))
        if node_filter and node_filter not in owning_nodes:
            continue

        eval_ref = dec.get("eval_ref")
        ev = evals_by_id.get(eval_ref) if (eval_ref and eval_ref in evals_by_id) else None
        champion_run, track_rows, newer_promoted = _resolve_decision_champion_and_track(dec, ev, ledger_index)

        bsf = dec.get("best_so_far") if isinstance(dec.get("best_so_far"), dict) else {}
        bsf_run_id = str(bsf.get("run_id") or "").strip() or None
        bsf_declared_status = str(bsf.get("status") or "").strip() or None
        objective = dec.get("objective")
        tie_breaker = dec.get("tie_breaker")
        min_margin = float(dec.get("min_margin") or 0.0)
        goals = list(dec.get("project_goals") or ())
        requires_split_audit = bool(ev.get("requires_split_audit")) if ev else False
        requires_hn_audit = bool(ev.get("requires_hard_negative_audit")) if ev else False
        requires_fp_audit = bool(ev.get("requires_fp_error_audit")) if ev else False
        eval_kind = str(ev.get("eval_kind") or "") if ev else None
        reject_noop_warmstart = bool(ev.get("reject_noop_warmstart_export")) if ev else False
        sel_allowlist = list(ev.get("selection_metric_allowlist") or ()) if ev else []
        primary_metric = str(ev.get("primary_metric") or "").strip() if ev else ""
        hn_metrics = list(ev.get("hard_negative_metrics") or ()) if ev else []
        anchor_metrics = list(ev.get("positive_anchor_metrics") or ()) if ev else []
        max_anchor_reg = float(ev.get("max_anchor_regression") or 0.0) if ev else 0.0
        grounding = str(ev.get("grounding") or "") if ev else None
        res_mode = str(dec.get("resolution_mode") or "human_choice")

        target_metrics: List[str] = []
        if primary_metric:
            target_metrics.append(primary_metric)
        parsed_obj_m = parse_objective_spec(objective) if objective else None
        if parsed_obj_m and parsed_obj_m[1] not in target_metrics:
            target_metrics.append(parsed_obj_m[1])
        for g in goals:
            pg = parse_goal_constraint(g)
            if pg and pg[0] not in target_metrics:
                target_metrics.append(pg[0])
        if not target_metrics and ev:
            for mm in ev.get("measures_metrics") or ():
                if str(mm).strip() and str(mm).strip() not in target_metrics:
                    target_metrics.append(str(mm).strip())

        champ_metrics = (
            champion_run.get("metrics")
            if isinstance(champion_run, dict) and isinstance(champion_run.get("metrics"), dict)
            else {}
        )
        champ_goal_gaps: List[Dict[str, Any]] = []
        champ_missing_goals: List[str] = []
        for g in goals:
            parsed_g = parse_goal_constraint(g)
            if not parsed_g:
                continue
            m_name, op, thresh = parsed_g
            actual = _extract_metric_value(champ_metrics, m_name)
            if actual is None:
                champ_missing_goals.append(g)
            elif not evaluate_goal_constraint(actual, op, thresh):
                champ_goal_gaps.append(
                    {
                        "metric": m_name,
                        "op": op,
                        "threshold": thresh,
                        "actual": actual,
                        "delta": round(actual - thresh, 6),
                    }
                )

        champ_world_sha = ""
        if isinstance(champion_run, dict) and isinstance(champion_run.get("env_provenance"), dict):
            champ_world_sha = str(champion_run["env_provenance"].get("env_world_sha256") or "").strip()

        status_contradictions: List[str] = []
        if bsf_declared_status == "meets_goal" and champ_goal_gaps:
            status_contradictions.append(
                f"best_so_far.status='meets_goal' contradicts ledger metrics for "
                f"{champion_run.get('run_id') if champion_run else bsf_run_id}: "
                + "; ".join(f"{gg['metric']}={gg['actual']} misses {gg['op']} {gg['threshold']}" for gg in champ_goal_gaps)
            )
        if (
            bsf_declared_status == "meets_goal"
            and isinstance(champion_run, dict)
            and str(champion_run.get("status") or "").strip() == "rejected_dead_end"
        ):
            status_contradictions.append(
                f"best_so_far.status='meets_goal' cites rejected_dead_end run {champion_run.get('run_id')}"
            )

        champ_idx = -1
        if champion_run is not None:
            champ_rid = str(champion_run.get("run_id") or "").strip()
            for idx, r in enumerate(track_rows):
                if str(r.get("run_id") or "").strip() == champ_rid:
                    champ_idx = idx
        if champion_run is None:
            candidate_slice = list(track_rows)
        elif champ_idx >= 0:
            candidate_slice = track_rows[champ_idx + 1 :]
        else:
            candidate_slice = []

        ready_to_promote: List[Dict[str, Any]] = []
        blocked_candidates: List[Dict[str, Any]] = []
        env_drift_candidates: List[str] = []
        recall_collapse_candidates: List[str] = []
        hn_audit_failures: List[str] = []
        track_warmstart_warnings: List[Dict[str, Any]] = []
        track_selection_warnings: List[Dict[str, Any]] = []
        warmstart_noop_rids: Set[str] = set()
        max_mining_round = 0
        for row in track_rows:
            r_rid = str(row.get("run_id") or "").strip()
            r_status = str(row.get("status") or "").strip()
            hna_r = row.get("hard_negative_audit")
            if isinstance(hna_r, dict):
                mr = hna_r.get("mining_round")
                if isinstance(mr, int) and not isinstance(mr, bool) and mr > max_mining_round:
                    max_mining_round = mr
            if r_status != "rejected_dead_end":
                ws_w, _ws_e = check_warmstart_noop_export(row, row_label=f"{did} run {r_rid!r}")
                if ws_w is not None:
                    track_warmstart_warnings.append(ws_w)
                    warmstart_noop_rids.add(r_rid)
                sel_w = check_selection_metric_alignment(
                    row,
                    target_metrics=target_metrics,
                    selection_metric_allowlist=sel_allowlist,
                    row_label=f"{did} run {r_rid!r}",
                )
                if sel_w is not None:
                    track_selection_warnings.append(sel_w)
        last_improving_offset = -1

        for offset, cand in enumerate(candidate_slice):
            cand_rid = str(cand.get("run_id") or "").strip()
            cand_status = str(cand.get("status") or "").strip()
            if cand_status == "rejected_dead_end":
                continue
            cand_metrics = cand.get("metrics") if isinstance(cand.get("metrics"), dict) else {}

            goals_passed = True
            for g in goals:
                parsed_g = parse_goal_constraint(g)
                if not parsed_g:
                    continue
                m_name, op, thresh = parsed_g
                c_val = _extract_metric_value(cand_metrics, m_name)
                if c_val is None or not evaluate_goal_constraint(c_val, op, thresh):
                    goals_passed = False
                    break
            if not goals_passed:
                continue

            is_imp, obj_delta = _evaluate_candidate_improvement(
                cand_metrics,
                champ_metrics if champion_run is not None else None,
                objective=objective,
                tie_breaker=tie_breaker,
                min_margin=min_margin,
                champion_had_goal_gaps=bool(champ_goal_gaps or champ_missing_goals or champion_run is None),
            )
            if not is_imp:
                continue

            block_reasons: List[str] = []
            cand_env = cand.get("env_provenance") if isinstance(cand.get("env_provenance"), dict) else None
            cand_world_sha = str(cand_env.get("env_world_sha256") or "").strip() if cand_env else ""
            if champ_world_sha and cand_world_sha and cand_world_sha != champ_world_sha:
                block_reasons.append("env_drift")
                env_drift_candidates.append(cand_rid)
            if requires_split_audit:
                sa = cand.get("split_audit")
                if not isinstance(sa, dict) or verify_split_audit_block(sa, require_verified=True):
                    block_reasons.append("missing_or_invalid_split_audit")

            cand_hna = cand.get("hard_negative_audit")
            cand_params = cand.get("params") if isinstance(cand.get("params"), dict) else {}
            is_mined_cand = bool(
                cand_hna is not None
                or cand_params.get("hard_negative_mining") is True
                or (
                    isinstance(cand_params.get("train_negative_fraction"), (int, float))
                    and not isinstance(cand_params.get("train_negative_fraction"), bool)
                    and float(cand_params["train_negative_fraction"]) > 0.0
                )
            )
            if cand_hna is not None:
                if not isinstance(cand_hna, dict) or verify_hard_negative_audit_block(cand_hna, require_verified=True):
                    block_reasons.append("invalid_hard_negative_audit")
                    hn_audit_failures.append(cand_rid)
            elif requires_hn_audit and is_mined_cand:
                block_reasons.append("missing_hard_negative_audit")
                hn_audit_failures.append(cand_rid)

            if anchor_metrics and champion_run is not None:
                regressed_anchors: List[str] = []
                for am in anchor_metrics:
                    champ_a = _extract_metric_value(champ_metrics, am)
                    cand_a = _extract_metric_value(cand_metrics, am)
                    if champ_a is not None and cand_a is not None and (champ_a - cand_a) > max_anchor_reg + 1e-12:
                        regressed_anchors.append(am)
                if regressed_anchors:
                    hn_improved = any(
                        (
                            (champ_h := _extract_metric_value(champ_metrics, hm)) is not None
                            and (cand_h := _extract_metric_value(cand_metrics, hm)) is not None
                            and cand_h < champ_h
                        )
                        for hm in hn_metrics
                    )
                    if hn_improved or is_mined_cand:
                        block_reasons.append("recall_collapse_on_hn_mining")
                        recall_collapse_candidates.append(cand_rid)
                    else:
                        block_reasons.append("positive_anchor_regression")

            if reject_noop_warmstart and cand_rid in warmstart_noop_rids:
                block_reasons.append("warmstart_noop_epoch0")
            if requires_fp_audit and not row_has_valid_fp_error_audit(cand):
                block_reasons.append("missing_or_invalid_fp_error_audit")

            if res_mode == "auto_by_metric" and grounding in WEAK_RELEASE_GROUNDING:
                block_reasons.append("weak_evaluator_grounding")

            cand_summary = {
                "run_id": cand_rid,
                "status": cand_status,
                "objective_delta": obj_delta,
                "block_reasons": block_reasons,
            }
            if block_reasons:
                blocked_candidates.append(cand_summary)
            else:
                ready_to_promote.append(cand_summary)
                last_improving_offset = offset

        if last_improving_offset >= 0:
            trailing_non_improving = len(candidate_slice) - 1 - last_improving_offset
        else:
            trailing_non_improving = len(candidate_slice)
        trailing_rejected = 0
        for r in reversed(track_rows):
            if str(r.get("status") or "").strip() == "rejected_dead_end":
                trailing_rejected += 1
            else:
                break
        if bsf_declared_status == "unverified" and champion_run is None:
            goal_state = "unverified"
        elif champ_goal_gaps or bsf_declared_status == "below_goal":
            goal_state = "below_goal"
        elif champion_run is None and goals:
            goal_state = "unverified"
        else:
            goal_state = "meets_goal"

        actively_climbing = bool(
            goal_state == "below_goal"
            or objective
            or str(dec.get("status") or "provisional") != "accepted"
        )
        capacity_wall_warning = (
            (actively_climbing and trailing_non_improving >= stagnation_threshold)
            or (trailing_rejected >= stagnation_threshold)
        )

        counts["total_tracks"] += 1
        counts[goal_state] += 1
        if ready_to_promote:
            counts["ready_to_promote"] += 1
        if capacity_wall_warning:
            counts["capacity_wall_warnings"] += 1
        if status_contradictions:
            counts["status_contradictions"] += len(status_contradictions)
        counts["env_drift_candidates"] += len(env_drift_candidates)
        counts["recall_collapse_candidates"] += len(recall_collapse_candidates)
        counts["hard_negative_audit_failures"] += len(hn_audit_failures)
        counts["warmstart_noop_warnings"] += len(track_warmstart_warnings)
        counts["selection_metric_warnings"] += len(track_selection_warnings)

        unmined_fp_gap_advisory = detect_unmined_fp_gap_for_track(
            decision_id=did, eval_ref=eval_ref, eval_kind=eval_kind, goal_state=goal_state,
            champ_goal_gaps=champ_goal_gaps, hn_metrics=hn_metrics, champion_run=champion_run,
            candidate_slice=candidate_slice, capacity_wall_warning=capacity_wall_warning,
        )
        if unmined_fp_gap_advisory is not None:
            counts["unmined_fp_gap_advisories"] += 1
        has_warmstart_runs = track_has_warmstart_runs(track_rows)

        tracks.append(
            {
                "decision_id": did,
                "title": dec.get("title", ""),
                "status": dec.get("status", "provisional"),
                "resolution_mode": res_mode,
                "eval_ref": eval_ref,
                "eval_kind": eval_kind,
                "eval_suite": ev.get("eval_suite") if ev else None,
                "grounding": grounding,
                "requires_split_audit": requires_split_audit,
                "requires_hard_negative_audit": requires_hn_audit,
                "requires_fp_error_audit": requires_fp_audit,
                "reject_noop_warmstart_export": reject_noop_warmstart,
                "has_warmstart_runs": has_warmstart_runs,
                "unmined_fp_gap_advisory": unmined_fp_gap_advisory,
                "selection_metric_allowlist": sel_allowlist,
                "hard_negative_metrics": hn_metrics,
                "positive_anchor_metrics": anchor_metrics,
                "max_mining_round": max_mining_round,
                "owning_nodes": owning_nodes,
                "objective": objective,
                "tie_breaker": tie_breaker,
                "min_margin": min_margin,
                "best_so_far_run_id": bsf_run_id,
                "best_so_far_status": bsf_declared_status,
                "champion_run_id": str(champion_run.get("run_id") or "").strip() if champion_run else None,
                "newer_promoted_run_id": str(newer_promoted.get("run_id") or "").strip() if newer_promoted else None,
                "goal_state": goal_state,
                "goal_gaps": champ_goal_gaps,
                "missing_goal_metrics": champ_missing_goals,
                "status_contradictions": status_contradictions,
                "track_run_count": len(track_rows),
                "candidate_runs_after_champion": len(candidate_slice),
                "ready_to_promote_candidates": ready_to_promote,
                "blocked_candidates": blocked_candidates,
                "env_drift_candidates": env_drift_candidates,
                "recall_collapse_candidates": recall_collapse_candidates,
                "hard_negative_audit_failures": hn_audit_failures,
                "warmstart_noop_warnings": track_warmstart_warnings,
                "selection_metric_warnings": track_selection_warnings,
                "trailing_non_improving_streak": trailing_non_improving,
                "trailing_rejected_dead_end_streak": trailing_rejected,
                "capacity_wall_warning": capacity_wall_warning,
            }
        )

    ok = not (fail_on_goal_gap and (counts["below_goal"] > 0 or counts["status_contradictions"] > 0))
    return {
        "ok": ok,
        "node_filter": node_filter,
        "stagnation_threshold": stagnation_threshold,
        "counts": counts,
        "tracks": tracks,
        "warnings": ledger_warnings,
    }


def render_hill_climbing_markdown(report: Mapping[str, Any]) -> str:
    lines = ["# SDID Hill-Climbing & Promotion Readiness Report", ""]
    if report.get("node_filter"):
        lines.append(f"- Node Filter: `{report['node_filter']}`")
    c = report.get("counts") or {}
    lines.append(
        f"- Summary: tracks={c.get('total_tracks', 0)}, meets_goal={c.get('meets_goal', 0)}, "
        f"below_goal={c.get('below_goal', 0)}, unverified={c.get('unverified', 0)}, "
        f"ready_to_promote={c.get('ready_to_promote', 0)}, "
        f"capacity_wall_warnings={c.get('capacity_wall_warnings', 0)}, "
        f"recall_collapse_candidates={c.get('recall_collapse_candidates', 0)}, "
        f"warmstart_noop_warnings={c.get('warmstart_noop_warnings', 0)}, "
        f"selection_metric_warnings={c.get('selection_metric_warnings', 0)}, "
        f"unmined_fp_gap_advisories={c.get('unmined_fp_gap_advisories', 0)}, "
        f"status_contradictions={c.get('status_contradictions', 0)}"
    )
    lines.append("")
    if not report.get("tracks"):
        lines.append("No Design Development hill-climbing tracks (`eval_ref`/`project_goals`/`best_so_far`) configured.")
        return "\n".join(lines).rstrip() + "\n"
    for tr in report["tracks"]:
        flags: List[str] = [f"goal={tr['goal_state']}"]
        if tr.get("ready_to_promote_candidates"):
            rids = ", ".join(x["run_id"] for x in tr["ready_to_promote_candidates"])
            flags.append(f"READY_TO_PROMOTE=[{rids}]")
        if tr.get("capacity_wall_warning"):
            flags.append(f"CAPACITY_WALL(streak={tr['trailing_non_improving_streak']})")
        if tr.get("status_contradictions"):
            flags.append("STATUS_CONTRADICTION")
        lines.append(
            f"- **{tr['decision_id']}** (`{tr.get('eval_ref') or '-'}`, champion=`{tr.get('champion_run_id') or '-'}`): "
            f"{tr['title']} — {'; '.join(flags)}"
        )
        for gap in tr.get("goal_gaps") or ():
            lines.append(
                f"  - Goal gap: `{gap['metric']}`={gap['actual']} misses `{gap['op']} {gap['threshold']}` (delta={gap['delta']})"
            )
        for contradiction in tr.get("status_contradictions") or ():
            lines.append(f"  - Contradiction: {contradiction}")
        for blk in tr.get("blocked_candidates") or ():
            lines.append(f"  - Blocked candidate `{blk['run_id']}`: {', '.join(blk['block_reasons'])}")
        for ws in tr.get("warmstart_noop_warnings") or ():
            lines.append(f"  - Advisory: {ws.get('message') or ws}")
        for sm in tr.get("selection_metric_warnings") or ():
            lines.append(f"  - Advisory: {sm.get('message') or sm}")
        if tr.get("unmined_fp_gap_advisory"):
            lines.append(f"  - Advisory: {tr['unmined_fp_gap_advisory'].get('message')}")
    return "\n".join(lines).rstrip() + "\n"


def _has_substantive_fail_closed_invariants(root: Path, cap_rel: str) -> bool:
    """Return True when a CAP-* markdown doc has substantive content under `## Fail-Closed Invariants`."""
    try:
        cap_path = resolve_inside_root(cap_rel, root, field="cap_path", source="SpecResearchGraduation")
        text = cap_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError, SpecGuardError):
        return True
    lines = text.splitlines()
    start_idx: Optional[int] = None
    for idx, ln in enumerate(lines):
        if ln.strip() == "## Fail-Closed Invariants":
            start_idx = idx + 1
            break
    if start_idx is None:
        return False
    body_lines: List[str] = []
    for ln in lines[start_idx:]:
        if ln.strip().startswith("## "):
            break
        cleaned = ln.strip().lstrip("-* ").strip().rstrip(".").lower()
        if cleaned and cleaned not in ("none", "n/a", "na", "tbd"):
            body_lines.append(cleaned)
    return bool(body_lines)


def _node_owned_caps_and_decs(
    nid: str,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps_by_id: Mapping[str, Mapping[str, Any]],
    decs_by_id: Mapping[str, Mapping[str, Any]],
) -> Tuple[List[str], List[str]]:
    node = nodes_by_id.get(nid) or {}
    cap_ids: Set[str] = set(str(c) for c in (node.get("capabilities") or ()) if str(c).strip())
    for cid, cap in caps_by_id.items():
        if cap.get("owner_node") == nid or nid in (cap.get("owning_nodes") or ()):
            cap_ids.add(cid)
    dec_ids: Set[str] = set()
    for cid in cap_ids:
        cap = caps_by_id.get(cid)
        if cap:
            dec_ids.update(str(d) for d in (cap.get("decisions") or ()) if str(d).strip())
    for did, dec in decs_by_id.items():
        if set(dec.get("capabilities") or ()) & cap_ids:
            dec_ids.add(did)
    return sorted(cap_ids & set(caps_by_id)), sorted(dec_ids & set(decs_by_id))


def _is_under_any_prefix(rel_posix: str, prefixes: Sequence[str]) -> bool:
    norm_rel = strip_leading_dot_slash(rel_posix)
    for raw in prefixes:
        pfx = str(raw or "").replace("\\", "/").strip("/")
        if not pfx:
            continue
        if pfx == "." or norm_rel == pfx or norm_rel.startswith(pfx + "/"):
            return True
    return False


def audit_research_to_engineering_graduation(
    root: Path,
    validated: Mapping[str, Any],
    cfg: ProjectConfig,
    *,
    base_graph_text: Optional[str],
    base_ref: str,
) -> Dict[str, Any]:
    """Fail closed with `[SpecResearchGraduation]` when any node transitions `research -> engineering` without full readiness."""
    if not base_graph_text:
        return {"ok": True, "errors": [], "track_graduations": []}
    try:
        base_graph = json.loads(base_graph_text)
    except (ValueError, json.JSONDecodeError) as exc:
        errors = [
            f"[SpecResearchGraduation] Base system_graph.json at {base_ref} is malformed JSON ({exc}); "
            "cannot verify research -> engineering graduation"
        ]
        return {"ok": False, "errors": errors, "track_graduations": []}
    if not isinstance(base_graph, dict) or not isinstance(base_graph.get("nodes"), list):
        return {"ok": True, "errors": [], "track_graduations": []}

    base_tracks: Dict[str, str] = {}
    for raw_n in base_graph["nodes"]:
        if isinstance(raw_n, dict) and isinstance(raw_n.get("id"), str) and raw_n["id"].strip():
            base_tracks[raw_n["id"].strip()] = str(raw_n.get("development_track") or "engineering").strip()

    nodes_by_id: Mapping[str, Mapping[str, Any]] = validated.get("nodes") or {}
    caps_by_id: Mapping[str, Mapping[str, Any]] = validated.get("capabilities") or {}
    decs_by_id: Mapping[str, Mapping[str, Any]] = validated.get("decisions") or {}
    evals_by_id: Mapping[str, Mapping[str, Any]] = validated.get("evals") or {}

    graduated_nodes = [
        nid
        for nid, node in sorted(nodes_by_id.items())
        if base_tracks.get(nid) == "research"
        and str(node.get("development_track") or "engineering").strip() == "engineering"
    ]
    if not graduated_nodes:
        return {"ok": True, "errors": [], "track_graduations": []}

    staleness = analyze_stale_decisions(root, validated, cfg)
    stale_by_id = {d["id"]: d for d in staleness["decisions"]}

    errors: List[str] = []
    track_graduations: List[Dict[str, Any]] = []

    for nid in graduated_nodes:
        node_errors: List[str] = []
        owned_caps, owned_decs = _node_owned_caps_and_decs(nid, nodes_by_id, caps_by_id, decs_by_id)
        if not owned_caps and not owned_decs:
            node_errors.append(
                f"[SpecResearchGraduation] Node {nid!r} transitioned 'research' -> 'engineering' since {base_ref} "
                "but owns zero CAP-* or DEC-* specifications"
            )

        # Build set of superseded decisions that are cleanly replaced by an accepted decision on this node
        replaced_superseded: Set[str] = set()
        for did in owned_decs:
            dec = decs_by_id[did]
            if str(dec.get("status") or "") == "accepted":
                for sup_id in dec.get("supersedes") or ():
                    replaced_superseded.add(str(sup_id))

        for did in owned_decs:
            dec = decs_by_id[did]
            rel = str(dec.get("path") or did)
            status = str(dec.get("status") or "provisional")
            if status == "superseded" and did in replaced_superseded:
                continue
            if status != "accepted":
                node_errors.append(
                    f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                    f"owned decision {did} ({rel}) has status={status!r} (must be 'accepted')"
                )

            open_blocking = [
                str(oq.get("id") or "open_question")
                for oq in (dec.get("open_questions") or ())
                if str(oq.get("blocking_for") or "") in ("preprod", "release")
            ]
            if open_blocking:
                node_errors.append(
                    f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                    f"owned decision {did} ({rel}) has blocking open_questions {open_blocking}"
                )

            st_info = stale_by_id.get(did, {})
            cascade_state = str(st_info.get("state") or "resolved")
            if cascade_state != "resolved":
                reason_summary = "; ".join(st_info.get("reasons") or ()) or cascade_state
                node_errors.append(
                    f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                    f"owned decision {did} ({rel}) is in cascade state {cascade_state!r} ({reason_summary})"
                )

            ev_refs = [str(r) for r in (dec.get("evidence_refs") or ())]
            non_empirical = [r for r in ev_refs if r.startswith(NON_EMPIRICAL_REF_PREFIXES)]
            empirical = [r for r in ev_refs if r.startswith(("run:", "test:"))]
            if non_empirical and not empirical:
                node_errors.append(
                    f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                    f"owned decision {did} ({rel}) relies on non-empirical evidence without run:/test: verification {non_empirical}"
                )

            eval_ref = dec.get("eval_ref")
            if eval_ref and eval_ref in evals_by_id:
                grounding = str(evals_by_id[eval_ref].get("grounding") or "")
                if grounding in WEAK_RELEASE_GROUNDING:
                    node_errors.append(
                        f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                        f"owned decision {did} ({rel}) relies on weak evaluator grounding {grounding!r} ({eval_ref})"
                    )

            vtests = list(dec.get("verification_tests") or ())
            if not vtests:
                node_errors.append(
                    f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                    f"owned decision {did} ({rel}) requires non-empty existing 'verification_tests'"
                )
            else:
                validate_verification_test_refs(
                    vtests,
                    repo_root=root,
                    rel=rel,
                    prefix="[SpecResearchGraduation]",
                    field="verification_tests",
                    errors=node_errors,
                )

            neg_vtests = list(dec.get("negative_verification_tests") or ())
            if dec.get("anti_specs") and not neg_vtests:
                node_errors.append(
                    f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                    f"owned decision {did} ({rel}) declares anti_specs and requires non-empty 'negative_verification_tests'"
                )
            if neg_vtests:
                validate_verification_test_refs(
                    neg_vtests,
                    repo_root=root,
                    rel=rel,
                    prefix="[SpecResearchGraduation]",
                    field="negative_verification_tests",
                    errors=node_errors,
                    require_node_id=True,
                    require_negative_assertion=True,
                )

        for cid in owned_caps:
            cap = caps_by_id[cid]
            rel = str(cap.get("path") or cid)
            vtests = list(cap.get("verification_tests") or ())
            if not vtests:
                node_errors.append(
                    f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                    f"owned capability {cid} ({rel}) requires non-empty existing 'verification_tests'"
                )
            else:
                validate_verification_test_refs(
                    vtests,
                    repo_root=root,
                    rel=rel,
                    prefix="[SpecResearchGraduation]",
                    field="verification_tests",
                    errors=node_errors,
                )

            neg_vtests = list(cap.get("negative_verification_tests") or ())
            needs_neg = bool(cap.get("anti_specs")) or _has_substantive_fail_closed_invariants(root, rel)
            if needs_neg and not neg_vtests:
                node_errors.append(
                    f"[SpecResearchGraduation] Node {nid!r} cannot graduate 'research' -> 'engineering': "
                    f"owned capability {cid} ({rel}) declares Fail-Closed Invariants / anti_specs and requires "
                    "non-empty 'negative_verification_tests'"
                )
            if neg_vtests:
                validate_verification_test_refs(
                    neg_vtests,
                    repo_root=root,
                    rel=rel,
                    prefix="[SpecResearchGraduation]",
                    field="negative_verification_tests",
                    errors=node_errors,
                    require_node_id=True,
                    require_negative_assertion=True,
                )

        errors.extend(node_errors)
        track_graduations.append(
            {
                "node_id": nid,
                "from_track": "research",
                "to_track": "engineering",
                "owned_capabilities": owned_caps,
                "owned_decisions": owned_decs,
                "ok": not node_errors,
            }
        )

    return {
        "ok": not errors,
        "errors": errors,
        "track_graduations": track_graduations,
    }


def audit_probe_to_production_distillation(
    root: Path,
    validated: Mapping[str, Any],
    cfg: ProjectConfig,
    *,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
) -> List[str]:
    """Fail closed with `[SpecDistillationGoalGap]` when new `strict_src_dirs` modules land while linked `EVAL-*`/`project_goals` are unmet or unverified."""
    probe_dirs = tuple(getattr(cfg.spec, "probe_dirs", ()))
    strict_prefixes = tuple(str(d).replace("\\", "/").strip("/") for d in cfg.rule0.strict_src_dirs if str(d).strip())
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    if not strict_prefixes:
        return []

    nodes_by_id: Mapping[str, Mapping[str, Any]] = validated.get("nodes") or {}
    caps_by_id: Mapping[str, Mapping[str, Any]] = validated.get("capabilities") or {}
    decs_by_id: Mapping[str, Mapping[str, Any]] = validated.get("decisions") or {}
    evals_by_id: Mapping[str, Mapping[str, Any]] = validated.get("evals") or {}

    # Fast exit for classic SDID repos with zero Design Development decisions
    has_dd_dec = any(
        bool(d.get("project_goals") or d.get("eval_ref") or d.get("best_so_far"))
        for d in decs_by_id.values()
    )
    if not has_dd_dec:
        return []

    diff_touches_probe = bool(probe_dirs) and any(
        _is_under_any_prefix(new_p, probe_dirs) or (old_p is not None and _is_under_any_prefix(old_p, probe_dirs))
        for _st, old_p, new_p in diff_entries
    )

    candidate_new_modules: List[Tuple[str, bool]] = []
    for status, old_p, new_p in diff_entries:
        if status == "D":
            continue
        norm_new = new_p.replace("\\", "/")
        if Path(norm_new).suffix.lower() not in source_exts:
            continue
        if any(match_module_glob(norm_new, pat) for pat in ignore_globs):
            continue
        if not _is_under_any_prefix(norm_new, strict_prefixes):
            continue
        from_probe = bool(probe_dirs and old_p is not None and _is_under_any_prefix(old_p, probe_dirs))
        is_new_in_strict = status == "A" or (
            status.startswith(("R", "C"))
            and (old_p is None or not _is_under_any_prefix(old_p, strict_prefixes))
        )
        if is_new_in_strict or from_probe:
            candidate_new_modules.append((norm_new, from_probe or diff_touches_probe))

    if not candidate_new_modules:
        return []

    node_globs = {
        nid: tuple(n.get("module_globs") or ())
        for nid, n in sorted(nodes_by_id.items())
        if n.get("module_globs")
    }
    staleness = analyze_stale_decisions(root, validated, cfg)
    stale_by_id = {d["id"]: d for d in staleness["decisions"]}
    ledger_errors: List[str] = []
    ledger_index = _load_ledger_index(root, cfg, warnings=ledger_errors)

    violations: List[str] = list(ledger_errors)
    checked_pairs: Set[Tuple[str, str]] = set()
    for rel_p, probe_related in candidate_new_modules:
        owning_nodes = sorted(
            nid for nid, globs in node_globs.items() if any(match_module_glob(rel_p, g) for g in globs)
        )
        for nid in owning_nodes:
            track = str(nodes_by_id[nid].get("development_track") or "engineering").strip()
            # Gate engineering-track nodes whenever probe_dirs or DD goals are active,
            # and gate research-track nodes whenever the diff directly distills/co-modifies probe_dirs.
            if track == "research" and not probe_related:
                continue
            _caps, owned_decs = _node_owned_caps_and_decs(nid, nodes_by_id, caps_by_id, decs_by_id)
            for did in owned_decs:
                if (rel_p, did) in checked_pairs:
                    continue
                checked_pairs.add((rel_p, did))
                dec = decs_by_id[did]
                if not (dec.get("project_goals") or dec.get("eval_ref") or dec.get("best_so_far")):
                    continue
                status = str(dec.get("status") or "provisional")
                st_info = stale_by_id.get(did, {})
                cascade_state = str(st_info.get("state") or "resolved")
                bsf = dec.get("best_so_far") if isinstance(dec.get("best_so_far"), dict) else {}
                bsf_status = str(bsf.get("status") or "").strip()
                regime_grad = dec.get("regime_graduation") or ()
                has_graduated_regime = any(
                    isinstance(r, Mapping) and str(r.get("status") or "") == "graduated"
                    for r in regime_grad
                )

                if cascade_state == "below_goal":
                    if not (status == "accepted" and has_graduated_regime):
                        reasons = "; ".join(st_info.get("reasons") or ()) or "below_goal"
                        violations.append(
                            f"[SpecDistillationGoalGap] {rel_p} (node {nid!r}) cannot land in strict_src_dirs "
                            f"while linked decision {did} is 'below_goal' ({reasons})"
                        )
                elif cascade_state in ("stale", "blocked_upstream"):
                    reasons = "; ".join(st_info.get("reasons") or ()) or cascade_state
                    violations.append(
                        f"[SpecDistillationGoalGap] {rel_p} (node {nid!r}) cannot land in strict_src_dirs "
                        f"while linked decision {did} is {cascade_state!r} ({reasons})"
                    )
                elif bsf_status == "unverified":
                    violations.append(
                        f"[SpecDistillationGoalGap] {rel_p} (node {nid!r}) cannot land in strict_src_dirs "
                        f"while linked decision {did} has best_so_far.status='unverified'"
                    )
                elif dec.get("project_goals") and status != "accepted":
                    # Check whether an active champion ledger run exists and satisfies every project_goal metric
                    eval_ref = dec.get("eval_ref")
                    ev = evals_by_id.get(eval_ref) if eval_ref else None
                    latest_run, _tr_rows, _np_run = _resolve_decision_champion_and_track(dec, ev, ledger_index)
                    metrics = (
                        latest_run.get("metrics")
                        if isinstance(latest_run, dict) and isinstance(latest_run.get("metrics"), dict)
                        else {}
                    )
                    unverified_goals: List[str] = []
                    for g in dec.get("project_goals") or ():
                        parsed_g = parse_goal_constraint(g)
                        if not parsed_g:
                            continue
                        m_name, op, thresh = parsed_g
                        val = _extract_metric_value(metrics, m_name)
                        if val is None or not evaluate_goal_constraint(val, op, thresh):
                            unverified_goals.append(g)
                    if unverified_goals:
                        violations.append(
                            f"[SpecDistillationGoalGap] {rel_p} (node {nid!r}) cannot land in strict_src_dirs "
                            f"while linked decision {did} ({status!r}) has unverified/unmet project_goals {unverified_goals}"
                        )

                eval_ref = dec.get("eval_ref")
                if eval_ref and eval_ref in evals_by_id:
                    grounding = str(evals_by_id[eval_ref].get("grounding") or "")
                    if grounding in WEAK_RELEASE_GROUNDING:
                        violations.append(
                            f"[SpecDistillationGoalGap] {rel_p} (node {nid!r}) cannot land in strict_src_dirs "
                            f"while linked decision {did} relies on weak evaluator grounding {grounding!r} ({eval_ref})"
                        )

    return violations
