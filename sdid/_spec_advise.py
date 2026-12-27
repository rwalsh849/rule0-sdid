"""Proactive read-only SDID `--advise` helpers and `EVAL-*` FP error-audit validation (`#59`, `#60`).

Pure Python standard library (`0s` startup). Owned by `spec_engine`.
"""

from __future__ import annotations

import glob
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._ledger_hill_climb import inspect_run_training_provenance
from sdid._spec_brownfield import match_module_glob
from sdid._spec_numeric import load_numeric_audit_ratchet
from sdid._spec_yaml import SpecGuardError, resolve_inside_root
from sdid.config import ProjectConfig
from sdid.split_audit import verify_hard_negative_audit_block

_FP_PRECISION_TOKENS: frozenset[str] = frozenset(
    {
        "fp",
        "fpi",
        "fpr",
        "far",
        "froc",
        "precision",
    }
)
_FP_PRECISION_SUBSTRINGS: Tuple[str, ...] = (
    "false_positive",
    "false_alarm",
    "fp_per",
    "fp100",
    "fp_100",
    "precision_at",
)
_P_AT_METRIC_RE = re.compile(r"(?:^|_)p_at(?:_|\d|$)")
_GOAL_METRIC_RE = re.compile(
    r"^\s*([A-Za-z][A-Za-z0-9_.-]*)\s*(?:>=|<=|>|<)\s*[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?\s*$"
)
_HOLDOUT_SPLIT_TOKENS: frozenset[str] = frozenset(
    {
        "test",
        "holdout",
        "locked_holdout",
        "locked_test",
        "testset",
        "eval_holdout",
        "test_holdout",
    }
)
_WILDCARD_CHARS: Tuple[str, ...] = ("*", "?", "[")


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _ratchet_entry_file_path(entry: str) -> str:
    head = str(entry).split("#", 1)[0].strip().replace("\\", "/")
    if ":" in head:
        left, right = head.rsplit(":", 1)
        if right.isdigit():
            head = left
    return head


def is_fp_or_precision_metric(metric_name: str) -> bool:
    """Return True when ``metric_name`` represents a false-positive or precision operational metric."""
    norm = re.sub(r"[^a-z0-9]+", "_", str(metric_name or "").strip().lower()).strip("_")
    if not norm:
        return False
    if any(sub in norm for sub in _FP_PRECISION_SUBSTRINGS):
        return True
    if _P_AT_METRIC_RE.search(norm):
        return True
    tokens = set(norm.split("_"))
    return bool(tokens & _FP_PRECISION_TOKENS)


def advise_numeric_ratchet_burndown(
    repo_root: Path,
    config: ProjectConfig,
) -> Optional[Dict[str, Any]]:
    """Emit `sdid_numeric_ratchet_burndown` when active `numeric_audit_ratchet` allowlists are non-empty (`#59`)."""
    ratchet_rel = getattr(config.spec, "numeric_audit_ratchet", None)
    enforce_bounds = bool(getattr(config.spec, "enforce_numeric_bounds", False))
    enforce_units = bool(getattr(config.spec, "enforce_si_units", False))
    if not ratchet_rel or not str(ratchet_rel).strip() or (not enforce_bounds and not enforce_units):
        return None

    root = Path(repo_root).resolve()
    try:
        rp = resolve_inside_root(str(ratchet_rel), root, field="spec.numeric_audit_ratchet", source="on_advise")
    except SpecGuardError:
        return None
    if not rp.is_file() or _is_symlink_or_junction(rp):
        return None

    parse_errors: List[str] = []
    bounds_allow, units_allow = load_numeric_audit_ratchet(root, str(ratchet_rel), parse_errors)
    if parse_errors:
        sys.stderr.write(f"WARNING: skipping numeric ratchet burndown advisory due to ratchet parse errors: {parse_errors[0]}\n")
        return None

    active_bounds = bounds_allow if enforce_bounds else set()
    active_units = units_allow if enforce_units else set()
    if not active_bounds and not active_units:
        return None

    units_schema_count = sum(1 for e in active_units if _ratchet_entry_file_path(e).endswith(".schema.json"))
    units_markdown_count = len(active_units) - units_schema_count

    per_file_counts: Dict[str, int] = {}
    for entry in (*active_bounds, *active_units):
        fpath = _ratchet_entry_file_path(entry)
        if fpath:
            per_file_counts[fpath] = per_file_counts.get(fpath, 0) + 1

    top_files = [
        {"file": fpath, "count": cnt}
        for fpath, cnt in sorted(per_file_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    ]
    top_preview = ", ".join(f"{item['file']} ({item['count']})" for item in top_files[:3])
    ratchet_rel_posix = rp.relative_to(root).as_posix()

    return {
        "id": "sdid_numeric_ratchet_burndown",
        "level": 2,
        "priority": "medium",
        "priority_rank": 34,
        "category": "actionable_followup",
        "reason": (
            f"Active `numeric_audit_ratchet` (`{ratchet_rel_posix}`) still holds "
            f"{len(active_bounds)} bounds_allowlist and {len(active_units)} units_allowlist entry(ies) "
            f"(schema={units_schema_count}, markdown={units_markdown_count}) across {len(per_file_counts)} file(s)"
            + (f" (top: {top_preview})." if top_preview else ".")
        ),
        "suggestion": (
            "Add explicit `[min, max]` bounds and SI units to the ratcheted schema/spec entries and "
            "burn both `bounds_allowlist` and `units_allowlist` down to `[]`."
        ),
        "ratchet_file": ratchet_rel_posix,
        "bounds_allowlist_count": len(active_bounds),
        "units_allowlist_count": len(active_units),
        "units_schema_count": units_schema_count,
        "units_markdown_count": units_markdown_count,
        "file_count": len(per_file_counts),
        "top_files": top_files,
    }


def _is_wildcard_glob(pattern: str) -> bool:
    return any(ch in pattern for ch in _WILDCARD_CHARS)


def advise_unmapped_sibling_modules(
    repo_root: Path,
    config: ProjectConfig,
) -> Optional[Dict[str, Any]]:
    """Emit `sdid_unmapped_sibling_modules` for unmapped sibling source files in partially-enumerated graph dirs (`#59`)."""
    root = Path(repo_root).resolve()
    try:
        spec_dir = resolve_inside_root(config.spec.spec_dir, root, field="spec.spec_dir", source="on_advise")
    except SpecGuardError:
        return None
    graph_path = spec_dir / "architecture" / "system_graph.json"
    if not graph_path.is_file() or _is_symlink_or_junction(graph_path):
        return None
    try:
        graph_doc = json.loads(graph_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: skipping unmapped-sibling advisory due to unreadable {graph_path.name}: {exc}\n")
        return None
    nodes = graph_doc.get("nodes") if isinstance(graph_doc, Mapping) else None
    if not isinstance(nodes, list):
        return None

    source_exts = {str(ext).strip().lower() for ext in config.spec.source_extensions if str(ext).strip()}
    if not source_exts:
        return None
    ignore_globs = tuple(str(g).strip() for g in config.spec.module_coverage_ignore_globs if str(g).strip())
    skip_dirs = set(config.rule0.skip_dirs)

    all_globs: List[str] = []
    wildcard_globs: List[str] = []
    # Map directory -> {node_id: set_of_explicit_concrete_files}
    dir_node_concrete: Dict[str, Dict[str, Set[str]]] = {}

    for node in nodes:
        if not isinstance(node, Mapping):
            continue
        nid = str(node.get("id") or "").strip()
        globs = node.get("module_globs")
        if not nid or not isinstance(globs, list):
            continue
        for raw_g in globs:
            if not isinstance(raw_g, str) or not raw_g.strip():
                continue
            g = raw_g.strip().replace("\\", "/")
            while g.startswith("./"):
                g = g[2:]
            all_globs.append(g)
            if _is_wildcard_glob(g):
                wildcard_globs.append(g)
                continue
            p = PurePosixPath(g)
            if p.suffix.lower() not in source_exts:
                continue
            parent_dir = "" if str(p.parent) in ("", ".") else p.parent.as_posix()
            dir_node_concrete.setdefault(parent_dir, {}).setdefault(nid, set()).add(g)

    unmapped_siblings: List[Dict[str, Any]] = []
    for dir_rel in sorted(dir_node_concrete):
        candidate_nodes = sorted(
            nid for nid, files_set in dir_node_concrete[dir_rel].items() if len(files_set) >= 2
        )
        if not candidate_nodes:
            continue
        # Pre-compute wildcard coverage per extension so polyglot repos don't hide unmapped siblings of other extensions
        wildcard_covered_exts: Set[str] = set()
        for ext in sorted(source_exts):
            probe = f"{dir_rel}/__rule0_sibling_probe__{ext}" if dir_rel else f"__rule0_sibling_probe__{ext}"
            if any(match_module_glob(probe, wg) for wg in wildcard_globs):
                wildcard_covered_exts.add(ext)
        if wildcard_covered_exts >= source_exts:
            continue

        target_dir = (root / dir_rel) if dir_rel else root
        if _is_symlink_or_junction(target_dir) or not target_dir.is_dir():
            continue
        resolved_dir = target_dir.resolve()
        if not resolved_dir.is_relative_to(root):
            continue
        if dir_rel and any(part in skip_dirs for part in PurePosixPath(dir_rel).parts):
            continue

        try:
            entries = sorted(resolved_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for child in entries:
            if _is_symlink_or_junction(child) or not child.is_file():
                continue
            ext_low = child.suffix.lower()
            if ext_low not in source_exts or ext_low in wildcard_covered_exts:
                continue
            resolved_child = child.resolve()
            if not resolved_child.is_relative_to(root):
                continue
            rel_posix = resolved_child.relative_to(root).as_posix()
            if any(part in skip_dirs for part in PurePosixPath(rel_posix).parts):
                continue
            if any(match_module_glob(rel_posix, ig) for ig in ignore_globs):
                continue
            if any(match_module_glob(rel_posix, g) for g in all_globs):
                continue
            unmapped_siblings.append(
                {
                    "file": rel_posix,
                    "directory": dir_rel or ".",
                    "candidate_nodes": candidate_nodes,
                }
            )

    if not unmapped_siblings:
        return None

    unmapped_siblings.sort(key=lambda item: str(item["file"]))
    sample = ", ".join(
        f"{item['file']} (-> {'/'.join(item['candidate_nodes'])})" for item in unmapped_siblings[:5]
    )
    if len(unmapped_siblings) > 5:
        sample += f" (+{len(unmapped_siblings) - 5} more)"

    return {
        "id": "sdid_unmapped_sibling_modules",
        "level": 2,
        "priority": "medium" if len(unmapped_siblings) >= 3 else "low",
        "priority_rank": 37,
        "category": "actionable_followup",
        "reason": (
            f"{len(unmapped_siblings)} unmapped sibling source file(s) found in partially-enumerated "
            f"`system_graph.json` directory(ies): {sample}."
        ),
        "suggestion": (
            "Register the unmapped sibling file(s) in `spec/architecture/system_graph.json` under the "
            "candidate owning node(s) (or adopt a wildcard glob) so `sdid spec --context-for` resolves them."
        ),
        "unmapped_siblings": unmapped_siblings,
    }


def _extract_fp_error_audit_payloads(row: Mapping[str, Any]) -> List[Tuple[str, Any]]:
    found: List[Tuple[str, Any]] = []
    for key in ("fp_audit_summary", "fp_error_audit"):
        if key in row and row[key] is not None:
            found.append((key, row[key]))
    artifacts = row.get("artifacts")
    if isinstance(artifacts, Mapping):
        for key in ("fp_audit_summary", "fp_error_audit"):
            if key in artifacts and artifacts[key] is not None:
                found.append((f"artifacts.{key}", artifacts[key]))
    return found


def _split_name_touches_holdout(raw_split: str) -> bool:
    norm = re.sub(r"[^a-z0-9]+", "_", str(raw_split or "").strip().lower()).strip("_")
    if not norm:
        return False
    if norm in _HOLDOUT_SPLIT_TOKENS:
        return True
    tokens = set(norm.split("_"))
    return bool(tokens & {"holdout", "test", "testset"})


def validate_fp_error_audit_block(
    row: Mapping[str, Any],
    *,
    row_label: str = "",
) -> List[str]:
    """Validate optional train/val-only FP failure-mode summary artifact on a promoted ledger row (`#60`)."""
    rid = str(row.get("run_id") or "").strip()
    ctx = row_label or (f"run {rid!r}" if rid else "ledger row")
    payloads = _extract_fp_error_audit_payloads(row)
    if not payloads:
        return [
            f"[EvalFPErrorAuditMissing] {ctx}: requires a train/val-only FP failure-mode summary "
            "(`fp_audit_summary` or `fp_error_audit`) without touching locked holdouts"
        ]
    errors: List[str] = []
    for field_label, payload in payloads:
        if isinstance(payload, str):
            clean = payload.strip()
            if not clean:
                errors.append(f"[EvalFPErrorAuditInvalid] {ctx}: `{field_label}` string must be non-empty")
            elif _split_name_touches_holdout(clean):
                errors.append(
                    f"[EvalFPErrorAuditHoldoutLeak] {ctx}: `{field_label}`={clean!r} "
                    "references a locked holdout/test split; FP error audits must use train/val splits only"
                )
            continue
        if isinstance(payload, Mapping):
            if not payload:
                errors.append(f"[EvalFPErrorAuditInvalid] {ctx}: `{field_label}` mapping must be non-empty")
                continue
            for split_key in ("split", "eval_split", "source_split", "mined_source_split"):
                if split_key not in payload or payload[split_key] is None:
                    continue
                raw_sp = payload[split_key]
                if not isinstance(raw_sp, str) or not raw_sp.strip():
                    errors.append(
                        f"[EvalFPErrorAuditInvalid] {ctx}: `{field_label}.{split_key}` must be a non-empty string, "
                        f"got {type(raw_sp).__name__}"
                    )
                elif _split_name_touches_holdout(raw_sp):
                    errors.append(
                        f"[EvalFPErrorAuditHoldoutLeak] {ctx}: `{field_label}.{split_key}`={raw_sp!r} "
                        "references a locked holdout/test split; FP error audits must use train/val splits only"
                    )
            if "splits" in payload and payload["splits"] is not None:
                raw_splits = payload["splits"]
                if not isinstance(raw_splits, (list, tuple)) or not raw_splits:
                    errors.append(
                        f"[EvalFPErrorAuditInvalid] {ctx}: `{field_label}.splits` must be a non-empty list of strings, "
                        f"got {type(raw_splits).__name__}"
                    )
                else:
                    for sp in raw_splits:
                        if not isinstance(sp, str) or not sp.strip():
                            errors.append(
                                f"[EvalFPErrorAuditInvalid] {ctx}: `{field_label}.splits` entries must be non-empty strings"
                            )
                        elif _split_name_touches_holdout(sp):
                            errors.append(
                                f"[EvalFPErrorAuditHoldoutLeak] {ctx}: `{field_label}.splits` entry {sp!r} "
                                "references a locked holdout/test split; FP error audits must use train/val splits only"
                            )
            continue
        errors.append(
            f"[EvalFPErrorAuditInvalid] {ctx}: `{field_label}` must be a non-empty mapping or string, "
            f"got {type(payload).__name__}"
        )
    return errors


def row_has_valid_fp_error_audit(row: Mapping[str, Any]) -> bool:
    return not validate_fp_error_audit_block(row)


def validate_eval_fp_error_audits(
    root: Path,
    decs_by_id: Mapping[str, Mapping[str, Any]],
    evals_by_id: Mapping[str, Mapping[str, Any]],
    cfg: ProjectConfig,
    errors: List[str],
    *,
    explicit_ledger_files: Optional[Sequence[Path]] = None,
) -> None:
    """Fail closed in `sdid spec --check` for promoted runs under `EVAL-*` with `requires_fp_error_audit: true` (`#60`)."""
    gated_evals = {eid: ev for eid, ev in sorted(evals_by_id.items()) if ev.get("requires_fp_error_audit") is True}
    if not gated_evals:
        return

    from sdid.ledger import load_ledger_entries

    root_res = Path(root).resolve()
    candidates: List[Path] = []
    seen: Set[Path] = set()

    def _add_confined(cand: Path) -> None:
        if _is_symlink_or_junction(cand):
            return
        try:
            resolved = cand.resolve()
        except OSError:
            return
        if not resolved.is_relative_to(root_res):
            return
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            candidates.append(resolved)

    for extra in explicit_ledger_files or ():
        _add_confined(Path(extra))
    raw_paths = list(cfg.spec.ledger_paths)
    if cfg.ledger.default_ledger_relpath:
        raw_paths.append(cfg.ledger.default_ledger_relpath)
    for raw in raw_paths:
        raw_str = str(raw or "").strip()
        if not raw_str:
            continue
        if any(ch in raw_str for ch in ("*", "?", "[")):
            if Path(raw_str).is_absolute():
                for match_str in sorted(glob.glob(raw_str, recursive=True)):
                    _add_confined(Path(match_str))
            else:
                for fp in sorted(root_res.glob(raw_str)):
                    _add_confined(fp)
        else:
            try:
                fp = resolve_inside_root(raw_str, root_res, field="spec.ledger_paths", source="validate_eval_fp_error_audits")
            except SpecGuardError:
                continue
            _add_confined(fp)

    by_run_id: Dict[str, Dict[str, Any]] = {}
    rows_by_suite: Dict[str, List[Dict[str, Any]]] = {}
    rows_by_phase: Dict[str, List[Dict[str, Any]]] = {}
    for lp in candidates:
        try:
            rows = load_ledger_entries(lp)
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"[SpecLedgerUnreadable] {lp.name}: unreadable or corrupt ledger ({exc})")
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
            if str(row.get("status") or "").strip() != "promoted":
                continue
            rid = str(row.get("run_id") or "").strip()
            errors.extend(validate_fp_error_audit_block(row, row_label=f"{eid} ({ev['path']}) run {rid!r}"))


def detect_unmined_fp_gap_for_track(
    *,
    decision_id: str,
    eval_ref: Optional[str],
    eval_kind: Optional[str],
    goal_state: str,
    champ_goal_gaps: Sequence[Mapping[str, Any]],
    hn_metrics: Sequence[str],
    champion_run: Optional[Mapping[str, Any]],
    candidate_slice: Sequence[Mapping[str, Any]],
    capacity_wall_warning: bool,
) -> Optional[Dict[str, Any]]:
    """Detect below-goal `ml_dataset` tracks with an unmined FP/precision gap (`#60`)."""
    if eval_kind != "ml_dataset" or goal_state != "below_goal":
        return None
    # Respect ML_HILL_CLIMBING.md §6 multi-round capacity-wall stop rule
    if capacity_wall_warning:
        return None

    hn_set = set(hn_metrics)
    fp_gaps = [
        dict(gap)
        for gap in champ_goal_gaps
        if str(gap.get("metric") or "") in hn_set or is_fp_or_precision_metric(str(gap.get("metric") or ""))
    ]
    if not fp_gaps:
        return None

    champion_mining_round = 0
    if isinstance(champion_run, Mapping):
        hna = champion_run.get("hard_negative_audit")
        if isinstance(hna, Mapping):
            mr = hna.get("mining_round")
            if isinstance(mr, int) and not isinstance(mr, bool) and mr > 0:
                champion_mining_round = mr

    # Suppress only if a subsequent verified mining round has been logged after the current champion
    for cand in candidate_slice:
        hna_c = cand.get("hard_negative_audit")
        if isinstance(hna_c, Mapping):
            mr_c = hna_c.get("mining_round")
            if (
                isinstance(mr_c, int)
                and not isinstance(mr_c, bool)
                and mr_c > champion_mining_round
                and not verify_hard_negative_audit_block(hna_c, require_verified=True)
            ):
                return None

    champ_rid = str(champion_run.get("run_id") or "").strip() if isinstance(champion_run, Mapping) else None
    gap_metrics_str = ", ".join(str(g.get("metric") or "") for g in fp_gaps)
    return {
        "code": "ML_UNMINED_FP_GAP",
        "decision_id": decision_id,
        "eval_ref": eval_ref,
        "champion_run_id": champ_rid,
        "champion_mining_round": champion_mining_round,
        "fp_goal_gaps": fp_gaps,
        "message": (
            f"[ML_UNMINED_FP_GAP] {decision_id} ({eval_ref or '-'}): champion `{champ_rid or '-'}` is `below_goal` "
            f"on FP/precision metric(s) [{gap_metrics_str}] with mining_round={champion_mining_round} and no "
            "follow-up mining round logged; run a train/val-only FP error breakdown and evaluate a calibrated "
            "train-only hard-negative mining round (`ML_HILL_CLIMBING.md` §6)."
        ),
    }


def track_has_warmstart_runs(track_rows: Sequence[Mapping[str, Any]]) -> bool:
    for row in track_rows:
        prov, errs = inspect_run_training_provenance(row)
        if not errs and prov.get("pretrain_weights"):
            return True
    return False


def advise_ml_eval_gates_and_fp_gaps(
    hc_report: Mapping[str, Any],
    validated: Mapping[str, Any],
) -> List[Dict[str, Any]]:
    """Build `sdid_ml_unmined_fp_gap` and `sdid_eval_missing_warmstart_or_selection_gate` advisories (`#60`)."""
    recommendations: List[Dict[str, Any]] = []
    tracks = hc_report.get("tracks") or ()
    evals_by_id: Mapping[str, Mapping[str, Any]] = validated.get("evals") or {}
    decs_by_id: Mapping[str, Mapping[str, Any]] = validated.get("decisions") or {}

    unmined_tracks = [t for t in tracks if t.get("unmined_fp_gap_advisory")]
    if unmined_tracks:
        summary = ", ".join(
            f"{t['decision_id']} ({', '.join(g['metric'] for g in t['unmined_fp_gap_advisory']['fp_goal_gaps'])})"
            for t in unmined_tracks[:3]
        )
        if len(unmined_tracks) > 3:
            summary += f" (+{len(unmined_tracks) - 3} more)"
        recommendations.append(
            {
                "id": "sdid_ml_unmined_fp_gap",
                "level": 2,
                "priority": "medium",
                "priority_rank": 33,
                "category": "actionable_followup",
                "reason": (
                    f"{len(unmined_tracks)} `ml_dataset` track(s) are `below_goal` on FP/precision metrics "
                    f"with no follow-up hard-negative mining round: {summary}."
                ),
                "suggestion": (
                    "Inspect top false positives on train/val splits only (never locked holdouts) and evaluate "
                    "a calibrated train-only hard-negative mining round (`ML_HILL_CLIMBING.md` §6; `sdid spec --hill-climb`)."
                ),
                "tracks": [t["unmined_fp_gap_advisory"] for t in unmined_tracks],
            }
        )

    missing_gate_tracks: List[Dict[str, Any]] = []
    for tr in tracks:
        eval_ref = tr.get("eval_ref")
        ev = evals_by_id.get(eval_ref) if eval_ref else None
        if not ev or ev.get("eval_kind") != "ml_dataset":
            continue
        dec = decs_by_id.get(tr["decision_id"]) or {}
        goals = list(dec.get("project_goals") or ())
        has_warmstart = bool(tr.get("has_warmstart_runs"))
        missing_gates: List[str] = []
        if has_warmstart and ev.get("reject_noop_warmstart_export") is not True:
            missing_gates.append("reject_noop_warmstart_export")
        if goals and not ev.get("selection_metric_allowlist"):
            missing_gates.append("selection_metric_allowlist")
        has_fp_goal = False
        for g in goals:
            if not isinstance(g, str):
                continue
            gm = _GOAL_METRIC_RE.match(g)
            if gm and is_fp_or_precision_metric(gm.group(1)):
                has_fp_goal = True
                break
        if has_fp_goal:
            if not ev.get("hard_negative_metrics"):
                missing_gates.append("hard_negative_metrics")
            if ev.get("requires_hard_negative_audit") is not True:
                missing_gates.append("requires_hard_negative_audit")
        if missing_gates:
            missing_gate_tracks.append(
                {
                    "decision_id": tr["decision_id"],
                    "eval_ref": eval_ref,
                    "eval_path": ev.get("path"),
                    "has_warmstart_runs": has_warmstart,
                    "missing_gates": missing_gates,
                }
            )

    if missing_gate_tracks:
        summary = ", ".join(
            f"{item['eval_ref']} (missing: {', '.join(item['missing_gates'])})"
            for item in missing_gate_tracks[:3]
        )
        if len(missing_gate_tracks) > 3:
            summary += f" (+{len(missing_gate_tracks) - 3} more)"
        recommendations.append(
            {
                "id": "sdid_eval_missing_warmstart_or_selection_gate",
                "level": 2,
                "priority": "medium",
                "priority_rank": 36,
                "category": "config_opt_in",
                "reason": (
                    f"{len(missing_gate_tracks)} `ml_dataset` `EVAL-*.md` track(s) with warm-start runs or "
                    f"operational `project_goals` omit §7/§6 gates: {summary}."
                ),
                "suggestion": (
                    "Wire `reject_noop_warmstart_export: true`, `selection_metric_allowlist`, and (for FP tracks) "
                    "`hard_negative_metrics` / `requires_hard_negative_audit: true` in the corresponding `EVAL-*.md`."
                ),
                "tracks": missing_gate_tracks,
            }
        )

    return recommendations
