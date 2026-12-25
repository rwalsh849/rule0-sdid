"""Standalone experiment-ledger hill-climbing & capacity-wall trajectory analyzer (`ledger_engine`, `#34`).

Pure Python standard library (`0s` startup). Owned by `ledger_engine` with zero dependency on `spec_engine`.
"""

from __future__ import annotations

import math
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from sdid.split_audit import verify_hard_negative_audit_block, verify_split_audit_block

_LEDGER_GOAL_RE = re.compile(
    r"^\s*([A-Za-z][A-Za-z0-9_.-]*)\s*(>=|<=|>|<)\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?)\s*$"
)
_LEDGER_OBJECTIVE_RE = re.compile(r"^\s*(maximize|minimize)\s*:\s*([A-Za-z][A-Za-z0-9_.-]*)\s*$")
_METRIC_PREFIX_TOKENS: Tuple[str, ...] = (
    "validation_",
    "valid_",
    "val_",
    "eval_",
    "dev_",
    "test_",
    "train_",
    "best_",
    "ema_",
)
_METRIC_FAMILY_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (
        "froc_fp_rate",
        ("froc", "nauc", "pauc", "fp_per_100", "fp100", "fp_100", "fpr", "far", "false_positive", "false_alarm"),
    ),
    (
        "map_localization",
        ("map", "map50", "map75", "ap50", "ap75", "coco_ap", "bbox_ap", "segm_ap", "mask_ap", "miou", "iou", "giou", "ciou", "diou"),
    ),
    (
        "ranking_retrieval",
        ("ndcg", "mrr", "hit_rate", "hits", "recall_at", "precision_at", "r_at", "p_at"),
    ),
    (
        "classification_prf",
        ("f1", "precision", "recall", "sensitivity", "specificity", "accuracy", "acc", "mcc", "kappa", "auroc", "roc_auc", "auprc", "pr_auc"),
    ),
    (
        "calibration_loss",
        ("ece", "brier", "nll", "log_loss", "ce_loss", "loss", "mse", "mae", "rmse", "perplexity", "ppl"),
    ),
    (
        "latency_resource",
        ("latency", "fps", "throughput", "memory", "vram", "flops"),
    ),
)


def _normalize_metric_name(raw: str) -> str:
    norm = re.sub(r"[^a-z0-9]+", "_", str(raw or "").strip().lower()).strip("_")
    changed = True
    while changed and norm:
        changed = False
        for pref in _METRIC_PREFIX_TOKENS:
            if norm.startswith(pref) and len(norm) > len(pref):
                norm = norm[len(pref) :]
                changed = True
                break
    return norm


def _classify_metric_family(raw: str) -> Optional[str]:
    norm = _normalize_metric_name(raw)
    if not norm:
        return None
    tokens = set(norm.split("_"))
    if "fp" in tokens or "fpi" in tokens:
        return "froc_fp_rate"
    for family, markers in _METRIC_FAMILY_PATTERNS:
        for marker in markers:
            if "_" in marker:
                if marker in norm:
                    return family
            elif marker in tokens:
                return family
    if re.search(r"(?:^|_)(?:m?ap)_?\d", norm):
        return "map_localization"
    return None


def _pick_first_present(sources: Sequence[Mapping[str, Any]], keys: Sequence[str]) -> Tuple[bool, Any]:
    for src in sources:
        for k in keys:
            if k in src and src[k] is not None:
                return True, src[k]
    return False, None


def inspect_run_training_provenance(
    rec: Mapping[str, Any],
    *,
    row_label: str = "",
) -> Tuple[Dict[str, Any], List[str]]:
    """Extract and validate optional warm-start and checkpoint-selection provenance fields from a ledger row."""
    rid = str(rec.get("run_id") or "").strip()
    ctx = row_label or (f"run {rid!r}" if rid else "ledger row")
    errors: List[str] = []

    raw_params = rec.get("params")
    params: Mapping[str, Any] = raw_params if isinstance(raw_params, Mapping) else {}

    cs: Mapping[str, Any] = {}
    if "checkpoint_selection" in rec and rec["checkpoint_selection"] is not None:
        if isinstance(rec["checkpoint_selection"], Mapping):
            cs = rec["checkpoint_selection"]
        else:
            errors.append(
                f"[LedgerCheckpointSelectionInvalid] {ctx}: 'checkpoint_selection' must be a mapping, "
                f"got {type(rec['checkpoint_selection']).__name__}"
            )
    elif "checkpoint_selection" in params and params["checkpoint_selection"] is not None:
        if isinstance(params["checkpoint_selection"], Mapping):
            cs = params["checkpoint_selection"]
        else:
            errors.append(
                f"[LedgerCheckpointSelectionInvalid] {ctx}: 'params.checkpoint_selection' must be a mapping, "
                f"got {type(params['checkpoint_selection']).__name__}"
            )

    sources = (cs, params, rec)

    has_pw, raw_pw = _pick_first_present(sources, ("pretrain_weights",))
    pretrain_weights = ""
    if has_pw:
        if isinstance(raw_pw, str):
            pretrain_weights = raw_pw.strip()
        else:
            errors.append(
                f"[LedgerCheckpointSelectionInvalid] {ctx}: 'pretrain_weights' must be a string, "
                f"got {type(raw_pw).__name__}"
            )

    has_we, raw_we = _pick_first_present(sources, ("warmup_epochs",))
    warmup_epochs: Optional[float] = None
    if has_we:
        if _is_finite_number(raw_we) and float(raw_we) >= 0.0:
            warmup_epochs = float(raw_we)
        else:
            errors.append(
                f"[LedgerCheckpointSelectionInvalid] {ctx}: 'warmup_epochs' must be a finite number >= 0, "
                f"got {raw_we!r}"
            )

    has_ee, raw_ee = _pick_first_present(sources, ("exported_epoch",))
    exported_epoch: Optional[int] = None
    if has_ee:
        if isinstance(raw_ee, int) and not isinstance(raw_ee, bool) and raw_ee >= 0:
            exported_epoch = raw_ee
        else:
            errors.append(
                f"[LedgerCheckpointSelectionInvalid] {ctx}: 'exported_epoch' must be an integer >= 0, "
                f"got {raw_ee!r}"
            )

    has_ec, raw_ec = _pick_first_present(sources, ("epochs_completed",))
    epochs_completed: Optional[int] = None
    if has_ec:
        if isinstance(raw_ec, int) and not isinstance(raw_ec, bool) and raw_ec >= 1:
            epochs_completed = raw_ec
        else:
            errors.append(
                f"[LedgerCheckpointSelectionInvalid] {ctx}: 'epochs_completed' must be an integer >= 1, "
                f"got {raw_ec!r}"
            )

    if exported_epoch is not None and epochs_completed is not None and exported_epoch > epochs_completed:
        errors.append(
            f"[LedgerCheckpointSelectionInvalid] {ctx}: 'exported_epoch' ({exported_epoch}) "
            f"cannot exceed 'epochs_completed' ({epochs_completed})"
        )

    has_sm, raw_sm = _pick_first_present((cs,), ("metric", "selection_metric"))
    if not has_sm:
        has_sm, raw_sm = _pick_first_present((params, rec), ("selection_metric",))
    selection_metric = ""
    if has_sm:
        if isinstance(raw_sm, str):
            selection_metric = raw_sm.strip()
        else:
            errors.append(
                f"[LedgerCheckpointSelectionInvalid] {ctx}: 'selection_metric' must be a string, "
                f"got {type(raw_sm).__name__}"
            )

    has_allow, raw_allow = _pick_first_present(sources, ("allow_noop_warmstart_export",))
    allow_noop = False
    if has_allow:
        if isinstance(raw_allow, bool):
            allow_noop = raw_allow
        else:
            errors.append(
                f"[LedgerCheckpointSelectionInvalid] {ctx}: 'allow_noop_warmstart_export' must be a boolean, "
                f"got {raw_allow!r}"
            )

    return (
        {
            "pretrain_weights": pretrain_weights,
            "warmup_epochs": warmup_epochs,
            "exported_epoch": exported_epoch,
            "epochs_completed": epochs_completed,
            "selection_metric": selection_metric,
            "allow_noop_warmstart_export": allow_noop,
        },
        errors,
    )


def check_warmstart_noop_export(
    rec: Mapping[str, Any],
    *,
    row_label: str = "",
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Detect warm-started runs whose exported checkpoint falls within warmup (`exported_epoch <= ceil(warmup_epochs)`)."""
    rid = str(rec.get("run_id") or "").strip()
    status = str(rec.get("status") or "").strip()
    ctx = row_label or (f"run {rid!r}" if rid else "ledger row")
    prov, errs = inspect_run_training_provenance(rec, row_label=ctx)
    if errs:
        return None, errs
    pretrain_weights = prov["pretrain_weights"]
    exported_epoch = prov["exported_epoch"]
    if not pretrain_weights or exported_epoch is None or prov["allow_noop_warmstart_export"]:
        return None, []
    eff_warmup = prov["warmup_epochs"] if prov["warmup_epochs"] is not None else 0.0
    warmup_cutoff = math.ceil(eff_warmup)
    if exported_epoch <= warmup_cutoff:
        extra_parts: List[str] = []
        if prov["epochs_completed"] is not None:
            extra_parts.append(f"epochs_completed={prov['epochs_completed']}")
        if prov["selection_metric"]:
            extra_parts.append(f"selection_metric={prov['selection_metric']!r}")
        extra_str = f" ({', '.join(extra_parts)})" if extra_parts else ""
        msg = (
            f"[WARMSTART_NOOP_EPOCH0] {ctx}: warm-started run (pretrain_weights={pretrain_weights!r}) "
            f"exported epoch {exported_epoch} <= ceil(warmup_epochs={eff_warmup:g})={warmup_cutoff}{extra_str}; "
            "inspect post-warmup validation checkpoints or acknowledge explicitly with allow_noop_warmstart_export=true."
        )
        return (
            {
                "code": "WARMSTART_NOOP_EPOCH0",
                "run_id": rid,
                "status": status,
                "pretrain_weights": pretrain_weights,
                "warmup_epochs": eff_warmup,
                "warmup_cutoff_epoch": warmup_cutoff,
                "exported_epoch": exported_epoch,
                "epochs_completed": prov["epochs_completed"],
                "selection_metric": prov["selection_metric"] or None,
                "message": msg,
            },
            [],
        )
    return None, []


def check_selection_metric_alignment(
    rec: Mapping[str, Any],
    *,
    target_metrics: Sequence[str] = (),
    selection_metric_allowlist: Sequence[str] = (),
    row_label: str = "",
) -> Optional[Dict[str, Any]]:
    """Emit a non-blocking `SELECTION_METRIC_MISALIGNMENT` advisory when checkpoint selection conflicts with operational goals."""
    rid = str(rec.get("run_id") or "").strip()
    status = str(rec.get("status") or "").strip()
    ctx = row_label or (f"run {rid!r}" if rid else "ledger row")
    prov, errs = inspect_run_training_provenance(rec, row_label=ctx)
    if errs:
        return None
    sel_metric = prov["selection_metric"]
    if not sel_metric:
        return None

    norm_sel = _normalize_metric_name(sel_metric)
    sel_lower = sel_metric.lower()
    sel_family = _classify_metric_family(sel_metric)

    clean_allowlist = [str(m).strip() for m in selection_metric_allowlist if str(m).strip()]
    clean_targets = [str(m).strip() for m in target_metrics if str(m).strip()]

    if clean_allowlist:
        for allowed in clean_allowlist:
            if sel_lower == allowed.lower() or (norm_sel and norm_sel == _normalize_metric_name(allowed)):
                return None
        msg = (
            f"[SELECTION_METRIC_MISALIGNMENT] {ctx}: checkpoint selected on {sel_metric!r}, "
            f"which is not in selection_metric_allowlist={clean_allowlist}; "
            "evaluate post-warmup epoch checkpoints on validation splits only (never leak locked holdouts)."
        )
        return {
            "code": "SELECTION_METRIC_MISALIGNMENT",
            "run_id": rid,
            "status": status,
            "selection_metric": sel_metric,
            "selection_metric_family": sel_family,
            "target_metrics": clean_targets,
            "selection_metric_allowlist": clean_allowlist,
            "message": msg,
        }

    if not clean_targets:
        return None

    for tgt in clean_targets:
        if sel_lower == tgt.lower() or (norm_sel and norm_sel == _normalize_metric_name(tgt)):
            return None

    target_families = sorted({fam for tgt in clean_targets if (fam := _classify_metric_family(tgt))})
    if sel_family and target_families and sel_family not in target_families:
        msg = (
            f"[SELECTION_METRIC_MISALIGNMENT] {ctx}: checkpoint selected on {sel_metric!r} "
            f"(family={sel_family!r}) which does not align with declared operational goal metric(s) "
            f"{clean_targets} (families={target_families}); "
            "evaluate post-warmup epoch checkpoints on validation splits only (never leak locked holdouts)."
        )
        return {
            "code": "SELECTION_METRIC_MISALIGNMENT",
            "run_id": rid,
            "status": status,
            "selection_metric": sel_metric,
            "selection_metric_family": sel_family,
            "target_metrics": clean_targets,
            "selection_metric_allowlist": [],
            "message": msg,
        }
    return None


def _is_finite_number(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(float(val))


def _md_escape(val: Any) -> str:
    return str(val).replace("|", "\\|").replace("\n", " ").strip()


def _parse_ledger_goal(raw: str) -> Tuple[str, str, float]:
    m = _LEDGER_GOAL_RE.match(raw) if isinstance(raw, str) else None
    if not m:
        raise ValueError(f"Invalid --goal constraint {raw!r}; expected '<metric> >=|<=|>|< <finite_number>'")
    thresh = float(m.group(3))
    if not math.isfinite(thresh):
        raise ValueError(f"Non-finite threshold in --goal constraint {raw!r}")
    return m.group(1), m.group(2), thresh


def _eval_ledger_goal(actual: float, op: str, thresh: float) -> bool:
    if not math.isfinite(actual) or not math.isfinite(thresh):
        return False
    if op == ">=":
        return actual >= thresh
    if op == "<=":
        return actual <= thresh
    if op == ">":
        return actual > thresh
    if op == "<":
        return actual < thresh
    return False


def _parse_ledger_objective(raw: str) -> Tuple[str, str]:
    m = _LEDGER_OBJECTIVE_RE.match(raw) if isinstance(raw, str) else None
    if not m:
        raise ValueError(f"Invalid --objective {raw!r}; expected 'maximize:<metric>' or 'minimize:<metric>'")
    return m.group(1), m.group(2)


def _lookup_metric_number(
    metrics: Any,
    metric_name: str,
    flatten_fn: Callable[[Any], Dict[str, float]],
) -> Optional[float]:
    if not isinstance(metrics, dict):
        return None
    direct = metrics.get(metric_name)
    if _is_finite_number(direct):
        return float(direct)
    flat = flatten_fn(metrics)
    val = flat.get(metric_name)
    return float(val) if val is not None and _is_finite_number(val) else None


def analyze_ledger_hill_climbing_impl(
    ledger_path: Path,
    *,
    load_entries_fn: Callable[[Path], List[Dict[str, Any]]],
    verify_env_prov_fn: Callable[[Any], List[str]],
    flatten_metrics_fn: Callable[[Any], Dict[str, float]],
    valid_statuses: frozenset[str],
    suite_filter: Optional[str] = None,
    phase_filter: Optional[str] = None,
    objective: Optional[str] = None,
    goals: Sequence[str] = (),
    stagnation_threshold: int = 5,
    selection_metric_allowlist: Sequence[str] = (),
) -> Dict[str, Any]:
    """Analyze per-suite/per-phase hill-climbing trajectory, goal satisfaction, and capacity-wall streaks."""
    if isinstance(stagnation_threshold, bool) or not isinstance(stagnation_threshold, int) or stagnation_threshold < 1:
        raise ValueError(f"stagnation_threshold must be an integer >= 1, got {stagnation_threshold!r}")
    parsed_obj = _parse_ledger_objective(objective) if objective else None
    parsed_goals = [_parse_ledger_goal(g) for g in goals]
    target_metrics: List[str] = []
    if parsed_obj is not None:
        target_metrics.append(parsed_obj[1])
    for m_name, _op, _thresh in parsed_goals:
        if m_name not in target_metrics:
            target_metrics.append(m_name)
    clean_allowlist = [str(m).strip() for m in selection_metric_allowlist if str(m).strip()]

    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {path}")
    rows = load_entries_fn(path)

    sf = suite_filter.strip() if isinstance(suite_filter, str) and suite_filter.strip() else None
    pf = phase_filter.strip() if isinstance(phase_filter, str) and phase_filter.strip() else None

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for rec in rows:
        suite_val = str(rec.get("eval_suite") or rec.get("suite") or "").strip()
        phase_val = str(rec.get("phase") or "").strip()
        if sf is not None and suite_val != sf:
            continue
        if pf is not None and phase_val != pf:
            continue
        if pf is not None:
            track_key = phase_val
        elif suite_val:
            track_key = suite_val
        elif phase_val:
            track_key = phase_val
        else:
            track_key = path.parent.name or "default"
        grouped.setdefault(track_key, []).append(rec)

    tracks: List[Dict[str, Any]] = []
    capacity_wall_count = 0
    warmstart_noop_warning_count = 0
    selection_metric_warning_count = 0
    all_warnings: List[Dict[str, Any]] = []
    for track_key in sorted(grouped):
        t_rows = grouped[track_key]
        status_counts: Dict[str, int] = {st: 0 for st in sorted(valid_statuses)}
        split_verified = 0
        hn_verified = 0
        max_mining_round = 0
        env_prov_count = 0
        latest_promoted: Optional[Dict[str, Any]] = None
        latest_promoted_idx: int = -1
        latest_non_rejected: Optional[Dict[str, Any]] = None
        best_run_id: Optional[str] = None
        best_obj_val: Optional[float] = None
        best_idx: int = -1
        goal_passing_count = 0
        unpromoted_improvement_run_id: Optional[str] = None
        track_warmstart_warnings: List[Dict[str, Any]] = []
        track_selection_warnings: List[Dict[str, Any]] = []

        for idx, rec in enumerate(t_rows):
            rid = str(rec["run_id"]).strip()
            st = str(rec.get("status") or "").strip()
            if st in status_counts:
                status_counts[st] += 1
            if st != "rejected_dead_end":
                ws_warn, _ws_errs = check_warmstart_noop_export(rec, row_label=f"track {track_key!r} run {rid!r}")
                if ws_warn is not None:
                    track_warmstart_warnings.append(ws_warn)
                    all_warnings.append(ws_warn)
                sel_warn = check_selection_metric_alignment(
                    rec,
                    target_metrics=target_metrics,
                    selection_metric_allowlist=clean_allowlist,
                    row_label=f"track {track_key!r} run {rid!r}",
                )
                if sel_warn is not None:
                    track_selection_warnings.append(sel_warn)
                    all_warnings.append(sel_warn)
            sa = rec.get("split_audit")
            if isinstance(sa, dict) and not verify_split_audit_block(sa, require_verified=True):
                split_verified += 1
            hna = rec.get("hard_negative_audit")
            if isinstance(hna, dict):
                if not verify_hard_negative_audit_block(hna, require_verified=True):
                    hn_verified += 1
                mr = hna.get("mining_round")
                if isinstance(mr, int) and not isinstance(mr, bool) and mr > max_mining_round:
                    max_mining_round = mr
            ep = rec.get("env_provenance")
            if isinstance(ep, dict) and not verify_env_prov_fn(ep):
                env_prov_count += 1
            if st == "promoted":
                latest_promoted = rec
                latest_promoted_idx = idx
            if st != "rejected_dead_end":
                latest_non_rejected = rec

            metrics = rec.get("metrics") or {}
            goals_ok = True
            for m_name, op, thresh in parsed_goals:
                val = _lookup_metric_number(metrics, m_name, flatten_metrics_fn)
                if val is None or not _eval_ledger_goal(val, op, thresh):
                    goals_ok = False
                    break
            if parsed_goals and goals_ok:
                goal_passing_count += 1

            if parsed_obj is not None and goals_ok and st != "rejected_dead_end":
                direction, obj_metric = parsed_obj
                val = _lookup_metric_number(metrics, obj_metric, flatten_metrics_fn)
                if val is not None:
                    is_better = best_obj_val is None or (
                        val > best_obj_val if direction == "maximize" else val < best_obj_val
                    )
                    if is_better:
                        best_obj_val = val
                        best_run_id = rid
                        best_idx = idx

        rejected_streak = 0
        for rec in reversed(t_rows):
            if str(rec.get("status") or "").strip() == "rejected_dead_end":
                rejected_streak += 1
            else:
                break

        if parsed_obj is not None and best_idx >= 0:
            non_improving_streak = len(t_rows) - 1 - best_idx
        elif latest_promoted_idx >= 0:
            non_improving_streak = len(t_rows) - 1 - latest_promoted_idx
        else:
            non_improving_streak = rejected_streak

        if parsed_obj is not None and best_run_id is not None and latest_promoted is not None:
            prom_id = str(latest_promoted["run_id"]).strip()
            if best_run_id != prom_id and best_idx > latest_promoted_idx:
                unpromoted_improvement_run_id = best_run_id

        cap_wall = non_improving_streak >= stagnation_threshold
        if cap_wall:
            capacity_wall_count += 1
        warmstart_noop_warning_count += len(track_warmstart_warnings)
        selection_metric_warning_count += len(track_selection_warnings)

        tracks.append(
            {
                "track": track_key,
                "run_count": len(t_rows),
                "status_counts": status_counts,
                "split_audit_verified_count": split_verified,
                "hard_negative_audit_verified_count": hn_verified,
                "max_mining_round": max_mining_round,
                "env_provenance_count": env_prov_count,
                "latest_promoted_run_id": str(latest_promoted["run_id"]).strip() if latest_promoted else None,
                "latest_non_rejected_run_id": str(latest_non_rejected["run_id"]).strip() if latest_non_rejected else None,
                "best_objective_run_id": best_run_id,
                "best_objective_value": best_obj_val,
                "goal_passing_run_count": goal_passing_count if parsed_goals else None,
                "unpromoted_improvement_run_id": unpromoted_improvement_run_id,
                "trailing_rejected_dead_end_streak": rejected_streak,
                "trailing_non_improving_streak": non_improving_streak,
                "capacity_wall_warning": cap_wall,
                "warmstart_noop_warnings": track_warmstart_warnings,
                "selection_metric_warnings": track_selection_warnings,
            }
        )

    return {
        "ok": True,
        "ledger": str(path),
        "suite_filter": sf,
        "phase_filter": pf,
        "objective": objective,
        "goals": list(goals),
        "selection_metric_allowlist": clean_allowlist,
        "stagnation_threshold": stagnation_threshold,
        "track_count": len(tracks),
        "capacity_wall_warning_count": capacity_wall_count,
        "warmstart_noop_warning_count": warmstart_noop_warning_count,
        "selection_metric_warning_count": selection_metric_warning_count,
        "warnings": all_warnings,
        "tracks": tracks,
    }


def render_ledger_hill_climbing_markdown(report: Mapping[str, Any]) -> str:
    """Render deterministic Markdown summary table for `analyze_ledger_hill_climbing()`."""
    lines = ["# Experiment Ledger Hill-Climbing Summary", ""]
    lines.append(f"- Ledger: `{report.get('ledger', '-')}`")
    lines.append(
        f"- Tracks: `{report.get('track_count', 0)}` | "
        f"Capacity-Wall Warnings (`>= {report.get('stagnation_threshold', 5)}` non-improving): "
        f"`{report.get('capacity_wall_warning_count', 0)}` | "
        f"Warm-Start No-Op Warnings: `{report.get('warmstart_noop_warning_count', 0)}` | "
        f"Selection-Metric Misalignment Advisories: `{report.get('selection_metric_warning_count', 0)}`"
    )
    if report.get("objective"):
        lines.append(f"- Objective: `{report['objective']}`")
    if report.get("goals"):
        lines.append(f"- Goals: `{', '.join(report['goals'])}`")
    if report.get("selection_metric_allowlist"):
        lines.append(f"- Selection Metric Allowlist: `{', '.join(report['selection_metric_allowlist'])}`")
    lines.append("")
    lines.append(
        "| Track | Runs | Promoted | Dead Ends | Latest Promoted | Best Run | Non-Improving Streak | Capacity Wall |"
    )
    lines.append("| :--- | ---: | ---: | ---: | :--- | :--- | ---: | :--- |")
    for tr in report.get("tracks") or ():
        sc = tr.get("status_counts") or {}
        best_cell = (
            f"`{tr['best_objective_run_id']}` ({tr['best_objective_value']})"
            if tr.get("best_objective_run_id")
            else "-"
        )
        prom_cell = f"`{tr['latest_promoted_run_id']}`" if tr.get("latest_promoted_run_id") else "-"
        cw_cell = "WARN (Tier 3 review)" if tr.get("capacity_wall_warning") else "ok"
        lines.append(
            f"| `{_md_escape(tr['track'])}` | {tr['run_count']} | {sc.get('promoted', 0)} | "
            f"{sc.get('rejected_dead_end', 0)} | {prom_cell} | {best_cell} | "
            f"{tr['trailing_non_improving_streak']} | {cw_cell} |"
        )
    warnings = report.get("warnings") or ()
    if warnings:
        lines.append("")
        lines.append("## Checkpoint Selection & Warm-Start Advisories")
        for w in warnings:
            lines.append(f"- {w.get('message') or w}")
    return "\n".join(lines) + "\n"
