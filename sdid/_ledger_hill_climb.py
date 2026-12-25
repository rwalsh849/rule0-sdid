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
) -> Dict[str, Any]:
    """Analyze per-suite/per-phase hill-climbing trajectory, goal satisfaction, and capacity-wall streaks."""
    if isinstance(stagnation_threshold, bool) or not isinstance(stagnation_threshold, int) or stagnation_threshold < 1:
        raise ValueError(f"stagnation_threshold must be an integer >= 1, got {stagnation_threshold!r}")
    parsed_obj = _parse_ledger_objective(objective) if objective else None
    parsed_goals = [_parse_ledger_goal(g) for g in goals]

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

        for idx, rec in enumerate(t_rows):
            rid = str(rec["run_id"]).strip()
            st = str(rec.get("status") or "").strip()
            if st in status_counts:
                status_counts[st] += 1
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
            }
        )

    return {
        "ok": True,
        "ledger": str(path),
        "suite_filter": sf,
        "phase_filter": pf,
        "objective": objective,
        "goals": list(goals),
        "stagnation_threshold": stagnation_threshold,
        "track_count": len(tracks),
        "capacity_wall_warning_count": capacity_wall_count,
        "tracks": tracks,
    }


def render_ledger_hill_climbing_markdown(report: Mapping[str, Any]) -> str:
    """Render deterministic Markdown summary table for `analyze_ledger_hill_climbing()`."""
    lines = ["# Experiment Ledger Hill-Climbing Summary", ""]
    lines.append(f"- Ledger: `{report.get('ledger', '-')}`")
    lines.append(
        f"- Tracks: `{report.get('track_count', 0)}` | "
        f"Capacity-Wall Warnings (`>= {report.get('stagnation_threshold', 5)}` non-improving): "
        f"`{report.get('capacity_wall_warning_count', 0)}`"
    )
    if report.get("objective"):
        lines.append(f"- Objective: `{report['objective']}`")
    if report.get("goals"):
        lines.append(f"- Goals: `{', '.join(report['goals'])}`")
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
    return "\n".join(lines) + "\n"
