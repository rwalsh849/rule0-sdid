"""Reusable append-only experiment ledger, SHA-256 provenance, and golden checkpoint vault core.

Pure Python standard library for JSONL storage, integrity verification, and vault locking,
with optional local SQLite MLflow mirroring when `mlflow` is installed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from sdid._ledger_hill_climb import (
    analyze_ledger_hill_climbing_impl,
    check_selection_metric_alignment as check_selection_metric_alignment,
    check_warmstart_noop_export as check_warmstart_noop_export,
    inspect_run_training_provenance as inspect_run_training_provenance,
    render_ledger_hill_climbing_markdown as render_ledger_hill_climbing_markdown,
)
from sdid.split_audit import (
    atomic_write_text,
    verify_eval_groups_disjoint,
    verify_hard_negative_audit_block,
    verify_split_audit_block,
)

logger = logging.getLogger(__name__)

VALID_RUN_STATUSES: frozenset[str] = frozenset(
    {
        "promoted",
        "baseline",
        "pareto_tradeoff",
        "ablation",
        "rejected_dead_end",
    }
)
DEFAULT_LEDGER_FILENAME = "ledger.jsonl"
LEGACY_LEDGER_FILENAME = "experiment_ledger.jsonl"
LOCKED_CHECKPOINTS_FILENAME = "locked_checkpoints.json"


def _resolve_ledger_path(bench_dir: Path, ledger_filename: Optional[str]) -> Path:
    if ledger_filename is not None:
        return bench_dir / ledger_filename
    primary = bench_dir / DEFAULT_LEDGER_FILENAME
    if primary.is_file():
        return primary
    legacy = bench_dir / LEGACY_LEDGER_FILENAME
    if legacy.is_file():
        return legacy
    return primary
_LOCK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_PRECISION_KEY_RE = re.compile(r"^(?P<prefix>.*)precision(?P<suffix>_at_[0-9]+.*|)$")
_NON_HARMONIC_AGG_RE = re.compile(r"(?:^|[._-])(?:macro|weighted|samples|mean|avg)(?:[._-]|$)", re.IGNORECASE)
_MLFLOW_UNSAFE_KEY_RE = re.compile(r"[^a-zA-Z0-9_\-./]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")


def sanitize_value(val: Any, *, reject_non_finite: bool = False) -> Any:
    """Recursively normalize values for strict JSON (`allow_nan=False`)."""
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            if reject_non_finite:
                raise ValueError(f"Non-finite float is forbidden in experiment ledger: {val!r}")
            return None
        return round(val, 6)
    if hasattr(val, "item") and callable(val.item):
        return sanitize_value(val.item(), reject_non_finite=reject_non_finite)
    if isinstance(val, dict):
        return {str(k): sanitize_value(v, reject_non_finite=reject_non_finite) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [sanitize_value(v, reject_non_finite=reject_non_finite) for v in val]
    return str(val)


def compute_file_sha256(path: Path) -> str:
    """Compute lowercase hex SHA-256 of a file, or empty string if absent."""
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_canonical_json_sha256(payload: Any) -> str:
    """Compute deterministic SHA-256 over sorted-key UTF-8 JSON."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def collect_git_provenance(
    repo_root: Path,
    *,
    watch_paths: Sequence[str] = ("src", "scripts", "backend", "rule0"),
) -> Dict[str, Any]:
    """Capture Git commit SHA, branch name, dirty state, and watched-path diff SHA-256."""
    root = Path(repo_root).resolve()
    commit_sha = ""
    branch = ""
    dirty = True
    diff_sha = ""
    existing_watches = [p for p in watch_paths if (root / p).exists()]
    try:
        p_sha = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if p_sha.returncode == 0:
            commit_sha = p_sha.stdout.strip()
        p_br = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if p_br.returncode == 0:
            branch = p_br.stdout.strip()

        diff_cmd = ["git", "-C", str(root), "diff", "HEAD"]
        status_cmd = ["git", "-C", str(root), "status", "--porcelain=v1", "-z", "--untracked-files=all"]
        if existing_watches:
            diff_cmd.extend(["--", *existing_watches])
            status_cmd.extend(["--", *existing_watches])

        p_diff = subprocess.run(diff_cmd, capture_output=True, check=False, timeout=10)
        p_status = subprocess.run(status_cmd, capture_output=True, check=False, timeout=10)
        if p_diff.returncode == 0 and p_status.returncode == 0:
            untracked_paths: List[str] = []
            records = p_status.stdout.split(b"\x00")
            idx = 0
            while idx < len(records):
                rec = records[idx]
                idx += 1
                if not rec:
                    continue
                if len(rec) < 4 or rec[2:3] != b" ":
                    raise ValueError(f"Unexpected git status -z record: {rec!r}")
                if rec[0:1] in (b"R", b"C") or rec[1:2] in (b"R", b"C"):
                    idx += 1
                if rec.startswith(b"?? "):
                    untracked_paths.append(rec[3:].decode("utf-8"))
            untracked_paths.sort()
            if not p_diff.stdout and not p_status.stdout:
                dirty = False
            elif not untracked_paths and not p_diff.stdout:
                dirty = True
                status_digest = hashlib.sha256(p_status.stdout).hexdigest().encode("ascii")
                diff_sha = hashlib.sha256(b"STATUS_ONLY_SHA256\0" + status_digest + b"\0").hexdigest()
            elif not untracked_paths:
                dirty = True
                diff_sha = hashlib.sha256(p_diff.stdout).hexdigest()
            else:
                dirty = True
                hasher = hashlib.sha256()
                if p_diff.stdout:
                    tracked_digest = hashlib.sha256(p_diff.stdout).hexdigest().encode("ascii")
                    hasher.update(b"TRACKED_DIFF_SHA256\0" + tracked_digest + b"\0")
                for rel_path in untracked_paths:
                    file_path = root / rel_path
                    if not file_path.is_file():
                        raise FileNotFoundError(f"Unreadable untracked code path: {file_path}")
                    f_sha = compute_file_sha256(file_path)
                    hasher.update(b"UNTRACKED_FILE\0" + rel_path.encode("utf-8") + b"\0" + f_sha.encode("ascii") + b"\0")
                diff_sha = hasher.hexdigest()
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.warning("Failed collecting git provenance in %s (%s); marking git_tree_dirty=True", root, exc)
    return {
        "git_commit_sha": commit_sha,
        "git_branch": branch,
        "git_tree_dirty": dirty,
        "code_diff_sha256": diff_sha,
    }


def _reject_bad_json_constant(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden in ledger: {const_str!r}")


def load_ledger_entries(ledger_path: Path) -> List[Dict[str, Any]]:
    """Load and validate all JSONL records from ``ledger_path`` (fail-closed on NaN/Inf/corrupt rows)."""
    path = Path(ledger_path)
    if not path.is_file():
        return []
    rows: List[Dict[str, Any]] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        s = raw.strip()
        if not s:
            continue
        rec = json.loads(s, parse_constant=_reject_bad_json_constant)
        if not isinstance(rec, dict) or not str(rec.get("run_id") or "").strip():
            raise ValueError(f"Invalid experiment ledger record at {path}:{line_no} (missing non-empty run_id)")
        rows.append(rec)
    return rows


def _is_finite_number(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(float(val))


def check_metrics_prf1_consistency(
    metrics: Any,
    *,
    run_id: str = "",
    row_label: str = "",
    path_prefix: str = "",
    fraction_tol: float = 0.015,
    percent_tol: float = 1.5,
) -> List[str]:
    """Check matching `<prefix>{precision,recall,f1}<suffix>` triples against harmonic mean."""
    if not isinstance(metrics, dict):
        return []
    ctx = row_label or (f"run {run_id!r}" if run_id else "metrics")
    issues: List[str] = []
    for raw_key, raw_p in sorted(metrics.items(), key=lambda kv: str(kv[0])):
        key = str(raw_key)
        match = _PRECISION_KEY_RE.match(key)
        if match:
            prefix = match.group("prefix")
            suffix = match.group("suffix")
            recall_key = f"{prefix}recall{suffix}"
            f1_key = f"{prefix}f1{suffix}"
            if recall_key in metrics and f1_key in metrics:
                raw_r = metrics[recall_key]
                raw_f1 = metrics[f1_key]
                p_label = f"{path_prefix}.{key}" if path_prefix else key
                r_label = f"{path_prefix}.{recall_key}" if path_prefix else recall_key
                f1_label = f"{path_prefix}.{f1_key}" if path_prefix else f1_key
                bad_keys = [
                    lbl
                    for lbl, val in ((p_label, raw_p), (r_label, raw_r), (f1_label, raw_f1))
                    if not _is_finite_number(val)
                ]
                if bad_keys:
                    issues.append(
                        f"[LedgerPrecisionRecallF1Mismatch] {ctx}: non-numeric or non-finite value(s) "
                        f"in triple member(s) {bad_keys}"
                    )
                else:
                    is_non_harmonic = bool(
                        _NON_HARMONIC_AGG_RE.search(prefix) or _NON_HARMONIC_AGG_RE.search(path_prefix)
                    )
                    if not is_non_harmonic:
                        p = float(raw_p)
                        r = float(raw_r)
                        f1 = float(raw_f1)
                        expected_f1 = (2.0 * p * r / (p + r)) if (p + r) > 0.0 else 0.0
                        tol = fraction_tol if max(abs(p), abs(r), abs(f1)) <= 1.05 else percent_tol
                        delta = abs(f1 - expected_f1)
                        if delta > tol:
                            issues.append(
                                f"[LedgerPrecisionRecallF1Mismatch] {ctx}: triple "
                                f"({p_label}={p:.4f}, {r_label}={r:.4f}, {f1_label}={f1:.4f}) disagrees with "
                                f"harmonic mean expected_f1={expected_f1:.4f} (delta={delta:.4f} > tol={tol})"
                            )
        if isinstance(raw_p, dict):
            child_prefix = f"{path_prefix}.{key}" if path_prefix else key
            issues.extend(
                check_metrics_prf1_consistency(
                    raw_p,
                    run_id=run_id,
                    row_label=row_label,
                    path_prefix=child_prefix,
                    fraction_tol=fraction_tol,
                    percent_tol=percent_tol,
                )
            )
    return issues


def audit_ledger_prf1(
    ledger_path: Path,
    *,
    fraction_tol: float = 0.015,
    percent_tol: float = 1.5,
) -> List[str]:
    """Audit all rows in ``ledger_path`` for P/R/F1 harmonic-mean mismatches."""
    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {path}")
    rows = load_ledger_entries(path)
    issues: List[str] = []
    for idx, rec in enumerate(rows, start=1):
        rid = str(rec["run_id"]).strip()
        issues.extend(
            check_metrics_prf1_consistency(
                rec.get("metrics"),
                run_id=rid,
                row_label=f"Row {idx} ({rid})",
                fraction_tol=fraction_tol,
                percent_tol=percent_tol,
            )
        )
    return issues


def _normalize_scope_values(values: Sequence[str], *, label: str) -> set[str]:
    if isinstance(values, (str, bytes)):
        raise ValueError(f"{label} must be a sequence of non-empty strings, got {type(values).__name__}")
    out: set[str] = set()
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} entries must be non-empty strings, got {item!r}")
        out.add(item.strip())
    return out


def validate_ledger_row_status(
    rec: Mapping[str, Any],
    *,
    row_label: str = "",
    valid_statuses: frozenset[str] = VALID_RUN_STATUSES,
) -> Tuple[Optional[str], List[str]]:
    """Validate canonical lowercase ``status`` and reject non-string or conflicting ``outcome`` metadata.

    Returns ``(canonical_status_or_none, schema_drift_issues)``. When ``status`` itself is valid
    but ``outcome`` is non-string or conflicts with ``status``, ``canonical_status_or_none`` still
    returns the validated lowercase ``status`` string alongside the ``[LedgerSchemaDrift]`` issue so
    callers (such as ADR dead-end gates) retain the canonical status while failing closed.
    """
    if not isinstance(rec, Mapping):
        ctx = row_label or "ledger row"
        return None, [f"[LedgerSchemaDrift] {ctx}: ledger row must be a JSON object/mapping, got {type(rec).__name__}"]

    if row_label:
        ctx = row_label
    else:
        raw_rid = rec.get("run_id")
        rid_str = raw_rid.strip() if isinstance(raw_rid, str) else str(raw_rid or "").strip()
        ctx = f"run {rid_str!r}" if rid_str else "ledger row"

    raw_status = rec.get("status")
    has_outcome = "outcome" in rec and rec["outcome"] is not None
    raw_outcome = rec.get("outcome")

    if raw_status is None:
        if has_outcome:
            return None, [
                f"[LedgerSchemaDrift] {ctx}: uses 'outcome': {raw_outcome!r} without canonical 'status' field; "
                "migrate to canonical 'status'"
            ]
        return None, [
            f"[LedgerSchemaDrift] {ctx}: missing required canonical 'status' field "
            f"(expected one of {sorted(valid_statuses)})"
        ]
    if not isinstance(raw_status, str):
        return None, [
            f"[LedgerSchemaDrift] {ctx}: field 'status' must be a string, got {type(raw_status).__name__}"
        ]

    status = raw_status.strip()
    if not status:
        if has_outcome:
            return None, [
                f"[LedgerSchemaDrift] {ctx}: uses 'outcome': {raw_outcome!r} with blank 'status' field; "
                "migrate to canonical 'status'"
            ]
        return None, [
            f"[LedgerSchemaDrift] {ctx}: blank canonical 'status' field "
            f"(expected one of {sorted(valid_statuses)})"
        ]
    if status not in valid_statuses:
        if status.lower() in valid_statuses:
            return None, [
                f"[LedgerSchemaDrift] {ctx}: non-canonical status casing {raw_status!r}; "
                f"use lowercase 'status': {status.lower()!r}"
            ]
        return None, [
            f"[LedgerSchemaDrift] {ctx}: invalid canonical 'status' {raw_status!r} "
            f"(expected one of {sorted(valid_statuses)})"
        ]

    if has_outcome:
        if not isinstance(raw_outcome, str):
            return status, [
                f"[LedgerSchemaDrift] {ctx}: field 'outcome' must be a string when present, "
                f"got {type(raw_outcome).__name__}"
            ]
        outcome = raw_outcome.strip()
        if outcome and outcome.lower() in valid_statuses and outcome != status:
            return status, [
                f"[LedgerSchemaDrift] {ctx}: carries 'outcome': {raw_outcome!r} conflicting with canonical "
                f"'status': {status!r}; align to canonical 'status' field"
            ]
    return status, []


VALID_CALIBRATION_STATUSES: frozenset[str] = frozenset({"empirical", "modeled_uncalibrated"})


def validate_ledger_row_calibration_status(
    rec: Mapping[str, Any], *, row_label: str = ""
) -> Tuple[Optional[str], List[str]]:
    """Validate optional `calibration_status` (`empirical` | `modeled_uncalibrated`) fail-closed."""
    if not isinstance(rec, Mapping) or "calibration_status" not in rec or rec["calibration_status"] is None:
        return None, []
    ctx = row_label or f"run {str(rec.get('run_id') or '').strip()!r}"
    raw = rec["calibration_status"]
    if not isinstance(raw, str) or raw.strip() not in VALID_CALIBRATION_STATUSES:
        return None, [
            f"[LedgerSchemaDrift] {ctx}: invalid 'calibration_status' {raw!r} "
            f"(expected one of {sorted(VALID_CALIBRATION_STATUSES)})"
        ]
    return raw.strip(), []


def compute_env_provenance_sha256(block: Mapping[str, Any]) -> str:
    """Compute canonical self-integrity SHA-256 over ``env_provenance`` excluding ``provenance_sha256``."""
    payload = {k: v for k, v in block.items() if k != "provenance_sha256"}
    return compute_canonical_json_sha256(payload)


def compute_env_world_sha256(
    repo_root: Path,
    *,
    env_world_watch_paths: Sequence[str] = (),
    engine_version: str = "",
    scenario_manifest: Optional[Mapping[str, Any]] = None,
) -> str:
    """Compute canonical SHA-256 over watched world/env files, engine version, and scenario manifest."""
    root = Path(repo_root).resolve()
    watch_files: Dict[str, str] = {}
    for raw in env_world_watch_paths:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"env_world_watch_paths entries must be non-empty strings, got {raw!r}")
        rel = _normalize_relpath(raw.strip(), root)
        target = root / rel
        if target.is_symlink() and not target.exists():
            raise FileNotFoundError(f"Broken symlink in env_world_watch_paths: {target}")
        if not target.exists():
            raise FileNotFoundError(f"Missing path in env_world_watch_paths: {target}")
        if target.is_file():
            watch_files[rel] = compute_file_sha256(target)
        elif target.is_dir():
            for child in sorted(p for p in target.rglob("*") if "__pycache__" not in p.parts):
                if child.is_symlink() and not child.exists():
                    raise FileNotFoundError(f"Broken symlink in env_world_watch_paths: {child}")
                if child.is_file():
                    child_rel = _normalize_relpath(child, root)
                    watch_files[child_rel] = compute_file_sha256(child)
        else:
            raise ValueError(f"Unsupported path type in env_world_watch_paths: {target}")
    clean_manifest: Dict[str, Any] = {}
    if scenario_manifest is not None:
        if not isinstance(scenario_manifest, Mapping):
            raise ValueError(f"scenario_manifest must be a mapping, got {type(scenario_manifest).__name__}")
        clean_manifest = sanitize_value(dict(scenario_manifest), reject_non_finite=True)
    return compute_canonical_json_sha256(
        {
            "engine_version": str(engine_version),
            "scenario_manifest": clean_manifest,
            "watch_files": [[k, watch_files[k]] for k in sorted(watch_files)],
        }
    )


def verify_env_provenance_block(
    block: Any,
    *,
    context: str = "env_provenance",
) -> List[str]:
    """Validate structure, 64/40-hex digests, bool ``git_dirty``, and ``provenance_sha256`` self-integrity."""
    if not isinstance(block, dict):
        return [f"[EnvProvenanceInvalid] {context}: expected dict, got {type(block).__name__}"]
    issues: List[str] = []
    for sha_field in ("env_world_sha256", "capabilities_sha256", "runtime_code_sha256", "provenance_sha256"):
        val = block.get(sha_field)
        if not isinstance(val, str) or not _HEX64_RE.match(val):
            issues.append(f"[EnvProvenanceInvalid] {context}: '{sha_field}' must be a 64-hex lowercase SHA-256 string")

    head_sha = block.get("git_head_sha")
    if not isinstance(head_sha, str) or not _HEX40_RE.match(head_sha):
        issues.append(f"[EnvProvenanceInvalid] {context}: 'git_head_sha' must be a 40-hex lowercase commit SHA")

    git_dirty = block.get("git_dirty")
    if type(git_dirty) is not bool:
        issues.append(f"[EnvProvenanceInvalid] {context}: 'git_dirty' must be a boolean, got {type(git_dirty).__name__}")

    artifacts = block.get("artifacts_sha256")
    if not isinstance(artifacts, dict):
        issues.append(f"[EnvProvenanceInvalid] {context}: 'artifacts_sha256' must be a dict")
    else:
        for art_key, art_sha in artifacts.items():
            if not isinstance(art_key, str) or not art_key.strip() or art_key != art_key.strip():
                issues.append(
                    f"[EnvProvenanceInvalid] {context}: 'artifacts_sha256' key must be a trimmed non-empty string, got {art_key!r}"
                )
            if not isinstance(art_sha, str) or not _HEX64_RE.match(art_sha):
                issues.append(
                    f"[EnvProvenanceInvalid] {context}: 'artifacts_sha256[{art_key!r}]' must be a 64-hex lowercase SHA-256 string"
                )

    cap_snap = block.get("capabilities_snapshot")
    if cap_snap is not None:
        if not isinstance(cap_snap, dict):
            issues.append(f"[EnvProvenanceInvalid] {context}: 'capabilities_snapshot' must be a dict")
        else:
            stored_cap = block.get("capabilities_sha256")
            try:
                expected_cap = compute_canonical_json_sha256(cap_snap)
            except (TypeError, ValueError) as exc:
                issues.append(f"[EnvProvenanceInvalid] {context}: failed hashing capabilities_snapshot ({exc})")
            else:
                if isinstance(stored_cap, str) and _HEX64_RE.match(stored_cap) and stored_cap != expected_cap:
                    issues.append(
                        f"[EnvProvenanceInvalid] {context}: capabilities_sha256 mismatch "
                        f"(stored={stored_cap!r}, expected={expected_cap!r})"
                    )

    stored_prov = block.get("provenance_sha256")
    if isinstance(stored_prov, str) and _HEX64_RE.match(stored_prov):
        try:
            expected_prov = compute_env_provenance_sha256(block)
        except (TypeError, ValueError) as exc:
            issues.append(f"[EnvProvenanceInvalid] {context}: failed computing provenance_sha256 ({exc})")
        else:
            if stored_prov != expected_prov:
                issues.append(
                    f"[EnvProvenanceInvalid] {context}: provenance_sha256 mismatch "
                    f"(stored={stored_prov!r}, expected={expected_prov!r})"
                )
    return issues


def build_env_provenance(
    repo_root: Path,
    *,
    env_world_watch_paths: Sequence[str] = (),
    engine_version: str = "",
    scenario_manifest: Optional[Mapping[str, Any]] = None,
    capabilities_snapshot: Optional[Mapping[str, Any]] = None,
    spec_graph_path: Optional[Path] = None,
    artifacts_sha256: Optional[Mapping[str, str]] = None,
    runtime_watch_paths: Sequence[str] = ("src", "scripts", "backend", "rule0"),
    runtime_code_sha256: Optional[str] = None,
    git_head_sha: Optional[str] = None,
    git_dirty: Optional[bool] = None,
) -> Dict[str, Any]:
    """Build and self-verify a canonical 4-layer ``env_provenance`` block."""
    root = Path(repo_root).resolve()
    env_world_sha = compute_env_world_sha256(
        root,
        env_world_watch_paths=env_world_watch_paths,
        engine_version=engine_version,
        scenario_manifest=scenario_manifest,
    )

    cap_snap: Dict[str, Any] = {}
    if capabilities_snapshot is not None:
        if not isinstance(capabilities_snapshot, Mapping):
            raise ValueError(f"capabilities_snapshot must be a mapping, got {type(capabilities_snapshot).__name__}")
        cap_snap = sanitize_value(dict(capabilities_snapshot), reject_non_finite=True)
    if spec_graph_path is not None:
        sg_path = Path(spec_graph_path)
        if not sg_path.is_file():
            raise FileNotFoundError(f"spec_graph_path does not exist: {sg_path}")
        cap_snap["spec_graph_sha256"] = compute_file_sha256(sg_path)
    cap_sha = compute_canonical_json_sha256(cap_snap)

    art_map: Dict[str, str] = {}
    if artifacts_sha256 is not None:
        if not isinstance(artifacts_sha256, Mapping):
            raise ValueError(f"artifacts_sha256 must be a mapping, got {type(artifacts_sha256).__name__}")
        art_map = {k: v for k, v in artifacts_sha256.items()}

    if git_head_sha is None or git_dirty is None or runtime_code_sha256 is None:
        prov = collect_git_provenance(root, watch_paths=runtime_watch_paths)
        eff_head = prov["git_commit_sha"] if git_head_sha is None else git_head_sha
        eff_dirty = bool(prov["git_tree_dirty"]) if git_dirty is None else git_dirty
        eff_runtime_sha = (
            compute_canonical_json_sha256(
                {
                    "git_head_sha": eff_head,
                    "git_dirty": eff_dirty,
                    "code_diff_sha256": prov["code_diff_sha256"],
                }
            )
            if runtime_code_sha256 is None
            else runtime_code_sha256
        )
    else:
        eff_head = git_head_sha
        eff_dirty = git_dirty
        eff_runtime_sha = runtime_code_sha256

    block: Dict[str, Any] = {
        "schema_version": "1.0",
        "env_world_sha256": env_world_sha,
        "capabilities_sha256": cap_sha,
        "capabilities_snapshot": cap_snap,
        "artifacts_sha256": art_map,
        "runtime_code_sha256": eff_runtime_sha,
        "git_head_sha": eff_head,
        "git_dirty": eff_dirty,
    }
    block["provenance_sha256"] = compute_env_provenance_sha256(block)
    errors = verify_env_provenance_block(block, context="build_env_provenance")
    if errors:
        raise ValueError("; ".join(errors))
    return block


def _validate_scoping_filters(
    *,
    required_phases: Sequence[str],
    exempt_phases: Sequence[str],
    required_run_kinds: Sequence[str],
    exempt_run_kinds: Sequence[str],
) -> Tuple[set[str], set[str], set[str], set[str]]:
    req_phases = _normalize_scope_values(required_phases, label="required_phases")
    ex_phases = _normalize_scope_values(exempt_phases, label="exempt_phases")
    overlap_phases = sorted(req_phases & ex_phases)
    if overlap_phases:
        raise ValueError(
            f"required_phases and exempt_phases must be disjoint; overlapping phase(s): {overlap_phases}"
        )
    req_kinds = _normalize_scope_values(required_run_kinds, label="required_run_kinds")
    ex_kinds = _normalize_scope_values(exempt_run_kinds, label="exempt_run_kinds")
    overlap_kinds = sorted(req_kinds & ex_kinds)
    if overlap_kinds:
        raise ValueError(
            f"required_run_kinds and exempt_run_kinds must be disjoint; overlapping run_kind(s): {overlap_kinds}"
        )
    return req_phases, ex_phases, req_kinds, ex_kinds


def _row_matches_provenance_scope(
    rec: Mapping[str, Any],
    *,
    row_label: str,
    req_phases: set[str],
    ex_phases: set[str],
    req_kinds: set[str],
    ex_kinds: set[str],
    scope_name: str,
) -> Tuple[bool, List[str]]:
    """Return `(in_scope, schema_issues)` for phase/run_kind provenance gating."""
    schema_issues: List[str] = []
    phase_scoping_active = bool(req_phases or ex_phases)
    kind_scoping_active = bool(req_kinds or ex_kinds)

    phase_val = ""
    if phase_scoping_active:
        raw_phase = rec.get("phase")
        if raw_phase is not None and not isinstance(raw_phase, str):
            schema_issues.append(
                f"[LedgerSchemaDrift] {row_label}: field 'phase' must be a string when {scope_name} phase scoping "
                f"is enabled, got {type(raw_phase).__name__}"
            )
            return False, schema_issues
        phase_val = raw_phase.strip() if isinstance(raw_phase, str) else ""

    kind_val = ""
    if kind_scoping_active:
        raw_kind = rec.get("run_kind")
        if raw_kind is not None and not isinstance(raw_kind, str):
            schema_issues.append(
                f"[LedgerSchemaDrift] {row_label}: field 'run_kind' must be a string when {scope_name} run_kind "
                f"scoping is enabled, got {type(raw_kind).__name__}"
            )
            return False, schema_issues
        kind_val = raw_kind.strip() if isinstance(raw_kind, str) else ""

    if phase_val and phase_val in ex_phases:
        return False, schema_issues
    if kind_val and kind_val in ex_kinds:
        return False, schema_issues
    if req_phases and phase_val not in req_phases:
        return False, schema_issues
    if req_kinds and kind_val not in req_kinds:
        return False, schema_issues
    return True, schema_issues


def check_row_env_provenance(
    rec: Mapping[str, Any],
    *,
    status: Optional[str],
    row_label: str,
    require_env_provenance_for_promoted: bool,
    forbid_dirty_tree_for_promoted: bool,
    legacy_run_ids: Sequence[str] = (),
    dirty_tree_legacy_run_ids: Sequence[str] = (),
    required_phases: Sequence[str] = (),
    exempt_phases: Sequence[str] = (),
    required_run_kinds: Sequence[str] = (),
    exempt_run_kinds: Sequence[str] = (),
) -> List[str]:
    req_phases, ex_phases, req_kinds, ex_kinds = _validate_scoping_filters(
        required_phases=required_phases,
        exempt_phases=exempt_phases,
        required_run_kinds=required_run_kinds,
        exempt_run_kinds=exempt_run_kinds,
    )
    issues: List[str] = []
    has_env_prov = "env_provenance" in rec and rec["env_provenance"] is not None
    env_prov = rec.get("env_provenance")
    if has_env_prov:
        issues.extend(verify_env_provenance_block(env_prov, context=f"{row_label} env_provenance"))

    if status != "promoted":
        return issues

    rid = str(rec.get("run_id") or "").strip()
    legacy_set = _normalize_scope_values(legacy_run_ids, label="legacy_run_ids") if legacy_run_ids else set()
    dirty_legacy_set = (
        _normalize_scope_values(dirty_tree_legacy_run_ids, label="dirty_tree_legacy_run_ids")
        if dirty_tree_legacy_run_ids
        else set()
    )

    if require_env_provenance_for_promoted and rid not in legacy_set:
        in_scope, scope_issues = _row_matches_provenance_scope(
            rec,
            row_label=row_label,
            req_phases=req_phases,
            ex_phases=ex_phases,
            req_kinds=req_kinds,
            ex_kinds=ex_kinds,
            scope_name="env_provenance",
        )
        issues.extend(scope_issues)
        if in_scope and not has_env_prov:
            issues.append(
                f"[LedgerEnvProvenanceMissing] {row_label}: "
                "promoted run is missing required 'env_provenance' block"
            )
    if forbid_dirty_tree_for_promoted and rid not in dirty_legacy_set:
        env_dirty = isinstance(env_prov, dict) and env_prov.get("git_dirty") is True
        top_dirty = rec.get("git_tree_dirty") is True
        if env_dirty or top_dirty:
            src = "env_provenance.git_dirty=True" if env_dirty else "git_tree_dirty=True"
            issues.append(
                f"[LedgerDirtyTreePromoted] {row_label}: promoted run recorded with dirty working tree ({src})"
            )
    return issues


def audit_ledger_env_provenance(
    ledger_path: Path,
    *,
    require_env_provenance_for_promoted: bool = False,
    forbid_dirty_tree_for_promoted: bool = False,
    legacy_run_ids: Sequence[str] = (),
    dirty_tree_legacy_run_ids: Sequence[str] = (),
    required_phases: Sequence[str] = (),
    exempt_phases: Sequence[str] = (),
    required_run_kinds: Sequence[str] = (),
    exempt_run_kinds: Sequence[str] = (),
) -> List[str]:
    """Audit ``env_provenance`` integrity on all rows and optional ratcheted promoted-row gates."""
    _validate_scoping_filters(
        required_phases=required_phases,
        exempt_phases=exempt_phases,
        required_run_kinds=required_run_kinds,
        exempt_run_kinds=exempt_run_kinds,
    )
    if legacy_run_ids:
        _normalize_scope_values(legacy_run_ids, label="legacy_run_ids")
    if dirty_tree_legacy_run_ids:
        _normalize_scope_values(dirty_tree_legacy_run_ids, label="dirty_tree_legacy_run_ids")
    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {path}")
    rows = load_ledger_entries(path)
    issues: List[str] = []
    enforce_promoted = bool(require_env_provenance_for_promoted or forbid_dirty_tree_for_promoted)
    for idx, rec in enumerate(rows, start=1):
        rid = str(rec["run_id"]).strip()
        ctx = f"{path.name} Row {idx} ({rid})"
        status: Optional[str] = None
        if enforce_promoted:
            status, status_issues = validate_ledger_row_status(rec, row_label=ctx)
            issues.extend(status_issues)
        if "hard_negative_audit" in rec and rec["hard_negative_audit"] is not None:
            hna = rec["hard_negative_audit"]
            hna_ctx = f"{ctx} hard_negative_audit"
            req_hna = (status == "promoted") or (str(rec.get("status") or "").strip() == "promoted")
            if not req_hna and isinstance(hna, dict) and hna.get("audit_sha256") is None:
                issues.append(f"[HardNegativeAuditInvalid] {hna_ctx}: missing required 'audit_sha256'")
            issues.extend(verify_hard_negative_audit_block(hna, require_verified=req_hna, context=hna_ctx))
        issues.extend(
            check_row_env_provenance(
                rec,
                status=status,
                row_label=ctx,
                require_env_provenance_for_promoted=require_env_provenance_for_promoted,
                forbid_dirty_tree_for_promoted=forbid_dirty_tree_for_promoted,
                legacy_run_ids=legacy_run_ids,
                dirty_tree_legacy_run_ids=dirty_tree_legacy_run_ids,
                required_phases=required_phases,
                exempt_phases=exempt_phases,
                required_run_kinds=required_run_kinds,
                exempt_run_kinds=exempt_run_kinds,
            )
        )
    return issues


def _diff_mappings(map_a: Mapping[str, Any], map_b: Mapping[str, Any]) -> Dict[str, Any]:
    added = {k: map_b[k] for k in sorted(map_b) if k not in map_a}
    removed = {k: map_a[k] for k in sorted(map_a) if k not in map_b}
    changed = {
        k: {"a": map_a[k], "b": map_b[k]}
        for k in sorted(set(map_a) & set(map_b))
        if map_a[k] != map_b[k]
    }
    return {"added": added, "removed": removed, "changed": changed}


def compare_ledger_runs(
    ledger_path: Path,
    run_id_a: str,
    run_id_b: str,
    *,
    strict_env_match: bool = False,
) -> Dict[str, Any]:
    """Compare two ledger runs across the 4 ``env_provenance`` layers and emit ``ENV_DRIFT`` on world mismatch."""
    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {path}")
    rows = load_ledger_entries(path)
    by_id = {str(r["run_id"]).strip(): r for r in rows}
    if run_id_a not in by_id:
        raise ValueError(f"Unknown run_id_a {run_id_a!r} in {path}")
    if run_id_b not in by_id:
        raise ValueError(f"Unknown run_id_b {run_id_b!r} in {path}")

    prov_a = by_id[run_id_a].get("env_provenance")
    prov_b = by_id[run_id_b].get("env_provenance")
    issues: List[str] = []
    invalid = False
    if prov_a is not None:
        errs_a = verify_env_provenance_block(prov_a, context=f"run {run_id_a!r} env_provenance")
        if errs_a:
            invalid = True
            issues.extend(errs_a)
    if prov_b is not None:
        errs_b = verify_env_provenance_block(prov_b, context=f"run {run_id_b!r} env_provenance")
        if errs_b:
            invalid = True
            issues.extend(errs_b)

    if invalid:
        return {
            "ok": False,
            "status": "ENV_PROVENANCE_INVALID",
            "strict_env_match": bool(strict_env_match),
            "run_id_a": run_id_a,
            "run_id_b": run_id_b,
            "env_world": {"match": False, "status": "INVALID", "sha256_a": None, "sha256_b": None},
            "capabilities": {"match": False, "sha256_a": None, "sha256_b": None, "added": {}, "removed": {}, "changed": {}},
            "artifacts": {"match": False, "added": {}, "removed": {}, "changed": {}},
            "runtime_code": {
                "match": False,
                "runtime_code_sha256_a": None,
                "runtime_code_sha256_b": None,
                "git_head_sha_a": None,
                "git_head_sha_b": None,
                "git_dirty_a": None,
                "git_dirty_b": None,
            },
            "issues": issues,
        }

    if prov_a is None or prov_b is None:
        missing = [rid for rid, p in ((run_id_a, prov_a), (run_id_b, prov_b)) if p is None]
        issues.append(f"[ENV_PROVENANCE_MISSING] Missing env_provenance on run(s): {missing}")
        return {
            "ok": not strict_env_match,
            "status": "ENV_PROVENANCE_MISSING",
            "strict_env_match": bool(strict_env_match),
            "run_id_a": run_id_a,
            "run_id_b": run_id_b,
            "env_world": {
                "match": False,
                "status": "MISSING",
                "sha256_a": prov_a["env_world_sha256"] if isinstance(prov_a, dict) else None,
                "sha256_b": prov_b["env_world_sha256"] if isinstance(prov_b, dict) else None,
            },
            "capabilities": {"match": False, "sha256_a": None, "sha256_b": None, "added": {}, "removed": {}, "changed": {}},
            "artifacts": {"match": False, "added": {}, "removed": {}, "changed": {}},
            "runtime_code": {
                "match": False,
                "runtime_code_sha256_a": prov_a["runtime_code_sha256"] if isinstance(prov_a, dict) else None,
                "runtime_code_sha256_b": prov_b["runtime_code_sha256"] if isinstance(prov_b, dict) else None,
                "git_head_sha_a": prov_a["git_head_sha"] if isinstance(prov_a, dict) else None,
                "git_head_sha_b": prov_b["git_head_sha"] if isinstance(prov_b, dict) else None,
                "git_dirty_a": prov_a["git_dirty"] if isinstance(prov_a, dict) else None,
                "git_dirty_b": prov_b["git_dirty"] if isinstance(prov_b, dict) else None,
            },
            "issues": issues,
        }

    world_match = prov_a["env_world_sha256"] == prov_b["env_world_sha256"]
    if not world_match:
        issues.append(
            f"[ENV_DRIFT] env_world_sha256 differs between {run_id_a!r} "
            f"({prov_a['env_world_sha256']}) and {run_id_b!r} ({prov_b['env_world_sha256']})"
        )
    cap_diff = _diff_mappings(
        prov_a.get("capabilities_snapshot") or {},
        prov_b.get("capabilities_snapshot") or {},
    )
    art_diff = _diff_mappings(prov_a["artifacts_sha256"], prov_b["artifacts_sha256"])
    status = "MATCH" if world_match else "ENV_DRIFT"
    return {
        "ok": True if world_match else (not strict_env_match),
        "status": status,
        "strict_env_match": bool(strict_env_match),
        "run_id_a": run_id_a,
        "run_id_b": run_id_b,
        "env_world": {
            "match": world_match,
            "status": status,
            "sha256_a": prov_a["env_world_sha256"],
            "sha256_b": prov_b["env_world_sha256"],
        },
        "capabilities": {
            "match": prov_a["capabilities_sha256"] == prov_b["capabilities_sha256"],
            "sha256_a": prov_a["capabilities_sha256"],
            "sha256_b": prov_b["capabilities_sha256"],
            **cap_diff,
        },
        "artifacts": {
            "match": prov_a["artifacts_sha256"] == prov_b["artifacts_sha256"],
            **art_diff,
        },
        "runtime_code": {
            "match": (
                prov_a["runtime_code_sha256"] == prov_b["runtime_code_sha256"]
                and prov_a["git_head_sha"] == prov_b["git_head_sha"]
                and prov_a["git_dirty"] == prov_b["git_dirty"]
            ),
            "runtime_code_sha256_a": prov_a["runtime_code_sha256"],
            "runtime_code_sha256_b": prov_b["runtime_code_sha256"],
            "git_head_sha_a": prov_a["git_head_sha"],
            "git_head_sha_b": prov_b["git_head_sha"],
            "git_dirty_a": prov_a["git_dirty"],
            "git_dirty_b": prov_b["git_dirty"],
        },
        "issues": issues,
    }


def verify_ledger_file(
    ledger_path: Path,
    *,
    check_prf1: bool = True,
    require_env_provenance_for_promoted: bool = False,
    forbid_dirty_tree_for_promoted: bool = False,
    reject_noop_warmstart_export: bool = False,
    legacy_run_ids: Sequence[str] = (),
    dirty_tree_legacy_run_ids: Sequence[str] = (),
    required_phases: Sequence[str] = (),
    exempt_phases: Sequence[str] = (),
    required_run_kinds: Sequence[str] = (),
    exempt_run_kinds: Sequence[str] = (),
) -> Dict[str, Any]:
    """Verify a JSONL ledger file has valid finite JSON, unique `run_id`s, valid statuses, P/R/F1, and env_provenance."""
    _validate_scoping_filters(
        required_phases=required_phases,
        exempt_phases=exempt_phases,
        required_run_kinds=required_run_kinds,
        exempt_run_kinds=exempt_run_kinds,
    )
    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {path}")
    rows = load_ledger_entries(path)
    seen: set[str] = set()
    issues: List[str] = []
    warnings: List[str] = []
    for idx, rec in enumerate(rows, start=1):
        rid = str(rec["run_id"]).strip()
        if rid in seen:
            issues.append(f"Row {idx}: duplicate run_id {rid!r}")
        seen.add(rid)
        row_label = f"Row {idx} ({rid})"
        status, status_issues = validate_ledger_row_status(rec, row_label=row_label)
        issues.extend(status_issues)
        _, cal_issues = validate_ledger_row_calibration_status(rec, row_label=row_label)
        issues.extend(cal_issues)
        issues.extend(
            check_row_env_provenance(
                rec,
                status=status,
                row_label=row_label,
                require_env_provenance_for_promoted=require_env_provenance_for_promoted,
                forbid_dirty_tree_for_promoted=forbid_dirty_tree_for_promoted,
                legacy_run_ids=legacy_run_ids,
                dirty_tree_legacy_run_ids=dirty_tree_legacy_run_ids,
                required_phases=required_phases,
                exempt_phases=exempt_phases,
                required_run_kinds=required_run_kinds,
                exempt_run_kinds=exempt_run_kinds,
            )
        )
        ws_warn, ws_errs = check_warmstart_noop_export(rec, row_label=row_label)
        issues.extend(ws_errs)
        if ws_warn is not None and status != "rejected_dead_end":
            if reject_noop_warmstart_export:
                issues.append(ws_warn["message"])
            else:
                warnings.append(ws_warn["message"])
        if "hard_negative_audit" in rec and rec["hard_negative_audit"] is not None:
            hna = rec["hard_negative_audit"]
            hna_ctx = f"{row_label} hard_negative_audit"
            req_hna = status == "promoted"
            if not req_hna and isinstance(hna, dict) and hna.get("audit_sha256") is None:
                issues.append(f"[HardNegativeAuditInvalid] {hna_ctx}: missing required 'audit_sha256'")
            issues.extend(verify_hard_negative_audit_block(hna, require_verified=req_hna, context=hna_ctx))
        if check_prf1:
            issues.extend(
                check_metrics_prf1_consistency(
                    rec.get("metrics"),
                    run_id=rid,
                    row_label=row_label,
                )
            )
    return {"ok": not issues, "row_count": len(rows), "issues": issues, "warnings": warnings}


def load_locked_checkpoints(bench_dir: Path) -> List[Dict[str, Any]]:
    """Load immutable checkpoint locks from ``bench_dir/locked_checkpoints.json``."""
    lock_path = Path(bench_dir) / LOCKED_CHECKPOINTS_FILENAME
    if not lock_path.is_file():
        return []
    data = json.loads(lock_path.read_text(encoding="utf-8"), parse_constant=_reject_bad_json_constant)
    if not isinstance(data, dict) or not isinstance(data.get("locks"), list):
        raise ValueError(f"Malformed locked checkpoints manifest: {lock_path}")
    return list(data["locks"])


def upsert_experiment_run(
    record: Dict[str, Any],
    *,
    ledger_path: Path,
    allow_locked_overwrite: bool = False,
    reject_non_finite: bool = True,
    check_prf1: bool = True,
    require_env_provenance_for_promoted: bool = False,
    forbid_dirty_tree_for_promoted: bool = False,
) -> Dict[str, Any]:
    """Validate and upsert a structured run record keyed by `run_id` into ``ledger_path``."""
    if not isinstance(record, Mapping):
        raise ValueError(f"Experiment record must be a mapping, got {type(record).__name__}.")
    run_id = str(record.get("run_id") or "").strip()
    if not run_id:
        raise ValueError("Experiment record requires non-empty `run_id`.")

    status_probe: Dict[str, Any] = dict(record)
    if "status" not in status_probe and status_probe.get("outcome") is None:
        status_probe["status"] = "ablation"
    status, status_issues = validate_ledger_row_status(status_probe, row_label=f"run {run_id!r}")
    if status_issues or status is None:
        raise ValueError("; ".join(status_issues) if status_issues else f"Invalid status for run {run_id!r}.")
    _, cal_issues = validate_ledger_row_calibration_status(record, row_label=f"run {run_id!r}")
    if cal_issues:
        raise ValueError("; ".join(cal_issues))

    raw_env_prov = record.get("env_provenance")
    default_dirty = (
        raw_env_prov["git_dirty"]
        if isinstance(raw_env_prov, dict) and type(raw_env_prov.get("git_dirty")) is bool
        else False
    )
    normalized: Dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "timestamp_utc": str(record.get("timestamp_utc") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
        "suite": str(record.get("suite") or ledger_path.parent.name),
        "title": str(record.get("title") or run_id),
        "status": status,
        "git_commit_sha": str(record.get("git_commit_sha") or ""),
        "git_branch": str(record.get("git_branch") or ""),
        "git_tree_dirty": bool(record.get("git_tree_dirty", default_dirty)),
        "code_diff_sha256": str(record.get("code_diff_sha256") or ""),
        "params": sanitize_value(record.get("params") or {}, reject_non_finite=reject_non_finite),
        "metrics": sanitize_value(record.get("metrics") or {}, reject_non_finite=reject_non_finite),
        "model_artifact_sha256s": dict(record.get("model_artifact_sha256s") or {}),
        "hypothesis": str(record.get("hypothesis") or ""),
        "finding": str(record.get("finding") or ""),
        "notes": str(record.get("notes") or ""),
    }
    for extra_key, extra_val in record.items():
        if extra_key not in normalized:
            if extra_key == "env_provenance":
                # Preserve exact JSON types/precision so provenance_sha256 is not altered by float rounding.
                if extra_val is not None:
                    json.dumps(extra_val, ensure_ascii=True, allow_nan=False)
                normalized[extra_key] = extra_val
            else:
                normalized[extra_key] = sanitize_value(extra_val, reject_non_finite=reject_non_finite)

    env_issues = check_row_env_provenance(
        normalized,
        status=status,
        row_label=f"run {run_id!r}",
        require_env_provenance_for_promoted=require_env_provenance_for_promoted,
        forbid_dirty_tree_for_promoted=forbid_dirty_tree_for_promoted,
    )
    if env_issues:
        raise ValueError("; ".join(env_issues))

    if check_prf1:
        prf1_issues = check_metrics_prf1_consistency(normalized["metrics"], run_id=run_id)
        if prf1_issues:
            raise ValueError("; ".join(prf1_issues))

    existing = load_ledger_entries(ledger_path)
    if not allow_locked_overwrite and any(item.get("run_id") == run_id for item in existing):
        locked_ids = [
            str(lk.get("lock_id") or "")
            for lk in load_locked_checkpoints(ledger_path.parent)
            if str(lk.get("run_id") or "") == run_id
        ]
        if locked_ids:
            raise ValueError(
                f"Run {run_id!r} is protected by locked checkpoint(s) {locked_ids}; "
                "pass allow_locked_overwrite=True to override."
            )

    replaced = False
    updated: List[Dict[str, Any]] = []
    for item in existing:
        if item.get("run_id") == run_id:
            updated.append(normalized)
            replaced = True
        else:
            updated.append(item)
    if not replaced:
        updated.append(normalized)

    body = "\n".join(json.dumps(r, ensure_ascii=True, allow_nan=False) for r in updated) + "\n"
    atomic_write_text(ledger_path, body)
    return normalized


def _normalize_relpath(raw: str | Path, repo_root: Path) -> str:
    root_res = repo_root.resolve()
    cand = Path(raw)
    resolved = cand.resolve() if cand.is_absolute() else (root_res / cand).resolve()
    try:
        rel = resolved.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"Path {raw!r} escapes repo_root {root_res}") from exc
    return rel.as_posix()


def _lock_payload_for_hash(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in entry.items() if k != "content_sha256"}


def _copy_to_vault_readonly(src: Path, dst: Path, expected_sha256: str) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
    shutil.copy2(src, dst)
    actual = compute_file_sha256(dst)
    if actual != expected_sha256:
        raise ValueError(f"Vault copy SHA-256 mismatch for {dst}: expected={expected_sha256} actual={actual}")
    os.chmod(dst, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)


def lock_checkpoint(
    lock_id: str,
    *,
    run_id: str,
    component: str,
    artifact_relpaths: Sequence[str],
    code_relpaths: Sequence[str] = (),
    notes: str = "",
    train_groups: Optional[Sequence[str]] = None,
    train_split_manifest_sha256: Optional[str] = None,
    watch_paths: Optional[Sequence[str]] = None,
    bench_dir: Path,
    ledger_filename: Optional[str] = None,
    repo_root: Path,
    vault_root: Path,
) -> Dict[str, Any]:
    """Create an immutable integrity-checked checkpoint lock and copy verified artifacts read-only to ``vault_root``.

    Uses unkeyed SHA-256 checksums to detect accidental edits or file corruption (not cryptographic
    anti-tamper against an actor that recomputes the manifest hash).
    """
    if not _LOCK_ID_RE.match(lock_id):
        raise ValueError(f"Invalid lock_id {lock_id!r}; must match {_LOCK_ID_RE.pattern}")
    if not artifact_relpaths:
        raise ValueError("lock_checkpoint requires at least one artifact_relpath.")

    existing_locks = load_locked_checkpoints(bench_dir)
    if any(str(lk.get("lock_id") or "") == lock_id for lk in existing_locks):
        raise ValueError(f"Checkpoint lock_id {lock_id!r} already exists (locks are immutable).")

    resolved_ledger_path = _resolve_ledger_path(bench_dir, ledger_filename)
    ledger_rows = load_ledger_entries(resolved_ledger_path)
    run_record = next((r for r in ledger_rows if r.get("run_id") == run_id), None)
    if run_record is None:
        raise ValueError(f"Unknown run_id {run_id!r} in {resolved_ledger_path}")

    root_res = repo_root.resolve()
    ledger_artifact_shas = dict(run_record.get("model_artifact_sha256s") or {})

    def _collect(raw_paths: Sequence[str], kind: str) -> List[Dict[str, Any]]:
        seen: set[str] = set()
        specs: List[Dict[str, Any]] = []
        for raw in raw_paths:
            rel = _normalize_relpath(raw, root_res)
            if rel in seen:
                continue
            seen.add(rel)
            src = root_res / rel
            if not src.is_file():
                raise FileNotFoundError(f"Missing {kind} file to lock: {src}")
            sha = compute_file_sha256(src)
            if kind == "artifacts":
                base = Path(rel).name
                if base in ledger_artifact_shas and ledger_artifact_shas[base] != sha:
                    raise ValueError(
                        f"Artifact {rel} SHA-256 ({sha}) mismatches run {run_id!r} ledger entry ({ledger_artifact_shas[base]})."
                    )
            specs.append(
                {
                    "repo_relpath": rel,
                    "vault_relpath": f"{kind}/{rel}",
                    "sha256": sha,
                    "size_bytes": int(src.stat().st_size),
                }
            )
        return specs

    artifact_specs = _collect(artifact_relpaths, "artifacts")
    code_specs = _collect(code_relpaths, "code")
    vault_dir = Path(vault_root).resolve() / lock_id
    for spec in (*artifact_specs, *code_specs):
        _copy_to_vault_readonly(root_res / spec["repo_relpath"], vault_dir / spec["vault_relpath"], spec["sha256"])

    prov = (
        collect_git_provenance(root_res)
        if watch_paths is None
        else collect_git_provenance(root_res, watch_paths=watch_paths)
    )
    entry: Dict[str, Any] = {
        "schema_version": "1.0",
        "lock_id": lock_id,
        "locked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "suite": str(run_record.get("suite") or bench_dir.name),
        "component": str(component or lock_id).strip(),
        "run_id": run_id,
        "git_commit_sha": prov["git_commit_sha"],
        "git_branch": prov["git_branch"],
        "git_tree_dirty": bool(prov["git_tree_dirty"]),
        "notes": str(notes or "").strip(),
        "metrics_snapshot": dict(run_record.get("metrics") or {}),
        "artifacts": artifact_specs,
        "code_files": code_specs,
    }
    raw_sa = run_record.get("split_audit")
    sa_dict: Dict[str, Any] = {}
    if raw_sa is not None:
        sa_errors = verify_split_audit_block(raw_sa, require_verified=True, context=f"run {run_id!r} split_audit")
        if sa_errors:
            raise ValueError(f"Cannot lock checkpoint {lock_id!r} with invalid/unverified split_audit: {sa_errors[0]}")
        sa_dict = raw_sa
    eff_train_groups = train_groups if train_groups is not None else sa_dict.get("train_groups")
    if eff_train_groups is not None:
        if isinstance(eff_train_groups, (str, bytes)) or not isinstance(eff_train_groups, (list, tuple, set, frozenset)):
            raise ValueError(
                f"train_groups must be a sequence of non-empty strings, got {type(eff_train_groups).__name__}"
            )
        cleaned_list: List[str] = []
        for grp in eff_train_groups:
            if not isinstance(grp, str) or not grp.strip():
                raise ValueError(f"train_groups elements must be non-empty strings, got {grp!r}")
            cleaned_list.append(grp.strip())
        if cleaned_list:
            entry["train_groups"] = sorted(set(cleaned_list))
    eff_manifest_sha = (
        train_split_manifest_sha256
        if train_split_manifest_sha256 is not None
        else sa_dict.get("train_split_manifest_sha256")
    )
    if eff_manifest_sha is not None:
        if not isinstance(eff_manifest_sha, str) or not eff_manifest_sha.strip():
            raise ValueError(
                f"train_split_manifest_sha256 must be a non-empty string, got {eff_manifest_sha!r}"
            )
        entry["train_split_manifest_sha256"] = eff_manifest_sha.strip()
    entry["content_sha256"] = compute_canonical_json_sha256(_lock_payload_for_hash(entry))

    vault_manifest = vault_dir / "lock_manifest.json"
    if vault_manifest.exists():
        os.chmod(vault_manifest, stat.S_IWRITE | stat.S_IREAD)
    vault_manifest.write_text(json.dumps(entry, indent=2, ensure_ascii=True, allow_nan=False) + "\n", encoding="utf-8")
    os.chmod(vault_manifest, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)

    manifest_payload = {
        "schema_version": "1.0",
        "suite": str(run_record.get("suite") or bench_dir.name),
        "locks": existing_locks + [entry],
    }
    atomic_write_text(
        bench_dir / LOCKED_CHECKPOINTS_FILENAME,
        json.dumps(manifest_payload, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
    )
    return entry


def verify_locked_checkpoints(
    bench_dir: Path,
    *,
    vault_root: Path,
    ledger_filename: Optional[str] = None,
    require_vault_files: bool = False,
) -> Dict[str, Any]:
    """Verify SHA-256 integrity checksums, ledger run linkage, and vaulted read-only copies."""
    if ledger_filename is not None:
        explicit_ledger = _resolve_ledger_path(Path(bench_dir), ledger_filename)
        if not explicit_ledger.is_file():
            raise FileNotFoundError(f"Ledger file does not exist: {explicit_ledger}")
    lock_path = Path(bench_dir) / LOCKED_CHECKPOINTS_FILENAME
    if not lock_path.is_file():
        return {"ok": True, "lock_count": 0, "issues": []}

    locks = load_locked_checkpoints(bench_dir)
    ledger_runs = {str(r["run_id"]): r for r in load_ledger_entries(_resolve_ledger_path(Path(bench_dir), ledger_filename))}
    issues: List[str] = []
    for lk in locks:
        lid = str(lk.get("lock_id") or "")
        expected_hash = str(lk.get("content_sha256") or "")
        actual_hash = compute_canonical_json_sha256(_lock_payload_for_hash(lk))
        if expected_hash != actual_hash:
            issues.append(f"Lock {lid!r}: content_sha256 mismatch (manifest tampered)")
        rid = str(lk.get("run_id") or "")
        if rid not in ledger_runs:
            issues.append(f"Lock {lid!r}: references missing run_id {rid!r}")
        vault_root_res = Path(vault_root).resolve()
        if not _LOCK_ID_RE.match(lid):
            issues.append(f"Lock {lid!r}: invalid lock_id (must match {_LOCK_ID_RE.pattern})")
            continue
        vault_dir = (vault_root_res / lid).resolve()
        try:
            vault_dir.relative_to(vault_root_res)
        except ValueError:
            issues.append(f"Lock {lid!r}: vault_dir escapes vault_root {vault_root_res}")
            continue
        if vault_dir.is_dir() or require_vault_files:
            for spec in (*lk.get("artifacts", ()), *lk.get("code_files", ())):
                raw_vrel = str(spec["vault_relpath"]).replace("\\", "/").strip()
                if not raw_vrel or Path(raw_vrel).is_absolute():
                    issues.append(f"Lock {lid!r}: unsafe vault_relpath {raw_vrel!r}")
                    continue
                vfile = (vault_dir / raw_vrel).resolve()
                try:
                    vfile.relative_to(vault_dir)
                except ValueError:
                    issues.append(f"Lock {lid!r}: vault_relpath {raw_vrel!r} escapes vault_dir {vault_dir}")
                    continue
                if not vfile.is_file():
                    issues.append(f"Lock {lid!r}: missing vault file {vfile}")
                elif compute_file_sha256(vfile) != spec["sha256"]:
                    issues.append(f"Lock {lid!r}: SHA-256 mismatch for vault file {vfile}")
    return {"ok": not issues, "lock_count": len(locks), "issues": issues}


def verify_eval_against_locked_checkpoint(
    lock_id: str,
    eval_groups: Sequence[str],
    *,
    bench_dir: Path,
) -> Dict[str, Any]:
    """Fail-closed check verifying checkpoint integrity hash and `eval_groups ∩ train_groups == ∅`."""
    locks = load_locked_checkpoints(bench_dir)
    entry = next((lk for lk in locks if str(lk.get("lock_id") or "") == lock_id), None)
    eval_count = len(eval_groups) if isinstance(eval_groups, (list, tuple, set, frozenset)) else 0
    if entry is None:
        return {
            "ok": False,
            "lock_id": lock_id,
            "run_id": "",
            "artifact_sha256s": [],
            "overlap_groups": [],
            "eval_group_count": eval_count,
            "train_group_count": 0,
            "issues": [f"Unknown checkpoint lock_id {lock_id!r} in {bench_dir / LOCKED_CHECKPOINTS_FILENAME}"],
        }
    expected_sha = compute_canonical_json_sha256(_lock_payload_for_hash(entry))
    stored_sha = entry.get("content_sha256")
    artifact_shas = [str(spec.get("sha256") or "") for spec in (entry.get("artifacts") or ()) if isinstance(spec, dict)]
    if not isinstance(stored_sha, str) or not stored_sha.strip() or stored_sha.strip() != expected_sha:
        raw_tg = entry.get("train_groups")
        train_count = len(raw_tg) if isinstance(raw_tg, (list, tuple, set, frozenset)) else 0
        return {
            "ok": False,
            "lock_id": lock_id,
            "run_id": str(entry.get("run_id") or ""),
            "artifact_sha256s": artifact_shas,
            "overlap_groups": [],
            "eval_group_count": eval_count,
            "train_group_count": train_count,
            "issues": [
                f"Checkpoint lock {lock_id!r}: content_sha256 missing or mismatch (manifest tampered)"
            ],
        }
    res = verify_eval_groups_disjoint(eval_groups, entry.get("train_groups"))
    return {
        "lock_id": lock_id,
        "run_id": str(entry.get("run_id") or ""),
        "artifact_sha256s": artifact_shas,
        **res,
    }


def audit_ledger_split_provenance(
    ledger_path: Path,
    *,
    legacy_run_ids: Sequence[str] = (),
    required_phases: Sequence[str] = (),
    exempt_phases: Sequence[str] = (),
    required_run_kinds: Sequence[str] = (),
    exempt_run_kinds: Sequence[str] = (),
) -> List[str]:
    """Ratcheted gate requiring in-scope promoted runs (outside `legacy_run_ids`) to carry a verified `split_audit`.

    Scoping semantics:
      - Overlapping required and exempt lists on the same axis fail closed with `ValueError`.
      - When all four scoping filters are empty (default), every `status == "promoted"` row outside
        `legacy_run_ids` requires a verified `split_audit` block.
      - Explicit exemptions (`exempt_phases`, `exempt_run_kinds`) skip matching promoted rows.
      - Non-empty required filters (`required_phases`, `required_run_kinds`) restrict enforcement to
        promoted rows matching every configured required axis (conjunctive).
      - Rows missing canonical lowercase ``status`` or carrying conflicting ``outcome`` metadata fail closed
        with `[LedgerSchemaDrift]` rather than silently passing.
    """
    req_phases = _normalize_scope_values(required_phases, label="required_phases")
    ex_phases = _normalize_scope_values(exempt_phases, label="exempt_phases")
    overlap_phases = sorted(req_phases & ex_phases)
    if overlap_phases:
        raise ValueError(
            f"required_phases and exempt_phases must be disjoint; overlapping phase(s): {overlap_phases}"
        )

    req_kinds = _normalize_scope_values(required_run_kinds, label="required_run_kinds")
    ex_kinds = _normalize_scope_values(exempt_run_kinds, label="exempt_run_kinds")
    overlap_kinds = sorted(req_kinds & ex_kinds)
    if overlap_kinds:
        raise ValueError(
            f"required_run_kinds and exempt_run_kinds must be disjoint; overlapping run_kind(s): {overlap_kinds}"
        )

    phase_scoping_active = bool(req_phases or ex_phases)
    kind_scoping_active = bool(req_kinds or ex_kinds)

    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {path}")
    rows = load_ledger_entries(path)
    legacy = {str(x).strip() for x in legacy_run_ids if str(x).strip()}
    issues: List[str] = []
    for idx, rec in enumerate(rows, start=1):
        rid = str(rec["run_id"]).strip()
        ctx = f"{path.name} Row {idx} ({rid})"
        status, status_issues = validate_ledger_row_status(rec, row_label=ctx)
        if status_issues:
            issues.extend(status_issues)
            continue
        if status != "promoted" or rid in legacy:
            continue

        phase_val = ""
        if phase_scoping_active:
            raw_phase = rec.get("phase")
            if raw_phase is not None and not isinstance(raw_phase, str):
                issues.append(
                    f"[LedgerSchemaDrift] {ctx}: field 'phase' must be a string when split_audit phase scoping "
                    f"is enabled, got {type(raw_phase).__name__}"
                )
                continue
            phase_val = raw_phase.strip() if isinstance(raw_phase, str) else ""

        kind_val = ""
        if kind_scoping_active:
            raw_kind = rec.get("run_kind")
            if raw_kind is not None and not isinstance(raw_kind, str):
                issues.append(
                    f"[LedgerSchemaDrift] {ctx}: field 'run_kind' must be a string when split_audit run_kind "
                    f"scoping is enabled, got {type(raw_kind).__name__}"
                )
                continue
            kind_val = raw_kind.strip() if isinstance(raw_kind, str) else ""

        if phase_val and phase_val in ex_phases:
            continue
        if kind_val and kind_val in ex_kinds:
            continue
        if req_phases and phase_val not in req_phases:
            continue
        if req_kinds and kind_val not in req_kinds:
            continue

        sa = rec.get("split_audit")
        if sa is None:
            issues.append(
                f"[LedgerSplitAuditMissing] {ctx}: "
                "promoted run is missing required 'split_audit' provenance block"
            )
            continue
        for err in verify_split_audit_block(sa, require_verified=True, context=ctx):
            if err.startswith("[SplitAuditInvalid]"):
                issues.append(err.replace("[SplitAuditInvalid]", "[LedgerSplitAuditInvalid]", 1))
            else:
                issues.append(f"[LedgerSplitAuditInvalid] {err}")
    return issues


_NON_RATE_METRIC_TOKENS = ("loss", "latency", "time", "duration", "fps", "count", "epoch", "lr", "ram", "memory", "size")
_DATA_CHANGE_KEYS = ("train_count", "dataset_size", "num_samples", "imgsz", "resolution", "image_size")


def _extract_arch_key(rec: Mapping[str, Any]) -> str:
    params = rec.get("params") if isinstance(rec.get("params"), dict) else {}
    for key in ("architecture", "model", "backbone"):
        val = params.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return "__default__"


def _data_volume_signature(rec: Mapping[str, Any]) -> Dict[str, Any]:
    params = rec.get("params") if isinstance(rec.get("params"), dict) else {}
    sig: Dict[str, Any] = {}
    for k in _DATA_CHANGE_KEYS:
        if k in params and params[k] is not None:
            sig[k] = params[k]
    sa = rec.get("split_audit")
    if isinstance(sa, dict) and sa.get("train_count") is not None:
        sig["split_audit.train_count"] = sa["train_count"]
    return sig


def _data_volume_changed(base_rec: Mapping[str, Any], cand_rec: Mapping[str, Any]) -> bool:
    base_sig = _data_volume_signature(base_rec)
    cand_sig = _data_volume_signature(cand_rec)
    for k in set(base_sig.keys()) | set(cand_sig.keys()):
        if k == "split_audit.train_count":
            if k in base_sig and k in cand_sig and base_sig[k] != cand_sig[k]:
                return True
            continue
        if base_sig.get(k) != cand_sig.get(k):
            return True
    return False


def _is_rate_metric_key(metric_key: str) -> bool:
    low = metric_key.lower()
    return not any(tok in low for tok in _NON_RATE_METRIC_TOKENS)


def detect_suspicious_metric_jumps(
    ledger_path: Path,
    *,
    jump_threshold_pp: float = 20.0,
) -> List[str]:
    """Emit advisory warnings when a run jumps > `jump_threshold_pp` over a clean-split matched baseline."""
    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {path}")
    rows = load_ledger_entries(path)
    baselines: Dict[str, Dict[str, Any]] = {}
    for rec in rows:
        if str(rec.get("status") or "").strip() != "baseline":
            continue
        sa = rec.get("split_audit")
        if sa is None or verify_split_audit_block(sa, require_verified=True):
            continue
        arch = _extract_arch_key(rec)
        baselines.setdefault(arch, rec)

    advisories: List[str] = []
    if not baselines:
        return advisories

    for rec in rows:
        rid = str(rec["run_id"]).strip()
        status = str(rec.get("status") or "").strip()
        if status in ("baseline", "rejected_dead_end"):
            continue
        arch = _extract_arch_key(rec)
        base = baselines.get(arch)
        if base is None or str(base["run_id"]).strip() == rid:
            continue
        if _data_volume_changed(base, rec):
            continue
        base_metrics = flatten_numeric_metrics(base.get("metrics") or {})
        cand_metrics = flatten_numeric_metrics(rec.get("metrics") or {})
        for mkey, bval in sorted(base_metrics.items()):
            if mkey not in cand_metrics or not _is_rate_metric_key(mkey):
                continue
            cval = cand_metrics[mkey]
            scale_tol = (jump_threshold_pp / 100.0) if max(abs(bval), abs(cval)) <= 1.05 else jump_threshold_pp
            delta = cval - bval
            if delta > scale_tol:
                advisories.append(
                    f"[LedgerMetricJumpAdvisory] {ledger_path.name} run {rid!r} jumped +{delta:.4f} "
                    f"on '{mkey}' vs clean-split baseline {base['run_id']!r} ({bval:.4f} -> {cval:.4f}) "
                    "with unchanged data-volume/resolution params — verify split disjointness."
                )
                break
    return advisories


def restore_locked_checkpoint(
    lock_id: str,
    *,
    bench_dir: Path,
    repo_root: Path,
    vault_root: Path,
    restore_code: bool = False,
) -> List[str]:
    """Restore verified read-only vault files for ``lock_id`` back into ``repo_root``."""
    locks = load_locked_checkpoints(bench_dir)
    entry = next((lk for lk in locks if str(lk.get("lock_id") or "") == lock_id), None)
    if entry is None:
        raise ValueError(f"Unknown lock_id {lock_id!r} in {bench_dir}")
    expected_hash = str(entry.get("content_sha256") or "")
    actual_hash = compute_canonical_json_sha256(_lock_payload_for_hash(entry))
    if not expected_hash or expected_hash != actual_hash:
        raise ValueError(f"Checkpoint lock {lock_id!r}: content_sha256 missing or mismatch (manifest tampered)")
    if not _LOCK_ID_RE.match(lock_id):
        raise ValueError(f"Invalid lock_id {lock_id!r}; must match {_LOCK_ID_RE.pattern}")
    root_res = Path(repo_root).resolve()
    vault_root_res = Path(vault_root).resolve()
    vault_dir = (vault_root_res / lock_id).resolve()
    try:
        vault_dir.relative_to(vault_root_res)
    except ValueError as exc:
        raise ValueError(f"lock_id {lock_id!r} escapes vault_root {vault_root_res}") from exc
    specs = list(entry.get("artifacts", ())) + (list(entry.get("code_files", ())) if restore_code else [])
    restored: List[str] = []
    for spec in specs:
        raw_vrel = str(spec["vault_relpath"]).replace("\\", "/").strip()
        if not raw_vrel or Path(raw_vrel).is_absolute():
            raise ValueError(f"Unsafe vault_relpath {raw_vrel!r} for lock {lock_id!r}")
        src = (vault_dir / raw_vrel).resolve()
        try:
            src.relative_to(vault_dir)
        except ValueError as exc:
            raise ValueError(f"vault_relpath {raw_vrel!r} escapes vault_dir {vault_dir}") from exc
        if not src.is_file():
            raise FileNotFoundError(f"Missing vaulted file for {lock_id!r}: {src}")
        if compute_file_sha256(src) != spec["sha256"]:
            raise ValueError(f"Vault integrity failure for {src}")
        rel = _normalize_relpath(spec["repo_relpath"], root_res)
        dst = root_res / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        os.chmod(dst, stat.S_IWRITE | stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
        restored.append(rel)
    return restored


def _md_escape(val: Any) -> str:
    return str(val).replace("|", "\\|").replace("\n", " ").strip()


def render_ledger_markdown(
    rows: Sequence[Mapping[str, Any]],
    *,
    title: str = "Experiment Ledger",
) -> str:
    """Render deterministic Markdown summary table for append-only experiment ledger rows."""
    sorted_rows = sorted(
        rows,
        key=lambda r: (str(r.get("timestamp_utc") or ""), str(r.get("run_id") or "")),
    )
    lines: List[str] = [
        f"# {_md_escape(title)}",
        "",
        f"Total runs: `{len(sorted_rows)}`",
        "",
        "| run_id | status | timestamp_utc | metrics | git | split_audit |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for row in sorted_rows:
        run_id = _md_escape(row.get("run_id") or "-")
        status = _md_escape(row.get("status") or "-")
        ts = _md_escape(row.get("timestamp_utc") or "-")
        flat_metrics = flatten_numeric_metrics(row.get("metrics") or {})
        metric_str = (
            ", ".join(f"{k}={flat_metrics[k]:.4g}" for k in sorted(flat_metrics)[:8])
            if flat_metrics
            else "-"
        )
        raw_sha = str(row.get("git_commit_sha") or "").strip()
        is_dirty = bool(row.get("git_tree_dirty"))
        if not raw_sha:
            git_info = row.get("git")
            if isinstance(git_info, Mapping) and git_info.get("commit"):
                raw_sha = str(git_info["commit"]).strip()
                is_dirty = bool(git_info.get("dirty"))
        git_str = f"`{raw_sha[:10]}`{' (dirty)' if is_dirty else ''}" if raw_sha else "-"
        sa = row.get("split_audit")
        if isinstance(sa, Mapping):
            sa_str = "verified" if sa.get("zero_leakage_verified") else "failed"
        else:
            sa_str = "-"
        lines.append(
            f"| `{run_id}` | `{status}` | {_md_escape(ts)} | {_md_escape(metric_str)} | {_md_escape(git_str)} | {_md_escape(sa_str)} |"
        )
    return "\n".join(lines) + "\n"


def write_ledger_markdown(
    ledger_path: Path,
    markdown_path: Path,
    *,
    title: str = "Experiment Ledger",
) -> Path:
    """Atomically render and write a deterministic Markdown summary of ``ledger_path``."""
    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {path}")
    rows = load_ledger_entries(path)
    content = render_ledger_markdown(rows, title=title)
    out = Path(markdown_path)
    atomic_write_text(out, content)
    return out


def analyze_ledger_hill_climbing(
    ledger_path: Path,
    *,
    suite_filter: Optional[str] = None,
    phase_filter: Optional[str] = None,
    objective: Optional[str] = None,
    goals: Sequence[str] = (),
    stagnation_threshold: int = 5,
    selection_metric_allowlist: Sequence[str] = (),
) -> Dict[str, Any]:
    """Analyze per-suite/per-phase hill-climbing trajectory, goal satisfaction, and capacity-wall streaks."""
    return analyze_ledger_hill_climbing_impl(
        ledger_path,
        load_entries_fn=load_ledger_entries,
        verify_env_prov_fn=verify_env_provenance_block,
        flatten_metrics_fn=flatten_numeric_metrics,
        valid_statuses=VALID_RUN_STATUSES,
        suite_filter=suite_filter,
        phase_filter=phase_filter,
        objective=objective,
        goals=goals,
        stagnation_threshold=stagnation_threshold,
        selection_metric_allowlist=selection_metric_allowlist,
    )


def sanitize_mlflow_key(raw_key: str) -> str:
    """Normalize nested metric/parameter keys for MLflow identifiers."""
    cleaned = raw_key.replace("<->", "_vs_").replace("%", "pct").replace("@", "_at_")
    cleaned = _MLFLOW_UNSAFE_KEY_RE.sub("_", cleaned)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("_")
    return cleaned[:240] if cleaned else "metric"


def flatten_numeric_metrics(obj: Any, prefix: str = "") -> Dict[str, float]:
    """Recursively extract finite numeric leaf metrics from nested dicts."""
    out: Dict[str, float] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_s = sanitize_mlflow_key(f"{prefix}.{k}" if prefix else str(k))
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, float)):
                fv = float(v)
                if math.isfinite(fv):
                    out[key_s] = fv
            elif isinstance(v, dict):
                out.update(flatten_numeric_metrics(v, prefix=key_s))
    return out


def sync_records_to_mlflow(
    records: Iterable[Dict[str, Any]],
    *,
    tracking_uri: str,
    experiment_name: str,
    tag_prefix: str = "rule0",
) -> Dict[str, Any]:
    """Idempotently mirror ledger records into local SQLite MLflow if `mlflow` is installed."""
    os.environ.setdefault("MLFLOW_DISABLE_AGENT_HINT", "1")
    try:
        import mlflow  # type: ignore[import-not-found]
    except ImportError:
        return {"available": False, "synced_count": 0, "skipped_existing": 0, "tracking_uri": tracking_uri}

    mlflow.set_tracking_uri(tracking_uri)
    exp = mlflow.get_experiment_by_name(experiment_name)
    exp_id = exp.experiment_id if exp is not None else mlflow.create_experiment(experiment_name)
    id_tag = f"{tag_prefix}.run_id"
    existing_runs = mlflow.search_runs(experiment_ids=[exp_id], output_format="list")
    existing_ids = {
        str((r.data.tags or {}).get(id_tag)) for r in existing_runs if (r.data.tags or {}).get(id_tag)
    }

    synced = 0
    skipped = 0
    for rec in records:
        rid = str(rec["run_id"])
        if rid in existing_ids:
            skipped += 1
            continue
        with mlflow.start_run(experiment_id=exp_id, run_name=rid):
            tags = {
                id_tag: rid,
                f"{tag_prefix}.status": str(rec.get("status") or ""),
                f"{tag_prefix}.git_commit_sha": str(rec.get("git_commit_sha") or ""),
                f"{tag_prefix}.hypothesis": str(rec.get("hypothesis") or "")[:2000],
                f"{tag_prefix}.finding": str(rec.get("finding") or "")[:2000],
            }
            mlflow.set_tags({k: v for k, v in tags.items() if v})
            flat_metrics = flatten_numeric_metrics(rec.get("metrics") or {})
            if flat_metrics:
                mlflow.log_metrics(flat_metrics)
        synced += 1
    return {
        "available": True,
        "tracking_uri": tracking_uri,
        "experiment_name": experiment_name,
        "synced_count": synced,
        "skipped_existing": skipped,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="rule0 Experiment Ledger & Checkpoint Vault CLI")
    parser.add_argument("--ledger", required=True, type=str, help="Path to JSONL experiment ledger")
    parser.add_argument("--verify", action="store_true", help="Verify JSONL syntax, finite floats, and unique run_ids")
    parser.add_argument(
        "--no-check-prf1",
        action="store_true",
        help="Skip P/R/F1 harmonic-mean consistency check during --verify",
    )
    parser.add_argument("--list", action="store_true", help="List run summaries")
    parser.add_argument("--verify-locks", action="store_true", help="Verify locked_checkpoints.json and vault")
    parser.add_argument("--vault-root", type=str, default=None, help="Vault root directory for locked checkpoints")
    parser.add_argument("--require-vault", action="store_true", help="Fail closed if vault files are missing")
    parser.add_argument(
        "--check-split-audit",
        action="store_true",
        help="Verify promoted runs carry valid SHA-256 integrity-checked split_audit blocks",
    )
    parser.add_argument(
        "--legacy-run-id",
        action="append",
        default=[],
        help="Grandfathered legacy run_id for --check-split-audit (repeatable)",
    )
    parser.add_argument(
        "--required-phase",
        action="append",
        default=[],
        help="Restrict --check-split-audit to promoted runs matching this phase (repeatable)",
    )
    parser.add_argument(
        "--exempt-phase",
        action="append",
        default=[],
        help="Exempt promoted runs matching this phase from --check-split-audit (repeatable)",
    )
    parser.add_argument(
        "--required-run-kind",
        action="append",
        default=[],
        help="Restrict --check-split-audit to promoted runs matching this run_kind (repeatable)",
    )
    parser.add_argument(
        "--exempt-run-kind",
        action="append",
        default=[],
        help="Exempt promoted runs matching this run_kind from --check-split-audit (repeatable)",
    )
    parser.add_argument(
        "--check-jumps",
        action="store_true",
        help="Emit advisory warnings for suspicious single-step metric jumps",
    )
    parser.add_argument(
        "--jump-threshold-pp",
        type=float,
        default=20.0,
        help="Percentage-point threshold for --check-jumps (default: 20.0)",
    )
    parser.add_argument(
        "--render-markdown",
        type=str,
        default=None,
        metavar="PATH",
        help="Atomically render deterministic Markdown summary of --ledger to PATH",
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        default=None,
        metavar=("RUN_ID_A", "RUN_ID_B"),
        help="Compare 4-layer env_provenance between two runs and emit ENV_DRIFT on world mismatch",
    )
    parser.add_argument(
        "--strict-env-match",
        action="store_true",
        help="Exit non-zero under --compare when env_world_sha256 differs or env_provenance is missing",
    )
    parser.add_argument(
        "--require-env-provenance",
        action="store_true",
        help="Fail --verify if any promoted run lacks a verified env_provenance block",
    )
    parser.add_argument(
        "--forbid-dirty-tree",
        action="store_true",
        help="Fail --verify if any promoted run was recorded with a dirty working tree",
    )
    parser.add_argument(
        "--reject-noop-warmstart-export",
        action="store_true",
        help="Promote WARMSTART_NOOP_EPOCH0 warnings to fail-closed errors during --verify",
    )
    parser.add_argument(
        "--env-legacy-run-id",
        action="append",
        default=[],
        help="Grandfathered legacy run_id for --verify --require-env-provenance (repeatable)",
    )
    parser.add_argument(
        "--dirty-legacy-run-id",
        action="append",
        default=[],
        help="Grandfathered legacy run_id for --verify --forbid-dirty-tree (repeatable)",
    )
    parser.add_argument(
        "--env-required-phase",
        action="append",
        default=[],
        help="Restrict --verify --require-env-provenance to promoted runs matching this phase (repeatable)",
    )
    parser.add_argument(
        "--env-exempt-phase",
        action="append",
        default=[],
        help="Exempt promoted runs matching this phase from --verify --require-env-provenance (repeatable)",
    )
    parser.add_argument(
        "--env-required-run-kind",
        action="append",
        default=[],
        help="Restrict --verify --require-env-provenance to promoted runs matching this run_kind (repeatable)",
    )
    parser.add_argument(
        "--env-exempt-run-kind",
        action="append",
        default=[],
        help="Exempt promoted runs matching this run_kind from --verify --require-env-provenance (repeatable)",
    )
    parser.add_argument(
        "--hill-climb",
        action="store_true",
        help="Analyze hill-climbing progression, champion trajectory, goal gates, and capacity-wall stagnation streaks",
    )
    parser.add_argument(
        "--suite",
        type=str,
        default=None,
        help="Filter --hill-climb to a single eval_suite/suite name",
    )
    parser.add_argument(
        "--phase",
        type=str,
        default=None,
        help="Filter --hill-climb to a single phase name",
    )
    parser.add_argument(
        "--objective",
        type=str,
        default=None,
        help="Optional objective for --hill-climb ('maximize:<metric>' or 'minimize:<metric>')",
    )
    parser.add_argument(
        "--goal",
        action="append",
        default=[],
        help="Optional goal constraint for --hill-climb ('<metric> >=|<=|>|< <number>', repeatable)",
    )
    parser.add_argument(
        "--stagnation-threshold",
        type=int,
        default=5,
        help="Consecutive non-improving / rejected_dead_end runs before flagging a capacity-wall advisory (default: 5)",
    )
    parser.add_argument(
        "--selection-metric-allowlist",
        action="append",
        default=[],
        help="Allowed checkpoint selection metric name for --hill-climb SELECTION_METRIC_MISALIGNMENT checks (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    return parser


def _execute_ledger_cli(ledger_path: Path, args: argparse.Namespace) -> int:
    if not ledger_path.is_file():
        raise FileNotFoundError(f"Ledger file does not exist: {ledger_path}")

    has_action = any(
        (
            bool(args.verify),
            bool(args.list),
            bool(args.verify_locks),
            bool(args.check_split_audit),
            bool(args.check_jumps),
            bool(args.render_markdown),
            bool(args.compare),
            bool(args.hill_climb),
        )
    )
    if args.strict_env_match and not args.compare:
        raise ValueError("--strict-env-match requires --compare")
    if args.require_env_provenance and not args.verify:
        raise ValueError("--require-env-provenance requires --verify")
    if args.forbid_dirty_tree and not args.verify:
        raise ValueError("--forbid-dirty-tree requires --verify")
    if args.reject_noop_warmstart_export and not args.verify:
        raise ValueError("--reject-noop-warmstart-export requires --verify")
    if not has_action:
        raise ValueError(
            "At least one action flag is required "
            "(--verify, --list, --verify-locks, --check-split-audit, --check-jumps, --render-markdown, --compare, or --hill-climb)"
        )
    if args.verify_locks and not args.vault_root:
        raise ValueError("--verify-locks requires --vault-root")

    exit_code = 0
    action_results: Dict[str, Dict[str, Any]] = {}
    if args.verify:
        res = verify_ledger_file(
            ledger_path,
            check_prf1=not args.no_check_prf1,
            require_env_provenance_for_promoted=bool(args.require_env_provenance),
            forbid_dirty_tree_for_promoted=bool(args.forbid_dirty_tree),
            reject_noop_warmstart_export=bool(args.reject_noop_warmstart_export),
            legacy_run_ids=args.env_legacy_run_id,
            dirty_tree_legacy_run_ids=args.dirty_legacy_run_id,
            required_phases=args.env_required_phase,
            exempt_phases=args.env_exempt_phase,
            required_run_kinds=args.env_required_run_kind,
            exempt_run_kinds=args.env_exempt_run_kind,
        )
        action_results["verify"] = res
        if not res["ok"]:
            exit_code = 1
        if not args.json:
            print(json.dumps(res, indent=2, allow_nan=False))
    if args.list:
        rows = load_ledger_entries(ledger_path)
        action_results["list"] = {"ok": True, "row_count": len(rows), "rows": rows}
        if not args.json:
            for row in rows:
                print(
                    f"{row['run_id']}\t{row.get('status', '-')}\t{row.get('timestamp_utc', '-')}\t{row.get('title', '')}"
                )
    if args.verify_locks:
        res = verify_locked_checkpoints(
            ledger_path.parent,
            vault_root=Path(args.vault_root),
            ledger_filename=ledger_path.name,
            require_vault_files=args.require_vault,
        )
        action_results["verify_locks"] = res
        if not res["ok"]:
            exit_code = 1
        if not args.json:
            print(json.dumps(res, indent=2, allow_nan=False))
    if args.check_split_audit:
        viols = audit_ledger_split_provenance(
            ledger_path,
            legacy_run_ids=args.legacy_run_id,
            required_phases=args.required_phase,
            exempt_phases=args.exempt_phase,
            required_run_kinds=args.required_run_kind,
            exempt_run_kinds=args.exempt_run_kind,
        )
        sa_res = {"ok": not viols, "violations": viols}
        action_results["check_split_audit"] = sa_res
        if viols:
            exit_code = 1
        if not args.json:
            print(json.dumps(sa_res, indent=2, allow_nan=False))
    if args.check_jumps:
        advisories = detect_suspicious_metric_jumps(ledger_path, jump_threshold_pp=args.jump_threshold_pp)
        jump_res = {"advisory_count": len(advisories), "advisories": advisories}
        action_results["check_jumps"] = {"ok": True, **jump_res}
        if not args.json:
            print(json.dumps(jump_res, indent=2, allow_nan=False))
    if args.render_markdown:
        written = write_ledger_markdown(ledger_path, Path(args.render_markdown))
        action_results["render_markdown"] = {"ok": True, "ledger": str(ledger_path), "markdown_path": str(written)}
        if not args.json:
            print(f"Rendered ledger Markdown summary: {written}")
    if args.compare:
        cmp_res = compare_ledger_runs(
            ledger_path,
            args.compare[0],
            args.compare[1],
            strict_env_match=bool(args.strict_env_match),
        )
        action_results["compare"] = cmp_res
        if not cmp_res["ok"]:
            exit_code = 1
        if not args.json:
            print(json.dumps(cmp_res, indent=2, allow_nan=False))
    if args.hill_climb:
        hc_res = analyze_ledger_hill_climbing(
            ledger_path,
            suite_filter=args.suite,
            phase_filter=args.phase,
            objective=args.objective,
            goals=args.goal,
            stagnation_threshold=args.stagnation_threshold,
            selection_metric_allowlist=args.selection_metric_allowlist,
        )
        action_results["hill_climb"] = hc_res
        if not args.json:
            print(render_ledger_hill_climbing_markdown(hc_res).rstrip())

    if args.json:
        if len(action_results) == 1:
            print(json.dumps(next(iter(action_results.values())), indent=2, allow_nan=False))
        else:
            combined: Dict[str, Any] = {
                "ok": exit_code == 0,
                "ledger": str(ledger_path),
                **action_results,
            }
            print(json.dumps(combined, indent=2, allow_nan=False))
    return exit_code


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    ledger_path = Path(args.ledger).resolve()
    try:
        return _execute_ledger_cli(ledger_path, args)
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "ledger": str(ledger_path), "error": str(exc)}, indent=2, allow_nan=False))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
