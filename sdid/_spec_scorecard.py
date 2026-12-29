"""SDID Design Survival / Design Redos, S0 catches, T_design, and Hill-Climbing Scorecard (`#46`).

Pure Python standard library (`0s` startup), read-only, strictly human-diagnostic (`DEC-023`).
Computes:
  1. Right-censored 7d / 14d / 30d Accepted `DEC-*` Design Survival & Design Redos
     (mechanically separating normal lifecycle progression, triggered Twin-Loop reopens,
     and unplanned design redos)
  2. Right-censored 7d / 14d `CONTRACT-*.md` & `spec/schemas/*.json` breaking-change survival
  3. `spec/architecture/system_graph.json` stability (additive growth vs. module re-homing /
     `forbidden_deps` relaxations)
  4. Design-Redo Blast Radius (prod LOC rewritten in same commit + next 72h)
  5. Design-vs-Code Redo 4-Quadrant Diagnosis (`target_state`, `cheap_stage0_iteration`,
     `spec_theater`, `late_design_discovery`)
  6. Stage 0 (S0) pre-code catches, `T_design` lead time, and provisional stall rate (`>14d`)
  7. Architectural scatter (avg `system_graph.json` nodes per `feat` commit), `spec/` module
     coverage %, and optional `EVAL-*` / ledger hill-climbing efficiency & wasted-run avoidance
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_brownfield import match_module_glob
from sdid._spec_gaps import summarize_sim_coverage_from_disk, summarize_spec_gaps
from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, load_config

_COMMIT_MARKER = "__SDID_SCORECARD_COMMIT__"
_PROD_CODE_RE = re.compile(r"\.(?:py|ts|tsx|js|jsx|mjs|cjs|rs|go|java|kt|cs|cpp|cc|c|h|hpp|rb|swift|sql|sh)$", re.I)
_TEST_FILE_RE = re.compile(
    r"(?:^|/)tests?/|test_[^/]+\.py$|_test\.(?:py|ts|tsx|js|rs|go)$|\.(?:test|spec)\.(?:ts|tsx|js|jsx)$",
    re.I,
)
_FEAT_RE = re.compile(r"^(?:feat)(?:\([^)]*\))?!?:", re.I)
_TRIGGER_CITATION_RE = re.compile(
    r"\b(?:reopen[_ -]?triggers?|EVAL-[A-Za-z0-9_.-]+|twin[- ]loop|ledger(?:\.jsonl)?|triggered|empirical|experiment)\b",
    re.I,
)
_BREAKING_CONTRACT_MSG_RE = re.compile(
    r"\b(?:breaking|break|revert|remove|narrow|deprecate)\b",
    re.I,
)
_SPEC_HYGIENE_RE = re.compile(
    r"(?:^chore\((?:sdid|spec|docs)\)|annotation\s+only|no\s+policy\b|slim\s+>\s*\d+\s*kb|"
    r"si[- ]unit\s+(?:equivalence|annotation)|format(?:ting)?\s+only)",
    re.I,
)
_BULLET_BOLD_KEY_RE = re.compile(r"^-\s+\*\*([^*]+?)\*\*")
_BULLET_CODE_KEY_RE = re.compile(r"^-\s+`([^`]+)`")
_LIFECYCLE_ONLY_DEC_KEYS: frozenset[str] = frozenset(
    {
        "evidence_refs",
        "verification_tests",
        "negative_verification_tests",
        "source_issues",
        "source_prs",
        "best_so_far",
        "tracking_issues",
    }
)
_CORE_DEC_KEYS: Tuple[str, ...] = (
    "title",
    "tier",
    "owner_node",
    "decision",
    "constraints",
    "anti_specs",
    "reopen_triggers",
    "operating_envelope",
    "project_goals",
    "objective",
    "resolution_mode",
    "regime_graduation",
    "superseded_by",
)
_APPEND_ONLY_HEADINGS: frozenset[str] = frozenset(
    {
        "evidence",
        "references",
        "verification",
        "verification tests",
        "links",
        "changelog",
        "history",
    }
)
_PROVISIONAL_STATUSES: frozenset[str] = frozenset({"provisional", "draft", "proposed", "open", "planned"})
_ACCEPTED_DEC_STATUSES: frozenset[str] = frozenset({"accepted"})
_ACTIVE_CAP_STATUSES: frozenset[str] = frozenset({"active", "implemented", "accepted"})
_REVERSAL_DEC_STATUSES: frozenset[str] = frozenset({"deprecated", "superseded", "rejected", "reopened", "provisional"})

QUADRANT_DESIGN_THRESHOLD_PCT = 15.0
QUADRANT_CODE_THRESHOLD_PCT = 15.0


def _pct(num: float, den: float) -> Optional[float]:
    if den <= 0:
        return None
    return round(100.0 * float(num) / float(den), 2)


def _median(vals: Sequence[float]) -> Optional[float]:
    if not vals:
        return None
    s = sorted(float(v) for v in vals)
    n = len(s)
    mid = n // 2
    if n % 2 == 1:
        return round(s[mid], 2)
    return round((s[mid - 1] + s[mid]) / 2.0, 2)


def _parse_iso_ts(raw: Any) -> Optional[int]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _safe_finite_float(val: Any) -> Optional[float]:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        f = float(val)
    except OverflowError:
        return None
    return f if math.isfinite(f) else None


def _strip_dot_slash(raw: str) -> str:
    s = str(raw or "").strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _is_prod_code_file(rel: str, spec_rel: str) -> bool:
    norm = _strip_dot_slash(rel)
    if not norm:
        return False
    if norm == spec_rel or norm.startswith(spec_rel + "/"):
        return False
    if _TEST_FILE_RE.search(norm):
        return False
    return bool(_PROD_CODE_RE.search(norm))


def _run_git(root: Path, args: Sequence[str], *, timeout: float = 20.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        sys.stderr.write(f"WARNING: git {' '.join(args[:4])} failed: {exc}\n")
        return 1, "", str(exc)


def _git_show_text(root: Path, sha: str, rel_posix: str) -> Optional[str]:
    rc, out, _err = _run_git(root, ["show", f"{sha}:{rel_posix}"], timeout=15.0)
    if rc != 0:
        return None
    return out


def _git_latest_commit_ts(root: Path) -> Optional[int]:
    rc, out, _err = _run_git(root, ["log", "-1", "--format=%ct"], timeout=10.0)
    if rc != 0 or not out.strip():
        return None
    try:
        return int(out.strip())
    except ValueError:
        return None


def _collect_path_history_commits(root: Path, pathspec: str) -> List[Dict[str, Any]]:
    """Collect chronological first-parent commits touching ``pathspec`` with name-status entries."""
    rc, out, _err = _run_git(
        root,
        [
            "log",
            "--first-parent",
            "-m",
            "--reverse",
            f"--format={_COMMIT_MARKER}%x1f%H%x1f%ct%x1f%s%x1f%b%x1e",
            "--name-status",
            "--",
            pathspec,
        ],
        timeout=30.0,
    )
    if rc != 0 or not out.strip():
        return []

    commits_by_sha: Dict[str, Dict[str, Any]] = {}
    ordered_shas: List[str] = []
    for chunk in out.split(_COMMIT_MARKER):
        if not chunk.strip():
            continue
        if "\x1e" not in chunk:
            continue
        header, rest = chunk.split("\x1e", 1)
        parts = header.lstrip("\x1f").split("\x1f")
        if len(parts) < 4:
            continue
        sha = parts[0].strip()
        try:
            ts = int(parts[1].strip())
        except ValueError:
            continue
        subject = parts[2].strip()
        body = parts[3].strip()
        if sha not in commits_by_sha:
            commits_by_sha[sha] = {
                "sha": sha,
                "ts": ts,
                "subject": subject,
                "body": body,
                "changes": [],
                "_seen_files": set(),
            }
            ordered_shas.append(sha)
        entry = commits_by_sha[sha]
        for line in rest.splitlines():
            line = line.strip()
            if not line or "\t" not in line:
                continue
            cols = line.split("\t")
            status = cols[0].strip()
            if status.startswith(("R", "C")) and len(cols) >= 3:
                fpath = cols[2].strip().replace("\\", "/")
            elif len(cols) >= 2:
                fpath = cols[1].strip().replace("\\", "/")
            else:
                continue
            key = (status[:1], fpath)
            if key not in entry["_seen_files"]:
                entry["_seen_files"].add(key)
                entry["changes"].append((status[:1], fpath))

    result: List[Dict[str, Any]] = []
    for sha in ordered_shas:
        item = commits_by_sha[sha]
        item.pop("_seen_files", None)
        result.append(item)
    return result


def _strip_append_only_markdown_sections(body: str) -> str:
    """Return normalized Markdown body excluding append-only Evidence/Verification/References sections."""
    kept: List[str] = []
    skipping = False
    for raw_line in body.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("#"):
            heading_txt = stripped.lstrip("#").strip().lower()
            skipping = heading_txt in _APPEND_ONLY_HEADINGS
            if not skipping:
                kept.append(stripped)
            continue
        if not skipping and stripped:
            kept.append(stripped)
    return "\n".join(kept)


def _normalize_dec_core(frontmatter: Mapping[str, Any], body: str) -> Tuple[str, str]:
    core_map: Dict[str, Any] = {}
    for k in _CORE_DEC_KEYS:
        if k in frontmatter:
            core_map[k] = frontmatter[k]
    core_json = json.dumps(core_map, sort_keys=True, ensure_ascii=False)
    core_body = _strip_append_only_markdown_sections(body)
    return core_json, core_body


def _has_eval_or_ledger_evidence_growth(prev_fm: Mapping[str, Any], curr_fm: Mapping[str, Any]) -> bool:
    prev_refs = {str(x) for x in (prev_fm.get("evidence_refs") or ()) if isinstance(x, str)}
    curr_refs = {str(x) for x in (curr_fm.get("evidence_refs") or ()) if isinstance(x, str)}
    added_refs = curr_refs - prev_refs
    for ref in added_refs:
        if _TRIGGER_CITATION_RE.search(ref):
            return True
    if curr_fm.get("best_so_far") and curr_fm.get("best_so_far") != prev_fm.get("best_so_far"):
        return True
    return False


def _classify_post_acceptance_dec_edit(
    prev_fm: Mapping[str, Any],
    prev_body: str,
    curr_fm: Mapping[str, Any],
    curr_body: str,
    *,
    commit_subject: str,
    commit_body: str,
    change_status: str,
    decs_touched_in_commit: int = 1,
) -> str:
    """Classify a post-acceptance `DEC-*` commit into lifecycle_progression, triggered_reopen, or unplanned_redo."""
    msg = f"{commit_subject}\n{commit_body}"
    prev_status = str(prev_fm.get("status") or "").strip().lower()
    curr_status = str(curr_fm.get("status") or "").strip().lower()

    if change_status == "D":
        return "triggered_reopen" if _TRIGGER_CITATION_RE.search(msg) else "unplanned_redo"

    prev_core_fm, prev_core_body = _normalize_dec_core(prev_fm, prev_body)
    curr_core_fm, curr_core_body = _normalize_dec_core(curr_fm, curr_body)

    # Check if only lifecycle metadata keys changed while status stayed accepted
    if (
        prev_status in _ACCEPTED_DEC_STATUSES
        and curr_status in _ACCEPTED_DEC_STATUSES
        and prev_core_fm == curr_core_fm
        and prev_core_body == curr_core_body
    ):
        changed_keys = {
            k for k in (set(prev_fm.keys()) | set(curr_fm.keys())) if prev_fm.get(k) != curr_fm.get(k)
        }
        if not changed_keys or changed_keys.issubset(_LIFECYCLE_ONLY_DEC_KEYS):
            return "lifecycle_progression"

    # Bulk spec-hygiene or explicit annotation-only chores that keep status accepted and core frontmatter intact
    if prev_status in _ACCEPTED_DEC_STATUSES and curr_status in _ACCEPTED_DEC_STATUSES and prev_core_fm == curr_core_fm:
        added_body_lines = "\n".join(set(curr_body.splitlines()) - set(prev_body.splitlines()))
        if decs_touched_in_commit >= 5 or _SPEC_HYGIENE_RE.search(msg) or _SPEC_HYGIENE_RE.search(added_body_lines):
            return "lifecycle_progression"

    # Substantive edit or status reversal after acceptance
    if _TRIGGER_CITATION_RE.search(msg) or _has_eval_or_ledger_evidence_growth(prev_fm, curr_fm):
        return "triggered_reopen"
    if curr_status in _REVERSAL_DEC_STATUSES:
        return "unplanned_redo"
    if (prev_core_fm, prev_core_body) != (curr_core_fm, curr_core_body):
        return "unplanned_redo"
    return "lifecycle_progression"


def _collect_all_prod_commits(root: Path, spec_rel: str) -> List[Dict[str, Any]]:
    """Collect chronological first-parent commits with prod LOC deleted/added and file lists."""
    rc, out, _err = _run_git(
        root,
        [
            "log",
            "--first-parent",
            "-m",
            "--reverse",
            f"--format={_COMMIT_MARKER}%x1f%H%x1f%ct%x1f%s%x1e",
            "--numstat",
        ],
        timeout=30.0,
    )
    if rc != 0 or not out.strip():
        return []

    by_sha: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for chunk in out.split(_COMMIT_MARKER):
        if not chunk.strip() or "\x1e" not in chunk:
            continue
        header, rest = chunk.split("\x1e", 1)
        parts = header.lstrip("\x1f").split("\x1f")
        if len(parts) < 3:
            continue
        sha = parts[0].strip()
        try:
            ts = int(parts[1].strip())
        except ValueError:
            continue
        subject = parts[2].strip()
        if sha not in by_sha:
            by_sha[sha] = {
                "sha": sha,
                "ts": ts,
                "subject": subject,
                "is_feat": bool(_FEAT_RE.match(subject)),
                "prod_added": 0,
                "prod_deleted": 0,
                "prod_deleted_by_file": {},
                "prod_files": set(),
                "_seen_paths": set(),
            }
            order.append(sha)
        entry = by_sha[sha]
        for line in rest.splitlines():
            line = line.strip()
            if not line or "\t" not in line:
                continue
            cols = line.split("\t")
            if len(cols) < 3:
                continue
            raw_add, raw_del, fpath = cols[0].strip(), cols[1].strip(), cols[2].strip().replace("\\", "/")
            if fpath in entry["_seen_paths"]:
                continue
            entry["_seen_paths"].add(fpath)
            if not _is_prod_code_file(fpath, spec_rel):
                continue
            entry["prod_files"].add(fpath)
            if raw_add.isdigit():
                entry["prod_added"] += int(raw_add)
            if raw_del.isdigit():
                d_int = int(raw_del)
                entry["prod_deleted"] += d_int
                entry["prod_deleted_by_file"][fpath] = entry["prod_deleted_by_file"].get(fpath, 0) + d_int

    res: List[Dict[str, Any]] = []
    for sha in order:
        item = by_sha[sha]
        item.pop("_seen_paths", None)
        item["prod_files"] = sorted(item["prod_files"])
        res.append(item)
    return res


def _git_show_text_cached(
    root: Path,
    sha: str,
    rel_posix: str,
    cache: Optional[Dict[str, Any]],
) -> Optional[str]:
    if cache is None:
        return _git_show_text(root, sha, rel_posix)
    show_map = cache.setdefault("git_show", {})
    key = (sha, rel_posix)
    if key not in show_map:
        show_map[key] = _git_show_text(root, sha, rel_posix)
    return show_map[key]


def _collect_path_history_cached(
    root: Path,
    pathspec: str,
    cache: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    if cache is None:
        return _collect_path_history_commits(root, pathspec)
    hist_map = cache.setdefault("path_history", {})
    if pathspec not in hist_map:
        hist_map[pathspec] = _collect_path_history_commits(root, pathspec)
    return hist_map[pathspec]


def _compute_dec_survival_and_blast_radius(
    root: Path,
    spec_rel: str,
    *,
    win_start: int,
    now_ts: int,
    prod_commits: Sequence[Mapping[str, Any]],
    cache: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    dec_dir_rel = f"{spec_rel}/decisions"
    history = _collect_path_history_cached(root, dec_dir_rel, cache)

    # Track per-DEC lifecycle state across git history
    dec_tracks: Dict[str, Dict[str, Any]] = {}
    for commit in history:
        sha = commit["sha"]
        ts = int(commit["ts"])
        if ts > now_ts:
            continue
        decs_in_commit = sum(
            1
            for _sc, fp in commit["changes"]
            if Path(fp).name.startswith("DEC-") and Path(fp).name.endswith(".md")
        )
        for status_code, fpath in commit["changes"]:
            fname = Path(fpath).name
            if not (fname.startswith("DEC-") and fname.endswith(".md")):
                continue
            track = dec_tracks.setdefault(
                fpath,
                {
                    "path": fpath,
                    "dec_id": fname[:-3],
                    "node_ids": set(),
                    "first_seen_ts": ts,
                    "first_provisional_ts": None,
                    "accepted_ts": None,
                    "accepted_sha": None,
                    "last_fm": None,
                    "last_body": "",
                    "last_status": "",
                    "post_accept_events": [],
                },
            )
            if status_code == "D":
                if track["accepted_ts"] is not None and track["last_fm"] is not None:
                    kind = _classify_post_acceptance_dec_edit(
                        track["last_fm"],
                        track["last_body"],
                        {},
                        "",
                        commit_subject=commit["subject"],
                        commit_body=commit["body"],
                        change_status="D",
                        decs_touched_in_commit=decs_in_commit,
                    )
                    track["post_accept_events"].append(
                        {"sha": sha, "ts": ts, "dt_sec": ts - int(track["accepted_ts"]), "kind": kind}
                    )
                track["last_status"] = "deleted"
                continue

            raw_text = _git_show_text_cached(root, sha, fpath, cache)
            if raw_text is None:
                continue
            try:
                parsed = parse_yaml_subset_frontmatter(
                    raw_text,
                    source=f"{sha[:8]}:{fpath}",
                    flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
                    structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
                )
            except SpecGuardError as exc:
                sys.stderr.write(f"WARNING: skipping malformed historical DEC {sha[:8]}:{fpath}: {exc}\n")
                continue

            fm = parsed.frontmatter
            dec_id = str(fm.get("id") or track["dec_id"]).strip()
            track["dec_id"] = dec_id
            for nkey in ("owner_node", "owner_nodes", "affected_nodes", "nodes"):
                nval = fm.get(nkey)
                if isinstance(nval, str) and nval.strip():
                    track["node_ids"].add(nval.strip())
                elif isinstance(nval, list):
                    for item in nval:
                        if isinstance(item, str) and item.strip():
                            track["node_ids"].add(item.strip())
            curr_status = str(fm.get("status") or "").strip().lower()

            if curr_status in _PROVISIONAL_STATUSES and track["first_provisional_ts"] is None:
                track["first_provisional_ts"] = ts

            if track["accepted_ts"] is None:
                if curr_status in _ACCEPTED_DEC_STATUSES:
                    track["accepted_ts"] = ts
                    track["accepted_sha"] = sha
            else:
                kind = _classify_post_acceptance_dec_edit(
                    track["last_fm"] or {},
                    track["last_body"],
                    fm,
                    parsed.body,
                    commit_subject=commit["subject"],
                    commit_body=commit["body"],
                    change_status=status_code,
                    decs_touched_in_commit=decs_in_commit,
                )
                track["post_accept_events"].append(
                    {"sha": sha, "ts": ts, "dt_sec": ts - int(track["accepted_ts"]), "kind": kind}
                )

            track["last_fm"] = fm
            track["last_body"] = parsed.body
            track["last_status"] = curr_status

    # Right-censored 7d / 14d / 30d survival horizons
    # Cohort alignment: a DEC's H-day maturity timestamp (accepted_ts + H) lies in [win_start, now_ts]
    # i.e. win_start - H <= accepted_ts <= now_ts - H -> strictly right-censored & uniform window width.
    horizons: Dict[str, Dict[str, Any]] = {}
    for days in (7, 14, 30):
        h_sec = days * 86400
        cohort_start = win_start - h_sec
        cohort_end = now_ts - h_sec
        observed = 0
        right_censored = 0
        unplanned_redos = 0
        triggered_reopens = 0
        lifecycle_progressions = 0
        for track in dec_tracks.values():
            acc_ts = track["accepted_ts"]
            if acc_ts is None:
                continue
            if acc_ts > cohort_end and acc_ts >= win_start:
                right_censored += 1
                continue
            if not (cohort_start <= acc_ts <= cohort_end):
                continue
            observed += 1
            within_h = [ev for ev in track["post_accept_events"] if 0 <= int(ev["dt_sec"]) <= h_sec]
            has_unplanned = any(ev["kind"] == "unplanned_redo" for ev in within_h)
            has_triggered = any(ev["kind"] == "triggered_reopen" for ev in within_h)
            has_lifecycle = any(ev["kind"] == "lifecycle_progression" for ev in within_h)
            if has_unplanned:
                unplanned_redos += 1
            elif has_triggered:
                triggered_reopens += 1
            if has_lifecycle:
                lifecycle_progressions += 1

        survived = max(0, observed - unplanned_redos)
        horizons[f"{days}d"] = {
            "observed_accepted_decisions": observed,
            "right_censored_decisions": right_censored,
            "unplanned_redo_count": unplanned_redos,
            "triggered_reopen_count": triggered_reopens,
            "lifecycle_progression_count": lifecycle_progressions,
            "unplanned_redo_pct": _pct(unplanned_redos, observed),
            "triggered_reopen_pct": _pct(triggered_reopens, observed),
            "survival_pct": _pct(survived, observed),
        }

    # Design-Redo Blast Radius: prod LOC deleted/rewritten in same commit + next 72h (scoped to owner_node modules)
    graph_file = root / spec_rel / "architecture" / "system_graph.json"
    node_globs_map: Dict[str, Tuple[str, ...]] = {}
    if graph_file.is_file():
        gsnap = _parse_graph_snapshot(graph_file.read_text(encoding="utf-8"), str(graph_file))
        if gsnap:
            for nid, info in gsnap.items():
                node_globs_map[nid] = tuple(sorted(info["module_globs"]))

    blast_events: List[Dict[str, Any]] = []
    prod_by_sha = {c["sha"]: c for c in prod_commits}
    for track in dec_tracks.values():
        owner_globs_list: List[str] = []
        for nid in sorted(track.get("node_ids") or ()):
            owner_globs_list.extend(node_globs_map.get(nid, ()))
        owner_globs = tuple(dict.fromkeys(owner_globs_list))
        for ev in track["post_accept_events"]:
            if ev["kind"] != "unplanned_redo":
                continue
            ev_ts = int(ev["ts"])
            if not (win_start <= ev_ts <= now_ts):
                continue
            ev_sha = str(ev["sha"])
            ev_commit = prod_by_sha.get(ev_sha, {})
            same_files = set(ev_commit.get("prod_files") or ())
            same_del_map: Mapping[str, int] = ev_commit.get("prod_deleted_by_file") or {}
            if owner_globs:
                same_del = sum(
                    cnt for fp, cnt in same_del_map.items() if any(match_module_glob(fp, g) for g in owner_globs)
                )
                if same_del == 0:
                    same_del = int(ev_commit.get("prod_deleted", 0))
            else:
                same_del = int(ev_commit.get("prod_deleted", 0))

            followup_del = 0
            if owner_globs or same_files:
                for c in prod_commits:
                    if c["sha"] == ev_sha or not (ev_ts <= int(c["ts"]) <= ev_ts + 72 * 3600):
                        continue
                    del_map: Mapping[str, int] = c.get("prod_deleted_by_file") or {}
                    if owner_globs:
                        followup_del += sum(
                            cnt
                            for fp, cnt in del_map.items()
                            if fp in same_files or any(match_module_glob(fp, g) for g in owner_globs)
                        )
                    elif same_files:
                        followup_del += sum(cnt for fp, cnt in del_map.items() if fp in same_files)
            total_blast = same_del + followup_del
            blast_events.append(
                {
                    "decision_id": track["dec_id"],
                    "commit": ev_sha[:12],
                    "same_commit_prod_loc": same_del,
                    "followup_72h_prod_loc": followup_del,
                    "total_blast_radius_loc": total_blast,
                }
            )

    blast_vals = [float(e["total_blast_radius_loc"]) for e in blast_events]
    stage0_zero_blast = sum(1 for e in blast_events if int(e["total_blast_radius_loc"]) == 0)

    # T_design (provisional -> accepted) and Provisional Stall (>14d)
    t_design_hours: List[float] = []
    provisional_total = 0
    stalled_ids: List[str] = []
    for track in dec_tracks.values():
        p_ts = track["first_provisional_ts"]
        a_ts = track["accepted_ts"]
        if p_ts is not None and a_ts is not None and a_ts >= p_ts:
            t_design_hours.append((a_ts - p_ts) / 3600.0)
        if track["last_status"] in _PROVISIONAL_STATUSES and a_ts is None:
            provisional_total += 1
            anchor_ts = p_ts if p_ts is not None else int(track["first_seen_ts"])
            if (now_ts - anchor_ts) > 14 * 86400:
                stalled_ids.append(track["dec_id"])

    return {
        "horizons": horizons,
        "total_decisions_tracked": len(dec_tracks),
        "blast_radius": {
            "unplanned_redo_events_in_window": len(blast_events),
            "stage0_zero_blast_catches": stage0_zero_blast,
            "median_blast_radius_loc": _median(blast_vals) if blast_vals else 0.0,
            "max_blast_radius_loc": int(max(blast_vals)) if blast_vals else 0,
            "events": blast_events[:20],
        },
        "t_design_samples_hours": t_design_hours,
        "provisional_total": provisional_total,
        "stalled_provisional_ids": sorted(stalled_ids),
    }


def _extract_schema_surface(schema: Any, prefix: str = "") -> Dict[str, Any]:
    """Flatten JSON Schema properties, required keys, types, and enums for breaking-change detection."""
    surface: Dict[str, Any] = {}
    if not isinstance(schema, Mapping):
        return surface
    props = schema.get("properties")
    if isinstance(props, Mapping):
        for k, sub in props.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(sub, Mapping):
                surface[path] = {
                    "type": sub.get("type"),
                    "enum": list(sub["enum"]) if isinstance(sub.get("enum"), list) else None,
                }
                surface.update(_extract_schema_surface(sub, path))
    req = schema.get("required")
    if isinstance(req, list):
        surface[f"{prefix}.__required__"] = sorted(str(x) for x in req)
    return surface


def _is_schema_breaking_edit(prev_doc: Mapping[str, Any], curr_doc: Mapping[str, Any]) -> bool:
    prev_s = _extract_schema_surface(prev_doc)
    curr_s = _extract_schema_surface(curr_doc)
    for key, prev_val in prev_s.items():
        if key.endswith(".__required__"):
            prev_req = set(prev_val or ())
            curr_req = set(curr_s.get(key) or ())
            if curr_req - prev_req:  # adding a new required field is breaking
                return True
            continue
        if key not in curr_s:
            return True  # removed property
        curr_val = curr_s[key]
        prev_enum = prev_val.get("enum")
        curr_enum = curr_val.get("enum")
        if prev_enum is not None:
            if curr_enum is None or not set(prev_enum).issubset(set(curr_enum)):
                return True  # removed enum value
        prev_t = prev_val.get("type")
        curr_t = curr_val.get("type")
        if prev_t is not None and curr_t is not None and prev_t != curr_t:
            prev_set = set(prev_t) if isinstance(prev_t, list) else {prev_t}
            curr_set = set(curr_t) if isinstance(curr_t, list) else {curr_t}
            if not prev_set.issubset(curr_set):  # narrowed or incompatible type
                return True
    return False


def _extract_contract_obligations(raw_text: str) -> Set[str]:
    """Extract structural contract obligation keys (headings and named bullet/symbol headers).

    In-place wording or SI-unit clarifications inside an existing bullet keep the same key
    and do not falsely register as breaking obligation removals.
    """
    obligations: Set[str] = set()
    for line in raw_text.splitlines():
        s = line.strip()
        if s.startswith("## ") or s.startswith("### "):
            # Strip trailing parenthetical issue/file refs when normalizing section titles
            norm_h = re.sub(r"\s*\([^)]*\)\s*$", "", s).strip().lower()
            if norm_h:
                obligations.add(norm_h)
            continue
        m_bold = _BULLET_BOLD_KEY_RE.match(s)
        if m_bold:
            key = m_bold.group(1).strip().rstrip(":").strip().lower()
            if key:
                obligations.add(f"bullet:{key}")
            continue
        m_code = _BULLET_CODE_KEY_RE.match(s)
        if m_code:
            key = m_code.group(1).strip().lower()
            if key:
                obligations.add(f"sym:{key}")
    return obligations


def _compute_contract_and_schema_survival(
    root: Path,
    spec_rel: str,
    *,
    win_start: int,
    now_ts: int,
    cache: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    tracks: Dict[str, Dict[str, Any]] = {}
    for sub in ("contracts", "schemas"):
        history = _collect_path_history_cached(root, f"{spec_rel}/{sub}", cache)
        for commit in history:
            sha = commit["sha"]
            ts = int(commit["ts"])
            if ts > now_ts:
                continue
            contracts_in_commit = sum(
                1
                for _sc, fp in commit["changes"]
                if Path(fp).name.startswith("CONTRACT-") and Path(fp).name.endswith(".md")
            )
            is_hygiene_commit = contracts_in_commit >= 5 or bool(_SPEC_HYGIENE_RE.search(commit["subject"]))
            for status_code, fpath in commit["changes"]:
                fname = Path(fpath).name
                is_schema = sub == "schemas" and fname.endswith(".json")
                is_contract = sub == "contracts" and fname.startswith("CONTRACT-") and fname.endswith(".md")
                if not (is_schema or is_contract):
                    continue
                tr = tracks.setdefault(
                    fpath,
                    {
                        "path": fpath,
                        "kind": "schema" if is_schema else "contract",
                        "created_ts": ts,
                        "last_state": None,
                        "breaking_events": [],
                    },
                )
                if status_code == "D":
                    tr["breaking_events"].append({"sha": sha, "ts": ts, "dt_sec": ts - int(tr["created_ts"])})
                    continue
                raw = _git_show_text_cached(root, sha, fpath, cache)
                if raw is None:
                    continue
                if is_schema:
                    try:
                        parsed = json.loads(raw)
                    except json.JSONDecodeError as exc:
                        sys.stderr.write(f"WARNING: malformed historical schema {sha[:8]}:{fpath}: {exc}\n")
                        continue
                    if not isinstance(parsed, Mapping):
                        continue
                    if tr["last_state"] is not None and _is_schema_breaking_edit(tr["last_state"], parsed):
                        tr["breaking_events"].append({"sha": sha, "ts": ts, "dt_sec": ts - int(tr["created_ts"])})
                    tr["last_state"] = parsed
                else:
                    obligations = _extract_contract_obligations(raw)
                    if tr["last_state"] is not None and not is_hygiene_commit:
                        removed = tr["last_state"] - obligations
                        if removed or _BREAKING_CONTRACT_MSG_RE.search(commit["subject"]):
                            tr["breaking_events"].append({"sha": sha, "ts": ts, "dt_sec": ts - int(tr["created_ts"])})
                    tr["last_state"] = obligations

    horizons: Dict[str, Dict[str, Any]] = {}
    breaking_in_window = 0
    for tr in tracks.values():
        breaking_in_window += sum(1 for ev in tr["breaking_events"] if win_start <= int(ev["ts"]) <= now_ts)

    for days in (7, 14):
        h_sec = days * 86400
        cohort_start = win_start - h_sec
        cohort_end = now_ts - h_sec
        obs = 0
        censored = 0
        broken = 0
        for tr in tracks.values():
            cts = int(tr["created_ts"])
            if cts > cohort_end and cts >= win_start:
                censored += 1
                continue
            if not (cohort_start <= cts <= cohort_end):
                continue
            obs += 1
            if any(0 <= int(ev["dt_sec"]) <= h_sec for ev in tr["breaking_events"]):
                broken += 1
        horizons[f"{days}d"] = {
            "observed_artifacts": obs,
            "right_censored_artifacts": censored,
            "breaking_edit_count": broken,
            "breaking_edit_pct": _pct(broken, obs),
            "survival_pct": _pct(max(0, obs - broken), obs),
        }

    return {
        "tracked_artifacts": len(tracks),
        "breaking_edits_in_window": breaking_in_window,
        "horizons": horizons,
    }


def _parse_graph_snapshot(raw: str, source: str) -> Optional[Dict[str, Dict[str, Any]]]:
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"WARNING: malformed historical system_graph {source}: {exc}\n")
        return None
    if not isinstance(doc, Mapping) or not isinstance(doc.get("nodes"), list):
        return None
    nodes: Dict[str, Dict[str, Any]] = {}
    for item in doc["nodes"]:
        if not isinstance(item, Mapping):
            continue
        nid = str(item.get("id") or "").strip()
        if not nid:
            continue
        nodes[nid] = {
            "module_globs": {str(g).strip() for g in (item.get("module_globs") or ()) if isinstance(g, str) and g.strip()},
            "forbidden_deps": {str(d).strip() for d in (item.get("forbidden_deps") or ()) if isinstance(d, str) and d.strip()},
            "depends_on": {str(d).strip() for d in (item.get("depends_on") or ()) if isinstance(d, str) and d.strip()},
        }
    return nodes


def _compute_architecture_graph_stability(
    root: Path,
    spec_rel: str,
    *,
    now_ts: int,
    cache: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    history = _collect_path_history_cached(root, graph_rel, cache)
    snapshots: List[Tuple[int, str, Dict[str, Dict[str, Any]]]] = []
    for commit in history:
        ts = int(commit["ts"])
        if ts > now_ts:
            continue
        raw = _git_show_text_cached(root, commit["sha"], graph_rel, cache)
        if raw is None:
            continue
        snap = _parse_graph_snapshot(raw, f"{commit['sha'][:8]}:{graph_rel}")
        if snap is not None:
            snapshots.append((ts, commit["sha"], snap))

    events: List[Dict[str, Any]] = []
    for idx in range(1, len(snapshots)):
        _prev_ts, _prev_sha, prev = snapshots[idx - 1]
        curr_ts, curr_sha, curr = snapshots[idx]

        prev_owner: Dict[str, Set[str]] = {}
        for nid, info in prev.items():
            for g in info["module_globs"]:
                prev_owner.setdefault(g, set()).add(nid)
        curr_owner: Dict[str, Set[str]] = {}
        for nid, info in curr.items():
            for g in info["module_globs"]:
                curr_owner.setdefault(g, set()).add(nid)

        rehomed = 0
        for g, old_nodes in prev_owner.items():
            new_nodes = curr_owner.get(g)
            if new_nodes and new_nodes != old_nodes and not old_nodes.issubset(new_nodes):
                rehomed += 1

        relaxed_forbidden = 0
        for nid, pinfo in prev.items():
            cinfo = curr.get(nid)
            if cinfo is None:
                continue
            removed_fdeps = pinfo["forbidden_deps"] - cinfo["forbidden_deps"]
            relaxed_forbidden += len(removed_fdeps)

        removed_nodes = len(set(prev.keys()) - set(curr.keys()))
        added_nodes = len(set(curr.keys()) - set(prev.keys()))
        added_globs = sum(
            1 for g in curr_owner if g not in prev_owner
        )
        added_fdeps = sum(
            len(curr[nid]["forbidden_deps"] - prev.get(nid, {"forbidden_deps": set()})["forbidden_deps"])
            for nid in curr
        )

        is_churn = (rehomed + relaxed_forbidden + removed_nodes) > 0
        is_additive = (added_nodes + added_globs + added_fdeps) > 0 and not is_churn
        events.append(
            {
                "ts": curr_ts,
                "commit": curr_sha[:12],
                "is_churn": is_churn,
                "is_additive": is_additive,
                "module_rehoming": rehomed,
                "forbidden_dep_relaxations": relaxed_forbidden,
                "removed_nodes": removed_nodes,
                "added_nodes": added_nodes,
                "added_globs": added_globs,
            }
        )

    windows: Dict[str, Dict[str, Any]] = {}
    for days in (14, 30):
        cut = now_ts - days * 86400
        sub = [e for e in events if int(e["ts"]) >= cut]
        churn_n = sum(1 for e in sub if e["is_churn"])
        add_n = sum(1 for e in sub if e["is_additive"])
        windows[f"{days}d"] = {
            "total_graph_edits": len(sub),
            "additive_edits": add_n,
            "boundary_churn_edits": churn_n,
            "module_rehoming_count": sum(int(e["module_rehoming"]) for e in sub),
            "forbidden_dep_relaxations": sum(int(e["forbidden_dep_relaxations"]) for e in sub),
            "node_removals": sum(int(e["removed_nodes"]) for e in sub),
            "stability_pct": _pct(max(0, len(sub) - churn_n), len(sub)) if sub else 100.0,
        }

    return {
        "revisions_analyzed": len(snapshots),
        "windows": windows,
    }


def _compute_cap_t_design_and_stall(
    root: Path,
    spec_rel: str,
    *,
    now_ts: int,
    cache: Optional[Dict[str, Any]] = None,
) -> Tuple[List[float], int, List[str]]:
    cap_history = _collect_path_history_cached(root, f"{spec_rel}/capabilities", cache)
    tracks: Dict[str, Dict[str, Any]] = {}
    for commit in cap_history:
        ts = int(commit["ts"])
        if ts > now_ts:
            continue
        for status_code, fpath in commit["changes"]:
            fname = Path(fpath).name
            if not (fname.startswith("CAP-") and fname.endswith(".md")) or status_code == "D":
                continue
            raw = _git_show_text_cached(root, commit["sha"], fpath, cache)
            if raw is None:
                continue
            try:
                parsed = parse_yaml_subset_frontmatter(raw, source=f"{commit['sha'][:8]}:{fpath}")
            except SpecGuardError:
                continue
            fm = parsed.frontmatter
            cap_id = str(fm.get("id") or fname[:-3]).strip()
            st = str(fm.get("status") or "").strip().lower()
            tr = tracks.setdefault(
                fpath,
                {
                    "cap_id": cap_id,
                    "first_seen_ts": ts,
                    "first_provisional_ts": None,
                    "active_ts": None,
                    "last_status": st,
                },
            )
            tr["cap_id"] = cap_id
            tr["last_status"] = st
            if st in _PROVISIONAL_STATUSES and tr["first_provisional_ts"] is None:
                tr["first_provisional_ts"] = ts
            if st in _ACTIVE_CAP_STATUSES and tr["active_ts"] is None:
                tr["active_ts"] = ts

    hours: List[float] = []
    prov_total = 0
    stalled: List[str] = []
    for tr in tracks.values():
        if tr["first_provisional_ts"] is not None and tr["active_ts"] is not None and tr["active_ts"] >= tr["first_provisional_ts"]:
            hours.append((int(tr["active_ts"]) - int(tr["first_provisional_ts"])) / 3600.0)
        if tr["last_status"] in _PROVISIONAL_STATUSES and tr["active_ts"] is None:
            prov_total += 1
            anchor = int(tr["first_provisional_ts"] or tr["first_seen_ts"])
            if (now_ts - anchor) > 14 * 86400:
                stalled.append(tr["cap_id"])
    return hours, prov_total, sorted(stalled)


def _compute_architectural_coupling(
    root: Path,
    cfg: ProjectConfig,
    spec_rel: str,
    *,
    win_start: int,
    now_ts: int,
    prod_commits: Sequence[Mapping[str, Any]],
    cache: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    static_coupling = cache.get("coupling_static") if cache is not None else None
    if static_coupling is not None:
        node_globs, total_modules, covered_modules = static_coupling
    else:
        graph_file = root / spec_rel / "architecture" / "system_graph.json"
        node_globs = []
        if graph_file.is_file():
            snap = _parse_graph_snapshot(graph_file.read_text(encoding="utf-8"), str(graph_file))
            if snap:
                for nid, info in sorted(snap.items()):
                    node_globs.append((nid, tuple(sorted(info["module_globs"]))))

        def _nodes_for_scan(rel_posix: str) -> Set[str]:
            return {nid for nid, globs in node_globs if any(match_module_glob(rel_posix, g) for g in globs)}

        # Current spec/ module coverage %
        skip_dirs = set(cfg.rule0.skip_dirs)
        ignore_globs = cfg.spec.module_coverage_ignore_globs
        source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
        scan_roots = cfg.rule0.strict_src_dirs or cfg.rule0.scan_dirs
        total_modules = 0
        covered_modules = 0
        seen_rel_modules: Set[str] = set()
        for rel_dir in scan_roots:
            raw_base = root / rel_dir
            if raw_base.is_symlink():
                continue
            base = raw_base.resolve()
            if not base.is_dir() or not base.is_relative_to(root):
                continue
            for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
                cur = Path(dirpath)
                dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not (cur / d).is_symlink())
                for fname in sorted(filenames):
                    fp = cur / fname
                    if fp.is_symlink() or fp.suffix.lower() not in source_exts:
                        continue
                    try:
                        rel_posix = fp.resolve().relative_to(root).as_posix()
                    except ValueError:
                        continue
                    if rel_posix in seen_rel_modules:
                        continue
                    seen_rel_modules.add(rel_posix)
                    if any(match_module_glob(rel_posix, g) for g in ignore_globs):
                        continue
                    total_modules += 1
                    if _nodes_for_scan(rel_posix):
                        covered_modules += 1
        if cache is not None:
            cache["coupling_static"] = (node_globs, total_modules, covered_modules)

    def _nodes_for_file(rel_posix: str) -> Set[str]:
        return {nid for nid, globs in node_globs if any(match_module_glob(rel_posix, g) for g in globs)}

    # Architectural scatter across feat commits in window
    feat_node_counts: List[int] = []
    for c in prod_commits:
        ts = int(c["ts"])
        if not (win_start <= ts <= now_ts) or not c["is_feat"]:
            continue
        touched_nodes: Set[str] = set()
        for fp in c["prod_files"]:
            touched_nodes.update(_nodes_for_file(fp))
        if touched_nodes:
            feat_node_counts.append(len(touched_nodes))

    total_graph_nodes = len(node_globs)
    avg_nodes = round(sum(feat_node_counts) / len(feat_node_counts), 2) if feat_node_counts else None
    avg_graph_pct = _pct(avg_nodes, total_graph_nodes) if (avg_nodes is not None and total_graph_nodes > 0) else None

    return {
        "total_graph_nodes": total_graph_nodes,
        "feat_commits_analyzed": len(feat_node_counts),
        "avg_nodes_per_feat_commit": avg_nodes,
        "avg_graph_pct_per_feat_commit": avg_graph_pct,
        "max_nodes_per_feat_commit": max(feat_node_counts) if feat_node_counts else 0,
        "total_source_modules": total_modules,
        "covered_source_modules": covered_modules,
        "module_coverage_pct": _pct(covered_modules, total_modules),
    }


def _count_spec_friction_blocks(root: Path, *, win_start: int, now_ts: int) -> int:
    """Count Stage-0 `tool == "spec"` block/fail events from local friction telemetry if present."""
    candidates = [root / ".git" / "rule0_friction.jsonl"]
    dot_git = root / ".git"
    if dot_git.is_file():
        try:
            first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
            if first.startswith("gitdir:"):
                gdir = Path(first[len("gitdir:") :].strip())
                if not gdir.is_absolute():
                    gdir = (root / gdir).resolve()
                candidates.append(gdir / "rule0_friction.jsonl")
                commondir = gdir / "commondir"
                if commondir.is_file():
                    cpath = Path(commondir.read_text(encoding="utf-8", errors="replace").strip())
                    if not cpath.is_absolute():
                        cpath = (gdir / cpath).resolve()
                    candidates.append(cpath / "rule0_friction.jsonl")
        except (OSError, IndexError) as exc:
            sys.stderr.write(f"WARNING: unable to inspect .git pointer for friction log: {exc}\n")

    seen: Set[Path] = set()
    count = 0
    for cand in candidates:
        if cand.is_symlink():
            continue
        res = cand.resolve()
        if res in seen or not res.is_file():
            continue
        seen.add(res)
        try:
            lines = res.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            sys.stderr.write(f"WARNING: unable to read {res}: {exc}\n")
            continue
        for ln in lines:
            if not ln.strip():
                continue
            try:
                rec = json.loads(ln)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"WARNING: skipping malformed JSONL line in {res}: {exc}\n")
                continue
            if not isinstance(rec, Mapping):
                continue
            if str(rec.get("tool") or "").strip().lower() != "spec":
                continue
            if str(rec.get("outcome") or "").strip().lower() not in ("block", "fail"):
                continue
            ts = _parse_iso_ts(rec.get("ts"))
            if ts is not None and win_start <= ts <= now_ts:
                count += 1
    return count


def _compute_s0_catches_and_hill_climbing(
    root: Path,
    cfg: ProjectConfig,
    spec_rel: str,
    *,
    win_start: int,
    now_ts: int,
    window_days: int,
    contract_breaking_in_window: int,
    cache: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    from sdid.external_contracts import resolve_external_lock_path, verify_external_locks
    from sdid.spec import analyze_hill_climbing, audit_tier_inversion, validate_spec

    spec_friction_blocks = _count_spec_friction_blocks(root, win_start=win_start, now_ts=now_ts)
    static_s0 = cache.get("s0_static") if cache is not None else None
    if static_s0 is not None:
        (
            tier_inversion_count,
            external_lock_violations,
            reopen_trigger_alerts,
            validated,
            ledger_files,
            hc_flags_all,
        ) = static_s0
    else:
        tier_inversion_count = 0
        external_lock_violations = 0
        reopen_trigger_alerts = 0

        ti = audit_tier_inversion(root, spec_dir=spec_rel, config=cfg)
        tier_inversion_count = len(ti.get("errors") or ()) + len(ti.get("advisories") or ())

        try:
            ext_path = resolve_external_lock_path(root, spec_dir=spec_rel, config=cfg)
        except SpecGuardError:
            ext_path = None
        if ext_path is not None:
            ext_res = verify_external_locks(root, lock_path=str(ext_path), spec_dir=spec_rel, config=cfg)
            if not ext_res.get("ok"):
                external_lock_violations = len(ext_res.get("errors") or ())

        # Validate current spec to inspect EVAL-* / hill climbing & reopen triggers
        validated = validate_spec(root, spec_dir=spec_rel, config=cfg, use_cache=False)
        for dec in (validated.get("decisions") or {}).values():
            if isinstance(dec, Mapping):
                triggers = dec.get("reopen_triggers") or ()
                st = str(dec.get("status") or "").strip().lower()
                if triggers and st == "reopened":
                    reopen_trigger_alerts += 1

        ledger_files = []
        seen_ledgers: Set[Path] = set()
        for pat in cfg.spec.ledger_paths:
            for cand in sorted(root.glob(pat)):
                rc = cand.resolve()
                if rc.is_file() and rc.is_relative_to(root) and rc not in seen_ledgers:
                    seen_ledgers.add(rc)
                    ledger_files.append(rc)
        default_l = (root / (cfg.ledger.default_ledger_relpath or "experiments/ledger.jsonl")).resolve()
        if default_l.is_file() and default_l.is_relative_to(root) and default_l not in seen_ledgers:
            seen_ledgers.add(default_l)
            ledger_files.append(default_l)

        hc_flags_all: List[str] = []
        if validated.get("ok") and validated.get("evals"):
            try:
                hc = analyze_hill_climbing(root, validated, cfg)
                for tr in hc.get("tracks") or ():
                    if isinstance(tr, Mapping):
                        hc_flags_all.extend(str(flag) for flag in (tr.get("flags") or ()))
            except SpecGuardError as exc:
                sys.stderr.write(f"WARNING: hill_climb enrichment skipped: {exc}\n")

        if cache is not None:
            cache["s0_static"] = (
                tier_inversion_count,
                external_lock_violations,
                reopen_trigger_alerts,
                validated,
                ledger_files,
                hc_flags_all,
            )

    total_runs = 0
    promoted_runs = 0
    noop_warmstart_catches = 0
    env_drift_catches = 0
    split_leakage_catches = 0
    promoted_metric_series: Dict[str, List[Tuple[int, float]]] = {}

    for lf in ledger_files:
        try:
            raw_lines = lf.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            sys.stderr.write(f"WARNING: unable to read ledger {lf}: {exc}\n")
            continue
        for idx, line in enumerate(raw_lines):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"WARNING: skipping malformed ledger line {idx + 1} in {lf}: {exc}\n")
                continue
            if not isinstance(rec, Mapping):
                continue
            rec_ts = _parse_iso_ts(rec.get("timestamp") or rec.get("ts") or rec.get("created_at"))
            if rec_ts is not None and not (win_start <= rec_ts <= now_ts):
                continue
            total_runs += 1
            status = str(rec.get("status") or "").strip().lower()
            if status == "promoted":
                promoted_runs += 1
            reason_blob = json.dumps(
                {
                    "status": rec.get("status"),
                    "reason": rec.get("reason"),
                    "rejection_reason": rec.get("rejection_reason"),
                    "flags": rec.get("flags"),
                    "warnings": rec.get("warnings"),
                    "notes": rec.get("notes"),
                },
                ensure_ascii=False,
            )
            if "WARMSTART_NOOP_EPOCH0" in reason_blob:
                noop_warmstart_catches += 1
            if "ENV_DRIFT" in reason_blob:
                env_drift_catches += 1
            sa = rec.get("split_audit")
            if (isinstance(sa, Mapping) and sa.get("ok") is False) or "SPLIT_LEAKAGE" in reason_blob.upper():
                split_leakage_catches += 1
            if status == "promoted":
                metrics = rec.get("metrics")
                if isinstance(metrics, Mapping):
                    order_ts = rec_ts if rec_ts is not None else idx
                    for mk, mv in metrics.items():
                        fv = _safe_finite_float(mv)
                        if fv is not None:
                            promoted_metric_series.setdefault(str(mk), []).append((order_ts, fv))

    # Augment wasted-run avoidance from live analyze_hill_climbing when EVAL-* contracts exist
    primary_metric_name: Optional[str] = None
    if validated.get("ok") and validated.get("evals"):
        for ev in (validated.get("evals") or {}).values():
            if isinstance(ev, Mapping) and ev.get("primary_metric"):
                primary_metric_name = str(ev["primary_metric"])
                break
        for fstr in hc_flags_all:
            if "WARMSTART_NOOP_EPOCH0" in fstr:
                noop_warmstart_catches = max(noop_warmstart_catches, 1)
            if "ENV_DRIFT" in fstr:
                env_drift_catches = max(env_drift_catches, 1)
            if "SPLIT" in fstr.upper():
                split_leakage_catches = max(split_leakage_catches, 1)

    # Validated primary-metric lift per week across promoted runs
    metric_lift_per_week: Optional[float] = None
    if primary_metric_name and primary_metric_name in promoted_metric_series:
        series = sorted(promoted_metric_series[primary_metric_name], key=lambda p: p[0])
        if len(series) >= 2:
            weeks = max(window_days / 7.0, 1.0 / 7.0)
            metric_lift_per_week = round((series[-1][1] - series[0][1]) / weeks, 4)
    elif not primary_metric_name and promoted_metric_series:
        first_key = sorted(promoted_metric_series.keys())[0]
        series = sorted(promoted_metric_series[first_key], key=lambda p: p[0])
        if len(series) >= 2:
            primary_metric_name = first_key
            weeks = max(window_days / 7.0, 1.0 / 7.0)
            metric_lift_per_week = round((series[-1][1] - series[0][1]) / weeks, 4)

    s0_total = (
        spec_friction_blocks
        + tier_inversion_count
        + reopen_trigger_alerts
        + contract_breaking_in_window
        + external_lock_violations
    )
    s0_breakdown = {
        "total": s0_total,
        "spec_friction_blocks": spec_friction_blocks,
        "tier_inversion_findings": tier_inversion_count,
        "reopen_trigger_alerts": reopen_trigger_alerts,
        "contract_breaking_catches": contract_breaking_in_window,
        "external_lock_violations": external_lock_violations,
    }
    hill_climbing = {
        "applicable": bool(ledger_files or validated.get("evals")),
        "ledgers_scanned": len(ledger_files),
        "total_runs": total_runs,
        "promoted_runs": promoted_runs,
        "promotion_yield_pct": _pct(promoted_runs, total_runs),
        "primary_metric": primary_metric_name,
        "validated_primary_metric_lift_per_week": metric_lift_per_week,
        "wasted_run_avoidance": {
            "total": noop_warmstart_catches + env_drift_catches + split_leakage_catches,
            "warmstart_noop_epoch0": noop_warmstart_catches,
            "env_drift": env_drift_catches,
            "split_leakage": split_leakage_catches,
        },
    }
    return s0_breakdown, hill_climbing


def _classify_design_vs_code_quadrant(
    design_redo_pct: Optional[float],
    code_redo_pct: Optional[float],
) -> Dict[str, Any]:
    """Classify the repository into one of the 4 Design-vs-Code Redo quadrants."""
    if design_redo_pct is None or code_redo_pct is None:
        return {
            "quadrant": "insufficient_data",
            "design_redo_pct": design_redo_pct,
            "code_redo_pct": code_redo_pct,
            "thresholds": {
                "design_redo_pct": QUADRANT_DESIGN_THRESHOLD_PCT,
                "code_redo_pct": QUADRANT_CODE_THRESHOLD_PCT,
            },
            "interpretation": "Need both observed accepted DEC-* survival and observed 7d/14d code redo metrics to classify.",
        }

    high_design = float(design_redo_pct) >= QUADRANT_DESIGN_THRESHOLD_PCT
    high_code = float(code_redo_pct) >= QUADRANT_CODE_THRESHOLD_PCT
    if not high_design and not high_code:
        quad = "target_state"
        interp = "Target State: Low unplanned design redos AND low 7d/14d code redos."
    elif high_design and not high_code:
        quad = "cheap_stage0_iteration"
        interp = "Cheap Stage-0 Iteration: High design iteration in spec/ with low downstream code rework."
    elif not high_design and high_code:
        quad = "spec_theater"
        interp = "Spec Theater: Specs appear stable while production code undergoes high 7d/14d rework; tighten design constraints."
    else:
        quad = "late_design_discovery"
        interp = "Late Design Discovery: Both design specs and production code are being redone; flaws are caught after coding."

    return {
        "quadrant": quad,
        "design_redo_pct": round(float(design_redo_pct), 2),
        "code_redo_pct": round(float(code_redo_pct), 2),
        "thresholds": {
            "design_redo_pct": QUADRANT_DESIGN_THRESHOLD_PCT,
            "code_redo_pct": QUADRANT_CODE_THRESHOLD_PCT,
        },
        "interpretation": interp,
    }


def _estimate_standalone_code_redo_pct(
    prod_commits: Sequence[Mapping[str, Any]],
    *,
    win_start: int,
    now_ts: int,
) -> Optional[float]:
    """Lightweight standalone 14d (fallback 7d) prod-file rework proxy when `code_redos` is not supplied by rule0."""
    for days in (14, 7):
        h_sec = days * 86400
        cohort_start = win_start - h_sec
        cohort_end = now_ts - h_sec
        obs_added = 0
        obs_rewritten = 0
        for idx, c in enumerate(prod_commits):
            ts = int(c["ts"])
            if not (cohort_start <= ts <= cohort_end) or int(c["prod_added"]) <= 0:
                continue
            added = int(c["prod_added"])
            obs_added += added
            files_c = set(c["prod_files"])
            subsequent_del = 0
            for j in range(idx + 1, len(prod_commits)):
                later = prod_commits[j]
                if int(later["ts"]) - ts > h_sec:
                    break
                del_map = later.get("prod_deleted_by_file") or {}
                overlap_del = sum(int(del_map.get(fp, 0)) for fp in files_c)
                if overlap_del > 0:
                    subsequent_del += overlap_del
            obs_rewritten += min(added, subsequent_del)
        if obs_added > 0:
            return _pct(obs_rewritten, obs_added)
    return None


def _resolve_incident_log_path_for_sdid(root: Path) -> Optional[Path]:
    """Resolve optional repo-confined S5 incident log path (default `.agents/prod_incidents.jsonl`)."""
    rel = ".agents/prod_incidents.jsonl"
    for cand_cfg in (".agents/rule0.json", ".rule0.json", ".agents/sdid.json"):
        cfg_file = root / cand_cfg
        if cfg_file.is_file() and not cfg_file.is_symlink():
            try:
                raw = json.loads(cfg_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                sys.stderr.write(f"WARNING: unable to read {cfg_file} for incident_log_path: {exc}\n")
                continue
            if isinstance(raw, Mapping):
                sc = raw.get("scorecard")
                if isinstance(sc, Mapping) and "incident_log_path" in sc:
                    raw_path = sc.get("incident_log_path")
                    if raw_path is None:
                        return None
                    if isinstance(raw_path, str) and raw_path.strip():
                        rel = raw_path.strip()
                    break
    if Path(rel).is_absolute():
        return None
    cur = root.resolve()
    for part in Path(rel).parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        cur = cur / part
        if cur.is_symlink():
            return None
    resolved = (root.resolve() / rel).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        return None
    return resolved


def _collect_s0_negative_memory_corpus(spec_path: Path) -> Tuple[Set[int], Set[int], Set[str]]:
    """Collect issue IDs, PR IDs, and lowercased tokens encoded in S0 hazards & decision negative memory."""
    issues: Set[int] = set()
    prs: Set[int] = set()
    texts: Set[str] = set()
    for subdir in ("hazards", "decisions"):
        folder = spec_path / subdir
        if not folder.is_dir():
            continue
        for md in sorted(folder.glob("*.md")):
            if md.is_symlink() or not md.is_file():
                continue
            try:
                raw = md.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                sys.stderr.write(f"WARNING: unable to read {md} for S5->S0 graduation check: {exc}\n")
                continue
            texts.add(raw.lower())
            try:
                parsed_md = parse_yaml_subset_frontmatter(
                    raw,
                    flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if subdir == "decisions" else (),
                    structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
                )
                fm = parsed_md.frontmatter
            except (SpecGuardError, ValueError):
                fm = {}
            for key in ("source_issues", "tracking_issues"):
                vals = fm.get(key)
                if isinstance(vals, list):
                    for item in vals:
                        if isinstance(item, int) and not isinstance(item, bool):
                            issues.add(item)
                        elif isinstance(item, str):
                            m = re.search(r"(\d+)$", item.strip())
                            if m:
                                issues.add(int(m.group(1)))
            pr_vals = fm.get("source_prs")
            if isinstance(pr_vals, list):
                for item in pr_vals:
                    if isinstance(item, int) and not isinstance(item, bool):
                        prs.add(item)
                    elif isinstance(item, str):
                        m = re.search(r"(\d+)$", item.strip())
                        if m:
                            prs.add(int(m.group(1)))
            ev_vals = fm.get("evidence_refs")
            if isinstance(ev_vals, list):
                for item in ev_vals:
                    if not isinstance(item, str):
                        continue
                    mi = re.match(r"^issue:(\d+)$", item.strip(), re.I)
                    if mi:
                        issues.add(int(mi.group(1)))
                    mp = re.match(r"^pr:(\d+)$", item.strip(), re.I)
                    if mp:
                        prs.add(int(mp.group(1)))
    return issues, prs, texts


def _compute_s5_to_s0_graduation(
    root: Path,
    spec_path: Path,
    *,
    win_start: int,
    now_ts: int,
    cache: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Measure what share of recorded S5 prod incidents graduated back into S0 hazards/decisions."""
    log_path = _resolve_incident_log_path_for_sdid(root)
    if log_path is None or not log_path.is_file() or log_path.is_symlink():
        return {
            "observability": "unmeasured",
            "incident_log_exists": False,
            "incidents_in_window": 0,
            "graduated_to_s0_count": 0,
            "graduation_pct": None,
            "ungraduated_incidents": [],
        }
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        sys.stderr.write(f"WARNING: unable to read incident log {log_path}: {exc}\n")
        return {
            "observability": "unmeasured",
            "incident_log_exists": False,
            "incidents_in_window": 0,
            "graduated_to_s0_count": 0,
            "graduation_pct": None,
            "ungraduated_incidents": [],
        }

    if cache is not None:
        if "s0_neg_corpus" not in cache:
            cache["s0_neg_corpus"] = _collect_s0_negative_memory_corpus(spec_path)
        s0_issues, s0_prs, s0_texts = cache["s0_neg_corpus"]
    else:
        s0_issues, s0_prs, s0_texts = _collect_s0_negative_memory_corpus(spec_path)
    total = 0
    graduated = 0
    ungraduated: List[Dict[str, Any]] = []
    for raw_line in lines:
        s = raw_line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"WARNING: malformed JSONL line in {log_path}: {exc}\n")
            continue
        if not isinstance(obj, dict):
            continue
        ts = _parse_iso_ts(obj.get("ts") or obj.get("timestamp") or obj.get("created_at"))
        if ts is None or not (win_start <= ts <= now_ts):
            continue
        total += 1
        iss = obj.get("issue")
        pr = obj.get("pr")
        ref = str(obj.get("ref") or "").strip().lower()
        is_grad = False
        if isinstance(iss, int) and not isinstance(iss, bool) and iss in s0_issues:
            is_grad = True
        elif isinstance(pr, int) and not isinstance(pr, bool) and pr in s0_prs:
            is_grad = True
        elif ref and len(ref) >= 6 and any(ref in txt for txt in s0_texts):
            is_grad = True
        if is_grad:
            graduated += 1
        else:
            ungraduated.append(
                {
                    "ts": obj.get("ts") or obj.get("timestamp") or obj.get("created_at"),
                    "kind": str(obj.get("kind") or "unspecified"),
                    "ref": obj.get("ref"),
                    "issue": iss if isinstance(iss, int) and not isinstance(iss, bool) else None,
                }
            )
    return {
        "observability": "instrumented",
        "incident_log_exists": True,
        "incidents_in_window": total,
        "graduated_to_s0_count": graduated,
        "graduation_pct": _pct(graduated, total),
        "ungraduated_incidents": ungraduated[:10],
    }


def build_sdid_scorecard(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    window_days: int = 30,
    as_of_ts: Optional[int] = None,
    code_redos: Optional[Mapping[str, Any]] = None,
    series_cache: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute the pure-stdlib, read-only SDID Design Survival & Hill-Climbing Scorecard (`#46`)."""
    if isinstance(window_days, bool) or not isinstance(window_days, int) or window_days < 1:
        raise ValueError(f"window_days must be a positive integer, got {window_days!r}")

    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="build_sdid_scorecard")
    spec_rel = spec_path.relative_to(root).as_posix()

    # Isolate per-(repo_root, spec_rel) cache bucket so shared series_cache dicts never cross-contaminate repos
    cache_bucket: Optional[Dict[str, Any]] = (
        series_cache.setdefault((str(root), spec_rel), {}) if isinstance(series_cache, dict) else None
    )

    if as_of_ts is not None:
        if isinstance(as_of_ts, bool) or not isinstance(as_of_ts, int):
            raise ValueError(f"as_of_ts must be an integer Unix timestamp, got {as_of_ts!r}")
        now_ts = as_of_ts
    else:
        if cache_bucket is not None:
            if "latest_commit_ts" not in cache_bucket:
                cache_bucket["latest_commit_ts"] = _git_latest_commit_ts(root)
            latest_ts = cache_bucket["latest_commit_ts"]
        else:
            latest_ts = _git_latest_commit_ts(root)
        now_ts = latest_ts if latest_ts is not None else int(datetime.now(tz=timezone.utc).timestamp())

    win_start = now_ts - window_days * 86400
    if cache_bucket is not None:
        if "prod_commits" not in cache_bucket:
            cache_bucket["prod_commits"] = _collect_all_prod_commits(root, spec_rel)
        prod_commits = cache_bucket["prod_commits"]
    else:
        prod_commits = _collect_all_prod_commits(root, spec_rel)

    dec_info = _compute_dec_survival_and_blast_radius(
        root,
        spec_rel,
        win_start=win_start,
        now_ts=now_ts,
        prod_commits=prod_commits,
        cache=cache_bucket,
    )
    cap_t_hours, cap_prov_total, cap_stalled = _compute_cap_t_design_and_stall(
        root, spec_rel, now_ts=now_ts, cache=cache_bucket
    )
    contract_info = _compute_contract_and_schema_survival(
        root, spec_rel, win_start=win_start, now_ts=now_ts, cache=cache_bucket
    )
    graph_info = _compute_architecture_graph_stability(root, spec_rel, now_ts=now_ts, cache=cache_bucket)
    coupling_info = _compute_architectural_coupling(
        root,
        cfg,
        spec_rel,
        win_start=win_start,
        now_ts=now_ts,
        prod_commits=prod_commits,
        cache=cache_bucket,
    )
    s0_breakdown, hill_climbing = _compute_s0_catches_and_hill_climbing(
        root,
        cfg,
        spec_rel,
        win_start=win_start,
        now_ts=now_ts,
        window_days=window_days,
        contract_breaking_in_window=int(contract_info["breaking_edits_in_window"]),
        cache=cache_bucket,
    )

    # Pick design redo % (14d -> 7d -> 30d) and code redo % (from rule0 context or standalone proxy)
    h_map = dec_info["horizons"]
    design_redo_pct: Optional[float] = None
    for hk in ("14d", "7d", "30d"):
        val = h_map[hk].get("unplanned_redo_pct")
        if val is not None:
            design_redo_pct = float(val)
            break

    code_redo_pct: Optional[float] = None
    if isinstance(code_redos, Mapping):
        for ck in ("14d_pct", "7d_pct", "3d_pct"):
            fv = _safe_finite_float(code_redos.get(ck))
            if fv is not None:
                code_redo_pct = fv
                break
    else:
        code_redo_pct = _estimate_standalone_code_redo_pct(prod_commits, win_start=win_start, now_ts=now_ts)

    quadrant_info = _classify_design_vs_code_quadrant(design_redo_pct, code_redo_pct)

    all_t_design = [*dec_info["t_design_samples_hours"], *cap_t_hours]
    median_t_design = _median(all_t_design)
    total_prov = int(dec_info["provisional_total"]) + cap_prov_total
    all_stalled = sorted([*dec_info["stalled_provisional_ids"], *cap_stalled])
    spec_gaps = summarize_spec_gaps(
        root,
        window_days=window_days,
        now=datetime.fromtimestamp(now_ts, tz=timezone.utc),
    )
    raw_min_ss_pct = getattr(cfg.spec, "min_self_sufficiency_pct", None)
    min_ss_pct: Optional[float] = None
    if raw_min_ss_pct is not None:
        if isinstance(raw_min_ss_pct, bool) or not isinstance(raw_min_ss_pct, (int, float)):
            raise ValueError(f"min_self_sufficiency_pct must be a finite number in [0, 100], got {raw_min_ss_pct!r}")
        min_ss_val = float(raw_min_ss_pct)
        if not math.isfinite(min_ss_val) or min_ss_val < 0.0 or min_ss_val > 100.0:
            raise ValueError(f"min_self_sufficiency_pct must be a finite number in [0, 100], got {raw_min_ss_pct!r}")
        min_ss_pct = min_ss_val
    actual_ss_pct = spec_gaps.get("spec_self_sufficiency_pct")
    if min_ss_pct is None:
        budget_status = "not_configured"
        budget_breached = False
    elif actual_ss_pct is None:
        budget_status = "no_data"
        budget_breached = False
    elif float(actual_ss_pct) < float(min_ss_pct):
        budget_status = "breached"
        budget_breached = True
    else:
        budget_status = "ok"
        budget_breached = False
    self_sufficiency_budget = {
        "min_self_sufficiency_pct": min_ss_pct,
        "actual_self_sufficiency_pct": actual_ss_pct,
        "status": budget_status,
        "breached": budget_breached,
    }

    if cache_bucket is not None:
        if "sim_cov_summary" not in cache_bucket:
            cache_bucket["sim_cov_summary"] = summarize_sim_coverage_from_disk(root, cfg, spec_dir=eff_spec_dir)
        sim_cov_summary = cache_bucket["sim_cov_summary"]
    else:
        sim_cov_summary = summarize_sim_coverage_from_disk(root, cfg, spec_dir=eff_spec_dir)
    s5_to_s0 = _compute_s5_to_s0_graduation(root, spec_path, win_start=win_start, now_ts=now_ts, cache=cache_bucket)
    return {
        "schema_version": "1.0",
        "human_diagnostic_only": True,
        "note": (
            "Human diagnostic only (DEC-023) — never feed scorecard metrics into agent optimization loops, "
            "hooks, or CI pass/fail gates. Always read Design Redos alongside Code Redos."
        ),
        "repo_root": str(root),
        "spec_dir": spec_rel,
        "window_days": window_days,
        "as_of_utc": datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        # Top-level summary fields consumed directly by `rule0 scorecard`
        "s0_design_catches": int(s0_breakdown["total"]),
        "median_t_design_hours": median_t_design,
        "design_vs_code_quadrant": quadrant_info["quadrant"],
        "median_design_redo_blast_radius_loc": dec_info["blast_radius"]["median_blast_radius_loc"],
        # Detailed sections
        "design_survival": {
            "total_decisions_tracked": dec_info["total_decisions_tracked"],
            "horizons": h_map,
        },
        "contract_and_schema_survival": contract_info,
        "architecture_graph_stability": graph_info,
        "design_redo_blast_radius": dec_info["blast_radius"],
        "design_vs_code_diagnosis": quadrant_info,
        "s0_breakdown": s0_breakdown,
        "provisional_stall": {
            "provisional_count": total_prov,
            "stalled_over_14d_count": len(all_stalled),
            "provisional_stall_rate_pct": _pct(len(all_stalled), total_prov),
            "stalled_ids": all_stalled,
        },
        "architectural_coupling": coupling_info,
        "hill_climbing_yield": hill_climbing,
        "spec_self_sufficiency": spec_gaps,
        "self_sufficiency_budget": self_sufficiency_budget,
        "sim_coverage": sim_cov_summary,
        "s5_to_s0_graduation": s5_to_s0,
    }


def _fmt(val: Any, suffix: str = "") -> str:
    if val is None:
        return "n/a"
    return f"{val}{suffix}"


def render_sdid_scorecard_markdown(report: Mapping[str, Any]) -> str:
    """Render a concise, human-readable Markdown SDID Design Scorecard."""
    lines: List[str] = [
        f"# SDID Design Goodness Scorecard ({report.get('window_days')}d window, as of {report.get('as_of_utc')})",
        "",
        "> **Human diagnostic only (`DEC-023`)** — never gate CI or optimize agents directly on scorecard numbers.",
        "",
        "## 1. Design Survival & Design Redos (Accepted `DEC-*`, Strictly Right-Censored)",
        "",
        "| Horizon | Observed `DEC-*` | Right-Censored | Unplanned Redos | Triggered Reopens | Lifecycle Excl. | Survival |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    h_map = (report.get("design_survival") or {}).get("horizons") or {}
    for hk in ("7d", "14d", "30d"):
        h = h_map.get(hk) or {}
        lines.append(
            f"| `{hk}` | {h.get('observed_accepted_decisions', 0)} | {h.get('right_censored_decisions', 0)} "
            f"| {_fmt(h.get('unplanned_redo_pct'), '%')} ({h.get('unplanned_redo_count', 0)}) "
            f"| {_fmt(h.get('triggered_reopen_pct'), '%')} ({h.get('triggered_reopen_count', 0)}) "
            f"| {h.get('lifecycle_progression_count', 0)} "
            f"| {_fmt(h.get('survival_pct'), '%')} |"
        )

    cs = (report.get("contract_and_schema_survival") or {}).get("horizons") or {}
    ag = (report.get("architecture_graph_stability") or {}).get("windows") or {}
    br = report.get("design_redo_blast_radius") or {}
    diag = report.get("design_vs_code_diagnosis") or {}
    s0 = report.get("s0_breakdown") or {}
    ps = report.get("provisional_stall") or {}
    ac = report.get("architectural_coupling") or {}
    hc = report.get("hill_climbing_yield") or {}
    ss = report.get("spec_self_sufficiency") or {}

    lines.extend(
        [
            "",
            "## 2. Contract/Schema Survival, Architecture Stability & Blast Radius",
            "",
            f"- **Contract & Schema Survival:** 7d `{_fmt((cs.get('7d') or {}).get('survival_pct'), '%')}` | 14d `{_fmt((cs.get('14d') or {}).get('survival_pct'), '%')}`",
            f"- **Architecture Graph Stability (`system_graph.json`):** 14d `{_fmt((ag.get('14d') or {}).get('stability_pct'), '%')}` (additive={((ag.get('14d') or {}).get('additive_edits', 0))}, churn={((ag.get('14d') or {}).get('boundary_churn_edits', 0))}) | 30d `{_fmt((ag.get('30d') or {}).get('stability_pct'), '%')}`",
            f"- **Design-Redo Blast Radius:** median `{_fmt(br.get('median_blast_radius_loc'), ' LOC')}`, max `{br.get('max_blast_radius_loc', 0)} LOC`, Stage-0 zero-blast catches `{br.get('stage0_zero_blast_catches', 0)}/{br.get('unplanned_redo_events_in_window', 0)}`",
            "",
            "## 3. Design-vs-Code Redo 4-Quadrant Diagnosis",
            "",
            f"- **Quadrant:** `{diag.get('quadrant')}` (Design Redo: `{_fmt(diag.get('design_redo_pct'), '%')}`, Code Redo: `{_fmt(diag.get('code_redo_pct'), '%')}`)",
            f"- **Interpretation:** {diag.get('interpretation')}",
            "",
            "## 4. Stage 0 (S0) Catches, T_design & Provisional Stall",
            "",
            f"- **S0 Design Catches:** `{s0.get('total', 0)}` (spec friction={s0.get('spec_friction_blocks', 0)}, tier_inversion={s0.get('tier_inversion_findings', 0)}, reopen_triggers={s0.get('reopen_trigger_alerts', 0)}, contract_breaks={s0.get('contract_breaking_catches', 0)}, ext_locks={s0.get('external_lock_violations', 0)})",
            f"- **Median `T_design` (`provisional -> accepted`):** `{_fmt(report.get('median_t_design_hours'), ' h')}`",
            f"- **Provisional Stall (`>14d`):** `{_fmt(ps.get('provisional_stall_rate_pct'), '%')}` ({ps.get('stalled_over_14d_count', 0)}/{ps.get('provisional_count', 0)})",
            "",
            "## 5. Architectural Coupling & Scientific Hill-Climbing Yield",
            "",
            f"- **Architectural Scatter:** `{_fmt(ac.get('avg_nodes_per_feat_commit'))}` / `{ac.get('total_graph_nodes', 0)}` avg `system_graph` nodes (`{_fmt(ac.get('avg_graph_pct_per_feat_commit'), '%')}`) per `feat` commit (`{ac.get('feat_commits_analyzed', 0)}` feat commits; max `{ac.get('max_nodes_per_feat_commit', 0)}`)",
            f"- **`spec/` Module Coverage:** `{_fmt(ac.get('module_coverage_pct'), '%')}` ({ac.get('covered_source_modules', 0)}/{ac.get('total_source_modules', 0)} modules)",
        ]
    )
    if hc.get("applicable"):
        wra = hc.get("wasted_run_avoidance") or {}
        lines.extend(
            [
                f"- **Hill-Climbing Promotion Yield:** `{_fmt(hc.get('promotion_yield_pct'), '%')}` ({hc.get('promoted_runs', 0)}/{hc.get('total_runs', 0)} runs across {hc.get('ledgers_scanned', 0)} ledger(s))",
                f"- **Validated Primary Metric Lift/Week (`{hc.get('primary_metric') or 'n/a'}`):** `{_fmt(hc.get('validated_primary_metric_lift_per_week'))}`",
                f"- **Wasted-Run Avoidance:** `{wra.get('total', 0)}` (WARMSTART_NOOP_EPOCH0={wra.get('warmstart_noop_epoch0', 0)}, ENV_DRIFT={wra.get('env_drift', 0)}, split_leakage={wra.get('split_leakage', 0)})",
            ]
        )
    else:
        lines.append("- **Hill-Climbing Yield:** `n/a` (no experiment ledgers or `EVAL-*` contracts configured)")
    if ss.get("log_exists") and (int(ss.get("total_gap_events", 0)) > 0 or int(ss.get("spec_lookups", 0)) > 0):
        lines.append(
            f"- **Spec Self-Sufficiency (Design-First Q&A):** `{_fmt(ss.get('spec_self_sufficiency_pct'), '%')}` "
            f"| **Code-Fallback Rate:** `{_fmt(ss.get('code_fallback_rate_pct'), '%')}` "
            f"(lookups={ss.get('spec_lookups', 0)}, search_misses={ss.get('search_misses', 0)}, "
            f"post_spec_fallback_reads={ss.get('post_spec_fallback_reads', 0)}, "
            f"cold_start_reads={ss.get('cold_start_reads', 0)}, "
            f"code_fallback_reads={ss.get('code_fallback_reads', 0)}, manual_gaps={ss.get('manual_gaps', 0)})"
        )
    else:
        lines.append("- **Spec Self-Sufficiency (Design-First Q&A):** `n/a` (`spec.spec_gap_telemetry` off or no events)")
    budget = report.get("self_sufficiency_budget") or {}
    if budget.get("min_self_sufficiency_pct") is not None:
        lines.append(
            f"- **Self-Sufficiency Budget:** `{budget.get('status')}` "
            f"(actual={_fmt(budget.get('actual_self_sufficiency_pct'), '%')}, "
            f"min_self_sufficiency_pct={budget.get('min_self_sufficiency_pct')}%)"
        )
    sc = report.get("sim_coverage") or {}
    if sc.get("applicable"):
        dc = sc.get("decisions_by_mode") or {}
        hc = sc.get("hazards_by_mode") or {}
        lines.append(
            f"- **Simulation Coverage (`sim_coverage`):** "
            f"DEC(`sim_executable={dc.get('sim_executable', 0)}`, `sim_modeled_uncalibrated={dc.get('sim_modeled_uncalibrated', 0)}`, "
            f"`hw_only={dc.get('hw_only_not_sim_modelable', 0)}`, `unclassified={dc.get('unclassified', 0)}`) | "
            f"HAZ(`sim_executable={hc.get('sim_executable', 0)}`, `sim_modeled_uncalibrated={hc.get('sim_modeled_uncalibrated', 0)}`, "
            f"`hw_only={hc.get('hw_only_not_sim_modelable', 0)}`, `unclassified={hc.get('unclassified', 0)}`)"
        )
        if sc.get("uncalibrated_accepted_decision_ids"):
            lines.append(
                f"  - Uncalibrated `accepted` decisions: {', '.join(sc['uncalibrated_accepted_decision_ids'])}"
            )
    s5_grad = report.get("s5_to_s0_graduation") or {}
    if s5_grad.get("observability") == "instrumented":
        lines.append(
            f"- **S5→S0 Negative-Memory Graduation:** `{_fmt(s5_grad.get('graduation_pct'), '%')}` "
            f"({s5_grad.get('graduated_to_s0_count', 0)}/{s5_grad.get('incidents_in_window', 0)} recorded prod incidents encoded in `HAZ-*`/`DEC-*`)"
        )
    else:
        lines.append("- **S5→S0 Negative-Memory Graduation:** `n/a` (no `.agents/prod_incidents.jsonl` incident log)")
    return "\n".join(lines) + "\n"
