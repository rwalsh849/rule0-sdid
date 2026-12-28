"""PR and commit-diff `spec_first` backstop for `rule0/guard.py` (`DEC-015`).

Pure Python standard library (`guard_engine` node: depends ONLY on `rule0.config` and `rule0.spec`).
Never imports `rule0.queue` or `rule0.tracker`.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_brownfield import (
    collect_first_parent_merges,
    compute_node_spec_bindings,
    diff_touches_any_spec_prefix,
    is_brownfield_exempt_unspecd_node,
    load_git_base_node_ids,
)
from sdid._spec_pending import GIT_EMPTY_TREE_SHAS, resolve_empty_tree_base_ref
from sdid.config import DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS, DEFAULT_SPEC_SOURCE_EXTENSIONS, ProjectConfig, load_config
from sdid.spec import SpecGuardError, match_module_glob, resolve_inside_root, validate_spec

logger = logging.getLogger(__name__)

_SPEC_REF_LINE_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?(?:\*\*)?Spec-Ref(?:\*\*)?\s*:\s*(?:\*\*)?(.*?)\s*$",
    re.IGNORECASE,
)
_SPEC_REF_ID_RE = re.compile(
    r"^(?:(?:CAP|DEC|CONTRACT)-[A-Za-z0-9]+(?:-[A-Za-z0-9_]+)*|HAZ-[A-Z0-9]+(?:-[A-Z0-9]+)*)$"
)
_CLOSING_ISSUE_RE = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s*(?:#([0-9]+)|\b(LOCAL-[0-9]+))\b",
    re.IGNORECASE,
)
_FEATURE_ISSUE_LABELS = frozenset(
    {"enhancement", "feature", "type:enhancement", "type:feature", "kind:enhancement", "kind:feature"}
)
_NON_FEATURE_ISSUE_LABELS = frozenset(
    {"bug", "bugfix", "hotfix", "fix", "ops", "docs", "documentation", "chore", "dependencies", "test", "tests", "ci"}
)
_FEATURE_TITLE_RE = re.compile(r"^\s*feat(?:\([^)\n]+\))?!?:\s+", re.IGNORECASE)
_NON_FEATURE_TITLE_RE = re.compile(
    r"^\s*(?:fix|bugfix|hotfix|ops|docs|chore|ci|build|test)(?:\([^)\n]+\))?!?:\s+",
    re.IGNORECASE,
)


def _normalize_rel(raw: str) -> str:
    s = str(raw or "").strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.rstrip("/")


def _is_under_any_prefix(rel_posix: str, prefixes: Sequence[str]) -> bool:
    norm = _normalize_rel(rel_posix)
    if not norm:
        return False
    for raw_pref in prefixes:
        pref = _normalize_rel(raw_pref)
        if not pref:
            continue
        if pref == "." or norm == pref or norm.startswith(pref + "/"):
            return True
    return False


_SHA_HEX_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")


def resolve_spec_first_diff_base(
    root: Path,
    cfg: ProjectConfig,
    *,
    base_ref: Optional[str],
    resolved_base: Optional[str],
) -> Optional[str]:
    """Prefer `merge-base(origin/<integration_branch>, HEAD)` when `--base-ref` is omitted on an active train."""
    if base_ref and str(base_ref).strip():
        return str(base_ref).strip()
    int_branch = str(getattr(cfg.queue, "integration_branch", "") or "").strip()
    if int_branch:
        clean_int = int_branch.removeprefix("refs/remotes/").removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean_int:
            train_ref = f"origin/{clean_int}"
            mb = subprocess.run(
                ["git", "-C", str(root), "merge-base", train_ref, "HEAD"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            if mb.returncode == 0 and mb.stdout.strip():
                train_mb = mb.stdout.strip()
                if not resolved_base or train_mb == resolved_base:
                    return train_mb
                anc = subprocess.run(
                    ["git", "-C", str(root), "merge-base", "--is-ancestor", resolved_base, train_mb],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10.0,
                )
                if anc.returncode == 0:
                    return train_mb
    return resolved_base


def _resolve_merge_base_sha(root: Path, ref: str, resolved_base: Optional[str] = None) -> Tuple[Optional[str], Optional[str]]:
    clean_resolved = resolved_base.strip() if resolved_base else ""
    if clean_resolved.lower() in GIT_EMPTY_TREE_SHAS:
        return resolve_empty_tree_base_ref(root, clean_resolved)
    if clean_resolved and _SHA_HEX_RE.match(clean_resolved.lower()):
        return clean_resolved, None
    clean_ref = str(ref or "").strip()
    if clean_ref.lower() in GIT_EMPTY_TREE_SHAS:
        return resolve_empty_tree_base_ref(root, clean_ref)
    mb = subprocess.run(
        ["git", "-C", str(root), "merge-base", ref, "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15.0,
    )
    if mb.returncode == 0 and mb.stdout.strip():
        return mb.stdout.strip(), None
    rev = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", ref],
        capture_output=True,
        text=True,
        check=False,
        timeout=15.0,
    )
    if rev.returncode == 0 and rev.stdout.strip():
        return rev.stdout.strip(), None
    detail = (mb.stderr or rev.stderr or "").strip() or f"unable to resolve base ref {ref!r}"
    return None, detail


def _collect_committed_diff_entries(
    root: Path,
    prev_rev: str,
    curr_rev: str,
) -> Tuple[List[Tuple[str, Optional[str], str]], Optional[str]]:
    proc = subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-status", "-z", "-M", prev_rev, curr_rev],
        capture_output=True,
        check=False,
        timeout=20.0,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        return [], f"git diff --name-status failed ({prev_rev[:12]}..{curr_rev[:12]}): {detail}"

    tokens = [tok.decode("utf-8", errors="replace") for tok in proc.stdout.split(b"\x00") if tok]
    entries: List[Tuple[str, Optional[str], str]] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")):
            if idx + 1 >= len(tokens):
                return [], f"Malformed git diff --name-status -z rename record for {status!r}"
            old_p = _normalize_rel(tokens[idx])
            new_p = _normalize_rel(tokens[idx + 1])
            idx += 2
            entries.append((status, old_p, new_p))
        else:
            if idx >= len(tokens):
                return [], f"Malformed git diff --name-status -z record for {status!r}"
            path_p = _normalize_rel(tokens[idx])
            idx += 1
            entries.append((status, None if status == "A" else path_p, path_p))
    return entries, None


def _collect_diff_entries_against_base(
    root: Path,
    merge_base: str,
    cfg: ProjectConfig,
) -> Tuple[List[Tuple[str, Optional[str], str]], Optional[str]]:
    proc = subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-status", "-z", "-M", merge_base],
        capture_output=True,
        check=False,
        timeout=20.0,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        return [], f"git diff --name-status failed against {merge_base[:12]}: {detail}"

    tokens = [tok.decode("utf-8", errors="replace") for tok in proc.stdout.split(b"\x00") if tok]
    entries: List[Tuple[str, Optional[str], str]] = []
    seen_paths: Set[str] = set()
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")):
            if idx + 1 >= len(tokens):
                return [], f"Malformed git diff --name-status -z rename record for {status!r}"
            old_p = _normalize_rel(tokens[idx])
            new_p = _normalize_rel(tokens[idx + 1])
            idx += 2
            entries.append((status, old_p, new_p))
            seen_paths.add(new_p)
        else:
            if idx >= len(tokens):
                return [], f"Malformed git diff --name-status -z record for {status!r}"
            path_p = _normalize_rel(tokens[idx])
            idx += 1
            entries.append((status, None if status == "A" else path_p, path_p))
            seen_paths.add(path_p)

    # Include all untracked non-skipped files so uncommitted working-tree code/spec/test additions are caught
    skip_dirs = set(cfg.rule0.skip_dirs)
    untracked = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=15.0,
    )
    if untracked.returncode == 0:
        for ln in untracked.stdout.splitlines():
            rel = _normalize_rel(ln)
            if rel and rel not in seen_paths and not any(part in skip_dirs for part in Path(rel).parts):
                entries.append(("A", None, rel))
                seen_paths.add(rel)
    return entries, None


def _git_ls_tree_set(root: Path, rev: str, tree_paths: Sequence[str]) -> Tuple[Set[str], Optional[str]]:
    proc = subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", rev, "--", *tree_paths],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=15.0,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip() or f"exit {proc.returncode}"
        return set(), f"git ls-tree failed at {rev[:12]}: {detail}"
    return {_normalize_rel(ln) for ln in proc.stdout.splitlines() if ln.strip()}, None


def _spec_ref_exists_in_tree(ref_id: str, spec_rel: str, hazards_rel: str, tree_files: Set[str]) -> Tuple[bool, str]:
    if ref_id.startswith("CAP-"):
        expected = f"{spec_rel}/capabilities/{ref_id}.md"
        return expected in tree_files, expected
    if ref_id.startswith("DEC-"):
        expected = f"{spec_rel}/decisions/{ref_id}.md"
        return expected in tree_files, expected
    if ref_id.startswith("HAZ-"):
        expected = f"{hazards_rel}/{ref_id}.md"
        return expected in tree_files, expected
    exact = f"{spec_rel}/contracts/{ref_id}.md"
    pref = f"{spec_rel}/contracts/{ref_id}-"
    found = (exact in tree_files) or any(p.startswith(pref) and p.endswith(".md") for p in tree_files)
    return found, f"{exact} (or {pref}*.md)"


def _parse_metadata_spec_refs_and_closes(texts: Sequence[str]) -> Tuple[List[str], List[str], List[str]]:
    """Extract `(spec_refs, invalid_spec_ref_errors, closing_issue_ids)` outside fenced code blocks."""
    spec_refs: List[str] = []
    spec_errors: List[str] = []
    closing_ids: List[str] = []
    for text in texts:
        in_fence = False
        for line in str(text or "").splitlines():
            stripped = line.strip()
            if stripped.startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for cm in _CLOSING_ISSUE_RE.finditer(line):
                cid = cm.group(1) or cm.group(2).upper()
                if cid and cid not in closing_ids:
                    closing_ids.append(cid)
            m = _SPEC_REF_LINE_RE.match(line)
            if not m:
                continue
            cleaned = re.sub(r"<!--.*?-->", "", m.group(1))
            cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cleaned).strip()
            tokens = [
                tok.strip().strip("`'\"")
                for tok in re.split(r"[,\s]+", cleaned)
                if tok.strip().strip("`'\"")
            ]
            if not tokens:
                spec_errors.append("empty 'Spec-Ref:' line")
                continue
            for tok in tokens:
                if not _SPEC_REF_ID_RE.match(tok):
                    spec_errors.append(f"invalid Spec-Ref ID {tok!r}")
                elif tok not in spec_refs:
                    spec_refs.append(tok)
    return spec_refs, spec_errors, closing_ids


def _resolve_pr_metadata_texts(
    root: Path,
    prev_rev: str,
    pr_body: Optional[str],
    *,
    curr_rev: str = "HEAD",
    include_pr_body: bool = True,
) -> List[str]:
    texts: List[str] = []
    if prev_rev.strip().lower() not in GIT_EMPTY_TREE_SHAS:
        log_proc = subprocess.run(
            ["git", "-C", str(root), "log", "--format=%B", f"{prev_rev}..{curr_rev}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if log_proc.returncode == 0 and log_proc.stdout.strip():
            texts.append(log_proc.stdout)

    if not include_pr_body:
        return texts

    if pr_body is not None and str(pr_body).strip():
        texts.append(str(pr_body))
    else:
        env_body = os.environ.get("RULE0_PR_BODY", "").strip()
        if env_body:
            texts.append(env_body)
        else:
            event_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
            gh_workspace = os.environ.get("GITHUB_WORKSPACE", "").strip()
            workspace_matches = True
            if gh_workspace:
                try:
                    workspace_matches = Path(gh_workspace).resolve() == root.resolve()
                except OSError:
                    workspace_matches = False
            if workspace_matches and event_path and Path(event_path).is_file():
                try:
                    ev_payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
                    pr_obj = ev_payload.get("pull_request") if isinstance(ev_payload, dict) else None
                    if isinstance(pr_obj, dict):
                        ev_body = str(pr_obj.get("body") or "").strip()
                        if ev_body:
                            texts.append(ev_body)
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    logger.debug("Unable to read GITHUB_EVENT_PATH %s: %s", event_path, exc)
    return texts


def _is_feature_record(rec: Mapping[str, Any]) -> bool:
    raw_labels = rec.get("labels") or ()
    lower_labels: Set[str] = set()
    for item in raw_labels:
        if isinstance(item, dict) and item.get("name"):
            lower_labels.add(str(item["name"]).lower())
        elif isinstance(item, str) and item.strip():
            lower_labels.add(item.strip().lower())
    title = str(rec.get("title") or "")
    if (lower_labels & _FEATURE_ISSUE_LABELS) or _FEATURE_TITLE_RE.match(title):
        return True
    if (lower_labels & _NON_FEATURE_ISSUE_LABELS) or _NON_FEATURE_TITLE_RE.match(title):
        return False
    return True


def _audit_local_queue_closing_issues(
    root: Path,
    cfg: ProjectConfig,
    *,
    closing_ids: Sequence[str],
    spec_rel: str,
    hazards_rel: str,
    base_spec_files: Set[str],
    metadata_has_valid_landed_spec_ref: bool,
    base_label: str,
    sample_gov: str,
) -> List[str]:
    if not closing_ids:
        return []
    raw_q_rel = getattr(cfg.queue, "local_queue_relpath", None)
    if not isinstance(raw_q_rel, str) or not raw_q_rel.strip():
        q_extra = getattr(cfg.queue, "extra", None)
        if isinstance(q_extra, Mapping):
            raw_q_rel = q_extra.get("local_queue_relpath")
    if not isinstance(raw_q_rel, str) or not raw_q_rel.strip():
        plugins_map = getattr(cfg, "plugins", None)
        pu_cfg = plugins_map.get("poweruser") if isinstance(plugins_map, Mapping) else None
        pu_q = pu_cfg.get("queue") if isinstance(pu_cfg, Mapping) else None
        if isinstance(pu_q, Mapping):
            raw_q_rel = pu_q.get("local_queue_relpath")
    if not isinstance(raw_q_rel, str) or not raw_q_rel.strip():
        raw_q_rel = ".agents/local_queue.jsonl"
    try:
        q_path = resolve_inside_root(raw_q_rel, root, field="queue.local_queue_relpath", source="spec_first_backstop")
    except SpecGuardError as exc:
        return [f"[SpecFirstMissingSpec] {exc}"]
    if not q_path.is_file():
        return []

    violations: List[str] = []
    records_by_id: Dict[str, Dict[str, Any]] = {}
    try:
        raw_lines = q_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        violations.append(f"[SpecFirstMissingSpec] Failed reading local queue {raw_q_rel}: {exc}")
        return violations

    for lineno, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            violations.append(f"[SpecFirstMissingSpec] Corrupt JSON in {raw_q_rel}:{lineno}: {exc}")
            return violations
        if isinstance(obj, dict):
            for key_field in ("id", "number"):
                val = obj.get(key_field)
                if val is not None and not isinstance(val, bool):
                    records_by_id[str(val).strip().upper()] = obj
    for cid in closing_ids:
        rec = records_by_id.get(cid.upper()) or records_by_id.get(f"LOCAL-{cid}".upper())
        if rec is None or not _is_feature_record(rec):
            continue
        i_refs, i_errs, _ = _parse_metadata_spec_refs_and_closes([str(rec.get("body") or "")])
        if i_errs:
            violations.append(
                f"[SpecFirstMissingSpec] Diff modifies governed code ({sample_gov}) while closing issue "
                f"{cid!r} with invalid Spec-Ref ({'; '.join(i_errs)})"
            )
            continue
        if not i_refs:
            if not metadata_has_valid_landed_spec_ref:
                violations.append(
                    f"[SpecFirstMissingSpec] Diff modifies governed code ({sample_gov}) while closing unspec'd "
                    f"issue {cid!r} (missing 'Spec-Ref:' at {base_label}); merge the Stage-1 provisional spec first"
                )
            continue
        for ref_id in i_refs:
            exists, expected = _spec_ref_exists_in_tree(ref_id, spec_rel, hazards_rel, base_spec_files)
            if not exists:
                violations.append(
                    f"[SpecFirstMissingSpec] Diff modifies governed code ({sample_gov}) while closing issue "
                    f"{cid!r} whose Spec-Ref {ref_id!r} ({expected}) is missing at {base_label}"
                )
    return violations


def audit_spec_first_pr_backstop(
    repo_root: Path,
    *,
    base_ref: Optional[str] = None,
    resolved_base: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    pr_body: Optional[str] = None,
    use_cache: bool = True,
) -> List[str]:
    """Enforce `DEC-015` PR/diff `spec_first` backstop while allowing spec-only provisional ADR PRs."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if cfg.spec.workflow_mode != "spec_first":
        return []
    eff_ref = (base_ref if (base_ref and str(base_ref).strip()) else resolved_base) or ""
    if not eff_ref:
        return ["[SpecFirstMissingSpec] --base-ref is required when spec.workflow_mode == 'spec_first'"]
    base_label = str(base_ref or eff_ref).strip()

    try:
        spec_path = resolve_inside_root(cfg.spec.spec_dir, root, field="spec_dir", source="spec_first_backstop")
    except SpecGuardError as exc:
        return [f"[SpecFirstMissingSpec] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecFirstMissingSpec] Spec directory does not exist: {cfg.spec.spec_dir}"]
    spec_rel = spec_path.relative_to(root).as_posix()

    if cfg.spec.hazards_dir is not None:
        try:
            haz_path = resolve_inside_root(cfg.spec.hazards_dir, root, field="hazards_dir", source="spec_first_backstop")
        except SpecGuardError as exc:
            return [f"[SpecFirstMissingSpec] {exc}"]
        hazards_rel = haz_path.relative_to(root).as_posix()
    else:
        hazards_rel = f"{spec_rel}/hazards"

    pending_rel = f"{spec_rel}/pending"
    if cfg.spec.pending_dir and cfg.spec.pending_dir.strip():
        try:
            pend_path = resolve_inside_root(cfg.spec.pending_dir, root, field="pending_dir", source="spec_first_backstop")
            pending_rel = pend_path.relative_to(root).as_posix()
        except SpecGuardError as exc:
            return [f"[SpecFirstMissingSpec] {exc}"]

    merge_base, mb_err = _resolve_merge_base_sha(root, eff_ref, resolved_base=resolved_base)
    if mb_err is not None or merge_base is None:
        return [f"[SpecFirstMissingSpec] {mb_err}"]

    source_exts = {str(ext).lower() for ext in (cfg.spec.source_extensions or DEFAULT_SPEC_SOURCE_EXTENSIONS)}
    ignore_globs = cfg.spec.module_coverage_ignore_globs or DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS
    skip_dirs = set(cfg.rule0.skip_dirs)
    exempt_prefixes = (
        spec_rel,
        hazards_rel,
        pending_rel,
        *cfg.test_audit.test_dirs,
        *getattr(cfg.spec, "probe_dirs", ()),
    )

    # Fast pre-filter (DEC-017): short-circuit only when cached mode is allowed AND neither governed code nor spec/tests/config changed
    quick_entries, quick_err = _collect_diff_entries_against_base(root, merge_base, cfg)
    if quick_err is not None:
        return [f"[SpecFirstMissingSpec] {quick_err}"]
    has_non_exempt_touch = any(
        st != "D"
        and bool(np)
        and not any(part in skip_dirs for part in Path(np).parts)
        and not _is_under_any_prefix(np, exempt_prefixes)
        and not (Path(np).suffix.lower() == ".md" and ".md" not in source_exts)
        and not any(match_module_glob(np, pat) for pat in ignore_globs)
        for st, _op, np in quick_entries
    )
    any_spec_or_cfg_touch = diff_touches_any_spec_prefix(quick_entries, spec_rel, cfg)
    has_brownfield_ratchet = cfg.spec.unspecd_node_cap is not None or bool(cfg.spec.spec_first_legacy_nodes)
    if (
        use_cache
        and cfg.rule0.use_ast_cache
        and not has_non_exempt_touch
        and not any_spec_or_cfg_touch
        and not has_brownfield_ratchet
    ):
        return []

    validated = validate_spec(root, spec_dir=cfg.spec.spec_dir, config=cfg, use_cache=use_cache)
    if not validated["ok"]:
        return list(validated["errors"])
    if not has_non_exempt_touch:
        if has_brownfield_ratchet:
            ratchet_errs: List[str] = []
            load_git_base_node_ids(
                root, merge_base, f"{spec_rel}/architecture/system_graph.json", ratchet_errs,
                cfg=cfg, step_label=base_label,
            )
            return ratchet_errs
        return []

    tree_paths = [spec_rel]
    if hazards_rel != spec_rel and not hazards_rel.startswith(spec_rel + "/"):
        tree_paths.append(hazards_rel)

    nodes_by_id, caps_by_id, decs_by_id = validated["nodes"], validated["capabilities"], validated["decisions"]
    enforced_tiers = set(cfg.spec.spec_first_tiers)
    strict_dirs = tuple(cfg.rule0.strict_src_dirs)
    scan_dirs = tuple(cfg.rule0.scan_dirs)
    governed_code_dirs = (*strict_dirs, *scan_dirs)
    node_globs = {
        nid: tuple(n.get("module_globs") or ())
        for nid, n in sorted(nodes_by_id.items())
        if n.get("module_globs")
    }
    _all_bindings, unspecd_governed_nodes = compute_node_spec_bindings(
        nodes_by_id, caps_by_id, decs_by_id, spec_first_tiers=cfg.spec.spec_first_tiers
    )
    graph_rel = f"{spec_rel}/architecture/system_graph.json"

    node_cap_paths: Dict[str, Set[str]] = {}
    node_all_paths: Dict[str, Set[str]] = {}
    for nid, node in nodes_by_id.items():
        cap_ids = set(node.get("capabilities") or ()) | {
            cid for cid, c in caps_by_id.items() if c.get("owner_node") == nid
        }
        cap_paths: Set[str] = set()
        all_paths: Set[str] = set()
        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            cap_paths.add(cap["path"])
            all_paths.add(cap["path"])
            all_paths.update(cap.get("contracts") or ())
            all_paths.update(decs_by_id[did]["path"] for did in (cap.get("decisions") or ()) if did in decs_by_id)
        all_paths.update(dec["path"] for dec in decs_by_id.values() if set(dec.get("capabilities") or ()) & cap_ids)
        node_cap_paths[nid] = cap_paths
        node_all_paths[nid] = all_paths

    if merge_base.strip().lower() in GIT_EMPTY_TREE_SHAS:
        eff_base, eff_head, merges = merge_base.strip().lower(), "", []
    else:
        head_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD^{commit}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        head_sha = head_proc.stdout.strip().lower() if head_proc.returncode == 0 else ""
        eff_base, eff_head, merges = collect_first_parent_merges(root, merge_base, head_sha)

    # Segment tuple: (prev_rev, curr_rev_or_None_for_worktree, step_base_label, include_pr_body, precomputed_entries)
    segments: List[Tuple[str, Optional[str], str, bool, Optional[List[Tuple[str, Optional[str], str]]]]] = []
    if not merges:
        segments.append((merge_base, None, base_label, True, None))
    else:
        last_merge = merges[-1]
        wt_anchor = last_merge if eff_head == head_sha else head_sha
        wt_entries, wt_err = _collect_diff_entries_against_base(root, wt_anchor, cfg)
        if wt_err is not None:
            return [f"[SpecFirstMissingSpec] {wt_err}"]
        has_unmerged_commits = eff_head != last_merge
        has_trailing_wt = bool(wt_entries)
        merge_chain = list(zip([eff_base, *merges[:-1]], merges, strict=True))
        for idx_m, (p_sha, c_sha) in enumerate(merge_chain):
            is_final_step = (not has_unmerged_commits) and (not has_trailing_wt) and (idx_m == len(merge_chain) - 1)
            lbl = base_label if idx_m == 0 else p_sha[:12]
            segments.append((p_sha, c_sha, lbl, is_final_step, None))
        if has_unmerged_commits:
            segments.append((last_merge, eff_head, last_merge[:12], not has_trailing_wt, None))
        if has_trailing_wt:
            segments.append((wt_anchor, None, wt_anchor[:12], True, wt_entries))

    violations: List[str] = []
    for prev_rev, curr_rev, step_label, inc_pr_body, pre_entries in segments:
        if pre_entries is not None:
            diff_entries = pre_entries
        elif curr_rev is None:
            diff_entries, diff_err = _collect_diff_entries_against_base(root, prev_rev, cfg)
            if diff_err is not None:
                return [f"[SpecFirstMissingSpec] {diff_err}"]
        else:
            diff_entries, diff_err = _collect_committed_diff_entries(root, prev_rev, curr_rev)
            if diff_err is not None:
                return [f"[SpecFirstMissingSpec] {diff_err}"]

        governed_edits: List[Tuple[str, str, List[str]]] = []
        for status, _old_p, new_p in diff_entries:
            if status == "D" or not new_p:
                continue
            if any(part in skip_dirs for part in Path(new_p).parts):
                continue
            if _is_under_any_prefix(new_p, exempt_prefixes):
                continue
            suffix = Path(new_p).suffix.lower()
            if suffix == ".md" and ".md" not in source_exts:
                continue
            if any(match_module_glob(new_p, pat) for pat in ignore_globs):
                continue

            owning_nodes = sorted(
                nid for nid, globs in node_globs.items() if any(match_module_glob(new_p, g) for g in globs)
            )
            if owning_nodes:
                gov_owners = [
                    nid
                    for nid in owning_nodes
                    if not enforced_tiers or str(nodes_by_id[nid].get("tier") or "") in enforced_tiers
                ]
                if not gov_owners:
                    continue
                governed_edits.append((status, new_p, gov_owners))
            elif suffix in source_exts and _is_under_any_prefix(new_p, governed_code_dirs):
                governed_edits.append((status, new_p, []))

        # Spec-only / doc-only / test-only steps (0 governed code edits) always pass cleanly!
        if not governed_edits:
            continue

        base_spec_files, ls_err = _git_ls_tree_set(root, prev_rev, tree_paths)
        if ls_err is not None:
            return [f"[SpecFirstMissingSpec] {ls_err}"]
        base_node_ids, base_specd_nodes = load_git_base_node_ids(
            root, prev_rev, graph_rel, violations,
            base_spec_files=base_spec_files, spec_rel=spec_rel, cfg=cfg, step_label=step_label,
        )
        curr_spec_files: Optional[Set[str]] = None
        if curr_rev is not None:
            curr_spec_files, curr_ls_err = _git_ls_tree_set(root, curr_rev, tree_paths)
            if curr_ls_err is not None:
                return [f"[SpecFirstMissingSpec] {curr_ls_err}"]

        preexisting_node_specs = {
            nid: node_all_paths[nid] & base_spec_files for nid in nodes_by_id
        }
        new_node_caps = {
            nid: (
                ((node_cap_paths[nid] & curr_spec_files) - base_spec_files)
                if curr_spec_files is not None
                else (node_cap_paths[nid] - base_spec_files)
            )
            for nid in nodes_by_id
        }

        sample_gov = ", ".join(p for _st, p, _ow in governed_edits[:3])

        # 1. Newly added source files under scan_dirs (outside strict_src_dirs already checked by audit_spec_first_diff)
        for status, new_p, gov_owners in governed_edits:
            if status != "A":
                continue
            if _is_under_any_prefix(new_p, strict_dirs):
                continue
            if not _is_under_any_prefix(new_p, scan_dirs):
                continue
            if not gov_owners:
                violations.append(
                    f"[SpecFirstMissingSpec] {new_p} (new module) under scan_dirs has no owning node/spec "
                    f"pre-existing at {step_label} (spec.workflow_mode='spec_first')"
                )
                continue
            for nid in gov_owners:
                tier = str(nodes_by_id[nid].get("tier") or "")
                pre_specs = preexisting_node_specs.get(nid) or set()
                if not pre_specs:
                    if is_brownfield_exempt_unspecd_node(
                        nid, preexisting_specs=pre_specs, unspecd_governed_nodes=unspecd_governed_nodes,
                        base_node_ids=base_node_ids, base_specd_nodes=base_specd_nodes, cfg=cfg,
                    ):
                        continue
                    violations.append(
                        f"[SpecFirstMissingSpec] {new_p} (new module, node '{nid}', tier '{tier}') has no "
                        f"pre-existing owning CAP-*/DEC-*/CONTRACT-* at {step_label} (spec.workflow_mode='spec_first')"
                    )
                elif new_node_caps.get(nid):
                    violations.append(
                        f"[SpecFirstMissingSpec] {new_p} (new module, node '{nid}', tier '{tier}') introduces "
                        f"new capability spec(s) {sorted(new_node_caps[nid])} in the same diff instead of landing "
                        f"the spec first at {step_label} (spec.workflow_mode='spec_first')"
                    )

        # 2. Commit messages (<prev_rev>..<curr_rev_or_HEAD>) & PR body Spec-Ref / Closes|Fixes|Resolves checks
        meta_texts = _resolve_pr_metadata_texts(
            root,
            prev_rev,
            pr_body,
            curr_rev=curr_rev if curr_rev is not None else "HEAD",
            include_pr_body=inc_pr_body,
        )
        meta_spec_refs, meta_spec_errs, closing_ids = _parse_metadata_spec_refs_and_closes(meta_texts)

        for err_detail in meta_spec_errs:
            violations.append(
                f"[SpecFirstMissingSpec] Diff modifies governed code ({sample_gov}) with invalid Spec-Ref metadata ({err_detail})"
            )

        valid_landed_meta_refs = 0
        for ref_id in meta_spec_refs:
            exists, expected = _spec_ref_exists_in_tree(ref_id, spec_rel, hazards_rel, base_spec_files)
            if not exists:
                violations.append(
                    f"[SpecFirstMissingSpec] Diff modifies governed code ({sample_gov}) citing Spec-Ref {ref_id!r} "
                    f"({expected}), which does not exist at {step_label}; land the Stage-1 provisional spec PR first"
                )
            else:
                valid_landed_meta_refs += 1

        # 3. Closing issue reference backstop (Closes / Fixes / Resolves #<N> or LOCAL-<N>)
        if closing_ids:
            for _status, new_p, gov_owners in governed_edits:
                if not gov_owners:
                    violations.append(
                        f"[SpecFirstMissingSpec] Diff closing {closing_ids} modifies unmapped governed source path "
                        f"{new_p} with no owning system_graph.json node or spec at {step_label}"
                    )
                    continue
                for nid in gov_owners:
                    tier = str(nodes_by_id[nid].get("tier") or "")
                    pre_specs = preexisting_node_specs.get(nid) or set()
                    if not pre_specs:
                        if is_brownfield_exempt_unspecd_node(
                            nid, preexisting_specs=pre_specs, unspecd_governed_nodes=unspecd_governed_nodes,
                            base_node_ids=base_node_ids, cfg=cfg,
                        ):
                            continue
                        violations.append(
                            f"[SpecFirstMissingSpec] Diff closing {closing_ids} modifies {new_p} (node '{nid}', "
                            f"tier '{tier}') with no pre-existing CAP-*/DEC-*/CONTRACT-* at {step_label}"
                        )
            # Block bundling a brand-new DEC-*.md for the closed issue in the same PR step as governed code
            closing_set = {c.upper() for c in closing_ids}
            for did, dec in sorted(decs_by_id.items()):
                dec_path = str(dec.get("path") or "")
                in_curr = True if curr_spec_files is None else (dec_path in curr_spec_files)
                if dec_path and in_curr and dec_path not in base_spec_files:
                    dec_issues = {
                        str(si).strip().upper() for si in (dec.get("source_issues") or ()) if str(si).strip()
                    }
                    if dec_issues & closing_set:
                        violations.append(
                            f"[SpecFirstMissingSpec] Diff closing {closing_ids} bundles new decision spec "
                            f"{dec_path} ({did}) alongside governed code ({sample_gov}); land the Stage-1 "
                            f"provisional spec PR at {step_label} before Stage-2 implementation"
                        )

            violations.extend(
                _audit_local_queue_closing_issues(
                    root,
                    cfg,
                    closing_ids=closing_ids,
                    spec_rel=spec_rel,
                    hazards_rel=hazards_rel,
                    base_spec_files=base_spec_files,
                    metadata_has_valid_landed_spec_ref=(valid_landed_meta_refs > 0 and not meta_spec_errs),
                    base_label=step_label,
                    sample_gov=sample_gov,
                )
            )

    # Deduplicate while preserving deterministic order
    deduped: List[str] = []
    seen_v: Set[str] = set()
    for v in violations:
        if v not in seen_v:
            seen_v.add(v)
            deduped.append(v)
    return deduped
