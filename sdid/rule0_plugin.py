"""Built-in SDID & Experiment Ledger `Rule0Plugin` bridge (`spec_engine`, `DEC-021`, `#212`).

Consolidates all SDID (`rule0.spec`) and Experiment Ledger (`rule0.ledger`) checks, diff
enforcement, `PreToolUse` `--context-for` gating, `--advise` recommendations, mutation
test discovery, `rule0 verify` spec slot, and subprocess spec CLI resolution inside
`spec_engine` so `guard_engine` and `cli_entrypoint` have zero static coupling to
`spec_engine` or `ledger_engine`.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

# Ensure zero-install submodule consumers (`rule0.plugin_modules: [".sdid/sdid/rule0_plugin.py"]`)
# can import the `sdid` package even when `sdid` is not pip-installed in the active venv.
_SDID_PACKAGE_PARENT = str(Path(__file__).resolve().parent.parent)
if _SDID_PACKAGE_PARENT not in sys.path:
    sys.path.insert(0, _SDID_PACKAGE_PARENT)

from sdid._spec_advise import (
    advise_ml_eval_gates_and_fp_gaps,
    advise_numeric_ratchet_burndown,
    advise_unmapped_sibling_modules,
)
from sdid._spec_brownfield import build_spec_first_unspecd_advice
from sdid._spec_decision_meta import (
    compute_node_spec_fingerprints,
    compute_path_receipt_digest,
    load_context_receipts,
    load_context_receipts_unlocked,
    lock_receipt_file_with_contention,
    save_context_receipts_unlocked,
)
from sdid._spec_gaps import (
    READ_TOOL_NAMES,
    advise_prose_code_ref_hygiene,
    advise_spec_backfill_gaps,
    audit_prose_code_ref_hygiene,
    evaluate_read_before_spec_hook,
    record_spec_command_lookup_from_hook,
)
from sdid._spec_parity import parse_test_ref
from sdid._spec_pr_backstop import audit_spec_first_pr_backstop, resolve_spec_first_diff_base
from sdid._spec_validators import audit_leaf_doc_size, scan_bloated_leaf_spec_docs
from sdid._spec_yaml import SpecGuardError, parse_yaml_subset_frontmatter
from sdid.config import (
    DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS,
    DEFAULT_SPEC_SOURCE_EXTENSIONS,
    ProjectConfig,
    coerce_project_config,
    infer_friction_source,
    load_config,
    record_friction_event,
    resolve_prose_code_ref_hygiene_policy,
    strip_leading_dot_slash,
)

try:
    from rule0.plugins import Rule0Plugin as _Rule0PluginBase  # rule0-ok: intentional Rule0Plugin adapter seam
except ImportError:  # Standalone mode without `rule0` installed

    class _Rule0PluginBase:  # type: ignore[no-redef]
        name: str = ""

from sdid._spec_specialization import audit_abstract_purity
from sdid.spec import (
    audit_accepted_spec_amendments,
    audit_probe_dir_imports,
    audit_spec_api_drift,
    audit_spec_first_diff,
    audit_spec_graph_imports,
    audit_spec_module_coverage,
    audit_unmapped_source_roots,
    build_spec_context_from_validated,
    check_index_fresh,
    compute_spec_fingerprint,
    match_module_glob,
    resolve_inside_root,
    validate_pending_fragments,
    validate_spec,
)

DEFAULT_LEAF_SPEC_DOC_ADVISE_BYTES = 16384
_PRE_READ_WARM_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "read",
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
    }
)
_PRE_READ_PATH_ARG_KEYS: Tuple[str, ...] = (
    "file_path",
    "Path",
    "path",
    "TargetFile",
    "target_file",
    "AbsolutePath",
)
_PRE_EDIT_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "edit_file",
        "write_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "edit",
        "write",
        "multiedit",
        "multi_edit",
        "notebookedit",
        "notebook_edit",
    }
)
_PRE_EDIT_PATH_ARG_KEYS: Tuple[str, ...] = (
    "Path",
    "path",
    "TargetFile",
    "target_file",
    "TargetFilePath",
    "file_path",
    "notebook_path",
)


def _is_under_any_dir(rel_posix: str, prefixes: Sequence[str]) -> bool:
    for raw in prefixes:
        pref = strip_leading_dot_slash(str(raw or "").strip()).rstrip("/")
        if not pref:
            continue
        if pref == "." or rel_posix == pref or rel_posix.startswith(pref + "/"):
            return True
    return False


def _is_path_under_any_dir(file_path: Path, root: Path, prefixes: Sequence[str]) -> bool:
    try:
        rel = file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return False
    return _is_under_any_dir(rel, prefixes)


def _is_symlink_or_junction_path(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _resolve_worktree_git_dir(repo_root: Path) -> Optional[Path]:
    dot_git = Path(repo_root).resolve() / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        try:
            first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
        except (OSError, IndexError):
            return None
        if first.startswith("gitdir:"):
            raw = first[len("gitdir:") :].strip()
            cand = Path(raw)
            resolved = cand.resolve() if cand.is_absolute() else (dot_git.parent / cand).resolve()
            if resolved.is_dir():
                return resolved
    return None


def _resolve_common_git_dir_fs(repo_root: Path) -> Optional[Path]:
    root = Path(repo_root).resolve()
    git_dir = _resolve_worktree_git_dir(root)
    if git_dir is None:
        return None
    commondir_file = git_dir / "commondir"
    if commondir_file.is_file() and not _is_symlink_or_junction_path(commondir_file):
        try:
            raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            raw_common = ""
        if raw_common:
            cand = Path(raw_common)
            resolved = cand.resolve() if cand.is_absolute() else (git_dir / cand).resolve()
            if resolved.is_dir():
                return resolved
    return git_dir


def discover_ledger_files(root: Path, cfg: ProjectConfig) -> List[Path]:
    """Discover repo-confined experiment ledger JSONL files configured via `spec`/`ledger`."""
    found: List[Path] = []
    seen: Set[Path] = set()
    root_res = root.resolve()

    def _add_if_inside(cand: Path) -> None:
        resolved = cand.resolve()
        try:
            resolved.relative_to(root_res)
        except ValueError:
            return
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            found.append(resolved)

    for pattern in cfg.spec.ledger_paths:
        if Path(pattern).is_absolute():
            for match_str in sorted(glob.glob(pattern, recursive=True)):
                _add_if_inside(Path(match_str))
        else:
            for match in sorted(root_res.glob(pattern)):
                _add_if_inside(match)
    if cfg.ledger.default_ledger_relpath:
        _add_if_inside(root_res / cfg.ledger.default_ledger_relpath)
    return found


def _is_private_helper_module_relpath(rel_posix: str) -> bool:
    name = Path(rel_posix.replace("\\", "/")).name
    if not name.startswith("_"):
        return False
    first_stem = name.split(".", 1)[0]
    if first_stem.startswith("__") and first_stem.endswith("__"):
        return False
    return True


def _extract_wildcard_node_globs(raw_text: str, source_label: str) -> Optional[List[Tuple[str, str]]]:
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"WARNING: corrupt {source_label} ({exc}); failing closed on new-module check\n")
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("nodes"), list):
        return None
    pairs: List[Tuple[str, str]] = []
    for idx, node in enumerate(payload["nodes"]):
        if not isinstance(node, dict):
            continue
        raw_id = node.get("id")
        nid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else f"idx:{idx}"
        globs = node.get("module_globs")
        if not isinstance(globs, list):
            continue
        for pat in globs:
            if isinstance(pat, str) and "*" in pat:
                pairs.append((nid, pat))
    return pairs


def _load_base_and_current_wildcard_globs(
    root: Path,
    graph_rel: str,
    *,
    eff_base: Optional[str],
    staged: bool,
) -> Tuple[Optional[List[Tuple[str, str]]], Optional[List[Tuple[str, str]]]]:
    base_ref_for_show = "HEAD" if staged else eff_base
    if not base_ref_for_show:
        return None, None
    try:
        base_proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{base_ref_for_show}:{graph_rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        sys.stderr.write(f"WARNING: git show {base_ref_for_show}:{graph_rel} failed ({exc})\n")
        return None, None
    if base_proc.returncode != 0:
        return None, None
    base_pairs = _extract_wildcard_node_globs(base_proc.stdout, f"{base_ref_for_show}:{graph_rel}")
    if not base_pairs:
        return None, None

    if staged:
        try:
            curr_proc = subprocess.run(
                ["git", "-C", str(root), "show", f":{graph_rel}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15.0,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            sys.stderr.write(f"WARNING: git show :{graph_rel} failed ({exc})\n")
            return None, None
        if curr_proc.returncode != 0:
            return None, None
        curr_raw = curr_proc.stdout
    else:
        try:
            graph_file = resolve_inside_root(graph_rel, root, field="system_graph", source="diff_spec_touch")
        except SpecGuardError as exc:
            sys.stderr.write(f"WARNING: invalid system_graph path ({exc})\n")
            return None, None
        if not graph_file.is_file():
            return None, None
        try:
            curr_raw = graph_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"WARNING: unreadable {graph_rel} ({exc})\n")
            return None, None

    curr_pairs = _extract_wildcard_node_globs(curr_raw, graph_rel)
    return base_pairs, curr_pairs


def _matches_wildcard_pairs(
    rel_posix: str,
    pairs: Sequence[Tuple[str, str]],
    *,
    unique_ownership: bool,
) -> bool:
    matched_nodes = {nid for nid, pat in pairs if match_module_glob(rel_posix, pat)}
    if unique_ownership:
        return len(matched_nodes) == 1
    return len(matched_nodes) >= 1


def filter_unmapped_new_strict_modules(
    root: Path,
    new_strict_modules: Set[str],
    graph_rel: str,
    *,
    eff_base: Optional[str],
    staged: bool = False,
    unique_ownership: bool = False,
) -> Set[str]:
    """Exempt newly added private ``_*`` helpers already matched by an existing wildcard ``module_globs`` entry."""
    if not any(_is_private_helper_module_relpath(rel) for rel in new_strict_modules):
        return set(new_strict_modules)
    base_pairs, curr_pairs = _load_base_and_current_wildcard_globs(
        root, graph_rel, eff_base=eff_base, staged=staged
    )
    if not base_pairs or not curr_pairs:
        return set(new_strict_modules)
    remaining: Set[str] = set()
    for rel in new_strict_modules:
        if (
            _is_private_helper_module_relpath(rel)
            and _matches_wildcard_pairs(rel, base_pairs, unique_ownership=unique_ownership)
            and _matches_wildcard_pairs(rel, curr_pairs, unique_ownership=unique_ownership)
        ):
            continue
        remaining.add(rel)
    return remaining


def audit_diff_new_module_spec_touch(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_base: Optional[str],
    staged: bool = False,
) -> List[str]:
    """Fail closed when a diff adds a new `strict_src_dirs` module without updating `spec/`."""
    try:
        spec_path = resolve_inside_root(cfg.spec.spec_dir, root, field="spec_dir", source="diff_spec_touch")
    except SpecGuardError as exc:
        return [f"[Diff SpecDrift] {exc}"]
    spec_rel = spec_path.relative_to(root).as_posix()
    spec_pathspecs = [spec_rel]
    custom_haz_rel: Optional[str] = None
    if cfg.spec.hazards_dir is not None:
        try:
            haz_path = resolve_inside_root(cfg.spec.hazards_dir, root, field="hazards_dir", source="diff_spec_touch")
        except SpecGuardError as exc:
            return [f"[Diff SpecDrift] {exc}"]
        custom_haz_rel = haz_path.relative_to(root).as_posix()
        if custom_haz_rel not in spec_pathspecs:
            spec_pathspecs.append(custom_haz_rel)
    pending_rel: Optional[str] = None
    if cfg.spec.pending_dir and cfg.spec.pending_dir.strip():
        try:
            pend_path = resolve_inside_root(cfg.spec.pending_dir, root, field="pending_dir", source="diff_spec_touch")
        except SpecGuardError as exc:
            return [f"[Diff SpecDrift] {exc}"]
        pending_rel = pend_path.relative_to(root).as_posix()
        if pending_rel not in spec_pathspecs and not pending_rel.startswith(f"{spec_rel}/"):
            spec_pathspecs.append(pending_rel)

    if staged or eff_base is None:
        added_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "--diff-filter=A"]
    else:
        added_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-only", "--diff-filter=A", eff_base]
    added_proc = subprocess.run(
        added_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30.0,
    )
    if added_proc.returncode != 0:
        raise RuntimeError(f"git diff (added files) failed: {added_proc.stderr.strip()}")

    untracked_lines: Sequence[str] = ()
    if not staged:
        untracked_proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if untracked_proc.returncode != 0:
            raise RuntimeError(f"git ls-files (untracked files) failed: {untracked_proc.stderr.strip()}")
        untracked_lines = untracked_proc.stdout.splitlines()

    skip_dirs = set(cfg.rule0.skip_dirs)
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    new_strict_modules: Set[str] = set()
    for raw_line in (*added_proc.stdout.splitlines(), *untracked_lines):
        rel = raw_line.strip().replace("\\", "/")
        if not rel:
            continue
        if any(part in skip_dirs for part in Path(rel).parts):
            continue
        fp = (root / rel).resolve()
        if not fp.is_file() or fp.suffix.lower() not in source_exts:
            continue
        if not _is_path_under_any_dir(fp, root, cfg.rule0.strict_src_dirs):
            continue
        try:
            canon_rel = fp.relative_to(root).as_posix()
        except ValueError:
            continue
        if any(match_module_glob(canon_rel, pat) for pat in ignore_globs):
            continue
        new_strict_modules.add(canon_rel)

    new_strict_modules = filter_unmapped_new_strict_modules(
        root,
        new_strict_modules,
        f"{spec_rel}/architecture/system_graph.json",
        eff_base=eff_base,
        staged=staged,
        unique_ownership=cfg.spec.enforce_unique_module_ownership,
    )
    if not new_strict_modules:
        return []

    if staged or eff_base is None:
        spec_cmd = [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "--",
            *spec_pathspecs,
        ]
    else:
        spec_cmd = [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            eff_base,
            "--",
            *spec_pathspecs,
        ]
    spec_proc = subprocess.run(
        spec_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30.0,
    )
    if spec_proc.returncode != 0:
        raise RuntimeError(f"git diff (spec files) failed: {spec_proc.stderr.strip()}")

    spec_untracked_lines: Sequence[str] = ()
    if not staged:
        spec_untracked_proc = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "core.quotepath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "--",
                *spec_pathspecs,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if spec_untracked_proc.returncode != 0:
            raise RuntimeError(f"git ls-files (untracked spec files) failed: {spec_untracked_proc.stderr.strip()}")
        spec_untracked_lines = spec_untracked_proc.stdout.splitlines()

    spec_touched = {
        strip_leading_dot_slash(ln.strip())
        for ln in (*spec_proc.stdout.splitlines(), *spec_untracked_lines)
        if ln.strip()
    }
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    has_graph_touch = graph_rel in spec_touched
    layer_prefixes_list = [
        f"{spec_rel}/capabilities/",
        f"{spec_rel}/contracts/",
        f"{spec_rel}/decisions/",
        f"{spec_rel}/schemas/",
        f"{spec_rel}/hazards/",
    ]
    if custom_haz_rel is not None:
        haz_pref = custom_haz_rel.rstrip("/") + "/"
        if haz_pref not in layer_prefixes_list:
            layer_prefixes_list.append(haz_pref)
    if pending_rel is not None:
        pend_pref = pending_rel.rstrip("/") + "/"
        if pend_pref not in layer_prefixes_list:
            layer_prefixes_list.append(pend_pref)
    layer_prefixes = tuple(layer_prefixes_list)
    has_layer_touch = any(p.startswith(layer_prefixes) for p in spec_touched)
    if has_graph_touch and has_layer_touch:
        return []

    mods_str = ", ".join(sorted(new_strict_modules))
    layers_desc = (
        f"{spec_rel}/capabilities/, {spec_rel}/contracts/, "
        f"{spec_rel}/decisions/, {spec_rel}/schemas/, "
        + (
            f"{spec_rel}/hazards/, or {pending_rel.rstrip('/')}/"
            if pending_rel is not None
            else f"or {spec_rel}/hazards/"
        )
    )
    if not has_graph_touch and not has_layer_touch:
        return [
            f"[Diff SpecDrift] New strict_src module(s) added ({mods_str}) without updating "
            f"{graph_rel} AND at least one of {layers_desc}"
        ]
    if not has_graph_touch:
        return [f"[Diff SpecDrift] New strict_src module(s) added ({mods_str}) without updating {graph_rel}"]
    return [
        f"[Diff SpecDrift] New strict_src module(s) added ({mods_str}) without updating "
        f"at least one of {layers_desc}"
    ]


def advise_leaf_spec_doc_bloat(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    threshold_bytes: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Return a read-only `--advise` recommendation when any `CAP-*`/`DEC-*`/`CONTRACT-*` leaf doc exceeds ``threshold_bytes``."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if getattr(cfg.spec, "leaf_doc_max_bytes_policy", "advise") == "off" and threshold_bytes is None:
        return None
    raw_threshold = cfg.spec.leaf_doc_max_bytes if threshold_bytes is None else threshold_bytes
    if isinstance(raw_threshold, bool) or not isinstance(raw_threshold, int) or raw_threshold <= 0:
        raise ValueError(f"threshold_bytes must be a positive integer, got {raw_threshold!r}")
    eff_threshold = int(raw_threshold)

    try:
        bloated_docs = scan_bloated_leaf_spec_docs(root, cfg, threshold_bytes=eff_threshold)
    except SpecGuardError:
        return None
    if not bloated_docs:
        return None

    summary = ", ".join(f"{item['file']} ({item['bytes']} bytes)" for item in bloated_docs[:5])
    if len(bloated_docs) > 5:
        summary += f" (+{len(bloated_docs) - 5} more)"
    return {
        "id": "sdid_leaf_doc_bloat",
        "level": 2,
        "reason": f"Spec leaf doc(s) exceed {eff_threshold} bytes ({summary}).",
        "suggestion": (
            "Keep leaf `CAP-*.md`, `DEC-*.md`, and `CONTRACT-*.md` docs focused by spinning "
            "detailed tables, derivations, or payload examples into linked `spec/references/*-REF.md` "
            "companions, `CONTRACT-*` docs, or `*.schema.json` pointers."
        ),
        "threshold_bytes": eff_threshold,
        "files": bloated_docs,
    }


def advise_spec_index_bloat(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    threshold_bytes: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Return a read-only `--advise` recommendation when `SPEC_INDEX.md` exceeds `index_max_bytes` (`#50`)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_threshold = int(cfg.spec.index_max_bytes) if threshold_bytes is None else threshold_bytes
    if isinstance(eff_threshold, bool) or not isinstance(eff_threshold, int) or eff_threshold <= 0:
        raise ValueError(f"threshold_bytes must be a positive integer, got {eff_threshold!r}")

    spec_dir = resolve_inside_root(cfg.spec.spec_dir, root, field="spec_dir", source="advise_spec_index_bloat")
    index_path = spec_dir / "SPEC_INDEX.md"
    if index_path.is_symlink() or not index_path.is_file():
        return None
    resolved_idx = index_path.resolve()
    try:
        rel_posix = resolved_idx.relative_to(root).as_posix()
    except ValueError:
        return None
    try:
        size_bytes = int(resolved_idx.stat().st_size)
    except OSError:
        return None
    if size_bytes <= eff_threshold:
        return None
    return {
        "id": "sdid_spec_index_bloat",
        "level": 2,
        "reason": f"{rel_posix} is {size_bytes:,} bytes (exceeds {eff_threshold:,}-byte compact target).",
        "suggestion": (
            "Opt into `spec.index_mode: \"auto\"` (or `\"compact\"`) in `.agents/sdid.json` / `plugins.sdid`, "
            "recompile with `sdid spec --compile-index`, and use `sdid spec --search \"<query>\"` for "
            "cold-start topic discovery before `--context-for <path_or_id>`."
        ),
        "threshold_bytes": eff_threshold,
        "file": rel_posix,
        "bytes": size_bytes,
    }


def _is_pre_edit_context_enforced(config: ProjectConfig, *, repo_root: Optional[Path] = None) -> bool:
    explicit = config.spec.enforce_pre_edit_context
    if explicit is not None:
        return bool(explicit)
    if config.spec.workflow_mode == "spec_first":
        return True
    if repo_root is not None:
        spec_rel = str(getattr(config.spec, "spec_dir", "spec") or "spec").strip() or "spec"
        spec_rel_path = Path(spec_rel)
        if spec_rel_path.is_absolute() or ".." in spec_rel_path.parts:
            return False
        root_res = Path(repo_root).resolve()
        spec_cand = root_res / spec_rel_path
        graph_cand = spec_cand / "architecture" / "system_graph.json"
        if _is_symlink_or_junction_path(spec_cand) or _is_symlink_or_junction_path(spec_cand / "architecture") or _is_symlink_or_junction_path(graph_cand):
            return False
        try:
            graph_res = graph_cand.resolve()
        except OSError:
            return False
        if graph_res.is_relative_to(root_res) and graph_res.is_file():
            return True
    return False


def _resolve_session_context_receipt_path(
    repo_root: Path,
    artifact_dir: Optional[str],
    conversation_id: str,
) -> Path:
    digest = hashlib.sha256((str(conversation_id or "").strip() or "default").encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
    if isinstance(artifact_dir, str) and artifact_dir.strip():
        raw_base = Path(artifact_dir.strip())
        if _is_symlink_or_junction_path(raw_base):
            raise ValueError(f"Refusing symlinked artifactDirectoryPath: {raw_base}")
        base_dir = raw_base.resolve()
        scratch_raw = base_dir / "scratch"
        if _is_symlink_or_junction_path(scratch_raw):
            raise ValueError(f"Refusing symlinked scratch directory: {scratch_raw}")
        scratch_raw.mkdir(parents=True, exist_ok=True)
        scratch_dir = scratch_raw.resolve()
        if not scratch_dir.is_relative_to(base_dir):
            raise ValueError(f"Receipt scratch directory escaped artifactDirectoryPath: {scratch_dir}")
        target = scratch_dir / "rule0_context_receipts.json"
        if _is_symlink_or_junction_path(target):
            raise ValueError(f"Refusing symlinked context receipt file: {target}")
        return target

    common_git = _resolve_common_git_dir_fs(repo_root)
    if common_git is not None:
        target = common_git / f"rule0_context_receipts_{digest}.json"
        if _is_symlink_or_junction_path(target):
            raise ValueError(f"Refusing symlinked context receipt file: {target}")
        return target

    target = Path(repo_root).resolve() / f".rule0_context_receipts_{digest}.json"
    if _is_symlink_or_junction_path(target):
        raise ValueError(f"Refusing symlinked context receipt file: {target}")
    return target


def _normalize_repo_target_rel(raw_target: str, base_dir: Path, root_res: Path) -> Optional[str]:
    cleaned = str(raw_target or "").strip().strip("`'\"")
    if not cleaned or "\x00" in cleaned:
        return None
    cand = Path(cleaned)
    try:
        if cand.is_absolute() or (len(cleaned) >= 2 and cleaned[1] == ":"):
            resolved = cand.resolve()
        else:
            resolved = (base_dir / cand).resolve()
        rel = resolved.relative_to(root_res).as_posix()
    except (OSError, ValueError):
        return None
    return rel


def _load_system_graph_node_globs(
    root_res: Path,
    spec_rel: str,
) -> Optional[Tuple[List[Tuple[str, Tuple[str, ...]]], Optional[str]]]:
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    try:
        graph_file = resolve_inside_root(graph_rel, root_res, field="system_graph", source="PreEditContextGate")
    except SpecGuardError as exc:
        return None, str(exc)
    if not graph_file.is_file():
        return None, f"Missing {graph_rel}"
    try:
        payload = json.loads(graph_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        err_msg = f"Failed parsing {graph_rel}: {exc}"
        return None, err_msg
    if not isinstance(payload, Mapping) or not isinstance(payload.get("nodes"), list):
        return None, f"Invalid {graph_rel}: expected object with 'nodes' list"
    out: List[Tuple[str, Tuple[str, ...]]] = []
    for node in payload["nodes"]:
        if not isinstance(node, Mapping):
            continue
        nid = str(node.get("id") or "").strip()
        globs = tuple(str(g).strip() for g in (node.get("module_globs") or ()) if isinstance(g, str) and str(g).strip())
        if nid and globs:
            out.append((nid, globs))
    return out, None


def _is_target_in_pre_edit_scope(
    rel_posix: str,
    *,
    config: ProjectConfig,
    spec_rel: str,
    hazards_rel: str,
    pending_rel: str,
    node_globs: Sequence[Tuple[str, Tuple[str, ...]]],
) -> Tuple[bool, Tuple[str, ...]]:
    skip_dirs = set(config.rule0.skip_dirs)
    if any(part in skip_dirs for part in Path(rel_posix).parts):
        return False, ()
    test_dirs = tuple(str(d).strip() for d in getattr(config.test_audit, "test_dirs", ("tests",)) if str(d).strip())
    if _is_under_any_dir(rel_posix, (spec_rel, hazards_rel, pending_rel, *test_dirs)):
        return False, ()
    base_name = Path(rel_posix).name
    if base_name.startswith("test_") and base_name.endswith(".py"):
        return False, ()
    raw_ignores = getattr(config.spec, "module_coverage_ignore_globs", DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS) or ()
    if any(match_module_glob(rel_posix, str(pat).strip()) for pat in raw_ignores if str(pat).strip()):
        return False, ()

    raw_exts = getattr(config.spec, "source_extensions", DEFAULT_SPEC_SOURCE_EXTENSIONS) or DEFAULT_SPEC_SOURCE_EXTENSIONS
    source_exts = {str(ext).strip().lower() for ext in raw_exts if str(ext).strip()}
    suffix = Path(rel_posix).suffix.lower()
    if suffix == ".md" and ".md" not in source_exts:
        return False, ()

    matched_nodes = tuple(
        sorted(
            {
                nid
                for nid, globs in node_globs
                if any(match_module_glob(rel_posix, pat) for pat in globs)
            }
        )
    )
    if matched_nodes:
        return True, matched_nodes

    strict_dirs = tuple(str(d).strip() for d in getattr(config.rule0, "strict_src_dirs", ()) if str(d).strip())
    if _is_under_any_dir(rel_posix, strict_dirs) and (not suffix or suffix in source_exts):
        return True, ()
    return False, ()


def _format_pre_edit_context_summary(ctx: Mapping[str, Any]) -> str:
    lines: List[str] = []
    nodes = [str(n.get("id") or "") for n in (ctx.get("nodes") or ()) if isinstance(n, Mapping) and n.get("id")]
    if nodes:
        lines.append(f"- Nodes: {', '.join(nodes)}")
    neighbors = ctx.get("neighbors") or {}
    fdeps = [
        str(d.get("id") or "")
        for d in (neighbors.get("forbidden_deps") or ())
        if isinstance(d, Mapping) and d.get("id")
    ]
    if fdeps:
        lines.append(f"- Forbidden Deps (Do Not Import): {', '.join(fdeps)}")
    caps = [str(c.get("id") or "") for c in (ctx.get("capabilities") or ()) if isinstance(c, Mapping) and c.get("id")]
    if caps:
        lines.append(f"- Capabilities: {', '.join(caps)}")
    decs = [d for d in (ctx.get("decisions") or ()) if isinstance(d, Mapping) and d.get("id")]
    if decs:
        lines.append(f"- Decisions: {', '.join(str(d['id']) for d in decs)}")
    contracts = [str(c) for c in (ctx.get("contracts") or ()) if str(c).strip()]
    if contracts:
        lines.append(f"- Contracts: {', '.join(contracts)}")
    hazards = [h for h in (ctx.get("hazards") or ()) if isinstance(h, Mapping) and h.get("id")]
    if hazards:
        lines.append(f"- Hazards: {', '.join(str(h['id']) for h in hazards)}")
    antis = [a for a in (ctx.get("anti_specs") or ()) if isinstance(a, Mapping)]
    if antis:
        lines.append("- Anti-Specs:")
        for a in antis[:6]:
            lines.append(f"  - {a.get('decision_id')}: {a.get('anti_spec')}")
        if len(antis) > 6:
            lines.append(f"  - ... (+{len(antis) - 6} more)")
    triggers: List[Tuple[str, str]] = []
    for d in decs:
        if str(d.get("status") or "") in ("superseded", "rejected"):
            continue
        for t in d.get("reopen_triggers") or ():
            if str(t).strip():
                triggers.append((str(d["id"]), str(t).strip()))
    for h in hazards:
        for t in h.get("reopen_triggers") or ():
            if str(t).strip():
                triggers.append((str(h["id"]), str(t).strip()))
    if triggers:
        lines.append("- Reopen Triggers:")
        for sid, trig in triggers[:6]:
            lines.append(f"  - {sid}: {trig}")
        if len(triggers) > 6:
            lines.append(f"  - ... (+{len(triggers) - 6} more)")
    pend = [p for p in (ctx.get("pending_decisions") or ()) if isinstance(p, Mapping)]
    if pend:
        lines.append(f"- Pending Decisions: {', '.join(str(p.get('decision_id') or '') for p in pend)}")
    return "\n".join(lines)


def evaluate_pre_edit_context_gate(
    payload: Mapping[str, Any],
    *,
    repo_root: Path,
    hook_root: Path,
    config: ProjectConfig,
    cmd_worktree: Path,
    issue_create_targets: Sequence[str] = (),
) -> Optional[str]:
    """Enforce session-cached `--context-for` surfacing before file edits or issue-create commands."""
    cand_root = Path(hook_root).resolve()
    fallback_root = Path(repo_root).resolve()
    if (cand_root / ".git").exists() or (cand_root / ".agents" / "rule0.json").is_file() or (cand_root / ".rule0.json").is_file():
        root_res = cand_root
    else:
        root_res = fallback_root
    if not _is_pre_edit_context_enforced(config, repo_root=root_res):
        return None

    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), Mapping) else {}
    tool_name = str(tool_call.get("name") or "").strip()
    args = tool_call.get("args") if isinstance(tool_call.get("args"), Mapping) else {}
    base_dir = Path(cmd_worktree).resolve() if cmd_worktree else root_res

    raw_targets: List[str] = []
    if tool_name.lower() in _PRE_EDIT_TOOL_NAMES:
        for key in _PRE_EDIT_PATH_ARG_KEYS:
            val = args.get(key)
            if isinstance(val, str) and val.strip() and val.strip() not in raw_targets:
                raw_targets.append(val.strip())
                break
        extra_paths = args.get("TargetFiles")
        if isinstance(extra_paths, list):
            for ep in extra_paths:
                if isinstance(ep, str) and ep.strip() and ep.strip() not in raw_targets:
                    raw_targets.append(ep.strip())
    elif issue_create_targets:
        for t in issue_create_targets:
            if isinstance(t, str) and t.strip() and t.strip() not in raw_targets:
                raw_targets.append(t.strip())

    if not raw_targets:
        return None

    rel_targets: List[str] = []
    for raw_t in raw_targets:
        rel = _normalize_repo_target_rel(raw_t, base_dir, root_res)
        if rel and rel not in rel_targets:
            rel_targets.append(rel)
    if not rel_targets:
        return None

    spec_dir_val = str(getattr(config.spec, "spec_dir", "spec") or "spec")
    try:
        spec_path = resolve_inside_root(spec_dir_val, root_res, field="spec_dir", source="PreEditContextGate")
        spec_rel = spec_path.relative_to(root_res).as_posix()
        haz_val = getattr(config.spec, "hazards_dir", None)
        hazards_rel = (
            resolve_inside_root(haz_val, root_res, field="hazards_dir", source="PreEditContextGate")
            .relative_to(root_res)
            .as_posix()
            if haz_val
            else f"{spec_rel}/hazards"
        )
        pend_val = str(getattr(config.spec, "pending_dir", f"{spec_rel}/pending") or f"{spec_rel}/pending")
        pending_rel = resolve_inside_root(pend_val, root_res, field="pending_dir", source="PreEditContextGate").relative_to(root_res).as_posix()
    except SpecGuardError as exc:
        return f"[SpecPreEditContext] Invalid spec configuration: {exc}"

    graph_loaded = _load_system_graph_node_globs(root_res, spec_rel)
    node_globs, graph_err = graph_loaded if graph_loaded is not None else ([], "Invalid system_graph.json")
    if graph_err is not None or node_globs is None:
        in_scope_missing = [
            rel
            for rel in rel_targets
            if _is_target_in_pre_edit_scope(
                rel,
                config=config,
                spec_rel=spec_rel,
                hazards_rel=hazards_rel,
                pending_rel=pending_rel,
                node_globs=(),
            )[0]
        ]
        if in_scope_missing:
            return f"[SpecUnmappedTarget] {graph_err}; cannot resolve SDID context for {in_scope_missing}."
        return None

    scoped_targets: List[Tuple[str, Tuple[str, ...]]] = []
    for rel in rel_targets:
        in_scope, matched_nodes = _is_target_in_pre_edit_scope(
            rel,
            config=config,
            spec_rel=spec_rel,
            hazards_rel=hazards_rel,
            pending_rel=pending_rel,
            node_globs=node_globs,
        )
        if in_scope:
            scoped_targets.append((rel, matched_nodes))
    if not scoped_targets:
        return None

    # Fail closed on unmapped targets BEFORE consulting any receipt cache so a stale/poisoned
    # path receipt can never bypass [SpecUnmappedTarget].
    unmapped = [rel for rel, matched_nodes in scoped_targets if not matched_nodes]
    if unmapped:
        return (
            f"[SpecUnmappedTarget] Target(s) {', '.join(unmapped)} match 0 nodes in "
            f"{spec_rel}/architecture/system_graph.json. Map each production module in system_graph.json "
            "(and land its Stage-1 spec in spec_first mode) before editing."
        )

    conv_id = str(payload.get("conversationId") or payload.get("session_id") or "").strip()
    artifact_dir = payload.get("artifactDirectoryPath")
    try:
        receipt_path = _resolve_session_context_receipt_path(root_res, artifact_dir if isinstance(artifact_dir, str) else None, conv_id)
    except ValueError as exc:
        return f"[SpecPreEditContext] {exc}"

    haz_dir = getattr(config.spec, "hazards_dir", None)
    fingerprint = compute_spec_fingerprint(root_res, spec_dir=spec_rel, hazards_dir=haz_dir)
    node_fingerprints = compute_node_spec_fingerprints(root_res, spec_dir=spec_rel, hazards_dir=haz_dir)
    eff_node_fps = node_fingerprints or None
    cli_paths: Dict[str, str] = {}
    cli_nodes: Dict[str, str] = {}
    common_git = _resolve_common_git_dir_fs(root_res)
    if common_git is not None:
        cli_paths, cli_nodes = load_context_receipts(
            common_git / "rule0_context_receipts_cli.json",
            fingerprint,
            node_fingerprints=eff_node_fps,
        )

    def _is_target_cached(
        rel: str,
        matched_nodes: Tuple[str, ...],
        s_paths: Mapping[str, str],
        s_nodes: Mapping[str, str],
    ) -> bool:
        if not matched_nodes:
            return False
        exp_path_fp = compute_path_receipt_digest(matched_nodes, node_fingerprints, fingerprint)
        valid_path_fps = (exp_path_fp, fingerprint)
        if s_paths.get(rel) in valid_path_fps or cli_paths.get(rel) in valid_path_fps:
            return True
        return all(
            s_nodes.get(nid) == node_fingerprints.get(nid, fingerprint)
            or cli_nodes.get(nid) == node_fingerprints.get(nid, fingerprint)
            for nid in matched_nodes
        )

    # Fast lock-free pre-check for already-warmed nodes (atomic os.replace guarantees snapshot consistency).
    pre_paths, pre_nodes = load_context_receipts_unlocked(
        receipt_path,
        fingerprint,
        node_fingerprints=eff_node_fps,
    )
    pre_uncached: List[Tuple[str, Tuple[str, ...]]] = [
        (rel, matched_nodes)
        for rel, matched_nodes in scoped_targets
        if not _is_target_cached(rel, matched_nodes, pre_paths, pre_nodes)
    ]
    if not pre_uncached:
        return None

    # Serialize check -> validate -> build -> save across concurrent parallel edits in the same turn.
    # If another concurrent edit stamped the same node(s) while we waited for the lock, skip redundant
    # validate_spec() and return a concise 1-line deduplicated retry notice instead of N full dumps
    # (and without allowing blind mutation before the model sees the first call's context).
    try:
        with lock_receipt_file_with_contention(receipt_path):
            session_paths, session_nodes = load_context_receipts_unlocked(
                receipt_path,
                fingerprint,
                node_fingerprints=eff_node_fps,
            )
            uncached: List[Tuple[str, Tuple[str, ...]]] = [
                (rel, matched_nodes)
                for rel, matched_nodes in scoped_targets
                if not _is_target_cached(rel, matched_nodes, session_paths, session_nodes)
            ]
            if not uncached:
                dedup_nodes = sorted({nid for _rel, mnodes in pre_uncached for nid in mnodes})
                dedup_files = [rel for rel, _mnodes in pre_uncached]
                return (
                    f"[SpecPreEditContext] Context for node(s) {', '.join(dedup_nodes)} "
                    f"({', '.join(dedup_files)}) was already surfaced by a concurrent tool call in this turn; "
                    "review the invariants above and retry."
                )

            mapped = [rel for rel, _matched_nodes in uncached]
            mapped_nodes = sorted({nid for _rel, mnodes in uncached for nid in mnodes})
            validated = validate_spec(
                root_res,
                spec_dir=spec_rel,
                hazards_dir=haz_dir,
                config=config,
            )
            if not validated.get("ok"):
                errs = "; ".join(str(e) for e in (validated.get("errors") or ())[:5])
                return f"[SpecPreEditContext] Spec validation failed before loading context for {', '.join(mapped)}: {errs}"

            ctx = build_spec_context_from_validated(root_res, mapped, validated, include_bodies=False)
            if not ctx.get("ok"):
                errs = "; ".join(str(e) for e in (ctx.get("errors") or ())[:5])
                return f"[SpecUnmappedTarget] Context lookup failed for {', '.join(mapped)}: {errs}"

            save_context_receipts_unlocked(
                receipt_path,
                fingerprint,
                paths=mapped,
                nodes=mapped_nodes,
                node_fingerprints=eff_node_fps,
                path_nodes={rel: list(mnodes) for rel, mnodes in uncached},
            )
    except OSError as exc:
        return f"[SpecPreEditContext] Failed acquiring context receipt lock for {receipt_path}: {exc}"

    summary = _format_pre_edit_context_summary(ctx)
    node_note = f" (nodes: {', '.join(mapped_nodes)})" if mapped_nodes else ""
    return (
        f"[SpecPreEditContext] Loaded SDID context for {', '.join(mapped)} "
        f"(session receipt recorded{node_note}; review invariants and retry):\n{summary}\n"
        "- Tip: for cold-start topic discovery across `spec/`, run `sdid spec --search \"<query>\"` instead of reading full `SPEC_INDEX.md`.\n"
        "- Tip: for multi-file refactors, pre-warm receipts in one call via `sdid spec --repo-root . --context-for <path1> <path2> ...`."
    )


def evaluate_read_prewarm_context(
    payload: Mapping[str, Any],
    *,
    repo_root: Path,
    hook_root: Path,
    config: ProjectConfig,
    cmd_worktree: Path,
) -> Optional[Dict[str, Any]]:
    """Non-blocking `PreToolUse` read-tool context pre-warm & node-level receipt stamper.

    When pre-edit context enforcement is active and an agent reads a mapped production file whose
    owning SDID node(s) have not yet been surfaced in this session, auto-injects the compact SDID
    context via `additionalContext` (`decision: "allow"`) and stamps the node-level receipt so
    subsequent `edit_file` calls in those nodes pass on the first try with zero deny retries.
    Strictly fail-open: never denies a read tool call and never pre-warms unmapped targets.
    """
    cand_root = Path(hook_root).resolve()
    fallback_root = Path(repo_root).resolve()
    if (cand_root / ".git").exists() or (cand_root / ".agents" / "rule0.json").is_file() or (cand_root / ".rule0.json").is_file():
        root_res = cand_root
    else:
        root_res = fallback_root
    if not _is_pre_edit_context_enforced(config, repo_root=root_res):
        return None

    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), Mapping) else {}
    tool_name = str(tool_call.get("name") or payload.get("tool_name") or payload.get("tool") or "").strip().lower()
    if tool_name not in _PRE_READ_WARM_TOOL_NAMES:
        return None

    raw_args = tool_call.get("args") if isinstance(tool_call.get("args"), Mapping) else (
        payload.get("tool_input") if isinstance(payload.get("tool_input"), Mapping) else payload
    )
    raw_target = ""
    for key in _PRE_READ_PATH_ARG_KEYS:
        val = raw_args.get(key)
        if isinstance(val, str) and val.strip():
            raw_target = val.strip()
            break
    if not raw_target:
        return None

    base_dir = Path(cmd_worktree).resolve() if cmd_worktree else root_res

    rel = _normalize_repo_target_rel(raw_target, base_dir, root_res)
    if not rel:
        return None

    spec_dir_val = str(getattr(config.spec, "spec_dir", "spec") or "spec")
    try:
        spec_path = resolve_inside_root(spec_dir_val, root_res, field="spec_dir", source="ReadPrewarmContext")
        spec_rel = spec_path.relative_to(root_res).as_posix()
        haz_val = getattr(config.spec, "hazards_dir", None)
        hazards_rel = (
            resolve_inside_root(haz_val, root_res, field="hazards_dir", source="ReadPrewarmContext")
            .relative_to(root_res)
            .as_posix()
            if haz_val
            else f"{spec_rel}/hazards"
        )
        pend_val = str(getattr(config.spec, "pending_dir", f"{spec_rel}/pending") or f"{spec_rel}/pending")
        pending_rel = (
            resolve_inside_root(pend_val, root_res, field="pending_dir", source="ReadPrewarmContext")
            .relative_to(root_res)
            .as_posix()
        )
    except SpecGuardError:
        return None

    graph_loaded = _load_system_graph_node_globs(root_res, spec_rel)
    node_globs, graph_err = graph_loaded if graph_loaded is not None else ([], "Invalid system_graph.json")
    if graph_err is not None or not node_globs:
        return None

    in_scope, matched_nodes = _is_target_in_pre_edit_scope(
        rel,
        config=config,
        spec_rel=spec_rel,
        hazards_rel=hazards_rel,
        pending_rel=pending_rel,
        node_globs=node_globs,
    )
    if not in_scope or not matched_nodes:
        return None

    conv_id = str(payload.get("conversationId") or payload.get("session_id") or "").strip()
    artifact_dir = payload.get("artifactDirectoryPath")
    try:
        receipt_path = _resolve_session_context_receipt_path(
            root_res,
            artifact_dir if isinstance(artifact_dir, str) else None,
            conv_id,
        )
    except ValueError:
        return None

    haz_dir = getattr(config.spec, "hazards_dir", None)
    fingerprint = compute_spec_fingerprint(root_res, spec_dir=spec_rel, hazards_dir=haz_dir)
    node_fingerprints = compute_node_spec_fingerprints(root_res, spec_dir=spec_rel, hazards_dir=haz_dir)
    eff_node_fps = node_fingerprints or None
    cli_paths: Dict[str, str] = {}
    cli_nodes: Dict[str, str] = {}
    common_git = _resolve_common_git_dir_fs(root_res)
    if common_git is not None:
        cli_paths, cli_nodes = load_context_receipts(
            common_git / "rule0_context_receipts_cli.json",
            fingerprint,
            node_fingerprints=eff_node_fps,
        )

    def _is_cached(s_paths: Mapping[str, str], s_nodes: Mapping[str, str]) -> bool:
        exp_path_fp = compute_path_receipt_digest(matched_nodes, node_fingerprints, fingerprint)
        valid_path_fps = (exp_path_fp, fingerprint)
        if s_paths.get(rel) in valid_path_fps or cli_paths.get(rel) in valid_path_fps:
            return True
        return all(
            s_nodes.get(nid) == node_fingerprints.get(nid, fingerprint)
            or cli_nodes.get(nid) == node_fingerprints.get(nid, fingerprint)
            for nid in matched_nodes
        )

    pre_paths, pre_nodes = load_context_receipts_unlocked(
        receipt_path,
        fingerprint,
        node_fingerprints=eff_node_fps,
    )
    if _is_cached(pre_paths, pre_nodes):
        return None

    try:
        with lock_receipt_file_with_contention(receipt_path):
            session_paths, session_nodes = load_context_receipts_unlocked(
                receipt_path,
                fingerprint,
                node_fingerprints=eff_node_fps,
            )
            if _is_cached(session_paths, session_nodes):
                return None
            validated = validate_spec(
                root_res,
                spec_dir=spec_rel,
                hazards_dir=haz_dir,
                config=config,
            )
            if not validated.get("ok"):
                return None
            ctx = build_spec_context_from_validated(root_res, [rel], validated, include_bodies=False)
            if not ctx.get("ok"):
                return None
            save_context_receipts_unlocked(
                receipt_path,
                fingerprint,
                paths=[rel],
                nodes=list(matched_nodes),
                node_fingerprints=eff_node_fps,
                path_nodes={rel: list(matched_nodes)},
            )
    except (OSError, SpecGuardError):
        return None

    summary = _format_pre_edit_context_summary(ctx)
    node_note = f" (nodes: {', '.join(matched_nodes)})"
    return {
        "decision": "allow",
        "additionalContext": (
            f"[SpecPreEditContext] Auto-loaded SDID context on read for {rel} "
            f"(session receipt recorded{node_note}; subsequent edits in these nodes will pass without retry):\n"
            f"{summary}"
        ),
    }


def _discover_spec_mutation_test_refs(
    repo_root: Path,
    cfg: ProjectConfig,
    changed_files: Sequence[str],
) -> List[str]:
    root = Path(repo_root).resolve()
    spec_dir_path = root / cfg.spec.spec_dir
    if not (spec_dir_path / "architecture" / "system_graph.json").is_file():
        return []
    validated = validate_spec(root, config=cfg)
    nodes_by_id = validated.get("nodes") or {}
    if not nodes_by_id:
        return []

    caps_by_id = validated.get("capabilities") or {}
    decs_by_id = validated.get("decisions") or {}
    hazards_by_id = validated.get("hazards") or {}

    owning_nodes: Set[str] = set()
    for rel_posix in changed_files:
        for nid, nd in nodes_by_id.items():
            if any(match_module_glob(rel_posix, g) for g in (nd.get("module_globs") or ())):
                owning_nodes.add(nid)
    if not owning_nodes:
        return []

    owning_caps = {
        cid
        for cid, cap in caps_by_id.items()
        if cap.get("owner_node") in owning_nodes
        or any(cid in (nodes_by_id[nid].get("capabilities") or ()) for nid in owning_nodes)
    }

    refs: List[str] = []
    seen: Set[str] = set()

    def _add_ref(raw_ref: Any) -> None:
        if not isinstance(raw_ref, str):
            return
        ref = raw_ref.strip()
        if ref.startswith("test:"):
            ref = ref[5:].strip()
        if not ref:
            return
        file_part, _node_parts, err = parse_test_ref(ref)
        if err is not None or not file_part or not file_part.endswith(".py"):
            return
        if ref not in seen:
            seen.add(ref)
            refs.append(ref)

    def _gather_doc_refs(doc: Mapping[str, Any]) -> None:
        for r in (*(doc.get("verification_tests") or ()), *(doc.get("negative_verification_tests") or ())):
            _add_ref(r)
        for ev in doc.get("evidence_refs") or ():
            if isinstance(ev, str) and ev.startswith("test:"):
                _add_ref(ev)

    for cid in sorted(owning_caps):
        _gather_doc_refs(caps_by_id[cid])
    for _did, dec in sorted(decs_by_id.items()):
        if set(dec.get("capabilities") or ()) & owning_caps:
            _gather_doc_refs(dec)
    for _hid, haz in sorted(hazards_by_id.items()):
        if (set(haz.get("affected_nodes") or ()) & owning_nodes) or (set(haz.get("capabilities") or ()) & owning_caps):
            _gather_doc_refs(haz)

    pending_dir = root / cfg.spec.pending_dir
    if pending_dir.is_dir():
        target_ids = owning_nodes | owning_caps | {
            did for did, d in decs_by_id.items() if set(d.get("capabilities") or ()) & owning_caps
        }
        for frag_fp in sorted(pending_dir.glob("*.md")):
            if not frag_fp.is_file() or frag_fp.is_symlink():
                continue
            frag_rel = frag_fp.relative_to(root).as_posix()
            try:
                parsed = parse_yaml_subset_frontmatter(
                    frag_fp.read_text(encoding="utf-8"),
                    source=frag_rel,
                )
            except (OSError, UnicodeDecodeError, SpecGuardError):
                continue
            targets = {str(t).strip() for t in (parsed.frontmatter.get("targets") or ()) if isinstance(t, str)}
            if targets & target_ids:
                for ev in parsed.frontmatter.get("evidence_refs") or ():
                    if isinstance(ev, str) and ev.startswith("test:"):
                        _add_ref(ev)

    return refs


class SdidPlugin(_Rule0PluginBase):
    """Standalone SDID & Experiment Ledger plugin implementing the `Rule0Plugin` protocol."""

    name = "sdid"

    def on_check(
        self,
        repo_root: Path,
        config: Any,
        *,
        use_cache: bool = True,
    ) -> List[str]:
        root = Path(repo_root).resolve()
        try:
            config = coerce_project_config(config, root)
        except ValueError as exc:
            return [f"[LedgerAuditFailClosed] Invalid plugin configuration: {exc}"]
        violations: List[str] = []
        if config.spec.enforce_graph_imports:
            violations.extend(audit_spec_graph_imports(root, config=config))
        else:
            if getattr(config.spec, "probe_dirs", ()):
                violations.extend(audit_probe_dir_imports(root, config=config))
            if getattr(config.spec, "raw_ingest_modules", ()):
                from sdid._spec_validators import audit_interface_raw_ingest_imports

                violations.extend(audit_interface_raw_ingest_imports(root, config=config))
        if config.spec.enforce_module_coverage:
            violations.extend(audit_spec_module_coverage(root, config=config))
        if config.spec.enforce_polyglot_roots:
            violations.extend(audit_unmapped_source_roots(root, config=config))

        from sdid._spec_pattern_ratchet import run_plugin_pattern_checks

        violations.extend(run_plugin_pattern_checks(root, config))

        ledger_files = discover_ledger_files(root, config)
        if ledger_files:
            from sdid.ledger import (
                LOCKED_CHECKPOINTS_FILENAME,
                audit_ledger_env_provenance,
                audit_ledger_prf1,
                audit_ledger_split_provenance,
                verify_locked_checkpoints,
            )

            env_vault = os.environ.get(config.ledger.vault_root_env_var, "").strip()
            for lp in ledger_files:
                try:
                    if config.ledger.require_split_audit_for_promoted:
                        violations.extend(
                            audit_ledger_split_provenance(
                                lp,
                                legacy_run_ids=config.ledger.split_audit_legacy_run_ids,
                                required_phases=config.ledger.split_audit_required_phases,
                                exempt_phases=config.ledger.split_audit_exempt_phases,
                                required_run_kinds=config.ledger.split_audit_required_run_kinds,
                                exempt_run_kinds=config.ledger.split_audit_exempt_run_kinds,
                            )
                        )
                    violations.extend(
                        audit_ledger_env_provenance(
                            lp,
                            require_env_provenance_for_promoted=config.ledger.require_env_provenance_for_promoted,
                            forbid_dirty_tree_for_promoted=config.ledger.forbid_dirty_tree_for_promoted,
                            legacy_run_ids=config.ledger.env_provenance_legacy_run_ids,
                            dirty_tree_legacy_run_ids=config.ledger.forbid_dirty_tree_legacy_run_ids,
                            required_phases=config.ledger.env_provenance_required_phases,
                            exempt_phases=config.ledger.env_provenance_exempt_phases,
                            required_run_kinds=config.ledger.env_provenance_required_run_kinds,
                            exempt_run_kinds=config.ledger.env_provenance_exempt_run_kinds,
                        )
                    )
                    if config.ledger.check_prf1_consistency:
                        violations.extend(audit_ledger_prf1(lp))
                    if (lp.parent / LOCKED_CHECKPOINTS_FILENAME).is_file():
                        lock_res = verify_locked_checkpoints(
                            lp.parent,
                            vault_root=Path(env_vault) if env_vault else (lp.parent / ".vault_unset"),
                            ledger_filename=lp.name,
                            require_vault_files=bool(env_vault),
                        )
                        for issue in lock_res.get("issues", ()):
                            violations.append(f"[LockedCheckpointIntegrity] {issue}")
                except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                    violations.append(
                        f"[LedgerAuditFailClosed] Failed auditing ledger {lp.relative_to(root).as_posix()}: {exc}"
                    )
        return violations

    def on_check_diff(
        self,
        repo_root: Path,
        config: Any,
        *,
        staged: bool,
        base_ref: Optional[str],
        resolved_base: Optional[str],
        diff_files: Sequence[str],
        diff_entries: Sequence[Tuple[str, str]],
        pr_body: Optional[str] = None,
        pr_title: Optional[str] = None,
        use_cache: bool = True,
    ) -> List[str]:
        root = Path(repo_root).resolve()
        config = coerce_project_config(config, root)
        violations: List[str] = []
        if config.spec.require_spec_touch_on_new_module:
            violations.extend(
                audit_diff_new_module_spec_touch(root, config, eff_base=resolved_base, staged=staged)
            )
        if config.spec.workflow_mode == "spec_first" and not staged:
            sf_base = resolve_spec_first_diff_base(
                root, config, base_ref=base_ref, resolved_base=resolved_base
            )
            seen = set(violations)
            for sv in (
                *audit_spec_first_diff(root, base_ref=sf_base, config=config, use_cache=use_cache),
                *audit_spec_first_pr_backstop(
                    root,
                    base_ref=base_ref,
                    resolved_base=sf_base,
                    config=config,
                    pr_body=pr_body,
                    use_cache=use_cache,
                ),
            ):
                if sv not in seen:
                    seen.add(sv)
                    violations.append(sv)
        if not staged and (resolved_base or base_ref):
            from sdid._spec_contracts import audit_contracts_diff
            from sdid._spec_yaml import SpecGuardError, resolve_inside_root
            from sdid.spec import validate_spec as validate_spec_fn

            spec_prefix = config.spec.spec_dir.rstrip("/") + "/"
            touches_contract_surface = any(
                str(p).startswith(spec_prefix) or "CONTRACT-" in str(p) or str(p).endswith(".schema.json")
                for p in diff_files
            )
            if touches_contract_surface:
                try:
                    spec_path = resolve_inside_root(config.spec.spec_dir, root, field="spec.spec_dir", source="SdidPlugin.on_check_diff")
                except SpecGuardError as exc:
                    violations.append(str(exc))
                    spec_path = None
                if spec_path is not None and spec_path.is_dir():
                    eff_base = str(resolved_base or base_ref) if (resolved_base or base_ref) else None
                    val_c = validate_spec_fn(root, spec_dir=config.spec.spec_dir, config=config, base_ref=eff_base)
                    seen_c = set(violations)
                    for err in val_c.get("errors") or ():
                        if (
                            "[Contracts]" in err
                            or "[SpecContract" in err
                            or "[PatternCommitment" in err
                            or "[StdlibFirst" in err
                        ) and err not in seen_c:
                            seen_c.add(err)
                            violations.append(err)
                    cc_res = audit_contracts_diff(
                        root,
                        base_ref=str(resolved_base or base_ref),
                        governed_contracts=val_c.get("governed_contracts") or {},
                        blast_radius=val_c.get("contract_blast_radius") or {},
                        spec_rel=val_c.get("spec_dir") or config.spec.spec_dir,
                    )
                    for err in cc_res.get("errors") or ():
                        if err not in seen_c:
                            seen_c.add(err)
                            violations.append(err)
        if diff_files:
            seen_d = set(violations)
            if resolve_prose_code_ref_hygiene_policy(config.spec) == "enforce":
                for pv in audit_prose_code_ref_hygiene(root, config, only_files=diff_files):
                    if pv not in seen_d:
                        seen_d.add(pv)
                        violations.append(pv)
            if getattr(config.spec, "leaf_doc_max_bytes_policy", "advise") == "enforce":
                for bv in audit_leaf_doc_size(root, config, only_files=diff_files):
                    if bv not in seen_d:
                        seen_d.add(bv)
                        violations.append(bv)
        return violations

    def _evaluate_read_hooks(
        self,
        *,
        orig_root: Path,
        hook_root: Path,
        cmd_wt: Path,
        cfg: ProjectConfig,
        payload: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        # Run spec-gap telemetry first so cold_start_read classification occurs BEFORE pre-warm stamps the receipt.
        advisory = evaluate_read_before_spec_hook(
            payload,
            repo_root=orig_root,
            hook_root=hook_root,
            config=cfg,
            cmd_worktree=cmd_wt,
        )
        prewarm = evaluate_read_prewarm_context(
            payload,
            repo_root=orig_root,
            hook_root=hook_root,
            config=cfg,
            cmd_worktree=cmd_wt,
        )
        if prewarm and advisory:
            pre_ctx = str(prewarm.get("additionalContext") or "").strip()
            adv_ctx = str(advisory.get("additionalContext") or "").strip()
            combined = "\n\n".join(part for part in (pre_ctx, adv_ctx) if part)
            return {"decision": "allow", "additionalContext": combined}
        return prewarm or advisory

    def on_pre_tool_use(
        self,
        repo_root: Path,
        config: Any,
        payload: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        hook_root = Path(str(payload.get("_rule0_hook_root") or repo_root)).resolve()
        orig_root = Path(str(payload.get("_rule0_repo_root") or repo_root)).resolve()
        cmd_wt = Path(str(payload.get("_rule0_cmd_worktree") or hook_root)).resolve()
        tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), Mapping) else {}
        tool_name = str(tool_call.get("name") or payload.get("tool_name") or payload.get("tool") or "").strip().lower()
        if tool_name in READ_TOOL_NAMES:
            try:
                read_cfg = coerce_project_config(config, hook_root)
            except ValueError as exc:
                sys.stderr.write(f"WARNING: sdid read-tool advisory skipped (invalid config): {exc}\n")
                return None
            return self._evaluate_read_hooks(
                orig_root=orig_root,
                hook_root=hook_root,
                cmd_wt=cmd_wt,
                cfg=read_cfg,
                payload=payload,
            )
        config = coerce_project_config(config, hook_root)
        try:
            record_spec_command_lookup_from_hook(payload, hook_root=hook_root, config=config)
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"WARNING: sdid spec-command lookup stamp skipped: {exc}\n")
        issue_targets = payload.get("_rule0_issue_create_targets")
        targets_seq: Sequence[str] = issue_targets if isinstance(issue_targets, (list, tuple)) else ()
        reason = evaluate_pre_edit_context_gate(
            payload,
            repo_root=orig_root,
            hook_root=hook_root,
            config=config,
            cmd_worktree=cmd_wt,
            issue_create_targets=targets_seq,
        )
        if reason:
            return {"decision": "deny", "reason": reason}
        return None

    def on_read_tool_use(
        self,
        repo_root: Path,
        config: Any,
        payload: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        hook_root = Path(str(payload.get("_rule0_hook_root") or repo_root)).resolve()
        orig_root = Path(str(payload.get("_rule0_repo_root") or repo_root)).resolve()
        cmd_wt = Path(str(payload.get("_rule0_cmd_worktree") or hook_root)).resolve()
        try:
            cfg = coerce_project_config(config, hook_root)
        except ValueError as exc:
            sys.stderr.write(f"WARNING: sdid read-tool advisory skipped (invalid config): {exc}\n")
            return None
        return self._evaluate_read_hooks(
            orig_root=orig_root,
            hook_root=hook_root,
            cmd_wt=cmd_wt,
            cfg=cfg,
            payload=payload,
        )

    def on_advise(
        self,
        repo_root: Path,
        config: Any,
    ) -> List[Dict[str, Any]]:
        root = Path(repo_root).resolve()
        config = coerce_project_config(config, root)
        recommendations: List[Dict[str, Any]] = []

        spec_dir = (root / config.spec.spec_dir).resolve()
        graph_path = spec_dir / "architecture" / "system_graph.json"
        if graph_path.is_file() and not config.spec.enforce_module_coverage:
            try:
                graph_doc = json.loads(graph_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                graph_doc = {}
                recommendations.append(
                    {
                        "id": "sdid_system_graph_corrupt",
                        "level": 2,
                        "reason": f"Failed parsing {graph_path.relative_to(root).as_posix()}: {exc}",
                        "suggestion": "Run `sdid spec --check` to diagnose and fix the corrupt system_graph.json.",
                    }
                )
            nodes = graph_doc.get("nodes") if isinstance(graph_doc, dict) else ()
            has_globs = any(isinstance(n, dict) and bool(n.get("module_globs")) for n in (nodes or ()))
            if has_globs:
                recommendations.append(
                    {
                        "id": "sdid_module_coverage",
                        "level": 2,
                        "reason": "system_graph.json declares `module_globs` while `spec.enforce_module_coverage` is false.",
                        "suggestion": "Enable `spec.enforce_module_coverage: true` (and optionally `spec.require_spec_touch_on_new_module: true`) to prevent unmapped module drift.",
                    }
                )

        ledger_path = (root / config.ledger.default_ledger_relpath).resolve()
        if spec_dir.is_dir() and ledger_path.is_file() and not config.spec.ledger_paths:
            recommendations.append(
                {
                    "id": "sdid_ledger_verify",
                    "level": 2,
                    "reason": f"Both `{config.spec.spec_dir}/` and `{config.ledger.default_ledger_relpath}` exist, but `spec.ledger_paths` is empty.",
                    "suggestion": "Configure `spec.ledger_paths` so `sdid spec --verify-ledger` validates ADR evidence references automatically.",
                }
            )
        leaf_bloat_rec = advise_leaf_spec_doc_bloat(root, config)
        if leaf_bloat_rec is not None:
            recommendations.append(leaf_bloat_rec)
        index_bloat_rec = advise_spec_index_bloat(root, config)
        if index_bloat_rec is not None:
            recommendations.append(index_bloat_rec)
        unspecd_rec = build_spec_first_unspecd_advice(root, config)
        if unspecd_rec is not None:
            recommendations.append(unspecd_rec)
        ratchet_rec = advise_numeric_ratchet_burndown(root, config)
        if ratchet_rec is not None:
            recommendations.append(ratchet_rec)
        sibling_rec = advise_unmapped_sibling_modules(root, config)
        if sibling_rec is not None:
            recommendations.append(sibling_rec)
        gap_rec = advise_spec_backfill_gaps(root, config)
        if gap_rec is not None:
            recommendations.append(gap_rec)
        prose_rec = advise_prose_code_ref_hygiene(root, config)
        if prose_rec is not None:
            recommendations.append(prose_rec)

        discovered_ledgers = discover_ledger_files(root, config)
        if discovered_ledgers:
            from sdid.ledger import detect_suspicious_metric_jumps

            jump_msgs: List[str] = []
            for lp in discovered_ledgers:
                try:
                    jump_msgs.extend(
                        detect_suspicious_metric_jumps(lp, jump_threshold_pp=config.ledger.jump_warning_pp)
                    )
                except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                    recommendations.append(
                        {
                            "id": "ledger_corrupt",
                            "level": 2,
                            "reason": f"Failed reading ledger {lp.relative_to(root).as_posix()}: {exc}",
                            "suggestion": "Run `sdid ledger --ledger <path> --verify` to diagnose corrupt ledger rows.",
                        }
                    )
            if jump_msgs:
                suffix = f" (+{len(jump_msgs) - 1} more)" if len(jump_msgs) > 1 else ""
                recommendations.append(
                    {
                        "id": "ledger_metric_jump",
                        "level": 2,
                        "reason": f"{jump_msgs[0]}{suffix}",
                        "advisories": jump_msgs,
                        "suggestion": "Run `sdid split-audit` against train/eval manifests and lock `train_groups` on promoted checkpoints.",
                    }
                )
            if config.ledger.default_markdown_relpath and not (root / config.ledger.default_markdown_relpath).is_file():
                recommendations.append(
                    {
                        "id": "ledger_markdown_summary",
                        "level": 2,
                        "reason": (
                            f"Experiment ledger(s) found but configured summary `{config.ledger.default_markdown_relpath}` is missing."
                        ),
                        "suggestion": (
                            f"Render a deterministic summary with `sdid ledger --ledger <path> --render-markdown {config.ledger.default_markdown_relpath}`."
                        ),
                    }
                )
            if spec_dir.is_dir():
                from sdid._spec_evals import analyze_hill_climbing

                val_hc = validate_spec(root, spec_dir=config.spec.spec_dir, config=config)
                if val_hc.get("ok"):
                    hc = analyze_hill_climbing(root, val_hc, config)
                    ready_tracks = [t for t in hc.get("tracks") or () if t.get("ready_to_promote_candidates")]
                    if ready_tracks:
                        summary_ids = ", ".join(
                            f"{t['decision_id']} ({t['ready_to_promote_candidates'][-1]['run_id']})"
                            for t in ready_tracks[:3]
                        )
                        recommendations.append(
                            {
                                "id": "sdid_hill_climb_ready_to_promote",
                                "level": 2,
                                "reason": f"{len(ready_tracks)} hill-climbing track(s) have a verified candidate beating best_so_far: {summary_ids}.",
                                "suggestion": "Inspect with `sdid spec --repo-root . --hill-climb` and update `best_so_far` / promote after locking the outgoing champion.",
                            }
                        )
                    wall_tracks = [t for t in hc.get("tracks") or () if t.get("capacity_wall_warning")]
                    if wall_tracks:
                        wall_ids = ", ".join(
                            f"{t['decision_id']} (streak={t['trailing_non_improving_streak']})"
                            for t in wall_tracks[:3]
                        )
                        recommendations.append(
                            {
                                "id": "sdid_hill_climb_capacity_wall",
                                "level": 2,
                                "reason": f"{len(wall_tracks)} hill-climbing track(s) hit a capacity-wall stagnation streak: {wall_ids}.",
                                "suggestion": "Halt sequential Tier 2 patching and evaluate a Tier 3 clean retrain or architectural pivot (`sdid spec --repo-root . --hill-climb`).",
                            }
                        )
                    recommendations.extend(advise_ml_eval_gates_and_fp_gaps(hc, val_hc))
        elif spec_dir.is_dir():
            from sdid._spec_evals import analyze_hill_climbing, resolve_evals_dir

            if resolve_evals_dir(root, spec_dir, config, []) is not None:
                val_hc = validate_spec(root, spec_dir=config.spec.spec_dir, config=config)
                if val_hc.get("ok"):
                    hc = analyze_hill_climbing(root, val_hc, config)
                    recommendations.extend(advise_ml_eval_gates_and_fp_gaps(hc, val_hc))
        return recommendations

    def on_discover_mutation_tests(
        self,
        repo_root: Path,
        config: Any,
        changed_files: Sequence[str],
    ) -> List[str]:
        root = Path(repo_root).resolve()
        return _discover_spec_mutation_test_refs(root, coerce_project_config(config, root), changed_files)

    def on_verify(
        self,
        repo_root: Path,
        config: Any,
        *,
        staged: bool,
        base_ref: Optional[str],
        use_cache: bool = True,
    ) -> Optional[Dict[str, Any]]:
        root = Path(repo_root).resolve()
        config = coerce_project_config(config, root)
        spec_violations: List[str] = []
        spec_checks_run: List[str] = []
        try:
            spec_path = resolve_inside_root(config.spec.spec_dir, root, field="spec_dir", source="verify")
            spec_exists = spec_path.exists() or spec_path.is_symlink()
        except SpecGuardError as exc:
            spec_path = None
            spec_exists = True
            spec_violations.append(f"[SpecDir] {exc}")

        if not spec_exists:
            return {
                "slot": "spec",
                "applicable": False,
                "ok": True,
                "status": "n/a",
                "spec_dir": None,
                "checks_run": [],
                "violation_count": 0,
                "violations": [],
            }

        if spec_path is not None:
            verify_ledger = bool(config.spec.ledger_paths) or (root / config.ledger.default_ledger_relpath).is_file()
            spec_checks_run.append("check")
            if resolve_prose_code_ref_hygiene_policy(config.spec) == "enforce":
                spec_checks_run.append("check_prose_code_ref_hygiene")
            if getattr(config.spec, "leaf_doc_max_bytes_policy", "advise") == "enforce":
                spec_checks_run.append("check_leaf_doc_size")
            if getattr(config.spec, "check_spec_links", False):
                spec_checks_run.append("check_spec_links")
            res = validate_spec(
                root, spec_dir=config.spec.spec_dir, verify_ledger=verify_ledger, config=config, use_cache=use_cache
            )
            if not res["ok"]:
                spec_violations.extend(res["errors"])
            else:
                if (res.get("repo_inheritance") or {}).get("repo_role") == "abstract":
                    spec_checks_run.append("check_abstract_purity")
                    purity = audit_abstract_purity(root, res)
                    if not purity["ok"]:
                        spec_violations.extend(purity["errors"])
                if base_ref is not None:
                    spec_checks_run.append("accepted_amendments")
                    trans = audit_accepted_spec_amendments(
                        root, base_ref=base_ref, spec_dir=config.spec.spec_dir, config=config, fail_on_unacked=False
                    )
                    if not trans["ok"]:
                        spec_violations.extend(trans["errors"])
                    if not staged:
                        spec_checks_run.append("check_api_drift")
                        seen_sv = set(spec_violations)
                        for drift_v in audit_spec_api_drift(
                            root,
                            base_ref=base_ref,
                            spec_dir=config.spec.spec_dir,
                            config=config,
                        ):
                            if drift_v not in seen_sv:
                                seen_sv.add(drift_v)
                                spec_violations.append(drift_v)
                spec_checks_run.append("check_index_fresh")
                fresh = check_index_fresh(
                    root, spec_dir=config.spec.spec_dir, verify_ledger=verify_ledger, config=config, use_cache=use_cache
                )
                if not fresh["ok"]:
                    spec_violations.extend(fresh["errors"])

            if config.spec.enforce_graph_imports or config.spec.enforce_declared_depends_on:
                spec_checks_run.append("check_graph_imports")
                spec_violations.extend(
                    audit_spec_graph_imports(
                        root,
                        spec_dir=config.spec.spec_dir,
                        config=config,
                        strict_undeclared_deps=config.spec.enforce_declared_depends_on,
                    )
                )
            elif getattr(config.spec, "raw_ingest_modules", ()):
                from sdid._spec_validators import audit_interface_raw_ingest_imports

                spec_checks_run.append("check_tier_inversion")
                spec_violations.extend(
                    audit_interface_raw_ingest_imports(
                        root,
                        spec_dir=config.spec.spec_dir,
                        config=config,
                    )
                )
            if config.spec.enforce_module_coverage:
                spec_checks_run.append("check_module_coverage")
                spec_violations.extend(
                    audit_spec_module_coverage(
                        root,
                        spec_dir=config.spec.spec_dir,
                        config=config,
                        check_ambiguous=config.spec.enforce_unique_module_ownership,
                    )
                )
            if config.spec.enforce_polyglot_roots:
                spec_checks_run.append("check_polyglot_roots")
                spec_violations.extend(audit_unmapped_source_roots(root, spec_dir=config.spec.spec_dir, config=config))
            from sdid.external_contracts import resolve_external_lock_path, verify_external_locks

            try:
                ext_lock_p = resolve_external_lock_path(root, spec_dir=config.spec.spec_dir, config=config)
            except SpecGuardError as exc:
                ext_lock_p = None
                spec_checks_run.append("check_external_locks")
                spec_violations.append(f"[ExternalContractLock] {exc}")
            if ext_lock_p is not None or getattr(config.spec, "external_contracts_lock", None):
                spec_checks_run.append("check_external_locks")
                ext_res = verify_external_locks(root, spec_dir=config.spec.spec_dir, config=config)
                if not ext_res["ok"]:
                    spec_violations.extend(ext_res["errors"])
            if config.spec.pending_dir and config.spec.pending_dir.strip():
                try:
                    pend_path = resolve_inside_root(config.spec.pending_dir, root, field="pending_dir", source="verify")
                    if pend_path.is_dir():
                        spec_checks_run.append("check_pending_fragments")
                        pend_res = validate_pending_fragments(
                            root,
                            spec_dir=config.spec.spec_dir,
                            pending_dir=config.spec.pending_dir,
                            base_ref=base_ref,
                            config=config,
                        )
                        if not pend_res["ok"]:
                            spec_violations.extend(pend_res["errors"])
                except SpecGuardError as exc:
                    spec_violations.append(f"[SpecPendingDir] {exc}")

        f_src = infer_friction_source()
        record_friction_event(
            root,
            source=f_src,
            tool="spec",
            outcome="fail" if spec_violations else "pass",
            messages=spec_violations,
            config=config,
        )
        spec_status = "ok" if not spec_violations else f"fail({len(spec_violations)})"
        return {
            "slot": "spec",
            "applicable": True,
            "ok": not spec_violations,
            "status": spec_status,
            "spec_dir": config.spec.spec_dir,
            "checks_run": spec_checks_run,
            "violation_count": len(spec_violations),
            "violations": spec_violations,
        }

    def on_review_pack(
        self,
        repo_root: Path,
        config: Any,
        context: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        from sdid._spec_review_pillars import compute_sdid_review_pack_pillars

        root = Path(repo_root).resolve()
        return compute_sdid_review_pack_pillars(root, coerce_project_config(config, root), context)

    def on_assurance_brief(
        self,
        repo_root: Path,
        config: Any,
        *,
        redaction_level: str = "public",
        allow_dirty: bool = False,
        forbid_terms: Sequence[str] = (),
    ) -> Optional[Dict[str, Any]]:
        from sdid._spec_yaml import SpecGuardError, resolve_inside_root
        from sdid.spec import export_assurance_brief

        root = Path(repo_root).resolve()
        cfg = coerce_project_config(config, root)
        try:
            spec_dir = resolve_inside_root(cfg.spec.spec_dir, root, field="spec.spec_dir", source="SdidPlugin.on_assurance_brief")
        except SpecGuardError as exc:
            return {"ok": False, "errors": [str(exc)]}
        if not spec_dir.is_dir():
            return None
        return export_assurance_brief(
            root,
            redaction_level=redaction_level,
            allow_dirty=allow_dirty,
            forbid_terms=forbid_terms,
            config=cfg,
        )

    def on_scorecard(
        self,
        repo_root: Path,
        config: Any,
        context: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        from sdid._spec_scorecard import build_sdid_scorecard
        from sdid._spec_yaml import SpecGuardError, resolve_inside_root

        root = Path(repo_root).resolve()
        cfg = coerce_project_config(config, root)
        try:
            spec_dir = resolve_inside_root(cfg.spec.spec_dir, root, field="spec.spec_dir", source="SdidPlugin.on_scorecard")
        except SpecGuardError as exc:
            return {"ok": False, "errors": [str(exc)]}
        if not spec_dir.is_dir():
            return None
        raw_win = context.get("window_days", 30)
        win_days = int(raw_win) if isinstance(raw_win, int) and not isinstance(raw_win, bool) and raw_win >= 1 else 30
        raw_as_of = context.get("as_of_ts")
        as_of_ts = int(raw_as_of) if isinstance(raw_as_of, int) and not isinstance(raw_as_of, bool) else None
        raw_code_redos = context.get("code_redos")
        code_redos = raw_code_redos if isinstance(raw_code_redos, Mapping) else None
        raw_cache = context.get("series_cache")
        sdid_cache = raw_cache.setdefault("sdid", {}) if isinstance(raw_cache, dict) else None
        return build_sdid_scorecard(
            root,
            spec_dir=cfg.spec.spec_dir,
            config=cfg,
            window_days=win_days,
            as_of_ts=as_of_ts,
            code_redos=code_redos,
            series_cache=sdid_cache,
        )

    def resolve_spec_cli(
        self,
        repo_root: Path,
        config: Any,
    ) -> Optional[Tuple[str, ...]]:
        spec_script = Path(__file__).resolve().with_name("spec.py")
        if spec_script.is_file():
            return (sys.executable, str(spec_script))
        return None


def create_plugin(repo_root: Path, config: Any = None) -> SdidPlugin:
    return SdidPlugin()
