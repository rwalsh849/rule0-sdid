"""Pending-fragment validation, merge-order `--defrag` (appends & removals), and ADR 3-question elicitation for `rule0.spec`.

Pure Python standard library; depends only on `rule0.config` and `rule0._spec_yaml`.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    ensure_path_inside_root,
    normalize_ref_list,
    parse_yaml_subset_frontmatter,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
    validate_tracking_issue,
)
from sdid.config import ProjectConfig, SpecConfig, load_config, strip_leading_dot_slash

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SDID_ACK_FILENAME = ".sdid_ack.json"
GIT_EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
GIT_EMPTY_TREE_SHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
GIT_EMPTY_TREE_SHAS: Tuple[str, ...] = (GIT_EMPTY_TREE_SHA, GIT_EMPTY_TREE_SHA256)

PENDING_FRAGMENT_KINDS: frozenset[str] = frozenset({"delta", "no_spec_change"})
PENDING_STRUCTURED_APPEND_FIELDS: Tuple[str, ...] = (
    "evidence_refs",
    "anti_specs",
    "reopen_triggers",
    "source_issues",
    "source_prs",
)
PENDING_STRUCTURED_REMOVE_FIELD_MAP: Dict[str, str] = {
    "resolve_reopen_triggers": "reopen_triggers",
    "remove_anti_specs": "anti_specs",
    "remove_evidence_refs": "evidence_refs",
}
PENDING_STRUCTURED_REMOVE_FIELDS: Tuple[str, ...] = (
    "resolve_reopen_triggers",
    "remove_anti_specs",
    "remove_evidence_refs",
)
PENDING_FRAGMENT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "kind",
        "targets",
        "source_pr",
        "diff_sha256",
        "rationale",
        *PENDING_STRUCTURED_APPEND_FIELDS,
        *PENDING_STRUCTURED_REMOVE_FIELDS,
    }
)

_TARGET_KIND_SUPPORTED_FIELDS: Dict[str, frozenset[str]] = {
    "decision": frozenset(PENDING_STRUCTURED_APPEND_FIELDS),
    "capability": frozenset({"source_issues", "source_prs"}),
    "hazard": frozenset({"reopen_triggers"}),
    "contract": frozenset(),
    "node": frozenset(),
}
_TARGET_KIND_REQUIRED_NONEMPTY_FIELDS: Dict[str, Tuple[str, ...]] = {
    "decision": ("evidence_refs", "reopen_triggers"),
    "hazard": ("reopen_triggers",),
    "capability": (),
    "contract": (),
    "node": (),
}

_YAML_PLAIN_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./:+@#=-]+$")
_YAML_RESERVED_WORDS = frozenset(
    {"true", "false", "null", "~", "nan", ".nan", "inf", "+inf", "-inf", ".inf", "+.inf", "-.inf"}
)
_PENDING_TYPED_EVIDENCE_PREFIXES: Tuple[str, ...] = (
    "run:",
    "pr:",
    "issue:",
    "commit:",
    "doc:",
    "test:",
    "audit:",
    "datasheet:",
    "estimate:",
    "assumption:",
)
_PENDING_ISSUE_OR_PR_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#?([1-9][0-9]*)$")
_PENDING_TICKET_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
_PENDING_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def is_unborn_head_worktree(root: Path) -> bool:
    """Return True strictly when ``root`` is a valid Git worktree whose symbolic ``HEAD`` branch has 0 commits."""
    try:
        wt_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if wt_proc.returncode != 0 or wt_proc.stdout.strip() != "true":
            return False
        sym_proc = subprocess.run(
            ["git", "-C", str(root), "symbolic-ref", "--quiet", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        sym_ref = sym_proc.stdout.strip()
        if sym_proc.returncode != 0 or not sym_ref.startswith("refs/heads/"):
            return False
        ref_proc = subprocess.run(
            ["git", "-C", str(root), "show-ref", "--verify", "--quiet", sym_ref],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        return ref_proc.returncode == 1
    except (OSError, subprocess.SubprocessError):
        return False


def resolve_empty_tree_base_ref(root: Path, clean_ref: str) -> Tuple[Optional[str], Optional[str]]:
    """Validate an empty-tree SHA ``clean_ref`` against ``root`` (SHA-1 or SHA-256), failing closed on non-git/corrupt repos."""
    norm = str(clean_ref or "").strip().lower()
    if norm not in GIT_EMPTY_TREE_SHAS:
        return None, f"Not a canonical Git empty-tree SHA: {clean_ref!r}"
    try:
        tree_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", f"{norm}^{{tree}}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed running git rev-parse for empty tree {clean_ref!r}: {exc}"
    if tree_proc.returncode != 0 or not tree_proc.stdout.strip():
        detail = tree_proc.stderr.strip() or tree_proc.stdout.strip() or "invalid empty-tree ref"
        return None, f"Cannot resolve --base-ref {clean_ref!r}: {detail}"

    # Accept only on genuine unborn HEAD or valid HEAD commit (reject corrupt detached/broken HEAD).
    if is_unborn_head_worktree(root):
        return tree_proc.stdout.strip(), None
    try:
        head_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed verifying HEAD for empty-tree --base-ref {clean_ref!r}: {exc}"
    if head_proc.returncode == 0:
        return tree_proc.stdout.strip(), None
    return None, f"Cannot resolve --base-ref {clean_ref!r}: repository HEAD is corrupt or detached without a valid commit"


def resolve_merge_base(root: Path, base_ref: str) -> Tuple[Optional[str], Optional[str]]:
    clean_ref = str(base_ref or "").strip()
    if not clean_ref or clean_ref.startswith("-"):
        return None, f"Invalid --base-ref value: {base_ref!r}"
    if clean_ref.lower() in GIT_EMPTY_TREE_SHAS:
        return resolve_empty_tree_base_ref(root, clean_ref)
    try:
        verify_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", f"{clean_ref}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed running git rev-parse for {clean_ref!r}: {exc}"
    if verify_proc.returncode != 0:
        detail = verify_proc.stderr.strip() or verify_proc.stdout.strip() or "unknown ref"
        return None, f"Cannot resolve --base-ref {clean_ref!r}: {detail}"

    try:
        mb_proc = subprocess.run(
            ["git", "-C", str(root), "merge-base", clean_ref, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed running git merge-base for {clean_ref!r}: {exc}"
    if mb_proc.returncode != 0 or not mb_proc.stdout.strip():
        detail = mb_proc.stderr.strip() or mb_proc.stdout.strip() or "no common ancestor"
        return None, f"Cannot compute git merge-base between {clean_ref!r} and HEAD: {detail}"
    return mb_proc.stdout.strip(), None


def compute_merge_base_diff_sha256(
    root: Path,
    merge_base: str,
    *,
    exclude_relpaths: Sequence[str] = (),
) -> Tuple[Optional[str], Optional[str]]:
    cmd = [
        "git",
        "-C",
        str(root),
        "-c",
        "core.quotepath=false",
        "diff",
        "--no-ext-diff",
        "--binary",
        merge_base,
        "HEAD",
        "--",
        ".",
    ]
    for rel in sorted({strip_leading_dot_slash(r) for r in exclude_relpaths if r}):
        cmd.append(f":(exclude){rel}")
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False, timeout=30.0)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed computing git diff SHA-256 against {merge_base[:12]}: {exc}"
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        return None, f"git diff failed computing SHA-256 against {merge_base[:12]}: {detail}"
    return hashlib.sha256(proc.stdout).hexdigest(), None


def resolve_pending_dir(
    root: Path,
    cfg: ProjectConfig,
    spec_dir: Optional[str],
    pending_dir: Optional[str],
) -> Tuple[Path, str, Path, str]:
    default_spec = SpecConfig()
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="pending_fragments")
    spec_rel = spec_path.relative_to(root).as_posix()
    if pending_dir is not None:
        eff_pending = pending_dir
    elif cfg.spec.pending_dir != default_spec.pending_dir:
        eff_pending = cfg.spec.pending_dir
    elif spec_rel != default_spec.spec_dir:
        eff_pending = f"{spec_rel}/pending"
    else:
        eff_pending = cfg.spec.pending_dir
    pending_path = resolve_inside_root(eff_pending, root, field="pending_dir", source="pending_fragments")
    return pending_path, pending_path.relative_to(root).as_posix(), spec_path, spec_rel


def compute_spec_diff_sha256(
    repo_root: Path,
    base_ref: str,
    *,
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    no_spec_change_manifest: Optional[Path | str] = None,
    config: Optional[ProjectConfig] = None,
) -> str:
    """Compute canonical SHA-256 of non-spec `<merge-base>..HEAD` changes excluding spec/pending/ack files."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    _pending_path, pending_rel, _spec_path, spec_rel = resolve_pending_dir(root, cfg, spec_dir, pending_dir)

    merge_base, err = resolve_merge_base(root, base_ref)
    if err is not None or merge_base is None:
        raise SpecGuardError(err or f"Unable to resolve merge-base for {base_ref!r}")

    excludes = [spec_rel, pending_rel, f"{spec_rel}/{SDID_ACK_FILENAME}"]
    if no_spec_change_manifest is not None:
        mp = Path(no_spec_change_manifest)
        resolved_mp = mp.resolve() if mp.is_absolute() else (root / mp).resolve()
        try:
            excludes.append(resolved_mp.relative_to(root).as_posix())
        except ValueError:
            pass

    digest, diff_err = compute_merge_base_diff_sha256(root, merge_base, exclude_relpaths=excludes)
    if diff_err is not None or digest is None:
        raise SpecGuardError(diff_err or "Failed computing diff SHA-256")
    return digest


def compute_pending_diff_sha256(
    repo_root: Path,
    base_ref: str,
    *,
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> str:
    """Compute canonical SHA-256 of `<merge-base>..HEAD` excluding `<spec_dir>`, `<pending_dir>`, and `.sdid_ack.json`."""
    return compute_spec_diff_sha256(
        repo_root,
        base_ref,
        spec_dir=spec_dir,
        pending_dir=pending_dir,
        config=config,
    )


def _validate_pending_evidence_refs(refs: Sequence[str], *, root: Path, source: str) -> List[str]:
    errs: List[str] = []
    for ref in refs:
        if not ref.startswith(_PENDING_TYPED_EVIDENCE_PREFIXES):
            errs.append(
                f"[SpecPendingFragment] {source}: evidence_ref {ref!r} must start with one of {_PENDING_TYPED_EVIDENCE_PREFIXES}"
            )
            continue
        if ref.startswith("run:"):
            if not ref[4:].strip():
                errs.append(f"[SpecPendingFragment] {source}: empty run_id in evidence_ref {ref!r}")
        elif ref.startswith("pr:"):
            if not _PENDING_ISSUE_OR_PR_RE.match(ref[3:].strip()):
                errs.append(
                    f"[SpecPendingFragment] {source}: invalid pr evidence_ref {ref!r} (expected positive integer or owner/repo#N)"
                )
        elif ref.startswith("issue:"):
            val = ref[6:].strip()
            if not (_PENDING_ISSUE_OR_PR_RE.match(val) or _PENDING_TICKET_KEY_RE.match(val)):
                errs.append(
                    f"[SpecPendingFragment] {source}: invalid issue evidence_ref {ref!r} "
                    "(expected positive integer, owner/repo#N, or ticket key)"
                )
        elif ref.startswith("commit:"):
            if not _PENDING_COMMIT_SHA_RE.match(ref[7:].strip()):
                errs.append(
                    f"[SpecPendingFragment] {source}: invalid commit evidence_ref {ref!r} (expected 7-40 hex chars)"
                )
        elif ref.startswith(("datasheet:", "estimate:", "assumption:")):
            prefix, raw_val = ref.split(":", 1)
            if not raw_val.strip():
                errs.append(f"[SpecPendingFragment] {source}: empty reference in {prefix} evidence_ref {ref!r}")
        else:
            prefix, rel_target = ref.split(":", 1)
            rel_target = rel_target.strip()
            if not rel_target:
                errs.append(f"[SpecPendingFragment] {source}: empty path in {prefix} evidence_ref {ref!r}")
                continue
            try:
                resolved = resolve_inside_root(rel_target, root, field=f"evidence_refs[{prefix}]", source=source)
            except SpecGuardError as exc:
                errs.append(f"[SpecPendingFragment] {exc}")
                continue
            if not resolved.is_file():
                errs.append(f"[SpecPendingFragment] {source}: {prefix} evidence_ref {ref!r} does not exist on disk")
    return errs


def _scan_pending_dir_entries(root: Path, pending_path: Path, pending_rel: str) -> Tuple[List[Tuple[Path, str]], List[str]]:
    if not pending_path.exists():
        return [], []
    if not pending_path.is_dir():
        return [], [f"[SpecPendingFragment] Pending fragments path is not a directory: {pending_rel}"]
    entries: List[Tuple[Path, str]] = []
    errors: List[str] = []
    for child in sorted(pending_path.iterdir(), key=lambda p: p.name):
        if child.name == ".gitkeep":
            continue
        try:
            resolved, rel = ensure_path_inside_root(child, root, source=f"{pending_rel}/{child.name}")
        except SpecGuardError as exc:
            errors.append(f"[SpecPendingFragment] {exc}")
            continue
        if resolved.is_dir():
            errors.append(f"[SpecPendingFragment] Nested directory is forbidden inside {pending_rel}: {rel}")
        elif resolved.suffix.lower() != ".md":
            errors.append(f"[SpecPendingFragment] Non-Markdown file is forbidden inside {pending_rel}: {rel}")
        else:
            entries.append((resolved, rel))
    return entries, errors


def _build_spec_target_registry(validated: Mapping[str, Any]) -> Dict[str, Tuple[str, Optional[str]]]:
    registry: Dict[str, Tuple[str, Optional[str]]] = {nid: ("node", None) for nid in (validated.get("nodes") or {})}
    for cid, cap in (validated.get("capabilities") or {}).items():
        registry[cid] = ("capability", cap["path"])
    for did, dec in (validated.get("decisions") or {}).items():
        registry[did] = ("decision", dec["path"])
    for hid, haz in (validated.get("hazards") or {}).items():
        registry[hid] = ("hazard", haz["path"])
    for cpath in validated.get("contracts") or ():
        registry[cpath] = ("contract", cpath)
        registry[Path(cpath).stem] = ("contract", cpath)
    return registry


def _git_fragment_merge_order(root: Path, pending_rel: str) -> Dict[str, int]:
    """Return `{rel_posix: order_idx}` along first-parent Git history for added fragments."""
    cmd = [
        "git",
        "-C",
        str(root),
        "-c",
        "core.quotepath=false",
        "log",
        "-m",
        "--first-parent",
        "--reverse",
        "--diff-filter=A",
        "--format=",
        "--name-only",
        "--",
        pending_rel,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=15.0)
    except (OSError, subprocess.SubprocessError):
        return {}
    if proc.returncode != 0:
        return {}
    order: Dict[str, int] = {}
    seq = 0
    for line in proc.stdout.splitlines():
        rel = line.strip().replace("\\", "/")
        if rel:
            order[rel] = seq
            seq += 1
    return order


def _pr_sort_key(source_pr: Optional[str]) -> Tuple[int, int, str]:
    if not source_pr:
        return (2, 0, "")
    s = source_pr.strip().lstrip("#")
    return (0, int(s), "") if s.isdigit() else (1, 0, source_pr.strip())


def _order_pending_fragments(
    root: Path,
    pending_rel: str,
    fragments: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    git_order = _git_fragment_merge_order(root, pending_rel)
    return sorted(
        fragments,
        key=lambda f: (
            0 if f["path"] in git_order else 1,
            git_order.get(f["path"], 0),
            _pr_sort_key(f.get("source_pr")),
            f["path"],
        ),
    )


def _extract_frontmatter_field_list(
    frontmatter: Mapping[str, Any],
    field_name: str,
    *,
    source: str,
) -> List[str]:
    is_ref_list = field_name in ("source_issues", "source_prs")
    existing_raw = frontmatter.get(field_name, [])
    if is_ref_list and isinstance(existing_raw, list):
        raw_items = normalize_ref_list(existing_raw, field=field_name, source=source)
    else:
        raw_items = [str(x).strip() for x in (existing_raw if isinstance(existing_raw, list) else [])]
    deduped: List[str] = []
    seen: Set[str] = set()
    for item in raw_items:
        norm = item[1:] if (is_ref_list and item.startswith("#") and item[1:].isdigit()) else item
        if norm not in seen:
            seen.add(norm)
            deduped.append(norm)
    return deduped


def _simulate_merge_order_target_mutations(
    root: Path,
    ordered_fragments: Sequence[Mapping[str, Any]],
    registry: Mapping[str, Tuple[str, Optional[str]]],
    *,
    error_prefix: str,
) -> Tuple[Dict[str, Tuple[Path, str, Dict[str, List[str]], Dict[str, List[str]]]], List[str]]:
    """Simulate structured removals and appends across `ordered_fragments` fail-closed.

    Returns `(target_states, errors)` where `target_states[t_rel]` is
    `(t_path, orig_text, initial_lists, current_lists)`.
    """
    loaded: Dict[str, Tuple[Path, str, Dict[str, List[str]], Dict[str, List[str]]]] = {}
    errors: List[str] = []

    def _load_target(t_rel: str, t_kind: str) -> Optional[Tuple[Path, str, Dict[str, List[str]], Dict[str, List[str]]]]:
        if t_rel in loaded:
            return loaded[t_rel]
        try:
            t_path = resolve_inside_root(t_rel, root, field="target", source="pending_fragments")
            orig_text = t_path.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(
                orig_text,
                source=t_rel,
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if t_kind == "decision" else (),
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS if t_kind in ("decision", "hazard") else (),
            )
            init_map: Dict[str, List[str]] = {}
            cur_map: Dict[str, List[str]] = {}
            for field_name in _TARGET_KIND_SUPPORTED_FIELDS[t_kind]:
                vals = _extract_frontmatter_field_list(parsed.frontmatter, field_name, source=t_rel)
                init_map[field_name] = list(vals)
                cur_map[field_name] = list(vals)
            entry = (t_path, orig_text, init_map, cur_map)
            loaded[t_rel] = entry
            return entry
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"{error_prefix} {exc}")
            return None

    for frag in ordered_fragments:
        if frag.get("kind") != "delta":
            continue
        rel = str(frag["path"])
        structured: Mapping[str, Sequence[str]] = frag.get("structured") or {}
        removals: Mapping[str, Sequence[str]] = frag.get("removals") or {}
        if not structured and not removals:
            continue

        seen_t_rels: Set[str] = set()
        for tid in frag.get("targets") or ():
            if tid not in registry:
                continue
            t_kind, t_rel = registry[tid]
            if t_rel is None or t_rel in seen_t_rels:
                continue
            seen_t_rels.add(t_rel)
            supported = _TARGET_KIND_SUPPORTED_FIELDS[t_kind]
            rel_appends = {k: v for k, v in structured.items() if k in supported}
            rel_removals = {
                rf: rv
                for rf, rv in removals.items()
                if PENDING_STRUCTURED_REMOVE_FIELD_MAP[rf] in supported
            }
            if not rel_appends and not rel_removals:
                continue

            target_entry = _load_target(t_rel, t_kind)
            if target_entry is None:
                continue
            _t_path, _orig_text, _init_map, cur_map = target_entry

            # 1. Apply structured removals/resolutions against current merge-order state
            for rem_field, rem_vals in rel_removals.items():
                target_field = PENDING_STRUCTURED_REMOVE_FIELD_MAP[rem_field]
                cur_list = cur_map[target_field]
                for item in rem_vals:
                    if item not in cur_list:
                        errors.append(
                            f"{error_prefix} {rel}: {rem_field} entry {item!r} does not exist in "
                            f"target {tid} ({t_rel}) field {target_field!r}"
                        )
                    else:
                        cur_list[:] = [x for x in cur_list if x != item]

            # 2. Apply structured appends (deduplicated, preserving merge order)
            for app_field, app_vals in rel_appends.items():
                is_ref = app_field in ("source_issues", "source_prs")
                cur_list = cur_map[app_field]
                for item in app_vals:
                    norm_item = item[1:] if (is_ref and item.startswith("#") and item[1:].isdigit()) else item
                    if norm_item not in cur_list:
                        cur_list.append(norm_item)

            # 3. Enforce required non-empty target fields after applying this fragment
            for req_field in _TARGET_KIND_REQUIRED_NONEMPTY_FIELDS[t_kind]:
                if not cur_map.get(req_field):
                    errors.append(
                        f"{error_prefix} {rel}: Removing entries from {req_field!r} on target {tid} ({t_rel}) "
                        f"would leave required non-empty field {req_field!r} empty"
                    )

    return loaded, errors


def validate_pending_fragments_impl(
    repo_root: Path,
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    base_ref: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Validate all per-PR fragments under `<pending_dir>` fail-closed (including merge-order removals)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    try:
        pending_path, pending_rel, _spec_path, spec_rel = resolve_pending_dir(root, cfg, spec_dir, pending_dir)
    except SpecGuardError as exc:
        return {
            "ok": False,
            "errors": [f"[SpecPendingFragment] {exc}"],
            "pending_dir": pending_dir or cfg.spec.pending_dir,
            "fragments": [],
        }

    validated = validate_spec_fn(root, spec_dir=spec_rel, config=cfg)
    if not validated["ok"]:
        return {"ok": False, "errors": list(validated["errors"]), "pending_dir": pending_rel, "fragments": []}

    entries, errors = _scan_pending_dir_entries(root, pending_path, pending_rel)
    if not entries and not errors:
        return {"ok": True, "errors": [], "pending_dir": pending_rel, "fragments": []}

    expected_diff_sha: Optional[str] = None
    if base_ref is not None:
        try:
            expected_diff_sha = compute_pending_diff_sha256(
                root,
                base_ref,
                spec_dir=spec_rel,
                pending_dir=pending_rel,
                config=cfg,
            )
        except SpecGuardError as exc:
            errors.append(f"[SpecPendingFragment] {exc}")

    registry = _build_spec_target_registry(validated)
    fragments: List[Dict[str, Any]] = []
    for fpath, rel in entries:
        try:
            parsed = parse_yaml_subset_frontmatter(fpath.read_text(encoding="utf-8"), source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[SpecPendingFragment] {exc}")
            continue
        fm = parsed.frontmatter
        unknown_keys = sorted(set(fm.keys()) - PENDING_FRAGMENT_ALLOWED_KEYS)
        if unknown_keys:
            errors.append(f"[SpecPendingFragment] {rel}: Unknown frontmatter key(s): {unknown_keys}")
            continue

        frag_errors: List[str] = []
        kind = ""
        try:
            kind = require_nonempty_str(fm.get("kind"), field="kind", source=rel)
            if kind not in PENDING_FRAGMENT_KINDS:
                frag_errors.append(
                    f"[SpecPendingFragment] {rel}: Invalid kind {kind!r}; allowed={sorted(PENDING_FRAGMENT_KINDS)}"
                )
        except SpecGuardError as exc:
            frag_errors.append(f"[SpecPendingFragment] {exc}")

        targets: List[str] = []
        if "targets" in fm:
            try:
                targets = require_str_list(
                    fm["targets"],
                    field="targets",
                    source=rel,
                    allow_empty=(kind == "no_spec_change"),
                )
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")
        elif kind == "delta":
            frag_errors.append(f"[SpecPendingFragment] {rel}: Missing required field 'targets' for kind='delta'")
        for tid in targets:
            if tid not in registry:
                frag_errors.append(f"[SpecPendingFragment] {rel}: Target ID {tid!r} does not exist in {spec_rel}/")

        source_pr: Optional[str] = None
        if fm.get("source_pr") is not None:
            try:
                source_pr = validate_tracking_issue(fm["source_pr"], field="source_pr", source=rel)
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")

        rationale: Optional[str] = None
        if fm.get("rationale") is not None:
            try:
                rationale = require_nonempty_str(fm["rationale"], field="rationale", source=rel)
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")
        elif kind == "no_spec_change":
            frag_errors.append(
                f"[SpecPendingFragment] {rel}: Missing required non-empty 'rationale' for kind='no_spec_change'"
            )

        diff_sha256: Optional[str] = None
        if fm.get("diff_sha256") is not None:
            raw_sha = fm["diff_sha256"]
            if not isinstance(raw_sha, str) or not SHA256_HEX_RE.match(raw_sha.strip()):
                frag_errors.append(
                    f"[SpecPendingFragment] {rel}: Field 'diff_sha256' must be a 64-char lowercase hex SHA-256"
                )
            else:
                diff_sha256 = raw_sha.strip()
        elif kind == "no_spec_change":
            frag_errors.append(
                f"[SpecPendingFragment] {rel}: Missing required 64-char hex 'diff_sha256' for kind='no_spec_change'"
            )
        if (
            kind == "no_spec_change"
            and expected_diff_sha is not None
            and diff_sha256 is not None
            and diff_sha256 != expected_diff_sha
        ):
            frag_errors.append(
                f"[SpecPendingFragment] {rel}: Stale or mismatched diff_sha256 "
                f"(fragment has {diff_sha256}, expected {expected_diff_sha} against {base_ref})"
            )

        structured: Dict[str, List[str]] = {}
        for field_name in PENDING_STRUCTURED_APPEND_FIELDS:
            if fm.get(field_name) is None:
                continue
            try:
                vals = (
                    normalize_ref_list(fm[field_name], field=field_name, source=rel)
                    if field_name in ("source_issues", "source_prs")
                    else require_str_list(fm[field_name], field=field_name, source=rel, allow_empty=True)
                )
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")
                continue
            if vals:
                if field_name == "evidence_refs":
                    frag_errors.extend(_validate_pending_evidence_refs(vals, root=root, source=rel))
                structured[field_name] = vals

        removals: Dict[str, List[str]] = {}
        for rem_field in PENDING_STRUCTURED_REMOVE_FIELDS:
            if fm.get(rem_field) is None:
                continue
            try:
                rem_vals = require_str_list(fm[rem_field], field=rem_field, source=rel, allow_empty=True)
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")
                continue
            if rem_vals:
                removals[rem_field] = rem_vals

        if kind == "no_spec_change" and (structured or removals):
            bad_fields = sorted({*structured.keys(), *removals.keys()})
            frag_errors.append(
                f"[SpecPendingFragment] {rel}: kind='no_spec_change' cannot carry structured delta fields {bad_fields}"
            )
        elif kind == "delta":
            valid_target_kinds = {registry[tid][0] for tid in targets if tid in registry}
            for field_name in sorted(structured):
                if valid_target_kinds and not any(
                    field_name in _TARGET_KIND_SUPPORTED_FIELDS[tk] for tk in valid_target_kinds
                ):
                    frag_errors.append(
                        f"[SpecPendingFragment] {rel}: Structured field {field_name!r} is not supported by target(s) {targets}"
                    )
            for rem_field in sorted(removals):
                target_field = PENDING_STRUCTURED_REMOVE_FIELD_MAP[rem_field]
                if valid_target_kinds and not any(
                    target_field in _TARGET_KIND_SUPPORTED_FIELDS[tk] for tk in valid_target_kinds
                ):
                    frag_errors.append(
                        f"[SpecPendingFragment] {rel}: Structured field {rem_field!r} (target {target_field!r}) "
                        f"is not supported by target(s) {targets}"
                    )
            if not structured and not removals and not parsed.body.strip():
                frag_errors.append(
                    f"[SpecPendingFragment] {rel}: kind='delta' must contain structured append/removal fields or a non-empty Markdown body"
                )

        if frag_errors:
            errors.extend(frag_errors)
            continue
        fragments.append(
            {
                "path": rel,
                "abs_path": str(fpath),
                "kind": kind,
                "targets": targets,
                "source_pr": source_pr,
                "diff_sha256": diff_sha256,
                "rationale": rationale,
                "structured": structured,
                "removals": removals,
                "body": parsed.body.strip(),
            }
        )

    if not errors and any(f.get("removals") for f in fragments):
        ordered_for_check = _order_pending_fragments(root, pending_rel, fragments)
        _target_states, sim_errors = _simulate_merge_order_target_mutations(
            root,
            ordered_for_check,
            registry,
            error_prefix="[SpecPendingFragment]",
        )
        errors.extend(sim_errors)

    out: Dict[str, Any] = {"ok": not errors, "errors": errors, "pending_dir": pending_rel, "fragments": fragments}
    if expected_diff_sha is not None:
        out["expected_diff_sha256"] = expected_diff_sha
    return out


def check_no_pending_fragments_impl(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed with `[SpecPendingFragments]` if any unmerged fragment remains in `<pending_dir>`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    try:
        pending_path, pending_rel, _spec_path, _spec_rel = resolve_pending_dir(root, cfg, spec_dir, pending_dir)
    except SpecGuardError as exc:
        return [f"[SpecPendingFragments] {exc}"]
    entries, scan_errors = _scan_pending_dir_entries(root, pending_path, pending_rel)
    violations: List[str] = [e.replace("[SpecPendingFragment]", "[SpecPendingFragments]", 1) for e in scan_errors]
    if entries:
        rels = ", ".join(rel for _fp, rel in entries)
        violations.append(
            f"[SpecPendingFragments] {len(entries)} unmerged pending fragment(s) remain in {pending_rel}/ "
            f"({rels}); run `sdid spec --repo-root . --defrag` before promoting"
        )
    return violations


def _format_yaml_string(val: str) -> str:
    if (
        val
        and _YAML_PLAIN_TOKEN_RE.match(val)
        and not val.endswith(":")
        and not val.startswith("#")
        and val.lower() not in _YAML_RESERVED_WORDS
        and not re.match(r"^-?[0-9]+(?:\.[0-9]+)?$", val)
    ):
        return val
    escaped = (
        val.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _format_yaml_ref_token(val: str) -> str:
    return val if val.isdigit() else _format_yaml_string(val)


def _rewrite_yaml_frontmatter_lists(
    text: str,
    initial_lists: Mapping[str, Sequence[str]],
    final_lists: Mapping[str, Sequence[str]],
    *,
    source: str,
) -> Tuple[str, bool]:
    """Surgically rewrite modified YAML-subset frontmatter list fields (0/2-indented block & inline `[...]`)."""
    cleaned = text[1:] if text.startswith("\ufeff") else text
    flat_keys = DEC_FLAT_MAPPING_KEYS if Path(source).name.startswith("DEC-") else ()
    struct_keys = SIM_COVERAGE_STRUCTURED_KEYS if Path(source).name.startswith(("DEC-", "HAZ-")) else ()
    parse_yaml_subset_frontmatter(
        cleaned,
        source=source,
        flat_mapping_keys=flat_keys,
        structured_mapping_keys=struct_keys,
    )
    lines = cleaned.splitlines()
    close_idx = next(i for i in range(1, len(lines)) if lines[i].rstrip() == "---")
    fm_lines = list(lines[1:close_idx])
    body_lines = lines[close_idx + 1 :]
    had_trailing_nl = cleaned.endswith("\n")

    changed = False
    for key in PENDING_STRUCTURED_APPEND_FIELDS:
        if key not in final_lists:
            continue
        orig_vals = list(initial_lists.get(key) or ())
        merged = list(final_lists[key])
        if merged == orig_vals:
            continue
        changed = True
        is_ref_list = key in ("source_issues", "source_prs")
        fmt = _format_yaml_ref_token if is_ref_list else _format_yaml_string

        key_re = re.compile(rf"^{re.escape(key)}\s*:(.*)$")
        start_idx = next(
            (idx for idx, ln in enumerate(fm_lines) if not ln.startswith(" ") and key_re.match(ln)),
            None,
        )
        if start_idx is not None:
            match = key_re.match(fm_lines[start_idx])
            rhs = match.group(1).strip() if match is not None else ""
            use_inline = rhs.startswith("[")
            is_block_header = not rhs or rhs.startswith("#")
            end_idx = start_idx + 1
            last_item_end = start_idx + 1
            detected_indent: Optional[str] = None
            while is_block_header and end_idx < len(fm_lines):
                sub = fm_lines[end_idx]
                sub_s = sub.strip()
                if not sub_s or sub_s.startswith("#"):
                    end_idx += 1
                    continue
                if sub_s.startswith("- ") or sub.startswith(" "):
                    if detected_indent is None and sub_s.startswith("- "):
                        detected_indent = sub[: len(sub) - len(sub.lstrip(" "))]
                    last_item_end = end_idx + 1
                    end_idx += 1
                    continue
                break
            item_indent = detected_indent if detected_indent is not None else "  "
            if not merged:
                rendered = [f"{key}: []"]
            elif use_inline:
                rendered = [f"{key}: [{', '.join(fmt(v) for v in merged)}]"]
            else:
                rendered = [f"{key}:", *[f"{item_indent}- {fmt(v)}" for v in merged]]
            fm_lines[start_idx:last_item_end] = rendered
        else:
            if not merged:
                fm_lines.append(f"{key}: []")
            elif is_ref_list:
                fm_lines.append(f"{key}: [{', '.join(fmt(v) for v in merged)}]")
            else:
                fm_lines.append(f"{key}:")
                fm_lines.extend(f"  - {fmt(v)}" for v in merged)

    if not changed:
        return text, False
    new_text = "\n".join(["---", *fm_lines, "---", *body_lines]) + ("\n" if had_trailing_nl else "")
    parse_yaml_subset_frontmatter(
        new_text,
        source=source,
        flat_mapping_keys=flat_keys,
        structured_mapping_keys=struct_keys,
    )
    return new_text, True


def _atomic_write_utf8(path: Path, content: str) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass  # rule0-ok: best-effort temp file cleanup while propagating original error
        raise


def _restore_backups(backups: Sequence[Tuple[Path, Optional[str]]]) -> None:
    for b_path, b_text in backups:
        try:
            if b_text is None:
                b_path.unlink(missing_ok=True)
            else:
                _atomic_write_utf8(b_path, b_text)
        except OSError:
            pass  # rule0-ok: best-effort rollback while surfacing original failure


def _resolve_nosc_ack_nodes(
    ordered_nosc: Sequence[Mapping[str, Any]],
    validated: Mapping[str, Any],
) -> Optional[List[str]]:
    if any(not f.get("targets") for f in ordered_nosc):
        return None
    nodes = validated.get("nodes") or {}
    caps = validated.get("capabilities") or {}
    decs = validated.get("decisions") or {}
    hazards = validated.get("hazards") or {}
    resolved: Set[str] = set()
    for frag in ordered_nosc:
        for tid in frag.get("targets") or ():
            if tid in nodes:
                resolved.add(tid)
            elif tid in caps:
                resolved.add(caps[tid]["owner_node"])
            elif tid in decs:
                resolved.update(caps[cid]["owner_node"] for cid in decs[tid]["capabilities"] if cid in caps)
            elif tid in hazards:
                resolved.update(hazards[tid]["affected_nodes"])
            else:
                resolved.update(
                    cap["owner_node"]
                    for cap in caps.values()
                    if tid in (cap.get("contracts") or ())
                    or any(Path(c).stem == tid for c in (cap.get("contracts") or ()))
                )
    return sorted(resolved) if resolved else None


def _defrag_result(
    *,
    ok: bool,
    dry_run: bool,
    pending_dir: str,
    errors: Sequence[str] = (),
    ordered_fragments: Sequence[str] = (),
    folded_fragments: Sequence[str] = (),
    cleared_no_spec_change: Sequence[Dict[str, Any]] = (),
    manual_review_required: Sequence[Dict[str, Any]] = (),
    updated_targets: Sequence[str] = (),
    compiled: Sequence[str] = (),
    ack_manifest: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "ok": ok,
        "dry_run": dry_run,
        "pending_dir": pending_dir,
        "errors": list(errors),
        "ordered_fragments": list(ordered_fragments),
        "folded_fragments": list(folded_fragments),
        "cleared_no_spec_change": list(cleared_no_spec_change),
        "manual_review_required": list(manual_review_required),
        "updated_targets": list(updated_targets),
        "compiled": list(compiled),
        "ack_manifest": ack_manifest,
    }


def defrag_pending_fragments_impl(
    repo_root: Path,
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    compile_index_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    base_ref: Optional[str] = None,
    dry_run: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Fold pending fragments (structured removals + appends) in Git merge order into `spec/` and recompile indexes."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)

    val_pending = validate_pending_fragments_impl(
        root,
        validate_spec_fn=validate_spec_fn,
        spec_dir=spec_dir,
        pending_dir=pending_dir,
        base_ref=base_ref,
        config=cfg,
    )
    pending_rel = val_pending["pending_dir"]
    if not val_pending["ok"]:
        return _defrag_result(ok=False, dry_run=dry_run, pending_dir=pending_rel, errors=val_pending["errors"])

    fragments: List[Dict[str, Any]] = list(val_pending["fragments"])
    if not fragments:
        return _defrag_result(ok=True, dry_run=dry_run, pending_dir=pending_rel)

    _pending_path, _pending_rel, _spec_path, spec_rel = resolve_pending_dir(root, cfg, spec_dir, pending_dir)
    nosc_frags = [f for f in fragments if f["kind"] == "no_spec_change"]
    actual_spec_sha: Optional[str] = None
    if nosc_frags:
        if base_ref is None or not str(base_ref).strip():
            nosc_paths = ", ".join(f["path"] for f in nosc_frags)
            return _defrag_result(
                ok=False,
                dry_run=dry_run,
                pending_dir=pending_rel,
                errors=[
                    f"[SpecDefrag] Cannot defrag kind='no_spec_change' fragment(s) ({nosc_paths}) without "
                    "--base-ref <ref> to verify diff_sha256; re-run with `--defrag --base-ref <ref>`"
                ],
            )
        try:
            actual_spec_sha = compute_spec_diff_sha256(
                root,
                base_ref,
                spec_dir=spec_rel,
                pending_dir=pending_rel,
                config=cfg,
            )
        except SpecGuardError as exc:
            return _defrag_result(ok=False, dry_run=dry_run, pending_dir=pending_rel, errors=[f"[SpecDefrag] {exc}"])
        sha_errors = [
            f"[SpecDefrag] {f['path']}: Stale or mismatched diff_sha256 "
            f"(fragment has {f['diff_sha256']}, expected {actual_spec_sha} against {base_ref})"
            for f in nosc_frags
            if f["diff_sha256"] != actual_spec_sha
        ]
        if sha_errors:
            return _defrag_result(ok=False, dry_run=dry_run, pending_dir=pending_rel, errors=sha_errors)

    validated = validate_spec_fn(root, spec_dir=spec_rel, config=cfg)
    registry = _build_spec_target_registry(validated)

    ordered = _order_pending_fragments(root, pending_rel, fragments)
    ordered_paths = [f["path"] for f in ordered]

    folded_fragments: List[str] = []
    cleared_no_spec_change: List[Dict[str, Any]] = []
    ordered_nosc: List[Dict[str, Any]] = []
    manual_review_required: List[Dict[str, Any]] = []
    removable_paths: List[Path] = []

    auto_foldable: List[Dict[str, Any]] = []
    for frag in ordered:
        rel = frag["path"]
        if frag["kind"] == "no_spec_change":
            ordered_nosc.append(frag)
            cleared_no_spec_change.append(
                {
                    "path": rel,
                    "source_pr": frag["source_pr"],
                    "diff_sha256": frag["diff_sha256"],
                    "rationale": frag["rationale"],
                }
            )
            removable_paths.append(Path(frag["abs_path"]))
            continue

        if frag["body"]:
            manual_review_required.append(
                {
                    "path": rel,
                    "targets": list(frag["targets"]),
                    "source_pr": frag["source_pr"],
                    "body_preview": frag["body"].splitlines()[0].strip()[:120],
                    "reason": "Fragment contains prose body edits; fold prose into target spec file(s) and remove manually before promoting.",
                }
            )
        else:
            auto_foldable.append(frag)
            folded_fragments.append(rel)
            removable_paths.append(Path(frag["abs_path"]))

    target_states, sim_errors = _simulate_merge_order_target_mutations(
        root,
        auto_foldable,
        registry,
        error_prefix="[SpecDefrag]",
    )
    if sim_errors:
        return _defrag_result(
            ok=False,
            dry_run=dry_run,
            pending_dir=pending_rel,
            errors=sim_errors,
            ordered_fragments=ordered_paths,
        )

    pending_writes: List[Tuple[Path, str, str, str]] = []
    errors: List[str] = []
    for t_rel in sorted(target_states):
        t_path, orig_text, init_lists, final_lists = target_states[t_rel]
        try:
            new_text, did_change = _rewrite_yaml_frontmatter_lists(
                orig_text,
                init_lists,
                final_lists,
                source=t_rel,
            )
            if did_change:
                pending_writes.append((t_path, t_rel, orig_text, new_text))
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[SpecDefrag] {exc}")

    if errors:
        return _defrag_result(
            ok=False,
            dry_run=dry_run,
            pending_dir=pending_rel,
            errors=errors,
            ordered_fragments=ordered_paths,
            folded_fragments=folded_fragments,
            cleared_no_spec_change=cleared_no_spec_change,
            manual_review_required=manual_review_required,
            updated_targets=[rel for _, rel, _, _ in pending_writes],
        )

    ack_rel: Optional[str] = (
        f"{spec_rel}/{SDID_ACK_FILENAME}" if (ordered_nosc and actual_spec_sha is not None) else None
    )
    compiled: List[str] = []
    if not dry_run:
        written_backups: List[Tuple[Path, Optional[str]]] = []
        try:
            for t_path, _t_rel, orig_text, new_text in pending_writes:
                _atomic_write_utf8(t_path, new_text)
                written_backups.append((t_path, orig_text))
            if ack_rel is not None and actual_spec_sha is not None:
                ack_path = resolve_inside_root(ack_rel, root, field="sdid_ack", source="defrag")
                prev_ack = ack_path.read_text(encoding="utf-8") if ack_path.is_file() else None
                combined_rat = "; ".join(dict.fromkeys(f["rationale"] for f in ordered_nosc if f.get("rationale")))
                ack_doc: Dict[str, Any] = {
                    "diff_sha256": actual_spec_sha,
                    "no_spec_change": combined_rat,
                    "rationale": combined_rat,
                    "source_fragments": [f["path"] for f in ordered_nosc],
                }
                scoped_nodes = _resolve_nosc_ack_nodes(ordered_nosc, validated)
                if scoped_nodes is not None:
                    ack_doc["nodes"] = scoped_nodes
                _atomic_write_utf8(ack_path, json.dumps(ack_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
                written_backups.append((ack_path, prev_ack))
            comp_kwargs: Dict[str, Any] = {"spec_dir": spec_rel, "config": cfg}
            if cfg.spec.ledger_paths:
                comp_kwargs["verify_ledger"] = True
            comp = compile_index_fn(root, **comp_kwargs)
            if not comp["ok"]:
                _restore_backups(written_backups)
                return _defrag_result(
                    ok=False,
                    dry_run=False,
                    pending_dir=pending_rel,
                    errors=comp["errors"],
                    ordered_fragments=ordered_paths,
                    manual_review_required=manual_review_required,
                )
            compiled = list(comp.get("written") or ())
            for rem_path in removable_paths:
                rem_path.unlink(missing_ok=True)
        except (OSError, SpecGuardError) as exc:
            _restore_backups(written_backups)
            return _defrag_result(
                ok=False,
                dry_run=False,
                pending_dir=pending_rel,
                errors=[f"[SpecDefrag] Failed writing defragged files: {exc}"],
                ordered_fragments=ordered_paths,
                manual_review_required=manual_review_required,
            )

    return _defrag_result(
        ok=dry_run or not manual_review_required,
        dry_run=dry_run,
        pending_dir=pending_rel,
        ordered_fragments=ordered_paths,
        folded_fragments=folded_fragments,
        cleared_no_spec_change=cleared_no_spec_change,
        manual_review_required=manual_review_required,
        updated_targets=[rel for _, rel, _, _ in pending_writes],
        compiled=compiled,
        ack_manifest=ack_rel,
    )


def elicit_decision_impl(
    decision_id: str,
    validated: Mapping[str, Any],
) -> Dict[str, Any]:
    """Build a structured 3-question elicitation card payload for a `pending_decision` ADR or `open_questions`."""
    clean_id = str(decision_id or "").strip()
    spec_dir = str(validated.get("spec_dir") or "spec")
    if not validated.get("ok"):
        return {
            "ok": False,
            "decision_id": clean_id,
            "spec_dir": spec_dir,
            "errors": list(validated.get("errors") or ()),
            "count": 0,
            "cards": [],
        }
    if not clean_id:
        return {
            "ok": False,
            "decision_id": "",
            "spec_dir": spec_dir,
            "errors": ["[ElicitDecision] Decision ID must be a non-empty string"],
            "count": 0,
            "cards": [],
        }

    decisions = validated.get("decisions") or {}
    if clean_id not in decisions:
        available = ", ".join(sorted(decisions)) or "none"
        return {
            "ok": False,
            "decision_id": clean_id,
            "spec_dir": spec_dir,
            "errors": [
                f"[ElicitDecision] Unknown decision ID {clean_id!r} in {spec_dir}/decisions/ (available: {available})"
            ],
            "count": 0,
            "cards": [],
        }

    dec = decisions[clean_id]
    pending_items = [
        dict(item)
        for item in (validated.get("pending_decisions") or ())
        if item.get("decision_id") == clean_id
    ]
    if not pending_items:
        return {
            "ok": False,
            "decision_id": clean_id,
            "spec_dir": spec_dir,
            "title": dec["title"],
            "status": dec["status"],
            "path": dec["path"],
            "errors": [
                f"[ElicitDecision] Decision {clean_id!r} (status={dec['status']!r}, path={dec['path']}) "
                "has no unresolved pending_decision or open_questions to elicit"
            ],
            "count": 0,
            "cards": [],
        }

    cards: List[Dict[str, Any]] = []
    for item in pending_items:
        card: Dict[str, Any] = {
            "decision_id": clean_id,
            "item_id": item["item_id"],
            "kind": item["kind"],
            "title": dec["title"],
            "status": dec["status"],
            "path": dec["path"],
            "summary": item["summary"],
            "tracking_issue": item.get("tracking_issue"),
            "capabilities": list(dec.get("capabilities") or ()),
            "questions": {
                "tradeoff_and_options": {
                    "prompt": f"Which option should resolve {item['item_id']} ({item['summary']})?",
                    "options": list(item["options"]),
                },
                "active_fail_closed_default": {
                    "prompt": (
                        "Does the active fail-closed default remain safe in code until resolution, "
                        "and is the blocking milestone still accurate?"
                    ),
                    "default_in_code": item["default_in_code"],
                    "blocking_for": item["blocking_for"],
                },
                "reopen_triggers_and_anti_specs": {
                    "prompt": (
                        "Which falsifiable reopen_triggers and rejected anti_specs must be locked upon resolution?"
                    ),
                    "current_reopen_triggers": list(dec.get("reopen_triggers") or ()),
                    "current_anti_specs": list(dec.get("anti_specs") or ()),
                },
            },
        }
        cards.append(card)

    return {
        "ok": True,
        "errors": [],
        "spec_dir": spec_dir,
        "decision_id": clean_id,
        "title": dec["title"],
        "status": dec["status"],
        "path": dec["path"],
        "capabilities": list(dec.get("capabilities") or ()),
        "count": len(cards),
        "cards": cards,
    }


def render_elicit_decision_markdown(result: Mapping[str, Any]) -> str:
    """Render a deterministic 3-question Markdown elicitation card for human alignment."""
    did = str(result.get("decision_id") or "")
    title = str(result.get("title") or "")
    path = str(result.get("path") or "")
    status = str(result.get("status") or "")
    caps = ", ".join(f"`{c}`" for c in (result.get("capabilities") or ())) or "-"
    lines: List[str] = [
        f"# ADR 3-Question Elicitation: `{did}` — {title} (`{path}`)",
        "",
        f"- **Status:** `{status}` | **Linked Capabilities:** {caps}",
    ]

    for idx, card in enumerate(result.get("cards") or (), start=1):
        q = card["questions"]
        q1 = q["tradeoff_and_options"]
        q2 = q["active_fail_closed_default"]
        q3 = q["reopen_triggers_and_anti_specs"]
        lines.extend(
            [
                "",
                f"## Item {idx}: `{card['item_id']}` (`{card['kind']}`) — {card['summary']}",
            ]
        )
        if card.get("tracking_issue"):
            lines.append(f"- **Tracking Issue:** `{card['tracking_issue']}`")

        lines.extend(
            [
                "",
                "### 1. Trade-off & Options",
                q1["prompt"],
            ]
        )
        for opt_idx, opt in enumerate(q1["options"], start=1):
            lines.append(f"- [ ] Option {opt_idx}: `{opt}`")

        lines.extend(
            [
                "",
                "### 2. Active Fail-Closed Default",
                q2["prompt"],
                f"- **`default_in_code`:** `{q2['default_in_code']}`",
                f"- **`blocking_for` milestone:** `{q2['blocking_for']}`",
                "",
                "### 3. Falsifiable `reopen_triggers` & `anti_specs` to Lock Upon Resolution",
                q3["prompt"],
                "- **Current `reopen_triggers`:**",
            ]
        )
        for trig in q3["current_reopen_triggers"]:
            lines.append(f"  - {trig}")
        lines.append("- **Current `anti_specs` (record rejected option(s) as `anti_specs` upon resolution):**")
        if q3["current_anti_specs"]:
            for anti in q3["current_anti_specs"]:
                lines.append(f"  - {anti}")
        else:
            lines.append("  - None yet (lock rejected option(s) here upon resolution)")

    return "\n".join(lines)
