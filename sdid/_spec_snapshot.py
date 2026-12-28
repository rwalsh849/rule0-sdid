"""Tamper-evident point-in-time SDID compliance snapshots and tag-verified `spec_version` checks.

Pure Python standard library; depends only on `rule0.__version__`, `rule0.config`, `rule0._spec_yaml`,
and `ledger_engine` (`rule0.ledger`, `rule0.split_audit`).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid import __version__ as RULE0_VERSION
from sdid._spec_yaml import SpecGuardError, ensure_path_inside_root, resolve_inside_root
from sdid.config import ProjectConfig, load_config

SNAPSHOT_SCHEMA_VERSION = "1.0"
SNAPSHOT_MD_FILENAME = "SDID_SNAPSHOT.md"
SNAPSHOT_JSON_FILENAME = "SDID_SNAPSHOT.json"
SNAPSHOT_CHECKSUMS_FILENAME = "SHA256SUMS.txt"
SNAPSHOT_LEDGER_FILENAME = "snapshots.jsonl"

_SPEC_TAG_PREFIX = "spec-v"
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SNAPSHOT_ARCHIVE_RE = re.compile(r"^SDID_SNAPSHOT(?:-[A-Za-z0-9_.-]+)?\.tar\.gz$")
_DEFAULT_EXCLUDED_SPEC_FILES: frozenset[str] = frozenset(
    {
        SNAPSHOT_MD_FILENAME,
        SNAPSHOT_JSON_FILENAME,
        SNAPSHOT_CHECKSUMS_FILENAME,
        SNAPSHOT_LEDGER_FILENAME,
    }
)
LEDGER_RECEIPT_ERROR_PREFIXES: Tuple[str, ...] = ("[Ledger", "[EnvProvenance", "[SplitAudit")
_GIT_TIMEOUT_SECONDS = 15.0


def _run_git(root: Path, args: Sequence[str], *, text: bool = True) -> subprocess.CompletedProcess[Any]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=text,
        check=False,
        timeout=_GIT_TIMEOUT_SECONDS,
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_semver(raw: str) -> Optional[Tuple[int, int, int, Tuple[Tuple[int, Any], ...]]]:
    """Parse SemVer into a sortable key per SemVer 2.0.0 precedence (build metadata ignored)."""
    m = SEMVER_RE.match(raw)
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    prerelease = m.group(4)
    if not prerelease:
        # Release versions sort strictly after prerelease versions of the same core tuple.
        return (major, minor, patch, ((2, 0),))
    pre_parts: List[Tuple[int, Any]] = []
    for ident in prerelease.split("."):
        if ident.isdigit():
            if len(ident) > 1 and ident.startswith("0"):
                return None
            pre_parts.append((0, int(ident)))
        else:
            pre_parts.append((1, ident))
    return (major, minor, patch, tuple(pre_parts))


def _is_excluded_spec_rel(rel: str, extra_excludes: Set[str]) -> bool:
    if rel in extra_excludes:
        return True
    if PurePosixPath(rel).name == SNAPSHOT_LEDGER_FILENAME:
        return True
    if "/" not in rel and (rel in _DEFAULT_EXCLUDED_SPEC_FILES or _SNAPSHOT_ARCHIVE_RE.match(rel)):
        return True
    return False


def _validate_git_ref_arg(ref: str) -> str:
    clean = str(ref or "").strip()
    if not clean or clean.startswith("-"):
        raise SpecGuardError(f"Invalid git ref: {ref!r}")
    return clean


def _resolve_commit_sha(root: Path, ref: str) -> str:
    clean = _validate_git_ref_arg(ref)
    try:
        proc = _run_git(root, ["rev-parse", "--verify", f"{clean}^{{commit}}"])
    except (OSError, subprocess.SubprocessError) as exc:
        raise SpecGuardError(f"Failed running git rev-parse for {clean!r}: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "unknown ref"
        raise SpecGuardError(f"Cannot resolve git ref {clean!r}: {detail}")
    sha = proc.stdout.strip().lower()
    if not _COMMIT_SHA40_RE.match(sha):
        raise SpecGuardError(f"Resolved commit SHA for {clean!r} is not a 40-char hex digest: {sha!r}")
    return sha


def _check_working_tree_dirty(root: Path) -> List[str]:
    try:
        proc = _run_git(root, ["status", "--porcelain", "--untracked-files=all"])
    except (OSError, subprocess.SubprocessError) as exc:
        raise SpecGuardError(f"Failed running git status: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "git status failed"
        raise SpecGuardError(f"Cannot determine working tree cleanliness: {detail}")
    return [line for line in proc.stdout.splitlines() if line.strip()]


def check_working_tree_dirty(root: Path) -> List[str]:
    return _check_working_tree_dirty(root)


def resolve_commit_sha(root: Path, ref: str) -> str:
    return _resolve_commit_sha(root, ref)


def _tags_at_commit(root: Path, commit_sha: str) -> List[str]:
    try:
        proc = _run_git(root, ["tag", "--points-at", commit_sha])
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())


def _select_primary_tag(tags: Sequence[str]) -> Optional[str]:
    if not tags:
        return None
    spec_tags = sorted(t for t in tags if t.startswith(_SPEC_TAG_PREFIX))
    if spec_tags:
        return spec_tags[0]
    return sorted(tags)[0]


def _inspect_tag_type(root: Path, tag_name: str) -> str:
    """Return 'signed', 'annotated', or 'lightweight' for an existing Git tag."""
    try:
        cat_type = _run_git(root, ["cat-file", "-t", f"refs/tags/{tag_name}"])
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if cat_type.returncode != 0:
        return "unknown"
    obj_type = cat_type.stdout.strip()
    if obj_type == "commit":
        return "lightweight"
    if obj_type != "tag":
        return obj_type or "unknown"
    try:
        cat_body = _run_git(root, ["cat-file", "tag", f"refs/tags/{tag_name}"])
    except (OSError, subprocess.SubprocessError):
        return "annotated"
    if cat_body.returncode == 0 and "-----BEGIN PGP SIGNATURE-----" in cat_body.stdout:
        return "signed"
    if cat_body.returncode == 0 and "-----BEGIN SSH SIGNATURE-----" in cat_body.stdout:
        return "signed"
    return "annotated"


def _list_spec_tags(root: Path) -> List[Tuple[str, str, Tuple[int, int, int, Tuple[Tuple[int, Any], ...]]]]:
    """Return all valid SemVer `spec-v*` tags sorted ascending by SemVer precedence."""
    try:
        proc = _run_git(root, ["tag", "-l", f"{_SPEC_TAG_PREFIX}*"])
    except (OSError, subprocess.SubprocessError) as exc:
        raise SpecGuardError(f"Failed listing spec-v* tags: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "git tag failed"
        raise SpecGuardError(f"Failed listing spec-v* tags: {detail}")
    parsed: List[Tuple[str, str, Tuple[int, int, int, Tuple[Tuple[int, Any], ...]]]] = []
    for raw_line in proc.stdout.splitlines():
        tag = raw_line.strip()
        if not tag.startswith(_SPEC_TAG_PREFIX):
            continue
        ver_str = tag[len(_SPEC_TAG_PREFIX) :]
        key = parse_semver(ver_str)
        if key is not None:
            parsed.append((tag, ver_str, key))
    parsed.sort(key=lambda item: (item[2], item[0]))
    return parsed


def _compute_digest_from_inventory(inventory: Sequence[Mapping[str, Any]]) -> str:
    sorted_items = sorted(inventory, key=lambda item: str(item["path"]))
    payload = "".join(f"{item['sha256']}  {item['path']}\n" for item in sorted_items)
    return _sha256_bytes(payload.encode("utf-8"))


def _collect_spec_inventory_from_dir(
    root: Path,
    spec_rel: str,
    *,
    extra_excludes: Optional[Set[str]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, bytes]]:
    excludes = extra_excludes if extra_excludes is not None else set()
    spec_path = resolve_inside_root(spec_rel, root, field="spec_dir", source="snapshot")
    if not spec_path.is_dir():
        raise SpecGuardError(f"Spec directory does not exist: {spec_rel}")
    spec_resolved = spec_path.resolve()

    inventory: List[Dict[str, Any]] = []
    file_bytes_map: Dict[str, bytes] = {}
    for cur_dir, dirnames, filenames in os.walk(spec_resolved, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur_path = Path(cur_dir)
        for fname in filenames:
            candidate = cur_path / fname
            resolved_file, _ = ensure_path_inside_root(candidate, root, source=f"{spec_rel}/{fname}")
            if not resolved_file.is_file():
                continue
            rel = resolved_file.relative_to(spec_resolved).as_posix()
            if _is_excluded_spec_rel(rel, excludes):
                continue
            data = resolved_file.read_bytes()
            inventory.append(
                {
                    "path": rel,
                    "sha256": _sha256_bytes(data),
                    "size_bytes": len(data),
                }
            )
            file_bytes_map[rel] = data
    inventory.sort(key=lambda item: item["path"])
    return inventory, file_bytes_map


def _collect_spec_inventory_from_git_ref(
    root: Path,
    ref: str,
    spec_rel: str,
    *,
    extra_excludes: Optional[Set[str]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, bytes]]:
    """Read committed `spec/` blobs straight from Git object storage (zero temp dirs, zero timestamps)."""
    excludes = extra_excludes if extra_excludes is not None else set()
    commit_sha = _resolve_commit_sha(root, ref)
    norm_spec = spec_rel.strip("/").replace("\\", "/")
    if not norm_spec or ".." in PurePosixPath(norm_spec).parts:
        raise SpecGuardError(f"Invalid spec_dir relative path: {spec_rel!r}")
    prefix = f"{norm_spec}/"

    ls_proc = _run_git(root, ["ls-tree", "-r", "-z", commit_sha, "--", norm_spec])
    if ls_proc.returncode != 0:
        detail = ls_proc.stderr.strip() or ls_proc.stdout.strip() or "git ls-tree failed"
        raise SpecGuardError(f"Failed reading spec tree at {ref!r}: {detail}")

    entries: List[Tuple[str, str]] = []
    for raw_entry in ls_proc.stdout.split("\0"):
        if not raw_entry:
            continue
        meta, _, path_str = raw_entry.partition("\t")
        parts = meta.split()
        if len(parts) != 3 or parts[1] != "blob":
            continue
        obj_sha = parts[2]
        if not path_str.startswith(prefix):
            continue
        rel = path_str[len(prefix) :]
        if _is_excluded_spec_rel(rel, excludes):
            continue
        entries.append((rel, obj_sha))

    entries.sort(key=lambda item: item[0])
    if not entries:
        return [], {}

    batch_input = "".join(f"{obj_sha}\n" for _, obj_sha in entries).encode("ascii")
    try:
        cat_proc = subprocess.run(
            ["git", "-C", str(root), "cat-file", "--batch"],
            input=batch_input,
            capture_output=True,
            check=False,
            timeout=_GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SpecGuardError(f"Failed reading git blobs at {ref!r}: {exc}") from exc
    if cat_proc.returncode != 0:
        detail = cat_proc.stderr.decode("utf-8", errors="replace").strip() or "git cat-file failed"
        raise SpecGuardError(f"Failed reading git blobs at {ref!r}: {detail}")

    buf = cat_proc.stdout
    pos = 0
    inventory: List[Dict[str, Any]] = []
    file_bytes_map: Dict[str, bytes] = {}
    for rel, expected_sha in entries:
        nl_idx = buf.find(b"\n", pos)
        if nl_idx == -1:
            raise SpecGuardError(f"Unexpected EOF from git cat-file for {rel!r} at {ref!r}")
        header = buf[pos:nl_idx].decode("ascii", errors="replace").split()
        if len(header) != 3 or header[0] != expected_sha or header[1] != "blob":
            raise SpecGuardError(f"Unexpected git cat-file header for {rel!r}: {header!r}")
        size = int(header[2])
        start = nl_idx + 1
        end = start + size
        if end >= len(buf) or buf[end : end + 1] != b"\n":
            raise SpecGuardError(f"Truncated git cat-file payload for {rel!r} at {ref!r}")
        data = buf[start:end]
        pos = end + 1
        inventory.append(
            {
                "path": rel,
                "sha256": _sha256_bytes(data),
                "size_bytes": len(data),
            }
        )
        file_bytes_map[rel] = data
    return inventory, file_bytes_map


def compute_spec_tree_sha256(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    ref: Optional[str] = None,
    extra_excludes: Optional[Set[str]] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Compute canonical `spec_tree_sha256` and sorted file inventory for `spec/`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    if ref is not None:
        inventory, file_bytes = _collect_spec_inventory_from_git_ref(
            root, ref, eff_spec_dir, extra_excludes=extra_excludes
        )
    else:
        inventory, file_bytes = _collect_spec_inventory_from_dir(
            root, eff_spec_dir, extra_excludes=extra_excludes
        )
    digest = _compute_digest_from_inventory(inventory)
    return {
        "spec_dir": eff_spec_dir.strip("/").replace("\\", "/"),
        "spec_tree_sha256": digest,
        "file_count": len(inventory),
        "files": inventory,
        "_bytes": file_bytes,
    }


def _read_system_graph_metadata(
    root: Path,
    spec_rel: str,
    *,
    ref: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """Return `(spec_version, schema_version)` from `system_graph.json` at working tree or git ref."""
    graph_rel = f"{spec_rel.strip('/')}/architecture/system_graph.json"
    if ref is not None:
        commit_sha = _resolve_commit_sha(root, ref)
        proc = _run_git(root, ["show", f"{commit_sha}:{graph_rel}"])
        if proc.returncode != 0:
            raise SpecGuardError(f"Missing or unreadable {graph_rel} at {ref!r}")
        raw_text = proc.stdout
    else:
        graph_path = resolve_inside_root(graph_rel, root, field="system_graph", source="spec_version")
        if not graph_path.is_file():
            raise SpecGuardError(f"Missing required file {graph_rel}")
        raw_text = graph_path.read_text(encoding="utf-8")

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise SpecGuardError(f"Invalid JSON in {graph_rel}: {exc}") from exc
    if not isinstance(payload, dict):
        raise SpecGuardError(f"{graph_rel} must be a JSON object")

    raw_schema_ver = payload.get("schema_version")
    schema_version = raw_schema_ver.strip() if isinstance(raw_schema_ver, str) and raw_schema_ver.strip() else None

    if "spec_version" not in payload or payload["spec_version"] is None:
        return None, schema_version
    raw_spec_ver = payload["spec_version"]
    if not isinstance(raw_spec_ver, str) or not raw_spec_ver.strip():
        raise SpecGuardError(f"{graph_rel}: 'spec_version' must be a non-empty SemVer string")
    spec_ver = raw_spec_ver.strip()
    if parse_semver(spec_ver) is None:
        raise SpecGuardError(f"{graph_rel}: 'spec_version' {spec_ver!r} is not valid SemVer (expected X.Y.Z)")
    return spec_ver, schema_version


def verify_spec_version(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    ref: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    extra_excludes: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Fail-closed verification of optional `spec_version` against `spec-v*` Git tags."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = (spec_dir if spec_dir is not None else cfg.spec.spec_dir).strip("/").replace("\\", "/")

    errors: List[str] = []
    try:
        spec_version, graph_schema_version = _read_system_graph_metadata(root, eff_spec_dir, ref=ref)
        cur_tree = compute_spec_tree_sha256(
            root, spec_dir=eff_spec_dir, ref=ref, extra_excludes=extra_excludes, config=cfg
        )
        spec_tags = _list_spec_tags(root)
    except SpecGuardError as exc:
        return {
            "ok": False,
            "status": "error",
            "spec_version": None,
            "system_graph_schema_version": None,
            "spec_tree_sha256": None,
            "matched_tag": None,
            "tag_type": None,
            "latest_tag": None,
            "latest_tag_spec_tree_sha256": None,
            "errors": [f"[SpecVersion] {exc}"],
        }

    cur_sha = cur_tree["spec_tree_sha256"]
    tags_by_name = {tag: (ver, key) for tag, ver, key in spec_tags}
    latest_tag: Optional[str] = spec_tags[-1][0] if spec_tags else None
    latest_ver_key = spec_tags[-1][2] if spec_tags else None
    latest_tag_sha: Optional[str] = None
    if latest_tag is not None:
        try:
            latest_tag_sha = compute_spec_tree_sha256(
                root, spec_dir=eff_spec_dir, ref=latest_tag, extra_excludes=extra_excludes, config=cfg
            )["spec_tree_sha256"]
        except SpecGuardError as exc:
            errors.append(f"[SpecVersion] Failed computing spec_tree_sha256 for tag {latest_tag!r}: {exc}")
            return {
                "ok": False,
                "status": "error",
                "spec_version": spec_version,
                "system_graph_schema_version": graph_schema_version,
                "spec_tree_sha256": cur_sha,
                "matched_tag": None,
                "tag_type": None,
                "latest_tag": latest_tag,
                "latest_tag_spec_tree_sha256": None,
                "errors": errors,
            }

    matched_tag: Optional[str] = None
    tag_type: Optional[str] = None
    status = "none"

    if spec_version is not None:
        expected_tag = f"{_SPEC_TAG_PREFIX}{spec_version}"
        declared_key = parse_semver(spec_version)
        if expected_tag in tags_by_name:
            if expected_tag == latest_tag:
                tag_sha = latest_tag_sha
            else:
                try:
                    tag_sha = compute_spec_tree_sha256(
                        root, spec_dir=eff_spec_dir, ref=expected_tag, extra_excludes=extra_excludes, config=cfg
                    )["spec_tree_sha256"]
                except SpecGuardError as exc:
                    errors.append(f"[SpecVersion] Failed computing spec_tree_sha256 for tag {expected_tag!r}: {exc}")
                    return {
                        "ok": False,
                        "status": "error",
                        "spec_version": spec_version,
                        "system_graph_schema_version": graph_schema_version,
                        "spec_tree_sha256": cur_sha,
                        "matched_tag": None,
                        "tag_type": None,
                        "latest_tag": latest_tag,
                        "latest_tag_spec_tree_sha256": latest_tag_sha,
                        "errors": errors,
                    }
            tag_type = _inspect_tag_type(root, expected_tag)
            if cur_sha != tag_sha:
                status = "drifted"
                errors.append(
                    f"[SpecVersionDrift] spec_version {spec_version!r} matches existing tag {expected_tag!r} "
                    f"(spec_tree_sha256={tag_sha[:12]}), but current spec_tree_sha256 is {cur_sha[:12]}. "
                    f"Bump spec_version in {eff_spec_dir}/architecture/system_graph.json before exporting/releasing."
                )
            else:
                matched_tag = expected_tag
                status = "matches_tag"
        elif latest_tag is not None and latest_ver_key is not None and declared_key is not None:
            if declared_key <= latest_ver_key:
                status = "regressed_or_unbumped"
                errors.append(
                    f"[SpecVersionDrift] spec_version {spec_version!r} is not greater than latest tag "
                    f"{latest_tag!r} (spec_tree_sha256={latest_tag_sha[:12] if latest_tag_sha else 'unknown'}). "
                    f"Bump spec_version strictly above {spec_tags[-1][1]!r}."
                )
            else:
                status = "bumped_untagged"
        else:
            status = "untagged_initial"
    elif latest_tag is not None and latest_tag_sha is not None:
        if cur_sha != latest_tag_sha:
            status = "drifted_unversioned"
            errors.append(
                f"[SpecVersionDrift] spec_tree_sha256 ({cur_sha[:12]}) drifted from latest tag {latest_tag!r} "
                f"({latest_tag_sha[:12]}) without declaring/bumping spec_version in "
                f"{eff_spec_dir}/architecture/system_graph.json."
            )
        else:
            matched_tag = latest_tag
            tag_type = _inspect_tag_type(root, latest_tag)
            status = "matches_latest_tag"

    return {
        "ok": not errors,
        "status": status,
        "spec_version": spec_version,
        "system_graph_schema_version": graph_schema_version,
        "spec_tree_sha256": cur_sha,
        "matched_tag": matched_tag,
        "tag_type": tag_type,
        "latest_tag": latest_tag,
        "latest_tag_spec_tree_sha256": latest_tag_sha,
        "errors": errors,
    }


def _validate_git_tree_relpath(raw_rel: str, commit_sha: str) -> str:
    if not raw_rel or raw_rel.startswith("/") or "\\" in raw_rel or "\x00" in raw_rel:
        raise SpecGuardError(f"Unsafe path in git tree at {commit_sha}: {raw_rel!r}")
    parts = PurePosixPath(raw_rel).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise SpecGuardError(f"Path escape in git tree entry at {commit_sha}: {raw_rel!r}")
    return "/".join(parts)


def _materialize_git_tree(root: Path, commit_sha: str, dest: Path) -> None:
    """Materialize a committed Git tree via `git ls-tree -r -z` + `git cat-file --batch`.

    Immune to `.gitattributes` `export-ignore`/`export-subst` rules. Regular files are written
    before symlinks so no parent directory can redirect writes outside `dest`, and any symlink
    escaping `dest` (directly or via chained symlinks) fails closed.
    """
    try:
        ls_proc = _run_git(root, ["ls-tree", "-r", "-z", commit_sha], text=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SpecGuardError(f"Failed running git ls-tree for {commit_sha}: {exc}") from exc
    if ls_proc.returncode != 0:
        detail = ls_proc.stderr.decode("utf-8", errors="replace").strip() or "git ls-tree failed"
        raise SpecGuardError(f"Failed running git ls-tree for {commit_sha}: {detail}")

    dest_resolved = dest.resolve()
    blob_entries: List[Tuple[str, str, str]] = []  # (mode, rel_path, obj_sha)
    submodule_dirs: List[str] = []

    for raw_entry in ls_proc.stdout.split(b"\0"):
        if not raw_entry:
            continue
        meta_bytes, sep, path_bytes = raw_entry.partition(b"\t")
        if not sep:
            raise SpecGuardError(f"Malformed git ls-tree entry for {commit_sha}")
        try:
            meta_str = meta_bytes.decode("ascii")
            raw_rel = path_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SpecGuardError(f"Non-UTF-8 path in git tree at {commit_sha}: {exc}") from exc
        parts = meta_str.split()
        if len(parts) != 3:
            raise SpecGuardError(f"Malformed git ls-tree metadata for {raw_rel!r}: {meta_str!r}")
        mode, obj_type, obj_sha = parts
        rel_path = _validate_git_tree_relpath(raw_rel, commit_sha)
        if mode == "160000" or obj_type == "commit":
            submodule_dirs.append(rel_path)
            continue
        if obj_type != "blob":
            continue
        if mode not in ("100644", "100755", "120000"):
            raise SpecGuardError(f"Unsupported git tree entry mode {mode!r} for {rel_path!r} at {commit_sha}")
        blob_entries.append((mode, rel_path, obj_sha))

    for sub_rel in submodule_dirs:
        sub_target = (dest_resolved / sub_rel).resolve()
        if not sub_target.is_relative_to(dest_resolved):
            raise SpecGuardError(f"Path escape in git submodule entry: {sub_rel!r}")
        sub_target.mkdir(parents=True, exist_ok=True)

    if not blob_entries:
        return

    batch_input = "".join(f"{obj_sha}\n" for _, _, obj_sha in blob_entries).encode("ascii")
    try:
        cat_proc = subprocess.run(
            ["git", "-C", str(root), "cat-file", "--batch"],
            input=batch_input,
            capture_output=True,
            check=False,
            timeout=_GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SpecGuardError(f"Failed reading git blobs for {commit_sha}: {exc}") from exc
    if cat_proc.returncode != 0:
        detail = cat_proc.stderr.decode("utf-8", errors="replace").strip() or "git cat-file failed"
        raise SpecGuardError(f"Failed reading git blobs for {commit_sha}: {detail}")

    buf = cat_proc.stdout
    pos = 0
    regular_files: List[Tuple[str, str, bytes]] = []
    symlinks: List[Tuple[str, bytes]] = []
    for mode, rel_path, expected_sha in blob_entries:
        nl_idx = buf.find(b"\n", pos)
        if nl_idx == -1:
            raise SpecGuardError(f"Unexpected EOF from git cat-file for {rel_path!r} at {commit_sha}")
        header = buf[pos:nl_idx].decode("ascii", errors="replace").split()
        if len(header) != 3 or header[0] != expected_sha or header[1] != "blob":
            raise SpecGuardError(f"Unexpected git cat-file header for {rel_path!r}: {header!r}")
        size = int(header[2])
        start = nl_idx + 1
        end = start + size
        if end >= len(buf) or buf[end : end + 1] != b"\n":
            raise SpecGuardError(f"Truncated git cat-file payload for {rel_path!r} at {commit_sha}")
        data = buf[start:end]
        pos = end + 1
        if mode == "120000":
            symlinks.append((rel_path, data))
        else:
            regular_files.append((mode, rel_path, data))

    for mode, rel_path, data in regular_files:
        target = (dest_resolved / rel_path).resolve()
        if not target.is_relative_to(dest_resolved):
            raise SpecGuardError(f"Path escape in git tree entry: {rel_path!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if mode == "100755":
            target.chmod(0o755)

    created_links: List[Tuple[str, str, Path]] = []
    for rel_path, data in symlinks:
        try:
            link_target_str = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SpecGuardError(f"Non-UTF-8 symlink target for {rel_path!r} at {commit_sha}: {exc}") from exc
        if not link_target_str or "\x00" in link_target_str:
            raise SpecGuardError(f"Invalid symlink target for {rel_path!r} at {commit_sha}")
        if os.path.isabs(link_target_str) or PurePosixPath(link_target_str).is_absolute():
            raise SpecGuardError(f"Link escape in git tree entry: {rel_path!r} -> {link_target_str!r}")
        link_path = dest_resolved / rel_path
        parent_resolved = link_path.parent.resolve()
        if not parent_resolved.is_relative_to(dest_resolved):
            raise SpecGuardError(f"Link parent escape in git tree entry: {rel_path!r}")
        resolved_target = (parent_resolved / link_target_str).resolve()
        if not resolved_target.is_relative_to(dest_resolved):
            raise SpecGuardError(f"Link escape in git tree entry: {rel_path!r} -> {link_target_str!r}")
        link_path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(link_target_str, link_path)
        created_links.append((rel_path, link_target_str, link_path))

    for rel_path, link_target_str, link_path in created_links:
        if not link_path.resolve().is_relative_to(dest_resolved):
            raise SpecGuardError(f"Chained link escape in git tree entry: {rel_path!r} -> {link_target_str!r}")


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
    except Exception:  # rule0-ok: clean up temp file before propagating original write error
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass  # rule0-ok: best-effort cleanup while re-raising original error
        raise


def _build_deterministic_tar_gz(
    snapshot_json_bytes: bytes,
    snapshot_md_bytes: bytes,
    spec_file_bytes: Mapping[str, bytes],
    *,
    spec_dir: str = "spec",
) -> bytes:
    """Create a byte-deterministic `.tar.gz` bundle (mtime=0, uid/gid=0, sorted paths)."""
    norm_spec_dir = spec_dir.strip("/").replace("\\", "/") or "spec"
    raw_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            entries: List[Tuple[str, bytes]] = [
                (SNAPSHOT_JSON_FILENAME, snapshot_json_bytes),
                (SNAPSHOT_MD_FILENAME, snapshot_md_bytes),
            ]
            for rel, data in spec_file_bytes.items():
                entries.append((f"{norm_spec_dir}/{rel}", data))
            entries.sort(key=lambda item: item[0])
            for arcname, data in entries:
                info = tarfile.TarInfo(name=arcname)
                info.size = len(data)
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(data))
    return raw_buf.getvalue()


def _validate_snapshot_ledger_row(row: Any, *, line_no: int, path: Path) -> Dict[str, Any]:
    if not isinstance(row, dict):
        raise SpecGuardError(f"[SnapshotLedger] {path}:{line_no}: entry must be a JSON object")
    required = ("schema_version", "certified", "validation_ok", "spec_tree_sha256", "git_commit_sha", "rule0_version")
    missing = [k for k in required if k not in row]
    if missing:
        raise SpecGuardError(f"[SnapshotLedger] {path}:{line_no}: missing required key(s) {missing}")
    if row.get("schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise SpecGuardError(
            f"[SnapshotLedger] {path}:{line_no}: 'schema_version' must equal {SNAPSHOT_SCHEMA_VERSION!r}, "
            f"got {row.get('schema_version')!r}"
        )
    if row.get("certified") is not True:
        raise SpecGuardError(f"[SnapshotLedger] {path}:{line_no}: 'certified' must be true")
    if row.get("validation_ok") is not True:
        raise SpecGuardError(f"[SnapshotLedger] {path}:{line_no}: 'validation_ok' must be true")
    if not isinstance(row["spec_tree_sha256"], str) or not _SHA256_HEX_RE.match(row["spec_tree_sha256"]):
        raise SpecGuardError(f"[SnapshotLedger] {path}:{line_no}: invalid 'spec_tree_sha256'")
    if not isinstance(row["git_commit_sha"], str) or not _COMMIT_SHA40_RE.match(row["git_commit_sha"]):
        raise SpecGuardError(f"[SnapshotLedger] {path}:{line_no}: invalid 'git_commit_sha'")
    if not isinstance(row["rule0_version"], str) or not row["rule0_version"].strip():
        raise SpecGuardError(f"[SnapshotLedger] {path}:{line_no}: 'rule0_version' must be a non-empty string")
    return row


def verify_snapshot_ledger(ledger_path: Path) -> Dict[str, Any]:
    """Validate an append-only `snapshots.jsonl` compliance ledger fail-closed."""
    path = Path(ledger_path)
    if not path.is_file():
        return {"ok": False, "entries": [], "count": 0, "errors": [f"[SnapshotLedger] Missing ledger file: {path}"]}
    entries: List[Dict[str, Any]] = []
    errors: List[str] = []
    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        return {"ok": False, "entries": [], "count": 0, "errors": [f"[SnapshotLedger] Failed reading {path}: {exc}"]}
    for line_no, line in enumerate(raw_lines, start=1):
        if not line.strip():
            errors.append(f"[SnapshotLedger] {path}:{line_no}: blank line is forbidden in JSONL ledger")
            continue
        try:
            obj = json.loads(
                line,
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"non-finite constant {c}")),
            )
            entries.append(_validate_snapshot_ledger_row(obj, line_no=line_no, path=path))
        except (json.JSONDecodeError, ValueError, SpecGuardError) as exc:
            errors.append(str(exc))
    return {"ok": not errors, "entries": entries, "count": len(entries), "errors": errors}


def validate_snapshot_ledger_if_present(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> None:
    """When `<spec_dir>/snapshots.jsonl` exists on disk, validate it fail-closed via `verify_snapshot_ledger`."""
    candidate = spec_path / SNAPSHOT_LEDGER_FILENAME
    if not (candidate.exists() or candidate.is_symlink()):
        return
    try:
        resolved_sl, _ = ensure_path_inside_root(
            candidate, repo_root, source=f"{spec_rel}/{SNAPSHOT_LEDGER_FILENAME}"
        )
    except SpecGuardError as exc:
        errors.append(f"[SnapshotLedger] {exc}")
        return
    if not resolved_sl.is_file():
        errors.append(f"[SnapshotLedger] Expected regular file at {spec_rel}/{SNAPSHOT_LEDGER_FILENAME}")
        return
    res = verify_snapshot_ledger(resolved_sl)
    if not res["ok"]:
        errors.extend(res["errors"])


def load_ledger_outcomes(
    ledger_files: Sequence[Path],
    errors: List[str],
    *,
    cfg: ProjectConfig,
    calibration_out: Optional[Dict[str, Set[str]]] = None,
) -> Dict[str, Set[str]]:
    """Verify JSONL experiment ledgers fail-closed (unique run_ids, status, calibration_status, split_audit, env_provenance, P/R/F1)."""
    from sdid.ledger import (
        VALID_RUN_STATUSES,
        audit_ledger_split_provenance,
        check_metrics_prf1_consistency,
        check_row_env_provenance,
        load_ledger_entries,
        validate_ledger_row_calibration_status,
        validate_ledger_row_status,
    )
    from sdid.split_audit import verify_hard_negative_audit_block, verify_split_audit_block

    lcfg = cfg.ledger
    outcomes: Dict[str, Set[str]] = {}
    for lp in ledger_files:
        if not lp.is_file():
            errors.append(f"[Ledger] Ledger file does not exist: {lp}")
            continue
        try:
            rows = load_ledger_entries(lp)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            errors.append(f"[Ledger] Failed reading ledger {lp}: {exc}")
            continue
        seen_in_file: Set[str] = set()
        for idx, row in enumerate(rows, start=1):
            rid = str(row["run_id"]).strip()
            row_label = f"{lp.name} Row {idx} ({rid})"
            if rid in seen_in_file:
                errors.append(f"[LedgerDuplicateRunId] {row_label}: duplicate run_id {rid!r}")
            seen_in_file.add(rid)
            status_val, status_issues = validate_ledger_row_status(
                row,
                row_label=row_label,
                valid_statuses=VALID_RUN_STATUSES,
            )
            errors.extend(status_issues)
            cal_val, cal_issues = validate_ledger_row_calibration_status(row, row_label=row_label)
            errors.extend(cal_issues)
            if calibration_out is not None and cal_val:
                calibration_out.setdefault(rid, set()).add(cal_val)
            bucket = outcomes.setdefault(rid, set())
            if status_val:
                bucket.add(status_val)
            if "split_audit" in row and row["split_audit"] is not None:
                sa = row["split_audit"]
                sa_ctx = f"{row_label} split_audit"
                require_sa_verified = status_val == "promoted"
                if not require_sa_verified and isinstance(sa, dict) and sa.get("audit_sha256") is None:
                    errors.append(f"[SplitAuditInvalid] {sa_ctx}: missing required 'audit_sha256'")
                errors.extend(verify_split_audit_block(sa, require_verified=require_sa_verified, context=sa_ctx))
            if "hard_negative_audit" in row and row["hard_negative_audit"] is not None:
                hna = row["hard_negative_audit"]
                hna_ctx = f"{row_label} hard_negative_audit"
                require_hna_verified = status_val == "promoted"
                if not require_hna_verified and isinstance(hna, dict) and hna.get("audit_sha256") is None:
                    errors.append(f"[HardNegativeAuditInvalid] {hna_ctx}: missing required 'audit_sha256'")
                errors.extend(verify_hard_negative_audit_block(hna, require_verified=require_hna_verified, context=hna_ctx))
            errors.extend(
                check_row_env_provenance(
                    row,
                    status=status_val,
                    row_label=row_label,
                    require_env_provenance_for_promoted=lcfg.require_env_provenance_for_promoted,
                    forbid_dirty_tree_for_promoted=lcfg.forbid_dirty_tree_for_promoted,
                    legacy_run_ids=lcfg.env_provenance_legacy_run_ids,
                    dirty_tree_legacy_run_ids=lcfg.forbid_dirty_tree_legacy_run_ids,
                    required_phases=lcfg.env_provenance_required_phases,
                    exempt_phases=lcfg.env_provenance_exempt_phases,
                    required_run_kinds=lcfg.env_provenance_required_run_kinds,
                    exempt_run_kinds=lcfg.env_provenance_exempt_run_kinds,
                )
            )
            if lcfg.check_prf1_consistency:
                errors.extend(
                    check_metrics_prf1_consistency(
                        row.get("metrics"),
                        run_id=rid,
                        row_label=row_label,
                    )
                )
        if lcfg.require_split_audit_for_promoted:
            try:
                sa_viols = audit_ledger_split_provenance(
                    lp,
                    legacy_run_ids=lcfg.split_audit_legacy_run_ids,
                    required_phases=lcfg.split_audit_required_phases,
                    exempt_phases=lcfg.split_audit_exempt_phases,
                    required_run_kinds=lcfg.split_audit_required_run_kinds,
                    exempt_run_kinds=lcfg.split_audit_exempt_run_kinds,
                )
                for sv in sa_viols:
                    if sv not in errors:
                        errors.append(sv)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                errors.append(f"[Ledger] Failed auditing split_audit provenance on {lp}: {exc}")
    return outcomes


def _append_snapshot_ledger(ledger_path: Path, snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    if not snapshot.get("certified"):
        return {
            "ok": False,
            "appended": False,
            "duplicate": False,
            "path": str(ledger_path),
            "errors": ["[SpecSnapshotUncertified] Refusing to append uncertified snapshot to compliance ledger"],
        }
    existing_entries: List[Dict[str, Any]] = []
    existing_lines: List[str] = []
    if ledger_path.exists():
        check = verify_snapshot_ledger(ledger_path)
        if not check["ok"]:
            return {
                "ok": False,
                "appended": False,
                "duplicate": False,
                "path": str(ledger_path),
                "errors": check["errors"],
            }
        existing_entries = check["entries"]
        existing_lines = ledger_path.read_text(encoding="utf-8").splitlines()

    prov = snapshot["provenance"]
    entry = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "certified": True,
        "spec_dir": snapshot["spec_dir"],
        "spec_tree_sha256": snapshot["spec_tree_sha256"],
        "spec_version": snapshot["spec_version"],
        "git_commit_sha": prov["git_commit_sha"],
        "git_tag": prov["git_tag"],
        "rule0_version": prov["rule0_version"],
        "file_count": snapshot["file_count"],
        "validation_ok": bool(snapshot["validation_receipt"]["ok"]),
    }
    identity = (
        entry["git_commit_sha"],
        entry["spec_tree_sha256"],
        entry["spec_version"],
        entry["rule0_version"],
    )
    for prior in existing_entries:
        prior_id = (
            prior.get("git_commit_sha"),
            prior.get("spec_tree_sha256"),
            prior.get("spec_version"),
            prior.get("rule0_version"),
        )
        if prior_id == identity:
            return {"ok": True, "appended": False, "duplicate": True, "path": str(ledger_path), "entry": entry, "errors": []}

    new_line = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    full_bytes = ("\n".join([*existing_lines, new_line]) + "\n").encode("utf-8")
    _atomic_write_bytes(ledger_path, full_bytes)
    return {"ok": True, "appended": True, "duplicate": False, "path": str(ledger_path), "entry": entry, "errors": []}


def render_snapshot_markdown(snapshot: Mapping[str, Any]) -> str:
    """Render deterministic human-readable `SDID_SNAPSHOT.md`."""
    prov = snapshot["provenance"]
    receipt = snapshot["validation_receipt"]
    status_badge = "CERTIFIED" if snapshot["certified"] else "UNCERTIFIED"
    spec_ver_display = f"`{snapshot['spec_version']}`" if snapshot["spec_version"] else "_none_"
    tag_display = f"`{prov['git_tag']}`" if prov["git_tag"] else "_none_"
    tag_type_display = f"`{prov['tag_type']}`" if prov.get("tag_type") else "_n/a_"
    lines: List[str] = [
        f"# SDID Compliance Snapshot ({status_badge})",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| `certified` | `{str(bool(snapshot['certified'])).lower()}` |",
        f"| `dirty` | `{str(bool(snapshot['dirty'])).lower()}` |",
        f"| `spec_dir` | `{snapshot['spec_dir']}` |",
        f"| `spec_tree_sha256` | `{snapshot['spec_tree_sha256']}` |",
        f"| `spec_version` | {spec_ver_display} |",
        f"| `git_commit_sha` | `{prov['git_commit_sha']}` |",
        f"| `git_tag` | {tag_display} |",
        f"| `tag_type` | {tag_type_display} |",
        f"| `rule0_version` | `{prov['rule0_version']}` |",
        f"| `schema_version` | `{prov['schema_version']}` |",
        f"| `file_count` | `{snapshot['file_count']}` |",
        "",
        "## Validation Receipt",
        "",
        "| Check | Status | Details |",
        "| :--- | :--- | :--- |",
    ]
    for check_name in (
        "check",
        "check_index_fresh",
        "check_graph_imports",
        "check_module_coverage",
        "verify_ledger",
        "fail_on_pending_fragments",
        "spec_version_check",
    ):
        info = receipt.get(check_name) or {}
        if info.get("status") == "skipped":
            st = "SKIPPED"
            detail = str(info.get("reason") or "not applicable")
        elif info.get("ok"):
            st = "PASS"
            detail = str(info.get("status") or "ok")
        else:
            st = "FAIL"
            errs = info.get("errors") or info.get("violations") or []
            detail = "; ".join(str(e) for e in errs) or "failed"
        safe_detail = detail.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{check_name}` | `{st}` | {safe_detail} |")

    lines.extend(
        [
            "",
            "## File Inventory (Sorted SHA-256)",
            "",
            "| Path | Size (Bytes) | SHA-256 |",
            "| :--- | ---: | :--- |",
        ]
    )
    for item in snapshot["files"]:
        lines.append(f"| `{item['path']}` | {item['size_bytes']} | `{item['sha256']}` |")
    lines.append("")
    return "\n".join(lines)


def _run_validation_receipt(
    effective_root: Path,
    orig_root: Path,
    *,
    eff_spec_dir: str,
    hazards_dir: Optional[str],
    ledger_paths: Sequence[Path | str],
    verify_ledger: bool,
    pending_dir: Optional[str],
    ver_check: Mapping[str, Any],
    eff_cfg: ProjectConfig,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    check_index_fresh_fn: Callable[..., Dict[str, Any]],
    audit_graph_imports_fn: Callable[..., List[str]],
    audit_module_coverage_fn: Callable[..., List[str]],
    check_no_pending_fragments_fn: Callable[..., List[str]],
) -> Tuple[Dict[str, Any], List[str]]:
    errors: List[str] = []
    default_ledger = effective_root / eff_cfg.ledger.default_ledger_relpath
    should_verify_ledger = bool(verify_ledger or ledger_paths or eff_cfg.spec.ledger_paths or default_ledger.is_file())
    if should_verify_ledger:
        check_res = validate_spec_fn(
            effective_root,
            spec_dir=eff_spec_dir,
            hazards_dir=hazards_dir,
            ledger_paths=ledger_paths,
            verify_ledger=True if (verify_ledger or not ledger_paths) else False,
            config=eff_cfg,
        )
        ledger_errs = [
            e for e in check_res.get("errors", []) if str(e).startswith(LEDGER_RECEIPT_ERROR_PREFIXES)
        ]
        verify_ledger_receipt: Dict[str, Any] = {
            "ok": not ledger_errs,
            "status": "passed" if not ledger_errs else "failed",
            "errors": ledger_errs,
        }
    else:
        check_res = validate_spec_fn(
            effective_root,
            spec_dir=eff_spec_dir,
            hazards_dir=hazards_dir,
            config=eff_cfg,
        )
        verify_ledger_receipt = {
            "ok": True,
            "status": "skipped",
            "reason": "no ledger configured or present",
            "errors": [],
        }
    errors.extend(check_res.get("errors", []))

    fresh_res = check_index_fresh_fn(
        effective_root,
        spec_dir=eff_spec_dir,
        hazards_dir=hazards_dir,
        ledger_paths=ledger_paths,
        verify_ledger=bool(should_verify_ledger and (verify_ledger or not ledger_paths)),
        config=eff_cfg,
    )
    errors.extend(fresh_res.get("errors", []))

    imp_violations = audit_graph_imports_fn(effective_root, spec_dir=eff_spec_dir, config=eff_cfg)
    errors.extend(imp_violations)

    cov_violations = audit_module_coverage_fn(effective_root, spec_dir=eff_spec_dir, config=eff_cfg)
    errors.extend(cov_violations)

    pending_violations = check_no_pending_fragments_fn(
        effective_root, spec_dir=eff_spec_dir, pending_dir=pending_dir, config=eff_cfg
    )
    errors.extend(pending_violations)

    errors.extend(ver_check.get("errors", []))

    receipt_ok = (
        bool(check_res.get("ok"))
        and bool(fresh_res.get("ok"))
        and not imp_violations
        and not cov_violations
        and bool(verify_ledger_receipt["ok"])
        and not pending_violations
        and bool(ver_check.get("ok"))
    )
    receipt: Dict[str, Any] = {
        "ok": receipt_ok,
        "check": {
            "ok": bool(check_res.get("ok")),
            "counts": {
                "nodes": len(check_res.get("nodes", {})),
                "schemas": len(check_res.get("schemas", {})),
                "capabilities": len(check_res.get("capabilities", {})),
                "decisions": len(check_res.get("decisions", {})),
                "contracts": len(check_res.get("contracts", [])),
                "hazards": len(check_res.get("hazards", {})),
                "pending_decisions": len(check_res.get("pending_decisions", [])),
            },
            "errors": list(check_res.get("errors", [])),
        },
        "check_index_fresh": {
            "ok": bool(fresh_res.get("ok")),
            "stale_files": list(fresh_res.get("stale_files", [])),
            "errors": list(fresh_res.get("errors", [])),
        },
        "check_graph_imports": {
            "ok": not imp_violations,
            "violations": list(imp_violations),
        },
        "check_module_coverage": {
            "ok": not cov_violations,
            "violations": list(cov_violations),
        },
        "verify_ledger": verify_ledger_receipt,
        "fail_on_pending_fragments": {
            "ok": not pending_violations,
            "violations": list(pending_violations),
        },
        "spec_version_check": {
            "ok": bool(ver_check.get("ok")),
            "status": ver_check.get("status"),
            "matched_tag": ver_check.get("matched_tag"),
            "latest_tag": ver_check.get("latest_tag"),
            "errors": list(ver_check.get("errors", [])),
        },
    }
    return receipt, errors


def _resolve_custom_ledger_exclude(root: Path, eff_spec_dir: str, snapshot_ledger: Optional[str]) -> Tuple[Optional[Path], Set[str]]:
    extra_excludes: Set[str] = set()
    if snapshot_ledger is None:
        return None, extra_excludes
    spec_root = (root / eff_spec_dir).resolve()
    if snapshot_ledger == "":
        ledger_path = spec_root / SNAPSHOT_LEDGER_FILENAME
    else:
        cand = Path(snapshot_ledger)
        ledger_path = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
    if ledger_path.is_relative_to(spec_root):
        extra_excludes.add(ledger_path.relative_to(spec_root).as_posix())
    return ledger_path, extra_excludes


def export_sdid_snapshot(
    repo_root: Path,
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    check_index_fresh_fn: Callable[..., Dict[str, Any]],
    audit_graph_imports_fn: Callable[..., List[str]],
    audit_module_coverage_fn: Callable[..., List[str]],
    check_no_pending_fragments_fn: Callable[..., List[str]],
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    output_dir: Optional[Path | str] = None,
    ref: Optional[str] = None,
    allow_dirty: bool = False,
    snapshot_archive: Optional[str] = None,
    snapshot_ledger: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Export deterministic `SDID_SNAPSHOT.md` + `SDID_SNAPSHOT.json` (plus optional bundle & ledger)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = (spec_dir if spec_dir is not None else cfg.spec.spec_dir).strip("/").replace("\\", "/")
    out_dir = Path(output_dir).resolve() if output_dir is not None else root
    ledger_out_path, extra_excludes = _resolve_custom_ledger_exclude(root, eff_spec_dir, snapshot_ledger)

    dirty = False
    dirty_lines: List[str] = []
    if ref is None:
        try:
            dirty_lines = _check_working_tree_dirty(root)
            commit_sha = _resolve_commit_sha(root, "HEAD")
        except SpecGuardError as exc:
            return {"ok": False, "certified": False, "dirty": False, "errors": [f"[SpecSnapshot] {exc}"], "written": []}
        if dirty_lines:
            dirty = True
            if not allow_dirty:
                sample = ", ".join(dirty_lines[:5])
                suffix = f" (+{len(dirty_lines) - 5} more)" if len(dirty_lines) > 5 else ""
                return {
                    "ok": False,
                    "certified": False,
                    "dirty": True,
                    "errors": [
                        f"[SpecSnapshotDirtyTree] Refusing to certify compliance snapshot from dirty working tree: "
                        f"{sample}{suffix}. Commit/stash changes, pass --ref <sha|tag>, or pass --allow-dirty "
                        f"to emit an uncertified snapshot."
                    ],
                    "written": [],
                }
    else:
        try:
            commit_sha = _resolve_commit_sha(root, ref)
        except SpecGuardError as exc:
            return {"ok": False, "certified": False, "dirty": False, "errors": [f"[SpecSnapshot] {exc}"], "written": []}

    tags_at_ref = _tags_at_commit(root, commit_sha)
    primary_tag = _select_primary_tag(tags_at_ref)
    tag_type = _inspect_tag_type(root, primary_tag) if primary_tag else None

    try:
        tree_info = compute_spec_tree_sha256(
            root, spec_dir=eff_spec_dir, ref=ref, extra_excludes=extra_excludes, config=cfg
        )
    except SpecGuardError as exc:
        return {"ok": False, "certified": False, "dirty": dirty, "errors": [f"[SpecSnapshot] {exc}"], "written": []}

    ver_check = verify_spec_version(
        root, spec_dir=eff_spec_dir, ref=ref, config=cfg, extra_excludes=extra_excludes
    )

    if ref is not None:
        with tempfile.TemporaryDirectory(prefix="rule0-snapshot-") as td:
            tmp_root = Path(td)
            try:
                _materialize_git_tree(root, commit_sha, tmp_root)
            except SpecGuardError as exc:
                return {"ok": False, "certified": False, "dirty": False, "errors": [f"[SpecSnapshot] {exc}"], "written": []}
            eff_cfg = load_config(tmp_root) if (tmp_root / ".agents" / "rule0.json").is_file() or (tmp_root / ".rule0.json").is_file() else cfg
            receipt, receipt_errors = _run_validation_receipt(
                tmp_root,
                root,
                eff_spec_dir=eff_spec_dir,
                hazards_dir=hazards_dir,
                ledger_paths=ledger_paths,
                verify_ledger=verify_ledger,
                pending_dir=pending_dir,
                ver_check=ver_check,
                eff_cfg=eff_cfg,
                validate_spec_fn=validate_spec_fn,
                check_index_fresh_fn=check_index_fresh_fn,
                audit_graph_imports_fn=audit_graph_imports_fn,
                audit_module_coverage_fn=audit_module_coverage_fn,
                check_no_pending_fragments_fn=check_no_pending_fragments_fn,
            )
    else:
        receipt, receipt_errors = _run_validation_receipt(
            root,
            root,
            eff_spec_dir=eff_spec_dir,
            hazards_dir=hazards_dir,
            ledger_paths=ledger_paths,
            verify_ledger=verify_ledger,
            pending_dir=pending_dir,
            ver_check=ver_check,
            eff_cfg=cfg,
            validate_spec_fn=validate_spec_fn,
            check_index_fresh_fn=check_index_fresh_fn,
            audit_graph_imports_fn=audit_graph_imports_fn,
            audit_module_coverage_fn=audit_module_coverage_fn,
            check_no_pending_fragments_fn=check_no_pending_fragments_fn,
        )

    certified = bool(receipt["ok"]) and not dirty
    snapshot_payload: Dict[str, Any] = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "certified": certified,
        "dirty": dirty,
        "spec_dir": tree_info["spec_dir"],
        "spec_tree_sha256": tree_info["spec_tree_sha256"],
        "spec_version": ver_check.get("spec_version"),
        "provenance": {
            "git_commit_sha": commit_sha,
            "git_tag": primary_tag,
            "git_tags": tags_at_ref,
            "rule0_version": RULE0_VERSION,
            "schema_version": SNAPSHOT_SCHEMA_VERSION,
            "system_graph_schema_version": ver_check.get("system_graph_schema_version"),
            "tag_type": tag_type,
        },
        "validation_receipt": receipt,
        "file_count": tree_info["file_count"],
        "files": tree_info["files"],
    }

    if not receipt["ok"]:
        return {
            "ok": False,
            "certified": False,
            "dirty": dirty,
            "snapshot": snapshot_payload,
            "errors": receipt_errors,
            "written": [],
        }

    json_bytes = (json.dumps(snapshot_payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    md_bytes = render_snapshot_markdown(snapshot_payload).encode("utf-8")

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / SNAPSHOT_JSON_FILENAME
    md_path = out_dir / SNAPSHOT_MD_FILENAME
    _atomic_write_bytes(json_path, json_bytes)
    _atomic_write_bytes(md_path, md_bytes)
    written: List[str] = [str(md_path), str(json_path)]

    archive_info: Optional[Dict[str, Any]] = None
    if snapshot_archive is not None:
        if snapshot_archive == "":
            archive_path = out_dir / f"SDID_SNAPSHOT-{tree_info['spec_tree_sha256'][:12]}.tar.gz"
        else:
            cand = Path(snapshot_archive)
            archive_path = cand.resolve() if cand.is_absolute() else (Path.cwd() / cand).resolve()
        tar_gz_bytes = _build_deterministic_tar_gz(
            json_bytes, md_bytes, tree_info["_bytes"], spec_dir=tree_info["spec_dir"]
        )
        _atomic_write_bytes(archive_path, tar_gz_bytes)
        sums_path = archive_path.parent / SNAPSHOT_CHECKSUMS_FILENAME
        sums_dir = sums_path.parent.resolve()

        def _rel_checksum_target(target: Path) -> str:
            try:
                return os.path.relpath(target.resolve(), sums_dir).replace("\\", "/")
            except ValueError:
                return target.resolve().as_posix()

        checksum_entries = [
            (_rel_checksum_target(json_path), _sha256_bytes(json_bytes)),
            (_rel_checksum_target(md_path), _sha256_bytes(md_bytes)),
            (_rel_checksum_target(archive_path), _sha256_bytes(tar_gz_bytes)),
        ]
        checksum_entries.sort(key=lambda item: item[0])
        sums_bytes = "".join(f"{sha}  {name}\n" for name, sha in checksum_entries).encode("utf-8")
        _atomic_write_bytes(sums_path, sums_bytes)
        written.extend([str(archive_path), str(sums_path)])
        archive_info = {
            "archive_path": str(archive_path),
            "checksums_path": str(sums_path),
            "archive_sha256": _sha256_bytes(tar_gz_bytes),
        }

    ledger_info: Optional[Dict[str, Any]] = None
    ledger_errors: List[str] = []
    if ledger_out_path is not None:
        ledger_info = _append_snapshot_ledger(ledger_out_path, snapshot_payload)
        if not ledger_info["ok"]:
            ledger_errors.extend(ledger_info["errors"])
        elif ledger_info.get("appended"):
            written.append(str(ledger_out_path))

    result: Dict[str, Any] = {
        "ok": not ledger_errors,
        "certified": certified,
        "dirty": dirty,
        "snapshot": snapshot_payload,
        "written": written,
        "errors": ledger_errors,
    }
    if archive_info is not None:
        result["archive"] = archive_info
    if ledger_info is not None:
        result["ledger"] = ledger_info
    return result


def add_snapshot_args(parser: argparse.ArgumentParser) -> None:
    """Register snapshot & tag-verified `spec_version` CLI flags on `rule0/spec.py`."""
    parser.add_argument(
        "--verify-spec-version",
        action="store_true",
        help="Verify optional spec_version in system_graph.json against spec-v* Git tags fail-closed",
    )
    parser.add_argument(
        "--export-snapshot",
        action="store_true",
        help="Export deterministic SDID_SNAPSHOT.md and SDID_SNAPSHOT.json with validation receipt and provenance",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=None,
        help="Output directory for --export-snapshot (default: --repo-root)",
    )
    parser.add_argument(
        "--ref",
        type=str,
        default=None,
        help="Committed Git SHA or tag to verify/export via git tree objects instead of the working tree",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow --export-snapshot or --export-assurance-brief from a dirty working tree (marks certified=false, dirty=true)",
    )
    parser.add_argument(
        "--snapshot-archive",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="With --export-snapshot, also write a deterministic .tar.gz bundle and SHA256SUMS.txt",
    )
    parser.add_argument(
        "--snapshot-ledger",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="With --export-snapshot, append certified snapshot digest to snapshots.jsonl (default: <spec_dir>/snapshots.jsonl)",
    )
    parser.add_argument(
        "--verify-snapshot-ledger",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="Verify append-only snapshots.jsonl compliance ledger fail-closed (default: <spec_dir>/snapshots.jsonl)",
    )


def validate_snapshot_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.output_dir is not None and not args.export_snapshot:
        parser.error("--output-dir requires --export-snapshot")
    if args.allow_dirty and not (
        args.export_snapshot
        or getattr(args, "export_assurance_brief", False)
        or getattr(args, "export_base_spec", False)
    ):
        parser.error("--allow-dirty requires --export-snapshot, --export-assurance-brief, or --export-base-spec")
    if args.snapshot_archive is not None and not args.export_snapshot:
        parser.error("--snapshot-archive requires --export-snapshot")
    if args.snapshot_ledger is not None and not args.export_snapshot:
        parser.error("--snapshot-ledger requires --export-snapshot")
    if args.ref is not None and not (args.export_snapshot or args.verify_spec_version):
        parser.error("--ref requires --export-snapshot or --verify-spec-version")


def handle_snapshot_cli(
    args: argparse.Namespace,
    root: Path,
    eff_spec_dir: str,
    cfg: ProjectConfig,
    json_payload: Dict[str, Any],
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    check_index_fresh_fn: Callable[..., Dict[str, Any]],
    audit_graph_imports_fn: Callable[..., List[str]],
    audit_module_coverage_fn: Callable[..., List[str]],
    check_no_pending_fragments_fn: Callable[..., List[str]],
) -> int:
    exit_code = 0
    if args.verify_spec_version:
        ver_res = verify_spec_version(root, spec_dir=eff_spec_dir, ref=args.ref, config=cfg)
        if not ver_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["verify_spec_version"] = ver_res
        elif ver_res["ok"]:
            ver_label = ver_res["spec_version"] or "(none)"
            tag_label = ver_res["matched_tag"] or ver_res["latest_tag"] or "(no spec-v* tag)"
            print(
                f"OK: spec_version={ver_label} status={ver_res['status']} "
                f"spec_tree_sha256={ver_res['spec_tree_sha256'][:12]} tag={tag_label}"
            )
        else:
            for err in ver_res["errors"]:
                print(f"SPEC VIOLATION: {err}")

    if args.export_snapshot:
        snap_res = export_sdid_snapshot(
            root,
            validate_spec_fn=validate_spec_fn,
            check_index_fresh_fn=check_index_fresh_fn,
            audit_graph_imports_fn=audit_graph_imports_fn,
            audit_module_coverage_fn=audit_module_coverage_fn,
            check_no_pending_fragments_fn=check_no_pending_fragments_fn,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            pending_dir=args.pending_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            output_dir=args.output_dir,
            ref=args.ref,
            allow_dirty=args.allow_dirty,
            snapshot_archive=args.snapshot_archive,
            snapshot_ledger=args.snapshot_ledger,
            config=cfg,
        )
        if not snap_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["export_snapshot"] = snap_res
        elif snap_res["ok"]:
            snap = snap_res["snapshot"]
            cert = "CERTIFIED" if snap["certified"] else "UNCERTIFIED (dirty)"
            print(
                f"SNAPSHOT {cert}: spec_tree_sha256={snap['spec_tree_sha256'][:12]} "
                f"commit={snap['provenance']['git_commit_sha'][:12]} "
                f"written={', '.join(snap_res['written'])}"
            )
        else:
            for err in snap_res["errors"]:
                print(f"SPEC VIOLATION: {err}")

    if args.verify_snapshot_ledger is not None:
        if args.verify_snapshot_ledger == "":
            sl_path = (root / eff_spec_dir / SNAPSHOT_LEDGER_FILENAME).resolve()
        else:
            cand = Path(args.verify_snapshot_ledger)
            sl_path = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
        sl_res = verify_snapshot_ledger(sl_path)
        if not sl_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["verify_snapshot_ledger"] = sl_res
        elif sl_res["ok"]:
            print(f"OK: {sl_res['count']} certified snapshot ledger entries verified in {sl_path}")
        else:
            for err in sl_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
    return exit_code
