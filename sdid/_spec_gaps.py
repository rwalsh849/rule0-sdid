"""Design-First Q&A, opt-in local metadata-only Spec-Gap telemetry, and prose hygiene (`#63`).

Pure-stdlib helpers owned by `spec_engine`. All telemetry is strictly opt-in (`spec.spec_gap_telemetry: true`),
local-only under `<common_gitdir>/rule0_spec_gaps.jsonl`, metadata-only (zero file contents, zero code snippets,
zero raw prompts, zero secrets, zero absolute paths), and strictly non-blocking in read-tool hooks.
"""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import sys
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

try:
    import fcntl as _fcntl
except ImportError:  # Windows
    _fcntl = None  # type: ignore[assignment]

from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, load_config, resolve_prose_code_ref_hygiene_policy

SPEC_GAP_LOG_FILENAME = "rule0_spec_gaps.jsonl"
SPEC_LOOKUP_STATE_PREFIX = "rule0_spec_lookup_"
SESSION_ID_ENV_VARS: Tuple[str, ...] = (
    "RULE0_SESSION_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "CLAUDE_SESSION_ID",
)
DEFAULT_READ_BEFORE_SPEC_COOLDOWN_SECONDS: float = 300.0
READ_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "read",
        "read_file",
        "view_file",
        "grep",
        "grep_search",
        "glob",
        "find_by_name",
        "list_dir",
        "view_file_outline",
        "view_code_item",
    }
)
_READ_PATH_ARG_KEYS: Tuple[str, ...] = (
    "file_path",
    "Path",
    "path",
    "TargetFile",
    "target_file",
    "AbsolutePath",
    "SearchPath",
    "DirectoryPath",
    "SearchDirectory",
)
_QUERY_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]+")
_HEX_OR_SECRET_RE = re.compile(
    r"^(?:[0-9a-f]{20,}|(?:sk|ghp|gho|ghu|ghs|github_pat|glpat|xox[a-z]|akia|aws|bearer)[-_A-Za-z0-9]+)$",
    re.IGNORECASE,
)
_CODE_REF_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.(?:py|ts|tsx|js|jsx|go|rs|java|kt|cpp|cc|c|h|hpp|rb|cs|swift))(?![A-Za-z0-9_.-])"
)
_CODE_REF_GLOB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])("
    r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.*-]+)+\.(?:py|ts|tsx|js|jsx|go|rs|java|kt|cpp|cc|c|h|hpp|rb|cs|swift)"
    r"|[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/\*\*?(?!/)"
    r")(?![A-Za-z0-9_.-])"
)
_SAFE_ACK_NODE_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_PROSE_HYGIENE_TARGETS: Tuple[Tuple[str, str], ...] = (
    ("capabilities", "CAP-"),
    ("decisions", "DEC-"),
    ("hazards", "HAZ-"),
)
_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")
_SHELL_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\|)\s*")


def resolve_session_id(explicit: Optional[str] = None) -> str:
    """Resolve exact session/conversation ID from explicit `--session-id` or harness env vars."""
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    for env_key in SESSION_ID_ENV_VARS:
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    return ""


def safe_finite_float(raw: Any) -> Optional[float]:
    """Convert ``raw`` to a finite float or return ``None`` without raising on bool/NaN/Inf/huge ints."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    try:
        val = float(raw)
    except OverflowError:
        return None
    if not math.isfinite(val):
        return None
    return val


def _is_symlink_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
    except (OSError, ValueError):
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _resolve_common_git_dir(repo_root: Path) -> Optional[Path]:
    root = Path(repo_root).resolve()
    dot_git = root / ".git"
    git_dir: Optional[Path] = None
    if dot_git.is_dir() and not _is_symlink_or_junction(dot_git):
        git_dir = dot_git
    elif dot_git.is_file() and not _is_symlink_or_junction(dot_git):
        try:
            first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
        except (OSError, IndexError):
            return None
        if first.startswith("gitdir:"):
            raw = first[len("gitdir:") :].strip()
            if "\x00" in raw:
                return None
            cand = Path(raw)
            resolved = cand.resolve() if cand.is_absolute() else (dot_git.parent / cand).resolve()
            if resolved.is_dir():
                git_dir = resolved
    if git_dir is None:
        return None
    commondir = git_dir / "commondir"
    if commondir.is_file() and not _is_symlink_or_junction(commondir):
        try:
            raw_common = commondir.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            raw_common = ""
        if raw_common and "\x00" not in raw_common:
            cand = Path(raw_common)
            resolved = cand.resolve() if cand.is_absolute() else (git_dir / cand).resolve()
            if resolved.is_dir():
                return resolved
    return git_dir


def resolve_spec_gap_log_path(repo_root: Path) -> Optional[Path]:
    """Return `<common_gitdir>/rule0_spec_gaps.jsonl` or None when not a Git repo or symlinked."""
    common_git = _resolve_common_git_dir(repo_root)
    if common_git is None:
        return None
    target = common_git / SPEC_GAP_LOG_FILENAME
    if _is_symlink_or_junction(target):
        return None
    return target


def _session_digest(conversation_id: str) -> str:
    return hashlib.sha256(
        (str(conversation_id or "").strip() or "default").encode("utf-8", errors="surrogatepass")
    ).hexdigest()[:16]


def _resolve_conv_lookup_state_path(repo_root: Path, conversation_id: str) -> Optional[Path]:
    conv = str(conversation_id or "").strip()
    if not conv:
        return None
    common_git = _resolve_common_git_dir(repo_root)
    if common_git is None:
        return None
    target = common_git / f"{SPEC_LOOKUP_STATE_PREFIX}{_session_digest(conv)}.json"
    return None if _is_symlink_or_junction(target) else target


def _resolve_artifact_lookup_state_path(artifact_dir: Optional[str]) -> Optional[Path]:
    if not isinstance(artifact_dir, str) or not artifact_dir.strip():
        return None
    cleaned_art = artifact_dir.strip()
    if "\x00" in cleaned_art:
        return None
    try:
        raw_base = Path(cleaned_art)
        if _is_symlink_or_junction(raw_base):
            return None
        base_dir = raw_base.resolve()
        scratch_raw = base_dir / "scratch"
        if _is_symlink_or_junction(scratch_raw):
            return None
        scratch_raw.mkdir(parents=True, exist_ok=True)
        scratch_dir = scratch_raw.resolve()
    except (OSError, ValueError):
        return None
    if not scratch_dir.is_relative_to(base_dir):
        return None
    target = scratch_dir / f"{SPEC_LOOKUP_STATE_PREFIX}state.json"
    return None if _is_symlink_or_junction(target) else target


def _resolve_lookup_state_paths(
    repo_root: Path,
    *,
    conversation_id: str = "",
    artifact_dir: Optional[str] = None,
) -> List[Path]:
    """Return all session-scoped state paths applicable to this exact conversation/session."""
    paths: List[Path] = []
    conv_path = _resolve_conv_lookup_state_path(repo_root, conversation_id)
    if conv_path is not None:
        paths.append(conv_path)
    art_path = _resolve_artifact_lookup_state_path(artifact_dir)
    if art_path is not None and art_path not in paths:
        paths.append(art_path)
    return paths


def _resolve_cooldown_state_path(
    repo_root: Path,
    *,
    conversation_id: str = "",
    artifact_dir: Optional[str] = None,
) -> Optional[Path]:
    """Return primary state path for per-session cooldown tracking."""
    session_paths = _resolve_lookup_state_paths(
        repo_root, conversation_id=conversation_id, artifact_dir=artifact_dir
    )
    if session_paths:
        return session_paths[0]
    common_git = _resolve_common_git_dir(repo_root)
    if common_git is None:
        return None
    target = common_git / f"{SPEC_LOOKUP_STATE_PREFIX}{_session_digest('')}.json"
    return None if _is_symlink_or_junction(target) else target


@contextmanager
def _lock_state_file(state_path: Path) -> Iterator[None]:
    """Best-effort advisory lock around read-modify-write of per-session lookup state."""
    if _fcntl is None:
        yield
        return
    lock_path = state_path.with_name(f"{state_path.name}.lock")
    if _is_symlink_or_junction(lock_path):
        yield
        return
    fd: Optional[int] = None
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lock_path), flags, 0o600)
        _fcntl.flock(fd, _fcntl.LOCK_EX)
    except OSError:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            fd = None
    try:
        yield
    finally:
        if fd is not None:
            try:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def _has_pre_edit_context_receipt(
    repo_root: Path,
    *,
    conversation_id: str = "",
    artifact_dir: Optional[str] = None,
) -> bool:
    """Return True if this exact session already holds a pre-edit `--context-for` receipt."""
    session_candidates: List[Path] = []
    if isinstance(artifact_dir, str) and artifact_dir.strip() and "\x00" not in artifact_dir:
        try:
            raw_base = Path(artifact_dir.strip())
            if not _is_symlink_or_junction(raw_base):
                base_dir = raw_base.resolve()
                scratch_dir = base_dir / "scratch"
                if not _is_symlink_or_junction(scratch_dir):
                    session_candidates.append(scratch_dir / "rule0_context_receipts.json")
        except (OSError, ValueError):
            pass
    common_git = _resolve_common_git_dir(repo_root)
    if common_git is not None and conversation_id.strip():
        session_candidates.append(common_git / f"rule0_context_receipts_{_session_digest(conversation_id)}.json")
    for cand in session_candidates:
        if cand.is_file() and not _is_symlink_or_junction(cand):
            return True
    return False


def scrub_query_terms(raw_text: str, *, max_terms: int = 6) -> List[str]:
    """Extract compact, secret- and path-scrubbed metadata tokens from a query or topic string."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return []
    # Strip path-like segments, key=value assignments, and URLs before tokenizing
    cleaned = re.sub(r"https?://\S+", " ", raw_text)
    cleaned = re.sub(r"(?:[A-Za-z]:)?(?:[\\/][A-Za-z0-9_.-]+){2,}", " ", cleaned)
    cleaned = re.sub(r"\b[A-Za-z0-9_.-]+=\S+", " ", cleaned)
    out: List[str] = []
    seen: Set[str] = set()
    for match in _QUERY_TOKEN_RE.finditer(cleaned):
        tok = match.group(0).lower()
        if len(tok) < 2 or len(tok) > 32 or _HEX_OR_SECRET_RE.match(tok):
            continue
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
            if len(out) >= max(1, int(max_terms)):
                break
    return out


def _match_glob(rel_posix: str, pattern: str) -> bool:
    import fnmatch

    norm_rel = rel_posix.replace("\\", "/").removeprefix("./").strip("/")
    norm_pat = pattern.replace("\\", "/").removeprefix("./").strip("/")
    if not norm_rel or not norm_pat:
        return False
    if fnmatch.fnmatchcase(norm_rel, norm_pat):
        return True
    if norm_pat.startswith("**/") and fnmatch.fnmatchcase(norm_rel, norm_pat[3:]):
        return True
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        if norm_rel == prefix or norm_rel.startswith(prefix + "/"):
            return True
    return False


def _load_graph_node_globs(
    repo_root: Path,
    config: ProjectConfig,
    *,
    spec_dir: Optional[str] = None,
) -> List[Tuple[str, Tuple[str, ...]]]:
    root = Path(repo_root).resolve()
    eff_spec_dir = spec_dir if spec_dir is not None else config.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="spec_gaps")
    except SpecGuardError:
        return []
    graph_file = spec_path / "architecture" / "system_graph.json"
    if not graph_file.is_file() or _is_symlink_or_junction(graph_file):
        return []
    try:
        doc = json.loads(graph_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring unreadable system_graph.json in spec_gaps: {exc}\n")
        return []
    if not isinstance(doc, Mapping) or not isinstance(doc.get("nodes"), list):
        return []
    out: List[Tuple[str, Tuple[str, ...]]] = []
    for node in doc["nodes"]:
        if not isinstance(node, Mapping):
            continue
        nid = str(node.get("id") or "").strip()
        globs = tuple(
            str(g).strip() for g in (node.get("module_globs") or ()) if isinstance(g, str) and str(g).strip()
        )
        if nid and globs:
            out.append((nid, globs))
    return out


def _normalize_rel_path(repo_root: Path, raw_path: str, *, base_dir: Optional[Path] = None) -> Optional[str]:
    cleaned = str(raw_path or "").strip().strip("`'\"")
    if not cleaned or "\x00" in cleaned:
        return None
    root_res = Path(repo_root).resolve()
    base = Path(base_dir).resolve() if base_dir is not None else root_res
    cand = Path(cleaned)
    try:
        resolved = cand.resolve() if cand.is_absolute() else (base / cand).resolve()
        return resolved.relative_to(root_res).as_posix()
    except (OSError, ValueError):
        return None


def map_files_to_graph_nodes(
    repo_root: Path,
    config: ProjectConfig,
    files: Sequence[str],
    *,
    base_dir: Optional[Path] = None,
) -> List[str]:
    """Map repo-relative or absolute paths under ``repo_root`` to deduplicated `NODE-*` IDs."""
    node_globs = _load_graph_node_globs(repo_root, config)
    if not node_globs:
        return []
    matched: List[str] = []
    seen: Set[str] = set()
    for raw in files:
        rel = _normalize_rel_path(repo_root, raw, base_dir=base_dir)
        if not rel:
            continue
        for nid, globs in node_globs:
            if nid not in seen and any(_match_glob(rel, pat) for pat in globs):
                seen.add(nid)
                matched.append(nid)
    return matched


def is_spec_gap_telemetry_disabled() -> bool:
    """Return True when ``RULE0_DISABLE_TELEMETRY=1`` explicitly suppresses telemetry writes."""
    return os.environ.get("RULE0_DISABLE_TELEMETRY") == "1"


def append_spec_gap_event(
    repo_root: Path,
    *,
    kind: str,
    node_id: Optional[str] = None,
    query_terms: Sequence[str] = (),
    top_score: Optional[float] = None,
    file_count: int = 0,
    tool: Optional[str] = None,
    now: Optional[datetime] = None,
) -> bool:
    """Append one metadata-only JSONL record to `<common_gitdir>/rule0_spec_gaps.jsonl`."""
    if is_spec_gap_telemetry_disabled():
        return False
    log_path = resolve_spec_gap_log_path(repo_root)
    if log_path is None:
        return False
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    score_val = safe_finite_float(top_score) if top_score is not None else None
    record: Dict[str, Any] = {
        "ts": ref_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": str(kind).strip(),
        "node_id": str(node_id).strip() if isinstance(node_id, str) and node_id.strip() else None,
        "query_terms": [str(t).strip().lower() for t in query_terms if isinstance(t, str) and t.strip()][:8],
        "top_score": round(score_val, 4) if score_val is not None else None,
        "file_count": max(0, int(file_count)) if not isinstance(file_count, bool) else 0,
        "tool": str(tool).strip().lower() if isinstance(tool, str) and tool.strip() else None,
    }
    line = json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(log_path), flags, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError as exc:
        sys.stderr.write(f"WARNING: failed writing spec-gap telemetry {log_path}: {exc}\n")
        return False
    return True


def _load_lookup_state(state_path: Path) -> Dict[str, Any]:
    empty_state: Dict[str, Any] = {
        "has_lookup": False,
        "last_lookup_ts": 0.0,
        "advised_nodes": {},
        "looked_up_nodes": [],
        "fallback_logged_nodes": {},
    }
    if not state_path.is_file() or _is_symlink_or_junction(state_path):
        return empty_state
    try:
        doc = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring corrupt spec lookup state {state_path}: {exc}\n")
        return empty_state
    if not isinstance(doc, Mapping):
        return empty_state
    raw_adv = doc.get("advised_nodes")
    advised: Dict[str, float] = {}
    if isinstance(raw_adv, Mapping):
        for k, v in raw_adv.items():
            fv = safe_finite_float(v)
            if isinstance(k, str) and k.strip() and fv is not None:
                advised[k.strip()] = fv
    raw_fb = doc.get("fallback_logged_nodes")
    fb_logged: Dict[str, float] = {}
    if isinstance(raw_fb, Mapping):
        for k, v in raw_fb.items():
            fv = safe_finite_float(v)
            if isinstance(k, str) and k.strip() and fv is not None:
                fb_logged[k.strip()] = fv
    raw_nodes = doc.get("looked_up_nodes")
    looked_up: List[str] = []
    if isinstance(raw_nodes, list):
        seen_n: Set[str] = set()
        for item in raw_nodes:
            if isinstance(item, str) and item.strip() and item.strip() not in seen_n:
                seen_n.add(item.strip())
                looked_up.append(item.strip())
    last_ts = safe_finite_float(doc.get("last_lookup_ts")) or 0.0
    return {
        "has_lookup": bool(doc.get("has_lookup", False)),
        "last_lookup_ts": last_ts,
        "advised_nodes": advised,
        "looked_up_nodes": looked_up,
        "fallback_logged_nodes": fb_logged,
    }


def _save_lookup_state(state_path: Path, state: Mapping[str, Any]) -> None:
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = state_path.with_name(f"{state_path.name}.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(dict(state), separators=(",", ":"), allow_nan=False), encoding="utf-8")
        os.replace(tmp, state_path)
    except OSError as exc:
        sys.stderr.write(f"WARNING: failed writing spec lookup state {state_path}: {exc}\n")


def _mark_session_lookup(
    repo_root: Path,
    *,
    conversation_id: str,
    artifact_dir: Optional[str],
    now_ts: float,
    node_ids: Sequence[str] = (),
) -> bool:
    """Stamp `has_lookup=True` (and optional looked-up node IDs) strictly on this session's state file(s)."""
    state_paths = _resolve_lookup_state_paths(
        repo_root, conversation_id=conversation_id, artifact_dir=artifact_dir
    )
    if not state_paths:
        return False
    clean_nodes = [str(n).strip() for n in node_ids if isinstance(n, str) and str(n).strip()]
    newly_marked = False
    for state_path in state_paths:
        with _lock_state_file(state_path):
            state = _load_lookup_state(state_path)
            if not state.get("has_lookup"):
                newly_marked = True
            state["has_lookup"] = True
            state["last_lookup_ts"] = now_ts
            if clean_nodes:
                existing_nodes = list(state.get("looked_up_nodes") or ())
                seen_n = set(existing_nodes)
                for nid in clean_nodes:
                    if nid not in seen_n:
                        seen_n.add(nid)
                        existing_nodes.append(nid)
                state["looked_up_nodes"] = existing_nodes
            _save_lookup_state(state_path, state)
    return newly_marked


def _get_session_lookup_info(
    repo_root: Path,
    *,
    conversation_id: str,
    artifact_dir: Optional[str],
) -> Tuple[bool, Set[str]]:
    has_lookup = False
    looked_up: Set[str] = set()
    for state_path in _resolve_lookup_state_paths(
        repo_root, conversation_id=conversation_id, artifact_dir=artifact_dir
    ):
        st = _load_lookup_state(state_path)
        if st.get("has_lookup"):
            has_lookup = True
        looked_up.update(str(n) for n in (st.get("looked_up_nodes") or ()) if isinstance(n, str) and n)
    return has_lookup, looked_up


def _has_session_lookup(
    repo_root: Path,
    *,
    conversation_id: str,
    artifact_dir: Optional[str],
) -> bool:
    has_lookup, _nodes = _get_session_lookup_info(
        repo_root, conversation_id=conversation_id, artifact_dir=artifact_dir
    )
    return has_lookup


def _extract_context_for_targets_from_command(cmd_line: str) -> List[str]:
    targets: List[str] = []
    for segment in _SHELL_SPLIT_RE.split(cmd_line):
        seg = segment.strip()
        if not seg or not _command_segment_queries_spec(seg):
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--context-for":
                idx += 1
                while idx < len(tokens):
                    cand = tokens[idx].strip()
                    if not cand or cand.startswith("-"):
                        break
                    targets.append(cand)
                    idx += 1
                continue
            if tok.startswith("--context-for="):
                cand = tok[len("--context-for=") :].strip()
                if cand:
                    targets.append(cand)
            idx += 1
    return targets


def _command_segment_queries_spec(segment: str) -> bool:
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    if not tokens:
        return False
    # Strip leading env var assignments like FOO=1 or env
    idx = 0
    while idx < len(tokens) and (tokens[idx] == "env" or ("=" in tokens[idx] and not tokens[idx].startswith("-"))):
        idx += 1
    if idx >= len(tokens):
        return False
    cmd_tokens = tokens[idx:]
    if not any(tok in ("--search", "--context-for") or tok.startswith(("--search=", "--context-for=")) for tok in cmd_tokens):
        return False
    head = Path(cmd_tokens[0]).name.lower()
    if head in ("sdid", "sdid-spec"):
        return True
    if head.startswith("python"):
        for tok in cmd_tokens[1:6]:
            low = tok.lower()
            if low in ("sdid.spec", "sdid.cli") or low.endswith(("/sdid/spec.py", "\\sdid\\spec.py", "sdid/spec.py")):
                return True
    return False


def is_spec_query_command(cmd_line: str) -> bool:
    """Return True if a shell command invokes `sdid spec` with `--search` or `--context-for`."""
    if not isinstance(cmd_line, str) or not cmd_line.strip():
        return False
    if "--search" not in cmd_line and "--context-for" not in cmd_line:
        return False
    for segment in _SHELL_SPLIT_RE.split(cmd_line):
        if _command_segment_queries_spec(segment.strip()):
            return True
    return False


def record_spec_command_lookup_from_hook(
    payload: Mapping[str, Any],
    *,
    hook_root: Path,
    config: ProjectConfig,
    now: Optional[datetime] = None,
) -> bool:
    """When `PreToolUse` observes a shell command querying `spec/`, stamp this exact session's lookup state.

    Never emits a duplicate `spec_lookup` JSONL event (the CLI itself records the JSONL event).
    """
    if not config.spec.spec_gap_telemetry:
        return False
    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), Mapping) else {}
    raw_args = tool_call.get("args") if isinstance(tool_call.get("args"), Mapping) else (
        payload.get("tool_input") if isinstance(payload.get("tool_input"), Mapping) else {}
    )
    cmd_line = str(
        raw_args.get("CommandLine") or raw_args.get("commandLine") or raw_args.get("command") or ""
    )
    if not is_spec_query_command(cmd_line):
        return False
    conv_id = str(payload.get("conversationId") or payload.get("session_id") or "").strip()
    raw_art = payload.get("artifactDirectoryPath")
    artifact_dir = (
        str(raw_art).strip()
        if isinstance(raw_art, str) and raw_art.strip() and "\x00" not in raw_art
        else None
    )
    if not conv_id and not artifact_dir:
        return False
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    resolved_root = Path(hook_root).resolve()
    cmd_node_ids: List[str] = []
    ctx_targets = _extract_context_for_targets_from_command(cmd_line)
    if ctx_targets:
        known_node_ids = {nid for nid, _globs in _load_graph_node_globs(resolved_root, config)}
        file_targets: List[str] = []
        for t in ctx_targets:
            if t in known_node_ids:
                if t not in cmd_node_ids:
                    cmd_node_ids.append(t)
            else:
                file_targets.append(t)
        if file_targets:
            for nid in map_files_to_graph_nodes(resolved_root, config, file_targets, base_dir=resolved_root):
                if nid not in cmd_node_ids:
                    cmd_node_ids.append(nid)
    _mark_session_lookup(
        resolved_root,
        conversation_id=conv_id,
        artifact_dir=artifact_dir,
        now_ts=float(ref_now.timestamp()),
        node_ids=cmd_node_ids,
    )
    return True


def record_spec_lookup_receipt(
    repo_root: Path,
    config: ProjectConfig,
    *,
    kind: str = "search",
    node_ids: Sequence[str] = (),
    conversation_id: str = "",
    artifact_dir: Optional[str] = None,
    now: Optional[datetime] = None,
) -> bool:
    """Mark this session's lookup state (when session ID/artifact dir is known) and log `spec_lookup`."""
    if not config.spec.spec_gap_telemetry:
        return False
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    eff_conv = str(conversation_id or "").strip()
    clean_nodes = [str(n).strip() for n in node_ids if isinstance(n, str) and str(n).strip()]
    if eff_conv or (isinstance(artifact_dir, str) and artifact_dir.strip()):
        _mark_session_lookup(
            repo_root,
            conversation_id=eff_conv,
            artifact_dir=artifact_dir,
            now_ts=float(ref_now.timestamp()),
            node_ids=clean_nodes,
        )
    primary_node = clean_nodes[0] if clean_nodes else None
    return append_spec_gap_event(
        repo_root,
        kind="spec_lookup",
        node_id=primary_node,
        tool=kind,
        now=ref_now,
    )


def _extract_hit_node_id(hit: Mapping[str, Any]) -> Optional[str]:
    raw_owners = hit.get("owner_nodes")
    if isinstance(raw_owners, Sequence) and not isinstance(raw_owners, (str, bytes)):
        for item in raw_owners:
            if isinstance(item, str) and item.strip():
                return item.strip()
    for key in ("owner_node", "node_id"):
        val = hit.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    if str(hit.get("kind") or "").upper() == "NODE":
        raw_id = hit.get("id")
        if isinstance(raw_id, str) and raw_id.strip():
            return raw_id.strip()
    return None


def record_search_outcome(
    repo_root: Path,
    config: ProjectConfig,
    *,
    query: str,
    hits: Sequence[Mapping[str, Any]],
    conversation_id: str = "",
    artifact_dir: Optional[str] = None,
    now: Optional[datetime] = None,
) -> bool:
    """Record a `spec_lookup` and (on miss/below-threshold score) a `search_miss` event when opted in."""
    if not config.spec.spec_gap_telemetry:
        return False
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    top_score: Optional[float] = None
    first_node: Optional[str] = None
    hit_nodes: List[str] = []
    if hits:
        top_score = safe_finite_float(hits[0].get("score"))
        first_node = _extract_hit_node_id(hits[0])
        for h in hits[:5]:
            hn = _extract_hit_node_id(h)
            if hn and hn not in hit_nodes:
                hit_nodes.append(hn)
    record_spec_lookup_receipt(
        repo_root,
        config,
        kind="search",
        node_ids=hit_nodes,
        conversation_id=conversation_id,
        artifact_dir=artifact_dir,
        now=ref_now,
    )
    threshold = float(config.spec.search_miss_score_threshold)
    is_miss = (not hits) or (top_score is not None and top_score < threshold)
    if not is_miss:
        return False
    return append_spec_gap_event(
        repo_root,
        kind="search_miss",
        node_id=first_node,
        query_terms=scrub_query_terms(query),
        top_score=top_score,
        tool="search",
        now=ref_now,
    )


def record_manual_spec_gap(
    repo_root: Path,
    config: ProjectConfig,
    *,
    topic: str,
    files: Sequence[str] = (),
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Record an explicit Q&A code-fallback Spec Gap (`sdid spec --record-gap --topic ... --files ...`)."""
    cleaned_topic = str(topic or "").strip()
    if not cleaned_topic:
        raise ValueError("--topic must be a non-empty string")
    terms = scrub_query_terms(cleaned_topic)
    matched_nodes = map_files_to_graph_nodes(repo_root, config, files)
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    targets: List[Optional[str]] = list(matched_nodes) if matched_nodes else [None]
    recorded = 0
    for nid in targets:
        if append_spec_gap_event(
            repo_root,
            kind="manual_gap",
            node_id=nid,
            query_terms=terms,
            file_count=len(files),
            tool="record_gap",
            now=ref_now,
        ):
            recorded += 1
    return {
        "ok": recorded > 0,
        "recorded_events": recorded,
        "matched_nodes": matched_nodes,
        "query_terms": terms,
        "file_count": len(files),
        "log_path": str(resolve_spec_gap_log_path(repo_root) or ""),
    }


def _is_under_any_prefix(rel_posix: str, prefixes: Sequence[str]) -> bool:
    norm = rel_posix.replace("\\", "/").removeprefix("./").strip("/")
    for raw in prefixes:
        pref = str(raw or "").replace("\\", "/").removeprefix("./").strip("/")
        if not pref:
            continue
        if pref == "." or norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def evaluate_read_before_spec_hook(
    payload: Mapping[str, Any],
    *,
    repo_root: Path,
    hook_root: Path,
    config: ProjectConfig,
    cmd_worktree: Path,
    cooldown_seconds: float = DEFAULT_READ_BEFORE_SPEC_COOLDOWN_SECONDS,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    """Strictly non-blocking `PreToolUse` read-tool advisory & telemetry hook (`#63`).

    - Reading inside `spec/` marks this exact session as having consulted `spec/` (zero noise).
    - Reading governed `strict_src_dirs` before any session `spec/` lookup emits a deduplicated
      `[SdidDesignFirst]` advisory (`decision: "allow"`) and logs `code_fallback_read`.
    - Strictly per-session isolated (zero global TTL files); never returns `decision="deny"`.
    """
    if not config.spec.spec_gap_telemetry:
        return None
    root = Path(hook_root).resolve()
    try:
        spec_dir = resolve_inside_root(config.spec.spec_dir, root, field="spec_dir", source="read_before_spec")
    except SpecGuardError:
        return None
    if not spec_dir.is_dir():
        return None

    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), Mapping) else {}
    tool_name = str(tool_call.get("name") or payload.get("tool_name") or payload.get("tool") or "").strip().lower()
    if tool_name not in READ_TOOL_NAMES:
        return None

    raw_args = tool_call.get("args") if isinstance(tool_call.get("args"), Mapping) else (
        payload.get("tool_input") if isinstance(payload.get("tool_input"), Mapping) else payload
    )
    raw_target = ""
    for key in _READ_PATH_ARG_KEYS:
        val = raw_args.get(key)
        if isinstance(val, str) and val.strip():
            raw_target = val.strip()
            break
    if not raw_target:
        return None

    rel = _normalize_rel_path(root, raw_target, base_dir=cmd_worktree)
    if not rel:
        return None

    skip_dirs = set(config.rule0.skip_dirs)
    if any(part in skip_dirs for part in Path(rel).parts):
        return None

    conv_id = str(payload.get("conversationId") or payload.get("session_id") or "").strip()
    raw_art = payload.get("artifactDirectoryPath")
    artifact_dir = (
        str(raw_art).strip()
        if isinstance(raw_art, str) and raw_art.strip() and "\x00" not in raw_art
        else None
    )
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    now_ts = float(ref_now.timestamp())

    spec_rel = spec_dir.relative_to(root).as_posix()
    # Direct Read/Grep/Glob into `spec/` counts as consulting `spec/` for this exact session!
    if _is_under_any_prefix(rel, (spec_rel,)):
        if conv_id or artifact_dir:
            newly = _mark_session_lookup(
                root, conversation_id=conv_id, artifact_dir=artifact_dir, now_ts=now_ts
            )
            if newly:
                append_spec_gap_event(root, kind="spec_lookup", tool=tool_name, now=ref_now)
        return None

    test_dirs = tuple(str(d).strip() for d in getattr(config.test_audit, "test_dirs", ("tests",)) if str(d).strip())
    if _is_under_any_prefix(rel, (config.spec.pending_dir, *test_dirs)):
        return None
    if not _is_under_any_prefix(rel, config.rule0.strict_src_dirs):
        return None

    matched_nodes = map_files_to_graph_nodes(root, config, [rel], base_dir=root)
    node_id = matched_nodes[0] if matched_nodes else None
    node_key = node_id or "__unmapped__"

    has_lookup, looked_up_nodes = _get_session_lookup_info(
        root, conversation_id=conv_id, artifact_dir=artifact_dir
    )
    has_pre_edit_receipt = _has_pre_edit_context_receipt(
        root, conversation_id=conv_id, artifact_dir=artifact_dir
    )

    if has_lookup or has_pre_edit_receipt:
        # Session already consulted spec/. Only record a high-precision post_spec_fallback_read
        # when the session explicitly looked up THIS node via --search / --context-for and still
        # fell back to reading source code in this node (always silent & non-blocking!).
        if node_id and node_id in looked_up_nodes:
            state_path = _resolve_cooldown_state_path(root, conversation_id=conv_id, artifact_dir=artifact_dir)
            should_log_fb = True
            if state_path is not None:
                with _lock_state_file(state_path):
                    state = _load_lookup_state(state_path)
                    fb_nodes: Dict[str, float] = dict(state.get("fallback_logged_nodes") or {})
                    prev_fb = safe_finite_float(fb_nodes.get(node_key))
                    if prev_fb is not None and (now_ts - prev_fb) < max(0.0, float(cooldown_seconds)):
                        should_log_fb = False
                    else:
                        fb_nodes[node_key] = now_ts
                        state["fallback_logged_nodes"] = fb_nodes
                        _save_lookup_state(state_path, state)
            if should_log_fb:
                append_spec_gap_event(
                    root,
                    kind="post_spec_fallback_read",
                    node_id=node_id,
                    file_count=1,
                    tool=tool_name,
                    now=ref_now,
                )
        return None

    state_path = _resolve_cooldown_state_path(root, conversation_id=conv_id, artifact_dir=artifact_dir)
    if state_path is not None:
        with _lock_state_file(state_path):
            state = _load_lookup_state(state_path)
            if state.get("has_lookup") and (conv_id or artifact_dir):
                return None
            advised_nodes: Dict[str, float] = dict(state.get("advised_nodes") or {})
            prev_ts = safe_finite_float(advised_nodes.get(node_key))
            if prev_ts is not None and (now_ts - prev_ts) < max(0.0, float(cooldown_seconds)):
                return None
            advised_nodes[node_key] = now_ts
            state["advised_nodes"] = advised_nodes
            _save_lookup_state(state_path, state)

    append_spec_gap_event(
        root,
        kind="cold_start_read",
        node_id=node_id,
        file_count=1,
        tool=tool_name,
        now=ref_now,
    )
    node_hint = (
        f" (node `{node_id}` — try `sdid spec --context-for {node_id}` or `sdid spec --search \"<topic>\"`)"
        if node_id
        else " (try `sdid spec --search \"<topic>\"` or `spec/SPEC_INDEX.md`)"
    )
    return {
        "decision": "allow",
        "additionalContext": (
            f"[SdidDesignFirst] Reading governed source before querying `spec/`{node_hint}. "
            "If `spec/` lacks the design/behavior answer, log the gap via `sdid spec --record-gap --topic \"<topic>\"`."
        ),
    }


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def ack_spec_gaps(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    node_ids: Sequence[str] = (),
    ack_all: bool = False,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Append metadata-only `gap_backfilled` watermark event(s) to `<common_gitdir>/rule0_spec_gaps.jsonl` (`#71`)."""
    clean_nodes: List[str] = []
    seen: Set[str] = set()
    for raw in node_ids:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("--node must be a non-empty node ID")
        val = raw.strip()
        if not _SAFE_ACK_NODE_RE.match(val):
            raise ValueError(f"Invalid --node ID for --ack-gaps: {raw!r}")
        if val not in seen:
            seen.add(val)
            clean_nodes.append(val)
    if ack_all and clean_nodes:
        raise ValueError("Specify either --all or --node NODE_ID ..., not both")
    if not ack_all and not clean_nodes:
        raise ValueError("--ack-gaps requires --all or at least one --node NODE_ID")

    root = Path(repo_root).resolve()
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    targets = ["*"] if ack_all else clean_nodes
    recorded = 0
    for target_nid in targets:
        if append_spec_gap_event(
            root,
            kind="gap_backfilled",
            node_id=target_nid,
            tool="ack_gaps",
            now=ref_now,
        ):
            recorded += 1
    return {
        "ok": recorded == len(targets) and recorded > 0,
        "recorded_events": recorded,
        "acked_nodes": targets,
        "ts": ref_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "log_path": str(resolve_spec_gap_log_path(root) or ""),
    }


def _empty_gap_summary(window_days: int) -> Dict[str, Any]:
    return {
        "log_exists": False,
        "window_days": window_days,
        "total_gap_events": 0,
        "search_misses": 0,
        "code_fallback_reads": 0,
        "cold_start_reads": 0,
        "post_spec_fallback_reads": 0,
        "legacy_code_fallback_reads": 0,
        "manual_gaps": 0,
        "spec_lookups": 0,
        "acked_gap_events": 0,
        "code_fallback_rate_pct": None,
        "spec_self_sufficiency_pct": None,
        "skipped_corrupt_lines": 0,
        "watermarks": {},
        "by_node": [],
    }


def summarize_spec_gaps(
    repo_root: Path,
    *,
    window_days: int = 14,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Summarize metadata-only spec-gap & spec-lookup telemetry over ``window_days`` honoring `--ack-gaps` watermarks."""
    if isinstance(window_days, bool) or not isinstance(window_days, int) or window_days < 1:
        raise ValueError(f"window_days must be a positive integer, got {window_days!r}")
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    try:
        cutoff = ref_now - timedelta(days=window_days)
    except OverflowError as exc:
        raise ValueError(f"window_days out of datetime range: {window_days!r}") from exc

    log_path = resolve_spec_gap_log_path(repo_root)
    log_exists = bool(log_path is not None and log_path.is_file() and not _is_symlink_or_junction(log_path))
    if not log_exists or log_path is None:
        return _empty_gap_summary(window_days)

    try:
        raw_text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        sys.stderr.write(f"WARNING: failed reading spec-gap telemetry {log_path}: {exc}\n")
        return _empty_gap_summary(window_days)

    skipped = 0
    parsed_records: List[Tuple[int, datetime, str, str]] = []
    watermarks_by_node: Dict[str, Tuple[datetime, int]] = {}
    for line_idx, raw_line in enumerate(raw_text.splitlines()):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(obj, Mapping):
            skipped += 1
            continue
        parsed_ts = _parse_iso_utc(obj.get("ts"))
        if parsed_ts is None:
            skipped += 1
            continue
        kind = str(obj.get("kind") or "").strip()
        raw_node = obj.get("node_id")
        nid = raw_node.strip() if isinstance(raw_node, str) and raw_node.strip() else "unmapped"
        if kind == "gap_backfilled":
            if parsed_ts <= ref_now:
                prev_wm = watermarks_by_node.get(nid)
                cand_wm = (parsed_ts, line_idx)
                if prev_wm is None or cand_wm > prev_wm:
                    watermarks_by_node[nid] = cand_wm
            continue
        if parsed_ts < cutoff:
            continue
        parsed_records.append((line_idx, parsed_ts, kind, nid))

    search_misses = 0
    cold_start_reads = 0
    post_spec_fallback_reads = 0
    legacy_code_fallback_reads = 0
    manual_gaps = 0
    spec_lookups = 0
    acked_gap_events = 0
    node_stats: Dict[str, Counter[str]] = {}
    global_wm = watermarks_by_node.get("*")

    for line_idx, parsed_ts, kind, nid in parsed_records:
        if kind == "spec_lookup":
            spec_lookups += 1
            continue
        if kind not in ("search_miss", "code_fallback_read", "cold_start_read", "post_spec_fallback_read", "manual_gap"):
            continue
        node_wm = watermarks_by_node.get(nid)
        eff_wm: Optional[Tuple[datetime, int]] = None
        if global_wm is not None and node_wm is not None:
            eff_wm = max(global_wm, node_wm)
        elif global_wm is not None:
            eff_wm = global_wm
        elif node_wm is not None:
            eff_wm = node_wm
        if eff_wm is not None and (parsed_ts, line_idx) < eff_wm:
            acked_gap_events += 1
            continue
        if kind == "search_miss":
            search_misses += 1
        elif kind == "cold_start_read":
            cold_start_reads += 1
        elif kind == "post_spec_fallback_read":
            post_spec_fallback_reads += 1
        elif kind == "code_fallback_read":
            legacy_code_fallback_reads += 1
        elif kind == "manual_gap":
            manual_gaps += 1
        node_stats.setdefault(nid, Counter())[kind] += 1

    code_fallback_reads = cold_start_reads + post_spec_fallback_reads + legacy_code_fallback_reads
    total_gaps = search_misses + code_fallback_reads + manual_gaps
    spec_answered = max(0, spec_lookups - search_misses)
    total_design_queries = max(spec_lookups, search_misses) + code_fallback_reads + manual_gaps
    if total_design_queries > 0:
        self_suff = round(100.0 * spec_answered / total_design_queries, 1)
        fallback_rate = round(100.0 * (total_design_queries - spec_answered) / total_design_queries, 1)
    else:
        self_suff = None
        fallback_rate = None

    by_node = [
        {
            "node_id": nid,
            "total": int(sum(counts.values())),
            "search_misses": int(counts.get("search_miss", 0)),
            "code_fallback_reads": int(
                counts.get("cold_start_read", 0)
                + counts.get("post_spec_fallback_read", 0)
                + counts.get("code_fallback_read", 0)
            ),
            "cold_start_reads": int(counts.get("cold_start_read", 0)),
            "post_spec_fallback_reads": int(counts.get("post_spec_fallback_read", 0)),
            "legacy_code_fallback_reads": int(counts.get("code_fallback_read", 0)),
            "manual_gaps": int(counts.get("manual_gap", 0)),
        }
        for nid, counts in sorted(
            node_stats.items(),
            key=lambda kv: (-sum(kv[1].values()), kv[0]),
        )
    ]

    return {
        "log_exists": True,
        "window_days": window_days,
        "total_gap_events": total_gaps,
        "search_misses": search_misses,
        "code_fallback_reads": code_fallback_reads,
        "cold_start_reads": cold_start_reads,
        "post_spec_fallback_reads": post_spec_fallback_reads,
        "legacy_code_fallback_reads": legacy_code_fallback_reads,
        "manual_gaps": manual_gaps,
        "spec_lookups": spec_lookups,
        "acked_gap_events": acked_gap_events,
        "code_fallback_rate_pct": fallback_rate,
        "spec_self_sufficiency_pct": self_suff,
        "skipped_corrupt_lines": skipped,
        "watermarks": {nid: wm[0].strftime("%Y-%m-%dT%H:%M:%SZ") for nid, wm in sorted(watermarks_by_node.items())},
        "by_node": by_node[:10],
    }


def advise_spec_backfill_gaps(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    window_days: int = 14,
    min_events: int = 2,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    """Return a non-blocking `[SdidBackfillGap]` recommendation when recent spec-gap telemetry accumulates."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if not cfg.spec.spec_gap_telemetry:
        return None
    summary = summarize_spec_gaps(root, window_days=window_days, now=now)
    if summary["total_gap_events"] < max(1, int(min_events)):
        return None
    top_nodes = summary["by_node"][:5]
    nodes_str = ", ".join(f"{n['node_id']} ({n['total']})" for n in top_nodes) or "unmapped"
    return {
        "id": "sdid_backfill_gap",
        "level": 2,
        "reason": (
            f"[SdidBackfillGap] {summary['total_gap_events']} spec-gap event(s) in the last {window_days}d "
            f"(search_misses={summary['search_misses']}, post_spec_fallback_reads={summary['post_spec_fallback_reads']}, "
            f"cold_start_reads={summary['cold_start_reads']}, legacy_code_fallback_reads={summary['legacy_code_fallback_reads']}, "
            f"manual_gaps={summary['manual_gaps']}; top nodes: {nodes_str})."
        ),
        "suggestion": (
            "Backfill the missing behavioral/architectural invariants, schemas, or decision rationales into the "
            "owning `CAP-*.md` / `DEC-*.md` / `HAZ-*.md` / `*.schema.json` docs (keep prose behavioral, not a code mirror), "
            "then clear resolved nodes with `sdid spec --ack-gaps --node <NODE_ID>` (or `--all`)."
        ),
        "summary": summary,
    }


def _strip_frontmatter_and_fences(raw_text: str) -> str:
    text = raw_text.removeprefix("\ufeff")
    lines = text.splitlines()
    start_idx = 0
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                start_idx = idx + 1
                break
    out_lines: List[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in lines[start_idx:]:
        stripped = line.lstrip()
        if not in_fence:
            m_open = _FENCE_OPEN_RE.match(stripped)
            if m_open:
                run = m_open.group(1)
                if not (run[0] == "`" and "`" in stripped[len(run) :]):
                    in_fence = True
                    fence_char = run[0]
                    fence_len = len(run)
                    continue
            out_lines.append(line)
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.lstrip(fence_char).strip() == "":
                in_fence = False
                fence_char = ""
                fence_len = 0
    return "\n".join(out_lines)


def scan_prose_code_refs(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    max_refs_per_doc: Optional[int] = None,
    include_globs: bool = False,
    only_files: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Scan `CAP-*`/`DEC-*`/`HAZ-*` prose (excluding frontmatter & fenced code blocks) for mapped `strict_src_dirs` refs."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_max = cfg.spec.max_prose_code_refs_per_doc if max_refs_per_doc is None else max_refs_per_doc
    if isinstance(eff_max, bool) or not isinstance(eff_max, int) or eff_max < 0:
        raise ValueError(f"max_refs_per_doc must be a non-negative integer, got {eff_max!r}")

    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="prose_code_ref_hygiene")
    except SpecGuardError:
        return []
    if not spec_path.is_dir():
        return []

    node_globs = _load_graph_node_globs(root, cfg, spec_dir=eff_spec_dir)
    if not node_globs:
        return []

    skip_dirs = set(cfg.rule0.skip_dirs)
    strict_dirs = cfg.rule0.strict_src_dirs
    only_set: Optional[Set[str]] = None
    if only_files is not None:
        only_set = {str(p).replace("\\", "/").removeprefix("./").strip("/") for p in only_files if str(p).strip()}
        if not only_set:
            return []

    target_dirs: List[Tuple[Path, str]] = [
        (spec_path / subdir_name, prefix) for subdir_name, prefix in _PROSE_HYGIENE_TARGETS
    ]
    eff_haz_dir = hazards_dir if hazards_dir is not None else cfg.spec.hazards_dir
    if eff_haz_dir:
        try:
            custom_haz = resolve_inside_root(eff_haz_dir, root, field="hazards_dir", source="prose_code_ref_hygiene")
            if all(existing.resolve() != custom_haz.resolve() for existing, _ in target_dirs):
                target_dirs.append((custom_haz, "HAZ-"))
        except SpecGuardError:
            pass

    flagged: List[Dict[str, Any]] = []
    for layer_dir, prefix in target_dirs:
        if _is_symlink_or_junction(layer_dir) or not layer_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(layer_dir, followlinks=False):
            cur = Path(dirpath)
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not _is_symlink_or_junction(cur / d))
            for fname in sorted(filenames):
                if not (fname.startswith(prefix) and fname.endswith(".md")):
                    continue
                fp = cur / fname
                if _is_symlink_or_junction(fp) or not fp.is_file():
                    continue
                try:
                    rel_doc = fp.resolve().relative_to(root).as_posix()
                except (OSError, ValueError):
                    continue
                if only_set is not None and rel_doc not in only_set:
                    continue
                try:
                    raw_text = fp.read_text(encoding="utf-8-sig")
                except (OSError, UnicodeDecodeError):
                    continue
                prose = _strip_frontmatter_and_fences(raw_text)
                mapped_refs: Set[str] = set()
                for m in _CODE_REF_TOKEN_RE.finditer(prose):
                    cand_rel = m.group(1).replace("\\", "/").removeprefix("./").strip("/")
                    if not _is_under_any_prefix(cand_rel, strict_dirs):
                        continue
                    if any(_match_glob(cand_rel, pat) for _nid, globs in node_globs for pat in globs):
                        mapped_refs.add(cand_rel)
                if include_globs:
                    for m in _CODE_REF_GLOB_TOKEN_RE.finditer(prose):
                        cand_glob = m.group(1).replace("\\", "/").removeprefix("./").strip("/")
                        if "*" not in cand_glob:
                            continue
                        static_prefix = cand_glob.split("*", 1)[0].rstrip("/")
                        if not static_prefix or not _is_under_any_prefix(static_prefix, strict_dirs):
                            continue
                        mapped_refs.add(cand_glob)
                if len(mapped_refs) > eff_max:
                    flagged.append(
                        {
                            "file": rel_doc,
                            "code_ref_count": len(mapped_refs),
                            "max_refs_per_doc": eff_max,
                            "refs": sorted(mapped_refs)[:8],
                        }
                    )

    flagged.sort(key=lambda item: (-int(item["code_ref_count"]), str(item["file"])))
    return flagged


def audit_prose_code_ref_hygiene(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    max_refs_per_doc: Optional[int] = None,
    only_files: Optional[Sequence[str]] = None,
    force: bool = False,
) -> List[str]:
    """Fail closed with `[SpecProseCodeRefHygiene]` when spec prose exceeds `max_prose_code_refs_per_doc` (`#70`)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    policy = resolve_prose_code_ref_hygiene_policy(cfg.spec)
    if not force and policy != "enforce":
        return []
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="prose_code_ref_hygiene")
    except SpecGuardError as exc:
        return [f"[SpecProseCodeRefHygiene] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecProseCodeRefHygiene] Spec directory does not exist: {eff_spec_dir}"]
    eff_max = cfg.spec.max_prose_code_refs_per_doc if max_refs_per_doc is None else max_refs_per_doc
    flagged = scan_prose_code_refs(
        root,
        cfg,
        spec_dir=eff_spec_dir,
        hazards_dir=hazards_dir,
        max_refs_per_doc=eff_max,
        include_globs=True,
        only_files=only_files,
    )
    violations: List[str] = []
    for item in flagged:
        refs_str = ", ".join(item["refs"])
        violations.append(
            f"[SpecProseCodeRefHygiene] {item['file']}: embeds {item['code_ref_count']} raw strict_src_dirs "
            f"code ref(s)/glob(s) (max {eff_max}): [{refs_str}]; reference system_graph node IDs, "
            f"CAP-*/DEC-*/CONTRACT-* IDs, or behavioral module symbols instead of raw filenames "
            "(including inside `## Anti-Specs (Do Not Rebuild)`)"
        )
    return violations


def advise_prose_code_ref_hygiene(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    min_refs_per_doc: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Opt-in (`prose_code_ref_hygiene: true` or policy `'advise'`/`'enforce'`) advisory for raw code refs in prose."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    policy = resolve_prose_code_ref_hygiene_policy(cfg.spec)
    if policy == "off":
        return None
    if min_refs_per_doc is None:
        eff_max = cfg.spec.max_prose_code_refs_per_doc
        eff_min = eff_max + 1
    else:
        eff_min = max(1, int(min_refs_per_doc))
        eff_max = eff_min - 1

    flagged = scan_prose_code_refs(
        root,
        cfg,
        max_refs_per_doc=eff_max,
        include_globs=(policy == "enforce"),
    )
    if not flagged:
        return None
    summary = ", ".join(f"{item['file']} ({item['code_ref_count']} refs)" for item in flagged[:5])
    if len(flagged) > 5:
        summary += f" (+{len(flagged) - 5} more)"
    return {
        "id": "sdid_prose_code_ref_hygiene",
        "level": 2,
        "reason": (
            f"Spec prose in {len(flagged)} doc(s) embeds >= {eff_min} raw `strict_src_dirs` filenames "
            f"already mapped in `system_graph.json` ({summary})."
        ),
        "suggestion": (
            "Keep `CAP-*`/`DEC-*`/`HAZ-*` prose (including `## Anti-Specs (Do Not Rebuild)`) focused on "
            "architectural boundaries, node IDs, behavioral invariants, and module symbols rather than raw filenames "
            "(`system_graph.json` `module_globs` already owns implementation file mapping)."
        ),
        "files": flagged,
    }


_VALID_SIM_COVERAGE_MODES_SUMMARY: Tuple[str, ...] = (
    "hw_only_not_sim_modelable",
    "sim_executable",
    "sim_modeled_uncalibrated",
)


def summarize_sim_coverage_from_disk(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Read-only scan of `sim_coverage` classifications & missing gaps across `DEC-*.md` and `HAZ-*.md` (`#82`)."""
    root = Path(repo_root).resolve()
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    eff_haz_dir = hazards_dir if hazards_dir is not None else cfg.spec.hazards_dir

    dec_counts: Dict[str, int] = {m: 0 for m in _VALID_SIM_COVERAGE_MODES_SUMMARY}
    dec_counts["unclassified"] = 0
    haz_counts: Dict[str, int] = {m: 0 for m in _VALID_SIM_COVERAGE_MODES_SUMMARY}
    haz_counts["unclassified"] = 0

    unclassified_decs: List[str] = []
    unclassified_hazs: List[str] = []
    uncalibrated_accepted: List[str] = []
    classified_total = 0

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="sim_coverage_summary")
    except SpecGuardError:
        spec_path = None

    if spec_path is not None and spec_path.is_dir():
        dec_dir = spec_path / "decisions"
        if dec_dir.is_dir() and not _is_symlink_or_junction(dec_dir):
            for dec_file in sorted(dec_dir.glob("DEC-*.md")):
                if _is_symlink_or_junction(dec_file) or not dec_file.is_file():
                    continue
                try:
                    parsed = parse_yaml_subset_frontmatter(
                        dec_file.read_text(encoding="utf-8"),
                        source=dec_file.name,
                        flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
                        structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
                    )
                except (OSError, UnicodeDecodeError, SpecGuardError):
                    continue
                fm = parsed.frontmatter
                did = str(fm.get("id") or dec_file.stem).strip()
                status = str(fm.get("status") or "").strip()
                if status in ("rejected", "superseded"):
                    continue
                sc = fm.get("sim_coverage")
                mode = str(sc.get("mode") or "").strip() if isinstance(sc, Mapping) else ""
                if mode in _VALID_SIM_COVERAGE_MODES_SUMMARY:
                    dec_counts[mode] += 1
                    classified_total += 1
                    if status == "accepted" and mode == "sim_modeled_uncalibrated":
                        uncalibrated_accepted.append(did)
                else:
                    dec_counts["unclassified"] += 1
                    unclassified_decs.append(did)

        haz_path: Optional[Path] = None
        if eff_haz_dir:
            try:
                haz_path = resolve_inside_root(eff_haz_dir, root, field="hazards_dir", source="sim_coverage_summary")
            except SpecGuardError:
                haz_path = None
        else:
            cand = spec_path / "hazards"
            if cand.is_dir() and not _is_symlink_or_junction(cand):
                haz_path = cand
        if haz_path is not None and haz_path.is_dir() and not _is_symlink_or_junction(haz_path):
            for haz_file in sorted(haz_path.glob("HAZ-*.md")):
                if _is_symlink_or_junction(haz_file) or not haz_file.is_file():
                    continue
                try:
                    parsed = parse_yaml_subset_frontmatter(
                        haz_file.read_text(encoding="utf-8"),
                        source=haz_file.name,
                        structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
                    )
                except (OSError, UnicodeDecodeError, SpecGuardError):
                    continue
                fm = parsed.frontmatter
                hid = str(fm.get("id") or haz_file.stem).strip()
                sc = fm.get("sim_coverage")
                mode = str(sc.get("mode") or "").strip() if isinstance(sc, Mapping) else ""
                if mode in _VALID_SIM_COVERAGE_MODES_SUMMARY:
                    haz_counts[mode] += 1
                    classified_total += 1
                else:
                    haz_counts["unclassified"] += 1
                    unclassified_hazs.append(hid)

    req_decs = bool(getattr(cfg.spec, "require_sim_coverage_on_decisions", False))
    req_hazs = bool(getattr(cfg.spec, "require_sim_coverage_on_hazards", False))
    forbid_uncal = bool(getattr(cfg.spec, "forbid_uncalibrated_sim_for_accepted", False))
    applicable = bool(classified_total > 0 or req_decs or req_hazs or forbid_uncal)

    return {
        "applicable": applicable,
        "require_sim_coverage_on_decisions": req_decs,
        "require_sim_coverage_on_hazards": req_hazs,
        "forbid_uncalibrated_sim_for_accepted": forbid_uncal,
        "decisions_by_mode": dec_counts,
        "hazards_by_mode": haz_counts,
        "unclassified_decision_ids": sorted(unclassified_decs),
        "unclassified_hazard_ids": sorted(unclassified_hazs),
        "uncalibrated_accepted_decision_ids": sorted(uncalibrated_accepted),
    }


def build_spec_gaps_audit(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    window_days: int = 30,
) -> Dict[str, Any]:
    """Read-only `--audit-gaps` report combining spec-gap telemetry and `sim_coverage` classification gaps (`#82`)."""
    root = Path(repo_root).resolve()
    telemetry = summarize_spec_gaps(root, window_days=window_days)
    sim_cov = summarize_sim_coverage_from_disk(root, cfg, spec_dir=spec_dir, hazards_dir=hazards_dir)
    missing_required: List[str] = []
    if sim_cov["require_sim_coverage_on_decisions"]:
        missing_required.extend(sim_cov["unclassified_decision_ids"])
    if sim_cov["require_sim_coverage_on_hazards"]:
        missing_required.extend(sim_cov["unclassified_hazard_ids"])
    return {
        "ok": True,
        "repo_root": str(root),
        "window_days": window_days,
        "spec_gap_telemetry": telemetry,
        "sim_coverage": sim_cov,
        "missing_required_sim_coverage_ids": sorted(missing_required),
    }


def render_spec_gaps_audit_markdown(report: Mapping[str, Any]) -> str:
    """Render concise Markdown summary for `sdid spec --audit-gaps`."""
    tel = report.get("spec_gap_telemetry") or {}
    sc = report.get("sim_coverage") or {}
    lines: List[str] = [
        f"# SDID Spec Gaps Audit ({report.get('window_days')}d window)",
        "",
        "## Spec-Gap Telemetry (Design-First Q&A)",
        f"- **Self-Sufficiency:** `{tel.get('spec_self_sufficiency_pct') if tel.get('spec_self_sufficiency_pct') is not None else 'n/a'}` "
        f"(lookups={tel.get('spec_lookups', 0)}, search_misses={tel.get('search_misses', 0)}, "
        f"code_fallback_reads={tel.get('code_fallback_reads', 0)}, manual_gaps={tel.get('manual_gaps', 0)})",
    ]
    if sc.get("applicable"):
        dc = sc.get("decisions_by_mode") or {}
        hc = sc.get("hazards_by_mode") or {}
        lines.extend(
            [
                "",
                "## Simulation & Hardware Coverage (`sim_coverage`)",
                f"- **Decisions (`DEC-*`):** `sim_executable={dc.get('sim_executable', 0)}`, "
                f"`sim_modeled_uncalibrated={dc.get('sim_modeled_uncalibrated', 0)}`, "
                f"`hw_only_not_sim_modelable={dc.get('hw_only_not_sim_modelable', 0)}`, "
                f"`unclassified={dc.get('unclassified', 0)}`",
                f"- **Hazards (`HAZ-*`):** `sim_executable={hc.get('sim_executable', 0)}`, "
                f"`sim_modeled_uncalibrated={hc.get('sim_modeled_uncalibrated', 0)}`, "
                f"`hw_only_not_sim_modelable={hc.get('hw_only_not_sim_modelable', 0)}`, "
                f"`unclassified={hc.get('unclassified', 0)}`",
            ]
        )
        if sc.get("unclassified_decision_ids"):
            req_tag = " (REQUIRED)" if sc.get("require_sim_coverage_on_decisions") else ""
            lines.append(
                f"- **Unclassified Decisions{req_tag}:** {', '.join(sc['unclassified_decision_ids'])}"
            )
        if sc.get("unclassified_hazard_ids"):
            req_tag = " (REQUIRED)" if sc.get("require_sim_coverage_on_hazards") else ""
            lines.append(
                f"- **Unclassified Hazards{req_tag}:** {', '.join(sc['unclassified_hazard_ids'])}"
            )
        if sc.get("uncalibrated_accepted_decision_ids"):
            lines.append(
                f"- **Accepted Decisions with `sim_modeled_uncalibrated`:** "
                f"{', '.join(sc['uncalibrated_accepted_decision_ids'])}"
            )
    else:
        lines.extend(
            [
                "",
                "## Simulation & Hardware Coverage (`sim_coverage`)",
                "- `n/a` (not configured and no `sim_coverage` classifications present)",
            ]
        )
    return "\n".join(lines) + "\n"
