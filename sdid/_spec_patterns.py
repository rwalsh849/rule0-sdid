"""Hybrid Python+Rust design pattern catalog, deterministic `--context-for` triggers, and scoped pattern commitment (#118, #119).

Pure Python standard library; owned by `spec_engine` (`sdid/_spec_*.py`).
Zero third-party dependencies and zero consumer-repository hardcoding.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_pending import GIT_EMPTY_TREE_SHAS
from sdid._spec_rust import strip_rust_comments_and_literals
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    parse_yaml_subset_frontmatter,
    require_nonempty_str,
    require_str_list,
)
from sdid.config import ProjectConfig, strip_leading_dot_slash

VALID_PATTERN_COMMITMENT_POLICIES: Tuple[str, ...] = ("off", "advise", "enforce")
VALID_PATTERN_LANGUAGES: frozenset[str] = frozenset({"python", "rust"})

PATTERN_CARD_REQUIRED_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "pattern",
    "anti_pattern",
)

PATTERN_CARD_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        *PATTERN_CARD_REQUIRED_KEYS,
        "languages",
        "path_globs",
        "python_idiom",
        "rust_idiom",
        "choke_point_guidance",
    }
)

BUILTIN_PATTERN_CATALOG: Dict[str, Dict[str, Any]] = {
    "ast-guard": {
        "id": "ast-guard",
        "title": "Trusted Choke-Point / Gateway + Narrow AST/Lint Ban",
        "languages": ["python", "rust"],
        "path_globs": ["scripts/rule0_*checks*.py", "scripts/*_guard*.py", "**/lints/*.rs", "**/guards/*.rs"],
        "pattern": "Route all privileged or fragile I/O through one canonical audited gateway helper/module, then enforce a small (<50-line) syntactic ban on raw calls everywhere else.",
        "python_idiom": "Expose one audited helper (e.g., `safe_read_proc()`) and ban raw `open()`/`subprocess` calls outside it via a shallow `ast.Call` check instead of a bespoke CFG/dataflow verifier.",
        "rust_idiom": "Confine raw `std::fs`/`std::process` access to one `pub(crate)` gateway module and ban raw methods elsewhere via `clippy.toml` (`disallowed-methods` / `disallowed-types`) + narrow token check.",
        "anti_pattern": "Hand-rolling a multi-hundred-line custom CFG/MUST-dataflow solver to prove every raw callsite safe.",
        "choke_point_guidance": "Declare the gateway in `system_graph.json` `canonical_bases` with `forbidden_raw_calls`.",
        "source": "builtin",
    },
    "snapshot-dto": {
        "id": "snapshot-dto",
        "title": "Parse, Don't Validate / Immutable Value Object",
        "languages": ["python", "rust"],
        "path_globs": ["**/*snapshot*.py", "**/*dto*.py", "**/*snapshot*.rs", "**/*dto*.rs"],
        "pattern": "Construct immutable domain snapshots through a single validated constructor that rejects NaN/Inf, bool-as-int, and out-of-range fields at creation time.",
        "python_idiom": "Use `@dataclass(frozen=True)` (or inherit a canonical `BaseSnapshotDto`) with `__post_init__` enforcing `not isinstance(v, bool)` and `math.isfinite(v)`.",
        "rust_idiom": "Use validated newtypes (`FiniteF64`) and `TryFrom<RawSnapshot>` with `#[serde(try_from = \"RawSnapshot\")]` enforcing `.is_finite()` and range bounds.",
        "anti_pattern": "Passing raw `dict`/`serde_json::Value` blobs or re-checking `math.isfinite` ad hoc at every downstream consumer.",
        "choke_point_guidance": "Register the shared snapshot base/trait in `system_graph.json` `canonical_bases`.",
        "source": "builtin",
    },
    "offline-sync": {
        "id": "offline-sync",
        "title": "Transactional Outbox + Idempotency Key",
        "languages": ["python", "rust"],
        "path_globs": ["**/*outbox*.py", "**/*spool*.py", "**/*sync*.py", "**/*outbox*.rs", "**/*spool*.rs"],
        "pattern": "Validate preconditions strictly before mutation, persist state + outbound intent atomically with an idempotency key, and isolate non-fatal post-commit cleanup.",
        "python_idiom": "Validate inputs before writes, commit via single SQLite transaction or atomic sibling temp-file + `os.replace()`, and key retries by deterministic `idempotency_key`.",
        "rust_idiom": "Use typed `IdempotencyKey` newtype, SQLite/WAL transaction or temp-file + `fs::rename` atomic commit, and explicit retry state enum.",
        "anti_pattern": "Direct in-place `.write_text()` mutations mixed with non-idempotent network calls or post-commit cleanup aborting watermarks.",
        "choke_point_guidance": "Centralize atomic spool/outbox mechanics in a single `BaseOutboxQueue` / `OutboxStore` trait.",
        "source": "builtin",
    },
    "multi-backend": {
        "id": "multi-backend",
        "title": "Ports & Adapters / Explicit Strategy Dispatch",
        "languages": ["python", "rust"],
        "path_globs": ["**/*backend*.py", "**/*adapter*.py", "**/*provider*.py", "**/*backend*.rs", "**/*adapter*.rs"],
        "pattern": "Define a minimal port interface in the domain layer and dispatch strictly to explicit configured adapters without silent `='auto'` fallbacks.",
        "python_idiom": "Define a `typing.Protocol` or `abc.ABC` port and register concrete adapters in a typed map; fail closed on unknown backend names.",
        "rust_idiom": "Define a small `pub trait` port (or closed `enum Backend` for static dispatch) and fail closed with `Result<_, BackendError>` on unknown variants.",
        "anti_pattern": "Branching on `if backend == 'auto'` fallbacks or scattering provider-specific SDK calls through domain logic.",
        "choke_point_guidance": "Declare the port `Protocol`/`trait` in `system_graph.json` `canonical_bases`.",
        "source": "builtin",
    },
    "protocol-parser": {
        "id": "protocol-parser",
        "title": "Explicit Bounded Grammar & Fail-Closed Parser",
        "languages": ["python", "rust"],
        "path_globs": ["**/*parser*.py", "**/*lexer*.py", "**/*protocol*.py", "**/*parser*.rs", "**/*lexer*.rs"],
        "pattern": "Enforce explicit max input size, nesting depth, and token counts upfront; reject malformed/ambiguous inputs fail-closed instead of best-effort regex scrubbing.",
        "python_idiom": "Use an explicit single-pass tokenizer/scanner with `max_bytes`/`max_depth` caps and anchor full-string patterns with `\\Z` (never `$` allowing trailing `\\n`).",
        "rust_idiom": "Parse over bounded `&[u8]`/`&str` slices using `checked_add`/`checked_sub`, explicit `MAX_DEPTH`/`MAX_FRAME_BYTES` constants, and typed `ParseError`.",
        "anti_pattern": "Unbounded recursive parsing, catastrophic backtracking regexes, or silently ignoring malformed trailing bytes.",
        "choke_point_guidance": "Keep wire/grammar parsing inside one dedicated parser module with negative fuzz/adversarial tests.",
        "source": "builtin",
    },
    "bounded-queue": {
        "id": "bounded-queue",
        "title": "Bounded Ring / Channel With Explicit Backpressure",
        "languages": ["python", "rust"],
        "path_globs": ["**/*queue*.py", "**/*buffer*.py", "**/*ring*.py", "**/*queue*.rs", "**/*ring*.rs"],
        "pattern": "Cap every in-memory queue/buffer with a finite capacity and explicit overflow policy (reject, block with timeout, or count explicit drops).",
        "python_idiom": "Use `collections.deque(maxlen=cap)` or `queue.Queue(maxsize=cap)` with explicit finite `timeout=` and observable drop/full counters.",
        "rust_idiom": "Use bounded `std::sync::mpsc::sync_channel(cap)` / `VecDeque::with_capacity(cap)` with explicit `try_push` returning `Err(Full)` rather than unbounded `Vec::push`.",
        "anti_pattern": "Unbounded in-memory lists/channels that OOM under burst load or silently discard items without telemetry.",
        "choke_point_guidance": "Share one bounded queue primitive across producers and consumers.",
        "source": "builtin",
    },
    "state-machine": {
        "id": "state-machine",
        "title": "Table-Driven Declarative FSM",
        "languages": ["python", "rust"],
        "path_globs": ["**/*fsm*.py", "**/*state_machine*.py", "**/*fsm*.rs", "**/*state_machine*.rs"],
        "pattern": "Represent states, events, and legal transitions in an explicit declarative table (or `spec/machines/*.fsm.yaml`) so illegal transitions fail closed.",
        "python_idiom": "Encode transitions as an immutable `(State, Event) -> State` table (or `spec/machines/*.fsm.yaml`) instead of nested `if/elif` flag webs.",
        "rust_idiom": "Use an exhaustive `match (state, event)` over explicit enums (no `_ =>` wildcard swallowing new states) or typestate wrappers.",
        "anti_pattern": "Sprawling boolean flags (`is_ready`, `was_started`, `retry_pending`) mutating ad hoc across methods.",
        "choke_point_guidance": "Define critical lifecycles in `spec/machines/*.fsm.yaml` validated via `sdid machines`.",
        "source": "builtin",
    },
    "boundary-validator": {
        "id": "boundary-validator",
        "title": "Single Ingress Validation Boundary",
        "languages": ["python", "rust"],
        "path_globs": ["**/*config*.py", "**/*validator*.py", "**/*ingress*.py", "**/*config*.rs", "**/*validator*.rs"],
        "pattern": "Validate, normalize, and clamp external inputs once at the system boundary into typed domain structures so internal layers remain simple and trust-free.",
        "python_idiom": "Convert untrusted JSON/env inputs into frozen dataclasses with explicit `require_*` helpers rejecting `bool`-as-`int`, `NaN`/`Inf`, and unknown keys.",
        "rust_idiom": "Deserialize into `RawConfig`, convert once via `TryFrom<RawConfig> for Config`, and forbid raw stringly-typed config access downstream.",
        "anti_pattern": "Repeating `int(os.getenv(...))` or partial range checks across multiple downstream services.",
        "choke_point_guidance": "Place all boundary parsing in `core`/`config` and forbid raw env/wire reads above it.",
        "source": "builtin",
    },
}

_RUST_SERDE_DERIVE_RE = re.compile(r"#\s*\[\s*derive\s*\([^)]*(?:Serialize|Deserialize)[^)]*\)\s*\]")
_RUST_FLOAT_FIELD_RE = re.compile(r":\s*(?:Option\s*<\s*)?f(?:32|64)\b")
_RUST_PUB_TRAIT_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+trait\s+[A-Za-z_][A-Za-z0-9_]*")
_RUST_TRY_FROM_RE = re.compile(r"\bimpl\b[^{]*\bTryFrom\s*<")
_RUST_BOUNDED_QUEUE_RE = re.compile(r"\b(?:VecDeque|sync_channel|Bounded|RingBuffer)\b")
_RUST_AST_GUARD_RE = re.compile(r"\b(?:proc_macro|proc_macro2|syn::|clippy::disallowed)")
_RUST_RAW_IO_RE = re.compile(r"\b(?:std::fs::File::open|std::process::Command::new|std::fs::read_to_string)\b")
_RUST_MATCH_STATE_RE = re.compile(r"\bmatch\s*\(\s*[^,\n]+,\s*[^)\n]+\)")


def _matches_pattern_glob(rel_posix: str, pattern: str) -> bool:
    norm = strip_leading_dot_slash(rel_posix)
    pat = strip_leading_dot_slash(pattern)
    if not pat:
        return False
    regex_parts: List[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        if pat[i : i + 3] == "**/":
            regex_parts.append("(?:.*/)?")
            i += 3
        elif pat[i : i + 2] == "**":
            regex_parts.append(".*")
            i += 2
        elif pat[i] == "*":
            regex_parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            regex_parts.append("[^/]")
            i += 1
        else:
            regex_parts.append(re.escape(pat[i]))
            i += 1
    regex_parts.append(r"\Z")
    return bool(re.match("".join(regex_parts), norm))


def load_pattern_catalog(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    """Merge built-in Python+Rust pattern cards with optional repo-local `spec/patterns/*.md` overrides (#118)."""
    catalog: Dict[str, Dict[str, Any]] = {pid: dict(card) for pid, card in BUILTIN_PATTERN_CATALOG.items()}
    patterns_dir = spec_path / "patterns"
    if not (patterns_dir.exists() or patterns_dir.is_symlink()):
        return catalog

    try:
        resolved_dir, _ = ensure_path_inside_root(patterns_dir, repo_root, source=f"{spec_rel}/patterns")
    except SpecGuardError as exc:
        errors.append(f"[Patterns] {exc}")
        return catalog
    if not resolved_dir.is_dir():
        return catalog

    seen_repo_ids: Set[str] = set()
    for pf in sorted(resolved_dir.glob("*.md")):
        if pf.name.startswith("."):
            continue
        try:
            resolved_pf, rel_pf = ensure_path_inside_root(pf, repo_root, source=f"{spec_rel}/patterns/{pf.name}")
            raw_text = resolved_pf.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(raw_text, source=rel_pf)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Patterns] {exc}")
            continue

        fm = parsed.frontmatter
        unknown = sorted(set(fm.keys()) - PATTERN_CARD_ALLOWED_KEYS)
        if unknown:
            errors.append(f"[Patterns] {rel_pf}: unknown frontmatter keys {unknown}")
        missing = [k for k in PATTERN_CARD_REQUIRED_KEYS if k not in fm]
        if missing:
            errors.append(f"[Patterns] {rel_pf}: missing required frontmatter keys {missing}")
            continue

        try:
            pid = require_nonempty_str(fm["id"], field="id", source=rel_pf)
            title = require_nonempty_str(fm["title"], field="title", source=rel_pf)
            pattern_txt = require_nonempty_str(fm["pattern"], field="pattern", source=rel_pf)
            anti_txt = require_nonempty_str(fm["anti_pattern"], field="anti_pattern", source=rel_pf)
            languages = (
                require_str_list(fm["languages"], field="languages", source=rel_pf, allow_empty=False)
                if "languages" in fm
                else ["python", "rust"]
            )
            path_globs = (
                require_str_list(fm["path_globs"], field="path_globs", source=rel_pf)
                if "path_globs" in fm
                else []
            )
            py_idiom = (
                require_nonempty_str(fm["python_idiom"], field="python_idiom", source=rel_pf)
                if "python_idiom" in fm
                else ""
            )
            rs_idiom = (
                require_nonempty_str(fm["rust_idiom"], field="rust_idiom", source=rel_pf)
                if "rust_idiom" in fm
                else ""
            )
            choke_guidance = (
                require_nonempty_str(fm["choke_point_guidance"], field="choke_point_guidance", source=rel_pf)
                if "choke_point_guidance" in fm
                else ""
            )
        except SpecGuardError as exc:
            errors.append(f"[Patterns] {exc}")
            continue

        bad_langs = [lang for lang in languages if lang not in VALID_PATTERN_LANGUAGES]
        if bad_langs:
            errors.append(
                f"[Patterns] {rel_pf}: invalid languages {bad_langs}; allowed={sorted(VALID_PATTERN_LANGUAGES)}"
            )
            continue
        if pid in seen_repo_ids:
            errors.append(f"[Patterns] {rel_pf}: duplicate repo pattern id {pid!r}")
            continue
        seen_repo_ids.add(pid)

        merged = dict(catalog.get(pid, {}))
        merged.update(
            {
                "id": pid,
                "title": title,
                "languages": languages,
                "path_globs": path_globs or list(merged.get("path_globs") or ()),
                "pattern": pattern_txt,
                "anti_pattern": anti_txt,
                "source": rel_pf,
            }
        )
        if py_idiom:
            merged["python_idiom"] = py_idiom
        if rs_idiom:
            merged["rust_idiom"] = rs_idiom
        if choke_guidance:
            merged["choke_point_guidance"] = choke_guidance
        catalog[pid] = merged

    return catalog


def detect_python_file_pattern_triggers(file_path: Path, rel_posix: str) -> List[Tuple[str, str]]:
    """Return deterministic `(archetype_id, reason)` triggers from a Python file via pure-stdlib `ast`."""
    try:
        src = file_path.read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(src, filename=rel_posix)
    except (OSError, SyntaxError):
        return []

    hits: List[Tuple[str, str]] = []
    seen: Set[str] = set()

    def _add(pid: str, reason: str) -> None:
        if pid not in seen:
            seen.add(pid)
            hits.append((pid, reason))

    imports: Set[str] = set()
    has_dataclass = False
    has_float_ann = False
    has_protocol_or_abc = False
    has_queue_or_deque = False
    has_sqlite_or_replace = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
            for alias in node.names:
                if alias.name in ("Protocol", "ABC"):
                    has_protocol_or_abc = True
                elif alias.name in ("deque", "Queue"):
                    has_queue_or_deque = True
                elif alias.name == "dataclass":
                    has_dataclass = True
        elif isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                dec_name = dec.id if isinstance(dec, ast.Name) else (
                    dec.func.id if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name) else ""
                )
                if dec_name == "dataclass":
                    has_dataclass = True
            for base in node.bases:
                bname = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else "")
                if bname in ("Protocol", "ABC"):
                    has_protocol_or_abc = True
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.annotation, ast.Name) and node.annotation.id == "float":
                has_float_ann = True
        elif isinstance(node, ast.Attribute):
            if node.attr == "replace" and isinstance(node.value, ast.Name) and node.value.id == "os":
                has_sqlite_or_replace = True
            elif node.attr in ("deque", "Queue"):
                has_queue_or_deque = True

    if "ast" in imports and any(tok in rel_posix.lower() for tok in ("guard", "check", "lint", "audit")):
        _add("ast-guard", f"python_ast_import:{rel_posix}")
    if has_dataclass and (has_float_ann or any(tok in rel_posix.lower() for tok in ("snapshot", "dto", "telemetry"))):
        _add("snapshot-dto", f"python_dataclass_dto:{rel_posix}")
    if has_protocol_or_abc:
        _add("multi-backend", f"python_protocol_abc:{rel_posix}")
    if has_queue_or_deque:
        _add("bounded-queue", f"python_queue_deque:{rel_posix}")
    if ("sqlite3" in imports or has_sqlite_or_replace) and any(
        tok in rel_posix.lower() for tok in ("outbox", "spool", "sync", "ledger", "state")
    ):
        _add("offline-sync", f"python_outbox_sync:{rel_posix}")
    return hits


def detect_rust_file_pattern_triggers(file_path: Path, rel_posix: str) -> List[Tuple[str, str]]:
    """Return deterministic `(archetype_id, reason)` triggers from a Rust file via `_spec_rust.py`."""
    try:
        raw = file_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return []

    stripped = strip_rust_comments_and_literals(raw)
    hits: List[Tuple[str, str]] = []
    seen: Set[str] = set()

    def _add(pid: str, reason: str) -> None:
        if pid not in seen:
            seen.add(pid)
            hits.append((pid, reason))

    if _RUST_AST_GUARD_RE.search(stripped) or (
        _RUST_RAW_IO_RE.search(stripped) and any(tok in rel_posix.lower() for tok in ("guard", "gateway", "proc", "sys"))
    ):
        _add("ast-guard", f"rust_guard_or_raw_io:{rel_posix}")
    if _RUST_SERDE_DERIVE_RE.search(stripped) and (
        _RUST_FLOAT_FIELD_RE.search(stripped) or any(tok in rel_posix.lower() for tok in ("snapshot", "dto", "telemetry"))
    ):
        _add("snapshot-dto", f"rust_serde_dto:{rel_posix}")
    if _RUST_PUB_TRAIT_RE.search(stripped):
        _add("multi-backend", f"rust_pub_trait:{rel_posix}")
    if _RUST_BOUNDED_QUEUE_RE.search(stripped):
        _add("bounded-queue", f"rust_bounded_queue:{rel_posix}")
    if _RUST_TRY_FROM_RE.search(stripped):
        _add("boundary-validator", f"rust_try_from:{rel_posix}")
    if _RUST_MATCH_STATE_RE.search(stripped) and any(tok in rel_posix.lower() for tok in ("fsm", "state")):
        _add("state-machine", f"rust_state_match:{rel_posix}")
    return hits


def match_patterns_for_context(
    root: Path,
    *,
    resolved_targets: Sequence[Mapping[str, Any]],
    matched_nodes: Sequence[Mapping[str, Any]],
    governed_contracts: Mapping[str, Mapping[str, Any]],
    matched_contract_paths: Sequence[str],
    catalog: Mapping[str, Mapping[str, Any]],
    canonical_bases: Sequence[Mapping[str, Any]] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Select matching design pattern cards and `canonical_bases` for `--context-for` targets (#118, #120)."""
    trigger_reasons: Dict[str, List[str]] = {}
    target_paths: List[str] = []
    target_langs: Set[str] = set()

    def _record(pid: str, reason: str) -> None:
        if pid not in catalog:
            return
        bucket = trigger_reasons.setdefault(pid, [])
        if reason not in bucket:
            bucket.append(reason)

    for entry in resolved_targets:
        norm = str(entry.get("normalized") or "").strip()
        if norm:
            target_paths.append(norm)
            if norm.endswith(".py"):
                target_langs.add("python")
            elif norm.endswith(".rs"):
                target_langs.add("rust")

    for node in matched_nodes:
        nid = str(node.get("id") or "")
        for arch in node.get("pattern_archetypes") or ():
            _record(str(arch), f"node_tag:{nid}")

    for cpath in matched_contract_paths:
        gc = governed_contracts.get(cpath)
        if isinstance(gc, Mapping):
            for arch in gc.get("pattern_archetypes") or ():
                _record(str(arch), f"contract_tag:{cpath}")

    root_resolved = Path(root).resolve()
    for norm in target_paths:
        for pid, card in catalog.items():
            for glob_pat in card.get("path_globs") or ():
                if _matches_pattern_glob(norm, str(glob_pat)):
                    _record(pid, f"path_glob:{norm}")
                    break
        try:
            fp, _ = ensure_path_inside_root(root_resolved / norm, root_resolved, source="context_for")
        except SpecGuardError:
            continue
        if fp.is_file():
            if norm.endswith(".py"):
                for pid, reason in detect_python_file_pattern_triggers(fp, norm):
                    _record(pid, reason)
            elif norm.endswith(".rs"):
                for pid, reason in detect_rust_file_pattern_triggers(fp, norm):
                    _record(pid, reason)

    matched_bases: List[Dict[str, Any]] = []
    seen_base_ids: Set[str] = set()
    for base in canonical_bases:
        bid = str(base.get("id") or "")
        b_lang = str(base.get("language") or "")
        b_arch = str(base.get("archetype") or "")
        b_globs = list(base.get("required_for_globs") or ())
        b_mod = str(base.get("module") or "")

        hit = False
        for norm in target_paths:
            if norm == b_mod or any(_matches_pattern_glob(norm, g) for g in b_globs):
                hit = True
                break
        if not hit and b_arch and b_arch in trigger_reasons:
            if not target_langs or b_lang in target_langs:
                hit = True
        if hit and bid not in seen_base_ids:
            seen_base_ids.add(bid)
            matched_bases.append(dict(base))
            if b_arch:
                _record(b_arch, f"canonical_base:{bid}")

    eff_langs: Set[str] = target_langs if target_langs else {"python", "rust"}
    matched_patterns: List[Dict[str, Any]] = []
    for pid in sorted(trigger_reasons):
        card = catalog[pid]
        card_langs = set(card.get("languages") or ("python", "rust"))
        if target_langs and not (card_langs & target_langs):
            continue
        item: Dict[str, Any] = {
            "id": pid,
            "title": card["title"],
            "pattern": card["pattern"],
            "anti_pattern": card["anti_pattern"],
            "triggered_by": trigger_reasons[pid],
            "source": card.get("source", "builtin"),
        }
        if "python" in eff_langs and card.get("python_idiom"):
            item["python_idiom"] = card["python_idiom"]
        if "rust" in eff_langs and card.get("rust_idiom"):
            item["rust_idiom"] = card["rust_idiom"]
        if card.get("choke_point_guidance"):
            item["choke_point_guidance"] = card["choke_point_guidance"]
        matched_patterns.append(item)

    return matched_patterns, matched_bases


def _git_added_files_since_base(root: Path, base_ref: str) -> Tuple[Optional[Set[str]], Optional[str]]:
    ref = str(base_ref or "").strip()
    if not ref or ref.startswith("-"):
        return None, f"[PatternCommitmentGitError] Invalid base_ref {base_ref!r}"
    root_resolved = Path(root).resolve()
    try:
        if ref in GIT_EMPTY_TREE_SHAS:
            diff_args = ["git", "-C", str(root_resolved), "diff", "--name-only", "--diff-filter=A", ref, "--"]
        else:
            mb = subprocess.run(
                ["git", "-C", str(root_resolved), "merge-base", ref, "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15.0,
            )
            if mb.returncode != 0 or not mb.stdout.strip():
                detail = (mb.stderr or mb.stdout or "").strip()
                return None, f"[PatternCommitmentGitError] Failed resolving merge-base for {ref!r}: {detail}"
            base_sha = mb.stdout.strip().splitlines()[0].strip()
            diff_args = ["git", "-C", str(root_resolved), "diff", "--name-only", "--diff-filter=A", base_sha, "--"]

        proc = subprocess.run(
            diff_args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            return None, f"[PatternCommitmentGitError] git diff failed for {ref!r}: {detail}"
        added = {strip_leading_dot_slash(ln) for ln in proc.stdout.splitlines() if ln.strip()}

        untracked = subprocess.run(
            ["git", "-C", str(root_resolved), "ls-files", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if untracked.returncode == 0:
            added.update(strip_leading_dot_slash(ln) for ln in untracked.stdout.splitlines() if ln.strip())
        return added, None
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"[PatternCommitmentGitError] git error for {ref!r}: {exc}"


def _has_nonempty_pattern_field(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return any(isinstance(item, str) and bool(item.strip()) for item in value)
    return False


def audit_pattern_commitments(
    root: Path,
    *,
    nodes: Mapping[str, Mapping[str, Any]],
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
    governed_contracts: Mapping[str, Mapping[str, Any]],
    cfg: ProjectConfig,
    base_ref: Optional[str] = None,
) -> Tuple[List[str], List[str]]:
    """Validate pre-edit `design_pattern` + `rejected_antipattern` commitments on newly added docs (#119).

    Returns `(errors, warnings)` honoring `cfg.spec.pattern_commitment_policy`:
      - `"off"`: returns `([], [])`
      - `"advise"` (default): emits actionable warnings without breaking existing repos
      - `"enforce"`: fails closed with `[PatternCommitmentMissing]` errors
    """
    policy = str(getattr(cfg.spec, "pattern_commitment_policy", "advise") or "advise")
    if policy == "off":
        return [], []

    archetype_nodes: Dict[str, List[str]] = {
        nid: list(node.get("pattern_archetypes") or ())
        for nid, node in nodes.items()
        if node.get("pattern_archetypes")
    }
    has_contract_archetypes = any(
        isinstance(gc, Mapping) and bool(gc.get("pattern_archetypes"))
        for gc in governed_contracts.values()
    )
    if not archetype_nodes and not has_contract_archetypes:
        return [], []

    added_files: Optional[Set[str]] = None
    if base_ref is not None:
        added_files, git_err = _git_added_files_since_base(root, base_ref)
        if git_err is not None:
            return ([git_err], []) if policy == "enforce" else ([], [git_err])

    findings: List[str] = []

    for did, dec in sorted(decs.items()):
        rel = strip_leading_dot_slash(str(dec.get("path") or ""))
        status = str(dec.get("status") or "")
        # Grandfather pre-existing docs: check only newly added files (when base_ref known)
        # or provisional/pending docs (when no base_ref is provided).
        if added_files is not None:
            if rel not in added_files:
                continue
        elif status not in ("provisional", "pending_decision"):
            continue

        linked_archetypes: Set[str] = set()
        for cid in dec.get("capabilities") or ():
            cap = caps.get(cid)
            if cap and cap.get("owner_node") in archetype_nodes:
                linked_archetypes.update(archetype_nodes[cap["owner_node"]])
        if not linked_archetypes:
            continue

        missing_fields: List[str] = []
        if not _has_nonempty_pattern_field(dec.get("design_pattern")):
            missing_fields.append("design_pattern")
        if not _has_nonempty_pattern_field(dec.get("rejected_antipattern")):
            missing_fields.append("rejected_antipattern")
        if missing_fields:
            arches = ", ".join(sorted(linked_archetypes))
            findings.append(
                f"[PatternCommitmentMissing] {rel} ({did}) targets archetype-tagged node ({arches}) "
                f"but omits frontmatter field(s): {', '.join(missing_fields)}"
            )

    for ckey, gc in sorted(governed_contracts.items()):
        if not isinstance(gc, Mapping):
            continue
        rel = strip_leading_dot_slash(str(gc.get("path") or ckey))
        cid_label = str(gc.get("id") or ckey)
        status = str(gc.get("status") or "")
        if added_files is not None:
            if rel not in added_files:
                continue
        elif status != "draft":
            continue

        prod_node = str(gc.get("producer_node") or "")
        linked_archetypes = set(gc.get("pattern_archetypes") or ())
        if prod_node in archetype_nodes:
            linked_archetypes.update(archetype_nodes[prod_node])
        if not linked_archetypes:
            continue

        missing_fields = []
        if not _has_nonempty_pattern_field(gc.get("design_pattern")):
            missing_fields.append("design_pattern")
        if not _has_nonempty_pattern_field(gc.get("rejected_antipattern")):
            missing_fields.append("rejected_antipattern")
        if missing_fields:
            arches = ", ".join(sorted(linked_archetypes))
            findings.append(
                f"[PatternCommitmentMissing] {rel} ({cid_label}) targets archetype ({arches}) "
                f"but omits frontmatter field(s): {', '.join(missing_fields)}"
            )

    if policy == "enforce":
        return findings, []
    return [], findings


def render_patterns_and_bases_context_markdown(
    ctx: Mapping[str, Any],
    *,
    trim_non_invariants: bool = False,
) -> List[str]:
    """Render triggered design pattern cards and canonical repo bases inside `--context-for` Markdown."""
    lines: List[str] = []
    bases = list(ctx.get("canonical_bases") or ())
    if bases:
        lines.extend(["", "## Canonical Repo Bases (Do Not Re-Implement)"])
        for base in bases:
            forb = ", ".join(f"`{c}`" for c in (base.get("forbidden_raw_calls") or ()))
            forb_txt = f" | forbidden_raw_calls: {forb}" if forb else ""
            lines.append(
                f"- `{base['id']}` (`{base['language']}`, `archetype={base['archetype']}`, `enforcement={base.get('enforcement', 'advise')}`): "
                f"use `{base['symbol']}` from `{base['module']}`{forb_txt}"
            )
            if base.get("description") and not trim_non_invariants:
                lines.append(f"  - {base['description']}")

    patterns = list(ctx.get("design_patterns") or ())
    if patterns:
        lines.extend(["", "## Design Patterns (Triggered)"])
        for pat in patterns:
            trigs = ", ".join(pat.get("triggered_by") or ())
            lines.append(f"- `{pat['id']}` — **{pat['title']}** (triggered by: `{trigs}`)")
            lines.append(f"  - **Pattern:** {pat['pattern']}")
            if not trim_non_invariants:
                if pat.get("python_idiom"):
                    lines.append(f"  - **Python:** {pat['python_idiom']}")
                if pat.get("rust_idiom"):
                    lines.append(f"  - **Rust:** {pat['rust_idiom']}")
            lines.append(f"  - **Anti-Pattern:** {pat['anti_pattern']}")

    commitment_hint = ctx.get("pattern_commitment_hint")
    if isinstance(commitment_hint, str) and commitment_hint.strip():
        lines.extend(["", f"> **Pattern Commitment:** {commitment_hint}"])

    return lines
