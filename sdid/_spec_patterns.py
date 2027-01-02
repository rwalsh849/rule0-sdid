"""Polyglot two-tier design pattern catalog (Intent Card + 5-language Realization Map), deterministic `--context-for` triggers, and scoped pattern commitment (#118, #119, #125).

Pure Python standard library; owned by `spec_engine` (`sdid/_spec_*.py`).
Zero third-party dependencies and zero consumer-repository hardcoding.
"""

from __future__ import annotations

import ast
import copy
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_pattern_catalog_extended import (
    ALL_BUILTIN_PATTERN_LANGUAGES,
    EXTENDED_BUILTIN_PATTERN_CATALOG,
    VALID_NORVIG_DISSOLUTION_TAGS as VALID_NORVIG_DISSOLUTION_TAGS,
    make_clean_room_provenance,
)
from sdid._spec_pattern_provenance import (
    PROVENANCE_ALLOWED_KEYS as PROVENANCE_ALLOWED_KEYS,
    scan_text_for_encumbrance_markers,
    validate_pattern_provenance as validate_pattern_provenance,
    verify_pattern_catalog_provenance as verify_pattern_catalog_provenance,
)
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
VALID_PATTERN_LANGUAGES: frozenset[str] = frozenset(
    {"python", "rust", "typescript", "cpp", "gdscript"}
)
VALID_PATTERN_CATEGORIES: frozenset[str] = frozenset(
    {"creational", "structural", "behavioral", "concurrency", "resilience", "safety-systems"}
)
VALID_REALIZATION_STATUSES: frozenset[str] = frozenset(
    {"native_feature", "stdlib", "idiom", "pattern_needed", "anti_pattern"}
)
REALIZATION_ENTRY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"status", "guidance", "idiom", "stdlib_primitives", "linter_rules"}
)

PATTERN_CARD_STRUCTURED_MAPPING_KEYS: Tuple[str, ...] = ("provenance",)
PATTERN_CARD_NESTED_MAPPING_KEYS: Tuple[str, ...] = ("realizations",)

LANGUAGE_EXTENSION_MAP: Mapping[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".rs": "rust",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".h": "cpp",
    ".gd": "gdscript",
}

_LANGUAGE_DISPLAY_NAMES: Mapping[str, str] = {
    "python": "Python",
    "rust": "Rust",
    "typescript": "TypeScript",
    "cpp": "C++",
    "gdscript": "GDScript",
}

_ALL_BUILTIN_LANGUAGES: List[str] = list(ALL_BUILTIN_PATTERN_LANGUAGES)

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
        # Tier A: Language-Independent Intent Card (#125, #126)
        "category",
        "intent",
        "problem_force",
        "invariant_contract",
        "structural_smells",
        "when_not_to_use",
        "norvig_dissolution",
        "provenance",
        # Tier B: Per-Language Realization Map (#125)
        "realizations",
    }
)


def infer_pattern_language(rel_posix: str) -> Optional[str]:
    """Infer a canonical pattern catalog language from a repo-relative file path."""
    norm = strip_leading_dot_slash(rel_posix).strip()
    if not norm:
        return None
    suffix = Path(norm).suffix.lower()
    return LANGUAGE_EXTENSION_MAP.get(suffix)


BUILTIN_PATTERN_CATALOG: Dict[str, Dict[str, Any]] = {
    "ast-guard": {
        "id": "ast-guard",
        "title": "Trusted Choke-Point / Gateway + Narrow AST/Lint Ban",
        "category": "safety-systems",
        "languages": list(_ALL_BUILTIN_LANGUAGES),
        "path_globs": [
            "scripts/rule0_*checks*.py",
            "scripts/*_guard*.py",
            "**/lints/*.rs",
            "**/guards/*.rs",
            "**/guards/*.ts",
            "**/guards/*.cpp",
            "**/guards/*.hpp",
            "**/guards/*.gd",
        ],
        "pattern": "Route all privileged or fragile I/O through one canonical audited gateway helper/module, then enforce a small (<50-line) syntactic ban on raw calls everywhere else.",
        "problem_force": "Privileged I/O, OS calls, or fragile primitives scattered across modules invite silent bypasses and force expensive per-callsite static verification.",
        "invariant_contract": "Every privileged or fragile call routes through one audited gateway module/helper; direct raw calls outside the gateway fail fast in static lint or AST checks.",
        "structural_smells": ["scattered-raw-io", "bespoke-cfg-verifier", "choke-point-bypass"],
        "when_not_to_use": "Small single-file scripts or isolated utilities with fewer than 3 callsites and no security or safety boundary to enforce.",
        "provenance": make_clean_room_provenance(
            [
                "https://docs.python.org/3/library/ast.html",
                "https://rust-lang.github.io/rust-clippy/master/",
            ]
        ),
        "python_idiom": "Expose one audited helper (e.g., `safe_read_proc()`) and ban raw `open()`/`subprocess` calls outside it via a shallow `ast.Call` check instead of a bespoke CFG/dataflow verifier.",
        "rust_idiom": "Confine raw `std::fs`/`std::process` access to one `pub(crate)` gateway module and ban raw methods elsewhere via `clippy.toml` (`disallowed-methods` / `disallowed-types`) + narrow token check.",
        "realizations": {
            "python": {
                "status": "idiom",
                "guidance": "Expose one audited helper (e.g., `safe_read_proc()`) and ban raw `open()`/`subprocess` calls outside it via a shallow `ast.Call` check instead of a bespoke CFG/dataflow verifier.",
                "stdlib_primitives": ["ast.NodeVisitor", "ast.Call"],
                "linter_rules": ["S603", "S607", "TID251"],
            },
            "rust": {
                "status": "idiom",
                "guidance": "Confine raw `std::fs`/`std::process` access to one `pub(crate)` gateway module and ban raw methods elsewhere via `clippy.toml` (`disallowed-methods` / `disallowed-types`) + narrow token check.",
                "stdlib_primitives": ["pub(crate)"],
                "linter_rules": ["clippy::disallowed_methods", "clippy::disallowed_types"],
            },
            "typescript": {
                "status": "idiom",
                "guidance": "Confine raw `node:fs`/`child_process`/`fetch` calls to one internal gateway module and ban direct imports elsewhere via `no-restricted-imports`.",
                "stdlib_primitives": ["ES module boundary"],
                "linter_rules": ["no-restricted-imports", "no-restricted-syntax"],
            },
            "cpp": {
                "status": "pattern_needed",
                "guidance": "Encapsulate raw OS/C-API calls inside a dedicated gateway translation unit and forbid direct POSIX/stdio calls in higher layers via header boundaries or `clang-tidy`.",
                "stdlib_primitives": ["std::filesystem"],
                "linter_rules": ["bugprone-suspicious-include", "cert-env33-c"],
            },
            "gdscript": {
                "status": "pattern_needed",
                "guidance": "Route all `FileAccess`/`OS.execute` calls through one dedicated gateway script and enforce a static scan forbidding raw calls in scene scripts.",
                "stdlib_primitives": ["FileAccess", "OS"],
                "linter_rules": ["UNSAFE_CALL_ARGUMENT"],
            },
        },
        "anti_pattern": "Hand-rolling a multi-hundred-line custom CFG/MUST-dataflow solver to prove every raw callsite safe.",
        "choke_point_guidance": "Declare the gateway in `system_graph.json` `canonical_bases` with `forbidden_raw_calls`.",
        "source": "builtin",
    },
    "snapshot-dto": {
        "id": "snapshot-dto",
        "title": "Parse, Don't Validate / Immutable Value Object",
        "category": "creational",
        "languages": list(_ALL_BUILTIN_LANGUAGES),
        "path_globs": [
            "**/*snapshot*.py",
            "**/*dto*.py",
            "**/*snapshot*.rs",
            "**/*dto*.rs",
            "**/*snapshot*.ts",
            "**/*dto*.ts",
            "**/*snapshot*.cpp",
            "**/*snapshot*.hpp",
            "**/*dto*.hpp",
            "**/*snapshot*.gd",
            "**/*dto*.gd",
        ],
        "pattern": "Construct immutable domain snapshots through a single validated constructor that rejects NaN/Inf, bool-as-int, and out-of-range fields at creation time.",
        "problem_force": "Untyped maps or mutable structs allow NaN/Inf, bool-as-int, and out-of-range values to propagate across layers, forcing repetitive defensive checks at every consumer.",
        "invariant_contract": "Domain snapshots are constructed exclusively through a validated factory/constructor rejecting non-finite numbers, invalid types, and out-of-range fields upfront, and expose immutable fields afterward.",
        "structural_smells": ["primitive-obsession", "repeated-isfinite-checks", "raw-dict-passing"],
        "when_not_to_use": "Ephemeral local tuples inside a single private helper that never cross a module, thread, or serialization boundary.",
        "provenance": make_clean_room_provenance(
            [
                "https://peps.python.org/pep-0557/",
                "https://docs.python.org/3/library/dataclasses.html",
                "https://rust-lang.github.io/api-guidelines/type-safety.html",
            ]
        ),
        "python_idiom": "Use `@dataclass(frozen=True)` (or inherit a canonical `BaseSnapshotDto`) with `__post_init__` enforcing `not isinstance(v, bool)` and `math.isfinite(v)`.",
        "rust_idiom": "Use validated newtypes (`FiniteF64`) and `TryFrom<RawSnapshot>` with `#[serde(try_from = \"RawSnapshot\")]` enforcing `.is_finite()` and range bounds.",
        "realizations": {
            "python": {
                "status": "stdlib",
                "guidance": "Use `@dataclass(frozen=True)` (or inherit a canonical `BaseSnapshotDto`) with `__post_init__` enforcing `not isinstance(v, bool)` and `math.isfinite(v)`.",
                "stdlib_primitives": ["dataclasses.dataclass", "math.isfinite"],
                "linter_rules": ["B008", "PLR0913"],
            },
            "rust": {
                "status": "idiom",
                "guidance": "Use validated newtypes (`FiniteF64`) and `TryFrom<RawSnapshot>` with `#[serde(try_from = \"RawSnapshot\")]` enforcing `.is_finite()` and range bounds.",
                "stdlib_primitives": ["std::convert::TryFrom", "f64::is_finite"],
                "linter_rules": ["clippy::float_cmp", "clippy::cast_possible_truncation"],
            },
            "typescript": {
                "status": "idiom",
                "guidance": "Use `Readonly<T>` interfaces constructed via a single `parseSnapshot()` factory asserting `Number.isFinite()` and freezing the returned object.",
                "stdlib_primitives": ["Readonly<T>", "Object.freeze", "Number.isFinite"],
                "linter_rules": ["@typescript-eslint/prefer-readonly"],
            },
            "cpp": {
                "status": "idiom",
                "guidance": "Expose `const` fields or read-only accessors with a private constructor and a static factory returning `std::expected`/`std::optional` after `std::isfinite()` checks.",
                "stdlib_primitives": ["std::expected", "std::optional", "std::isfinite"],
                "linter_rules": ["cppcoreguidelines-pro-type-member-init", "misc-non-private-member-variables-in-classes"],
            },
            "gdscript": {
                "status": "pattern_needed",
                "guidance": "Subclass `RefCounted` with a static `try_create()` factory validating `is_finite()` and range bounds before returning a read-only snapshot instance.",
                "stdlib_primitives": ["RefCounted", "is_finite"],
                "linter_rules": ["UNSAFE_PROPERTY_ACCESS"],
            },
        },
        "anti_pattern": "Passing raw `dict`/`serde_json::Value` blobs or re-checking `math.isfinite` ad hoc at every downstream consumer.",
        "choke_point_guidance": "Register the shared snapshot base/trait in `system_graph.json` `canonical_bases`.",
        "source": "builtin",
    },
    "offline-sync": {
        "id": "offline-sync",
        "title": "Transactional Outbox + Idempotency Key",
        "category": "resilience",
        "languages": list(_ALL_BUILTIN_LANGUAGES),
        "path_globs": [
            "**/*outbox*.py",
            "**/*spool*.py",
            "**/*sync*.py",
            "**/*outbox*.rs",
            "**/*spool*.rs",
            "**/*outbox*.ts",
            "**/*sync*.ts",
            "**/*outbox*.cpp",
            "**/*spool*.cpp",
            "**/*sync*.gd",
        ],
        "pattern": "Validate preconditions strictly before mutation, persist state + outbound intent atomically with an idempotency key, and isolate non-fatal post-commit cleanup.",
        "problem_force": "Updating local state and emitting external side effects in separate non-atomic steps risks partial writes, lost updates, or duplicate delivery across crashes and retries.",
        "invariant_contract": "Preconditions are validated before mutation; state and outbound intent commit atomically with a deterministic idempotency key; post-commit cleanup failures never roll back committed watermarks.",
        "structural_smells": ["non-atomic-file-write", "dual-write-without-outbox", "missing-idempotency-key"],
        "when_not_to_use": "Purely in-memory computations or ephemeral scratch outputs that can be regenerated cheaply without external delivery guarantees.",
        "provenance": make_clean_room_provenance(
            [
                "https://docs.python.org/3/library/sqlite3.html",
                "https://docs.python.org/3/library/os.html",
            ]
        ),
        "python_idiom": "Validate inputs before writes, commit via single SQLite transaction or atomic sibling temp-file + `os.replace()`, and key retries by deterministic `idempotency_key`.",
        "rust_idiom": "Use typed `IdempotencyKey` newtype, SQLite/WAL transaction or temp-file + `fs::rename` atomic commit, and explicit retry state enum.",
        "realizations": {
            "python": {
                "status": "stdlib",
                "guidance": "Validate inputs before writes, commit via single SQLite transaction or atomic sibling temp-file + `os.replace()`, and key retries by deterministic `idempotency_key`.",
                "stdlib_primitives": ["sqlite3.Connection", "tempfile.NamedTemporaryFile", "os.replace", "os.fsync"],
                "linter_rules": ["S108"],
            },
            "rust": {
                "status": "pattern_needed",
                "guidance": "Use typed `IdempotencyKey` newtype, SQLite/WAL transaction or temp-file + `fs::rename` atomic commit, and explicit retry state enum.",
                "stdlib_primitives": ["std::fs::File::sync_all", "std::fs::rename"],
                "linter_rules": ["clippy::unused_io_amount"],
            },
            "typescript": {
                "status": "pattern_needed",
                "guidance": "Persist state + outbound record in a single transactional store or temp-file + `fs.promises.rename()`, tagging each record with a deterministic idempotency key.",
                "stdlib_primitives": ["fs.promises.rename", "crypto.createHash"],
                "linter_rules": ["@typescript-eslint/no-floating-promises"],
            },
            "cpp": {
                "status": "pattern_needed",
                "guidance": "Write to a sibling temp file, flush + sync, and atomically swap via `std::filesystem::rename()` (or wrap state + outbox rows in one transaction) keyed by a deterministic idempotency token.",
                "stdlib_primitives": ["std::filesystem::rename", "std::ofstream"],
                "linter_rules": ["bugprone-unchecked-optional-access"],
            },
            "gdscript": {
                "status": "pattern_needed",
                "guidance": "Write serialized state + pending outbox records to a sibling `.tmp` file via `FileAccess`, flush, and swap with `DirAccess.rename_absolute()`, keying retries by deterministic ID.",
                "stdlib_primitives": ["FileAccess", "DirAccess.rename_absolute"],
                "linter_rules": ["RETURN_VALUE_DISCARDED"],
            },
        },
        "anti_pattern": "Direct in-place `.write_text()` mutations mixed with non-idempotent network calls or post-commit cleanup aborting watermarks.",
        "choke_point_guidance": "Centralize atomic spool/outbox mechanics in a single `BaseOutboxQueue` / `OutboxStore` trait.",
        "source": "builtin",
    },
    "multi-backend": {
        "id": "multi-backend",
        "title": "Ports & Adapters / Explicit Strategy Dispatch",
        "category": "structural",
        "languages": list(_ALL_BUILTIN_LANGUAGES),
        "path_globs": [
            "**/*backend*.py",
            "**/*adapter*.py",
            "**/*provider*.py",
            "**/*backend*.rs",
            "**/*adapter*.rs",
            "**/*backend*.ts",
            "**/*adapter*.ts",
            "**/*provider*.ts",
            "**/*backend*.cpp",
            "**/*adapter*.hpp",
            "**/*backend*.gd",
            "**/*adapter*.gd",
        ],
        "pattern": "Define a minimal port interface in the domain layer and dispatch strictly to explicit configured adapters without silent `='auto'` fallbacks.",
        "problem_force": "Hardcoding vendor or transport SDKs inside domain modules couples core logic to infrastructure and encourages silent `'auto'` fallback chains that hide misconfiguration.",
        "invariant_contract": "Domain logic depends only on a minimal port interface; concrete adapters are selected via explicit configuration and unknown backend identifiers fail closed.",
        "structural_smells": ["silent-auto-fallback", "sdk-leak-in-domain", "sprawling-backend-if-chain"],
        "when_not_to_use": "Single-implementation codepaths with no second backend, test double, or hardware abstraction requirement.",
        "provenance": make_clean_room_provenance(
            [
                "https://peps.python.org/pep-0544/",
                "https://rust-lang.github.io/api-guidelines/flexibility.html",
            ]
        ),
        "python_idiom": "Define a `typing.Protocol` or `abc.ABC` port and register concrete adapters in a typed map; fail closed on unknown backend names.",
        "rust_idiom": "Define a small `pub trait` port (or closed `enum Backend` for static dispatch) and fail closed with `Result<_, BackendError>` on unknown variants.",
        "realizations": {
            "python": {
                "status": "stdlib",
                "guidance": "Define a `typing.Protocol` or `abc.ABC` port and register concrete adapters in a typed map; fail closed on unknown backend names.",
                "stdlib_primitives": ["typing.Protocol", "abc.ABC"],
                "linter_rules": ["B024", "B027"],
            },
            "rust": {
                "status": "native_feature",
                "guidance": "Define a small `pub trait` port (or closed `enum Backend` for static dispatch) and fail closed with `Result<_, BackendError>` on unknown variants.",
                "stdlib_primitives": ["trait", "enum", "std::result::Result"],
                "linter_rules": ["clippy::wildcard_enum_match_arm"],
            },
            "typescript": {
                "status": "native_feature",
                "guidance": "Declare a minimal `interface` port plus a `Record<BackendKind, Adapter>` registry keyed by a closed string-literal union; fail closed on unknown keys.",
                "stdlib_primitives": ["interface", "Record<K, V>"],
                "linter_rules": ["@typescript-eslint/switch-exhaustiveness-check"],
            },
            "cpp": {
                "status": "idiom",
                "guidance": "Use a pure-virtual port base (`virtual ~BackendPort() = default;`) or C++20 `concept` + `std::variant` for closed static dispatch; reject unknown IDs explicitly.",
                "stdlib_primitives": ["std::variant", "std::unique_ptr", "concept"],
                "linter_rules": ["cppcoreguidelines-virtual-class-destructor"],
            },
            "gdscript": {
                "status": "idiom",
                "guidance": "Define a base `RefCounted`/`Resource` port script with explicit adapter registration in a `Dictionary` registry and fail closed on unknown backend keys.",
                "stdlib_primitives": ["RefCounted", "Resource", "Dictionary"],
                "linter_rules": ["UNSAFE_METHOD_ACCESS"],
            },
        },
        "anti_pattern": "Branching on `if backend == 'auto'` fallbacks or scattering provider-specific SDK calls through domain logic.",
        "choke_point_guidance": "Declare the port `Protocol`/`trait` in `system_graph.json` `canonical_bases`.",
        "source": "builtin",
    },
    "protocol-parser": {
        "id": "protocol-parser",
        "title": "Explicit Bounded Grammar & Fail-Closed Parser",
        "category": "safety-systems",
        "languages": list(_ALL_BUILTIN_LANGUAGES),
        "path_globs": [
            "**/*parser*.py",
            "**/*lexer*.py",
            "**/*protocol*.py",
            "**/*parser*.rs",
            "**/*lexer*.rs",
            "**/*parser*.ts",
            "**/*lexer*.ts",
            "**/*parser*.cpp",
            "**/*lexer*.cpp",
            "**/*parser*.gd",
        ],
        "pattern": "Enforce explicit max input size, nesting depth, and token counts upfront; reject malformed/ambiguous inputs fail-closed instead of best-effort regex scrubbing.",
        "problem_force": "Ad-hoc regex scrubbing or unbounded recursive parsers on untrusted wire/text formats risk catastrophic backtracking, stack exhaustion, and silent acceptance of trailing garbage.",
        "invariant_contract": "Max byte length, nesting depth, and token counts are enforced before or during single-pass parsing; malformed, ambiguous, or trailing-byte inputs fail closed with typed errors.",
        "structural_smells": ["unbounded-recursion", "dollar-anchor-newline-bug", "best-effort-regex-scrub"],
        "when_not_to_use": "Standard interchange formats (JSON, CSV, URLs) where a hardened standard-library parser already exists with strict validation hooks.",
        "provenance": make_clean_room_provenance(
            [
                "https://swehb.nasa.gov/",
                "https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final",
            ]
        ),
        "python_idiom": "Use an explicit single-pass tokenizer/scanner with `max_bytes`/`max_depth` caps and anchor full-string patterns with `\\Z` (never `$` allowing trailing `\\n`).",
        "rust_idiom": "Parse over bounded `&[u8]`/`&str` slices using `checked_add`/`checked_sub`, explicit `MAX_DEPTH`/`MAX_FRAME_BYTES` constants, and typed `ParseError`.",
        "realizations": {
            "python": {
                "status": "idiom",
                "guidance": "Use an explicit single-pass tokenizer/scanner with `max_bytes`/`max_depth` caps and anchor full-string patterns with `\\Z` (never `$` allowing trailing `\\n`).",
                "stdlib_primitives": ["re.Scanner", "memoryview", "struct.unpack_from"],
                "linter_rules": ["S105", "B023"],
            },
            "rust": {
                "status": "idiom",
                "guidance": "Parse over bounded `&[u8]`/`&str` slices using `checked_add`/`checked_sub`, explicit `MAX_DEPTH`/`MAX_FRAME_BYTES` constants, and typed `ParseError`.",
                "stdlib_primitives": ["slice::split_at_checked", "usize::checked_add", "std::str::from_utf8"],
                "linter_rules": ["clippy::indexing_slicing", "clippy::arithmetic_side_effects"],
            },
            "typescript": {
                "status": "idiom",
                "guidance": "Parse over `Uint8Array`/`DataView` or an explicit cursor index with upfront `byteLength` and `maxDepth` checks, rejecting leftover bytes fail-closed.",
                "stdlib_primitives": ["DataView", "Uint8Array", "TextDecoder"],
                "linter_rules": ["no-control-regex"],
            },
            "cpp": {
                "status": "idiom",
                "guidance": "Consume `std::span<const std::byte>` / `std::string_view` via bounds-checked cursor helpers with explicit `kMaxBytes`/`kMaxDepth` constants, returning `std::expected` on error.",
                "stdlib_primitives": ["std::span", "std::string_view", "std::expected"],
                "linter_rules": ["cppcoreguidelines-pro-bounds-pointer-arithmetic", "bugprone-narrowing-conversions"],
            },
            "gdscript": {
                "status": "pattern_needed",
                "guidance": "Parse `PackedByteArray` via `StreamPeerBuffer` or an explicit offset cursor checking `size()` and `MAX_DEPTH` before every read, failing closed on trailing unread bytes.",
                "stdlib_primitives": ["PackedByteArray", "StreamPeerBuffer"],
                "linter_rules": ["INTEGER_DIVISION"],
            },
        },
        "anti_pattern": "Unbounded recursive parsing, catastrophic backtracking regexes, or silently ignoring malformed trailing bytes.",
        "choke_point_guidance": "Keep wire/grammar parsing inside one dedicated parser module with negative fuzz/adversarial tests.",
        "source": "builtin",
    },
    "bounded-queue": {
        "id": "bounded-queue",
        "title": "Bounded Ring / Channel With Explicit Backpressure",
        "category": "concurrency",
        "languages": list(_ALL_BUILTIN_LANGUAGES),
        "path_globs": [
            "**/*queue*.py",
            "**/*buffer*.py",
            "**/*ring*.py",
            "**/*queue*.rs",
            "**/*ring*.rs",
            "**/*queue*.ts",
            "**/*ring*.ts",
            "**/*queue*.cpp",
            "**/*ring*.hpp",
            "**/*queue*.gd",
            "**/*ring*.gd",
        ],
        "pattern": "Cap every in-memory queue/buffer with a finite capacity and explicit overflow policy (reject, block with timeout, or count explicit drops).",
        "problem_force": "Unbounded in-memory buffers accumulate silently when producers outpace consumers, causing memory exhaustion (OOM) or unobservable latency spikes under burst load.",
        "invariant_contract": "Every queue or buffer enforces a finite capacity cap with an explicit, observable overflow policy (reject, finite timeout, or drop with monotonic telemetry counter).",
        "structural_smells": ["unbounded-queue", "silent-item-drop", "blocking-without-timeout"],
        "when_not_to_use": "Finite batch collections whose upper bound is already statically guaranteed by input size limits at ingress.",
        "provenance": make_clean_room_provenance(
            [
                "https://docs.python.org/3/library/collections.html",
                "https://docs.python.org/3/library/queue.html",
            ]
        ),
        "python_idiom": "Use `collections.deque(maxlen=cap)` or `queue.Queue(maxsize=cap)` with explicit finite `timeout=` and observable drop/full counters.",
        "rust_idiom": "Use bounded `std::sync::mpsc::sync_channel(cap)` / `VecDeque::with_capacity(cap)` with explicit `try_push` returning `Err(Full)` rather than unbounded `Vec::push`.",
        "realizations": {
            "python": {
                "status": "stdlib",
                "guidance": "Use `collections.deque(maxlen=cap)` or `queue.Queue(maxsize=cap)` with explicit finite `timeout=` and observable drop/full counters.",
                "stdlib_primitives": ["collections.deque", "queue.Queue", "asyncio.Queue"],
                "linter_rules": ["PERF401"],
            },
            "rust": {
                "status": "stdlib",
                "guidance": "Use bounded `std::sync::mpsc::sync_channel(cap)` / `VecDeque::with_capacity(cap)` with explicit `try_push` returning `Err(Full)` rather than unbounded `Vec::push`.",
                "stdlib_primitives": ["std::sync::mpsc::sync_channel", "std::collections::VecDeque"],
                "linter_rules": ["clippy::large_types_passed_by_value"],
            },
            "typescript": {
                "status": "pattern_needed",
                "guidance": "Wrap a fixed-size ring array (`Array(cap)` with head/tail indices) enforcing `maxSize` and returning an explicit overflow result or incrementing drop counters.",
                "stdlib_primitives": ["Array", "TypedArray"],
                "linter_rules": ["no-constant-condition"],
            },
            "cpp": {
                "status": "pattern_needed",
                "guidance": "Use a fixed-capacity ring over `std::array<T, N>` (or bounded `std::deque` with `std::mutex` + `std::condition_variable::wait_for`) and explicit full-queue rejection or drop telemetry.",
                "stdlib_primitives": ["std::array", "std::deque", "std::condition_variable::wait_for"],
                "linter_rules": ["concurrency-mt-unsafe"],
            },
            "gdscript": {
                "status": "pattern_needed",
                "guidance": "Implement a fixed-capacity ring over a pre-sized `Array` with explicit `capacity`, head/tail indices, and a drop counter instead of unbounded `Array.append()`.",
                "stdlib_primitives": ["Array", "Mutex"],
                "linter_rules": ["UNSAFE_CAST"],
            },
        },
        "anti_pattern": "Unbounded in-memory lists/channels that OOM under burst load or silently discard items without telemetry.",
        "choke_point_guidance": "Share one bounded queue primitive across producers and consumers.",
        "source": "builtin",
    },
    "state-machine": {
        "id": "state-machine",
        "title": "Table-Driven Declarative FSM",
        "category": "behavioral",
        "languages": list(_ALL_BUILTIN_LANGUAGES),
        "path_globs": [
            "**/*fsm*.py",
            "**/*state_machine*.py",
            "**/*fsm*.rs",
            "**/*state_machine*.rs",
            "**/*fsm*.ts",
            "**/*state_machine*.ts",
            "**/*fsm*.cpp",
            "**/*state_machine*.hpp",
            "**/*fsm*.gd",
            "**/*state_machine*.gd",
        ],
        "pattern": "Represent states, events, and legal transitions in an explicit declarative table (or `spec/machines/*.fsm.yaml`) so illegal transitions fail closed.",
        "problem_force": "Scattered boolean flags create exponential implicit state combinations where illegal lifecycle transitions slip silently through ad-hoc conditional branches.",
        "invariant_contract": "Legal states, events, and transitions are enumerated in one exhaustive table or enum match (or `spec/machines/*.fsm.yaml`); every undeclared `(state, event)` pair fails closed.",
        "structural_smells": ["boolean-flag-soup", "wildcard-state-transition", "implicit-lifecycle-state"],
        "when_not_to_use": "Simple two-state boolean toggles (e.g., enabled/disabled) with no event-driven transition guards or lifecycle invariants.",
        "provenance": make_clean_room_provenance(
            [
                "https://docs.python.org/3/library/enum.html",
                "https://rust-lang.github.io/api-guidelines/type-safety.html",
            ]
        ),
        "python_idiom": "Encode transitions as an immutable `(State, Event) -> State` table (or `spec/machines/*.fsm.yaml`) instead of nested `if/elif` flag webs.",
        "rust_idiom": "Use an exhaustive `match (state, event)` over explicit enums (no `_ =>` wildcard swallowing new states) or typestate wrappers.",
        "realizations": {
            "python": {
                "status": "idiom",
                "guidance": "Encode transitions as an immutable `(State, Event) -> State` table (or `spec/machines/*.fsm.yaml`) instead of nested `if/elif` flag webs.",
                "stdlib_primitives": ["enum.Enum", "types.MappingProxyType"],
                "linter_rules": ["PLR0911", "PLR0912"],
            },
            "rust": {
                "status": "native_feature",
                "guidance": "Use an exhaustive `match (state, event)` over explicit enums (no `_ =>` wildcard swallowing new states) or typestate wrappers.",
                "stdlib_primitives": ["enum", "match"],
                "linter_rules": ["clippy::wildcard_enum_match_arm", "clippy::match_wildcard_for_single_variants"],
            },
            "typescript": {
                "status": "native_feature",
                "guidance": "Model states as a discriminated union and dispatch via exhaustive `switch` with a `never` exhaustiveness check (or typed transition table).",
                "stdlib_primitives": ["discriminated union", "never"],
                "linter_rules": ["@typescript-eslint/switch-exhaustiveness-check"],
            },
            "cpp": {
                "status": "idiom",
                "guidance": "Model states as `enum class` or `std::variant<StateA, StateB, ...>` with exhaustive `std::visit` overload handlers and fail-closed rejection of illegal transitions.",
                "stdlib_primitives": ["enum class", "std::variant", "std::visit"],
                "linter_rules": ["clang-diagnostic-switch-enum", "bugprone-switch-missing-default-case"],
            },
            "gdscript": {
                "status": "idiom",
                "guidance": "Define `enum State` + `enum Event` with a constant `TRANSITIONS` lookup `Dictionary` and fail closed via `assert`/`push_error` on undeclared transitions instead of boolean flags.",
                "stdlib_primitives": ["enum", "Dictionary"],
                "linter_rules": ["SHADOWED_VARIABLE"],
            },
        },
        "anti_pattern": "Sprawling boolean flags (`is_ready`, `was_started`, `retry_pending`) mutating ad hoc across methods.",
        "choke_point_guidance": "Define critical lifecycles in `spec/machines/*.fsm.yaml` validated via `sdid machines`.",
        "source": "builtin",
    },
    "boundary-validator": {
        "id": "boundary-validator",
        "title": "Single Ingress Validation Boundary",
        "category": "safety-systems",
        "languages": list(_ALL_BUILTIN_LANGUAGES),
        "path_globs": [
            "**/*config*.py",
            "**/*validator*.py",
            "**/*ingress*.py",
            "**/*config*.rs",
            "**/*validator*.rs",
            "**/*config*.ts",
            "**/*validator*.ts",
            "**/*config*.cpp",
            "**/*validator*.hpp",
            "**/*config*.gd",
            "**/*validator*.gd",
        ],
        "pattern": "Validate, normalize, and clamp external inputs once at the system boundary into typed domain structures so internal layers remain simple and trust-free.",
        "problem_force": "Parsing environment variables, CLI flags, or untrusted wire payloads inline across deep domain logic spreads inconsistent defaults, coercion bugs, and partial bounds checks.",
        "invariant_contract": "External inputs are validated, normalized, and range-checked once at ingress into typed structures; downstream modules consume typed config and forbid raw env/wire reads.",
        "structural_smells": ["scattered-getenv", "bool-as-int-coercion", "duplicated-boundary-validation"],
        "when_not_to_use": "Internal pure functions whose callers already pass validated domain types from the same trusted boundary.",
        "provenance": make_clean_room_provenance(
            [
                "https://docs.python.org/3/library/dataclasses.html",
                "https://rust-lang.github.io/api-guidelines/type-safety.html",
            ]
        ),
        "python_idiom": "Convert untrusted JSON/env inputs into frozen dataclasses with explicit `require_*` helpers rejecting `bool`-as-`int`, `NaN`/`Inf`, and unknown keys.",
        "rust_idiom": "Deserialize into `RawConfig`, convert once via `TryFrom<RawConfig> for Config`, and forbid raw stringly-typed config access downstream.",
        "realizations": {
            "python": {
                "status": "idiom",
                "guidance": "Convert untrusted JSON/env inputs into frozen dataclasses with explicit `require_*` helpers rejecting `bool`-as-`int`, `NaN`/`Inf`, and unknown keys.",
                "stdlib_primitives": ["dataclasses.dataclass", "json.loads", "math.isfinite"],
                "linter_rules": ["S105", "B006"],
            },
            "rust": {
                "status": "idiom",
                "guidance": "Deserialize into `RawConfig`, convert once via `TryFrom<RawConfig> for Config`, and forbid raw stringly-typed config access downstream.",
                "stdlib_primitives": ["std::convert::TryFrom", "std::env::var"],
                "linter_rules": ["clippy::unwrap_used", "clippy::expect_used"],
            },
            "typescript": {
                "status": "idiom",
                "guidance": "Validate `unknown` ingress payloads once in a boundary module using type guards (`typeof`, `Number.isFinite`, allowed-key checks) returning a frozen typed `Config`.",
                "stdlib_primitives": ["unknown", "Number.isFinite", "Object.freeze"],
                "linter_rules": ["@typescript-eslint/no-explicit-any", "@typescript-eslint/no-unsafe-assignment"],
            },
            "cpp": {
                "status": "idiom",
                "guidance": "Parse raw config/wire structs once at ingress into an immutable `Config` via a factory returning `std::expected<Config, ValidationError>` checking finiteness, bounds, and unknown keys.",
                "stdlib_primitives": ["std::expected", "std::from_chars", "std::isfinite"],
                "linter_rules": ["cert-err34-c", "bugprone-narrowing-conversions"],
            },
            "gdscript": {
                "status": "idiom",
                "guidance": "Validate raw `Dictionary`/`ConfigFile` payloads once inside a boundary parser returning a typed `RefCounted` config object, rejecting unknown keys and non-finite floats.",
                "stdlib_primitives": ["ConfigFile", "JSON.parse_string", "is_finite"],
                "linter_rules": ["UNSAFE_PROPERTY_ACCESS"],
            },
        },
        "anti_pattern": "Repeating `int(os.getenv(...))` or partial range checks across multiple downstream services.",
        "choke_point_guidance": "Place all boundary parsing in `core`/`config` and forbid raw env/wire reads above it.",
        "source": "builtin",
    },
}
BUILTIN_PATTERN_CATALOG.update(copy.deepcopy(EXTENDED_BUILTIN_PATTERN_CATALOG))

_RUST_SERDE_DERIVE_RE = re.compile(r"#\s*\[\s*derive\s*\([^)]*(?:Serialize|Deserialize)[^)]*\)\s*\]")
_RUST_FLOAT_FIELD_RE = re.compile(r":\s*(?:Option\s*<\s*)?f(?:32|64)\b")
_RUST_PUB_TRAIT_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+trait\s+[A-Za-z_][A-Za-z0-9_]*")
_RUST_TRY_FROM_RE = re.compile(r"\bimpl\b[^{]*\bTryFrom\s*<")
_RUST_BOUNDED_QUEUE_RE = re.compile(r"\b(?:VecDeque|sync_channel|Bounded|RingBuffer)\b")
_RUST_AST_GUARD_RE = re.compile(r"\b(?:proc_macro|proc_macro2|syn::|clippy::disallowed)")
_RUST_RAW_IO_RE = re.compile(r"\b(?:std::fs::File::open|std::process::Command::new|std::fs::read_to_string)\b")
_RUST_MATCH_STATE_RE = re.compile(r"\bmatch\s*\(\s*[^,\n]+,\s*[^)\n]+\)")
_RUST_BREAKER_SIGNAL_RE = re.compile(
    r"\b(?:HalfOpen|record_success|record_failure|consecutive_failures)\b"
)
_RUST_PERSIST_INGEST_RE = re.compile(
    r"\b(?:fs::rename|std::fs::rename|sync_all|rusqlite|sqlx|watermark|opened_at_utc|checkpoint_cursor)\b"
)


def match_pattern_glob(rel_posix: str, pattern: str) -> bool:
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


def _validate_provenance(raw: Any, *, source: str) -> Dict[str, Any]:
    if not isinstance(raw, Mapping) or not raw:
        raise SpecGuardError(f"{source}: Field 'provenance' must be a non-empty mapping")
    bad_keys = [k for k in raw.keys() if not isinstance(k, str)]
    if bad_keys:
        raise SpecGuardError(f"{source}: Field 'provenance' contains non-string keys {bad_keys!r}")
    unknown = sorted(set(raw.keys()) - PROVENANCE_ALLOWED_KEYS)
    if unknown:
        raise SpecGuardError(
            f"{source}: Field 'provenance' has unknown keys {unknown}; allowed={sorted(PROVENANCE_ALLOWED_KEYS)}"
        )
    out: Dict[str, Any] = {}
    if "license" in raw:
        out["license"] = require_nonempty_str(raw["license"], field="provenance.license", source=source)
    if "authorship" in raw:
        out["authorship"] = require_nonempty_str(raw["authorship"], field="provenance.authorship", source=source)
    if "sources" in raw:
        out["sources"] = require_str_list(
            raw["sources"], field="provenance.sources", source=source, allow_empty=False
        )
    if "references" in raw:
        out["references"] = require_str_list(
            raw["references"], field="provenance.references", source=source, allow_empty=True
        )
    if not any(out.get(k) for k in ("license", "sources", "authorship", "references")):
        raise SpecGuardError(
            f"{source}: Field 'provenance' must declare at least one of 'license', 'authorship', 'sources', or non-empty 'references'"
        )
    return out


def _validate_realizations(raw: Any, *, source: str) -> Dict[str, Dict[str, Any]]:
    if not isinstance(raw, Mapping) or not raw:
        raise SpecGuardError(f"{source}: Field 'realizations' must be a non-empty language mapping")
    out: Dict[str, Dict[str, Any]] = {}
    for raw_lang, raw_entry in raw.items():
        if not isinstance(raw_lang, str) or raw_lang not in VALID_PATTERN_LANGUAGES:
            raise SpecGuardError(
                f"{source}: invalid realization language {raw_lang!r}; allowed={sorted(VALID_PATTERN_LANGUAGES)}"
            )
        entry_field = f"realizations.{raw_lang}"
        if not isinstance(raw_entry, Mapping):
            raise SpecGuardError(f"{source}: Field {entry_field!r} must be a mapping")
        bad_entry_keys = [k for k in raw_entry.keys() if not isinstance(k, str)]
        if bad_entry_keys:
            raise SpecGuardError(
                f"{source}: Field {entry_field!r} contains non-string keys {bad_entry_keys!r}"
            )
        unknown = sorted(set(raw_entry.keys()) - REALIZATION_ENTRY_ALLOWED_KEYS)
        if unknown:
            raise SpecGuardError(
                f"{source}: Field {entry_field!r} has unknown keys {unknown}; "
                f"allowed={sorted(REALIZATION_ENTRY_ALLOWED_KEYS)}"
            )
        if "status" not in raw_entry:
            raise SpecGuardError(f"{source}: Field {entry_field!r} missing required key 'status'")
        status = require_nonempty_str(raw_entry["status"], field=f"{entry_field}.status", source=source)
        if status not in VALID_REALIZATION_STATUSES:
            raise SpecGuardError(
                f"{source}: invalid realization status {status!r} for {raw_lang!r}; "
                f"allowed={sorted(VALID_REALIZATION_STATUSES)}"
            )
        has_guidance = "guidance" in raw_entry
        has_idiom = "idiom" in raw_entry
        if not has_guidance and not has_idiom:
            raise SpecGuardError(
                f"{source}: Field {entry_field!r} must declare non-empty 'guidance' (or 'idiom')"
            )
        guidance_txt = (
            require_nonempty_str(raw_entry["guidance"], field=f"{entry_field}.guidance", source=source)
            if has_guidance
            else ""
        )
        idiom_txt = (
            require_nonempty_str(raw_entry["idiom"], field=f"{entry_field}.idiom", source=source)
            if has_idiom
            else ""
        )
        normalized_entry: Dict[str, Any] = {
            "status": status,
            "guidance": guidance_txt or idiom_txt,
        }
        if has_idiom:
            normalized_entry["idiom"] = idiom_txt
        if "stdlib_primitives" in raw_entry:
            normalized_entry["stdlib_primitives"] = require_str_list(
                raw_entry["stdlib_primitives"],
                field=f"{entry_field}.stdlib_primitives",
                source=source,
                allow_empty=True,
            )
        if "linter_rules" in raw_entry:
            normalized_entry["linter_rules"] = require_str_list(
                raw_entry["linter_rules"],
                field=f"{entry_field}.linter_rules",
                source=source,
                allow_empty=True,
            )
        out[raw_lang] = normalized_entry
    return out


def validate_pattern_card(
    raw_card: Mapping[str, Any],
    *,
    source: str = "<pattern_card>",
    allow_source_meta: bool = False,
) -> Dict[str, Any]:
    """Validate and normalize a Tier A + Tier B (or legacy v0.18.0) pattern card fail-closed (#125)."""
    if not isinstance(raw_card, Mapping):
        raise SpecGuardError(f"{source}: Pattern card must be a mapping")
    bad_card_keys = [k for k in raw_card.keys() if not isinstance(k, str)]
    if bad_card_keys:
        raise SpecGuardError(f"{source}: Pattern card contains non-string keys {bad_card_keys!r}")

    allowed = PATTERN_CARD_ALLOWED_KEYS | ({"source"} if allow_source_meta else set())
    unknown = sorted(set(raw_card.keys()) - allowed)
    if unknown:
        raise SpecGuardError(f"{source}: unknown frontmatter keys {unknown}")

    missing = [
        k
        for k in PATTERN_CARD_REQUIRED_KEYS
        if k not in raw_card and not (k == "pattern" and "intent" in raw_card)
    ]
    if missing:
        raise SpecGuardError(f"{source}: missing required frontmatter keys {missing}")

    pid = require_nonempty_str(raw_card["id"], field="id", source=source)
    title = require_nonempty_str(raw_card["title"], field="title", source=source)
    anti_txt = require_nonempty_str(raw_card["anti_pattern"], field="anti_pattern", source=source)

    pattern_txt = (
        require_nonempty_str(raw_card["pattern"], field="pattern", source=source)
        if "pattern" in raw_card
        else ""
    )
    intent_txt = (
        require_nonempty_str(raw_card["intent"], field="intent", source=source)
        if "intent" in raw_card
        else ""
    )

    normalized: Dict[str, Any] = {
        "id": pid,
        "title": title,
        "pattern": pattern_txt or intent_txt,
        "anti_pattern": anti_txt,
    }
    if intent_txt:
        normalized["intent"] = intent_txt

    if "category" in raw_card:
        category = require_nonempty_str(raw_card["category"], field="category", source=source)
        if category not in VALID_PATTERN_CATEGORIES:
            raise SpecGuardError(
                f"{source}: invalid category {category!r}; allowed={sorted(VALID_PATTERN_CATEGORIES)}"
            )
        normalized["category"] = category

    for opt_text_field in (
        "problem_force",
        "invariant_contract",
        "when_not_to_use",
        "python_idiom",
        "rust_idiom",
        "choke_point_guidance",
    ):
        if opt_text_field in raw_card:
            normalized[opt_text_field] = require_nonempty_str(
                raw_card[opt_text_field], field=opt_text_field, source=source
            )

    if "structural_smells" in raw_card:
        normalized["structural_smells"] = require_str_list(
            raw_card["structural_smells"], field="structural_smells", source=source, allow_empty=True
        )
    if "norvig_dissolution" in raw_card:
        tags = list(
            dict.fromkeys(
                require_str_list(
                    raw_card["norvig_dissolution"],
                    field="norvig_dissolution",
                    source=source,
                    allow_empty=False,
                )
            )
        )
        bad_tags = [t for t in tags if t not in VALID_NORVIG_DISSOLUTION_TAGS]
        if bad_tags:
            raise SpecGuardError(
                f"{source}: invalid norvig_dissolution tag(s) {bad_tags}; "
                f"allowed={sorted(VALID_NORVIG_DISSOLUTION_TAGS)}"
            )
        normalized["norvig_dissolution"] = tags
    if "path_globs" in raw_card:
        normalized["path_globs"] = require_str_list(
            raw_card["path_globs"], field="path_globs", source=source, allow_empty=True
        )
    if "provenance" in raw_card:
        normalized["provenance"] = _validate_provenance(raw_card["provenance"], source=source)

    realizations: Optional[Dict[str, Dict[str, Any]]] = None
    if "realizations" in raw_card:
        realizations = _validate_realizations(raw_card["realizations"], source=source)
        normalized["realizations"] = realizations

    if "languages" in raw_card:
        languages = list(
            dict.fromkeys(
                require_str_list(raw_card["languages"], field="languages", source=source, allow_empty=False)
            )
        )
        bad_langs = [lang for lang in languages if lang not in VALID_PATTERN_LANGUAGES]
        if bad_langs:
            raise SpecGuardError(
                f"{source}: invalid languages {bad_langs}; allowed={sorted(VALID_PATTERN_LANGUAGES)}"
            )
        if realizations is not None:
            undeclared = sorted(set(realizations) - set(languages))
            if undeclared:
                raise SpecGuardError(
                    f"{source}: realizations declares language(s) {undeclared} not listed in 'languages' {languages}"
                )
        normalized["languages"] = languages
    elif realizations is not None:
        normalized["languages"] = sorted(realizations.keys())

    if allow_source_meta and "source" in raw_card:
        normalized["source"] = require_nonempty_str(raw_card["source"], field="source", source=source)

    is_builtin = allow_source_meta and normalized.get("source") == "builtin"
    prov_errors = validate_pattern_provenance(
        normalized,
        source=source,
        require_clean_room=is_builtin,
    )
    if prov_errors:
        raise SpecGuardError("; ".join(prov_errors))

    return normalized


def load_pattern_catalog(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    """Merge built-in two-tier pattern cards with optional repo-local `spec/patterns/*.md` overrides (#118, #125)."""
    catalog: Dict[str, Dict[str, Any]] = {
        pid: copy.deepcopy(card) for pid, card in BUILTIN_PATTERN_CATALOG.items()
    }
    patterns_dir = spec_path / "patterns"
    if not (patterns_dir.exists() or patterns_dir.is_symlink()):
        return catalog

    try:
        resolved_dir, _ = ensure_path_inside_root(patterns_dir, repo_root, source=f"{spec_rel}/patterns")
    except SpecGuardError as exc:
        errors.append(f"[Patterns] {exc}")
        return catalog
    if not resolved_dir.is_dir():
        errors.append(f"[Patterns] {spec_rel}/patterns must be a directory")
        return catalog

    seen_repo_ids: Set[str] = set()
    for pf in sorted(resolved_dir.glob("*.md")):
        if pf.name.startswith("."):
            continue
        try:
            resolved_pf, rel_pf = ensure_path_inside_root(pf, repo_root, source=f"{spec_rel}/patterns/{pf.name}")
            raw_text = resolved_pf.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(
                raw_text,
                source=rel_pf,
                structured_mapping_keys=PATTERN_CARD_STRUCTURED_MAPPING_KEYS,
                nested_structured_mapping_keys=PATTERN_CARD_NESTED_MAPPING_KEYS,
            )
            validated_card = validate_pattern_card(parsed.frontmatter, source=rel_pf)
            body_hits = scan_text_for_encumbrance_markers(parsed.body)
            if body_hits:
                raise SpecGuardError(
                    f"[PatternProvenance] {rel_pf}: Forbidden encumbrance/copied-source marker(s) "
                    f"{body_hits} in Markdown body"
                )
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Patterns] {exc}")
            continue

        fm = parsed.frontmatter
        pid = validated_card["id"]
        if pid in seen_repo_ids:
            errors.append(f"[Patterns] {rel_pf}: duplicate repo pattern id {pid!r}")
            continue
        seen_repo_ids.add(pid)

        existing = catalog.get(pid)
        if existing is not None:
            merged = copy.deepcopy(existing)
            explicit_langs = "languages" in fm
            explicit_realizations = validated_card.get("realizations")

            for key, val in validated_card.items():
                if key in ("path_globs", "realizations", "languages"):
                    continue
                merged[key] = copy.deepcopy(val)
            if "provenance" not in fm:
                merged.pop("provenance", None)

            if validated_card.get("path_globs"):
                merged["path_globs"] = list(validated_card["path_globs"])

            if explicit_langs:
                merged["languages"] = list(validated_card["languages"])
            elif explicit_realizations is not None:
                merged_langs = list(merged.get("languages") or ())
                for rlang in sorted(explicit_realizations):
                    if rlang not in merged_langs:
                        merged_langs.append(rlang)
                merged["languages"] = merged_langs

            inherited_reals = merged.get("realizations")
            if isinstance(inherited_reals, dict) or explicit_realizations is not None:
                combined_reals: Dict[str, Dict[str, Any]] = (
                    copy.deepcopy(inherited_reals) if isinstance(inherited_reals, dict) else {}
                )
                if explicit_realizations is not None:
                    for rlang, rentry in explicit_realizations.items():
                        combined_reals[rlang] = copy.deepcopy(rentry)
                allowed_langs = set(merged.get("languages") or ())
                combined_reals = {
                    rlang: rentry
                    for rlang, rentry in combined_reals.items()
                    if rlang in allowed_langs
                }
                if "python_idiom" in fm and (
                    explicit_realizations is None or "python" not in explicit_realizations
                ):
                    if "python" in combined_reals:
                        combined_reals["python"]["guidance"] = validated_card["python_idiom"]
                elif explicit_realizations is not None and "python" in explicit_realizations and "python_idiom" not in fm:
                    merged["python_idiom"] = explicit_realizations["python"]["guidance"]

                if "rust_idiom" in fm and (
                    explicit_realizations is None or "rust" not in explicit_realizations
                ):
                    if "rust" in combined_reals:
                        combined_reals["rust"]["guidance"] = validated_card["rust_idiom"]
                elif explicit_realizations is not None and "rust" in explicit_realizations and "rust_idiom" not in fm:
                    merged["rust_idiom"] = explicit_realizations["rust"]["guidance"]

                if combined_reals:
                    merged["realizations"] = combined_reals
                else:
                    merged.pop("realizations", None)

            if "python" not in merged.get("languages", ()) and "python_idiom" not in fm:
                merged.pop("python_idiom", None)
            if "rust" not in merged.get("languages", ()) and "rust_idiom" not in fm:
                merged.pop("rust_idiom", None)

            merged["source"] = rel_pf
            catalog[pid] = merged
        else:
            new_card = copy.deepcopy(validated_card)
            if "languages" not in new_card:
                new_card["languages"] = ["python", "rust"]
            if "path_globs" not in new_card:
                new_card["path_globs"] = []
            new_card["source"] = rel_pf
            catalog[pid] = new_card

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
    has_half_open = False
    has_record_success = False
    has_record_failure = False
    has_consecutive_failures = False
    has_cooldown_or_opened = False
    has_persist_ingest_ident = False

    def _inspect_breaker_ident(ident: str) -> None:
        nonlocal has_half_open, has_record_success, has_record_failure
        nonlocal has_consecutive_failures, has_cooldown_or_opened, has_persist_ingest_ident
        low = ident.lower()
        if ident == "HALF_OPEN" or low == "half_open":
            has_half_open = True
        elif low == "record_success":
            has_record_success = True
        elif low == "record_failure":
            has_record_failure = True
        elif low == "consecutive_failures":
            has_consecutive_failures = True
        elif low in ("cooldown_sec", "cooldown_s", "cooldown_seconds", "cooldown", "opened_at", "opened_at_utc"):
            has_cooldown_or_opened = True
        if "watermark" in low or low in ("opened_at_utc", "checkpoint_cursor"):
            has_persist_ingest_ident = True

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
            _inspect_breaker_ident(node.name)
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
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _inspect_breaker_ident(node.name)
        elif isinstance(node, ast.arg):
            _inspect_breaker_ident(node.arg)
        elif isinstance(node, ast.Name):
            _inspect_breaker_ident(node.id)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.annotation, ast.Name) and node.annotation.id == "float":
                has_float_ann = True
        elif isinstance(node, ast.Attribute):
            _inspect_breaker_ident(node.attr)
            if node.attr == "replace" and isinstance(node.value, ast.Name) and node.value.id == "os":
                has_sqlite_or_replace = True
            elif node.attr in ("deque", "Queue"):
                has_queue_or_deque = True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in ("HALF_OPEN", "half_open"):
                has_half_open = True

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
    has_breaker_signal = (
        has_half_open
        or (has_record_success and has_record_failure)
        or (has_consecutive_failures and has_cooldown_or_opened)
    )
    has_persist_ingest_signal = (
        "sqlite3" in imports
        or has_sqlite_or_replace
        or has_persist_ingest_ident
        or any(tok in rel_posix.lower() for tok in ("ingest", "connector", "harvester", "watermark"))
    )
    if has_breaker_signal and has_persist_ingest_signal:
        _add("persistent-ingest-circuit-breaker", f"python_persistent_ingest_breaker:{rel_posix}")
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
    if _RUST_BREAKER_SIGNAL_RE.search(stripped) and (
        _RUST_PERSIST_INGEST_RE.search(stripped)
        or any(tok in rel_posix.lower() for tok in ("ingest", "connector", "harvester", "watermark"))
    ):
        _add("persistent-ingest-circuit-breaker", f"rust_persistent_ingest_breaker:{rel_posix}")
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
            inferred_lang = infer_pattern_language(norm)
            if inferred_lang is not None:
                target_langs.add(inferred_lang)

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
                if match_pattern_glob(norm, str(glob_pat)):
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
            if norm == b_mod or any(match_pattern_glob(norm, g) for g in b_globs):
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

    matched_patterns: List[Dict[str, Any]] = []
    for pid in sorted(trigger_reasons):
        card = catalog[pid]
        card_langs = set(card.get("languages") or ("python", "rust"))
        if target_langs and not (card_langs & target_langs):
            continue
        eff_langs: Set[str] = (target_langs & card_langs) if target_langs else card_langs
        item: Dict[str, Any] = {
            "id": pid,
            "title": card["title"],
            "pattern": card["pattern"],
            "anti_pattern": card["anti_pattern"],
            "triggered_by": trigger_reasons[pid],
            "source": card.get("source", "builtin"),
        }
        for tier_a_key in (
            "category",
            "intent",
            "problem_force",
            "invariant_contract",
            "when_not_to_use",
            "choke_point_guidance",
        ):
            if card.get(tier_a_key):
                item[tier_a_key] = card[tier_a_key]
        if card.get("structural_smells"):
            item["structural_smells"] = list(card["structural_smells"])
        if card.get("norvig_dissolution"):
            item["norvig_dissolution"] = list(card["norvig_dissolution"])
        if isinstance(card.get("provenance"), Mapping):
            item["provenance"] = copy.deepcopy(dict(card["provenance"]))
        if "python" in eff_langs and card.get("python_idiom"):
            item["python_idiom"] = card["python_idiom"]
        if "rust" in eff_langs and card.get("rust_idiom"):
            item["rust_idiom"] = card["rust_idiom"]
        raw_reals = card.get("realizations")
        if isinstance(raw_reals, Mapping):
            filtered_reals = {
                rlang: copy.deepcopy(dict(rentry))
                for rlang, rentry in sorted(raw_reals.items())
                if rlang in eff_langs and isinstance(rentry, Mapping)
            }
            if filtered_reals:
                item["realizations"] = filtered_reals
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
            cat = pat.get("category")
            cat_badge = f" [{cat}]" if cat else ""
            lines.append(f"- `{pat['id']}`{cat_badge} — **{pat['title']}** (triggered by: `{trigs}`)")
            lines.append(f"  - **Pattern:** {pat['pattern']}")
            if pat.get("invariant_contract"):
                lines.append(f"  - **Invariant:** {pat['invariant_contract']}")
            if not trim_non_invariants:
                if pat.get("problem_force"):
                    lines.append(f"  - **Problem Force:** {pat['problem_force']}")
                if pat.get("when_not_to_use"):
                    lines.append(f"  - **When Not To Use:** {pat['when_not_to_use']}")
                smells = pat.get("structural_smells") or ()
                if smells:
                    smell_txt = ", ".join(f"`{s}`" for s in smells)
                    lines.append(f"  - **Structural Smells:** {smell_txt}")
                norvig = pat.get("norvig_dissolution") or ()
                if norvig:
                    norvig_txt = ", ".join(f"`{t}`" for t in norvig)
                    lines.append(f"  - **Norvig Dissolution:** {norvig_txt}")
                rendered_langs: Set[str] = set()
                reals = pat.get("realizations")
                if isinstance(reals, Mapping) and reals:
                    for rlang in sorted(reals):
                        rentry = reals[rlang]
                        if not isinstance(rentry, Mapping):
                            continue
                        rendered_langs.add(rlang)
                        label = _LANGUAGE_DISPLAY_NAMES.get(rlang, rlang.title())
                        status = rentry.get("status", "")
                        guidance = rentry.get("guidance") or rentry.get("idiom") or ""
                        prims = rentry.get("stdlib_primitives") or ()
                        rules = rentry.get("linter_rules") or ()
                        extras: List[str] = []
                        if prims:
                            extras.append("stdlib: " + ", ".join(f"`{p}`" for p in prims))
                        if rules:
                            extras.append("linters: " + ", ".join(f"`{r}`" for r in rules))
                        extra_txt = f" ({'; '.join(extras)})" if extras else ""
                        lines.append(f"  - **{label}** (`{status}`): {guidance}{extra_txt}")
                if "python" not in rendered_langs and pat.get("python_idiom"):
                    lines.append(f"  - **Python:** {pat['python_idiom']}")
                if "rust" not in rendered_langs and pat.get("rust_idiom"):
                    lines.append(f"  - **Rust:** {pat['rust_idiom']}")
            lines.append(f"  - **Anti-Pattern:** {pat['anti_pattern']}")

    commitment_hint = ctx.get("pattern_commitment_hint")
    if isinstance(commitment_hint, str) and commitment_hint.strip():
        lines.extend(["", f"> **Pattern Commitment:** {commitment_hint}"])

    return lines
