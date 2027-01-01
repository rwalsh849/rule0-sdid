"""Deterministic Python & Rust stdlib-reinvention detectors, monotonic ratchet support, and `DEC`/`CONTRACT` stdlib-first frontmatter gate (#127).

Pure Python standard library; owned by `spec_engine` (`sdid/_spec_*.py`).
Zero third-party dependencies and zero consumer-repository hardcoding.
"""

from __future__ import annotations

import argparse
import ast
from itertools import pairwise
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_patterns import BUILTIN_PATTERN_CATALOG, load_pattern_catalog
from sdid._spec_pending import GIT_EMPTY_TREE_SHAS
from sdid._spec_rust import strip_rust_cfg_test_blocks, strip_rust_comments_and_literals
from sdid._spec_yaml import SpecGuardError, load_json_object, resolve_inside_root
from sdid.config import ProjectConfig, VALID_STDLIB_FIRST_POLICIES as VALID_STDLIB_FIRST_POLICIES, strip_leading_dot_slash

STDLIB_IDIOM_DETECTORS: Dict[str, Dict[str, Any]] = {
    "py-bounded-list-truncation": {
        "rule_id": "py-bounded-list-truncation",
        "language": "python",
        "stdlib_primitive": "collections.deque(maxlen=...)",
        "catalog_primitive": "collections.deque",
        "catalog_archetype": "bounded-queue",
        "severity": "warning",
        "summary": "Manual bounded list truncation (pop(0)/del/tail-slice) reinventing collections.deque(maxlen=...).",
    },
    "py-manual-bisect": {
        "rule_id": "py-manual-bisect",
        "language": "python",
        "stdlib_primitive": "bisect",
        "catalog_primitive": "bisect",
        "catalog_archetype": None,
        "severity": "warning",
        "summary": "Manual sorted-interval linear scan or binary search loop reinventing stdlib bisect.",
    },
    "py-dynamic-exit-stack": {
        "rule_id": "py-dynamic-exit-stack",
        "language": "python",
        "stdlib_primitive": "contextlib.ExitStack",
        "catalog_primitive": "contextlib.ExitStack",
        "catalog_archetype": None,
        "severity": "warning",
        "summary": "Manual dynamic context-manager __enter__/__exit__ loop reinventing contextlib.ExitStack.",
    },
    "py-isinstance-dispatch": {
        "rule_id": "py-isinstance-dispatch",
        "language": "python",
        "stdlib_primitive": "functools.singledispatch",
        "catalog_primitive": "functools.singledispatch",
        "catalog_archetype": "multi-backend",
        "severity": "warning",
        "summary": "Multi-branch isinstance dispatch chain (>= 3 branches) reinventing functools.singledispatch or match/case.",
    },
    "py-manual-memoization": {
        "rule_id": "py-manual-memoization",
        "language": "python",
        "stdlib_primitive": "functools.cache",
        "catalog_primitive": "functools.cache",
        "catalog_archetype": None,
        "severity": "warning",
        "summary": "Manual dict memoization check/populate pattern reinventing functools.cache / functools.lru_cache.",
    },
    "py-unsafe-secret-compare": {
        "rule_id": "py-unsafe-secret-compare",
        "language": "python",
        "stdlib_primitive": "hmac.compare_digest",
        "catalog_primitive": "hmac.compare_digest",
        "catalog_archetype": None,
        "severity": "warning",
        "summary": "Constant-time-unsafe == / != comparison on secret/token/HMAC/signature/digest reinventing hmac.compare_digest.",
    },
    "py-manual-float-isclose": {
        "rule_id": "py-manual-float-isclose",
        "language": "python",
        "stdlib_primitive": "math.isclose",
        "catalog_primitive": "math.isclose",
        "catalog_archetype": "snapshot-dto",
        "severity": "warning",
        "summary": "Manual float epsilon tolerance check abs(a - b) < eps reinventing math.isclose.",
    },
    "py-closed-string-enum": {
        "rule_id": "py-closed-string-enum",
        "language": "python",
        "stdlib_primitive": "enum.StrEnum",
        "catalog_primitive": "enum.Enum",
        "catalog_archetype": "state-machine",
        "severity": "advisory",
        "summary": "(str, Enum) compatibility shim or closed VALID_* string-literal membership bag superseded by enum.StrEnum.",
    },
    "rs-manual-clamp": {
        "rule_id": "rs-manual-clamp",
        "language": "rust",
        "stdlib_primitive": ".clamp(lo, hi)",
        "catalog_primitive": "f64::is_finite",
        "catalog_archetype": "snapshot-dto",
        "severity": "warning",
        "summary": "Manual if/else-if/else numeric clamp reinventing Ord/f32/f64::clamp(lo, hi).",
    },
    "rs-manual-range-contains": {
        "rule_id": "rs-manual-range-contains",
        "language": "rust",
        "stdlib_primitive": "(lo..=hi).contains(&x)",
        "catalog_primitive": "RangeInclusive::contains",
        "catalog_archetype": "boundary-validator",
        "severity": "warning",
        "summary": "Manual range containment check x >= lo && x <= hi reinventing (lo..=hi).contains(&x).",
    },
    "rs-manual-once-lock": {
        "rule_id": "rs-manual-once-lock",
        "language": "rust",
        "stdlib_primitive": "std::sync::OnceLock",
        "catalog_primitive": "std::sync::OnceLock",
        "catalog_archetype": None,
        "severity": "warning",
        "summary": "Manual static Mutex<Option<T>> or static mut + Once lazy initialization reinventing std::sync::OnceLock.",
    },
    "rs-inherent-from-str-try-from": {
        "rule_id": "rs-inherent-from-str-try-from",
        "language": "rust",
        "stdlib_primitive": "std::str::FromStr / std::convert::TryFrom",
        "catalog_primitive": "std::convert::TryFrom",
        "catalog_archetype": "boundary-validator",
        "severity": "warning",
        "summary": "Inherent fn from_str / fn try_from* method outside a trait impl bypassing std::str::FromStr / std::convert::TryFrom.",
    },
}

_PY_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_RUST_RULE0_OK_RE = re.compile(r"//\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

_SENSITIVE_EXACT_TOKENS: frozenset[str] = frozenset(
    {"secret", "hmac", "signature", "digest", "apikey"}
)
_SENSITIVE_ADJACENT_PAIRS: frozenset[Tuple[str, str]] = frozenset(
    {
        ("api", "key"),
        ("auth", "token"),
        ("access", "token"),
        ("refresh", "token"),
        ("csrf", "token"),
        ("session", "token"),
        ("bearer", "token"),
        ("secret", "key"),
        ("mac", "hex"),
    }
)
_META_NON_SECRET_TOKENS: frozenset[str] = frozenset(
    {"count", "counts", "len", "length", "size", "algo", "algorithm", "path", "file", "dir", "env"}
)
_NON_SECRET_TOKEN_MODIFIERS: frozenset[str] = frozenset(
    {
        "count", "counts", "len", "length", "idx", "index", "pos", "kind", "type", "types",
        "rust", "py", "raw", "norm", "lex", "lexer", "parse", "parser", "ast", "behavior",
        "min", "max", "num", "line", "col", "char", "word", "spec", "code", "stream", "list",
        "seq", "buf", "buffer", "size", "path", "file", "dir",
        "cur", "curr", "current", "prev", "previous", "next", "peek", "last", "first", "head", "tail",
    }
)
_EPS_IDENT_TOKENS: frozenset[str] = frozenset(
    {"eps", "epsilon", "tol", "atol", "rtol", "tolerance"}
)

_RS_NUM_LITERAL = (
    r"(?:-?(?:0x[0-9A-Fa-f][0-9A-Fa-f_]*|0b[01][01_]*|0o[0-7][0-7_]*|"
    r"\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?)(?:_?[A-Za-z][A-Za-z0-9]*)?)"
)
_RS_IDENT_ATOM = r"[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_]*)*"
_RS_ATOM = rf"(?:{_RS_IDENT_ATOM}|{_RS_NUM_LITERAL})"

_RS_CLAMP_LO_HI_RE = re.compile(
    rf"\bif\s+(?P<x>{_RS_IDENT_ATOM})\s*<=?\s*(?P<lo>{_RS_ATOM})\s*\{{\s*(?P=lo)\s*\}}\s*"
    rf"else\s+if\s+(?P=x)\s*>=?\s*(?P<hi>{_RS_ATOM})\s*\{{\s*(?P=hi)\s*\}}\s*"
    rf"else\s*\{{\s*(?P=x)\s*\}}"
)
_RS_CLAMP_HI_LO_RE = re.compile(
    rf"\bif\s+(?P<x>{_RS_IDENT_ATOM})\s*>=?\s*(?P<hi>{_RS_ATOM})\s*\{{\s*(?P=hi)\s*\}}\s*"
    rf"else\s+if\s+(?P=x)\s*<=?\s*(?P<lo>{_RS_ATOM})\s*\{{\s*(?P=lo)\s*\}}\s*"
    rf"else\s*\{{\s*(?P=x)\s*\}}"
)

_RS_RANGE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    # x >= lo && x <= hi (or < hi)
    re.compile(
        rf"(?<![A-Za-z0-9_.:])(?P<x>{_RS_IDENT_ATOM})\s*>=\s*(?P<lo>{_RS_ATOM})\s*&&\s*"
        rf"(?P=x)\s*(?P<uop><=?)\s*(?P<hi>{_RS_ATOM})(?![A-Za-z0-9_.:])"
    ),
    # lo <= x && x <= hi (or < hi)
    re.compile(
        rf"(?<![A-Za-z0-9_.:])(?P<lo>{_RS_ATOM})\s*<=\s*(?P<x>{_RS_IDENT_ATOM})\s*&&\s*"
        rf"(?P=x)\s*(?P<uop><=?)\s*(?P<hi>{_RS_ATOM})(?![A-Za-z0-9_.:])"
    ),
    # x <= hi && x >= lo (or < hi)
    re.compile(
        rf"(?<![A-Za-z0-9_.:])(?P<x>{_RS_IDENT_ATOM})\s*(?P<uop><=?)\s*(?P<hi>{_RS_ATOM})\s*&&\s*"
        rf"(?P=x)\s*>=\s*(?P<lo>{_RS_ATOM})(?![A-Za-z0-9_.:])"
    ),
    # x <= hi && lo <= x (or < hi)
    re.compile(
        rf"(?<![A-Za-z0-9_.:])(?P<x>{_RS_IDENT_ATOM})\s*(?P<uop><=?)\s*(?P<hi>{_RS_ATOM})\s*&&\s*"
        rf"(?P<lo>{_RS_ATOM})\s*<=\s*(?P=x)(?![A-Za-z0-9_.:])"
    ),
)

_RS_STATIC_MUTEX_OPT_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?static\s+(?P<name>[A-Z_][A-Za-z0-9_]*)\s*:\s*"
    r"(?:[A-Za-z_][A-Za-z0-9_]*::)*(?P<lock>Mutex|RwLock)\s*<\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*Option\s*<"
)
_RS_STATIC_MUT_LAZY_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?static\s+mut\s+(?P<name>[A-Z_][A-Za-z0-9_]*)\s*:\s*"
    r"(?:[A-Za-z_][A-Za-z0-9_]*::)*(?:Option|MaybeUninit)\s*<"
)
_RS_ONCE_TOKEN_RE = re.compile(r"\bOnce\b")
_RS_IMPL_KW_RE = re.compile(r"\bimpl\b")
_RS_CONVERSION_FN_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*fn\s+"
    r"(?P<name>from_str|try_from(?:_[A-Za-z0-9_]+)?)\s*(?:<[^>{};]*>)?\s*\("
)


def _is_test_path(rel_posix: str) -> bool:
    norm = strip_leading_dot_slash(rel_posix)
    parts = [p for p in norm.split("/") if p]
    if any(p in ("tests", "test", "__tests__") for p in parts[:-1]):
        return True
    fname = parts[-1] if parts else ""
    return fname.startswith("test_") or fname.endswith("_test.py") or fname.endswith("_test.rs")


def iter_repo_source_files(
    root: Path,
    cfg: ProjectConfig,
    *,
    extensions: Tuple[str, ...] = (".py", ".rs"),
) -> List[Tuple[Path, str]]:
    """Deterministically enumerate non-symlink repo source files under configured scan/strict dirs."""
    root_res = Path(root).resolve()
    skip_dirs = set(getattr(cfg.rule0, "skip_dirs", ()) or (".git", "__pycache__", ".venv", "target", "node_modules"))
    skip_dirs.update({".git", "__pycache__", "target", ".venv", "node_modules"})
    scan_roots: List[Path] = []
    for raw_dir in list(getattr(cfg.rule0, "strict_src_dirs", ()) or ()) + list(getattr(cfg.rule0, "scan_dirs", ()) or ()):
        cand = (root_res / raw_dir).resolve()
        if cand.exists() and cand.is_relative_to(root_res) and cand not in scan_roots:
            scan_roots.append(cand)
    if not scan_roots:
        scan_roots = [root_res]

    seen: Set[Path] = set()
    out: List[Tuple[Path, str]] = []
    for base in scan_roots:
        if base.is_file():
            if base.suffix in extensions and not base.is_symlink() and base not in seen:
                seen.add(base)
                out.append((base, base.relative_to(root_res).as_posix()))
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not (Path(dirpath) / d).is_symlink())
            for fname in sorted(filenames):
                fp = Path(dirpath) / fname
                if fp.suffix in extensions and not fp.is_symlink() and fp not in seen:
                    seen.add(fp)
                    out.append((fp, fp.relative_to(root_res).as_posix()))
    return sorted(out, key=lambda pair: pair[1])


def _py_has_rule0_ok(lines: Sequence[str], lineno: int) -> bool:
    for ln in (lineno, lineno - 1):
        if 1 <= ln <= len(lines) and _PY_RULE0_OK_RE.search(lines[ln - 1]):
            return True
    return False


def _rust_has_rule0_ok(lines: Sequence[str], lineno: int) -> bool:
    for ln in (lineno, lineno - 1):
        if 1 <= ln <= len(lines) and _RUST_RULE0_OK_RE.search(lines[ln - 1]):
            return True
    return False


def resolve_catalog_stdlib_link(
    rule_id: str,
    language: str,
    catalog: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Link a stdlib-reinvention rule to its Tier B `stdlib_primitives` entry in the pattern catalog."""
    eff_catalog = catalog if catalog is not None else BUILTIN_PATTERN_CATALOG
    meta = STDLIB_IDIOM_DETECTORS.get(rule_id) or {}
    target_prim = str(meta.get("catalog_primitive") or "").strip()
    preferred_arch = meta.get("catalog_archetype")

    def _entry_from_card(pid: str, card: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        reals = card.get("realizations")
        if not isinstance(reals, Mapping):
            return None
        rentry = reals.get(language)
        if not isinstance(rentry, Mapping):
            return None
        prims = [str(p) for p in (rentry.get("stdlib_primitives") or ())]
        return {
            "catalog_archetype": pid,
            "catalog_realization_status": str(rentry.get("status") or ""),
            "catalog_stdlib_primitives": prims,
        }

    # 1. Exact/substring match in Tier B `stdlib_primitives` (preferring rule's declared archetype)
    if target_prim:
        if isinstance(preferred_arch, str) and preferred_arch in eff_catalog:
            cand = _entry_from_card(preferred_arch, eff_catalog[preferred_arch])
            if cand and any(target_prim in p or p in target_prim for p in cand["catalog_stdlib_primitives"]):
                return cand
        for pid in sorted(eff_catalog):
            cand = _entry_from_card(pid, eff_catalog[pid])
            if cand and any(target_prim in p or p in target_prim for p in cand["catalog_stdlib_primitives"]):
                return cand

    # 2. Fall back to declared archetype's Tier B realization if present in catalog
    if isinstance(preferred_arch, str) and preferred_arch in eff_catalog:
        cand = _entry_from_card(preferred_arch, eff_catalog[preferred_arch])
        if cand:
            return cand

    return {
        "catalog_archetype": None,
        "catalog_realization_status": None,
        "catalog_stdlib_primitives": [],
    }


def _make_finding(
    *,
    rule_id: str,
    rel_path: str,
    lineno: int,
    detail: str,
    catalog: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    meta = STDLIB_IDIOM_DETECTORS[rule_id]
    lang = str(meta["language"])
    primitive = str(meta["stdlib_primitive"])
    severity = str(meta["severity"])
    link = resolve_catalog_stdlib_link(rule_id, lang, catalog)
    arch_suffix = f" [catalog:{link['catalog_archetype']}]" if link["catalog_archetype"] else ""
    return {
        "layer": "stdlib_reinvention",
        "rule_id": rule_id,
        "language": lang,
        "severity": severity,
        "stdlib_primitive": primitive,
        "catalog_archetype": link["catalog_archetype"],
        "catalog_realization_status": link["catalog_realization_status"],
        "catalog_stdlib_primitives": link["catalog_stdlib_primitives"],
        "file": rel_path,
        "line": int(lineno),
        "message": (
            f"[StdlibReinvention:{rule_id}] {rel_path}:{lineno} {detail} -> prefer `{primitive}`{arch_suffix}"
        ),
    }


# ---------------------------------------------------------------------------
# Python AST helpers & detectors
# ---------------------------------------------------------------------------


def _simple_expr_key(node: ast.AST) -> Optional[str]:
    """Return canonical AST key for simple Name or dotted Attribute expressions."""
    if isinstance(node, ast.Name):
        return f"Name({node.id})"
    if isinstance(node, ast.Attribute):
        inner = _simple_expr_key(node.value)
        if inner is not None:
            return f"Attr({inner}.{node.attr})"
    return None


def _is_int_constant(node: ast.AST, value: int) -> bool:
    return isinstance(node, ast.Constant) and not isinstance(node.value, bool) and node.value == value


def _is_positive_int_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and not isinstance(node.value, bool) and isinstance(node.value, int) and node.value > 0


def _extract_len_call_target(expr: ast.AST) -> Optional[str]:
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "len"
        and len(expr.args) == 1
        and not expr.keywords
    ):
        return _simple_expr_key(expr.args[0])
    return None


def _extract_len_upper_guard_target(test: ast.AST) -> Optional[str]:
    """Match `len(x) > N`, `len(x) >= N`, `N < len(x)`, or `N <= len(x)`."""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return None
    op = test.ops[0]
    lhs = test.left
    rhs = test.comparators[0]
    if isinstance(op, (ast.Gt, ast.GtE)):
        return _extract_len_call_target(lhs)
    if isinstance(op, (ast.Lt, ast.LtE)):
        return _extract_len_call_target(rhs)
    return None


def _is_tail_slice_assign(stmt: ast.AST, expected_target_key: Optional[str] = None) -> Optional[str]:
    """Match `x = x[-N:]` (negative lower bound, open upper, no step) returning target key."""
    if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
        return None
    t_key = _simple_expr_key(stmt.targets[0])
    if t_key is None or (expected_target_key is not None and t_key != expected_target_key):
        return None
    val = stmt.value
    if not isinstance(val, ast.Subscript) or _simple_expr_key(val.value) != t_key:
        return None
    sl = val.slice
    if not isinstance(sl, ast.Slice) or sl.upper is not None or sl.step is not None:
        return None
    lo = sl.lower
    if isinstance(lo, ast.UnaryOp) and isinstance(lo.op, ast.USub):
        op = lo.operand
        if isinstance(op, ast.Constant) and (isinstance(op.value, bool) or op.value == 0):
            return None
        return t_key
    if isinstance(lo, ast.Constant) and not isinstance(lo.value, bool) and isinstance(lo.value, int) and lo.value < 0:
        return t_key
    return None


def _stmt_truncates_front_of(stmt: ast.AST, target_key: str) -> bool:
    """Return True if `stmt` truncates the front of `target_key` (pop(0), del x[0], del x[:k], x = x[-N:] / x[k:])."""
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        call = stmt.value
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "pop"
            and _simple_expr_key(call.func.value) == target_key
            and len(call.args) == 1
            and not call.keywords
            and _is_int_constant(call.args[0], 0)
        ):
            return True
    if isinstance(stmt, ast.Delete):
        for target in stmt.targets:
            if isinstance(target, ast.Subscript) and _simple_expr_key(target.value) == target_key:
                sl = target.slice
                if _is_int_constant(sl, 0):
                    return True
                if isinstance(sl, ast.Slice) and sl.lower is None and sl.upper is not None and sl.step is None:
                    return True
    if _is_tail_slice_assign(stmt, target_key) is not None:
        return True
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and _simple_expr_key(stmt.targets[0]) == target_key:
        val = stmt.value
        if isinstance(val, ast.Subscript) and _simple_expr_key(val.value) == target_key and isinstance(val.slice, ast.Slice):
            sl = val.slice
            if sl.upper is None and sl.step is None and sl.lower is not None and _is_positive_int_constant(sl.lower):
                return True
    return False


def _iter_shallow_stmts(stmts: Sequence[ast.stmt]) -> List[ast.stmt]:
    """Yield statements within a block without descending into or returning nested function/class definitions."""
    out: List[ast.stmt] = []
    stack: List[ast.stmt] = list(reversed(stmts))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        out.append(cur)
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(cur, attr, None)
            if isinstance(sub, list):
                stack.extend(reversed(sub))
        handlers = getattr(cur, "handlers", None)
        if isinstance(handlers, list):
            for h in reversed(handlers):
                if isinstance(h.body, list):
                    stack.extend(reversed(h.body))
        cases = getattr(cur, "cases", None)
        if isinstance(cases, list):
            for case in reversed(cases):
                if isinstance(case.body, list):
                    stack.extend(reversed(case.body))
    return out


def _is_seq_indexed_at(expr: ast.AST, seq_key: str, idx_var: str, offset: int) -> bool:
    if not isinstance(expr, ast.Subscript) or _simple_expr_key(expr.value) != seq_key:
        return False
    sl = expr.slice
    if offset == 0:
        return isinstance(sl, ast.Name) and sl.id == idx_var
    if offset == 1 and isinstance(sl, ast.BinOp) and isinstance(sl.op, ast.Add):
        if isinstance(sl.left, ast.Name) and sl.left.id == idx_var and _is_int_constant(sl.right, 1):
            return True
        if isinstance(sl.right, ast.Name) and sl.right.id == idx_var and _is_int_constant(sl.left, 1):
            return True
    return False


def _extract_range_len_minus_one_seq(iter_expr: ast.AST) -> Optional[str]:
    """Match `range(len(xs) - 1)` or `range(0, len(xs) - 1)`."""
    if not (isinstance(iter_expr, ast.Call) and isinstance(iter_expr.func, ast.Name) and iter_expr.func.id == "range"):
        return None
    if iter_expr.keywords or len(iter_expr.args) not in (1, 2):
        return None
    stop = iter_expr.args[0] if len(iter_expr.args) == 1 else iter_expr.args[1]
    if len(iter_expr.args) == 2 and not _is_int_constant(iter_expr.args[0], 0):
        return None
    if isinstance(stop, ast.BinOp) and isinstance(stop.op, ast.Sub) and _is_int_constant(stop.right, 1):
        return _extract_len_call_target(stop.left)
    return None


def _is_interval_test(test: ast.AST, seq_key: str, idx_var: str) -> bool:
    """Match `xs[i] <= t <= xs[i + 1]` (chained or `and` pair) on sorted sequence."""
    if isinstance(test, ast.Compare) and len(test.ops) == 2 and len(test.comparators) == 2:
        op1, op2 = test.ops
        a, _mid, c = test.left, test.comparators[0], test.comparators[1]
        if all(isinstance(o, (ast.Lt, ast.LtE)) for o in (op1, op2)):
            if _is_seq_indexed_at(a, seq_key, idx_var, 0) and _is_seq_indexed_at(c, seq_key, idx_var, 1):
                return True
        if all(isinstance(o, (ast.Gt, ast.GtE)) for o in (op1, op2)):
            if _is_seq_indexed_at(a, seq_key, idx_var, 1) and _is_seq_indexed_at(c, seq_key, idx_var, 0):
                return True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) and len(test.values) == 2:
        v1, v2 = test.values
        if (
            isinstance(v1, ast.Compare)
            and isinstance(v2, ast.Compare)
            and len(v1.ops) == 1
            and len(v2.ops) == 1
        ):
            def _lower_bound_query(cmp_node: ast.Compare) -> Optional[str]:
                op = cmp_node.ops[0]
                lhs, rhs = cmp_node.left, cmp_node.comparators[0]
                if isinstance(op, (ast.Lt, ast.LtE)) and _is_seq_indexed_at(lhs, seq_key, idx_var, 0):
                    return ast.dump(rhs, include_attributes=False)
                if isinstance(op, (ast.Gt, ast.GtE)) and _is_seq_indexed_at(rhs, seq_key, idx_var, 0):
                    return ast.dump(lhs, include_attributes=False)
                return None

            def _upper_bound_query(cmp_node: ast.Compare) -> Optional[str]:
                op = cmp_node.ops[0]
                lhs, rhs = cmp_node.left, cmp_node.comparators[0]
                if isinstance(op, (ast.Lt, ast.LtE)) and _is_seq_indexed_at(rhs, seq_key, idx_var, 1):
                    return ast.dump(lhs, include_attributes=False)
                if isinstance(op, (ast.Gt, ast.GtE)) and _is_seq_indexed_at(lhs, seq_key, idx_var, 1):
                    return ast.dump(rhs, include_attributes=False)
                return None

            q1, q2 = _lower_bound_query(v1), _upper_bound_query(v2)
            if q1 is not None and q1 == q2:
                return True
            q3, q4 = _lower_bound_query(v2), _upper_bound_query(v1)
            if q3 is not None and q3 == q4:
                return True
    return False


def _expr_references_names(expr: ast.AST) -> Set[str]:
    return {n.id for n in ast.walk(expr) if isinstance(n, ast.Name)}


def _is_midpoint_expr(expr: ast.AST, lo_name: str, hi_name: str) -> bool:
    """Match `(lo + hi) // 2`, `(lo + hi) >> 1`, `lo + (hi - lo) // 2`, or `lo + ((hi - lo) >> 1)`."""
    names = _expr_references_names(expr)
    if lo_name not in names or hi_name not in names:
        return False
    for sub in ast.walk(expr):
        if isinstance(sub, ast.BinOp):
            if isinstance(sub.op, ast.FloorDiv) and _is_int_constant(sub.right, 2):
                return True
            if isinstance(sub.op, ast.RShift) and _is_int_constant(sub.right, 1):
                return True
    return False


def _detect_binary_search_while(node: ast.While) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    op = test.ops[0]
    lhs, rhs = test.left, test.comparators[0]
    if not (isinstance(lhs, ast.Name) and isinstance(rhs, ast.Name)):
        return False
    if isinstance(op, (ast.Lt, ast.LtE)):
        lo_name, hi_name = lhs.id, rhs.id
    elif isinstance(op, (ast.Gt, ast.GtE)):
        lo_name, hi_name = rhs.id, lhs.id
    else:
        return False
    if lo_name == hi_name:
        return False

    stmts = _iter_shallow_stmts(node.body)
    mid_vars: Set[str] = set()
    for st in stmts:
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            if _is_midpoint_expr(st.value, lo_name, hi_name):
                mid_vars.add(st.targets[0].id)
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
            if _is_midpoint_expr(st.value, lo_name, hi_name):
                mid_vars.add(st.target.id)
    if not mid_vars:
        return False

    lo_updated = False
    hi_updated = False
    for st in stmts:
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            tname = st.targets[0].id
            rhs_names = _expr_references_names(st.value)
            if tname == lo_name and (rhs_names & mid_vars):
                lo_updated = True
            elif tname == hi_name and (rhs_names & mid_vars):
                hi_updated = True
    return lo_updated and hi_updated


def _isinstance_target_key(test: ast.AST) -> Optional[str]:
    if (
        isinstance(test, ast.Call)
        and isinstance(test.func, ast.Name)
        and test.func.id == "isinstance"
        and len(test.args) == 2
        and not test.keywords
    ):
        return _simple_expr_key(test.args[0])
    return None


def _split_ident_tokens(name: str) -> List[str]:
    parts: List[str] = []
    for seg in name.split("_"):
        if not seg:
            continue
        for sub in _CAMEL_BOUNDARY_RE.split(seg):
            if sub:
                parts.append(sub.lower())
    return parts


def _sensitive_ident_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        raw = node.id
    elif isinstance(node, ast.Attribute):
        raw = node.attr
    else:
        return None
    tokens = _split_ident_tokens(raw)
    if not tokens:
        return None
    tok_set = set(tokens)
    if tok_set & _META_NON_SECRET_TOKENS:
        return None
    if tok_set & _SENSITIVE_EXACT_TOKENS:
        return raw
    for a, b in pairwise(tokens):
        if (a, b) in _SENSITIVE_ADJACENT_PAIRS:
            return raw
    if "token" in tok_set and not (tok_set & _NON_SECRET_TOKEN_MODIFIERS):
        return raw
    return None


def _is_benign_secret_sentinel(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        v = node.value
        if v is None or isinstance(v, (bool, int, float)) or v in ("", b""):
            return True
    return False


def _is_abs_diff_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call) or len(node.args) != 1 or node.keywords:
        return False
    is_abs = (isinstance(node.func, ast.Name) and node.func.id == "abs") or (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "fabs"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "math"
    )
    if not is_abs:
        return False
    arg = node.args[0]
    if not (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Sub)):
        return False
    if _extract_len_call_target(arg.left) is not None or _extract_len_call_target(arg.right) is not None:
        return False
    return True


def _is_float_tolerance_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and not isinstance(node.value, bool) and isinstance(node.value, float):
        return math.isfinite(node.value) and 0.0 < node.value <= 1e-4
    if isinstance(node, ast.Name):
        return bool(set(_split_ident_tokens(node.id)) & _EPS_IDENT_TOKENS)
    if isinstance(node, ast.Attribute):
        return bool(set(_split_ident_tokens(node.attr)) & _EPS_IDENT_TOKENS)
    return False


def _extract_closed_string_bag(value: ast.AST) -> Optional[int]:
    """Return string-literal count if `value` is a tuple/set/list/frozenset of >=4 distinct non-empty strings."""
    seq_node = value
    if (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
        and value.func.id in ("frozenset", "set", "tuple")
        and len(value.args) == 1
        and not value.keywords
    ):
        seq_node = value.args[0]
    if not isinstance(seq_node, (ast.Tuple, ast.Set, ast.List)):
        return None
    if len(seq_node.elts) < 4:
        return None
    strings: Set[str] = set()
    for elt in seq_node.elts:
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.strip()):
            return None
        strings.add(elt.value)
    return len(strings) if len(strings) >= 4 else None


def audit_python_stdlib_idioms(
    source: str,
    rel_path: str,
    *,
    catalog: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Run deterministic Python AST stdlib-reinvention detectors on one source module."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []

    lines = source.splitlines()
    findings: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, int]] = set()

    def _emit(rule_id: str, lineno: int, detail: str) -> None:
        if _py_has_rule0_ok(lines, lineno):
            return
        key = (rule_id, int(lineno))
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append(
            _make_finding(rule_id=rule_id, rel_path=rel_path, lineno=lineno, detail=detail, catalog=catalog)
        )

    # 1. Bounded list truncation: guarded len(x) > N + front truncation, plus standalone x = x[-N:]
    guarded_trunc_stmt_ids: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.While)):
            t_key = _extract_len_upper_guard_target(node.test)
            if t_key is not None:
                for stmt in node.body:
                    if _stmt_truncates_front_of(stmt, t_key):
                        guarded_trunc_stmt_ids.add(id(stmt))
                        _emit(
                            "py-bounded-list-truncation",
                            int(node.lineno),
                            "manual bounded list truncation inside len() guard",
                        )
                        break

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and id(node) not in guarded_trunc_stmt_ids:
            if _is_tail_slice_assign(node) is not None:
                _emit(
                    "py-bounded-list-truncation",
                    int(node.lineno),
                    "manual tail-slice list truncation `x = x[-N:]`",
                )

    # 2. Manual bisect: linear interval scan or hand-rolled binary search
    for node in ast.walk(tree):
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
            seq_key = _extract_range_len_minus_one_seq(node.iter)
            if seq_key is not None:
                idx_var = node.target.id
                for st in _iter_shallow_stmts(node.body):
                    if isinstance(st, ast.If) and _is_interval_test(st.test, seq_key, idx_var):
                        _emit(
                            "py-manual-bisect",
                            int(node.lineno),
                            "manual linear interval scan over sorted sequence",
                        )
                        break
        elif isinstance(node, ast.While):
            if _detect_binary_search_while(node):
                _emit(
                    "py-manual-bisect",
                    int(node.lineno),
                    "hand-rolled binary search midpoint loop",
                )

    # 3. Dynamic ExitStack: __enter__() in loop or finally-loop calling __exit__()
    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.While)):
            for st in _iter_shallow_stmts(node.body):
                found_enter = False
                for sub in ast.walk(st):
                    if (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "__enter__"
                        and not sub.args
                        and not sub.keywords
                    ):
                        _emit(
                            "py-dynamic-exit-stack",
                            int(sub.lineno),
                            "manual `.__enter__()` inside loop",
                        )
                        found_enter = True
                        break
                if found_enter:
                    break
        elif isinstance(node, (ast.Try, ast.TryStar)) and node.finalbody:
            for st in _iter_shallow_stmts(node.finalbody):
                if isinstance(st, (ast.For, ast.While)):
                    for inner_st in _iter_shallow_stmts(st.body):
                        for sub in ast.walk(inner_st):
                            if (
                                isinstance(sub, ast.Call)
                                and isinstance(sub.func, ast.Attribute)
                                and sub.func.attr == "__exit__"
                            ):
                                _emit(
                                    "py-dynamic-exit-stack",
                                    int(sub.lineno),
                                    "manual `.__exit__()` cleanup loop in `finally`",
                                )
                                break

    # 4. Multi-branch isinstance dispatch chain (>= 3 consecutive branches on same expression)
    visited_if_ids: Set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.If) or id(node) in visited_if_ids:
            continue
        first_key = _isinstance_target_key(node.test)
        if first_key is None:
            continue
        chain_count = 1
        visited_if_ids.add(id(node))
        cur = node
        while len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
            nxt = cur.orelse[0]
            nxt_key = _isinstance_target_key(nxt.test)
            if nxt_key == first_key:
                visited_if_ids.add(id(nxt))
                chain_count += 1
                cur = nxt
            else:
                break
        if chain_count >= 3:
            _emit(
                "py-isinstance-dispatch",
                int(node.lineno),
                f"{chain_count}-branch `isinstance` dispatch chain",
            )

    # 5. Manual dict memoization inside functions (excluding caller-supplied dict params & self/cls caches)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        non_default_params: Set[str] = set()
        pos_all = list(node.args.posonlyargs) + list(node.args.args)
        n_pos_defaults = len(node.args.defaults)
        for idx_p, arg in enumerate(pos_all):
            default_idx = idx_p - (len(pos_all) - n_pos_defaults)
            if default_idx < 0 or not isinstance(node.args.defaults[default_idx], ast.Dict):
                non_default_params.add(arg.arg)
        for arg, kw_def in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True):
            if not isinstance(kw_def, ast.Dict):
                non_default_params.add(arg.arg)
        if node.args.vararg is not None:
            non_default_params.add(node.args.vararg.arg)
        if node.args.kwarg is not None:
            non_default_params.add(node.args.kwarg.arg)

        def _is_eligible_memo_cache(expr: ast.AST, _non_def: Set[str] = non_default_params) -> bool:
            if isinstance(expr, ast.Name):
                return expr.id not in _non_def
            if isinstance(expr, ast.Attribute):
                cur_expr: ast.AST = expr
                while isinstance(cur_expr, ast.Attribute):
                    cur_expr = cur_expr.value
                if isinstance(cur_expr, ast.Name) and cur_expr.id in ("self", "cls"):
                    return False
                if isinstance(cur_expr, ast.Name) and cur_expr.id in _non_def:
                    return False
                return True
            return False

        fn_stmts = _iter_shallow_stmts(node.body)
        written_pairs: Set[Tuple[str, str]] = set()
        for st in fn_stmts:
            if isinstance(st, ast.Assign):
                for tgt in st.targets:
                    if isinstance(tgt, ast.Subscript) and _is_eligible_memo_cache(tgt.value):
                        ckey = _simple_expr_key(tgt.value)
                        if ckey is not None:
                            kkey = ast.dump(tgt.slice, include_attributes=False)
                            written_pairs.add((ckey, kkey))
        if not written_pairs:
            continue
        for st in fn_stmts:
            if (
                isinstance(st, ast.If)
                and isinstance(st.test, ast.Compare)
                and len(st.test.ops) == 1
                and isinstance(st.test.ops[0], ast.In)
                and len(st.body) == 1
                and isinstance(st.body[0], ast.Return)
                and isinstance(st.body[0].value, ast.Subscript)
            ):
                cache_expr = st.test.comparators[0]
                if not _is_eligible_memo_cache(cache_expr):
                    continue
                ckey = _simple_expr_key(cache_expr)
                kkey = ast.dump(st.test.left, include_attributes=False)
                ret_sub = st.body[0].value
                if (
                    ckey is not None
                    and _simple_expr_key(ret_sub.value) == ckey
                    and ast.dump(ret_sub.slice, include_attributes=False) == kkey
                    and (ckey, kkey) in written_pairs
                ):
                    _emit(
                        "py-manual-memoization",
                        int(st.lineno),
                        "manual dict memoization check/return/populate pattern",
                    )
                    break

    # 6. Constant-time-unsafe secret/token/digest comparison + 7. Manual float epsilon isclose
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        prev = node.left
        for op, nxt in zip(node.ops, node.comparators, strict=True):
            if isinstance(op, (ast.Eq, ast.NotEq)):
                if not (_is_benign_secret_sentinel(prev) or _is_benign_secret_sentinel(nxt)):
                    sens = _sensitive_ident_name(prev) or _sensitive_ident_name(nxt)
                    if sens is not None:
                        _emit(
                            "py-unsafe-secret-compare",
                            int(node.lineno),
                            f"non-constant-time `==`/`!=` comparison on `{sens}`",
                        )
            elif isinstance(op, (ast.Lt, ast.LtE)) and _is_abs_diff_call(prev) and _is_float_tolerance_expr(nxt):
                _emit(
                    "py-manual-float-isclose",
                    int(node.lineno),
                    "manual float epsilon check `abs(a - b) < eps`",
                )
            elif isinstance(op, (ast.Gt, ast.GtE)) and _is_float_tolerance_expr(prev) and _is_abs_diff_call(nxt):
                _emit(
                    "py-manual-float-isclose",
                    int(node.lineno),
                    "manual float epsilon check `eps > abs(a - b)`",
                )
            prev = nxt

    # 8. Closed string enums: (str, Enum) shims + VALID_* string bags checked via `in`
    in_checked_names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for op, comp in zip(node.ops, node.comparators, strict=True):
                if isinstance(op, (ast.In, ast.NotIn)) and isinstance(comp, ast.Name):
                    in_checked_names.add(comp.id)

    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and len(node.bases) >= 2:
            base_names: Set[str] = set()
            for base in node.bases:
                if isinstance(base, ast.Name):
                    base_names.add(base.id)
                elif isinstance(base, ast.Attribute):
                    base_names.add(base.attr)
            if "str" in base_names and "Enum" in base_names:
                _emit(
                    "py-closed-string-enum",
                    int(node.lineno),
                    f"class `{node.name}(str, Enum)` compatibility shim",
                )

    for stmt in tree.body:
        target_name: Optional[str] = None
        val_expr: Optional[ast.AST] = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            val_expr = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            target_name = stmt.target.id
            val_expr = stmt.value
        if target_name and target_name.startswith("VALID_") and val_expr is not None and target_name in in_checked_names:
            n_strs = _extract_closed_string_bag(val_expr)
            if n_strs is not None:
                _emit(
                    "py-closed-string-enum",
                    int(stmt.lineno),
                    f"closed string-literal membership bag `{target_name}` ({n_strs} values)",
                )

    return sorted(findings, key=lambda f: (f["line"], f["rule_id"]))


# ---------------------------------------------------------------------------
# Rust stripped-token/regex helpers & detectors
# ---------------------------------------------------------------------------


def _find_rust_impl_blocks(cleaned: str) -> List[Tuple[bool, int, int]]:
    """Return `(is_trait_impl, body_open_idx, body_close_idx)` for top-level/nested `impl` blocks."""
    n = len(cleaned)
    blocks: List[Tuple[bool, int, int]] = []
    for m in _RS_IMPL_KW_RE.finditer(cleaned):
        # Skip `impl Trait` in type/argument/return/array positions (preceded by `:`, `->`, `(`, `[`, `,`, `<`, `=`, `&`, `+`)
        j = m.start() - 1
        while j >= 0 and cleaned[j].isspace():
            j -= 1
        if j >= 0 and cleaned[j] in (":", ">", "(", "[", ",", "<", "=", "&", "+"):
            continue
        if j >= 0 and (cleaned[j].isalnum() or cleaned[j] == "_"):
            # Allow only `unsafe impl`
            k = j
            while k >= 0 and (cleaned[k].isalnum() or cleaned[k] == "_"):
                k -= 1
            prev_word = cleaned[k + 1 : j + 1]
            if prev_word != "unsafe":
                continue

        # Scan header to opening `{` at depth 0, recording depth-0 characters before `where`
        paren_d = 0
        bracket_d = 0
        angle_d = 0
        depth0_chars: List[str] = []
        i = m.end()
        brace_open = -1
        while i < n:
            ch = cleaned[i]
            if ch == "(":
                paren_d += 1
            elif ch == ")" and paren_d > 0:
                paren_d -= 1
            elif ch == "[":
                bracket_d += 1
            elif ch == "]" and bracket_d > 0:
                bracket_d -= 1
            elif ch == "<":
                angle_d += 1
            elif ch == ">" and angle_d > 0:
                if i == 0 or cleaned[i - 1] != "-":
                    angle_d -= 1
            elif paren_d == 0 and bracket_d == 0 and angle_d == 0:
                if ch == ";":
                    break
                if ch == "{":
                    brace_open = i
                    break
                depth0_chars.append(ch)
            i += 1
        if brace_open == -1:
            continue

        header_top = "".join(depth0_chars)
        where_match = re.search(r"\bwhere\b", header_top)
        if where_match is not None:
            header_top = header_top[: where_match.start()]
        is_trait_impl = bool(re.search(r"\bfor\b", header_top))

        # Find matching closing brace
        depth = 0
        cur = brace_open
        brace_close = -1
        while cur < n:
            if cleaned[cur] == "{":
                depth += 1
            elif cleaned[cur] == "}":
                depth -= 1
                if depth == 0:
                    brace_close = cur
                    break
            cur += 1
        if brace_close != -1:
            blocks.append((is_trait_impl, brace_open, brace_close))
    return blocks


def audit_rust_stdlib_idioms(
    source: str,
    rel_path: str,
    *,
    catalog: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Run deterministic Rust stdlib-reinvention checks on stripped non-test source."""
    raw_lines = source.splitlines()
    cleaned = strip_rust_cfg_test_blocks(strip_rust_comments_and_literals(source))

    findings: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, int]] = set()

    def _emit(rule_id: str, lineno: int, detail: str) -> None:
        if _rust_has_rule0_ok(raw_lines, lineno):
            return
        key = (rule_id, int(lineno))
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append(
            _make_finding(rule_id=rule_id, rel_path=rel_path, lineno=lineno, detail=detail, catalog=catalog)
        )

    # 1. Manual clamp: if x < lo { lo } else if x > hi { hi } else { x }
    for pat in (_RS_CLAMP_LO_HI_RE, _RS_CLAMP_HI_LO_RE):
        for m in pat.finditer(cleaned):
            x, lo, hi = m.group("x"), m.group("lo"), m.group("hi")
            if lo == hi or x == lo or x == hi:
                continue
            lineno = cleaned.count("\n", 0, m.start()) + 1
            _emit(
                "rs-manual-clamp",
                lineno,
                f"manual clamp on `{x}` with bounds `{lo}`..`{hi}` "
                "(verify finite bounds and lo <= hi for f32/f64::clamp NaN safety)",
            )

    # 2. Manual range containment: x >= lo && x <= hi (or < hi) with precedence-aware boundaries
    _range_bad_prev = {"+", "-", "*", "/", "%", "^", ".", ":", ")"}
    _range_bad_next = {"+", "-", "*", "/", "%", "^", ".", ":", "(", "["}
    n_clean = len(cleaned)
    for pat in _RS_RANGE_PATTERNS:
        for m in pat.finditer(cleaned):
            x, lo, hi, uop = m.group("x"), m.group("lo"), m.group("hi"), m.group("uop")
            if x == lo or x == hi:
                continue
            p_idx = m.start() - 1
            while p_idx >= 0 and cleaned[p_idx].isspace():
                p_idx -= 1
            if p_idx >= 0 and (
                cleaned[p_idx] in _range_bad_prev
                or (cleaned[p_idx] in ("<", ">") and (p_idx == 0 or cleaned[p_idx - 1] != "="))
            ):
                continue
            q_idx = m.end()
            while q_idx < n_clean and cleaned[q_idx].isspace():
                q_idx += 1
            if q_idx < n_clean and (
                cleaned[q_idx] in _range_bad_next
                or (cleaned[q_idx] in ("<", ">") and cleaned[q_idx : q_idx + 2] != "=>")
            ):
                continue
            lineno = cleaned.count("\n", 0, m.start()) + 1
            range_op = "..=" if uop == "<=" else ".."
            _emit(
                "rs-manual-range-contains",
                lineno,
                f"manual range bounds on `{x}` (`({lo}{range_op}{hi}).contains(&{x})`)",
            )

    # 3. Manual lazy-init Mutex<Option<T>> or static mut + Once
    for m in _RS_STATIC_MUTEX_OPT_RE.finditer(cleaned):
        lineno = cleaned.count("\n", 0, m.start()) + 1
        _emit(
            "rs-manual-once-lock",
            lineno,
            f"manual lazy-init `static {m.group('name')}: {m.group('lock')}<Option<...>>`",
        )
    if _RS_ONCE_TOKEN_RE.search(cleaned):
        for m in _RS_STATIC_MUT_LAZY_RE.finditer(cleaned):
            lineno = cleaned.count("\n", 0, m.start()) + 1
            _emit(
                "rs-manual-once-lock",
                lineno,
                f"unsafe manual lazy-init `static mut {m.group('name')}` paired with `Once`",
            )

    # 4. Inherent fn from_str / fn try_from* outside trait impls
    for is_trait_impl, body_open, body_close in _find_rust_impl_blocks(cleaned):
        if is_trait_impl:
            continue
        body_slice = cleaned[body_open + 1 : body_close]
        for fm in _RS_CONVERSION_FN_RE.finditer(body_slice):
            # Ensure method is a direct item of the impl block (relative brace depth == 0)
            rel_depth = body_slice.count("{", 0, fm.start()) - body_slice.count("}", 0, fm.start())
            if rel_depth != 0:
                continue
            abs_pos = body_open + 1 + fm.start()
            lineno = cleaned.count("\n", 0, abs_pos) + 1
            fn_name = fm.group("name")
            trait_hint = "std::str::FromStr" if fn_name == "from_str" else "std::convert::TryFrom"
            _emit(
                "rs-inherent-from-str-try-from",
                lineno,
                f"inherent conversion method `fn {fn_name}(...)` outside trait impl (implement `{trait_hint}`)",
            )

    return sorted(findings, key=lambda f: (f["line"], f["rule_id"]))


# ---------------------------------------------------------------------------
# Repo-level audit, monotonic ratchet, and CLI integration
# ---------------------------------------------------------------------------


def audit_stdlib_idioms(
    root: Path,
    cfg: ProjectConfig,
    *,
    catalog: Optional[Mapping[str, Mapping[str, Any]]] = None,
    include_advisory: bool = True,
) -> List[Dict[str, Any]]:
    """Scan Python and Rust source files under `root` for stdlib-reinvention findings."""
    findings: List[Dict[str, Any]] = []
    for fp, rel in iter_repo_source_files(root, cfg, extensions=(".py", ".rs")):
        if _is_test_path(rel):
            continue
        try:
            raw = fp.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        if rel.endswith(".py"):
            hits = audit_python_stdlib_idioms(raw, rel, catalog=catalog)
        else:
            hits = audit_rust_stdlib_idioms(raw, rel, catalog=catalog)
        for hit in hits:
            if not include_advisory and hit.get("severity") == "advisory":
                continue
            findings.append(hit)
    return sorted(findings, key=lambda f: (f["file"], f["line"], f["rule_id"]))


def build_stdlib_ratchet_snapshot(findings: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[str, int]]:
    """Aggregate stdlib-reinvention findings into sorted `{rel_path: {rule_id: count}}` caps."""
    counts: Dict[str, Dict[str, int]] = {}
    for hit in findings:
        rel = str(hit["file"])
        rid = str(hit["rule_id"])
        bucket = counts.setdefault(rel, {})
        bucket[rid] = bucket.get(rid, 0) + 1
    return {rel: dict(sorted(rules.items())) for rel, rules in sorted(counts.items())}


def build_stdlib_idioms_report(
    root: Path,
    cfg: ProjectConfig,
    *,
    catalog: Optional[Mapping[str, Mapping[str, Any]]] = None,
    include_advisory: bool = True,
) -> Dict[str, Any]:
    """Build structured JSON-serializable stdlib-reinvention report + monotonic ratchet snapshot."""
    findings = audit_stdlib_idioms(root, cfg, catalog=catalog, include_advisory=include_advisory)
    snapshot = build_stdlib_ratchet_snapshot(findings)
    by_rule: Dict[str, int] = {}
    for hit in findings:
        rid = str(hit["rule_id"])
        by_rule[rid] = by_rule.get(rid, 0) + 1
    return {
        "schema_version": "1.0",
        "total_findings": len(findings),
        "counts_by_rule": dict(sorted(by_rule.items())),
        "findings": findings,
        "stdlib_reinventions": snapshot,
    }


def check_stdlib_ratchet_section(
    base_stdlib: Any,
    live_stdlib: Mapping[str, Mapping[str, int]],
) -> Tuple[List[str], List[str]]:
    """Validate and enforce monotonic burn-down for the `stdlib_reinventions` ratchet section.

    Validates all baseline entries fail-closed upfront. Existing counts may shrink or disappear;
    any new file, new rule in an existing file, or increased count fails closed with
    `[StdlibRatchetRegression]`.
    """
    if not isinstance(base_stdlib, Mapping):
        return ["[PatternRatchetInvalid] 'stdlib_reinventions' must be a JSON object mapping file -> {rule_id: count}"], []

    errors: List[str] = []
    validated: Dict[str, Dict[str, int]] = {}
    for rel, raw_rules in sorted(base_stdlib.items()):
        if not isinstance(rel, str) or not rel.strip():
            errors.append(f"[PatternRatchetInvalid] Invalid file key {rel!r} in stdlib_reinventions")
            continue
        if not isinstance(raw_rules, Mapping):
            errors.append(f"[PatternRatchetInvalid] Invalid rule map for {rel!r} in stdlib_reinventions")
            continue
        clean_rules: Dict[str, int] = {}
        for rid, cap in sorted(raw_rules.items()):
            if not isinstance(rid, str) or not rid.strip():
                errors.append(f"[PatternRatchetInvalid] Invalid rule id {rid!r} for {rel!r} in stdlib_reinventions")
            elif isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
                errors.append(
                    f"[PatternRatchetInvalid] Invalid cap {cap!r} for {rel!r}:{rid!r} in stdlib_reinventions"
                )
            else:
                clean_rules[rid] = cap
        validated[rel] = clean_rules

    if errors:
        return errors, []

    notices: List[str] = []
    for rel, live_rules in sorted(live_stdlib.items()):
        base_rules = validated.get(rel)
        if base_rules is None:
            for rid, cnt in sorted(live_rules.items()):
                errors.append(
                    f"[StdlibRatchetRegression] New stdlib-reinvention `{rid}` in {rel} (count={cnt}; not in ratchet)"
                )
            continue
        for rid, cnt in sorted(live_rules.items()):
            cap = base_rules.get(rid)
            if cap is None:
                errors.append(
                    f"[StdlibRatchetRegression] New stdlib-reinvention `{rid}` in {rel} (count={cnt}; not in ratchet)"
                )
            elif cnt > cap:
                errors.append(
                    f"[StdlibRatchetRegression] {rel} `{rid}` grew from {cap} -> {cnt} (one-way burn-down violated)"
                )
            elif cnt < cap:
                notices.append(
                    f"Burn-down progress: {rel} `{rid}` dropped {cap} -> {cnt} (tighten ratchet manifest)"
                )

    for rel, base_rules in sorted(validated.items()):
        live_rules = live_stdlib.get(rel) or {}
        for rid, cap in sorted(base_rules.items()):
            if rid not in live_rules and cap > 0:
                notices.append(
                    f"Burn-down complete: {rel} `{rid}` reached 0 (remove from ratchet manifest)"
                )

    return errors, notices


def write_stdlib_ratchet_manifest(
    ratchet_path: Path,
    stdlib_snapshot: Mapping[str, Mapping[str, int]],
) -> None:
    """Atomically write/merge `stdlib_reinventions` into `.agents/sdid_pattern_ratchet.json`."""
    if ratchet_path.is_file():
        manifest = dict(load_json_object(ratchet_path, source=str(ratchet_path)))
        if manifest.get("schema_version") != "1.0":
            raise SpecGuardError(
                f"{ratchet_path}: Unsupported schema_version {manifest.get('schema_version')!r}"
            )
        if not isinstance(manifest.get("layer1_bypasses"), Mapping) or not isinstance(
            manifest.get("layer2_clones"), Mapping
        ):
            raise SpecGuardError(
                f"{ratchet_path}: Existing ratchet manifest must define 'layer1_bypasses' and 'layer2_clones'"
            )
    else:
        manifest = {
            "schema_version": "1.0",
            "layer1_bypasses": {},
            "layer2_clones": {},
        }
    manifest["stdlib_reinventions"] = {
        str(rel): {str(rid): int(cnt) for rid, cnt in sorted(rules.items())}
        for rel, rules in sorted(stdlib_snapshot.items())
    }
    ratchet_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(ratchet_path.parent), prefix=f".{ratchet_path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n")
        os.replace(tmp, ratchet_path)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass  # rule0-ok: best-effort temp cleanup while re-raising write failure
        raise


def add_stdlib_cli_args(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for deterministic stdlib-reinvention auditing and ratcheting (#127)."""
    parser.add_argument(
        "--audit-stdlib-idioms",
        action="store_true",
        help="Run deterministic Python AST and Rust token stdlib-reinvention checks (#127)",
    )
    parser.add_argument(
        "--write-stdlib-ratchet",
        action="store_true",
        help="Atomically merge/write the monotonic `stdlib_reinventions` section into the pattern ratchet manifest (#127)",
    )
    parser.add_argument(
        "--check-stdlib-ratchet",
        action="store_true",
        help="Verify current Python+Rust stdlib-reinvention counts against `stdlib_reinventions` in the ratchet manifest fail-closed (#127)",
    )


def run_stdlib_idioms_cli(
    args: argparse.Namespace,
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_spec_dir: Optional[str],
    ratchet_path_override: Optional[str],
    json_payload: Dict[str, Any],
) -> Tuple[int, List[str]]:
    """Execute `--audit-stdlib-idioms` / `--write-stdlib-ratchet` / `--check-stdlib-ratchet`."""
    do_audit = bool(getattr(args, "audit_stdlib_idioms", False))
    do_write = bool(getattr(args, "write_stdlib_ratchet", False))
    do_check = bool(getattr(args, "check_stdlib_ratchet", False))
    if not (do_audit or do_write or do_check):
        return 0, []

    if do_write and do_check:
        err_msg = "[PatternRatchetInvalid] --write-stdlib-ratchet and --check-stdlib-ratchet are mutually exclusive"
        if args.json:
            json_payload["stdlib_idioms"] = {"ok": False, "errors": [err_msg]}
        else:
            print(f"SPEC VIOLATION: {err_msg}")
        return 1, [err_msg]

    root_res = Path(root).resolve()
    spec_rel = eff_spec_dir if eff_spec_dir is not None else cfg.spec.spec_dir
    raw_ratchet = ratchet_path_override or getattr(cfg.spec, "pattern_ratchet_path", None) or ".agents/sdid_pattern_ratchet.json"
    try:
        spec_path = resolve_inside_root(spec_rel, root_res, field="spec_dir", source="CLI")
        ratchet_path = resolve_inside_root(str(raw_ratchet), root_res, field="pattern_ratchet_path", source="CLI")
    except SpecGuardError as exc:
        err_msg = f"[PatternRatchetInvalid] {exc}"
        if args.json:
            json_payload["stdlib_idioms"] = {"ok": False, "errors": [err_msg]}
        else:
            print(f"SPEC VIOLATION: {err_msg}")
        return 1, [err_msg]

    cat_errors: List[str] = []
    catalog = (
        load_pattern_catalog(spec_path, root_res, spec_path.relative_to(root_res).as_posix(), cat_errors)
        if spec_path.is_dir()
        else BUILTIN_PATTERN_CATALOG
    )
    report = build_stdlib_idioms_report(root_res, cfg, catalog=catalog)
    errors: List[str] = list(cat_errors)
    notices: List[str] = []

    if do_write and not errors:
        try:
            write_stdlib_ratchet_manifest(ratchet_path, report["stdlib_reinventions"])
            notices.append(f"Wrote stdlib ratchet section: {ratchet_path.relative_to(root_res).as_posix()}")
        except (SpecGuardError, OSError) as exc:
            errors.append(f"[PatternRatchetInvalid] {exc}")

    if do_check and not errors:
        if not ratchet_path.is_file():
            errors.append(
                f"[StdlibRatchetMissing] Ratchet manifest not found: {ratchet_path}; "
                "run `sdid spec --audit-stdlib-idioms --write-stdlib-ratchet` to initialize"
            )
        else:
            try:
                manifest = load_json_object(ratchet_path, source=str(ratchet_path))
            except SpecGuardError as exc:
                errors.append(f"[PatternRatchetInvalid] {exc}")
            else:
                if manifest.get("schema_version") != "1.0":
                    errors.append(
                        f"[PatternRatchetInvalid] Unsupported schema_version: {manifest.get('schema_version')!r}"
                    )
                elif "stdlib_reinventions" not in manifest:
                    errors.append(
                        f"[StdlibRatchetMissing] Ratchet manifest {ratchet_path} has no 'stdlib_reinventions' section; "
                        "run `sdid spec --audit-stdlib-idioms --write-stdlib-ratchet` to initialize"
                    )
                else:
                    r_errs, r_notices = check_stdlib_ratchet_section(
                        manifest["stdlib_reinventions"],
                        report["stdlib_reinventions"],
                    )
                    errors.extend(r_errs)
                    notices.extend(r_notices)

    exit_code = 1 if errors else 0
    if args.json:
        json_payload["stdlib_idioms"] = {
            "ok": exit_code == 0,
            **report,
            "ratchet_path": ratchet_path.relative_to(root_res).as_posix(),
            "errors": errors,
            "notices": notices,
        }
    else:
        print(f"Stdlib-Reinvention Audit: findings={report['total_findings']}")
        for hit in report["findings"]:
            print(f"  - {hit['message']}")
        for note in notices:
            print(f"  NOTE: {note}")
        for err in errors:
            print(f"SPEC VIOLATION: {err}")
    return exit_code, errors


# ---------------------------------------------------------------------------
# DEC-* / CONTRACT-* `language_feature_or_stdlib` frontmatter gate
# ---------------------------------------------------------------------------


def resolve_stdlib_first_policy(cfg: ProjectConfig) -> str:
    """Resolve effective `language_feature_or_stdlib` policy (`off` | `advise` | `enforce`).

    Honors explicit `spec.stdlib_first_policy` (`warn` aliases `advise`). When unset,
    inherits `off` if `spec.pattern_commitment_policy == 'off'`, otherwise defaults to
    non-blocking `advise` for backwards compatibility with existing repositories.
    """
    explicit = getattr(cfg.spec, "stdlib_first_policy", None)
    if explicit is not None:
        val = str(explicit).strip()
        if val not in VALID_STDLIB_FIRST_POLICIES:
            raise ValueError(
                f"Invalid spec.stdlib_first_policy {explicit!r}; allowed={VALID_STDLIB_FIRST_POLICIES}"
            )
        if val == "warn":
            return "advise"
        return val
    pat_policy = str(getattr(cfg.spec, "pattern_commitment_policy", "advise") or "advise").strip()
    return "off" if pat_policy == "off" else "advise"


def _has_nonempty_str_or_list(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return any(isinstance(item, str) and bool(item.strip()) for item in value)
    return False


def _git_added_files_for_stdlib_gate(root: Path, base_ref: str) -> Tuple[Optional[Set[str]], Optional[str]]:
    ref = str(base_ref or "").strip()
    if not ref or ref.startswith("-"):
        return None, f"[StdlibFirstGitError] Invalid base_ref {base_ref!r}"
    root_res = Path(root).resolve()
    try:
        if ref in GIT_EMPTY_TREE_SHAS:
            base_target = ref
        else:
            mb = subprocess.run(
                ["git", "-C", str(root_res), "merge-base", ref, "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15.0,
            )
            if mb.returncode != 0 or not mb.stdout.strip():
                detail = (mb.stderr or mb.stdout or "").strip()
                return None, f"[StdlibFirstGitError] Failed resolving merge-base for {ref!r}: {detail}"
            base_target = mb.stdout.strip().splitlines()[0].strip()

        diff_proc = subprocess.run(
            ["git", "-C", str(root_res), "diff", "--name-only", "--diff-filter=A", base_target, "--"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if diff_proc.returncode != 0:
            detail = (diff_proc.stderr or diff_proc.stdout or "").strip()
            return None, f"[StdlibFirstGitError] git diff failed for {ref!r}: {detail}"
        added = {strip_leading_dot_slash(ln) for ln in diff_proc.stdout.splitlines() if ln.strip()}
        untracked = subprocess.run(
            ["git", "-C", str(root_res), "ls-files", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if untracked.returncode != 0:
            detail = (untracked.stderr or untracked.stdout or "").strip()
            return None, f"[StdlibFirstGitError] git ls-files failed for {ref!r}: {detail}"
        added.update(strip_leading_dot_slash(ln) for ln in untracked.stdout.splitlines() if ln.strip())
        return added, None
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"[StdlibFirstGitError] git error for {ref!r}: {exc}"


def audit_stdlib_first_frontmatter(
    root: Path,
    *,
    nodes: Mapping[str, Mapping[str, Any]],
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
    governed_contracts: Mapping[str, Mapping[str, Any]],
    cfg: ProjectConfig,
    base_ref: Optional[str] = None,
) -> Tuple[List[str], List[str]]:
    """Validate `language_feature_or_stdlib` frontmatter on new/provisional `DEC-*` and `CONTRACT-*` docs (#127).

    Returns `(errors, warnings)` honoring `resolve_stdlib_first_policy(cfg)`:
      - `"off"`: returns `([], [])`
      - `"advise"` (or `"warn"`): emits actionable `[StdlibFirstMissing]` warnings
      - `"enforce"`: fails closed with `[StdlibFirstMissing]` errors
    Grandfathers pre-existing accepted/active docs (unless newly added relative to `base_ref`).
    """
    policy = resolve_stdlib_first_policy(cfg)
    if policy == "off":
        return [], []

    archetype_nodes: Dict[str, List[str]] = {
        nid: list(node.get("pattern_archetypes") or ())
        for nid, node in nodes.items()
        if node.get("pattern_archetypes")
    }

    added_files: Optional[Set[str]] = None
    if base_ref is not None:
        added_files, git_err = _git_added_files_for_stdlib_gate(root, base_ref)
        if git_err is not None:
            return ([git_err], []) if policy == "enforce" else ([], [git_err])

    findings: List[str] = []

    for did, dec in sorted(decs.items()):
        rel = strip_leading_dot_slash(str(dec.get("path") or ""))
        status = str(dec.get("status") or "")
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
        has_custom_pattern = _has_nonempty_str_or_list(dec.get("design_pattern"))
        if not linked_archetypes and not has_custom_pattern:
            continue

        if not _has_nonempty_str_or_list(dec.get("language_feature_or_stdlib")):
            scope = f"archetype-tagged node ({', '.join(sorted(linked_archetypes))})" if linked_archetypes else "custom `design_pattern`"
            findings.append(
                f"[StdlibFirstMissing] {rel} ({did}) targets {scope} "
                "but omits frontmatter field 'language_feature_or_stdlib' documenting whether a native language feature "
                "or stdlib primitive was evaluated before introducing a custom abstraction"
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
        has_custom_pattern = _has_nonempty_str_or_list(gc.get("design_pattern"))
        if not linked_archetypes and not has_custom_pattern:
            continue

        if not _has_nonempty_str_or_list(gc.get("language_feature_or_stdlib")):
            scope = f"archetype ({', '.join(sorted(linked_archetypes))})" if linked_archetypes else "custom `design_pattern`"
            findings.append(
                f"[StdlibFirstMissing] {rel} ({cid_label}) targets {scope} "
                "but omits frontmatter field 'language_feature_or_stdlib' documenting whether a native language feature "
                "or stdlib primitive was evaluated before introducing a custom abstraction"
            )

    if policy == "enforce":
        return findings, []
    return [], findings
