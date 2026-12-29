"""Pure-stdlib Python AST test-node & negative-assertion parity verifier for `rule0.spec`.

Supports:
  - Backwards-compatible bare file paths (`tests/test_foo.py`) and pytest/unittest
    node IDs (`tests/test_foo.py::test_fn`, `tests/test_foo.py::TestClass::test_method`)
    in `verification_tests` on `DEC-*`, `CAP-*`, and `HAZ-*`.
  - Optional `negative_verification_tests` requiring node IDs (`file.py::...::test_fn`)
    whose target AST contains at least one negative/rejection assertion.
  - Strict path confinement inside `repo_root` via `rule0._spec_yaml.resolve_inside_root`.

Zero forbidden internal dependencies (imports only `rule0._spec_yaml` + stdlib).
"""

from __future__ import annotations

import ast
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from sdid._spec_yaml import (
    SpecGuardError,
    collect_field,
    require_str_list,
    resolve_inside_root,
)

PARITY_CACHE_FILENAME: str = "rule0_spec_parity_cache.json"
PARITY_CACHE_SCHEMA_VERSION: int = 2
MAX_CACHED_DIGESTS_PER_FILE: int = 4
_CHECKER_SHA256_MEMO: Optional[str] = None
_ACTIVE_SESSION_DISK_CACHE: Optional[Dict[str, Any]] = None
_ACTIVE_SESSION_AST_CACHE: Optional[Dict[Path, ast.Module]] = None
_ACTIVE_SESSION_ROOT: Optional[Path] = None

# Unittest methods that explicitly assert rejection / falsity / inequality / non-membership.
_NEGATIVE_UNITTEST_METHODS: frozenset[str] = frozenset(
    {
        "assertRaises",
        "assertRaisesRegex",
        "assertRaisesRegexp",
        "assertFalse",
        "assertNotEqual",
        "assertNotEquals",
        "assertNotAlmostEqual",
        "assertNotIn",
        "assertNotRegex",
        "assertNotRegexpMatches",
    }
)

# Variable / attribute / subscript names denoting process exit or return codes.
_EXIT_CODE_NAMES: frozenset[str] = frozenset(
    {
        "returncode",
        "exit_code",
        "exitcode",
    }
)

# Tight negative/rejection keywords matched strictly inside tested assertion expressions
# (never against failure message arguments such as `assertEqual(a, b, "must not error")`
# or `assert expr, "unexpected error"`).
_NEGATIVE_KEYWORD_RE = re.compile(
    r"(?:\b(?:error|errors|err|violation|violations|deny|denied|block|blocked|"
    r"reject|rejected|refuse|refused|forbid|forbidden|fail|failed|failure|"
    r"invalid|escape|escapes|missing|unauthorized)\b|\[Spec[A-Za-z0-9_]+\]|\[Rule0[A-Za-z0-9_]+\])",
    re.IGNORECASE,
)


_JAVA_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_JAVA_CLASS_DECL_PREFIX_RE = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b")
_JAVA_NON_RETURN_KEYWORDS: frozenset[str] = frozenset(
    {
        "return",
        "new",
        "throw",
        "case",
        "else",
        "do",
        "assert",
        "yield",
        "if",
        "while",
        "for",
        "switch",
        "catch",
        "synchronized",
        "package",
        "import",
    }
)
_JAVA_NEGATIVE_ASSERTION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bassertThrows\s*\("),
    re.compile(r"\bassertThrowsExactly\s*\("),
    re.compile(r"\bassertFalse\s*\("),
    re.compile(r"\bassertNotEquals\s*\("),
    re.compile(r"\bassertNotSame\s*\("),
    re.compile(r"\bfail\s*\("),
    re.compile(r"\bverify\s*\([^;{}]*\bnever\s*\(\s*\)"),
    re.compile(r"\bassertThatThrownBy\s*\("),
    re.compile(r"\bassertThatExceptionOfType\s*\("),
    re.compile(r"\bassertThatIllegalArgumentException\s*\("),
    re.compile(r"\bassertThatIllegalStateException\s*\("),
    re.compile(r"\.isFalse\s*\(\s*\)"),
    re.compile(r"\.isNotEqualTo\s*\("),
)
_JAVA_JUNIT4_EXPECTED_RE = re.compile(r"@Test\s*\([^)]*\bexpected\s*=")


def strip_java_comments_and_literals(source: str) -> str:
    """Strip Java `//`, `/* ... */` comments, `"..."` strings, `'...'` chars, and `\"\"\"...\"\"\"` text blocks.

    Preserves exact line counts by keeping every `\\n` and replacing stripped characters with spaces.
    """
    out: List[str] = []
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        # Single-line comment // ...
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block / Javadoc comment /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue
        # Java 15+ text block """ ... """
        if ch == '"' and i + 2 < n and source[i + 1] == '"' and source[i + 2] == '"':
            out.append("   ")
            i += 3
            while i < n:
                if source[i] == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        out.append("\n" if source[i] == "\n" else " ")
                        i += 1
                    continue
                if source[i] == '"' and i + 2 < n and source[i + 1] == '"' and source[i + 2] == '"':
                    out.append("   ")
                    i += 3
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue
        # Regular double-quoted string literal "..."
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if source[i] == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        out.append("\n" if source[i] == "\n" else " ")
                        i += 1
                    continue
                if source[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                if source[i] == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue
        # Char literal '...'
        if ch == "'":
            out.append(" ")
            i += 1
            while i < n:
                if source[i] == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        out.append("\n" if source[i] == "\n" else " ")
                        i += 1
                    continue
                if source[i] == "'":
                    out.append(" ")
                    i += 1
                    break
                if source[i] == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_balanced_delims(text: str, start_idx: int, open_ch: str, close_ch: str) -> Optional[Tuple[int, int]]:
    if start_idx < 0 or start_idx >= len(text) or text[start_idx] != open_ch:
        return None
    depth = 0
    for idx in range(start_idx, len(text)):
        c = text[idx]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return start_idx, idx
    return None


def _brace_depth_at(text: str, pos: int) -> int:
    return text.count("{", 0, pos) - text.count("}", 0, pos)


def _iter_java_direct_class_bodies(scope: str) -> List[Tuple[str, str]]:
    """Return `(class_name, interior_body)` for all class/interface/enum/record declarations at depth 0 of `scope`."""
    results: List[Tuple[str, str]] = []
    for m in _JAVA_CLASS_DECL_PREFIX_RE.finditer(scope):
        if _brace_depth_at(scope, m.start()) != 0:
            continue
        cls_name = m.group(1)
        idx = m.end()
        paren_depth = 0
        brace_idx: Optional[int] = None
        while idx < len(scope):
            ch = scope[idx]
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
            elif paren_depth == 0:
                if ch == ";":
                    break
                if ch == "{":
                    brace_idx = idx
                    break
            idx += 1
        if brace_idx is None:
            continue
        span = _extract_balanced_delims(scope, brace_idx, "{", "}")
        if span is None:
            continue
        results.append((cls_name, scope[span[0] + 1 : span[1]]))
    return results


def _find_java_method_in_class_body(class_body: str, method_name: str) -> Optional[Tuple[str, str]]:
    """Find a direct method declaration `method_name(...) { ... }` at depth 0 of `class_body`."""
    pat = re.compile(rf"(?<![A-Za-z0-9_$.]){re.escape(method_name)}\s*\(")
    for m in pat.finditer(class_body):
        if _brace_depth_at(class_body, m.start()) != 0:
            continue
        prefix = class_body[: m.start()].rstrip()
        if not prefix:
            continue
        last_ch = prefix[-1]
        if not (last_ch.isalnum() or last_ch in ("_", "$", ">", "]")):
            continue
        word_m = re.search(r"([A-Za-z_$][A-Za-z0-9_$]*)$", prefix)
        if word_m and word_m.group(1) in _JAVA_NON_RETURN_KEYWORDS:
            continue
        open_paren = m.end() - 1
        paren_span = _extract_balanced_delims(class_body, open_paren, "(", ")")
        if paren_span is None:
            continue
        after_paren = class_body[paren_span[1] + 1 :]
        throws_m = re.match(r"^\s*(?:throws\s+[A-Za-z0-9_.,\s<>?$]+)?\s*\{", after_paren)
        if not throws_m:
            continue
        open_brace = paren_span[1] + 1 + throws_m.end() - 1
        brace_span = _extract_balanced_delims(class_body, open_brace, "{", "}")
        if brace_span is None:
            continue
        header_start = 0
        paren_depth = 0
        for hidx in range(m.start() - 1, -1, -1):
            hch = class_body[hidx]
            if hch == ")":
                paren_depth += 1
            elif hch == "(":
                paren_depth = max(0, paren_depth - 1)
            elif paren_depth == 0 and hch in (";", "{", "}"):
                header_start = hidx + 1
                break
        method_header = class_body[header_start : m.start()]
        method_body = class_body[brace_span[0] + 1 : brace_span[1]]
        return method_header, method_body
    return None


def _find_java_test_method(
    stripped: str,
    node_parts: Sequence[str],
    *,
    file_rel: str,
) -> Tuple[Optional[Tuple[str, str]], Optional[str]]:
    """Resolve Java `node_parts` (`(method,)` or `(Class, ..., method)`) in comment/string-stripped Java source."""
    if not node_parts:
        return None, "empty node path"

    if len(node_parts) >= 2:
        current_scope = stripped
        walked: List[str] = []
        for cls_name in node_parts[:-1]:
            found_body: Optional[str] = None
            for cand_name, cand_body in _iter_java_direct_class_bodies(current_scope):
                if cand_name == cls_name:
                    found_body = cand_body
                    break
            if found_body is None:
                scope = "::".join(walked) if walked else file_rel
                return None, f"class {cls_name!r} not found in {scope}"
            walked.append(cls_name)
            current_scope = found_body
        target_method = node_parts[-1]
        found = _find_java_method_in_class_body(current_scope, target_method)
        if found is not None:
            return found, None
        return None, f"method {target_method!r} not found in {'::'.join(walked)}"

    # Single-segment form: `path/FooTest.java::testMethod` — search all top-level and nested classes.
    target_method = node_parts[0]
    queue: List[str] = [body for _name, body in _iter_java_direct_class_bodies(stripped)]
    while queue:
        body = queue.pop(0)
        found = _find_java_method_in_class_body(body, target_method)
        if found is not None:
            return found, None
        for _nested_name, nested_body in _iter_java_direct_class_bodies(body):
            queue.append(nested_body)
    return None, f"method {target_method!r} not found in {file_rel}"


def java_method_has_negative_assertion(method_body: str, *, method_header: str = "") -> bool:
    """Return True if a comment/string-stripped Java test method contains a negative/rejection assertion."""
    if method_header and _JAVA_JUNIT4_EXPECTED_RE.search(method_header):
        return True
    return any(pat.search(method_body) for pat in _JAVA_NEGATIVE_ASSERTION_PATTERNS)


def parse_test_ref(raw_ref: str) -> Tuple[str, Tuple[str, ...], Optional[str]]:
    """Split a verification test reference into `(file_part, node_parts, error)`.

    Accepts bare file paths (`tests/test_foo.py`, `src/test/java/FooTest.java`) or
    `::`-delimited node IDs for Python (`tests/test_foo.py::test_fn`,
    `tests/test_foo.py::TestClass::test_method`) and Java/JUnit
    (`src/test/java/com/example/FooTest.java::testMethod`,
    `src/test/java/com/example/FooTest.java::FooTest::testMethod`).
    """
    ref = raw_ref.strip()
    if not ref:
        return "", (), "empty verification test reference"
    if "::" not in ref:
        return ref, (), None

    segments = ref.split("::")
    file_part = segments[0].strip()
    if not file_part:
        return "", (), f"missing file path before '::' in {raw_ref!r}"

    is_java = file_part.endswith(".java")
    is_python = file_part.endswith(".py")
    if not (is_python or is_java):
        node_parts_raw = tuple(seg.strip() for seg in segments[1:] if seg.strip())
        return (
            file_part,
            node_parts_raw,
            f"test node IDs require a Python '.py' or Java '.java' file for verification: {raw_ref!r}",
        )

    node_parts: List[str] = []
    for seg in segments[1:]:
        part = seg.strip()
        if not part:
            return file_part, (), f"empty test node segment in {raw_ref!r}"
        if is_python:
            if not part.isidentifier():
                return file_part, (), f"invalid Python identifier {part!r} in {raw_ref!r}"
        else:
            if not (part.isidentifier() or _JAVA_IDENT_RE.fullmatch(part)):
                return file_part, (), f"invalid Java identifier {part!r} in {raw_ref!r}"
        node_parts.append(part)

    return file_part, tuple(node_parts), None


def _parse_python_ast(
    resolved_file: Path,
    file_rel: str,
    ast_cache: Optional[Dict[Path, ast.Module]] = None,
) -> Tuple[Optional[ast.Module], Optional[str]]:
    if ast_cache is not None and resolved_file in ast_cache:
        return ast_cache[resolved_file], None
    try:
        source = resolved_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=file_rel)
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return None, f"failed to parse Python AST for {file_rel!r}: {exc}"
    if ast_cache is not None:
        ast_cache[resolved_file] = tree
    return tree, None


def _find_test_node_in_ast(
    tree: ast.Module,
    node_parts: Sequence[str],
    *,
    file_rel: str,
) -> Tuple[Optional[ast.FunctionDef | ast.AsyncFunctionDef], Optional[str]]:
    """Resolve `node_parts` strictly against module/class bodies in `tree`."""
    if not node_parts:
        return None, "empty node path"

    current_body: Sequence[ast.stmt] = tree.body
    walked: List[str] = []
    for cls_name in node_parts[:-1]:
        found_cls: Optional[ast.ClassDef] = None
        for stmt in current_body:
            if isinstance(stmt, ast.ClassDef) and stmt.name == cls_name:
                found_cls = stmt
                break
        if found_cls is None:
            scope = "::".join(walked) if walked else file_rel
            return None, f"class {cls_name!r} not found in {scope}"
        walked.append(cls_name)
        current_body = found_cls.body

    target_fn = node_parts[-1]
    for stmt in current_body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == target_fn:
            return stmt, None

    scope = "::".join(walked) if walked else file_rel
    kind = "method" if walked else "function"
    return None, f"{kind} {target_fn!r} not found in {scope}"


def _is_exit_code_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id in _EXIT_CODE_NAMES
    if isinstance(expr, ast.Attribute):
        return expr.attr in _EXIT_CODE_NAMES
    if isinstance(expr, ast.Subscript):
        sl = expr.slice
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
            return sl.value in _EXIT_CODE_NAMES
    return False


def _nonzero_int_value(expr: ast.AST) -> Optional[int]:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, int) and not isinstance(expr.value, bool):
        return expr.value if expr.value != 0 else None
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
        inner = expr.operand
        if isinstance(inner, ast.Constant) and isinstance(inner.value, int) and not isinstance(inner.value, bool):
            return -inner.value if inner.value != 0 else None
    return None


def _is_zero_int(expr: ast.AST) -> bool:
    return (
        isinstance(expr, ast.Constant)
        and isinstance(expr.value, int)
        and not isinstance(expr.value, bool)
        and expr.value == 0
    )


def _is_false_literal(expr: ast.AST) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is False


def _is_empty_or_zero_or_none(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant):
        return expr.value is None or expr.value == 0 or expr.value == ""
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return len(expr.elts) == 0
    if isinstance(expr, ast.Dict):
        return len(expr.keys) == 0
    return False


def _expr_contains_negative_keyword(expr: ast.AST) -> bool:
    for node in ast.walk(expr):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _NEGATIVE_KEYWORD_RE.search(node.value):
                return True
    return False


def _is_negative_eq_keyword(lhs: ast.AST, rhs: ast.AST) -> bool:
    if _is_empty_or_zero_or_none(lhs) or _is_empty_or_zero_or_none(rhs):
        return False
    # Match bare string literals (e.g. `status == "denied"`), not subscript keys alone.
    for expr in (lhs, rhs):
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            if _NEGATIVE_KEYWORD_RE.search(expr.value):
                return True
    return False


def _is_pytest_raises_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "raises":
        if isinstance(func.value, ast.Name) and func.value.id == "pytest":
            return True
    return False


def _call_has_negative_assertion(node: ast.Call) -> bool:
    func = node.func
    attr_name: Optional[str] = None
    if isinstance(func, ast.Attribute):
        attr_name = func.attr
    elif isinstance(func, ast.Name):
        attr_name = func.id

    if attr_name in _NEGATIVE_UNITTEST_METHODS:
        return True
    if _is_pytest_raises_call(node):
        return True

    args = node.args
    if attr_name in ("assertEqual", "assertEquals", "assertIs") and len(args) >= 2:
        lhs, rhs = args[0], args[1]
        if _is_false_literal(lhs) or _is_false_literal(rhs):
            return True
        if attr_name in ("assertEqual", "assertEquals"):
            if (_is_exit_code_expr(lhs) and _nonzero_int_value(rhs) is not None) or (
                _is_exit_code_expr(rhs) and _nonzero_int_value(lhs) is not None
            ):
                return True
            if _is_negative_eq_keyword(lhs, rhs):
                return True
        return False

    if attr_name in ("assertIn", "assertRegex", "assertRegexpMatches") and len(args) >= 2:
        if attr_name == "assertIn":
            return _expr_contains_negative_keyword(args[0])
        return _expr_contains_negative_keyword(args[1])

    if attr_name == "assertTrue" and len(args) >= 1:
        test_expr = args[0]
        if isinstance(test_expr, (ast.Compare, ast.Call, ast.UnaryOp)):
            return _assert_expr_is_negative(test_expr)
        return False

    if attr_name == "expect" and len(args) >= 1:
        return _expr_contains_negative_keyword(args[0])

    return False


def _assert_expr_is_negative(expr: ast.AST) -> bool:
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return True
    if isinstance(expr, ast.Compare):
        left = expr.left
        for op, comp in zip(expr.ops, expr.comparators):
            if isinstance(op, (ast.NotEq, ast.NotIn)):
                return True
            if isinstance(op, (ast.Eq, ast.Is)):
                if _is_false_literal(left) or _is_false_literal(comp):
                    return True
                if (_is_exit_code_expr(left) and _nonzero_int_value(comp) is not None) or (
                    _is_exit_code_expr(comp) and _nonzero_int_value(left) is not None
                ):
                    return True
                if _is_negative_eq_keyword(left, comp):
                    return True
            if isinstance(op, ast.Gt) and _is_exit_code_expr(left) and _is_zero_int(comp):
                return True
            if isinstance(op, ast.GtE) and _is_exit_code_expr(left) and (_nonzero_int_value(comp) or 0) > 0:
                return True
            if isinstance(op, ast.Lt) and _is_zero_int(left) and _is_exit_code_expr(comp):
                return True
            if isinstance(op, ast.LtE) and (_nonzero_int_value(left) or 0) > 0 and _is_exit_code_expr(comp):
                return True
            if isinstance(op, ast.In):
                if _expr_contains_negative_keyword(left):
                    return True
            left = comp
        return False
    if isinstance(expr, ast.Call):
        func = expr.func
        if isinstance(func, ast.Name) and func.id in ("any", "all"):
            return _expr_contains_negative_keyword(expr)
        if _expr_contains_negative_keyword(expr):
            return True
    if isinstance(expr, ast.BoolOp):
        return any(_assert_expr_is_negative(v) for v in expr.values)
    return False


def test_node_has_negative_assertion(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    """Return True if `fn_node` contains at least one negative/rejection assertion."""
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Call) and _call_has_negative_assertion(node):
            return True
        if isinstance(node, ast.Assert) and _assert_expr_is_negative(node.test):
            return True
    return False


test_node_has_negative_assertion.__test__ = False


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _parity_checker_sha256() -> str:
    global _CHECKER_SHA256_MEMO
    if _CHECKER_SHA256_MEMO is None:
        try:
            _CHECKER_SHA256_MEMO = hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest()
        except OSError:
            _CHECKER_SHA256_MEMO = "unknown"
    return _CHECKER_SHA256_MEMO


def _resolve_common_gitdir_for_cache(repo_root: Path) -> Optional[Path]:
    root = Path(repo_root).resolve()
    git_entry = root / ".git"
    if _is_link_or_junction(git_entry):
        return None
    git_dir: Optional[Path] = None
    if git_entry.is_dir():
        git_dir = git_entry.resolve()
    elif git_entry.is_file():
        try:
            lines = git_entry.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None
        if lines and lines[0].strip().lower().startswith("gitdir:"):
            raw_dir = lines[0].split(":", 1)[1].strip()
            if raw_dir:
                cand = Path(raw_dir)
                res_cand = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
                if res_cand.is_dir():
                    git_dir = res_cand
    if git_dir is None:
        return None
    commondir_file = git_dir / "commondir"
    if commondir_file.is_file() and not _is_link_or_junction(commondir_file):
        try:
            raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            raw_common = ""
        if raw_common:
            cc = Path(raw_common)
            res_cc = cc.resolve() if cc.is_absolute() else (git_dir / cc).resolve()
            if res_cc.is_dir():
                return res_cc
    return git_dir


def resolve_spec_parity_cache_path(repo_root: Path) -> Optional[Path]:
    """Return `<common_gitdir>/rule0_spec_parity_cache.json` (or None when not in a Git repo)."""
    common_dir = _resolve_common_gitdir_for_cache(repo_root)
    if common_dir is None:
        return None
    cand = common_dir / PARITY_CACHE_FILENAME
    if _is_link_or_junction(cand):
        return None
    return cand


def load_spec_parity_disk_cache(repo_root: Path) -> Dict[str, Any]:
    """Load persistent test-node parity cache from `<common_gitdir>/rule0_spec_parity_cache.json`."""
    checker_sha = _parity_checker_sha256()
    cache_path = resolve_spec_parity_cache_path(repo_root)
    empty: Dict[str, Any] = {
        "schema_version": PARITY_CACHE_SCHEMA_VERSION,
        "checker_sha256": checker_sha,
        "files": {},
        "_dirty": False,
    }
    if cache_path is None or not cache_path.is_file():
        return empty
    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):  # rule0-ok: corrupt parity cache falls back to cold AST parse
        return empty
    if (
        not isinstance(raw, dict)
        or raw.get("schema_version") != PARITY_CACHE_SCHEMA_VERSION
        or raw.get("checker_sha256") != checker_sha
        or not isinstance(raw.get("files"), dict)
    ):
        return empty
    return {
        "schema_version": PARITY_CACHE_SCHEMA_VERSION,
        "checker_sha256": checker_sha,
        "files": dict(raw["files"]),
        "_dirty": False,
    }


def save_spec_parity_disk_cache(repo_root: Path, disk_cache: Optional[Mapping[str, Any]]) -> None:
    """Atomically persist dirty test-node parity cache entries to `<common_gitdir>/rule0_spec_parity_cache.json`."""
    if not disk_cache or not disk_cache.get("_dirty"):
        return
    cache_path = resolve_spec_parity_cache_path(repo_root)
    if cache_path is None or not cache_path.parent.is_dir():
        return
    payload = {
        "schema_version": PARITY_CACHE_SCHEMA_VERSION,
        "checker_sha256": _parity_checker_sha256(),
        "files": disk_cache.get("files", {}),
    }
    try:
        serialized = json.dumps(payload, sort_keys=True, allow_nan=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(dir=str(cache_path.parent), prefix=f".{cache_path.name}.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(serialized)
            os.replace(tmp_path, cache_path)
        except Exception:  # rule0-ok: clean up temp cache file before propagating or ignoring cache write error
            tmp_path.unlink(missing_ok=True)
            raise
    except (OSError, TypeError, ValueError):
        return


@contextmanager
def parity_disk_cache_session(repo_root: Path, *, enabled: bool = True) -> Iterator[Optional[Dict[str, Any]]]:
    """Context manager sharing `<common_gitdir>/rule0_spec_parity_cache.json` across one `validate_spec` pass."""
    global _ACTIVE_SESSION_DISK_CACHE, _ACTIVE_SESSION_AST_CACHE, _ACTIVE_SESSION_ROOT
    prev_disk = _ACTIVE_SESSION_DISK_CACHE
    prev_ast = _ACTIVE_SESSION_AST_CACHE
    prev_root = _ACTIVE_SESSION_ROOT
    root_res = Path(repo_root).resolve()
    disk_cache = load_spec_parity_disk_cache(root_res) if enabled else None
    _ACTIVE_SESSION_DISK_CACHE = disk_cache
    _ACTIVE_SESSION_AST_CACHE = {}
    _ACTIVE_SESSION_ROOT = root_res
    try:
        yield disk_cache
    finally:
        try:
            if enabled and disk_cache is not None:
                save_spec_parity_disk_cache(root_res, disk_cache)
        finally:
            _ACTIVE_SESSION_DISK_CACHE = prev_disk
            _ACTIVE_SESSION_AST_CACHE = prev_ast
            _ACTIVE_SESSION_ROOT = prev_root


def validate_verification_test_refs(
    raw_refs: Sequence[str],
    *,
    repo_root: Path,
    rel: str,
    prefix: str,
    field: str,
    errors: List[str],
    require_node_id: bool = False,
    require_negative_assertion: bool = False,
    ast_cache: Optional[Dict[Path, ast.Module]] = None,
    disk_cache: Optional[Dict[str, Any]] = None,
    error_tag: str = "[SpecMissingVerificationTest]",
) -> List[str]:
    """Validate path confinement, file/AST-node existence, and optional negative assertions.

    Returns deduplicated, sorted canonicalized references (preserving `::` node suffixes).
    """
    root_res = repo_root.resolve()
    eff_ast_cache = (
        ast_cache
        if ast_cache is not None
        else (_ACTIVE_SESSION_AST_CACHE if _ACTIVE_SESSION_ROOT == root_res and _ACTIVE_SESSION_AST_CACHE is not None else {})
    )
    cache: Dict[Path, ast.Module] = eff_ast_cache
    eff_disk_cache = (
        disk_cache
        if disk_cache is not None
        else (_ACTIVE_SESSION_DISK_CACHE if _ACTIVE_SESSION_ROOT == root_res else None)
    )
    files_map: Optional[Dict[str, Any]] = (
        eff_disk_cache.get("files") if isinstance(eff_disk_cache, dict) and isinstance(eff_disk_cache.get("files"), dict) else None
    )
    norm_refs: List[str] = []

    for raw in raw_refs:
        file_part, node_parts, parse_err = parse_test_ref(raw)
        if parse_err is not None:
            errors.append(f"{prefix} {error_tag} {rel}: invalid {field} reference: {parse_err}")
            continue

        if require_node_id and not node_parts:
            errors.append(
                f"{prefix} [SpecNegativeVerificationTest] {rel}: "
                f"{field} entry must be a test node ID (file.py::...::test_fn or file.java::...::testMethod), got {raw!r}"
            )
            continue

        try:
            resolved_t = resolve_inside_root(file_part, repo_root, field=field, source=rel)
        except SpecGuardError as exc:
            errors.append(f"{prefix} {error_tag} {exc}")
            continue

        t_rel = resolved_t.relative_to(root_res).as_posix()
        canonical = f"{t_rel}::{'::'.join(node_parts)}" if node_parts else t_rel

        if not resolved_t.is_file():
            errors.append(f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r}")
            norm_refs.append(canonical)
            continue

        if node_parts:
            node_key = "::".join(node_parts)
            cached_node: Optional[Dict[str, Any]] = None
            content_sha: Optional[str] = None
            if files_map is not None:
                try:
                    content_sha = hashlib.sha256(resolved_t.read_bytes()).hexdigest()
                except OSError:
                    content_sha = None
                entry = files_map.get(t_rel)
                if (
                    content_sha is not None
                    and isinstance(entry, dict)
                    and isinstance(entry.get("digests"), dict)
                ):
                    digest_nodes = entry["digests"].get(content_sha)
                    if isinstance(digest_nodes, dict):
                        cand_n = digest_nodes.get(node_key)
                        if isinstance(cand_n, dict) and isinstance(cand_n.get("exists"), bool):
                            cached_node = cand_n

            if cached_node is not None:
                if not cached_node["exists"]:
                    err_detail = str(cached_node.get("error") or "node not found")
                    errors.append(
                        f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r} ({err_detail})"
                    )
                    norm_refs.append(canonical)
                    continue
                if require_negative_assertion and not bool(cached_node.get("has_negative", False)):
                    errors.append(
                        f"{prefix} [SpecNegativeVerificationTest] {rel}: "
                        f"negative_verification_test lacks a negative/rejection assertion: {raw!r}"
                    )
                norm_refs.append(canonical)
                continue

            def _record_node_outcome(rec: Dict[str, Any]) -> None:
                if files_map is None or content_sha is None or eff_disk_cache is None:
                    return
                f_rec = files_map.get(t_rel)
                if not (isinstance(f_rec, dict) and isinstance(f_rec.get("digests"), dict)):
                    f_rec = {"digests": {}}
                    files_map[t_rel] = f_rec
                digests_map = f_rec["digests"]
                if content_sha not in digests_map or not isinstance(digests_map.get(content_sha), dict):
                    if len(digests_map) >= MAX_CACHED_DIGESTS_PER_FILE:
                        oldest_k = next(iter(digests_map))
                        digests_map.pop(oldest_k, None)
                    digests_map[content_sha] = {}
                digests_map[content_sha][node_key] = rec
                eff_disk_cache["_dirty"] = True

            if t_rel.endswith(".java"):
                try:
                    java_src = resolved_t.read_text(encoding="utf-8-sig")
                except (OSError, UnicodeDecodeError) as exc:
                    errors.append(
                        f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r} "
                        f"(failed reading Java source {t_rel!r}: {exc})"
                    )
                    norm_refs.append(canonical)
                    continue
                stripped_java = strip_java_comments_and_literals(java_src)
                java_found, java_err = _find_java_test_method(stripped_java, node_parts, file_rel=t_rel)
                if java_err is not None or java_found is None:
                    _record_node_outcome({"exists": False, "has_negative": False, "error": java_err or "not found"})
                    errors.append(
                        f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r} ({java_err})"
                    )
                    norm_refs.append(canonical)
                    continue
                method_header, method_body = java_found
                has_neg = java_method_has_negative_assertion(method_body, method_header=method_header)
                _record_node_outcome({"exists": True, "has_negative": has_neg})
                if require_negative_assertion and not has_neg:
                    errors.append(
                        f"{prefix} [SpecNegativeVerificationTest] {rel}: "
                        f"negative_verification_test lacks a negative/rejection assertion: {raw!r}"
                    )
                norm_refs.append(canonical)
                continue

            tree, ast_err = _parse_python_ast(resolved_t, t_rel, cache)
            if ast_err is not None or tree is None:
                errors.append(
                    f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r} ({ast_err})"
                )
                norm_refs.append(canonical)
                continue

            fn_node, node_err = _find_test_node_in_ast(tree, node_parts, file_rel=t_rel)
            if node_err is not None or fn_node is None:
                _record_node_outcome({"exists": False, "has_negative": False, "error": node_err or "not found"})
                errors.append(
                    f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r} ({node_err})"
                )
                norm_refs.append(canonical)
                continue

            has_neg = test_node_has_negative_assertion(fn_node)
            _record_node_outcome({"exists": True, "has_negative": has_neg})

            if require_negative_assertion and not has_neg:
                errors.append(
                    f"{prefix} [SpecNegativeVerificationTest] {rel}: "
                    f"negative_verification_test lacks a negative/rejection assertion: {raw!r}"
                )

        norm_refs.append(canonical)

    return sorted(set(norm_refs))


def validate_optional_test_field(
    fm: Mapping[str, Any],
    *,
    field: str,
    repo_root: Path,
    rel: str,
    prefix: str,
    errors: List[str],
    require_node_id: bool = False,
    require_negative_assertion: bool = False,
    ast_cache: Optional[Dict[Path, ast.Module]] = None,
    disk_cache: Optional[Dict[str, Any]] = None,
) -> Optional[List[str]]:
    """Validate an optional frontmatter test list field (`verification_tests` or `negative_verification_tests`)."""
    if field not in fm or fm[field] is None:
        return None
    ok_list, raw_tests = collect_field(
        require_str_list,
        fm[field],
        field=field,
        source=rel,
        errors=errors,
        prefix=prefix,
        default=[],
    )
    if not ok_list:
        return []
    return validate_verification_test_refs(
        raw_tests,
        repo_root=repo_root,
        rel=rel,
        prefix=prefix,
        field=field,
        errors=errors,
        require_node_id=require_node_id,
        require_negative_assertion=require_negative_assertion,
        ast_cache=ast_cache,
        disk_cache=disk_cache,
    )
