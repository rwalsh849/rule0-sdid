"""Pure-stdlib Rust (`*.rs`) polyglot behavior-token extraction and graph import auditing (`#114`).

Owned by `spec_engine` (`sdid/_spec_*.py`). Zero third-party dependencies and zero
consumer-repository hardcoding.
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

_RUST_RULE0_OK_RE = re.compile(r"//\s*rule0-ok:\s*\S", re.IGNORECASE)
_RUST_CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_CARGO_PACKAGE_NAME_RE = re.compile(r'(?m)^\s*name\s*=\s*"([A-Za-z0-9_-]+)"')

_RUST_PUB_CONST_RE = re.compile(r"\bpub\s+const\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_RUST_PUB_STATIC_RE = re.compile(r"\bpub\s+static\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\b")
_RUST_PUB_FN_RE = re.compile(
    r"\bpub\s+(?:(?:const|async|unsafe)\s+)*(?:extern\s+(?:\"[^\"]*\"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_RUST_PUB_ENUM_RE = re.compile(r"\bpub\s+enum\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_RUST_USE_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?use\s+([^;]+);",
    re.DOTALL,
)
_RUST_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def strip_rust_comments_and_literals(source: str) -> str:
    """Replace Rust comments, strings, raw strings, and char literals with spaces, preserving newlines."""
    src = str(source or "")
    n = len(src)
    out: List[str] = []
    i = 0

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        # 1. Line comment: // ... \n
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # 2. Nested block comment: /* ... /* ... */ ... */
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue

        # 3. Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix_len = 0
        if ch == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            raw_prefix_len = 1
        elif ch in ("b", "c") and nxt == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            raw_prefix_len = 2

        if raw_prefix_len > 0:
            j = i + raw_prefix_len
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                # Consume raw string
                for _ in range(j - i + 1):
                    out.append(" ")
                i = j + 1
                closing = '"' + ("#" * hashes)
                clen = len(closing)
                while i < n:
                    if src[i : i + clen] == closing:
                        out.append(" " * clen)
                        i += clen
                        break
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
                continue

        # 4. Byte/C string literal prefix: b"...", c"..."
        if ch in ("b", "c") and nxt == '"' and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            out.append("  ")
            i += 2
            while i < n:
                c2 = src[i]
                if c2 == "\\" and i + 1 < n:
                    out.append("\n" if src[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                if c2 == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c2 == "\n" else " ")
                i += 1
            continue

        # 5. Standard string literal: "..."
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c2 = src[i]
                if c2 == "\\" and i + 1 < n:
                    out.append("\n" if src[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                if c2 == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c2 == "\n" else " ")
                i += 1
            continue

        # 6. Byte/char literal: 'a', '\n', '\x7f', '\u{1F600}', b'a' (never lifetimes like 'a / 'static)
        is_byte_char = ch == "b" and nxt == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))
        if ch == "'" or is_byte_char:
            q_pos = i + 1 if is_byte_char else i
            end_q = _match_rust_char_literal_end(src, q_pos)
            if end_q is not None:
                for k in range(i, end_q):
                    out.append("\n" if src[k] == "\n" else " ")
                i = end_q
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def _match_rust_char_literal_end(src: str, quote_idx: int) -> Optional[int]:
    """Return index immediately after closing `'` if `src[quote_idx:]` is a Rust char literal, else None."""
    n = len(src)
    j = quote_idx + 1
    if j >= n or src[j] in ("\n", "'"):
        return None
    if src[j] == "\\":
        j += 1
        if j >= n:
            return None
        esc = src[j]
        if esc == "x" and j + 3 < n and src[j + 3] == "'":
            return j + 4
        if esc == "u" and j + 1 < n and src[j + 1] == "{":
            close_brace = src.find("}", j + 2, min(n, j + 12))
            if close_brace != -1 and close_brace + 1 < n and src[close_brace + 1] == "'":
                return close_brace + 2
            return None
        if j + 1 < n and src[j + 1] == "'":
            return j + 2
        return None
    if j + 1 < n and src[j + 1] == "'":
        return j + 2
    return None


def strip_rust_cfg_test_blocks(stripped: str) -> str:
    """Mask `#[cfg(test)]`-annotated items (blocks or `mod tests;`) while preserving newlines."""
    chars = list(stripped)
    n = len(chars)
    pos = 0
    while True:
        m = _RUST_CFG_TEST_RE.search("".join(chars), pos)
        if m is None:
            break
        start = m.start()
        j = m.end()
        # Skip whitespace and any stacked attributes #[...]
        while j < n:
            while j < n and chars[j].isspace():
                j += 1
            if j + 1 < n and chars[j] == "#" and chars[j + 1] == "[":
                depth = 1
                j += 2
                while j < n and depth > 0:
                    if chars[j] == "[":
                        depth += 1
                    elif chars[j] == "]":
                        depth -= 1
                    j += 1
                continue
            break

        # Advance to the item's opening `{` or terminating `;`
        end = j
        while end < n and chars[end] not in ("{", ";"):
            end += 1
        if end < n and chars[end] == ";":
            end += 1
        elif end < n and chars[end] == "{":
            depth = 1
            end += 1
            while end < n and depth > 0:
                if chars[end] == "{":
                    depth += 1
                elif chars[end] == "}":
                    depth -= 1
                end += 1

        for k in range(start, min(end, n)):
            if chars[k] != "\n":
                chars[k] = " "
        pos = max(end, start + 1)

    return "".join(chars)


def _brace_depth_at(text: str, idx: int) -> int:
    return text.count("{", 0, idx) - text.count("}", 0, idx)


def _extract_enum_variants(enum_body: str) -> List[str]:
    """Extract top-level variant identifiers from a stripped Rust enum `{ ... }` body."""
    variants: List[str] = []
    depth_brace = 0
    depth_paren = 0
    depth_bracket = 0
    depth_angle = 0
    buf: List[str] = []

    def _flush() -> None:
        chunk = "".join(buf).strip()
        buf.clear()
        if not chunk:
            return
        # Strip leading attributes #[...]
        while chunk.startswith("#["):
            close = chunk.find("]")
            if close == -1:
                break
            chunk = chunk[close + 1 :].strip()
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", chunk)
        if m:
            variants.append(m.group(1))

    for ch in enum_body:
        if ch == "," and depth_brace == 0 and depth_paren == 0 and depth_bracket == 0 and depth_angle == 0:
            _flush()
            continue
        if ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
        elif ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif ch == "<":
            depth_angle += 1
        elif ch == ">":
            depth_angle = max(0, depth_angle - 1)
        if depth_brace == 0 and depth_paren == 0 and depth_angle == 0:
            buf.append(ch)
    _flush()
    return variants


def extract_rust_public_symbols(rs_path: Path) -> List[str]:
    """Extract top-level public `const`, `static`, `enum` (type + variants), and `fn` tokens from a `.rs` file."""
    try:
        raw = rs_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return []

    cleaned = strip_rust_cfg_test_blocks(strip_rust_comments_and_literals(raw))
    hits: List[Tuple[int, str]] = []

    for pat in (_RUST_PUB_CONST_RE, _RUST_PUB_STATIC_RE, _RUST_PUB_FN_RE):
        for m in pat.finditer(cleaned):
            if _brace_depth_at(cleaned, m.start()) == 0:
                name = m.group(1)
                if not name.startswith("_"):
                    hits.append((m.start(), name))

    for m in _RUST_PUB_ENUM_RE.finditer(cleaned):
        if _brace_depth_at(cleaned, m.start()) != 0:
            continue
        enum_name = m.group(1)
        if not enum_name.startswith("_"):
            hits.append((m.start(), enum_name))
        brace_open = cleaned.find("{", m.end())
        semi = cleaned.find(";", m.end())
        if brace_open != -1 and (semi == -1 or brace_open < semi):
            depth = 1
            j = brace_open + 1
            while j < len(cleaned) and depth > 0:
                if cleaned[j] == "{":
                    depth += 1
                elif cleaned[j] == "}":
                    depth -= 1
                j += 1
            body = cleaned[brace_open + 1 : j - 1]
            for v_idx, variant in enumerate(_extract_enum_variants(body), start=1):
                if not variant.startswith("_"):
                    hits.append((m.start() + v_idx, variant))

    hits.sort(key=lambda item: item[0])
    out: List[str] = []
    seen: Set[str] = set()
    for _pos, sym in hits:
        if sym not in seen:
            seen.add(sym)
            out.append(sym)
    return out


def _resolve_rust_crate_and_module(
    root: Path,
    rs_file: Path,
    cargo_name_cache: Dict[Path, Optional[str]],
) -> Tuple[str, str]:
    """Return ``(crate_name, full_module_path)`` for a Rust file under ``root``."""
    cur = rs_file.parent
    crate_root: Optional[Path] = None
    crate_name: Optional[str] = None

    while True:
        cargo_toml = cur / "Cargo.toml"
        if cargo_toml.is_file():
            if cur not in cargo_name_cache:
                try:
                    txt = cargo_toml.read_text(encoding="utf-8-sig", errors="replace")
                    m = _CARGO_PACKAGE_NAME_RE.search(txt)
                    cargo_name_cache[cur] = m.group(1).replace("-", "_") if m else None
                except OSError:
                    cargo_name_cache[cur] = None
            if cargo_name_cache[cur]:
                crate_root = cur
                crate_name = cargo_name_cache[cur]
                break
        if cur == root or cur.parent == cur:
            break
        cur = cur.parent

    if crate_root is None or crate_name is None:
        rel_parts = rs_file.relative_to(root).parts
        crate_name = (rel_parts[0] if len(rel_parts) > 1 else root.name).replace("-", "_")
        crate_root = root / rel_parts[0] if len(rel_parts) > 1 else root

    src_dir = crate_root / "src"
    try:
        rel_mod = rs_file.relative_to(src_dir) if src_dir.is_dir() else rs_file.relative_to(crate_root)
    except ValueError:
        rel_mod = rs_file.relative_to(root)

    parts = list(rel_mod.with_suffix("").parts)
    if parts and parts[-1] in ("lib", "main", "mod"):
        parts.pop()
    full_mod = "::".join([crate_name, *parts]) if parts else crate_name
    return crate_name, full_mod


def _expand_rust_use_tree(tree_expr: str) -> List[str]:
    """Expand a Rust `use` tree (including nested `{a, b::c}`) into flat `::`-separated paths."""
    clean = " ".join(str(tree_expr or "").split()).strip()
    if not clean:
        return []

    def _split_top_commas(text: str) -> List[str]:
        parts: List[str] = []
        depth = 0
        start = 0
        for idx, ch in enumerate(text):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                seg = text[start:idx].strip()
                if seg:
                    parts.append(seg)
                start = idx + 1
        tail = text[start:].strip()
        if tail:
            parts.append(tail)
        return parts

    def _strip_alias(seg: str) -> str:
        m = re.match(r"^(.*?)\s+as\s+[A-Za-z_][A-Za-z0-9_]*$", seg)
        return m.group(1).strip() if m else seg.strip()

    def _expand(prefix: str, expr: str) -> List[str]:
        expr = expr.strip()
        if not expr:
            return []
        if "{" not in expr:
            item = _strip_alias(expr)
            if not item:
                return []
            if item == "self":
                return [prefix] if prefix else []
            return [f"{prefix}::{item}" if prefix else item]

        brace_idx = expr.find("{")
        head = expr[:brace_idx].strip().rstrip(":").strip()
        end_brace = expr.rfind("}")
        if end_brace <= brace_idx:
            return []
        inner = expr[brace_idx + 1 : end_brace]
        new_prefix = f"{prefix}::{head}" if (prefix and head) else (head or prefix)
        out: List[str] = []
        for sub in _split_top_commas(inner):
            out.extend(_expand(new_prefix, sub))
        return out

    return _expand("", clean)


def _resolve_rust_use_path(raw_path: str, *, crate_name: str, current_mod: str) -> str:
    clean = raw_path.strip().lstrip(":")
    if clean == "crate" or clean.startswith("crate::"):
        rest = clean[5:]
        return f"{crate_name}{rest}"
    if clean == "self" or clean.startswith("self::"):
        rest = clean[4:]
        return f"{current_mod}{rest}"
    if clean.startswith("super::") or clean == "super":
        mod_parts = current_mod.split("::")
        tokens = clean.split("::")
        while tokens and tokens[0] == "super":
            tokens.pop(0)
            if len(mod_parts) > 1:
                mod_parts.pop()
        return "::".join([*mod_parts, *tokens])
    return clean


def audit_rust_graph_imports(
    root: Path,
    rs_files: Sequence[Path],
    *,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    matching_nodes_fn: Callable[[str], Set[str]],
    spec_rel: str,
    eff_strict: bool,
) -> List[str]:
    """Enforce `system_graph.json` forbidden/undeclared dependencies across owned `.rs` files."""
    if not rs_files:
        return []

    cargo_cache: Dict[Path, Optional[str]] = {}
    mod_to_nodes: Dict[str, Set[str]] = {}
    parsed_files: List[Tuple[str, str, str, Set[str], List[str], str]] = []

    for fp in sorted(rs_files):
        rel = fp.relative_to(root).as_posix()
        src_nodes = matching_nodes_fn(rel)
        if not src_nodes:
            continue
        raw_text = fp.read_text(encoding="utf-8-sig", errors="replace")
        raw_lines = raw_text.splitlines()
        cleaned = strip_rust_cfg_test_blocks(strip_rust_comments_and_literals(raw_text))
        crate_name, full_mod = _resolve_rust_crate_and_module(root, fp, cargo_cache)
        mod_to_nodes.setdefault(full_mod, set()).update(src_nodes)
        parsed_files.append((rel, crate_name, full_mod, src_nodes, raw_lines, cleaned))

    violations: List[str] = []
    for rel, crate_name, full_mod, src_nodes, raw_lines, cleaned in parsed_files:
        forbidden_targets: Dict[str, Set[str]] = {}
        declared_targets: Dict[str, Set[str]] = {}
        for sn in src_nodes:
            fdeps = set(nodes_by_id[sn].get("forbidden_deps") or ())
            if fdeps:
                forbidden_targets[sn] = fdeps
            declared_targets[sn] = set(nodes_by_id[sn].get("depends_on") or ())
        if not forbidden_targets and not eff_strict:
            continue

        file_findings: Dict[Tuple[str, int, str, str, str], Tuple[int, str]] = {}

        def _record_edge(lineno: int, target_label: str, dst_nodes: Set[str]) -> None:
            if not dst_nodes:
                return
            line_txt = raw_lines[lineno - 1] if 1 <= lineno <= len(raw_lines) else ""
            if _RUST_RULE0_OK_RE.search(line_txt):
                return
            spec_score = target_label.count("::")
            for sn in sorted(src_nodes):
                fdeps = forbidden_targets.get(sn, set())
                for dn in sorted(dst_nodes & fdeps):
                    key = (rel, lineno, sn, dn, "forbidden")
                    prev = file_findings.get(key)
                    if prev is None or spec_score > prev[0]:
                        file_findings[key] = (spec_score, target_label)
                if eff_strict:
                    declared = declared_targets.get(sn, set())
                    for dn in sorted(dst_nodes):
                        if dn == sn or dn in fdeps or dn in declared:
                            continue
                        key = (rel, lineno, sn, dn, "undeclared")
                        prev = file_findings.get(key)
                        if prev is None or spec_score > prev[0]:
                            file_findings[key] = (spec_score, target_label)

        for use_m in _RUST_USE_RE.finditer(cleaned):
            lineno = cleaned.count("\n", 0, use_m.start()) + 1
            for raw_item in _expand_rust_use_tree(use_m.group(1)):
                resolved = _resolve_rust_use_path(raw_item, crate_name=crate_name, current_mod=full_mod)
                parts = [p for p in resolved.split("::") if p and p != "*"]
                matched_nodes: Set[str] = set()
                for end_idx in range(len(parts), 0, -1):
                    cand = "::".join(parts[:end_idx])
                    if cand in mod_to_nodes:
                        matched_nodes = set(mod_to_nodes[cand])
                        break
                _record_edge(lineno, resolved, matched_nodes)

        for (f_rel, lineno, sn, dn, kind), (_score, mod) in sorted(file_findings.items()):
            if kind == "forbidden":
                violations.append(
                    f"[SpecForbiddenImport] {f_rel}:{lineno} (node '{sn}') imports `{mod}` "
                    f"(node '{dn}'), which is listed in '{sn}'.forbidden_deps in {spec_rel}/architecture/system_graph.json"
                )
            else:
                violations.append(
                    f"[SpecUndeclaredImport] {f_rel}:{lineno} (node '{sn}') imports `{mod}` "
                    f"(node '{dn}'), which is not declared in '{sn}'.depends_on in {spec_rel}/architecture/system_graph.json"
                )

    return violations
