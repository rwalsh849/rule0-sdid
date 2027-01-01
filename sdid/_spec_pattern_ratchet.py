"""Canonical repo bases registry (`system_graph.json`), Python/Rust choke-point checks, and two-layer brownfield duplication ratchet (#120, #121).

Pure Python standard library; owned by `spec_engine` (`sdid/_spec_*.py`).
Zero third-party dependencies and zero consumer-repository hardcoding.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_patterns import match_pattern_glob as _matches_glob
from sdid._spec_rust import strip_rust_cfg_test_blocks, strip_rust_comments_and_literals
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    load_json_object,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, strip_leading_dot_slash

VALID_BASE_LANGUAGES: frozenset[str] = frozenset({"python", "rust"})
VALID_BASE_ENFORCEMENTS: frozenset[str] = frozenset({"advise", "enforce"})
CANONICAL_BASE_REQUIRED_KEYS: Tuple[str, ...] = ("id", "language", "archetype", "symbol", "module")
CANONICAL_BASE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        *CANONICAL_BASE_REQUIRED_KEYS,
        "required_for_globs",
        "forbidden_raw_calls",
        "enforcement",
        "description",
    }
)

DEFAULT_PATTERN_RATCHET_RELPATH = ".agents/sdid_pattern_ratchet.json"
DEFAULT_CLONE_MIN_LINES = 10
DEFAULT_CLONE_MIN_PY_AST_NODES = 35
DEFAULT_CLONE_MIN_RUST_TOKENS = 45

_PY_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_RUST_RULE0_OK_RE = re.compile(r"//\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_RUST_FN_HEADER_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*(?:extern\s+(?:\"[^\"]*\"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_RUST_TOKEN_RE = re.compile(r"::|=>|->|==|!=|<=|>=|&&|\|\||[A-Za-z_][A-Za-z0-9_]*|\d+|[^\s]")
_RUST_KEYWORDS: frozenset[str] = frozenset(
    {
        "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
        "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod",
        "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super",
        "trait", "true", "type", "unsafe", "use", "where", "while",
        "Result", "Option", "Ok", "Err", "Some", "None", "Vec", "String", "Box",
    }
)


def _is_test_path(rel_posix: str) -> bool:
    norm = strip_leading_dot_slash(rel_posix)
    parts = [p for p in norm.split("/") if p]
    if any(p in ("tests", "test", "__tests__") for p in parts[:-1]):
        return True
    fname = parts[-1] if parts else ""
    return fname.startswith("test_") or fname.endswith("_test.py") or fname.endswith("_test.rs")


def validate_canonical_bases(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
    *,
    record_graph_errors: bool = True,
) -> List[Dict[str, Any]]:
    """Validate optional top-level `canonical_bases` registry in `system_graph.json` (#120)."""
    root = Path(repo_root).resolve()
    graph_file = Path(spec_path) / "architecture" / "system_graph.json"
    source = f"{spec_rel}/architecture/system_graph.json"
    if not (graph_file.exists() or graph_file.is_symlink()):
        return []
    try:
        resolved_graph, source = ensure_path_inside_root(graph_file, root, source=source)
        if not resolved_graph.is_file():
            if record_graph_errors:
                errors.append(f"[CanonicalBases] {source}: system_graph.json is not a regular file")
            return []
        payload = load_json_object(resolved_graph, source=source)
    except SpecGuardError as exc:
        if record_graph_errors:
            errors.append(f"[CanonicalBases] {exc}")
        return []

    raw_bases = payload.get("canonical_bases")
    if raw_bases is None:
        return []
    if not isinstance(raw_bases, list):
        errors.append(f"[CanonicalBases] {source}: 'canonical_bases' must be a list")
        return []

    validated: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()
    for idx, raw_item in enumerate(raw_bases):
        item_src = f"{source}:canonical_bases[{idx}]"
        if not isinstance(raw_item, dict):
            errors.append(f"[CanonicalBases] {item_src}: entry must be a JSON object")
            continue
        unknown = sorted(set(raw_item.keys()) - CANONICAL_BASE_ALLOWED_KEYS)
        if unknown:
            errors.append(f"[CanonicalBases] {item_src}: unknown keys {unknown}")
        missing = [k for k in CANONICAL_BASE_REQUIRED_KEYS if k not in raw_item]
        if missing:
            errors.append(f"[CanonicalBases] {item_src}: missing required keys {missing}")
            continue
        try:
            bid = require_nonempty_str(raw_item["id"], field="id", source=item_src)
            lang = require_nonempty_str(raw_item["language"], field="language", source=item_src)
            arch = require_nonempty_str(raw_item["archetype"], field="archetype", source=item_src)
            symbol = require_nonempty_str(raw_item["symbol"], field="symbol", source=item_src)
            module = strip_leading_dot_slash(require_nonempty_str(raw_item["module"], field="module", source=item_src))
            req_globs = (
                require_str_list(raw_item["required_for_globs"], field="required_for_globs", source=item_src)
                if "required_for_globs" in raw_item
                else []
            )
            forb_calls = (
                require_str_list(raw_item["forbidden_raw_calls"], field="forbidden_raw_calls", source=item_src)
                if "forbidden_raw_calls" in raw_item
                else []
            )
            enforcement = (
                require_nonempty_str(raw_item["enforcement"], field="enforcement", source=item_src)
                if "enforcement" in raw_item
                else "advise"
            )
            description = (
                require_nonempty_str(raw_item["description"], field="description", source=item_src)
                if raw_item.get("description") is not None
                else ""
            )
        except SpecGuardError as exc:
            errors.append(f"[CanonicalBases] {exc}")
            continue

        if bid in seen_ids:
            errors.append(f"[CanonicalBases] {item_src}: duplicate canonical base id {bid!r}")
            continue
        seen_ids.add(bid)

        if lang not in VALID_BASE_LANGUAGES:
            errors.append(
                f"[CanonicalBases] {item_src}: invalid language {lang!r}; allowed={sorted(VALID_BASE_LANGUAGES)}"
            )
            continue
        if enforcement not in VALID_BASE_ENFORCEMENTS:
            errors.append(
                f"[CanonicalBases] {item_src}: invalid enforcement {enforcement!r}; allowed={sorted(VALID_BASE_ENFORCEMENTS)}"
            )
            continue
        try:
            resolve_inside_root(module, root, field="module", source=item_src)
        except SpecGuardError as exc:
            errors.append(f"[CanonicalBases] {exc}")
            continue

        entry: Dict[str, Any] = {
            "id": bid,
            "language": lang,
            "archetype": arch,
            "symbol": symbol,
            "module": module,
            "enforcement": enforcement,
        }
        if req_globs:
            entry["required_for_globs"] = req_globs
        if forb_calls:
            entry["forbidden_raw_calls"] = forb_calls
        if description:
            entry["description"] = description
        validated.append(entry)

    return validated


def _iter_source_files(root: Path, cfg: ProjectConfig, *, extensions: Tuple[str, ...]) -> List[Tuple[Path, str]]:
    root = Path(root).resolve()
    skip_dirs = set(getattr(cfg.rule0, "skip_dirs", ()) or (".git", "__pycache__", ".venv", "target", "node_modules"))
    skip_dirs.update({".git", "__pycache__", "target", ".venv", "node_modules"})
    scan_roots: List[Path] = []
    for raw_dir in list(getattr(cfg.rule0, "strict_src_dirs", ()) or ()) + list(getattr(cfg.rule0, "scan_dirs", ()) or ()):
        cand = (root / raw_dir).resolve()
        if cand.exists() and cand.is_relative_to(root) and cand not in scan_roots:
            scan_roots.append(cand)
    if not scan_roots:
        scan_roots = [root]

    seen: Set[Path] = set()
    out: List[Tuple[Path, str]] = []
    for base in scan_roots:
        if base.is_file():
            if base.suffix in extensions and base not in seen:
                seen.add(base)
                out.append((base, base.relative_to(root).as_posix()))
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not (Path(dirpath) / d).is_symlink())
            for fname in sorted(filenames):
                fp = Path(dirpath) / fname
                if fp.suffix in extensions and not fp.is_symlink() and fp not in seen:
                    seen.add(fp)
                    out.append((fp, fp.relative_to(root).as_posix()))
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


def _dotted_call_name(expr: ast.AST) -> Optional[str]:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        parts = [expr.attr]
        cur = expr.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
    return None


def _python_module_uses_symbol(tree: ast.AST, symbol: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == symbol or alias.asname == symbol:
                    return True
        elif isinstance(node, ast.Name) and node.id == symbol:
            return True
        elif isinstance(node, ast.Attribute) and node.attr == symbol:
            return True
    return False


def audit_canonical_base_bypasses(
    root: Path,
    canonical_bases: Sequence[Mapping[str, Any]],
    cfg: ProjectConfig,
) -> List[Dict[str, Any]]:
    """Layer 1: Deterministically detect Python and Rust bypasses of `canonical_bases` / choke-points (#120, #121)."""
    if not canonical_bases:
        return []

    py_bases = [b for b in canonical_bases if b.get("language") == "python"]
    rs_bases = [b for b in canonical_bases if b.get("language") == "rust"]
    findings: List[Dict[str, Any]] = []

    if py_bases:
        for fp, rel in _iter_source_files(root, cfg, extensions=(".py",)):
            if _is_test_path(rel):
                continue
            try:
                src = fp.read_text(encoding="utf-8-sig", errors="replace")
                tree = ast.parse(src, filename=rel)
            except (OSError, SyntaxError):
                continue
            lines = src.splitlines()
            has_header_ok = any(_PY_RULE0_OK_RE.search(ln) for ln in lines[:5])

            for base in py_bases:
                base_mod = strip_leading_dot_slash(str(base.get("module") or ""))
                if rel == base_mod:
                    continue
                bid = str(base["id"])
                symbol = str(base["symbol"])
                enforcement = str(base.get("enforcement") or "advise")
                req_globs = list(base.get("required_for_globs") or ())
                forb_calls = list(base.get("forbidden_raw_calls") or ())

                if req_globs and any(_matches_glob(rel, g) for g in req_globs):
                    if not has_header_ok and not _python_module_uses_symbol(tree, symbol):
                        findings.append(
                            {
                                "layer": "layer1_canonical_base",
                                "kind": "CanonicalBaseBypass",
                                "base_id": bid,
                                "language": "python",
                                "enforcement": enforcement,
                                "file": rel,
                                "line": 1,
                                "message": (
                                    f"[CanonicalBaseBypass] {rel}:1 matches `{bid}` (`required_for_globs`) "
                                    f"but does not use canonical `{symbol}` from `{base_mod}`"
                                ),
                            }
                        )

                if forb_calls and (not req_globs or any(_matches_glob(rel, g) for g in req_globs)):
                    for node in ast.walk(tree):
                        if not isinstance(node, ast.Call):
                            continue
                        cname = _dotted_call_name(node.func)
                        if not cname or _py_has_rule0_ok(lines, node.lineno):
                            continue
                        for forbidden in forb_calls:
                            if cname == forbidden or cname.endswith(f".{forbidden}"):
                                findings.append(
                                    {
                                        "layer": "layer1_canonical_base",
                                        "kind": "ChokePointBypass",
                                        "base_id": bid,
                                        "language": "python",
                                        "enforcement": enforcement,
                                        "file": rel,
                                        "line": int(node.lineno),
                                        "message": (
                                            f"[ChokePointBypass] {rel}:{node.lineno} invokes forbidden raw call `{cname}()` "
                                            f"outside canonical gateway `{base_mod}` (`{symbol}`)"
                                        ),
                                    }
                                )
                                break

    if rs_bases:
        for fp, rel in _iter_source_files(root, cfg, extensions=(".rs",)):
            if _is_test_path(rel):
                continue
            try:
                raw = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            raw_lines = raw.splitlines()
            stripped = strip_rust_cfg_test_blocks(strip_rust_comments_and_literals(raw))
            stripped_lines = stripped.splitlines()
            has_header_ok = any(_RUST_RULE0_OK_RE.search(ln) for ln in raw_lines[:5])

            for base in rs_bases:
                base_mod = strip_leading_dot_slash(str(base.get("module") or ""))
                if rel == base_mod:
                    continue
                bid = str(base["id"])
                symbol = str(base["symbol"])
                enforcement = str(base.get("enforcement") or "advise")
                req_globs = list(base.get("required_for_globs") or ())
                forb_calls = list(base.get("forbidden_raw_calls") or ())
                sym_re = re.compile(rf"\b{re.escape(symbol)}\b")

                if req_globs and any(_matches_glob(rel, g) for g in req_globs):
                    if not has_header_ok and not sym_re.search(stripped):
                        findings.append(
                            {
                                "layer": "layer1_canonical_base",
                                "kind": "CanonicalBaseBypass",
                                "base_id": bid,
                                "language": "rust",
                                "enforcement": enforcement,
                                "file": rel,
                                "line": 1,
                                "message": (
                                    f"[CanonicalBaseBypass] {rel}:1 matches `{bid}` (`required_for_globs`) "
                                    f"but does not use canonical `{symbol}` from `{base_mod}`"
                                ),
                            }
                        )

                if forb_calls and (not req_globs or any(_matches_glob(rel, g) for g in req_globs)):
                    compiled_forb: List[Tuple[str, re.Pattern[str]]] = []
                    for fc in forb_calls:
                        # Matches both `File::open(...)` and `std::fs::File::open(...)` / `::std::fs::File::open(...)`
                        compiled_forb.append((fc, re.compile(rf"(?:(?<![A-Za-z0-9_:])|(?<=::)){re.escape(fc)}\s*\(")))
                        # If fully-qualified (e.g. `std::fs::File::open`), also match imported tail `File::open(...)`
                        # when the file imports `std::fs::File` (or `use std::fs::{..., File, ...}` / `use std::fs::*`).
                        segs = [s for s in fc.split("::") if s]
                        if len(segs) >= 3:
                            parent_mod = "::".join(segs[:-2])
                            type_sym = segs[-2]
                            tail_call = f"{type_sym}::{segs[-1]}"
                            use_re = re.compile(
                                rf"\buse\s+(?:::)?{re.escape(parent_mod)}::(?:{re.escape(type_sym)}\b|\{{[^;}}]*\b{re.escape(type_sym)}\b|\*)"
                            )
                            if use_re.search(stripped):
                                compiled_forb.append(
                                    (fc, re.compile(rf"(?<![A-Za-z0-9_:])(?:::)?{re.escape(tail_call)}\s*\("))
                                )
                    for idx, s_line in enumerate(stripped_lines, start=1):
                        if _rust_has_rule0_ok(raw_lines, idx):
                            continue
                        for fc, pat in compiled_forb:
                            if pat.search(s_line):
                                findings.append(
                                    {
                                        "layer": "layer1_canonical_base",
                                        "kind": "ChokePointBypass",
                                        "base_id": bid,
                                        "language": "rust",
                                        "enforcement": enforcement,
                                        "file": rel,
                                        "line": idx,
                                        "message": (
                                            f"[ChokePointBypass] {rel}:{idx} invokes forbidden raw call `{fc}()` "
                                            f"outside canonical gateway `{base_mod}` (`{symbol}`)"
                                        ),
                                    }
                                )
                                break

    return sorted(findings, key=lambda x: (x["file"], x["line"], x["base_id"], x["kind"]))


def _normalize_python_fn_ast(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> Tuple[str, int]:
    """Serialize normalized structural AST skeleton of a Python function body and return `(digest_16, node_count)`."""
    tokens: List[str] = []
    node_count = 0

    def _emit(node: ast.AST) -> None:
        nonlocal node_count
        node_count += 1
        cls_name = type(node).__name__
        if isinstance(node, ast.Name):
            tokens.append("Name")
            return
        if isinstance(node, ast.Constant):
            tokens.append(f"Const:{type(node.value).__name__}")
            return
        if isinstance(node, ast.arg):
            tokens.append("Arg")
            return
        if isinstance(node, ast.Attribute):
            tokens.append(f"Attr:{node.attr}")
            _emit(node.value)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            tokens.append(f"Nested:{cls_name}")
            return
        tokens.append(cls_name)
        for child in ast.iter_child_nodes(node):
            _emit(child)

    body = list(fn_node.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    for stmt in body:
        _emit(stmt)
    digest = hashlib.sha256("|".join(tokens).encode("utf-8")).hexdigest()[:16]
    return digest, node_count


def _find_rust_fn_body_open(stripped: str, pos: int) -> int:
    """Locate the opening `{` of a Rust function body, ignoring `;` inside `[T; N]` / `(...)` / `<...>`."""
    n = len(stripped)
    paren_d = 0
    bracket_d = 0
    angle_d = 0
    i = pos
    while i < n:
        ch = stripped[i]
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
            if i == 0 or stripped[i - 1] != "-":
                angle_d -= 1
        elif paren_d == 0 and bracket_d == 0 and angle_d == 0:
            if ch == ";":
                return -1
            if ch == "{":
                return i
        i += 1
    return -1


def _extract_rust_function_clones(
    raw: str,
    rel: str,
    *,
    min_lines: int,
    min_rust_tokens: int,
) -> List[Dict[str, Any]]:
    """Extract normalized structural fingerprints for Rust `fn` bodies via balanced brace scanning."""
    stripped = strip_rust_cfg_test_blocks(strip_rust_comments_and_literals(raw))

    out: List[Dict[str, Any]] = []
    n = len(stripped)
    for m in _RUST_FN_HEADER_RE.finditer(stripped):
        fn_name = m.group(1)
        start_line = stripped.count("\n", 0, m.start()) + 1
        brace_open = _find_rust_fn_body_open(stripped, m.end())
        if brace_open == -1:
            continue
        depth = 0
        i = brace_open
        end_idx = -1
        while i < n:
            ch = stripped[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_idx = i
                    break
            i += 1
        if end_idx == -1:
            continue
        body_text = stripped[brace_open + 1 : end_idx]
        span_lines = body_text.count("\n") + 1
        if span_lines < min_lines:
            continue
        raw_tokens = _RUST_TOKEN_RE.findall(body_text)
        if len(raw_tokens) < min_rust_tokens:
            continue
        norm_tokens: List[str] = []
        for tok in raw_tokens:
            if tok in _RUST_KEYWORDS or not (tok[0].isalpha() or tok[0] == "_"):
                norm_tokens.append("$NUM" if tok.isdigit() else tok)
            else:
                norm_tokens.append("$ID")
        fp_hash = hashlib.sha256(" ".join(norm_tokens).encode("utf-8")).hexdigest()[:16]
        out.append(
            {
                "fingerprint": f"rs:{fp_hash}",
                "language": "rust",
                "file": rel,
                "line": start_line,
                "symbol": fn_name,
                "lines": span_lines,
                "weight": len(raw_tokens),
            }
        )
    return out


def audit_structural_clones(
    root: Path,
    cfg: ProjectConfig,
    *,
    min_lines: int = DEFAULT_CLONE_MIN_LINES,
    min_py_ast_nodes: int = DEFAULT_CLONE_MIN_PY_AST_NODES,
    min_rust_tokens: int = DEFAULT_CLONE_MIN_RUST_TOKENS,
) -> List[Dict[str, Any]]:
    """Layer 2: Detect normalized Python AST and Rust stripped-token structural clones (#121)."""
    buckets: Dict[str, List[Dict[str, Any]]] = {}

    for fp, rel in _iter_source_files(root, cfg, extensions=(".py", ".rs")):
        if _is_test_path(rel):
            continue
        if rel.endswith(".py"):
            try:
                src = fp.read_text(encoding="utf-8-sig", errors="replace")
                tree = ast.parse(src, filename=rel)
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                end_ln = int(getattr(node, "end_lineno", None) or node.lineno)
                span_lines = max(1, end_ln - int(node.lineno) + 1)
                if span_lines < min_lines:
                    continue
                digest, n_nodes = _normalize_python_fn_ast(node)
                if n_nodes < min_py_ast_nodes:
                    continue
                key = f"py:{digest}"
                buckets.setdefault(key, []).append(
                    {
                        "fingerprint": key,
                        "language": "python",
                        "file": rel,
                        "line": int(node.lineno),
                        "symbol": node.name,
                        "lines": span_lines,
                        "weight": n_nodes,
                    }
                )
        elif rel.endswith(".rs"):
            try:
                raw = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            for item in _extract_rust_function_clones(
                raw, rel, min_lines=min_lines, min_rust_tokens=min_rust_tokens
            ):
                buckets.setdefault(item["fingerprint"], []).append(item)

    clones: List[Dict[str, Any]] = []
    for key, occurrences in sorted(buckets.items()):
        if len(occurrences) < 2:
            continue
        ordered = sorted(occurrences, key=lambda o: (o["file"], o["line"], o["symbol"]))
        files = sorted({o["file"] for o in ordered})
        locs = ", ".join(f"{o['file']}:{o['line']}({o['symbol']})" for o in ordered[:4])
        clones.append(
            {
                "layer": "layer2_structural_clone",
                "fingerprint": key,
                "language": ordered[0]["language"],
                "count": len(ordered),
                "files": files,
                "occurrences": ordered,
                "message": (
                    f"[StructuralClone] {key} ({ordered[0]['language']}) appears {len(ordered)} times "
                    f"across {len(files)} file(s): {locs}"
                ),
            }
        )
    return clones


def build_pattern_duplication_report(
    root: Path,
    canonical_bases: Sequence[Mapping[str, Any]],
    cfg: ProjectConfig,
    *,
    min_lines: int = DEFAULT_CLONE_MIN_LINES,
    min_py_ast_nodes: int = DEFAULT_CLONE_MIN_PY_AST_NODES,
    min_rust_tokens: int = DEFAULT_CLONE_MIN_RUST_TOKENS,
) -> Dict[str, Any]:
    """Run Layer 1 (canonical base/choke-point bypasses) + Layer 2 (Python/Rust clones) audit (#121)."""
    l1 = audit_canonical_base_bypasses(root, canonical_bases, cfg)
    l2 = audit_structural_clones(
        root,
        cfg,
        min_lines=min_lines,
        min_py_ast_nodes=min_py_ast_nodes,
        min_rust_tokens=min_rust_tokens,
    )
    l1_by_file: Dict[str, int] = {}
    for hit in l1:
        f = hit["file"]
        l1_by_file[f] = l1_by_file.get(f, 0) + 1
    l2_by_fp: Dict[str, Dict[str, Any]] = {
        cl["fingerprint"]: {"count": cl["count"], "files": cl["files"]} for cl in l2
    }
    return {
        "schema_version": "1.0",
        "layer1_bypasses": l1,
        "layer2_clones": l2,
        "ratchet_snapshot": {
            "schema_version": "1.0",
            "layer1_bypasses": dict(sorted(l1_by_file.items())),
            "layer2_clones": dict(sorted(l2_by_fp.items())),
        },
        "lft_semantic_sweep_hint": (
            "Pair deterministic Layer 1/2 checks with a `looking-for-trouble` semantic sweep across "
            "sibling modules for ad-hoc re-implementations of declared `canonical_bases` that differ syntactically."
        ),
    }


def write_pattern_ratchet_manifest(path: Path, snapshot: Mapping[str, Any]) -> None:
    """Atomically write `.agents/sdid_pattern_ratchet.json` (`tmp` + `os.replace`, `allow_nan=False`)."""
    payload: Dict[str, Any] = dict(snapshot)
    if "stdlib_reinventions" not in payload and path.is_file():
        try:
            existing = load_json_object(path, source=str(path))
            if isinstance(existing.get("stdlib_reinventions"), Mapping):
                payload["stdlib_reinventions"] = existing["stdlib_reinventions"]
        except SpecGuardError:
            pass  # rule0-ok: overwrite corrupt/incompatible legacy manifest cleanly
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n")
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass  # rule0-ok: best-effort temp cleanup while re-raising write failure
        raise


def check_pattern_ratchet(
    ratchet_path: Path,
    report: Mapping[str, Any],
    *,
    live_stdlib_snapshot: Optional[Mapping[str, Mapping[str, int]]] = None,
) -> Tuple[List[str], List[str]]:
    """Verify one-way burn-down against `.agents/sdid_pattern_ratchet.json` (#121).

    Returns `(errors, burndown_notices)`. Existing entries may shrink or disappear; any new file,
    new clone fingerprint, or increased count fails closed.
    """
    if not ratchet_path.is_file():
        return [
            f"[PatternRatchetMissing] Ratchet manifest not found: {ratchet_path}; "
            "run `sdid spec --audit-pattern-duplication --write-pattern-ratchet` to initialize"
        ], []

    try:
        manifest = load_json_object(ratchet_path, source=str(ratchet_path))
    except SpecGuardError as exc:
        return [f"[PatternRatchetInvalid] {exc}"], []

    if manifest.get("schema_version") != "1.0":
        return [f"[PatternRatchetInvalid] Unsupported schema_version: {manifest.get('schema_version')!r}"], []

    base_l1 = manifest.get("layer1_bypasses")
    base_l2 = manifest.get("layer2_clones")
    if not isinstance(base_l1, Mapping) or not isinstance(base_l2, Mapping):
        return ["[PatternRatchetInvalid] Manifest must define object maps 'layer1_bypasses' and 'layer2_clones'"], []

    live_snap = report.get("ratchet_snapshot") or {}
    live_l1: Mapping[str, int] = live_snap.get("layer1_bypasses") or {}
    live_l2: Mapping[str, Mapping[str, Any]] = live_snap.get("layer2_clones") or {}

    errors: List[str] = []
    notices: List[str] = []

    # Validate ALL manifest entries upfront (including stale entries absent from live scans)
    validated_l1: Dict[str, int] = {}
    for rel, cap in sorted(base_l1.items()):
        if not isinstance(rel, str) or not rel.strip():
            errors.append(f"[PatternRatchetInvalid] Invalid file key {rel!r} in layer1_bypasses")
        elif isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
            errors.append(f"[PatternRatchetInvalid] Invalid cap {cap!r} for {rel!r} in layer1_bypasses")
        else:
            validated_l1[rel] = cap

    validated_l2: Dict[str, Tuple[int, Set[str]]] = {}
    for fp_key, base_entry in sorted(base_l2.items()):
        if not isinstance(fp_key, str) or not fp_key.strip():
            errors.append(f"[PatternRatchetInvalid] Invalid clone key {fp_key!r} in layer2_clones")
            continue
        if not isinstance(base_entry, Mapping):
            errors.append(f"[PatternRatchetInvalid] Invalid entry for clone {fp_key!r} (expected JSON object)")
            continue
        cap_cnt = base_entry.get("count")
        raw_files = base_entry.get("files")
        if isinstance(cap_cnt, bool) or not isinstance(cap_cnt, int) or cap_cnt < 0:
            errors.append(f"[PatternRatchetInvalid] Invalid count {cap_cnt!r} for clone {fp_key!r}")
            continue
        if not isinstance(raw_files, list) or not all(isinstance(f, str) and f.strip() for f in raw_files):
            errors.append(f"[PatternRatchetInvalid] Invalid 'files' list for clone {fp_key!r}")
            continue
        validated_l2[fp_key] = (cap_cnt, set(raw_files))

    if errors:
        return errors, []

    for rel, cnt in sorted(live_l1.items()):
        cap = validated_l1.get(rel)
        if cap is None:
            errors.append(
                f"[PatternRatchetRegression] New canonical-base/choke-point bypass in {rel} (count={cnt}; not in ratchet)"
            )
        elif cnt > cap:
            errors.append(
                f"[PatternRatchetRegression] {rel} bypass count grew from {cap} -> {cnt} (one-way burn-down violated)"
            )
        elif cnt < cap:
            notices.append(f"Burn-down progress: {rel} bypasses dropped {cap} -> {cnt} (tighten ratchet manifest)")

    for rel, cap in sorted(validated_l1.items()):
        if rel not in live_l1 and cap > 0:
            notices.append(f"Burn-down complete: {rel} reached 0 bypasses (remove from ratchet manifest)")

    for fp_key, info in sorted(live_l2.items()):
        live_cnt = int(info.get("count", 0))
        live_files = set(info.get("files") or ())
        base_pair = validated_l2.get(fp_key)
        if base_pair is None:
            errors.append(
                f"[PatternRatchetRegression] New structural clone cluster {fp_key} (count={live_cnt}, files={sorted(live_files)})"
            )
            continue
        cap_cnt, base_files = base_pair
        new_files = sorted(live_files - base_files)
        if live_cnt > cap_cnt or new_files:
            detail = f"new files={new_files}" if new_files else f"count {cap_cnt} -> {live_cnt}"
            errors.append(
                f"[PatternRatchetRegression] Structural clone {fp_key} regressed ({detail}; one-way burn-down violated)"
            )
        elif live_cnt < cap_cnt:
            notices.append(f"Burn-down progress: clone {fp_key} dropped {cap_cnt} -> {live_cnt} (tighten ratchet manifest)")

    for fp_key in sorted(validated_l2):
        if fp_key not in live_l2:
            notices.append(f"Burn-down complete: clone {fp_key} eliminated (remove from ratchet manifest)")

    if "stdlib_reinventions" in manifest:
        from sdid._spec_stdlib_idioms import check_stdlib_ratchet_section

        if live_stdlib_snapshot is None and "stdlib_reinventions" not in live_snap:
            errors.append(
                "[PatternRatchetInvalid] Ratchet manifest defines 'stdlib_reinventions' but caller did not supply live_stdlib_snapshot"
            )
            return errors, notices
        eff_live_stdlib = (
            live_stdlib_snapshot
            if live_stdlib_snapshot is not None
            else (live_snap.get("stdlib_reinventions") or {})
        )
        s_errs, s_notices = check_stdlib_ratchet_section(manifest["stdlib_reinventions"], eff_live_stdlib)
        errors.extend(s_errs)
        notices.extend(s_notices)

    return errors, notices


def add_pattern_cli_args(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for pattern duplication, provenance, and stdlib-reinvention checks (#120, #121, #126, #127)."""
    from sdid._spec_stdlib_idioms import add_stdlib_cli_args

    parser.add_argument(
        "--audit-pattern-duplication",
        action="store_true",
        help="Run two-layer Python+Rust canonical-base bypass and normalized structural-clone duplication audit (#121)",
    )
    parser.add_argument(
        "--write-pattern-ratchet",
        action="store_true",
        help="With --audit-pattern-duplication, atomically write the one-way brownfield pattern ratchet manifest (.agents/sdid_pattern_ratchet.json)",
    )
    parser.add_argument(
        "--check-pattern-ratchet",
        action="store_true",
        help="Verify current Python+Rust pattern duplication against the one-way brownfield ratchet manifest fail-closed (#121)",
    )
    parser.add_argument(
        "--pattern-ratchet-path",
        type=str,
        default=None,
        metavar="PATH",
        help="Override path to the pattern ratchet JSON manifest (default: spec.pattern_ratchet_path or .agents/sdid_pattern_ratchet.json)",
    )
    parser.add_argument(
        "--check-pattern-provenance",
        action="store_true",
        help="Verify clean-room license provenance and zero-encumbrance compliance across built-in and repo pattern cards (#126)",
    )
    add_stdlib_cli_args(parser)


def has_pattern_cli_action(args: argparse.Namespace) -> bool:
    """Return True when any pattern-catalog, provenance, duplication, or stdlib-idiom CLI action flag is set."""
    return bool(
        getattr(args, "audit_pattern_duplication", False)
        or getattr(args, "write_pattern_ratchet", False)
        or getattr(args, "check_pattern_ratchet", False)
        or getattr(args, "check_pattern_provenance", False)
        or getattr(args, "audit_stdlib_idioms", False)
        or getattr(args, "write_stdlib_ratchet", False)
        or getattr(args, "check_stdlib_ratchet", False)
    )


def resolve_pattern_ratchet_path(root: Path, cfg: ProjectConfig, override: Optional[str] = None) -> Path:
    root_resolved = Path(root).resolve()
    raw = override or getattr(cfg.spec, "pattern_ratchet_path", None) or DEFAULT_PATTERN_RATCHET_RELPATH
    return resolve_inside_root(str(raw), root_resolved, field="pattern_ratchet_path", source="CLI")


def run_pattern_duplication_cli(
    args: argparse.Namespace,
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_spec_dir: Optional[str],
    json_payload: Dict[str, Any],
) -> Tuple[int, List[str]]:
    """Execute pattern-duplication, provenance, and stdlib-reinvention audit/ratchet CLI flags (#121, #126, #127)."""
    from sdid._spec_stdlib_idioms import build_stdlib_idioms_report, run_stdlib_idioms_cli

    do_provenance = bool(getattr(args, "check_pattern_provenance", False))
    do_dup = bool(args.audit_pattern_duplication or args.write_pattern_ratchet or args.check_pattern_ratchet)
    do_stdlib = bool(
        getattr(args, "audit_stdlib_idioms", False)
        or getattr(args, "write_stdlib_ratchet", False)
        or getattr(args, "check_stdlib_ratchet", False)
    )
    if not (do_provenance or do_dup or do_stdlib):
        return 0, []

    prov_rc = 0
    prov_errs: List[str] = []
    if do_provenance:
        from sdid._spec_pattern_provenance import (
            collect_provenance_summary,
            format_provenance_audit_lines,
            verify_pattern_catalog_provenance,
        )
        from sdid._spec_patterns import BUILTIN_PATTERN_CATALOG, load_pattern_catalog

        root_resolved = Path(root).resolve()
        spec_rel = eff_spec_dir if eff_spec_dir is not None else cfg.spec.spec_dir
        prov_load_errors: List[str] = []
        try:
            spec_path = resolve_inside_root(spec_rel, root_resolved, field="spec_dir", source="CLI")
            if not spec_path.is_dir():
                raise SpecGuardError(f"Spec directory does not exist or is not a directory: {spec_rel!r}")
        except SpecGuardError as exc:
            err_msg = f"[PatternProvenance] {exc}"
            prov_report: Dict[str, Any] = {
                "ok": False,
                "builtin_cards_checked": 0,
                "repo_cards_checked": 0,
                "total_cards_checked": 0,
                "errors": [err_msg],
            }
            prov_summary: Dict[str, Any] = {}
        else:
            catalog = load_pattern_catalog(
                spec_path,
                root_resolved,
                spec_path.relative_to(root_resolved).as_posix(),
                prov_load_errors,
            )
            prov_report = verify_pattern_catalog_provenance(
                catalog,
                builtin_catalog=BUILTIN_PATTERN_CATALOG,
            )
            if prov_load_errors:
                merged_errs = [*prov_load_errors, *prov_report["errors"]]
                prov_report = {**prov_report, "ok": False, "errors": merged_errs}
            prov_summary = collect_provenance_summary(catalog)

        if not prov_report["ok"]:
            prov_rc = 1
            prov_errs.extend(prov_report["errors"])
        if args.json:
            json_payload["pattern_provenance"] = {
                **prov_report,
                "summary": prov_summary,
            }
        else:
            for line in format_provenance_audit_lines(prov_report, summary=prov_summary):
                print(line)

    if not (do_dup or do_stdlib):
        return prov_rc, prov_errs

    any_write = bool(args.write_pattern_ratchet or getattr(args, "write_stdlib_ratchet", False))
    any_check = bool(args.check_pattern_ratchet or getattr(args, "check_stdlib_ratchet", False))
    if any_write and any_check:
        err_msg = "[PatternRatchetInvalid] --write-*-ratchet and --check-*-ratchet flags are mutually exclusive"
        if args.json:
            if do_dup:
                json_payload["pattern_duplication"] = {"ok": False, "errors": [err_msg]}
            if do_stdlib:
                json_payload["stdlib_idioms"] = {"ok": False, "errors": [err_msg]}
        else:
            print(f"SPEC VIOLATION: {err_msg}")
        return 1, [*prov_errs, err_msg]

    dup_rc = 0
    dup_errs: List[str] = []

    if do_dup:
        if args.write_pattern_ratchet and args.check_pattern_ratchet:
            err_msg = "[PatternRatchetInvalid] --write-pattern-ratchet and --check-pattern-ratchet are mutually exclusive"
            if args.json:
                json_payload["pattern_duplication"] = {"ok": False, "errors": [err_msg]}
            else:
                print(f"SPEC VIOLATION: {err_msg}")
            dup_rc, dup_errs = 1, [err_msg]
        else:
            root_res = Path(root).resolve()
            spec_rel = eff_spec_dir if eff_spec_dir is not None else cfg.spec.spec_dir
            try:
                spec_path = resolve_inside_root(spec_rel, root_res, field="spec_dir", source="CLI")
                ratchet_path = resolve_pattern_ratchet_path(root_res, cfg, override=args.pattern_ratchet_path)
            except SpecGuardError as exc:
                err_msg = f"[PatternRatchetInvalid] {exc}"
                if args.json:
                    json_payload["pattern_duplication"] = {"ok": False, "errors": [err_msg]}
                else:
                    print(f"SPEC VIOLATION: {err_msg}")
                dup_rc, dup_errs = 1, [err_msg]
            else:
                base_errors: List[str] = []
                canonical_bases = validate_canonical_bases(
                    spec_path, root_res, spec_path.relative_to(root_res).as_posix(), base_errors, record_graph_errors=True
                )
                if base_errors:
                    if args.json:
                        json_payload["pattern_duplication"] = {"ok": False, "errors": base_errors}
                    else:
                        for err in base_errors:
                            print(f"SPEC VIOLATION: {err}")
                    dup_rc, dup_errs = 1, base_errors
                else:
                    report = build_pattern_duplication_report(root_res, canonical_bases, cfg)
                    errors: List[str] = []
                    notices: List[str] = []

                    if args.write_pattern_ratchet:
                        write_pattern_ratchet_manifest(ratchet_path, report["ratchet_snapshot"])
                        notices.append(f"Wrote pattern ratchet manifest: {ratchet_path.relative_to(root_res).as_posix()}")

                    if args.check_pattern_ratchet:
                        live_stdlib = None
                        if ratchet_path.is_file():
                            try:
                                raw_m = load_json_object(ratchet_path, source=str(ratchet_path))
                                if "stdlib_reinventions" in raw_m:
                                    live_stdlib = build_stdlib_idioms_report(root_res, cfg)["stdlib_reinventions"]
                            except SpecGuardError:
                                live_stdlib = None
                        r_errs, r_notices = check_pattern_ratchet(
                            ratchet_path, report, live_stdlib_snapshot=live_stdlib
                        )
                        errors.extend(r_errs)
                        notices.extend(r_notices)
                        for hit in report["layer1_bypasses"]:
                            if hit.get("enforcement") == "enforce":
                                msg = str(hit["message"])
                                if msg not in errors:
                                    errors.append(msg)
                    elif not args.write_pattern_ratchet:
                        for hit in report["layer1_bypasses"]:
                            if hit.get("enforcement") == "enforce":
                                errors.append(str(hit["message"]))

                    dup_rc = 1 if errors else 0
                    dup_errs = errors
                    if args.json:
                        json_payload["pattern_duplication"] = {
                            "ok": dup_rc == 0,
                            **report,
                            "ratchet_path": ratchet_path.relative_to(root_res).as_posix(),
                            "errors": errors,
                            "notices": notices,
                        }
                    else:
                        l1 = report["layer1_bypasses"]
                        l2 = report["layer2_clones"]
                        print(
                            f"Pattern Duplication Audit: layer1_bypasses={len(l1)}, layer2_clone_clusters={len(l2)}"
                        )
                        for hit in l1:
                            print(f"  - {hit['message']}")
                        for cl in l2:
                            print(f"  - {cl['message']}")
                        for note in notices:
                            print(f"  NOTE: {note}")
                        for err in errors:
                            print(f"SPEC VIOLATION: {err}")

    std_rc, std_errs = run_stdlib_idioms_cli(
        args,
        root,
        cfg,
        eff_spec_dir=eff_spec_dir,
        ratchet_path_override=args.pattern_ratchet_path,
        json_payload=json_payload,
    )
    return (1 if (prov_rc or dup_rc or std_rc) else 0), [*prov_errs, *dup_errs, *std_errs]


def apply_validate_spec_patterns(
    root: Path,
    spec_path: Path,
    spec_rel: str,
    *,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
    governed_contracts: Mapping[str, Mapping[str, Any]],
    cfg: ProjectConfig,
    errors: List[str],
    warnings: List[str],
    result: Dict[str, Any],
    base_ref: Optional[str] = None,
) -> None:
    """Validate optional `spec/patterns/`, `canonical_bases`, and scoped pattern commitments during `validate_spec`."""
    from sdid._spec_patterns import audit_pattern_commitments, load_pattern_catalog

    catalog = load_pattern_catalog(spec_path, root, spec_rel, errors)
    canonical_bases = validate_canonical_bases(
        spec_path, root, spec_rel, errors, record_graph_errors=False
    )
    for nid, node in sorted(nodes_by_id.items()):
        for arch in node.get("pattern_archetypes") or ():
            if arch not in catalog:
                errors.append(
                    f"[Patterns] Node {nid!r} declares unknown pattern_archetype {arch!r}; "
                    f"known={sorted(catalog)}"
                )
    for cid, gc in sorted(governed_contracts.items()):
        for arch in gc.get("pattern_archetypes") or ():
            if arch not in catalog:
                errors.append(
                    f"[Patterns] Contract {cid!r} declares unknown pattern_archetype {arch!r}; "
                    f"known={sorted(catalog)}"
                )
    for base in canonical_bases:
        arch = str(base.get("archetype") or "")
        if arch and arch not in catalog:
            errors.append(
                f"[CanonicalBases] Base {base.get('id')!r} declares unknown archetype {arch!r}; "
                f"known={sorted(catalog)}"
            )
    if canonical_bases:
        result["canonical_bases"] = canonical_bases

    pat_errs, pat_warns = audit_pattern_commitments(
        root,
        nodes=nodes_by_id,
        caps=caps,
        decs=decs,
        governed_contracts=governed_contracts,
        cfg=cfg,
        base_ref=base_ref,
    )
    errors.extend(pat_errs)
    warnings.extend(pat_warns)

    from sdid._spec_stdlib_idioms import audit_stdlib_first_frontmatter

    std_errs, std_warns = audit_stdlib_first_frontmatter(
        root,
        nodes=nodes_by_id,
        caps=caps,
        decs=decs,
        governed_contracts=governed_contracts,
        cfg=cfg,
        base_ref=base_ref,
    )
    errors.extend(std_errs)
    warnings.extend(std_warns)


def run_plugin_pattern_checks(root: Path, cfg: ProjectConfig) -> List[str]:
    """Run opt-in enforced `canonical_bases` bypass checks and `pattern_ratchet_path` checks inside `rule0` plugin."""
    root = Path(root).resolve()
    spec_rel = getattr(cfg.spec, "spec_dir", "spec") or "spec"
    ratchet_cfg = getattr(cfg.spec, "pattern_ratchet_path", None)
    try:
        spec_path = resolve_inside_root(spec_rel, root, field="spec_dir", source="rule0_plugin")
    except SpecGuardError as exc:
        return [f"[CanonicalBases] {exc}"] if ratchet_cfg else []
    if not spec_path.is_dir():
        return [f"[PatternRatchetInvalid] Spec directory missing: {spec_rel}"] if ratchet_cfg else []

    base_errors: List[str] = []
    canonical_bases = validate_canonical_bases(
        spec_path, root, spec_path.relative_to(root).as_posix(), base_errors, record_graph_errors=True
    )
    enforced_bases = [b for b in canonical_bases if b.get("enforcement") == "enforce"]
    if not base_errors and not enforced_bases and not ratchet_cfg:
        return []

    violations: List[str] = list(base_errors)
    if enforced_bases:
        for hit in audit_canonical_base_bypasses(root, enforced_bases, cfg):
            violations.append(str(hit["message"]))
    if ratchet_cfg:
        try:
            ratchet_path = resolve_pattern_ratchet_path(root, cfg)
        except SpecGuardError as exc:
            violations.append(f"[PatternRatchetInvalid] {exc}")
            return violations
        report = build_pattern_duplication_report(root, canonical_bases, cfg)
        live_stdlib = None
        if ratchet_path.is_file():
            try:
                raw_m = load_json_object(ratchet_path, source=str(ratchet_path))
                if "stdlib_reinventions" in raw_m:
                    from sdid._spec_stdlib_idioms import build_stdlib_idioms_report

                    live_stdlib = build_stdlib_idioms_report(root, cfg)["stdlib_reinventions"]
            except SpecGuardError:
                live_stdlib = None
        r_errs, _ = check_pattern_ratchet(ratchet_path, report, live_stdlib_snapshot=live_stdlib)
        for err in r_errs:
            if err not in violations:
                violations.append(err)
    return violations
