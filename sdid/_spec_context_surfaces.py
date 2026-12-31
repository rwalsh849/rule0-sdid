"""Contract symbol/error-code surface extraction, polyglot parity mirrors, and default index-fresh helper (#107, #108)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from sdid._spec_yaml import SpecGuardError, parse_yaml_subset_frontmatter

_BACKTICK_TOKEN_RE = re.compile(r"`([^`\r\n]{2,120})`")
_CONTRACT_ERROR_CODE_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_CONTRACT_SYMBOL_RE = re.compile(r"^(?:[A-Z][A-Za-z0-9]+|[a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?:\(\))?$")
_IGNORED_CONTRACT_UPPER_TOKENS: frozenset[str] = frozenset(
    {"HTTP", "HTTPS", "JSON", "YAML", "UTF_8", "README", "SPEC_INDEX", "CAP_001", "DEC_001"}
)
_POLYGLOT_EXT_LANGUAGE_MAP: Tuple[Tuple[str, str], ...] = (
    (".py", "python"),
    (".rs", "rust"),
    (".java", "java"),
    (".ts", "typescript"),
    (".tsx", "typescript"),
    (".js", "javascript"),
    (".mjs", "javascript"),
    (".go", "go"),
    (".cpp", "cpp"),
    (".cc", "cpp"),
    (".hpp", "cpp"),
    (".c", "c"),
    (".h", "c"),
)
_MAX_SURFACE_TOKENS = 16


def should_auto_check_index_fresh(
    root: Path,
    *,
    eff_spec_dir: Optional[str],
    default_spec_dir: str,
    check_flag: bool,
    spec_check_ok: bool = True,
    explicit_check_index_fresh: bool,
    no_check_index_fresh: bool,
    compile_index_flag: bool,
    resolve_inside_root_fn: Callable[..., Path],
) -> bool:
    """Return True when `sdid spec --check` should verify compiled index freshness automatically (#107)."""
    if not check_flag or not spec_check_ok or explicit_check_index_fresh or no_check_index_fresh or compile_index_flag:
        return False
    try:
        spec_path = resolve_inside_root_fn(
            eff_spec_dir if eff_spec_dir is not None else default_spec_dir,
            root,
            field="spec_dir",
            source="cli",
        )
    except SpecGuardError:
        return False
    return (spec_path / "spec_graph.json").is_file() or (spec_path / "SPEC_INDEX.md").is_file()


def _extract_schema_enum_values(schema_obj: Any, out: List[str], *, limit: int = _MAX_SURFACE_TOKENS) -> None:
    if len(out) >= limit:
        return
    if isinstance(schema_obj, Mapping):
        raw_enum = schema_obj.get("enum")
        if isinstance(raw_enum, list):
            for val in raw_enum:
                if isinstance(val, str) and val.strip() and val not in out:
                    out.append(val)
                    if len(out) >= limit:
                        return
        raw_const = schema_obj.get("const")
        if isinstance(raw_const, str) and raw_const.strip() and raw_const not in out:
            out.append(raw_const)
            if len(out) >= limit:
                return
        for child in schema_obj.values():
            _extract_schema_enum_values(child, out, limit=limit)
    elif isinstance(schema_obj, list):
        for item in schema_obj:
            _extract_schema_enum_values(item, out, limit=limit)


def extract_contract_surfaces(
    root: Path,
    contract_paths: Sequence[str],
    schema_paths: Sequence[str],
    *,
    resolve_inside_root_fn: Callable[..., Path],
) -> List[Dict[str, Any]]:
    """Deterministically extract declared symbols, error-code constants, and schema enum tokens (#108)."""
    schema_enums_by_path: Dict[str, List[str]] = {}
    for sp in sorted(set(schema_paths)):
        try:
            sp_abs = resolve_inside_root_fn(sp, root, field="schema_path", source="ContextQuery")
            if sp_abs.is_file():
                parsed = json.loads(sp_abs.read_text(encoding="utf-8"))
                vals: List[str] = []
                _extract_schema_enum_values(parsed, vals)
                if vals:
                    schema_enums_by_path[sp] = vals
        except (SpecGuardError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"WARNING: skipping schema enum surface extraction for {sp}: {exc}\n")

    surfaces: List[Dict[str, Any]] = []
    for c_rel in sorted(set(contract_paths)):
        try:
            c_abs = resolve_inside_root_fn(c_rel, root, field="contract_path", source="ContextQuery")
            if not c_abs.is_file():
                continue
            raw_text = c_abs.read_text(encoding="utf-8")
        except (SpecGuardError, OSError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"WARNING: skipping contract surface extraction for {c_rel}: {exc}\n")
            continue
        if raw_text.lstrip().startswith("---"):
            try:
                body = parse_yaml_subset_frontmatter(raw_text, source=c_rel).body
            except SpecGuardError:
                body = raw_text
        else:
            body = raw_text
        symbols: List[str] = []
        error_codes: List[str] = []
        for m in _BACKTICK_TOKEN_RE.finditer(body):
            tok = m.group(1).strip()
            if "/" in tok or " " in tok or tok.startswith("-"):
                continue
            clean_tok = tok.rstrip("()")
            if _CONTRACT_ERROR_CODE_RE.match(clean_tok) and clean_tok not in _IGNORED_CONTRACT_UPPER_TOKENS:
                if clean_tok not in error_codes and len(error_codes) < _MAX_SURFACE_TOKENS:
                    error_codes.append(clean_tok)
            elif _CONTRACT_SYMBOL_RE.match(tok) and "." not in clean_tok:
                if clean_tok not in symbols and len(symbols) < _MAX_SURFACE_TOKENS:
                    symbols.append(clean_tok)
        if symbols or error_codes:
            surfaces.append(
                {
                    "path": c_rel,
                    "symbols": symbols,
                    "error_codes": error_codes,
                }
            )
    for sp, vals in sorted(schema_enums_by_path.items()):
        surfaces.append(
            {
                "path": sp,
                "symbols": [],
                "error_codes": [],
                "schema_enums": vals,
            }
        )
    return surfaces


def _classify_glob_language(glob_pattern: str) -> Optional[str]:
    norm = str(glob_pattern or "").strip().replace("\\", "/").lower()
    for ext, lang in _POLYGLOT_EXT_LANGUAGE_MAP:
        if norm.endswith(ext):
            return lang
    return None


def extract_polyglot_parity_mirrors(matched_nodes: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Return sibling language glob groups when matched nodes span >= 2 implementation languages (#108)."""
    by_lang: Dict[str, Dict[str, Any]] = {}
    for node in matched_nodes:
        nid = str(node.get("id") or "")
        for g in node.get("module_globs") or ():
            lang = _classify_glob_language(str(g))
            if lang is None:
                continue
            entry = by_lang.setdefault(lang, {"language": lang, "nodes": [], "globs": []})
            if nid and nid not in entry["nodes"]:
                entry["nodes"].append(nid)
            if str(g) not in entry["globs"]:
                entry["globs"].append(str(g))
    if len(by_lang) < 2:
        return []
    return [by_lang[lang] for lang in sorted(by_lang)]


def render_context_surfaces_and_mirrors_markdown(
    ctx: Mapping[str, Any],
    *,
    trim_non_invariants: bool = False,
) -> List[str]:
    """Render compact Markdown sections for contract surfaces and polyglot parity mirrors."""
    lines: List[str] = []
    contract_surfaces = list(ctx.get("contract_surfaces") or ())
    if contract_surfaces and not trim_non_invariants:
        lines.extend(["", "## Pinned Contract Symbols, Error Codes & Schema Enums"])
        for surf in contract_surfaces:
            parts: List[str] = []
            if surf.get("symbols"):
                parts.append(f"symbols: {', '.join(f'`{s}`' for s in surf['symbols'])}")
            if surf.get("error_codes"):
                parts.append(f"constants/errors: {', '.join(f'`{e}`' for e in surf['error_codes'])}")
            if surf.get("schema_enums"):
                parts.append(f"enums: {', '.join(f'`{v}`' for v in surf['schema_enums'])}")
            if parts:
                lines.append(f"- `{surf['path']}` — {'; '.join(parts)}")

    parity_mirrors = list(ctx.get("parity_mirrors") or ())
    if parity_mirrors:
        lines.extend(["", "## Polyglot Parity Mirrors (Update in Lockstep)"])
        for mir in parity_mirrors:
            m_globs = ", ".join(f"`{g}`" for g in (mir.get("globs") or ()))
            m_nodes = ", ".join(f"`{n}`" for n in (mir.get("nodes") or ()))
            lines.append(f"- **{mir['language']}** ({m_nodes}): {m_globs}")
    return lines
