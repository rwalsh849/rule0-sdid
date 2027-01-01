"""Pure-stdlib YAML-subset frontmatter parser, JSON loader, and path-confinement helpers for `rule0.spec`.

Zero internal `rule0` dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
from typing import Any, Collection, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

DEC_FLAT_MAPPING_KEYS: Tuple[str, ...] = ("operating_envelope", "best_so_far")
SIM_COVERAGE_STRUCTURED_KEYS: Tuple[str, ...] = ("sim_coverage",)

VALID_BLOCKING_FOR: frozenset[str] = frozenset(
    {
        "none",
        "preprod",
        "release",
    }
)

VALID_OPEN_QUESTION_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "question",
        "default_in_code",
        "blocking_for",
        "options",
        "tracking_issue",
    }
)

_ISSUE_OR_PR_REF_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#?([1-9][0-9]*)$")
_TICKET_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
_YAML_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_YAML_MAP_ENTRY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:\s+(.*)|\s*)$")
_INT_RE = re.compile(r"^-?[0-9]+$")
_FLOAT_RE = re.compile(r"^-?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_HASH_DIGITS_RE = re.compile(r"^#[0-9]+$")
_FORBIDDEN_UNQUOTED_PREFIXES = ("{", "[", "*", "&", "!", "|", ">", "@", "`")


class SpecGuardError(ValueError):
    """Raised fail-closed when spec parsing, validation, or path safety fails."""


@dataclass(frozen=True)
class ParsedMarkdownSpec:
    """Parsed YAML-subset frontmatter and Markdown body."""

    frontmatter: Dict[str, Any]
    body: str
    headings: Tuple[str, ...]


def _reject_bad_json_constant(const_str: str) -> Any:
    raise SpecGuardError(f"Non-finite JSON constant is forbidden: {const_str!r}")


def _parse_finite_json_float(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise SpecGuardError(f"Non-finite JSON float overflow is forbidden: {raw!r}")
    return val


def _strip_inline_comment(raw: str) -> str:
    """Strip unquoted `# ...` comment when preceded by whitespace or at index 0."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (idx == 0 or raw[idx - 1].isspace()):
            return raw[:idx].rstrip()
    return raw.rstrip()


def _parse_quoted_string(raw: str, *, source: str, line_no: int) -> str:
    quote = raw[0]
    if len(raw) < 2 or raw[-1] != quote:
        raise SpecGuardError(f"{source}:{line_no}: Unterminated quoted string {raw!r}")
    inner = raw[1:-1]
    if quote == "'":
        if "'" in inner.replace("''", ""):
            raise SpecGuardError(f"{source}:{line_no}: Invalid single-quoted string {raw!r}")
        return inner.replace("''", "'")

    out: List[str] = []
    idx = 0
    while idx < len(inner):
        ch = inner[idx]
        if ch == "\\":
            idx += 1
            if idx >= len(inner):
                raise SpecGuardError(f"{source}:{line_no}: Trailing backslash in double-quoted string")
            esc = inner[idx]
            escape_map = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t", "/": "/"}
            if esc not in escape_map:
                raise SpecGuardError(f"{source}:{line_no}: Unsupported escape \\{esc} in double-quoted string")
            out.append(escape_map[esc])
        elif ch == '"':
            raise SpecGuardError(f"{source}:{line_no}: Unescaped quote inside double-quoted string")
        else:
            out.append(ch)
        idx += 1
    return "".join(out)


def _parse_yaml_scalar(raw: str, *, source: str, line_no: int) -> Any:
    cleaned = _strip_inline_comment(raw).strip()
    if not cleaned:
        raise SpecGuardError(f"{source}:{line_no}: Expected scalar value, got empty expression")
    if cleaned[0] in ('"', "'"):
        return _parse_quoted_string(cleaned, source=source, line_no=line_no)
    if cleaned[0] in _FORBIDDEN_UNQUOTED_PREFIXES:
        raise SpecGuardError(f"{source}:{line_no}: Unsupported YAML construct starting with {cleaned[0]!r}")

    lower = cleaned.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    if lower in ("nan", ".nan", "inf", "+inf", "-inf", ".inf", "+.inf", "-.inf"):
        raise SpecGuardError(f"{source}:{line_no}: Non-finite numeric literal {cleaned!r} is forbidden")
    if _INT_RE.match(cleaned):
        return int(cleaned)
    if _FLOAT_RE.match(cleaned):
        val = float(cleaned)
        if not math.isfinite(val):
            raise SpecGuardError(f"{source}:{line_no}: Non-finite float {cleaned!r} is forbidden")
        return val
    return cleaned


def _parse_inline_list(raw: str, *, source: str, line_no: int) -> List[Any]:
    cleaned = _strip_inline_comment(raw).strip()
    if not cleaned.startswith("[") or not cleaned.endswith("]"):
        raise SpecGuardError(f"{source}:{line_no}: Malformed inline list {raw!r}")
    inner = cleaned[1:-1].strip()
    if not inner:
        return []

    tokens: List[str] = []
    cur: List[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if in_double:
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            cur.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            cur.append(ch)
        elif ch == "'":
            in_single = True
            cur.append(ch)
        elif ch == ",":
            tok = "".join(cur).strip()
            if not tok:
                raise SpecGuardError(f"{source}:{line_no}: Empty element in inline list {raw!r}")
            tokens.append(tok)
            cur = []
        elif ch in ("[", "]", "{", "}"):
            raise SpecGuardError(f"{source}:{line_no}: Nested collections are unsupported in inline list {raw!r}")
        else:
            cur.append(ch)

    if in_single or in_double or escaped:
        raise SpecGuardError(f"{source}:{line_no}: Unterminated quote in inline list {raw!r}")
    last_tok = "".join(cur).strip()
    if not last_tok:
        raise SpecGuardError(f"{source}:{line_no}: Trailing comma in inline list {raw!r}")
    tokens.append(last_tok)
    return [_parse_yaml_scalar(tok, source=source, line_no=line_no) for tok in tokens]


def _extract_h2_headings(body: str) -> Tuple[str, ...]:
    headings: List[str] = []
    fence: Optional[str] = None
    for line in body.splitlines():
        stripped = line.strip()
        if fence is None:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence = stripped[:3]
                continue
            if stripped.startswith("## "):
                headings.append(stripped)
        else:
            if stripped.startswith(fence):
                fence = None
    return tuple(headings)


def _parse_flat_block_list(
    fm_lines: Sequence[str],
    start_idx: int,
    *,
    min_indent: int,
    key: str,
    source: str,
) -> Tuple[List[Any], int]:
    """Parse a flat `- scalar` block list whose lines are indented at least ``min_indent`` spaces."""
    items: List[Any] = []
    idx = start_idx
    while idx < len(fm_lines):
        sub_line = fm_lines[idx]
        sub_no = idx + 2
        if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
        sub_stripped = sub_line.strip()
        if not sub_stripped or sub_stripped.startswith("#"):
            idx += 1
            continue
        sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
        if sub_indent < min_indent:
            break
        if sub_stripped.startswith("- "):
            item_raw = sub_stripped[2:].strip()
            if not item_raw:
                raise SpecGuardError(f"{source}:{sub_no}: Empty block list item for key {key!r}")
            items.append(_parse_yaml_scalar(item_raw, source=source, line_no=sub_no))
            idx += 1
            continue
        if sub_stripped == "-":
            raise SpecGuardError(f"{source}:{sub_no}: Empty block list item '-' for key {key!r}")
        raise SpecGuardError(
            f"{source}:{sub_no}: Nested mappings/blocks are unsupported under {key!r}: {sub_line!r}"
        )
    if not items:
        raise SpecGuardError(f"{source}:{start_idx + 1}: Key {key!r} has empty value and no '- item' list")
    return items, idx


def _parse_mapping_list_item(
    fm_lines: Sequence[str],
    idx: int,
    *,
    dash_indent: int,
    first_key: str,
    first_val_raw: str,
    key_indent: int,
    parent_key: str,
    source: str,
) -> Tuple[Dict[str, Any], int]:
    """Parse a single `- key: value` flat mapping item inside a YAML-subset block list."""
    item_dict: Dict[str, Any] = {}

    def _assign_entry(entry_key: str, entry_val_raw: str, cur_idx: int) -> int:
        line_no = cur_idx + 2
        if entry_key in item_dict:
            raise SpecGuardError(
                f"{source}:{line_no}: Duplicate key {entry_key!r} inside list item for {parent_key!r}"
            )
        val_nc = _strip_inline_comment(entry_val_raw).strip()
        if val_nc == "":
            sub_items, next_idx = _parse_flat_block_list(
                fm_lines,
                cur_idx + 1,
                min_indent=key_indent + 1,
                key=f"{parent_key}.{entry_key}",
                source=source,
            )
            item_dict[entry_key] = sub_items
            return next_idx
        if val_nc.startswith("["):
            item_dict[entry_key] = _parse_inline_list(entry_val_raw, source=source, line_no=line_no)
        else:
            item_dict[entry_key] = _parse_yaml_scalar(entry_val_raw, source=source, line_no=line_no)
        return cur_idx + 1

    idx = _assign_entry(first_key, first_val_raw, idx)
    while idx < len(fm_lines):
        sub_line = fm_lines[idx]
        sub_no = idx + 2
        if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
        sub_stripped = sub_line.strip()
        if not sub_stripped or sub_stripped.startswith("#"):
            idx += 1
            continue
        sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
        if sub_indent <= dash_indent:
            break
        if sub_indent != key_indent:
            raise SpecGuardError(
                f"{source}:{sub_no}: Unexpected indentation in mapping item for {parent_key!r}: {sub_line!r}"
            )
        entry_match = _YAML_MAP_ENTRY_RE.match(sub_stripped)
        if not entry_match:
            raise SpecGuardError(
                f"{source}:{sub_no}: Expected 'key: value' inside mapping item for {parent_key!r}: {sub_line!r}"
            )
        idx = _assign_entry(entry_match.group(1), entry_match.group(2) or "", idx)
    return item_dict, idx


def _parse_flat_scalar_mapping(
    fm_lines: Sequence[str],
    start_idx: int,
    *,
    key: str,
    source: str,
) -> Tuple[Dict[str, Any], int]:
    """Parse an opt-in 1-level flat `key: scalar` mapping block."""
    mapping: Dict[str, Any] = {}
    mapping_indent: Optional[int] = None
    idx = start_idx
    while idx < len(fm_lines):
        sub_line = fm_lines[idx]
        sub_no = idx + 2
        if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
        sub_stripped = sub_line.strip()
        if not sub_stripped or sub_stripped.startswith("#"):
            idx += 1
            continue
        sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
        if sub_indent == 0:
            break
        if mapping_indent is None:
            mapping_indent = sub_indent
        elif sub_indent != mapping_indent:
            raise SpecGuardError(
                f"{source}:{sub_no}: Unexpected indentation in mapping for {key!r}: {sub_line!r}"
            )
        entry_match = _YAML_MAP_ENTRY_RE.match(sub_stripped)
        if not entry_match:
            raise SpecGuardError(
                f"{source}:{sub_no}: Expected 'key: value' inside mapping for {key!r}: {sub_line!r}"
            )
        sub_key = entry_match.group(1)
        sub_val_raw = entry_match.group(2) or ""
        if sub_key in mapping:
            raise SpecGuardError(f"{source}:{sub_no}: Duplicate key {sub_key!r} inside {key!r}")
        sub_val_nc = _strip_inline_comment(sub_val_raw).strip()
        if sub_val_nc == "":
            raise SpecGuardError(
                f"{source}:{sub_no}: Nested mappings/blocks are unsupported under {key}.{sub_key}: {sub_line!r}"
            )
        if sub_val_nc.startswith("["):
            raise SpecGuardError(
                f"{source}:{sub_no}: List values are unsupported inside flat mapping {key}.{sub_key}: {sub_line!r}"
            )
        mapping[sub_key] = _parse_yaml_scalar(sub_val_raw, source=source, line_no=sub_no)
        idx += 1
    if not mapping:
        raise SpecGuardError(f"{source}:{start_idx + 1}: Key {key!r} has empty value and no mapping entries")
    return mapping, idx


def _parse_structured_mapping(
    fm_lines: Sequence[str],
    start_idx: int,
    *,
    key: str,
    source: str,
    min_indent: int = 1,
) -> Tuple[Dict[str, Any], int]:
    """Parse an opt-in 1-level mapping whose values may be scalars, inline lists, or flat block lists."""
    mapping: Dict[str, Any] = {}
    mapping_indent: Optional[int] = None
    idx = start_idx
    while idx < len(fm_lines):
        sub_line = fm_lines[idx]
        sub_no = idx + 2
        if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
        sub_stripped = sub_line.strip()
        if not sub_stripped or sub_stripped.startswith("#"):
            idx += 1
            continue
        sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
        if sub_indent < min_indent:
            break
        if mapping_indent is None:
            mapping_indent = sub_indent
        elif sub_indent != mapping_indent:
            raise SpecGuardError(
                f"{source}:{sub_no}: Unexpected indentation in mapping for {key!r}: {sub_line!r}"
            )
        entry_match = _YAML_MAP_ENTRY_RE.match(sub_stripped)
        if not entry_match:
            raise SpecGuardError(
                f"{source}:{sub_no}: Expected 'key: value' inside mapping for {key!r}: {sub_line!r}"
            )
        sub_key = entry_match.group(1)
        sub_val_raw = entry_match.group(2) or ""
        if sub_key in mapping:
            raise SpecGuardError(f"{source}:{sub_no}: Duplicate key {sub_key!r} inside {key!r}")
        sub_val_nc = _strip_inline_comment(sub_val_raw).strip()
        if sub_val_nc == "":
            sub_items, idx = _parse_flat_block_list(
                fm_lines,
                idx + 1,
                min_indent=mapping_indent + 1,
                key=f"{key}.{sub_key}",
                source=source,
            )
            mapping[sub_key] = sub_items
            continue
        if sub_val_nc.startswith("["):
            mapping[sub_key] = _parse_inline_list(sub_val_raw, source=source, line_no=sub_no)
        else:
            mapping[sub_key] = _parse_yaml_scalar(sub_val_raw, source=source, line_no=sub_no)
        idx += 1
    if not mapping:
        raise SpecGuardError(f"{source}:{start_idx + 1}: Key {key!r} has empty value and no mapping entries")
    return mapping, idx


def _parse_nested_structured_mapping(
    fm_lines: Sequence[str],
    start_idx: int,
    *,
    key: str,
    source: str,
) -> Tuple[Dict[str, Dict[str, Any]], int]:
    """Parse an opt-in 2-level mapping whose outer values are structured mappings (scalars or flat lists)."""
    outer: Dict[str, Dict[str, Any]] = {}
    outer_indent: Optional[int] = None
    idx = start_idx
    while idx < len(fm_lines):
        sub_line = fm_lines[idx]
        sub_no = idx + 2
        if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
        sub_stripped = sub_line.strip()
        if not sub_stripped or sub_stripped.startswith("#"):
            idx += 1
            continue
        sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
        if sub_indent == 0:
            break
        if outer_indent is None:
            outer_indent = sub_indent
        elif sub_indent != outer_indent:
            raise SpecGuardError(
                f"{source}:{sub_no}: Unexpected indentation in nested mapping for {key!r}: {sub_line!r}"
            )
        entry_match = _YAML_MAP_ENTRY_RE.match(sub_stripped)
        if not entry_match:
            raise SpecGuardError(
                f"{source}:{sub_no}: Expected 'key:' inside nested mapping for {key!r}: {sub_line!r}"
            )
        sub_key = entry_match.group(1)
        sub_val_raw = entry_match.group(2) or ""
        if sub_key in outer:
            raise SpecGuardError(f"{source}:{sub_no}: Duplicate key {sub_key!r} inside {key!r}")
        sub_val_nc = _strip_inline_comment(sub_val_raw).strip()
        if sub_val_nc != "":
            raise SpecGuardError(
                f"{source}:{sub_no}: Expected nested mapping under {key}.{sub_key}, got inline value {sub_val_raw!r}"
            )
        inner, idx = _parse_structured_mapping(
            fm_lines,
            idx + 1,
            key=f"{key}.{sub_key}",
            source=source,
            min_indent=outer_indent + 1,
        )
        outer[sub_key] = inner
    if not outer:
        raise SpecGuardError(f"{source}:{start_idx + 1}: Key {key!r} has empty value and no mapping entries")
    return outer, idx


def parse_yaml_subset_frontmatter(
    text: str,
    *,
    source: str = "<markdown>",
    flat_mapping_keys: Collection[str] = (),
    structured_mapping_keys: Collection[str] = (),
    nested_structured_mapping_keys: Collection[str] = (),
) -> ParsedMarkdownSpec:
    """Parse strict YAML-subset frontmatter (flat scalars, lists, lists of flat mappings, and opt-in mappings)."""
    flat_map_set = set(flat_mapping_keys)
    structured_map_set = set(structured_mapping_keys)
    nested_structured_map_set = set(nested_structured_mapping_keys)
    cleaned = text[1:] if text.startswith("\ufeff") else text
    lines = cleaned.splitlines()
    if not lines or lines[0].rstrip() != "---":
        raise SpecGuardError(f"{source}:1: Missing opening '---' YAML frontmatter delimiter on line 1")

    close_idx: Optional[int] = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip() == "---":
            close_idx = idx
            break
    if close_idx is None:
        raise SpecGuardError(f"{source}:1: Unclosed YAML frontmatter (missing closing '---')")

    fm_lines = lines[1:close_idx]
    body = "\n".join(lines[close_idx + 1 :])
    data: Dict[str, Any] = {}

    idx = 0
    while idx < len(fm_lines):
        raw_line = fm_lines[idx]
        line_no = idx + 2
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{line_no}: Tab indentation is forbidden in YAML frontmatter")
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if raw_line.startswith(" "):
            raise SpecGuardError(f"{source}:{line_no}: Unexpected indented line outside a list block: {raw_line!r}")

        match = _YAML_KEY_RE.match(raw_line)
        if not match:
            raise SpecGuardError(f"{source}:{line_no}: Malformed YAML frontmatter line {raw_line!r}")
        key = match.group(1)
        val_raw = match.group(2)
        if key in data:
            raise SpecGuardError(f"{source}:{line_no}: Duplicate frontmatter key {key!r}")

        val_no_comment = _strip_inline_comment(val_raw).strip()
        if val_no_comment == "":
            if key in flat_map_set:
                data[key], idx = _parse_flat_scalar_mapping(
                    fm_lines,
                    idx + 1,
                    key=key,
                    source=source,
                )
                continue
            if key in structured_map_set:
                data[key], idx = _parse_structured_mapping(
                    fm_lines,
                    idx + 1,
                    key=key,
                    source=source,
                )
                continue
            if key in nested_structured_map_set:
                data[key], idx = _parse_nested_structured_mapping(
                    fm_lines,
                    idx + 1,
                    key=key,
                    source=source,
                )
                continue
            items: List[Any] = []
            saw_mapping = False
            saw_scalar = False
            idx += 1
            while idx < len(fm_lines):
                sub_line = fm_lines[idx]
                sub_no = idx + 2
                if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
                    raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
                sub_stripped = sub_line.strip()
                if not sub_stripped or sub_stripped.startswith("#"):
                    idx += 1
                    continue
                if sub_stripped.startswith("- "):
                    after_dash = sub_stripped[2:]
                    item_raw = after_dash.strip()
                    if not item_raw:
                        raise SpecGuardError(f"{source}:{sub_no}: Empty block list item for key {key!r}")
                    map_match = _YAML_MAP_ENTRY_RE.match(item_raw)
                    if map_match:
                        if saw_scalar:
                            raise SpecGuardError(
                                f"{source}:{sub_no}: Cannot mix scalar and mapping items under list key {key!r}"
                            )
                        saw_mapping = True
                        dash_indent = len(sub_line) - len(sub_line.lstrip(" "))
                        lead_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
                        key_indent = dash_indent + 2 + lead_after_dash
                        item_dict, idx = _parse_mapping_list_item(
                            fm_lines,
                            idx,
                            dash_indent=dash_indent,
                            first_key=map_match.group(1),
                            first_val_raw=map_match.group(2) or "",
                            key_indent=key_indent,
                            parent_key=key,
                            source=source,
                        )
                        items.append(item_dict)
                        continue
                    if saw_mapping:
                        raise SpecGuardError(
                            f"{source}:{sub_no}: Cannot mix mapping and scalar items under list key {key!r}"
                        )
                    saw_scalar = True
                    items.append(_parse_yaml_scalar(item_raw, source=source, line_no=sub_no))
                    idx += 1
                    continue
                if sub_stripped == "-":
                    raise SpecGuardError(f"{source}:{sub_no}: Empty block list item '-' for key {key!r}")
                if sub_line.startswith(" "):
                    raise SpecGuardError(
                        f"{source}:{sub_no}: Nested mappings/blocks are unsupported under {key!r}: {sub_line!r}"
                    )
                break
            if not items:
                raise SpecGuardError(f"{source}:{line_no}: Key {key!r} has empty value and no '- item' list")
            data[key] = items
            continue

        if val_no_comment.startswith("["):
            data[key] = _parse_inline_list(val_raw, source=source, line_no=line_no)
        else:
            data[key] = _parse_yaml_scalar(val_raw, source=source, line_no=line_no)
        idx += 1

    return ParsedMarkdownSpec(frontmatter=data, body=body, headings=_extract_h2_headings(body))


def ensure_path_inside_root(candidate: Path, repo_root: Path, *, source: str) -> Tuple[Path, str]:
    """Verify ``candidate`` (including symlinks) resolves strictly inside ``repo_root``."""
    root_res = repo_root.resolve()
    resolved = candidate.resolve()
    try:
        rel = resolved.relative_to(root_res).as_posix()
    except ValueError as exc:
        raise SpecGuardError(f"{source}: Path {candidate} escapes repo_root") from exc
    return resolved, rel


def resolve_inside_root(raw_path: str, repo_root: Path, *, field: str, source: str) -> Path:
    """Resolve a repo-relative path strictly inside ``repo_root`` (fail-closed path-traversal guard)."""
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise SpecGuardError(f"{source}: Field {field!r} contains invalid path {raw_path!r}")
    candidate_str = raw_path.strip()
    cand = Path(candidate_str)
    if cand.is_absolute() or (len(candidate_str) >= 2 and candidate_str[1] == ":"):
        raise SpecGuardError(f"{source}: Field {field!r} must be repo-relative, got {raw_path!r}")
    resolved, _ = ensure_path_inside_root(repo_root.resolve() / cand, repo_root, source=f"{source} ({field})")
    return resolved


def require_nonempty_str(val: Any, *, field: str, source: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise SpecGuardError(f"{source}: Field {field!r} must be a non-empty string")
    return val.strip()


def require_str_list(val: Any, *, field: str, source: str, allow_empty: bool = True) -> List[str]:
    if not isinstance(val, list):
        raise SpecGuardError(f"{source}: Field {field!r} must be a list of strings")
    out: List[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            raise SpecGuardError(f"{source}: Field {field!r} must contain only non-empty strings, got {item!r}")
        out.append(item.strip())
    if not allow_empty and not out:
        raise SpecGuardError(f"{source}: Field {field!r} must be a non-empty list")
    return out


def normalize_ref_list(val: Any, *, field: str, source: str) -> List[str]:
    if not isinstance(val, list):
        raise SpecGuardError(f"{source}: Field {field!r} must be a list of issue/PR IDs")
    out: List[str] = []
    for item in val:
        if isinstance(item, bool):
            raise SpecGuardError(f"{source}: Field {field!r} cannot contain boolean {item!r}")
        if isinstance(item, int):
            if item <= 0:
                raise SpecGuardError(f"{source}: Field {field!r} integer ID must be > 0, got {item}")
            out.append(str(item))
        elif isinstance(item, str) and item.strip():
            s = item.strip()
            if _HASH_DIGITS_RE.match(s):
                s = s[1:]
            out.append(s)
        else:
            raise SpecGuardError(f"{source}: Field {field!r} contains invalid ref {item!r}")
    return out


def collect_field(
    fn: Any,
    *args: Any,
    errors: List[str],
    prefix: str,
    default: Any = None,
    **kwargs: Any,
) -> Tuple[bool, Any]:
    try:
        return True, fn(*args, **kwargs)
    except SpecGuardError as exc:
        errors.append(f"{prefix} {exc}")
        return False, default


def load_json_object(path: Path, *, source: str) -> Dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SpecGuardError(f"{source}: Unreadable JSON file: {exc}") from exc
    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_bad_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except json.JSONDecodeError as exc:
        raise SpecGuardError(f"{source}: Malformed JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SpecGuardError(f"{source}: Top-level JSON value must be an object")
    return parsed



def validate_tracking_issue(val: Any, *, field: str, source: str) -> str:
    if isinstance(val, bool):
        raise SpecGuardError(f"{source}: Field {field!r} cannot be a boolean")
    if isinstance(val, int):
        if val <= 0:
            raise SpecGuardError(f"{source}: Field {field!r} integer issue ID must be > 0, got {val}")
        return str(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            raise SpecGuardError(
                f"{source}: Field {field!r} must be a non-empty issue number, ticket key, or http(s) URL"
            )
        if _ISSUE_OR_PR_REF_RE.match(s):
            return s[1:] if _HASH_DIGITS_RE.match(s) else s
        if _TICKET_KEY_RE.match(s):
            return s
        parsed = urlparse(s)
        if parsed.scheme in ("http", "https") and parsed.netloc and not any(ch.isspace() for ch in s):
            return s
        raise SpecGuardError(
            f"{source}: Field {field!r} must be a positive issue ID, owner/repo#N, "
            f"ticket key (e.g. ENG-142 / bd-a1b2), or http(s) URL, got {val!r}"
        )
    raise SpecGuardError(f"{source}: Field {field!r} must be a positive integer or string, got {type(val).__name__}")


def validate_blocking_for(val: Any, *, field: str, source: str) -> str:
    s = require_nonempty_str(val, field=field, source=source)
    if s not in VALID_BLOCKING_FOR:
        raise SpecGuardError(f"{source}: Invalid {field} {s!r}; allowed={sorted(VALID_BLOCKING_FOR)}")
    return s


strip_inline_comment = _strip_inline_comment
parse_quoted_string = _parse_quoted_string

