"""Pure-stdlib declarative YAML state machine specs (`spec/machines/*.fsm.yaml`), runtime engine, and conformance verifier.

Zero third-party dependencies (`dependencies = []`, no PyYAML, no `eval`).
Provides:
  - Strict data-only YAML loader (`parse_safe_yaml`) that rejects YAML tags (`!`/`!!`),
    anchors/aliases, tab indentation, duplicate keys, and non-finite floats.
  - Closed FSM schema validator (`load_fsm_spec`, `validate_fsm_spec`) enforcing state/event
    referential integrity, terminal-state exit guards, and deterministic `(state, event, priority)`
    transition tables.
  - Atomic 4-step runtime engine (`DeclarativeStateMachine`) with `before_checks`, `after_checks`,
    global `invariants`, and automatic rollback on `AfterInvariantError`.
  - Exhaustive conformance test helper (`verify_fsm_spec_conformance`) verifying 100% of legal
    edges and automatically probing 100% of undeclared `(state, event)` pairs for zero mutation.
  - SDID validator (`validate_machines`) and standalone CLI (`sdid machines --check`).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import inspect
import json
import math
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_machines_thresholds import (
    FORBIDDEN_IMPERIAL_UNITS,
    SpecMachineError,
    ThresholdRefSpec,
    VALID_MACHINE_SI_UNITS,
    collect_transition_threshold_summary,
    evaluate_threshold_guards,
    is_finite_real_number,
    validate_all_transition_threshold_references,
    validate_before_threshold_guards,
    validate_ordered_boundaries,
    validate_runtime_thresholds,
    validate_si_unit,
    validate_threshold_refs,
)
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    load_json_object,
    parse_quoted_string,
    resolve_inside_root,
    strip_inline_comment,
)
from sdid.config import ProjectConfig

_INT_RE = re.compile(r"^-?[0-9]+$")
_FLOAT_RE = re.compile(r"^-?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MACHINE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
_FORBIDDEN_YAML_PREFIXES = ("!", "&", "*", "@", "`", "|", ">", "%")
_BLOCK_SCALAR_HEADERS: frozenset[str] = frozenset({"|", "|-", "|+", ">", ">-", ">+"})

_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "version",
        "description",
        "initial_state",
        "states",
        "events",
        "transitions",
        "invariants",
        "cross_repo_contract",
        "threshold_refs",
        "ordered_boundaries",
    }
)
_REQUIRED_TOP_KEYS: Tuple[str, ...] = (
    "id",
    "version",
    "description",
    "initial_state",
    "states",
    "events",
    "transitions",
)
_ALLOWED_STATE_KEYS: frozenset[str] = frozenset({"terminal", "derived_flags", "description"})
_ALLOWED_TRANSITION_KEYS: frozenset[str] = frozenset(
    {
        "from",
        "event",
        "to",
        "priority",
        "before_checks",
        "after_checks",
        "description",
        "allow_from_terminal",
    }
)
_ALLOWED_BEFORE_CHECK_KEYS: frozenset[str] = frozenset(
    {
        "actor_role_in",
        "fields_non_empty",
        "fields_equal",
        "fields_in",
        "numeric_bounds",
        "named_guards",
        "threshold_refs",
        "threshold_guards",
    }
)
_ALLOWED_NUMERIC_BOUND_KEYS: frozenset[str] = frozenset(
    {"min", "max", "exclusive_min", "exclusive_max"}
)
_ALLOWED_AFTER_CHECK_KEYS: frozenset[str] = frozenset(
    {
        "fields_equal",
        "fields_non_null",
        "fields_null",
        "fields_in",
        "derived_flags_match",
        "named_invariants",
    }
)
_ALLOWED_INVARIANT_KEYS: frozenset[str] = _ALLOWED_AFTER_CHECK_KEYS | frozenset(
    {"when_state", "description"}
)
_ALLOWED_CROSS_REPO_CONTRACT_KEYS: frozenset[str] = frozenset(
    {"owner", "consumers", "air_gap_safe"}
)


class StateMachineError(ValueError):
    """Base error for `DeclarativeStateMachine` runtime enforcement."""


class InvalidTransitionError(StateMachineError):
    """Raised when `(current_state, event)` has no declared transition (zero mutation)."""


class BeforeCheckError(StateMachineError):
    """Raised when any `before_checks` predicate or named guard fails (zero mutation)."""


class AfterInvariantError(StateMachineError):
    """Raised when any `after_checks` predicate or global invariant fails (rolled back, zero mutation)."""


# ---------------------------------------------------------------------------
# Strict pure-stdlib data-only YAML loader (zero PyYAML, zero eval, zero tags)
# ---------------------------------------------------------------------------


def _check_no_tabs(line: str, *, source: str, line_no: int) -> None:
    lead = line[: len(line) - len(line.lstrip(" \t"))]
    if "\t" in lead:
        raise SpecMachineError(f"{source}:{line_no}: Tab indentation is forbidden in YAML")


def _parse_scalar_token(raw: str, *, source: str, line_no: int) -> Any:
    cleaned = raw.strip()
    if not cleaned:
        raise SpecMachineError(f"{source}:{line_no}: Expected scalar value, got empty expression")
    if cleaned[0] in ('"', "'"):
        try:
            return parse_quoted_string(cleaned, source=source, line_no=line_no)
        except SpecGuardError as exc:
            raise SpecMachineError(str(exc)) from exc
    if cleaned[0] in _FORBIDDEN_YAML_PREFIXES:
        raise SpecMachineError(
            f"{source}:{line_no}: Forbidden YAML construct/tag starting with {cleaned[0]!r}: {cleaned!r}"
        )
    if "!!" in cleaned:
        raise SpecMachineError(f"{source}:{line_no}: YAML tags ('!!') are forbidden: {cleaned!r}")
    lower = cleaned.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    if lower in ("nan", ".nan", "inf", "+inf", "-inf", ".inf", "+.inf", "-.inf"):
        raise SpecMachineError(f"{source}:{line_no}: Non-finite numeric literal {cleaned!r} is forbidden")
    if _INT_RE.match(cleaned):
        return int(cleaned)
    if _FLOAT_RE.match(cleaned):
        val = float(cleaned)
        if not math.isfinite(val):
            raise SpecMachineError(f"{source}:{line_no}: Non-finite float {cleaned!r} is forbidden")
        return val
    return cleaned


def _split_mapping_entry(stripped: str, *, source: str, line_no: int) -> Optional[Tuple[str, str]]:
    """Split a block mapping entry `key: value` outside quotes; returns None if line is not a mapping entry."""
    if not stripped:
        return None
    in_single = False
    in_double = False
    escaped = False
    n = len(stripped)
    for idx, ch in enumerate(stripped):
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
                if idx + 1 < n and stripped[idx + 1] == "'":
                    escaped = True
                else:
                    in_single = False
            continue
        if ch == '"':
            in_double = True
            continue
        if ch == "'":
            in_single = True
            continue
        if ch in ("[", "{"):
            # Flow collection cannot be an unquoted block key prefix
            return None
        if ch == ":" and (idx + 1 == n or stripped[idx + 1].isspace()):
            raw_key = stripped[:idx].strip()
            raw_val = stripped[idx + 1 :].strip()
            if not raw_key:
                raise SpecMachineError(f"{source}:{line_no}: Empty mapping key in {stripped!r}")
            if raw_key[0] in _FORBIDDEN_YAML_PREFIXES or "!!" in raw_key:
                raise SpecMachineError(f"{source}:{line_no}: Forbidden YAML tag/prefix in key {raw_key!r}")
            if raw_key[0] in ('"', "'"):
                try:
                    key = parse_quoted_string(raw_key, source=source, line_no=line_no)
                except SpecGuardError as exc:
                    raise SpecMachineError(str(exc)) from exc
            else:
                key = raw_key
            return key, raw_val
    return None


class _FlowParser:
    """Recursive-descent parser for YAML inline flow collections (`[...]`, `{...}`) and scalars."""

    def __init__(self, text: str, *, source: str, line_no: int) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.source = source
        self.line_no = line_no

    def _skip_ws(self) -> None:
        while self.pos < self.n and self.text[self.pos].isspace():
            self.pos += 1

    def parse(self) -> Any:
        self._skip_ws()
        val = self._parse_value(stop_chars=frozenset())
        self._skip_ws()
        if self.pos < self.n:
            raise SpecMachineError(
                f"{self.source}:{self.line_no}: Unexpected trailing content in flow expression: "
                f"{self.text[self.pos :]!r}"
            )
        return val

    def _parse_value(self, *, stop_chars: frozenset[str]) -> Any:
        self._skip_ws()
        if self.pos >= self.n:
            raise SpecMachineError(f"{self.source}:{self.line_no}: Unexpected end of flow expression")
        ch = self.text[self.pos]
        if ch == "[":
            return self._parse_list()
        if ch == "{":
            return self._parse_dict()
        if ch in ('"', "'"):
            return self._parse_quoted()
        if ch in _FORBIDDEN_YAML_PREFIXES:
            raise SpecMachineError(
                f"{self.source}:{self.line_no}: Forbidden YAML construct/tag starting with {ch!r}"
            )
        start = self.pos
        while self.pos < self.n and self.text[self.pos] not in stop_chars:
            if self.text[self.pos] in ("[", "]", "{", "}"):
                raise SpecMachineError(
                    f"{self.source}:{self.line_no}: Unexpected delimiter {self.text[self.pos]!r} in flow scalar"
                )
            self.pos += 1
        raw = self.text[start : self.pos].strip()
        if not raw:
            raise SpecMachineError(f"{self.source}:{self.line_no}: Empty value in flow collection")
        return _parse_scalar_token(raw, source=self.source, line_no=self.line_no)

    def _parse_quoted(self) -> str:
        quote = self.text[self.pos]
        start = self.pos
        self.pos += 1
        escaped = False
        while self.pos < self.n:
            ch = self.text[self.pos]
            if quote == '"':
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    self.pos += 1
                    try:
                        return parse_quoted_string(
                            self.text[start : self.pos], source=self.source, line_no=self.line_no
                        )
                    except SpecGuardError as exc:
                        raise SpecMachineError(str(exc)) from exc
            else:
                if ch == "'":
                    if self.pos + 1 < self.n and self.text[self.pos + 1] == "'":
                        self.pos += 2
                        continue
                    self.pos += 1
                    try:
                        return parse_quoted_string(
                            self.text[start : self.pos], source=self.source, line_no=self.line_no
                        )
                    except SpecGuardError as exc:
                        raise SpecMachineError(str(exc)) from exc
            self.pos += 1
        raise SpecMachineError(f"{self.source}:{self.line_no}: Unterminated quoted string in flow expression")

    def _parse_list(self) -> List[Any]:
        assert self.text[self.pos] == "["
        self.pos += 1
        self._skip_ws()
        items: List[Any] = []
        if self.pos < self.n and self.text[self.pos] == "]":
            self.pos += 1
            return items
        while True:
            items.append(self._parse_value(stop_chars=frozenset({",", "]"})))
            self._skip_ws()
            if self.pos >= self.n:
                raise SpecMachineError(f"{self.source}:{self.line_no}: Unterminated inline list '['")
            if self.text[self.pos] == "]":
                self.pos += 1
                return items
            if self.text[self.pos] == ",":
                self.pos += 1
                self._skip_ws()
                if self.pos < self.n and self.text[self.pos] == "]":
                    raise SpecMachineError(f"{self.source}:{self.line_no}: Trailing comma in inline list")
                continue
            raise SpecMachineError(
                f"{self.source}:{self.line_no}: Expected ',' or ']' in inline list, got {self.text[self.pos]!r}"
            )

    def _parse_dict(self) -> Dict[str, Any]:
        assert self.text[self.pos] == "{"
        self.pos += 1
        self._skip_ws()
        out: Dict[str, Any] = {}
        if self.pos < self.n and self.text[self.pos] == "}":
            self.pos += 1
            return out
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                raise SpecMachineError(f"{self.source}:{self.line_no}: Unterminated inline mapping '{{'")
            if self.text[self.pos] in ('"', "'"):
                key = self._parse_quoted()
            else:
                kstart = self.pos
                while self.pos < self.n and self.text[self.pos] not in (":", ",", "}", "{", "[", "]"):
                    self.pos += 1
                raw_k = self.text[kstart : self.pos].strip()
                if not raw_k:
                    raise SpecMachineError(f"{self.source}:{self.line_no}: Empty key in inline mapping")
                if raw_k[0] in _FORBIDDEN_YAML_PREFIXES or "!!" in raw_k:
                    raise SpecMachineError(
                        f"{self.source}:{self.line_no}: Forbidden YAML tag/prefix in inline key {raw_k!r}"
                    )
                key = raw_k
            self._skip_ws()
            if self.pos >= self.n or self.text[self.pos] != ":":
                raise SpecMachineError(f"{self.source}:{self.line_no}: Expected ':' after key {key!r} in inline mapping")
            self.pos += 1
            if key in out:
                raise SpecMachineError(f"{self.source}:{self.line_no}: Duplicate key {key!r} in inline mapping")
            out[key] = self._parse_value(stop_chars=frozenset({",", "}"}))
            self._skip_ws()
            if self.pos >= self.n:
                raise SpecMachineError(f"{self.source}:{self.line_no}: Unterminated inline mapping '{{'")
            if self.text[self.pos] == "}":
                self.pos += 1
                return out
            if self.text[self.pos] == ",":
                self.pos += 1
                self._skip_ws()
                if self.pos < self.n and self.text[self.pos] == "}":
                    raise SpecMachineError(f"{self.source}:{self.line_no}: Trailing comma in inline mapping")
                continue
            raise SpecMachineError(
                f"{self.source}:{self.line_no}: Expected ',' or '}}' in inline mapping, got {self.text[self.pos]!r}"
            )


def _parse_inline_value(raw: str, *, source: str, line_no: int) -> Any:
    cleaned = strip_inline_comment(raw).strip()
    if not cleaned:
        raise SpecMachineError(f"{source}:{line_no}: Expected value, got empty expression")
    if cleaned[0] in ("[", "{"):
        return _FlowParser(cleaned, source=source, line_no=line_no).parse()
    return _parse_scalar_token(cleaned, source=source, line_no=line_no)


def parse_safe_yaml(text: str, *, source: str = "<yaml>") -> Any:
    """Parse a strict, data-only YAML document using only Python stdlib (fail-closed on tags/dupes)."""
    cleaned_text = text[1:] if text.startswith("\ufeff") else text
    raw_lines = cleaned_text.splitlines()

    # Preprocess into (line_no, indent, stripped_content) skipping blank/comment-only lines.
    # Track block-scalar parent indentation so literal/folded prose containing `---`, `...`, or `%`
    # inside `|`/`>` blocks is not misclassified as top-level directives or document markers.
    tokens: List[Tuple[int, int, str]] = []
    started = False
    ended = False
    in_block_scalar_indent: Optional[int] = None
    for idx, raw_line in enumerate(raw_lines):
        line_no = idx + 1
        _check_no_tabs(raw_line, source=source, line_no=line_no)
        stripped = raw_line.strip()
        if not stripped:
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if in_block_scalar_indent is not None:
            if indent > in_block_scalar_indent:
                tokens.append((line_no, indent, stripped))
                continue
            in_block_scalar_indent = None
        if stripped.startswith("#"):
            continue
        if stripped.startswith("%"):
            raise SpecMachineError(f"{source}:{line_no}: YAML directives are forbidden: {stripped!r}")
        if stripped == "---":
            if started:
                raise SpecMachineError(f"{source}:{line_no}: Multiple YAML documents ('---') are forbidden")
            started = True
            continue
        if stripped == "...":
            ended = True
            continue
        if ended:
            raise SpecMachineError(f"{source}:{line_no}: Unexpected content after YAML document end ('...')")
        started = True
        tokens.append((line_no, indent, stripped))
        check_part = stripped[2:].strip() if stripped.startswith("- ") else stripped
        b_parent = (
            indent + 2 + (len(stripped[2:]) - len(stripped[2:].lstrip(" ")))
            if stripped.startswith("- ")
            else indent
        )
        m_entry = _split_mapping_entry(check_part, source=source, line_no=line_no)
        if m_entry is not None and strip_inline_comment(m_entry[1]).strip() in _BLOCK_SCALAR_HEADERS:
            in_block_scalar_indent = b_parent

    if not tokens:
        raise SpecMachineError(f"{source}:1: Empty YAML document")

    def _consume_block_scalar(header: str, header_line_no: int, parent_indent: int, next_idx: int) -> Tuple[str, int]:
        style = header[0]
        chomp = header[1:] if len(header) > 1 else ""
        collected: List[Tuple[int, str]] = []
        raw_i = header_line_no  # 0-based index of the line immediately after header_line_no
        last_line_no = header_line_no
        block_indent: Optional[int] = None
        while raw_i < len(raw_lines):
            rline = raw_lines[raw_i]
            cur_lno = raw_i + 1
            _check_no_tabs(rline, source=source, line_no=cur_lno)
            if not rline.strip():
                collected.append((cur_lno, ""))
                last_line_no = cur_lno
                raw_i += 1
                continue
            rindent = len(rline) - len(rline.lstrip(" "))
            if rindent <= parent_indent:
                break
            if block_indent is None:
                block_indent = rindent
            elif rindent < block_indent:
                raise SpecMachineError(
                    f"{source}:{cur_lno}: Invalid dedent inside block scalar "
                    f"(indent {rindent} < block indent {block_indent}, > parent indent {parent_indent})"
                )
            collected.append((cur_lno, rline))
            last_line_no = cur_lno
            raw_i += 1

        while next_idx < len(tokens) and tokens[next_idx][0] <= last_line_no:
            next_idx += 1

        if block_indent is None:
            return "", next_idx

        # Trim trailing blank lines for chomp handling.
        trailing_blanks = 0
        while collected and collected[-1][1] == "":
            collected.pop()
            trailing_blanks += 1

        content_lines = [("" if ln == "" else ln[block_indent:]) for _, ln in collected]
        if style == "|":
            body = "\n".join(content_lines)
        else:
            # Folded scalar ('>'): join adjacent non-empty lines with a space; preserve blank lines as newlines.
            parts: List[str] = []
            for idx_l, cl in enumerate(content_lines):
                if cl == "":
                    parts.append("\n")
                elif idx_l > 0 and content_lines[idx_l - 1] != "":
                    parts.append(" " + cl)
                else:
                    parts.append(cl)
            body = "".join(parts)

        if chomp == "-":
            return body, next_idx
        if chomp == "+":
            return body + ("\n" * (trailing_blanks + 1)), next_idx
        return (body + "\n") if body else "", next_idx

    def _parse_block(idx: int, min_indent: int) -> Tuple[Any, int]:
        line_no, indent, stripped = tokens[idx]
        if indent < min_indent:
            raise SpecMachineError(f"{source}:{line_no}: Unexpected indentation ({indent} < {min_indent})")
        if stripped == "-" or stripped.startswith("- "):
            return _parse_block_list(idx, indent)
        if _split_mapping_entry(stripped, source=source, line_no=line_no) is not None:
            return _parse_block_mapping(idx, indent)
        return _parse_inline_value(stripped, source=source, line_no=line_no), idx + 1

    def _parse_block_list(idx: int, list_indent: int) -> Tuple[List[Any], int]:
        items: List[Any] = []
        while idx < len(tokens):
            line_no, indent, stripped = tokens[idx]
            if indent < list_indent:
                break
            if indent > list_indent:
                raise SpecMachineError(
                    f"{source}:{line_no}: Unexpected indentation inside block list (expected {list_indent}, got {indent})"
                )
            if not (stripped == "-" or stripped.startswith("- ")):
                break
            if stripped == "-":
                idx += 1
                if idx >= len(tokens) or tokens[idx][1] <= list_indent:
                    items.append(None)
                else:
                    child, idx = _parse_block(idx, list_indent + 1)
                    items.append(child)
                continue

            after_dash = stripped[2:]
            lead_after = len(after_dash) - len(after_dash.lstrip(" "))
            item_str = after_dash.strip()
            item_indent = list_indent + 2 + lead_after
            if not item_str:
                idx += 1
                if idx >= len(tokens) or tokens[idx][1] <= list_indent:
                    items.append(None)
                else:
                    child, idx = _parse_block(idx, list_indent + 1)
                    items.append(child)
                continue

            # Check if the inline content after `- ` is a mapping entry (`- key: val`).
            map_entry = _split_mapping_entry(item_str, source=source, line_no=line_no)
            if map_entry is not None:
                entry_key, entry_val_raw = map_entry
                item_dict: Dict[str, Any] = {}
                val_nc = strip_inline_comment(entry_val_raw).strip()
                idx += 1
                if val_nc in _BLOCK_SCALAR_HEADERS:
                    scalar_val, idx = _consume_block_scalar(val_nc, line_no, item_indent, idx)
                    item_dict[entry_key] = scalar_val
                elif val_nc == "":
                    if idx < len(tokens) and tokens[idx][1] > item_indent:
                        child, idx = _parse_block(idx, item_indent + 1)
                        item_dict[entry_key] = child
                    elif idx < len(tokens) and tokens[idx][1] == item_indent and (
                        tokens[idx][2] == "-" or tokens[idx][2].startswith("- ")
                    ):
                        child, idx = _parse_block_list(idx, item_indent)
                        item_dict[entry_key] = child
                    else:
                        item_dict[entry_key] = None
                else:
                    item_dict[entry_key] = _parse_inline_value(entry_val_raw, source=source, line_no=line_no)

                # Parse remaining sibling keys of this mapping item at `item_indent`.
                while idx < len(tokens):
                    s_line_no, s_indent, s_stripped = tokens[idx]
                    if s_indent <= list_indent:
                        break
                    if s_indent != item_indent:
                        raise SpecMachineError(
                            f"{source}:{s_line_no}: Unexpected indentation in list mapping item "
                            f"(expected {item_indent}, got {s_indent})"
                        )
                    s_entry = _split_mapping_entry(s_stripped, source=source, line_no=s_line_no)
                    if s_entry is None:
                        raise SpecMachineError(
                            f"{source}:{s_line_no}: Expected 'key: value' inside list mapping item: {s_stripped!r}"
                        )
                    sk, sv_raw = s_entry
                    if sk in item_dict:
                        raise SpecMachineError(
                            f"{source}:{s_line_no}: Duplicate key {sk!r} inside list mapping item"
                        )
                    sv_nc = strip_inline_comment(sv_raw).strip()
                    idx += 1
                    if sv_nc in _BLOCK_SCALAR_HEADERS:
                        scalar_val, idx = _consume_block_scalar(sv_nc, s_line_no, item_indent, idx)
                        item_dict[sk] = scalar_val
                    elif sv_nc == "":
                        if idx < len(tokens) and tokens[idx][1] > item_indent:
                            child, idx = _parse_block(idx, item_indent + 1)
                            item_dict[sk] = child
                        elif idx < len(tokens) and tokens[idx][1] == item_indent and (
                            tokens[idx][2] == "-" or tokens[idx][2].startswith("- ")
                        ):
                            child, idx = _parse_block_list(idx, item_indent)
                            item_dict[sk] = child
                        else:
                            item_dict[sk] = None
                    else:
                        item_dict[sk] = _parse_inline_value(sv_raw, source=source, line_no=s_line_no)
                items.append(item_dict)
                continue

            items.append(_parse_inline_value(item_str, source=source, line_no=line_no))
            idx += 1
        return items, idx

    def _parse_block_mapping(idx: int, map_indent: int) -> Tuple[Dict[str, Any], int]:
        mapping: Dict[str, Any] = {}
        while idx < len(tokens):
            line_no, indent, stripped = tokens[idx]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise SpecMachineError(
                    f"{source}:{line_no}: Unexpected indentation in mapping (expected {map_indent}, got {indent})"
                )
            entry = _split_mapping_entry(stripped, source=source, line_no=line_no)
            if entry is None:
                raise SpecMachineError(f"{source}:{line_no}: Expected 'key: value' in mapping, got {stripped!r}")
            key, val_raw = entry
            if key in mapping:
                raise SpecMachineError(f"{source}:{line_no}: Duplicate mapping key {key!r}")
            val_nc = strip_inline_comment(val_raw).strip()
            idx += 1
            if val_nc in _BLOCK_SCALAR_HEADERS:
                scalar_val, idx = _consume_block_scalar(val_nc, line_no, map_indent, idx)
                mapping[key] = scalar_val
            elif val_nc == "":
                if idx < len(tokens) and tokens[idx][1] > map_indent:
                    child, idx = _parse_block(idx, map_indent + 1)
                    mapping[key] = child
                elif idx < len(tokens) and tokens[idx][1] == map_indent and (
                    tokens[idx][2] == "-" or tokens[idx][2].startswith("- ")
                ):
                    child, idx = _parse_block_list(idx, map_indent)
                    mapping[key] = child
                else:
                    mapping[key] = None
            else:
                mapping[key] = _parse_inline_value(val_raw, source=source, line_no=line_no)
        return mapping, idx

    result, end_idx = _parse_block(0, tokens[0][1])
    if end_idx < len(tokens):
        bad_no, _bad_ind, bad_txt = tokens[end_idx]
        raise SpecMachineError(f"{source}:{bad_no}: Unexpected top-level trailing YAML content: {bad_txt!r}")
    return result


# ---------------------------------------------------------------------------
# Typed closed FSM schema & validator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StateSpec:
    name: str
    terminal: bool
    derived_flags: Mapping[str, Any]
    description: str


@dataclass(frozen=True)
class NumericBoundSpec:
    min_val: Optional[float] = None
    max_val: Optional[float] = None
    exclusive_min: Optional[float] = None
    exclusive_max: Optional[float] = None


@dataclass(frozen=True)
class BeforeChecksSpec:
    actor_role_in: Tuple[str, ...] = ()
    fields_non_empty: Tuple[str, ...] = ()
    fields_equal: Mapping[str, Any] = None  # type: ignore[assignment]
    fields_in: Mapping[str, Tuple[Any, ...]] = None  # type: ignore[assignment]
    numeric_bounds: Mapping[str, NumericBoundSpec] = None  # type: ignore[assignment]
    named_guards: Tuple[str, ...] = ()
    threshold_refs: Tuple[str, ...] = ()
    threshold_guards: Mapping[str, Mapping[str, str]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.fields_equal is None:
            object.__setattr__(self, "fields_equal", {})
        if self.fields_in is None:
            object.__setattr__(self, "fields_in", {})
        if self.numeric_bounds is None:
            object.__setattr__(self, "numeric_bounds", {})
        if self.threshold_guards is None:
            object.__setattr__(self, "threshold_guards", {})


@dataclass(frozen=True)
class AfterChecksSpec:
    fields_equal: Mapping[str, Any] = None  # type: ignore[assignment]
    fields_non_null: Tuple[str, ...] = ()
    fields_null: Tuple[str, ...] = ()
    fields_in: Mapping[str, Tuple[Any, ...]] = None  # type: ignore[assignment]
    derived_flags_match: bool = True
    named_invariants: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.fields_equal is None:
            object.__setattr__(self, "fields_equal", {})
        if self.fields_in is None:
            object.__setattr__(self, "fields_in", {})


@dataclass(frozen=True)
class GlobalInvariantSpec:
    when_states: Tuple[str, ...]
    checks: AfterChecksSpec
    description: str = ""


@dataclass(frozen=True)
class TransitionSpec:
    from_states: Tuple[str, ...]
    event: str
    to_state: str
    priority: int
    before_checks: BeforeChecksSpec
    after_checks: AfterChecksSpec
    description: str
    allow_from_terminal: bool
    is_universal: bool = False


@dataclass(frozen=True)
class CrossRepoContractSpec:
    owner: Optional[str] = None
    consumers: Tuple[str, ...] = ()
    air_gap_safe: Optional[bool] = None


@dataclass(frozen=True)
class FsmSpec:
    id: str
    version: str
    description: str
    initial_state: str
    states: Mapping[str, StateSpec]
    events: Tuple[str, ...]
    transitions: Tuple[TransitionSpec, ...]
    invariants: Tuple[GlobalInvariantSpec, ...]
    cross_repo_contract: Optional[CrossRepoContractSpec]
    transition_table: Mapping[Tuple[str, str], TransitionSpec]
    spec_sha256: str
    source: str
    threshold_refs: Mapping[str, ThresholdRefSpec] = None  # type: ignore[assignment]
    ordered_boundaries: Tuple[Tuple[str, ...], ...] = ()

    def __post_init__(self) -> None:
        if self.threshold_refs is None:
            object.__setattr__(self, "threshold_refs", {})

    def to_index_dict(self, rel_path: str) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "id": self.id,
            "path": rel_path,
            "version": self.version,
            "description": self.description,
            "initial_state": self.initial_state,
            "states": sorted(self.states.keys()),
            "terminal_states": sorted(s.name for s in self.states.values() if s.terminal),
            "events": list(self.events),
            "transition_count": len(self.transition_table),
            "sha256": self.spec_sha256,
        }
        if self.cross_repo_contract is not None:
            crc: Dict[str, Any] = {}
            if self.cross_repo_contract.owner is not None:
                crc["owner"] = self.cross_repo_contract.owner
            if self.cross_repo_contract.consumers:
                crc["consumers"] = list(self.cross_repo_contract.consumers)
            if self.cross_repo_contract.air_gap_safe is not None:
                crc["air_gap_safe"] = self.cross_repo_contract.air_gap_safe
            if crc:
                entry["cross_repo_contract"] = crc
        if self.threshold_refs:
            entry["threshold_refs"] = {
                k: self.threshold_refs[k].to_dict() for k in sorted(self.threshold_refs)
            }
        if self.ordered_boundaries:
            entry["ordered_boundaries"] = [list(chain) for chain in self.ordered_boundaries]
        tr_thresholds = collect_transition_threshold_summary(self.transitions)
        if tr_thresholds:
            entry["transition_threshold_refs"] = tr_thresholds
        return entry

    def to_lock_entry(self, rel_path: str) -> Dict[str, str]:
        return {
            "path": rel_path,
            "version": self.version,
            "sha256": self.spec_sha256,
        }


def _is_scalar(val: Any) -> bool:
    if val is None or isinstance(val, (bool, str, int)):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _is_finite_number(val: Any) -> bool:
    return is_finite_real_number(val)


def _strict_scalar_equal(a: Any, b: Any) -> bool:
    """Equality preserving strict `bool` vs `int` distinction (`True != 1`, `False != 0`)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    return bool(a == b)


def _reject_unknown_schema_keys(mapping: Mapping[str, Any], allowed: frozenset[str], *, ctx: str) -> None:
    unknown = sorted(set(mapping.keys()) - allowed)
    if unknown:
        raise SpecMachineError(f"{ctx}: unknown schema key(s) {unknown}")


def _req_nonempty_str(val: Any, *, ctx: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise SpecMachineError(f"{ctx}: must be a non-empty string")
    return val.strip()


def _req_nonempty_str_list(val: Any, *, ctx: str, allow_empty: bool = False) -> Tuple[str, ...]:
    if not isinstance(val, list):
        raise SpecMachineError(f"{ctx}: must be a list of strings")
    out: List[str] = []
    for idx, item in enumerate(val):
        if not isinstance(item, str) or not item.strip():
            raise SpecMachineError(f"{ctx}[{idx}]: must be a non-empty string, got {item!r}")
        out.append(item.strip())
    if not allow_empty and not out:
        raise SpecMachineError(f"{ctx}: must be a non-empty list")
    return tuple(out)


def _validate_before_checks(raw: Any, *, ctx: str) -> BeforeChecksSpec:
    if raw is None:
        return BeforeChecksSpec()
    if not isinstance(raw, Mapping):
        raise SpecMachineError(f"{ctx}: 'before_checks' must be a mapping")
    _reject_unknown_schema_keys(raw, _ALLOWED_BEFORE_CHECK_KEYS, ctx=f"{ctx}.before_checks")

    actor_role_in = (
        _req_nonempty_str_list(raw["actor_role_in"], ctx=f"{ctx}.before_checks.actor_role_in")
        if "actor_role_in" in raw
        else ()
    )
    fields_non_empty = (
        _req_nonempty_str_list(raw["fields_non_empty"], ctx=f"{ctx}.before_checks.fields_non_empty")
        if "fields_non_empty" in raw
        else ()
    )
    named_guards = (
        _req_nonempty_str_list(raw["named_guards"], ctx=f"{ctx}.before_checks.named_guards")
        if "named_guards" in raw
        else ()
    )

    fields_equal: Dict[str, Any] = {}
    if "fields_equal" in raw:
        fe = raw["fields_equal"]
        if not isinstance(fe, Mapping) or not fe:
            raise SpecMachineError(f"{ctx}.before_checks.fields_equal: must be a non-empty mapping")
        for k, v in fe.items():
            rk = _req_nonempty_str(k, ctx=f"{ctx}.before_checks.fields_equal key")
            if not _is_scalar(v):
                raise SpecMachineError(
                    f"{ctx}.before_checks.fields_equal.{rk}: expected finite scalar value, got {type(v).__name__}"
                )
            fields_equal[rk] = v

    fields_in: Dict[str, Tuple[Any, ...]] = {}
    if "fields_in" in raw:
        fi = raw["fields_in"]
        if not isinstance(fi, Mapping) or not fi:
            raise SpecMachineError(f"{ctx}.before_checks.fields_in: must be a non-empty mapping")
        for k, vals in fi.items():
            rk = _req_nonempty_str(k, ctx=f"{ctx}.before_checks.fields_in key")
            if not isinstance(vals, list) or not vals:
                raise SpecMachineError(f"{ctx}.before_checks.fields_in.{rk}: must be a non-empty list of scalars")
            for vidx, v in enumerate(vals):
                if not _is_scalar(v):
                    raise SpecMachineError(
                        f"{ctx}.before_checks.fields_in.{rk}[{vidx}]: expected finite scalar, got {type(v).__name__}"
                    )
            fields_in[rk] = tuple(vals)

    numeric_bounds: Dict[str, NumericBoundSpec] = {}
    if "numeric_bounds" in raw:
        nb = raw["numeric_bounds"]
        if not isinstance(nb, Mapping) or not nb:
            raise SpecMachineError(f"{ctx}.before_checks.numeric_bounds: must be a non-empty mapping")
        for k, bdef in nb.items():
            rk = _req_nonempty_str(k, ctx=f"{ctx}.before_checks.numeric_bounds key")
            bctx = f"{ctx}.before_checks.numeric_bounds.{rk}"
            if not isinstance(bdef, Mapping) or not bdef:
                raise SpecMachineError(f"{bctx}: must be a non-empty mapping")
            _reject_unknown_schema_keys(bdef, _ALLOWED_NUMERIC_BOUND_KEYS, ctx=bctx)
            parsed_b: Dict[str, Optional[float]] = {}
            for bk in ("min", "max", "exclusive_min", "exclusive_max"):
                if bk in bdef:
                    bv = bdef[bk]
                    if not _is_finite_number(bv):
                        raise SpecMachineError(
                            f"{bctx}.{bk}: must be a finite int/float (booleans forbidden), got {bv!r}"
                        )
                    parsed_b[bk] = float(bv)
                else:
                    parsed_b[bk] = None
            lo_inc = parsed_b["min"]
            hi_inc = parsed_b["max"]
            lo_exc = parsed_b["exclusive_min"]
            hi_exc = parsed_b["exclusive_max"]
            if lo_inc is not None and hi_inc is not None and lo_inc > hi_inc:
                raise SpecMachineError(f"{bctx}: min ({lo_inc}) > max ({hi_inc})")
            if lo_exc is not None and hi_inc is not None and lo_exc >= hi_inc:
                raise SpecMachineError(f"{bctx}: exclusive_min ({lo_exc}) >= max ({hi_inc})")
            if lo_inc is not None and hi_exc is not None and lo_inc >= hi_exc:
                raise SpecMachineError(f"{bctx}: min ({lo_inc}) >= exclusive_max ({hi_exc})")
            if lo_exc is not None and hi_exc is not None and lo_exc >= hi_exc:
                raise SpecMachineError(f"{bctx}: exclusive_min ({lo_exc}) >= exclusive_max ({hi_exc})")
            numeric_bounds[rk] = NumericBoundSpec(
                min_val=lo_inc,
                max_val=hi_inc,
                exclusive_min=lo_exc,
                exclusive_max=hi_exc,
            )

    threshold_refs = (
        _req_nonempty_str_list(raw["threshold_refs"], ctx=f"{ctx}.before_checks.threshold_refs")
        if "threshold_refs" in raw
        else ()
    )
    threshold_guards = (
        validate_before_threshold_guards(raw["threshold_guards"], ctx=f"{ctx}.before_checks")
        if "threshold_guards" in raw
        else {}
    )

    return BeforeChecksSpec(
        actor_role_in=actor_role_in,
        fields_non_empty=fields_non_empty,
        fields_equal=fields_equal,
        fields_in=fields_in,
        numeric_bounds=numeric_bounds,
        named_guards=named_guards,
        threshold_refs=threshold_refs,
        threshold_guards=threshold_guards,
    )


def _validate_after_checks(raw: Any, *, ctx: str, allow_when_state: bool = False) -> AfterChecksSpec:
    if raw is None:
        return AfterChecksSpec()
    if not isinstance(raw, Mapping):
        raise SpecMachineError(f"{ctx}: must be a mapping")
    allowed = _ALLOWED_INVARIANT_KEYS if allow_when_state else _ALLOWED_AFTER_CHECK_KEYS
    _reject_unknown_schema_keys(raw, allowed, ctx=ctx)

    fields_equal: Dict[str, Any] = {}
    if "fields_equal" in raw:
        fe = raw["fields_equal"]
        if not isinstance(fe, Mapping) or not fe:
            raise SpecMachineError(f"{ctx}.fields_equal: must be a non-empty mapping")
        for k, v in fe.items():
            rk = _req_nonempty_str(k, ctx=f"{ctx}.fields_equal key")
            if not _is_scalar(v):
                raise SpecMachineError(f"{ctx}.fields_equal.{rk}: expected finite scalar, got {type(v).__name__}")
            fields_equal[rk] = v

    fields_non_null = (
        _req_nonempty_str_list(raw["fields_non_null"], ctx=f"{ctx}.fields_non_null")
        if "fields_non_null" in raw
        else ()
    )
    fields_null = (
        _req_nonempty_str_list(raw["fields_null"], ctx=f"{ctx}.fields_null")
        if "fields_null" in raw
        else ()
    )
    named_invariants = (
        _req_nonempty_str_list(raw["named_invariants"], ctx=f"{ctx}.named_invariants")
        if "named_invariants" in raw
        else ()
    )

    fields_in: Dict[str, Tuple[Any, ...]] = {}
    if "fields_in" in raw:
        fi = raw["fields_in"]
        if not isinstance(fi, Mapping) or not fi:
            raise SpecMachineError(f"{ctx}.fields_in: must be a non-empty mapping")
        for k, vals in fi.items():
            rk = _req_nonempty_str(k, ctx=f"{ctx}.fields_in key")
            if not isinstance(vals, list) or not vals:
                raise SpecMachineError(f"{ctx}.fields_in.{rk}: must be a non-empty list of scalars")
            for vidx, v in enumerate(vals):
                if not _is_scalar(v):
                    raise SpecMachineError(
                        f"{ctx}.fields_in.{rk}[{vidx}]: expected finite scalar, got {type(v).__name__}"
                    )
            fields_in[rk] = tuple(vals)

    derived_flags_match = True
    if "derived_flags_match" in raw:
        if not isinstance(raw["derived_flags_match"], bool):
            raise SpecMachineError(f"{ctx}.derived_flags_match: must be a boolean")
        derived_flags_match = raw["derived_flags_match"]

    return AfterChecksSpec(
        fields_equal=fields_equal,
        fields_non_null=fields_non_null,
        fields_null=fields_null,
        fields_in=fields_in,
        derived_flags_match=derived_flags_match,
        named_invariants=named_invariants,
    )


def validate_fsm_spec(
    data: Any,
    *,
    source: str = "<fsm>",
    raw_sha256: Optional[str] = None,
) -> FsmSpec:
    """Validate a parsed data-only FSM dictionary against the closed declarative FSM schema."""
    if not isinstance(data, Mapping):
        raise SpecMachineError(f"{source}: top-level FSM document must be a mapping")
    _reject_unknown_schema_keys(data, _ALLOWED_TOP_KEYS, ctx=source)
    missing = [k for k in _REQUIRED_TOP_KEYS if k not in data]
    if missing:
        raise SpecMachineError(f"{source}: missing required top-level key(s) {missing}")

    mid = _req_nonempty_str(data["id"], ctx=f"{source}.id")
    if not _MACHINE_ID_RE.fullmatch(mid):
        raise SpecMachineError(f"{source}.id: invalid machine id {mid!r} (must match {_MACHINE_ID_RE.pattern})")
    version = _req_nonempty_str(data["version"], ctx=f"{source}.version")
    description = _req_nonempty_str(data["description"], ctx=f"{source}.description")

    raw_states = data["states"]
    if not isinstance(raw_states, Mapping) or len(raw_states) < 2:
        raise SpecMachineError(f"{source}.states: must be a mapping with at least 2 states")

    states: Dict[str, StateSpec] = {}
    for raw_sname, raw_sdef in raw_states.items():
        sname = _req_nonempty_str(raw_sname, ctx=f"{source}.states key")
        if sname == "*":
            raise SpecMachineError(f"{source}.states: '*' is reserved for universal preemption and cannot be a state name")
        sctx = f"{source}.states.{sname}"
        sdef = {} if raw_sdef is None else raw_sdef
        if not isinstance(sdef, Mapping):
            raise SpecMachineError(f"{sctx}: state definition must be a mapping")
        _reject_unknown_schema_keys(sdef, _ALLOWED_STATE_KEYS, ctx=sctx)
        terminal = False
        if "terminal" in sdef:
            if not isinstance(sdef["terminal"], bool):
                raise SpecMachineError(f"{sctx}.terminal: must be a boolean")
            terminal = sdef["terminal"]
        sdesc = ""
        if "description" in sdef and sdef["description"] is not None:
            sdesc = _req_nonempty_str(sdef["description"], ctx=f"{sctx}.description")
        derived_flags: Dict[str, Any] = {}
        if "derived_flags" in sdef and sdef["derived_flags"] is not None:
            raw_df = sdef["derived_flags"]
            if not isinstance(raw_df, Mapping):
                raise SpecMachineError(f"{sctx}.derived_flags: must be a mapping")
            for fk, fv in raw_df.items():
                rfk = _req_nonempty_str(fk, ctx=f"{sctx}.derived_flags key")
                if not _is_scalar(fv):
                    raise SpecMachineError(
                        f"{sctx}.derived_flags.{rfk}: expected bool/str/int/float/null, got {type(fv).__name__}"
                    )
                derived_flags[rfk] = fv
        states[sname] = StateSpec(
            name=sname,
            terminal=terminal,
            derived_flags=derived_flags,
            description=sdesc,
        )

    initial_state = _req_nonempty_str(data["initial_state"], ctx=f"{source}.initial_state")
    if initial_state not in states:
        raise SpecMachineError(
            f"{source}.initial_state: {initial_state!r} does not exist in declared states {sorted(states)}"
        )

    events = _req_nonempty_str_list(data["events"], ctx=f"{source}.events")
    if len(set(events)) != len(events):
        seen_ev: Set[str] = set()
        dupes = sorted({e for e in events if e in seen_ev or seen_ev.add(e)})  # type: ignore[func-returns-value]
        raise SpecMachineError(f"{source}.events: duplicate event name(s) {dupes}")
    event_set = set(events)

    raw_transitions = data["transitions"]
    if not isinstance(raw_transitions, list) or not raw_transitions:
        raise SpecMachineError(f"{source}.transitions: must be a non-empty list")

    transitions: List[TransitionSpec] = []
    seen_prio_edges: Set[Tuple[str, str, int]] = set()
    best_by_edge: Dict[Tuple[str, str], TransitionSpec] = {}

    for tidx, raw_tr in enumerate(raw_transitions):
        tctx = f"{source}.transitions[{tidx}]"
        if not isinstance(raw_tr, Mapping):
            raise SpecMachineError(f"{tctx}: transition must be a mapping")
        _reject_unknown_schema_keys(raw_tr, _ALLOWED_TRANSITION_KEYS, ctx=tctx)
        for req_k in ("from", "event", "to"):
            if req_k not in raw_tr:
                raise SpecMachineError(f"{tctx}: missing required key {req_k!r}")

        allow_from_terminal = False
        if "allow_from_terminal" in raw_tr:
            if not isinstance(raw_tr["allow_from_terminal"], bool):
                raise SpecMachineError(f"{tctx}.allow_from_terminal: must be a boolean")
            allow_from_terminal = raw_tr["allow_from_terminal"]

        raw_from = raw_tr["from"]
        is_universal = False
        expanded_from: List[str] = []
        if isinstance(raw_from, str):
            f_str = raw_from.strip()
            if f_str == "*":
                is_universal = True
                expanded_from = [
                    sname
                    for sname in states
                    if allow_from_terminal or not states[sname].terminal
                ]
                if not expanded_from:
                    raise SpecMachineError(
                        f"{tctx}.from: universal '*' matches 0 states (all states are terminal and allow_from_terminal is false)"
                    )
            else:
                if f_str not in states:
                    raise SpecMachineError(f"{tctx}.from: unknown state {f_str!r}")
                if states[f_str].terminal and not allow_from_terminal:
                    raise SpecMachineError(
                        f"{tctx}.from: cannot transition out of terminal state {f_str!r} without allow_from_terminal: true"
                    )
                expanded_from = [f_str]
        elif isinstance(raw_from, list) and raw_from:
            seen_f: Set[str] = set()
            for fidx, item in enumerate(raw_from):
                f_str = _req_nonempty_str(item, ctx=f"{tctx}.from[{fidx}]")
                if f_str == "*":
                    raise SpecMachineError(f"{tctx}.from[{fidx}]: '*' cannot be combined inside a list")
                if f_str not in states:
                    raise SpecMachineError(f"{tctx}.from[{fidx}]: unknown state {f_str!r}")
                if f_str in seen_f:
                    raise SpecMachineError(f"{tctx}.from[{fidx}]: duplicate source state {f_str!r}")
                if states[f_str].terminal and not allow_from_terminal:
                    raise SpecMachineError(
                        f"{tctx}.from[{fidx}]: cannot transition out of terminal state {f_str!r} without allow_from_terminal: true"
                    )
                seen_f.add(f_str)
                expanded_from.append(f_str)
        else:
            raise SpecMachineError(f"{tctx}.from: must be a state name, '*', or non-empty list of state names")

        ev = _req_nonempty_str(raw_tr["event"], ctx=f"{tctx}.event")
        if ev not in event_set:
            raise SpecMachineError(f"{tctx}.event: undeclared event {ev!r}")

        to_state = _req_nonempty_str(raw_tr["to"], ctx=f"{tctx}.to")
        if to_state not in states:
            raise SpecMachineError(f"{tctx}.to: unknown target state {to_state!r}")

        priority = 0
        if "priority" in raw_tr:
            raw_p = raw_tr["priority"]
            if isinstance(raw_p, bool) or not isinstance(raw_p, int):
                raise SpecMachineError(f"{tctx}.priority: must be an integer, got {raw_p!r}")
            priority = raw_p

        tdesc = ""
        if "description" in raw_tr and raw_tr["description"] is not None:
            tdesc = _req_nonempty_str(raw_tr["description"], ctx=f"{tctx}.description")

        before_spec = _validate_before_checks(raw_tr.get("before_checks"), ctx=tctx)
        after_spec = _validate_after_checks(raw_tr.get("after_checks"), ctx=f"{tctx}.after_checks")

        tr_obj = TransitionSpec(
            from_states=tuple(expanded_from),
            event=ev,
            to_state=to_state,
            priority=priority,
            before_checks=before_spec,
            after_checks=after_spec,
            description=tdesc,
            allow_from_terminal=allow_from_terminal,
            is_universal=is_universal,
        )
        transitions.append(tr_obj)

        for src_state in expanded_from:
            prio_key = (src_state, ev, priority)
            if prio_key in seen_prio_edges:
                raise SpecMachineError(
                    f"{tctx}: nondeterministic duplicate transition for ({src_state!r}, {ev!r}) with priority={priority}"
                )
            seen_prio_edges.add(prio_key)
            edge_key = (src_state, ev)
            prev = best_by_edge.get(edge_key)
            if prev is None or priority > prev.priority:
                best_by_edge[edge_key] = tr_obj

    # BFS reachability check from initial_state: fail closed on dead/unreachable states.
    adj: Dict[str, Set[str]] = {sname: set() for sname in states}
    for (src_state, _ev), tr_obj in best_by_edge.items():
        adj[src_state].add(tr_obj.to_state)
    reachable: Set[str] = {initial_state}
    bfs_queue: List[str] = [initial_state]
    while bfs_queue:
        curr_s = bfs_queue.pop(0)
        for nxt_s in sorted(adj.get(curr_s, ())):
            if nxt_s not in reachable:
                reachable.add(nxt_s)
                bfs_queue.append(nxt_s)
    unreachable = sorted(set(states.keys()) - reachable)
    if unreachable:
        raise SpecMachineError(
            f"{source}.states: unreachable state(s) from initial_state {initial_state!r}: {unreachable}"
        )

    invariants: List[GlobalInvariantSpec] = []
    if "invariants" in data and data["invariants"] is not None:
        raw_invs = data["invariants"]
        if not isinstance(raw_invs, list):
            raise SpecMachineError(f"{source}.invariants: must be a list of invariant mappings")
        for iidx, raw_inv in enumerate(raw_invs):
            ictx = f"{source}.invariants[{iidx}]"
            if not isinstance(raw_inv, Mapping):
                raise SpecMachineError(f"{ictx}: invariant must be a mapping")
            if "when_state" not in raw_inv:
                raise SpecMachineError(f"{ictx}: missing required key 'when_state'")
            raw_ws = raw_inv["when_state"]
            if isinstance(raw_ws, str):
                ws_s = raw_ws.strip()
                if ws_s == "*":
                    when_states = tuple(sorted(states.keys()))
                else:
                    if ws_s not in states:
                        raise SpecMachineError(f"{ictx}.when_state: unknown state {ws_s!r}")
                    when_states = (ws_s,)
            elif isinstance(raw_ws, list) and raw_ws:
                ws_list: List[str] = []
                for widx, item in enumerate(raw_ws):
                    ws_s = _req_nonempty_str(item, ctx=f"{ictx}.when_state[{widx}]")
                    if ws_s == "*" or ws_s not in states:
                        raise SpecMachineError(f"{ictx}.when_state[{widx}]: unknown state {ws_s!r}")
                    ws_list.append(ws_s)
                when_states = tuple(dict.fromkeys(ws_list))
            else:
                raise SpecMachineError(
                    f"{ictx}.when_state: must be a state name, '*', or non-empty list of state names"
                )
            idesc = ""
            if "description" in raw_inv and raw_inv["description"] is not None:
                idesc = _req_nonempty_str(raw_inv["description"], ctx=f"{ictx}.description")
            checks = _validate_after_checks(raw_inv, ctx=ictx, allow_when_state=True)
            invariants.append(GlobalInvariantSpec(when_states=when_states, checks=checks, description=idesc))

    cross_repo_contract: Optional[CrossRepoContractSpec] = None
    if "cross_repo_contract" in data and data["cross_repo_contract"] is not None:
        raw_crc = data["cross_repo_contract"]
        if not isinstance(raw_crc, Mapping):
            raise SpecMachineError(f"{source}.cross_repo_contract: must be a mapping")
        _reject_unknown_schema_keys(raw_crc, _ALLOWED_CROSS_REPO_CONTRACT_KEYS, ctx=f"{source}.cross_repo_contract")
        owner: Optional[str] = None
        if "owner" in raw_crc and raw_crc["owner"] is not None:
            owner = _req_nonempty_str(raw_crc["owner"], ctx=f"{source}.cross_repo_contract.owner")
        consumers: Tuple[str, ...] = ()
        if "consumers" in raw_crc and raw_crc["consumers"] is not None:
            consumers = _req_nonempty_str_list(
                raw_crc["consumers"], ctx=f"{source}.cross_repo_contract.consumers", allow_empty=True
            )
        air_gap_safe: Optional[bool] = None
        if "air_gap_safe" in raw_crc and raw_crc["air_gap_safe"] is not None:
            if not isinstance(raw_crc["air_gap_safe"], bool):
                raise SpecMachineError(f"{source}.cross_repo_contract.air_gap_safe: must be a boolean")
            air_gap_safe = raw_crc["air_gap_safe"]
        cross_repo_contract = CrossRepoContractSpec(
            owner=owner,
            consumers=consumers,
            air_gap_safe=air_gap_safe,
        )

    threshold_refs = (
        validate_threshold_refs(data["threshold_refs"], ctx=source) if "threshold_refs" in data else {}
    )
    ordered_boundaries = (
        validate_ordered_boundaries(data["ordered_boundaries"], threshold_refs, ctx=source)
        if "ordered_boundaries" in data
        else ()
    )

    validate_all_transition_threshold_references(transitions, threshold_refs, source=source)

    if raw_sha256 is not None:
        spec_sha = raw_sha256
    else:
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        spec_sha = hashlib.sha256(canonical).hexdigest()

    return FsmSpec(
        id=mid,
        version=version,
        description=description,
        initial_state=initial_state,
        states=states,
        events=events,
        transitions=tuple(transitions),
        invariants=tuple(invariants),
        cross_repo_contract=cross_repo_contract,
        transition_table=best_by_edge,
        spec_sha256=spec_sha,
        source=source,
        threshold_refs=threshold_refs,
        ordered_boundaries=ordered_boundaries,
    )


def load_fsm_spec(path: Path | str, *, source: Optional[str] = None) -> FsmSpec:
    """Read, safely parse, SHA-256 hash, and validate a `*.fsm.yaml` file."""
    fp = Path(path)
    src = source if source is not None else fp.as_posix()
    try:
        raw_bytes = fp.read_bytes()
        text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SpecMachineError(f"{src}: unreadable FSM YAML file: {exc}") from exc
    sha = hashlib.sha256(raw_bytes).hexdigest()
    parsed = parse_safe_yaml(text, source=src)
    return validate_fsm_spec(parsed, source=src, raw_sha256=sha)


# ---------------------------------------------------------------------------
# Pure-stdlib runtime engine (`DeclarativeStateMachine`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TransitionRecord:
    seq: int
    from_state: str
    event: str
    to_state: str
    actor_role: Optional[str]
    reason: str
    derived_flags: Mapping[str, Any]
    context_snapshot: Mapping[str, Any]


def _is_non_empty_value(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, (list, tuple, dict, set, frozenset, bytes, bytearray)):
        return len(val) > 0
    return True


def _invoke_named_predicate(
    fn: Callable[..., Any],
    *,
    state: str,
    ctx: Mapping[str, Any],
    prefer_state_first: bool,
) -> bool:
    """Call a user-supplied guard or invariant predicate with ergonomic 1-arg or 2-arg dispatch."""
    try:
        sig = inspect.signature(fn)
        pos_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        if len(pos_params) == 1 and not has_varargs:
            return bool(fn(ctx))
        if len(pos_params) >= 2 or has_varargs:
            return bool(fn(state, ctx) if prefer_state_first else fn(ctx, state))
    except (TypeError, ValueError):
        pass
    return bool(fn(state, ctx) if prefer_state_first else fn(ctx))


class DeclarativeStateMachine:
    """Atomic, pure-stdlib runtime executor for a validated `FsmSpec`."""

    def __init__(
        self,
        spec: FsmSpec | Mapping[str, Any] | Path | str,
        *,
        initial_state: Optional[str] = None,
        initial_context: Optional[Mapping[str, Any]] = None,
        guards: Optional[Mapping[str, Callable[..., Any]]] = None,
        invariants: Optional[Mapping[str, Callable[..., Any]]] = None,
        thresholds: Optional[Mapping[str, Any]] = None,
        max_history: int = 256,
    ) -> None:
        if isinstance(spec, FsmSpec):
            fsm = spec
        elif isinstance(spec, (Path, str)):
            fsm = load_fsm_spec(spec)
        elif isinstance(spec, Mapping):
            fsm = validate_fsm_spec(spec)
        else:
            raise TypeError(f"Expected FsmSpec, mapping, or path; got {type(spec).__name__}")

        if isinstance(max_history, bool) or not isinstance(max_history, int) or max_history < 0:
            raise ValueError(f"max_history must be an integer >= 0, got {max_history!r}")

        start_state = fsm.initial_state if initial_state is None else initial_state
        if start_state not in fsm.states:
            raise ValueError(f"initial_state {start_state!r} does not exist in FSM {fsm.id!r}")

        self._spec: FsmSpec = fsm
        self._state: str = start_state
        self._context: Dict[str, Any] = copy.deepcopy(dict(initial_context)) if initial_context else {}
        self._guards: Dict[str, Callable[..., Any]] = dict(guards) if guards else {}
        self._invariants: Dict[str, Callable[..., Any]] = dict(invariants) if invariants else {}
        self._thresholds: Dict[str, Any] = copy.deepcopy(dict(thresholds)) if thresholds else {}
        if self._thresholds:
            t_errs = validate_runtime_thresholds(self._thresholds, fsm.ordered_boundaries)
            if t_errs:
                raise ValueError(f"FSM {fsm.id!r} invalid thresholds: " + "; ".join(t_errs))
        self._max_history: int = max_history
        self._transition_seq: int = 0
        self._history: List[TransitionRecord] = []

    @property
    def spec(self) -> FsmSpec:
        return self._spec

    @property
    def state(self) -> str:
        return self._state

    @property
    def context(self) -> Dict[str, Any]:
        return copy.deepcopy(self._context)

    @property
    def derived_flags(self) -> Dict[str, Any]:
        return copy.deepcopy(dict(self._spec.states[self._state].derived_flags))

    def derived_flag(self, name: str) -> Any:
        flags = self._spec.states[self._state].derived_flags
        if name not in flags:
            raise KeyError(f"Derived flag {name!r} is not declared on state {self._state!r} of {self._spec.id!r}")
        return copy.deepcopy(flags[name])

    @property
    def transition_seq(self) -> int:
        return self._transition_seq

    @property
    def history(self) -> Tuple[TransitionRecord, ...]:
        return tuple(self._history)

    @property
    def is_terminal(self) -> bool:
        return self._spec.states[self._state].terminal

    @property
    def spec_sha256(self) -> str:
        return self._spec.spec_sha256

    def _evaluate_before_checks(
        self,
        checks: BeforeChecksSpec,
        *,
        candidate_ctx: Mapping[str, Any],
        actor_role: Optional[str],
        actor_roles: Optional[Iterable[str]],
    ) -> List[str]:
        failures: List[str] = []

        if checks.actor_role_in:
            roles: Set[str] = set()
            if isinstance(actor_role, str) and actor_role.strip():
                roles.add(actor_role.strip())
            if actor_roles is not None:
                for r in actor_roles:
                    if isinstance(r, str) and r.strip():
                        roles.add(r.strip())
            ctx_role = candidate_ctx.get("actor_role")
            if isinstance(ctx_role, str) and ctx_role.strip():
                roles.add(ctx_role.strip())
            ctx_roles = candidate_ctx.get("actor_roles")
            if isinstance(ctx_roles, (list, tuple, set, frozenset)):
                for r in ctx_roles:
                    if isinstance(r, str) and r.strip():
                        roles.add(r.strip())
            if not (roles & set(checks.actor_role_in)):
                failures.append(
                    f"actor_role_in failed: actor roles {sorted(roles)} intersect none of {list(checks.actor_role_in)}"
                )

        for field_name in checks.fields_non_empty:
            if not _is_non_empty_value(candidate_ctx.get(field_name)):
                failures.append(f"fields_non_empty failed: {field_name!r} is missing or empty")

        for field_name, expected in checks.fields_equal.items():
            if field_name not in candidate_ctx or not _strict_scalar_equal(candidate_ctx[field_name], expected):
                failures.append(
                    f"fields_equal failed: {field_name!r} expected {expected!r}, got {candidate_ctx.get(field_name)!r}"
                )

        for field_name, allowed_vals in checks.fields_in.items():
            if field_name not in candidate_ctx or not any(
                _strict_scalar_equal(candidate_ctx[field_name], av) for av in allowed_vals
            ):
                failures.append(
                    f"fields_in failed: {field_name!r}={candidate_ctx.get(field_name)!r} not in {list(allowed_vals)}"
                )

        for field_name, bspec in checks.numeric_bounds.items():
            val = candidate_ctx.get(field_name)
            if not _is_finite_number(val):
                failures.append(
                    f"numeric_bounds failed: {field_name!r} must be a finite int/float (got {val!r})"
                )
                continue
            fval = float(val)
            if bspec.min_val is not None and fval < bspec.min_val:
                failures.append(f"numeric_bounds failed: {field_name!r}={fval} < min {bspec.min_val}")
            if bspec.max_val is not None and fval > bspec.max_val:
                failures.append(f"numeric_bounds failed: {field_name!r}={fval} > max {bspec.max_val}")
            if bspec.exclusive_min is not None and fval <= bspec.exclusive_min:
                failures.append(
                    f"numeric_bounds failed: {field_name!r}={fval} <= exclusive_min {bspec.exclusive_min}"
                )
            if bspec.exclusive_max is not None and fval >= bspec.exclusive_max:
                failures.append(
                    f"numeric_bounds failed: {field_name!r}={fval} >= exclusive_max {bspec.exclusive_max}"
                )

        if checks.threshold_guards or (
            isinstance(candidate_ctx.get("thresholds"), Mapping) and self._spec.ordered_boundaries
        ):
            eff_thresholds: Dict[str, Any] = dict(self._thresholds)
            ctx_thresholds = candidate_ctx.get("thresholds")
            if isinstance(ctx_thresholds, Mapping):
                eff_thresholds.update(ctx_thresholds)
            failures.extend(
                evaluate_threshold_guards(
                    checks.threshold_guards,
                    candidate_ctx=candidate_ctx,
                    thresholds=eff_thresholds,
                    ordered_boundaries=self._spec.ordered_boundaries,
                )
            )

        for gname in checks.named_guards:
            fn = self._guards.get(gname)
            if fn is None:
                failures.append(f"named_guards failed: guard {gname!r} is unbound")
                continue
            try:
                guard_ctx = MappingProxyType(copy.deepcopy(dict(candidate_ctx)))
                ok = _invoke_named_predicate(fn, state=self._state, ctx=guard_ctx, prefer_state_first=False)
            except Exception as exc:  # rule0-ok: fail closed if guard callback raises
                failures.append(f"named_guards failed: guard {gname!r} raised {type(exc).__name__}: {exc}")
                continue
            if not ok:
                failures.append(f"named_guards failed: guard {gname!r} returned False")

        return failures

    def _evaluate_after_checks(
        self,
        checks: AfterChecksSpec,
        *,
        candidate_state: str,
        candidate_ctx: Mapping[str, Any],
        candidate_derived_flags: Mapping[str, Any],
    ) -> List[str]:
        failures: List[str] = []
        declared_flags = self._spec.states[candidate_state].derived_flags

        for field_name, expected in checks.fields_equal.items():
            if field_name not in candidate_ctx or not _strict_scalar_equal(candidate_ctx[field_name], expected):
                failures.append(
                    f"fields_equal failed: {field_name!r} expected {expected!r}, got {candidate_ctx.get(field_name)!r}"
                )

        for field_name in checks.fields_non_null:
            if field_name not in candidate_ctx or candidate_ctx[field_name] is None:
                failures.append(f"fields_non_null failed: {field_name!r} is None or missing")

        for field_name in checks.fields_null:
            if candidate_ctx.get(field_name) is not None:
                failures.append(
                    f"fields_null failed: {field_name!r} expected None, got {candidate_ctx.get(field_name)!r}"
                )

        for field_name, allowed_vals in checks.fields_in.items():
            if field_name not in candidate_ctx or not any(
                _strict_scalar_equal(candidate_ctx[field_name], av) for av in allowed_vals
            ):
                failures.append(
                    f"fields_in failed: {field_name!r}={candidate_ctx.get(field_name)!r} not in {list(allowed_vals)}"
                )

        if checks.derived_flags_match:
            for fk, expected_fv in declared_flags.items():
                if fk not in candidate_derived_flags or not _strict_scalar_equal(candidate_derived_flags[fk], expected_fv):
                    failures.append(
                        f"derived_flags_match failed: flag {fk!r} expected {expected_fv!r}, "
                        f"got {candidate_derived_flags.get(fk)!r}"
                    )
                if fk in candidate_ctx and not _strict_scalar_equal(candidate_ctx[fk], expected_fv):
                    failures.append(
                        f"derived_flags_match failed: context key {fk!r}={candidate_ctx[fk]!r} "
                        f"contradicts declared state flag {expected_fv!r}"
                    )
            ctx_df = candidate_ctx.get("derived_flags")
            if isinstance(ctx_df, Mapping):
                for fk, expected_fv in declared_flags.items():
                    if fk in ctx_df and not _strict_scalar_equal(ctx_df[fk], expected_fv):
                        failures.append(
                            f"derived_flags_match failed: context.derived_flags[{fk!r}]={ctx_df[fk]!r} "
                            f"contradicts declared state flag {expected_fv!r}"
                        )

        for iname in checks.named_invariants:
            fn = self._invariants.get(iname)
            if fn is None:
                failures.append(f"named_invariants failed: invariant {iname!r} is unbound")
                continue
            try:
                inv_ctx = MappingProxyType(copy.deepcopy(dict(candidate_ctx)))
                ok = _invoke_named_predicate(fn, state=candidate_state, ctx=inv_ctx, prefer_state_first=True)
            except Exception as exc:  # rule0-ok: fail closed and roll back if invariant raises
                failures.append(f"named_invariants failed: invariant {iname!r} raised {type(exc).__name__}: {exc}")
                continue
            if not ok:
                failures.append(f"named_invariants failed: invariant {iname!r} returned False")

        return failures

    def transition(
        self,
        event: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
        actor_role: Optional[str] = None,
        actor_roles: Optional[Iterable[str]] = None,
        updates: Optional[Mapping[str, Any]] = None,
        reason: str = "",
    ) -> TransitionRecord:
        """Execute an atomic 4-step transition (lookup -> before_checks -> apply copy -> after_checks/commit)."""
        # Step 1: Deterministic transition table lookup (zero mutation on miss).
        tr = self._spec.transition_table.get((self._state, event))
        if tr is None:
            raise InvalidTransitionError(
                f"FSM {self._spec.id!r}: undeclared transition ({self._state!r}, {event!r})"
            )

        # Step 2: Evaluate ALL before_checks against merged candidate context (zero mutation on failure).
        candidate_ctx: Dict[str, Any] = copy.deepcopy(self._context)
        if context:
            for k, v in context.items():
                candidate_ctx[k] = copy.deepcopy(v)
        if updates:
            for k, v in updates.items():
                candidate_ctx[k] = copy.deepcopy(v)

        before_failures = self._evaluate_before_checks(
            tr.before_checks,
            candidate_ctx=candidate_ctx,
            actor_role=actor_role,
            actor_roles=actor_roles,
        )
        if before_failures:
            raise BeforeCheckError(
                f"FSM {self._spec.id!r} ({self._state!r} --{event!r}--> {tr.to_state!r}): "
                + "; ".join(before_failures)
            )

        # Step 3: Apply state & context updates strictly on copies first.
        candidate_state = tr.to_state
        candidate_flags = copy.deepcopy(dict(self._spec.states[candidate_state].derived_flags))

        # Step 4: Evaluate transition after_checks + all matching global invariants; roll back on any failure.
        after_failures = self._evaluate_after_checks(
            tr.after_checks,
            candidate_state=candidate_state,
            candidate_ctx=candidate_ctx,
            candidate_derived_flags=candidate_flags,
        )
        for inv in self._spec.invariants:
            if candidate_state in inv.when_states:
                after_failures.extend(
                    self._evaluate_after_checks(
                        inv.checks,
                        candidate_state=candidate_state,
                        candidate_ctx=candidate_ctx,
                        candidate_derived_flags=candidate_flags,
                    )
                )
        if after_failures:
            raise AfterInvariantError(
                f"FSM {self._spec.id!r} ({self._state!r} --{event!r}--> {candidate_state!r}) rolled back: "
                + "; ".join(after_failures)
            )

        # Atomic commit!
        prev_state = self._state
        self._state = candidate_state
        self._context = candidate_ctx
        self._transition_seq += 1
        eff_role = actor_role
        if eff_role is None and isinstance(candidate_ctx.get("actor_role"), str):
            eff_role = candidate_ctx["actor_role"]
        record = TransitionRecord(
            seq=self._transition_seq,
            from_state=prev_state,
            event=event,
            to_state=candidate_state,
            actor_role=eff_role,
            reason=str(reason or ""),
            derived_flags=copy.deepcopy(candidate_flags),
            context_snapshot=copy.deepcopy(candidate_ctx),
        )
        if self._max_history > 0:
            self._history.append(record)
            if len(self._history) > self._max_history:
                self._history = self._history[-self._max_history :]
        return record


# ---------------------------------------------------------------------------
# Exhaustive Conformance Verification Helper
# ---------------------------------------------------------------------------


def _call_machine_factory(
    factory: Callable[..., DeclarativeStateMachine],
    state: str,
    initial_context: Optional[Mapping[str, Any]] = None,
) -> DeclarativeStateMachine:
    try:
        sig = inspect.signature(factory)
        pos_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        if len(pos_params) >= 2 or has_varargs:
            return factory(state, initial_context)
        if len(pos_params) == 1:
            return factory(state)
    except (TypeError, ValueError):
        pass
    return factory(state, initial_context)


def verify_fsm_spec_conformance(
    spec: FsmSpec | Mapping[str, Any] | Path | str,
    *,
    factory: Callable[..., DeclarativeStateMachine],
    legal_cases: Sequence[Mapping[str, Any]],
    before_negative_cases: Sequence[Mapping[str, Any]] = (),
    after_negative_cases: Sequence[Mapping[str, Any]] = (),
) -> Dict[str, Any]:
    """Exhaustively verify legal edges, 100% of undeclared `(state, event)` pairs, and before/after negative cases."""
    fsm = (
        spec
        if isinstance(spec, FsmSpec)
        else (load_fsm_spec(spec) if isinstance(spec, (Path, str)) else validate_fsm_spec(spec))
    )

    # 1. Exercise all legal cases and assert 100% coverage of declared `(from_state, event)` edges.
    covered_edges: Set[Tuple[str, str]] = set()
    for idx, case in enumerate(legal_cases):
        from_state = str(case["from_state"])
        event = str(case["event"])
        edge = (from_state, event)
        if edge not in fsm.transition_table:
            raise AssertionError(f"legal_cases[{idx}]: edge {edge!r} is not declared in FSM {fsm.id!r}")
        expected_to = str(case.get("expected_to") or fsm.transition_table[edge].to_state)
        sm = _call_machine_factory(factory, from_state, case.get("initial_context"))
        if sm.state != from_state:
            raise AssertionError(
                f"legal_cases[{idx}]: factory returned state {sm.state!r}, expected {from_state!r}"
            )
        rec = sm.transition(
            event,
            context=case.get("context"),
            actor_role=case.get("actor_role"),
            actor_roles=case.get("actor_roles"),
            updates=case.get("updates"),
            reason=str(case.get("reason") or ""),
        )
        if rec.to_state != expected_to or sm.state != expected_to:
            raise AssertionError(
                f"legal_cases[{idx}]: ({from_state!r}, {event!r}) landed in {sm.state!r}, expected {expected_to!r}"
            )
        expected_flags = dict(fsm.states[expected_to].derived_flags)
        if sm.derived_flags != expected_flags:
            raise AssertionError(
                f"legal_cases[{idx}]: derived_flags mismatch for {expected_to!r}: "
                f"{sm.derived_flags!r} != {expected_flags!r}"
            )
        if sm.transition_seq != 1:
            raise AssertionError(f"legal_cases[{idx}]: expected transition_seq == 1, got {sm.transition_seq}")
        covered_edges.add(edge)

    declared_edges = set(fsm.transition_table.keys())
    uncovered = sorted(declared_edges - covered_edges)
    if uncovered:
        raise AssertionError(
            f"FSM {fsm.id!r} conformance incomplete: {len(uncovered)} declared edge(s) not covered by legal_cases: {uncovered}"
        )

    # 2. Automatically probe 100% of undeclared `(state, event)` pairs and assert zero mutation.
    all_pairs = {(s, e) for s in fsm.states for e in fsm.events}
    undeclared_pairs = sorted(all_pairs - declared_edges)
    for s, e in undeclared_pairs:
        sm = _call_machine_factory(factory, s, None)
        before = (sm.state, sm.context, sm.transition_seq, sm.history)
        try:
            sm.transition(e)
        except InvalidTransitionError:
            pass
        else:
            raise AssertionError(
                f"FSM {fsm.id!r}: undeclared pair ({s!r}, {e!r}) did NOT raise InvalidTransitionError"
            )
        after = (sm.state, sm.context, sm.transition_seq, sm.history)
        if before != after:
            raise AssertionError(f"FSM {fsm.id!r}: undeclared pair ({s!r}, {e!r}) mutated machine state/context")

    # 3. Verify every negative `before_checks` case raises `BeforeCheckError` with zero mutation.
    for idx, case in enumerate(before_negative_cases):
        from_state = str(case["from_state"])
        event = str(case["event"])
        sm = _call_machine_factory(factory, from_state, case.get("initial_context"))
        before = (sm.state, sm.context, sm.transition_seq, sm.history)
        try:
            sm.transition(
                event,
                context=case.get("context"),
                actor_role=case.get("actor_role"),
                actor_roles=case.get("actor_roles"),
                updates=case.get("updates"),
                reason=str(case.get("reason") or ""),
            )
        except BeforeCheckError as exc:
            substr = case.get("expected_error_substring")
            if substr and str(substr) not in str(exc):
                raise AssertionError(
                    f"before_negative_cases[{idx}]: error {str(exc)!r} missing expected substring {substr!r}"
                ) from exc
        else:
            raise AssertionError(
                f"before_negative_cases[{idx}]: ({from_state!r}, {event!r}) did NOT raise BeforeCheckError"
            )
        after = (sm.state, sm.context, sm.transition_seq, sm.history)
        if before != after:
            raise AssertionError(
                f"before_negative_cases[{idx}]: ({from_state!r}, {event!r}) mutated machine state/context"
            )

    # 4. Verify every negative `after_checks` case raises `AfterInvariantError` and rolls back cleanly.
    for idx, case in enumerate(after_negative_cases):
        from_state = str(case["from_state"])
        event = str(case["event"])
        sm = _call_machine_factory(factory, from_state, case.get("initial_context"))
        before = (sm.state, sm.context, sm.transition_seq, sm.history)
        try:
            sm.transition(
                event,
                context=case.get("context"),
                actor_role=case.get("actor_role"),
                actor_roles=case.get("actor_roles"),
                updates=case.get("updates"),
                reason=str(case.get("reason") or ""),
            )
        except AfterInvariantError as exc:
            substr = case.get("expected_error_substring")
            if substr and str(substr) not in str(exc):
                raise AssertionError(
                    f"after_negative_cases[{idx}]: error {str(exc)!r} missing expected substring {substr!r}"
                ) from exc
        else:
            raise AssertionError(
                f"after_negative_cases[{idx}]: ({from_state!r}, {event!r}) did NOT raise AfterInvariantError"
            )
        after = (sm.state, sm.context, sm.transition_seq, sm.history)
        if before != after:
            raise AssertionError(
                f"after_negative_cases[{idx}]: ({from_state!r}, {event!r}) failed to roll back state/context"
            )

    return {
        "ok": True,
        "machine_id": fsm.id,
        "spec_sha256": fsm.spec_sha256,
        "legal_edges_verified": len(declared_edges),
        "undeclared_pairs_rejected": len(undeclared_pairs),
        "before_negative_verified": len(before_negative_cases),
        "after_negative_verified": len(after_negative_cases),
    }


# ---------------------------------------------------------------------------
# SDID spec/machines/*.fsm.yaml validator, lock checker & CLI
# ---------------------------------------------------------------------------


def validate_machines(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
    *,
    repo_role: str = "standalone",
) -> Dict[str, Dict[str, Any]]:
    """Validate optional `spec/machines/*.fsm.yaml` files and standalone lockfile SHA-256 parity."""
    validated: Dict[str, Dict[str, Any]] = {}
    machines_dir = spec_path / "machines"
    if machines_dir.exists() or machines_dir.is_symlink():
        try:
            resolved_dir, _ = ensure_path_inside_root(machines_dir, repo_root, source=f"{spec_rel}/machines")
        except SpecGuardError as exc:
            errors.append(f"[SpecMachineInvalid] {exc}")
            resolved_dir = None  # type: ignore[assignment]
        if resolved_dir is not None:
            if not resolved_dir.is_dir():
                errors.append(f"[SpecMachineInvalid] {spec_rel}/machines must be a directory")
            else:
                for fsm_file in sorted(resolved_dir.glob("*.fsm.yaml")):
                    try:
                        resolved_fsm, rel = ensure_path_inside_root(
                            fsm_file, repo_root, source=f"{spec_rel}/machines/{fsm_file.name}"
                        )
                        fsm_spec = load_fsm_spec(resolved_fsm, source=rel)
                    except SpecGuardError as exc:
                        errors.append(f"[SpecMachineInvalid] {exc}")
                        continue
                    if fsm_spec.id in validated:
                        errors.append(
                            f"[SpecMachineInvalid] {rel}: duplicate state machine id {fsm_spec.id!r} "
                            f"(already defined in {validated[fsm_spec.id]['path']})"
                        )
                        continue
                    validated[fsm_spec.id] = fsm_spec.to_index_dict(rel)

    # Always inspect standalone `spec/base_spec.lock.json` for non-abstract repos (even if `spec/machines/` was deleted).
    if repo_role != "abstract":
        direct_lock = spec_path / "base_spec.lock.json"
        if direct_lock.exists() or direct_lock.is_symlink():
            lock_rel = f"{spec_rel}/base_spec.lock.json"
            try:
                resolved_lock, _ = ensure_path_inside_root(direct_lock, repo_root, source=lock_rel)
                if resolved_lock.is_file():
                    lock_obj = load_json_object(resolved_lock, source=lock_rel)
                    if "machines" in lock_obj and lock_obj["machines"] is not None:
                        lock_machines = lock_obj["machines"]
                        if not isinstance(lock_machines, Mapping):
                            errors.append(
                                f"[SpecMachineLockMismatch] {lock_rel}: 'machines' must be a JSON object"
                            )
                        else:
                            check_locked_machines_match(
                                lock_machines,
                                validated,
                                source=lock_rel,
                                errors=errors,
                                required_ids=lock_machines.keys(),
                            )
            except SpecGuardError as exc:
                errors.append(f"[SpecMachineLockMismatch] {exc}")

    return validated


def check_locked_machines_match(
    lock_machines: Mapping[str, Any],
    local_machines: Mapping[str, Mapping[str, Any]],
    *,
    source: str,
    errors: List[str],
    required_ids: Optional[Iterable[str]] = None,
) -> None:
    """Enforce exact SHA-256 match between locked base machines and local `spec/machines/*.fsm.yaml`."""
    req_set = set(required_ids or ())
    for mid, lentry in sorted(lock_machines.items()):
        if not isinstance(lentry, Mapping):
            continue
        expected_sha = str(lentry.get("sha256") or "").strip()
        if not _HEX64_RE.fullmatch(expected_sha):
            errors.append(
                f"[SpecMachineLockMismatch] {source}: locked machine {mid!r} has invalid sha256 {expected_sha!r}"
            )
            continue
        if mid in local_machines:
            actual_sha = str(local_machines[mid].get("sha256") or "").strip()
            if actual_sha != expected_sha:
                errors.append(
                    f"[SpecMachineLockMismatch] {source}: local machine {mid!r} "
                    f"({local_machines[mid].get('path')}) sha256={actual_sha[:12]}... "
                    f"does not match locked sha256={expected_sha[:12]}..."
                )
        elif mid in req_set:
            errors.append(
                f"[SpecMachineLockMismatch] {source}: required locked machine {mid!r} is missing from spec/machines/"
            )


def audit_machines_and_locks(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    spec_dir: Optional[str] = None,
) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    """Validate `spec/machines/*.fsm.yaml` plus any pinned specialization machine SHA-256 locks."""
    root = Path(repo_root).resolve()
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="sdid machines")
    except SpecGuardError as exc:
        return {}, [f"[SpecMachineInvalid] {exc}"]
    if not spec_path.is_dir():
        return {}, [f"[SpecMachineInvalid] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    repo_role = "standalone"
    sg_path = spec_path / "architecture" / "system_graph.json"
    if sg_path.is_file():
        try:
            sg_obj = load_json_object(sg_path, source=f"{spec_rel}/architecture/system_graph.json")
            repo_role = str(sg_obj.get("repo_role") or "standalone")
        except SpecGuardError:
            pass
    machines = validate_machines(spec_path, root, spec_rel, errors, repo_role=repo_role)
    if (spec_path / "specializations").is_dir():
        from sdid._spec_specialization import audit_specialization_machine_locks

        audit_specialization_machine_locks(spec_path, root, spec_rel, machines, errors)
    return machines, errors


def main(argv: Optional[Sequence[str]] = None) -> int:
    from sdid._spec_machines_product import run_machines_cli

    return run_machines_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
