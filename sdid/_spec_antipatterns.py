"""Layer-3 structural anti-pattern detectors and monotonic brownfield ratchet (#128).

Detects five high-signal single-instance unpatterned-code smells via pure-stdlib Python AST
analysis, links every finding to its canonical Tier-A Intent Card ID in
`BUILTIN_PATTERN_CATALOG`, and enforces one-way downward ratcheting against
`.agents/sdid_antipattern_ratchet.json`.

Pure Python standard library; owned by `spec_engine` (`sdid/_spec_*.py`).
Zero third-party dependencies and zero consumer-repository hardcoding.
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_patterns import BUILTIN_PATTERN_CATALOG, match_pattern_glob
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    load_json_object,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, strip_leading_dot_slash

DEFAULT_ANTIPATTERN_RATCHET_RELPATH = ".agents/sdid_antipattern_ratchet.json"

SMELL_RECOMMENDED_PATTERNS: Mapping[str, str] = {
    "flag-web": "state-machine",
    "raw-dict-soup": "snapshot-dto",
    "discriminant-switch": "multi-backend",
    "mixed-io-domain": "multi-backend",
    "temporal-coupling": "state-machine",
}

ANTIPATTERN_SMELL_IDS: Tuple[str, ...] = tuple(SMELL_RECOMMENDED_PATTERNS.keys())

_PURE_DOMAIN_TIERS: FrozenSet[str] = frozenset({"core", "domain"})
_IO_BOUNDARY_ARCHETYPES: FrozenSet[str] = frozenset(
    {"ast-guard", "offline-sync", "multi-backend", "io-boundary"}
)

_PY_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)

_PHASE_PREFIXES: Tuple[str, ...] = (
    "is_",
    "has_",
    "was_",
    "did_",
    "in_",
    "should_",
    "needs_",
    "can_",
)
_PHASE_SUFFIXES: Tuple[str, ...] = (
    "_ready",
    "_pending",
    "_started",
    "_active",
    "_failed",
    "_enabled",
    "_disabled",
    "_running",
    "_closed",
    "_done",
    "_complete",
    "_completed",
    "_initialized",
    "_connected",
    "_disconnected",
    "_stopped",
    "_paused",
    "_loading",
    "_loaded",
    "_dirty",
    "_cancelled",
    "_canceled",
    "_aborted",
    "_locked",
    "_armed",
    "_synced",
    "_flushed",
    "_open",
    "_finished",
    "_retrying",
    "_healthy",
    "_degraded",
    "_busy",
    "_idle",
)
_PHASE_EXACT: FrozenSet[str] = frozenset(
    {
        "ready",
        "pending",
        "started",
        "active",
        "failed",
        "enabled",
        "disabled",
        "running",
        "closed",
        "done",
        "complete",
        "completed",
        "initialized",
        "connected",
        "disconnected",
        "stopped",
        "paused",
        "loading",
        "loaded",
        "dirty",
        "cancelled",
        "canceled",
        "aborted",
        "locked",
        "armed",
        "synced",
        "finished",
        "busy",
        "idle",
    }
)

_UNTYPED_DICT_BASES: FrozenSet[str] = frozenset({"dict", "Dict", "Mapping", "MutableMapping"})
_UNTYPED_VAL_NAMES: FrozenSet[str] = frozenset({"Any", "object"})
_DICT_ACCESS_METHODS: FrozenSet[str] = frozenset({"get", "pop", "setdefault"})

# Concrete I/O module prefixes -> I/O family label (excludes pure urllib.parse).
_CONCRETE_IO_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("socket.", "network"),
    ("subprocess.", "subprocess"),
    ("sqlite3.", "database"),
    ("urllib.request.", "network"),
    ("http.client.", "network"),
    ("requests.", "network"),
    ("httpx.", "network"),
    ("aiohttp.", "network"),
)
_CONCRETE_IO_EXACT: Mapping[str, str] = {
    "urllib.urlopen": "network",
    "os.system": "subprocess",
    "os.popen": "subprocess",
}


def _require_pos_int(val: Any, name: str, *, minimum: int = 1) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {val!r}")
    return val


@dataclass(frozen=True)
class AntipatternThresholds:
    """Configurable fail-closed thresholds for Layer-3 structural anti-pattern detectors (#128)."""

    flag_web_min_attrs: int = 4
    flag_web_min_mutated_attrs: int = 2
    raw_dict_min_keys: int = 5
    raw_dict_min_functions: int = 2
    discriminant_min_arms: int = 3
    discriminant_min_functions: int = 2
    discriminant_min_shared_arms: int = 2
    temporal_min_attrs: int = 2
    temporal_min_guard_methods: int = 2

    def __post_init__(self) -> None:
        _require_pos_int(self.flag_web_min_attrs, "flag_web_min_attrs", minimum=2)
        _require_pos_int(self.flag_web_min_mutated_attrs, "flag_web_min_mutated_attrs", minimum=1)
        _require_pos_int(self.raw_dict_min_keys, "raw_dict_min_keys", minimum=2)
        _require_pos_int(self.raw_dict_min_functions, "raw_dict_min_functions", minimum=2)
        _require_pos_int(self.discriminant_min_arms, "discriminant_min_arms", minimum=2)
        _require_pos_int(self.discriminant_min_functions, "discriminant_min_functions", minimum=2)
        _require_pos_int(self.discriminant_min_shared_arms, "discriminant_min_shared_arms", minimum=1)
        _require_pos_int(self.temporal_min_attrs, "temporal_min_attrs", minimum=1)
        _require_pos_int(self.temporal_min_guard_methods, "temporal_min_guard_methods", minimum=1)


def _is_test_path(rel_posix: str) -> bool:
    norm = strip_leading_dot_slash(rel_posix)
    parts = [p for p in norm.split("/") if p]
    if any(p in ("tests", "test", "__tests__") for p in parts[:-1]):
        return True
    fname = parts[-1] if parts else ""
    return fname.startswith("test_") or fname.endswith("_test.py")


def iter_antipattern_python_files(root: Path, cfg: ProjectConfig) -> List[Tuple[Path, str]]:
    root_res = Path(root).resolve()
    skip_dirs = set(
        getattr(cfg.rule0, "skip_dirs", ())
        or (".git", "__pycache__", ".venv", "target", "node_modules")
    )
    skip_dirs.update({".git", "__pycache__", "target", ".venv", "node_modules"})

    configured_dirs = list(getattr(cfg.rule0, "strict_src_dirs", ()) or ()) + list(
        getattr(cfg.rule0, "scan_dirs", ()) or ()
    )
    scan_roots: List[Path] = []
    if configured_dirs:
        for raw_dir in configured_dirs:
            raw_cand = root_res / raw_dir
            if raw_cand.is_symlink():
                continue
            cand = raw_cand.resolve()
            if cand.exists() and cand.is_relative_to(root_res) and cand not in scan_roots:
                scan_roots.append(cand)
    else:
        scan_roots = [root_res]

    seen: Set[Path] = set()
    out: List[Tuple[Path, str]] = []
    for base in scan_roots:
        if base.is_file():
            if base.suffix == ".py" and base not in seen:
                rel = base.relative_to(root_res).as_posix()
                if not _is_test_path(rel):
                    seen.add(base)
                    out.append((base, rel))
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames if d not in skip_dirs and not (Path(dirpath) / d).is_symlink()
            )
            for fname in sorted(filenames):
                fp = Path(dirpath) / fname
                if fp.suffix == ".py" and not fp.is_symlink() and fp not in seen:
                    rel = fp.relative_to(root_res).as_posix()
                    if not _is_test_path(rel):
                        seen.add(fp)
                        out.append((fp, rel))
    return sorted(out, key=lambda pair: pair[1])


def _has_header_rule0_ok(lines: Sequence[str]) -> bool:
    return any(ln.lstrip().startswith("#") and _PY_RULE0_OK_RE.search(ln) for ln in lines[:5])


def _has_line_rule0_ok(lines: Sequence[str], lineno: int) -> bool:
    for ln in (lineno, lineno - 1):
        if 1 <= ln <= len(lines) and _PY_RULE0_OK_RE.search(lines[ln - 1]):
            return True
    return False


def _node_has_rule0_ok(lines: Sequence[str], node: ast.AST) -> bool:
    lineno = int(getattr(node, "lineno", 0) or 0)
    if lineno <= 0:
        return False
    if _has_line_rule0_ok(lines, lineno):
        return True
    for dec in getattr(node, "decorator_list", ()) or ():
        dec_ln = int(getattr(dec, "lineno", 0) or 0)
        if dec_ln > 0 and _has_line_rule0_ok(lines, dec_ln):
            return True
    return False


def _dotted_name(expr: ast.AST) -> Optional[str]:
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


def _make_finding(
    *,
    smell_id: str,
    file: str,
    line: int,
    end_line: int,
    symbol: str,
    metric: Dict[str, Any],
    summary: str,
) -> Dict[str, Any]:
    pattern_id = SMELL_RECOMMENDED_PATTERNS[smell_id]
    if pattern_id not in BUILTIN_PATTERN_CATALOG:
        raise ValueError(f"Unknown recommended pattern id {pattern_id!r} for smell {smell_id!r}")
    return {
        "layer": "layer3_antipattern",
        "smell_id": smell_id,
        "recommended_pattern_id": pattern_id,
        "file": file,
        "line": int(line),
        "end_line": max(int(line), int(end_line)),
        "symbol": symbol,
        "metric": metric,
        "summary": summary,
        "message": f"[Antipattern:{smell_id}] {file}:{line} ({symbol}) -> {pattern_id}: {summary}",
    }


def _iter_non_nested_nodes(stmts: Sequence[ast.AST], *, skip_nested_defs: bool) -> List[ast.AST]:
    """Walk AST nodes inside `stmts` without descending into nested classes (and optionally nested defs)."""
    out: List[ast.AST] = []
    stack: List[ast.AST] = list(reversed(stmts))
    while stack:
        node = stack.pop()
        if isinstance(node, ast.ClassDef):
            continue
        if skip_nested_defs and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        out.append(node)
        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            stack.append(child)
    return out


# ---------------------------------------------------------------------------
# Detector 1: Boolean flag-webs (`flag-web` -> `state-machine`)
# ---------------------------------------------------------------------------


def _is_dataclass(cls_node: ast.ClassDef) -> bool:
    for dec in cls_node.decorator_list:
        if isinstance(dec, ast.Call):
            fname = _dotted_name(dec.func) or ""
        else:
            fname = _dotted_name(dec) or ""
        if fname == "dataclass" or fname.endswith(".dataclass"):
            return True
    return False


def _is_frozen_dataclass(cls_node: ast.ClassDef) -> bool:
    for dec in cls_node.decorator_list:
        if isinstance(dec, ast.Call):
            fname = _dotted_name(dec.func) or ""
            if fname == "dataclass" or fname.endswith(".dataclass"):
                for kw in dec.keywords:
                    if (
                        kw.arg == "frozen"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        return True
    return False


def _is_phase_flag_name(attr_name: str) -> bool:
    bare = attr_name.lstrip("_")
    if not bare:
        return False
    lower = bare.lower()
    if lower in _PHASE_EXACT:
        return True
    if any(lower.startswith(pref) for pref in _PHASE_PREFIXES):
        return True
    return any(lower.endswith(suf) for suf in _PHASE_SUFFIXES)


def _is_bool_annotation(ann: Optional[ast.AST]) -> bool:
    if ann is None:
        return False
    if isinstance(ann, ast.Name) and ann.id == "bool":
        return True
    if isinstance(ann, ast.Constant) and ann.value == "bool":
        return True
    return False


def _is_bool_value_expr(expr: Optional[ast.AST]) -> bool:
    if expr is None:
        return False
    if isinstance(expr, ast.Constant) and isinstance(expr.value, bool):
        return True
    if isinstance(expr, (ast.BoolOp, ast.Compare)):
        return True
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "bool":
        return True
    return False


def _method_self_name(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Optional[str]:
    for dec in fn.decorator_list:
        dname = _dotted_name(dec) or ""
        if dname in ("staticmethod", "classmethod") or dname.endswith((".staticmethod", ".classmethod")):
            return None
    pos = list(fn.args.posonlyargs) + list(fn.args.args)
    if not pos:
        return None
    return pos[0].arg


def _self_attr_target(target: ast.AST, self_name: str) -> Optional[str]:
    if (
        isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id == self_name
    ):
        return target.attr
    return None


def _iter_self_attr_value_pairs(
    target: ast.AST,
    value: Optional[ast.AST],
    self_name: str,
) -> List[Tuple[str, Optional[ast.AST]]]:
    """Extract `(attr_name, rhs_expr)` pairs from simple or tuple/list unpacked `self.*` assignments."""
    attr = _self_attr_target(target, self_name)
    if attr is not None:
        return [(attr, value)]
    if isinstance(target, (ast.Tuple, ast.List)):
        val_elts: Optional[Sequence[ast.AST]] = (
            value.elts if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts) else None
        )
        pairs: List[Tuple[str, Optional[ast.AST]]] = []
        for idx, elt in enumerate(target.elts):
            sub_val = val_elts[idx] if val_elts is not None else None
            pairs.extend(_iter_self_attr_value_pairs(elt, sub_val, self_name))
        return pairs
    return []


def _detect_flag_webs(
    tree: ast.Module,
    rel: str,
    lines: Sequence[str],
    thresholds: AntipatternThresholds,
) -> List[Dict[str, Any]]:
    if _has_header_rule0_ok(lines):
        return []
    findings: List[Dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        if _is_frozen_dataclass(node) or _node_has_rule0_ok(lines, node):
            continue

        class_bool_phase: Set[str] = set()
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                if _is_phase_flag_name(stmt.target.id) and (
                    _is_bool_annotation(stmt.annotation) or _is_bool_value_expr(stmt.value)
                ):
                    class_bool_phase.add(stmt.target.id)
            elif isinstance(stmt, ast.Assign) and _is_bool_value_expr(stmt.value):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name) and _is_phase_flag_name(tgt.id):
                        class_bool_phase.add(tgt.id)

        phase_bool_attrs: Set[str] = set(class_bool_phase)
        mutated_outside_init: Set[str] = set()
        mutating_methods_by_attr: Dict[str, Set[str]] = {}

        for stmt in node.body:
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            self_name = _method_self_name(stmt)
            if not self_name:
                continue
            is_init = stmt.name in ("__init__", "__post_init__")
            for sub in _iter_non_nested_nodes(stmt.body, skip_nested_defs=False):
                if isinstance(sub, ast.Assign):
                    for tgt in sub.targets:
                        for attr, rhs in _iter_self_attr_value_pairs(tgt, sub.value, self_name):
                            if _is_phase_flag_name(attr):
                                if _is_bool_value_expr(rhs):
                                    phase_bool_attrs.add(attr)
                                if not is_init:
                                    mutated_outside_init.add(attr)
                                    mutating_methods_by_attr.setdefault(attr, set()).add(stmt.name)
                elif isinstance(sub, ast.AnnAssign):
                    attr = _self_attr_target(sub.target, self_name)
                    if attr and _is_phase_flag_name(attr):
                        if _is_bool_annotation(sub.annotation) or _is_bool_value_expr(sub.value):
                            phase_bool_attrs.add(attr)
                        if not is_init and sub.value is not None:
                            mutated_outside_init.add(attr)
                            mutating_methods_by_attr.setdefault(attr, set()).add(stmt.name)
                elif isinstance(sub, ast.AugAssign) and isinstance(
                    sub.op, (ast.BitOr, ast.BitAnd, ast.BitXor)
                ):
                    attr = _self_attr_target(sub.target, self_name)
                    if attr and _is_phase_flag_name(attr):
                        if _is_bool_value_expr(sub.value):
                            phase_bool_attrs.add(attr)
                        if not is_init:
                            mutated_outside_init.add(attr)
                            mutating_methods_by_attr.setdefault(attr, set()).add(stmt.name)

        mutated_bool_phase = phase_bool_attrs & mutated_outside_init
        mutating_methods: Set[str] = set()
        for attr in mutated_bool_phase:
            mutating_methods.update(mutating_methods_by_attr.get(attr, ()))
        if (
            len(phase_bool_attrs) >= thresholds.flag_web_min_attrs
            and len(mutated_bool_phase) >= thresholds.flag_web_min_mutated_attrs
            and mutating_methods
        ):
            end_ln = int(getattr(node, "end_lineno", None) or node.lineno)
            summary = (
                f"Class {node.name} maintains {len(phase_bool_attrs)} boolean phase flags "
                f"({len(mutated_bool_phase)} mutated across {len(mutating_methods)} method(s)); "
                "replace with explicit FSM (`state-machine`)."
            )
            findings.append(
                _make_finding(
                    smell_id="flag-web",
                    file=rel,
                    line=int(node.lineno),
                    end_line=end_ln,
                    symbol=node.name,
                    metric={
                        "flag_count": len(phase_bool_attrs),
                        "mutated_flag_count": len(mutated_bool_phase),
                        "mutating_method_count": len(mutating_methods),
                        "flags": sorted(phase_bool_attrs),
                        "mutated_flags": sorted(mutated_bool_phase),
                        "mutating_methods": sorted(mutating_methods),
                        "threshold": thresholds.flag_web_min_attrs,
                    },
                    summary=summary,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Detector 2: Raw-dict soup (`raw-dict-soup` -> `snapshot-dto`)
# ---------------------------------------------------------------------------


def _unwrap_optional_annotation(ann: Optional[ast.AST]) -> Optional[ast.AST]:
    if ann is None:
        return None
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str) and ann.value.strip():
        try:
            parsed = ast.parse(ann.value.strip(), mode="eval").body
        except SyntaxError:
            return None
        return _unwrap_optional_annotation(parsed)
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        sides = [ann.left, ann.right]
        non_none = [
            s for s in sides if not (isinstance(s, ast.Constant) and s.value is None)
        ]
        if len(non_none) == 1:
            return _unwrap_optional_annotation(non_none[0])
    if isinstance(ann, ast.Subscript):
        base = _dotted_name(ann.value) or ""
        tail = base.split(".")[-1]
        if tail == "Optional":
            return _unwrap_optional_annotation(ann.slice)
        if tail == "Union" and isinstance(ann.slice, ast.Tuple):
            non_none = [
                e for e in ann.slice.elts if not (isinstance(e, ast.Constant) and e.value is None)
            ]
            if len(non_none) == 1:
                return _unwrap_optional_annotation(non_none[0])
    return ann


def _is_untyped_dict_annotation(ann: Optional[ast.AST]) -> bool:
    unwrapped = _unwrap_optional_annotation(ann)
    if unwrapped is None:
        return False
    if isinstance(unwrapped, (ast.Name, ast.Attribute)):
        dname = _dotted_name(unwrapped) or ""
        return dname.split(".")[-1] in _UNTYPED_DICT_BASES
    if isinstance(unwrapped, ast.Subscript):
        base = _dotted_name(unwrapped.value) or ""
        if base.split(".")[-1] not in _UNTYPED_DICT_BASES:
            return False
        if isinstance(unwrapped.slice, ast.Tuple) and len(unwrapped.slice.elts) == 2:
            val_node = _unwrap_optional_annotation(unwrapped.slice.elts[1])
            val_name = (_dotted_name(val_node) or "").split(".")[-1] if val_node is not None else ""
            return val_name in _UNTYPED_VAL_NAMES
    return False


def _iter_module_functions(
    tree: ast.Module,
) -> List[Tuple[ast.FunctionDef | ast.AsyncFunctionDef, str, bool]]:
    """Return `(fn_node, qualified_symbol, is_public)` for module functions and class methods."""
    out: List[Tuple[ast.FunctionDef | ast.AsyncFunctionDef, str, bool]] = []

    def _visit_body(stmts: Sequence[ast.AST], class_prefix: str, class_public: bool) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                c_pub = class_public and not stmt.name.startswith("_")
                pref = f"{class_prefix}.{stmt.name}" if class_prefix else stmt.name
                _visit_body(stmt.body, pref, c_pub)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sym = f"{class_prefix}.{stmt.name}" if class_prefix else stmt.name
                f_pub = class_public and not stmt.name.startswith("_")
                out.append((stmt, sym, f_pub))

    _visit_body(tree.body, "", True)
    return out


def _extract_dict_literal_str_keys(node: ast.Dict) -> Set[str]:
    keys: Set[str] = set()
    for k in node.keys:
        if isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value:
            keys.add(k.value)
    return keys


@dataclass(frozen=True)
class _DictFnRecord:
    file: str
    line: int
    end_line: int
    symbol: str
    keys: FrozenSet[str]
    has_access: bool
    is_public: bool


def _collect_dict_fn_records(
    tree: ast.Module,
    rel: str,
    lines: Sequence[str],
    thresholds: AntipatternThresholds,
) -> List[_DictFnRecord]:
    if _has_header_rule0_ok(lines):
        return []
    records: List[_DictFnRecord] = []
    for fn, sym, is_pub in _iter_module_functions(tree):
        if _node_has_rule0_ok(lines, fn):
            continue
        all_args = list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs)
        dict_params: Set[str] = {
            a.arg for a in all_args if _is_untyped_dict_annotation(a.annotation)
        }
        returns_dict = _is_untyped_dict_annotation(fn.returns)
        if not dict_params and not returns_dict:
            continue

        body_nodes = _iter_non_nested_nodes(fn.body, skip_nested_defs=True)
        param_keys: Dict[str, Set[str]] = {p: set() for p in dict_params}
        return_keys: Set[str] = set()
        local_dict_keys: Dict[str, Set[str]] = {}
        returned_var_names: Set[str] = set()

        for sub in body_nodes:
            if isinstance(sub, ast.Subscript):
                if (
                    isinstance(sub.value, ast.Name)
                    and isinstance(sub.slice, ast.Constant)
                    and isinstance(sub.slice.value, str)
                    and sub.slice.value
                ):
                    if sub.value.id in param_keys:
                        param_keys[sub.value.id].add(sub.slice.value)
                    elif returns_dict and isinstance(sub.ctx, ast.Store):
                        local_dict_keys.setdefault(sub.value.id, set()).add(sub.slice.value)
            elif isinstance(sub, ast.Call):
                if (
                    isinstance(sub.func, ast.Attribute)
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id in param_keys
                    and sub.func.attr in _DICT_ACCESS_METHODS
                    and sub.args
                    and isinstance(sub.args[0], ast.Constant)
                    and isinstance(sub.args[0].value, str)
                    and sub.args[0].value
                ):
                    param_keys[sub.func.value.id].add(sub.args[0].value)
            elif isinstance(sub, ast.Compare):
                if (
                    isinstance(sub.left, ast.Constant)
                    and isinstance(sub.left.value, str)
                    and sub.left.value
                    and len(sub.ops) == 1
                    and isinstance(sub.ops[0], (ast.In, ast.NotIn))
                    and len(sub.comparators) == 1
                    and isinstance(sub.comparators[0], ast.Name)
                    and sub.comparators[0].id in param_keys
                ):
                    param_keys[sub.comparators[0].id].add(sub.left.value)
            elif returns_dict and isinstance(sub, ast.Assign):
                if isinstance(sub.value, ast.Dict):
                    lit_keys = _extract_dict_literal_str_keys(sub.value)
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            local_dict_keys.setdefault(tgt.id, set()).update(lit_keys)
            elif returns_dict and isinstance(sub, ast.AnnAssign):
                if isinstance(sub.target, ast.Name) and isinstance(sub.value, ast.Dict):
                    local_dict_keys.setdefault(sub.target.id, set()).update(
                        _extract_dict_literal_str_keys(sub.value)
                    )
            elif returns_dict and isinstance(sub, ast.Return) and sub.value is not None:
                if isinstance(sub.value, ast.Dict):
                    return_keys.update(_extract_dict_literal_str_keys(sub.value))
                elif isinstance(sub.value, ast.Name):
                    returned_var_names.add(sub.value.id)

        for vname in returned_var_names:
            return_keys.update(local_dict_keys.get(vname, ()))

        end_ln = int(getattr(fn, "end_lineno", None) or fn.lineno)
        for p in sorted(param_keys):
            pkeys = param_keys[p]
            if len(pkeys) >= thresholds.raw_dict_min_keys:
                records.append(
                    _DictFnRecord(
                        file=rel,
                        line=int(fn.lineno),
                        end_line=end_ln,
                        symbol=sym,
                        keys=frozenset(pkeys),
                        has_access=True,
                        is_public=is_pub,
                    )
                )
        if len(return_keys) >= thresholds.raw_dict_min_keys:
            records.append(
                _DictFnRecord(
                    file=rel,
                    line=int(fn.lineno),
                    end_line=end_ln,
                    symbol=sym,
                    keys=frozenset(return_keys),
                    has_access=False,
                    is_public=is_pub,
                )
            )
    return records


def _cluster_dict_records(
    records: Sequence[_DictFnRecord],
    thresholds: AntipatternThresholds,
    *,
    require_cross_file: bool,
) -> List[List[_DictFnRecord]]:
    n = len(records)
    adj: List[Set[int]] = [set() for _ in range(n)]
    for i in range(n):
        for j in range(i + 1, n):
            if records[i].file == records[j].file and records[i].symbol == records[j].symbol:
                continue
            if require_cross_file and records[i].file == records[j].file:
                continue
            if not (records[i].has_access or records[j].has_access):
                continue
            if len(records[i].keys & records[j].keys) >= thresholds.raw_dict_min_keys:
                adj[i].add(j)
                adj[j].add(i)

    visited: Set[int] = set()
    clusters: List[List[_DictFnRecord]] = []
    for i in range(n):
        if i in visited or not adj[i]:
            continue
        comp_idxs: List[int] = []
        queue = [i]
        visited.add(i)
        while queue:
            cur = queue.pop()
            comp_idxs.append(cur)
            for nxt in sorted(adj[cur]):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        comp = sorted(
            (records[idx] for idx in comp_idxs),
            key=lambda r: (r.file, r.line, r.symbol),
        )
        distinct_fns = {(r.file, r.symbol) for r in comp}
        if len(distinct_fns) >= thresholds.raw_dict_min_functions:
            if not require_cross_file or len({r.file for r in comp}) >= 2:
                clusters.append(comp)
    return clusters


def _shared_keys_in_cluster(cluster: Sequence[_DictFnRecord]) -> List[str]:
    keys_by_fn: Dict[Tuple[str, str], Set[str]] = {}
    for rec in cluster:
        keys_by_fn.setdefault((rec.file, rec.symbol), set()).update(rec.keys)
    counts: Dict[str, int] = {}
    for fn_keys in keys_by_fn.values():
        for k in fn_keys:
            counts[k] = counts.get(k, 0) + 1
    return sorted(k for k, c in counts.items() if c >= 2)


def _detect_raw_dict_soup_all(
    all_records: Sequence[_DictFnRecord],
    thresholds: AntipatternThresholds,
) -> List[Dict[str, Any]]:
    by_file: Dict[str, List[_DictFnRecord]] = {}
    for rec in all_records:
        by_file.setdefault(rec.file, []).append(rec)

    findings: List[Dict[str, Any]] = []
    captured: Set[Tuple[str, int, str]] = set()

    for rel in sorted(by_file):
        file_recs = sorted(by_file[rel], key=lambda r: (r.line, r.symbol))
        for comp in _cluster_dict_records(file_recs, thresholds, require_cross_file=False):
            shared = _shared_keys_in_cluster(comp)
            if len(shared) < thresholds.raw_dict_min_keys:
                continue
            for r in comp:
                captured.add((r.file, r.line, r.symbol))
            anchor = comp[0]
            fn_syms = sorted({r.symbol for r in comp})
            summary = (
                f"{len(fn_syms)} functions in {rel} share {len(shared)} literal string keys on untyped "
                "dict/Mapping payloads; replace with frozen typed DTO (`snapshot-dto`)."
            )
            findings.append(
                _make_finding(
                    smell_id="raw-dict-soup",
                    file=anchor.file,
                    line=anchor.line,
                    end_line=anchor.end_line,
                    symbol=anchor.symbol,
                    metric={
                        "shared_key_count": len(shared),
                        "shared_keys": shared,
                        "function_count": len(fn_syms),
                        "functions": fn_syms,
                        "cross_module": False,
                        "threshold_keys": thresholds.raw_dict_min_keys,
                        "threshold_functions": thresholds.raw_dict_min_functions,
                    },
                    summary=summary,
                )
            )

    remaining_public = [
        r
        for r in sorted(all_records, key=lambda r: (r.file, r.line, r.symbol))
        if r.is_public and (r.file, r.line, r.symbol) not in captured
    ]
    for comp in _cluster_dict_records(remaining_public, thresholds, require_cross_file=True):
        shared = _shared_keys_in_cluster(comp)
        if len(shared) < thresholds.raw_dict_min_keys:
            continue
        anchor = comp[0]
        files = sorted({r.file for r in comp})
        fn_refs = sorted({f"{r.file}:{r.symbol}" for r in comp})
        summary = (
            f"{len(fn_refs)} boundary functions across {len(files)} modules share {len(shared)} literal "
            "string keys on untyped dict/Mapping payloads; replace with frozen typed DTO (`snapshot-dto`)."
        )
        findings.append(
            _make_finding(
                smell_id="raw-dict-soup",
                file=anchor.file,
                line=anchor.line,
                end_line=anchor.end_line,
                symbol=anchor.symbol,
                metric={
                    "shared_key_count": len(shared),
                    "shared_keys": shared,
                    "function_count": len(fn_refs),
                    "functions": fn_refs,
                    "files": files,
                    "cross_module": True,
                    "threshold_keys": thresholds.raw_dict_min_keys,
                    "threshold_functions": thresholds.raw_dict_min_functions,
                },
                summary=summary,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Detector 3: Repeated discriminant switches (`discriminant-switch` -> `multi-backend`)
# ---------------------------------------------------------------------------


def _extract_discriminant_leaf(expr: ast.AST) -> Optional[str]:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        dname = _dotted_name(expr)
        if dname is None:
            return None
        return expr.attr
    if (
        isinstance(expr, ast.Subscript)
        and isinstance(expr.slice, ast.Constant)
        and isinstance(expr.slice.value, str)
        and expr.slice.value
        and _dotted_name(expr.value) is not None
    ):
        return expr.slice.value
    return None


def _extract_arm_literal(expr: ast.AST) -> Optional[str]:
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, bool) or expr.value is None:
            return None
        if isinstance(expr.value, (str, int)):
            return repr(expr.value)
        return None
    if isinstance(expr, ast.Attribute):
        dname = _dotted_name(expr)
        if not dname:
            return None
        root_part = dname.split(".", 1)[0]
        if root_part in ("self", "cls"):
            return None
        if root_part[:1].isupper() or expr.attr.isupper():
            return dname
    return None


def _extract_test_discriminant_arms(test: ast.AST) -> Optional[Tuple[str, Set[str]]]:
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        disc: Optional[str] = None
        arms: Set[str] = set()
        for val in test.values:
            sub = _extract_test_discriminant_arms(val)
            if sub is None:
                return None
            sub_disc, sub_arms = sub
            if disc is None:
                disc = sub_disc
            elif disc != sub_disc:
                return None
            arms.update(sub_arms)
        return (disc, arms) if disc and arms else None

    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return None
    op = test.ops[0]
    left = test.left
    right = test.comparators[0]

    if isinstance(op, (ast.Eq, ast.Is)):
        r_lit = _extract_arm_literal(right)
        l_disc = _extract_discriminant_leaf(left)
        if r_lit is not None and l_disc is not None:
            return l_disc, {r_lit}
        l_lit = _extract_arm_literal(left)
        r_disc = _extract_discriminant_leaf(right)
        if l_lit is not None and r_disc is not None:
            return r_disc, {l_lit}
        return None

    if isinstance(op, ast.In) and isinstance(right, (ast.Tuple, ast.List, ast.Set)):
        l_disc = _extract_discriminant_leaf(left)
        if l_disc is None or not right.elts:
            return None
        arms_in: Set[str] = set()
        for elt in right.elts:
            lit = _extract_arm_literal(elt)
            if lit is None:
                return None
            arms_in.add(lit)
        return l_disc, arms_in
    return None


def _extract_match_pattern_arms(pattern: ast.pattern) -> Optional[Set[str]]:
    if isinstance(pattern, ast.MatchValue):
        lit = _extract_arm_literal(pattern.value)
        return {lit} if lit is not None else None
    if isinstance(pattern, ast.MatchOr):
        out: Set[str] = set()
        for sub in pattern.patterns:
            sub_arms = _extract_match_pattern_arms(sub)
            if sub_arms is None:
                return None
            out.update(sub_arms)
        return out if out else None
    return None


@dataclass(frozen=True)
class _SwitchSite:
    symbol: str
    line: int
    end_line: int
    discriminant: str
    arms: FrozenSet[str]
    arm_count: int


def _detect_discriminant_switches(
    tree: ast.Module,
    rel: str,
    lines: Sequence[str],
    thresholds: AntipatternThresholds,
) -> List[Dict[str, Any]]:
    if _has_header_rule0_ok(lines):
        return []
    sites_by_disc: Dict[str, List[_SwitchSite]] = {}

    for fn, sym, _ in _iter_module_functions(tree):
        if _node_has_rule0_ok(lines, fn):
            continue
        body_nodes = _iter_non_nested_nodes(fn.body, skip_nested_defs=True)
        visited_ifs: Set[int] = set()

        for sub in body_nodes:
            if isinstance(sub, ast.If):
                if id(sub) in visited_ifs:
                    continue
                chain_nodes: List[ast.If] = []
                cur: ast.If = sub
                while True:
                    visited_ifs.add(id(cur))
                    chain_nodes.append(cur)
                    if len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
                        cur = cur.orelse[0]
                    else:
                        break
                if any(_has_line_rule0_ok(lines, int(br.lineno)) for br in chain_nodes):
                    continue
                if len(chain_nodes) < thresholds.discriminant_min_arms:
                    continue
                by_disc: Dict[str, Tuple[int, Set[str]]] = {}
                for br in chain_nodes:
                    extracted = _extract_test_discriminant_arms(br.test)
                    if extracted is None:
                        continue
                    b_disc, b_arms = extracted
                    prev_cnt, prev_arms = by_disc.get(b_disc, (0, set()))
                    prev_arms.update(b_arms)
                    by_disc[b_disc] = (prev_cnt + 1, prev_arms)
                end_ln = int(getattr(sub, "end_lineno", None) or sub.lineno)
                for disc_name, (matched_branches, all_arms) in sorted(by_disc.items()):
                    if (
                        matched_branches >= thresholds.discriminant_min_arms
                        and len(all_arms) >= thresholds.discriminant_min_arms
                    ):
                        sites_by_disc.setdefault(disc_name, []).append(
                            _SwitchSite(
                                symbol=sym,
                                line=int(sub.lineno),
                                end_line=end_ln,
                                discriminant=disc_name,
                                arms=frozenset(all_arms),
                                arm_count=len(all_arms),
                            )
                        )
            elif isinstance(sub, ast.Match):
                if _has_line_rule0_ok(lines, int(sub.lineno)):
                    continue
                disc_name = _extract_discriminant_leaf(sub.subject)
                if disc_name is None:
                    continue
                all_arms = set()
                matched_cases = 0
                for case in sub.cases:
                    c_arms = _extract_match_pattern_arms(case.pattern)
                    if c_arms is not None:
                        matched_cases += 1
                        all_arms.update(c_arms)
                if (
                    matched_cases >= thresholds.discriminant_min_arms
                    and len(all_arms) >= thresholds.discriminant_min_arms
                ):
                    end_ln = int(getattr(sub, "end_lineno", None) or sub.lineno)
                    sites_by_disc.setdefault(disc_name, []).append(
                        _SwitchSite(
                            symbol=sym,
                            line=int(sub.lineno),
                            end_line=end_ln,
                            discriminant=disc_name,
                            arms=frozenset(all_arms),
                            arm_count=len(all_arms),
                        )
                    )

    findings: List[Dict[str, Any]] = []
    for disc_name in sorted(sites_by_disc):
        sites = sorted(sites_by_disc[disc_name], key=lambda s: (s.line, s.symbol))
        n = len(sites)
        adj: List[Set[int]] = [set() for _ in range(n)]
        for i in range(n):
            for j in range(i + 1, n):
                if sites[i].symbol == sites[j].symbol:
                    continue
                if len(sites[i].arms & sites[j].arms) >= thresholds.discriminant_min_shared_arms:
                    adj[i].add(j)
                    adj[j].add(i)

        visited: Set[int] = set()
        for i in range(n):
            if i in visited or not adj[i]:
                continue
            comp_idxs: List[int] = []
            stack = [i]
            visited.add(i)
            while stack:
                cur_i = stack.pop()
                comp_idxs.append(cur_i)
                for nxt in sorted(adj[cur_i]):
                    if nxt not in visited:
                        visited.add(nxt)
                        stack.append(nxt)
            comp = sorted((sites[idx] for idx in comp_idxs), key=lambda s: (s.line, s.symbol))
            distinct_fns = sorted({s.symbol for s in comp})
            if len(distinct_fns) < thresholds.discriminant_min_functions:
                continue
            arm_counts: Dict[str, int] = {}
            for s in comp:
                for a in s.arms:
                    arm_counts[a] = arm_counts.get(a, 0) + 1
            shared_arms = sorted(a for a, c in arm_counts.items() if c >= 2)
            anchor = comp[0]
            summary = (
                f"{len(distinct_fns)} functions branch repeatedly on discriminant `{disc_name}` "
                f"({len(shared_arms)} shared arms); replace with Protocol/Strategy registry (`multi-backend`)."
            )
            findings.append(
                _make_finding(
                    smell_id="discriminant-switch",
                    file=rel,
                    line=anchor.line,
                    end_line=anchor.end_line,
                    symbol=anchor.symbol,
                    metric={
                        "discriminant": disc_name,
                        "function_count": len(distinct_fns),
                        "functions": distinct_fns,
                        "min_arms": min(s.arm_count for s in comp),
                        "max_arms": max(s.arm_count for s in comp),
                        "shared_arms": shared_arms,
                        "threshold_arms": thresholds.discriminant_min_arms,
                        "threshold_functions": thresholds.discriminant_min_functions,
                    },
                    summary=summary,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Detector 4: Mixed I/O in pure domain modules (`mixed-io-domain` -> `multi-backend`)
# ---------------------------------------------------------------------------


def _load_graph_domain_metadata(
    root: Path,
    spec_path: Path,
    spec_rel: str,
) -> Tuple[List[Dict[str, Any]], Set[str]]:
    graph_file = spec_path / "architecture" / "system_graph.json"
    source = f"{spec_rel}/architecture/system_graph.json"
    if not (graph_file.exists() or graph_file.is_symlink()):
        return [], set()
    resolved_graph, source = ensure_path_inside_root(graph_file, root, source=source)
    if not resolved_graph.is_file():
        return [], set()
    payload = load_json_object(resolved_graph, source=source)
    raw_nodes = payload.get("nodes")
    nodes: List[Dict[str, Any]] = []
    if isinstance(raw_nodes, list):
        for item in raw_nodes:
            if isinstance(item, Mapping) and isinstance(item.get("id"), str):
                nodes.append(dict(item))
    gateway_modules: Set[str] = set()
    raw_bases = payload.get("canonical_bases")
    if isinstance(raw_bases, list):
        for base in raw_bases:
            if isinstance(base, Mapping) and isinstance(base.get("module"), str) and base["module"].strip():
                gateway_modules.add(strip_leading_dot_slash(base["module"].strip()))
    return nodes, gateway_modules


def _classify_pure_domain_node(
    rel: str,
    nodes: Sequence[Mapping[str, Any]],
    gateway_modules: Set[str],
) -> Optional[Tuple[str, str]]:
    """Return `(node_id, tier)` if `rel` belongs exclusively to pure core/domain node(s) with no I/O boundary."""
    if not nodes or rel in gateway_modules:
        return None
    matched: List[Mapping[str, Any]] = []
    for node in nodes:
        globs = node.get("module_globs")
        if not isinstance(globs, list):
            continue
        if any(isinstance(g, str) and match_pattern_glob(rel, g) for g in globs):
            matched.append(node)
    if not matched:
        return None
    for node in matched:
        tier = str(node.get("tier") or "").strip().lower()
        if tier not in _PURE_DOMAIN_TIERS:
            return None
        archetypes = node.get("pattern_archetypes")
        if isinstance(archetypes, list):
            for arch in archetypes:
                if isinstance(arch, str) and arch.strip() in _IO_BOUNDARY_ARCHETYPES:
                    return None
    primary = sorted(matched, key=lambda n: str(n.get("id") or ""))[0]
    return str(primary.get("id") or ""), str(primary.get("tier") or "")


def _is_type_checking_if(node: ast.If) -> bool:
    name = _dotted_name(node.test) or ""
    return name == "TYPE_CHECKING" or name.endswith(".TYPE_CHECKING")


def _collect_direct_scope_imports(stmts: Sequence[ast.AST]) -> Dict[str, str]:
    """Collect runtime imports visible in the current lexical scope (skipping `if TYPE_CHECKING:` and nested defs)."""
    aliases: Dict[str, str] = {}

    def _visit(block: Sequence[ast.AST]) -> None:
        for stmt in block:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.If) and _is_type_checking_if(stmt):
                _visit(stmt.orelse)
                continue
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    full = alias.name
                    if alias.asname:
                        aliases[alias.asname] = full
                    else:
                        top = full.split(".", 1)[0]
                        aliases[top] = top
                        aliases[full] = full
            elif isinstance(stmt, ast.ImportFrom):
                if stmt.level == 0 and stmt.module:
                    for alias in stmt.names:
                        if alias.name == "*":
                            continue
                        local = alias.asname or alias.name
                        aliases[local] = f"{stmt.module}.{alias.name}"
            else:
                for attr in ("body", "orelse", "finalbody"):
                    child_stmts = getattr(stmt, attr, None)
                    if isinstance(child_stmts, list):
                        _visit(child_stmts)
                handlers = getattr(stmt, "handlers", None)
                if isinstance(handlers, list):
                    for h in handlers:
                        if isinstance(h, ast.ExceptHandler):
                            _visit(h.body)

    _visit(stmts)
    return aliases


def _collect_fn_param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Set[str]:
    names: Set[str] = {
        a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)
    }
    if fn.args.vararg is not None:
        names.add(fn.args.vararg.arg)
    if fn.args.kwarg is not None:
        names.add(fn.args.kwarg.arg)
    return names


def _collect_target_names(target: ast.AST) -> Set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        out: Set[str] = set()
        for elt in target.elts:
            out.update(_collect_target_names(elt))
        return out
    return set()


def _classify_concrete_io_call(resolved_call: str) -> Optional[str]:
    if resolved_call in _CONCRETE_IO_EXACT:
        return _CONCRETE_IO_EXACT[resolved_call]
    for prefix, family in _CONCRETE_IO_PREFIXES:
        if resolved_call.startswith(prefix):
            return family
    return None


class _MixedIoVisitor(ast.NodeVisitor):
    """Lexically-scoped AST visitor locating direct imported concrete I/O calls."""

    def __init__(
        self,
        rel: str,
        lines: Sequence[str],
        module_aliases: Mapping[str, str],
        node_id: str,
        node_tier: str,
    ) -> None:
        self.rel = rel
        self.lines = lines
        self.scopes: List[Tuple[Dict[str, str], Set[str]]] = [(dict(module_aliases), set())]
        self.node_id = node_id
        self.node_tier = node_tier
        self.symbol_stack: List[str] = []
        self.findings: List[Dict[str, Any]] = []

    def _resolve_in_scopes(self, cname: str) -> Optional[str]:
        parts = cname.split(".")
        root_name = parts[0]
        for aliases, shadowed in reversed(self.scopes):
            for cut in range(len(parts), 0, -1):
                prefix = ".".join(parts[:cut])
                if prefix in aliases:
                    resolved_prefix = aliases[prefix]
                    rest = parts[cut:]
                    return ".".join([resolved_prefix, *rest]) if rest else resolved_prefix
            if root_name in shadowed:
                return None
        return None

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if _node_has_rule0_ok(self.lines, node):
            return
        local_aliases = _collect_direct_scope_imports(node.body)
        shadowed = _collect_fn_param_names(node) - set(local_aliases)
        self.symbol_stack.append(node.name)
        self.scopes.append((local_aliases, shadowed))
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self.scopes.pop()
            self.symbol_stack.pop()

    def visit_If(self, node: ast.If) -> None:
        if _is_type_checking_if(node):
            for stmt in node.orelse:
                self.visit(stmt)
            return
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        if len(self.scopes) > 1:
            aliases, shadowed = self.scopes[-1]
            for tgt in node.targets:
                for name in _collect_target_names(tgt):
                    if name not in aliases:
                        shadowed.add(name)
        for tgt in node.targets:
            self.visit(tgt)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
        if len(self.scopes) > 1 and node.value is not None:
            aliases, shadowed = self.scopes[-1]
            for name in _collect_target_names(node.target):
                if name not in aliases:
                    shadowed.add(name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if _node_has_rule0_ok(self.lines, node):
            return
        class_aliases = _collect_direct_scope_imports(node.body)
        self.symbol_stack.append(node.name)
        self.scopes.append((class_aliases, set()))
        try:
            self.generic_visit(node)
        finally:
            self.scopes.pop()
            self.symbol_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_fn(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_fn(node)

    def visit_Call(self, node: ast.Call) -> None:
        raw_name = _dotted_name(node.func)
        if raw_name and not _has_line_rule0_ok(self.lines, int(node.lineno)):
            resolved = self._resolve_in_scopes(raw_name)
            family = _classify_concrete_io_call(resolved) if resolved is not None else None
            if resolved is not None and family is not None:
                cur_sym = ".".join(self.symbol_stack) if self.symbol_stack else "<module>"
                end_ln = int(getattr(node, "end_lineno", None) or node.lineno)
                summary = (
                    f"Direct concrete {family} I/O call `{resolved}()` inside pure "
                    f"{self.node_tier} node `{self.node_id}`; extract behind a Port/Adapter (`multi-backend`)."
                )
                self.findings.append(
                    _make_finding(
                        smell_id="mixed-io-domain",
                        file=self.rel,
                        line=int(node.lineno),
                        end_line=end_ln,
                        symbol=cur_sym,
                        metric={
                            "call": resolved,
                            "io_family": family,
                            "node_id": self.node_id,
                            "node_tier": self.node_tier,
                        },
                        summary=summary,
                    )
                )
        self.generic_visit(node)


def _detect_mixed_io_domain(
    tree: ast.Module,
    rel: str,
    lines: Sequence[str],
    *,
    domain_node: Optional[Tuple[str, str]],
) -> List[Dict[str, Any]]:
    if domain_node is None or _has_header_rule0_ok(lines):
        return []
    node_id, node_tier = domain_node
    module_aliases = _collect_direct_scope_imports(tree.body)
    visitor = _MixedIoVisitor(rel, lines, module_aliases, node_id, node_tier)
    visitor.visit(tree)
    return visitor.findings


# ---------------------------------------------------------------------------
# Detector 5: Temporal coupling (`temporal-coupling` -> `state-machine`)
# ---------------------------------------------------------------------------


def _is_none_const(expr: Optional[ast.AST]) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is None


def _extract_self_none_guard_attrs(
    expr: ast.AST,
    self_name: str,
    *,
    expect_is_none: bool,
) -> Set[str]:
    out: Set[str] = set()
    if expect_is_none:
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
            for val in expr.values:
                out.update(_extract_self_none_guard_attrs(val, self_name, expect_is_none=True))
            return out
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            attr = _self_attr_target(expr.operand, self_name)
            if attr:
                out.add(attr)
            return out
        if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
            if isinstance(expr.ops[0], ast.Is):
                if _is_none_const(expr.comparators[0]):
                    attr = _self_attr_target(expr.left, self_name)
                    if attr:
                        out.add(attr)
                elif _is_none_const(expr.left):
                    attr = _self_attr_target(expr.comparators[0], self_name)
                    if attr:
                        out.add(attr)
        return out

    # expect_is_none == False (`assert self._x is not None`)
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        for val in expr.values:
            out.update(_extract_self_none_guard_attrs(val, self_name, expect_is_none=False))
        return out
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        if isinstance(expr.ops[0], ast.IsNot):
            if _is_none_const(expr.comparators[0]):
                attr = _self_attr_target(expr.left, self_name)
                if attr:
                    out.add(attr)
            elif _is_none_const(expr.left):
                attr = _self_attr_target(expr.comparators[0], self_name)
                if attr:
                    out.add(attr)
    return out


def _body_raises_unconditionally(stmts: Sequence[ast.AST]) -> bool:
    return any(isinstance(s, ast.Raise) for s in stmts)


def _detect_temporal_coupling(
    tree: ast.Module,
    rel: str,
    lines: Sequence[str],
    thresholds: AntipatternThresholds,
) -> List[Dict[str, Any]]:
    if _has_header_rule0_ok(lines):
        return []
    findings: List[Dict[str, Any]] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        if _is_frozen_dataclass(node) or _node_has_rule0_ok(lines, node):
            continue

        is_dc = _is_dataclass(node)
        class_body_none_attrs: Set[str] = set()
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                if _is_none_const(stmt.value):
                    class_body_none_attrs.add(stmt.target.id)
            elif isinstance(stmt, ast.Assign) and _is_none_const(stmt.value):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        class_body_none_attrs.add(tgt.id)

        none_init_attrs: Set[str] = set() if is_dc else set(class_body_none_attrs)
        mutated_non_none_attrs: Set[str] = set()

        for stmt in node.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == "__init__":
                self_name = _method_self_name(stmt)
                if not self_name:
                    continue
                for sub in _iter_non_nested_nodes(stmt.body, skip_nested_defs=True):
                    if isinstance(sub, ast.Assign):
                        for tgt in sub.targets:
                            for attr, rhs in _iter_self_attr_value_pairs(tgt, sub.value, self_name):
                                if _is_none_const(rhs):
                                    none_init_attrs.add(attr)
                    elif isinstance(sub, ast.AnnAssign) and _is_none_const(sub.value):
                        attr = _self_attr_target(sub.target, self_name)
                        if attr:
                            none_init_attrs.add(attr)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name != "__init__":
                self_name = _method_self_name(stmt)
                if not self_name:
                    continue
                for sub in _iter_non_nested_nodes(stmt.body, skip_nested_defs=True):
                    if isinstance(sub, ast.Assign):
                        for tgt in sub.targets:
                            for attr, rhs in _iter_self_attr_value_pairs(tgt, sub.value, self_name):
                                if rhs is not None and not _is_none_const(rhs):
                                    mutated_non_none_attrs.add(attr)
                    elif isinstance(sub, ast.AnnAssign) and sub.value is not None and not _is_none_const(sub.value):
                        attr = _self_attr_target(sub.target, self_name)
                        if attr:
                            mutated_non_none_attrs.add(attr)

        if is_dc:
            none_init_attrs.update(class_body_none_attrs & mutated_non_none_attrs)

        if len(none_init_attrs) < thresholds.temporal_min_attrs:
            continue

        guarded_attrs: Set[str] = set()
        guarding_methods: Set[str] = set()
        guard_count = 0

        for stmt in node.body:
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if stmt.name == "__init__" or _node_has_rule0_ok(lines, stmt):
                continue
            self_name = _method_self_name(stmt)
            if not self_name:
                continue
            method_hits: Set[str] = set()
            for sub in _iter_non_nested_nodes(stmt.body, skip_nested_defs=True):
                if isinstance(sub, ast.Assert):
                    if _has_line_rule0_ok(lines, int(sub.lineno)):
                        continue
                    hits = _extract_self_none_guard_attrs(
                        sub.test, self_name, expect_is_none=False
                    ) & none_init_attrs
                    if hits:
                        method_hits.update(hits)
                        guard_count += len(hits)
                elif isinstance(sub, ast.If) and _body_raises_unconditionally(sub.body):
                    if _has_line_rule0_ok(lines, int(sub.lineno)):
                        continue
                    hits = _extract_self_none_guard_attrs(
                        sub.test, self_name, expect_is_none=True
                    ) & none_init_attrs
                    if hits:
                        method_hits.update(hits)
                        guard_count += len(hits)
            if method_hits:
                guarded_attrs.update(method_hits)
                guarding_methods.add(stmt.name)

        if (
            len(guarded_attrs) >= thresholds.temporal_min_attrs
            and len(guarding_methods) >= thresholds.temporal_min_guard_methods
        ):
            end_ln = int(getattr(node, "end_lineno", None) or node.lineno)
            summary = (
                f"Class {node.name} initializes {len(none_init_attrs)} attribute(s) to None and guards "
                f"{len(guarded_attrs)} with runtime None checks across {len(guarding_methods)} method(s); "
                "use explicit lifecycle states / Builder-Typestate (`state-machine`)."
            )
            findings.append(
                _make_finding(
                    smell_id="temporal-coupling",
                    file=rel,
                    line=int(node.lineno),
                    end_line=end_ln,
                    symbol=node.name,
                    metric={
                        "none_init_attr_count": len(none_init_attrs),
                        "guarded_attr_count": len(guarded_attrs),
                        "guarding_method_count": len(guarding_methods),
                        "guard_count": guard_count,
                        "guarded_attrs": sorted(guarded_attrs),
                        "guarding_methods": sorted(guarding_methods),
                        "threshold_attrs": thresholds.temporal_min_attrs,
                        "threshold_methods": thresholds.temporal_min_guard_methods,
                    },
                    summary=summary,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Public orchestrator, report builder, and monotonic ratchet
# ---------------------------------------------------------------------------


def audit_antipatterns(
    root: Path,
    cfg: ProjectConfig,
    *,
    spec_dir: Optional[str] = None,
    thresholds: Optional[AntipatternThresholds] = None,
    parse_errors: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Run all 5 deterministic Layer-3 structural anti-pattern detectors across Python sources (#128)."""
    root_res = Path(root).resolve()
    eff_thresholds = thresholds if thresholds is not None else AntipatternThresholds()
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    nodes: List[Dict[str, Any]] = []
    gateway_modules: Set[str] = set()
    spec_path = resolve_inside_root(eff_spec_dir, root_res, field="spec_dir", source="audit_antipatterns")
    if spec_path.is_dir():
        nodes, gateway_modules = _load_graph_domain_metadata(
            root_res, spec_path, spec_path.relative_to(root_res).as_posix()
        )

    findings: List[Dict[str, Any]] = []
    dict_records: List[_DictFnRecord] = []

    for fp, rel in iter_antipattern_python_files(root_res, cfg):
        try:
            src = fp.read_text(encoding="utf-8-sig", errors="replace")
            tree = ast.parse(src, filename=rel)
        except (OSError, SyntaxError) as exc:
            if parse_errors is not None:
                parse_errors.append(f"[AntipatternParseError] {rel}: {exc}")
            continue
        lines = src.splitlines()
        findings.extend(_detect_flag_webs(tree, rel, lines, eff_thresholds))
        dict_records.extend(_collect_dict_fn_records(tree, rel, lines, eff_thresholds))
        findings.extend(_detect_discriminant_switches(tree, rel, lines, eff_thresholds))
        domain_node = _classify_pure_domain_node(rel, nodes, gateway_modules)
        findings.extend(_detect_mixed_io_domain(tree, rel, lines, domain_node=domain_node))
        findings.extend(_detect_temporal_coupling(tree, rel, lines, eff_thresholds))

    findings.extend(_detect_raw_dict_soup_all(dict_records, eff_thresholds))
    return sorted(
        findings,
        key=lambda f: (f["file"], int(f["line"]), f["smell_id"], f["symbol"]),
    )


def build_antipattern_report(
    root: Path,
    cfg: ProjectConfig,
    *,
    spec_dir: Optional[str] = None,
    thresholds: Optional[AntipatternThresholds] = None,
) -> Dict[str, Any]:
    """Build structured Layer-3 anti-pattern report + monotonic ratchet snapshot (#128)."""
    parse_errors: List[str] = []
    findings = audit_antipatterns(
        root,
        cfg,
        spec_dir=spec_dir,
        thresholds=thresholds,
        parse_errors=parse_errors,
    )
    counts_by_file_smell: Dict[str, Dict[str, int]] = {}
    totals_by_smell: Dict[str, int] = {}
    for item in findings:
        rel = str(item["file"])
        sid = str(item["smell_id"])
        file_map = counts_by_file_smell.setdefault(rel, {})
        file_map[sid] = file_map.get(sid, 0) + 1
        totals_by_smell[sid] = totals_by_smell.get(sid, 0) + 1

    sorted_file_smell = {
        rel: dict(sorted(smells.items())) for rel, smells in sorted(counts_by_file_smell.items())
    }
    sorted_totals = dict(sorted(totals_by_smell.items()))
    return {
        "schema_version": "1.0",
        "findings": findings,
        "counts_by_smell": sorted_totals,
        "total_findings": len(findings),
        "parse_errors": parse_errors,
        "ratchet_snapshot": {
            "schema_version": "1.0",
            "counts_by_file_smell": sorted_file_smell,
            "totals_by_smell": sorted_totals,
            "total_findings": len(findings),
        },
    }


def resolve_antipattern_ratchet_path(
    root: Path,
    override: Optional[str] = None,
) -> Path:
    root_res = Path(root).resolve()
    raw = override if override is not None else DEFAULT_ANTIPATTERN_RATCHET_RELPATH
    resolved = resolve_inside_root(str(raw), root_res, field="antipattern_ratchet", source="CLI")
    raw_p = Path(str(raw))
    unres = raw_p if raw_p.is_absolute() else (root_res / raw_p)
    if unres.is_symlink():
        raise SpecGuardError(f"antipattern_ratchet: refusing symlinked ratchet file {raw!r}")
    if resolved == root_res or resolved.is_dir():
        raise SpecGuardError(
            f"antipattern_ratchet: path must be a regular file inside repo root, not a directory: {raw!r}"
        )
    return resolved


def write_antipattern_ratchet_manifest(path: Path, snapshot: Mapping[str, Any]) -> None:
    """Atomically write `.agents/sdid_antipattern_ratchet.json` (`mkstemp` + `os.replace`, `allow_nan=False`)."""
    if path.is_symlink():
        raise SpecGuardError(f"antipattern_ratchet: refusing to overwrite symlink {path}")
    if path.exists() and not path.is_file():
        raise SpecGuardError(f"antipattern_ratchet: refusing to overwrite non-regular path {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(
                json.dumps(snapshot, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
                + "\n"
            )
        os.replace(tmp_path, path)
    except Exception:  # rule0-ok: clean up temp ratchet file before re-raising
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass  # rule0-ok: best-effort cleanup while propagating original error
        raise


def check_antipattern_ratchet(
    ratchet_path: Path,
    report: Mapping[str, Any],
) -> Tuple[List[str], List[str]]:
    """Verify one-way downward burn-down against `.agents/sdid_antipattern_ratchet.json` (#128).

    Returns `(errors, burndown_notices)`. Fails closed if the manifest is missing, symlinked,
    malformed, or if any `(file, smell_id)` finding is newly introduced or increases in count.
    """
    if ratchet_path.is_symlink():
        return [f"[AntipatternRatchetInvalid] Refusing symlinked ratchet manifest: {ratchet_path}"], []
    if not ratchet_path.is_file():
        return [
            f"[AntipatternRatchetMissing] Ratchet manifest not found: {ratchet_path}; "
            "run `sdid spec --audit-antipatterns --write-antipattern-ratchet` to initialize"
        ], []

    try:
        manifest = load_json_object(ratchet_path, source=str(ratchet_path))
    except SpecGuardError as exc:
        return [f"[AntipatternRatchetInvalid] {exc}"], []

    if manifest.get("schema_version") != "1.0":
        return [
            f"[AntipatternRatchetInvalid] Unsupported schema_version: {manifest.get('schema_version')!r}"
        ], []

    raw_counts = manifest.get("counts_by_file_smell")
    if not isinstance(raw_counts, Mapping):
        return [
            "[AntipatternRatchetInvalid] Manifest must define object map 'counts_by_file_smell'"
        ], []

    errors: List[str] = []
    notices: List[str] = []
    valid_smells = set(ANTIPATTERN_SMELL_IDS)

    validated_caps: Dict[str, Dict[str, int]] = {}
    for rel, raw_smells in sorted(raw_counts.items()):
        if not isinstance(rel, str) or not rel.strip():
            errors.append(f"[AntipatternRatchetInvalid] Invalid file key {rel!r} in counts_by_file_smell")
            continue
        if not isinstance(raw_smells, Mapping):
            errors.append(
                f"[AntipatternRatchetInvalid] Invalid smell map for {rel!r} (expected JSON object)"
            )
            continue
        smell_caps: Dict[str, int] = {}
        for sid, cap in sorted(raw_smells.items()):
            if not isinstance(sid, str) or sid not in valid_smells:
                errors.append(
                    f"[AntipatternRatchetInvalid] Unknown smell_id {sid!r} for {rel!r}; "
                    f"allowed={sorted(valid_smells)}"
                )
            elif isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
                errors.append(
                    f"[AntipatternRatchetInvalid] Invalid cap {cap!r} for {rel!r}:{sid}"
                )
            else:
                smell_caps[sid] = cap
        validated_caps[rel] = smell_caps

    if "totals_by_smell" in manifest:
        raw_totals = manifest["totals_by_smell"]
        if not isinstance(raw_totals, Mapping):
            errors.append("[AntipatternRatchetInvalid] 'totals_by_smell' must be a JSON object")
        else:
            for sid, cnt in sorted(raw_totals.items()):
                if not isinstance(sid, str) or sid not in valid_smells:
                    errors.append(f"[AntipatternRatchetInvalid] Unknown smell_id {sid!r} in totals_by_smell")
                elif isinstance(cnt, bool) or not isinstance(cnt, int) or cnt < 0:
                    errors.append(f"[AntipatternRatchetInvalid] Invalid total {cnt!r} for {sid!r}")

    if "total_findings" in manifest:
        raw_total = manifest["total_findings"]
        if isinstance(raw_total, bool) or not isinstance(raw_total, int) or raw_total < 0:
            errors.append(f"[AntipatternRatchetInvalid] Invalid 'total_findings' value {raw_total!r}")

    if errors:
        return errors, []

    live_snap = report.get("ratchet_snapshot") or {}
    live_counts: Mapping[str, Mapping[str, int]] = live_snap.get("counts_by_file_smell") or {}

    for rel, live_smells in sorted(live_counts.items()):
        base_smells = validated_caps.get(rel) or {}
        for sid, live_cnt in sorted(live_smells.items()):
            cap = base_smells.get(sid)
            if cap is None:
                errors.append(
                    f"[AntipatternRatchetRegression] New anti-pattern finding(s) in {rel} "
                    f"({sid}: count={live_cnt}; not in ratchet)"
                )
            elif live_cnt > cap:
                errors.append(
                    f"[AntipatternRatchetRegression] {rel} ({sid}) count grew from {cap} -> {live_cnt} "
                    "(one-way burn-down violated)"
                )
            elif live_cnt < cap:
                notices.append(
                    f"Burn-down progress: {rel} ({sid}) dropped {cap} -> {live_cnt} "
                    "(tighten ratchet manifest)"
                )

    for rel, base_smells in sorted(validated_caps.items()):
        live_smells = live_counts.get(rel) or {}
        for sid, cap in sorted(base_smells.items()):
            if cap > 0 and live_smells.get(sid, 0) == 0:
                notices.append(
                    f"Burn-down complete: {rel} ({sid}) reached 0 findings (remove from ratchet manifest)"
                )

    return errors, notices


# ---------------------------------------------------------------------------
# CLI registration, validation, and dispatch
# ---------------------------------------------------------------------------


def add_antipattern_cli_args(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for Layer-3 structural anti-pattern auditing, hotspots, and monotonic ratcheting (#128, #129)."""
    parser.add_argument(
        "--audit-antipatterns",
        action="store_true",
        help="Run Layer-3 structural anti-pattern detectors across Python sources (enforces monotonic ratchet if manifest exists or --antipattern-ratchet is set) (#128)",
    )
    parser.add_argument(
        "--antipattern-hotspots",
        action="store_true",
        help="Emit ROI-ranked Layer-3 anti-pattern hotspot summaries enriched with Tier-A/Tier-B pattern catalog cards for cold-context looking-for-trouble triage (#129)",
    )
    parser.add_argument(
        "--top",
        dest="antipattern_top",
        type=int,
        default=None,
        metavar="N",
        help="With --antipattern-hotspots or --audit-antipatterns, cap emitted ranked hotspots to the top N highest-ROI items (#129)",
    )
    parser.add_argument(
        "--write-antipattern-ratchet",
        action="store_true",
        help="Atomically write the Layer-3 anti-pattern brownfield ratchet manifest (.agents/sdid_antipattern_ratchet.json)",
    )
    parser.add_argument(
        "--check-antipattern-ratchet",
        action="store_true",
        help="Verify Layer-3 anti-pattern counts against the monotonic ratchet manifest fail-closed (fails if manifest is missing) (#128)",
    )
    parser.add_argument(
        "--antipattern-ratchet",
        type=str,
        default=None,
        metavar="PATH",
        help="Override path to the Layer-3 anti-pattern ratchet JSON manifest (default: .agents/sdid_antipattern_ratchet.json)",
    )


def has_antipattern_cli_action(args: argparse.Namespace) -> bool:
    return bool(
        getattr(args, "audit_antipatterns", False)
        or getattr(args, "antipattern_hotspots", False)
        or getattr(args, "write_antipattern_ratchet", False)
        or getattr(args, "check_antipattern_ratchet", False)
    )


def validate_antipattern_cli_args(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    *,
    has_other_actions: bool = False,
) -> None:
    has_ratchet_action = bool(
        getattr(args, "audit_antipatterns", False)
        or getattr(args, "write_antipattern_ratchet", False)
        or getattr(args, "check_antipattern_ratchet", False)
    )
    has_hotspot_capable = bool(
        getattr(args, "antipattern_hotspots", False) or getattr(args, "audit_antipatterns", False)
    )
    if getattr(args, "antipattern_ratchet", None) is not None and not has_ratchet_action:
        parser.error(
            "--antipattern-ratchet requires --audit-antipatterns, --write-antipattern-ratchet, or --check-antipattern-ratchet"
        )
    top_val = getattr(args, "antipattern_top", None)
    if top_val is not None:
        if not has_hotspot_capable:
            parser.error("--top requires --antipattern-hotspots or --audit-antipatterns")
        if top_val < 1:
            parser.error("--top must be a positive integer >= 1")
    fmt_val = getattr(args, "assurance_format", None)
    has_brief = bool(getattr(args, "export_assurance_brief", False))
    if fmt_val is not None:
        if not (has_brief or has_hotspot_capable):
            parser.error("--format requires --export-assurance-brief, --antipattern-hotspots, or --audit-antipatterns")
        if fmt_val == "markdown" and has_brief:
            parser.error("--export-assurance-brief supports --format md or --format json (not 'markdown')")
        if fmt_val in ("md", "markdown") and getattr(args, "json", False) and has_hotspot_capable:
            parser.error("--format markdown/md cannot be combined with --json")
        if fmt_val == "json" and has_hotspot_capable and (has_other_actions or has_brief) and not getattr(args, "json", False):
            parser.error(
                "--format json cannot be combined with other CLI actions without --json"
            )


def run_antipattern_cli(
    args: argparse.Namespace,
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_spec_dir: Optional[str],
    json_payload: Dict[str, Any],
) -> Tuple[int, List[str]]:
    """Execute `--audit-antipatterns`, `--antipattern-hotspots`, and ratchet CLI flags (#128, #129)."""
    if not has_antipattern_cli_action(args):
        return 0, []

    from sdid._spec_antipattern_hotspots import (
        build_antipattern_hotspots_report,
        render_antipattern_hotspots_markdown,
    )

    do_audit = bool(
        args.audit_antipatterns or args.write_antipattern_ratchet or args.check_antipattern_ratchet
    )
    fmt_arg = getattr(args, "assurance_format", None)
    top_arg = getattr(args, "antipattern_top", None)
    do_hotspots = bool(
        getattr(args, "antipattern_hotspots", False)
        or (args.audit_antipatterns and (fmt_arg is not None or top_arg is not None))
    )

    if do_audit and args.write_antipattern_ratchet and args.check_antipattern_ratchet:
        err_msg = "[AntipatternRatchetInvalid] --write-antipattern-ratchet and --check-antipattern-ratchet are mutually exclusive"
        if args.json:
            json_payload["antipatterns"] = {"ok": False, "errors": [err_msg]}
            if do_hotspots:
                json_payload["antipattern_hotspots"] = {"ok": False, "errors": [err_msg]}
        elif do_hotspots and fmt_arg == "json":
            print(json.dumps({"ok": False, "errors": [err_msg]}, indent=2, ensure_ascii=False, allow_nan=False))
        else:
            print(f"SPEC VIOLATION: {err_msg}")
        return 1, [err_msg]

    root_res = Path(root).resolve()
    ratchet_path: Optional[Path] = None
    if do_audit:
        try:
            ratchet_path = resolve_antipattern_ratchet_path(root_res, override=args.antipattern_ratchet)
        except SpecGuardError as exc:
            err_msg = f"[AntipatternRatchetInvalid] {exc}"
            if args.json:
                json_payload["antipatterns"] = {"ok": False, "errors": [err_msg]}
                if do_hotspots:
                    json_payload["antipattern_hotspots"] = {"ok": False, "errors": [err_msg]}
            elif do_hotspots and fmt_arg == "json":
                print(json.dumps({"ok": False, "errors": [err_msg]}, indent=2, ensure_ascii=False, allow_nan=False))
            else:
                print(f"SPEC VIOLATION: {err_msg}")
            return 1, [err_msg]

    try:
        report = build_antipattern_report(root_res, cfg, spec_dir=eff_spec_dir)
    except SpecGuardError as exc:
        err_msg = f"[AntipatternSpecInvalid] {exc}"
        if args.json:
            if do_audit:
                json_payload["antipatterns"] = {"ok": False, "errors": [err_msg]}
            if do_hotspots:
                json_payload["antipattern_hotspots"] = {"ok": False, "errors": [err_msg]}
        elif do_hotspots and fmt_arg == "json":
            print(json.dumps({"ok": False, "errors": [err_msg]}, indent=2, ensure_ascii=False, allow_nan=False))
        else:
            print(f"SPEC VIOLATION: {err_msg}")
        return 1, [err_msg]

    errors: List[str] = list(report.get("parse_errors") or ())
    notices: List[str] = []
    ratchet_checked = False
    ratchet_rel = ratchet_path.relative_to(root_res).as_posix() if ratchet_path is not None else ""

    if do_audit and ratchet_path is not None:
        if args.write_antipattern_ratchet:
            if not errors:
                try:
                    write_antipattern_ratchet_manifest(ratchet_path, report["ratchet_snapshot"])
                except (SpecGuardError, OSError) as exc:
                    errors.append(f"[AntipatternRatchetInvalid] {exc}")
                else:
                    notices.append(f"Wrote anti-pattern ratchet manifest: {ratchet_rel}")
        else:
            should_check = bool(
                args.check_antipattern_ratchet
                or args.antipattern_ratchet is not None
                or ratchet_path.exists()
            )
            if should_check:
                ratchet_checked = True
                r_errs, r_notices = check_antipattern_ratchet(ratchet_path, report)
                errors.extend(r_errs)
                notices.extend(r_notices)
            elif report["total_findings"] > 0:
                notices.append(
                    f"No ratchet manifest at {ratchet_rel}; run `sdid spec --audit-antipatterns "
                    "--write-antipattern-ratchet` to lock baseline."
                )

    hotspot_report: Optional[Dict[str, Any]] = None
    if do_hotspots:
        try:
            hotspot_report = build_antipattern_hotspots_report(
                root_res,
                cfg,
                spec_dir=eff_spec_dir,
                top=top_arg,
                base_report=report,
            )
        except (SpecGuardError, ValueError) as exc:
            err_msg = f"[AntipatternHotspot] {exc}"
            errors.append(err_msg)
            hotspot_report = {"ok": False, "errors": list(errors), "hotspots": []}
        else:
            for h_err in hotspot_report.get("catalog_errors") or ():
                if h_err not in errors:
                    errors.append(h_err)

    exit_code = 1 if errors else 0
    if args.json:
        if do_audit:
            json_payload["antipatterns"] = {
                "ok": exit_code == 0,
                **report,
                "ratchet_path": ratchet_rel,
                "ratchet_checked": ratchet_checked,
                "errors": errors,
                "notices": notices,
            }
        if do_hotspots and hotspot_report is not None:
            json_payload["antipattern_hotspots"] = {
                **hotspot_report,
                "ok": exit_code == 0,
                "errors": errors,
            }
    elif do_hotspots and hotspot_report is not None:
        if fmt_arg == "json":
            emitted = {**hotspot_report, "ok": exit_code == 0, "errors": errors}
            if do_audit:
                emitted["ratchet_path"] = ratchet_rel
                emitted["ratchet_checked"] = ratchet_checked
                emitted["notices"] = notices
            print(json.dumps(emitted, indent=2, ensure_ascii=False, allow_nan=False))
        else:
            md_payload = {**hotspot_report, "errors": errors}
            print(render_antipattern_hotspots_markdown(md_payload).rstrip())
            for note in notices:
                print(f"NOTE: {note}")
    else:
        counts_s = ", ".join(
            f"{k}={v}" for k, v in sorted((report.get("counts_by_smell") or {}).items())
        ) or "none"
        print(f"Layer-3 Anti-Pattern Audit: total={report['total_findings']} ({counts_s})")
        for item in report["findings"]:
            print(f"  - {item['message']}")
        for note in notices:
            print(f"  NOTE: {note}")
        for err in errors:
            print(f"SPEC VIOLATION: {err}")
    return exit_code, errors
