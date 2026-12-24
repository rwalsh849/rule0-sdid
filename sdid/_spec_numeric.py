"""Opt-in cross-layer numeric `[min, max]` bounds ratchet and SI unit enforcement (`rwalsh849/rule0-sdid#3`).

Pure Python standard library (`0s` startup). Disabled by default (`enforce_numeric_bounds=False`,
`enforce_si_units=False`) so typical web/CRUD repositories experience zero overhead or behavior
changes. Designed for robotics, embedded, hardware-control, medical, industrial, and simulation
repositories requiring fail-closed numeric bounds and explicit SI units across spec layers.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_yaml import SpecGuardError, ensure_path_inside_root, resolve_inside_root
from sdid.config import ProjectConfig

VALID_SI_UNITS: frozenset[str] = frozenset(
    {
        # SI base & coherent derived units
        "m",
        "s",
        "kg",
        "m/s",
        "m/s^2",
        "rad",
        "rad/s",
        "rad/s^2",
        "K",
        "degC",
        "Hz",
        "N",
        "N*m",
        "V",
        "A",
        "W",
        "J",
        "Pa",
        "m^2",
        "m^3",
        "kg/m^3",
        "ohm",
        "F",
        "H",
        "T",
        "lm",
        "lx",
        # Digital / image / signal units
        "px",
        "B",
        "B/s",
        "bps",
        "dB",
        # Explicit dimensionless classes
        "1",
        "count",
        "ratio",
        "%",
        "dimensionless",
        "index",
        "flag",
    }
)

LEGACY_NON_SI_UNITS: frozenset[str] = frozenset(
    {
        "deg",
        "deg/s",
        "ms",
        "us",
        "ns",
        "min",
        "h",
        "km",
        "km/h",
        "cm",
        "mm",
        "Wh",
        "mWh",
        "Ah",
        "mAh",
        "bar",
        "mbar",
        "psi",
        "ft",
        "in",
        "lb",
        "rpm",
    }
)

_BOUND_KEYS: Tuple[str, ...] = ("minimum", "exclusiveMinimum", "maximum", "exclusiveMaximum")
_UNIT_KEYS: Tuple[str, ...] = ("x-si-unit", "unit", "x-si-equivalent")

# High-precision pattern for explicit `param_name = <number>` declarations in spec markdown
# (e.g. `timeout = 0.5`, `max_velocity = 12.0 m/s`) that avoids false positives on prose/versions/dates.
_MD_ASSIGN_RE = re.compile(
    r"(?:`|\b)([a-z][a-z0-9_]{2,})\s*=\s*([+-]?(?:\d+\.\d+|\d+)(?:[eE][+-]?\d+)?)(?:\s*([A-Za-z%/^0-9*]+))?(?:`|\b)"
)
_EXEMPT_MD_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "schema_version",
        "version",
        "status",
        "code",
        "exit_code",
        "port",
        "year",
        "line",
        "lines",
        "step",
        "tier",
        "level",
        "layer",
        "phase",
        "seed",
        "id",
        "pr",
        "issue",
    }
)
_UNIT_EXEMPT_MARKER_RE = re.compile(r"\bsdid-unit-ok\b|\brule0-ok\s*:", re.IGNORECASE)
_NEG_TEST_SIGNAL_RE = re.compile(
    r"(assertRaises|pytest\.raises|ValueError|TypeError|RangeError|out[_ -]?of[_ -]?range|"
    r"nan|inf|math\.inf|float\(['\"]nan['\"]\)|float\(['\"]inf['\"]\)|bool|negative|below[_ ]?min|above[_ ]?max|reject)",
    re.IGNORECASE,
)


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _schema_is_numeric(node: Mapping[str, Any]) -> bool:
    raw_type = node.get("type")
    if isinstance(raw_type, str):
        return raw_type in ("number", "integer")
    if isinstance(raw_type, list):
        return any(t in ("number", "integer") for t in raw_type)
    return False


def _iter_numeric_schema_nodes(
    schema_obj: Any,
    *,
    pointer: str = "",
) -> List[Tuple[str, Dict[str, Any]]]:
    """Recursively collect `(json_pointer, subschema)` pairs for all numeric schema nodes."""
    found: List[Tuple[str, Dict[str, Any]]] = []
    if not isinstance(schema_obj, dict):
        return found

    if _schema_is_numeric(schema_obj):
        found.append((pointer or "$", schema_obj))

    for map_key in ("properties", "patternProperties", "$defs", "definitions"):
        sub = schema_obj.get(map_key)
        if isinstance(sub, dict):
            for k, v in sorted(sub.items()):
                sub_ptr = f"{pointer}.{map_key}.{k}" if pointer else f"{map_key}.{k}"
                found.extend(_iter_numeric_schema_nodes(v, pointer=sub_ptr))

    items = schema_obj.get("items")
    if isinstance(items, dict):
        sub_ptr = f"{pointer}.items" if pointer else "items"
        found.extend(_iter_numeric_schema_nodes(items, pointer=sub_ptr))
    elif isinstance(items, list):
        for idx, item in enumerate(items):
            sub_ptr = f"{pointer}.items[{idx}]" if pointer else f"items[{idx}]"
            found.extend(_iter_numeric_schema_nodes(item, pointer=sub_ptr))

    for comb_key in ("allOf", "anyOf", "oneOf"):
        comb = schema_obj.get(comb_key)
        if isinstance(comb, list):
            for idx, item in enumerate(comb):
                sub_ptr = f"{pointer}.{comb_key}[{idx}]" if pointer else f"{comb_key}[{idx}]"
                found.extend(_iter_numeric_schema_nodes(item, pointer=sub_ptr))

    return found


def load_numeric_audit_ratchet(
    root: Path,
    ratchet_rel: Optional[str],
    errors: List[str],
) -> Tuple[Set[str], Set[str]]:
    """Load optional brownfield monotonic ratchet allowlists (`bounds_allowlist`, `units_allowlist`)."""
    if not ratchet_rel or not str(ratchet_rel).strip():
        return set(), set()
    try:
        rp = resolve_inside_root(str(ratchet_rel), root, field="spec.numeric_audit_ratchet", source="config")
    except SpecGuardError as exc:
        errors.append(f"[SpecNumericRatchet] {exc}")
        return set(), set()
    if not rp.is_file():
        errors.append(f"[SpecNumericRatchet] Configured ratchet baseline file does not exist: {ratchet_rel!r}")
        return set(), set()
    try:
        data = json.loads(rp.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"[SpecNumericRatchet] Failed parsing ratchet file {ratchet_rel!r}: {exc}")
        return set(), set()
    if not isinstance(data, dict):
        errors.append(f"[SpecNumericRatchet] Ratchet file {ratchet_rel!r} must contain a JSON object")
        return set(), set()

    bounds_allow: Set[str] = set()
    units_allow: Set[str] = set()
    for field_name, target_set in (("bounds_allowlist", bounds_allow), ("units_allowlist", units_allow)):
        raw_list = data.get(field_name, [])
        if not isinstance(raw_list, list) or not all(isinstance(x, str) and x.strip() for x in raw_list):
            errors.append(
                f"[SpecNumericRatchet] {ratchet_rel!r} field {field_name!r} must be a list of non-empty strings"
            )
            continue
        target_set.update(x.strip() for x in raw_list)
    return bounds_allow, units_allow


def _validate_single_numeric_node_bounds(key: str, node: Mapping[str, Any]) -> List[str]:
    # Fixed categorical const/enum values are not configurable ranges
    if "const" in node or "enum" in node:
        return []

    has_min = "minimum" in node
    has_emin = "exclusiveMinimum" in node
    has_max = "maximum" in node
    has_emax = "exclusiveMaximum" in node

    lower_val: Optional[int | float] = None
    lower_excl = False
    if has_min:
        if not _is_finite_number(node["minimum"]):
            return [f"[SpecNumericBounds] {key}: 'minimum' must be a finite non-boolean number, got {node['minimum']!r}"]
        lower_val = node["minimum"]
    if has_emin:
        if not _is_finite_number(node["exclusiveMinimum"]):
            return [
                f"[SpecNumericBounds] {key}: 'exclusiveMinimum' must be a finite non-boolean number, "
                f"got {node['exclusiveMinimum']!r}"
            ]
        ex_low = node["exclusiveMinimum"]
        if lower_val is None or ex_low > lower_val or (ex_low == lower_val and not lower_excl):
            lower_val = ex_low
            lower_excl = True

    upper_val: Optional[int | float] = None
    upper_excl = False
    if has_max:
        if not _is_finite_number(node["maximum"]):
            return [f"[SpecNumericBounds] {key}: 'maximum' must be a finite non-boolean number, got {node['maximum']!r}"]
        upper_val = node["maximum"]
    if has_emax:
        if not _is_finite_number(node["exclusiveMaximum"]):
            return [
                f"[SpecNumericBounds] {key}: 'exclusiveMaximum' must be a finite non-boolean number, "
                f"got {node['exclusiveMaximum']!r}"
            ]
        ex_high = node["exclusiveMaximum"]
        if upper_val is None or ex_high < upper_val or (ex_high == upper_val and not upper_excl):
            upper_val = ex_high
            upper_excl = True

    if lower_val is None or upper_val is None:
        missing = []
        if lower_val is None:
            missing.append("minimum/exclusiveMinimum")
        if upper_val is None:
            missing.append("maximum/exclusiveMaximum")
        return [
            f"[SpecNumericBounds] {key}: numeric schema property must define finite [min, max] bounds "
            f"(missing {', '.join(missing)})"
        ]

    if lower_val > upper_val or ((lower_excl or upper_excl) and lower_val >= upper_val):
        return [
            f"[SpecNumericBounds] {key}: invalid numeric bounds lower={lower_val} (exclusive={lower_excl}) "
            f"vs upper={upper_val} (exclusive={upper_excl})"
        ]
    return []


def _validate_single_numeric_node_unit(key: str, node: Mapping[str, Any]) -> List[str]:
    raw_unit = node.get("x-si-unit") if "x-si-unit" in node else node.get("unit")
    if not isinstance(raw_unit, str) or not raw_unit.strip():
        return [
            f"[SpecSIUnit] {key}: numeric schema property is missing explicit SI unit metadata "
            "('x-si-unit' or 'unit')"
        ]
    unit = raw_unit.strip()
    if unit in VALID_SI_UNITS:
        return []
    if unit in LEGACY_NON_SI_UNITS:
        equiv = node.get("x-si-equivalent")
        if isinstance(equiv, str) and equiv.strip() in VALID_SI_UNITS:
            return []
        return [
            f"[SpecSIUnit] {key}: legacy non-SI unit {unit!r} requires explicit 'x-si-equivalent' "
            f"from curated SI allowlist (e.g. 'rad', 's', 'J')"
        ]
    return [
        f"[SpecSIUnit] {key}: unrecognized unit {unit!r}; must be in curated SI/dimensionless allowlist "
        "(or a legacy wire unit paired with 'x-si-equivalent')"
    ]


def audit_schema_numeric_bounds_and_units(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    cfg: ProjectConfig,
    errors: List[str],
    *,
    enforce_bounds: Optional[bool] = None,
    enforce_units: Optional[bool] = None,
    strict_keys: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Validate Layer-2 JSON schemas for finite `[min, max]` bounds and curated SI units (with optional ratchet)."""
    do_bounds = (
        bool(enforce_bounds)
        if enforce_bounds is not None
        else bool(getattr(cfg.spec, "enforce_numeric_bounds", False))
    )
    do_units = (
        bool(enforce_units)
        if enforce_units is not None
        else bool(getattr(cfg.spec, "enforce_si_units", False))
    )
    if not do_bounds and not do_units:
        return {"checked_schemas": 0, "checked_properties": 0, "ratcheted_keys": []}

    ratchet_rel = getattr(cfg.spec, "numeric_audit_ratchet", None)
    bounds_allow, units_allow = load_numeric_audit_ratchet(repo_root, ratchet_rel, errors)
    unratchetable = strict_keys or set()

    schemas_dir = spec_path / "schemas"
    if not schemas_dir.is_dir():
        return {"checked_schemas": 0, "checked_properties": 0, "ratcheted_keys": []}

    checked_schemas = 0
    checked_props = 0
    ratcheted_hits: List[str] = []

    for schema_file in sorted(schemas_dir.glob("*.schema.json")):
        try:
            resolved_schema, rel = ensure_path_inside_root(
                schema_file, repo_root, source=f"{spec_rel}/schemas/{schema_file.name}"
            )
            obj = json.loads(resolved_schema.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, SpecGuardError) as exc:
            errors.append(
                f"[SpecSchemaNumeric] {spec_rel}/schemas/{schema_file.name}: unreadable or invalid JSON ({exc})"
            )
            continue
        if not isinstance(obj, dict):
            continue
        checked_schemas += 1

        for ptr, node in _iter_numeric_schema_nodes(obj):
            checked_props += 1
            key = f"{rel}#{ptr}"
            if do_bounds:
                b_errs = _validate_single_numeric_node_bounds(key, node)
                if b_errs:
                    if key in bounds_allow and key not in unratchetable:
                        ratcheted_hits.append(f"bounds:{key}")
                    else:
                        errors.extend(b_errs)
            if do_units:
                u_errs = _validate_single_numeric_node_unit(key, node)
                if u_errs:
                    if key in units_allow and key not in unratchetable:
                        ratcheted_hits.append(f"units:{key}")
                    else:
                        errors.extend(u_errs)

    return {
        "checked_schemas": checked_schemas,
        "checked_properties": checked_props,
        "ratcheted_keys": sorted(ratcheted_hits),
    }


def audit_spec_markdown_numeric_units(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    cfg: ProjectConfig,
    errors: List[str],
    *,
    enforce_units: Optional[bool] = None,
) -> int:
    """Audit explicit `param = <number>` threshold literals in `spec/` Markdown docs for SI units."""
    do_units = (
        bool(enforce_units)
        if enforce_units is not None
        else bool(getattr(cfg.spec, "enforce_si_units", False))
    )
    if not do_units:
        return 0

    checked_docs = 0
    doc_globs = (
        ("capabilities", "CAP-*.md"),
        ("decisions", "DEC-*.md"),
        ("contracts", "CONTRACT-*.md"),
    )
    for subdir, pattern in doc_globs:
        folder = spec_path / subdir
        if not folder.is_dir():
            continue
        for fp in sorted(folder.glob(pattern)):
            try:
                resolved_fp, rel = ensure_path_inside_root(fp, repo_root, source=f"{spec_rel}/{subdir}/{fp.name}")
                raw_text = resolved_fp.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError, SpecGuardError):
                continue
            checked_docs += 1

            lines = raw_text.splitlines()
            in_frontmatter = False
            in_fence = False
            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if idx == 1 and stripped == "---":
                    in_frontmatter = True
                    continue
                if in_frontmatter:
                    if stripped == "---":
                        in_frontmatter = False
                    continue
                if stripped.startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence or _UNIT_EXEMPT_MARKER_RE.search(line):
                    continue
                for m in _MD_ASSIGN_RE.finditer(line):
                    param_name, num_str, trailing_unit = m.group(1), m.group(2), m.group(3)
                    if param_name in _EXEMPT_MD_PARAM_NAMES:
                        continue
                    if not trailing_unit:
                        errors.append(
                            f"[SpecLiteralSIUnit] {rel}:{idx}: numeric threshold `{param_name} = {num_str}` "
                            "is missing an explicit SI unit (e.g. 's', 'm/s', 'Hz', 'count', or mark with 'sdid-unit-ok')"
                        )
                    elif trailing_unit not in VALID_SI_UNITS and trailing_unit not in LEGACY_NON_SI_UNITS:
                        errors.append(
                            f"[SpecLiteralSIUnit] {rel}:{idx}: numeric threshold `{param_name} = {num_str} {trailing_unit}` "
                            f"uses unrecognized unit {trailing_unit!r}"
                        )
    return checked_docs


def _extract_schema_numeric_signature(
    schema_text: Optional[str],
    *,
    errors: Optional[List[str]] = None,
    source: str = "schema",
) -> Dict[str, Dict[str, Any]]:
    if not schema_text:
        return {}
    try:
        obj = json.loads(schema_text)
    except (ValueError, json.JSONDecodeError) as exc:
        if errors is not None:
            errors.append(f"[SpecBoundsDrift] {source}: malformed JSON ({exc})")
            return {}
        raise SpecGuardError(f"[SpecBoundsDrift] {source}: malformed JSON ({exc})") from exc
    if not isinstance(obj, dict):
        return {}
    sig: Dict[str, Dict[str, Any]] = {}
    for ptr, node in _iter_numeric_schema_nodes(obj):
        sig[ptr] = {k: node[k] for k in (*_BOUND_KEYS, *_UNIT_KEYS) if k in node}
    return sig


def audit_schema_bounds_api_drift(
    root: Path,
    cfg: ProjectConfig,
    *,
    spec_rel: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    git_show_fn: Any,
    merge_base: str,
    has_valid_ack: bool = False,
) -> List[str]:
    """Flag modified schema `[min, max]` bounds or SI units in `--check-api-drift` unless paired with negative boundary tests."""
    do_bounds = bool(getattr(cfg.spec, "enforce_numeric_bounds", False))
    do_units = bool(getattr(cfg.spec, "enforce_si_units", False))
    if not do_bounds and not do_units:
        return []

    schema_prefix = f"{spec_rel}/schemas/"
    changed_bound_keys: List[Tuple[str, str]] = []
    modified_strict_keys: Set[str] = set()
    violations: List[str] = []

    for status, old_p, new_p in diff_entries:
        if status == "D" or not new_p.startswith(schema_prefix) or not new_p.endswith(".schema.json"):
            continue
        new_text = git_show_fn(root, "HEAD", new_p)
        old_text = git_show_fn(root, merge_base, old_p) if old_p is not None else None
        new_sig = _extract_schema_numeric_signature(new_text, errors=violations, source=f"HEAD:{new_p}")
        old_sig = _extract_schema_numeric_signature(old_text, errors=violations, source=f"{merge_base}:{old_p}")
        for ptr, new_meta in sorted(new_sig.items()):
            old_meta = old_sig.get(ptr)
            if old_meta != new_meta:
                full_key = f"{new_p}#{ptr}"
                modified_strict_keys.add(full_key)
                if old_meta is not None:
                    changed_bound_keys.append((new_p, ptr))

    # Modified or newly added properties cannot hide behind brownfield numeric_audit_ratchet!
    if modified_strict_keys:
        spec_path = (root / spec_rel).resolve()
        audit_schema_numeric_bounds_and_units(
            spec_path,
            root,
            spec_rel,
            cfg,
            violations,
            strict_keys=modified_strict_keys,
        )

    if not changed_bound_keys or has_valid_ack:
        return violations

    test_dirs = tuple(str(d).replace("\\", "/").strip("/") for d in cfg.test_audit.test_dirs if str(d).strip()) or ("tests",)
    touched_tests: List[str] = []
    for status, _old_p, new_p in diff_entries:
        if status == "D":
            continue
        norm = new_p.replace("\\", "/")
        if any(norm == td or norm.startswith(td + "/") for td in test_dirs) and norm.endswith(".py"):
            touched_tests.append(norm)

    if not touched_tests:
        summary = ", ".join(f"{p}#{ptr}" for p, ptr in changed_bound_keys[:4])
        violations.append(
            f"[SpecBoundsDrift] Schema numeric bounds/units changed ({summary}) without updating tests "
            f"under {list(test_dirs)} (add negative boundary tests for out-of-range/NaN/Inf/bool fail-closed checks)"
        )
        return violations

    has_negative_boundary_test = False
    for t_rel in touched_tests:
        t_text = git_show_fn(root, "HEAD", t_rel) or ""
        if _NEG_TEST_SIGNAL_RE.search(t_text):
            has_negative_boundary_test = True
            break

    if not has_negative_boundary_test:
        summary = ", ".join(f"{p}#{ptr}" for p, ptr in changed_bound_keys[:4])
        violations.append(
            f"[SpecBoundsDrift] Schema numeric bounds/units changed ({summary}); modified test(s) {touched_tests} "
            "lack fail-closed negative boundary assertions (assertRaises/ValueError/out-of-range/NaN/Inf/bool)"
        )

    return violations


def _extract_numeric_bounds(node: Mapping[str, Any]) -> Tuple[Optional[int | float], bool, Optional[int | float], bool]:
    lower_val: Optional[int | float] = None
    lower_excl = False
    if "minimum" in node and _is_finite_number(node["minimum"]):
        lower_val = node["minimum"]
    if "exclusiveMinimum" in node and _is_finite_number(node["exclusiveMinimum"]):
        ex_low = node["exclusiveMinimum"]
        if lower_val is None or ex_low > lower_val or (ex_low == lower_val and not lower_excl):
            lower_val = ex_low
            lower_excl = True

    upper_val: Optional[int | float] = None
    upper_excl = False
    if "maximum" in node and _is_finite_number(node["maximum"]):
        upper_val = node["maximum"]
    if "exclusiveMaximum" in node and _is_finite_number(node["exclusiveMaximum"]):
        ex_high = node["exclusiveMaximum"]
        if upper_val is None or ex_high < upper_val or (ex_high == upper_val and not upper_excl):
            upper_val = ex_high
            upper_excl = True
    return lower_val, lower_excl, upper_val, upper_excl


def _resolve_raw_schema_pointer(schema_obj: Mapping[str, Any], pointer: str) -> Optional[Dict[str, Any]]:
    cur: Any = schema_obj
    if not pointer or pointer == "$":
        return cur if isinstance(cur, dict) else None
    for part in pointer.split("."):
        if not isinstance(cur, dict):
            return None
        if "[" in part and part.endswith("]"):
            key, idx_s = part[:-1].split("[", 1)
            seq = cur.get(key)
            if not isinstance(seq, list) or not idx_s.isdigit():
                return None
            idx = int(idx_s)
            if idx >= len(seq):
                return None
            cur = seq[idx]
        else:
            if part not in cur:
                return None
            cur = cur[part]
    return cur if isinstance(cur, dict) else None


def _load_runtime_boundary_schemas(
    repo_root: Path,
    command: Sequence[str],
    errors: List[str],
) -> List[Tuple[str, Optional[str], Dict[str, Any]]]:
    """Execute `spec.runtime_schema_command` and parse exported JSON Schema object(s) fail-closed."""
    cmd = [str(tok) for tok in command if str(tok).strip()]
    if not cmd:
        return []
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
            timeout=60.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        errors.append(f"[SpecBoundaryNumericBounds] runtime_schema_command failed: {exc}")
        return []
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:200]
        errors.append(
            f"[SpecBoundaryNumericBounds] runtime_schema_command exited with code {proc.returncode}: {detail}"
        )
        return []
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        errors.append(f"[SpecBoundaryNumericBounds] runtime_schema_command emitted invalid JSON: {exc}")
        return []

    out: List[Tuple[str, Optional[str], Dict[str, Any]]] = []
    if isinstance(payload, list):
        if not payload:
            errors.append("[SpecBoundaryNumericBounds] runtime_schema_command emitted an empty schema list")
            return []
        for idx, item in enumerate(payload):
            if not isinstance(item, dict):
                errors.append(f"[SpecBoundaryNumericBounds] runtime_schema_command[{idx}] must be a JSON object")
                continue
            label = str(item.get("title") or f"runtime_schema[{idx}]")
            spec_ref = str(item["x-spec-schema"]).strip() if isinstance(item.get("x-spec-schema"), str) else None
            out.append((label, spec_ref, item))
        return out
    if not isinstance(payload, dict) or not payload:
        errors.append("[SpecBoundaryNumericBounds] runtime_schema_command must emit a non-empty JSON object or list of schemas")
        return []

    if "schemas" in payload:
        if not isinstance(payload["schemas"], list) or not payload["schemas"]:
            errors.append("[SpecBoundaryNumericBounds] runtime_schema_command 'schemas' must be a non-empty list")
            return []
        for idx, entry in enumerate(payload["schemas"]):
            if isinstance(entry, dict) and isinstance(entry.get("schema"), dict):
                label = str(entry.get("name") or entry["schema"].get("title") or f"runtime_schema[{idx}]")
                spec_ref = entry.get("spec_schema") or entry["schema"].get("x-spec-schema")
                out.append((label, str(spec_ref).strip() if isinstance(spec_ref, str) and spec_ref.strip() else None, entry["schema"]))
            elif isinstance(entry, dict):
                label = str(entry.get("title") or f"runtime_schema[{idx}]")
                spec_ref = entry.get("x-spec-schema")
                out.append((label, str(spec_ref).strip() if isinstance(spec_ref, str) and spec_ref.strip() else None, entry))
            else:
                errors.append(f"[SpecBoundaryNumericBounds] runtime_schema_command schemas[{idx}] must be a JSON object")
        return out

    if any(k in payload for k in ("properties", "type", "$schema", "$defs", "definitions")):
        label = str(payload.get("title") or "runtime_schema")
        spec_ref = payload.get("x-spec-schema")
        out.append((label, str(spec_ref).strip() if isinstance(spec_ref, str) and spec_ref.strip() else None, payload))
        return out

    for key, val in sorted(payload.items()):
        if not isinstance(val, dict):
            errors.append(f"[SpecBoundaryNumericBounds] runtime_schema_command[{key!r}] must be a JSON object")
            continue
        spec_ref = val.get("x-spec-schema")
        if not (isinstance(spec_ref, str) and spec_ref.strip()) and str(key).endswith(".schema.json"):
            spec_ref = str(key)
        out.append((str(key), str(spec_ref).strip() if isinstance(spec_ref, str) and spec_ref.strip() else None, val))
    return out


def audit_boundary_schemas_and_parity(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    cfg: ProjectConfig,
    errors: List[str],
    *,
    enforce_bounds: Optional[bool] = None,
    enforce_units: Optional[bool] = None,
) -> Dict[str, Any]:
    """Validate exported runtime/boundary JSON Schemas and verify spec-to-boundary bounds parity (`rwalsh849/rule0-sdid#7`)."""
    raw_boundary_paths = tuple(getattr(cfg.spec, "boundary_schemas", ()) or ())
    raw_cmd = tuple(getattr(cfg.spec, "runtime_schema_command", ()) or ())
    if not raw_boundary_paths and not raw_cmd:
        return {"checked_boundary_schemas": 0, "checked_properties": 0, "parity_checked": 0}

    do_bounds = (
        bool(enforce_bounds)
        if enforce_bounds is not None
        else (bool(getattr(cfg.spec, "enforce_numeric_bounds", False)) or bool(raw_boundary_paths or raw_cmd))
    )
    do_units = (
        bool(enforce_units)
        if enforce_units is not None
        else bool(getattr(cfg.spec, "enforce_si_units", False))
    )
    ratchet_rel = getattr(cfg.spec, "numeric_audit_ratchet", None)
    bounds_allow, units_allow = load_numeric_audit_ratchet(repo_root, ratchet_rel, errors)

    spec_schemas_by_rel: Dict[str, Dict[str, Any]] = {}
    spec_schemas_by_name: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    spec_schemas_by_title: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    schemas_dir = spec_path / "schemas"
    if schemas_dir.is_dir():
        for sf in sorted(schemas_dir.glob("*.schema.json")):
            try:
                resolved_sf, sf_rel = ensure_path_inside_root(sf, repo_root, source=f"{spec_rel}/schemas/{sf.name}")
                sf_obj = json.loads(resolved_sf.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, SpecGuardError):  # rule0-ok: invalid spec schema already caught by validate_schemas
                continue
            if isinstance(sf_obj, dict):
                spec_schemas_by_rel[sf_rel] = sf_obj
                spec_schemas_by_name[sf.name] = (sf_rel, sf_obj)
                if isinstance(sf_obj.get("title"), str) and sf_obj["title"].strip():
                    spec_schemas_by_title[sf_obj["title"].strip()] = (sf_rel, sf_obj)

    boundary_entries: List[Tuple[str, Optional[str], Dict[str, Any]]] = []
    for raw_b in raw_boundary_paths:
        try:
            bp = resolve_inside_root(raw_b, repo_root, field="spec.boundary_schemas", source="config")
        except SpecGuardError as exc:
            errors.append(f"[SpecBoundaryNumericBounds] {exc}")
            continue
        if not bp.is_file():
            errors.append(f"[SpecBoundaryNumericBounds] Configured boundary schema does not exist: {raw_b!r}")
            continue
        try:
            b_obj = json.loads(bp.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"[SpecBoundaryNumericBounds] Failed parsing boundary schema {raw_b!r}: {exc}")
            continue
        if not isinstance(b_obj, dict):
            errors.append(f"[SpecBoundaryNumericBounds] Boundary schema {raw_b!r} must contain a JSON object")
            continue
        spec_ref = b_obj.get("x-spec-schema")
        boundary_entries.append(
            (
                bp.relative_to(repo_root.resolve()).as_posix(),
                str(spec_ref).strip() if isinstance(spec_ref, str) and spec_ref.strip() else None,
                b_obj,
            )
        )

    if raw_cmd:
        boundary_entries.extend(_load_runtime_boundary_schemas(repo_root, raw_cmd, errors))

    checked_props = 0
    parity_checked = 0
    for label, explicit_spec_ref, b_obj in boundary_entries:
        b_nodes = _iter_numeric_schema_nodes(b_obj)
        b_nodes_map = {ptr: node for ptr, node in b_nodes}

        for ptr, node in b_nodes:
            checked_props += 1
            key = f"{label}#{ptr}"
            if do_bounds and key not in bounds_allow:
                for b_err in _validate_single_numeric_node_bounds(key, node):
                    errors.append(b_err.replace("[SpecNumericBounds]", "[SpecBoundaryNumericBounds]", 1))
            if do_units and key not in units_allow:
                for u_err in _validate_single_numeric_node_unit(key, node):
                    errors.append(u_err.replace("[SpecSIUnit]", "[SpecBoundarySIUnit]", 1))

        matched_spec: Optional[Tuple[str, Dict[str, Any]]] = None
        if explicit_spec_ref:
            if explicit_spec_ref in spec_schemas_by_rel:
                matched_spec = (explicit_spec_ref, spec_schemas_by_rel[explicit_spec_ref])
            elif Path(explicit_spec_ref).name in spec_schemas_by_name:
                matched_spec = spec_schemas_by_name[Path(explicit_spec_ref).name]
            else:
                errors.append(
                    f"[SpecSchemaCodeBoundsDrift] Boundary schema {label!r} declares x-spec-schema={explicit_spec_ref!r} "
                    "which does not match any spec/schemas/*.schema.json"
                )
        else:
            b_title = str(b_obj.get("title") or "").strip()
            if Path(label).name in spec_schemas_by_name:
                matched_spec = spec_schemas_by_name[Path(label).name]
            elif b_title and b_title in spec_schemas_by_title:
                matched_spec = spec_schemas_by_title[b_title]

        if matched_spec is None:
            continue
        spec_schema_rel, spec_obj = matched_spec
        parity_checked += 1
        for ptr, s_node in _iter_numeric_schema_nodes(spec_obj):
            if "const" in s_node or "enum" in s_node:
                continue
            s_min, s_min_excl, s_max, s_max_excl = _extract_numeric_bounds(s_node)
            if s_min is None and s_max is None:
                continue
            b_node = b_nodes_map.get(ptr)
            if b_node is None:
                # Match Pydantic v2 Optional[T] (`anyOf`/`oneOf`) numeric branches or untyped boundary property drift
                for comb in ("anyOf", "oneOf"):
                    prefix = f"{ptr}.{comb}["
                    comb_matches = [n for k, n in b_nodes_map.items() if k.startswith(prefix)]
                    if comb_matches:
                        b_node = comb_matches[0]
                        break
            if b_node is None:
                raw_prop = _resolve_raw_schema_pointer(b_obj, ptr)
                if raw_prop is not None:
                    b_node = raw_prop
                else:
                    continue
            b_min, b_min_excl, b_max, b_max_excl = _extract_numeric_bounds(b_node)
            if s_min is not None:
                if b_min is None:
                    errors.append(
                        f"[SpecSchemaCodeBoundsDrift] {label}:{ptr} dropped lower bound declared in {spec_schema_rel} (spec lower={s_min})"
                    )
                elif b_min < s_min or (b_min == s_min and s_min_excl and not b_min_excl):
                    errors.append(
                        f"[SpecSchemaCodeBoundsDrift] {label}:{ptr} widened lower bound ({b_min}, excl={b_min_excl}) "
                        f"beyond {spec_schema_rel} ({s_min}, excl={s_min_excl})"
                    )
            if s_max is not None:
                if b_max is None:
                    errors.append(
                        f"[SpecSchemaCodeBoundsDrift] {label}:{ptr} dropped upper bound declared in {spec_schema_rel} (spec upper={s_max})"
                    )
                elif b_max > s_max or (b_max == s_max and s_max_excl and not b_max_excl):
                    errors.append(
                        f"[SpecSchemaCodeBoundsDrift] {label}:{ptr} widened upper bound ({b_max}, excl={b_max_excl}) "
                        f"beyond {spec_schema_rel} ({s_max}, excl={s_max_excl})"
                    )
            if do_units:
                s_unit = s_node.get("x-si-unit") if "x-si-unit" in s_node else s_node.get("unit")
                b_unit = b_node.get("x-si-unit") if "x-si-unit" in b_node else b_node.get("unit")
                if isinstance(s_unit, str) and s_unit.strip() and isinstance(b_unit, str) and b_unit.strip():
                    if s_unit.strip() != b_unit.strip():
                        errors.append(
                            f"[SpecSchemaCodeBoundsDrift] {label}:{ptr} unit {b_unit!r} mismatches {spec_schema_rel} unit {s_unit!r}"
                        )

    return {
        "checked_boundary_schemas": len(boundary_entries),
        "checked_properties": checked_props,
        "parity_checked": parity_checked,
    }
