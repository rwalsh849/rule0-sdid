"""Machine-readable SI-typed `threshold_refs:` and `ordered_boundaries:` validation for `*.fsm.yaml` (#112).

Pure Python standard library (`dependencies = []`). Enforces an explicit SI unit allowlist,
fails closed on imperial/non-SI units, validates monotonic `ordered_boundaries` chains (unit
compatibility + DAG acyclicity + runtime monotonicity), enforces per-field SI unit consistency
across transitions, resolves transition guard references against declared `threshold_refs`, and
evaluates runtime `threshold_guards` fail-closed against `NaN`/`±Inf`/`bool`/overflowing ints.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_yaml import SpecGuardError


class SpecMachineError(SpecGuardError):
    """Raised fail-closed when an FSM YAML file fails safe parsing or schema validation."""


THRESHOLD_REF_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
MIN_ORDERED_BOUNDARY_LEN = 2

VALID_MACHINE_SI_UNITS: frozenset[str] = frozenset(
    {
        # SI base & coherent derived units (core #112 allowlist + coherent SI extensions)
        "degC",
        "K",
        "m",
        "m/s",
        "m/s^2",
        "rad",
        "rad/s",
        "rad/s^2",
        "s",
        "kg",
        "N",
        "N*m",
        "Pa",
        "J",
        "W",
        "Wh",
        "V",
        "A",
        "ohm",
        "H",
        "T",
        "Hz",
        "lm",
        "lx",
        "m^2",
        "m^3",
        "kg/m^3",
        # RF / optical / signal / digital units
        "dBm",
        "dB",
        "W/m^2",
        "J/m^2",
        "1/m",
        "m/px",
        "px",
        "B",
        "KB",
        "MB",
        "GB",
        "TB",
        "KiB",
        "MiB",
        "GiB",
        "TiB",
        "B/s",
        "bps",
        # Explicit dimensionless classes
        "pct",
        "%",
        "ratio",
        "count",
        "1",
        "dimensionless",
        "index",
        "flag",
    }
)

FORBIDDEN_IMPERIAL_UNITS: frozenset[str] = frozenset(
    {
        "degf",
        "f",
        "°f",
        "fahrenheit",
        "ft",
        "feet",
        "foot",
        "in",
        "inch",
        "inches",
        "yd",
        "yard",
        "yards",
        "mi",
        "mile",
        "miles",
        "nmi",
        "nm_nautical",
        "mph",
        "kts",
        "kt",
        "kn",
        "knot",
        "knots",
        "lb",
        "lbs",
        "pound",
        "pounds",
        "oz",
        "psi",
        "gal",
        "fpm",
        "ft/s",
        "ft/min",
        "inhg",
    }
)

ALLOWED_THRESHOLD_REF_KEYS: frozenset[str] = frozenset(
    {"unit", "source", "direction", "description", "epsilon"}
)
ALLOWED_THRESHOLD_DIRECTIONS: frozenset[str] = frozenset(
    {"upper_bound", "lower_bound", "equality", "window", "margin"}
)
ALLOWED_THRESHOLD_GUARD_OPS: frozenset[str] = frozenset({"lt", "lte", "gt", "gte"})


@dataclass(frozen=True)
class ThresholdRefSpec:
    """Validated SI-typed symbolic threshold reference declared in `*.fsm.yaml`."""

    name: str
    unit: str
    source: str
    direction: Optional[str] = None
    description: str = ""
    epsilon: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "unit": self.unit,
            "source": self.source,
        }
        if self.direction is not None:
            out["direction"] = self.direction
        if self.description:
            out["description"] = self.description
        if self.epsilon is not None:
            out["epsilon"] = self.epsilon
        return out


def is_finite_real_number(val: Any) -> bool:
    """Return True iff `val` is a finite int or float (rejecting booleans, NaN, ±Inf, and overflow)."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def validate_si_unit(raw_unit: Any, *, ctx: str) -> str:
    """Validate an SI unit string strictly; fail closed on imperial or unknown units."""
    if not isinstance(raw_unit, str) or not raw_unit.strip():
        raise SpecMachineError(f"[SpecMachineSIUnit] {ctx}: unit must be a non-empty string")
    unit = raw_unit.strip()
    if unit == "F":
        raise SpecMachineError(
            f"[SpecMachineSIUnit] {ctx}: imperial/ambiguous unit {unit!r} is forbidden "
            "(use 'degC' or 'K' for temperature; avoid ambiguous 'F')"
        )
    if unit in VALID_MACHINE_SI_UNITS:
        return unit
    if unit.lower() in FORBIDDEN_IMPERIAL_UNITS:
        raise SpecMachineError(
            f"[SpecMachineSIUnit] {ctx}: imperial unit {unit!r} is forbidden; "
            "convert to an explicit SI unit (e.g., degC, m, m/s, s, V, dBm, pct)"
        )
    raise SpecMachineError(
        f"[SpecMachineSIUnit] {ctx}: unknown non-SI unit {unit!r}; "
        f"allowed SI units: {sorted(VALID_MACHINE_SI_UNITS)}"
    )


def validate_threshold_refs(raw: Any, *, ctx: str) -> Dict[str, ThresholdRefSpec]:
    """Validate the top-level `threshold_refs:` mapping in a `*.fsm.yaml` spec (fail-closed on null/empty)."""
    if not isinstance(raw, Mapping) or not raw:
        raise SpecMachineError(f"{ctx}.threshold_refs: must be a non-empty mapping")

    out: Dict[str, ThresholdRefSpec] = {}
    for raw_name, raw_def in raw.items():
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise SpecMachineError(f"{ctx}.threshold_refs: threshold name must be a non-empty string")
        name = raw_name.strip()
        if not THRESHOLD_REF_NAME_RE.fullmatch(name):
            raise SpecMachineError(
                f"{ctx}.threshold_refs.{name}: invalid identifier (must match {THRESHOLD_REF_NAME_RE.pattern})"
            )
        if name in out:
            raise SpecMachineError(
                f"{ctx}.threshold_refs.{name}: duplicate threshold_ref name after whitespace stripping"
            )
        tctx = f"{ctx}.threshold_refs.{name}"
        if not isinstance(raw_def, Mapping):
            raise SpecMachineError(f"{tctx}: definition must be a mapping")
        unknown = sorted(set(raw_def.keys()) - ALLOWED_THRESHOLD_REF_KEYS)
        if unknown:
            raise SpecMachineError(f"{tctx}: unknown schema key(s) {unknown}")
        if "unit" not in raw_def:
            raise SpecMachineError(f"[SpecMachineSIUnit] {tctx}: missing required key 'unit'")
        if "source" not in raw_def:
            raise SpecMachineError(f"{tctx}: missing required key 'source'")

        unit = validate_si_unit(raw_def["unit"], ctx=f"{tctx}.unit")
        raw_src = raw_def["source"]
        if not isinstance(raw_src, str) or not raw_src.strip():
            raise SpecMachineError(f"{tctx}.source: must be a non-empty string")
        source_ref = raw_src.strip()

        direction: Optional[str] = None
        if "direction" in raw_def and raw_def["direction"] is not None:
            raw_dir = raw_def["direction"]
            if not isinstance(raw_dir, str) or raw_dir.strip() not in ALLOWED_THRESHOLD_DIRECTIONS:
                raise SpecMachineError(
                    f"{tctx}.direction: must be one of {sorted(ALLOWED_THRESHOLD_DIRECTIONS)}, got {raw_dir!r}"
                )
            direction = raw_dir.strip()

        description = ""
        if "description" in raw_def and raw_def["description"] is not None:
            raw_desc = raw_def["description"]
            if not isinstance(raw_desc, str) or not raw_desc.strip():
                raise SpecMachineError(f"{tctx}.description: must be a non-empty string")
            description = raw_desc.strip()

        epsilon: Optional[float] = None
        if "epsilon" in raw_def and raw_def["epsilon"] is not None:
            raw_eps = raw_def["epsilon"]
            if not is_finite_real_number(raw_eps) or float(raw_eps) <= 0.0:
                raise SpecMachineError(
                    f"{tctx}.epsilon: must be a finite positive number (booleans forbidden), got {raw_eps!r}"
                )
            epsilon = float(raw_eps)

        out[name] = ThresholdRefSpec(
            name=name,
            unit=unit,
            source=source_ref,
            direction=direction,
            description=description,
            epsilon=epsilon,
        )
    return out


def validate_ordered_boundaries(
    raw: Any,
    threshold_refs: Mapping[str, ThresholdRefSpec],
    *,
    ctx: str,
) -> Tuple[Tuple[str, ...], ...]:
    """Validate `ordered_boundaries:` chains for existence, unit compatibility, and DAG acyclicity."""
    if not isinstance(raw, list) or not raw:
        raise SpecMachineError(f"{ctx}.ordered_boundaries: must be a non-empty list of threshold name lists")

    chains: List[Tuple[str, ...]] = []
    adj: Dict[str, Set[str]] = {}
    in_degree: Dict[str, int] = {}

    for cidx, raw_chain in enumerate(raw):
        cctx = f"{ctx}.ordered_boundaries[{cidx}]"
        if not isinstance(raw_chain, list) or len(raw_chain) < MIN_ORDERED_BOUNDARY_LEN:
            raise SpecMachineError(
                f"{cctx}: must be a list of at least {MIN_ORDERED_BOUNDARY_LEN} threshold_refs names"
            )
        chain_names: List[str] = []
        seen_in_chain: Set[str] = set()
        expected_unit: Optional[str] = None
        for ridx, raw_item in enumerate(raw_chain):
            if not isinstance(raw_item, str) or not raw_item.strip():
                raise SpecMachineError(f"{cctx}[{ridx}]: must be a non-empty threshold_ref name")
            rname = raw_item.strip()
            if rname not in threshold_refs:
                raise SpecMachineError(
                    f"{cctx}[{ridx}]: undeclared threshold_ref {rname!r} "
                    f"(declared: {sorted(threshold_refs)})"
                )
            if rname in seen_in_chain:
                raise SpecMachineError(f"{cctx}[{ridx}]: duplicate threshold_ref {rname!r} in ordering chain")
            seen_in_chain.add(rname)
            runit = threshold_refs[rname].unit
            if expected_unit is None:
                expected_unit = runit
            elif runit != expected_unit:
                raise SpecMachineError(
                    f"[SpecMachineSIUnit] {cctx}[{ridx}]: incompatible SI unit for {rname!r} "
                    f"({runit!r} != {expected_unit!r} from {chain_names[0]!r})"
                )
            chain_names.append(rname)
            adj.setdefault(rname, set())
            in_degree.setdefault(rname, 0)

        for prev_name, next_name in zip(chain_names, chain_names[1:]):
            if next_name not in adj[prev_name]:
                adj[prev_name].add(next_name)
                in_degree[next_name] = in_degree.get(next_name, 0) + 1

        chains.append(tuple(chain_names))

    # Cycle detection (Kahn topological sort) to reject contradictory orderings (e.g., a < b and b < a).
    queue = sorted(node for node, deg in in_degree.items() if deg == 0)
    visited = 0
    while queue:
        curr = queue.pop(0)
        visited += 1
        for nxt in sorted(adj.get(curr, ())):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)
    if visited != len(in_degree):
        cycle_nodes = sorted(node for node, deg in in_degree.items() if deg > 0)
        raise SpecMachineError(
            f"{ctx}.ordered_boundaries: contradictory cyclic ordering involving {cycle_nodes}"
        )

    return tuple(chains)


def validate_before_threshold_guards(
    raw: Any,
    *,
    ctx: str,
) -> Dict[str, Dict[str, str]]:
    """Validate `before_checks.threshold_guards` structure (`{field: {lt|lte|gt|gte: ref_name}}`)."""
    if not isinstance(raw, Mapping) or not raw:
        raise SpecMachineError(f"{ctx}.threshold_guards: must be a non-empty mapping")

    parsed: Dict[str, Dict[str, str]] = {}
    for raw_field, raw_ops in raw.items():
        if not isinstance(raw_field, str) or not raw_field.strip():
            raise SpecMachineError(f"{ctx}.threshold_guards: field name must be a non-empty string")
        field_name = raw_field.strip()
        if field_name in parsed:
            raise SpecMachineError(
                f"{ctx}.threshold_guards.{field_name}: duplicate field key after whitespace stripping"
            )
        fctx = f"{ctx}.threshold_guards.{field_name}"
        if not isinstance(raw_ops, Mapping) or not raw_ops:
            raise SpecMachineError(f"{fctx}: must be a non-empty mapping of comparison operators")
        unknown = sorted(set(raw_ops.keys()) - ALLOWED_THRESHOLD_GUARD_OPS)
        if unknown:
            raise SpecMachineError(
                f"{fctx}: unknown operator(s) {unknown}; allowed: {sorted(ALLOWED_THRESHOLD_GUARD_OPS)}"
            )
        op_map: Dict[str, str] = {}
        for op, raw_ref in raw_ops.items():
            if not isinstance(raw_ref, str) or not raw_ref.strip():
                raise SpecMachineError(f"{fctx}.{op}: must be a non-empty threshold_ref name")
            op_map[op] = raw_ref.strip()
        parsed[field_name] = op_map
    return parsed


def validate_all_transition_threshold_references(
    transitions: Sequence[Any],
    declared_refs: Mapping[str, ThresholdRefSpec],
    *,
    source: str,
) -> None:
    """Verify transition threshold refs resolve to `threshold_refs` and each field uses one consistent SI unit."""
    field_units: Dict[str, Tuple[str, str]] = {}
    for tidx, tr_obj in enumerate(transitions):
        ctx = f"{source}.transitions[{tidx}]"
        bc = tr_obj.before_checks
        for ridx, ref_name in enumerate(bc.threshold_refs):
            if ref_name not in declared_refs:
                raise SpecMachineError(
                    f"{ctx}.before_checks.threshold_refs[{ridx}]: dangling threshold_ref {ref_name!r} "
                    f"(declared: {sorted(declared_refs)})"
                )
        for field_name, op_map in bc.threshold_guards.items():
            for op, ref_name in op_map.items():
                if ref_name not in declared_refs:
                    raise SpecMachineError(
                        f"{ctx}.before_checks.threshold_guards.{field_name}.{op}: "
                        f"dangling threshold_ref {ref_name!r} (declared: {sorted(declared_refs)})"
                    )
                ref_unit = declared_refs[ref_name].unit
                prev = field_units.get(field_name)
                if prev is None:
                    field_units[field_name] = (ref_unit, ref_name)
                elif prev[0] != ref_unit:
                    raise SpecMachineError(
                        f"[SpecMachineSIUnit] {ctx}.before_checks.threshold_guards.{field_name}.{op}: "
                        f"field {field_name!r} mixes incompatible SI units ({ref_name!r} uses {ref_unit!r}, "
                        f"previously bound to {prev[1]!r} with {prev[0]!r})"
                    )


def validate_runtime_thresholds(
    thresholds: Mapping[str, Any],
    ordered_boundaries: Sequence[Tuple[str, ...]],
) -> List[str]:
    """Validate runtime threshold values for finiteness (no bool/NaN/Inf/overflow) and `ordered_boundaries` monotonicity."""
    failures: List[str] = []
    finite_vals: Dict[str, float] = {}
    for key, raw_val in thresholds.items():
        if not is_finite_real_number(raw_val):
            failures.append(
                f"thresholds failed: {key!r} must be a finite int/float (got {raw_val!r})"
            )
            continue
        finite_vals[str(key)] = float(raw_val)

    for chain in ordered_boundaries:
        present = [(name, finite_vals[name]) for name in chain if name in finite_vals]
        for (n_lo, v_lo), (n_hi, v_hi) in zip(present, present[1:]):
            if not (v_lo < v_hi):
                failures.append(
                    f"ordered_boundaries violated: {n_lo}={v_lo} must be strictly < {n_hi}={v_hi}"
                )
    return failures


def evaluate_threshold_guards(
    threshold_guards: Mapping[str, Mapping[str, str]],
    *,
    candidate_ctx: Mapping[str, Any],
    thresholds: Mapping[str, Any],
    ordered_boundaries: Sequence[Tuple[str, ...]] = (),
) -> List[str]:
    """Evaluate symbolic `before_checks.threshold_guards` and `ordered_boundaries` fail-closed at runtime."""
    failures = validate_runtime_thresholds(thresholds, ordered_boundaries)
    for field_name, op_map in threshold_guards.items():
        raw_val = candidate_ctx.get(field_name)
        if not is_finite_real_number(raw_val):
            failures.append(
                f"threshold_guards failed: {field_name!r} must be a finite int/float (got {raw_val!r})"
            )
            continue
        fval = float(raw_val)
        for op, ref_name in op_map.items():
            if ref_name not in thresholds:
                failures.append(
                    f"threshold_guards failed: threshold {ref_name!r} is unbound"
                )
                continue
            raw_t = thresholds[ref_name]
            if not is_finite_real_number(raw_t):
                failures.append(
                    f"threshold_guards failed: threshold {ref_name!r} must be a finite int/float (got {raw_t!r})"
                )
                continue
            tval = float(raw_t)
            if op == "lt" and not (fval < tval):
                failures.append(f"threshold_guards failed: {field_name!r}={fval} not < {ref_name} ({tval})")
            elif op == "lte" and not (fval <= tval):
                failures.append(f"threshold_guards failed: {field_name!r}={fval} not <= {ref_name} ({tval})")
            elif op == "gt" and not (fval > tval):
                failures.append(f"threshold_guards failed: {field_name!r}={fval} not > {ref_name} ({tval})")
            elif op == "gte" and not (fval >= tval):
                failures.append(f"threshold_guards failed: {field_name!r}={fval} not >= {ref_name} ({tval})")
    return failures


def collect_transition_threshold_summary(
    transitions: Iterable[Any],
) -> List[Dict[str, Any]]:
    """Summarize symbolic threshold bindings across transitions for deterministic JSON export."""
    summary: List[Dict[str, Any]] = []
    for tr in transitions:
        bc = tr.before_checks
        if not bc.threshold_refs and not bc.threshold_guards:
            continue
        entry: Dict[str, Any] = {
            "from": list(tr.from_states),
            "event": tr.event,
            "to": tr.to_state,
        }
        if bc.threshold_refs:
            entry["threshold_refs"] = list(bc.threshold_refs)
        if bc.threshold_guards:
            entry["threshold_guards"] = {
                field: dict(op_map) for field, op_map in sorted(bc.threshold_guards.items())
            }
        summary.append(entry)
    return summary
