"""Pure-stdlib cross-FSM product-automaton, forbidden-state, deadlock & pairwise verifier (#111).

Implements `sdid machines --check-product [--json]` against an optional declarative
`spec/machines/cross_fsm_invariants.yaml` manifest and all `spec/machines/*.fsm.yaml` specs.
Zero third-party dependencies (`dependencies = []`) and zero consumer-repo hardcoding.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_machines_thresholds import SpecMachineError
from sdid._spec_yaml import SpecGuardError, ensure_path_inside_root

DEFAULT_INVARIANTS_FILENAME = "cross_fsm_invariants.yaml"
DEFAULT_MAX_PRODUCT_STATES = 250_000
MIN_CLUSTER_MACHINES = 2
MIN_PREDICATE_MACHINES = 2
MAX_WITNESS_SAMPLES = 20

_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "id",
        "description",
        "safe_terminal_states",
        "safe_escape_states",
        "clusters",
        "global_forbidden_joint_states",
        "pairwise_check",
        "metadata",
    }
)
_ALLOWED_CLUSTER_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "description",
        "machines",
        "forbidden_joint_states",
        "coupling_guards",
        "coupled_transitions",
        "max_product_states",
    }
)
_ALLOWED_PREDICATE_KEYS: frozenset[str] = frozenset(
    {"id", "description", "rationale", "refs", "when"}
)
_ALLOWED_GUARD_KEYS: frozenset[str] = frozenset(
    {"id", "machine", "events", "block_when", "rationale"}
)
_ALLOWED_COUPLED_TR_KEYS: frozenset[str] = frozenset(
    {"id", "description", "when", "steps"}
)


@dataclass(frozen=True)
class ForbiddenJointPredicateSpec:
    rule_id: str
    description: str
    rationale: str
    refs: Tuple[str, ...]
    when: Mapping[str, frozenset[str]]

    def matches(self, state_map: Mapping[str, str]) -> bool:
        for machine_key, forbidden_states in self.when.items():
            cur = state_map.get(machine_key)
            if cur is None or cur not in forbidden_states:
                return False
        return True


@dataclass(frozen=True)
class CouplingGuardSpec:
    guard_id: str
    machine: str
    events: frozenset[str]
    block_when: Mapping[str, frozenset[str]]
    rationale: str

    def blocks(self, state_map: Mapping[str, str], machine: str, event: str) -> bool:
        if machine != self.machine or event not in self.events:
            return False
        for dep_machine, blocked_states in self.block_when.items():
            if state_map.get(dep_machine) not in blocked_states:
                return False
        return True


@dataclass(frozen=True)
class CoupledTransitionSpec:
    transition_id: str
    description: str
    when: Mapping[str, frozenset[str]]
    steps: Mapping[str, str]


@dataclass(frozen=True)
class ProductClusterSpec:
    cluster_id: str
    description: str
    machines: Tuple[str, ...]
    forbidden_joint_states: Tuple[ForbiddenJointPredicateSpec, ...]
    coupling_guards: Tuple[CouplingGuardSpec, ...]
    coupled_transitions: Tuple[CoupledTransitionSpec, ...]
    max_product_states: int = DEFAULT_MAX_PRODUCT_STATES


@dataclass(frozen=True)
class CrossFsmInvariantsDoc:
    schema_version: str
    spec_id: str
    description: str
    safe_terminal_states: Mapping[str, frozenset[str]]
    clusters: Tuple[ProductClusterSpec, ...]
    global_forbidden_joint_states: Tuple[ForbiddenJointPredicateSpec, ...]
    pairwise_check: bool = True


def _reject_unknown_keys(
    mapping: Mapping[str, Any],
    allowed: frozenset[str],
    *,
    ctx: str,
    allow_x_extensions: bool = False,
) -> None:
    unknown = sorted(
        k
        for k in mapping.keys()
        if k not in allowed and not (allow_x_extensions and isinstance(k, str) and k.startswith(("x_", "x-")))
    )
    if unknown:
        raise SpecMachineError(f"{ctx}: unknown schema key(s) {unknown}")


def _req_nonempty_str(val: Any, *, ctx: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise SpecMachineError(f"{ctx}: must be a non-empty string")
    return val.strip()


def _opt_str(val: Any, *, ctx: str, default: str = "") -> str:
    if val is None:
        return default
    if not isinstance(val, str):
        raise SpecMachineError(f"{ctx}: must be a string, got {type(val).__name__}")
    return val.strip()


def _resolve_machine_key(
    raw_name: Any,
    machines_by_key: Mapping[str, Any],
    id_to_key: Mapping[str, str],
    *,
    ctx: str,
) -> str:
    name = _req_nonempty_str(raw_name, ctx=ctx)
    if name in machines_by_key:
        return name
    if name in id_to_key:
        return id_to_key[name]
    raise SpecMachineError(f"{ctx}: unknown machine reference {name!r}")


def _parse_state_selector(
    raw_when: Any,
    machines_by_key: Mapping[str, Any],
    id_to_key: Mapping[str, str],
    *,
    allowed_keys: Optional[frozenset[str]],
    ctx: str,
) -> Dict[str, frozenset[str]]:
    if not isinstance(raw_when, Mapping) or not raw_when:
        raise SpecMachineError(f"{ctx}: must be a non-empty mapping of machine -> states")
    out: Dict[str, frozenset[str]] = {}
    for raw_m, raw_states in raw_when.items():
        mkey = _resolve_machine_key(raw_m, machines_by_key, id_to_key, ctx=f"{ctx} key")
        if mkey in out:
            raise SpecMachineError(
                f"{ctx}: duplicate machine reference {raw_m!r} resolving to {mkey!r}"
            )
        if allowed_keys is not None and mkey not in allowed_keys:
            raise SpecMachineError(f"{ctx}: machine {mkey!r} is not a member of this cluster")
        if isinstance(raw_states, str):
            state_list = [raw_states]
        elif isinstance(raw_states, list) and raw_states:
            state_list = raw_states
        else:
            raise SpecMachineError(f"{ctx}.{mkey}: states must be a non-empty list or state name")
        valid_states = set(machines_by_key[mkey].states.keys())
        chosen: Set[str] = set()
        for sidx, raw_s in enumerate(state_list):
            sname = _req_nonempty_str(raw_s, ctx=f"{ctx}.{mkey}[{sidx}]")
            if sname not in valid_states:
                raise SpecMachineError(f"{ctx}.{mkey}[{sidx}]: unknown state {sname!r}")
            chosen.add(sname)
        out[mkey] = frozenset(chosen)
    return out


def _parse_forbidden_list(
    raw_list: Any,
    machines_by_key: Mapping[str, Any],
    id_to_key: Mapping[str, str],
    *,
    allowed_keys: Optional[frozenset[str]],
    ctx: str,
) -> Tuple[ForbiddenJointPredicateSpec, ...]:
    if raw_list is None:
        return ()
    if not isinstance(raw_list, list):
        raise SpecMachineError(f"{ctx}: must be a list of forbidden joint state predicates")
    out: List[ForbiddenJointPredicateSpec] = []
    seen_ids: Set[str] = set()
    for idx, item in enumerate(raw_list):
        pctx = f"{ctx}[{idx}]"
        if not isinstance(item, Mapping):
            raise SpecMachineError(f"{pctx}: must be a mapping")
        _reject_unknown_keys(item, _ALLOWED_PREDICATE_KEYS, ctx=pctx)
        rid = _req_nonempty_str(item.get("id"), ctx=f"{pctx}.id")
        if rid in seen_ids:
            raise SpecMachineError(f"{ctx}: duplicate predicate id {rid!r}")
        seen_ids.add(rid)
        desc = _req_nonempty_str(item.get("description"), ctx=f"{pctx}.description")
        rationale = _opt_str(item.get("rationale"), ctx=f"{pctx}.rationale")
        raw_refs = item.get("refs")
        if raw_refs is None:
            raw_refs = []
        if not isinstance(raw_refs, list):
            raise SpecMachineError(f"{pctx}.refs: must be a list")
        refs = tuple(_req_nonempty_str(r, ctx=f"{pctx}.refs") for r in raw_refs)
        when = _parse_state_selector(
            item.get("when"),
            machines_by_key,
            id_to_key,
            allowed_keys=allowed_keys,
            ctx=f"{pctx}.when",
        )
        if len(when) < MIN_PREDICATE_MACHINES:
            raise SpecMachineError(
                f"{pctx}: forbidden joint predicate {rid!r} must span at least {MIN_PREDICATE_MACHINES} machines"
            )
        out.append(
            ForbiddenJointPredicateSpec(
                rule_id=rid,
                description=desc,
                rationale=rationale,
                refs=refs,
                when=when,
            )
        )
    return tuple(out)


def parse_cross_fsm_invariants(
    raw: Any,
    machines_by_key: Mapping[str, Any],
    *,
    source: str = DEFAULT_INVARIANTS_FILENAME,
) -> CrossFsmInvariantsDoc:
    """Validate a parsed `cross_fsm_invariants.yaml` mapping against loaded `FsmSpec` objects."""
    if not isinstance(raw, Mapping):
        raise SpecMachineError(f"{source}: top-level invariants document must be a mapping")
    _reject_unknown_keys(raw, _ALLOWED_TOP_KEYS, ctx=source, allow_x_extensions=True)

    id_to_key: Dict[str, str] = {}
    for key, spec in sorted(machines_by_key.items()):
        if spec.id in id_to_key:
            raise SpecMachineError(
                f"{source}: duplicate state machine id {spec.id!r} ({id_to_key[spec.id]!r} vs {key!r})"
            )
        if spec.id in machines_by_key and spec.id != key:
            raise SpecMachineError(
                f"{source}: machine id {spec.id!r} collides with machine filename stem {spec.id!r}"
            )
        id_to_key[spec.id] = key

    schema_version = _opt_str(raw.get("schema_version"), ctx=f"{source}.schema_version", default="1.0")
    spec_id = _opt_str(raw.get("id"), ctx=f"{source}.id", default="CROSS-FSM-INVARIANTS")
    description = _opt_str(raw.get("description"), ctx=f"{source}.description", default="")

    # Merge explicit `safe_terminal_states` (and optional alias `safe_escape_states`) with YAML `terminal: true`.
    safe_states: Dict[str, Set[str]] = {
        key: {s.name for s in spec.states.values() if s.terminal}
        for key, spec in machines_by_key.items()
    }
    for field_name in ("safe_terminal_states", "safe_escape_states"):
        if field_name not in raw:
            continue
        raw_map = raw[field_name]
        if not isinstance(raw_map, Mapping) or not raw_map:
            raise SpecMachineError(f"{source}.{field_name}: must be a non-empty mapping")
        seen_in_map: Set[str] = set()
        for raw_m, raw_slist in raw_map.items():
            mkey = _resolve_machine_key(raw_m, machines_by_key, id_to_key, ctx=f"{source}.{field_name}")
            if mkey in seen_in_map:
                raise SpecMachineError(
                    f"{source}.{field_name}: duplicate machine reference {raw_m!r} resolving to {mkey!r}"
                )
            seen_in_map.add(mkey)
            if not isinstance(raw_slist, list) or not raw_slist:
                raise SpecMachineError(f"{source}.{field_name}.{mkey}: must be a non-empty list of states")
            valid_states = set(machines_by_key[mkey].states.keys())
            for sidx, raw_s in enumerate(raw_slist):
                sname = _req_nonempty_str(raw_s, ctx=f"{source}.{field_name}.{mkey}[{sidx}]")
                if sname not in valid_states:
                    raise SpecMachineError(
                        f"{source}.{field_name}.{mkey}[{sidx}]: unknown state {sname!r}"
                    )
                safe_states[mkey].add(sname)

    raw_clusters = raw.get("clusters")
    if not isinstance(raw_clusters, list) or not raw_clusters:
        raise SpecMachineError(f"{source}.clusters: must be a non-empty list of cluster definitions")

    clusters: List[ProductClusterSpec] = []
    seen_cluster_ids: Set[str] = set()
    for cidx, raw_c in enumerate(raw_clusters):
        cctx = f"{source}.clusters[{cidx}]"
        if not isinstance(raw_c, Mapping):
            raise SpecMachineError(f"{cctx}: must be a mapping")
        _reject_unknown_keys(raw_c, _ALLOWED_CLUSTER_KEYS, ctx=cctx)
        cid = _req_nonempty_str(raw_c.get("id"), ctx=f"{cctx}.id")
        if cid in seen_cluster_ids:
            raise SpecMachineError(f"{source}.clusters: duplicate cluster id {cid!r}")
        seen_cluster_ids.add(cid)
        cdesc = _opt_str(raw_c.get("description"), ctx=f"{cctx}.description")

        raw_mnames = raw_c.get("machines")
        if not isinstance(raw_mnames, list) or len(raw_mnames) < MIN_CLUSTER_MACHINES:
            raise SpecMachineError(
                f"{cctx}.machines: cluster {cid!r} must list at least {MIN_CLUSTER_MACHINES} machines"
            )
        cluster_keys: List[str] = []
        for midx, raw_m in enumerate(raw_mnames):
            mkey = _resolve_machine_key(raw_m, machines_by_key, id_to_key, ctx=f"{cctx}.machines[{midx}]")
            if mkey in cluster_keys:
                raise SpecMachineError(f"{cctx}.machines: duplicate machine {mkey!r}")
            cluster_keys.append(mkey)
        cluster_key_set = frozenset(cluster_keys)

        max_states = DEFAULT_MAX_PRODUCT_STATES
        if "max_product_states" in raw_c and raw_c["max_product_states"] is not None:
            raw_max = raw_c["max_product_states"]
            if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max < 1:
                raise SpecMachineError(f"{cctx}.max_product_states: must be positive int, got {raw_max!r}")
            max_states = raw_max

        forbidden = _parse_forbidden_list(
            raw_c.get("forbidden_joint_states", []),
            machines_by_key,
            id_to_key,
            allowed_keys=cluster_key_set,
            ctx=f"{cctx}.forbidden_joint_states",
        )

        guards: List[CouplingGuardSpec] = []
        raw_guards = raw_c.get("coupling_guards")
        if raw_guards is None:
            raw_guards = []
        if not isinstance(raw_guards, list):
            raise SpecMachineError(f"{cctx}.coupling_guards: must be a list")
        seen_gids: Set[str] = set()
        for gidx, raw_g in enumerate(raw_guards):
            gctx = f"{cctx}.coupling_guards[{gidx}]"
            if not isinstance(raw_g, Mapping):
                raise SpecMachineError(f"{gctx}: must be a mapping")
            _reject_unknown_keys(raw_g, _ALLOWED_GUARD_KEYS, ctx=gctx)
            gid = _req_nonempty_str(raw_g.get("id"), ctx=f"{gctx}.id")
            if gid in seen_gids:
                raise SpecMachineError(f"{cctx}.coupling_guards: duplicate guard id {gid!r}")
            seen_gids.add(gid)
            g_mkey = _resolve_machine_key(raw_g.get("machine"), machines_by_key, id_to_key, ctx=f"{gctx}.machine")
            if g_mkey not in cluster_key_set:
                raise SpecMachineError(f"{gctx}.machine: {g_mkey!r} is not in cluster {cid!r}")
            raw_evs = raw_g.get("events")
            if not isinstance(raw_evs, list) or not raw_evs:
                raise SpecMachineError(f"{gctx}.events: must be a non-empty list")
            valid_evs = set(machines_by_key[g_mkey].events)
            g_events: Set[str] = set()
            for eidx, raw_ev in enumerate(raw_evs):
                ev = _req_nonempty_str(raw_ev, ctx=f"{gctx}.events[{eidx}]")
                if ev not in valid_evs:
                    raise SpecMachineError(f"{gctx}.events[{eidx}]: unknown event {ev!r} for {g_mkey!r}")
                g_events.add(ev)
            block_when = _parse_state_selector(
                raw_g.get("block_when"),
                machines_by_key,
                id_to_key,
                allowed_keys=cluster_key_set,
                ctx=f"{gctx}.block_when",
            )
            guards.append(
                CouplingGuardSpec(
                    guard_id=gid,
                    machine=g_mkey,
                    events=frozenset(g_events),
                    block_when=block_when,
                    rationale=_opt_str(raw_g.get("rationale"), ctx=f"{gctx}.rationale"),
                )
            )

        coupled_trs: List[CoupledTransitionSpec] = []
        raw_ctrs = raw_c.get("coupled_transitions")
        if raw_ctrs is None:
            raw_ctrs = []
        if not isinstance(raw_ctrs, list):
            raise SpecMachineError(f"{cctx}.coupled_transitions: must be a list")
        seen_cids: Set[str] = set()
        for ctidx, raw_ct in enumerate(raw_ctrs):
            ctctx = f"{cctx}.coupled_transitions[{ctidx}]"
            if not isinstance(raw_ct, Mapping):
                raise SpecMachineError(f"{ctctx}: must be a mapping")
            _reject_unknown_keys(raw_ct, _ALLOWED_COUPLED_TR_KEYS, ctx=ctctx)
            ct_id = _req_nonempty_str(raw_ct.get("id"), ctx=f"{ctctx}.id")
            if ct_id in seen_cids:
                raise SpecMachineError(f"{cctx}.coupled_transitions: duplicate id {ct_id!r}")
            seen_cids.add(ct_id)
            ct_when: Dict[str, frozenset[str]] = {}
            if raw_ct.get("when") is not None:
                ct_when = _parse_state_selector(
                    raw_ct["when"],
                    machines_by_key,
                    id_to_key,
                    allowed_keys=cluster_key_set,
                    ctx=f"{ctctx}.when",
                )
            raw_steps = raw_ct.get("steps")
            if not isinstance(raw_steps, Mapping) or len(raw_steps) < MIN_CLUSTER_MACHINES:
                raise SpecMachineError(
                    f"{ctctx}.steps: must reference at least {MIN_CLUSTER_MACHINES} machines"
                )
            steps: Dict[str, str] = {}
            for raw_sm, raw_ev in raw_steps.items():
                smkey = _resolve_machine_key(raw_sm, machines_by_key, id_to_key, ctx=f"{ctctx}.steps key")
                if smkey in steps:
                    raise SpecMachineError(
                        f"{ctctx}.steps: duplicate machine reference {raw_sm!r} resolving to {smkey!r}"
                    )
                if smkey not in cluster_key_set:
                    raise SpecMachineError(f"{ctctx}.steps: machine {smkey!r} is not in cluster {cid!r}")
                ev = _req_nonempty_str(raw_ev, ctx=f"{ctctx}.steps.{smkey}")
                if ev not in set(machines_by_key[smkey].events):
                    raise SpecMachineError(f"{ctctx}.steps.{smkey}: unknown event {ev!r}")
                steps[smkey] = ev
            if len(steps) < MIN_CLUSTER_MACHINES:
                raise SpecMachineError(
                    f"{ctctx}.steps: must reference at least {MIN_CLUSTER_MACHINES} distinct machines"
                )
            coupled_trs.append(
                CoupledTransitionSpec(
                    transition_id=ct_id,
                    description=_opt_str(raw_ct.get("description"), ctx=f"{ctctx}.description"),
                    when=ct_when,
                    steps=steps,
                )
            )

        clusters.append(
            ProductClusterSpec(
                cluster_id=cid,
                description=cdesc,
                machines=tuple(cluster_keys),
                forbidden_joint_states=forbidden,
                coupling_guards=tuple(guards),
                coupled_transitions=tuple(coupled_trs),
                max_product_states=max_states,
            )
        )

    global_forbidden = _parse_forbidden_list(
        raw.get("global_forbidden_joint_states", []),
        machines_by_key,
        id_to_key,
        allowed_keys=None,
        ctx=f"{source}.global_forbidden_joint_states",
    )

    pairwise_check = True
    if "pairwise_check" in raw and raw["pairwise_check"] is not None:
        if not isinstance(raw["pairwise_check"], bool):
            raise SpecMachineError(f"{source}.pairwise_check: must be a boolean")
        pairwise_check = raw["pairwise_check"]

    return CrossFsmInvariantsDoc(
        schema_version=schema_version,
        spec_id=spec_id,
        description=description,
        safe_terminal_states={k: frozenset(v) for k, v in safe_states.items()},
        clusters=tuple(clusters),
        global_forbidden_joint_states=global_forbidden,
        pairwise_check=pairwise_check,
    )


def _explore_product_graph(
    mkeys: Tuple[str, ...],
    machines_by_key: Mapping[str, Any],
    *,
    coupling_guards: Sequence[CouplingGuardSpec] = (),
    coupled_transitions: Sequence[CoupledTransitionSpec] = (),
    max_product_states: int = DEFAULT_MAX_PRODUCT_STATES,
) -> Tuple[
    Set[Tuple[str, ...]],
    Dict[Tuple[str, ...], Tuple[Tuple[str, ...], str]],
    Dict[Tuple[str, ...], List[Tuple[str, ...]]],
    Dict[Tuple[str, ...], int],
    int,
    bool,
]:
    """BFS over the coupled product graph returning visited states, parents, reverse adj, non-self out-degree, edge count, truncated."""
    specs = [machines_by_key[k] for k in mkeys]
    init_tuple = tuple(s.initial_state for s in specs)
    key_index = {k: idx for idx, k in enumerate(mkeys)}

    outbound: List[Dict[str, List[Tuple[str, str]]]] = []
    for spec in specs:
        m_out: Dict[str, List[Tuple[str, str]]] = {sname: [] for sname in spec.states}
        for (src, ev), tr in sorted(spec.transition_table.items()):
            m_out[src].append((ev, tr.to_state))
        outbound.append(m_out)

    visited: Set[Tuple[str, ...]] = {init_tuple}
    parent: Dict[Tuple[str, ...], Tuple[Tuple[str, ...], str]] = {}
    reverse_adj: Dict[Tuple[str, ...], List[Tuple[str, ...]]] = {init_tuple: []}
    non_self_out_degree: Dict[Tuple[str, ...], int] = {init_tuple: 0}
    queue: deque[Tuple[str, ...]] = deque([init_tuple])
    edge_count = 0
    truncated = False

    while queue:
        curr = queue.popleft()
        state_map = dict(zip(mkeys, curr))
        neighbors: List[Tuple[Tuple[str, ...], str]] = []

        for midx, mkey in enumerate(mkeys):
            cur_s = curr[midx]
            for ev, nxt_s in outbound[midx].get(cur_s, ()):
                if any(g.blocks(state_map, mkey, ev) for g in coupling_guards):
                    continue
                nxt_list = list(curr)
                nxt_list[midx] = nxt_s
                neighbors.append((tuple(nxt_list), f"{mkey}:{ev}"))

        for ct in coupled_transitions:
            if any(state_map.get(dm) not in allowed for dm, allowed in ct.when.items()):
                continue
            nxt_list = list(curr)
            ok_ct = True
            for smkey, sev in ct.steps.items():
                sidx = key_index[smkey]
                tr_obj = specs[sidx].transition_table.get((curr[sidx], sev))
                if tr_obj is None:
                    ok_ct = False
                    break
                nxt_list[sidx] = tr_obj.to_state
            if ok_ct:
                neighbors.append((tuple(nxt_list), f"coupled:{ct.transition_id}"))

        non_self_out_degree[curr] = sum(1 for nxt, _ in neighbors if nxt != curr)
        edge_count += len(neighbors)
        for nxt, label in neighbors:
            reverse_adj.setdefault(nxt, []).append(curr)
            if nxt not in visited:
                if len(visited) >= max_product_states:
                    truncated = True
                    continue
                visited.add(nxt)
                parent[nxt] = (curr, label)
                reverse_adj.setdefault(nxt, [])
                non_self_out_degree.setdefault(nxt, 0)
                queue.append(nxt)

    return visited, parent, reverse_adj, non_self_out_degree, edge_count, truncated


def _reconstruct_witness(
    target: Tuple[str, ...],
    parent: Mapping[Tuple[str, ...], Tuple[Tuple[str, ...], str]],
) -> List[str]:
    steps_rev: List[str] = []
    node = target
    while node in parent:
        prev, label = parent[node]
        steps_rev.append(label)
        node = prev
    steps_rev.reverse()
    return steps_rev


def verify_cluster_product(
    cluster: ProductClusterSpec,
    machines_by_key: Mapping[str, Any],
    safe_terminal_states: Mapping[str, frozenset[str]],
    *,
    extra_predicates: Sequence[ForbiddenJointPredicateSpec] = (),
) -> Tuple[Dict[str, Any], List[str], Set[Tuple[str, ...]], Dict[Tuple[str, ...], Tuple[Tuple[str, ...], str]]]:
    """Enumerate reachable joint states in `cluster` and verify zero forbidden states or deadlocks."""
    mkeys = cluster.machines
    specs = [machines_by_key[k] for k in mkeys]
    visited, parent, reverse_adj, non_self_out_degree, edge_count, truncated = _explore_product_graph(
        mkeys,
        machines_by_key,
        coupling_guards=cluster.coupling_guards,
        coupled_transitions=cluster.coupled_transitions,
        max_product_states=cluster.max_product_states,
    )

    errors: List[str] = []
    if truncated:
        errors.append(
            f"[SpecMachineProductLimit] cluster {cluster.cluster_id!r} exceeded "
            f"max_product_states={cluster.max_product_states}"
        )

    all_preds = list(cluster.forbidden_joint_states) + list(extra_predicates)
    forbidden_hits: List[Dict[str, Any]] = []
    forbidden_violation_count = 0
    for joint in sorted(visited):
        state_map = dict(zip(mkeys, joint))
        for pred in all_preds:
            if pred.matches(state_map):
                forbidden_violation_count += 1
                if len(forbidden_hits) < MAX_WITNESS_SAMPLES:
                    wpath = _reconstruct_witness(joint, parent)
                    forbidden_hits.append(
                        {
                            "rule_id": pred.rule_id,
                            "joint_state": state_map,
                            "witness_path": wpath,
                        }
                    )
                    errors.append(
                        f"[SpecMachineProductViolation] cluster {cluster.cluster_id!r} violated "
                        f"{pred.rule_id} ({pred.description}) at {state_map} via {wpath}"
                    )
    if forbidden_violation_count > MAX_WITNESS_SAMPLES:
        errors.append(
            f"[SpecMachineProductViolation] cluster {cluster.cluster_id!r}: "
            f"{forbidden_violation_count - MAX_WITNESS_SAMPLES} additional forbidden-state violation(s) omitted"
        )

    # Deadlock & escape reachability check (fail closed on partial safe_terminal_states coverage).
    machines_with_safe = [k for k in mkeys if safe_terminal_states.get(k)]
    deadlock_samples: List[Dict[str, Any]] = []
    deadlock_count = 0
    safe_escape_mode = "safe_terminal_states"

    if 0 < len(machines_with_safe) < len(mkeys):
        missing_safe = [k for k in mkeys if not safe_terminal_states.get(k)]
        safe_escape_mode = "partial_invalid"
        errors.append(
            f"[SpecMachineProductInvalid] cluster {cluster.cluster_id!r} has partial safe_terminal_states "
            f"coverage; missing safe states for machine(s) {missing_safe}"
        )
    elif len(machines_with_safe) == len(mkeys):
        safe_joints = {
            joint
            for joint in visited
            if all(joint[idx] in safe_terminal_states[mkeys[idx]] for idx in range(len(mkeys)))
        }
        can_escape: Set[Tuple[str, ...]] = set(safe_joints)
        esc_queue: deque[Tuple[str, ...]] = deque(safe_joints)
        while esc_queue:
            node = esc_queue.popleft()
            for pred_node in reverse_adj.get(node, ()):
                if pred_node not in can_escape:
                    can_escape.add(pred_node)
                    esc_queue.append(pred_node)
        trapped = sorted(visited - can_escape)
        deadlock_count = len(trapped)
        for joint in trapped[:MAX_WITNESS_SAMPLES]:
            state_map = dict(zip(mkeys, joint))
            deadlock_samples.append({"joint_state": state_map, "witness_path": _reconstruct_witness(joint, parent)})
        if trapped:
            first_map = dict(zip(mkeys, trapped[0]))
            errors.append(
                f"[SpecMachineProductDeadlock] cluster {cluster.cluster_id!r} has {len(trapped)} "
                f"trapped/deadlocked joint state(s) with no escape path to safe_terminal_states "
                f"(first: {first_map} via {_reconstruct_witness(trapped[0], parent)})"
            )
    else:
        safe_escape_mode = "zero_non_self_out_degree"
        for joint in sorted(visited):
            if non_self_out_degree.get(joint, 0) == 0:
                all_terminal = all(specs[idx].states[joint[idx]].terminal for idx in range(len(mkeys)))
                if not all_terminal:
                    deadlock_count += 1
                    state_map = dict(zip(mkeys, joint))
                    if len(deadlock_samples) < MAX_WITNESS_SAMPLES:
                        deadlock_samples.append(
                            {"joint_state": state_map, "witness_path": _reconstruct_witness(joint, parent)}
                        )
        if deadlock_count > 0:
            errors.append(
                f"[SpecMachineProductDeadlock] cluster {cluster.cluster_id!r} has {deadlock_count} "
                f"non-terminal joint deadlock/self-loop trap state(s) with 0 escape transitions "
                f"(first: {deadlock_samples[0]['joint_state']})"
            )

    report: Dict[str, Any] = {
        "cluster_id": cluster.cluster_id,
        "machines": list(mkeys),
        "reachable_states": len(visited),
        "edges_explored": edge_count,
        "forbidden_predicates_checked": len(all_preds),
        "forbidden_violations": forbidden_violation_count,
        "forbidden_samples": forbidden_hits,
        "deadlock_states": deadlock_count,
        "deadlock_samples": deadlock_samples,
        "safe_escape_mode": safe_escape_mode,
        "ok": not errors,
    }
    return report, errors, visited, parent


def verify_pairwise_global_invariants(
    machines_by_key: Mapping[str, Any],
    global_forbidden: Sequence[ForbiddenJointPredicateSpec],
    clusters: Sequence[ProductClusterSpec],
    cluster_graphs: Mapping[str, Tuple[Tuple[str, ...], Set[Tuple[str, ...]], Mapping[Tuple[str, ...], Tuple[Tuple[str, ...], str]]]],
) -> Tuple[Dict[str, Any], List[str]]:
    """Verify every `global_forbidden_joint_states` predicate across reachable joint states plus `t=2` pair inventory."""
    keys = sorted(machines_by_key.keys())
    pair_count = 0
    for i in range(len(keys)):
        si = len(machines_by_key[keys[i]].states)
        for j in range(i + 1, len(keys)):
            sj = len(machines_by_key[keys[j]].states)
            pair_count += si * sj

    errors: List[str] = []
    global_violation_samples: List[Dict[str, Any]] = []
    global_violations_count = 0
    predicates_evaluated_in_cluster = 0
    predicates_evaluated_product = 0

    for pred in global_forbidden:
        pred_machines = set(pred.when.keys())
        covering_clusters = [c for c in clusters if pred_machines.issubset(set(c.machines))]
        if covering_clusters:
            predicates_evaluated_in_cluster += 1
            for cov in covering_clusters:
                mkeys, visited, parent = cluster_graphs[cov.cluster_id]
                for joint in sorted(visited):
                    smap = dict(zip(mkeys, joint))
                    if pred.matches(smap):
                        global_violations_count += 1
                        if len(global_violation_samples) < MAX_WITNESS_SAMPLES:
                            wpath = _reconstruct_witness(joint, parent)
                            global_violation_samples.append(
                                {
                                    "rule_id": pred.rule_id,
                                    "scope": f"cluster:{cov.cluster_id}",
                                    "joint_state": {k: smap[k] for k in sorted(pred_machines)},
                                    "witness_path": wpath,
                                }
                            )
                            errors.append(
                                f"[SpecMachineProductViolation] global predicate {pred.rule_id} "
                                f"({pred.description}) violated in cluster {cov.cluster_id!r} at "
                                f"{ {k: smap[k] for k in sorted(pred_machines)} } via {wpath}"
                            )
        else:
            predicates_evaluated_product += 1
            sub_mkeys = tuple(sorted(pred_machines))
            visited, parent, _rev, _deg, _ec, truncated = _explore_product_graph(
                sub_mkeys,
                machines_by_key,
                max_product_states=DEFAULT_MAX_PRODUCT_STATES,
            )
            if truncated:
                errors.append(
                    f"[SpecMachineProductLimit] global predicate {pred.rule_id!r} product over "
                    f"{list(sub_mkeys)} exceeded max_product_states={DEFAULT_MAX_PRODUCT_STATES}"
                )
            for joint in sorted(visited):
                smap = dict(zip(sub_mkeys, joint))
                if pred.matches(smap):
                    global_violations_count += 1
                    if len(global_violation_samples) < MAX_WITNESS_SAMPLES:
                        wpath = _reconstruct_witness(joint, parent)
                        global_violation_samples.append(
                            {
                                "rule_id": pred.rule_id,
                                "scope": "uncoupled_product",
                                "joint_state": smap,
                                "witness_path": wpath,
                            }
                        )
                        errors.append(
                            f"[SpecMachineProductViolation] global predicate {pred.rule_id} "
                            f"({pred.description}) reachable across uncoupled machines {list(sub_mkeys)} "
                            f"at {smap} via {wpath}"
                        )
                    break

    return (
        {
            "machines_count": len(keys),
            "total_t2_pairs": pair_count,
            "global_predicates_checked": len(global_forbidden),
            "predicates_verified_in_clusters": predicates_evaluated_in_cluster,
            "predicates_verified_uncoupled_product": predicates_evaluated_product,
            "global_violations": global_violations_count,
            "global_violation_samples": global_violation_samples,
            "ok": not errors,
        },
        errors,
    )


def audit_machines_product(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    *,
    invariants_path: Optional[Path] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """Load `spec/machines/*.fsm.yaml` and `cross_fsm_invariants.yaml` and run exact product verification."""
    from sdid.machines import load_fsm_spec, parse_safe_yaml

    errors: List[str] = []
    machines_dir = spec_path / "machines"
    try:
        resolved_dir, _ = ensure_path_inside_root(machines_dir, repo_root, source=f"{spec_rel}/machines")
    except SpecGuardError as exc:
        return {"ok": False, "clusters": [], "pairwise": None}, [f"[SpecMachineProductInvalid] {exc}"]
    if not resolved_dir.is_dir():
        return (
            {"ok": False, "clusters": [], "pairwise": None},
            [f"[SpecMachineProductInvalid] {spec_rel}/machines directory does not exist"],
        )

    machines_by_key: Dict[str, Any] = {}
    seen_ids: Dict[str, str] = {}
    for fsm_file in sorted(resolved_dir.glob("*.fsm.yaml")):
        try:
            resolved_fsm, rel = ensure_path_inside_root(
                fsm_file, repo_root, source=f"{spec_rel}/machines/{fsm_file.name}"
            )
            spec_obj = load_fsm_spec(resolved_fsm, source=rel)
        except SpecGuardError as exc:
            errors.append(f"[SpecMachineInvalid] {exc}")
            continue
        if spec_obj.id in seen_ids:
            errors.append(
                f"[SpecMachineInvalid] {rel}: duplicate state machine id {spec_obj.id!r} "
                f"(already defined in {seen_ids[spec_obj.id]})"
            )
            continue
        seen_ids[spec_obj.id] = rel
        stem = fsm_file.name[: -len(".fsm.yaml")]
        machines_by_key[stem] = spec_obj

    if errors:
        return {"ok": False, "clusters": [], "pairwise": None}, errors

    inv_candidate = invariants_path if invariants_path is not None else (resolved_dir / DEFAULT_INVARIANTS_FILENAME)
    inv_source = str(invariants_path) if invariants_path is not None else f"{spec_rel}/machines/{DEFAULT_INVARIANTS_FILENAME}"
    try:
        resolved_inv, inv_rel = ensure_path_inside_root(inv_candidate, repo_root, source=inv_source)
    except SpecGuardError as exc:
        return {"ok": False, "clusters": [], "pairwise": None}, [f"[SpecMachineProductInvalid] {exc}"]
    if not resolved_inv.is_file():
        return (
            {"ok": False, "clusters": [], "pairwise": None},
            [f"[SpecMachineProductInvalid] Missing invariants file: {inv_rel}"],
        )
    try:
        inv_text = resolved_inv.read_text(encoding="utf-8")
        raw_inv = parse_safe_yaml(inv_text, source=inv_rel)
        inv_doc = parse_cross_fsm_invariants(raw_inv, machines_by_key, source=inv_rel)
    except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
        return {"ok": False, "clusters": [], "pairwise": None}, [f"[SpecMachineProductInvalid] {exc}"]

    cluster_reports: List[Dict[str, Any]] = []
    cluster_graphs: Dict[str, Tuple[Tuple[str, ...], Set[Tuple[str, ...]], Mapping[Tuple[str, ...], Tuple[Tuple[str, ...], str]]]] = {}
    total_reachable = 0
    for cluster in inv_doc.clusters:
        creport, cerrs, visited, parent = verify_cluster_product(
            cluster, machines_by_key, inv_doc.safe_terminal_states
        )
        cluster_reports.append(creport)
        cluster_graphs[cluster.cluster_id] = (cluster.machines, visited, parent)
        total_reachable += int(creport["reachable_states"])
        errors.extend(cerrs)

    pairwise_report: Optional[Dict[str, Any]] = None
    if inv_doc.pairwise_check:
        pairwise_report, perrs = verify_pairwise_global_invariants(
            machines_by_key,
            inv_doc.global_forbidden_joint_states,
            inv_doc.clusters,
            cluster_graphs,
        )
        errors.extend(perrs)

    summary: Dict[str, Any] = {
        "ok": not errors,
        "invariants_id": inv_doc.spec_id,
        "machines_loaded": len(machines_by_key),
        "clusters_verified": len(cluster_reports),
        "total_reachable_joint_states": total_reachable,
        "clusters": cluster_reports,
        "pairwise": pairwise_report,
    }
    return summary, errors


def run_machines_cli(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint implementation for `sdid machines` (`--check`, `--check-si-units`, `--check-product`)."""
    import argparse
    import json
    import sys

    from sdid._spec_yaml import resolve_inside_root
    from sdid.config import ProjectConfig, load_config
    from sdid.machines import audit_machines_and_locks

    parser = argparse.ArgumentParser(
        prog="sdid machines",
        description="Validate declarative YAML state machine specs (`spec/machines/*.fsm.yaml`), SI thresholds, locks, and cross-FSM product invariants.",
    )
    parser.add_argument("--repo-root", type=str, default=".", help="Repository root directory")
    parser.add_argument("--spec-dir", type=str, default=None, help="Spec directory relative to --repo-root")
    parser.add_argument("--config", type=str, default=None, help="Explicit SDID/rule0 config JSON path")
    parser.add_argument("--check", action="store_true", help="Validate all spec/machines/*.fsm.yaml specs and locks")
    parser.add_argument(
        "--check-si-units",
        action="store_true",
        help="Validate SI-typed threshold_refs and ordered_boundaries across spec/machines/*.fsm.yaml",
    )
    parser.add_argument(
        "--check-product",
        action="store_true",
        help="Verify declarative cross-FSM forbidden joint states and deadlock freedom via cross_fsm_invariants.yaml",
    )
    parser.add_argument(
        "--invariants",
        type=str,
        default=None,
        help="Optional explicit path to cross_fsm_invariants.yaml for --check-product",
    )
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON output")
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if not (args.check or args.check_si_units or args.check_product):
        parser.error("Specify at least one of --check, --check-si-units, or --check-product")

    root = Path(args.repo_root).resolve()
    cfg: ProjectConfig = load_config(root, config_path=Path(args.config) if args.config else None)
    eff_spec_dir = args.spec_dir if args.spec_dir is not None else cfg.spec.spec_dir
    machines, errors = audit_machines_and_locks(root, cfg, spec_dir=eff_spec_dir)

    si_summary: Optional[Dict[str, Any]] = None
    if args.check_si_units:
        total_refs = sum(len(m.get("threshold_refs", {})) for m in machines.values())
        total_chains = sum(len(m.get("ordered_boundaries", [])) for m in machines.values())
        si_summary = {
            "checked": True,
            "machines_with_threshold_refs": sum(1 for m in machines.values() if m.get("threshold_refs")),
            "threshold_refs_count": total_refs,
            "ordered_boundaries_count": total_chains,
        }

    product_summary: Optional[Dict[str, Any]] = None
    if args.check_product:
        try:
            spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="sdid machines")
            spec_rel = spec_path.relative_to(root).as_posix()
            inv_path = Path(args.invariants) if args.invariants else None
            if inv_path is not None and not inv_path.is_absolute():
                inv_path = root / inv_path
            product_summary, prod_errors = audit_machines_product(
                spec_path, root, spec_rel, invariants_path=inv_path
            )
            for perr in prod_errors:
                if perr not in errors:
                    errors.append(perr)
        except SpecGuardError as exc:
            errors.append(f"[SpecMachineProductInvalid] {exc}")
            product_summary = {"ok": False, "clusters": [], "pairwise": None}

    ok = not errors
    payload: Dict[str, Any] = {
        "ok": ok,
        "count": len(machines),
        "machines": {k: machines[k] for k in sorted(machines)},
        "errors": errors,
    }
    if si_summary is not None:
        payload["si_units"] = si_summary
    if product_summary is not None:
        payload["product"] = product_summary

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False))
    else:
        if ok:
            parts = [f"{len(machines)} declarative state machine(s) validated in {eff_spec_dir}/machines"]
            if si_summary is not None:
                parts.append(
                    f"SI thresholds={si_summary['threshold_refs_count']} "
                    f"ordered_boundaries={si_summary['ordered_boundaries_count']}"
                )
            if product_summary is not None:
                parts.append(
                    f"product clusters={product_summary['clusters_verified']} "
                    f"reachable_joint_states={product_summary['total_reachable_joint_states']}"
                )
            print("OK: " + "; ".join(parts))
        else:
            for err in errors:
                print(f"SPEC VIOLATION: {err}")
    return 0 if ok else 1
