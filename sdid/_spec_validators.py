"""5-layer SDID + optional Layer-6 Hazard validators for `rule0.spec`.

Pure Python standard library; depends only on `rule0.config`, `rule0._spec_yaml`,
`rule0._spec_decision_meta`, `rule0._spec_parity`, and `rule0._spec_snapshot`.
"""

from __future__ import annotations

import glob as globlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_decision_meta import (
    validate_decision_evidence_refs as _validate_decision_evidence_refs,
    validate_decision_lineage,
    validate_decision_metadata,
)
from sdid._spec_evals import VALID_DEVELOPMENT_TRACKS, parse_and_validate_decision_design_dev_fields
from sdid._spec_parity import validate_optional_test_field, validate_verification_test_refs
from sdid._spec_snapshot import parse_semver
from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    VALID_BLOCKING_FOR,
    VALID_OPEN_QUESTION_KEYS,
    collect_field as _collect_field,
    ensure_path_inside_root as _ensure_path_inside_root,
    load_json_object as _load_json_object,
    normalize_ref_list as _normalize_ref_list,
    parse_yaml_subset_frontmatter,
    require_nonempty_str as _require_nonempty_str,
    require_str_list as _require_str_list,
    resolve_inside_root,
    validate_blocking_for as _validate_blocking_for,
    validate_tracking_issue as _validate_tracking_issue,
)
from sdid.config import ProjectConfig, load_config

VALID_TIERS: frozenset[str] = frozenset(
    {
        "core",
        "domain",
        "service",
        "adapter",
        "interface",
        "runtime",
        "infra",
        "data",
        "eval",
        "tooling",
    }
)

VALID_HAZARD_SEVERITIES: frozenset[str] = frozenset(
    {
        "critical",
        "high",
        "medium",
        "low",
    }
)

VALID_HAZARD_STATUSES: frozenset[str] = frozenset(
    {
        "mitigated",
        "accepted_risk",
        "open",
    }
)

VALID_SIM_COVERAGE_MODES: frozenset[str] = frozenset(
    {
        "sim_executable",
        "sim_modeled_uncalibrated",
        "hw_only_not_sim_modelable",
    }
)
VALID_SIM_COVERAGE_KEYS: frozenset[str] = frozenset(
    {
        "mode",
        "sim_tests",
        "hw_gate_refs",
        "calibration_flag",
    }
)
_CALIBRATION_TRIGGER_RE = re.compile(
    r"\b(?:calibrat\w*|bench\w*|field|hardware|hw|empirical|measur\w*)\b",
    re.IGNORECASE,
)
_HW_GATE_ISSUE_PR_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#?([1-9][0-9]*)$")
_HW_GATE_TICKET_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
_HW_GATE_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")

_HAZARD_ID_RE = re.compile(r"^HAZ-[A-Z0-9]+(?:-[A-Z0-9]+)*$")

HAZ_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "severity",
    "status",
    "affected_nodes",
    "capabilities",
    "mitigated_by_decisions",
    "mitigating_contracts",
    "verification_tests",
    "reopen_triggers",
)

VALID_DECISION_STATUSES: frozenset[str] = frozenset(
    {
        "accepted",
        "provisional",
        "pending_decision",
        "superseded",
        "rejected",
    }
)


TYPED_EVIDENCE_PREFIXES: Tuple[str, ...] = (
    "run:",
    "pr:",
    "issue:",
    "commit:",
    "doc:",
    "test:",
    "audit:",
    "datasheet:",
    "estimate:",
    "assumption:",
)

CAP_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "status",
    "owner_node",
    "tier",
    "schemas",
    "decisions",
    "contracts",
    "source_issues",
    "source_prs",
)

CAP_REQUIRED_HEADINGS: Tuple[str, ...] = (
    "## Purpose & Behavior",
    "## Fail-Closed Invariants",
    "## Abstract Operator Affordances",
)

DEC_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "status",
    "evidence_refs",
    "reopen_triggers",
    "anti_specs",
    "capabilities",
    "source_issues",
    "source_prs",
)

DEC_REQUIRED_HEADINGS: Tuple[str, ...] = (
    "## Context & Evidence",
    "## Decision",
    "## Anti-Specs (Do Not Rebuild)",
)

NODE_REQUIRED_KEYS: Tuple[str, ...] = (
    "id",
    "name",
    "tier",
    "purpose",
    "depends_on",
    "forbidden_deps",
    "capabilities",
)


def validate_system_graph(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    graph_file = spec_path / "architecture" / "system_graph.json"
    source = f"{spec_rel}/architecture/system_graph.json"
    try:
        resolved_graph, source = _ensure_path_inside_root(graph_file, repo_root, source=source)
    except SpecGuardError as exc:
        errors.append(f"[Architecture] {exc}")
        return {}
    if not resolved_graph.is_file():
        errors.append(f"[Architecture] Missing required file {source}")
        return {}

    try:
        payload = _load_json_object(resolved_graph, source=source)
    except SpecGuardError as exc:
        errors.append(f"[Architecture] {exc}")
        return {}

    if "spec_version" in payload and payload["spec_version"] is not None:
        raw_spec_ver = payload["spec_version"]
        if not isinstance(raw_spec_ver, str) or not raw_spec_ver.strip():
            errors.append(f"[Architecture] {source}: 'spec_version' must be a non-empty SemVer string")
        elif parse_semver(raw_spec_ver.strip()) is None:
            errors.append(
                f"[Architecture] {source}: 'spec_version' {raw_spec_ver.strip()!r} is not valid SemVer (expected X.Y.Z)"
            )

    nodes_raw = payload.get("nodes")
    if not isinstance(nodes_raw, list) or not nodes_raw:
        errors.append(f"[Architecture] {source}: 'nodes' must be a non-empty list")
        return {}

    nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for idx, raw_node in enumerate(nodes_raw):
        node_src = f"{source}:nodes[{idx}]"
        if not isinstance(raw_node, dict):
            errors.append(f"[Architecture] {node_src}: node entry must be an object")
            continue
        missing = [k for k in NODE_REQUIRED_KEYS if k not in raw_node]
        if missing:
            errors.append(f"[Architecture] {node_src}: missing required keys {missing}")
            continue
        try:
            nid = _require_nonempty_str(raw_node["id"], field="id", source=node_src)
            name = _require_nonempty_str(raw_node["name"], field="name", source=node_src)
            tier = _require_nonempty_str(raw_node["tier"], field="tier", source=node_src)
            purpose = _require_nonempty_str(raw_node["purpose"], field="purpose", source=node_src)
            depends_on = _require_str_list(raw_node["depends_on"], field="depends_on", source=node_src)
            forbidden_deps = _require_str_list(raw_node["forbidden_deps"], field="forbidden_deps", source=node_src)
            capabilities = _require_str_list(raw_node["capabilities"], field="capabilities", source=node_src)
            module_globs = (
                _require_str_list(raw_node["module_globs"], field="module_globs", source=node_src)
                if "module_globs" in raw_node
                else []
            )
        except SpecGuardError as exc:
            errors.append(f"[Architecture] {exc}")
            continue

        if tier not in VALID_TIERS:
            errors.append(f"[Architecture] {node_src}: invalid tier {tier!r}; allowed={sorted(VALID_TIERS)}")
        if nid in nodes_by_id:
            errors.append(f"[Architecture] {source}: duplicate node id {nid!r}")
            continue

        node_entry: Dict[str, Any] = {
            "id": nid,
            "name": name,
            "tier": tier,
            "purpose": purpose,
            "depends_on": depends_on,
            "forbidden_deps": forbidden_deps,
            "capabilities": capabilities,
        }
        if module_globs:
            node_entry["module_globs"] = module_globs
        if "development_track" in raw_node and raw_node["development_track"] is not None:
            ok_track, track_val = _collect_field(
                _require_nonempty_str,
                raw_node["development_track"],
                field="development_track",
                source=node_src,
                errors=errors,
                prefix="[Architecture]",
                default="",
            )
            if ok_track:
                if track_val not in VALID_DEVELOPMENT_TRACKS:
                    errors.append(
                        f"[Architecture] {node_src}: development_track {track_val!r} "
                        f"must be one of {VALID_DEVELOPMENT_TRACKS}"
                    )
                else:
                    node_entry["development_track"] = track_val
        if "public_summary" in raw_node and raw_node["public_summary"] is not None:
            ok_ps, ps_val = _collect_field(
                _require_nonempty_str,
                raw_node["public_summary"],
                field="public_summary",
                source=node_src,
                errors=errors,
                prefix="[Architecture]",
                default="",
            )
            if ok_ps:
                node_entry["public_summary"] = ps_val
        if "pattern_archetypes" in raw_node and raw_node["pattern_archetypes"] is not None:
            ok_pa, pa_val = _collect_field(
                _require_str_list,
                raw_node["pattern_archetypes"],
                field="pattern_archetypes",
                source=node_src,
                errors=errors,
                prefix="[Architecture]",
                default=[],
            )
            if ok_pa and pa_val:
                node_entry["pattern_archetypes"] = pa_val
        nodes_by_id[nid] = node_entry

    for nid, node in sorted(nodes_by_id.items()):
        for dep in node["depends_on"]:
            if dep == nid:
                errors.append(f"[Architecture] Node {nid!r} has self-dependency in depends_on")
            elif dep not in nodes_by_id:
                errors.append(f"[Architecture] Node {nid!r} depends_on unknown node {dep!r}")
        for fdep in node["forbidden_deps"]:
            if fdep == nid:
                errors.append(f"[Architecture] Node {nid!r} lists itself in forbidden_deps")
            elif fdep not in nodes_by_id:
                errors.append(f"[Architecture] Node {nid!r} forbidden_deps references unknown node {fdep!r}")
        overlap = sorted(set(node["depends_on"]) & set(node["forbidden_deps"]))
        if overlap:
            errors.append(f"[Architecture] Node {nid!r} both depends_on and forbids {overlap}")

    # Cycle detection (3-color DFS)
    state: Dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    reported_cycles: Set[Tuple[str, ...]] = set()

    def _dfs_cycle(curr: str, stack: List[str]) -> None:
        state[curr] = 1
        stack.append(curr)
        for nxt in nodes_by_id[curr]["depends_on"]:
            if nxt not in nodes_by_id or nxt == curr:
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                cyc_start = stack.index(nxt)
                cyc = tuple(stack[cyc_start:] + [nxt])
                if cyc not in reported_cycles:
                    reported_cycles.add(cyc)
                    errors.append(f"[Architecture] Dependency cycle detected: {' -> '.join(cyc)}")
            elif nxt_state == 0:
                _dfs_cycle(nxt, stack)
        stack.pop()
        state[curr] = 2

    for nid in sorted(nodes_by_id):
        if state.get(nid, 0) == 0:
            _dfs_cycle(nid, [])

    # Transitive forbidden_deps check (only on reachable nodes; safe even if cycles exist)
    for nid, node in sorted(nodes_by_id.items()):
        forbidden_set = set(node["forbidden_deps"])
        if not forbidden_set:
            continue
        visited: Set[str] = set()
        queue: List[str] = [d for d in node["depends_on"] if d in nodes_by_id and d != nid]
        while queue:
            cur = queue.pop(0)
            if cur in visited:
                continue
            visited.add(cur)
            if cur in forbidden_set and cur not in node["depends_on"]:
                errors.append(f"[Architecture] Node {nid!r} transitively depends on forbidden node {cur!r}")
            for nxt in nodes_by_id[cur]["depends_on"]:
                if nxt in nodes_by_id and nxt not in visited and nxt != nid:
                    queue.append(nxt)

    return nodes_by_id


def validate_schemas(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    schemas_dir = spec_path / "schemas"
    try:
        resolved_dir, _ = _ensure_path_inside_root(schemas_dir, repo_root, source=f"{spec_rel}/schemas")
    except SpecGuardError as exc:
        errors.append(f"[Schemas] {exc}")
        return {}
    if not resolved_dir.is_dir():
        errors.append(f"[Schemas] Missing directory {spec_rel}/schemas")
        return {}

    out: Dict[str, Dict[str, Any]] = {}
    for schema_file in sorted(resolved_dir.glob("*.schema.json")):
        try:
            resolved_schema, rel = _ensure_path_inside_root(
                schema_file, repo_root, source=f"{spec_rel}/schemas/{schema_file.name}"
            )
            obj = _load_json_object(resolved_schema, source=rel)
            title = _require_nonempty_str(obj.get("title"), field="title", source=rel)
            schema_type = _require_nonempty_str(obj.get("type"), field="type", source=rel)
            props = obj.get("properties")
            if not isinstance(props, dict):
                raise SpecGuardError(f"{rel}: Field 'properties' must be a JSON object")
        except SpecGuardError as exc:
            errors.append(f"[Schemas] {exc}")
            continue
        out[rel] = {
            "path": rel,
            "title": title,
            "type": schema_type,
            "properties": sorted(str(k) for k in props.keys()),
        }
    return out


def _validate_optional_verification_tests(
    fm: Mapping[str, Any],
    *,
    repo_root: Path,
    rel: str,
    prefix: str,
    errors: List[str],
) -> Optional[List[str]]:
    return validate_optional_test_field(
        fm, field="verification_tests", repo_root=repo_root, rel=rel, prefix=prefix, errors=errors
    )


def _validate_optional_negative_tests(
    fm: Mapping[str, Any],
    *,
    repo_root: Path,
    rel: str,
    prefix: str,
    errors: List[str],
) -> Optional[List[str]]:
    return validate_optional_test_field(
        fm,
        field="negative_verification_tests",
        repo_root=repo_root,
        rel=rel,
        prefix=prefix,
        errors=errors,
        require_node_id=True,
        require_negative_assertion=True,
    )


def validate_capabilities(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    schemas_by_path: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> Tuple[Dict[str, Dict[str, Any]], Set[str]]:
    cap_dir = spec_path / "capabilities"
    try:
        resolved_dir, _ = _ensure_path_inside_root(cap_dir, repo_root, source=f"{spec_rel}/capabilities")
    except SpecGuardError as exc:
        errors.append(f"[Capabilities] {exc}")
        return {}, set()
    if not resolved_dir.is_dir():
        errors.append(f"[Capabilities] Missing directory {spec_rel}/capabilities")
        return {}, set()

    root_res = repo_root.resolve()
    caps: Dict[str, Dict[str, Any]] = {}
    contracts: Set[str] = set()

    for cap_file in sorted(resolved_dir.glob("CAP-*.md")):
        try:
            resolved_cap, rel = _ensure_path_inside_root(
                cap_file, repo_root, source=f"{spec_rel}/capabilities/{cap_file.name}"
            )
            raw = resolved_cap.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(raw, source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Capabilities] {exc}")
            continue

        fm = parsed.frontmatter
        missing_keys = [k for k in CAP_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing_keys:
            errors.append(f"[Capabilities] {rel}: missing required frontmatter keys {missing_keys}")
            continue

        ok_id, cid = _collect_field(_require_nonempty_str, fm["id"], field="id", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_title, title = _collect_field(_require_nonempty_str, fm["title"], field="title", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_status, status = _collect_field(_require_nonempty_str, fm["status"], field="status", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_owner, owner_node = _collect_field(_require_nonempty_str, fm["owner_node"], field="owner_node", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_tier, tier = _collect_field(_require_nonempty_str, fm["tier"], field="tier", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_schemas, schema_refs = _collect_field(_require_str_list, fm["schemas"], field="schemas", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_decs, decision_refs = _collect_field(_require_str_list, fm["decisions"], field="decisions", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_contracts, contract_refs = _collect_field(_require_str_list, fm["contracts"], field="contracts", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_issues, source_issues = _collect_field(_normalize_ref_list, fm["source_issues"], field="source_issues", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_prs, source_prs = _collect_field(_normalize_ref_list, fm["source_prs"], field="source_prs", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        if not all([ok_id, ok_title, ok_status, ok_owner, ok_tier, ok_schemas, ok_decs, ok_contracts, ok_issues, ok_prs]):
            for req_h in CAP_REQUIRED_HEADINGS:
                if req_h not in parsed.headings:
                    errors.append(f"[Capabilities] {rel}: missing required body heading {req_h!r}")
            continue

        if cid != cap_file.stem:
            errors.append(f"[Capabilities] {rel}: id {cid!r} must match filename stem {cap_file.stem!r}")
        if cid in caps:
            errors.append(f"[Capabilities] {rel}: duplicate capability id {cid!r}")
            continue
        if tier not in VALID_TIERS:
            errors.append(f"[Capabilities] {rel}: invalid tier {tier!r}; allowed={sorted(VALID_TIERS)}")
        if owner_node not in nodes_by_id:
            errors.append(f"[Capabilities] {rel}: unknown owner_node {owner_node!r}")

        norm_schemas: List[str] = []
        for s_ref in schema_refs:
            try:
                resolved = resolve_inside_root(s_ref, repo_root, field="schemas", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Capabilities] {exc}")
                continue
            s_rel = resolved.relative_to(root_res).as_posix()
            if not resolved.is_file():
                errors.append(f"[Capabilities] {rel}: referenced schema does not exist: {s_ref!r}")
            elif s_rel not in schemas_by_path:
                errors.append(f"[Capabilities] {rel}: schema {s_ref!r} is not a validated spec schema")
            norm_schemas.append(s_rel)

        norm_contracts: List[str] = []
        for c_ref in contract_refs:
            try:
                resolved = resolve_inside_root(c_ref, repo_root, field="contracts", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Capabilities] {exc}")
                continue
            c_rel = resolved.relative_to(root_res).as_posix()
            if not resolved.is_file():
                errors.append(f"[Capabilities] {rel}: referenced contract does not exist: {c_ref!r}")
            else:
                contracts.add(c_rel)
            norm_contracts.append(c_rel)

        for req_h in CAP_REQUIRED_HEADINGS:
            if req_h not in parsed.headings:
                errors.append(f"[Capabilities] {rel}: missing required body heading {req_h!r}")

        vtests = _validate_optional_verification_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Capabilities]", errors=errors
        )
        neg_vtests = _validate_optional_negative_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Capabilities]", errors=errors
        )
        has_retired_decs = "retired_decisions" in fm and fm["retired_decisions"] is not None
        retired_decision_refs: List[str] = []
        if has_retired_decs:
            _ok_ret, retired_decision_refs = _collect_field(
                _require_str_list,
                fm["retired_decisions"],
                field="retired_decisions",
                source=rel,
                errors=errors,
                prefix="[Capabilities]",
                default=[],
            )

        cap_entry: Dict[str, Any] = {
            "id": cid,
            "path": rel,
            "title": title,
            "status": status,
            "owner_node": owner_node,
            "tier": tier,
            "schemas": sorted(set(norm_schemas)),
            "decisions": sorted(set(decision_refs)),
            "contracts": sorted(set(norm_contracts)),
            "source_issues": sorted(set(source_issues)),
            "source_prs": sorted(set(source_prs)),
        }
        if has_retired_decs:
            cap_entry["retired_decisions"] = sorted(set(retired_decision_refs))
        if vtests is not None:
            cap_entry["verification_tests"] = vtests
        if neg_vtests is not None:
            cap_entry["negative_verification_tests"] = neg_vtests
        if "public_summary" in fm and fm["public_summary"] is not None:
            ok_ps, ps_val = _collect_field(
                _require_nonempty_str,
                fm["public_summary"],
                field="public_summary",
                source=rel,
                errors=errors,
                prefix="[Capabilities]",
                default="",
            )
            if ok_ps:
                cap_entry["public_summary"] = ps_val
        caps[cid] = cap_entry

    return caps, contracts


def _validate_decision_pending_fields(
    fm: Mapping[str, Any],
    *,
    did: str,
    rel: str,
    status: str,
    errors: List[str],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    extra: Dict[str, Any] = {}
    is_pending = status == "pending_decision"

    if is_pending or ("default_in_code" in fm and fm["default_in_code"] is not None):
        if "default_in_code" not in fm:
            errors.append(f"[Decisions] {rel}: pending_decision requires non-empty 'default_in_code'")
        else:
            ok, val = _collect_field(
                _require_nonempty_str, fm["default_in_code"], field="default_in_code", source=rel, errors=errors, prefix="[Decisions]"
            )
            if ok:
                extra["default_in_code"] = val

    if is_pending or ("blocking_for" in fm and fm["blocking_for"] is not None):
        if "blocking_for" not in fm:
            errors.append(
                f"[Decisions] {rel}: pending_decision requires 'blocking_for' in {sorted(VALID_BLOCKING_FOR)}"
            )
        else:
            ok, val = _collect_field(
                _validate_blocking_for, fm["blocking_for"], field="blocking_for", source=rel, errors=errors, prefix="[Decisions]"
            )
            if ok:
                extra["blocking_for"] = val

    if is_pending or ("options" in fm and fm["options"] is not None):
        if "options" not in fm:
            errors.append(f"[Decisions] {rel}: pending_decision requires non-empty 'options' list")
        else:
            ok, val = _collect_field(
                _require_str_list,
                fm["options"],
                field="options",
                source=rel,
                allow_empty=False,
                errors=errors,
                prefix="[Decisions]",
            )
            if ok:
                extra["options"] = val

    if "tracking_issue" in fm and fm["tracking_issue"] is not None:
        ok, val = _collect_field(
            _validate_tracking_issue, fm["tracking_issue"], field="tracking_issue", source=rel, errors=errors, prefix="[Decisions]"
        )
        if ok:
            extra["tracking_issue"] = val

    open_questions: List[Dict[str, Any]] = []
    if "open_questions" in fm:
        raw_oqs = fm["open_questions"]
        if not isinstance(raw_oqs, list):
            errors.append(f"[Decisions] {rel}: Field 'open_questions' must be a list of objects")
        else:
            seen_oq_ids: Set[str] = set()
            for idx, raw_oq in enumerate(raw_oqs):
                oq_src = f"{rel}:open_questions[{idx}]"
                if not isinstance(raw_oq, dict):
                    errors.append(f"[Decisions] {oq_src}: entry must be a mapping object")
                    continue
                unknown = sorted(set(raw_oq.keys()) - VALID_OPEN_QUESTION_KEYS)
                if unknown:
                    errors.append(f"[Decisions] {oq_src}: unknown key(s) {unknown}")
                    continue

                if "id" in raw_oq:
                    ok_id, oq_id = _collect_field(
                        _require_nonempty_str, raw_oq["id"], field="id", source=oq_src, errors=errors, prefix="[Decisions]", default=""
                    )
                else:
                    ok_id, oq_id = True, f"{did}-OQ{idx + 1}"
                if ok_id and oq_id in seen_oq_ids:
                    errors.append(f"[Decisions] {oq_src}: duplicate open_question id {oq_id!r}")
                    ok_id = False
                elif ok_id:
                    seen_oq_ids.add(oq_id)

                if "question" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'question'")
                    ok_q, question = False, ""
                else:
                    ok_q, question = _collect_field(
                        _require_nonempty_str, raw_oq["question"], field="question", source=oq_src, errors=errors, prefix="[Decisions]", default=""
                    )

                if "default_in_code" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'default_in_code'")
                    ok_def, default_in_code = False, ""
                else:
                    ok_def, default_in_code = _collect_field(
                        _require_nonempty_str,
                        raw_oq["default_in_code"],
                        field="default_in_code",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                        default="",
                    )

                if "blocking_for" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'blocking_for'")
                    ok_blk, blocking_for = False, ""
                else:
                    ok_blk, blocking_for = _collect_field(
                        _validate_blocking_for,
                        raw_oq["blocking_for"],
                        field="blocking_for",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                        default="",
                    )

                if "options" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'options'")
                    ok_opts, options = False, []
                else:
                    ok_opts, options = _collect_field(
                        _require_str_list,
                        raw_oq["options"],
                        field="options",
                        source=oq_src,
                        allow_empty=False,
                        errors=errors,
                        prefix="[Decisions]",
                        default=[],
                    )

                tracking_issue: Optional[str] = None
                ok_ti = True
                if "tracking_issue" in raw_oq and raw_oq["tracking_issue"] is not None:
                    ok_ti, tracking_issue = _collect_field(
                        _validate_tracking_issue,
                        raw_oq["tracking_issue"],
                        field="tracking_issue",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                    )

                if all([ok_id, ok_q, ok_def, ok_blk, ok_opts, ok_ti]):
                    oq_entry: Dict[str, Any] = {
                        "id": oq_id,
                        "question": question,
                        "default_in_code": default_in_code,
                        "blocking_for": blocking_for,
                        "options": options,
                    }
                    if tracking_issue is not None:
                        oq_entry["tracking_issue"] = tracking_issue
                    open_questions.append(oq_entry)

    return extra, open_questions


def validate_decisions(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    ledger_outcomes: Optional[Mapping[str, Set[str]]],
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    dec_dir = spec_path / "decisions"
    try:
        resolved_dir, _ = _ensure_path_inside_root(dec_dir, repo_root, source=f"{spec_rel}/decisions")
    except SpecGuardError as exc:
        errors.append(f"[Decisions] {exc}")
        return {}
    if not resolved_dir.is_dir():
        errors.append(f"[Decisions] Missing directory {spec_rel}/decisions")
        return {}

    decs: Dict[str, Dict[str, Any]] = {}
    for dec_file in sorted(resolved_dir.glob("DEC-*.md")):
        try:
            resolved_dec, rel = _ensure_path_inside_root(
                dec_file, repo_root, source=f"{spec_rel}/decisions/{dec_file.name}"
            )
            raw = resolved_dec.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(
                raw,
                source=rel,
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
            )
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Decisions] {exc}")
            continue

        fm = parsed.frontmatter
        missing_keys = [k for k in DEC_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing_keys:
            errors.append(f"[Decisions] {rel}: missing required frontmatter keys {missing_keys}")
            continue

        ok_id, did = _collect_field(_require_nonempty_str, fm["id"], field="id", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_title, title = _collect_field(_require_nonempty_str, fm["title"], field="title", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_status, status = _collect_field(_require_nonempty_str, fm["status"], field="status", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_ev, evidence_refs = _collect_field(_require_str_list, fm["evidence_refs"], field="evidence_refs", source=rel, allow_empty=False, errors=errors, prefix="[Decisions]", default=[])
        ok_rt, reopen_triggers = _collect_field(_require_str_list, fm["reopen_triggers"], field="reopen_triggers", source=rel, allow_empty=False, errors=errors, prefix="[Decisions]", default=[])
        ok_anti, anti_specs = _collect_field(_require_str_list, fm["anti_specs"], field="anti_specs", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_caps, cap_refs = _collect_field(_require_str_list, fm["capabilities"], field="capabilities", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_issues, source_issues = _collect_field(_normalize_ref_list, fm["source_issues"], field="source_issues", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_prs, source_prs = _collect_field(_normalize_ref_list, fm["source_prs"], field="source_prs", source=rel, errors=errors, prefix="[Decisions]", default=[])
        if not all([ok_id, ok_title, ok_status, ok_ev, ok_rt, ok_anti, ok_caps, ok_issues, ok_prs]):
            for req_h in DEC_REQUIRED_HEADINGS:
                if req_h not in parsed.headings:
                    errors.append(f"[Decisions] {rel}: missing required body heading {req_h!r}")
            continue

        if did != dec_file.stem:
            errors.append(f"[Decisions] {rel}: id {did!r} must match filename stem {dec_file.stem!r}")
        if did in decs:
            errors.append(f"[Decisions] {rel}: duplicate decision id {did!r}")
            continue
        if status not in VALID_DECISION_STATUSES:
            errors.append(
                f"[Decisions] {rel}: invalid status {status!r}; allowed={sorted(VALID_DECISION_STATUSES)}"
            )

        _validate_decision_evidence_refs(
            did=did,
            rel=rel,
            status=status,
            evidence_refs=evidence_refs,
            repo_root=repo_root,
            ledger_outcomes=ledger_outcomes,
            errors=errors,
        )

        extra_fields, open_questions = _validate_decision_pending_fields(
            fm,
            did=did,
            rel=rel,
            status=status,
            errors=errors,
        )

        for req_h in DEC_REQUIRED_HEADINGS:
            if req_h not in parsed.headings:
                errors.append(f"[Decisions] {rel}: missing required body heading {req_h!r}")

        vtests = _validate_optional_verification_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Decisions]", errors=errors
        )
        neg_vtests = _validate_optional_negative_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Decisions]", errors=errors
        )
        sim_cov = validate_sim_coverage(
            fm,
            repo_root=repo_root,
            rel=rel,
            prefix="[Decisions]",
            reopen_triggers=reopen_triggers,
            evidence_refs=evidence_refs,
            errors=errors,
        )

        dec_entry: Dict[str, Any] = {
            "id": did,
            "path": rel,
            "title": title,
            "status": status,
            "evidence_refs": sorted(set(evidence_refs)),
            "reopen_triggers": list(reopen_triggers),
            "anti_specs": list(anti_specs),
            "capabilities": sorted(set(cap_refs)),
            "source_issues": sorted(set(source_issues)),
            "source_prs": sorted(set(source_prs)),
        }
        if "advisory_only" in fm and fm["advisory_only"] is not None:
            if isinstance(fm["advisory_only"], bool):
                dec_entry["advisory_only"] = fm["advisory_only"]
            else:
                errors.append(f"[Decisions] {rel}: 'advisory_only' must be a boolean when provided")
        for pat_key in ("design_pattern", "rejected_antipattern", "language_feature_or_stdlib"):
            if pat_key in fm and fm[pat_key] is not None:
                raw_pv = fm[pat_key]
                if isinstance(raw_pv, str) and raw_pv.strip():
                    dec_entry[pat_key] = raw_pv.strip()
                elif isinstance(raw_pv, list) and all(isinstance(x, str) and x.strip() for x in raw_pv) and raw_pv:
                    dec_entry[pat_key] = [x.strip() for x in raw_pv]
                else:
                    errors.append(
                        f"[Decisions] {rel}: '{pat_key}' must be a non-empty string or list of non-empty strings"
                    )
        if vtests is not None:
            dec_entry["verification_tests"] = vtests
        if neg_vtests is not None:
            dec_entry["negative_verification_tests"] = neg_vtests
        if sim_cov is not None:
            dec_entry["sim_coverage"] = sim_cov
        dec_entry.update(extra_fields)
        if open_questions:
            dec_entry["open_questions"] = open_questions
        dec_entry.update(validate_decision_metadata(fm, did=did, rel=rel, errors=errors))
        dec_entry.update(
            parse_and_validate_decision_design_dev_fields(
                fm,
                rel=rel,
                dec_status=status,
                errors=errors,
                ledger_outcomes=ledger_outcomes,
            )
        )
        decs[did] = dec_entry

    return decs


def validate_cross_links(
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> None:
    # Node <-> Capability symmetry
    for nid, node in sorted(nodes_by_id.items()):
        for cid in node["capabilities"]:
            if cid not in caps:
                errors.append(f"[CrossLink] Node {nid!r} references unknown capability {cid!r}")
            elif caps[cid]["owner_node"] != nid:
                errors.append(
                    f"[CrossLink] Node {nid!r} lists capability {cid!r}, "
                    f"but {cid!r} has owner_node={caps[cid]['owner_node']!r}"
                )

    for cid, cap in sorted(caps.items()):
        owner = cap["owner_node"]
        if owner in nodes_by_id and cid not in nodes_by_id[owner]["capabilities"]:
            errors.append(
                f"[CrossLink] Capability {cid!r} declares owner_node={owner!r}, "
                f"but node {owner!r} omits {cid!r} from capabilities"
            )
        for did in cap["decisions"]:
            if did not in decs:
                errors.append(f"[CrossLink] Capability {cid!r} references unknown decision {did!r}")
            elif cid not in decs[did]["capabilities"]:
                errors.append(
                    f"[CrossLink] Capability {cid!r} references decision {did!r}, "
                    f"but {did!r} omits {cid!r} from capabilities"
                )
        active_dec_set = set(cap["decisions"])
        for did in cap.get("retired_decisions") or ():
            if did not in decs:
                errors.append(f"[CrossLink] Capability {cid!r} retired_decisions references unknown decision {did!r}")
            elif did in active_dec_set:
                errors.append(
                    f"[CrossLink] Capability {cid!r} lists decision {did!r} in both decisions and retired_decisions"
                )
            elif str(decs[did].get("status") or "").strip() not in ("rejected", "superseded"):
                errors.append(
                    f"[CrossLink] Capability {cid!r} retired_decisions lists non-retired decision {did!r} "
                    f"(status={decs[did].get('status')!r}); only 'rejected' or 'superseded' decisions belong in retired_decisions"
                )
            elif cid not in decs[did]["capabilities"]:
                errors.append(
                    f"[CrossLink] Capability {cid!r} retired_decisions references decision {did!r}, "
                    f"but {did!r} omits {cid!r} from capabilities"
                )

    for did, dec in sorted(decs.items()):
        dec_status = str(dec.get("status") or "").strip()
        for cid in dec["capabilities"]:
            if cid not in caps:
                errors.append(f"[CrossLink] Decision {did!r} references unknown capability {cid!r}")
            elif dec_status in ("rejected", "superseded"):
                # Option A (CAP.retired_decisions) and Option B (one-way DEC.capabilities omitted from active CAP.decisions)
                # are both valid so rejected/superseded anti_specs stay wired to --context-for without polluting active CAP.decisions.
                continue
            elif did not in caps[cid]["decisions"]:
                errors.append(
                    f"[CrossLink] Decision {did!r} references capability {cid!r}, "
                    f"but {cid!r} omits {did!r} from decisions"
                )
    validate_decision_lineage(decs, errors)


def validate_stale_decision_links(
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
) -> List[str]:
    """Flag active `CAP-*.md` docs listing `rejected` or `superseded` `DEC-*` IDs in active `decisions:` (`#73`)."""
    findings: List[str] = []
    for cid, cap in sorted(caps.items()):
        cap_status = str(cap.get("status") or "").strip().lower()
        if cap_status in ("deprecated", "retired"):
            continue
        for did in cap.get("decisions") or ():
            if did not in decs:
                continue
            dec_status = str(decs[did].get("status") or "").strip()
            if dec_status in ("rejected", "superseded"):
                findings.append(
                    f"[SpecStaleDecisionLink] {cap['path']} ({cid}, status={cap.get('status')!r}): "
                    f"active 'decisions' lists {dec_status} decision {did} ({decs[did]['path']}); "
                    f"move {did} to 'retired_decisions' (or omit it from active 'decisions' while keeping "
                    f"{did}.capabilities for anti_specs) so agents do not treat a {dec_status} design as active"
                )
    return findings


def resolve_ledger_paths(
    root: Path,
    *,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    cfg: Optional[ProjectConfig] = None,
    errors: List[str],
) -> Optional[List[Path]]:
    raw_specs: List[Tuple[str | Path, bool]] = []
    if ledger_path is not None:
        raw_specs.append((ledger_path, False))
    for lp in ledger_paths:
        raw_specs.append((lp, False))

    if not raw_specs and verify_ledger:
        eff_cfg = cfg if cfg is not None else load_config(root)
        if eff_cfg.spec.ledger_paths:
            for lp in eff_cfg.spec.ledger_paths:
                raw_specs.append((lp, True))
        else:
            raw_specs.append((eff_cfg.ledger.default_ledger_relpath, True))

    if not raw_specs:
        return None

    resolved_files: List[Path] = []
    seen: Set[Path] = set()
    for raw, confine_to_root in raw_specs:
        raw_str = str(raw)
        if any(ch in raw_str for ch in ("*", "?", "[")):
            pattern = raw_str if os.path.isabs(raw_str) else str(root / raw_str)
            matches = sorted(Path(p).resolve() for p in globlib.glob(pattern, recursive=True) if Path(p).is_file())
            if not matches:
                errors.append(f"[Ledger] Ledger glob pattern matched 0 files: {raw_str!r}")
                continue
            for m in matches:
                if confine_to_root:
                    try:
                        _ensure_path_inside_root(m, root, source="spec.ledger_paths")
                    except SpecGuardError as exc:
                        errors.append(f"[Ledger] {exc}")
                        continue
                if m not in seen:
                    seen.add(m)
                    resolved_files.append(m)
        else:
            cand = Path(raw_str)
            if not cand.is_absolute():
                cand = (root / cand).resolve()
            else:
                cand = cand.resolve()
            if confine_to_root:
                try:
                    _ensure_path_inside_root(cand, root, source="spec.ledger_paths")
                except SpecGuardError as exc:
                    errors.append(f"[Ledger] {exc}")
                    continue
            if not cand.is_file():
                errors.append(f"[Ledger] Ledger file does not exist: {cand}")
                continue
            if cand not in seen:
                seen.add(cand)
                resolved_files.append(cand)
    return resolved_files


def build_coverage(
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
) -> Dict[str, Any]:
    issue_map: Dict[str, Dict[str, List[str]]] = {}
    pr_map: Dict[str, Dict[str, List[str]]] = {}

    def _record(target: Dict[str, Dict[str, List[str]]], ref: str, kind: str, item_id: str) -> None:
        bucket = target.setdefault(ref, {"capabilities": [], "decisions": []})
        if item_id not in bucket[kind]:
            bucket[kind].append(item_id)

    for cid, cap in sorted(caps.items()):
        for issue_ref in cap["source_issues"]:
            _record(issue_map, issue_ref, "capabilities", cid)
        for pr_ref in cap["source_prs"]:
            _record(pr_map, pr_ref, "capabilities", cid)

    for did, dec in sorted(decs.items()):
        for issue_ref in dec["source_issues"]:
            _record(issue_map, issue_ref, "decisions", did)
        for pr_ref in dec["source_prs"]:
            _record(pr_map, pr_ref, "decisions", did)

    for mapping in (issue_map, pr_map):
        for bucket in mapping.values():
            bucket["capabilities"].sort()
            bucket["decisions"].sort()

    sorted_issues = sorted(issue_map.keys())
    sorted_prs = sorted(pr_map.keys())
    return {
        "source_issues": sorted_issues,
        "source_prs": sorted_prs,
        "issue_count": len(sorted_issues),
        "pr_count": len(sorted_prs),
        "issues": {k: issue_map[k] for k in sorted_issues},
        "prs": {k: pr_map[k] for k in sorted_prs},
    }


def collect_pending_decisions(decs: Mapping[str, Mapping[str, Any]]) -> List[Dict[str, Any]]:
    pending: List[Dict[str, Any]] = []
    for did in sorted(decs):
        dec = decs[did]
        if dec["status"] == "pending_decision":
            entry: Dict[str, Any] = {
                "kind": "pending_decision",
                "decision_id": did,
                "item_id": did,
                "path": dec["path"],
                "summary": dec["title"],
                "default_in_code": dec.get("default_in_code", ""),
                "blocking_for": dec.get("blocking_for", "none"),
                "options": list(dec.get("options") or ()),
            }
            if dec.get("tracking_issue") is not None:
                entry["tracking_issue"] = dec["tracking_issue"]
            pending.append(entry)
        for oq in dec.get("open_questions") or ():
            oq_entry: Dict[str, Any] = {
                "kind": "open_question",
                "decision_id": did,
                "item_id": oq["id"],
                "path": dec["path"],
                "summary": oq["question"],
                "default_in_code": oq["default_in_code"],
                "blocking_for": oq["blocking_for"],
                "options": list(oq["options"]),
            }
            if oq.get("tracking_issue") is not None:
                oq_entry["tracking_issue"] = oq["tracking_issue"]
            pending.append(oq_entry)
    pending.sort(key=lambda item: (item["decision_id"], item["kind"], item["item_id"]))
    return pending


def validate_hazards(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
    errors: List[str],
    *,
    configured_hazards_dir: Optional[str] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Set[str]]:
    if configured_hazards_dir is not None:
        try:
            resolved_dir = resolve_inside_root(
                configured_hazards_dir, repo_root, field="hazards_dir", source="Hazards"
            )
        except SpecGuardError as exc:
            errors.append(f"[Hazards] {exc}")
            return {}, set()
        if not resolved_dir.is_dir():
            errors.append(f"[Hazards] Configured hazards directory does not exist: {configured_hazards_dir!r}")
            return {}, set()
    else:
        default_dir = spec_path / "hazards"
        if not (default_dir.exists() or default_dir.is_symlink()):
            return {}, set()
        try:
            resolved_dir, _ = _ensure_path_inside_root(default_dir, repo_root, source=f"{spec_rel}/hazards")
        except SpecGuardError as exc:
            errors.append(f"[Hazards] {exc}")
            return {}, set()
        if not resolved_dir.is_dir():
            errors.append(f"[Hazards] Hazards path is not a directory: {spec_rel}/hazards")
            return {}, set()

    root_res = repo_root.resolve()
    hazards: Dict[str, Dict[str, Any]] = {}
    referenced_contracts: Set[str] = set()

    for haz_file in sorted(resolved_dir.glob("HAZ-*.md")):
        try:
            resolved_haz, rel = _ensure_path_inside_root(
                haz_file, repo_root, source=f"{haz_file.parent.name}/{haz_file.name}"
            )
            raw = resolved_haz.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(
                raw,
                source=rel,
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
            )
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Hazards] {exc}")
            continue

        if not parsed.body.strip():
            errors.append(f"[Hazards] {rel}: hazard body must not be empty")

        fm = parsed.frontmatter
        missing_keys = [k for k in HAZ_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing_keys:
            errors.append(f"[Hazards] {rel}: missing required frontmatter keys {missing_keys}")
            continue

        ok_id, hid = _collect_field(_require_nonempty_str, fm["id"], field="id", source=rel, errors=errors, prefix="[Hazards]", default="")
        ok_title, title = _collect_field(_require_nonempty_str, fm["title"], field="title", source=rel, errors=errors, prefix="[Hazards]", default="")
        ok_sev, severity = _collect_field(_require_nonempty_str, fm["severity"], field="severity", source=rel, errors=errors, prefix="[Hazards]", default="")
        ok_status, status = _collect_field(_require_nonempty_str, fm["status"], field="status", source=rel, errors=errors, prefix="[Hazards]", default="")
        ok_nodes, affected_nodes = _collect_field(_require_str_list, fm["affected_nodes"], field="affected_nodes", source=rel, errors=errors, prefix="[Hazards]", default=[], allow_empty=False)
        ok_caps, cap_refs = _collect_field(_require_str_list, fm["capabilities"], field="capabilities", source=rel, errors=errors, prefix="[Hazards]", default=[])
        ok_decs, dec_refs = _collect_field(_require_str_list, fm["mitigated_by_decisions"], field="mitigated_by_decisions", source=rel, errors=errors, prefix="[Hazards]", default=[])
        ok_ctrs, ctr_refs = _collect_field(_require_str_list, fm["mitigating_contracts"], field="mitigating_contracts", source=rel, errors=errors, prefix="[Hazards]", default=[])
        ok_tests, test_refs = _collect_field(_require_str_list, fm["verification_tests"], field="verification_tests", source=rel, errors=errors, prefix="[Hazards]", default=[])
        ok_triggers, reopen_triggers = _collect_field(_require_str_list, fm["reopen_triggers"], field="reopen_triggers", source=rel, errors=errors, prefix="[Hazards]", default=[], allow_empty=False)

        tracking_issues: List[str] = []
        ok_tracking = True
        if "tracking_issues" in fm and fm["tracking_issues"] is not None:
            raw_ti = fm["tracking_issues"]
            if not isinstance(raw_ti, list):
                errors.append(f"[Hazards] {rel}: Field 'tracking_issues' must be a list")
                ok_tracking = False
            else:
                for idx_ti, item in enumerate(raw_ti):
                    ok_one, norm_ti = _collect_field(
                        _validate_tracking_issue,
                        item,
                        field=f"tracking_issues[{idx_ti}]",
                        source=rel,
                        errors=errors,
                        prefix="[Hazards]",
                        default="",
                    )
                    if ok_one:
                        tracking_issues.append(norm_ti)
                    else:
                        ok_tracking = False

        if not all([ok_id, ok_title, ok_sev, ok_status, ok_nodes, ok_caps, ok_decs, ok_ctrs, ok_tests, ok_triggers, ok_tracking]):
            continue

        if not _HAZARD_ID_RE.match(hid):
            errors.append(f"[Hazards] {rel}: id {hid!r} must match {_HAZARD_ID_RE.pattern}")
        if hid != haz_file.stem:
            errors.append(f"[Hazards] {rel}: id {hid!r} must match filename stem {haz_file.stem!r}")
        if hid in hazards:
            errors.append(f"[Hazards] {rel}: duplicate hazard id {hid!r}")
            continue
        if severity not in VALID_HAZARD_SEVERITIES:
            errors.append(f"[Hazards] {rel}: invalid severity {severity!r}; allowed={sorted(VALID_HAZARD_SEVERITIES)}")
        if status not in VALID_HAZARD_STATUSES:
            errors.append(f"[Hazards] {rel}: invalid status {status!r}; allowed={sorted(VALID_HAZARD_STATUSES)}")

        for nid in affected_nodes:
            if nid not in nodes_by_id:
                errors.append(f"[Hazards] {rel}: unknown affected_node {nid!r}")
        for cid in cap_refs:
            if cid not in caps:
                errors.append(f"[Hazards] {rel}: unknown capability {cid!r}")
        for did in dec_refs:
            if did not in decs:
                errors.append(f"[Hazards] {rel}: unknown mitigating decision {did!r}")

        norm_contracts: List[str] = []
        for c_ref in ctr_refs:
            try:
                resolved_c = resolve_inside_root(c_ref, repo_root, field="mitigating_contracts", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Hazards] {exc}")
                continue
            c_rel = resolved_c.relative_to(root_res).as_posix()
            if not resolved_c.is_file():
                errors.append(f"[Hazards] {rel}: mitigating_contract does not exist: {c_ref!r}")
            else:
                referenced_contracts.add(c_rel)
            norm_contracts.append(c_rel)

        norm_tests = validate_verification_test_refs(
            test_refs, repo_root=repo_root, rel=rel, prefix="[Hazards]", field="verification_tests", errors=errors
        )
        neg_vtests = _validate_optional_negative_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Hazards]", errors=errors
        )
        sim_cov = validate_sim_coverage(
            fm,
            repo_root=repo_root,
            rel=rel,
            prefix="[Hazards]",
            reopen_triggers=reopen_triggers,
            errors=errors,
        )

        if status == "mitigated":
            if not dec_refs:
                errors.append(f"[Hazards] {rel}: status 'mitigated' requires non-empty 'mitigated_by_decisions'")
            if not test_refs:
                errors.append(f"[Hazards] {rel}: status 'mitigated' requires non-empty 'verification_tests'")
            if not neg_vtests:
                errors.append(
                    f"[Hazards] [SpecNegativeVerificationTest] {rel}: status 'mitigated' requires non-empty "
                    "'negative_verification_tests' (node IDs with negative assertions)"
                )
        if status == "open" and severity in ("critical", "high") and not tracking_issues:
            errors.append(
                f"[Hazards] {rel}: status 'open' with severity {severity!r} requires non-empty 'tracking_issues'"
            )

        haz_entry: Dict[str, Any] = {
            "id": hid,
            "path": rel,
            "title": title,
            "severity": severity,
            "status": status,
            "affected_nodes": sorted(set(affected_nodes)),
            "capabilities": sorted(set(cap_refs)),
            "mitigated_by_decisions": sorted(set(dec_refs)),
            "mitigating_contracts": sorted(set(norm_contracts)),
            "verification_tests": norm_tests,
            "reopen_triggers": list(reopen_triggers),
            "tracking_issues": sorted(set(tracking_issues)),
        }
        if neg_vtests is not None:
            haz_entry["negative_verification_tests"] = neg_vtests
        if sim_cov is not None:
            haz_entry["sim_coverage"] = sim_cov
        hazards[hid] = haz_entry

    return hazards, referenced_contracts


_HARD_CONSTRAINT_LANGUAGE_RE = re.compile(
    r"\b("
    r"exclusion(?:s|ary)?|"
    r"no[-_ ]fly|"
    r"ceiling(?:s)?|"
    r"geofence(?:s|d|ing)?|"
    r"veto(?:es|ed|ing)?|"
    r"hard[-_ ]limit(?:s)?|"
    r"hard[-_ ]stop(?:s)?|"
    r"hard[-_ ]constraint(?:s)?|"
    r"safety[-_ ]interlock(?:s)?|"
    r"safety[-_ ]supervisor|"
    r"mandatory[-_ ]block(?:ing)?|"
    r"fail[-_ ]closed[-_ ]enforcement|"
    r"authoritative[-_ ]state"
    r")\b",
    re.IGNORECASE,
)
_TIER_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)


def _extract_markdown_h2_section(raw_text: str, heading: str) -> str:
    """Extract prose under a specific `## Heading`, skipping fenced code blocks."""
    lines: List[str] = []
    in_section = False
    in_fence = False
    for ln in raw_text.splitlines():
        stripped = ln.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if stripped.startswith("## "):
            if stripped == heading:
                in_section = True
                continue
            if in_section:
                break
        elif in_section:
            lines.append(ln)
    return "\n".join(lines).strip()


def validate_logic_first_decision_scope(
    repo_root: Path,
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
) -> List[str]:
    """Flag hard-constraint `DEC-*.md` decisions linked solely to `tier: interface` capabilities (`#39`).

    Pure-stdlib Logic-First / Presentation-as-Projection scope audit. Skips `superseded`/`rejected`
    decisions and decisions explicitly tagged `advisory_only: true`.
    """
    findings: List[str] = []
    root = Path(repo_root).resolve()

    for did, dec in sorted(decs.items()):
        if str(dec.get("status") or "").strip() in ("superseded", "rejected"):
            continue
        if dec.get("advisory_only") is True:
            continue
        cap_ids = [str(c).strip() for c in (dec.get("capabilities") or ()) if str(c).strip() in caps]
        if not cap_ids:
            continue
        tiers = {str(caps[cid].get("tier") or "").strip() for cid in cap_ids}
        if tiers != {"interface"}:
            continue

        rel = str(dec.get("path") or did)
        decision_prose = ""
        try:
            dec_path = resolve_inside_root(rel, root, field="decision_path", source="LogicFirst")
            if dec_path.is_file():
                decision_prose = _extract_markdown_h2_section(
                    dec_path.read_text(encoding="utf-8"),
                    "## Decision",
                )
        except (OSError, UnicodeDecodeError, SpecGuardError):
            decision_prose = ""

        anti_text = "\n".join(str(a) for a in (dec.get("anti_specs") or ()))
        corpus = f"{decision_prose}\n{anti_text}"
        matched = sorted({m.group(0).lower() for m in _HARD_CONSTRAINT_LANGUAGE_RE.finditer(corpus)})
        if not matched:
            continue

        findings.append(
            f"[SpecTierInversionDecision] {rel}: decision {did} declares hard-enforcement/safety "
            f"constraint language ({', '.join(matched[:5])}) but links only to tier='interface' "
            f"capability/capabilities {cap_ids}; Logic-First requires at least one non-interface "
            "(core/domain/service/runtime) owning capability (or mark 'advisory_only: true' if purely advisory presentation)."
        )

    return findings


def audit_interface_raw_ingest_imports(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed with `[SpecTierInversionImport]` when `tier: interface` modules import `spec.raw_ingest_modules` (`#39`)."""
    from sdid._spec_analysis import audit_interface_raw_ingest_imports_impl

    return audit_interface_raw_ingest_imports_impl(
        repo_root,
        validate_system_graph_fn=validate_system_graph,
        spec_dir=spec_dir,
        config=config,
    )


_LEAF_SPEC_DOC_TARGETS: Tuple[Tuple[str, str], ...] = (
    ("capabilities", "CAP-"),
    ("decisions", "DEC-"),
    ("contracts", "CONTRACT-"),
)
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
_LOCAL_REPO_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])((?:spec|scripts|probes)/[A-Za-z0-9_./*?\[\]<>{}-]+)(?![A-Za-z0-9_./*?\[\]<>{}-])"
)
_EXTERNAL_SCHEME_PREFIXES: Tuple[str, ...] = (
    "http://",
    "https://",
    "mailto:",
    "ftp://",
    "tel:",
    "data:",
    "conversation://",
)
_LINK_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def scan_bloated_leaf_spec_docs(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    spec_dir: Optional[str] = None,
    threshold_bytes: Optional[int] = None,
    only_files: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Scan `CAP-*.md`, `DEC-*.md`, and `CONTRACT-*.md` leaf docs exceeding `threshold_bytes` (`#72`).

    Explicitly excludes `spec/references/*-REF.md` companions.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    raw_threshold = cfg.spec.leaf_doc_max_bytes if threshold_bytes is None else threshold_bytes
    if isinstance(raw_threshold, bool) or not isinstance(raw_threshold, int) or raw_threshold <= 0:
        raise ValueError(f"threshold_bytes must be a positive integer, got {raw_threshold!r}")
    eff_threshold = int(raw_threshold)

    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="leaf_doc_size")
    if not spec_path.is_dir():
        return []

    only_set: Optional[Set[str]] = None
    if only_files is not None:
        only_set = {str(p).replace("\\", "/").removeprefix("./").strip("/") for p in only_files if str(p).strip()}
        if not only_set:
            return []

    skip_dirs = set(cfg.rule0.skip_dirs)
    bloated_docs: List[Dict[str, Any]] = []
    for subdir_name, prefix in _LEAF_SPEC_DOC_TARGETS:
        layer_dir = spec_path / subdir_name
        if _is_symlink_or_junction(layer_dir) or not layer_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(layer_dir, followlinks=False):
            cur_dir = Path(dirpath)
            dirnames[:] = sorted(
                d for d in dirnames if d not in skip_dirs and not _is_symlink_or_junction(cur_dir / d)
            )
            for fname in sorted(filenames):
                if not (fname.startswith(prefix) and fname.endswith(".md")):
                    continue
                fp = cur_dir / fname
                if _is_symlink_or_junction(fp) or not fp.is_file():
                    continue
                resolved_fp = fp.resolve()
                try:
                    rel_posix = resolved_fp.relative_to(root).as_posix()
                except ValueError:
                    continue
                if only_set is not None and rel_posix not in only_set:
                    continue
                try:
                    size_bytes = int(resolved_fp.stat().st_size)
                except OSError:
                    continue
                if size_bytes > eff_threshold:
                    bloated_docs.append({"file": rel_posix, "bytes": size_bytes, "threshold_bytes": eff_threshold})

    bloated_docs.sort(key=lambda item: str(item["file"]))
    return bloated_docs


def audit_leaf_doc_size(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    spec_dir: Optional[str] = None,
    threshold_bytes: Optional[int] = None,
    only_files: Optional[Sequence[str]] = None,
    force: bool = False,
) -> List[str]:
    """Fail closed with `[SpecLeafDocBloat]` when any `CAP-*`/`DEC-*`/`CONTRACT-*` exceeds `leaf_doc_max_bytes` (`#72`)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if not force and cfg.spec.leaf_doc_max_bytes_policy != "enforce":
        return []
    raw_threshold = cfg.spec.leaf_doc_max_bytes if threshold_bytes is None else threshold_bytes
    if isinstance(raw_threshold, bool) or not isinstance(raw_threshold, int) or raw_threshold <= 0:
        raise ValueError(f"threshold_bytes must be a positive integer, got {raw_threshold!r}")
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="leaf_doc_size")
    except SpecGuardError as exc:
        return [f"[SpecLeafDocBloat] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecLeafDocBloat] Spec directory does not exist: {eff_spec_dir}"]
    bloated = scan_bloated_leaf_spec_docs(
        root,
        cfg,
        spec_dir=eff_spec_dir,
        threshold_bytes=int(raw_threshold),
        only_files=only_files,
    )
    return [
        (
            f"[SpecLeafDocBloat] {item['file']}: {item['bytes']} bytes exceeds "
            f"leaf_doc_max_bytes={item['threshold_bytes']} (move detailed tables/derivations/citations into a "
            "linked `spec/references/*-REF.md` companion or `*.schema.json`)"
        )
        for item in bloated
    ]


def _iter_non_fenced_markdown_lines(raw_text: str) -> List[Tuple[int, str]]:
    text = raw_text.removeprefix("\ufeff")
    lines = text.splitlines()
    start_idx = 0
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                start_idx = idx + 1
                break
    out: List[Tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        stripped = line.lstrip()
        if not in_fence:
            m_open = _LINK_FENCE_OPEN_RE.match(stripped)
            if m_open:
                run = m_open.group(1)
                if not (run[0] == "`" and "`" in stripped[len(run) :]):
                    in_fence = True
                    fence_char = run[0]
                    fence_len = len(run)
                    continue
            out.append((idx + 1, line))
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.lstrip(fence_char).strip() == "":
                in_fence = False
                fence_char = ""
                fence_len = 0
    return out


def _clean_markdown_link_target(raw_inside: str) -> str:
    val = raw_inside.strip()
    if val.startswith("<") and ">" in val:
        val = val[1 : val.index(">")].strip()
    else:
        # Strip optional title after whitespace: [text](path "title")
        val = val.split()[0].strip() if val else ""
    return val


def _has_template_or_glob_chars(target: str) -> bool:
    return any(ch in target for ch in ("*", "?", "[", "<", ">", "{", "}")) or "..." in target


def audit_spec_links(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    force: bool = False,
) -> List[str]:
    """Fail closed with `[SpecBrokenLink]` on dead relative Markdown links & local repo paths across `spec/**/*.md` (`#73`)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if not force and not cfg.spec.check_spec_links:
        return []

    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="check_spec_links")
    except SpecGuardError as exc:
        return [f"[SpecBrokenLink] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecBrokenLink] Spec directory does not exist: {eff_spec_dir}"]

    scan_roots: List[Path] = [spec_path]
    eff_haz_dir = hazards_dir if hazards_dir is not None else cfg.spec.hazards_dir
    if eff_haz_dir:
        try:
            haz_path = resolve_inside_root(eff_haz_dir, root, field="hazards_dir", source="check_spec_links")
            if haz_path.is_dir() and all(haz_path.resolve() != sr.resolve() for sr in scan_roots):
                scan_roots.append(haz_path)
        except SpecGuardError as exc:
            return [f"[SpecBrokenLink] {exc}"]

    skip_dirs = set(cfg.rule0.skip_dirs)
    generated_names = {"SPEC_INDEX.md", "SDID_SNAPSHOT.md"}
    violations: List[str] = []
    seen_files: Set[Path] = set()

    for base_dir in scan_roots:
        for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
            cur = Path(dirpath)
            dirnames[:] = sorted(
                d for d in dirnames if d not in skip_dirs and not _is_symlink_or_junction(cur / d)
            )
            for fname in sorted(filenames):
                if not fname.endswith(".md") or fname in generated_names:
                    continue
                fp = cur / fname
                if _is_symlink_or_junction(fp) or not fp.is_file():
                    continue
                resolved_fp = fp.resolve()
                if resolved_fp in seen_files:
                    continue
                try:
                    rel_doc = resolved_fp.relative_to(root).as_posix()
                except ValueError:
                    continue
                seen_files.add(resolved_fp)
                try:
                    raw_text = resolved_fp.read_text(encoding="utf-8-sig")
                except (OSError, UnicodeDecodeError) as exc:
                    violations.append(f"[SpecBrokenLink] {rel_doc}: unreadable Markdown file ({exc})")
                    continue

                for lineno, line in _iter_non_fenced_markdown_lines(raw_text):
                    checked_spans: List[Tuple[int, int]] = []
                    reported_on_line: Set[str] = set()

                    # 1. Relative Markdown links [label](target)
                    for m in _MD_LINK_RE.finditer(line):
                        checked_spans.append(m.span())
                        target = _clean_markdown_link_target(m.group(1))
                        if not target or target.startswith("#"):
                            continue
                        low = target.lower()
                        if low.startswith("file://"):
                            violations.append(
                                f"[SpecBrokenLink] {rel_doc}:{lineno}: Markdown link target {target!r} must be repo-relative (file:// URLs are forbidden)"
                            )
                            reported_on_line.add(target)
                            continue
                        if low.startswith(_EXTERNAL_SCHEME_PREFIXES):
                            continue
                        path_part = target.split("#", 1)[0].split("?", 1)[0].strip()
                        if not path_part or _has_template_or_glob_chars(path_part):
                            continue
                        if Path(path_part).is_absolute():
                            violations.append(
                                f"[SpecBrokenLink] {rel_doc}:{lineno}: Markdown link target {target!r} must be repo-relative"
                            )
                            reported_on_line.add(path_part)
                            continue
                        try:
                            cand = (resolved_fp.parent / path_part).resolve()
                            exists = cand.exists()
                        except (OSError, RuntimeError, ValueError) as exc:
                            violations.append(
                                f"[SpecBrokenLink] {rel_doc}:{lineno}: failed resolving Markdown link target {target!r} ({exc})"
                            )
                            reported_on_line.add(path_part)
                            continue
                        if not cand.is_relative_to(root):
                            violations.append(
                                f"[SpecBrokenLink] {rel_doc}:{lineno}: Markdown link target {target!r} escapes repo_root"
                            )
                            reported_on_line.add(path_part)
                            continue
                        if not exists:
                            cand_rel = cand.relative_to(root).as_posix()
                            violations.append(
                                f"[SpecBrokenLink] {rel_doc}:{lineno}: broken relative Markdown link {target!r} "
                                f"(resolved {cand_rel!r} does not exist)"
                            )
                            reported_on_line.add(cand_rel)

                    # 2. Explicit repo-relative spec/... / scripts/... / probes/... paths
                    for m in _LOCAL_REPO_PATH_RE.finditer(line):
                        # Avoid double-checking the link target inside (...) already handled above
                        if any(s <= m.start() and m.end() <= e for s, e in checked_spans):
                            continue
                        raw_tok = m.group(1).rstrip(".,;:")
                        if not raw_tok or raw_tok.endswith("/"):
                            continue
                        if _has_template_or_glob_chars(raw_tok):
                            continue
                        # Strip optional :line or :start-end or #anchor
                        path_part = raw_tok.split("#", 1)[0]
                        if ":" in path_part:
                            left, right = path_part.rsplit(":", 1)
                            if re.fullmatch(r"\d+(?:-\d+)?", right):
                                path_part = left
                        if not path_part or path_part in ("spec", "scripts", "probes"):
                            continue
                        if path_part in reported_on_line:
                            continue
                        try:
                            cand = (root / path_part).resolve()
                            exists = cand.exists()
                        except (OSError, RuntimeError, ValueError) as exc:
                            violations.append(
                                f"[SpecBrokenLink] {rel_doc}:{lineno}: failed resolving local path reference {raw_tok!r} ({exc})"
                            )
                            reported_on_line.add(path_part)
                            continue
                        if not cand.is_relative_to(root):
                            violations.append(
                                f"[SpecBrokenLink] {rel_doc}:{lineno}: local path reference {raw_tok!r} escapes repo_root"
                            )
                            reported_on_line.add(path_part)
                            continue
                        if not exists:
                            violations.append(
                                f"[SpecBrokenLink] {rel_doc}:{lineno}: dead local path reference {path_part!r} does not exist on disk"
                            )
                            reported_on_line.add(path_part)

    return violations


def _validate_hw_gate_refs(
    raw_refs: Sequence[str],
    *,
    repo_root: Path,
    rel: str,
    prefix: str,
    errors: List[str],
) -> List[str]:
    norm: List[str] = []
    for ref in raw_refs:
        if ref.startswith("issue:"):
            val = ref[len("issue:") :].strip()
            if not (_HW_GATE_ISSUE_PR_RE.match(val) or _HW_GATE_TICKET_RE.match(val)):
                errors.append(
                    f"{prefix} [SpecSimCoverage] {rel}: invalid issue ref {ref!r} in sim_coverage.hw_gate_refs"
                )
                continue
        elif ref.startswith("pr:"):
            val = ref[len("pr:") :].strip()
            if not _HW_GATE_ISSUE_PR_RE.match(val):
                errors.append(
                    f"{prefix} [SpecSimCoverage] {rel}: invalid pr ref {ref!r} in sim_coverage.hw_gate_refs"
                )
                continue
        elif ref.startswith("commit:"):
            val = ref[len("commit:") :].strip()
            if not _HW_GATE_SHA_RE.match(val):
                errors.append(
                    f"{prefix} [SpecSimCoverage] {rel}: invalid commit ref {ref!r} in sim_coverage.hw_gate_refs"
                )
                continue
        elif ref.startswith("run:"):
            if not ref[len("run:") :].strip():
                errors.append(
                    f"{prefix} [SpecSimCoverage] {rel}: empty run_id in sim_coverage.hw_gate_refs {ref!r}"
                )
                continue
        elif ref.startswith(("doc:", "test:", "audit:")):
            ref_kind, target = ref.split(":", 1)
            target = target.strip()
            if not target:
                errors.append(
                    f"{prefix} [SpecSimCoverage] {rel}: empty path in {ref_kind} ref {ref!r} in sim_coverage.hw_gate_refs"
                )
                continue
            try:
                resolved = resolve_inside_root(target, repo_root, field=f"sim_coverage.hw_gate_refs[{ref_kind}]", source=rel)
            except SpecGuardError as exc:
                errors.append(f"{prefix} [SpecSimCoverage] {exc}")
                continue
            if not resolved.is_file():
                errors.append(
                    f"{prefix} [SpecSimCoverage] {rel}: {ref_kind} ref {ref!r} in sim_coverage.hw_gate_refs does not exist on disk"
                )
                continue
        else:
            errors.append(
                f"{prefix} [SpecSimCoverage] {rel}: sim_coverage.hw_gate_refs entry {ref!r} must use a typed prefix "
                "(issue:, pr:, doc:, test:, audit:, run:, or commit:)"
            )
            continue
        norm.append(ref)
    return sorted(set(norm))


def validate_sim_coverage(
    fm: Mapping[str, Any],
    *,
    repo_root: Path,
    rel: str,
    prefix: str,
    reopen_triggers: Sequence[str],
    evidence_refs: Sequence[str] = (),
    errors: List[str],
) -> Optional[Dict[str, Any]]:
    """Validate optional structured `sim_coverage` frontmatter on `DEC-*.md` and `HAZ-*.md` (`#82`)."""
    if "sim_coverage" not in fm or fm["sim_coverage"] is None:
        return None
    raw_sc = fm["sim_coverage"]
    if not isinstance(raw_sc, Mapping):
        errors.append(
            f"{prefix} [SpecSimCoverage] {rel}: 'sim_coverage' must be a mapping block, got {type(raw_sc).__name__}"
        )
        return None

    unknown = sorted(set(raw_sc.keys()) - VALID_SIM_COVERAGE_KEYS)
    if unknown:
        errors.append(
            f"{prefix} [SpecSimCoverage] {rel}: unknown key(s) {unknown} in 'sim_coverage'; "
            f"allowed={sorted(VALID_SIM_COVERAGE_KEYS)}"
        )

    if "mode" not in raw_sc or raw_sc["mode"] is None:
        errors.append(f"{prefix} [SpecSimCoverage] {rel}: 'sim_coverage' missing required key 'mode'")
        return None
    ok_mode, mode = _collect_field(
        _require_nonempty_str,
        raw_sc["mode"],
        field="sim_coverage.mode",
        source=rel,
        errors=errors,
        prefix=f"{prefix} [SpecSimCoverage]",
        default="",
    )
    if not ok_mode:
        return None
    if mode not in VALID_SIM_COVERAGE_MODES:
        errors.append(
            f"{prefix} [SpecSimCoverage] {rel}: invalid sim_coverage.mode {mode!r}; "
            f"allowed={sorted(VALID_SIM_COVERAGE_MODES)}"
        )
        return None

    sim_tests_raw: List[str] = []
    if "sim_tests" in raw_sc and raw_sc["sim_tests"] is not None:
        _ok_st, sim_tests_raw = _collect_field(
            _require_str_list,
            raw_sc["sim_tests"],
            field="sim_coverage.sim_tests",
            source=rel,
            allow_empty=True,
            errors=errors,
            prefix=f"{prefix} [SpecSimCoverage]",
            default=[],
        )
    norm_sim_tests = (
        validate_verification_test_refs(
            sim_tests_raw,
            repo_root=repo_root,
            rel=rel,
            prefix=f"{prefix} [SpecSimCoverage]",
            field="sim_coverage.sim_tests",
            errors=errors,
        )
        if sim_tests_raw
        else []
    )

    hw_refs_raw: List[str] = []
    if "hw_gate_refs" in raw_sc and raw_sc["hw_gate_refs"] is not None:
        _ok_hw, hw_refs_raw = _collect_field(
            _require_str_list,
            raw_sc["hw_gate_refs"],
            field="sim_coverage.hw_gate_refs",
            source=rel,
            allow_empty=True,
            errors=errors,
            prefix=f"{prefix} [SpecSimCoverage]",
            default=[],
        )
    norm_hw_refs = (
        _validate_hw_gate_refs(hw_refs_raw, repo_root=repo_root, rel=rel, prefix=prefix, errors=errors)
        if hw_refs_raw
        else []
    )

    calibration_flag: Optional[str] = None
    if "calibration_flag" in raw_sc and raw_sc["calibration_flag"] is not None:
        ok_cf, cf_val = _collect_field(
            _require_nonempty_str,
            raw_sc["calibration_flag"],
            field="sim_coverage.calibration_flag",
            source=rel,
            errors=errors,
            prefix=f"{prefix} [SpecSimCoverage]",
            default="",
        )
        if ok_cf:
            calibration_flag = cf_val

    if mode == "sim_executable":
        if not sim_tests_raw:
            errors.append(
                f"{prefix} [SpecSimCoverage] {rel}: sim_coverage.mode='sim_executable' requires non-empty 'sim_tests'"
            )
    elif mode == "sim_modeled_uncalibrated":
        if not sim_tests_raw:
            errors.append(
                f"{prefix} [SpecSimCoverage] {rel}: sim_coverage.mode='sim_modeled_uncalibrated' requires non-empty 'sim_tests'"
            )
        has_cal_trigger = any(_CALIBRATION_TRIGGER_RE.search(str(t)) for t in reopen_triggers)
        if not hw_refs_raw and not has_cal_trigger:
            errors.append(
                f"{prefix} [SpecSimCoverage] {rel}: sim_coverage.mode='sim_modeled_uncalibrated' requires non-empty "
                "'hw_gate_refs' or a calibration-tracking 'reopen_triggers' entry"
            )
        has_assumption_ref = any(str(ref).startswith("assumption:") for ref in evidence_refs)
        if not calibration_flag and not has_assumption_ref:
            errors.append(
                f"{prefix} [SpecSimCoverage] {rel}: sim_coverage.mode='sim_modeled_uncalibrated' requires "
                "'calibration_flag' (or an 'assumption:' evidence_ref)"
            )
    elif mode == "hw_only_not_sim_modelable":
        if not hw_refs_raw:
            errors.append(
                f"{prefix} [SpecSimCoverage] {rel}: sim_coverage.mode='hw_only_not_sim_modelable' requires non-empty 'hw_gate_refs'"
            )

    entry: Dict[str, Any] = {
        "mode": mode,
        "sim_tests": norm_sim_tests,
        "hw_gate_refs": norm_hw_refs,
    }
    if calibration_flag is not None:
        entry["calibration_flag"] = calibration_flag
    return entry


def _discover_ledger_calibrations(
    root: Path,
    cfg: ProjectConfig,
    explicit_ledger_files: Optional[Sequence[Path]],
    existing_calibrations: Optional[Mapping[str, Set[str]]],
) -> Dict[str, Set[str]]:
    if existing_calibrations is not None:
        return {k: set(v) for k, v in existing_calibrations.items()}
    from sdid.ledger import load_ledger_entries, validate_ledger_row_calibration_status

    candidates: List[Path] = []
    if explicit_ledger_files is not None:
        candidates.extend(explicit_ledger_files)
    else:
        raw_specs: Sequence[str] = (
            cfg.spec.ledger_paths if cfg.spec.ledger_paths else (cfg.ledger.default_ledger_relpath,)
        )
        for raw in raw_specs:
            raw_str = str(raw)
            if any(ch in raw_str for ch in ("*", "?", "[")):
                pattern = raw_str if os.path.isabs(raw_str) else str(root / raw_str)
                candidates.extend(sorted(Path(p).resolve() for p in globlib.glob(pattern, recursive=True) if Path(p).is_file()))
            else:
                cand = Path(raw_str)
                cand = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
                if cand.is_file():
                    candidates.append(cand)
    out: Dict[str, Set[str]] = {}
    seen: Set[Path] = set()
    for lp in candidates:
        if lp in seen or not lp.is_file():
            continue
        seen.add(lp)
        try:
            rows = load_ledger_entries(lp)
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        for row in rows:
            rid = str(row.get("run_id") or "").strip()
            cal_val, _ = validate_ledger_row_calibration_status(row)
            if rid and cal_val:
                out.setdefault(rid, set()).add(cal_val)
    return out


def validate_sim_coverage_policies(
    repo_root: Path,
    decs: Mapping[str, Mapping[str, Any]],
    hazards: Mapping[str, Mapping[str, Any]],
    cfg: ProjectConfig,
    errors: List[str],
    *,
    explicit_ledger_files: Optional[Sequence[Path]] = None,
    ledger_calibrations: Optional[Mapping[str, Set[str]]] = None,
) -> None:
    """Enforce opt-in `require_sim_coverage_on_*` and `forbid_uncalibrated_sim_for_accepted` gates (`#82`)."""
    if getattr(cfg.spec, "require_sim_coverage_on_hazards", False):
        for hid, haz in sorted(hazards.items()):
            if "sim_coverage" not in haz:
                errors.append(
                    f"[SpecSimCoverageMissing] {haz['path']}: hazard {hid!r} is missing required 'sim_coverage' "
                    "classification (spec.require_sim_coverage_on_hazards=true)"
                )

    if getattr(cfg.spec, "require_sim_coverage_on_decisions", False):
        for did, dec in sorted(decs.items()):
            status = str(dec.get("status") or "").strip()
            if status in ("rejected", "superseded"):
                continue
            if "sim_coverage" not in dec:
                errors.append(
                    f"[SpecSimCoverageMissing] {dec['path']}: decision {did!r} (status={status!r}) is missing "
                    "required 'sim_coverage' classification (spec.require_sim_coverage_on_decisions=true)"
                )

    if getattr(cfg.spec, "forbid_uncalibrated_sim_for_accepted", False):
        cal_map = _discover_ledger_calibrations(
            Path(repo_root).resolve(),
            cfg,
            explicit_ledger_files,
            ledger_calibrations,
        )
        for did, dec in sorted(decs.items()):
            if str(dec.get("status") or "").strip() != "accepted":
                continue
            rel = str(dec.get("path") or did)
            sc = dec.get("sim_coverage")
            if isinstance(sc, Mapping) and sc.get("mode") == "sim_modeled_uncalibrated":
                errors.append(
                    f"[SpecUncalibratedSimAccepted] {rel}: accepted decision {did!r} has "
                    "sim_coverage.mode='sim_modeled_uncalibrated' (complete empirical calibration and update "
                    "sim_coverage.mode before promoting to status: accepted)"
                )
                continue

            ev_refs = [str(r) for r in (dec.get("evidence_refs") or ())]
            cited_runs: List[str] = []
            for ref in ev_refs:
                if ref.startswith("run:"):
                    rid = ref[len("run:") :].strip()
                    if rid:
                        cited_runs.append(rid)
                elif ":" not in ref and ref in cal_map:
                    cited_runs.append(ref)

            uncalibrated_runs = [
                rid
                for rid in cited_runs
                if "modeled_uncalibrated" in cal_map.get(rid, ()) and "empirical" not in cal_map.get(rid, ())
            ]
            has_test_or_audit = any(ref.startswith(("test:", "audit:")) for ref in ev_refs)
            has_explicit_empirical_run = any("empirical" in cal_map.get(rid, ()) for rid in cited_runs)
            has_non_uncalibrated_run = any(rid not in uncalibrated_runs for rid in cited_runs)

            if uncalibrated_runs and not (has_explicit_empirical_run or has_test_or_audit):
                errors.append(
                    f"[SpecUncalibratedSimAccepted] {rel}: accepted decision {did!r} cites modeled_uncalibrated "
                    f"ledger run(s) {uncalibrated_runs} without an empirical calibration record "
                    "(empirical run:, test:, or audit: ref)"
                )
            elif any(ref.startswith("assumption:") for ref in ev_refs) and not (
                has_non_uncalibrated_run or has_test_or_audit
            ):
                errors.append(
                    f"[SpecUncalibratedSimAccepted] {rel}: accepted decision {did!r} relies on assumption: "
                    "evidence without an empirical calibration record (empirical run:, test:, or audit: ref)"
                )


def summarize_sim_coverage(
    validated: Mapping[str, Any],
    cfg: ProjectConfig,
) -> Dict[str, Any]:
    """Summarize `sim_coverage` classifications and missing/uncalibrated gaps across decisions and hazards (`#82`)."""
    decs = validated.get("decisions") or {}
    hazards = validated.get("hazards") or {}
    dec_counts = {m: 0 for m in sorted(VALID_SIM_COVERAGE_MODES)}
    dec_counts["unclassified"] = 0
    haz_counts = {m: 0 for m in sorted(VALID_SIM_COVERAGE_MODES)}
    haz_counts["unclassified"] = 0

    unclassified_decs: List[str] = []
    unclassified_hazs: List[str] = []
    uncalibrated_accepted: List[str] = []
    classified_total = 0

    for did, dec in sorted(decs.items()):
        status = str(dec.get("status") or "").strip()
        if status in ("rejected", "superseded"):
            continue
        sc = dec.get("sim_coverage")
        mode = sc.get("mode") if isinstance(sc, Mapping) else None
        if mode in VALID_SIM_COVERAGE_MODES:
            dec_counts[mode] += 1
            classified_total += 1
            if status == "accepted" and mode == "sim_modeled_uncalibrated":
                uncalibrated_accepted.append(did)
        else:
            dec_counts["unclassified"] += 1
            unclassified_decs.append(did)

    for hid, haz in sorted(hazards.items()):
        sc = haz.get("sim_coverage")
        mode = sc.get("mode") if isinstance(sc, Mapping) else None
        if mode in VALID_SIM_COVERAGE_MODES:
            haz_counts[mode] += 1
            classified_total += 1
        else:
            haz_counts["unclassified"] += 1
            unclassified_hazs.append(hid)

    req_decs = bool(getattr(cfg.spec, "require_sim_coverage_on_decisions", False))
    req_hazs = bool(getattr(cfg.spec, "require_sim_coverage_on_hazards", False))
    forbid_uncal = bool(getattr(cfg.spec, "forbid_uncalibrated_sim_for_accepted", False))
    applicable = bool(classified_total > 0 or req_decs or req_hazs or forbid_uncal)

    return {
        "applicable": applicable,
        "require_sim_coverage_on_decisions": req_decs,
        "require_sim_coverage_on_hazards": req_hazs,
        "forbid_uncalibrated_sim_for_accepted": forbid_uncal,
        "decisions_by_mode": dec_counts,
        "hazards_by_mode": haz_counts,
        "unclassified_decision_ids": unclassified_decs,
        "unclassified_hazard_ids": unclassified_hazs,
        "uncalibrated_accepted_decision_ids": uncalibrated_accepted,
    }

