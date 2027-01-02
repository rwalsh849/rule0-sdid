"""Fail-closed Spec-Driven Iterative Development (SDID) validator and deterministic index compiler.

Pure Python standard library (`>= 3.12`) enforcing the 5-layer clean-room `spec/` architecture
plus optional Layer 6 Hazard / FMEA registries:
  1. `spec/architecture/system_graph.json` (acyclic DAG, tier allowlist, forbidden dependencies)
  2. `spec/schemas/*.schema.json` (finite JSON Schema objects with title, type, properties)
  3. `spec/capabilities/CAP-*.md` (YAML-subset frontmatter, required H2 sections, path-safe refs)
  4. `spec/decisions/DEC-*.md` (evidence_refs, reopen_triggers, anti_specs, ledger verification)
  5. `spec/contracts/` + deterministic compiled `spec/spec_graph.json` and `spec/SPEC_INDEX.md`
  6. `spec/hazards/HAZ-*.md` *(optional)* (severity/status FMEA invariants, `--hazards`, `--context-for`)
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set

sys.dont_write_bytecode = True

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from sdid._spec_assurance import (
    VALID_ASSURANCE_FORMATS,
    VALID_REDACTION_LEVELS,
    build_requirements_assurance_brief,
    load_forbid_terms_file,
    write_assurance_brief_atomic,
)
from sdid._spec_contracts import (
    audit_contract_behavior_coverage as audit_contract_behavior_coverage,
    audit_contracts_diff,
    export_contract_lock as export_contract_lock_impl,
    resolve_contract_companion_refs as resolve_contract_companion_refs,
    validate_governed_contracts,
    verify_contract_lock as verify_contract_lock_impl,
)
from sdid.external_contracts import (
    diff_external_lock,
    render_external_diff_markdown,
    verify_external_locks,
)
from sdid._spec_diff_audits import (
    audit_accepted_spec_amendments_impl,
    audit_spec_api_drift_impl,
    audit_spec_first_diff_impl,
    compute_accepted_spec_diff_sha256 as compute_accepted_spec_diff_sha256,
)
from sdid._spec_advise import validate_eval_fp_error_audits
from sdid._spec_evals import (
    analyze_design_maturity,
    analyze_hill_climbing,
    analyze_stale_decisions,
    render_design_maturity_markdown,
    render_hill_climbing_markdown,
    render_stale_decisions_markdown,
    validate_eval_decision_cross_links,
    validate_eval_warmstart_exports,
    validate_evals,
)
from sdid._spec_gaps import (
    ack_spec_gaps,
    audit_prose_code_ref_hygiene as audit_prose_code_ref_hygiene,
    build_spec_gaps_audit,
    record_manual_spec_gap,
    record_search_outcome,
    record_spec_lookup_receipt,
    render_spec_gaps_audit_markdown,
    resolve_session_id,
)
from sdid._spec_numeric import (
    audit_boundary_schemas_and_parity,
    audit_schema_numeric_bounds_and_units,
    audit_spec_markdown_numeric_units,
)
from sdid._spec_antipatterns import add_antipattern_cli_args, has_antipattern_cli_action, run_antipattern_cli, validate_antipattern_cli_args
from sdid._spec_pattern_ratchet import (
    add_pattern_cli_args,
    apply_validate_spec_patterns,
    has_pattern_cli_action,
    run_pattern_duplication_cli,
)
from sdid._spec_scorecard import (
    build_sdid_scorecard,
    render_sdid_scorecard_markdown,
)
import sdid._spec_specialization as _spec_spec
from sdid.machines import validate_machines
from sdid._spec_search import (
    VALID_SEARCH_KINDS as VALID_SEARCH_KINDS,
    render_search_markdown,
    search_spec_corpus,
)
from sdid._spec_hygiene import (
    apply_validate_spec_hygiene_policies,
    audit_amendment_rationale as audit_amendment_rationale,
    audit_bare_issue_refs as audit_bare_issue_refs,
    dispatch_hygiene_and_machine_cli_checks,
)
from sdid._spec_validators import (
    CAP_REQUIRED_FRONTMATTER_KEYS as CAP_REQUIRED_FRONTMATTER_KEYS,
    CAP_REQUIRED_HEADINGS as CAP_REQUIRED_HEADINGS,
    DEC_REQUIRED_FRONTMATTER_KEYS as DEC_REQUIRED_FRONTMATTER_KEYS,
    DEC_REQUIRED_HEADINGS as DEC_REQUIRED_HEADINGS,
    HAZ_REQUIRED_FRONTMATTER_KEYS as HAZ_REQUIRED_FRONTMATTER_KEYS,
    NODE_REQUIRED_KEYS as NODE_REQUIRED_KEYS,
    TYPED_EVIDENCE_PREFIXES as TYPED_EVIDENCE_PREFIXES,
    VALID_DECISION_STATUSES as VALID_DECISION_STATUSES,
    VALID_HAZARD_SEVERITIES as VALID_HAZARD_SEVERITIES,
    VALID_HAZARD_STATUSES as VALID_HAZARD_STATUSES,
    VALID_TIERS as VALID_TIERS,
    build_coverage,
    collect_pending_decisions,
    resolve_ledger_paths,
    audit_interface_raw_ingest_imports,
    audit_leaf_doc_size as audit_leaf_doc_size,
    audit_spec_links as audit_spec_links,
    validate_capabilities,
    validate_cross_links,
    validate_decisions,
    validate_hazards,
    validate_logic_first_decision_scope,
    validate_schemas,
    validate_sim_coverage_policies,
    validate_stale_decision_links,
    validate_system_graph,
)
from sdid._spec_analysis import (
    HAZARD_SEVERITY_ORDER as _HAZARD_SEVERITY_ORDER,
    audit_probe_dir_imports_impl,
    audit_spec_graph_imports_impl,
    audit_spec_module_coverage_impl,
    audit_unmapped_source_roots_impl,
    build_spec_context_from_validated,
    group_hazards_by_node as _group_hazards_by_node,
    match_module_glob as match_module_glob,
    render_compiled_index,
    render_context_markdown,
    render_hazards_markdown,
)
from sdid._spec_brownfield import (
    handle_scaffold_missing_caps_cli,
    scaffold_missing_caps_impl,
    validate_brownfield_spec_ratchet,
)
from sdid._spec_decision_meta import (
    build_reopen_triggers_from_validated,
    compute_node_spec_fingerprints as compute_node_spec_fingerprints,
    compute_spec_fingerprint as compute_spec_fingerprint,
    record_cli_context_receipts as _record_cli_context_receipts,
    render_reopen_triggers_markdown,
)
from sdid._spec_parity import (
    parity_disk_cache_session,
)
from sdid._spec_pending import (
    check_no_pending_fragments_impl,
    compute_pending_diff_sha256 as compute_pending_diff_sha256,
    compute_spec_diff_sha256 as compute_spec_diff_sha256,
    defrag_pending_fragments_impl,
    elicit_decision_impl,
    render_elicit_decision_markdown,
    validate_pending_fragments_impl,
)
from sdid._spec_snapshot import (
    add_snapshot_args,
    handle_snapshot_cli,
    load_ledger_outcomes,
    validate_snapshot_args,
    validate_snapshot_ledger_if_present,
)
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root as _ensure_path_inside_root,
    parse_yaml_subset_frontmatter as parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from sdid.config import (
    ProjectConfig,
    infer_friction_source,
    load_config,
    record_friction_event,
    resolve_prose_code_ref_hygiene_policy,
)


def validate_spec(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
    verify_installed_base: bool = False,
    base_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate all 5 core layers (plus optional Layer 6 `hazards/`) of `spec/` fail-closed."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    eff_hazards_dir = hazards_dir if hazards_dir is not None else cfg.spec.hazards_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="CLI")
    except SpecGuardError as exc:
        return {
            "ok": False,
            "errors": [f"[SpecDir] {exc}"],
            "repo_root": root.as_posix(),
            "spec_dir": eff_spec_dir,
        }

    if not spec_path.is_dir():
        return {
            "ok": False,
            "errors": [f"[SpecDir] Spec directory does not exist: {spec_path.relative_to(root).as_posix()}"],
            "repo_root": root.as_posix(),
            "spec_dir": spec_path.relative_to(root).as_posix(),
        }

    spec_rel = spec_path.relative_to(root).as_posix()
    ledger_files = resolve_ledger_paths(
        root,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        cfg=cfg,
        errors=errors,
    )
    ledger_calibrations: Optional[Dict[str, Set[str]]] = {} if ledger_files is not None else None
    ledger_outcomes: Optional[Dict[str, Set[str]]] = (
        load_ledger_outcomes(ledger_files, errors, cfg=cfg, calibration_out=ledger_calibrations)
        if ledger_files is not None
        else None
    )
    validate_snapshot_ledger_if_present(spec_path, root, spec_rel, errors)

    with parity_disk_cache_session(root, enabled=bool(use_cache and cfg.rule0.use_ast_cache)):
        nodes_by_id = validate_system_graph(spec_path, root, spec_rel, errors)
        schemas_by_path = validate_schemas(spec_path, root, spec_rel, errors)
        caps, contracts = validate_capabilities(spec_path, root, spec_rel, nodes_by_id, schemas_by_path, errors)
        decs = validate_decisions(spec_path, root, spec_rel, ledger_outcomes, errors)
        hazards, haz_contracts = validate_hazards(
            spec_path,
            root,
            spec_rel,
            nodes_by_id,
            caps,
            decs,
            errors,
            configured_hazards_dir=eff_hazards_dir,
        )
        evals = validate_evals(root, spec_path, cfg, errors, use_cache=use_cache)
    contracts.update(haz_contracts)

    contracts_dir = spec_path / "contracts"
    if contracts_dir.exists() or contracts_dir.is_symlink():
        try:
            resolved_contracts_dir, _ = _ensure_path_inside_root(
                contracts_dir, root, source=f"{spec_rel}/contracts"
            )
            if resolved_contracts_dir.is_dir():
                for cf in sorted(resolved_contracts_dir.iterdir()):
                    if cf.name.startswith("."):
                        continue
                    try:
                        resolved_cf, rel_cf = _ensure_path_inside_root(
                            cf, root, source=f"{spec_rel}/contracts/{cf.name}"
                        )
                    except SpecGuardError as exc:
                        errors.append(f"[Contracts] {exc}")
                        continue
                    if resolved_cf.is_file():
                        contracts.add(rel_cf)
        except SpecGuardError as exc:
            errors.append(f"[Contracts] {exc}")

    validate_cross_links(nodes_by_id, caps, decs, errors)
    validate_sim_coverage_policies(
        root,
        decs,
        hazards,
        cfg,
        errors,
        explicit_ledger_files=ledger_files,
        ledger_calibrations=ledger_calibrations,
    )
    validate_eval_decision_cross_links(decs, evals, errors)
    tier_inversion_findings = validate_logic_first_decision_scope(root, caps, decs)
    warnings: List[str] = []
    if tier_inversion_findings:
        if getattr(cfg.spec, "enforce_logic_first_decisions", False):
            errors.extend(tier_inversion_findings)
        else:
            warnings.extend(tier_inversion_findings)
    stale_dec_policy = getattr(cfg.spec, "stale_decision_link_policy", "warn")
    if stale_dec_policy != "off":
        stale_dec_findings = validate_stale_decision_links(caps, decs)
        if stale_dec_findings:
            if stale_dec_policy == "enforce":
                errors.extend(stale_dec_findings)
            else:
                warnings.extend(stale_dec_findings)
    validate_eval_warmstart_exports(
        root,
        decs,
        evals,
        cfg,
        errors,
        explicit_ledger_files=ledger_files,
    )
    validate_eval_fp_error_audits(
        root,
        decs,
        evals,
        cfg,
        errors,
        explicit_ledger_files=ledger_files,
    )
    governed_contracts, contract_blast_radius = validate_governed_contracts(
        spec_path, root, spec_rel, nodes_by_id, schemas_by_path, caps, errors
    )
    repo_inh = _spec_spec.load_repo_inheritance_header(spec_path, root, spec_rel, errors)
    repo_role = str(repo_inh.get("repo_role") or "standalone")
    machines = validate_machines(spec_path, root, spec_rel, errors, repo_role=repo_role)
    abs_decl = _spec_spec.collect_abstract_declarations(spec_path, root, spec_rel, errors, hazards_dir=eff_hazards_dir) if (repo_role == "abstract" or (spec_path / "specializations").is_dir()) else {}
    specializations = _spec_spec.validate_specializations(spec_path, root, spec_rel, nodes_by_id, caps, decs, errors, repo_role=repo_role, verify_installed_base=verify_installed_base, local_machines=machines)
    validate_brownfield_spec_ratchet(nodes_by_id, caps, decs, cfg, errors)
    if getattr(cfg.spec, "enforce_numeric_bounds", False) or getattr(cfg.spec, "enforce_si_units", False):
        audit_schema_numeric_bounds_and_units(spec_path, root, spec_rel, cfg, errors)
    if getattr(cfg.spec, "boundary_schemas", ()) or getattr(cfg.spec, "runtime_schema_command", ()):
        audit_boundary_schemas_and_parity(spec_path, root, spec_rel, cfg, errors)
    if getattr(cfg.spec, "enforce_si_units", False):
        audit_spec_markdown_numeric_units(spec_path, root, spec_rel, cfg, errors)
    apply_validate_spec_hygiene_policies(
        root,
        cfg,
        eff_spec_dir=eff_spec_dir,
        eff_hazards_dir=eff_hazards_dir,
        errors=errors,
        warnings=warnings,
        audit_prose_fn=audit_prose_code_ref_hygiene,
        audit_leaf_fn=audit_leaf_doc_size,
        audit_links_fn=audit_spec_links,
    )
    coverage = build_coverage(caps, decs)
    pending_decisions = collect_pending_decisions(decs)

    result: Dict[str, Any] = {
        "ok": not errors,
        "errors": errors,
        "repo_root": root.as_posix(),
        "spec_dir": spec_rel,
        "nodes": {k: nodes_by_id[k] for k in sorted(nodes_by_id)},
        "schemas": {k: schemas_by_path[k] for k in sorted(schemas_by_path)},
        "capabilities": {k: caps[k] for k in sorted(caps)},
        "decisions": {k: decs[k] for k in sorted(decs)},
        "contracts": sorted(contracts),
        "hazards": {k: hazards[k] for k in sorted(hazards)},
        "coverage": coverage,
        "pending_decisions": pending_decisions,
    }
    if evals:
        result["evals"] = {k: evals[k] for k in sorted(evals)}
    if machines:
        result["machines"] = {k: machines[k] for k in sorted(machines)}
    if governed_contracts:
        result["governed_contracts"] = {k: governed_contracts[k] for k in sorted(governed_contracts)}
    if contract_blast_radius:
        result["contract_blast_radius"] = {k: contract_blast_radius[k] for k in sorted(contract_blast_radius)}
    if repo_inh:
        result["repo_inheritance"] = repo_inh
    if abs_decl and (abs_decl.get("abstract_slots") or abs_decl.get("final_invariants")):
        result["abstract_declarations"] = abs_decl
    if specializations:
        result["specializations"] = specializations
    apply_validate_spec_patterns(root, spec_path, spec_rel, nodes_by_id=nodes_by_id, caps=caps, decs=decs, governed_contracts=governed_contracts, cfg=cfg, errors=errors, warnings=warnings, result=result, base_ref=base_ref)
    result["ok"] = not errors
    if warnings:
        result["warnings"] = warnings
    return result


def compile_index(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
    index_mode: Optional[str] = None,
    index_max_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate `spec/` and deterministically write `spec/spec_graph.json` and `spec/SPEC_INDEX.md`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    validated = validate_spec(
        root,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=cfg,
    )
    if not validated["ok"]:
        return {"ok": False, "errors": validated["errors"], "written": []}

    eff_index_mode = index_mode if index_mode is not None else cfg.spec.index_mode
    eff_index_max_bytes = index_max_bytes if index_max_bytes is not None else cfg.spec.index_max_bytes
    spec_path = root / validated["spec_dir"]
    try:
        graph_json, index_md = render_compiled_index(
            validated,
            index_mode=eff_index_mode,
            index_max_bytes=eff_index_max_bytes,
        )
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[CompileIndex] {exc}"], "written": []}
    try:
        graph_out, graph_rel = _ensure_path_inside_root(
            spec_path / "spec_graph.json", root, source=f"{validated['spec_dir']}/spec_graph.json"
        )
        index_out, index_rel = _ensure_path_inside_root(
            spec_path / "SPEC_INDEX.md", root, source=f"{validated['spec_dir']}/SPEC_INDEX.md"
        )
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[CompileIndex] {exc}"], "written": []}

    for out_path, content in ((graph_out, graph_json), (index_out, index_md)):
        fd, tmp_name = tempfile.mkstemp(dir=str(out_path.parent), prefix=f".{out_path.name}.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp_path, out_path)
        except Exception:  # rule0-ok: clean up temp index file before re-raising
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass  # rule0-ok: best-effort cleanup while propagating original error
            raise
    return {
        "ok": True,
        "errors": [],
        "written": [graph_rel, index_rel],
    }


def check_index_fresh(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
    index_mode: Optional[str] = None,
    index_max_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail closed if `spec/spec_graph.json` or `spec/SPEC_INDEX.md` is missing or stale."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    validated = validate_spec(
        root,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=cfg,
        use_cache=use_cache,
    )
    if not validated["ok"]:
        return {"ok": False, "errors": validated["errors"], "stale_files": []}

    eff_index_mode = index_mode if index_mode is not None else cfg.spec.index_mode
    eff_index_max_bytes = index_max_bytes if index_max_bytes is not None else cfg.spec.index_max_bytes
    spec_path = root / validated["spec_dir"]
    try:
        expected_json, expected_md = render_compiled_index(
            validated,
            index_mode=eff_index_mode,
            index_max_bytes=eff_index_max_bytes,
        )
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[IndexFreshness] {exc}"], "stale_files": []}

    errors: List[str] = []
    stale: List[str] = []
    for fname, expected in (("spec_graph.json", expected_json), ("SPEC_INDEX.md", expected_md)):
        candidate = spec_path / fname
        fallback_rel = f"{validated['spec_dir']}/{fname}"
        try:
            fpath, rel = _ensure_path_inside_root(candidate, root, source=fallback_rel)
        except SpecGuardError as exc:
            stale.append(fallback_rel)
            errors.append(f"[IndexFreshness] {exc}")
            continue
        if not fpath.is_file():
            stale.append(rel)
            errors.append(f"[IndexFreshness] Missing compiled index file: {rel}")
            continue
        try:
            actual = fpath.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            stale.append(rel)
            errors.append(f"[IndexFreshness] Unreadable compiled index file {rel}: {exc}")
            continue
        if actual != expected:
            stale.append(rel)
            errors.append(f"[IndexFreshness] Stale compiled index file (re-run --compile-index): {rel}")

    return {"ok": not errors, "errors": errors, "stale_files": stale}


def export_assurance_brief(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    redaction_level: str = "public",
    allow_dirty: bool = False,
    forbid_terms: Sequence[str] = (),
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """Build an allowlist-projected, IP-safe Requirements Assurance Brief bound to `spec_tree_sha256`."""
    return build_requirements_assurance_brief(
        repo_root,
        validate_spec_fn=validate_spec,
        check_index_fresh_fn=check_index_fresh,
        audit_spec_graph_imports_fn=audit_spec_graph_imports,
        audit_spec_module_coverage_fn=audit_spec_module_coverage,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        redaction_level=redaction_level,
        allow_dirty=allow_dirty,
        forbid_terms=forbid_terms,
        config=config,
        use_cache=use_cache,
    )


def check_contracts(
    repo_root: Path,
    *,
    base_ref: str,
    head_ref: Optional[str] = None,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Validate governed `CONTRACT-*.md` diffs & breaking-change Option A gates against `base_ref`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    validated = validate_spec(root, spec_dir=eff_spec_dir, config=cfg)
    if not validated["ok"]:
        return {"ok": False, "errors": list(validated["errors"]), "impacted_contracts": []}
    return audit_contracts_diff(
        root,
        base_ref=base_ref,
        head_ref=head_ref,
        governed_contracts=validated.get("governed_contracts") or {},
        blast_radius=validated.get("contract_blast_radius") or {},
        spec_rel=validated.get("spec_dir") or eff_spec_dir,
    )


def export_contract_lock(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    contract_ids: Sequence[str] = (),
    output_path: Optional[str | Path] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Export an IP-safe, SHA-256 content-addressed `contracts.lock.json` for cross-repo consumers."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    validated = validate_spec(root, spec_dir=eff_spec_dir, config=cfg)
    if not validated["ok"]:
        return {"ok": False, "errors": list(validated["errors"])}
    return export_contract_lock_impl(
        root,
        governed_contracts=validated.get("governed_contracts") or {},
        contract_ids=contract_ids,
        output_path=output_path,
    )


def verify_contract_lock(
    repo_root: Path,
    lock_path: str | Path,
    *,
    spec_dir: Optional[str] = None,
    consumer_id: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Verify a pinned `contracts.lock.json` fail-closed against local contracts, schemas, and consumer identity."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    validated = validate_spec(root, spec_dir=eff_spec_dir, config=cfg)
    gov = validated.get("governed_contracts") or {}
    return verify_contract_lock_impl(
        root,
        lock_path,
        governed_contracts=gov,
        consumer_id=consumer_id,
        spec_dir=eff_spec_dir,
    )


def audit_probe_dir_imports(
    repo_root: Path, *, config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed with `[SpecProbeImportLeak]` if any `strict_src_dirs` Python file imports from `spec.probe_dirs`."""
    return audit_probe_dir_imports_impl(repo_root, config=config)


def audit_spec_graph_imports(
    repo_root: Path, *, spec_dir: Optional[str] = None, config: Optional[ProjectConfig] = None, strict_undeclared_deps: Optional[bool] = None,
) -> List[str]:
    """Enforce `system_graph.json` `forbidden_deps` (and optional strict `depends_on`) against Python AST imports."""
    violations = audit_spec_graph_imports_impl(
        repo_root, validate_system_graph_fn=validate_system_graph, spec_dir=spec_dir, config=config, strict_undeclared_deps=strict_undeclared_deps,
    )
    violations.extend(audit_interface_raw_ingest_imports(repo_root, spec_dir=spec_dir, config=config))
    return violations


def audit_tier_inversion(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Run strict Logic-First decision-scope and `tier: interface` raw-ingest import guards (`#39`)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    val = validate_spec(root, spec_dir=eff_spec_dir, config=cfg)
    dec_findings = validate_logic_first_decision_scope(
        root,
        val.get("capabilities") or {},
        val.get("decisions") or {},
    )
    import_findings = audit_interface_raw_ingest_imports(root, spec_dir=eff_spec_dir, config=cfg)
    errors = [*dec_findings, *import_findings]
    return {
        "ok": not errors,
        "decision_scope_violations": dec_findings,
        "raw_ingest_import_violations": import_findings,
        "errors": errors,
    }


def validate_pending_fragments(
    repo_root: Path, *, spec_dir: Optional[str] = None, pending_dir: Optional[str] = None, base_ref: Optional[str] = None, config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Validate all per-PR fragments under `<pending_dir>` fail-closed."""
    return validate_pending_fragments_impl(
        repo_root, validate_spec_fn=validate_spec, spec_dir=spec_dir, pending_dir=pending_dir, base_ref=base_ref, config=config,
    )


def check_no_pending_fragments(
    repo_root: Path, *, spec_dir: Optional[str] = None, pending_dir: Optional[str] = None, config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed with `[SpecPendingFragments]` if any unmerged fragment remains in `<pending_dir>`."""
    return check_no_pending_fragments_impl(repo_root, spec_dir=spec_dir, pending_dir=pending_dir, config=config)


def defrag_pending_fragments(
    repo_root: Path, *, spec_dir: Optional[str] = None, pending_dir: Optional[str] = None, base_ref: Optional[str] = None, dry_run: bool = False, config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Fold pending fragments in Git merge/commit order into `spec/` and recompile indexes."""
    return defrag_pending_fragments_impl(
        repo_root, validate_spec_fn=validate_spec, compile_index_fn=compile_index, spec_dir=spec_dir, pending_dir=pending_dir, base_ref=base_ref, dry_run=dry_run, config=config,
    )


def elicit_decision(
    repo_root: Path,
    decision_id: str,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Build a structured 3-question elicitation card payload for a `pending_decision` ADR or `DEC-*` `open_questions`."""
    validated = validate_spec(
        repo_root,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=config,
    )
    return elicit_decision_impl(decision_id, validated)


def audit_spec_api_drift(
    repo_root: Path, *, base_ref: str, spec_dir: Optional[str] = None, no_spec_change_manifest: Optional[Path | str] = None, config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed when `<merge-base>..HEAD` adds public API symbols, mutates defaults/enums, or modifies constants without spec sync."""
    return audit_spec_api_drift_impl(
        repo_root, base_ref=base_ref, validate_spec_fn=validate_spec, spec_dir=spec_dir, no_spec_change_manifest=no_spec_change_manifest, config=config,
    )


def audit_spec_first_diff(
    repo_root: Path, *, base_ref: Optional[str] = None, spec_dir: Optional[str] = None, config: Optional[ProjectConfig] = None, force: bool = False, use_cache: bool = True,
) -> List[str]:
    """Fail closed with `[SpecFirstMissingSpec]` when `spec_first` mode adds unspec'd modules or public symbols."""
    return audit_spec_first_diff_impl(
        repo_root, validate_spec_fn=validate_spec, base_ref=base_ref, spec_dir=spec_dir, config=config, force=force, use_cache=use_cache,
    )


def scaffold_missing_caps(
    repo_root: Path, *, spec_dir: Optional[str] = None, target_nodes: Sequence[str] = (), dry_run: bool = False, config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Generate `status: provisional` `CAP-NNN.md` stubs for `caps=0` nodes (`DEC-018`)."""
    return scaffold_missing_caps_impl(
        repo_root, validate_system_graph_fn=validate_system_graph, compile_index_fn=compile_index,
        spec_dir=spec_dir, target_nodes=target_nodes, dry_run=dry_run, config=config,
    )


def audit_accepted_spec_amendments(
    repo_root: Path,
    *,
    base_ref: str,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    fail_on_unacked: bool = False,
    editorial_amendment_manifest: Optional[Path | str] = None,
    check_amendment_rationale: bool = False,
) -> Dict[str, Any]:
    """Audit `provisional -> accepted` / `open -> mitigated` promotions and already-`accepted` spec amendments."""
    return audit_accepted_spec_amendments_impl(
        repo_root,
        base_ref=base_ref,
        validate_spec_fn=validate_spec,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        config=config,
        fail_on_unacked=fail_on_unacked,
        editorial_amendment_manifest=editorial_amendment_manifest,
        check_amendment_rationale=check_amendment_rationale,
    )


def audit_unmapped_source_roots(
    repo_root: Path, *, spec_dir: Optional[str] = None, config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed when top-level polyglot source roots carry unmapped non-Python source files."""
    return audit_unmapped_source_roots_impl(
        repo_root, validate_system_graph_fn=validate_system_graph, spec_dir=spec_dir, config=config,
    )


def audit_spec_module_coverage(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    check_ambiguous: Optional[bool] = None,
) -> List[str]:
    """Fail closed when source modules under `rule0.strict_src_dirs` lack `system_graph.json` ownership."""
    return audit_spec_module_coverage_impl(
        repo_root,
        validate_system_graph_fn=validate_system_graph,
        spec_dir=spec_dir,
        config=config,
        check_ambiguous=check_ambiguous,
    )


def query_spec_context(
    repo_root: Path,
    targets: Sequence[str],
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    include_bodies: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Return the minimal SDID subgraph relevant to one or more file paths or spec IDs."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    if not targets:
        return {
            "ok": False,
            "errors": ["[ContextQuery] At least one --context-for target is required"],
            "spec_dir": eff_spec_dir,
        }

    validated = validate_spec(
        root,
        spec_dir=eff_spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=cfg,
    )
    if not validated["ok"]:
        return {
            "ok": False,
            "errors": validated["errors"],
            "spec_dir": validated["spec_dir"],
        }
    return build_spec_context_from_validated(
        root,
        targets,
        validated,
        include_bodies=include_bodies,
    )


def query_reopen_triggers(
    repo_root: Path,
    targets: Sequence[str] = (),
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
    verify_installed_base: bool = False,
) -> Dict[str, Any]:
    """Return active `DEC-*` and Layer-6 `HAZ-*` `reopen_triggers` (optionally scoped to `--context-for` targets)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    validated = validate_spec(
        root,
        spec_dir=eff_spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=cfg,
        use_cache=use_cache,
        verify_installed_base=verify_installed_base,
    )
    return build_reopen_triggers_from_validated(
        root, validated, targets=targets, context_builder=build_spec_context_from_validated
    )

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="rule0 Spec-Driven Iterative Development (SDID) Guard & Index Compiler")
    parser.add_argument("--repo-root", type=str, default=".", help="Target repository root")
    parser.add_argument("--config", type=str, default=None, help="Explicit path to rule0.json")
    parser.add_argument(
        "--spec-dir",
        type=str,
        default=None,
        help="Spec directory relative to --repo-root (default: from rule0.json or 'spec')",
    )
    parser.add_argument(
        "--hazards-dir",
        type=str,
        default=None,
        help="Optional Layer 6 hazards directory relative to --repo-root (default: spec.hazards_dir or <spec_dir>/hazards if present)",
    )
    parser.add_argument("--check", action="store_true", help="Validate all 5 core clean-room spec layers (and optional Layer 6 hazards) fail-closed; verifies compiled index freshness when index files exist unless --no-check-index-fresh")
    parser.add_argument("--hazards", action="store_true", help="Emit subsystem-grouped Hazard / FMEA safety-case readout")
    parser.add_argument("--compile-index", action="store_true", help="Write spec_graph.json and SPEC_INDEX.md")
    parser.add_argument("--check-index-fresh", action="store_true", help="Verify compiled index files match spec/")
    parser.add_argument("--no-check-index-fresh", action="store_true", help="Skip automatic index freshness check during --check")
    parser.add_argument(
        "--index-mode",
        choices=("auto", "full", "compact"),
        default=None,
        help="Override spec.index_mode for --compile-index / --check-index-fresh (auto compacts SPEC_INDEX.md when > spec.index_max_bytes)",
    )
    parser.add_argument(
        "--ledger-path",
        action="append",
        default=[],
        help="JSONL experiment ledger path or glob (repeatable)",
    )
    parser.add_argument(
        "--verify-ledger",
        action="store_true",
        help="Auto-discover ledger path(s) from .agents/rule0.json (spec.ledger_paths or ledger.default_ledger_relpath)",
    )
    parser.add_argument("--check-graph-imports", action="store_true", help="Enforce system_graph.json forbidden_deps against Python AST imports using node module_globs")
    parser.add_argument("--check-tier-inversion", action="store_true", help="Enforce Logic-First / Presentation-as-Projection decision scope and tier='interface' raw-ingest import guards")
    parser.add_argument("--strict-undeclared-deps", action="store_true", help="With --check-graph-imports, also fail closed on cross-node imports not declared in depends_on")
    parser.add_argument("--check-api-drift", action="store_true", help="Fail closed when owned modules add public functions/classes, mutate defaults/enums, or change UPPER_SNAKE_CASE constants without spec sync")
    parser.add_argument("--check-spec-first", action="store_true", help="In spec.workflow_mode='spec_first', fail closed if new strict_src_dirs modules or public symbols lack a pre-existing spec at --base-ref")
    parser.add_argument("--check-accepted-amendments", action="store_true", help="Audit provisional->accepted/open->mitigated verification_tests promotions and surface amended already-accepted specs against --base-ref")
    parser.add_argument("--fail-on-unacked-accepted-amendment", action="store_true", help="With --check-accepted-amendments, fail closed if an already-accepted spec changed without evidence-backed rationale")
    parser.add_argument(
        "--editorial-amendment-manifest",
        type=str,
        default=None,
        metavar="PATH",
        help="With --check-accepted-amendments, path to a diff-SHA-256-bound editorial_hygiene JSON manifest verified by Mode B cold audit (p0=0, p1=0)",
    )
    parser.add_argument("--check-prose-code-ref-hygiene", action="store_true", help="Fail closed when CAP-*/DEC-*/HAZ-* prose exceeds max_prose_code_refs_per_doc mapped strict_src_dirs refs/globs")
    parser.add_argument("--max-prose-code-refs-per-doc", type=int, default=None, metavar="N", help="Maximum mapped strict_src_dirs code refs allowed per spec prose doc (integer >= 0, default from config or 2)")
    parser.add_argument("--check-leaf-doc-size", action="store_true", help="Fail closed when any CAP-*.md, DEC-*.md, or CONTRACT-*.md exceeds leaf_doc_max_bytes (excluding spec/references/*-REF.md)")
    parser.add_argument("--max-leaf-doc-bytes", type=int, default=None, metavar="N", help="Maximum UTF-8 byte size for CAP-*/DEC-*/CONTRACT-* leaf docs (integer >= 1, default from config or 16384)")
    parser.add_argument("--check-spec-links", action="store_true", help="Fail closed on broken relative Markdown links or dead spec/... / scripts/... / probes/... local paths across spec/**/*.md")
    parser.add_argument("--check-bare-issue-refs", action="store_true", help="Fail closed with [SpecBareIssueRef] on unqualified #NNNN issue references in spec/ Markdown prose")
    parser.add_argument("--check-amendment-rationale", action="store_true", help="Fail closed with [SpecAmendmentRationaleMissing] on amended DEC-* docs lacking non-empty amendment_rationale or amendment_history rationale")
    parser.add_argument("--check-machines", action="store_true", help="Validate declarative YAML state machines under spec/machines/*.fsm.yaml and cross-repo SHA-256 locks")
    parser.add_argument("--base-ref", type=str, default=None, help="Base git ref for --check (transition gate), --check-api-drift, --check-spec-first, --check-accepted-amendments, --check-pending-fragments, or --defrag (resolved via git merge-base <ref> HEAD)")
    parser.add_argument("--no-spec-change-manifest", type=str, default=None, help="Optional diff-SHA-256-bound JSON manifest acknowledging no_spec_change (default: <spec_dir>/.sdid_ack.json)")
    parser.add_argument("--check-polyglot-roots", action="store_true", help="Fail closed when top-level polyglot source roots contain unmapped non-Python source files")
    parser.add_argument("--pending-dir", type=str, default=None, help="Pending fragments directory relative to --repo-root (default: spec.pending_dir or <spec_dir>/pending)")
    parser.add_argument("--check-pending-fragments", action="store_true", help="Validate per-PR pending spec fragments under <pending_dir> fail-closed")
    parser.add_argument("--fail-on-pending-fragments", action="store_true", help="Fail closed with [SpecPendingFragments] if any unmerged fragment remains in <pending_dir>")
    parser.add_argument("--defrag", action="store_true", help="Fold pending fragments in Git merge/commit order into spec/ and recompile indexes")
    parser.add_argument("--scaffold-missing-caps", action="store_true", help="Generate status: provisional CAP-*.md stubs for system_graph.json nodes with empty capabilities (DEC-018)")
    parser.add_argument("--nodes", nargs="+", default=None, metavar="NODE_ID", help="With --scaffold-missing-caps, restrict scaffolding to explicit unspec'd node ID(s)")
    parser.add_argument("--dry-run", action="store_true", help="With --defrag or --scaffold-missing-caps, preview operations without modifying files")
    parser.add_argument(
        "--check-module-coverage",
        action="store_true",
        help="Fail closed if any source module under rule0.strict_src_dirs matches 0 nodes in system_graph.json",
    )
    parser.add_argument(
        "--disallow-ambiguous-ownership",
        action="store_true",
        help="With --check-module-coverage, also fail closed if any module matches > 1 node in system_graph.json",
    )
    parser.add_argument("--coverage-report", action="store_true", help="Report reconstructed source_issues/source_prs")
    parser.add_argument(
        "--pending-decisions",
        action="store_true",
        help="List unresolved pending_decision ADRs and open_questions with active defaults and blocking_for",
    )
    parser.add_argument(
        "--fail-on-blocking-decisions",
        choices=("preprod", "release"),
        default=None,
        help="Fail closed (exit 1) if any pending_decision or open_question has blocking_for equal to the given milestone",
    )
    parser.add_argument(
        "--elicit-decision",
        type=str,
        default=None,
        metavar="DEC_ID",
        help="Render a structured 3-question human-alignment elicitation card for a pending_decision ADR or DEC-* with open_questions",
    )
    parser.add_argument(
        "--search",
        type=str,
        default=None,
        metavar="QUERY",
        help="Pure-stdlib BM25F lexical search over SDID specs for cold-start topic discovery (chains into --context-for)",
    )
    parser.add_argument(
        "--search-kind",
        action="append",
        default=[],
        metavar="KIND",
        help="Filter --search by artifact kind (repeatable or comma-separated: NODE, CAP, DEC, HAZ, CONTRACT, EVAL, ANTI, SCHEMA)",
    )
    parser.add_argument(
        "--top-k",
        type=int,
        default=8,
        help="Maximum ranked matches returned by --search (default: 8)",
    )
    parser.add_argument(
        "--context-for",
        action="extend",
        nargs="+",
        default=[],
        metavar="PATH_OR_ID",
        help="Return minimal SDID subgraph (nodes, capabilities, decisions, anti_specs, open_questions, forbidden_deps) relevant to one or more file paths, node IDs, CAP IDs, or DEC IDs (repeatable)",
    )
    parser.add_argument(
        "--include-bodies",
        action="store_true",
        help="With --context-for, also inline Markdown bodies of matched CAP-* and DEC-* files",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="With --context-for, compress settled DEC-* entries to 1-line pointers while pinning hazards, anti-specs, pending decisions, and contracts verbatim",
    )
    parser.add_argument(
        "--budget-bytes",
        type=int,
        default=None,
        help="With --context-for, auto-compact hub-node output when rendered UTF-8 bytes exceed N (integer >= 1024; invariants stay pinned)",
    )
    parser.add_argument(
        "--reopen-triggers",
        action="store_true",
        help="Return active DEC-* and HAZ-* reopen_triggers (optionally scoped by --context-for)",
    )
    parser.add_argument(
        "--stale-decisions",
        action="store_true",
        help="Classify DEC-* decisions into below_goal, stale (watch_paths drift or superseded), blocked_upstream, ready_to_eval, and resolved",
    )
    parser.add_argument(
        "--design-maturity",
        action="store_true",
        help="Report epistemic design maturity across nodes (development_track), assumptions, grounding tiers, and hard-case slices",
    )
    parser.add_argument(
        "--fail-on-unverified-assumptions",
        action="store_true",
        help="With --design-maturity, fail closed if accepted decisions rely on assumption-only evidence or weak grounding",
    )
    parser.add_argument(
        "--node",
        action="extend",
        nargs="+",
        default=[],
        metavar="NODE_ID",
        help="Scope --stale-decisions/--design-maturity/--hill-climb to a single node ID, or specify node ID(s) for --ack-gaps",
    )
    parser.add_argument(
        "--check-numeric-bounds",
        action="store_true",
        help="Enforce finite [min, max] bounds on all numeric Layer-2 JSON Schema properties (honoring spec.numeric_audit_ratchet)",
    )
    parser.add_argument(
        "--check-si-units",
        action="store_true",
        help="Enforce curated SI unit metadata on numeric Layer-2 JSON Schema properties and spec/ markdown threshold literals",
    )
    parser.add_argument(
        "--check-boundary-schemas",
        action="store_true",
        help="Validate configured boundary_schemas / runtime_schema_command bounds and spec-to-boundary parity",
    )
    parser.add_argument(
        "--hill-climb",
        action="store_true",
        help="Analyze Design Development hill-climbing tracks (best_so_far, ready-to-promote candidates, goal gaps, ENV_DRIFT, and capacity-wall streaks)",
    )
    parser.add_argument(
        "--stagnation-threshold",
        type=int,
        default=5,
        help="With --hill-climb, consecutive non-improving runs before flagging a capacity-wall warning (default: 5)",
    )
    parser.add_argument(
        "--fail-on-goal-gap",
        action="store_true",
        help="With --hill-climb, exit non-zero if any track is below_goal or has a best_so_far status contradiction",
    )
    parser.add_argument(
        "--export-assurance-brief",
        action="store_true",
        help="Export a strict allowlist-projected, IP-safe Requirements Assurance Brief bound to spec_tree_sha256",
    )
    parser.add_argument(
        "--redaction-level",
        choices=VALID_REDACTION_LEVELS,
        default="public",
        help="With --export-assurance-brief, select allowlist tier: public (strictest), partner (opt-in public_summary), or auditor (opaque IDs)",
    )
    parser.add_argument(
        "--format",
        dest="assurance_format",
        choices=(*VALID_ASSURANCE_FORMATS, "markdown"),
        default=None,
        help="Output format for --export-assurance-brief (md|json) or --antipattern-hotspots/--audit-antipatterns (markdown|md|json)",
    )
    parser.add_argument(
        "--output",
        dest="assurance_output",
        default=None,
        help="With --export-assurance-brief, write output atomically to PATH instead of stdout",
    )
    parser.add_argument(
        "--forbid-terms-file",
        default=None,
        help="With --export-assurance-brief, fail closed if any confidential term from PATH appears in the brief",
    )
    parser.add_argument(
        "--check-contracts",
        action="store_true",
        help="Audit governed CONTRACT-*.md & linked schema diffs against --base-ref (Option A breaking-change gate)",
    )
    parser.add_argument(
        "--export-contract-lock",
        action="store_true",
        help="Export IP-safe, SHA-256 content-addressed contracts.lock.json for cross-repo consumer pinning",
    )
    parser.add_argument(
        "--contract",
        action="append",
        default=[],
        help="With --export-contract-lock, restrict export to specific CONTRACT-* ID(s) (repeatable)",
    )
    parser.add_argument(
        "--verify-contract-lock",
        default=None,
        metavar="PATH",
        help="Verify a pinned contracts.lock.json fail-closed against local contracts, schemas, and consumer identity",
    )
    parser.add_argument(
        "--consumer-id",
        default=None,
        help="With --verify-contract-lock, consumer node/team/repo ID to screen against forbidden_consumers",
    )
    parser.add_argument(
        "--check-external-locks",
        action="store_true",
        help="Verify external upstream protocol/vendor contract lockfile (source_sha256, pinned_version, 100%% enum exhaustiveness, and handler refs)",
    )
    parser.add_argument(
        "--external-lock",
        default=None,
        metavar="PATH",
        help="Explicit path to external_contracts.lock.json for --check-external-locks or --diff-external-lock",
    )
    parser.add_argument(
        "--diff-external-lock",
        default=None,
        metavar="CONTRACT_ID",
        help="Run fail-closed upgrade diff comparing --candidate upstream spec against pinned CONTRACT_ID in external_contracts.lock.json",
    )
    parser.add_argument(
        "--candidate",
        default=None,
        metavar="PATH",
        help="With --diff-external-lock, path to candidate newer upstream protocol/vendor spec artifact",
    )
    parser.add_argument(
        "--extractor",
        default=None,
        metavar="FORMAT",
        help="With --diff-external-lock, explicit extractor name (normalized_json, json_schema, xml_dialect, tabular, or custom registered name)",
    )
    add_snapshot_args(parser)
    add_pattern_cli_args(parser)
    add_antipattern_cli_args(parser)
    parser.add_argument(
        "--scorecard",
        action="store_true",
        help="Emit read-only SDID Design Survival / Design Redos, S0 catches, T_design, and hill-climbing scorecard (human diagnostic only)",
    )
    parser.add_argument(
        "--window-days",
        type=int,
        default=None,
        metavar="N",
        help="With --scorecard, rolling reporting window in days (default: 30)",
    )
    parser.add_argument(
        "--fail-on-budget-breach",
        action="store_true",
        help="With --scorecard, exit non-zero when spec_self_sufficiency_pct falls below configured spec.min_self_sufficiency_pct",
    )
    parser.add_argument(
        "--audit-gaps",
        action="store_true",
        help="Emit read-only Spec Gaps & sim_coverage classification gap audit",
    )
    parser.add_argument(
        "--ack-gaps",
        action="store_true",
        help="Append metadata-only gap_backfilled watermark event(s) to <common_gitdir>/rule0_spec_gaps.jsonl (requires --node NODE_ID ... or --all)",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="With --ack-gaps, acknowledge all prior spec gaps across all nodes (writes node_id='*' watermark)",
    )
    parser.add_argument(
        "--record-gap",
        action="store_true",
        help="Record an explicit metadata-only Spec Gap event into <common_gitdir>/rule0_spec_gaps.jsonl (requires --topic)",
    )
    parser.add_argument(
        "--topic",
        default=None,
        help="With --record-gap, short topic description (scrubbed to metadata-only query terms before logging)",
    )
    parser.add_argument(
        "--files",
        nargs="*",
        default=[],
        help="With --record-gap, optional repo-relative file path(s) mapped to owning system_graph.json NODE-* ID(s)",
    )
    parser.add_argument(
        "--session-id",
        default=None,
        help="Optional session/conversation ID for --search or --context-for lookup state (defaults to RULE0_SESSION_ID / ANTIGRAVITY_CONVERSATION_ID / CLAUDE_SESSION_ID)",
    )
    parser.add_argument("--no-cache", action="store_true", help="Bypass rule0_spec_parity_cache.json for cold AST test-node verification")
    _spec_spec.register_specialization_cli_args(parser)
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.disallow_ambiguous_ownership and not args.check_module_coverage:
        parser.error("--disallow-ambiguous-ownership requires --check-module-coverage")
    if args.check_index_fresh and args.no_check_index_fresh:
        parser.error("--check-index-fresh and --no-check-index-fresh are mutually exclusive")
    if args.strict_undeclared_deps and not args.check_graph_imports:
        parser.error("--strict-undeclared-deps requires --check-graph-imports")
    if args.check_api_drift and not args.base_ref:
        parser.error("--check-api-drift requires --base-ref")
    if args.check_spec_first and not args.base_ref:
        parser.error("--check-spec-first requires --base-ref")
    if args.check_accepted_amendments and not args.base_ref:
        parser.error("--check-accepted-amendments requires --base-ref")
    if args.fail_on_unacked_accepted_amendment and not args.check_accepted_amendments:
        parser.error("--fail-on-unacked-accepted-amendment requires --check-accepted-amendments")
    if args.editorial_amendment_manifest is not None and not args.check_accepted_amendments:
        parser.error("--editorial-amendment-manifest requires --check-accepted-amendments")
    if args.max_prose_code_refs_per_doc is not None:
        if args.max_prose_code_refs_per_doc < 0:
            parser.error("--max-prose-code-refs-per-doc must be >= 0")
        if not (args.check_prose_code_ref_hygiene or args.check):
            parser.error("--max-prose-code-refs-per-doc requires --check-prose-code-ref-hygiene or --check")
    if args.max_leaf_doc_bytes is not None:
        if args.max_leaf_doc_bytes < 1:
            parser.error("--max-leaf-doc-bytes must be >= 1")
        if not (args.check_leaf_doc_size or args.check):
            parser.error("--max-leaf-doc-bytes requires --check-leaf-doc-size or --check")
    if args.fail_on_budget_breach and not args.scorecard:
        parser.error("--fail-on-budget-breach requires --scorecard")
    if args.all and not args.ack_gaps:
        parser.error("--all requires --ack-gaps")
    if args.ack_gaps:
        if args.all and args.node:
            parser.error("--ack-gaps accepts either --all or --node, not both")
        if not args.all and not args.node:
            parser.error("--ack-gaps requires --all or at least one --node NODE_ID")
    if args.check_contracts and not args.base_ref:
        parser.error("--check-contracts requires --base-ref")
    if args.base_ref and not (
        args.check
        or args.check_api_drift
        or args.check_spec_first
        or args.check_accepted_amendments
        or args.check_amendment_rationale
        or args.check_pending_fragments
        or args.check_contracts
        or args.check_base_release
        or args.defrag
    ):
        parser.error(
            "--base-ref requires --check, --check-api-drift, --check-spec-first, "
            "--check-accepted-amendments, --check-pending-fragments, --check-contracts, or --defrag"
        )
    if args.no_spec_change_manifest and not args.check_api_drift:
        parser.error("--no-spec-change-manifest requires --check-api-drift")
    if args.nodes is not None and not args.scaffold_missing_caps:
        parser.error("--nodes requires --scaffold-missing-caps")
    if args.dry_run and not (args.defrag or args.scaffold_missing_caps):
        parser.error("--dry-run requires --defrag or --scaffold-missing-caps")
    if args.include_bodies and (not args.context_for or args.reopen_triggers):
        parser.error("--include-bodies requires --context-for without --reopen-triggers")
    if args.fail_on_unverified_assumptions and not args.design_maturity:
        parser.error("--fail-on-unverified-assumptions requires --design-maturity")
    if args.fail_on_goal_gap and not args.hill_climb:
        parser.error("--fail-on-goal-gap requires --hill-climb")
    if args.node and not (args.stale_decisions or args.design_maturity or args.hill_climb or args.ack_gaps):
        parser.error("--node requires --stale-decisions, --design-maturity, --hill-climb, or --ack-gaps")
    if len(args.node) > 1 and (args.stale_decisions or args.design_maturity or args.hill_climb):
        parser.error("--node may only specify a single NODE_ID with --stale-decisions, --design-maturity, or --hill-climb")
    single_node_filter: Optional[str] = args.node[0] if args.node else None
    if args.forbid_terms_file is not None and not (args.export_assurance_brief or args.audit_base_leaks):
        parser.error("--forbid-terms-file requires --export-assurance-brief or --audit-base-leaks")
    if args.assurance_output is not None and not (args.export_assurance_brief or args.export_contract_lock or args.export_base_spec):
        parser.error("--output requires --export-assurance-brief, --export-contract-lock, or --export-base-spec")
    if args.contract and not args.export_contract_lock:
        parser.error("--contract requires --export-contract-lock")
    if args.consumer_id is not None and not args.verify_contract_lock:
        parser.error("--consumer-id requires --verify-contract-lock")
    if args.diff_external_lock is not None and not args.candidate:
        parser.error("--diff-external-lock requires --candidate")
    if args.candidate is not None and args.diff_external_lock is None and args.diff_base_upgrade is None:
        parser.error("--candidate requires --diff-external-lock or --diff-base-upgrade")
    if args.extractor is not None and args.diff_external_lock is None:
        parser.error("--extractor requires --diff-external-lock")
    if args.external_lock is not None and not (args.check_external_locks or args.diff_external_lock is not None):
        parser.error("--external-lock requires --check-external-locks or --diff-external-lock")
    if args.window_days is not None and not (args.scorecard or args.audit_gaps):
        parser.error("--window-days requires --scorecard or --audit-gaps")
    if args.window_days is not None and args.window_days < 1:
        parser.error("--window-days must be >= 1")
    if args.top_k < 1:
        parser.error("--top-k must be >= 1")
    if args.record_gap and not (args.topic and args.topic.strip()):
        parser.error("--record-gap requires a non-empty --topic")
    if args.topic is not None and not args.record_gap:
        parser.error("--topic requires --record-gap")
    if args.files and not args.record_gap:
        parser.error("--files requires --record-gap")
    if args.session_id is not None and not (args.search is not None or args.context_for):
        parser.error("--session-id requires --search or --context-for")
    if args.budget_bytes is not None and args.budget_bytes < 1024:
        parser.error("--budget-bytes must be >= 1024")
    validate_snapshot_args(parser, args)
    _spec_spec.validate_specialization_cli_args(parser, args)

    has_non_antipattern_action = any([
        args.check, args.hazards, args.compile_index, args.check_index_fresh, args.scaffold_missing_caps,
        args.coverage_report, args.check_graph_imports, args.check_tier_inversion, args.check_module_coverage,
        args.check_api_drift, args.check_spec_first, args.check_accepted_amendments, args.check_polyglot_roots,
        args.check_pending_fragments, args.fail_on_pending_fragments, args.defrag, args.pending_decisions,
        args.fail_on_blocking_decisions is not None, args.elicit_decision is not None, args.verify_spec_version,
        args.export_snapshot, args.verify_snapshot_ledger is not None, args.search is not None, bool(args.context_for),
        args.reopen_triggers, args.stale_decisions, args.design_maturity, args.hill_climb, args.check_numeric_bounds,
        args.check_si_units, args.check_boundary_schemas, args.export_assurance_brief, args.check_contracts,
        args.export_contract_lock, args.verify_contract_lock is not None, args.check_external_locks,
        args.diff_external_lock is not None, args.scorecard, args.audit_gaps, args.record_gap, args.ack_gaps,
        args.check_prose_code_ref_hygiene, args.check_leaf_doc_size, args.check_spec_links, args.check_bare_issue_refs,
        args.check_amendment_rationale, args.check_machines, _spec_spec.has_specialization_action(args),
        has_pattern_cli_action(args),
    ])
    validate_antipattern_cli_args(parser, args, has_other_actions=has_non_antipattern_action)
    if not (has_non_antipattern_action or has_antipattern_cli_action(args)):
        parser.error(
            "Specify at least one action: --check, --hazards, --compile-index, --check-index-fresh, "
            "--scaffold-missing-caps, --coverage-report, --check-graph-imports, --check-module-coverage, "
            "--check-api-drift, --check-spec-first, --check-accepted-amendments, --check-polyglot-roots, "
            "--check-pending-fragments, --fail-on-pending-fragments, --defrag, "
            "--pending-decisions, --fail-on-blocking-decisions, --elicit-decision, --reopen-triggers, "
            "--export-assurance-brief, --scorecard, or --context-for"
        )

    root = Path(args.repo_root).resolve()
    cfg = load_config(root, config_path=Path(args.config) if args.config else None)
    eff_spec_dir = args.spec_dir if args.spec_dir is not None else cfg.spec.spec_dir
    if (
        args.check_numeric_bounds
        or args.check_si_units
        or args.max_prose_code_refs_per_doc is not None
        or args.max_leaf_doc_bytes is not None
    ):
        from dataclasses import replace

        cfg = replace(
            cfg,
            spec=replace(
                cfg.spec,
                enforce_numeric_bounds=cfg.spec.enforce_numeric_bounds or bool(args.check_numeric_bounds),
                enforce_si_units=cfg.spec.enforce_si_units or bool(args.check_si_units),
                max_prose_code_refs_per_doc=(
                    args.max_prose_code_refs_per_doc
                    if args.max_prose_code_refs_per_doc is not None
                    else cfg.spec.max_prose_code_refs_per_doc
                ),
                leaf_doc_max_bytes=(
                    args.max_leaf_doc_bytes
                    if args.max_leaf_doc_bytes is not None
                    else cfg.spec.leaf_doc_max_bytes
                ),
            ),
        )
    exit_code = 0
    json_payload: Dict[str, Any] = {"ok": True}
    spec_friction_msgs: List[str] = []

    if (
        args.check
        or args.hazards
        or args.coverage_report
        or args.pending_decisions
        or args.fail_on_blocking_decisions is not None
        or args.stale_decisions
        or args.design_maturity
        or args.hill_climb
        or args.check_numeric_bounds
        or args.check_si_units
        or args.check_boundary_schemas
    ):
        res = validate_spec(
            root,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
            use_cache=not args.no_cache,
            verify_installed_base=bool(getattr(args, "verify_installed_base", False)),
            base_ref=args.base_ref,
        )
        if args.check and args.base_ref and res["ok"]:
            trans = audit_accepted_spec_amendments(
                root,
                base_ref=args.base_ref,
                spec_dir=eff_spec_dir,
                hazards_dir=args.hazards_dir,
                config=cfg,
                fail_on_unacked=False,
            )
            if not trans["ok"]:
                res = dict(res, ok=False, errors=[*res["errors"], *trans["errors"]])
        if args.check_boundary_schemas and not (cfg.spec.boundary_schemas or cfg.spec.runtime_schema_command):
            res = dict(
                res,
                ok=False,
                errors=[
                    *res["errors"],
                    "[SpecBoundaryNumericBounds] --check-boundary-schemas requested, but neither spec.boundary_schemas nor spec.runtime_schema_command is configured",
                ],
            )
        if not res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(res["errors"])
        if args.check or args.check_numeric_bounds or args.check_si_units or args.check_boundary_schemas:
            if args.json:
                json_payload["check"] = {
                    "ok": res["ok"],
                    "errors": res["errors"],
                    "counts": {
                        "nodes": len(res.get("nodes", {})),
                        "schemas": len(res.get("schemas", {})),
                        "capabilities": len(res.get("capabilities", {})),
                        "decisions": len(res.get("decisions", {})),
                        "contracts": len(res.get("contracts", [])),
                        "hazards": len(res.get("hazards", {})),
                        "pending_decisions": len(res.get("pending_decisions", [])),
                    },
                }
                if res.get("warnings"):
                    json_payload["check"]["warnings"] = list(res["warnings"])
            else:
                if res["ok"]:
                    haz_n = len(res.get("hazards", {}))
                    haz_suffix = f", {haz_n} hazards" if haz_n > 0 else ""
                    print(
                        f"OK: {len(res['nodes'])} nodes, {len(res['schemas'])} schemas, "
                        f"{len(res['capabilities'])} capabilities, {len(res['decisions'])} decisions{haz_suffix} validated in {res['spec_dir']}"
                    )
                    for warn in res.get("warnings") or ():
                        print(f"SPEC WARNING: {warn}")
                else:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")

        if args.hazards:
            haz_map = res.get("hazards") or {}
            by_node = _group_hazards_by_node(haz_map)
            haz_items = sorted(
                haz_map.values(),
                key=lambda h: (_HAZARD_SEVERITY_ORDER.get(h["severity"], 99), h["id"]),
            )
            if args.json:
                json_payload["hazards"] = {
                    "ok": res["ok"],
                    "errors": res["errors"],
                    "count": len(haz_items),
                    "by_node": by_node,
                    "items": haz_items,
                }
            else:
                if not res["ok"] and not args.check:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                print(render_hazards_markdown(res))

        if args.coverage_report:
            cov = res.get("coverage", {"source_issues": [], "source_prs": [], "issue_count": 0, "pr_count": 0})
            if args.json:
                json_payload["coverage_report"] = {"ok": res["ok"], "errors": res["errors"], **cov}
            else:
                if not res["ok"] and not args.check:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                print(
                    f"Coverage: {cov['issue_count']} source_issues {cov['source_issues']}, "
                    f"{cov['pr_count']} source_prs {cov['source_prs']}"
                )

        if args.pending_decisions:
            pending = list(res.get("pending_decisions") or ())
            if args.json:
                json_payload["pending_decisions"] = {
                    "ok": res["ok"],
                    "errors": res["errors"],
                    "count": len(pending),
                    "items": pending,
                }
            else:
                if not res["ok"] and not args.check:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                if not pending:
                    print("OK: 0 pending decisions or open questions.")
                else:
                    print(f"Pending decisions & open questions ({len(pending)}):")
                    for item in pending:
                        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
                        print(
                            f"- {item['decision_id']} ({item['kind']}:{item['item_id']}) "
                            f"[blocking_for={item['blocking_for']}] {item['summary']} "
                            f"| default_in_code: {item['default_in_code']} "
                            f"| options: {'; '.join(item['options'])}{ti}"
                        )

        if args.fail_on_blocking_decisions is not None:
            target = args.fail_on_blocking_decisions
            pending = list(res.get("pending_decisions") or ())
            blockers = [item for item in pending if item.get("blocking_for") == target]
            if blockers:
                exit_code = 1
            if args.json:
                json_payload["blocking_decisions"] = {
                    "ok": res["ok"] and not blockers,
                    "errors": res["errors"],
                    "blocking_for": target,
                    "count": len(blockers),
                    "items": blockers,
                }
            else:
                if not res["ok"] and not args.check and not args.pending_decisions:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                if not blockers:
                    print(f"OK: 0 decisions blocking '{target}'.")
                else:
                    for item in blockers:
                        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
                        print(
                            f"BLOCKING DECISION ({target}): {item['decision_id']} "
                            f"({item['kind']}:{item['item_id']}) {item['summary']} "
                            f"| default_in_code: {item['default_in_code']}{ti}"
                        )

        if args.stale_decisions:
            if not res["ok"]:
                st_res: Dict[str, Any] = {"ok": False, "errors": res["errors"]}
            else:
                try:
                    st_res = analyze_stale_decisions(root, res, cfg, node_filter=single_node_filter)
                except SpecGuardError as exc:
                    st_res = {"ok": False, "errors": [str(exc)]}
                    exit_code = 1
            if args.json:
                json_payload["stale_decisions"] = st_res
            elif st_res.get("ok"):
                print(render_stale_decisions_markdown(st_res))
            else:
                for err in st_res.get("errors") or ():
                    print(f"SPEC VIOLATION: {err}")

        if args.design_maturity:
            if not res["ok"]:
                dm_res: Dict[str, Any] = {"ok": False, "errors": res["errors"]}
            else:
                try:
                    dm_res = analyze_design_maturity(
                        root,
                        res,
                        cfg,
                        node_filter=single_node_filter,
                        fail_on_unverified_assumptions=args.fail_on_unverified_assumptions,
                    )
                    if not dm_res["ok"]:
                        exit_code = 1
                except SpecGuardError as exc:
                    dm_res = {"ok": False, "errors": [str(exc)]}
                    exit_code = 1
            if args.json:
                json_payload["design_maturity"] = dm_res
            elif "nodes" in dm_res:
                print(render_design_maturity_markdown(dm_res))
            else:
                for err in dm_res.get("errors") or ():
                    print(f"SPEC VIOLATION: {err}")

        if args.hill_climb:
            if not res["ok"]:
                hc_res: Dict[str, Any] = {"ok": False, "errors": res["errors"]}
            else:
                try:
                    hc_res = analyze_hill_climbing(
                        root,
                        res,
                        cfg,
                        node_filter=single_node_filter,
                        stagnation_threshold=args.stagnation_threshold,
                        fail_on_goal_gap=args.fail_on_goal_gap,
                    )
                    if not hc_res["ok"]:
                        exit_code = 1
                except SpecGuardError as exc:
                    hc_res = {"ok": False, "errors": [str(exc)]}
                    exit_code = 1
            if args.json:
                json_payload["hill_climb"] = hc_res
            elif "tracks" in hc_res:
                print(render_hill_climbing_markdown(hc_res))
            else:
                for err in hc_res.get("errors") or ():
                    print(f"SPEC VIOLATION: {err}")

    if args.compile_index:
        comp = compile_index(
            root,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
            index_mode=args.index_mode,
        )
        if not comp["ok"]:
            exit_code = 1
        if args.json:
            json_payload["compile_index"] = comp
        else:
            if comp["ok"]:
                print(f"Compiled index files: {', '.join(comp['written'])}")
            else:
                for err in comp["errors"]:
                    print(f"SPEC VIOLATION: {err}")

    from sdid._spec_context_surfaces import should_auto_check_index_fresh
    auto_check_index_fresh = should_auto_check_index_fresh(
        root, eff_spec_dir=eff_spec_dir, default_spec_dir=cfg.spec.spec_dir,
        check_flag=bool(args.check), spec_check_ok=(exit_code == 0),
        explicit_check_index_fresh=bool(args.check_index_fresh),
        no_check_index_fresh=bool(args.no_check_index_fresh), compile_index_flag=bool(args.compile_index),
        resolve_inside_root_fn=resolve_inside_root,
    )
    if args.check_index_fresh or auto_check_index_fresh:
        fresh = check_index_fresh(
            root,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
            use_cache=not args.no_cache,
            index_mode=args.index_mode,
        )
        if not fresh["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(fresh["errors"])
        if args.json:
            json_payload["check_index_fresh"] = fresh
        else:
            if fresh["ok"]:
                print("OK: spec_graph.json and SPEC_INDEX.md are fresh.")
            else:
                for err in fresh["errors"]:
                    print(f"INDEX STALE: {err}")

    def _record_audit(key: str, violations: List[str], ok_msg: str) -> None:
        nonlocal exit_code
        if violations:
            exit_code = 1
            spec_friction_msgs.extend(violations)
        if args.json:
            json_payload[key] = {"ok": not violations, "violations": violations}
        elif not violations:
            print(ok_msg)
        else:
            for v in violations:
                print(f"SPEC VIOLATION: {v}")

    if args.check_graph_imports:
        _record_audit(
            "check_graph_imports",
            audit_spec_graph_imports(root, spec_dir=eff_spec_dir, config=cfg, strict_undeclared_deps=True if args.strict_undeclared_deps else None),
            f"OK: 0 spec forbidden_deps import violations in {root}",
        )
    if args.check_api_drift:
        _record_audit(
            "check_api_drift",
            audit_spec_api_drift(root, base_ref=args.base_ref, spec_dir=eff_spec_dir, no_spec_change_manifest=args.no_spec_change_manifest, config=cfg),
            f"OK: 0 spec API/constant drift violations against {args.base_ref}",
        )
    if args.check_spec_first:
        _record_audit(
            "check_spec_first",
            audit_spec_first_diff(root, base_ref=args.base_ref, spec_dir=eff_spec_dir, config=cfg, use_cache=not args.no_cache),
            f"OK: 0 spec_first violations against {args.base_ref}",
        )
    if args.check_accepted_amendments:
        am_res = audit_accepted_spec_amendments(
            root,
            base_ref=args.base_ref,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            config=cfg,
            fail_on_unacked=args.fail_on_unacked_accepted_amendment,
            editorial_amendment_manifest=args.editorial_amendment_manifest,
            check_amendment_rationale=args.check_amendment_rationale,
        )
        if not am_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(am_res["errors"])
        if args.json:
            json_payload["check_accepted_amendments"] = am_res
        else:
            for err in am_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
            for warn in am_res.get("warnings") or ():
                print(f"SPEC WARNING: {warn}")
            for item in am_res["amended_accepted_specs"]:
                rat_state = "evidenced" if item["has_evidence_rationale"] else "unacked"
                print(f"AMENDED ACCEPTED SPEC ({rat_state}): {item['id']} ({item['path']})")
            if am_res["ok"]:
                print(
                    f"OK: {len(am_res['conformance_promotions'])} conformance promotion(s), "
                    f"{len(am_res['amended_accepted_specs'])} amended accepted spec(s) against {args.base_ref}"
                )
    if args.check_polyglot_roots or (cfg.spec.enforce_polyglot_roots and (args.check or args.check_module_coverage)):
        _record_audit(
            "check_polyglot_roots",
            audit_unmapped_source_roots(root, spec_dir=eff_spec_dir, config=cfg),
            f"OK: 0 unmapped polyglot source root violations in {root}",
        )
    dispatch_hygiene_and_machine_cli_checks(
        args,
        root=root,
        cfg=cfg,
        eff_spec_dir=eff_spec_dir,
        record_audit_fn=_record_audit,
        audit_prose_fn=audit_prose_code_ref_hygiene,
        audit_leaf_fn=audit_leaf_doc_size,
        audit_links_fn=audit_spec_links,
        audit_accepted_fn=audit_accepted_spec_amendments,
    )
    if args.check_module_coverage:
        _record_audit(
            "check_module_coverage",
            audit_spec_module_coverage(root, spec_dir=eff_spec_dir, config=cfg, check_ambiguous=True if args.disallow_ambiguous_ownership else None),
            f"OK: 0 spec module coverage violations in {root}",
        )
    if args.check_pending_fragments:
        p_res = validate_pending_fragments(root, spec_dir=eff_spec_dir, pending_dir=args.pending_dir, base_ref=args.base_ref, config=cfg)
        if not p_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(p_res["errors"])
        if args.json:
            json_payload["check_pending_fragments"] = p_res
        elif p_res["ok"]:
            print(f"OK: {len(p_res['fragments'])} pending fragment(s) validated in {p_res['pending_dir']}")
        else:
            for err in p_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
    if args.fail_on_pending_fragments:
        _record_audit(
            "fail_on_pending_fragments",
            check_no_pending_fragments(root, spec_dir=eff_spec_dir, pending_dir=args.pending_dir, config=cfg),
            f"OK: 0 pending fragments remain in {args.pending_dir or cfg.spec.pending_dir}",
        )
    if args.defrag:
        d_res = defrag_pending_fragments(root, spec_dir=eff_spec_dir, pending_dir=args.pending_dir, base_ref=args.base_ref, dry_run=args.dry_run, config=cfg)
        if not d_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["defrag"] = d_res
        else:
            for err in d_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
            for item in d_res["manual_review_required"]:
                print(f"MANUAL REVIEW REQUIRED: {item['path']} (targets={item['targets']}): {item['reason']}")
            if d_res["ok"]:
                mode = "DRY RUN" if args.dry_run else "DEFRAG OK"
                print(f"{mode}: folded={len(d_res['folded_fragments'])}, cleared_no_spec_change={len(d_res['cleared_no_spec_change'])}, manual_review={len(d_res['manual_review_required'])}")

    if args.elicit_decision is not None:
        el_res = elicit_decision(
            root,
            args.elicit_decision,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
        )
        if not el_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["elicit_decision"] = el_res
        elif el_res["ok"]:
            print(render_elicit_decision_markdown(el_res))
        else:
            for err in el_res["errors"]:
                print(f"SPEC VIOLATION: {err}")

    if args.reopen_triggers:
        rt_res = query_reopen_triggers(
            root,
            targets=args.context_for,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
            use_cache=not args.no_cache,
            verify_installed_base=bool(getattr(args, "verify_installed_base", False)),
        )
        if not rt_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["reopen_triggers"] = rt_res
        elif rt_res["ok"]:
            print(render_reopen_triggers_markdown(rt_res))
        else:
            for err in rt_res["errors"]:
                print(f"SPEC VIOLATION: {err}")

    if args.search is not None:
        sr_res = search_spec_corpus(
            root,
            args.search,
            kinds=args.search_kind,
            top_k=args.top_k,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            config=cfg,
            validate_spec_fn=validate_spec,
            use_cache=not args.no_cache,
        )
        if not sr_res["ok"]:
            exit_code = 1
        else:
            record_search_outcome(
                root,
                cfg,
                query=args.search,
                hits=sr_res.get("hits") or (),
                conversation_id=resolve_session_id(args.session_id),
            )
        if args.json:
            json_payload["search"] = sr_res
        elif sr_res["ok"]:
            print(render_search_markdown(sr_res))
        else:
            for err in sr_res["errors"]:
                print(f"SPEC VIOLATION: {err}")

    if args.context_for and not args.reopen_triggers:
        ctx = query_spec_context(
            root,
            args.context_for,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            include_bodies=args.include_bodies,
            config=cfg,
        )
        if not ctx["ok"]:
            exit_code = 1
        else:
            eff_haz_dir = args.hazards_dir if args.hazards_dir is not None else cfg.spec.hazards_dir
            _record_cli_context_receipts(root, ctx, spec_dir=eff_spec_dir, hazards_dir=eff_haz_dir)
            record_spec_lookup_receipt(
                root,
                cfg,
                kind="context_for",
                node_ids=[str(n.get("id") or "") for n in (ctx.get("nodes") or ()) if isinstance(n, dict)],
                conversation_id=resolve_session_id(args.session_id),
            )
        if args.json:
            if ctx["ok"] and (args.compact or args.budget_bytes is not None):
                rendered_md = render_context_markdown(ctx, compact=args.compact, budget_bytes=args.budget_bytes)
                ctx = dict(
                    ctx,
                    compact=bool(args.compact),
                    budget_bytes=args.budget_bytes,
                    rendered_bytes=len(rendered_md.encode("utf-8")),
                    rendered_markdown=rendered_md,
                )
            json_payload["context_for"] = ctx
        else:
            if ctx["ok"]:
                print(render_context_markdown(ctx, compact=args.compact, budget_bytes=args.budget_bytes))
            else:
                for err in ctx["errors"]:
                    print(f"SPEC VIOLATION: {err}")

    if args.export_assurance_brief:
        try:
            forbid_terms = load_forbid_terms_file(root, args.forbid_terms_file)
        except SpecGuardError as exc:
            ab_res: Dict[str, Any] = {"ok": False, "errors": [str(exc)]}
        else:
            ab_res = export_assurance_brief(
                root,
                spec_dir=eff_spec_dir,
                hazards_dir=args.hazards_dir,
                ledger_paths=args.ledger_path,
                verify_ledger=bool(args.verify_ledger),
                redaction_level=args.redaction_level,
                allow_dirty=bool(args.allow_dirty),
                forbid_terms=forbid_terms,
                config=cfg,
                use_cache=not args.no_cache,
            )
        if not ab_res["ok"]:
            exit_code = 1
        elif args.assurance_output is not None:
            content = ab_res["json_text"] if args.assurance_format == "json" else ab_res["markdown"]
            try:
                write_assurance_brief_atomic(root, args.assurance_output, content)
            except SpecGuardError as exc:
                ab_res = {"ok": False, "errors": [str(exc)]}
                exit_code = 1

        if args.json:
            json_payload["assurance_brief"] = {
                "ok": ab_res["ok"],
                "errors": ab_res.get("errors", []),
                **({"brief": ab_res["brief"]} if ab_res["ok"] else {}),
                **({"output": str(args.assurance_output)} if ab_res["ok"] and args.assurance_output else {}),
            }
        elif not ab_res["ok"]:
            for err in ab_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
        elif args.assurance_output is None:
            print(ab_res["json_text"].rstrip() if args.assurance_format == "json" else ab_res["markdown"].rstrip())
        else:
            print(f"OK: Wrote IP-safe assurance brief ({args.redaction_level}) to {args.assurance_output}")

    if args.check_contracts:
        cc_res = check_contracts(root, base_ref=args.base_ref, spec_dir=eff_spec_dir, config=cfg)
        if not cc_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(cc_res["errors"])
        if args.json:
            json_payload["check_contracts"] = cc_res
        elif not cc_res["ok"]:
            for err in cc_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
        else:
            print(f"OK: {len(cc_res['impacted_contracts'])} impacted contract(s) verified against {args.base_ref}")

    if args.export_contract_lock:
        lock_res = export_contract_lock(
            root,
            spec_dir=eff_spec_dir,
            contract_ids=args.contract,
            output_path=args.assurance_output,
            config=cfg,
        )
        if not lock_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["contract_lock"] = {
                "ok": lock_res["ok"],
                "errors": lock_res.get("errors", []),
                **({"lock": lock_res["lock"]} if lock_res["ok"] else {}),
                **({"output": str(args.assurance_output)} if lock_res["ok"] and args.assurance_output else {}),
            }
        elif not lock_res["ok"]:
            for err in lock_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
        elif args.assurance_output is None:
            print(lock_res["json_text"].rstrip())
        else:
            print(f"OK: Wrote IP-safe contract lockfile to {args.assurance_output}")

    if args.verify_contract_lock is not None:
        vl_res = verify_contract_lock(
            root,
            args.verify_contract_lock,
            spec_dir=eff_spec_dir,
            consumer_id=args.consumer_id,
            config=cfg,
        )
        if not vl_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(vl_res["errors"])
        if args.json:
            json_payload["verify_contract_lock"] = vl_res
        elif not vl_res["ok"]:
            for err in vl_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
        else:
            print(f"OK: Verified {vl_res['verified_contracts']} pinned contract(s) in {args.verify_contract_lock}")

    if args.check_external_locks:
        el_res = verify_external_locks(
            root,
            lock_path=args.external_lock,
            spec_dir=eff_spec_dir,
            config=cfg,
        )
        if not el_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(el_res["errors"])
        if args.json:
            json_payload["check_external_locks"] = el_res
        elif not el_res["ok"]:
            for err in el_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
        else:
            print(f"OK: Verified {el_res['verified_contracts']} external contract(s) in {el_res['lock_path']}")

    if args.diff_external_lock is not None:
        ed_res = diff_external_lock(
            root,
            args.diff_external_lock,
            args.candidate,
            lock_path=args.external_lock,
            spec_dir=eff_spec_dir,
            extractor=args.extractor,
            config=cfg,
        )
        if not ed_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(ed_res.get("errors") or ())
        if args.json:
            json_payload["diff_external_lock"] = ed_res
        else:
            print(render_external_diff_markdown(ed_res).rstrip())

    if args.check_tier_inversion:
        ti_res = audit_tier_inversion(root, spec_dir=eff_spec_dir, config=cfg)
        if not ti_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(ti_res["errors"])
        if args.json:
            json_payload["check_tier_inversion"] = ti_res
        elif not ti_res["ok"]:
            for err in ti_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
        else:
            print(f"OK: 0 Logic-First / Presentation-as-Projection tier-inversion violations in {root}")

    if _spec_spec.has_specialization_action(args):
        if _spec_spec.dispatch_specialization_cli(args, repo_root=root, cfg=cfg, spec_dir=eff_spec_dir, json_payload=json_payload, validate_spec_fn=validate_spec):
            exit_code = 1

    if args.verify_spec_version or args.export_snapshot or args.verify_snapshot_ledger is not None:
        snap_rc = handle_snapshot_cli(
            args, root, eff_spec_dir, cfg, json_payload,
            validate_spec_fn=validate_spec, check_index_fresh_fn=check_index_fresh,
            audit_graph_imports_fn=audit_spec_graph_imports, audit_module_coverage_fn=audit_spec_module_coverage,
            check_no_pending_fragments_fn=check_no_pending_fragments,
        )
        if snap_rc != 0:
            exit_code = 1

    if args.scaffold_missing_caps:
        if handle_scaffold_missing_caps_cli(args, root, eff_spec_dir, cfg, json_payload, scaffold_fn=scaffold_missing_caps) != 0:
            exit_code = 1

    if args.record_gap:
        try:
            rg_res = record_manual_spec_gap(root, cfg, topic=str(args.topic or ""), files=args.files)
        except ValueError as exc:
            exit_code = 1
            rg_res = {"ok": False, "errors": [str(exc)]}
        if not rg_res.get("ok"):
            exit_code = 1
        if args.json:
            json_payload["record_gap"] = rg_res
        elif rg_res.get("ok"):
            nodes_s = ", ".join(rg_res.get("matched_nodes") or ()) or "unmapped"
            print(f"OK: Recorded {rg_res['recorded_events']} spec-gap event(s) (nodes: {nodes_s}).")
        else:
            errs = rg_res.get("errors") or ["Failed writing spec-gap telemetry (not a Git repository or symlinked log)."]
            for err in errs:
                print(f"SPEC VIOLATION: {err}")

    if args.ack_gaps:
        try:
            ack_res = ack_spec_gaps(root, cfg, node_ids=args.node, ack_all=args.all)
        except ValueError as exc:
            exit_code = 1
            ack_res = {"ok": False, "errors": [str(exc)]}
        if not ack_res.get("ok"):
            exit_code = 1
        if args.json:
            json_payload["ack_gaps"] = ack_res
        elif ack_res.get("ok"):
            nodes_s = ", ".join(ack_res.get("acked_nodes") or ())
            print(f"OK: Recorded {ack_res['recorded_events']} gap_backfilled watermark(s) (nodes: {nodes_s}).")
        else:
            errs = ack_res.get("errors") or ["Failed writing gap_backfilled watermark (not a Git repository, symlinked log, or telemetry disabled)."]
            for err in errs:
                print(f"SPEC VIOLATION: {err}")

    if args.audit_gaps:
        gap_window = args.window_days if args.window_days is not None else 30
        gap_res = build_spec_gaps_audit(
            root,
            cfg,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            window_days=gap_window,
        )
        if args.json:
            json_payload["audit_gaps"] = gap_res
        else:
            print(render_spec_gaps_audit_markdown(gap_res).rstrip())

    if args.scorecard:
        sc_window = args.window_days if args.window_days is not None else 30
        try:
            sc_res = build_sdid_scorecard(
                root,
                spec_dir=eff_spec_dir,
                config=cfg,
                window_days=sc_window,
            )
        except (SpecGuardError, ValueError) as exc:
            exit_code = 1
            if args.json:
                json_payload["scorecard"] = {"ok": False, "errors": [str(exc)]}
            else:
                print(f"SPEC VIOLATION: {exc}")
        else:
            budget_info = sc_res.get("self_sufficiency_budget") or {}
            if args.fail_on_budget_breach and budget_info.get("breached"):
                exit_code = 1
            if args.json:
                json_payload["scorecard"] = sc_res
            else:
                print(render_sdid_scorecard_markdown(sc_res).rstrip())
                if args.fail_on_budget_breach and budget_info.get("breached"):
                    print(
                        f"SPEC VIOLATION: [SpecSelfSufficiencyBudget] spec_self_sufficiency_pct="
                        f"{budget_info.get('actual_self_sufficiency_pct')}% < "
                        f"min_self_sufficiency_pct={budget_info.get('min_self_sufficiency_pct')}%"
                    )

    pat_rc, pat_errs = run_pattern_duplication_cli(args, root, cfg, eff_spec_dir=eff_spec_dir, json_payload=json_payload)
    if pat_rc:
        exit_code = 1
        spec_friction_msgs.extend(pat_errs)
    ap_rc, ap_errs = run_antipattern_cli(args, root, cfg, eff_spec_dir=eff_spec_dir, json_payload=json_payload)
    if ap_rc:
        exit_code = 1
        spec_friction_msgs.extend(ap_errs)
    if args.json:
        json_payload["ok"] = exit_code == 0
        print(json.dumps(json_payload, indent=2, ensure_ascii=False, allow_nan=False))

    if any((args.check, args.check_index_fresh, args.check_graph_imports, args.check_api_drift, args.check_spec_first, args.check_accepted_amendments, args.check_polyglot_roots, args.check_module_coverage, args.check_pending_fragments, args.fail_on_pending_fragments, args.verify_snapshot_ledger is not None)):
        record_friction_event(root, source=infer_friction_source(), tool="spec", outcome="fail" if exit_code else "pass", messages=spec_friction_msgs, default_code="SpecViolation", config=cfg)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
