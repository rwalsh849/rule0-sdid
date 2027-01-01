"""Fail-closed pure-stdlib configuration loader for standalone `sdid` and `rule0` interoperability.

Reads `.agents/sdid.json` / `.sdid.json` first, falling back seamlessly to `.agents/rule0.json` /
`.rule0.json` (reading `plugins.sdid` overlays first, then top-level `spec` / `ledger` sections).
Zero hard runtime dependency on `rule0` (`0s` startup).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

CONFIG_CANDIDATE_RELPATHS: Tuple[str, ...] = (
    ".agents/sdid.json",
    ".sdid.json",
    ".agents/rule0.json",
    ".rule0.json",
)

DEFAULT_SKIP_DIRS: Tuple[str, ...] = (
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    ".local_env",
    ".pytest_cache",
    ".mypy_cache",
    ".next",
    "dist",
    "build",
    "data",
    "experiments",
    "models",
)

DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS: Tuple[str, ...] = ("**/__init__.py",)
DEFAULT_SPEC_SOURCE_EXTENSIONS: Tuple[str, ...] = (".py",)
VALID_SPEC_WORKFLOW_MODES: Tuple[str, ...] = ("iterative", "spec_first")
VALID_SPEC_INDEX_MODES: Tuple[str, ...] = ("auto", "full", "compact")
DEFAULT_SPEC_INDEX_MAX_BYTES: int = 24_000
VALID_HYGIENE_POLICIES: Tuple[str, ...] = ("off", "advise", "enforce")
VALID_STDLIB_FIRST_POLICIES: Tuple[str, ...] = ("off", "advise", "warn", "enforce")
VALID_STALE_DECISION_LINK_POLICIES: Tuple[str, ...] = ("off", "warn", "enforce")
VALID_SPEC_LINT_POLICIES: Tuple[str, ...] = ("off", "warn", "error")
DEFAULT_MAX_PROSE_CODE_REFS_PER_DOC: int = 2
DEFAULT_LEAF_DOC_MAX_BYTES: int = 16_384


class ConfigError(ValueError):
    """Raised fail-closed when an SDID configuration file is invalid or unreadable."""


def _require_str(raw: Any, field_name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(raw, str):
        raise ConfigError(f"Config field {field_name!r} must be a string, got {type(raw).__name__}")
    val = raw.strip()
    if not allow_empty and not val:
        raise ConfigError(f"Config field {field_name!r} must be a non-empty string")
    return val


def _require_bool(raw: Any, field_name: str) -> bool:
    if not isinstance(raw, bool):
        raise ConfigError(f"Config field {field_name!r} must be a boolean, got {type(raw).__name__}")
    return raw


def _require_int(raw: Any, field_name: str, *, minimum: int = 1) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ConfigError(f"Config field {field_name!r} must be an integer, got {type(raw).__name__}")
    if raw < minimum:
        raise ConfigError(f"Config field {field_name!r} must be >= {minimum}, got {raw}")
    return raw


def _require_str_tuple(raw: Any, field_name: str) -> Tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(item, str) and item.strip() for item in raw):
        raise ConfigError(f"Config field {field_name!r} must be a list of non-empty strings")
    return tuple(item.strip() for item in raw)


def _require_mapping(raw: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigError(f"Config field {field_name!r} must be a JSON object, got {type(raw).__name__}")
    return raw


def _reject_bad_json_constant(const_str: str) -> Any:
    raise ConfigError(f"Non-finite JSON constant forbidden in SDID config: {const_str!r}")


def _reject_unknown_keys(raw: Mapping[str, Any], allowed: frozenset[str], section: str) -> None:
    unknown = sorted(set(raw.keys()) - allowed)
    if unknown:
        raise ConfigError(f"Unknown key(s) in {section}: {unknown}")


def strip_leading_dot_slash(raw: str) -> str:
    """Normalize separators and strip leading `./` or `/` without corrupting dot-directories."""
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _normalize_dir_prefix(raw_dir: str) -> str:
    return strip_leading_dot_slash(raw_dir.strip()).rstrip("/")


def _parse_source_extensions(raw: Any) -> Tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError(
            "Config field 'spec.source_extensions' must be a non-empty list of file extensions starting with '.'"
        )
    out: List[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, str):
            raise ConfigError(
                f"Config field 'spec.source_extensions[{idx}]' must be a string, got {type(item).__name__}"
            )
        ext = item.strip().lower()
        if (
            len(ext) < 2
            or not ext.startswith(".")
            or any(ch.isspace() for ch in ext)
            or "/" in ext
            or "\\" in ext
        ):
            raise ConfigError(
                f"Config field 'spec.source_extensions[{idx}]' must be a valid extension like '.py' or '.ts', got {item!r}"
            )
        if ext not in seen:
            seen.add(ext)
            out.append(ext)
    return tuple(out)


@dataclass(frozen=True)
class Rule0CompatConfig:
    """Minimal subset of source-directory settings shared with `rule0`."""

    scan_dirs: Tuple[str, ...] = ("src", "scripts")
    strict_src_dirs: Tuple[str, ...] = ("src",)
    skip_dirs: Tuple[str, ...] = DEFAULT_SKIP_DIRS
    use_ast_cache: bool = True
    friction_telemetry: bool = False


@dataclass(frozen=True)
class QueueCompatConfig:
    """Minimal subset of integration-branch settings shared with `rule0`."""

    integration_branch: str = "integrate/train"


@dataclass(frozen=True)
class TestAuditCompatConfig:
    """Minimal subset of test-directory settings shared with `rule0`."""

    test_dirs: Tuple[str, ...] = ("tests",)


@dataclass(frozen=True)
class LedgerConfig:
    """Declarative experiment ledger defaults."""

    default_ledger_relpath: str = "experiments/ledger.jsonl"
    default_markdown_relpath: str = "experiments/LEDGER.md"
    vault_root_env_var: str = "SDID_CHECKPOINT_VAULT_ROOT"
    mlflow_uri_env_var: str = "SDID_MLFLOW_TRACKING_URI"
    provenance_watch_paths: Tuple[str, ...] = ("src", "scripts", "backend")
    require_split_audit_for_promoted: bool = False
    check_prf1_consistency: bool = True
    split_audit_legacy_run_ids: Tuple[str, ...] = ()
    split_audit_required_phases: Tuple[str, ...] = ()
    split_audit_exempt_phases: Tuple[str, ...] = ()
    split_audit_required_run_kinds: Tuple[str, ...] = ()
    split_audit_exempt_run_kinds: Tuple[str, ...] = ()
    jump_warning_pp: float = 20.0
    require_env_provenance_for_promoted: bool = False
    forbid_dirty_tree_for_promoted: bool = False
    env_world_watch_paths: Tuple[str, ...] = ()
    env_provenance_legacy_run_ids: Tuple[str, ...] = ()
    env_provenance_required_phases: Tuple[str, ...] = ()
    env_provenance_exempt_phases: Tuple[str, ...] = ()
    env_provenance_required_run_kinds: Tuple[str, ...] = ()
    env_provenance_exempt_run_kinds: Tuple[str, ...] = ()
    forbid_dirty_tree_legacy_run_ids: Tuple[str, ...] = ()


@dataclass(frozen=True)
class SpecConfig:
    """Declarative Twin-Loop Spec-Driven Iterative Development (SDID) settings."""

    spec_dir: str = "spec"
    pending_dir: str = "spec/pending"
    ledger_paths: Tuple[str, ...] = ()
    enforce_graph_imports: bool = False
    enforce_declared_depends_on: bool = False
    enforce_module_coverage: bool = False
    enforce_unique_module_ownership: bool = False
    enforce_polyglot_roots: bool = False
    enforce_promotion_sdid_gate: bool = False
    module_coverage_ignore_globs: Tuple[str, ...] = DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS
    require_spec_touch_on_new_module: bool = False
    source_extensions: Tuple[str, ...] = DEFAULT_SPEC_SOURCE_EXTENSIONS
    hazards_dir: Optional[str] = None
    evals_dir: Optional[str] = None
    probe_dirs: Tuple[str, ...] = ()
    workflow_mode: str = "iterative"
    spec_first_tiers: Tuple[str, ...] = ()
    unspecd_node_cap: Optional[int] = None
    spec_first_legacy_nodes: Tuple[str, ...] = ()
    enforce_pre_edit_context: Optional[bool] = None
    enforce_numeric_bounds: bool = False
    enforce_si_units: bool = False
    numeric_audit_ratchet: Optional[str] = None
    boundary_schemas: Tuple[str, ...] = ()
    runtime_schema_command: Tuple[str, ...] = ()
    external_contracts_lock: Optional[str] = None
    enforce_logic_first_decisions: bool = False
    raw_ingest_modules: Tuple[str, ...] = ()
    authoritative_domain_layers: Tuple[str, ...] = ()
    index_mode: str = "full"
    index_max_bytes: int = DEFAULT_SPEC_INDEX_MAX_BYTES
    spec_gap_telemetry: bool = False
    search_miss_score_threshold: float = 0.0
    prose_code_ref_hygiene: bool = False
    prose_code_ref_hygiene_policy: Optional[str] = None
    max_prose_code_refs_per_doc: int = DEFAULT_MAX_PROSE_CODE_REFS_PER_DOC
    min_self_sufficiency_pct: Optional[float] = None
    leaf_doc_max_bytes_policy: str = "advise"
    leaf_doc_max_bytes: int = DEFAULT_LEAF_DOC_MAX_BYTES
    stale_decision_link_policy: str = "warn"
    bare_issue_ref_policy: str = "off"
    amendment_rationale_policy: str = "off"
    check_spec_links: bool = False
    behavior_coverage_include_companion_refs: bool = False
    require_sim_coverage_on_hazards: bool = False
    require_sim_coverage_on_decisions: bool = False
    forbid_uncalibrated_sim_for_accepted: bool = False
    pattern_commitment_policy: str = "advise"
    pattern_ratchet_path: Optional[str] = None
    stdlib_first_policy: Optional[str] = None


def resolve_prose_code_ref_hygiene_policy(spec_cfg: Any) -> str:
    """Resolve effective `prose_code_ref_hygiene_policy` with backwards-compat for boolean `prose_code_ref_hygiene`."""
    explicit = getattr(spec_cfg, "prose_code_ref_hygiene_policy", None)
    if explicit is not None:
        return str(explicit)
    return "advise" if bool(getattr(spec_cfg, "prose_code_ref_hygiene", False)) else "off"


@dataclass(frozen=True)
class ProjectConfig:
    """Top-level parsed SDID repository configuration (compatible with `rule0.config.ProjectConfig`)."""

    schema_version: str = "1.0"
    repo_name: str = ""
    github_repo: str = ""
    rule0: Rule0CompatConfig = field(default_factory=Rule0CompatConfig)
    queue: QueueCompatConfig = field(default_factory=QueueCompatConfig)
    test_audit: TestAuditCompatConfig = field(default_factory=TestAuditCompatConfig)
    ledger: LedgerConfig = field(default_factory=LedgerConfig)
    spec: SpecConfig = field(default_factory=SpecConfig)
    plugins: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    config_path: Optional[Path] = None


_KNOWN_LEDGER_KEYS = frozenset(
    {
        "default_ledger_relpath",
        "default_markdown_relpath",
        "vault_root_env_var",
        "mlflow_uri_env_var",
        "provenance_watch_paths",
        "require_split_audit_for_promoted",
        "check_prf1_consistency",
        "split_audit_legacy_run_ids",
        "split_audit_required_phases",
        "split_audit_exempt_phases",
        "split_audit_required_run_kinds",
        "split_audit_exempt_run_kinds",
        "jump_warning_pp",
        "require_env_provenance_for_promoted",
        "forbid_dirty_tree_for_promoted",
        "env_world_watch_paths",
        "env_provenance_legacy_run_ids",
        "env_provenance_required_phases",
        "env_provenance_exempt_phases",
        "env_provenance_required_run_kinds",
        "env_provenance_exempt_run_kinds",
        "forbid_dirty_tree_legacy_run_ids",
    }
)

_KNOWN_SPEC_KEYS = frozenset(
    {
        "spec_dir",
        "pending_dir",
        "ledger_paths",
        "enforce_graph_imports",
        "enforce_declared_depends_on",
        "enforce_module_coverage",
        "enforce_unique_module_ownership",
        "enforce_polyglot_roots",
        "enforce_promotion_sdid_gate",
        "module_coverage_ignore_globs",
        "require_spec_touch_on_new_module",
        "source_extensions",
        "hazards_dir",
        "evals_dir",
        "probe_dirs",
        "workflow_mode",
        "spec_first_tiers",
        "unspecd_node_cap",
        "spec_first_legacy_nodes",
        "enforce_pre_edit_context",
        "enforce_numeric_bounds",
        "enforce_si_units",
        "numeric_audit_ratchet",
        "boundary_schemas",
        "runtime_schema_command",
        "external_contracts_lock",
        "enforce_logic_first_decisions",
        "raw_ingest_modules",
        "authoritative_domain_layers",
        "index_mode",
        "index_max_bytes",
        "spec_gap_telemetry",
        "search_miss_score_threshold",
        "prose_code_ref_hygiene",
        "prose_code_ref_hygiene_policy",
        "max_prose_code_refs_per_doc",
        "min_self_sufficiency_pct",
        "leaf_doc_max_bytes_policy",
        "leaf_doc_max_bytes",
        "stale_decision_link_policy",
        "bare_issue_ref_policy",
        "amendment_rationale_policy",
        "check_spec_links",
        "behavior_coverage_include_companion_refs",
        "require_sim_coverage_on_hazards",
        "require_sim_coverage_on_decisions",
        "forbid_uncalibrated_sim_for_accepted",
        "pattern_commitment_policy",
        "pattern_ratchet_path",
        "stdlib_first_policy",
    }
)

_KNOWN_SDID_ROOT_KEYS = frozenset(
    {
        "schema_version",
        "repo_name",
        "github_repo",
        "spec",
        "ledger",
        "rule0",
        "queue",
        "test_audit",
        "plugins",
        "scan_dirs",
        "strict_src_dirs",
        "skip_dirs",
    }
)


def find_config_path(repo_root: Path) -> Optional[Path]:
    """Return the first existing SDID or Rule 0 config manifest under ``repo_root``, or None."""
    root = Path(repo_root).resolve()
    for rel in CONFIG_CANDIDATE_RELPATHS:
        cand = root / rel
        if cand.is_file():
            return cand
    return None


def _parse_ledger_section(raw: Mapping[str, Any]) -> LedgerConfig:
    _reject_unknown_keys(raw, _KNOWN_LEDGER_KEYS, "ledger")
    defaults = LedgerConfig()
    jump_pp = defaults.jump_warning_pp
    if "jump_warning_pp" in raw:
        raw_jump = raw["jump_warning_pp"]
        if (
            isinstance(raw_jump, bool)
            or not isinstance(raw_jump, (int, float))
            or not math.isfinite(float(raw_jump))
            or float(raw_jump) < 1.0
        ):
            raise ConfigError(
                f"Config field 'ledger.jump_warning_pp' must be a finite number >= 1, got {raw_jump!r}"
            )
        jump_pp = float(raw_jump)
    req_phases = (
        _require_str_tuple(raw["split_audit_required_phases"], "ledger.split_audit_required_phases")
        if "split_audit_required_phases" in raw
        else defaults.split_audit_required_phases
    )
    exempt_phases = (
        _require_str_tuple(raw["split_audit_exempt_phases"], "ledger.split_audit_exempt_phases")
        if "split_audit_exempt_phases" in raw
        else defaults.split_audit_exempt_phases
    )
    overlap_phases = sorted(set(req_phases) & set(exempt_phases))
    if overlap_phases:
        raise ConfigError(
            "Config fields 'ledger.split_audit_required_phases' and 'ledger.split_audit_exempt_phases' "
            f"must be disjoint; overlapping phase(s): {overlap_phases}"
        )
    req_run_kinds = (
        _require_str_tuple(raw["split_audit_required_run_kinds"], "ledger.split_audit_required_run_kinds")
        if "split_audit_required_run_kinds" in raw
        else defaults.split_audit_required_run_kinds
    )
    exempt_run_kinds = (
        _require_str_tuple(raw["split_audit_exempt_run_kinds"], "ledger.split_audit_exempt_run_kinds")
        if "split_audit_exempt_run_kinds" in raw
        else defaults.split_audit_exempt_run_kinds
    )
    overlap_kinds = sorted(set(req_run_kinds) & set(exempt_run_kinds))
    if overlap_kinds:
        raise ConfigError(
            "Config fields 'ledger.split_audit_required_run_kinds' and 'ledger.split_audit_exempt_run_kinds' "
            f"must be disjoint; overlapping run_kind(s): {overlap_kinds}"
        )
    env_req_phases = (
        _require_str_tuple(raw["env_provenance_required_phases"], "ledger.env_provenance_required_phases")
        if "env_provenance_required_phases" in raw
        else defaults.env_provenance_required_phases
    )
    env_exempt_phases = (
        _require_str_tuple(raw["env_provenance_exempt_phases"], "ledger.env_provenance_exempt_phases")
        if "env_provenance_exempt_phases" in raw
        else defaults.env_provenance_exempt_phases
    )
    env_overlap_phases = sorted(set(env_req_phases) & set(env_exempt_phases))
    if env_overlap_phases:
        raise ConfigError(
            "Config fields 'ledger.env_provenance_required_phases' and 'ledger.env_provenance_exempt_phases' "
            f"must be disjoint; overlapping phase(s): {env_overlap_phases}"
        )
    env_req_run_kinds = (
        _require_str_tuple(raw["env_provenance_required_run_kinds"], "ledger.env_provenance_required_run_kinds")
        if "env_provenance_required_run_kinds" in raw
        else defaults.env_provenance_required_run_kinds
    )
    env_exempt_run_kinds = (
        _require_str_tuple(raw["env_provenance_exempt_run_kinds"], "ledger.env_provenance_exempt_run_kinds")
        if "env_provenance_exempt_run_kinds" in raw
        else defaults.env_provenance_exempt_run_kinds
    )
    env_overlap_kinds = sorted(set(env_req_run_kinds) & set(env_exempt_run_kinds))
    if env_overlap_kinds:
        raise ConfigError(
            "Config fields 'ledger.env_provenance_required_run_kinds' and 'ledger.env_provenance_exempt_run_kinds' "
            f"must be disjoint; overlapping run_kind(s): {env_overlap_kinds}"
        )
    return LedgerConfig(
        default_ledger_relpath=_require_str(raw["default_ledger_relpath"], "ledger.default_ledger_relpath")
        if "default_ledger_relpath" in raw
        else defaults.default_ledger_relpath,
        default_markdown_relpath=_require_str(raw["default_markdown_relpath"], "ledger.default_markdown_relpath")
        if "default_markdown_relpath" in raw
        else defaults.default_markdown_relpath,
        vault_root_env_var=_require_str(raw["vault_root_env_var"], "ledger.vault_root_env_var")
        if "vault_root_env_var" in raw
        else defaults.vault_root_env_var,
        mlflow_uri_env_var=_require_str(raw["mlflow_uri_env_var"], "ledger.mlflow_uri_env_var")
        if "mlflow_uri_env_var" in raw
        else defaults.mlflow_uri_env_var,
        provenance_watch_paths=_require_str_tuple(raw["provenance_watch_paths"], "ledger.provenance_watch_paths")
        if "provenance_watch_paths" in raw
        else defaults.provenance_watch_paths,
        require_split_audit_for_promoted=_require_bool(
            raw["require_split_audit_for_promoted"], "ledger.require_split_audit_for_promoted"
        )
        if "require_split_audit_for_promoted" in raw
        else defaults.require_split_audit_for_promoted,
        check_prf1_consistency=_require_bool(
            raw["check_prf1_consistency"], "ledger.check_prf1_consistency"
        )
        if "check_prf1_consistency" in raw
        else defaults.check_prf1_consistency,
        split_audit_legacy_run_ids=_require_str_tuple(
            raw["split_audit_legacy_run_ids"], "ledger.split_audit_legacy_run_ids"
        )
        if "split_audit_legacy_run_ids" in raw
        else defaults.split_audit_legacy_run_ids,
        split_audit_required_phases=req_phases,
        split_audit_exempt_phases=exempt_phases,
        split_audit_required_run_kinds=req_run_kinds,
        split_audit_exempt_run_kinds=exempt_run_kinds,
        jump_warning_pp=jump_pp,
        require_env_provenance_for_promoted=_require_bool(
            raw["require_env_provenance_for_promoted"], "ledger.require_env_provenance_for_promoted"
        )
        if "require_env_provenance_for_promoted" in raw
        else defaults.require_env_provenance_for_promoted,
        forbid_dirty_tree_for_promoted=_require_bool(
            raw["forbid_dirty_tree_for_promoted"], "ledger.forbid_dirty_tree_for_promoted"
        )
        if "forbid_dirty_tree_for_promoted" in raw
        else defaults.forbid_dirty_tree_for_promoted,
        env_world_watch_paths=_require_str_tuple(
            raw["env_world_watch_paths"], "ledger.env_world_watch_paths"
        )
        if "env_world_watch_paths" in raw
        else defaults.env_world_watch_paths,
        env_provenance_legacy_run_ids=_require_str_tuple(
            raw["env_provenance_legacy_run_ids"], "ledger.env_provenance_legacy_run_ids"
        )
        if "env_provenance_legacy_run_ids" in raw
        else defaults.env_provenance_legacy_run_ids,
        env_provenance_required_phases=env_req_phases,
        env_provenance_exempt_phases=env_exempt_phases,
        env_provenance_required_run_kinds=env_req_run_kinds,
        env_provenance_exempt_run_kinds=env_exempt_run_kinds,
        forbid_dirty_tree_legacy_run_ids=_require_str_tuple(
            raw["forbid_dirty_tree_legacy_run_ids"], "ledger.forbid_dirty_tree_legacy_run_ids"
        )
        if "forbid_dirty_tree_legacy_run_ids" in raw
        else defaults.forbid_dirty_tree_legacy_run_ids,
    )


def _validate_probe_dirs_disjoint(probe_dirs: Sequence[str], strict_src_dirs: Sequence[str]) -> None:
    norm_probes = [_normalize_dir_prefix(p) for p in probe_dirs if _normalize_dir_prefix(p)]
    norm_strict = [_normalize_dir_prefix(s) for s in strict_src_dirs if _normalize_dir_prefix(s)]
    for p in norm_probes:
        for s in norm_strict:
            if p == s or p.startswith(s + "/") or s.startswith(p + "/"):
                raise ConfigError(
                    f"Config fields 'spec.probe_dirs' ({p!r}) and 'rule0.strict_src_dirs' ({s!r}) "
                    "must be disjoint so experimental apparatus never shares roots with shipped embodiment code"
                )


def _parse_spec_section(raw: Mapping[str, Any], *, strict_src_dirs: Sequence[str] = ()) -> SpecConfig:
    _reject_unknown_keys(raw, _KNOWN_SPEC_KEYS, "spec")
    defaults = SpecConfig()
    hazards_dir: Optional[str] = None
    if raw.get("hazards_dir") is not None:
        hazards_dir = _require_str(raw["hazards_dir"], "spec.hazards_dir")
    evals_dir: Optional[str] = None
    if raw.get("evals_dir") is not None:
        evals_dir = _require_str(raw["evals_dir"], "spec.evals_dir")
    probe_dirs: Tuple[str, ...] = defaults.probe_dirs
    if "probe_dirs" in raw:
        raw_probes = _require_str_tuple(raw["probe_dirs"], "spec.probe_dirs")
        dedup_probes: List[str] = []
        seen_probes: set[str] = set()
        for item in raw_probes:
            norm = _normalize_dir_prefix(item)
            if not norm or ".." in Path(norm).parts or Path(item).is_absolute():
                raise ConfigError(f"Config field 'spec.probe_dirs' must contain repo-relative paths, got {item!r}")
            if norm not in seen_probes:
                seen_probes.add(norm)
                dedup_probes.append(norm)
        probe_dirs = tuple(dedup_probes)
        _validate_probe_dirs_disjoint(probe_dirs, strict_src_dirs)

    workflow_mode = (
        _require_str(raw["workflow_mode"], "spec.workflow_mode")
        if "workflow_mode" in raw
        else defaults.workflow_mode
    )
    if workflow_mode not in VALID_SPEC_WORKFLOW_MODES:
        raise ConfigError(
            f"Config field 'spec.workflow_mode' must be one of {VALID_SPEC_WORKFLOW_MODES}, got {workflow_mode!r}"
        )
    spec_first_tiers = (
        _require_str_tuple(raw["spec_first_tiers"], "spec.spec_first_tiers")
        if "spec_first_tiers" in raw
        else defaults.spec_first_tiers
    )
    unspecd_node_cap: Optional[int] = None
    if raw.get("unspecd_node_cap") is not None:
        unspecd_node_cap = _require_int(raw["unspecd_node_cap"], "spec.unspecd_node_cap", minimum=0)
    spec_first_legacy_nodes: Tuple[str, ...] = defaults.spec_first_legacy_nodes
    if "spec_first_legacy_nodes" in raw:
        raw_legacy = _require_str_tuple(raw["spec_first_legacy_nodes"], "spec.spec_first_legacy_nodes")
        dedup_legacy: List[str] = []
        seen_legacy: set[str] = set()
        for item in raw_legacy:
            if item not in seen_legacy:
                seen_legacy.add(item)
                dedup_legacy.append(item)
        spec_first_legacy_nodes = tuple(dedup_legacy)
    enforce_pre_edit_context: Optional[bool] = None
    if "enforce_pre_edit_context" in raw and raw["enforce_pre_edit_context"] is not None:
        enforce_pre_edit_context = _require_bool(
            raw["enforce_pre_edit_context"], "spec.enforce_pre_edit_context"
        )
    index_mode = (
        _require_str(raw["index_mode"], "spec.index_mode")
        if "index_mode" in raw
        else defaults.index_mode
    )
    if index_mode not in VALID_SPEC_INDEX_MODES:
        raise ConfigError(
            f"Config field 'spec.index_mode' must be one of {VALID_SPEC_INDEX_MODES}, got {index_mode!r}"
        )
    index_max_bytes = (
        _require_int(raw["index_max_bytes"], "spec.index_max_bytes", minimum=2048)
        if "index_max_bytes" in raw
        else defaults.index_max_bytes
    )
    search_miss_score_threshold = defaults.search_miss_score_threshold
    if "search_miss_score_threshold" in raw:
        raw_thr = raw["search_miss_score_threshold"]
        if isinstance(raw_thr, bool) or not isinstance(raw_thr, (int, float)):
            raise ConfigError(
                f"Config field 'spec.search_miss_score_threshold' must be a finite number >= 0, got {raw_thr!r}"
            )
        try:
            thr_val = float(raw_thr)
        except OverflowError as exc:
            raise ConfigError(
                f"Config field 'spec.search_miss_score_threshold' out of float range: {raw_thr!r}"
            ) from exc
        if not math.isfinite(thr_val) or thr_val < 0.0:
            raise ConfigError(
                f"Config field 'spec.search_miss_score_threshold' must be a finite number >= 0, got {raw_thr!r}"
            )
        search_miss_score_threshold = thr_val
    prose_code_ref_hygiene_policy: Optional[str] = defaults.prose_code_ref_hygiene_policy
    if "prose_code_ref_hygiene_policy" in raw and raw["prose_code_ref_hygiene_policy"] is not None:
        prose_code_ref_hygiene_policy = _require_str(
            raw["prose_code_ref_hygiene_policy"], "spec.prose_code_ref_hygiene_policy"
        )
        if prose_code_ref_hygiene_policy not in VALID_HYGIENE_POLICIES:
            raise ConfigError(
                f"Config field 'spec.prose_code_ref_hygiene_policy' must be one of {VALID_HYGIENE_POLICIES}, "
                f"got {prose_code_ref_hygiene_policy!r}"
            )
    max_prose_code_refs_per_doc = (
        _require_int(raw["max_prose_code_refs_per_doc"], "spec.max_prose_code_refs_per_doc", minimum=0)
        if "max_prose_code_refs_per_doc" in raw
        else defaults.max_prose_code_refs_per_doc
    )
    min_self_sufficiency_pct: Optional[float] = defaults.min_self_sufficiency_pct
    if "min_self_sufficiency_pct" in raw and raw["min_self_sufficiency_pct"] is not None:
        raw_min_ss = raw["min_self_sufficiency_pct"]
        if isinstance(raw_min_ss, bool) or not isinstance(raw_min_ss, (int, float)):
            raise ConfigError(
                f"Config field 'spec.min_self_sufficiency_pct' must be a finite number in [0, 100], got {raw_min_ss!r}"
            )
        try:
            min_ss_val = float(raw_min_ss)
        except OverflowError as exc:
            raise ConfigError(
                f"Config field 'spec.min_self_sufficiency_pct' out of float range: {raw_min_ss!r}"
            ) from exc
        if not math.isfinite(min_ss_val) or min_ss_val < 0.0 or min_ss_val > 100.0:
            raise ConfigError(
                f"Config field 'spec.min_self_sufficiency_pct' must be a finite number in [0, 100], got {raw_min_ss!r}"
            )
        min_self_sufficiency_pct = min_ss_val
    leaf_doc_max_bytes_policy = (
        _require_str(raw["leaf_doc_max_bytes_policy"], "spec.leaf_doc_max_bytes_policy")
        if "leaf_doc_max_bytes_policy" in raw
        else defaults.leaf_doc_max_bytes_policy
    )
    if leaf_doc_max_bytes_policy not in VALID_HYGIENE_POLICIES:
        raise ConfigError(
            f"Config field 'spec.leaf_doc_max_bytes_policy' must be one of {VALID_HYGIENE_POLICIES}, "
            f"got {leaf_doc_max_bytes_policy!r}"
        )
    leaf_doc_max_bytes = (
        _require_int(raw["leaf_doc_max_bytes"], "spec.leaf_doc_max_bytes", minimum=1)
        if "leaf_doc_max_bytes" in raw
        else defaults.leaf_doc_max_bytes
    )
    stale_decision_link_policy = (
        _require_str(raw["stale_decision_link_policy"], "spec.stale_decision_link_policy")
        if "stale_decision_link_policy" in raw
        else defaults.stale_decision_link_policy
    )
    if stale_decision_link_policy not in VALID_STALE_DECISION_LINK_POLICIES:
        raise ConfigError(
            f"Config field 'spec.stale_decision_link_policy' must be one of {VALID_STALE_DECISION_LINK_POLICIES}, "
            f"got {stale_decision_link_policy!r}"
        )
    bare_issue_ref_policy = (
        _require_str(raw["bare_issue_ref_policy"], "spec.bare_issue_ref_policy")
        if "bare_issue_ref_policy" in raw
        else defaults.bare_issue_ref_policy
    )
    if bare_issue_ref_policy not in VALID_SPEC_LINT_POLICIES:
        raise ConfigError(
            f"Config field 'spec.bare_issue_ref_policy' must be one of {VALID_SPEC_LINT_POLICIES}, "
            f"got {bare_issue_ref_policy!r}"
        )
    amendment_rationale_policy = (
        _require_str(raw["amendment_rationale_policy"], "spec.amendment_rationale_policy")
        if "amendment_rationale_policy" in raw
        else defaults.amendment_rationale_policy
    )
    if amendment_rationale_policy not in VALID_SPEC_LINT_POLICIES:
        raise ConfigError(
            f"Config field 'spec.amendment_rationale_policy' must be one of {VALID_SPEC_LINT_POLICIES}, "
            f"got {amendment_rationale_policy!r}"
        )
    pattern_commitment_policy = (
        _require_str(raw["pattern_commitment_policy"], "spec.pattern_commitment_policy")
        if "pattern_commitment_policy" in raw
        else defaults.pattern_commitment_policy
    )
    if pattern_commitment_policy not in VALID_HYGIENE_POLICIES:
        raise ConfigError(
            f"Config field 'spec.pattern_commitment_policy' must be one of {VALID_HYGIENE_POLICIES}, "
            f"got {pattern_commitment_policy!r}"
        )
    pattern_ratchet_path: Optional[str] = defaults.pattern_ratchet_path
    if raw.get("pattern_ratchet_path") is not None:
        pattern_ratchet_path = _require_str(raw["pattern_ratchet_path"], "spec.pattern_ratchet_path")
    stdlib_first_policy: Optional[str] = defaults.stdlib_first_policy
    if "stdlib_first_policy" in raw and raw["stdlib_first_policy"] is not None:
        stdlib_first_policy = _require_str(raw["stdlib_first_policy"], "spec.stdlib_first_policy")
        if stdlib_first_policy not in VALID_STDLIB_FIRST_POLICIES:
            raise ConfigError(
                f"Config field 'spec.stdlib_first_policy' must be one of {VALID_STDLIB_FIRST_POLICIES}, "
                f"got {stdlib_first_policy!r}"
            )
    return SpecConfig(
        spec_dir=_require_str(raw["spec_dir"], "spec.spec_dir")
        if "spec_dir" in raw
        else defaults.spec_dir,
        pending_dir=_require_str(raw["pending_dir"], "spec.pending_dir")
        if "pending_dir" in raw
        else defaults.pending_dir,
        ledger_paths=_require_str_tuple(raw["ledger_paths"], "spec.ledger_paths")
        if "ledger_paths" in raw
        else defaults.ledger_paths,
        enforce_graph_imports=_require_bool(raw["enforce_graph_imports"], "spec.enforce_graph_imports")
        if "enforce_graph_imports" in raw
        else defaults.enforce_graph_imports,
        enforce_declared_depends_on=_require_bool(
            raw["enforce_declared_depends_on"], "spec.enforce_declared_depends_on"
        )
        if "enforce_declared_depends_on" in raw
        else defaults.enforce_declared_depends_on,
        enforce_module_coverage=_require_bool(raw["enforce_module_coverage"], "spec.enforce_module_coverage")
        if "enforce_module_coverage" in raw
        else defaults.enforce_module_coverage,
        enforce_unique_module_ownership=_require_bool(
            raw["enforce_unique_module_ownership"], "spec.enforce_unique_module_ownership"
        )
        if "enforce_unique_module_ownership" in raw
        else defaults.enforce_unique_module_ownership,
        enforce_polyglot_roots=_require_bool(raw["enforce_polyglot_roots"], "spec.enforce_polyglot_roots")
        if "enforce_polyglot_roots" in raw
        else defaults.enforce_polyglot_roots,
        enforce_promotion_sdid_gate=_require_bool(
            raw["enforce_promotion_sdid_gate"], "spec.enforce_promotion_sdid_gate"
        )
        if "enforce_promotion_sdid_gate" in raw
        else defaults.enforce_promotion_sdid_gate,
        module_coverage_ignore_globs=_require_str_tuple(
            raw["module_coverage_ignore_globs"], "spec.module_coverage_ignore_globs"
        )
        if "module_coverage_ignore_globs" in raw
        else defaults.module_coverage_ignore_globs,
        require_spec_touch_on_new_module=_require_bool(
            raw["require_spec_touch_on_new_module"], "spec.require_spec_touch_on_new_module"
        )
        if "require_spec_touch_on_new_module" in raw
        else defaults.require_spec_touch_on_new_module,
        source_extensions=_parse_source_extensions(raw["source_extensions"])
        if "source_extensions" in raw
        else defaults.source_extensions,
        hazards_dir=hazards_dir,
        evals_dir=evals_dir,
        probe_dirs=probe_dirs,
        workflow_mode=workflow_mode,
        spec_first_tiers=spec_first_tiers,
        unspecd_node_cap=unspecd_node_cap,
        spec_first_legacy_nodes=spec_first_legacy_nodes,
        enforce_pre_edit_context=enforce_pre_edit_context,
        enforce_numeric_bounds=_require_bool(raw["enforce_numeric_bounds"], "spec.enforce_numeric_bounds")
        if "enforce_numeric_bounds" in raw
        else defaults.enforce_numeric_bounds,
        enforce_si_units=_require_bool(raw["enforce_si_units"], "spec.enforce_si_units")
        if "enforce_si_units" in raw
        else defaults.enforce_si_units,
        numeric_audit_ratchet=_require_str(raw["numeric_audit_ratchet"], "spec.numeric_audit_ratchet")
        if raw.get("numeric_audit_ratchet") is not None
        else defaults.numeric_audit_ratchet,
        boundary_schemas=_require_str_tuple(raw["boundary_schemas"], "spec.boundary_schemas")
        if "boundary_schemas" in raw
        else defaults.boundary_schemas,
        runtime_schema_command=_require_str_tuple(raw["runtime_schema_command"], "spec.runtime_schema_command")
        if "runtime_schema_command" in raw
        else defaults.runtime_schema_command,
        external_contracts_lock=_require_str(raw["external_contracts_lock"], "spec.external_contracts_lock")
        if raw.get("external_contracts_lock") is not None
        else defaults.external_contracts_lock,
        enforce_logic_first_decisions=_require_bool(
            raw["enforce_logic_first_decisions"], "spec.enforce_logic_first_decisions"
        )
        if "enforce_logic_first_decisions" in raw
        else defaults.enforce_logic_first_decisions,
        raw_ingest_modules=_require_str_tuple(raw["raw_ingest_modules"], "spec.raw_ingest_modules")
        if "raw_ingest_modules" in raw
        else defaults.raw_ingest_modules,
        authoritative_domain_layers=_require_str_tuple(
            raw["authoritative_domain_layers"], "spec.authoritative_domain_layers"
        )
        if "authoritative_domain_layers" in raw
        else defaults.authoritative_domain_layers,
        index_mode=index_mode,
        index_max_bytes=index_max_bytes,
        spec_gap_telemetry=_require_bool(raw["spec_gap_telemetry"], "spec.spec_gap_telemetry")
        if "spec_gap_telemetry" in raw
        else defaults.spec_gap_telemetry,
        search_miss_score_threshold=search_miss_score_threshold,
        prose_code_ref_hygiene=_require_bool(raw["prose_code_ref_hygiene"], "spec.prose_code_ref_hygiene")
        if "prose_code_ref_hygiene" in raw
        else defaults.prose_code_ref_hygiene,
        prose_code_ref_hygiene_policy=prose_code_ref_hygiene_policy,
        max_prose_code_refs_per_doc=max_prose_code_refs_per_doc,
        min_self_sufficiency_pct=min_self_sufficiency_pct,
        leaf_doc_max_bytes_policy=leaf_doc_max_bytes_policy,
        leaf_doc_max_bytes=leaf_doc_max_bytes,
        stale_decision_link_policy=stale_decision_link_policy,
        bare_issue_ref_policy=bare_issue_ref_policy,
        amendment_rationale_policy=amendment_rationale_policy,
        check_spec_links=_require_bool(raw["check_spec_links"], "spec.check_spec_links")
        if "check_spec_links" in raw
        else defaults.check_spec_links,
        behavior_coverage_include_companion_refs=_require_bool(
            raw["behavior_coverage_include_companion_refs"],
            "spec.behavior_coverage_include_companion_refs",
        )
        if "behavior_coverage_include_companion_refs" in raw
        else defaults.behavior_coverage_include_companion_refs,
        require_sim_coverage_on_hazards=_require_bool(
            raw["require_sim_coverage_on_hazards"],
            "spec.require_sim_coverage_on_hazards",
        )
        if "require_sim_coverage_on_hazards" in raw
        else defaults.require_sim_coverage_on_hazards,
        require_sim_coverage_on_decisions=_require_bool(
            raw["require_sim_coverage_on_decisions"],
            "spec.require_sim_coverage_on_decisions",
        )
        if "require_sim_coverage_on_decisions" in raw
        else defaults.require_sim_coverage_on_decisions,
        forbid_uncalibrated_sim_for_accepted=_require_bool(
            raw["forbid_uncalibrated_sim_for_accepted"],
            "spec.forbid_uncalibrated_sim_for_accepted",
        )
        if "forbid_uncalibrated_sim_for_accepted" in raw
        else defaults.forbid_uncalibrated_sim_for_accepted,
        pattern_commitment_policy=pattern_commitment_policy,
        pattern_ratchet_path=pattern_ratchet_path,
        stdlib_first_policy=stdlib_first_policy,
    )


def _parse_rule0_compat_section(doc: Mapping[str, Any]) -> Rule0CompatConfig:
    defaults = Rule0CompatConfig()
    raw = doc.get("rule0")
    if isinstance(raw, dict):
        return Rule0CompatConfig(
            scan_dirs=_require_str_tuple(raw["scan_dirs"], "rule0.scan_dirs")
            if "scan_dirs" in raw
            else defaults.scan_dirs,
            strict_src_dirs=_require_str_tuple(raw["strict_src_dirs"], "rule0.strict_src_dirs")
            if "strict_src_dirs" in raw
            else defaults.strict_src_dirs,
            skip_dirs=_require_str_tuple(raw["skip_dirs"], "rule0.skip_dirs")
            if "skip_dirs" in raw
            else defaults.skip_dirs,
            use_ast_cache=_require_bool(raw["use_ast_cache"], "rule0.use_ast_cache")
            if "use_ast_cache" in raw
            else defaults.use_ast_cache,
            friction_telemetry=_require_bool(raw["friction_telemetry"], "rule0.friction_telemetry")
            if "friction_telemetry" in raw
            else defaults.friction_telemetry,
        )
    # Allow top-level scan_dirs / strict_src_dirs / skip_dirs in standalone .agents/sdid.json
    return Rule0CompatConfig(
        scan_dirs=_require_str_tuple(doc["scan_dirs"], "scan_dirs")
        if "scan_dirs" in doc
        else defaults.scan_dirs,
        strict_src_dirs=_require_str_tuple(doc["strict_src_dirs"], "strict_src_dirs")
        if "strict_src_dirs" in doc
        else defaults.strict_src_dirs,
        skip_dirs=_require_str_tuple(doc["skip_dirs"], "skip_dirs")
        if "skip_dirs" in doc
        else defaults.skip_dirs,
    )


def _parse_queue_compat_section(doc: Mapping[str, Any]) -> QueueCompatConfig:
    defaults = QueueCompatConfig()
    raw = doc.get("queue")
    if isinstance(raw, dict) and "integration_branch" in raw:
        return QueueCompatConfig(
            integration_branch=_require_str(raw["integration_branch"], "queue.integration_branch")
        )
    return defaults


def _parse_test_audit_compat_section(doc: Mapping[str, Any]) -> TestAuditCompatConfig:
    defaults = TestAuditCompatConfig()
    raw = doc.get("test_audit")
    if isinstance(raw, dict) and "test_dirs" in raw:
        return TestAuditCompatConfig(
            test_dirs=_require_str_tuple(raw["test_dirs"], "test_audit.test_dirs")
        )
    return defaults


def _merge_plugin_sdid_dicts(
    base_spec: Mapping[str, Any],
    base_ledger: Mapping[str, Any],
    plugin_sdid: Mapping[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    merged_spec = dict(base_spec)
    merged_ledger = dict(base_ledger)
    if not plugin_sdid:
        return merged_spec, merged_ledger
    if "spec" in plugin_sdid:
        merged_spec.update(_require_mapping(plugin_sdid["spec"], "plugins.sdid.spec"))
    if "ledger" in plugin_sdid:
        merged_ledger.update(_require_mapping(plugin_sdid["ledger"], "plugins.sdid.ledger"))
    # Allow flat spec keys directly under plugins.sdid (e.g. evals_dir, probe_dirs, workflow_mode)
    for k, v in plugin_sdid.items():
        if k in ("spec", "ledger"):
            continue
        if k in _KNOWN_SPEC_KEYS:
            merged_spec[k] = v
        elif k in _KNOWN_LEDGER_KEYS:
            merged_ledger[k] = v
        else:
            raise ConfigError(f"Unknown key {k!r} in 'plugins.sdid'")
    return merged_spec, merged_ledger


def load_config(
    repo_root: Path,
    *,
    config_path: Optional[Path] = None,
    require_config: bool = False,
) -> ProjectConfig:
    """Load and validate an SDID configuration (from `.agents/sdid.json` or `.agents/rule0.json`)."""
    root = Path(repo_root).resolve()
    resolved_path = Path(config_path).resolve() if config_path is not None else find_config_path(root)
    if resolved_path is None:
        if require_config:
            raise ConfigError(
                f"No SDID/Rule 0 config found under {root} (expected one of {CONFIG_CANDIDATE_RELPATHS})"
            )
        return ProjectConfig(repo_name=root.name)
    if not resolved_path.is_file():
        raise ConfigError(f"Explicit SDID config file does not exist: {resolved_path}")

    try:
        raw_text = resolved_path.read_text(encoding="utf-8")
        raw_doc = json.loads(raw_text, parse_constant=_reject_bad_json_constant)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to parse SDID config {resolved_path}: {exc}") from exc

    doc = _require_mapping(raw_doc, "root")
    is_sdid_native = resolved_path.name in ("sdid.json", ".sdid.json")
    if is_sdid_native:
        _reject_unknown_keys(doc, _KNOWN_SDID_ROOT_KEYS, "root")

    schema_version = _require_str(doc.get("schema_version", "1.0"), "schema_version")
    if schema_version != "1.0":
        raise ConfigError(f"Unsupported SDID config schema_version {schema_version!r}; expected '1.0'")

    repo_name = _require_str(doc["repo_name"], "repo_name") if "repo_name" in doc else root.name
    github_repo = _require_str(doc["github_repo"], "github_repo", allow_empty=True) if "github_repo" in doc else ""

    rule0_cfg = _parse_rule0_compat_section(doc)
    queue_cfg = _parse_queue_compat_section(doc)
    test_audit_cfg = _parse_test_audit_compat_section(doc)

    raw_plugins = doc.get("plugins")
    plugins_dict: Dict[str, Dict[str, Any]] = {}
    if isinstance(raw_plugins, dict):
        for k, v in raw_plugins.items():
            if isinstance(k, str) and isinstance(v, dict):
                plugins_dict[k] = dict(v)

    base_spec = _require_mapping(doc["spec"], "spec") if "spec" in doc else {}
    base_ledger = _require_mapping(doc["ledger"], "ledger") if "ledger" in doc else {}
    plugin_sdid = plugins_dict.get("sdid") or {}
    merged_spec, merged_ledger = _merge_plugin_sdid_dicts(base_spec, base_ledger, plugin_sdid)

    spec_cfg = _parse_spec_section(merged_spec, strict_src_dirs=rule0_cfg.strict_src_dirs)
    ledger_cfg = _parse_ledger_section(merged_ledger)

    return ProjectConfig(
        schema_version=schema_version,
        repo_name=repo_name,
        github_repo=github_repo,
        rule0=rule0_cfg,
        queue=queue_cfg,
        test_audit=test_audit_cfg,
        ledger=ledger_cfg,
        spec=spec_cfg,
        plugins=plugins_dict,
        config_path=resolved_path,
    )


def coerce_project_config(config: Any, repo_root: Path) -> ProjectConfig:
    """Adapt an `sdid.config.ProjectConfig` or duck-typed `rule0.config.ProjectConfig` into `sdid.config.ProjectConfig`."""
    if isinstance(config, ProjectConfig):
        return config
    if config is None:
        return load_config(repo_root)

    raw_r0 = getattr(config, "rule0", None)
    r0_cfg = Rule0CompatConfig(
        scan_dirs=tuple(getattr(raw_r0, "scan_dirs", ("src", "scripts"))),
        strict_src_dirs=tuple(getattr(raw_r0, "strict_src_dirs", ("src",))),
        skip_dirs=tuple(getattr(raw_r0, "skip_dirs", DEFAULT_SKIP_DIRS)),
        use_ast_cache=bool(getattr(raw_r0, "use_ast_cache", True)),
        friction_telemetry=bool(getattr(raw_r0, "friction_telemetry", False)),
    )
    raw_q = getattr(config, "queue", None)
    q_cfg = QueueCompatConfig(
        integration_branch=str(getattr(raw_q, "integration_branch", "integrate/train")),
    )
    raw_ta = getattr(config, "test_audit", None)
    ta_cfg = TestAuditCompatConfig(
        test_dirs=tuple(getattr(raw_ta, "test_dirs", ("tests",))),
    )

    raw_spec = getattr(config, "spec", None)
    base_spec_dict: Dict[str, Any] = {}
    if raw_spec is not None:
        for key in _KNOWN_SPEC_KEYS:
            if hasattr(raw_spec, key):
                val = getattr(raw_spec, key)
                if isinstance(val, tuple):
                    base_spec_dict[key] = list(val)
                elif val is not None:
                    base_spec_dict[key] = val

    raw_ledger = getattr(config, "ledger", None)
    base_ledger_dict: Dict[str, Any] = {}
    if raw_ledger is not None:
        for key in _KNOWN_LEDGER_KEYS:
            if hasattr(raw_ledger, key):
                val = getattr(raw_ledger, key)
                if isinstance(val, tuple):
                    base_ledger_dict[key] = list(val)
                elif val is not None:
                    base_ledger_dict[key] = val

    raw_plugins = getattr(config, "plugins", None)
    plugins_dict: Dict[str, Dict[str, Any]] = (
        {str(k): dict(v) for k, v in raw_plugins.items() if isinstance(v, dict)}
        if isinstance(raw_plugins, dict)
        else {}
    )
    merged_spec, merged_ledger = _merge_plugin_sdid_dicts(
        base_spec_dict,
        base_ledger_dict,
        plugins_dict.get("sdid") or {},
    )
    spec_cfg = _parse_spec_section(merged_spec, strict_src_dirs=r0_cfg.strict_src_dirs)
    ledger_cfg = _parse_ledger_section(merged_ledger)
    return ProjectConfig(
        schema_version=str(getattr(config, "schema_version", "1.0")),
        repo_name=str(getattr(config, "repo_name", Path(repo_root).resolve().name)),
        github_repo=str(getattr(config, "github_repo", "")),
        rule0=r0_cfg,
        queue=q_cfg,
        test_audit=ta_cfg,
        ledger=ledger_cfg,
        spec=spec_cfg,
        plugins=plugins_dict,
        config_path=getattr(config, "config_path", None),
    )


def infer_friction_source(default: str = "manual") -> str:
    """Infer telemetry source for optional `rule0` friction logging when installed."""
    explicit = os.environ.get("RULE0_FRICTION_SOURCE", "").strip().lower()
    if explicit:
        return explicit
    if os.environ.get("CI", "").strip().lower() in ("1", "true", "yes"):
        return "ci"
    return default


def record_friction_event(
    repo_root: Path,
    *args: Any,
    config: Optional[Any] = None,
    **kwargs: Any,
) -> bool:
    """Forward friction telemetry to `rule0.config.record_friction_event` if installed and enabled; no-op standalone."""
    if config is not None and not bool(getattr(getattr(config, "rule0", None), "friction_telemetry", False)):
        return False
    try:
        from rule0.config import record_friction_event as _r0_record  # rule0-ok: intentional optional rule0 plugin-seam telemetry forwarding
    except ImportError:
        return False
    return bool(_r0_record(repo_root, *args, config=config, **kwargs))
