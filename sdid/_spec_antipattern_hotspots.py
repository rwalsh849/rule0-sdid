"""Ranked Layer-3 anti-pattern hotspot summaries for cold-context `looking-for-trouble` triage (#129).

Ranks Layer-3 structural anti-pattern findings (`sdid._spec_antipatterns`) by architectural ROI
(base severity, metric excess over threshold, and cross-module Python import fan-in / spec-graph
blast radius), enriches every hotspot with its canonical Tier-A Intent Card (`problem_force`,
`invariant_contract`, `when_not_to_use`, `norvig_dissolution`) and target-language Tier-B
realization (`status`, `guidance`, `stdlib_primitives`, `linter_rules`), and emits deterministic,
token-lean JSON and Markdown summaries with optional `--top N` truncation.

Pure Python standard library; owned by `spec_engine` (`sdid/_spec_*.py`).
Zero third-party dependencies and zero consumer-repository hardcoding.
"""

from __future__ import annotations

import ast
import math
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_antipatterns import (
    AntipatternThresholds,
    build_antipattern_report,
    iter_antipattern_python_files,
)
from sdid._spec_patterns import (
    BUILTIN_PATTERN_CATALOG,
    infer_pattern_language,
    load_pattern_catalog,
    match_pattern_glob,
)
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    load_json_object,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, strip_leading_dot_slash

VALID_HOTSPOT_FORMATS: Tuple[str, ...] = ("markdown", "md", "json")

SMELL_SEVERITY_SPECS: Mapping[str, Tuple[str, float]] = {
    "mixed-io-domain": ("high", 30.0),
    "flag-web": ("high", 25.0),
    "temporal-coupling": ("medium", 20.0),
    "raw-dict-soup": ("medium", 18.0),
    "discriminant-switch": ("medium", 16.0),
}

_SEVERITY_ORDER: Mapping[str, int] = {
    "high": 0,
    "medium": 1,
    "low": 2,
}

_SEVERITY_TO_BUCKET: Mapping[str, str] = {
    "high": "P1",
    "medium": "P2",
    "low": "P3",
}

_REALIZATION_VERDICTS: Mapping[str, str] = {
    "native_feature": "native language feature suffices (avoid boilerplate pattern)",
    "stdlib": "stdlib primitive suffices (prefer stdlib over custom pattern)",
    "idiom": "lightweight language idiom preferred",
    "pattern_needed": "explicit structural pattern warranted",
    "anti_pattern": "avoid — anti-pattern in target language",
}

_MAX_EXCESS_SCORE: float = 25.0
_MAX_FAN_IN_SCORE: float = 30.0
_FAN_IN_WEIGHT: float = 5.0
_GRAPH_DEPENDENT_WEIGHT: float = 3.0
_CROSS_MODULE_RAW_DICT_BONUS: float = 8.0
_MARKDOWN_MAX_IMPORTERS_DISPLAY: int = 4


def _validate_top(top: Optional[int]) -> Optional[int]:
    if top is None:
        return None
    if isinstance(top, bool) or not isinstance(top, int) or top < 1:
        raise ValueError(f"top must be a positive integer >= 1, got {top!r}")
    return top


def _safe_nonneg_float(val: Any) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0.0
    fval = float(val)
    if not math.isfinite(fval) or fval < 0.0:
        return 0.0
    return fval


def _safe_pos_int(val: Any, default: int = 1) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        return default
    return val


def _rel_to_module_name(rel_posix: str) -> str:
    norm = strip_leading_dot_slash(rel_posix)
    if norm.endswith("/__init__.py"):
        norm = norm[: -len("/__init__.py")]
    elif norm == "__init__.py":
        norm = ""
    elif norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _enclosing_package_parts(rel_posix: str) -> List[str]:
    norm = strip_leading_dot_slash(rel_posix)
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return []
    if parts[-1] == "__init__.py":
        return parts[:-1]
    return parts[:-1]


def _resolve_relative_import_base(
    src_rel: str,
    level: int,
    module: Optional[str],
    *,
    strip_prefix_parts: int = 0,
) -> Optional[str]:
    if level < 1:
        return None
    pkg_parts = _enclosing_package_parts(src_rel)
    if strip_prefix_parts > 0:
        if len(pkg_parts) < strip_prefix_parts:
            return None
        pkg_parts = pkg_parts[strip_prefix_parts:]
    up = level - 1
    if up >= len(pkg_parts):
        return None
    base_parts = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
    if module:
        base_parts.extend(p for p in module.split(".") if p)
    return ".".join(base_parts)


def compute_python_module_fan_in(
    root: Path,
    cfg: ProjectConfig,
    *,
    source_files: Optional[Sequence[Tuple[Path, str]]] = None,
) -> Dict[str, List[str]]:
    """Compute sorted unique cross-module Python importers for each scanned repo module (#129)."""
    root_res = Path(root).resolve()
    files = list(source_files) if source_files is not None else iter_antipattern_python_files(root_res, cfg)

    module_to_rel: Dict[str, str] = {}
    alias_candidates: Dict[str, Set[str]] = {}
    non_pkg_roots: List[str] = []

    configured_dirs = list(getattr(cfg.rule0, "strict_src_dirs", ()) or ()) + list(
        getattr(cfg.rule0, "scan_dirs", ()) or ()
    )
    if any(rel.startswith("src/") for _fp, rel in files) and "src" not in configured_dirs:
        configured_dirs.append("src")

    for raw_dir in configured_dirs:
        norm_dir = strip_leading_dot_slash(str(raw_dir or "").strip()).rstrip("/")
        if not norm_dir or norm_dir == ".":
            continue
        dir_path = root_res / norm_dir
        if dir_path.is_symlink():
            continue
        try:
            resolved_dir = dir_path.resolve()
        except OSError:
            continue
        if (
            resolved_dir.is_relative_to(root_res)
            and resolved_dir.is_dir()
            and not (resolved_dir / "__init__.py").is_file()
            and norm_dir not in non_pkg_roots
        ):
            non_pkg_roots.append(norm_dir)

    for _fp, rel in files:
        mod = _rel_to_module_name(rel)
        if mod:
            module_to_rel[mod] = rel
        for prefix in non_pkg_roots:
            pref_slash = prefix + "/"
            if rel.startswith(pref_slash):
                sub_mod = _rel_to_module_name(rel[len(pref_slash) :])
                if sub_mod and sub_mod not in module_to_rel:
                    alias_candidates.setdefault(sub_mod, set()).add(rel)

    for sub_mod, rels in sorted(alias_candidates.items()):
        if len(rels) == 1 and sub_mod not in module_to_rel:
            module_to_rel[sub_mod] = next(iter(rels))

    importers_by_file: Dict[str, Set[str]] = {rel: set() for _fp, rel in files}

    for fp, src_rel in files:
        try:
            src = fp.read_text(encoding="utf-8-sig", errors="replace")
            tree = ast.parse(src, filename=src_rel)
        except (OSError, SyntaxError):
            continue

        strip_counts = [0]
        for prefix in non_pkg_roots:
            if src_rel.startswith(prefix + "/"):
                strip_counts.append(len([p for p in prefix.split("/") if p]))

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    tgt = module_to_rel.get(alias.name.strip("."))
                    if tgt is not None and tgt != src_rel:
                        importers_by_file[tgt].add(src_rel)
            elif isinstance(node, ast.ImportFrom):
                level = int(getattr(node, "level", 0) or 0)
                candidate_bases: List[str] = []
                if level > 0:
                    for sc in strip_counts:
                        resolved_base = _resolve_relative_import_base(
                            src_rel, level, node.module, strip_prefix_parts=sc
                        )
                        if resolved_base is not None and resolved_base not in candidate_bases:
                            candidate_bases.append(resolved_base)
                elif node.module:
                    candidate_bases.append(node.module)

                for base in candidate_bases:
                    base_tgt = module_to_rel.get(base.strip(".")) if base else None
                    for alias in node.names:
                        if alias.name == "*":
                            if base_tgt is not None and base_tgt != src_rel:
                                importers_by_file[base_tgt].add(src_rel)
                            continue
                        full_name = f"{base}.{alias.name}" if base else alias.name
                        tgt = module_to_rel.get(full_name)
                        if tgt is not None and tgt != src_rel:
                            importers_by_file[tgt].add(src_rel)
                        elif base_tgt is not None and base_tgt != src_rel:
                            importers_by_file[base_tgt].add(src_rel)

    return {rel: sorted(imps) for rel, imps in sorted(importers_by_file.items())}


def _load_graph_blast_metadata(
    root: Path,
    spec_path: Path,
    spec_rel: str,
) -> Tuple[List[Dict[str, Any]], Dict[str, List[str]]]:
    """Load `system_graph.json` nodes and reverse `depends_on` adjacency map (fail closed if corrupt/symlinked)."""
    arch_dir = spec_path / "architecture"
    if arch_dir.is_symlink():
        raise SpecGuardError(f"{spec_rel}/architecture must not be a symlink")
    graph_path = arch_dir / "system_graph.json"
    if not graph_path.exists() and not graph_path.is_symlink():
        return [], {}
    if graph_path.is_symlink():
        raise SpecGuardError(f"{spec_rel}/architecture/system_graph.json must not be a symlink")
    graph_src = f"{spec_rel}/architecture/system_graph.json"
    resolved_graph, checked_src = ensure_path_inside_root(graph_path, root, source=graph_src)
    raw = load_json_object(resolved_graph, source=checked_src)
    raw_nodes = raw.get("nodes")
    if raw_nodes is None:
        return [], {}
    if not isinstance(raw_nodes, list):
        raise SpecGuardError(f"{checked_src}: 'nodes' must be a list")

    nodes: List[Dict[str, Any]] = []
    dependents_by_id: Dict[str, Set[str]] = {}
    for idx, entry in enumerate(raw_nodes):
        if not isinstance(entry, Mapping):
            raise SpecGuardError(f"{checked_src}: nodes[{idx}] must be a JSON object")
        raw_id = entry.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise SpecGuardError(f"{checked_src}: nodes[{idx}].id must be a non-empty string")
        nid = raw_id.strip()

        raw_tier = entry.get("tier")
        if raw_tier is not None and not isinstance(raw_tier, str):
            raise SpecGuardError(f"{checked_src}: nodes[{idx}].tier must be a string")
        tier = raw_tier.strip().lower() if isinstance(raw_tier, str) else ""

        raw_globs = entry.get("module_globs")
        if raw_globs is None:
            globs: List[str] = []
        elif not isinstance(raw_globs, list) or any(not isinstance(g, str) for g in raw_globs):
            raise SpecGuardError(f"{checked_src}: nodes[{idx}].module_globs must be a list of strings")
        else:
            globs = [g.strip() for g in raw_globs if g.strip()]

        raw_deps = entry.get("depends_on")
        if raw_deps is None:
            deps: List[str] = []
        elif not isinstance(raw_deps, list) or any(not isinstance(d, str) for d in raw_deps):
            raise SpecGuardError(f"{checked_src}: nodes[{idx}].depends_on must be a list of strings")
        else:
            deps = [d.strip() for d in raw_deps if d.strip()]

        nodes.append({"id": nid, "tier": tier, "module_globs": globs, "depends_on": deps})
        dependents_by_id.setdefault(nid, set())

    for node in nodes:
        nid = str(node["id"])
        for dep in node["depends_on"]:
            if dep != nid:
                dependents_by_id.setdefault(dep, set()).add(nid)

    nodes_sorted = sorted(nodes, key=lambda n: str(n["id"]))
    return nodes_sorted, {k: sorted(v) for k, v in sorted(dependents_by_id.items())}


def _find_owning_graph_node(rel_posix: str, nodes: Sequence[Mapping[str, Any]]) -> Optional[Mapping[str, Any]]:
    norm = strip_leading_dot_slash(rel_posix)
    for node in nodes:
        if any(match_pattern_glob(norm, g) for g in (node.get("module_globs") or ())):
            return node
    return None


def compute_metric_excess_ratio(finding: Mapping[str, Any]) -> float:
    """Compute finite non-negative excess ratio above detector threshold for a Layer-3 finding (#129)."""
    smell_id = str(finding.get("smell_id") or "")
    metric = finding.get("metric")
    if not isinstance(metric, Mapping):
        return 0.0

    excess = 0.0
    if smell_id == "flag-web":
        flag_cnt = _safe_nonneg_float(metric.get("flag_count"))
        thresh = max(1.0, _safe_nonneg_float(metric.get("threshold")) or 4.0)
        mut_cnt = _safe_nonneg_float(metric.get("mutated_flag_count"))
        excess = max(0.0, (flag_cnt - thresh) / thresh) + 0.25 * max(0.0, mut_cnt - 2.0)
    elif smell_id == "raw-dict-soup":
        keys = _safe_nonneg_float(metric.get("shared_key_count"))
        t_keys = max(1.0, _safe_nonneg_float(metric.get("threshold_keys")) or 5.0)
        fns = _safe_nonneg_float(metric.get("function_count"))
        t_fns = max(1.0, _safe_nonneg_float(metric.get("threshold_functions")) or 2.0)
        excess = max(0.0, (keys - t_keys) / t_keys) + 0.5 * max(0.0, (fns - t_fns) / t_fns)
        if metric.get("cross_module") is True:
            excess += 0.5
    elif smell_id == "discriminant-switch":
        max_arms = _safe_nonneg_float(metric.get("max_arms"))
        t_arms = max(1.0, _safe_nonneg_float(metric.get("threshold_arms")) or 3.0)
        fns = _safe_nonneg_float(metric.get("function_count"))
        t_fns = max(1.0, _safe_nonneg_float(metric.get("threshold_functions")) or 2.0)
        excess = max(0.0, (max_arms - t_arms) / t_arms) + 0.5 * max(0.0, (fns - t_fns) / t_fns)
    elif smell_id == "mixed-io-domain":
        node_tier = str(metric.get("node_tier") or "").strip().lower()
        excess = 0.5 if node_tier == "core" else 0.0
    elif smell_id == "temporal-coupling":
        attrs = _safe_nonneg_float(metric.get("guarded_attr_count"))
        t_attrs = max(1.0, _safe_nonneg_float(metric.get("threshold_attrs")) or 2.0)
        methods = _safe_nonneg_float(metric.get("guarding_method_count"))
        t_methods = max(1.0, _safe_nonneg_float(metric.get("threshold_methods")) or 2.0)
        excess = max(0.0, (attrs - t_attrs) / t_attrs) + 0.5 * max(0.0, (methods - t_methods) / t_methods)

    if not math.isfinite(excess) or excess < 0.0:
        return 0.0
    return round(excess, 4)


def _extract_tier_a_intent(card: Mapping[str, Any]) -> Dict[str, Any]:
    raw_nd = card.get("norvig_dissolution")
    if isinstance(raw_nd, (list, tuple)):
        norvig_val: Any = list(raw_nd)
    elif isinstance(raw_nd, Mapping):
        norvig_val = dict(raw_nd)
    else:
        norvig_val = raw_nd
    return {
        "id": str(card.get("id") or ""),
        "title": str(card.get("title") or ""),
        "category": str(card.get("category") or ""),
        "problem_force": str(card.get("problem_force") or card.get("pattern") or ""),
        "invariant_contract": str(card.get("invariant_contract") or card.get("pattern") or ""),
        "when_not_to_use": str(card.get("when_not_to_use") or ""),
        "anti_pattern": str(card.get("anti_pattern") or ""),
        "norvig_dissolution": norvig_val,
    }


def _extract_tier_b_realization(card: Mapping[str, Any], language: str) -> Dict[str, Any]:
    realizations = card.get("realizations")
    entry: Optional[Mapping[str, Any]] = None
    if isinstance(realizations, Mapping):
        cand = realizations.get(language)
        if isinstance(cand, Mapping):
            entry = cand

    if entry is not None:
        status = str(entry.get("status") or "pattern_needed")
        guidance = str(entry.get("guidance") or entry.get("idiom") or "")
        raw_prims = entry.get("stdlib_primitives")
        stdlib_primitives = (
            [p for p in raw_prims if isinstance(p, str)] if isinstance(raw_prims, (list, tuple)) else []
        )
        raw_rules = entry.get("linter_rules")
        linter_rules = (
            [r for r in raw_rules if isinstance(r, str)] if isinstance(raw_rules, (list, tuple)) else []
        )
    else:
        legacy_key = f"{language}_idiom"
        guidance = str(card.get(legacy_key) or card.get("pattern") or "")
        status = "idiom" if card.get(legacy_key) else "pattern_needed"
        stdlib_primitives = []
        linter_rules = []

    return {
        "language": language,
        "status": status,
        "stdlib_first_verdict": _REALIZATION_VERDICTS.get(status, "review language realization"),
        "guidance": guidance,
        "stdlib_primitives": stdlib_primitives,
        "linter_rules": linter_rules,
    }


def rank_and_enrich_antipattern_hotspots(
    findings: Sequence[Mapping[str, Any]],
    *,
    catalog: Mapping[str, Mapping[str, Any]],
    fan_in_by_file: Mapping[str, Sequence[str]],
    graph_nodes: Sequence[Mapping[str, Any]] = (),
    dependents_by_node: Optional[Mapping[str, Sequence[str]]] = None,
    top: Optional[int] = None,
) -> Dict[str, Any]:
    """Rank Layer-3 findings by ROI/severity/blast radius and join Tier-A + Tier-B catalog metadata (#129)."""
    eff_top = _validate_top(top)
    eff_dependents: Mapping[str, Sequence[str]] = dependents_by_node if dependents_by_node is not None else {}
    counts_by_smell: Dict[str, int] = {}
    counts_by_severity: Dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    enriched: List[Dict[str, Any]] = []

    for finding in findings:
        smell_id = str(finding.get("smell_id") or "")
        pattern_id = str(finding.get("recommended_pattern_id") or "")
        if pattern_id not in catalog:
            raise SpecGuardError(
                f"[AntipatternHotspot] Recommended pattern {pattern_id!r} for smell {smell_id!r} "
                "is missing from the loaded pattern catalog"
            )
        card = catalog[pattern_id]
        rel = str(finding.get("file") or "")
        line = _safe_pos_int(finding.get("line"), default=1)
        end_line = max(line, _safe_pos_int(finding.get("end_line"), default=line))
        symbol = str(finding.get("symbol") or "")
        metric = dict(finding.get("metric") or {}) if isinstance(finding.get("metric"), Mapping) else {}

        base_sev, base_weight = SMELL_SEVERITY_SPECS.get(smell_id, ("medium", 15.0))
        is_cross_module = smell_id == "raw-dict-soup" and metric.get("cross_module") is True
        if is_cross_module:
            base_weight += _CROSS_MODULE_RAW_DICT_BONUS

        excess_ratio = compute_metric_excess_ratio(finding)
        excess_score = round(min(_MAX_EXCESS_SCORE, excess_ratio * 10.0), 4)

        related_files: List[str] = [rel]
        raw_files = metric.get("files")
        if is_cross_module and isinstance(raw_files, (list, tuple)):
            for fitem in raw_files:
                if isinstance(fitem, str) and fitem and fitem not in related_files:
                    related_files.append(fitem)

        importers_set: Set[str] = set()
        for rf in related_files:
            for imp in fan_in_by_file.get(rf, ()):
                if imp not in related_files:
                    importers_set.add(str(imp))
        importers = sorted(importers_set)
        fan_in = len(importers)

        spec_node_id: Optional[str] = None
        spec_node_tier: Optional[str] = None
        owner_node_ids: Set[str] = set()
        dep_nodes_set: Set[str] = set()
        for idx, rf in enumerate(related_files):
            owner = _find_owning_graph_node(rf, graph_nodes)
            if owner is not None:
                oid = str(owner.get("id") or "")
                if oid:
                    owner_node_ids.add(oid)
                if idx == 0:
                    spec_node_id = oid or None
                    spec_node_tier = str(owner.get("tier") or "") or None
                for dep_nid in eff_dependents.get(oid, ()):
                    dep_nodes_set.add(str(dep_nid))
        if spec_node_id is None and isinstance(metric.get("node_id"), str) and metric["node_id"]:
            spec_node_id = metric["node_id"]
            owner_node_ids.add(spec_node_id)
            for dep_nid in eff_dependents.get(spec_node_id, ()):
                dep_nodes_set.add(str(dep_nid))
        if spec_node_tier is None and isinstance(metric.get("node_tier"), str) and metric["node_tier"]:
            spec_node_tier = metric["node_tier"]

        graph_dep_nodes = sorted(dep_nodes_set - owner_node_ids)
        fan_in_score = round(
            min(
                _MAX_FAN_IN_SCORE,
                (_FAN_IN_WEIGHT * fan_in) + (_GRAPH_DEPENDENT_WEIGHT * len(graph_dep_nodes)),
            ),
            4,
        )
        roi_score = round(base_weight + excess_score + fan_in_score, 2)

        if base_sev == "high" or is_cross_module or roi_score >= 35.0:
            severity = "high"
        elif roi_score >= 16.0:
            severity = "medium"
        else:
            severity = "low"
        priority_bucket = _SEVERITY_TO_BUCKET[severity]

        counts_by_smell[smell_id] = counts_by_smell.get(smell_id, 0) + 1
        counts_by_severity[severity] = counts_by_severity.get(severity, 0) + 1

        target_lang = infer_pattern_language(rel) or "python"
        enriched.append(
            {
                "rank": 0,
                "severity": severity,
                "priority_bucket": priority_bucket,
                "roi_score": roi_score,
                "score_breakdown": {
                    "base_severity": round(base_weight, 2),
                    "metric_excess_ratio": excess_ratio,
                    "excess_score": round(excess_score, 2),
                    "fan_in": fan_in,
                    "graph_dependent_nodes": len(graph_dep_nodes),
                    "fan_in_score": round(fan_in_score, 2),
                },
                "smell_id": smell_id,
                "recommended_pattern_id": pattern_id,
                "file": rel,
                "line": line,
                "end_line": end_line,
                "symbol": symbol,
                "language": target_lang,
                "spec_node_id": spec_node_id,
                "spec_node_tier": spec_node_tier,
                "fan_in": fan_in,
                "importers": importers,
                "graph_dependent_nodes": graph_dep_nodes,
                "metric": metric,
                "summary": str(finding.get("summary") or ""),
                "message": str(finding.get("message") or ""),
                "tier_a_intent": _extract_tier_a_intent(card),
                "tier_b_realization": _extract_tier_b_realization(card, target_lang),
            }
        )

    enriched.sort(
        key=lambda h: (
            -float(h["roi_score"]),
            _SEVERITY_ORDER.get(str(h["severity"]), 99),
            -int(h["fan_in"]),
            -float(h["score_breakdown"]["metric_excess_ratio"]),
            str(h["file"]),
            int(h["line"]),
            str(h["smell_id"]),
            str(h["symbol"]),
        )
    )
    for idx, item in enumerate(enriched, start=1):
        item["rank"] = idx

    total_findings = len(enriched)
    truncated = eff_top is not None and total_findings > eff_top
    selected = enriched[:eff_top] if eff_top is not None else enriched

    return {
        "schema_version": "1.0",
        "mode": "looking_for_trouble_hotspots",
        "total_findings": total_findings,
        "returned_count": len(selected),
        "truncated": truncated,
        "omitted_count": total_findings - len(selected),
        "top": eff_top,
        "counts_by_smell": dict(sorted(counts_by_smell.items())),
        "counts_by_severity": counts_by_severity,
        "hotspots": selected,
    }


def build_antipattern_hotspots_report(
    root: Path,
    cfg: ProjectConfig,
    *,
    spec_dir: Optional[str] = None,
    thresholds: Optional[AntipatternThresholds] = None,
    top: Optional[int] = None,
    base_report: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Build ranked Layer-3 anti-pattern hotspot report enriched with Tier-A/Tier-B catalog data (#129)."""
    eff_top = _validate_top(top)
    root_res = Path(root).resolve()
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    spec_path = resolve_inside_root(eff_spec_dir, root_res, field="spec_dir", source="antipattern_hotspots")

    catalog_errors: List[str] = []
    graph_nodes: List[Dict[str, Any]] = []
    dependents_by_node: Dict[str, List[str]] = {}
    if spec_path.is_dir():
        spec_rel = spec_path.relative_to(root_res).as_posix()
        catalog = load_pattern_catalog(spec_path, root_res, spec_rel, catalog_errors)
        graph_nodes, dependents_by_node = _load_graph_blast_metadata(root_res, spec_path, spec_rel)
    else:
        catalog = BUILTIN_PATTERN_CATALOG

    if base_report is not None:
        raw_findings = list(base_report.get("findings") or ())
        parse_errors = list(base_report.get("parse_errors") or ())
    else:
        raw_report = build_antipattern_report(
            root_res,
            cfg,
            spec_dir=eff_spec_dir,
            thresholds=thresholds,
        )
        raw_findings = list(raw_report.get("findings") or ())
        parse_errors = list(raw_report.get("parse_errors") or ())

    fan_in_by_file = compute_python_module_fan_in(root_res, cfg)
    ranked = rank_and_enrich_antipattern_hotspots(
        raw_findings,
        catalog=catalog,
        fan_in_by_file=fan_in_by_file,
        graph_nodes=graph_nodes,
        dependents_by_node=dependents_by_node,
        top=eff_top,
    )
    all_errors = [*parse_errors, *catalog_errors]
    return {
        "ok": len(all_errors) == 0,
        **ranked,
        "parse_errors": parse_errors,
        "catalog_errors": catalog_errors,
        "errors": all_errors,
    }


def render_antipattern_hotspots_markdown(report: Mapping[str, Any]) -> str:
    """Render a concise, deterministic, token-lean Markdown triage summary for cold-context LFT passes (#129)."""
    lines: List[str] = ["## Layer-3 Anti-Pattern Hotspots (LFT Triage)"]
    total = int(report.get("total_findings") or 0)
    returned = int(report.get("returned_count") or 0)
    truncated = bool(report.get("truncated"))
    sev = report.get("counts_by_severity") or {}
    high_c = int(sev.get("high") or 0)
    med_c = int(sev.get("medium") or 0)
    low_c = int(sev.get("low") or 0)
    smells = report.get("counts_by_smell") or {}

    errors = list(report.get("errors") or ())
    if total == 0:
        if errors or report.get("ok") is False:
            lines.append("- Findings: analysis incomplete due to error(s) below.")
        else:
            lines.append("- Findings: `0` total — no Layer-3 structural anti-pattern hotspots detected.")
    else:
        smell_s = ", ".join(f"{k}={v}" for k, v in sorted(smells.items()))
        trunc_note = f"; showing top `{returned}` of `{total}` (`truncated=true`)" if truncated else ""
        lines.append(
            f"- Findings: `{total}` total (`high={high_c}`, `medium={med_c}`, `low={low_c}`; {smell_s}){trunc_note}."
        )

    if errors:
        lines.append(f"- **Errors (`{len(errors)}`):**")
        for err in errors:
            lines.append(f"  - `{err}`")

    hotspots = list(report.get("hotspots") or ())
    for item in hotspots:
        rank = int(item.get("rank") or 0)
        bucket = str(item.get("priority_bucket") or "P2")
        sev_label = str(item.get("severity") or "medium").upper()
        roi = float(item.get("roi_score") or 0.0)
        smell_id = str(item.get("smell_id") or "")
        rel = str(item.get("file") or "")
        line = int(item.get("line") or 1)
        symbol = str(item.get("symbol") or "")
        lines.append("")
        lines.append(
            f"### #{rank} [{bucket}/{sev_label} | ROI {roi:.2f}] `{smell_id}` — `{rel}:{line}` (`{symbol}`)"
        )

        breakdown = item.get("score_breakdown") or {}
        fan_in = int(item.get("fan_in") or 0)
        importers = list(item.get("importers") or ())
        if importers:
            shown = ", ".join(f"`{p}`" for p in importers[:_MARKDOWN_MAX_IMPORTERS_DISPLAY])
            more = f" +{len(importers) - _MARKDOWN_MAX_IMPORTERS_DISPLAY} more" if len(importers) > _MARKDOWN_MAX_IMPORTERS_DISPLAY else ""
            fan_part = f"`fan_in={fan_in}` ({shown}{more})"
        else:
            fan_part = "`fan_in=0`"

        excess = float(breakdown.get("metric_excess_ratio") or 0.0)
        blast_bits = [fan_part, f"`excess={excess:.2f}`"]
        spec_node_id = item.get("spec_node_id")
        spec_node_tier = item.get("spec_node_tier")
        if spec_node_id:
            tier_s = f"/{spec_node_tier}" if spec_node_tier else ""
            blast_bits.append(f"`node={spec_node_id}{tier_s}`")
        dep_nodes = list(item.get("graph_dependent_nodes") or ())
        if dep_nodes:
            blast_bits.append("`dependents=" + ",".join(dep_nodes) + "`")
        lines.append("- **Blast radius:** " + "; ".join(blast_bits))

        summary = str(item.get("summary") or "").strip()
        if summary:
            lines.append(f"- **Finding:** {summary}")

        tier_a = item.get("tier_a_intent") or {}
        pat_id = str(tier_a.get("id") or item.get("recommended_pattern_id") or "")
        pat_title = str(tier_a.get("title") or "")
        title_suffix = f" — {pat_title}" if pat_title else ""
        lines.append(f"- **Tier A Intent (`{pat_id}`{title_suffix}):**")
        if tier_a.get("problem_force"):
            lines.append(f"  - *Force:* {tier_a['problem_force']}")
        if tier_a.get("invariant_contract"):
            lines.append(f"  - *Contract:* {tier_a['invariant_contract']}")
        if tier_a.get("when_not_to_use"):
            lines.append(f"  - *When NOT to use:* {tier_a['when_not_to_use']}")

        tier_b = item.get("tier_b_realization") or {}
        lang = str(tier_b.get("language") or item.get("language") or "python")
        status = str(tier_b.get("status") or "pattern_needed")
        verdict = str(tier_b.get("stdlib_first_verdict") or "")
        guidance = str(tier_b.get("guidance") or "").strip()
        verdict_part = f" — {verdict}" if verdict else ""
        lines.append(f"- **Tier B (`{lang}` | status=`{status}`{verdict_part}):** {guidance}")
        prims = list(tier_b.get("stdlib_primitives") or ())
        if prims:
            lines.append("  - *Stdlib primitives:* " + ", ".join(f"`{p}`" for p in prims))
        rules = list(tier_b.get("linter_rules") or ())
        if rules:
            lines.append("  - *Linter rules:* " + ", ".join(f"`{r}`" for r in rules))

    return "\n".join(lines) + "\n"
