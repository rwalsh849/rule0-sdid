"""Glob matching, AST import/coverage audits, index rendering, hazard readouts, and context slicing for `rule0.spec`.

Pure Python standard library; depends only on `rule0.config`, `rule0._spec_yaml`, and `rule0._spec_pending`.
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_brownfield import match_module_glob
from sdid._spec_decision_meta import (
    format_sim_coverage_context_line,
    render_decision_lineage_and_alternatives_index_lines,
    render_decision_metadata_context_lines,
)
from sdid._spec_parity import strip_java_comments_and_literals
from sdid._spec_patterns import (
    load_pattern_catalog,
    match_patterns_for_context,
    render_patterns_and_bases_context_markdown,
)
from sdid._spec_rust import audit_rust_graph_imports
from sdid._spec_specialization import (
    build_inherited_context_entries,
    render_inherited_context_markdown,
)
from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    ensure_path_inside_root,
    parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, load_config, strip_leading_dot_slash

_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_JAVA_RULE0_OK_RE = re.compile(r"(?://|/\*|#)\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_JAVA_PACKAGE_RE = re.compile(r"(?:^|[;\s}])package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;", re.MULTILINE)
_JAVA_IMPORT_RE = re.compile(r"\bimport\s+(static\s+)?([A-Za-z_][A-Za-z0-9_.]*(?:\.\*)?)\s*;")
_JAVA_TOP_TYPE_RE = re.compile(r"\b(?:class|interface|enum|record|@interface)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b")

POLYGLOT_PROJECT_MANIFESTS: Tuple[str, ...] = (
    "Cargo.toml", "go.mod", "package.json", "pom.xml",
    "build.gradle", "build.gradle.kts", "pyproject.toml", "CMakeLists.txt",
)

POLYGLOT_SOURCE_EXTENSIONS: Tuple[str, ...] = (
    ".rs", ".ts", ".tsx", ".js", ".jsx", ".go", ".java",
    ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".kt", ".swift", ".cs",
)

_DEFAULT_NON_CODE_TOP_DIRS: frozenset[str] = frozenset(
    {
        "tests", "test", "docs", "doc", "spec", "examples", "scripts",
        "enforcement", "adapters", "skills", "standards", "benchmarks",
        "fixtures", "assets", "static", "public", "migrations", "vendor", "third_party",
    }
)

_POLYGLOT_BUILD_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git", "__pycache__", "node_modules", "target", "dist", "build",
        "out", "vendor", ".next", ".nuxt", ".gradle", ".cargo", ".venv",
    }
)

HAZARD_SEVERITY_ORDER: Dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def md_cell(val: str) -> str:
    return val.replace("|", "\\|").replace("\n", " ").strip()


def group_hazards_by_node(hazards_map: Mapping[str, Mapping[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    by_node: Dict[str, List[Dict[str, Any]]] = {}
    for haz in hazards_map.values():
        for nid in haz.get("affected_nodes") or ():
            by_node.setdefault(nid, []).append(dict(haz))
    for nid in by_node:
        by_node[nid].sort(key=lambda h: (HAZARD_SEVERITY_ORDER.get(h["severity"], 99), h["id"]))
    return {nid: by_node[nid] for nid in sorted(by_node)}


def render_hazards_markdown(validated: Mapping[str, Any]) -> str:
    """Render a subsystem-grouped Hazard / FMEA safety-case Markdown table."""
    hazards_map = validated.get("hazards") or {}
    if not hazards_map:
        return "OK: 0 hazards registered."
    by_node = group_hazards_by_node(hazards_map)
    lines: List[str] = [f"# Hazard / FMEA Safety-Case Readout ({len(hazards_map)} hazards)", ""]
    for nid, items in by_node.items():
        lines.extend(
            [
                f"## Node: `{nid}`",
                "",
                "| ID | Severity | Status | Title | Mitigated By | Contracts | Verification Tests | Tracking Issues |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for haz in items:
            lines.append(
                f"| `{md_cell(haz['id'])}` | `{md_cell(haz['severity'])}` | `{md_cell(haz['status'])}` | "
                f"{md_cell(haz['title'])} | "
                f"{md_cell(', '.join(haz['mitigated_by_decisions']) or '-')} | "
                f"{md_cell(', '.join(haz['mitigating_contracts']) or '-')} | "
                f"{md_cell(', '.join(haz['verification_tests']) or '-')} | "
                f"{md_cell(', '.join(haz['tracking_issues']) or '-')} |"
            )
        lines.append("")
    return "\n".join(lines).rstrip()


def _walk_spec_source_files(
    base_dir: Path,
    skip_dirs: Set[str],
    extensions: Sequence[str] = (".py",),
) -> List[Path]:
    found: List[Path] = []
    if not base_dir.is_dir():
        return found
    ext_set = {ext.lower() for ext in extensions}
    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not (Path(dirpath) / d).is_symlink()
        )
        for fn in sorted(filenames):
            if Path(fn).suffix.lower() in ext_set:
                cand = Path(dirpath) / fn
                if not cand.is_symlink():
                    found.append(cand)
    return found


def _is_non_package_source_root(root: Path, norm_root: str) -> bool:
    """Return True only when ``norm_root`` is a repo-local directory with no ``__init__.py`` on itself or ancestors."""
    parts = [p for p in norm_root.replace("\\", "/").split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False
    cand_dir = root.joinpath(*parts)
    if not cand_dir.is_dir():
        return False
    try:
        ensure_path_inside_root(cand_dir, root, source="source_roots")
    except SpecGuardError:
        return False
    cur = root
    for part in parts:
        cur = cur / part
        if (cur / "__init__.py").is_file():
            return False
    return True


def _module_to_candidate_relpaths(
    mod_name: str,
    source_roots: Sequence[str] = (),
    *,
    repo_root: Optional[Path] = None,
    is_relative: bool = False,
) -> Tuple[str, ...]:
    parts = [p for p in mod_name.split(".") if p]
    if not parts:
        return ()
    joined = "/".join(parts)
    candidates: List[str] = [f"{joined}.py", f"{joined}/__init__.py"]
    if is_relative or not source_roots or parts[0] in sys.stdlib_module_names:
        return tuple(candidates)
    seen: Set[str] = set(candidates)
    for raw_root in source_roots:
        prefix = str(raw_root or "").replace("\\", "/").strip("/")
        if not prefix or prefix == ".":
            continue
        for cand in (f"{prefix}/{joined}.py", f"{prefix}/{joined}/__init__.py"):
            if cand in seen:
                continue
            if repo_root is not None and not (repo_root / cand).is_file():
                continue
            seen.add(cand)
            candidates.append(cand)
    return tuple(candidates)


def _resolve_relative_import_module(file_rel_posix: str, level: int, module: Optional[str]) -> str:
    parts = file_rel_posix.replace("\\", "/").split("/")
    if not parts:
        return module or ""
    pkg_parts = parts[:-1]
    if level > 1:
        trim = level - 1
        pkg_parts = pkg_parts[:-trim] if trim <= len(pkg_parts) else []
    if module:
        return ".".join([*pkg_parts, module]) if pkg_parts else module
    return ".".join(pkg_parts)


def _matching_probe_dir(rel_posix: str, probe_prefixes: Sequence[str]) -> Optional[str]:
    norm = strip_leading_dot_slash(rel_posix)
    for pfx in probe_prefixes:
        if norm == pfx or norm.startswith(pfx + "/"):
            return pfx
    return None


def audit_probe_dir_imports_impl(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed with `[SpecProbeImportLeak]` if any Python file under `strict_src_dirs` imports from `spec.probe_dirs`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    probe_prefixes = [
        str(p).replace("\\", "/").strip("/")
        for p in getattr(cfg.spec, "probe_dirs", ())
        if str(p).strip()
    ]
    strict_prefixes = [
        str(d).replace("\\", "/").strip("/")
        for d in cfg.rule0.strict_src_dirs
        if str(d).strip()
    ]
    if not probe_prefixes or not strict_prefixes:
        return []

    skip_dirs = set(cfg.rule0.skip_dirs)
    seen: Set[Path] = set()
    py_files: List[Path] = []
    for raw_dir in cfg.rule0.strict_src_dirs:
        base = (root / raw_dir).resolve()
        if base.is_file() and base.suffix == ".py" and base not in seen:
            seen.add(base)
            py_files.append(base)
        elif base.is_dir():
            for fp in _walk_spec_source_files(base, skip_dirs, (".py",)):
                if fp not in seen:
                    seen.add(fp)
                    py_files.append(fp)

    source_roots: List[str] = []
    for raw_src_root in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_root = str(raw_src_root or "").replace("\\", "/").strip("/")
        if (
            norm_root
            and norm_root != "."
            and norm_root not in source_roots
            and _is_non_package_source_root(root, norm_root)
        ):
            source_roots.append(norm_root)

    violations: List[str] = []
    for fp in sorted(py_files):
        rel = fp.relative_to(root).as_posix()
        text = fp.read_text(encoding="utf-8-sig", errors="replace")
        lines = text.splitlines()
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError as exc:
            violations.append(f"[SpecProbeImportLeak] SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
            continue

        file_findings: Dict[Tuple[str, int, str], Tuple[int, bool, str]] = {}
        for node in ast.walk(tree):
            imported_mods: List[Tuple[int, str, bool, bool]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_mods.append((node.lineno, alias.name, False, False))
            elif isinstance(node, ast.ImportFrom):
                lvl = int(getattr(node, "level", 0) or 0)
                is_rel = lvl > 0
                base_mod = (
                    _resolve_relative_import_module(rel, lvl, node.module)
                    if is_rel
                    else (node.module or "")
                )
                if base_mod:
                    imported_mods.append((node.lineno, base_mod, is_rel, False))
                    for alias in node.names:
                        if alias.name != "*":
                            imported_mods.append((node.lineno, f"{base_mod}.{alias.name}", is_rel, True))

            for lineno, mod, is_rel, is_alias in imported_mods:
                line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                if _RULE0_OK_RE.search(line_txt):
                    continue
                hit_probes: Set[str] = set()
                for cand_rel in _module_to_candidate_relpaths(
                    mod,
                    source_roots=source_roots,
                    repo_root=root,
                    is_relative=is_rel,
                ):
                    matched_pfx = _matching_probe_dir(cand_rel, probe_prefixes)
                    if matched_pfx is not None:
                        hit_probes.add(matched_pfx)
                if not hit_probes:
                    continue
                specificity = mod.count(".")
                for pfx in sorted(hit_probes):
                    key = (rel, lineno, pfx)
                    prev = file_findings.get(key)
                    if prev is None or (specificity, is_alias) > (prev[0], prev[1]):
                        file_findings[key] = (specificity, is_alias, mod)

        for (f_rel, lineno, pfx), (_spec, _alias, mod) in sorted(
            file_findings.items(), key=lambda item: (item[0][1], item[0][2])
        ):
            violations.append(
                f"[SpecProbeImportLeak] {f_rel}:{lineno} under strict_src_dirs imports `{mod}` "
                f"inside spec.probe_dirs ('{pfx}'); production code must not import exploratory probe apparatus"
            )
    return violations


def _mask_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in match.group(0))


def _audit_java_graph_imports(
    root: Path,
    java_files: Sequence[Path],
    *,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    matching_nodes_fn: Callable[[str], Set[str]],
    spec_rel: str,
    eff_strict: bool,
) -> List[str]:
    """Enforce `system_graph.json` forbidden/undeclared dependencies across owned `.java` files."""
    if not java_files:
        return []

    fqcn_to_nodes: Dict[str, Set[str]] = {}
    pkg_to_nodes: Dict[str, Set[str]] = {}
    pkg_classes: Dict[str, Dict[str, Set[str]]] = {}
    parsed_files: List[Tuple[str, str, Set[str], Set[str], List[str], str]] = []

    for fp in sorted(java_files):
        rel = fp.relative_to(root).as_posix()
        src_nodes = matching_nodes_fn(rel)
        if not src_nodes:
            continue
        raw_text = fp.read_text(encoding="utf-8-sig", errors="replace")
        raw_lines = raw_text.splitlines()
        stripped = strip_java_comments_and_literals(raw_text)

        pkg_m = _JAVA_PACKAGE_RE.search(stripped)
        pkg = pkg_m.group(1) if pkg_m else ""

        own_types: Set[str] = {fp.stem}
        for tm in _JAVA_TOP_TYPE_RE.finditer(stripped):
            depth = stripped.count("{", 0, tm.start()) - stripped.count("}", 0, tm.start())
            if depth == 0:
                own_types.add(tm.group(1))

        pkg_to_nodes.setdefault(pkg, set()).update(src_nodes)
        cls_map = pkg_classes.setdefault(pkg, {})
        for cls_name in own_types:
            cls_map.setdefault(cls_name, set()).update(src_nodes)
            fqcn = f"{pkg}.{cls_name}" if pkg else cls_name
            fqcn_to_nodes.setdefault(fqcn, set()).update(src_nodes)

        parsed_files.append((rel, pkg, own_types, src_nodes, raw_lines, stripped))

    violations: List[str] = []
    for rel, pkg, own_types, src_nodes, raw_lines, stripped in parsed_files:
        forbidden_targets: Dict[str, Set[str]] = {}
        declared_targets: Dict[str, Set[str]] = {}
        for sn in src_nodes:
            fdeps = set(nodes_by_id[sn].get("forbidden_deps") or ())
            if fdeps:
                forbidden_targets[sn] = fdeps
            declared_targets[sn] = set(nodes_by_id[sn].get("depends_on") or ())
        if not forbidden_targets and not eff_strict:
            continue

        file_findings: Dict[Tuple[str, int, str, str, str], Tuple[int, str]] = {}

        def _record_edge(lineno: int, target_label: str, dst_nodes: Set[str]) -> None:
            if not dst_nodes:
                return
            line_txt = raw_lines[lineno - 1] if 1 <= lineno <= len(raw_lines) else ""
            if _JAVA_RULE0_OK_RE.search(line_txt):
                return
            spec_score = target_label.count(".")
            for sn in sorted(src_nodes):
                fdeps = forbidden_targets.get(sn, set())
                for dn in sorted(dst_nodes & fdeps):
                    key = (rel, lineno, sn, dn, "forbidden")
                    prev = file_findings.get(key)
                    if prev is None or spec_score > prev[0]:
                        file_findings[key] = (spec_score, target_label)
                if eff_strict:
                    declared = declared_targets.get(sn, set())
                    for dn in sorted(dst_nodes):
                        if dn == sn or dn in fdeps or dn in declared:
                            continue
                        key = (rel, lineno, sn, dn, "undeclared")
                        prev = file_findings.get(key)
                        if prev is None or spec_score > prev[0]:
                            file_findings[key] = (spec_score, target_label)

        # 1. Explicit Java import statements (`import [static] ...;`, including wildcard `.*`).
        explicit_imported_simple: Dict[str, str] = {}
        for imp_m in _JAVA_IMPORT_RE.finditer(stripped):
            is_static = bool(imp_m.group(1))
            imp_target = imp_m.group(2)
            lineno = stripped.count("\n", 0, imp_m.start()) + 1
            if imp_target.endswith(".*"):
                prefix = imp_target[:-2]
                dst_nodes: Set[str] = set()
                if prefix in fqcn_to_nodes:
                    dst_nodes.update(fqcn_to_nodes[prefix])
                if prefix in pkg_to_nodes:
                    dst_nodes.update(pkg_to_nodes[prefix])
                _record_edge(lineno, imp_target, dst_nodes)
            else:
                if not is_static and "." in imp_target:
                    explicit_imported_simple[imp_target.rsplit(".", 1)[-1]] = imp_target
                # Match exact FQCN or longest enclosing FQCN (handles static members & nested classes).
                parts = imp_target.split(".")
                matched_nodes: Set[str] = set()
                for end_idx in range(len(parts), 0, -1):
                    cand = ".".join(parts[:end_idx])
                    if cand in fqcn_to_nodes:
                        matched_nodes = set(fqcn_to_nodes[cand])
                        break
                _record_edge(lineno, imp_target, matched_nodes)

        # Mask package & import declarations so body scanning does not double-count or match package paths.
        body_stripped = _JAVA_IMPORT_RE.sub(_mask_preserving_newlines, stripped)
        body_stripped = _JAVA_PACKAGE_RE.sub(_mask_preserving_newlines, body_stripped)

        # 2. Inline fully-qualified class references (e.g. `com.example.other.Secret.run()`).
        for fqcn, dst_nodes in sorted(fqcn_to_nodes.items()):
            if "." not in fqcn:
                continue
            relevant = False
            for sn in src_nodes:
                if dst_nodes & forbidden_targets.get(sn, set()):
                    relevant = True
                    break
                if eff_strict and any(dn != sn and dn not in declared_targets.get(sn, set()) for dn in dst_nodes):
                    relevant = True
                    break
            if not relevant:
                continue
            fq_pat = re.compile(rf"(?<![A-Za-z0-9_$.]){re.escape(fqcn)}(?![A-Za-z0-9_$])")
            for fm in fq_pat.finditer(body_stripped):
                lineno = body_stripped.count("\n", 0, fm.start()) + 1
                _record_edge(lineno, fqcn, dst_nodes)

        # 3. Intra-package sibling class-name references (same Java package, no explicit import needed).
        for sib_cls, sib_nodes in sorted(pkg_classes.get(pkg, {}).items()):
            if sib_cls in own_types:
                continue
            fqcn = f"{pkg}.{sib_cls}" if pkg else sib_cls
            if sib_cls in explicit_imported_simple and explicit_imported_simple[sib_cls] != fqcn:
                continue
            relevant = False
            for sn in src_nodes:
                if sib_nodes & forbidden_targets.get(sn, set()):
                    relevant = True
                    break
                if eff_strict and any(dn != sn and dn not in declared_targets.get(sn, set()) for dn in sib_nodes):
                    relevant = True
                    break
            if not relevant:
                continue
            sib_pat = re.compile(rf"(?<![A-Za-z0-9_$.]){re.escape(sib_cls)}(?![A-Za-z0-9_$])")
            for sm in sib_pat.finditer(body_stripped):
                lineno = body_stripped.count("\n", 0, sm.start()) + 1
                _record_edge(lineno, fqcn, sib_nodes)

        for (f_rel, lineno, sn, dn, kind), (_spec, target_label) in sorted(
            file_findings.items(), key=lambda item: (item[0][1], item[0][2], item[0][3], item[0][4])
        ):
            if kind == "forbidden":
                violations.append(
                    f"[SpecForbiddenImport] {f_rel}:{lineno} (node '{sn}') imports `{target_label}` "
                    f"(node '{dn}'), which is forbidden by {spec_rel}/architecture/system_graph.json"
                )
            else:
                violations.append(
                    f"[SpecUndeclaredImport] {f_rel}:{lineno} (node '{sn}') imports `{target_label}` "
                    f"(node '{dn}'), which is not declared in '{sn}'.depends_on in {spec_rel}/architecture/system_graph.json"
                )

    return violations


def audit_spec_graph_imports_impl(
    repo_root: Path,
    *,
    validate_system_graph_fn: Callable[[Path, Path, str, List[str]], Dict[str, Dict[str, Any]]],
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    strict_undeclared_deps: Optional[bool] = None,
) -> List[str]:
    """Enforce `spec/architecture/system_graph.json` import boundaries against Python AST imports.

    Nodes with `module_globs` map source files under `config.rule0.scan_dirs` to architectural nodes.
    Any Python import from a file owned by node A into a module owned by node B where B is in A's
    `forbidden_deps` fails closed with `[SpecForbiddenImport]` unless annotated with `# rule0-ok:`.
    When `strict_undeclared_deps` (or `config.spec.enforce_declared_depends_on`) is True, any cross-node
    import (`A != B`) where B is not declared in A's `depends_on` (and not already reported as
    `[SpecForbiddenImport]`) also fails closed with `[SpecUndeclaredImport]`.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    eff_strict = cfg.spec.enforce_declared_depends_on if strict_undeclared_deps is None else bool(strict_undeclared_deps)
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="graph_imports")
    except SpecGuardError as exc:
        return [f"[SpecGraphImports] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecGraphImports] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = validate_system_graph_fn(spec_path, root, spec_rel, errors)
    if errors:
        return errors

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in nodes_by_id.items()
        if node.get("module_globs")
    }
    probe_violations = audit_probe_dir_imports_impl(root, config=cfg)
    if not node_globs:
        return probe_violations

    def _matching_nodes(rel_posix: str) -> Set[str]:
        matched: Set[str] = set()
        for nid, globs in node_globs.items():
            if any(match_module_glob(rel_posix, g) for g in globs):
                matched.add(nid)
        return matched

    skip_dirs = set(cfg.rule0.skip_dirs)
    seen: Set[Path] = set()
    py_files: List[Path] = []
    seen_java: Set[Path] = set()
    java_files: List[Path] = []
    seen_rs: Set[Path] = set()
    rs_files: List[Path] = []
    for raw_dir in cfg.rule0.scan_dirs:
        base = (root / raw_dir).resolve()
        if base.is_file() and base.suffix == ".py" and base not in seen:
            seen.add(base)
            py_files.append(base)
        elif base.is_file() and base.suffix.lower() == ".java" and base not in seen_java:
            seen_java.add(base)
            java_files.append(base)
        elif base.is_file() and base.suffix.lower() == ".rs" and base not in seen_rs:
            seen_rs.add(base)
            rs_files.append(base)
        elif base.is_dir():
            for fp in _walk_spec_source_files(base, skip_dirs, (".py",)):
                if fp not in seen:
                    seen.add(fp)
                    py_files.append(fp)
            for fp in _walk_spec_source_files(base, skip_dirs, (".java",)):
                if fp not in seen_java:
                    seen_java.add(fp)
                    java_files.append(fp)
            for fp in _walk_spec_source_files(base, skip_dirs, (".rs",)):
                if fp not in seen_rs:
                    seen_rs.add(fp)
                    rs_files.append(fp)

    source_roots: List[str] = []
    for raw_src_root in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_root = str(raw_src_root or "").replace("\\", "/").strip("/")
        if (
            norm_root
            and norm_root != "."
            and norm_root not in source_roots
            and _is_non_package_source_root(root, norm_root)
        ):
            source_roots.append(norm_root)

    violations: List[str] = []
    for fp in sorted(py_files):
        rel = fp.relative_to(root).as_posix()
        src_nodes = _matching_nodes(rel)
        if not src_nodes:
            continue
        forbidden_targets: Dict[str, Set[str]] = {}
        declared_targets: Dict[str, Set[str]] = {}
        for sn in src_nodes:
            fdeps = set(nodes_by_id[sn].get("forbidden_deps") or ())
            if fdeps:
                forbidden_targets[sn] = fdeps
            declared_targets[sn] = set(nodes_by_id[sn].get("depends_on") or ())
        if not forbidden_targets and not eff_strict:
            continue

        text = fp.read_text(encoding="utf-8-sig", errors="replace")
        lines = text.splitlines()
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError as exc:
            violations.append(f"[SpecGraphImports] SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
            continue

        file_findings: Dict[Tuple[str, int, str, str, str], Tuple[int, bool, str]] = {}
        for node in ast.walk(tree):
            imported_mods: List[Tuple[int, str, bool, bool]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_mods.append((node.lineno, alias.name, False, False))
            elif isinstance(node, ast.ImportFrom):
                lvl = int(getattr(node, "level", 0) or 0)
                is_rel = lvl > 0
                base_mod = (
                    _resolve_relative_import_module(rel, lvl, node.module)
                    if is_rel
                    else (node.module or "")
                )
                if base_mod:
                    imported_mods.append((node.lineno, base_mod, is_rel, False))
                    for alias in node.names:
                        if alias.name != "*":
                            imported_mods.append((node.lineno, f"{base_mod}.{alias.name}", is_rel, True))

            for lineno, mod, is_rel, is_alias in imported_mods:
                line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                if _RULE0_OK_RE.search(line_txt):
                    continue
                dst_nodes: Set[str] = set()
                for cand_rel in _module_to_candidate_relpaths(
                    mod,
                    source_roots=source_roots,
                    repo_root=root,
                    is_relative=is_rel,
                ):
                    dst_nodes.update(_matching_nodes(cand_rel))
                if not dst_nodes:
                    continue
                specificity = mod.count(".")
                for sn in sorted(src_nodes):
                    fdeps = forbidden_targets.get(sn, set())
                    for dn in sorted(dst_nodes & fdeps):
                        key = (rel, lineno, sn, dn, "forbidden")
                        prev = file_findings.get(key)
                        if prev is None or (specificity, is_alias) > (prev[0], prev[1]):
                            file_findings[key] = (specificity, is_alias, mod)
                    if eff_strict:
                        declared = declared_targets.get(sn, set())
                        for dn in sorted(dst_nodes):
                            if dn == sn or dn in fdeps or dn in declared:
                                continue
                            key = (rel, lineno, sn, dn, "undeclared")
                            prev = file_findings.get(key)
                            if prev is None or (specificity, is_alias) > (prev[0], prev[1]):
                                file_findings[key] = (specificity, is_alias, mod)

        for (f_rel, lineno, sn, dn, kind), (_specificity, _is_alias, mod) in sorted(
            file_findings.items(), key=lambda item: (item[0][1], item[0][2], item[0][3], item[0][4])
        ):
            if kind == "forbidden":
                violations.append(
                    f"[SpecForbiddenImport] {f_rel}:{lineno} (node '{sn}') imports `{mod}` "
                    f"(node '{dn}'), which is forbidden by {spec_rel}/architecture/system_graph.json"
                )
            else:
                violations.append(
                    f"[SpecUndeclaredImport] {f_rel}:{lineno} (node '{sn}') imports `{mod}` "
                    f"(node '{dn}'), which is not declared in '{sn}'.depends_on in {spec_rel}/architecture/system_graph.json"
                )

    if java_files:
        violations.extend(
            _audit_java_graph_imports(
                root,
                java_files,
                nodes_by_id=nodes_by_id,
                matching_nodes_fn=_matching_nodes,
                spec_rel=spec_rel,
                eff_strict=eff_strict,
            )
        )

    if rs_files:
        violations.extend(
            audit_rust_graph_imports(
                root,
                rs_files,
                nodes_by_id=nodes_by_id,
                matching_nodes_fn=_matching_nodes,
                spec_rel=spec_rel,
                eff_strict=eff_strict,
            )
        )
    violations.extend(probe_violations)
    return violations


def _matches_raw_ingest_pattern(
    mod_name: str,
    candidate_relpaths: Sequence[str],
    pattern: str,
) -> bool:
    pat = str(pattern or "").strip()
    if not pat:
        return False
    norm_pat = strip_leading_dot_slash(pat)
    if "/" in norm_pat or "*" in norm_pat or norm_pat.endswith(".py"):
        for cand in candidate_relpaths:
            norm_c = strip_leading_dot_slash(cand)
            if norm_c == norm_pat or match_module_glob(norm_c, norm_pat):
                return True
        return False
    if mod_name == pat or mod_name.startswith(pat + "."):
        return True
    pat_path = pat.replace(".", "/")
    for cand in candidate_relpaths:
        norm_c = strip_leading_dot_slash(cand)
        if norm_c in (f"{pat_path}.py", f"{pat_path}/__init__.py") or norm_c.startswith(f"{pat_path}/"):
            return True
    return False


def audit_interface_raw_ingest_imports_impl(
    repo_root: Path,
    *,
    validate_system_graph_fn: Callable[[Path, Path, str, List[str]], Dict[str, Dict[str, Any]]],
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed with `[SpecTierInversionImport]` when `tier: interface` modules import `spec.raw_ingest_modules` (`#39`)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    raw_ingest_pats = tuple(str(p).strip() for p in getattr(cfg.spec, "raw_ingest_modules", ()) if str(p).strip())
    if not raw_ingest_pats:
        return []

    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="TierInversion")
    except SpecGuardError as exc:
        return [f"[SpecTierInversionImport] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecTierInversionImport] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    graph_errors: List[str] = []
    nodes_by_id = validate_system_graph_fn(spec_path, root, spec_rel, graph_errors)
    if graph_errors:
        return graph_errors

    interface_nodes: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in sorted(nodes_by_id.items())
        if str(node.get("tier") or "").strip() == "interface" and node.get("module_globs")
    }
    if not interface_nodes:
        return []

    auth_layers = tuple(
        str(x).strip() for x in getattr(cfg.spec, "authoritative_domain_layers", ()) if str(x).strip()
    )
    auth_hint = ", ".join(auth_layers) if auth_layers else "core/domain/service/runtime"

    skip_dirs = set(cfg.rule0.skip_dirs)
    seen: Set[Path] = set()
    py_files: List[Path] = []
    for raw_dir in cfg.rule0.scan_dirs:
        base = (root / raw_dir).resolve()
        if base.is_file() and base.suffix == ".py" and base not in seen:
            seen.add(base)
            py_files.append(base)
        elif base.is_dir():
            for fp in _walk_spec_source_files(base, skip_dirs, (".py",)):
                if fp not in seen:
                    seen.add(fp)
                    py_files.append(fp)

    source_roots: List[str] = []
    for raw_src_root in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_root = str(raw_src_root or "").replace("\\", "/").strip("/")
        if (
            norm_root
            and norm_root != "."
            and norm_root not in source_roots
            and _is_non_package_source_root(root, norm_root)
        ):
            source_roots.append(norm_root)

    violations: List[str] = []
    for fp in sorted(py_files):
        rel = fp.relative_to(root).as_posix()
        owning_iface = sorted(
            nid for nid, globs in interface_nodes.items() if any(match_module_glob(rel, g) for g in globs)
        )
        if not owning_iface:
            continue

        text = fp.read_text(encoding="utf-8-sig", errors="replace")
        lines = text.splitlines()
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError as exc:
            violations.append(f"[SpecTierInversionImport] SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
            continue

        recorded: Set[Tuple[int, str, str]] = set()
        for node in ast.walk(tree):
            imported_mods: List[Tuple[int, str, bool]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_mods.append((node.lineno, alias.name, False))
            elif isinstance(node, ast.ImportFrom):
                lvl = int(getattr(node, "level", 0) or 0)
                is_rel = lvl > 0
                base_mod = (
                    _resolve_relative_import_module(rel, lvl, node.module) if is_rel else (node.module or "")
                )
                if base_mod:
                    imported_mods.append((node.lineno, base_mod, is_rel))
                    for alias in node.names:
                        if alias.name != "*":
                            imported_mods.append((node.lineno, f"{base_mod}.{alias.name}", is_rel))

            for lineno, mod, is_rel in imported_mods:
                line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                if _RULE0_OK_RE.search(line_txt):
                    continue
                cand_rels = _module_to_candidate_relpaths(
                    mod,
                    source_roots=source_roots,
                    repo_root=root,
                    is_relative=is_rel,
                )
                for pat in raw_ingest_pats:
                    if _matches_raw_ingest_pattern(mod, cand_rels, pat):
                        for nid in owning_iface:
                            sig = (lineno, nid, pat)
                            if sig in recorded:
                                continue
                            recorded.add(sig)
                            violations.append(
                                f"[SpecTierInversionImport] {rel}:{lineno} (tier='interface' node {nid!r}) "
                                f"directly imports raw-ingest module `{mod}` (matches {pat!r}); "
                                f"Presentation-as-Projection requires consuming an authoritative non-interface "
                                f"layer ({auth_hint}) instead of bypassing logic to parse raw feeds."
                            )
    return violations


def audit_spec_module_coverage_impl(
    repo_root: Path,
    *,
    validate_system_graph_fn: Callable[[Path, Path, str, List[str]], Dict[str, Dict[str, Any]]],
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    check_ambiguous: Optional[bool] = None,
) -> List[str]:
    """Fail closed when source modules under `rule0.strict_src_dirs` lack `system_graph.json` ownership.

    Every source file matching `spec.source_extensions` (default `[".py"]`) under
    `config.rule0.strict_src_dirs` (excluding `spec.module_coverage_ignore_globs`) must match
    at least one node's `module_globs` in `spec/architecture/system_graph.json`.
    When `check_ambiguous` (or `config.spec.enforce_unique_module_ownership`) is True, modules matching
    more than one node also fail closed with `[SpecAmbiguousModuleOwnership]`.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="module_coverage")
    except SpecGuardError as exc:
        return [f"[SpecModuleCoverage] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecModuleCoverage] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = validate_system_graph_fn(spec_path, root, spec_rel, errors)
    if errors:
        return errors

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(nodes_by_id[nid].get("module_globs") or ())
        for nid in sorted(nodes_by_id)
        if nodes_by_id[nid].get("module_globs")
    }

    skip_dirs = set(cfg.rule0.skip_dirs)
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    seen: Set[Path] = set()
    source_files: List[Tuple[str, Path]] = []
    for raw_dir in cfg.rule0.strict_src_dirs:
        base = (root / raw_dir).resolve()
        candidates: List[Path] = []
        if base.is_file() and base.suffix.lower() in source_exts:
            candidates.append(base)
        elif base.is_dir():
            candidates.extend(_walk_spec_source_files(base, skip_dirs, cfg.spec.source_extensions))
        for fp in candidates:
            if fp in seen:
                continue
            try:
                rel = fp.relative_to(root).as_posix()
            except ValueError:
                errors.append(f"[SpecModuleCoverage] Source file escapes repo_root: {fp}")
                continue
            seen.add(fp)
            source_files.append((rel, fp))

    if errors:
        return errors

    ignore_globs = cfg.spec.module_coverage_ignore_globs
    probe_prefixes = tuple(
        strip_leading_dot_slash(str(p).strip()).rstrip("/")
        for p in getattr(cfg.spec, "probe_dirs", ())
        if str(p).strip()
    )
    eff_check_ambiguous = (
        cfg.spec.enforce_unique_module_ownership if check_ambiguous is None else bool(check_ambiguous)
    )

    violations: List[str] = []
    for rel, _fp in sorted(source_files, key=lambda item: item[0]):
        if any(rel == pfx or rel.startswith(pfx + "/") for pfx in probe_prefixes):
            continue
        if any(match_module_glob(rel, pat) for pat in ignore_globs):
            continue
        matched_nodes = sorted(
            nid for nid, globs in node_globs.items() if any(match_module_glob(rel, g) for g in globs)
        )
        if not matched_nodes:
            violations.append(
                f"[SpecModuleCoverage] {rel} matches 0 nodes in {spec_rel}/architecture/system_graph.json "
                "(register in a node's module_globs or exclude via spec.module_coverage_ignore_globs)"
            )
        elif eff_check_ambiguous and len(matched_nodes) > 1:
            violations.append(
                f"[SpecAmbiguousModuleOwnership] {rel} matches {len(matched_nodes)} nodes in "
                f"{spec_rel}/architecture/system_graph.json: {matched_nodes}"
            )

    return violations


def _compact_node_summary(node: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "id": node["id"],
        "name": node["name"],
        "tier": node["tier"],
        "purpose": node["purpose"],
    }
    if node.get("module_globs"):
        out["module_globs"] = list(node["module_globs"])
    return out


def _resolve_context_target_path(raw_target: str, root: Path) -> str:
    """Resolve a target path strictly inside ``root`` without requiring it to exist on disk."""
    if "\x00" in raw_target:
        raise SpecGuardError(f"Target {raw_target!r} contains NUL byte")
    cand = Path(raw_target)
    if cand.is_absolute() or (len(raw_target) >= 2 and raw_target[1] == ":"):
        resolved = cand.resolve()
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError as exc:
            raise SpecGuardError(f"Target {raw_target!r} escapes repo_root") from exc
    resolved = resolve_inside_root(raw_target, root, field="context_for", source="ContextQuery")
    return resolved.relative_to(root).as_posix()




from sdid._spec_context_surfaces import (
    extract_contract_surfaces as _extract_contract_surfaces_impl,
    extract_polyglot_parity_mirrors as _extract_polyglot_parity_mirrors,
    render_context_surfaces_and_mirrors_markdown as _render_context_surfaces_and_mirrors_markdown,
)


def build_spec_context_from_validated(
    root: Path,
    targets: Sequence[str],
    validated: Mapping[str, Any],
    *,
    include_bodies: bool = False,
) -> Dict[str, Any]:
    """Slice a validated spec mapping into the minimal subgraph for ``targets``."""
    if not validated["ok"]:
        return {
            "ok": False,
            "errors": validated["errors"],
            "spec_dir": validated["spec_dir"],
        }

    nodes = validated["nodes"]
    caps = validated["capabilities"]
    decs = validated["decisions"]
    hazards = validated.get("hazards") or {}
    schemas = validated["schemas"]
    contracts = set(validated["contracts"])

    caps_by_path = {c["path"]: cid for cid, c in caps.items()}
    decs_by_path = {d["path"]: did for did, d in decs.items()}
    hazards_by_path = {h["path"]: hid for hid, h in hazards.items()}

    matched_node_ids: Set[str] = set()
    matched_cap_ids: Set[str] = set()
    matched_dec_ids: Set[str] = set()
    matched_haz_ids: Set[str] = set()
    resolved_targets: List[Dict[str, Any]] = []
    errors: List[str] = []

    for raw_target in targets:
        target = str(raw_target).strip()
        if not target:
            errors.append("[ContextQuery] Empty --context-for target")
            continue

        if target in nodes:
            matched_node_ids.add(target)
            matched_cap_ids.update(nodes[target]["capabilities"])
            resolved_targets.append({"target": target, "matched_by": "node_id", "matches": [target]})
            continue
        if target in caps:
            matched_cap_ids.add(target)
            matched_node_ids.add(caps[target]["owner_node"])
            resolved_targets.append({"target": target, "matched_by": "capability_id", "matches": [target]})
            continue
        if target in decs:
            matched_dec_ids.add(target)
            for cid in decs[target]["capabilities"]:
                matched_cap_ids.add(cid)
                if cid in caps:
                    matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "matched_by": "decision_id", "matches": [target]})
            continue
        if target in hazards:
            matched_haz_ids.add(target)
            matched_node_ids.update(hazards[target]["affected_nodes"])
            matched_cap_ids.update(hazards[target]["capabilities"])
            matched_dec_ids.update(hazards[target]["mitigated_by_decisions"])
            resolved_targets.append({"target": target, "matched_by": "hazard_id", "matches": [target]})
            continue

        try:
            rel_posix = _resolve_context_target_path(target, root)
        except SpecGuardError as exc:
            errors.append(f"[ContextQuery] {exc}")
            continue

        path_matched = False
        glob_hits = sorted(
            nid
            for nid, node in nodes.items()
            if any(match_module_glob(rel_posix, g) for g in (node.get("module_globs") or ()))
        )
        if glob_hits:
            path_matched = True
            for nid in glob_hits:
                matched_node_ids.add(nid)
                matched_cap_ids.update(nodes[nid]["capabilities"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "module_glob", "matches": glob_hits})

        if rel_posix in caps_by_path:
            path_matched = True
            cid = caps_by_path[rel_posix]
            matched_cap_ids.add(cid)
            matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "capability_path", "matches": [cid]})

        if rel_posix in decs_by_path:
            path_matched = True
            did = decs_by_path[rel_posix]
            matched_dec_ids.add(did)
            for cid in decs[did]["capabilities"]:
                matched_cap_ids.add(cid)
                if cid in caps:
                    matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "decision_path", "matches": [did]})

        if rel_posix in hazards_by_path:
            path_matched = True
            hid = hazards_by_path[rel_posix]
            matched_haz_ids.add(hid)
            matched_node_ids.update(hazards[hid]["affected_nodes"])
            matched_cap_ids.update(hazards[hid]["capabilities"])
            matched_dec_ids.update(hazards[hid]["mitigated_by_decisions"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "hazard_path", "matches": [hid]})

        if rel_posix in schemas:
            path_matched = True
            ref_caps = sorted(cid for cid, cap in caps.items() if rel_posix in cap["schemas"])
            for cid in ref_caps:
                matched_cap_ids.add(cid)
                matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "schema_path", "matches": ref_caps})

        if rel_posix in contracts:
            path_matched = True
            ref_caps = sorted(cid for cid, cap in caps.items() if rel_posix in cap["contracts"])
            for cid in ref_caps:
                matched_cap_ids.add(cid)
                matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "contract_path", "matches": ref_caps})

        if not path_matched:
            errors.append(
                f"[ContextQuery] Target {raw_target!r} matched 0 nodes, capabilities, decisions, "
                f"hazards, schemas, or contracts in {validated['spec_dir']}"
            )

    if errors:
        return {"ok": False, "errors": errors, "spec_dir": validated["spec_dir"], "targets": resolved_targets}

    # Expand decisions, schemas, and contracts strictly from the matched capabilities
    matched_schema_paths: Set[str] = set()
    matched_contract_paths: Set[str] = set()
    for cid in sorted(matched_cap_ids):
        cap = caps.get(cid)
        if not cap:
            continue
        matched_dec_ids.update(cap["decisions"])
        matched_dec_ids.update(cap.get("retired_decisions") or ())
        matched_schema_paths.update(cap["schemas"])
        matched_contract_paths.update(cap["contracts"])
    # Option B (#73): retired (rejected/superseded) decisions declaring capabilities: [...]
    # stay wired into --context-for so their anti_specs remain visible even when omitted from active CAP.decisions.
    for did, dec in decs.items():
        if str(dec.get("status") or "").strip() in ("rejected", "superseded"):
            if set(dec.get("capabilities") or ()) & matched_cap_ids:
                matched_dec_ids.add(did)

    # Automatically inject all hazards linked to matched nodes or capabilities
    for hid, haz in hazards.items():
        if (set(haz["affected_nodes"]) & matched_node_ids) or (set(haz["capabilities"]) & matched_cap_ids):
            matched_haz_ids.add(hid)
    for hid in sorted(matched_haz_ids):
        if hid in hazards:
            matched_contract_paths.update(hazards[hid]["mitigating_contracts"])

    # Also keep directly queried schema/contract paths even if unreferenced by any capability
    for entry in resolved_targets:
        if entry["matched_by"] == "schema_path":
            matched_schema_paths.add(entry["normalized"])
        elif entry["matched_by"] == "contract_path":
            matched_contract_paths.add(entry["normalized"])

    # Neighbor topology around matched nodes
    depends_on_ids: Set[str] = set()
    dependent_ids: Set[str] = set()
    forbidden_ids: Set[str] = set()
    forbidden_by_ids: Set[str] = set()

    for nid in matched_node_ids:
        node = nodes[nid]
        depends_on_ids.update(dep for dep in node["depends_on"] if dep not in matched_node_ids)
        forbidden_ids.update(fdep for fdep in node["forbidden_deps"] if fdep in nodes)
    for other_id, other_node in nodes.items():
        if other_id not in matched_node_ids and any(dep in matched_node_ids for dep in other_node["depends_on"]):
            dependent_ids.add(other_id)
        if any(fdep in matched_node_ids for fdep in other_node["forbidden_deps"]):
            forbidden_by_ids.add(other_id)

    cap_list: List[Dict[str, Any]] = []
    for cid in sorted(matched_cap_ids):
        if cid not in caps:
            continue
        c_copy = dict(caps[cid])
        if include_bodies:
            c_path = resolve_inside_root(c_copy["path"], root, field="capability_path", source="ContextQuery")
            c_copy["body"] = parse_yaml_subset_frontmatter(
                c_path.read_text(encoding="utf-8"), source=c_copy["path"]
            ).body.strip()
        cap_list.append(c_copy)

    dec_list: List[Dict[str, Any]] = []
    for did in sorted(matched_dec_ids):
        if did not in decs:
            continue
        d_copy = dict(decs[did])
        if include_bodies:
            d_path = resolve_inside_root(d_copy["path"], root, field="decision_path", source="ContextQuery")
            d_copy["body"] = parse_yaml_subset_frontmatter(
                d_path.read_text(encoding="utf-8"),
                source=d_copy["path"],
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
            ).body.strip()
        dec_list.append(d_copy)

    anti_specs: List[Dict[str, str]] = []
    for d_item in dec_list:
        for anti in d_item["anti_specs"]:
            anti_specs.append({"decision_id": d_item["id"], "status": d_item["status"], "anti_spec": anti})
    anti_specs.sort(key=lambda item: (item["decision_id"], item["anti_spec"]))

    pending_slice = [dict(item) for item in (validated.get("pending_decisions") or ()) if item["decision_id"] in matched_dec_ids]

    def _attach_body(copy_obj: Dict[str, Any], field_name: str) -> Dict[str, Any]:
        if include_bodies:
            p = resolve_inside_root(copy_obj["path"], root, field=field_name, source="ContextQuery")
            copy_obj["body"] = parse_yaml_subset_frontmatter(
                p.read_text(encoding="utf-8"),
                source=copy_obj["path"],
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS if field_name == "hazard_path" else (),
            ).body.strip()
        return copy_obj

    haz_list = [
        _attach_body(dict(hazards[hid]), "hazard_path")
        for hid in sorted(
            matched_haz_ids,
            key=lambda h: (HAZARD_SEVERITY_ORDER.get(hazards[h]["severity"], 99), h) if h in hazards else (99, h),
        )
        if hid in hazards
    ]

    evals_map = validated.get("evals") or {}
    matched_eval_ids: Set[str] = set()
    for d_item in dec_list:
        eref = d_item.get("eval_ref")
        if isinstance(eref, str) and eref in evals_map:
            matched_eval_ids.add(eref)
    for eid, ev in evals_map.items():
        if set(ev.get("decisions") or ()) & matched_dec_ids:
            matched_eval_ids.add(eid)
    eval_list = [_attach_body(dict(evals_map[eid]), "eval_path") for eid in sorted(matched_eval_ids)]

    # Surface governed & implicit cross-node contract blast radius + contract anti-specs (CAP-005)
    blast_map = validated.get("contract_blast_radius") or {}
    contract_details: List[Dict[str, Any]] = []
    for c_rel, br in sorted(blast_map.items()):
        ref_nodes = set(br.get("referencing_nodes") or ())
        if c_rel in matched_contract_paths or (ref_nodes & matched_node_ids):
            matched_contract_paths.add(c_rel)
            contract_details.append(dict(br))
            for cas in br.get("anti_specs") or ():
                anti_specs.append({"decision_id": br.get("id", c_rel), "anti_spec": str(cas)})

    matched_node_objs = [dict(nodes[nid]) for nid in sorted(matched_node_ids)]
    contract_surfaces = _extract_contract_surfaces_impl(
        root,
        sorted(matched_contract_paths),
        sorted(matched_schema_paths),
        resolve_inside_root_fn=resolve_inside_root,
    )
    parity_mirrors = _extract_polyglot_parity_mirrors(matched_node_objs)

    ctx_payload: Dict[str, Any] = {
        "ok": True, "errors": [], "spec_dir": validated["spec_dir"], "targets": resolved_targets,
        "nodes": matched_node_objs,
        "neighbors": {
            "depends_on": [_compact_node_summary(nodes[nid]) for nid in sorted(depends_on_ids)],
            "dependent_nodes": [_compact_node_summary(nodes[nid]) for nid in sorted(dependent_ids)],
            "forbidden_deps": [_compact_node_summary(nodes[nid]) for nid in sorted(forbidden_ids)],
            "forbidden_by": [_compact_node_summary(nodes[nid]) for nid in sorted(forbidden_by_ids)],
        },
        "capabilities": cap_list, "decisions": dec_list, "hazards": haz_list,
        "schemas": [dict(schemas[sp]) for sp in sorted(matched_schema_paths) if sp in schemas],
        "contracts": sorted(matched_contract_paths), "anti_specs": anti_specs, "pending_decisions": pending_slice,
    }
    if eval_list:
        ctx_payload["evals"] = eval_list
    if contract_details:
        ctx_payload["contract_blast_radius"] = contract_details
    if contract_surfaces:
        ctx_payload["contract_surfaces"] = contract_surfaces
    if parity_mirrors:
        ctx_payload["parity_mirrors"] = parity_mirrors
    inherited_bases = build_inherited_context_entries(validated)
    if inherited_bases:
        ctx_payload["inherited_bases"] = inherited_bases
    spec_root = root / str(validated.get("spec_dir") or "spec")
    pat_errs: List[str] = []
    pat_catalog = load_pattern_catalog(spec_root, root, str(validated.get("spec_dir") or "spec"), pat_errs)
    gov_by_path = {
        str(gc.get("path") or ""): gc
        for gc in (validated.get("governed_contracts") or {}).values()
        if isinstance(gc, Mapping) and gc.get("path")
    }
    matched_patterns, matched_bases = match_patterns_for_context(
        root,
        resolved_targets=resolved_targets,
        matched_nodes=matched_node_objs,
        governed_contracts=gov_by_path,
        matched_contract_paths=sorted(matched_contract_paths),
        catalog=pat_catalog,
        canonical_bases=validated.get("canonical_bases") or (),
    )
    if matched_bases:
        ctx_payload["canonical_bases"] = matched_bases
    if matched_patterns:
        ctx_payload["design_patterns"] = matched_patterns
    if any(n.get("pattern_archetypes") for n in matched_node_objs):
        ctx_payload["pattern_commitment_hint"] = (
            "New DEC-* / CONTRACT-* docs targeting archetype-tagged nodes should declare "
            "`design_pattern` and `rejected_antipattern` in YAML frontmatter."
        )
    return ctx_payload


def _render_context_markdown_pass(
    ctx: Mapping[str, Any],
    *,
    compact_decisions: bool = False,
    trim_non_invariants: bool = False,
) -> str:
    """Render one pass of `render_context_markdown` with optional decision/metadata compaction."""
    target_labels = ", ".join(t["target"] for t in ctx.get("targets", ()))
    lines: List[str] = [f"# SDID Context Slice ({target_labels})", ""]

    nodes = list(ctx.get("nodes") or ())
    neighbors = ctx.get("neighbors") or {}
    lines.append("## Nodes")
    if not nodes:
        lines.append("- None")
    for node in nodes:
        globs = ", ".join(node.get("module_globs") or ()) or "-"
        track_suffix = f", `track={node['development_track']}`" if node.get("development_track") else ""
        if trim_non_invariants:
            lines.append(f"- `{node['id']}` (`{node['tier']}`{track_suffix}) — {node['purpose']}")
        else:
            lines.append(f"- `{node['id']}` (`{node['tier']}`{track_suffix}) — {node['purpose']} (globs: `{globs}`)")

    for label, key in (
        ("Depends On", "depends_on"),
        ("Dependent Nodes", "dependent_nodes"),
        ("Forbidden Deps (Do Not Import)", "forbidden_deps"),
        ("Forbidden By", "forbidden_by"),
    ):
        items = list(neighbors.get(key) or ())
        if items:
            if trim_non_invariants and key != "forbidden_deps":
                formatted = ", ".join(f"`{it['id']}`" for it in items)
            else:
                formatted = ", ".join(
                    f"`{it['id']}`" + (f" (`{', '.join(it['module_globs'])}`)" if it.get("module_globs") else "")
                    for it in items
                )
            lines.append(f"- **{label}:** {formatted}")

    lines.extend(["", "## Capabilities"])
    caps = list(ctx.get("capabilities") or ())
    if not caps:
        lines.append("- None")
    for cap in caps:
        lines.append(
            f"- `{cap['id']}` (`{cap['status']}`) — {cap['title']} (`{cap['path']}`)"
        )
        if not trim_non_invariants:
            if cap.get("schemas"):
                lines.append(f"  - schemas: {', '.join(f'`{s}`' for s in cap['schemas'])}")
            if cap.get("contracts"):
                lines.append(f"  - contracts: {', '.join(f'`{c}`' for c in cap['contracts'])}")
            if cap.get("body"):
                lines.extend(["", cap["body"], ""])

    lines.extend(["", "## Decisions"])
    decs = list(ctx.get("decisions") or ())
    if not decs:
        lines.append("- None")
    compacted_dec_count = 0
    for dec in decs:
        status = str(dec.get("status") or "")
        is_locked_or_closed = status in ("accepted", "superseded", "rejected")
        if compact_decisions and is_locked_or_closed:
            compacted_dec_count += 1
            sc_badge = (
                f" [sim_coverage: `{dec['sim_coverage']['mode']}`]"
                if isinstance(dec.get("sim_coverage"), Mapping) and dec["sim_coverage"].get("mode")
                else ""
            )
            lines.append(f"- `{dec['id']}` (`{status}`) — {dec['title']} (`{dec['path']}`){sc_badge}")
            continue
        lines.append(f"- `{dec['id']}` (`{status}`) — {dec['title']} (`{dec['path']}`)")
        if not trim_non_invariants:
            lines.extend(render_decision_metadata_context_lines(dec))
            if dec.get("reopen_triggers"):
                lines.append(f"  - reopen_triggers: {'; '.join(dec['reopen_triggers'])}")
            if dec.get("evidence_refs"):
                lines.append(f"  - evidence_refs: {', '.join(dec['evidence_refs'])}")
            if dec.get("body"):
                lines.extend(["", dec["body"], ""])
        elif dec.get("reopen_triggers"):
            lines.append(f"  - reopen_triggers: {'; '.join(dec['reopen_triggers'][:2])}")

    lines.extend(["", "## Anti-Specs (Do Not Rebuild)"])
    antis = list(ctx.get("anti_specs") or ())
    if not antis:
        lines.append("- None")
    for anti in antis:
        a_status = str(anti.get("status") or "active")
        lines.append(f"- `{anti['decision_id']}` (`{a_status}`): {anti['anti_spec']}")

    lines.extend(["", "## Pending Decisions & Open Questions"])
    pend = list(ctx.get("pending_decisions") or ())
    if not pend:
        lines.append("- None")
    for item in pend:
        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
        lines.append(
            f"- `{item['decision_id']}` ({item['kind']}:{item['item_id']}) "
            f"[blocking_for={item['blocking_for']}] {item['summary']} "
            f"| default_in_code: {item['default_in_code']} "
            f"| options: {'; '.join(item['options'])}{ti}"
        )

    hazards = list(ctx.get("hazards") or ())
    if hazards:
        lines.extend(["", "## Hazards (FMEA — Do Not Reintroduce)"])
        for haz in hazards:
            lines.append(
                f"- `{haz['id']}` (`{haz['severity']}`, `{haz['status']}`) — {haz['title']} (`{haz['path']}`)"
            )
            if haz.get("mitigated_by_decisions"):
                lines.append(f"  - mitigated_by_decisions: {', '.join(haz['mitigated_by_decisions'])}")
            if haz.get("verification_tests"):
                lines.append(f"  - verification_tests: {', '.join(haz['verification_tests'])}")
            if haz.get("negative_verification_tests"):
                lines.append(f"  - negative_verification_tests: {', '.join(haz['negative_verification_tests'])}")
            if isinstance(haz.get("sim_coverage"), Mapping):
                lines.append(format_sim_coverage_context_line(haz["sim_coverage"]))
            if haz.get("reopen_triggers"):
                lines.append(f"  - reopen_triggers: {'; '.join(haz['reopen_triggers'])}")
            if haz.get("tracking_issues"):
                lines.append(f"  - tracking_issues: {', '.join(haz['tracking_issues'])}")
            if haz.get("body") and not trim_non_invariants:
                lines.extend(["", haz["body"], ""])

    evals = list(ctx.get("evals") or ())
    if evals:
        lines.extend(["", "## Governed Evaluation Contracts (EVAL-*)"])
        for ev in evals:
            lines.append(
                f"- `{ev['id']}` (`suite={ev['eval_suite']}`, `kind={ev['eval_kind']}`, `grounding={ev['grounding']}`) "
                f"— {ev['title']} (`{ev['path']}`)"
            )
            if not trim_non_invariants:
                if ev.get("valid_for"):
                    lines.append(f"  - valid_for: {', '.join(ev['valid_for'])}")
                if ev.get("invalid_for"):
                    lines.append(f"  - invalid_for: {', '.join(ev['invalid_for'])}")
                if ev.get("hard_case_slices"):
                    lines.append(f"  - hard_case_slices: {', '.join(ev['hard_case_slices'])}")
            if ev.get("anti_specs"):
                lines.append(f"  - anti_specs: {'; '.join(ev['anti_specs'])}")

    schemas = list(ctx.get("schemas") or ())
    contracts = list(ctx.get("contracts") or ())
    if schemas or contracts:
        lines.extend(["", "## Schemas & Contracts"])
        for sch in schemas:
            lines.append(f"- Schema `{sch['path']}` ({sch['title']}, `{sch['type']}`)")
        br_by_path = {item["path"]: item for item in (ctx.get("contract_blast_radius") or ()) if isinstance(item, dict) and item.get("path")}
        for ctr in contracts:
            br = br_by_path.get(ctr)
            if br and br.get("governed"):
                cons = ", ".join(br.get("consumer_nodes") or ()) or "none"
                forb = ", ".join(br.get("forbidden_consumers") or ())
                forb_txt = f"; forbidden_consumers=[{forb}]" if forb else ""
                lines.append(
                    f"- Contract `{ctr}` (v{br.get('version')}, producer=`{br.get('producer_node')}`, consumers=[{cons}]{forb_txt})"
                )
            elif br and br.get("is_cross_node"):
                refs = ", ".join(br.get("referencing_nodes") or ())
                lines.append(f"- Contract `{ctr}` (implicit cross-node blast radius: [{refs}])")
            else:
                lines.append(f"- Contract `{ctr}`")

    lines.extend(_render_context_surfaces_and_mirrors_markdown(ctx, trim_non_invariants=trim_non_invariants))
    lines.extend(render_inherited_context_markdown(ctx.get("inherited_bases") or ()))
    lines.extend(render_patterns_and_bases_context_markdown(ctx, trim_non_invariants=trim_non_invariants))

    if compact_decisions or trim_non_invariants:
        lines.extend(
            [
                "",
                f"> Compact context slice ({compacted_dec_count} settled decision(s) summarized to 1-line pointers; "
                "hazards, anti-specs, pending decisions, forbidden_deps, and contracts pinned verbatim). "
                "Open individual `DEC-*` files or re-run without `--compact`/`--budget-bytes` for full details.",
            ]
        )

    return "\n".join(lines)


def render_context_markdown(
    ctx: Mapping[str, Any],
    *,
    compact: bool = False,
    budget_bytes: Optional[int] = None,
) -> str:
    """Render a compact, agent-friendly Markdown summary of a `query_spec_context()` slice."""
    if budget_bytes is not None:
        if isinstance(budget_bytes, bool) or not isinstance(budget_bytes, int) or budget_bytes < 1024:
            raise SpecGuardError(f"--budget-bytes must be an integer >= 1024, got {budget_bytes!r}")

    rendered = _render_context_markdown_pass(ctx, compact_decisions=bool(compact), trim_non_invariants=False)
    if budget_bytes is None or len(rendered.encode("utf-8")) <= budget_bytes:
        return rendered

    rendered = _render_context_markdown_pass(ctx, compact_decisions=True, trim_non_invariants=False)
    if len(rendered.encode("utf-8")) <= budget_bytes:
        return rendered

    return _render_context_markdown_pass(ctx, compact_decisions=True, trim_non_invariants=True)



def audit_unmapped_source_roots_impl(
    repo_root: Path,
    *,
    validate_system_graph_fn: Callable[[Path, Path, str, List[str]], Dict[str, Dict[str, Any]]],
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed when top-level polyglot source roots carry unmapped non-Python source files.

    Detects top-level directories containing a recognized project manifest (`Cargo.toml`, `go.mod`,
    `package.json`, `pom.xml`, `build.gradle`, `pyproject.toml`, `CMakeLists.txt`, etc.) AND source
    files (`.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, `.go`, `.java`, `.cpp`, `.c`, `.h`, `.hpp`, etc.)
    not covered by `spec.source_extensions`, any node's `module_globs` in `system_graph.json`, or
    `spec.module_coverage_ignore_globs`.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="polyglot_roots")
    except SpecGuardError as exc:
        return [f"[SpecUnmappedSourceRoot] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecUnmappedSourceRoot] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = validate_system_graph_fn(spec_path, root, spec_rel, errors)
    if errors:
        return errors

    all_node_globs: Tuple[str, ...] = tuple(
        g
        for nid in sorted(nodes_by_id)
        for g in (nodes_by_id[nid].get("module_globs") or ())
    )
    configured_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    polyglot_ext_set = {ext.lower() for ext in POLYGLOT_SOURCE_EXTENSIONS}
    walk_skip_dirs = set(cfg.rule0.skip_dirs) | set(_POLYGLOT_BUILD_SKIP_DIRS)

    skip_top_dirs: Set[str] = set(_DEFAULT_NON_CODE_TOP_DIRS) | set(cfg.rule0.skip_dirs)
    skip_top_dirs.add(spec_rel.split("/", 1)[0])
    for td in cfg.test_audit.test_dirs:
        top = str(td or "").replace("\\", "/").strip("/").split("/", 1)[0]
        if top:
            skip_top_dirs.add(top)
    if cfg.spec.hazards_dir:
        haz_top = str(cfg.spec.hazards_dir).replace("\\", "/").strip("/").split("/", 1)[0]
        if haz_top:
            skip_top_dirs.add(haz_top)
    for pd in getattr(cfg.spec, "probe_dirs", ()):
        p_top = str(pd or "").replace("\\", "/").strip("/").split("/", 1)[0]
        if p_top:
            skip_top_dirs.add(p_top)

    def _scan_unmapped_in_dir(scan_dir: Path, *, prune_dirs: frozenset[Path] | Set[Path] = frozenset()) -> Tuple[List[str], List[str]]:
        unmapped_files: List[str] = []
        unmapped_exts: Set[str] = set()
        for dirpath, dirnames, filenames in os.walk(scan_dir, followlinks=False):
            cur = Path(dirpath)
            dirnames[:] = sorted(
                d
                for d in dirnames
                if not d.startswith(".")
                and d not in walk_skip_dirs
                and not (cur == root and d in skip_top_dirs)
                and (cur / d) not in prune_dirs
                and not (cur / d).is_symlink()
            )
            for fn in sorted(filenames):
                ext = Path(fn).suffix.lower()
                if ext not in polyglot_ext_set or ext in configured_exts:
                    continue
                cand = cur / fn
                if cand.is_symlink():
                    continue
                rel = cand.relative_to(root).as_posix()
                if any(match_module_glob(rel, pat) for pat in ignore_globs):
                    continue
                if any(match_module_glob(rel, g) for g in all_node_globs):
                    continue
                unmapped_files.append(rel)
                unmapped_exts.add(ext)
        return unmapped_files, sorted(unmapped_exts)

    def _format_root_violation(scope_label: str, manifests: Sequence[str], unmapped: Sequence[str], exts: Sequence[str]) -> str:
        return (
            f"[SpecUnmappedSourceRoot] {scope_label} "
            f"(manifest(s): {', '.join(manifests)}) contains {len(unmapped)} unmapped source file(s) "
            f"with extension(s) {list(exts)} (e.g. {unmapped[0]}) not covered by "
            f"spec.source_extensions, {spec_rel}/architecture/system_graph.json module_globs, "
            "or spec.module_coverage_ignore_globs"
        )

    violations: List[str] = []
    claimed_subroots: Set[Path] = set()
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir() or entry.is_symlink():
            continue
        dir_name = entry.name
        if dir_name.startswith(".") or dir_name in skip_top_dirs or dir_name in walk_skip_dirs:
            continue
        manifests = [m for m in POLYGLOT_PROJECT_MANIFESTS if (entry / m).is_file()]
        if manifests:
            claimed_subroots.add(entry)
            unmapped_files, sorted_exts = _scan_unmapped_in_dir(entry)
            if unmapped_files:
                violations.append(_format_root_violation(f"Top-level directory '{dir_name}/'", manifests, unmapped_files, sorted_exts))
            continue

        for sub_entry in sorted(entry.iterdir(), key=lambda p: p.name):
            if not sub_entry.is_dir() or sub_entry.is_symlink():
                continue
            sub_name = sub_entry.name
            if sub_name.startswith(".") or sub_name in walk_skip_dirs:
                continue
            sub_manifests = [m for m in POLYGLOT_PROJECT_MANIFESTS if (sub_entry / m).is_file()]
            if not sub_manifests:
                continue
            claimed_subroots.add(sub_entry)
            unmapped_files, sorted_exts = _scan_unmapped_in_dir(sub_entry)
            if unmapped_files:
                violations.append(
                    _format_root_violation(f"Workspace directory '{dir_name}/{sub_name}/'", sub_manifests, unmapped_files, sorted_exts)
                )

    root_manifests = [m for m in POLYGLOT_PROJECT_MANIFESTS if (root / m).is_file()]
    if root_manifests:
        unmapped_root_files, root_exts = _scan_unmapped_in_dir(root, prune_dirs=claimed_subroots)
        if unmapped_root_files:
            violations.append(_format_root_violation("Repository root './'", root_manifests, unmapped_root_files, root_exts))

    return violations


def _clamp_cell(text: str, limit: int) -> str:
    cleaned = md_cell(text)
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(1, limit - 3)].rstrip() + "..."


def _render_compact_spec_index(
    *,
    nodes: Sequence[Mapping[str, Any]],
    schemas: Sequence[Mapping[str, Any]],
    capabilities: Sequence[Mapping[str, Any]],
    decisions: Sequence[Mapping[str, Any]],
    contracts: Sequence[str],
    anti_specs: Sequence[Mapping[str, Any]],
    pending_decisions: Sequence[Mapping[str, Any]],
    hazards_list: Sequence[Mapping[str, Any]],
    evals_list: Sequence[Mapping[str, Any]],
    coverage: Mapping[str, Any],
    has_any_track: bool,
    full_bytes: int,
    index_max_bytes: int,
) -> str:
    """Render a compact, strictly byte-bounded (`<= index_max_bytes`) `SPEC_INDEX.md` (`#50`)."""
    dec_by_status: Dict[str, int] = {}
    for dec in decisions:
        st = str(dec.get("status") or "unknown")
        dec_by_status[st] = dec_by_status.get(st, 0) + 1
    dec_breakdown = ", ".join(f"{k}={dec_by_status[k]}" for k in sorted(dec_by_status)) or "none"

    header_lines: List[str] = [
        "# Clean-Room Specification Index (Compact)",
        "",
        "> Deterministic compiled index generated by `sdid spec --compile-index`. Do not edit by hand.",
        "> **Agent workflow:** Use `sdid spec --search \"<query>\"` for topic discovery (do not grep across `spec/`). Before editing any file or node, run `sdid spec --context-for <path_or_id>`.",
        f"> Compact mode active (full index={full_bytes:,} B > cap={index_max_bytes:,} B). Full machine-readable registries live in `spec_graph.json`.",
        "",
        "## Corpus Summary & Query Entrypoints",
        "",
        "| Registry | Count | Query Command |",
        "| :--- | ---: | :--- |",
        f"| System Nodes | {len(nodes)} | `sdid spec --context-for <node_id>` |",
        f"| Capabilities (`CAP-*`) | {len(capabilities)} | `sdid spec --search \"<topic>\" --search-kind CAP` |",
        f"| Decisions (`DEC-*`) | {len(decisions)} ({md_cell(dec_breakdown)}) | `sdid spec --search \"<topic>\" --search-kind DEC` |",
        f"| Anti-Specs (Do Not Rebuild) | {len(anti_specs)} | `sdid spec --search \"<topic>\" --search-kind ANTI` |",
        f"| Pending Decisions / Open Questions | {len(pending_decisions)} | `sdid spec --pending-decisions` |",
        f"| Hazards / FMEA (`HAZ-*`) | {len(hazards_list)} | `sdid spec --hazards` / `--search-kind HAZ` |",
        f"| Contracts (`CONTRACT-*`) | {len(contracts)} | `sdid spec --search \"<topic>\" --search-kind CONTRACT` |",
        f"| Schemas (`*.schema.json`) | {len(schemas)} | `sdid spec --search \"<topic>\" --search-kind SCHEMA` |",
        f"| Governed Evals (`EVAL-*`) | {len(evals_list)} | `sdid spec --search \"<topic>\" --search-kind EVAL` |",
        f"| Reconstructed Issues / PRs | {len(coverage.get('source_issues') or ())} / {len(coverage.get('source_prs') or ())} | `sdid spec --coverage-report` |",
    ]

    footer_lines: List[str] = [
        "",
        "## Deep Registries (`spec_graph.json`)",
        "",
        "- Full `Decisions & Reopen Triggers`, `Anti-Spec Registry`, `Schemas`, `Governed Evals`, and `Historical PR / Issue Reconstruction Traceability` are compiled verbatim in `spec_graph.json`.",
        "- Query any topic without loading the full corpus: `sdid spec --repo-root . --search \"<query>\" [--search-kind DEC|CAP|HAZ|CONTRACT|ANTI|EVAL|NODE|SCHEMA]`.",
        "- Pull edit-time invariants for a file or node: `sdid spec --repo-root . --context-for <path_or_id> [--compact] [--budget-bytes 16000]`.",
        "",
    ]

    def _byte_len(ls: Sequence[str]) -> int:
        return len(("\n".join(ls) + "\n").encode("utf-8"))

    reserved = _byte_len(header_lines) + _byte_len(footer_lines) + 256
    remaining = max(0, index_max_bytes - reserved)
    body_lines: List[str] = []

    def _try_append_section(sec_header: List[str], rows: Sequence[str], overflow_template: str) -> None:
        nonlocal remaining
        hdr_cost = _byte_len(sec_header)
        if remaining < hdr_cost + 80:
            return
        body_lines.extend(sec_header)
        remaining -= hdr_cost
        added = 0
        total = len(rows)
        for idx, row in enumerate(rows):
            row_cost = len((row + "\n").encode("utf-8"))
            left = total - idx
            overflow_line = overflow_template.format(remaining=left)
            overflow_cost = len((overflow_line + "\n").encode("utf-8")) if left > 1 else 0
            if row_cost + overflow_cost > remaining:
                if left > 0 and len((overflow_line + "\n").encode("utf-8")) <= remaining:
                    body_lines.append(overflow_line)
                    remaining -= len((overflow_line + "\n").encode("utf-8"))
                break
            body_lines.append(row)
            remaining -= row_cost
            added += 1

    # 1. System Nodes (compact map)
    if has_any_track:
        node_hdr = [
            "",
            "## System Nodes",
            "",
            "| ID | Tier | Track | Caps | Purpose |",
            "| :--- | :--- | :--- | ---: | :--- |",
        ]
        node_rows = [
            f"| `{md_cell(n['id'])}` | `{md_cell(n['tier'])}` | `{md_cell(str(n.get('development_track') or 'engineering'))}` | "
            f"{len(n.get('capabilities') or ())} | {_clamp_cell(str(n.get('purpose') or ''), 110)} |"
            for n in nodes
        ]
        _try_append_section(
            node_hdr,
            node_rows,
            "| `...` | - | - | - | +{remaining} more node(s) — query `sdid spec --search \"<topic>\" --search-kind NODE` |",
        )
    else:
        node_hdr = [
            "",
            "## System Nodes",
            "",
            "| ID | Tier | Caps | Purpose |",
            "| :--- | :--- | ---: | :--- |",
        ]
        node_rows = [
            f"| `{md_cell(n['id'])}` | `{md_cell(n['tier'])}` | "
            f"{len(n.get('capabilities') or ())} | {_clamp_cell(str(n.get('purpose') or ''), 110)} |"
            for n in nodes
        ]
        _try_append_section(
            node_hdr,
            node_rows,
            "| `...` | - | - | +{remaining} more node(s) — query `sdid spec --search \"<topic>\" --search-kind NODE` |",
        )

    # 2. Hazards / FMEA (pinned safety invariants)
    if hazards_list:
        haz_hdr = [
            "",
            "## Hazard / FMEA Registry",
            "",
            "| ID | Severity | Status | Affected Nodes | Title |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        haz_rows = [
            f"| `{md_cell(h['id'])}` | `{md_cell(h['severity'])}` | `{md_cell(h['status'])}` | "
            f"{_clamp_cell(', '.join(h.get('affected_nodes') or ()) or '-', 50)} | "
            f"{_clamp_cell(str(h.get('title') or ''), 90)} |"
            for h in hazards_list
        ]
        _try_append_section(
            haz_hdr,
            haz_rows,
            "| `...` | - | - | - | +{remaining} more hazard(s) — run `sdid spec --hazards` |",
        )

    # 3. Pending Decisions & Open Questions (active blockers)
    if pending_decisions:
        pend_hdr = [
            "",
            "## Pending Decisions & Open Questions",
            "",
            "| Decision ID | Kind | Blocking For | Summary |",
            "| :--- | :--- | :--- | :--- |",
        ]
        pend_rows = [
            f"| `{md_cell(item['decision_id'])}` | `{md_cell(item['kind'])}` | "
            f"`{md_cell(item['blocking_for'])}` | {_clamp_cell(str(item.get('summary') or ''), 100)} |"
            for item in pending_decisions
        ]
        _try_append_section(
            pend_hdr,
            pend_rows,
            "| `...` | - | - | +{remaining} more pending item(s) — run `sdid spec --pending-decisions` |",
        )

    # 4. Capabilities (compact ID -> Owner Node -> Title lookup)
    if capabilities:
        cap_hdr = [
            "",
            "## Capabilities",
            "",
            "| ID | Status | Owner Node | Title |",
            "| :--- | :--- | :--- | :--- |",
        ]
        cap_rows = [
            f"| `{md_cell(c['id'])}` | `{md_cell(c['status'])}` | `{md_cell(c['owner_node'])}` | "
            f"{_clamp_cell(str(c.get('title') or ''), 90)} |"
            for c in capabilities
        ]
        _try_append_section(
            cap_hdr,
            cap_rows,
            "| `...` | - | - | +{remaining} more capability doc(s) — query `sdid spec --search \"<topic>\" --search-kind CAP` |",
        )

    combined = "\n".join([*header_lines, *body_lines, *footer_lines])
    return combined if combined.endswith("\n") else combined + "\n"


def render_compiled_index(
    validated: Mapping[str, Any],
    *,
    index_mode: str = "full",
    index_max_bytes: int = 24_000,
) -> Tuple[str, str]:
    """Deterministically render `(spec_graph.json, SPEC_INDEX.md)` strings from validated spec state."""
    if not validated.get("ok"):
        raise SpecGuardError("Cannot compile index from invalid spec state")
    mode_norm = str(index_mode or "auto").strip().lower()
    if mode_norm not in ("auto", "full", "compact"):
        raise SpecGuardError(f"Invalid index_mode {index_mode!r}; expected 'auto', 'full', or 'compact'")
    if isinstance(index_max_bytes, bool) or not isinstance(index_max_bytes, int) or index_max_bytes < 2048:
        raise SpecGuardError(f"Invalid index_max_bytes {index_max_bytes!r}; expected integer >= 2048")

    nodes = [validated["nodes"][k] for k in sorted(validated["nodes"])]
    schemas = [validated["schemas"][k] for k in sorted(validated["schemas"])]
    capabilities = [validated["capabilities"][k] for k in sorted(validated["capabilities"])]
    decisions = [validated["decisions"][k] for k in sorted(validated["decisions"])]
    contracts = list(validated["contracts"])
    coverage = validated["coverage"]
    pending_decisions = list(validated.get("pending_decisions") or ())
    hazards_map = validated.get("hazards") or {}
    hazards_list = sorted(
        hazards_map.values(),
        key=lambda h: (HAZARD_SEVERITY_ORDER.get(h["severity"], 99), h["id"]),
    )
    evals_map = validated.get("evals") or {}
    evals_list = [evals_map[k] for k in sorted(evals_map)]
    machines_map = validated.get("machines") or {}
    machines_list = [machines_map[k] for k in sorted(machines_map)]

    anti_specs: List[Dict[str, str]] = []
    for dec in decisions:
        for anti in dec["anti_specs"]:
            anti_specs.append({"decision_id": dec["id"], "status": dec["status"], "anti_spec": anti})
    anti_specs.sort(key=lambda item: (item["decision_id"], item["anti_spec"]))

    graph_payload: Dict[str, Any] = {
        "schema_version": "1.0",
        "spec_dir": validated["spec_dir"],
        "nodes": nodes,
        "schemas": schemas,
        "capabilities": capabilities,
        "decisions": decisions,
        "contracts": contracts,
        "anti_specs": anti_specs,
        "pending_decisions": pending_decisions,
        "coverage": coverage,
    }
    if hazards_list:
        graph_payload["hazards"] = hazards_list
    if evals_list:
        graph_payload["evals"] = evals_list
    if machines_list:
        graph_payload["machines"] = machines_list
    if validated.get("repo_inheritance"):
        graph_payload["repo_inheritance"] = validated["repo_inheritance"]
    if validated.get("abstract_declarations"):
        graph_payload["abstract_declarations"] = validated["abstract_declarations"]
    if validated.get("canonical_bases"):
        graph_payload["canonical_bases"] = validated["canonical_bases"]
    inherited_index = build_inherited_context_entries(validated)
    if inherited_index:
        graph_payload["specializations"] = inherited_index
    graph_json = json.dumps(graph_payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"

    has_any_track = any("development_track" in node for node in nodes)
    lines: List[str] = [
        "# Clean-Room Specification Index",
        "",
        "> Deterministic compiled index generated by `rule0/spec.py --compile-index`. Do not edit by hand.",
        "",
        "## System Nodes",
        "",
    ]
    if has_any_track:
        lines.extend(
            [
                "| ID | Name | Tier | Track | Depends On | Forbidden Deps | Capabilities | Purpose |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for node in nodes:
            track = str(node.get("development_track") or "engineering")
            lines.append(
                f"| `{md_cell(node['id'])}` | {md_cell(node['name'])} | `{md_cell(node['tier'])}` | `{md_cell(track)}` | "
                f"{md_cell(', '.join(node['depends_on']) or '-')} | "
                f"{md_cell(', '.join(node['forbidden_deps']) or '-')} | "
                f"{md_cell(', '.join(node['capabilities']) or '-')} | {md_cell(node['purpose'])} |"
            )
    else:
        lines.extend(
            [
                "| ID | Name | Tier | Depends On | Forbidden Deps | Capabilities | Purpose |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for node in nodes:
            lines.append(
                f"| `{md_cell(node['id'])}` | {md_cell(node['name'])} | `{md_cell(node['tier'])}` | "
                f"{md_cell(', '.join(node['depends_on']) or '-')} | "
                f"{md_cell(', '.join(node['forbidden_deps']) or '-')} | "
                f"{md_cell(', '.join(node['capabilities']) or '-')} | {md_cell(node['purpose'])} |"
            )

    lines.extend(
        [
            "",
            "## Schemas",
            "",
            "| Path | Title | Type | Properties |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for sch in schemas:
        lines.append(
            f"| `{md_cell(sch['path'])}` | {md_cell(sch['title'])} | `{md_cell(sch['type'])}` | "
            f"{md_cell(', '.join(sch['properties']) or '-')} |"
        )

    lines.extend(
        [
            "",
            "## Capabilities",
            "",
            "| ID | Title | Status | Owner Node | Tier | Schemas | Decisions | Contracts |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for cap in capabilities:
        lines.append(
            f"| `{md_cell(cap['id'])}` | {md_cell(cap['title'])} | `{md_cell(cap['status'])}` | "
            f"`{md_cell(cap['owner_node'])}` | `{md_cell(cap['tier'])}` | "
            f"{md_cell(', '.join(cap['schemas']) or '-')} | "
            f"{md_cell(', '.join(cap['decisions']) or '-')} | "
            f"{md_cell(', '.join(cap['contracts']) or '-')} |"
        )

    lines.extend(
        [
            "",
            "## Decisions & Reopen Triggers",
            "",
            "| ID | Title | Status | Capabilities | Evidence Refs | Reopen Triggers |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for dec in decisions:
        lines.append(
            f"| `{md_cell(dec['id'])}` | {md_cell(dec['title'])} | `{md_cell(dec['status'])}` | "
            f"{md_cell(', '.join(dec['capabilities']) or '-')} | "
            f"{md_cell(', '.join(dec['evidence_refs']))} | "
            f"{md_cell('; '.join(dec['reopen_triggers']))} |"
        )
    lines.extend(render_decision_lineage_and_alternatives_index_lines(decisions, md_cell))

    lines.extend(
        [
            "",
            "## Pending Decisions & Open Questions",
            "",
            "| Decision ID | Kind | Item | Blocking For | Default In Code | Options | Tracking Issue |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for item in pending_decisions:
        tracking = md_cell(str(item.get("tracking_issue") or "-"))
        item_label = (
            f"{item['item_id']}: {item['summary']}"
            if item["kind"] == "open_question"
            else item["summary"]
        )
        lines.append(
            f"| `{md_cell(item['decision_id'])}` | `{md_cell(item['kind'])}` | "
            f"{md_cell(item_label)} | `{md_cell(item['blocking_for'])}` | "
            f"{md_cell(item['default_in_code'])} | "
            f"{md_cell('; '.join(item['options']))} | {tracking} |"
        )

    lines.extend(
        [
            "",
            "## Anti-Spec Registry",
            "",
            "| Decision ID | Status | Anti-Spec (Do Not Rebuild) |",
            "| :--- | :--- | :--- |",
        ]
    )
    for anti in anti_specs:
        lines.append(
            f"| `{md_cell(anti['decision_id'])}` | `{md_cell(anti['status'])}` | "
            f"{md_cell(anti['anti_spec'])} |"
        )

    if hazards_list:
        lines.extend(
            [
                "",
                "## Hazard / FMEA Registry",
                "",
                "| ID | Severity | Status | Affected Nodes | Title | Mitigated By (DEC) | Verification Tests | Tracking Issues |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for haz in hazards_list:
            lines.append(
                f"| `{md_cell(haz['id'])}` | `{md_cell(haz['severity'])}` | `{md_cell(haz['status'])}` | "
                f"{md_cell(', '.join(haz['affected_nodes']) or '-')} | "
                f"{md_cell(haz['title'])} | "
                f"{md_cell(', '.join(haz['mitigated_by_decisions']) or '-')} | "
                f"{md_cell(', '.join(haz['verification_tests']) or '-')} | "
                f"{md_cell(', '.join(haz['tracking_issues']) or '-')} |"
            )

    if evals_list:
        lines.extend(
            [
                "",
                "## Governed Evaluation Contracts (`EVAL-*`)",
                "",
                "| ID | Suite | Kind | Grounding | Valid For | Invalid For | Measures Metrics | Hard-Case Slices |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for ev in evals_list:
            lines.append(
                f"| `{md_cell(ev['id'])}` | `{md_cell(ev['eval_suite'])}` | `{md_cell(ev['eval_kind'])}` | "
                f"`{md_cell(ev['grounding'])}` | "
                f"{md_cell(', '.join(ev['valid_for']) or '-')} | "
                f"{md_cell(', '.join(ev['invalid_for']) or '-')} | "
                f"{md_cell(', '.join(ev['measures_metrics']) or '-')} | "
                f"{md_cell(', '.join(ev.get('hard_case_slices') or ()) or '-')} |"
            )

    if machines_list:
        lines.extend(
            [
                "",
                "## Declarative State Machines (`spec/machines/*.fsm.yaml`)",
                "",
                "| ID | Version | Initial State | States | Transitions | SHA-256 | Path |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for mach in machines_list:
            lines.append(
                f"| `{md_cell(mach['id'])}` | `{md_cell(mach['version'])}` | `{md_cell(mach['initial_state'])}` | "
                f"{md_cell(', '.join(mach['states']))} | {mach['transition_count']} | "
                f"`{md_cell(str(mach['sha256'])[:12])}` | `{md_cell(mach['path'])}` |"
            )

    lines.extend(
        [
            "",
            "## Historical PR / Issue Reconstruction Traceability",
            "",
            "| Source Type | Ref | Capabilities | Decisions |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for issue_ref in coverage["source_issues"]:
        bucket = coverage["issues"][issue_ref]
        lines.append(
            f"| `issue` | `{md_cell(issue_ref)}` | "
            f"{md_cell(', '.join(bucket['capabilities']) or '-')} | "
            f"{md_cell(', '.join(bucket['decisions']) or '-')} |"
        )
    for pr_ref in coverage["source_prs"]:
        bucket = coverage["prs"][pr_ref]
        lines.append(
            f"| `pr` | `{md_cell(pr_ref)}` | "
            f"{md_cell(', '.join(bucket['capabilities']) or '-')} | "
            f"{md_cell(', '.join(bucket['decisions']) or '-')} |"
        )

    lines.append("")
    full_md = "\n".join(lines)
    full_bytes = len(full_md.encode("utf-8"))
    if mode_norm == "compact" or (mode_norm == "auto" and full_bytes > index_max_bytes):
        compact_md = _render_compact_spec_index(
            nodes=nodes,
            schemas=schemas,
            capabilities=capabilities,
            decisions=decisions,
            contracts=contracts,
            anti_specs=anti_specs,
            pending_decisions=pending_decisions,
            hazards_list=hazards_list,
            evals_list=evals_list,
            coverage=coverage,
            has_any_track=has_any_track,
            full_bytes=full_bytes,
            index_max_bytes=index_max_bytes,
        )
        return graph_json, compact_md
    return graph_json, full_md

