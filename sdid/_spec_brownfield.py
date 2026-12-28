"""Brownfield `spec_first` one-way node ratchet, `--advise` probe, and `--scaffold-missing-caps` (`DEC-018`).

Pure Python standard library (`spec_engine` node: depends only on `rule0.config`,
`rule0._spec_yaml`, and `rule0._spec_analysis`).
"""

from __future__ import annotations

import ast
import fnmatch
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_pending import GIT_EMPTY_TREE_SHAS
from sdid._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    load_json_object,
    parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, load_config, strip_leading_dot_slash

_CAP_NUM_RE = re.compile(r"^CAP-(\d+)$")


def _glob_star_repl(match: re.Match[str]) -> str:
    tok = match.group(0)
    if tok == r"\*\*/":
        return r"(?:[^/]+/)*"
    if tok == r"\*\*":
        return r".*"
    if tok == r"\*":
        return r"[^/]*"
    return r"[^/]"


def match_module_glob(rel_posix: str, pattern: str) -> bool:
    norm = strip_leading_dot_slash(rel_posix)
    pat = strip_leading_dot_slash(pattern.strip())
    if not pat:
        return False
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return norm == prefix or norm.startswith(prefix + "/")
    if "**" in pat:
        regex = "^" + re.sub(r"\\\*\\\*/|\\\*\\\*|\\\*|\\\?", _glob_star_repl, re.escape(pat)) + "$"
        return bool(re.match(regex, norm))
    return fnmatch.fnmatch(norm, pat)


def compute_node_cap_and_all_paths(
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps_by_id: Mapping[str, Mapping[str, Any]],
    decs_by_id: Mapping[str, Mapping[str, Any]],
) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
    """Return `(node_cap_paths, node_all_paths)` for `spec_first` diff checks."""
    node_cap_paths: Dict[str, Set[str]] = {}
    node_all_paths: Dict[str, Set[str]] = {}
    for nid, node in nodes_by_id.items():
        cap_ids = set(node.get("capabilities") or ()) | {
            cid for cid, cap in caps_by_id.items() if cap.get("owner_node") == nid
        }
        cap_paths: Set[str] = set()
        all_paths: Set[str] = set()
        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            cap_paths.add(cap["path"])
            all_paths.add(cap["path"])
            all_paths.update(cap.get("contracts") or ())
            all_paths.update(decs_by_id[did]["path"] for did in (cap.get("decisions") or ()) if did in decs_by_id)
        all_paths.update(dec["path"] for dec in decs_by_id.values() if set(dec.get("capabilities") or ()) & cap_ids)
        node_cap_paths[nid] = cap_paths
        node_all_paths[nid] = all_paths
    return node_cap_paths, node_all_paths


def compute_node_spec_bindings(
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps_by_id: Mapping[str, Mapping[str, Any]],
    decs_by_id: Mapping[str, Mapping[str, Any]],
    *,
    spec_first_tiers: Sequence[str] = (),
) -> Tuple[Dict[str, Set[str]], List[str]]:
    """Return `(node_all_spec_paths, unspecd_governed_node_ids)` sorted deterministically."""
    enforced_tiers = set(spec_first_tiers)
    node_all_paths: Dict[str, Set[str]] = {}
    unspecd_governed: List[str] = []

    for nid in sorted(nodes_by_id):
        node = nodes_by_id[nid]
        cap_ids = set(node.get("capabilities") or ()) | {
            cid for cid, cap in caps_by_id.items() if cap.get("owner_node") == nid
        }
        all_paths: Set[str] = set()
        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            if cap.get("path"):
                all_paths.add(str(cap["path"]))
            all_paths.update(str(p) for p in (cap.get("contracts") or ()) if p)
            for did in cap.get("decisions") or ():
                if did in decs_by_id and decs_by_id[did].get("path"):
                    all_paths.add(str(decs_by_id[did]["path"]))
        for dec in decs_by_id.values():
            if (set(dec.get("capabilities") or ()) & cap_ids) and dec.get("path"):
                all_paths.add(str(dec["path"]))
        node_all_paths[nid] = all_paths

        tier = str(node.get("tier") or "")
        is_governed = (not enforced_tiers) or (tier in enforced_tiers)
        if is_governed and not all_paths:
            unspecd_governed.append(nid)

    return node_all_paths, unspecd_governed


def validate_brownfield_spec_ratchet(
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps_by_id: Mapping[str, Mapping[str, Any]],
    decs_by_id: Mapping[str, Mapping[str, Any]],
    cfg: ProjectConfig,
    errors: List[str],
) -> None:
    """Enforce `spec.unspecd_node_cap` and `spec.spec_first_legacy_nodes` invariants fail-closed."""
    node_all_paths, unspecd_governed = compute_node_spec_bindings(
        nodes_by_id,
        caps_by_id,
        decs_by_id,
        spec_first_tiers=cfg.spec.spec_first_tiers,
    )

    for legacy_nid in cfg.spec.spec_first_legacy_nodes:
        if legacy_nid not in nodes_by_id:
            errors.append(
                f"[SpecLegacyNodeInvalid] spec.spec_first_legacy_nodes entry {legacy_nid!r} "
                "does not exist in system_graph.json"
            )
            continue
        if node_all_paths.get(legacy_nid):
            errors.append(
                f"[SpecLegacyNodeAlreadySpecd] spec.spec_first_legacy_nodes entry {legacy_nid!r} "
                f"already owns spec(s) {sorted(node_all_paths[legacy_nid])}; remove {legacy_nid!r} "
                "from spec.spec_first_legacy_nodes to lock the one-way ratchet"
            )

    cap_limit = cfg.spec.unspecd_node_cap
    if cap_limit is not None and len(unspecd_governed) > cap_limit:
        errors.append(
            f"[SpecUnspecdNodeCap] system_graph.json has {len(unspecd_governed)} unspec'd governed "
            f"node(s) {unspecd_governed} exceeding spec.unspecd_node_cap={cap_limit} "
            "(distill CAP-* specs via `sdid spec --scaffold-missing-caps`, never raise the cap)"
        )


def load_git_base_node_ids(
    root: Path,
    rev: str,
    graph_rel: str,
    errors: Optional[List[str]] = None,
    *,
    base_spec_files: Optional[Set[str]] = None,
    spec_rel: Optional[str] = None,
    cfg: Optional[ProjectConfig] = None,
    step_label: Optional[str] = None,
) -> Tuple[Set[str], Set[str]]:
    """Return `(base_node_ids, base_specd_node_ids)` at Git revision `rev` (and audit one-way ratchet monotonic direction).

    Never returns None: when `system_graph.json` did not exist at `rev`, `base_node_ids` is `set()`,
    preventing brand-new `caps=0` nodes added alongside `system_graph.json` from being auto-exempted.
    """
    lbl = step_label or rev[:12]
    if cfg is not None:
        _audit_ratchet_not_loosened_against_base(root, rev, lbl, cfg, errors)

    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{rev}:{graph_rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        if errors is not None:
            errors.append(f"[SpecFirstMissingSpec] Failed reading {rev[:12]}:{graph_rel}: {exc}")
        return set(), set()
    if proc.returncode != 0:
        return set(), set()
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        if errors is not None:
            errors.append(f"[SpecFirstMissingSpec] Corrupt JSON in {rev[:12]}:{graph_rel}: {exc}")
        return set(), set()
    nodes = payload.get("nodes") if isinstance(payload, dict) else None
    if not isinstance(nodes, list):
        return set(), set()

    base_node_ids: Set[str] = set()
    base_specd_nodes: Set[str] = set()
    for n in nodes:
        if not isinstance(n, dict) or not isinstance(n.get("id"), str) or not str(n["id"]).strip():
            continue
        nid = str(n["id"]).strip()
        base_node_ids.add(nid)
        raw_caps = [str(c).strip() for c in (n.get("capabilities") or ()) if isinstance(c, str) and str(c).strip()]
        if raw_caps:
            base_specd_nodes.add(nid)

    # Also inspect CAP-*.md files present at `rev` so `owner_node` bindings detached in-diff are still caught!
    if base_spec_files and spec_rel:
        cap_prefix = f"{spec_rel.strip('/')}/capabilities/CAP-"
        for sp in sorted(base_spec_files):
            if not (sp.startswith(cap_prefix) and sp.endswith(".md")):
                continue
            try:
                cp = subprocess.run(
                    ["git", "-C", str(root), "show", f"{rev}:{sp}"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                    timeout=10.0,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if cp.returncode != 0:
                continue
            try:
                fm = parse_yaml_subset_frontmatter(cp.stdout, source=f"{rev[:12]}:{sp}").frontmatter
            except SpecGuardError:
                continue
            owner = fm.get("owner_node")
            if isinstance(owner, str) and owner.strip() in base_node_ids:
                base_specd_nodes.add(owner.strip())

    return base_node_ids, base_specd_nodes


def _audit_ratchet_not_loosened_against_base(
    root: Path,
    rev: str,
    step_label: str,
    cfg: ProjectConfig,
    errors: Optional[List[str]],
) -> None:
    if errors is None:
        return
    curr_cap = cfg.spec.unspecd_node_cap
    curr_legacy = set(cfg.spec.spec_first_legacy_nodes)
    if curr_cap is None and not curr_legacy:
        return
    base_cfg_doc: Optional[Dict[str, Any]] = None
    for cand_rel in (".agents/rule0.json", ".rule0.json"):
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), "show", f"{rev}:{cand_rel}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=10.0,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0:
            try:
                parsed = json.loads(proc.stdout)
            except json.JSONDecodeError:  # rule0-ok: invalid historical config does not silently waive checks
                parsed = None
            if isinstance(parsed, dict):
                base_cfg_doc = parsed
                break
    if not isinstance(base_cfg_doc, dict):
        return
    base_spec_sec = base_cfg_doc.get("spec")
    if not isinstance(base_spec_sec, dict):
        return
    base_mode = str(base_spec_sec.get("workflow_mode") or "iterative").strip()
    if base_mode != "spec_first":
        return
    raw_base_cap = base_spec_sec.get("unspecd_node_cap")
    base_cap = raw_base_cap if (isinstance(raw_base_cap, int) and not isinstance(raw_base_cap, bool)) else None
    raw_base_leg = base_spec_sec.get("spec_first_legacy_nodes")
    base_legacy = (
        {str(x).strip() for x in raw_base_leg if isinstance(x, str) and str(x).strip()}
        if isinstance(raw_base_leg, list)
        else set()
    )

    if base_cap is not None and curr_cap is not None and curr_cap > base_cap:
        errors.append(
            f"[SpecUnspecdNodeCap] spec.unspecd_node_cap increased from {base_cap} at {step_label} to {curr_cap} "
            "(one-way brownfield ratchet may only decrease)"
        )
    elif base_cap is None and not base_legacy and ((curr_cap is not None and curr_cap > 0) or bool(curr_legacy)):
        errors.append(
            f"[SpecUnspecdNodeCap] spec.unspecd_node_cap / spec.spec_first_legacy_nodes cannot be newly added "
            f"above 0 on a repository already locked in spec_first mode at {step_label}"
        )
    if base_legacy and (curr_legacy - base_legacy):
        added_leg = sorted(curr_legacy - base_legacy)
        errors.append(
            f"[SpecUnspecdNodeCap] spec.spec_first_legacy_nodes added node(s) {added_leg} not present at {step_label} "
            "(one-way brownfield ratchet may only shrink)"
        )


def is_brownfield_exempt_unspecd_node(
    nid: str,
    *,
    preexisting_specs: Set[str],
    unspecd_governed_nodes: Sequence[str],
    base_node_ids: Set[str],
    base_specd_nodes: Set[str] = frozenset(),
    cfg: ProjectConfig,
) -> bool:
    """Return True only when an unspec'd pre-existing node is covered by the active brownfield ratchet."""
    if preexisting_specs or nid in base_specd_nodes:
        return False
    if nid not in base_node_ids:
        return False
    cap_limit = cfg.spec.unspecd_node_cap
    if cap_limit is not None and len(unspecd_governed_nodes) > cap_limit:
        return False
    legacy_allowlist = cfg.spec.spec_first_legacy_nodes
    if legacy_allowlist:
        return nid in legacy_allowlist
    if cap_limit is not None:
        return nid in set(unspecd_governed_nodes)
    return False


def build_spec_first_unspecd_advice(
    repo_root: Path,
    cfg: ProjectConfig,
) -> Optional[Dict[str, Any]]:
    """Build read-only `sdid_unspecd_graph_nodes` recommendation for `rule0 guard --advise`."""
    root = Path(repo_root).resolve()
    try:
        spec_path = resolve_inside_root(cfg.spec.spec_dir, root, field="spec_dir", source="advise")
    except SpecGuardError:
        return None
    caps_dir = spec_path / "capabilities"
    is_spec_first_or_full_sdid = (
        cfg.spec.workflow_mode == "spec_first"
        or cfg.spec.unspecd_node_cap is not None
        or bool(cfg.spec.spec_first_legacy_nodes)
        or (caps_dir.is_dir() and not caps_dir.is_symlink())
    )
    if not is_spec_first_or_full_sdid:
        return None
    graph_file = spec_path / "architecture" / "system_graph.json"
    if not graph_file.is_file():
        return None
    try:
        payload = load_json_object(graph_file, source="system_graph.json")
    except SpecGuardError:
        return None
    raw_nodes = payload.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        return None

    owner_caps_by_node: Dict[str, Set[str]] = {}
    if caps_dir.is_dir() and not caps_dir.is_symlink():
        for cap_fp in sorted(caps_dir.glob("CAP-*.md")):
            if cap_fp.is_symlink() or not cap_fp.is_file():
                continue
            try:
                parsed = parse_yaml_subset_frontmatter(
                    cap_fp.read_text(encoding="utf-8"),
                    source=cap_fp.relative_to(root).as_posix(),
                )
            except (OSError, UnicodeDecodeError, SpecGuardError):
                continue
            cid = parsed.frontmatter.get("id")
            owner = parsed.frontmatter.get("owner_node")
            if isinstance(cid, str) and cid.strip() and isinstance(owner, str) and owner.strip():
                owner_caps_by_node.setdefault(owner.strip(), set()).add(cid.strip())

    enforced_tiers = set(cfg.spec.spec_first_tiers)
    unspecd_nodes: List[str] = []
    for raw_n in raw_nodes:
        if not isinstance(raw_n, dict):
            continue
        nid = str(raw_n.get("id") or "").strip()
        if not nid:
            continue
        tier = str(raw_n.get("tier") or "").strip()
        if enforced_tiers and tier not in enforced_tiers:
            continue
        declared_caps = {
            str(c).strip()
            for c in (raw_n.get("capabilities") or ())
            if isinstance(c, str) and str(c).strip()
        } | owner_caps_by_node.get(nid, set())
        if not declared_caps:
            unspecd_nodes.append(nid)
    unspecd_nodes.sort()

    cap_limit = cfg.spec.unspecd_node_cap
    count = len(unspecd_nodes)
    if count == 0 and (cap_limit is None or cap_limit == 0):
        return None

    if cap_limit is not None and count < cap_limit:
        suggestion = (
            f"Lower `spec.unspecd_node_cap` from {cap_limit} to {count}"
            + (" (all governed nodes now own CAP-* specs!)." if count == 0 else f" and scaffold remaining nodes with `sdid spec --scaffold-missing-caps` ({unspecd_nodes}).")
        )
        reason = (
            f"system_graph.json has {count} unspec'd governed node(s) ({unspecd_nodes}) "
            f"below configured `spec.unspecd_node_cap={cap_limit}`."
        )
    elif count > 0:
        suggestion = (
            f"Run `sdid spec --scaffold-missing-caps --dry-run` to preview provisional CAP-* stubs "
            f"(or set `spec.unspecd_node_cap: {count}` for incremental `spec_first` burn-down)."
        )
        reason = (
            f"system_graph.json has {count} governed node(s) with empty `capabilities: []`: {unspecd_nodes}."
        )
    else:
        return None

    return {
        "id": "sdid_unspecd_graph_nodes",
        "level": 2,
        "reason": reason,
        "suggestion": suggestion,
        "unspecd_nodes": unspecd_nodes,
        "unspecd_count": count,
        "configured_unspecd_node_cap": cap_limit,
        "suggested_unspecd_node_cap": count,
    }


def _discover_candidate_tests_for_globs(
    root: Path,
    cfg: ProjectConfig,
    module_globs: Sequence[str],
) -> List[str]:
    if not module_globs:
        return []
    skip_dirs = set(cfg.rule0.skip_dirs)
    source_roots: List[str] = []
    for raw_root in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_r = str(raw_root or "").replace("\\", "/").strip("/")
        if norm_r and norm_r != ".":
            cand_dir = root / norm_r
            if cand_dir.is_dir():
                if not (cand_dir / "__init__.py").is_file():
                    if norm_r not in source_roots:
                        source_roots.append(norm_r)
                else:
                    parent_dir = cand_dir.parent
                    if parent_dir != root and parent_dir.is_relative_to(root) and not (parent_dir / "__init__.py").is_file():
                        parent_rel = parent_dir.relative_to(root).as_posix()
                        if parent_rel not in source_roots:
                            source_roots.append(parent_rel)

    test_files: List[Path] = []
    seen_tf: Set[Path] = set()
    for raw_td in cfg.test_audit.test_dirs:
        td_path = (root / raw_td).resolve()
        if not td_path.is_dir() or not td_path.is_relative_to(root):
            continue
        for dirpath, dirnames, filenames in os.walk(td_path, followlinks=False):
            cur = Path(dirpath)
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not (cur / d).is_symlink())
            for fn in sorted(filenames):
                if fn.endswith(".py") and fn.startswith("test_"):
                    fp = cur / fn
                    if not fp.is_symlink() and fp not in seen_tf:
                        seen_tf.add(fp)
                        test_files.append(fp)

    matched_tests: List[str] = []
    for tf in sorted(test_files):
        t_rel = tf.relative_to(root).as_posix()
        try:
            tree = ast.parse(tf.read_text(encoding="utf-8"), filename=t_rel)
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        imported_names: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_names.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module and int(getattr(node, "level", 0) or 0) == 0:
                imported_names.add(node.module)
                for alias in node.names:
                    if alias.name != "*":
                        imported_names.add(f"{node.module}.{alias.name}")

        candidates: Set[str] = set()
        for mod_name in imported_names:
            parts = [p for p in mod_name.split(".") if p]
            if not parts or parts[0] in sys.stdlib_module_names:
                continue
            joined = "/".join(parts)
            candidates.add(f"{joined}.py")
            candidates.add(f"{joined}/__init__.py")
            for sr in source_roots:
                candidates.add(f"{sr}/{joined}.py")
                candidates.add(f"{sr}/{joined}/__init__.py")

        if any(
            (root / cand).is_file() and any(match_module_glob(cand, g) for g in module_globs)
            for cand in candidates
        ):
            matched_tests.append(t_rel)

    return sorted(set(matched_tests))


def _render_provisional_cap_stub(
    *,
    cap_id: str,
    node: Mapping[str, Any],
    candidate_tests: Sequence[str],
) -> str:
    nid = str(node["id"])
    title = str(node.get("name") or nid).strip()
    tier = str(node.get("tier") or "domain").strip()
    purpose = str(node.get("purpose") or f"Own and enforce invariants for component `{nid}`.").strip()
    globs = list(node.get("module_globs") or ())
    globs_desc = ", ".join(f"`{g}`" for g in globs) if globs else f"node `{nid}`"

    fm_lines: List[str] = [
        "---",
        f"id: {cap_id}",
        f"title: {json.dumps(title, ensure_ascii=False)}",
        "status: provisional",
        f"owner_node: {nid}",
        f"tier: {tier}",
        "schemas: []",
        "decisions: []",
        "contracts: []",
    ]
    if candidate_tests:
        fm_lines.append("verification_tests:")
        for tr in candidate_tests:
            fm_lines.append(f"  - {tr}")
    fm_lines.extend(
        [
            "source_issues: []",
            "source_prs: []",
            "---",
            "",
            "## Purpose & Behavior",
            "",
            f"{purpose}",
            "",
            f"Governs implementation modules matching {globs_desc}.",
            "",
            "## Fail-Closed Invariants",
            "",
            f"- Rejects invalid inputs, unexpected state transitions, and unverified boundary assumptions in `{nid}` fail-closed rather than degrading silently.",
            f"- Respects `system_graph.json` architectural `depends_on` and `forbidden_deps` boundaries for `{nid}`.",
            "",
            "## Abstract Operator Affordances",
            "",
            f"- Exposes deterministic programmatic or CLI entrypoints declared by `{nid}` with explicit error diagnostics.",
            "",
        ]
    )
    return "\n".join(fm_lines)


def _atomic_write_utf8(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, target)
    except Exception:  # rule0-ok: clean up temp file before propagating write error
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass  # rule0-ok: best-effort temp cleanup while propagating original error
        raise


def scaffold_missing_caps_impl(
    repo_root: Path,
    *,
    validate_system_graph_fn: Callable[[Path, Path, str, List[str]], Dict[str, Dict[str, Any]]],
    compile_index_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    target_nodes: Sequence[str] = (),
    dry_run: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Generate `status: provisional` `CAP-NNN.md` stubs for `caps=0` nodes in `system_graph.json`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="scaffold_missing_caps")
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[SpecScaffoldCaps] {exc}"], "dry_run": dry_run, "scaffolded": []}
    if not spec_path.is_dir():
        return {
            "ok": False,
            "errors": [f"[SpecScaffoldCaps] Spec directory does not exist: {eff_spec_dir}"],
            "dry_run": dry_run,
            "scaffolded": [],
        }

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = validate_system_graph_fn(spec_path, root, spec_rel, errors)
    if errors:
        return {"ok": False, "errors": errors, "dry_run": dry_run, "scaffolded": []}

    graph_file, graph_rel = ensure_path_inside_root(
        spec_path / "architecture" / "system_graph.json",
        root,
        source=f"{spec_rel}/architecture/system_graph.json",
    )
    raw_graph = load_json_object(graph_file, source=graph_rel)

    caps_dir = spec_path / "capabilities"
    if caps_dir.is_symlink():
        return {
            "ok": False,
            "errors": [f"[SpecScaffoldCaps] Refusing symlinked capabilities directory: {spec_rel}/capabilities"],
            "dry_run": dry_run,
            "scaffolded": [],
        }

    max_cap_num = 0
    owner_caps_by_node: Dict[str, Set[str]] = {}
    if caps_dir.is_dir():
        for cap_fp in sorted(caps_dir.glob("CAP-*.md")):
            if cap_fp.is_symlink() or not cap_fp.is_file():
                continue
            m = _CAP_NUM_RE.match(cap_fp.stem)
            if m:
                max_cap_num = max(max_cap_num, int(m.group(1)))
            try:
                parsed = parse_yaml_subset_frontmatter(
                    cap_fp.read_text(encoding="utf-8"),
                    source=cap_fp.relative_to(root).as_posix(),
                )
            except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
                return {
                    "ok": False,
                    "errors": [f"[SpecScaffoldCaps] Failed parsing existing capability {cap_fp.name}: {exc}"],
                    "dry_run": dry_run,
                    "scaffolded": [],
                }
            cid = str(parsed.frontmatter.get("id") or "").strip()
            m_id = _CAP_NUM_RE.match(cid)
            if m_id:
                max_cap_num = max(max_cap_num, int(m_id.group(1)))
            owner = str(parsed.frontmatter.get("owner_node") or "").strip()
            if cid and owner:
                owner_caps_by_node.setdefault(owner, set()).add(cid)

    requested = [str(n).strip() for n in target_nodes if str(n).strip()]
    selected_nids: List[str] = []
    if requested:
        for req_nid in requested:
            if req_nid not in nodes_by_id:
                errors.append(f"[SpecScaffoldCaps] Unknown node ID {req_nid!r} in --nodes (not in {graph_rel})")
                continue
            existing_caps = set(nodes_by_id[req_nid].get("capabilities") or ()) | owner_caps_by_node.get(req_nid, set())
            if existing_caps:
                errors.append(
                    f"[SpecScaffoldCaps] Node {req_nid!r} already owns capability spec(s) {sorted(existing_caps)}"
                )
                continue
            if req_nid not in selected_nids:
                selected_nids.append(req_nid)
        if errors:
            return {"ok": False, "errors": errors, "dry_run": dry_run, "scaffolded": []}
    else:
        enforced_tiers = set(cfg.spec.spec_first_tiers)
        for nid in sorted(nodes_by_id):
            node = nodes_by_id[nid]
            tier = str(node.get("tier") or "")
            if enforced_tiers and tier not in enforced_tiers:
                continue
            existing_caps = set(node.get("capabilities") or ()) | owner_caps_by_node.get(nid, set())
            if not existing_caps:
                selected_nids.append(nid)

    if not selected_nids:
        return {
            "ok": True,
            "errors": [],
            "dry_run": dry_run,
            "scaffolded": [],
            "updated_system_graph": False,
            "compiled_index": [],
        }

    next_num = max_cap_num + 1
    scaffolded: List[Dict[str, Any]] = []
    planned_writes: List[Tuple[Path, str]] = []
    assigned_by_node: Dict[str, str] = {}

    for nid in selected_nids:
        node = nodes_by_id[nid]
        cap_id = f"CAP-{next_num:03d}"
        next_num += 1
        cap_path = caps_dir / f"{cap_id}.md"
        cap_rel = f"{spec_rel}/capabilities/{cap_id}.md"
        if cap_path.exists() or cap_path.is_symlink():
            return {
                "ok": False,
                "errors": [f"[SpecScaffoldCaps] Refusing to overwrite existing capability file: {cap_rel}"],
                "dry_run": dry_run,
                "scaffolded": [],
            }
        cand_tests = _discover_candidate_tests_for_globs(root, cfg, tuple(node.get("module_globs") or ()))
        stub_body = _render_provisional_cap_stub(cap_id=cap_id, node=node, candidate_tests=cand_tests)
        planned_writes.append((cap_path, stub_body))
        assigned_by_node[nid] = cap_id
        scaffolded.append(
            {
                "node_id": nid,
                "capability_id": cap_id,
                "path": cap_rel,
                "status": "provisional",
                "verification_tests": cand_tests,
            }
        )

    if dry_run:
        return {
            "ok": True,
            "errors": [],
            "dry_run": True,
            "scaffolded": scaffolded,
            "updated_system_graph": False,
            "compiled_index": [],
        }

    orig_graph_text = graph_file.read_text(encoding="utf-8")
    cfg_file = cfg.config_path if (cfg.config_path is not None and cfg.config_path.is_file()) else None
    orig_cfg_text = cfg_file.read_text(encoding="utf-8") if cfg_file is not None else None
    written_caps: List[Path] = []
    eff_cfg = cfg

    def _rollback_scaffold() -> None:
        for created_fp in written_caps:
            try:
                created_fp.unlink(missing_ok=True)
            except OSError:
                pass  # rule0-ok: best-effort cleanup during rollback
        try:
            _atomic_write_utf8(graph_file, orig_graph_text)
        except OSError:
            pass  # rule0-ok: best-effort graph restoration during rollback
        if cfg_file is not None and orig_cfg_text is not None:
            try:
                _atomic_write_utf8(cfg_file, orig_cfg_text)
            except OSError:
                pass  # rule0-ok: best-effort config restoration during rollback

    try:
        for out_fp, body in planned_writes:
            _atomic_write_utf8(out_fp, body)
            written_caps.append(out_fp)

        for raw_node in raw_graph.get("nodes", ()):
            if isinstance(raw_node, dict):
                rn_id = str(raw_node.get("id") or "").strip()
                if rn_id in assigned_by_node:
                    cur_caps = [str(c) for c in (raw_node.get("capabilities") or ()) if str(c).strip()]
                    if assigned_by_node[rn_id] not in cur_caps:
                        cur_caps.append(assigned_by_node[rn_id])
                    raw_node["capabilities"] = cur_caps

        _atomic_write_utf8(
            graph_file,
            json.dumps(raw_graph, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        )

        # Auto-tighten spec.spec_first_legacy_nodes when scaffolding a legacy-listed node so ratchet stays consistent
        if cfg_file is not None and orig_cfg_text is not None and (set(assigned_by_node) & set(cfg.spec.spec_first_legacy_nodes)):
            cfg_doc = json.loads(orig_cfg_text)
            if isinstance(cfg_doc, dict) and isinstance(cfg_doc.get("spec"), dict):
                raw_leg = cfg_doc["spec"].get("spec_first_legacy_nodes")
                if isinstance(raw_leg, list):
                    cfg_doc["spec"]["spec_first_legacy_nodes"] = [
                        item for item in raw_leg if str(item).strip() not in assigned_by_node
                    ]
                    _atomic_write_utf8(cfg_file, json.dumps(cfg_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
                    eff_cfg = load_config(root, config_path=cfg_file)

        comp = compile_index_fn(root, spec_dir=eff_spec_dir, config=eff_cfg)
    except Exception:  # rule0-ok: roll back partial scaffold writes before propagating exception
        _rollback_scaffold()
        raise

    if not comp["ok"]:
        _rollback_scaffold()
        return {
            "ok": False,
            "errors": list(comp["errors"]),
            "dry_run": False,
            "scaffolded": [],
            "updated_system_graph": False,
            "compiled_index": [],
        }

    return {
        "ok": True,
        "errors": [],
        "dry_run": False,
        "scaffolded": scaffolded,
        "updated_system_graph": True,
        "compiled_index": list(comp["written"]),
    }


def handle_scaffold_missing_caps_cli(
    args: Any,
    root: Path,
    eff_spec_dir: str,
    cfg: ProjectConfig,
    json_payload: Dict[str, Any],
    *,
    scaffold_fn: Callable[..., Dict[str, Any]],
) -> int:
    """Execute `--scaffold-missing-caps` CLI action and format human/JSON output."""
    res = scaffold_fn(
        root,
        spec_dir=eff_spec_dir,
        target_nodes=tuple(args.nodes or ()),
        dry_run=bool(args.dry_run),
        config=cfg,
    )
    if args.json:
        json_payload["scaffold_missing_caps"] = res
    elif not res["ok"]:
        for err in res["errors"]:
            print(f"SPEC VIOLATION: {err}")
    else:
        mode = "DRY RUN" if res["dry_run"] else "SCAFFOLD OK"
        items = res["scaffolded"]
        if not items:
            print(f"{mode}: 0 unspec'd governed nodes require CAP-* stubs.")
        else:
            print(f"{mode}: {len(items)} provisional CAP-* stub(s):")
            for item in items:
                tests_note = f" (tests={item['verification_tests']})" if item["verification_tests"] else ""
                print(f"- {item['capability_id']} -> node '{item['node_id']}' ({item['path']}){tests_note}")
    return 0 if res["ok"] else 1


def diff_touches_any_spec_prefix(
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    spec_rel: str,
    cfg: ProjectConfig,
) -> bool:
    """Return True when any diff entry touches `spec_dir`, `hazards_dir`, `pending_dir`, `test_dirs`, or config."""
    prefixes: List[str] = [spec_rel.strip("/")]
    for extra in (cfg.spec.hazards_dir, cfg.spec.pending_dir, *cfg.test_audit.test_dirs):
        if extra and str(extra).strip():
            norm = strip_leading_dot_slash(str(extra).strip()).rstrip("/")
            if norm and norm not in prefixes:
                prefixes.append(norm)
    for _st, old_p, new_p in diff_entries:
        for cand in (old_p, new_p):
            if not cand:
                continue
            norm_c = strip_leading_dot_slash(cand)
            if norm_c in (".agents/rule0.json", ".rule0.json"):
                return True
            if any(norm_c == pfx or norm_c.startswith(pfx + "/") for pfx in prefixes):
                return True
    return False


def collect_first_parent_merges(
    root: Path,
    merge_base: str,
    head_sha: str,
) -> Tuple[str, str, List[str]]:
    """Return ``(effective_base_sha, effective_head_sha, first_parent_merges)``.

    Unwraps GitHub Actions ``pull_request`` synthetic merge commits (``refs/pull/N/merge``),
    where ``HEAD`` is a 2-parent merge whose first parent equals ``merge_base`` and whose
    second parent is an integration branch (e.g. ``integrate/train``) carrying multiple
    ``--no-ff`` wave merges. Single-PR branches whose second parent has no first-parent
    merges are left untouched so single-PR bundled-wave detection remains fail-closed.
    """
    base_norm = merge_base.strip().lower()
    head_norm = head_sha.strip().lower()
    if not head_norm or not base_norm or base_norm == head_norm or base_norm in GIT_EMPTY_TREE_SHAS:
        return base_norm, head_norm, []

    def _run_merges(rev_a: str, rev_b: str) -> List[str]:
        try:
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(root),
                    "log",
                    "--first-parent",
                    "--merges",
                    "--reverse",
                    "--format=%H",
                    f"{rev_a}..{rev_b}",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=15.0,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        if proc.returncode != 0:
            return []
        return [ln.strip().lower() for ln in proc.stdout.splitlines() if len(ln.strip()) == 40]

    merges = _run_merges(base_norm, head_norm)
    if len(merges) == 1 and merges[0] == head_norm:
        try:
            par_proc = subprocess.run(
                ["git", "-C", str(root), "rev-list", "--parents", "-n", "1", head_norm],
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
        except (OSError, subprocess.SubprocessError):
            par_proc = None
        if par_proc is not None and par_proc.returncode == 0:
            tokens = [tok.strip().lower() for tok in par_proc.stdout.strip().split() if len(tok.strip()) == 40]
            if len(tokens) == 3 and tokens[0] == head_norm and tokens[1] == base_norm:
                p2_sha = tokens[2]
                try:
                    mb_proc = subprocess.run(
                        ["git", "-C", str(root), "merge-base", base_norm, p2_sha],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=10.0,
                    )
                except (OSError, subprocess.SubprocessError):
                    mb_proc = None
                p2_base = (
                    mb_proc.stdout.strip().lower()
                    if (mb_proc is not None and mb_proc.returncode == 0 and len(mb_proc.stdout.strip()) == 40)
                    else base_norm
                )
                p2_merges = _run_merges(p2_base, p2_sha)
                if p2_merges:
                    return p2_base, p2_sha, p2_merges
    return base_norm, head_norm, merges


def build_spec_first_diff_segments(root: Path, merge_base: str, base_ref: str) -> List[Tuple[str, str, str]]:
    """Build `(prev_rev, curr_rev, step_label)` segments ending with `'HEAD'` so working-tree edits are audited."""
    if merge_base.strip().lower() in GIT_EMPTY_TREE_SHAS:
        return [(merge_base.strip().lower(), "HEAD", str(base_ref))]
    try:
        head_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD^{commit}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError):
        head_proc = None
    head_sha = head_proc.stdout.strip().lower() if (head_proc is not None and head_proc.returncode == 0) else ""
    eff_base, eff_head, merges = collect_first_parent_merges(root, merge_base, head_sha)
    if not merges:
        return [(merge_base, "HEAD", str(base_ref))]
    segments = [
        (p_rev, c_rev, str(base_ref) if idx == 0 else p_rev[:12])
        for idx, (p_rev, c_rev) in enumerate(zip([eff_base, *merges[:-1]], merges, strict=True))
    ]
    if eff_head == head_sha:
        segments.append((merges[-1], "HEAD", merges[-1][:12]))
    else:
        if merges[-1] != eff_head:
            segments.append((merges[-1], eff_head, merges[-1][:12]))
        segments.append((head_sha, "HEAD", head_sha[:12]))
    return segments


def collect_worktree_diff_entries(
    root: Path,
    base_rev: str,
    skip_dirs: Sequence[str] = (),
) -> Tuple[List[Tuple[str, Optional[str], str]], Optional[str]]:
    """Collect committed + staged + unstaged + untracked `(status, old_path, new_path)` entries against `base_rev`."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-status", "-z", "-M", base_rev],
            capture_output=True,
            check=False,
            timeout=20.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"Failed running git diff --name-status against {base_rev[:12]}: {exc}"
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        return [], f"git diff --name-status failed against {base_rev[:12]}: {detail}"

    tokens = [tok.decode("utf-8", errors="replace") for tok in proc.stdout.split(b"\x00") if tok]
    entries: List[Tuple[str, Optional[str], str]] = []
    seen_paths: Set[str] = set()
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")):
            if idx + 1 >= len(tokens):
                return [], f"Malformed git diff --name-status -z rename record for {status!r}"
            old_p = strip_leading_dot_slash(tokens[idx])
            new_p = strip_leading_dot_slash(tokens[idx + 1])
            idx += 2
            entries.append((status, old_p, new_p))
            seen_paths.add(new_p)
        else:
            if idx >= len(tokens):
                return [], f"Malformed git diff --name-status -z record for {status!r}"
            path_p = strip_leading_dot_slash(tokens[idx])
            idx += 1
            entries.append((status, None if status == "A" else path_p, path_p))
            seen_paths.add(path_p)

    skip_set = set(skip_dirs)
    try:
        untracked = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError):
        untracked = None
    if untracked is not None and untracked.returncode == 0:
        for ln in untracked.stdout.splitlines():
            rel = strip_leading_dot_slash(ln.strip())
            if not rel or rel in seen_paths:
                continue
            if any(part in skip_set for part in Path(rel).parts):
                continue
            entries.append(("A", None, rel))
            seen_paths.add(rel)
    return entries, None


def read_worktree_or_git_text(
    root: Path,
    curr_rev: str,
    rel_posix: str,
    git_show_fn: Callable[[Path, str, str], Optional[str]],
) -> Optional[str]:
    """Read live working-tree file when `curr_rev == 'HEAD'`, falling back to `git show` for historical revs."""
    if curr_rev == "HEAD":
        try:
            cand = (root / rel_posix).resolve()
            if cand.is_relative_to(root) and cand.is_file():
                return cand.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return None
    return git_show_fn(root, curr_rev, rel_posix)



