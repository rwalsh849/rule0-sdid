"""Git-diff SDID audits (`--check-api-drift`, `--check-spec-first`, accepted amendments) for `rule0.spec`.

Pure Python standard library; depends only on `rule0.config`, `rule0._spec_yaml`,
`rule0._spec_pending`, and `rule0._spec_brownfield`.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_brownfield import (
    build_spec_first_diff_segments,
    collect_worktree_diff_entries,
    compute_node_cap_and_all_paths,
    compute_node_spec_bindings,
    diff_touches_any_spec_prefix,
    is_brownfield_exempt_unspecd_node,
    load_git_base_node_ids,
    match_module_glob,
    read_worktree_or_git_text,
)
from sdid._spec_contracts import resolve_contract_companion_refs
from sdid._spec_evals import (
    audit_probe_to_production_distillation,
    audit_research_to_engineering_graduation,
)
from sdid._spec_numeric import audit_schema_bounds_api_drift
from sdid._spec_parity import validate_verification_test_refs
from sdid._spec_pending import (
    SDID_ACK_FILENAME,
    SHA256_HEX_RE,
    compute_merge_base_diff_sha256,
    resolve_merge_base,
    resolve_pending_dir,
)
from sdid._spec_hygiene import (
    audit_amendment_rationale,
    decision_frontmatter_has_amendment_rationale,
)
from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from sdid.config import ProjectConfig, load_config

_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_ENUM_BASE_NAMES: frozenset[str] = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "ReprEnum"})
_ALLOWLIST_CALL_NAMES: frozenset[str] = frozenset({"frozenset", "set", "tuple"})
_RUN_REF_RE = re.compile(r"\brun:([A-Za-z0-9_.-]+)")
_TEST_REF_RE = re.compile(r"\btest:([A-Za-z0-9_./-]+)")
_REOPEN_TRIGGER_CITE_RE = re.compile(r"\breopen_trigger\s*:\s*(\S.{3,})", re.IGNORECASE)
_COMMIT_SPEC_REF_LINE_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?(?:\*\*)?Spec-Ref(?:\*\*)?\s*:\s*(?:\*\*)?(.*?)\s*$",
    re.IGNORECASE,
)
_COMMIT_SPEC_REF_ID_RE = re.compile(r"^(?:DEC|CAP)-[A-Za-z0-9][A-Za-z0-9_-]*$")


def _reject_non_finite_json(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden: {const_str!r}")


def _collect_merge_base_name_status(
    root: Path,
    merge_base: str,
    target_rev: str = "HEAD",
) -> Tuple[List[Tuple[str, Optional[str], str]], Optional[str]]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-status", "-z", "-M", merge_base, target_rev],
            capture_output=True,
            check=False,
            timeout=20.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"Failed running git diff --name-status against {merge_base[:12]}: {exc}"
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        return [], f"git diff --name-status failed against {merge_base[:12]}: {detail}"

    tokens = [tok.decode("utf-8", errors="replace") for tok in proc.stdout.split(b"\x00") if tok]
    entries: List[Tuple[str, Optional[str], str]] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")):
            if idx + 1 >= len(tokens):
                return [], f"Malformed git diff --name-status -z rename record for {status!r}"
            old_p = tokens[idx].replace("\\", "/")
            new_p = tokens[idx + 1].replace("\\", "/")
            idx += 2
            entries.append((status, old_p, new_p))
        else:
            if idx >= len(tokens):
                return [], f"Malformed git diff --name-status -z record for {status!r}"
            path_p = tokens[idx].replace("\\", "/")
            idx += 1
            old_p = None if status == "A" else path_p
            entries.append((status, old_p, path_p))
    return entries, None


def _git_show_text(root: Path, rev: str, rel_posix: str) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{rev}:{rel_posix}"],
            capture_output=True,
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8-sig", errors="replace")


def _iter_assigned_target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        out: List[str] = []
        for elt in target.elts:
            out.extend(_iter_assigned_target_names(elt))
        return out
    return []


def _is_allowlist_expr(node: ast.AST) -> bool:
    if isinstance(node, (ast.Tuple, ast.Set)):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _ALLOWLIST_CALL_NAMES


def _extract_func_defaults(node: ast.FunctionDef | ast.AsyncFunctionDef) -> Dict[str, str]:
    out: Dict[str, str] = {}
    pos_args = list(node.args.posonlyargs) + list(node.args.args)
    defaults = list(node.args.defaults)
    offset = len(pos_args) - len(defaults)
    for idx, default_expr in enumerate(defaults):
        out[pos_args[offset + idx].arg] = ast.dump(default_expr, include_attributes=False)
    for kw_arg, kw_def in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True):
        if kw_def is not None:
            out[kw_arg.arg] = ast.dump(kw_def, include_attributes=False)
    return out


def _is_enum_class(node: ast.ClassDef, known_enums: Set[str]) -> bool:
    for base in node.bases:
        if isinstance(base, ast.Name) and (base.id in _ENUM_BASE_NAMES or base.id in known_enums):
            return True
        if isinstance(base, ast.Attribute) and base.attr in _ENUM_BASE_NAMES:
            return True
    return False


def _extract_public_api_snapshot(
    source: str,
    filename: str,
) -> Tuple[
    Dict[str, int],
    Dict[str, int],
    Dict[str, Tuple[str, int, bool]],
    Dict[str, Tuple[Dict[str, str], int]],
    Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]],
]:
    tree = ast.parse(source, filename=filename)
    funcs: Dict[str, int] = {}
    classes: Dict[str, int] = {}
    consts: Dict[str, Tuple[str, int, bool]] = {}
    func_defaults: Dict[str, Tuple[Dict[str, str], int]] = {}
    enums: Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]] = {}
    known_enums: Set[str] = set()

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not stmt.name.startswith("_"):
                funcs[stmt.name] = stmt.lineno
                func_defaults[stmt.name] = (_extract_func_defaults(stmt), stmt.lineno)
        elif isinstance(stmt, ast.ClassDef):
            if not stmt.name.startswith("_"):
                classes[stmt.name] = stmt.lineno
                is_enum = _is_enum_class(stmt, known_enums)
                if is_enum:
                    known_enums.add(stmt.name)
                members: Dict[str, Tuple[str, int]] = {}
                for member in stmt.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if not member.name.startswith("_") or member.name in ("__init__", "__call__"):
                            func_defaults[f"{stmt.name}.{member.name}"] = (
                                _extract_func_defaults(member),
                                member.lineno,
                            )
                    elif is_enum and isinstance(member, ast.Assign):
                        val_dump = ast.dump(member.value, include_attributes=False)
                        for target in member.targets:
                            for mname in _iter_assigned_target_names(target):
                                if not mname.startswith("_"):
                                    members[mname] = (val_dump, member.lineno)
                    elif (
                        is_enum
                        and isinstance(member, ast.AnnAssign)
                        and isinstance(member.target, ast.Name)
                        and member.value is not None
                        and not member.target.id.startswith("_")
                    ):
                        members[member.target.id] = (
                            ast.dump(member.value, include_attributes=False),
                            member.lineno,
                        )
                if is_enum:
                    enums[stmt.name] = (stmt.lineno, members)
        elif isinstance(stmt, ast.Assign):
            val_dump = ast.dump(stmt.value, include_attributes=False)
            is_allowlist = _is_allowlist_expr(stmt.value)
            for target in stmt.targets:
                for name in _iter_assigned_target_names(target):
                    if _UPPER_SNAKE_RE.match(name):
                        consts[name] = (val_dump, stmt.lineno, is_allowlist)
        elif isinstance(stmt, ast.AnnAssign):
            if (
                isinstance(stmt.target, ast.Name)
                and stmt.value is not None
                and _UPPER_SNAKE_RE.match(stmt.target.id)
            ):
                consts[stmt.target.id] = (
                    ast.dump(stmt.value, include_attributes=False),
                    stmt.lineno,
                    _is_allowlist_expr(stmt.value),
                )
    return funcs, classes, consts, func_defaults, enums


def _extract_top_level_public_symbols(
    source: str,
    filename: str,
) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, Tuple[str, int]]]:
    funcs, classes, consts, _fdefs, _enums = _extract_public_api_snapshot(source, filename)
    return funcs, classes, {k: (v[0], v[1]) for k, v in consts.items()}


def _load_sdid_ack_manifest(
    root: Path,
    spec_path: Path,
    expected_diff_sha: str,
    explicit_manifest: Optional[Path | str],
) -> Optional[Dict[str, Any]]:
    if explicit_manifest is not None:
        raw_mp = Path(explicit_manifest)
        cand = raw_mp.resolve() if raw_mp.is_absolute() else (root / raw_mp).resolve()
        label = str(explicit_manifest)
        if not cand.is_file():
            raise SpecGuardError(f"[SpecApiDrift] no_spec_change manifest does not exist: {label}")
    else:
        cand = spec_path / SDID_ACK_FILENAME
        if not cand.is_file():
            return None
        label = cand.relative_to(root).as_posix()

    try:
        data = json.loads(cand.read_text(encoding="utf-8"), parse_constant=_reject_non_finite_json)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise SpecGuardError(f"[SpecApiDrift] Failed reading no_spec_change manifest {label}: {exc}") from exc

    if not isinstance(data, dict):
        raise SpecGuardError(f"[SpecApiDrift] no_spec_change manifest {label} must contain a JSON object")

    raw_sha = data.get("diff_sha256")
    if not isinstance(raw_sha, str) or not SHA256_HEX_RE.match(raw_sha.strip()):
        raise SpecGuardError(
            f"[SpecApiDrift] no_spec_change manifest {label} is missing valid 64-char hex 'diff_sha256' "
            f"(expected {expected_diff_sha})"
        )
    actual_sha = raw_sha.strip()
    if actual_sha != expected_diff_sha:
        raise SpecGuardError(
            f"[SpecApiDrift] Stale or mismatched diff_sha256 in {label}: "
            f"manifest has {actual_sha}, expected {expected_diff_sha}"
        )

    raw_nsc = data.get("no_spec_change")
    rationale = ""
    if isinstance(raw_nsc, str) and raw_nsc.strip():
        rationale = raw_nsc.strip()
    elif raw_nsc is True and isinstance(data.get("rationale"), str) and data["rationale"].strip():
        rationale = data["rationale"].strip()
    else:
        raise SpecGuardError(
            f"[SpecApiDrift] no_spec_change manifest {label} must provide a non-empty string 'no_spec_change' "
            "rationale (or no_spec_change=true with non-empty string 'rationale')"
        )

    covered_nodes: Optional[Set[str]] = None
    if "nodes" in data and data["nodes"] is not None:
        raw_nodes = data["nodes"]
        if (
            not isinstance(raw_nodes, list)
            or not raw_nodes
            or not all(isinstance(n, str) and n.strip() for n in raw_nodes)
        ):
            raise SpecGuardError(
                f"[SpecApiDrift] no_spec_change manifest {label} field 'nodes' must be a non-empty list of strings"
            )
        covered_nodes = {n.strip() for n in raw_nodes}

    return {
        "source": label,
        "diff_sha256": actual_sha,
        "rationale": rationale,
        "nodes": covered_nodes,
    }


def _git_diff_added_text(root: Path, merge_base: str, rel_posix: str) -> str:
    cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--unified=0", merge_base, "HEAD", "--", rel_posix]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=15.0)
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    return "\n".join(ln[1:] for ln in proc.stdout.splitlines() if ln.startswith("+") and not ln.startswith("+++"))


def _collect_stage2_provisional_spec_ref_nodes(
    root: Path,
    merge_base: str,
    *,
    node_caps: Dict[str, Set[str]],
    node_decs: Dict[str, Set[str]],
    caps_by_id: Dict[str, Dict[str, Any]],
    decs_by_id: Dict[str, Dict[str, Any]],
) -> Set[str]:
    """Return node IDs authorized by a Stage-1 provisional `DEC-*` / draft `CAP-*` cited via `Spec-Ref:` in `<merge_base>..HEAD`."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "log", "--format=%B", f"{merge_base}..HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode != 0 or not proc.stdout:
        return set()

    cited_ids: Set[str] = set()
    for line in proc.stdout.splitlines():
        m = _COMMIT_SPEC_REF_LINE_RE.match(line)
        if not m:
            continue
        raw_vals = m.group(1).strip().strip("`* ")
        for part in re.split(r"[\s,;]+", raw_vals):
            tok = part.strip("`*()[].,")
            if tok and _COMMIT_SPEC_REF_ID_RE.match(tok):
                cited_ids.add(tok)
    if not cited_ids:
        return set()

    authorized_nodes: Set[str] = set()
    for nid in node_caps:
        for did in node_decs.get(nid, set()) & cited_ids:
            dec = decs_by_id.get(did)
            if dec and str(dec.get("status") or "").strip() == "provisional":
                authorized_nodes.add(nid)
                break
        if nid in authorized_nodes:
            continue
        for cid in node_caps.get(nid, set()) & cited_ids:
            cap = caps_by_id.get(cid)
            if cap and str(cap.get("status") or "").strip() == "draft":
                authorized_nodes.add(nid)
                break
    return authorized_nodes


def _spec_doc_mentions_drift(text: str, node_id: str, rel_posix: str, symbol: str) -> bool:
    if rel_posix in text:
        return True
    base_name = Path(rel_posix).name
    if re.search(rf"(?<![A-Za-z0-9_]){re.escape(base_name)}(?![A-Za-z0-9_])", text):
        return True
    if re.search(rf"(?<![A-Za-z0-9_]){re.escape(node_id)}(?![A-Za-z0-9_])", text):
        return True
    candidates = [symbol]
    base_sym = symbol.split("(", 1)[0]
    if base_sym and base_sym not in candidates:
        candidates.append(base_sym)
    if "." in base_sym:
        owner, member = base_sym.split(".", 1)
        if owner and owner not in candidates:
            candidates.append(owner)
        if member and len(member) >= 3 and member not in ("__init__", "__call__") and member not in candidates:
            candidates.append(member)
    for cand in candidates:
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(cand)}(?![A-Za-z0-9_])", text):
            return True
    return False


def audit_spec_api_drift_impl(
    repo_root: Path,
    *,
    base_ref: str,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    no_spec_change_manifest: Optional[Path | str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed when `<merge-base>..HEAD` adds public API symbols or modifies `UPPER_SNAKE_CASE` constants without spec sync.

    Detects inside owned `module_globs`:
      - newly added top-level public functions or classes (`FunctionDef`, `AsyncFunctionDef`, `ClassDef` not starting with `_`),
      - added or modified top-level `UPPER_SNAKE_CASE` module-level constant assignments (`Assign` / `AnnAssign`).
    Requires either a matching `spec/` update in `<merge-base>..HEAD` covering the owning node's
    `CAP-*`/`CONTRACT-*`/`DEC-*` (or any updated `spec/` doc mentioning the node ID, module, or symbol),
    OR an explicit diff-SHA-256-bound `no_spec_change` rationale manifest.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="api_drift")
    except SpecGuardError as exc:
        return [f"[SpecApiDrift] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecApiDrift] Spec directory does not exist: {eff_spec_dir}"]
    spec_rel = spec_path.relative_to(root).as_posix()

    validated = validate_spec_fn(root, spec_dir=eff_spec_dir, config=cfg)
    if not validated["ok"]:
        return list(validated["errors"])

    merge_base, mb_err = resolve_merge_base(root, base_ref)
    if mb_err is not None or merge_base is None:
        return [f"[SpecApiDrift] {mb_err}"]

    excludes = [spec_rel, f"{spec_rel}/{SDID_ACK_FILENAME}"]
    try:
        _pp, pending_rel_drift, _sp, _sr = resolve_pending_dir(root, cfg, eff_spec_dir, None)
        excludes.append(pending_rel_drift)
    except SpecGuardError as exc:
        return [f"[SpecApiDrift] {exc}"]
    if no_spec_change_manifest is not None:
        raw_mp = Path(no_spec_change_manifest)
        resolved_mp = raw_mp.resolve() if raw_mp.is_absolute() else (root / raw_mp).resolve()
        try:
            excludes.append(resolved_mp.relative_to(root).as_posix())
        except ValueError:
            pass

    expected_diff_sha, sha_err = compute_merge_base_diff_sha256(root, merge_base, exclude_relpaths=excludes)
    if sha_err is not None or expected_diff_sha is None:
        return [f"[SpecApiDrift] {sha_err}"]

    ack_obj: Optional[Dict[str, Any]] = None
    ack_err: Optional[str] = None
    try:
        ack_obj = _load_sdid_ack_manifest(root, spec_path, expected_diff_sha, no_spec_change_manifest)
    except SpecGuardError as exc:
        ack_err = str(exc)
    if no_spec_change_manifest is not None and ack_err is not None:
        return [ack_err]

    diff_entries, ns_err = _collect_merge_base_name_status(root, merge_base)
    if ns_err is not None:
        return [f"[SpecApiDrift] {ns_err}"]

    nodes_by_id: Dict[str, Dict[str, Any]] = validated["nodes"]
    caps_by_id: Dict[str, Dict[str, Any]] = validated["capabilities"]
    decs_by_id: Dict[str, Dict[str, Any]] = validated["decisions"]
    hazards_by_id: Dict[str, Dict[str, Any]] = validated.get("hazards") or {}

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in sorted(nodes_by_id.items())
        if node.get("module_globs")
    }
    if not node_globs:
        return []

    def _matching_nodes(rel_posix: str) -> List[str]:
        return sorted(nid for nid, globs in node_globs.items() if any(match_module_glob(rel_posix, g) for g in globs))

    spec_prefixes = [f"{spec_rel}/"]
    if cfg.spec.hazards_dir is not None:
        try:
            haz_path = resolve_inside_root(cfg.spec.hazards_dir, root, field="hazards_dir", source="api_drift")
            haz_prefix = f"{haz_path.relative_to(root).as_posix()}/"
            if haz_prefix not in spec_prefixes:
                spec_prefixes.append(haz_prefix)
        except SpecGuardError:
            pass

    ignored_spec_names = {"SPEC_INDEX.md", "spec_graph.json", SDID_ACK_FILENAME}
    changed_spec_files: List[str] = []
    for status, _old_p, new_p in diff_entries:
        if status == "D":
            continue
        if any(new_p.startswith(pfx) for pfx in spec_prefixes) and Path(new_p).name not in ignored_spec_names:
            changed_spec_files.append(new_p)
    changed_spec_set = set(changed_spec_files)

    # Precompute node-scoped spec docs (excluding shared schemas & shared ADRs from blanket waivers)
    node_caps: Dict[str, Set[str]] = {
        nid: set(node.get("capabilities") or ()) | {cid for cid, cap in caps_by_id.items() if cap.get("owner_node") == nid}
        for nid, node in nodes_by_id.items()
    }
    schema_nodes: Dict[str, Set[str]] = {}
    dec_nodes: Dict[str, Set[str]] = {}
    node_decs: Dict[str, Set[str]] = {}
    for nid, cap_ids in node_caps.items():
        dids: Set[str] = set()
        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if cap:
                for sp in cap.get("schemas") or ():
                    schema_nodes.setdefault(sp, set()).add(nid)
                dids.update(cap.get("decisions") or ())
        for did, dec in decs_by_id.items():
            if set(dec.get("capabilities") or ()) & cap_ids:
                dids.add(did)
        node_decs[nid] = dids
        for did in dids:
            dec_nodes.setdefault(did, set()).add(nid)

    shared_schema_paths: Set[str] = {sp for sp, nids in schema_nodes.items() if len(nids) > 1}
    linked_spec_paths: Dict[str, Set[str]] = {}
    linked_spec_hints: Dict[str, str] = {}
    for nid in nodes_by_id:
        paths: Set[str] = set()
        hint_ids: List[str] = []
        cap_ids = node_caps[nid]
        for cid in sorted(cap_ids):
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            hint_ids.append(cid)
            paths.add(cap["path"])
            paths.update(cap.get("contracts") or ())
            if getattr(cfg.spec, "behavior_coverage_include_companion_refs", False):
                for c_rel in cap.get("contracts") or ():
                    for ref_p in resolve_contract_companion_refs(root, c_rel, spec_rel=spec_rel):
                        paths.add(ref_p.relative_to(root).as_posix())
            for sp in cap.get("schemas") or ():
                if sp not in shared_schema_paths and len(schema_nodes.get(sp, ())) == 1:
                    paths.add(sp)
        for did in sorted(node_decs[nid]):
            dec = decs_by_id.get(did)
            if dec and len(dec_nodes.get(did, ())) == 1:
                paths.add(dec["path"])
                hint_ids.append(did)
        for hid, haz in hazards_by_id.items():
            if nid in (haz.get("affected_nodes") or ()) or (set(haz.get("capabilities") or ()) & cap_ids):
                paths.add(haz["path"])
                paths.update(haz.get("mitigating_contracts") or ())
                hint_ids.append(hid)
        linked_spec_paths[nid] = paths
        linked_spec_hints[nid] = ", ".join(hint_ids) if hint_ids else f"{spec_rel}/"

    changed_spec_added_texts: Dict[str, str] = {}

    def _get_spec_added_text(sp: str) -> str:
        if sp not in changed_spec_added_texts:
            changed_spec_added_texts[sp] = _git_diff_added_text(root, merge_base, sp)
        return changed_spec_added_texts[sp]

    violations: List[str] = []
    drift_items: List[Tuple[str, int, str, str, str]] = []

    for status, old_p, new_p in diff_entries:
        if status == "D" or not new_p.endswith(".py"):
            continue
        owning_nodes = _matching_nodes(new_p)
        if not owning_nodes:
            continue

        new_src = _git_show_text(root, "HEAD", new_p)
        if new_src is None:
            violations.append(f"[SpecApiDrift] Unable to read HEAD:{new_p} from git")
            continue
        try:
            new_funcs, new_classes, new_consts, new_fdefs, new_enums = _extract_public_api_snapshot(new_src, new_p)
        except SyntaxError as exc:
            violations.append(f"[SpecApiDrift] SyntaxError in HEAD:{new_p}:{exc.lineno}: {exc.msg}")
            continue

        old_funcs: Dict[str, int] = {}
        old_classes: Dict[str, int] = {}
        old_consts: Dict[str, Tuple[str, int, bool]] = {}
        old_fdefs: Dict[str, Tuple[Dict[str, str], int]] = {}
        old_enums: Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]] = {}
        if old_p is not None and not status.startswith("C"):
            old_src = _git_show_text(root, merge_base, old_p)
            if old_src is not None:
                try:
                    old_funcs, old_classes, old_consts, old_fdefs, old_enums = _extract_public_api_snapshot(
                        old_src, old_p
                    )
                except SyntaxError:
                    old_funcs, old_classes, old_consts, old_fdefs, old_enums = {}, {}, {}, {}, {}

        changed_symbols: List[Tuple[int, str, str]] = []
        for fname, lineno in sorted(new_funcs.items()):
            if fname not in old_funcs:
                changed_symbols.append((lineno, "func", fname))
        for cname, lineno in sorted(new_classes.items()):
            if cname not in old_classes:
                changed_symbols.append((lineno, "class", cname))
        for kname, (new_val, lineno, _is_allow) in sorted(new_consts.items()):
            if kname not in old_consts or old_consts[kname][0] != new_val:
                changed_symbols.append((lineno, "const", kname))
        for kname, (_old_val, _old_lineno, was_allow) in sorted(old_consts.items()):
            if was_allow and kname not in new_consts:
                changed_symbols.append((1, "allowlist", kname))
        for fn_key, (new_defs, lineno) in sorted(new_fdefs.items()):
            if fn_key not in old_fdefs:
                continue
            old_defs = old_fdefs[fn_key][0]
            if old_defs != new_defs:
                for pname in sorted(set(old_defs.keys()) | set(new_defs.keys())):
                    if old_defs.get(pname) != new_defs.get(pname):
                        changed_symbols.append((lineno, "default_param", f"{fn_key}({pname})"))
        for ename, (class_lineno, new_members) in sorted(new_enums.items()):
            if ename not in old_classes:
                continue
            old_members = old_enums[ename][1] if ename in old_enums else {}
            for mname in sorted(set(old_members.keys()) | set(new_members.keys())):
                if mname not in old_members:
                    changed_symbols.append((new_members[mname][1], "enum", f"{ename}.{mname}"))
                elif mname not in new_members:
                    changed_symbols.append((class_lineno, "enum", f"{ename}.{mname}"))
                elif old_members[mname][0] != new_members[mname][0]:
                    changed_symbols.append((new_members[mname][1], "enum", f"{ename}.{mname}"))
        for ename, (_old_lineno, old_members) in sorted(old_enums.items()):
            if ename in new_classes and ename not in new_enums:
                class_lineno = new_classes[ename]
                for mname in sorted(old_members):
                    changed_symbols.append((class_lineno, "enum", f"{ename}.{mname}"))

        for lineno, kind, sym in sorted(changed_symbols):
            for nid in owning_nodes:
                drift_items.append((new_p, lineno, kind, sym, nid))

    bounds_drift_viols = audit_schema_bounds_api_drift(
        root,
        cfg,
        spec_rel=spec_rel,
        diff_entries=diff_entries,
        git_show_fn=_git_show_text,
        merge_base=merge_base,
        has_valid_ack=ack_obj is not None,
    )
    violations.extend(bounds_drift_viols)

    if not drift_items:
        return violations

    mention_candidate_files = [
        sp for sp in changed_spec_files if sp not in shared_schema_paths and not sp.endswith(".schema.json")
    ]
    stage2_provisional_nodes = (
        _collect_stage2_provisional_spec_ref_nodes(
            root,
            merge_base,
            node_caps=node_caps,
            node_decs=node_decs,
            caps_by_id=caps_by_id,
            decs_by_id=decs_by_id,
        )
        if cfg.spec.workflow_mode == "spec_first"
        else set()
    )
    unresolved: List[Tuple[str, int, str, str, str]] = []
    for rel_p, lineno, kind, sym, nid in drift_items:
        if linked_spec_paths.get(nid, set()) & changed_spec_set:
            continue
        if nid in stage2_provisional_nodes:
            continue
        if any(_spec_doc_mentions_drift(_get_spec_added_text(sp), nid, rel_p, sym) for sp in mention_candidate_files):
            continue
        if ack_obj is not None and (ack_obj["nodes"] is None or nid in ack_obj["nodes"]):
            continue
        unresolved.append((rel_p, lineno, kind, sym, nid))

    if unresolved:
        if ack_err is not None:
            violations.append(ack_err)
        for rel_p, lineno, kind, sym, nid in unresolved:
            violations.append(
                f"[SpecApiDrift] {rel_p}:{lineno} ({kind} `{sym}`, node '{nid}') changed since {base_ref} "
                f"without matching {spec_rel}/ update (linked: {linked_spec_hints[nid]}) or "
                f"diff-SHA-bound no_spec_change ack (diff_sha256={expected_diff_sha})"
            )

    return violations


def _git_ls_tree_files(root: Path, rev: str, rel_paths: Sequence[str]) -> Tuple[Set[str], Optional[str]]:
    cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", rev, "--", *rel_paths]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=15.0)
    except (OSError, subprocess.SubprocessError) as exc:
        return set(), f"Failed running git ls-tree at {rev[:12]}: {exc}"
    if proc.returncode != 0:
        return set(), f"git ls-tree failed at {rev[:12]}: {(proc.stderr or proc.stdout or '').strip()}"
    return {ln.strip().replace("\\", "/") for ln in proc.stdout.splitlines() if ln.strip()}, None


def _is_under_strict_src(
    rel_posix: str,
    strict_prefixes: Sequence[str],
    source_exts: Set[str],
    ignore_globs: Sequence[str],
) -> bool:
    if Path(rel_posix).suffix.lower() not in source_exts or any(match_module_glob(rel_posix, pat) for pat in ignore_globs):
        return False
    return any(pfx == "." or rel_posix == pfx or rel_posix.startswith(pfx + "/") for pfx in strict_prefixes)


def audit_spec_first_diff_impl(
    repo_root: Path,
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    base_ref: Optional[str] = None,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    force: bool = False,
    use_cache: bool = True,
) -> List[str]:
    """Fail closed with `[SpecFirstMissingSpec]` when `spec_first` mode adds unspec'd modules/symbols."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if cfg.spec.workflow_mode != "spec_first" and not force:
        return []
    if base_ref is None or not str(base_ref).strip():
        return ["[SpecFirstMissingSpec] --base-ref is required when spec.workflow_mode == 'spec_first'"]

    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="spec_first")
    except SpecGuardError as exc:
        return [f"[SpecFirstMissingSpec] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecFirstMissingSpec] Spec directory does not exist: {eff_spec_dir}"]
    spec_rel = spec_path.relative_to(root).as_posix()
    merge_base, mb_err = resolve_merge_base(root, base_ref)
    if mb_err is not None or merge_base is None:
        return [f"[SpecFirstMissingSpec] {mb_err}"]

    strict_prefixes = tuple(str(d).replace("\\", "/").strip("/") for d in cfg.rule0.strict_src_dirs if str(d).strip())
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    segments = build_spec_first_diff_segments(root, merge_base, str(base_ref))

    # Fast diff pre-filter (DEC-017): inspect git diff --name-status and strict_src symbol additions first.
    precomputed_segments: List[Tuple[str, str, str, List[Tuple[str, Optional[str], str, str]]]] = []
    any_spec_touched = False
    violations: List[str] = []
    for prev_rev, curr_rev, step_label in segments:
        diff_entries, ns_err = (
            collect_worktree_diff_entries(root, prev_rev, cfg.rule0.skip_dirs)
            if curr_rev == "HEAD"
            else _collect_merge_base_name_status(root, prev_rev, curr_rev)
        )
        if ns_err is not None:
            return [f"[SpecFirstMissingSpec] {ns_err}"]
        if diff_touches_any_spec_prefix(diff_entries, spec_rel, cfg):
            any_spec_touched = True
        strict_added: List[Tuple[str, Optional[str], str, str]] = []
        for status, old_p, new_p in diff_entries:
            if status == "D" or not _is_under_strict_src(new_p, strict_prefixes, source_exts, ignore_globs):
                continue
            added_reason: Optional[str] = "new module" if status == "A" else None
            if added_reason is None and new_p.endswith(".py"):
                new_src = read_worktree_or_git_text(root, curr_rev, new_p, _git_show_text)
                if new_src is None:
                    violations.append(f"[SpecFirstMissingSpec] Unable to read {curr_rev[:12]}:{new_p}")
                    continue
                try:
                    new_funcs, new_classes, _nc = _extract_top_level_public_symbols(new_src, new_p)
                except SyntaxError as exc:
                    violations.append(f"[SpecFirstMissingSpec] SyntaxError in {curr_rev[:12]}:{new_p}:{exc.lineno}: {exc.msg}")
                    continue
                old_funcs, old_classes = {}, {}
                if old_p is not None and not status.startswith("C"):
                    old_src = _git_show_text(root, prev_rev, old_p)
                    if old_src is not None:
                        try:
                            old_funcs, old_classes, _oc = _extract_top_level_public_symbols(old_src, old_p)
                        except SyntaxError:
                            old_funcs, old_classes = {}, {}
                added_syms = sorted((set(new_funcs) - set(old_funcs)) | (set(new_classes) - set(old_classes)))
                if added_syms:
                    added_reason = f"new public symbol(s): {', '.join(added_syms)}"
            if added_reason is not None:
                strict_added.append((status, old_p, new_p, added_reason))
        if strict_added:
            precomputed_segments.append((prev_rev, curr_rev, step_label, strict_added))

    has_brownfield_ratchet = cfg.spec.unspecd_node_cap is not None or bool(cfg.spec.spec_first_legacy_nodes)
    can_short_circuit = use_cache and cfg.rule0.use_ast_cache
    if can_short_circuit and not precomputed_segments and not any_spec_touched and not violations and not has_brownfield_ratchet:
        return []

    validated = validate_spec_fn(root, spec_dir=eff_spec_dir, config=cfg, use_cache=use_cache)
    if not validated["ok"]:
        return list(validated["errors"])
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    if has_brownfield_ratchet and all(p_rev != merge_base for p_rev, _c, _l, _s in precomputed_segments):
        load_git_base_node_ids(root, merge_base, graph_rel, violations, cfg=cfg, step_label=str(base_ref))
    if not precomputed_segments:
        return violations

    # Also enforce probe-to-production goal-gap distillation gate on newly added strict_src_dirs modules
    all_segment_entries: List[Tuple[str, Optional[str], str]] = []
    for prev_rev, curr_rev, _step_label, _strict_added in precomputed_segments:
        seg_entries, seg_err = (
            collect_worktree_diff_entries(root, prev_rev, cfg.rule0.skip_dirs)
            if curr_rev == "HEAD"
            else _collect_merge_base_name_status(root, prev_rev, curr_rev)
        )
        if seg_err is None:
            all_segment_entries.extend(seg_entries)
    if all_segment_entries:
        violations.extend(
            audit_probe_to_production_distillation(
                root, validated, cfg, diff_entries=all_segment_entries, base_ref=merge_base
            )
        )

    nodes_by_id, caps_by_id, decs_by_id = validated["nodes"], validated["capabilities"], validated["decisions"]
    enforced_tiers = set(cfg.spec.spec_first_tiers)
    node_globs = {nid: tuple(n.get("module_globs") or ()) for nid, n in sorted(nodes_by_id.items()) if n.get("module_globs")}
    _all_bindings, unspecd_governed_nodes = compute_node_spec_bindings(
        nodes_by_id, caps_by_id, decs_by_id, spec_first_tiers=cfg.spec.spec_first_tiers
    )
    node_cap_paths, node_all_paths = compute_node_cap_and_all_paths(nodes_by_id, caps_by_id, decs_by_id)

    for prev_rev, curr_rev, step_label, strict_added in precomputed_segments:
        base_spec_files, ls_err = _git_ls_tree_files(root, prev_rev, [spec_rel])
        if ls_err is not None:
            return [f"[SpecFirstMissingSpec] {ls_err}"]
        base_node_ids, base_specd_nodes = load_git_base_node_ids(
            root, prev_rev, graph_rel, violations,
            base_spec_files=base_spec_files, spec_rel=spec_rel, cfg=cfg, step_label=step_label,
        )
        curr_spec_files: Optional[Set[str]] = None
        if curr_rev != "HEAD":
            curr_spec_files, cls_err = _git_ls_tree_files(root, curr_rev, [spec_rel])
            if cls_err is not None:
                return [f"[SpecFirstMissingSpec] {cls_err}"]

        for _status, _old_p, new_p, added_reason in strict_added:
            owning_nodes = sorted(nid for nid, globs in node_globs.items() if any(match_module_glob(new_p, g) for g in globs))
            if not owning_nodes:
                violations.append(f"[SpecFirstMissingSpec] {new_p} ({added_reason}) under strict_src_dirs has no owning node/spec pre-existing at {step_label}")
                continue
            for nid in owning_nodes:
                tier = str(nodes_by_id[nid].get("tier") or "")
                if enforced_tiers and tier not in enforced_tiers:
                    continue
                preexisting = node_all_paths[nid] & base_spec_files
                new_caps = (
                    ((node_cap_paths[nid] & curr_spec_files) - base_spec_files)
                    if curr_spec_files is not None
                    else (node_cap_paths[nid] - base_spec_files)
                )
                if not preexisting:
                    if is_brownfield_exempt_unspecd_node(
                        nid, preexisting_specs=preexisting, unspecd_governed_nodes=unspecd_governed_nodes,
                        base_node_ids=base_node_ids, base_specd_nodes=base_specd_nodes, cfg=cfg,
                    ):
                        continue
                    violations.append(
                        f"[SpecFirstMissingSpec] {new_p} ({added_reason}, node '{nid}', tier '{tier}') has no "
                        f"pre-existing owning CAP-*/DEC-*/CONTRACT-* at {step_label} (spec.workflow_mode='spec_first')"
                    )
                elif new_caps:
                    violations.append(
                        f"[SpecFirstMissingSpec] {new_p} ({added_reason}, node '{nid}', tier '{tier}') introduces "
                        f"new capability spec(s) {sorted(new_caps)} in the same diff instead of landing "
                        f"the spec first at {step_label} (spec.workflow_mode='spec_first')"
                    )
    return violations


def _collect_pending_rationale_by_target(root: Path, cfg: ProjectConfig, spec_dir: str) -> Dict[str, List[Tuple[str, Dict[str, Any], str]]]:
    by_target: Dict[str, List[Tuple[str, Dict[str, Any], str]]] = {}
    try:
        pending_path, _pr, _sp, _sr = resolve_pending_dir(root, cfg, spec_dir, None)
    except SpecGuardError:
        return by_target
    if not pending_path.is_dir():
        return by_target
    for entry in sorted(pending_path.glob("*.md")):
        if entry.is_symlink() or not entry.is_file():
            continue
        rel = entry.relative_to(root).as_posix()
        try:
            parsed = parse_yaml_subset_frontmatter(entry.read_text(encoding="utf-8"), source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError):
            continue
        targets = parsed.frontmatter.get("targets")
        if isinstance(targets, list):
            for tid in targets:
                if isinstance(tid, str) and tid.strip():
                    by_target.setdefault(tid.strip(), []).append((rel, parsed.frontmatter, parsed.body))
    return by_target


def _find_amendment_rationale_signals(
    *,
    root: Path,
    old_text: str,
    cur_text: str,
    known_triggers: Sequence[str],
    pending_hits: Sequence[Tuple[str, Dict[str, Any], str]],
) -> List[str]:
    added_blob = "\n".join(
        ln[1:]
        for ln in difflib.unified_diff(old_text.splitlines(), cur_text.splitlines(), lineterm="")
        if ln.startswith("+") and not ln.startswith("+++")
    )
    pending_chunks: List[str] = []
    pending_resolved: List[str] = []
    for _p_rel, p_fm, p_body in pending_hits:
        if isinstance(p_fm.get("evidence_refs"), list):
            pending_chunks.extend(str(x) for x in p_fm["evidence_refs"] if isinstance(x, str))
        if isinstance(p_fm.get("resolve_reopen_triggers"), list):
            pending_resolved.extend(str(x) for x in p_fm["resolve_reopen_triggers"] if isinstance(x, str) and x.strip())
        if isinstance(p_fm.get("rationale"), str) and p_fm["rationale"].strip():
            pending_chunks.append(p_fm["rationale"].strip())
        if p_body.strip():
            pending_chunks.append(p_body.strip())

    search_blob = "\n".join([added_blob, *pending_chunks])
    signals: List[str] = []
    seen: Set[str] = set()

    def _add(sig: str) -> None:
        if sig not in seen:
            seen.add(sig)
            signals.append(sig)

    for m in _RUN_REF_RE.finditer(search_blob):
        r_id = m.group(1).rstrip(".,;:`\"')")
        if r_id:
            _add(f"run:{r_id}")
    for m in _TEST_REF_RE.finditer(search_blob):
        t_rel = m.group(1).rstrip(".,;:`\"')")
        if not t_rel:
            continue
        try:
            resolved = resolve_inside_root(t_rel, root, field="amendment_test_ref", source="SpecAmendments")
        except SpecGuardError:
            continue
        if resolved.is_file():
            _add(f"test:{t_rel}")
    lower_blob = search_blob.lower()
    for trig in known_triggers:
        t_clean = trig.strip()
        if t_clean and (t_clean.lower() in lower_blob or t_clean in pending_resolved):
            _add(f"reopen_trigger:{t_clean}")
    for m in _REOPEN_TRIGGER_CITE_RE.finditer(search_blob):
        _add(f"reopen_trigger:{m.group(1).strip()}")
    return signals


_H2_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")


def _is_symlink_or_junction_diff(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _has_symlink_or_junction_component_diff(raw_path: Path, *, stop_at: Optional[Path] = None) -> bool:
    """Walk every path component from ``raw_path`` up to ``stop_at`` BEFORE resolving symlinks."""
    stop_res = stop_at.resolve() if stop_at is not None else None
    norm = Path(os.path.normpath(str(raw_path)))
    darwin_sys_aliases = {Path("/var"), Path("/tmp"), Path("/etc")} if sys.platform == "darwin" else set()
    cur = norm
    while True:
        if stop_res is not None:
            try:
                if cur == stop_res:
                    break
            except OSError:
                return True
        if cur not in darwin_sys_aliases and _is_symlink_or_junction_diff(cur):
            return True
        if stop_res is not None and not _is_symlink_or_junction_diff(cur):
            try:
                if cur.exists() and cur.resolve() == stop_res:
                    break
            except OSError:
                return True
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return False


def _extract_h2_section_body(markdown_body: str, heading: str) -> str:
    """CommonMark fence-aware extraction of ALL non-fenced occurrences of an H2 ``heading``."""
    lines = markdown_body.splitlines()
    collecting = False
    in_fence = False
    fence_char = ""
    fence_len = 0
    sections: List[List[str]] = []
    current: List[str] = []
    for ln in lines:
        stripped_l = ln.lstrip()
        stripped = ln.strip()
        if not in_fence:
            m_open = _H2_FENCE_OPEN_RE.match(stripped_l)
            if m_open:
                run = m_open.group(1)
                if not (run[0] == "`" and "`" in stripped_l[len(run) :]):
                    in_fence = True
                    fence_char = run[0]
                    fence_len = len(run)
                    if collecting and stripped:
                        current.append(stripped)
                    continue
            if stripped == heading:
                if collecting:
                    sections.append(current)
                collecting = True
                current = []
                continue
            if collecting and stripped.startswith("## "):
                sections.append(current)
                collecting = False
                current = []
                continue
            if collecting and stripped:
                current.append(stripped)
        else:
            if collecting and stripped:
                current.append(stripped)
            if stripped_l.startswith(fence_char * fence_len) and stripped_l.lstrip(fence_char).strip() == "":
                in_fence = False
                fence_char = ""
                fence_len = 0
    if collecting:
        sections.append(current)
    return "\n".join(x for sec in sections for x in sec if x)


def _compute_files_merge_base_diff_sha256(
    root: Path,
    merge_base: str,
    files: Sequence[str],
) -> Tuple[Optional[str], Optional[str]]:
    clean_files = sorted({str(p).replace("\\", "/").removeprefix("./").strip() for p in files if str(p).strip()})
    if not clean_files:
        return None, "Editorial amendment manifest 'files' must be a non-empty list of repo-relative paths"
    cmd = [
        "git",
        "-C",
        str(root),
        "-c",
        "core.quotepath=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "color.diff=never",
        "diff",
        "--no-ext-diff",
        "--no-color",
        "--unified=3",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--diff-algorithm=myers",
        "--binary",
        merge_base,
        "--",
        *clean_files,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False, timeout=30.0)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed computing editorial diff SHA-256 against {merge_base[:12]}: {exc}"
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        return None, f"git diff failed computing editorial diff SHA-256 against {merge_base[:12]}: {detail}"
    if not proc.stdout:
        return None, (
            f"Editorial amendment manifest files have an empty git diff against {merge_base[:12]} "
            "(refusing empty-diff sha256)"
        )
    return hashlib.sha256(proc.stdout).hexdigest(), None


def compute_accepted_spec_diff_sha256(
    repo_root: Path,
    base_ref: str,
    files: Sequence[str],
) -> str:
    """Compute canonical SHA-256 of `<merge-base>..working-tree` diff over ``files`` for `--editorial-amendment-manifest` (`#74`)."""
    root = Path(repo_root).resolve()
    merge_base, mb_err = resolve_merge_base(root, base_ref)
    if mb_err is not None or merge_base is None:
        raise SpecGuardError(mb_err or f"Unable to resolve merge-base for {base_ref!r}")
    norm_files: List[str] = []
    for raw_f in files:
        raw_str = str(raw_f).strip()
        if not raw_str or Path(raw_str).is_absolute():
            raise SpecGuardError(f"[SpecEditorialManifest] files entry {raw_f!r} must be a non-empty repo-relative path")
        if _has_symlink_or_junction_component_diff(root / raw_str, stop_at=root):
            raise SpecGuardError(f"[SpecEditorialManifest] Refusing symlinked path component in {raw_f!r}")
        resolved = resolve_inside_root(raw_str, root, field="files", source="EditorialManifest")
        norm_files.append(resolved.relative_to(root).as_posix())
    digest, err = _compute_files_merge_base_diff_sha256(root, merge_base, norm_files)
    if err is not None or digest is None:
        raise SpecGuardError(err or "Failed computing editorial diff SHA-256")
    return digest


def _load_editorial_amendment_manifest(
    root: Path,
    merge_base: str,
    manifest_arg: Path | str,
) -> Dict[str, Any]:
    raw_mp = Path(manifest_arg)
    if raw_mp.is_absolute():
        lex_under_root = raw_mp.parts[: len(root.parts)] == root.parts
        if _has_symlink_or_junction_component_diff(raw_mp, stop_at=root if lex_under_root else None):
            raise SpecGuardError(f"[SpecEditorialManifest] Refusing symlinked manifest or parent dir: {manifest_arg}")
        cand = raw_mp.resolve()
        label = str(manifest_arg)
    else:
        raw_joined = root / raw_mp
        if _has_symlink_or_junction_component_diff(raw_joined, stop_at=root):
            raise SpecGuardError(f"[SpecEditorialManifest] Refusing symlinked manifest or parent dir: {manifest_arg}")
        try:
            cand = resolve_inside_root(str(manifest_arg), root, field="editorial_amendment_manifest", source="SpecAmendments")
        except SpecGuardError as exc:
            raise SpecGuardError(f"[SpecEditorialManifest] {exc}") from exc
        label = cand.relative_to(root).as_posix()

    if not cand.is_file():
        raise SpecGuardError(f"[SpecEditorialManifest] Manifest file does not exist: {label}")

    try:
        data = json.loads(cand.read_text(encoding="utf-8"), parse_constant=_reject_non_finite_json)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise SpecGuardError(f"[SpecEditorialManifest] Failed parsing {label}: {exc}") from exc

    if not isinstance(data, dict):
        raise SpecGuardError(f"[SpecEditorialManifest] {label} must contain a JSON object")

    if data.get("manifest_type") != "editorial_hygiene":
        raise SpecGuardError(
            f"[SpecEditorialManifest] {label}: 'manifest_type' must be 'editorial_hygiene', got {data.get('manifest_type')!r}"
        )

    raw_files = data.get("files")
    if not isinstance(raw_files, list) or not raw_files or not all(isinstance(f, str) and f.strip() for f in raw_files):
        raise SpecGuardError(
            f"[SpecEditorialManifest] {label}: 'files' must be a non-empty list of repo-relative spec file paths"
        )
    allowed_files: Set[str] = set()
    for f_item in raw_files:
        if Path(f_item.strip()).is_absolute():
            raise SpecGuardError(
                f"[SpecEditorialManifest] {label}: 'files' entry {f_item!r} must be repo-relative"
            )
        raw_fp = root / f_item.strip()
        if _has_symlink_or_junction_component_diff(raw_fp, stop_at=root):
            raise SpecGuardError(
                f"[SpecEditorialManifest] {label}: refusing symlinked file or parent dir {f_item!r} in 'files'"
            )
        try:
            resolved_f = resolve_inside_root(f_item.strip(), root, field="files", source=label)
        except SpecGuardError as exc:
            raise SpecGuardError(f"[SpecEditorialManifest] {label}: {exc}") from exc
        allowed_files.add(resolved_f.relative_to(root).as_posix())

    cold_audit = data.get("cold_audit")
    if not isinstance(cold_audit, Mapping):
        raise SpecGuardError(
            f"[SpecEditorialManifest] {label}: missing required 'cold_audit' attestation object"
        )
    if cold_audit.get("mode") != "B":
        raise SpecGuardError(
            f"[SpecEditorialManifest] {label}: cold_audit.mode must be 'B', got {cold_audit.get('mode')!r}"
        )
    p0 = cold_audit.get("p0")
    p1 = cold_audit.get("p1")
    if (
        isinstance(p0, bool)
        or not isinstance(p0, int)
        or p0 != 0
        or isinstance(p1, bool)
        or not isinstance(p1, int)
        or p1 != 0
    ):
        raise SpecGuardError(
            f"[SpecEditorialManifest] {label}: cold_audit requires integer p0=0 and p1=0, got p0={p0!r}, p1={p1!r}"
        )
    auditor = cold_audit.get("auditor")
    summary = cold_audit.get("summary")
    if not isinstance(auditor, str) or not auditor.strip():
        raise SpecGuardError(f"[SpecEditorialManifest] {label}: cold_audit.auditor must be a non-empty string")
    if not isinstance(summary, str) or not summary.strip():
        raise SpecGuardError(f"[SpecEditorialManifest] {label}: cold_audit.summary must be a non-empty string")

    expected_sha, sha_err = _compute_files_merge_base_diff_sha256(root, merge_base, sorted(allowed_files))
    if sha_err is not None or expected_sha is None:
        raise SpecGuardError(f"[SpecEditorialManifest] {label}: {sha_err}")

    raw_sha = data.get("diff_sha256")
    if not isinstance(raw_sha, str) or not SHA256_HEX_RE.match(raw_sha.strip()):
        raise SpecGuardError(
            f"[SpecEditorialManifest] {label}: missing valid 64-char lowercase hex 'diff_sha256' (expected {expected_sha})"
        )
    actual_sha = raw_sha.strip()
    if actual_sha != expected_sha:
        raise SpecGuardError(
            f"[SpecEditorialManifest] {label}: stale or mismatched diff_sha256: "
            f"manifest has {actual_sha}, expected {expected_sha}"
        )

    return {
        "source": label,
        "manifest_type": "editorial_hygiene",
        "diff_sha256": actual_sha,
        "files": allowed_files,
        "cold_audit": {
            "mode": "B",
            "p0": 0,
            "p1": 0,
            "auditor": auditor.strip(),
            "summary": summary.strip(),
        },
    }


def audit_accepted_spec_amendments_impl(
    repo_root: Path,
    *,
    base_ref: str,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    fail_on_unacked: bool = False,
    editorial_amendment_manifest: Optional[Path | str] = None,
    check_amendment_rationale: bool = False,
) -> Dict[str, Any]:
    """Audit `provisional -> accepted` / `open -> mitigated` promotions and already-`accepted` amendments."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    def _fail(errs: Sequence[str], mb: Optional[str] = None) -> Dict[str, Any]:
        return {
            "ok": False,
            "errors": list(errs),
            "base_ref": base_ref,
            "merge_base": mb,
            "conformance_promotions": [],
            "amended_accepted_specs": [],
            "track_graduations": [],
        }

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="SpecAmendments")
    except SpecGuardError as exc:
        return _fail([f"[SpecAmendments] {exc}"])
    if not spec_path.is_dir():
        return _fail([f"[SpecAmendments] Spec directory does not exist: {eff_spec_dir}"])
    spec_rel = spec_path.relative_to(root).as_posix()

    validated = validate_spec_fn(root, spec_dir=eff_spec_dir, hazards_dir=hazards_dir, config=cfg)
    if not validated["ok"]:
        return _fail(validated["errors"])
    merge_base, mb_err = resolve_merge_base(root, base_ref)
    if mb_err is not None or merge_base is None:
        return _fail([f"[SpecAmendments] {mb_err}"])
    diff_entries, ns_err = _collect_merge_base_name_status(root, merge_base)
    if ns_err is not None:
        return _fail([f"[SpecAmendments] {ns_err}"], mb=merge_base)

    editorial_manifest: Optional[Dict[str, Any]] = None
    if editorial_amendment_manifest is not None:
        try:
            editorial_manifest = _load_editorial_amendment_manifest(root, merge_base, editorial_amendment_manifest)
        except SpecGuardError as exc:
            return _fail([str(exc)], mb=merge_base)

    new_to_old: Dict[str, Optional[str]] = {new_p: old_p for _st, old_p, new_p in diff_entries}
    pending_by_target = _collect_pending_rationale_by_target(root, cfg, eff_spec_dir)
    decs_by_id, caps_by_id, hazards_by_id = validated["decisions"], validated["capabilities"], validated.get("hazards") or {}
    errors: List[str] = []
    warnings: List[str] = []
    eff_rat_policy = (
        "error"
        if check_amendment_rationale
        else str(getattr(cfg.spec, "amendment_rationale_policy", "off") or "off")
    )
    if check_amendment_rationale and getattr(cfg.spec, "amendment_rationale_policy", "off") != "error":
        errors.extend(audit_amendment_rationale(root, cfg, spec_dir=eff_spec_dir, force=True))
    conformance_promotions: List[Dict[str, Any]] = []
    amended_accepted_specs: List[Dict[str, Any]] = []

    all_docs: List[Tuple[str, str, Dict[str, Any]]] = [
        *[("capability", cid, caps_by_id[cid]) for cid in sorted(caps_by_id)],
        *[("decision", did, decs_by_id[did]) for did in sorted(decs_by_id)],
        *[("hazard", hid, hazards_by_id[hid]) for hid in sorted(hazards_by_id)],
    ]
    for kind, doc_id, entry in all_docs:
        rel = entry["path"]
        old_rel = new_to_old.get(rel, rel)
        old_text = _git_show_text(root, merge_base, old_rel) if old_rel is not None else None
        if old_text is None:
            continue
        try:
            cur_text = resolve_inside_root(rel, root, field="spec_path", source="SpecAmendments").read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[SpecAmendments] {rel}: {exc}")
            continue
        if cur_text == old_text:
            continue
        try:
            old_parsed = parse_yaml_subset_frontmatter(
                old_text,
                source=f"{merge_base[:12]}:{old_rel}",
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if kind == "decision" else (),
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS if kind in ("decision", "hazard") else (),
            )
            old_fm = old_parsed.frontmatter
            cur_parsed = parse_yaml_subset_frontmatter(
                cur_text,
                source=rel,
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if kind == "decision" else (),
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS if kind in ("decision", "hazard") else (),
            )
        except SpecGuardError as exc:
            errors.append(f"[SpecAmendments] {exc}")
            continue

        old_status = str(old_fm.get("status") or "").strip()
        new_status = str(entry.get("status") or "").strip()
        if (kind in ("capability", "decision") and old_status == "provisional" and new_status == "accepted") or (
            kind == "hazard" and old_status == "open" and new_status == "mitigated"
        ):
            vtests = list(entry.get("verification_tests") or ())
            neg_vtests = list(entry.get("negative_verification_tests") or ())
            if not vtests:
                errors.append(f"[SpecVerificationTests] {rel} ({doc_id}): transitioning {old_status!r} -> {new_status!r} requires non-empty existing 'verification_tests'")
            else:
                validate_verification_test_refs(
                    vtests, repo_root=root, rel=rel, prefix="[SpecVerificationTests]", field="verification_tests", errors=errors
                )
            if (kind == "hazard" and new_status == "mitigated") or (
                kind == "decision" and old_status == "provisional" and new_status == "accepted" and entry.get("anti_specs")
            ):
                if not neg_vtests:
                    errors.append(
                        f"[SpecVerificationTests] [SpecNegativeVerificationTest] {rel} ({doc_id}): "
                        f"transitioning {old_status!r} -> {new_status!r} requires non-empty 'negative_verification_tests' "
                        "(node IDs with negative assertions)"
                    )
            if neg_vtests:
                validate_verification_test_refs(
                    neg_vtests,
                    repo_root=root,
                    rel=rel,
                    prefix="[SpecVerificationTests]",
                    field="negative_verification_tests",
                    errors=errors,
                    require_node_id=True,
                    require_negative_assertion=True,
                )
            ev_refs = list(entry.get("evidence_refs") or ())
            if kind == "decision" and not ev_refs:
                errors.append(f"[SpecVerificationTests] {rel} ({doc_id}): transitioning 'provisional' -> 'accepted' requires non-empty 'evidence_refs'")
            promo_entry: Dict[str, Any] = {
                "id": doc_id, "kind": kind, "path": rel, "from_status": old_status, "to_status": new_status,
                "verification_tests": vtests, "evidence_refs": ev_refs,
            }
            if neg_vtests:
                promo_entry["negative_verification_tests"] = neg_vtests
            conformance_promotions.append(promo_entry)
            continue

        if kind in ("capability", "decision") and old_status == "accepted":
            known_triggers: List[str] = []
            if kind == "decision":
                if isinstance(old_fm.get("reopen_triggers"), list):
                    known_triggers.extend(str(t) for t in old_fm["reopen_triggers"] if isinstance(t, str) and t.strip())
            else:
                for did in entry.get("decisions") or ():
                    if did in decs_by_id:
                        known_triggers.extend(decs_by_id[did].get("reopen_triggers") or ())
            signals = _find_amendment_rationale_signals(
                root=root, old_text=old_text, cur_text=cur_text, known_triggers=known_triggers, pending_hits=pending_by_target.get(doc_id, ()),
            )
            editorial_ack_blocked: List[str] = []
            if editorial_manifest is not None and rel in editorial_manifest["files"]:
                # STRICT FAIL-CLOSED INVARIANT (#74): editorial hygiene manifest can NEVER cover
                # status, reopen_triggers, or anti_specs mutations!
                if old_status != new_status:
                    editorial_ack_blocked.append(f"status ({old_status!r} -> {new_status!r})")
                if kind == "decision":
                    old_trigs = list(old_fm.get("reopen_triggers") or ())
                    new_trigs = list(entry.get("reopen_triggers") or ())
                    if old_trigs != new_trigs:
                        editorial_ack_blocked.append("reopen_triggers")
                    old_antis = list(old_fm.get("anti_specs") or ())
                    new_antis = list(entry.get("anti_specs") or ())
                    old_anti_body = _extract_h2_section_body(old_parsed.body, "## Anti-Specs (Do Not Rebuild)")
                    cur_anti_body = _extract_h2_section_body(cur_parsed.body, "## Anti-Specs (Do Not Rebuild)")
                    if old_antis != new_antis or old_anti_body != cur_anti_body:
                        editorial_ack_blocked.append("anti_specs")
                if editorial_ack_blocked:
                    errors.append(
                        f"[SpecEditorialManifestViolation] {rel} ({doc_id}): editorial hygiene manifest "
                        f"`{editorial_manifest['source']}` cannot acknowledge protected semantic change(s): "
                        f"{', '.join(editorial_ack_blocked)}"
                    )
                else:
                    signals.append(
                        f"editorial_hygiene_manifest:{editorial_manifest['source']} (cold_audit=Mode B, p0=0, p1=0)"
                    )

            has_rationale = bool(signals)
            amended_accepted_specs.append(
                {"id": doc_id, "kind": kind, "path": rel, "from_status": "accepted", "to_status": new_status, "has_evidence_rationale": has_rationale, "rationale_signals": signals}
            )
            if fail_on_unacked and not has_rationale and not editorial_ack_blocked:
                errors.append(
                    f"[SpecAcceptedAmendment] {rel} ({doc_id}): already-accepted spec modified since {base_ref} "
                    "without evidence-backed rationale (cite run:<id>, existing test:<path>, a reopen_trigger, "
                    "or a diff-SHA-256-bound --editorial-amendment-manifest verified by Mode B cold audit)"
                )
            if (
                kind == "decision"
                and eff_rat_policy != "off"
                and not (editorial_manifest is not None and rel in editorial_manifest["files"] and not editorial_ack_blocked)
            ):
                has_fm_rat, fm_rat_issues = decision_frontmatter_has_amendment_rationale(cur_parsed.frontmatter)
                if not has_fm_rat or fm_rat_issues:
                    detail = f" ({'; '.join(fm_rat_issues)})" if fm_rat_issues else ""
                    rat_msg = (
                        f"[SpecAmendmentRationaleMissing] {rel} ({doc_id}): accepted decision modified since {base_ref} "
                        f"without a non-empty 'amendment_rationale' or rationale entries in 'amendment_history'{detail}"
                    )
                    if eff_rat_policy == "error":
                        errors.append(rat_msg)
                    else:
                        warnings.append(rat_msg)

    cap_prefix, dec_prefix = f"{spec_rel}/capabilities/CAP-", f"{spec_rel}/decisions/DEC-"
    for status, old_p, _new_p in diff_entries:
        if status != "D" or old_p is None or not old_p.endswith(".md") or not (old_p.startswith(cap_prefix) or old_p.startswith(dec_prefix)):
            continue
        old_text = _git_show_text(root, merge_base, old_p)
        if old_text is None:
            continue
        try:
            old_fm = parse_yaml_subset_frontmatter(
                old_text,
                source=f"{merge_base[:12]}:{old_p}",
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if old_p.startswith(dec_prefix) else (),
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS if old_p.startswith(dec_prefix) else (),
            ).frontmatter
        except SpecGuardError:
            continue
        if str(old_fm.get("status") or "").strip() == "accepted":
            doc_id = str(old_fm.get("id") or Path(old_p).stem).strip()
            kind = "capability" if old_p.startswith(cap_prefix) else "decision"
            if editorial_manifest is not None and old_p in editorial_manifest["files"]:
                errors.append(
                    f"[SpecEditorialManifestViolation] {old_p} ({doc_id}): editorial hygiene manifest cannot acknowledge deletion of an accepted spec"
                )
            amended_accepted_specs.append(
                {"id": doc_id, "kind": kind, "path": old_p, "from_status": "accepted", "to_status": "deleted", "has_evidence_rationale": False, "rationale_signals": []}
            )
            if fail_on_unacked:
                errors.append(f"[SpecAcceptedAmendment] {old_p} ({doc_id}): already-accepted spec deleted since {base_ref} without evidence-backed rationale")

    # Enforce Research -> Engineering node graduation gate and probe-to-production distillation goal gate
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    base_graph_text = _git_show_text(root, merge_base, graph_rel)
    grad_res = audit_research_to_engineering_graduation(
        root,
        validated,
        cfg,
        base_graph_text=base_graph_text,
        base_ref=base_ref,
    )
    if not grad_res["ok"]:
        errors.extend(grad_res["errors"])

    distill_errors = audit_probe_to_production_distillation(
        root,
        validated,
        cfg,
        diff_entries=diff_entries,
        base_ref=merge_base,
    )
    if distill_errors:
        errors.extend(distill_errors)

    res_out: Dict[str, Any] = {
        "ok": not errors,
        "errors": errors,
        "base_ref": base_ref,
        "merge_base": merge_base,
        "conformance_promotions": conformance_promotions,
        "amended_accepted_specs": amended_accepted_specs,
        "track_graduations": grad_res["track_graduations"],
    }
    if warnings:
        res_out["warnings"] = warnings
    if editorial_manifest is not None:
        res_out["editorial_amendment_manifest"] = {
            "source": editorial_manifest["source"],
            "diff_sha256": editorial_manifest["diff_sha256"],
            "files": sorted(editorial_manifest["files"]),
            "cold_audit": editorial_manifest["cold_audit"],
        }
    return res_out



