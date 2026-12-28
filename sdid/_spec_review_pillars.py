"""SDID Pillar 1 (Proof of Design) and Pillar 3 (Proof of Evaluation) builders for `SdidPlugin.on_review_pack` (`DEC-012`, `DEC-021`, `#213`).

Owned by `spec_engine`; imports strictly from `config_core`, `spec_engine`, `ledger_engine`, and Python stdlib.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_brownfield import collect_first_parent_merges
from sdid._spec_parity import parse_test_ref, test_node_has_negative_assertion, validate_verification_test_refs
from sdid._spec_pending import (
    SDID_ACK_FILENAME,
    SHA256_HEX_RE,
    compute_merge_base_diff_sha256,
    resolve_pending_dir,
)
from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    parse_yaml_subset_frontmatter,
)
from sdid.config import ProjectConfig
from sdid.ledger import compare_ledger_runs, load_ledger_entries, verify_split_audit_block
from sdid.spec import (
    audit_accepted_spec_amendments,
    audit_spec_api_drift,
    audit_spec_first_diff,
    audit_spec_graph_imports,
    audit_spec_module_coverage,
    audit_unmapped_source_roots,
    check_index_fresh,
    match_module_glob,
    resolve_inside_root,
    validate_pending_fragments,
    validate_spec,
)

GIT_TIMEOUT_S = 20.0
_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_ENUM_BASE_NAMES: frozenset[str] = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "ReprEnum"})
_ALLOWLIST_CALL_NAMES: frozenset[str] = frozenset({"frozenset", "set", "tuple"})

HOTSPOT_KIND_PRIORITY: Dict[str, int] = {
    "rule0_ok_exemption": 0,
    "accepted_spec_amendment": 1,
    "anti_spec_or_reopen_trigger_edit": 2,
    "hazard_touch": 3,
    "test_deleted": 4,
    "test_skipped": 5,
    "test_assertion_weakened": 6,
    "security_or_hook_boundary": 7,
    "ci_or_release_workflow": 8,
    "mock_target": 9,
}


def run_git_review(
    root: Path,
    args: Sequence[str],
    *,
    timeout: float = GIT_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
    )


def _norm_relpath(raw: str) -> str:
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def is_under_any_dir_prefix(rel_posix: str, dirs: Sequence[str]) -> bool:
    for raw_d in dirs:
        clean = str(raw_d or "").replace("\\", "/").strip("/")
        if not clean:
            continue
        if clean == "." or rel_posix == clean or rel_posix.startswith(f"{clean}/"):
            return True
    return False


def collect_diff_name_status(
    root: Path,
    merge_base_sha: str,
    git_head_sha: str,
    *,
    exclude_relpaths: Sequence[str] = (),
) -> List[Tuple[str, Optional[str], str]]:
    """Return `(status_code, old_relpath_or_none, new_relpath)` for `<merge_base_sha>..<git_head_sha>`."""
    excluded = {_norm_relpath(r) for r in exclude_relpaths if r}
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-status",
            "-z",
            merge_base_sha,
            git_head_sha,
        ],
        capture_output=True,
        check=False,
        timeout=GIT_TIMEOUT_S,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"[ReceiptGitError] git diff --name-status failed: {detail}")

    tokens = proc.stdout.decode("utf-8", errors="replace").split("\x00")
    entries: List[Tuple[str, Optional[str], str]] = []
    idx = 0
    while idx < len(tokens):
        st = tokens[idx].strip()
        idx += 1
        if not st:
            continue
        code = st[0]
        if code in ("R", "C"):
            if idx + 1 >= len(tokens):
                break
            old_p = _norm_relpath(tokens[idx])
            new_p = _norm_relpath(tokens[idx + 1])
            idx += 2
            if new_p in excluded:
                continue
            entries.append((st, old_p, new_p))
        else:
            if idx >= len(tokens):
                break
            rel_p = _norm_relpath(tokens[idx])
            idx += 1
            if rel_p in excluded:
                continue
            old_p = None if code == "A" else rel_p
            entries.append((st, old_p, rel_p))
    return entries


def _git_show_blob_text(root: Path, rev: str, rel_posix: str) -> Optional[str]:
    proc = run_git_review(root, ["show", f"{rev}:{rel_posix}"])
    if proc.returncode != 0:
        return None
    return proc.stdout


def first_changed_line_in_diff(root: Path, merge_base_sha: str, git_head_sha: str, rel_posix: str) -> int:
    proc = run_git_review(
        root,
        ["diff", "-U0", "--no-ext-diff", merge_base_sha, git_head_sha, "--", rel_posix],
    )
    if proc.returncode == 0:
        for raw in proc.stdout.splitlines():
            if raw.startswith("@@ "):
                m = re.search(r"\+(\d+)", raw)
                if m:
                    return max(1, int(m.group(1)))
    return 1


def _dedup_strings(items: Sequence[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in items:
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def dedup_and_sort_hotspots(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    seen_key: Set[Tuple[Any, ...]] = set()
    cleaned: List[Dict[str, Any]] = []
    for raw in items:
        kind = str(raw["kind"])
        path = str(raw["path"])
        line_val = raw.get("line")
        line = int(line_val) if isinstance(line_val, int) and not isinstance(line_val, bool) and line_val >= 1 else None
        sym_val = raw.get("symbol")
        symbol = str(sym_val) if isinstance(sym_val, str) and sym_val.strip() else None
        detail = str(raw["detail"]).strip()
        dedup_sig = (kind, path, line) if kind == "rule0_ok_exemption" else (kind, path, line, symbol, detail)
        if dedup_sig in seen_key:
            continue
        seen_key.add(dedup_sig)
        cleaned.append({"kind": kind, "path": path, "line": line, "symbol": symbol, "detail": detail})
    cleaned.sort(
        key=lambda h: (
            HOTSPOT_KIND_PRIORITY.get(h["kind"], 99),
            h["path"],
            h["line"] if h["line"] is not None else 0,
            h["symbol"] or "",
            h["detail"],
        )
    )
    return cleaned


def _extract_public_api_snapshot(
    source: str,
    rel_posix: str,
) -> Tuple[
    Dict[str, int],
    Dict[str, int],
    Dict[str, Tuple[str, int, bool]],
    Dict[str, Tuple[Dict[str, str], int]],
    Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]],
]:
    tree = ast.parse(source, filename=rel_posix)
    funcs: Dict[str, int] = {}
    classes: Dict[str, int] = {}
    consts: Dict[str, Tuple[str, int, bool]] = {}
    func_defaults: Dict[str, Tuple[Dict[str, str], int]] = {}
    enums: Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]] = {}

    def _record_defaults(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str) -> None:
        defs: Dict[str, str] = {}
        pos_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args)
        pos_defs = list(fn_node.args.defaults)
        offset = len(pos_args) - len(pos_defs)
        for idx_d, d_expr in enumerate(pos_defs):
            defs[pos_args[offset + idx_d].arg] = ast.dump(d_expr, include_attributes=False)
        for kw_arg, kw_def in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults, strict=True):
            if kw_def is not None:
                defs[kw_arg.arg] = ast.dump(kw_def, include_attributes=False)
        func_defaults[qualname] = (defs, fn_node.lineno)

    def _is_allowlist_expr(expr: Optional[ast.expr]) -> bool:
        if expr is None:
            return False
        if isinstance(expr, (ast.Set, ast.Tuple, ast.List)):
            return True
        if isinstance(expr, ast.Call):
            fn = expr.func
            if isinstance(fn, ast.Name) and fn.id in _ALLOWLIST_CALL_NAMES:
                return True
        return False

    def _is_enum_class(cls_node: ast.ClassDef) -> bool:
        for base in cls_node.bases:
            bname = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else "")
            if bname in _ENUM_BASE_NAMES:
                return True
        return False

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not stmt.name.startswith("_"):
                funcs[stmt.name] = stmt.lineno
                _record_defaults(stmt, stmt.name)
        elif isinstance(stmt, ast.ClassDef):
            if not stmt.name.startswith("_"):
                classes[stmt.name] = stmt.lineno
                for sub in stmt.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if not sub.name.startswith("_") or sub.name in ("__init__", "__call__"):
                            _record_defaults(sub, f"{stmt.name}.{sub.name}")
                if _is_enum_class(stmt):
                    members: Dict[str, Tuple[str, int]] = {}
                    for sub in stmt.body:
                        if isinstance(sub, ast.Assign) and sub.value is not None:
                            val_dump = ast.dump(sub.value, include_attributes=False)
                            for tgt in sub.targets:
                                if isinstance(tgt, ast.Name) and not tgt.id.startswith("_"):
                                    members[tgt.id] = (val_dump, sub.lineno)
                        elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.value is not None:
                            if not sub.target.id.startswith("_"):
                                members[sub.target.id] = (ast.dump(sub.value, include_attributes=False), sub.lineno)
                    enums[stmt.name] = (stmt.lineno, members)
        elif isinstance(stmt, ast.Assign):
            val_dump = ast.dump(stmt.value, include_attributes=False)
            is_allow = _is_allowlist_expr(stmt.value)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and _UPPER_SNAKE_RE.match(tgt.id):
                    consts[tgt.id] = (val_dump, stmt.lineno, is_allow)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            if _UPPER_SNAKE_RE.match(stmt.target.id):
                val_dump = ast.dump(stmt.value, include_attributes=False) if stmt.value is not None else "<unassigned>"
                consts[stmt.target.id] = (val_dump, stmt.lineno, _is_allowlist_expr(stmt.value))

    return funcs, classes, consts, func_defaults, enums


def _collect_public_api_changes(
    root: Path,
    *,
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    node_globs: Mapping[str, Sequence[str]],
) -> Tuple[List[str], Dict[str, List[str]]]:
    all_symbols: Set[str] = set()
    by_node: Dict[str, Set[str]] = {}

    for status, old_p, new_p in diff_entries:
        if status == "D" or not new_p.endswith(".py"):
            continue
        owning_nodes = sorted(
            nid for nid, globs in node_globs.items() if any(match_module_glob(new_p, g) for g in globs)
        )
        if not owning_nodes:
            continue

        new_src = _git_show_blob_text(root, git_head_sha, new_p)
        if new_src is None:
            continue
        try:
            new_funcs, new_classes, new_consts, new_fdefs, new_enums = _extract_public_api_snapshot(new_src, new_p)
        except SyntaxError:
            continue

        old_funcs: Dict[str, int] = {}
        old_classes: Dict[str, int] = {}
        old_consts: Dict[str, Tuple[str, int, bool]] = {}
        old_fdefs: Dict[str, Tuple[Dict[str, str], int]] = {}
        old_enums: Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]] = {}
        if old_p is not None and not status.startswith("C"):
            old_src = _git_show_blob_text(root, merge_base_sha, old_p)
            if old_src is not None:
                try:
                    old_funcs, old_classes, old_consts, old_fdefs, old_enums = _extract_public_api_snapshot(
                        old_src, old_p
                    )
                except SyntaxError:
                    old_funcs, old_classes, old_consts, old_fdefs, old_enums = {}, {}, {}, {}, {}

        file_syms: List[str] = []
        for fname in sorted(new_funcs):
            if fname not in old_funcs:
                file_syms.append(f"{new_p}:func:{fname}")
        for cname in sorted(new_classes):
            if cname not in old_classes:
                file_syms.append(f"{new_p}:class:{cname}")
        for kname, (new_val, _ln, _is_allow) in sorted(new_consts.items()):
            if kname not in old_consts or old_consts[kname][0] != new_val:
                file_syms.append(f"{new_p}:const:{kname}")
        for kname, (_old_val, _old_ln, was_allow) in sorted(old_consts.items()):
            if was_allow and kname not in new_consts:
                file_syms.append(f"{new_p}:allowlist:{kname}")
        for fn_key, (new_defs, _ln) in sorted(new_fdefs.items()):
            if fn_key not in old_fdefs:
                continue
            old_defs = old_fdefs[fn_key][0]
            if old_defs != new_defs:
                for pname in sorted(set(old_defs) | set(new_defs)):
                    if old_defs.get(pname) != new_defs.get(pname):
                        file_syms.append(f"{new_p}:default_param:{fn_key}({pname})")
        for ename, (_cls_ln, new_members) in sorted(new_enums.items()):
            if ename not in old_classes:
                continue
            old_members = old_enums[ename][1] if ename in old_enums else {}
            for mname in sorted(set(old_members) | set(new_members)):
                if (
                    mname not in old_members
                    or mname not in new_members
                    or old_members[mname][0] != new_members[mname][0]
                ):
                    file_syms.append(f"{new_p}:enum:{ename}.{mname}")
        for ename, (_old_ln, old_members) in sorted(old_enums.items()):
            if ename in new_classes and ename not in new_enums:
                for mname in sorted(old_members):
                    file_syms.append(f"{new_p}:enum:{ename}.{mname}")

        for sym_entry in file_syms:
            all_symbols.add(sym_entry)
            for nid in owning_nodes:
                by_node.setdefault(nid, set()).add(sym_entry)

    return sorted(all_symbols), {nid: sorted(syms) for nid, syms in sorted(by_node.items())}


def _check_valid_no_spec_change_ack(
    root: Path,
    cfg: ProjectConfig,
    spec_path: Path,
    spec_rel: str,
    merge_base_sha: str,
    explicit_manifest: Optional[Path | str],
    ack_errors: List[str],
) -> bool:
    manifest_path = (
        (Path(explicit_manifest).resolve() if Path(explicit_manifest).is_absolute() else (root / explicit_manifest).resolve())
        if explicit_manifest is not None
        else (spec_path / SDID_ACK_FILENAME)
    )
    if not manifest_path.is_file():
        return False
    try:
        _pp, pending_rel, _sp, _sr = resolve_pending_dir(root, cfg, spec_rel, None)
    except SpecGuardError as exc:
        ack_errors.append(f"[SpecApiDrift] {exc}")
        return False
    excludes = [spec_rel, pending_rel, f"{spec_rel}/{SDID_ACK_FILENAME}"]
    try:
        excludes.append(manifest_path.relative_to(root).as_posix())
    except ValueError as exc:
        ack_errors.append(f"[SpecApiDrift] Invalid no_spec_change manifest path {manifest_path}: {exc}")
        return False
    expected_sha, sha_err = compute_merge_base_diff_sha256(root, merge_base_sha, exclude_relpaths=excludes)
    if sha_err is not None or expected_sha is None:
        ack_errors.append(f"[SpecApiDrift] {sha_err or 'Failed computing diff SHA-256'}")
        return False
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        ack_errors.append(f"[SpecApiDrift] Failed parsing {manifest_path.name}: {exc}")
        return False
    if not isinstance(data, dict):
        ack_errors.append(f"[SpecApiDrift] {manifest_path.name} must contain a JSON object")
        return False
    raw_sha = data.get("diff_sha256")
    rationale = data.get("rationale")
    return (
        data.get("kind") == "no_spec_change"
        and isinstance(raw_sha, str)
        and bool(SHA256_HEX_RE.match(raw_sha.strip()))
        and raw_sha.strip() == expected_sha
        and isinstance(rationale, str)
        and len(rationale.strip()) >= 8
    )


_PILLAR_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")


def _extract_h2_section_text(markdown_body: str, heading: str) -> str:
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
            m_open = _PILLAR_FENCE_OPEN_RE.match(stripped_l)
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


def _looks_like_trailing_editorial_note(old_anti_body: str, new_anti_body: str) -> bool:
    """Return True when `new_anti_body` preserves `old_anti_body` verbatim and only appends trailing editorial/italic lines."""
    if not old_anti_body or not new_anti_body.startswith(old_anti_body):
        return False
    suffix = new_anti_body[len(old_anti_body) :].strip()
    if not suffix:
        return False
    tail_lines = [ln.strip() for ln in suffix.splitlines() if ln.strip()]
    if not tail_lines:
        return False
    editorial_markers = (
        "editorial",
        "hygiene",
        "amended",
        "amendment",
        "run:",
        "test:",
        "reopen_trigger:",
        "scrub",
    )
    for ln in tail_lines:
        is_italic = (ln.startswith("*") and ln.endswith("*") and len(ln) >= 3) or (
            ln.startswith("_") and ln.endswith("_") and len(ln) >= 3
        )
        low = ln.lower()
        has_marker = any(mk in low for mk in editorial_markers)
        if not (is_italic or has_marker):
            return False
    return True


def _detect_anti_spec_and_hazard_tampering(
    root: Path,
    *,
    spec_rel: str,
    hazards_rel: Optional[str],
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
) -> Tuple[List[str], List[str], List[Dict[str, Any]]]:
    dec_prefix = f"{spec_rel}/decisions/DEC-"
    haz_prefixes = [f"{spec_rel}/hazards/HAZ-"]
    if hazards_rel:
        alt_haz = f"{hazards_rel.rstrip('/')}/HAZ-"
        if alt_haz not in haz_prefixes:
            haz_prefixes.append(alt_haz)

    anti_edits: List[str] = []
    touched_hazards: List[str] = []
    hotspots: List[Dict[str, Any]] = []

    for status, old_p, new_p in diff_entries:
        is_dec = new_p.startswith(dec_prefix) and new_p.endswith(".md")
        is_haz = any(new_p.startswith(hp) for hp in haz_prefixes) and new_p.endswith(".md")
        if not (is_dec or is_haz):
            continue

        doc_stem = Path(new_p).stem
        if is_haz:
            touched_hazards.append(f"{doc_stem} ({new_p}): {status}")
            hotspots.append(
                {
                    "kind": "hazard_touch",
                    "path": new_p,
                    "line": 1,
                    "symbol": doc_stem,
                    "detail": f"Hazard specification `{doc_stem}` modified in diff (status={status})",
                }
            )

        lookup_old = old_p if old_p is not None else new_p
        if status == "A":
            continue
        old_text = _git_show_blob_text(root, merge_base_sha, lookup_old)
        if old_text is None:
            continue
        try:
            old_parsed = parse_yaml_subset_frontmatter(
                old_text,
                source=f"{merge_base_sha[:12]}:{lookup_old}",
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if is_dec else (),
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS if (is_dec or is_haz) else (),
            )
        except SpecGuardError:
            continue
        old_anti = list(old_parsed.frontmatter.get("anti_specs") or ())
        old_trig = list(old_parsed.frontmatter.get("reopen_triggers") or ())
        old_anti_body = _extract_h2_section_text(old_parsed.body, "## Anti-Specs (Do Not Rebuild)") if is_dec else ""

        if status == "D":
            if old_anti or old_trig:
                msg = f"{doc_stem} ({lookup_old}): deleted pre-existing spec containing anti_specs/reopen_triggers"
                anti_edits.append(msg)
                hotspots.append(
                    {
                        "kind": "anti_spec_or_reopen_trigger_edit",
                        "path": lookup_old,
                        "line": 1,
                        "symbol": doc_stem,
                        "detail": msg,
                    }
                )
            continue

        new_text = _git_show_blob_text(root, git_head_sha, new_p)
        if new_text is None:
            fp = root / new_p
            if fp.is_file():
                new_text = fp.read_text(encoding="utf-8", errors="replace")
        if new_text is None:
            continue
        try:
            new_parsed = parse_yaml_subset_frontmatter(
                new_text,
                source=new_p,
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if is_dec else (),
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS if (is_dec or is_haz) else (),
            )
        except SpecGuardError:
            continue

        new_anti = list(new_parsed.frontmatter.get("anti_specs") or ())
        new_trig = list(new_parsed.frontmatter.get("reopen_triggers") or ())
        new_anti_body = _extract_h2_section_text(new_parsed.body, "## Anti-Specs (Do Not Rebuild)") if is_dec else ""

        changed_parts: List[str] = []
        trailing_editorial_hint = ""
        if old_anti != new_anti or (is_dec and old_anti_body != new_anti_body):
            changed_parts.append("anti_specs")
            if (
                is_dec
                and old_anti == new_anti
                and _looks_like_trailing_editorial_note(old_anti_body, new_anti_body)
            ):
                trailing_editorial_hint = (
                    " (hint: trailing editorial note appears appended inside '## Anti-Specs (Do Not Rebuild)' "
                    "without a preceding H2 heading — move editorial notes under a dedicated "
                    "'## Editorial Hygiene Amendments' H2 heading so Anti-Specs stays untouched)"
                )
        if old_trig != new_trig:
            changed_parts.append("reopen_triggers")

        if changed_parts:
            joined = " & ".join(changed_parts)
            msg = f"{doc_stem} ({new_p}): modified {joined}{trailing_editorial_hint}"
            anti_edits.append(msg)
            hotspots.append(
                {
                    "kind": "anti_spec_or_reopen_trigger_edit",
                    "path": new_p,
                    "line": 1,
                    "symbol": doc_stem,
                    "detail": f"Modified existing `{joined}` in `{doc_stem}`{trailing_editorial_hint}",
                }
            )

    return sorted(anti_edits), sorted(touched_hazards), hotspots




def _expand_spec_test_refs_to_nodes(
    root: Path,
    refs: Sequence[str],
) -> Tuple[List[str], List[str]]:
    pos_nodes: Set[str] = set()
    neg_nodes: Set[str] = set()
    ast_cache: Dict[Path, ast.Module] = {}

    for ref in refs:
        file_part, node_parts, err = parse_test_ref(ref)
        if err is not None:
            continue
        fp = (root / file_part).resolve()
        if not fp.is_file() or not file_part.endswith(".py"):
            pos_nodes.add(ref)
            continue
        if fp not in ast_cache:
            try:
                ast_cache[fp] = ast.parse(fp.read_text(encoding="utf-8"), filename=file_part)
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
        tree = ast_cache[fp]
        if node_parts:
            pos_nodes.add(ref)
            cur_body: Sequence[ast.stmt] = tree.body
            found_fn: Optional[ast.FunctionDef | ast.AsyncFunctionDef] = None
            for cls_name in node_parts[:-1]:
                cls_node = next(
                    (s for s in cur_body if isinstance(s, ast.ClassDef) and s.name == cls_name),
                    None,
                )
                if cls_node is None:
                    cur_body = ()
                    break
                cur_body = cls_node.body
            if cur_body:
                found_fn = next(
                    (
                        s
                        for s in cur_body
                        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == node_parts[-1]
                    ),
                    None,
                )
            if found_fn is not None and test_node_has_negative_assertion(found_fn):
                neg_nodes.add(ref)
        else:
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.startswith("test_"):
                    nid = f"{file_part}::{stmt.name}"
                    pos_nodes.add(nid)
                    if test_node_has_negative_assertion(stmt):
                        neg_nodes.add(nid)
                elif isinstance(stmt, ast.ClassDef):
                    for sub in stmt.body:
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name.startswith("test_"):
                            nid = f"{file_part}::{stmt.name}::{sub.name}"
                            pos_nodes.add(nid)
                            if test_node_has_negative_assertion(sub):
                                neg_nodes.add(nid)

    return sorted(pos_nodes), sorted(neg_nodes)


def _git_ls_tree_spec_files(root: Path, rev: str, spec_rel: str) -> Set[str]:
    proc = run_git_review(root, ["ls-tree", "-r", "--name-only", rev, "--", spec_rel])
    if proc.returncode != 0:
        return set()
    return {_norm_relpath(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()}


def _audit_spec_first_train_aware(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_base_ref: str,
    eff_spec_dir: str,
    spec_rel: str,
    merge_base_sha: str,
    git_head_sha: str,
    validated: Mapping[str, Any],
) -> List[str]:
    """Enforce `spec_first` directly on linear branches and step-by-step across `--no-ff` integration merges."""
    direct_viols = audit_spec_first_diff(root, base_ref=eff_base_ref, spec_dir=eff_spec_dir, config=cfg)
    if not direct_viols:
        return []

    eff_base_sha, eff_head_sha, merges = collect_first_parent_merges(root, merge_base_sha, git_head_sha)
    if not merges:
        return direct_viols

    checkpoints: List[str] = [eff_base_sha, *merges]
    if checkpoints[-1] != eff_head_sha:
        checkpoints.append(eff_head_sha)

    nodes_by_id = validated.get("nodes") or {}
    caps_by_id = validated.get("capabilities") or {}
    decs_by_id = validated.get("decisions") or {}
    enforced_tiers = set(cfg.spec.spec_first_tiers)
    strict_prefixes = tuple(str(d).replace("\\", "/").strip("/") for d in cfg.rule0.strict_src_dirs if str(d).strip())
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    node_globs = {
        nid: tuple(n.get("module_globs") or ())
        for nid, n in sorted(nodes_by_id.items())
        if n.get("module_globs")
    }

    node_cap_paths: Dict[str, Set[str]] = {}
    node_all_spec_paths: Dict[str, Set[str]] = {}
    for nid, node in nodes_by_id.items():
        cap_ids = set(node.get("capabilities") or ()) | {
            cid for cid, c in caps_by_id.items() if c.get("owner_node") == nid
        }
        c_paths: Set[str] = set()
        a_paths: Set[str] = set()
        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            c_paths.add(cap["path"])
            a_paths.add(cap["path"])
            a_paths.update(cap.get("contracts") or ())
            a_paths.update(decs_by_id[did]["path"] for did in (cap.get("decisions") or ()) if did in decs_by_id)
        a_paths.update(dec["path"] for dec in decs_by_id.values() if set(dec.get("capabilities") or ()) & cap_ids)
        node_cap_paths[nid] = c_paths
        node_all_spec_paths[nid] = a_paths

    step_violations: List[str] = []
    for prev_sha, curr_sha in zip(checkpoints[:-1], checkpoints[1:], strict=True):
        step_entries = collect_diff_name_status(root, prev_sha, curr_sha)
        prev_spec_files: Optional[Set[str]] = None
        curr_spec_files: Optional[Set[str]] = None

        for status, old_p, new_p in step_entries:
            if status == "D" or Path(new_p).suffix.lower() not in source_exts:
                continue
            if any(match_module_glob(new_p, pat) for pat in ignore_globs):
                continue
            if not is_under_any_dir_prefix(new_p, strict_prefixes):
                continue

            added_reason: Optional[str] = "new module" if status == "A" else None
            if added_reason is None and new_p.endswith(".py"):
                new_src = _git_show_blob_text(root, curr_sha, new_p)
                if new_src is None:
                    step_violations.append(f"[SpecFirstMissingSpec] Unable to read {curr_sha[:12]}:{new_p} from git")
                    continue
                try:
                    new_funcs, new_classes, _nc, _nfd, _ne = _extract_public_api_snapshot(new_src, new_p)
                except SyntaxError as exc:
                    step_violations.append(
                        f"[SpecFirstMissingSpec] SyntaxError in {curr_sha[:12]}:{new_p}:{exc.lineno}: {exc.msg}"
                    )
                    continue
                old_funcs: Dict[str, int] = {}
                old_classes: Dict[str, int] = {}
                if old_p is not None and not status.startswith("C"):
                    old_src = _git_show_blob_text(root, prev_sha, old_p)
                    if old_src is not None:
                        try:
                            old_funcs, old_classes, _oc, _ofd, _oe = _extract_public_api_snapshot(old_src, old_p)
                        except SyntaxError:
                            old_funcs, old_classes = {}, {}
                added_syms = sorted((set(new_funcs) - set(old_funcs)) | (set(new_classes) - set(old_classes)))
                if added_syms:
                    added_reason = f"new public symbol(s): {', '.join(added_syms)}"
            if added_reason is None:
                continue

            owning_nodes = sorted(
                nid for nid, globs in node_globs.items() if any(match_module_glob(new_p, g) for g in globs)
            )
            if not owning_nodes:
                step_violations.append(
                    f"[SpecFirstMissingSpec] {new_p} ({added_reason}) under strict_src_dirs has no owning node/spec "
                    f"pre-existing at {prev_sha[:12]}"
                )
                continue

            if prev_spec_files is None:
                prev_spec_files = _git_ls_tree_spec_files(root, prev_sha, spec_rel)
            if curr_spec_files is None:
                curr_spec_files = _git_ls_tree_spec_files(root, curr_sha, spec_rel)

            for nid in owning_nodes:
                tier = str(nodes_by_id[nid].get("tier") or "")
                if enforced_tiers and tier not in enforced_tiers:
                    continue
                preexisting = node_all_spec_paths.get(nid, set()) & prev_spec_files
                newly_added_caps = (node_cap_paths.get(nid, set()) & curr_spec_files) - prev_spec_files
                if not preexisting:
                    step_violations.append(
                        f"[SpecFirstMissingSpec] {new_p} ({added_reason}, node '{nid}', tier '{tier}') has no "
                        f"pre-existing owning CAP-*/DEC-*/CONTRACT-* at train base {prev_sha[:12]} "
                        "(spec.workflow_mode='spec_first')"
                    )
                elif newly_added_caps:
                    step_violations.append(
                        f"[SpecFirstMissingSpec] {new_p} ({added_reason}, node '{nid}', tier '{tier}') introduces "
                        f"new capability spec(s) {sorted(newly_added_caps)} in the same PR step "
                        f"({prev_sha[:12]}..{curr_sha[:12]}) instead of landing the spec first "
                        "(spec.workflow_mode='spec_first')"
                    )

    return step_violations


def compute_pillar_design_and_spec_links(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_base_ref: str,
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    spec_dir_override: Optional[str],
    hazards_dir_override: Optional[str],
    no_spec_change_manifest: Optional[Path | str],
    editorial_amendment_manifest: Optional[Path | str] = None,
) -> Tuple[
    Dict[str, Any],
    List[Dict[str, Any]],
    Dict[str, Dict[str, Any]],
    List[str],
    List[str],
    List[str],
    bool,
]:
    """Compute `(pillar_design, design_hotspots, nodes_by_id, linked_pos_tests, linked_neg_tests, spec_test_errs, touched_any_spec)`."""
    eff_spec_dir = spec_dir_override if spec_dir_override is not None else cfg.spec.spec_dir
    eff_haz_dir = hazards_dir_override if hazards_dir_override is not None else cfg.spec.hazards_dir
    workflow_mode = cfg.spec.workflow_mode if cfg.spec.workflow_mode in ("iterative", "spec_first") else "iterative"

    design_hotspots: List[Dict[str, Any]] = []
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="review_pack")
    except SpecGuardError as exc:
        err_msg = f"[SpecDir] {exc}"
        pillar = {
            "ok": False,
            "workflow_mode": workflow_mode,
            "lineage": [],
            "boundaries": {
                "ok": False,
                "graph_import_violations": [],
                "module_coverage_violations": [],
                "polyglot_root_violations": [],
            },
            "api_drift": {
                "ok": False,
                "changed_symbols": [],
                "changed_schemas": [],
                "no_spec_change_ack": False,
                "violations": [],
            },
            "tamper_alerts": {
                "amended_accepted_specs": [],
                "anti_spec_or_trigger_edits": [],
                "touched_hazards": [],
            },
            "index_hygiene": {
                "ok": False,
                "index_fresh": False,
                "pending_fragments": [],
                "violations": [],
            },
            "violations": [err_msg],
        }
        return pillar, design_hotspots, {}, [], [], [], False

    spec_rel = spec_path.relative_to(root).as_posix()
    haz_rel: Optional[str] = None
    if eff_haz_dir is not None:
        try:
            haz_rel = resolve_inside_root(eff_haz_dir, root, field="hazards_dir", source="review_pack").relative_to(root).as_posix()
        except SpecGuardError:
            haz_rel = None

    sdid_required = (
        workflow_mode == "spec_first"
        or cfg.spec.enforce_graph_imports
        or cfg.spec.enforce_module_coverage
        or cfg.spec.enforce_unique_module_ownership
        or cfg.spec.enforce_declared_depends_on
        or cfg.spec.enforce_polyglot_roots
        or cfg.spec.require_spec_touch_on_new_module
    )

    if not spec_path.is_dir():
        viols = [f"[SpecDir] Spec directory does not exist: {spec_rel}"] if sdid_required else []
        ok_val = len(viols) == 0
        pillar = {
            "ok": ok_val,
            "workflow_mode": workflow_mode,
            "lineage": [],
            "boundaries": {
                "ok": ok_val,
                "graph_import_violations": [],
                "module_coverage_violations": [],
                "polyglot_root_violations": [],
            },
            "api_drift": {
                "ok": ok_val,
                "changed_symbols": [],
                "changed_schemas": [],
                "no_spec_change_ack": False,
                "violations": [],
            },
            "tamper_alerts": {
                "amended_accepted_specs": [],
                "anti_spec_or_trigger_edits": [],
                "touched_hazards": [],
            },
            "index_hygiene": {
                "ok": ok_val,
                "index_fresh": ok_val,
                "pending_fragments": [],
                "violations": [],
            },
            "violations": viols,
        }
        return pillar, design_hotspots, {}, [], [], [], False

    validated = validate_spec(root, spec_dir=eff_spec_dir, hazards_dir=eff_haz_dir, config=cfg)
    nodes_by_id: Dict[str, Dict[str, Any]] = dict(validated.get("nodes") or {})
    caps_by_id: Dict[str, Dict[str, Any]] = dict(validated.get("capabilities") or {})
    decs_by_id: Dict[str, Dict[str, Any]] = dict(validated.get("decisions") or {})
    hazards_by_id: Dict[str, Dict[str, Any]] = dict(validated.get("hazards") or {})

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in sorted(nodes_by_id.items())
        if node.get("module_globs")
    }

    amend_res = audit_accepted_spec_amendments(
        root,
        base_ref=eff_base_ref,
        spec_dir=eff_spec_dir,
        hazards_dir=eff_haz_dir,
        config=cfg,
        fail_on_unacked=False,
        editorial_amendment_manifest=editorial_amendment_manifest,
    )
    amended_strings: List[str] = []
    for item in amend_res.get("amended_accepted_specs") or ():
        doc_id = str(item.get("id") or "")
        rel_p = str(item.get("path") or "")
        from_st = str(item.get("from_status") or "accepted")
        to_st = str(item.get("to_status") or "")
        rationale_tag = "with rationale" if item.get("has_evidence_rationale") else "unacknowledged"
        desc = f"{doc_id} ({rel_p}): {from_st} -> {to_st} [{rationale_tag}]"
        amended_strings.append(desc)
        design_hotspots.append(
            {
                "kind": "accepted_spec_amendment",
                "path": rel_p,
                "line": 1,
                "symbol": doc_id,
                "detail": f"Amended already-accepted spec `{doc_id}` ({from_st} -> {to_st}, {rationale_tag})",
            }
        )

    anti_edits, touched_hazards, tamper_hotspots = _detect_anti_spec_and_hazard_tampering(
        root,
        spec_rel=spec_rel,
        hazards_rel=haz_rel,
        merge_base_sha=merge_base_sha,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
    )
    design_hotspots.extend(tamper_hotspots)

    spec_first_viols = (
        _audit_spec_first_train_aware(
            root,
            cfg,
            eff_base_ref=eff_base_ref,
            eff_spec_dir=eff_spec_dir,
            spec_rel=spec_rel,
            merge_base_sha=merge_base_sha,
            git_head_sha=git_head_sha,
            validated=validated,
        )
        if workflow_mode == "spec_first"
        else []
    )
    graph_import_viols = audit_spec_graph_imports(
        root,
        spec_dir=eff_spec_dir,
        config=cfg,
        strict_undeclared_deps=True,
    )
    module_cov_viols = audit_spec_module_coverage(
        root,
        spec_dir=eff_spec_dir,
        config=cfg,
        check_ambiguous=True,
    )
    polyglot_viols = audit_unmapped_source_roots(root, spec_dir=eff_spec_dir, config=cfg)
    boundaries_ok = not (graph_import_viols or module_cov_viols or polyglot_viols)

    changed_symbols, symbols_by_node = _collect_public_api_changes(
        root,
        merge_base_sha=merge_base_sha,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
        node_globs=node_globs,
    )
    schema_prefix = f"{spec_rel}/schemas/"
    changed_schemas = sorted(
        {
            new_p
            for _st, _old_p, new_p in diff_entries
            if new_p.startswith(schema_prefix) and new_p.endswith(".schema.json")
        }
    )
    ack_errors: List[str] = []
    no_spec_ack = _check_valid_no_spec_change_ack(
        root,
        cfg,
        spec_path,
        spec_rel,
        merge_base_sha,
        no_spec_change_manifest,
        ack_errors,
    )
    api_drift_viols = _dedup_strings(
        [
            *ack_errors,
            *audit_spec_api_drift(
                root,
                base_ref=eff_base_ref,
                spec_dir=eff_spec_dir,
                no_spec_change_manifest=no_spec_change_manifest,
                config=cfg,
            ),
        ]
    )

    pending_files: List[str] = []
    pending_viols: List[str] = []
    pending_rel_dir = f"{spec_rel}/pending"
    try:
        pend_path, pending_rel_dir, _sp, _sr = resolve_pending_dir(root, cfg, eff_spec_dir, None)
        if pend_path.is_dir():
            pending_files = sorted(
                p.relative_to(root).as_posix()
                for p in pend_path.iterdir()
                if p.is_file() and p.name != ".gitkeep" and p.suffix.lower() == ".md"
            )
    except SpecGuardError as exc:
        pending_viols.append(f"[SpecPendingFragment] {exc}")

    if pending_files:
        pend_val = validate_pending_fragments(
            root,
            spec_dir=eff_spec_dir,
            base_ref=eff_base_ref,
            config=cfg,
        )
        if not pend_val.get("ok"):
            pending_viols.extend(pend_val.get("errors") or ())

    fresh_res = check_index_fresh(root, spec_dir=eff_spec_dir, hazards_dir=eff_haz_dir, config=cfg)
    index_fresh = bool(fresh_res.get("ok"))
    index_viols = _dedup_strings([*(fresh_res.get("errors") or ()), *pending_viols])

    spec_prefixes = [f"{spec_rel}/"]
    if haz_rel and f"{haz_rel}/" not in spec_prefixes:
        spec_prefixes.append(f"{haz_rel}/")
    if pending_rel_dir and f"{pending_rel_dir.rstrip('/')}/" not in spec_prefixes:
        spec_prefixes.append(f"{pending_rel_dir.rstrip('/')}/")

    touched_spec_paths = sorted(
        {
            new_p
            for _st, _old_p, new_p in diff_entries
            if any(new_p.startswith(pfx) for pfx in spec_prefixes)
        }
    )

    changed_modules_by_node: Dict[str, List[str]] = {}
    for _st, _old_p, new_p in diff_entries:
        for nid, globs in node_globs.items():
            if any(match_module_glob(new_p, g) for g in globs):
                changed_modules_by_node.setdefault(nid, []).append(new_p)

    touched_spec_set = set(touched_spec_paths)
    # Co-amendment checklist (#73): when a PR modifies a DEC-*.md, surface untouched linked CAP-*.md
    # and any existing companion spec/references/<ID>-REF.md sheets as advisory verification prompts.
    co_amendment_prompts: List[Dict[str, Any]] = []
    refs_dir_rel = f"{spec_rel}/references"
    refs_dir_path = root / refs_dir_rel
    for did, dec in sorted(decs_by_id.items()):
        dec_path = str(dec.get("path") or "")
        if dec_path not in touched_spec_set:
            continue
        linked_cap_ids = sorted(
            set(dec.get("capabilities") or ())
            | {
                cid
                for cid, cap in caps_by_id.items()
                if did in (cap.get("decisions") or ()) or did in (cap.get("retired_decisions") or ())
            }
        )
        untouched_caps: List[Dict[str, str]] = []
        companion_candidates: List[str] = [f"{refs_dir_rel}/{did}-REF.md"]
        for cid in linked_cap_ids:
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            c_path = str(cap.get("path") or "")
            if c_path and c_path not in touched_spec_set:
                untouched_caps.append({"id": cid, "path": c_path})
            companion_candidates.append(f"{refs_dir_rel}/{cid}-REF.md")
            for ctr_rel in cap.get("contracts") or ():
                ctr_stem = Path(str(ctr_rel)).stem
                if ctr_stem:
                    companion_candidates.append(f"{refs_dir_rel}/{ctr_stem}-REF.md")
        untouched_refs: List[str] = []
        if refs_dir_path.is_dir() and not refs_dir_path.is_symlink():
            for ref_rel in sorted(set(companion_candidates)):
                ref_fp = root / ref_rel
                if ref_fp.is_file() and not ref_fp.is_symlink() and ref_rel not in touched_spec_set:
                    untouched_refs.append(ref_rel)
        if untouched_caps or untouched_refs:
            targets_preview = [item["path"] for item in untouched_caps] + untouched_refs
            msg = (
                f"Modified {did} ({dec_path}) without co-verifying linked spec doc(s): "
                f"{', '.join(targets_preview)}; verify linked CAP summaries and companion -REF.md sheets remain aligned."
            )
            co_amendment_prompts.append(
                {
                    "decision_id": did,
                    "decision_path": dec_path,
                    "untouched_capabilities": untouched_caps,
                    "untouched_companion_refs": untouched_refs,
                    "message": msg,
                }
            )
            design_hotspots.append(
                {
                    "kind": "decision_co_amendment_check",
                    "path": dec_path,
                    "line": 1,
                    "symbol": did,
                    "detail": msg,
                }
            )

    lineage: List[Dict[str, Any]] = []
    linked_pos_raw: List[str] = []
    linked_neg_raw: List[str] = []
    spec_test_errs: List[str] = []

    for nid in sorted(nodes_by_id):
        node = nodes_by_id[nid]
        cap_ids = sorted(
            set(node.get("capabilities") or ())
            | {cid for cid, cap in caps_by_id.items() if cap.get("owner_node") == nid}
        )
        dec_ids = sorted(
            {
                *(did for cid in cap_ids for did in (caps_by_id.get(cid, {}).get("decisions") or ())),
                *(did for did, dec in decs_by_id.items() if set(dec.get("capabilities") or ()) & set(cap_ids)),
            }
        )
        haz_ids = sorted(
            hid
            for hid, haz in hazards_by_id.items()
            if nid in (haz.get("affected_nodes") or ()) or (set(haz.get("capabilities") or ()) & set(cap_ids))
        )

        node_spec_touched = (
            any(caps_by_id.get(cid, {}).get("path") in touched_spec_set for cid in cap_ids)
            or any(decs_by_id.get(did, {}).get("path") in touched_spec_set for did in dec_ids)
            or any(hazards_by_id.get(hid, {}).get("path") in touched_spec_set for hid in haz_ids)
        )
        node_mods = sorted(set(changed_modules_by_node.get(nid, ())))
        if not node_mods and not node_spec_touched:
            continue

        node_issues: Set[str] = set()
        node_contracts: Set[str] = set()
        node_pos_refs: List[str] = []
        node_neg_refs: List[str] = []

        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            node_issues.update(str(x) for x in (cap.get("source_issues") or ()))
            node_contracts.update(str(x) for x in (cap.get("contracts") or ()))
            v_list = list(cap.get("verification_tests") or ())
            nv_list = list(cap.get("negative_verification_tests") or ())
            if v_list:
                validate_verification_test_refs(
                    v_list,
                    repo_root=root,
                    rel=cap["path"],
                    prefix="[PillarTesting]",
                    field="verification_tests",
                    errors=spec_test_errs,
                )
                node_pos_refs.extend(v_list)
            if nv_list:
                validate_verification_test_refs(
                    nv_list,
                    repo_root=root,
                    rel=cap["path"],
                    prefix="[PillarTesting]",
                    field="negative_verification_tests",
                    errors=spec_test_errs,
                    require_node_id=True,
                    require_negative_assertion=True,
                )
                node_neg_refs.extend(nv_list)

        touched_decs_for_node = [
            did for did in dec_ids if decs_by_id.get(did, {}).get("path") in touched_spec_set
        ]
        active_dec_scope = touched_decs_for_node if touched_decs_for_node else dec_ids
        for did in active_dec_scope:
            dec = decs_by_id.get(did)
            if not dec:
                continue
            node_issues.update(str(x) for x in (dec.get("source_issues") or ()))
            v_list = list(dec.get("verification_tests") or ())
            nv_list = list(dec.get("negative_verification_tests") or ())
            if v_list:
                validate_verification_test_refs(
                    v_list,
                    repo_root=root,
                    rel=dec["path"],
                    prefix="[PillarTesting]",
                    field="verification_tests",
                    errors=spec_test_errs,
                )
                node_pos_refs.extend(v_list)
            if nv_list:
                validate_verification_test_refs(
                    nv_list,
                    repo_root=root,
                    rel=dec["path"],
                    prefix="[PillarTesting]",
                    field="negative_verification_tests",
                    errors=spec_test_errs,
                    require_node_id=True,
                    require_negative_assertion=True,
                )
                node_neg_refs.extend(nv_list)

        for hid in haz_ids:
            haz = hazards_by_id.get(hid)
            if not haz:
                continue
            v_list = list(haz.get("verification_tests") or ())
            nv_list = list(haz.get("negative_verification_tests") or ())
            if v_list:
                validate_verification_test_refs(
                    v_list,
                    repo_root=root,
                    rel=haz["path"],
                    prefix="[PillarTesting]",
                    field="verification_tests",
                    errors=spec_test_errs,
                )
                node_pos_refs.extend(v_list)
            if nv_list:
                validate_verification_test_refs(
                    nv_list,
                    repo_root=root,
                    rel=haz["path"],
                    prefix="[PillarTesting]",
                    field="negative_verification_tests",
                    errors=spec_test_errs,
                    require_node_id=True,
                    require_negative_assertion=True,
                )
                node_neg_refs.extend(nv_list)

        exp_pos, exp_neg_from_pos = _expand_spec_test_refs_to_nodes(root, node_pos_refs)
        exp_neg, _unused = _expand_spec_test_refs_to_nodes(root, node_neg_refs)
        merged_node_neg = sorted(set(exp_neg) | set(exp_neg_from_pos))
        merged_node_pos = sorted(set(exp_pos) | set(merged_node_neg))

        linked_pos_raw.extend(merged_node_pos)
        linked_neg_raw.extend(merged_node_neg)

        lineage.append(
            {
                "node_id": nid,
                "tier": str(node.get("tier") or ""),
                "source_issues": sorted(node_issues),
                "decisions": active_dec_scope,
                "capabilities": cap_ids,
                "contracts": sorted(node_contracts),
                "changed_modules": node_mods,
                "changed_symbols": symbols_by_node.get(nid, []),
                "verification_tests": merged_node_pos,
                "negative_verification_tests": merged_node_neg,
            }
        )

    all_design_violations = _dedup_strings(
        [
            *(validated.get("errors") or ()),
            *(amend_res.get("errors") or ()),
            *spec_first_viols,
            *graph_import_viols,
            *module_cov_viols,
            *polyglot_viols,
            *api_drift_viols,
            *index_viols,
        ]
    )

    pillar_design: Dict[str, Any] = {
        "ok": len(all_design_violations) == 0,
        "workflow_mode": workflow_mode,
        "lineage": lineage,
        "boundaries": {
            "ok": boundaries_ok,
            "graph_import_violations": list(graph_import_viols),
            "module_coverage_violations": list(module_cov_viols),
            "polyglot_root_violations": list(polyglot_viols),
        },
        "api_drift": {
            "ok": len(api_drift_viols) == 0,
            "changed_symbols": changed_symbols,
            "changed_schemas": changed_schemas,
            "no_spec_change_ack": no_spec_ack,
            "violations": list(api_drift_viols),
        },
        "tamper_alerts": {
            "amended_accepted_specs": sorted(amended_strings),
            "anti_spec_or_trigger_edits": anti_edits,
            "touched_hazards": touched_hazards,
        },
        "index_hygiene": {
            "ok": len(index_viols) == 0,
            "index_fresh": index_fresh,
            "pending_fragments": pending_files,
            "violations": index_viols,
        },
        "co_amendment_prompts": co_amendment_prompts,
        "violations": all_design_violations,
    }
    return (
        pillar_design,
        design_hotspots,
        nodes_by_id,
        sorted(set(linked_pos_raw)),
        sorted(set(linked_neg_raw)),
        _dedup_strings(spec_test_errs),
        bool(touched_spec_paths),
    )




def _resolve_eval_ledger_path(root: Path, cfg: ProjectConfig, explicit_ledger: Optional[str]) -> Path:
    if explicit_ledger is not None and str(explicit_ledger).strip():
        raw = Path(str(explicit_ledger).strip())
        return raw.resolve() if raw.is_absolute() else (root / raw).resolve()
    if cfg.spec.ledger_paths:
        first = Path(cfg.spec.ledger_paths[0])
        return first.resolve() if first.is_absolute() else (root / first).resolve()
    return (root / cfg.ledger.default_ledger_relpath).resolve()


def compute_pillar_evaluation(
    root: Path,
    cfg: ProjectConfig,
    *,
    baseline_run_id: Optional[str],
    candidate_run_id: Optional[str],
    ledger_path_override: Optional[str],
    require_eval: bool,
) -> Dict[str, Any]:
    """Compute Pillar 3 (`pillar_evaluation`) via `compare_ledger_runs(..., strict_env_match=True)`."""
    has_runs = baseline_run_id is not None or candidate_run_id is not None
    if not has_runs and not require_eval:
        return {
            "applicable": False,
            "ok": True,
            "status": "NOT_APPLICABLE",
            "baseline_run_id": None,
            "candidate_run_id": None,
            "split_audit_status": "NOT_APPLICABLE",
            "env_world_sha256_match": None,
            "git_dirty": None,
            "layer_diffs": None,
            "violations": [],
        }

    if not baseline_run_id or not candidate_run_id:
        raise ValueError(
            "[EvalRequired] Evaluation comparison requires both baseline and candidate run IDs "
            "(--compare-runs <baseline> <candidate> or --baseline-run <id> --candidate-run <id>)"
        )

    ledger_path = _resolve_eval_ledger_path(root, cfg, ledger_path_override)
    if not ledger_path.is_file():
        raise FileNotFoundError(f"[EvalLedgerMissing] Experiment ledger file does not exist: {ledger_path}")

    cmp_res = compare_ledger_runs(
        ledger_path,
        baseline_run_id,
        candidate_run_id,
        strict_env_match=True,
    )
    rows_by_id = {str(r["run_id"]).strip(): r for r in load_ledger_entries(ledger_path)}
    base_row = rows_by_id[baseline_run_id]
    cand_row = rows_by_id[candidate_run_id]

    violations: List[str] = list(cmp_res.get("issues") or ())

    sa_base = base_row.get("split_audit")
    sa_cand = cand_row.get("split_audit")
    if sa_base is None or sa_cand is None:
        split_status = "MISSING"
        missing_rids = [
            rid for rid, sa in ((baseline_run_id, sa_base), (candidate_run_id, sa_cand)) if sa is None
        ]
        violations.append(f"[EvalSplitAuditMissing] Missing split_audit provenance block on run(s): {missing_rids}")
    else:
        sa_errs = [
            *verify_split_audit_block(sa_base, require_verified=True, context=f"run {baseline_run_id!r}"),
            *verify_split_audit_block(sa_cand, require_verified=True, context=f"run {candidate_run_id!r}"),
        ]
        if sa_errs:
            split_status = "FAILED"
            violations.extend(sa_errs)
        else:
            split_status = "CLEAN"

    rt_block = cmp_res.get("runtime_code") or {}
    dirty_base = bool(base_row.get("git_tree_dirty")) or bool(rt_block.get("git_dirty_a"))
    dirty_cand = bool(cand_row.get("git_tree_dirty")) or bool(rt_block.get("git_dirty_b"))
    any_dirty = dirty_base or dirty_cand
    if any_dirty:
        dirty_rids = [
            rid for rid, is_d in ((baseline_run_id, dirty_base), (candidate_run_id, dirty_cand)) if is_d
        ]
        violations.append(f"[EvalDirtyRun] Ledger run(s) recorded with git_dirty=true: {dirty_rids}")

    status_str = str(cmp_res["status"])
    world_match: Optional[bool] = (
        bool((cmp_res.get("env_world") or {}).get("match"))
        if status_str in ("MATCH", "ENV_DRIFT")
        else None
    )
    layer_diffs = {
        "env_world": cmp_res.get("env_world"),
        "capabilities": cmp_res.get("capabilities"),
        "artifacts": cmp_res.get("artifacts"),
        "runtime_code": cmp_res.get("runtime_code"),
    }
    eval_ok = bool(cmp_res.get("ok")) and split_status == "CLEAN" and not any_dirty and len(violations) == 0

    dedup_viols: List[str] = []
    seen_v: set[str] = set()
    for item in violations:
        s = str(item).strip()
        if s and s not in seen_v:
            seen_v.add(s)
            dedup_viols.append(s)

    return {
        "applicable": True,
        "ok": eval_ok,
        "status": status_str,
        "baseline_run_id": baseline_run_id,
        "candidate_run_id": candidate_run_id,
        "split_audit_status": split_status,
        "env_world_sha256_match": world_match,
        "git_dirty": any_dirty,
        "layer_diffs": layer_diffs,
        "violations": dedup_viols,
    }




def compute_sdid_review_pack_pillars(
    repo_root: Path,
    config: ProjectConfig,
    context: Mapping[str, Any],
) -> Dict[str, Any]:
    """Entry point invoked by `SdidPlugin.on_review_pack` (`DEC-021`, `#213`)."""
    root = Path(repo_root).resolve()
    mode = str(context.get("mode") or "full")
    if mode == "evaluation_only":
        pillar_eval = compute_pillar_evaluation(
            root,
            config,
            baseline_run_id=context.get("baseline_run_id"),
            candidate_run_id=context.get("candidate_run_id"),
            ledger_path_override=context.get("ledger_path"),
            require_eval=bool(context.get("require_eval", False)),
        )
        return {"pillar_evaluation": pillar_eval}

    (
        pillar_design,
        design_hotspots,
        nodes_by_id,
        linked_pos_tests,
        linked_neg_tests,
        spec_test_errs,
        touched_any_spec,
    ) = compute_pillar_design_and_spec_links(
        root,
        config,
        eff_base_ref=str(context["eff_base_ref"]),
        merge_base_sha=str(context["merge_base_sha"]),
        git_head_sha=str(context["git_head_sha"]),
        diff_entries=context["diff_entries"],
        spec_dir_override=context.get("spec_dir"),
        hazards_dir_override=context.get("hazards_dir"),
        no_spec_change_manifest=context.get("no_spec_change_manifest"),
        editorial_amendment_manifest=context.get("editorial_amendment_manifest"),
    )
    pillar_eval = compute_pillar_evaluation(
        root,
        config,
        baseline_run_id=context.get("baseline_run_id"),
        candidate_run_id=context.get("candidate_run_id"),
        ledger_path_override=context.get("ledger_path"),
        require_eval=bool(context.get("require_eval", False)),
    )
    # Surface cross-component contract violations & escalate breaking contract diffs to Tier 2 (CAP-005)
    from sdid._spec_yaml import SpecGuardError, resolve_inside_root
    from sdid.spec import check_contracts as check_contracts_fn

    eff_spec = str(context.get("spec_dir") or config.spec.spec_dir)
    try:
        confined_spec = resolve_inside_root(eff_spec, root, field="spec_dir", source="ReviewPack")
    except SpecGuardError:
        confined_spec = None
    if confined_spec is not None and confined_spec.is_dir():
        cc_res = check_contracts_fn(
            root,
            base_ref=str(context["merge_base_sha"]),
            head_ref=str(context["git_head_sha"]),
            spec_dir=eff_spec,
            config=config,
        )
        cc_errs = list(cc_res.get("errors") or ())
        if cc_errs:
            existing_v = list(pillar_design.get("violations") or ())
            for err in cc_errs:
                if err not in existing_v:
                    existing_v.append(err)
            pillar_design["violations"] = existing_v
            pillar_design["ok"] = False
        for item in cc_res.get("impacted_contracts") or ():
            if item.get("classification") == "breaking":
                tamper = pillar_design.setdefault("tamper_alerts", {})
                amended = list(tamper.get("amended_accepted_specs") or ())
                tag = f"{item['path']} (breaking contract change: {item['id']})"
                if tag not in amended:
                    amended.append(tag)
                tamper["amended_accepted_specs"] = amended
                design_hotspots.append(
                    {
                        "kind": "accepted_spec_amendment",
                        "path": item["path"],
                        "line": 1,
                        "symbol": item["id"],
                        "detail": f"Breaking governed contract change ({item['id']} -> consumers={item.get('consumer_nodes') or []})",
                    }
                )
        from sdid.external_contracts import resolve_external_lock_path, verify_external_locks

        try:
            ext_lock = resolve_external_lock_path(root, spec_dir=eff_spec, config=config)
        except SpecGuardError as exc:
            ext_lock = None
            existing_v = list(pillar_design.get("violations") or ())
            existing_v.append(f"[ExternalContractLock] {exc}")
            pillar_design["violations"] = existing_v
            pillar_design["ok"] = False
        if ext_lock is not None or getattr(config.spec, "external_contracts_lock", None):
            ext_res = verify_external_locks(root, spec_dir=eff_spec, config=config)
            pillar_design["external_contracts"] = {
                "ok": ext_res["ok"],
                "lock_path": ext_res.get("lock_path"),
                "verified_contracts": ext_res.get("verified_contracts", 0),
                "violations": list(ext_res.get("errors") or ()),
            }
            if not ext_res["ok"]:
                existing_v = list(pillar_design.get("violations") or ())
                for err in ext_res.get("errors") or ():
                    if err not in existing_v:
                        existing_v.append(err)
                pillar_design["violations"] = existing_v
                pillar_design["ok"] = False
    return {
        "pillar_design": pillar_design,
        "design_hotspots": design_hotspots,
        "nodes_by_id": nodes_by_id,
        "linked_pos_tests": linked_pos_tests,
        "linked_neg_tests": linked_neg_tests,
        "spec_test_errs": spec_test_errs,
        "touched_any_spec": touched_any_spec,
        "pillar_evaluation": pillar_eval,
    }
