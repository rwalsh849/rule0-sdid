"""Opt-in SDID hygiene lints and probe import-only AST helpers (`#99`, `#100`, `#105`).

Pure Python standard library; depends only on `sdid._spec_yaml`, `sdid.config`,
`sdid._spec_gaps`, `sdid._spec_validators`, and `sdid.machines`.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    ensure_path_inside_root,
    parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from sdid.config import (
    ProjectConfig,
    load_config,
    resolve_prose_code_ref_hygiene_policy,
    strip_leading_dot_slash,
)

_LINK_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")
_MD_HEADING_LINE_RE = re.compile(r"^\s*#{1,6}(?:\s|$)")
_INLINE_CODE_SPAN_RE = re.compile(r"(`+)(?:(?!\1).)*?\1")
_MD_FULL_LINK_RE = re.compile(r"\[[^\]]*\]\([^)]*\)")
_BARE_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_BARE_ISSUE_REF_RE = re.compile(r"(?<![A-Za-z0-9_./\-&])#([1-9][0-9]{0,4})(?![0-9A-Za-f])")
_CSS_COLOR_PREFIX_RE = re.compile(
    r"(?:color|background(?:-color)?|border(?:-color)?|fill|stroke)\s*:\s*$",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Issue #99: Import-only Python probe AST diff detection
# ---------------------------------------------------------------------------


class _StripImportsTransformer(ast.NodeTransformer):
    """Strip non-`__future__` `ast.Import` and `ast.ImportFrom` statements for import-only diff detection."""

    def visit_Import(self, node: ast.Import) -> None:
        return None

    def visit_ImportFrom(self, node: ast.ImportFrom) -> Optional[ast.AST]:
        if node.level == 0 and node.module == "__future__":
            return node
        return None


def _has_non_import_code(tree: ast.Module) -> bool:
    """Return True iff `tree` has at least one statement beyond `__future__` imports and a module docstring."""
    for idx, stmt in enumerate(tree.body):
        if isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module == "__future__":
            continue
        if (
            idx == 0
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            continue
        return True
    return False


def _collect_import_symbol_bindings(
    tree: ast.Module,
) -> Optional[Dict[Tuple[str, ...], Dict[str, str]]]:
    """Map each scope path to `{local_bound_name: imported_leaf_symbol_name}` (None on star-import)."""
    scopes: Dict[Tuple[str, ...], Dict[str, str]] = {}

    def _walk(node: ast.AST, scope_path: Tuple[str, ...]) -> bool:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Import):
                bucket = scopes.setdefault(scope_path, {})
                for alias in child.names:
                    if alias.asname:
                        bucket[alias.asname] = alias.name.rsplit(".", 1)[-1]
                    else:
                        top = alias.name.split(".", 1)[0]
                        bucket[top] = top
            elif isinstance(child, ast.ImportFrom):
                if child.level == 0 and child.module == "__future__":
                    continue
                bucket = scopes.setdefault(scope_path, {})
                for alias in child.names:
                    if alias.name == "*":
                        return False
                    local_name = alias.asname or alias.name
                    bucket[local_name] = alias.name
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not _walk(child, (*scope_path, child.name)):
                    return False
            else:
                if not _walk(child, scope_path):
                    return False
        return True

    if not _walk(tree, ("<module>",)):
        return None
    return scopes


def is_python_import_only_diff(base_text: str, head_text: str) -> bool:
    """Return True iff base and head Python ASTs are identical after removing non-`__future__` imports.

    Also requires:
      - Both sides parse cleanly as Python (fail closed on SyntaxError).
      - Non-import body is non-empty (pure import/re-export files are treated as substantive).
      - Per-scope `{local_bound_name -> imported_leaf_symbol_name}` bindings are identical
        (catching symbol swaps like `from m import real as fn` -> `from m import fake as fn`).
    """
    try:
        base_tree = ast.parse(base_text)
        head_tree = ast.parse(head_text)
    except SyntaxError:
        return False
    base_bindings = _collect_import_symbol_bindings(base_tree)
    head_bindings = _collect_import_symbol_bindings(head_tree)
    if base_bindings is None or head_bindings is None or base_bindings != head_bindings:
        return False
    base_stripped = _StripImportsTransformer().visit(base_tree)
    head_stripped = _StripImportsTransformer().visit(head_tree)
    if not (_has_non_import_code(base_stripped) and _has_non_import_code(head_stripped)):
        return False
    return ast.dump(base_stripped, include_attributes=False) == ast.dump(
        head_stripped, include_attributes=False
    )


def _git_show_text_strict(root: Path, base_ref: str, rel_path: str) -> Optional[str]:
    norm_rel = rel_path.replace("\\", "/")
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{base_ref}:{norm_rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8-sig",
            errors="strict",
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _is_under_any_prefix(rel_posix: str, prefixes: Sequence[str]) -> bool:
    norm = strip_leading_dot_slash(rel_posix)
    for raw_pfx in prefixes:
        pfx = str(raw_pfx).replace("\\", "/").strip("/")
        if pfx and (norm == pfx or norm.startswith(pfx + "/")):
            return True
    return False


def probe_diff_entry_is_substantive(
    root: Path,
    status: str,
    old_p: Optional[str],
    new_p: str,
    probe_dirs: Sequence[str],
    base_ref: Optional[str],
) -> bool:
    """Return True when a `probe_dirs` diff entry represents non-import logic work."""
    new_in_probe = _is_under_any_prefix(new_p, probe_dirs)
    old_in_probe = old_p is not None and _is_under_any_prefix(old_p, probe_dirs)
    if not new_in_probe and not old_in_probe:
        return False
    if status == "D":
        return True
    if not new_in_probe:
        return True
    if (status == "M" or (status.startswith("R") and old_in_probe)) and Path(new_p).suffix.lower() == ".py" and base_ref:
        base_rel = (old_p if (status.startswith("R") and old_p) else new_p).replace("\\", "/")
        base_text = _git_show_text_strict(root, base_ref, base_rel)
        if base_text is None:
            return True
        try:
            head_path = resolve_inside_root(new_p, root, field="probe_path", source="SpecDistillationGoalGap")
            head_text = head_path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError, SpecGuardError):
            return True
        if is_python_import_only_diff(base_text, head_text):
            return False
    return True


# ---------------------------------------------------------------------------
# Issue #100: Bare #NNNN issue-ref lint & missing amendment_rationale guard
# ---------------------------------------------------------------------------


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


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


def _strip_inline_markdown_noise(line: str) -> str:
    cleaned = _INLINE_CODE_SPAN_RE.sub(lambda m: " " * len(m.group(0)), line)
    cleaned = _MD_FULL_LINK_RE.sub(lambda m: " " * len(m.group(0)), cleaned)
    cleaned = _BARE_URL_RE.sub(lambda m: " " * len(m.group(0)), cleaned)
    cleaned = _HTML_TAG_RE.sub(lambda m: " " * len(m.group(0)), cleaned)
    return cleaned


def audit_bare_issue_refs(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    force: bool = False,
) -> List[str]:
    """Flag bare `#<digits>` issue references in `spec/` Markdown prose with `[SpecBareIssueRef]`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if not force and getattr(cfg.spec, "bare_issue_ref_policy", "off") == "off":
        return []

    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="bare_issue_refs")
    except SpecGuardError as exc:
        return [f"[SpecBareIssueRef] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecBareIssueRef] Spec directory does not exist: {eff_spec_dir}"]

    scan_roots: List[Path] = [spec_path]
    eff_haz_dir = hazards_dir if hazards_dir is not None else cfg.spec.hazards_dir
    if eff_haz_dir:
        try:
            haz_path = resolve_inside_root(eff_haz_dir, root, field="hazards_dir", source="bare_issue_refs")
            if haz_path.is_dir() and all(haz_path.resolve() != sr.resolve() for sr in scan_roots):
                scan_roots.append(haz_path)
        except SpecGuardError as exc:
            return [f"[SpecBareIssueRef] {exc}"]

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
                    violations.append(f"[SpecBareIssueRef] {rel_doc}: unreadable Markdown file ({exc})")
                    continue

                for lineno, line in _iter_non_fenced_markdown_lines(raw_text):
                    if _MD_HEADING_LINE_RE.match(line):
                        continue
                    cleaned = _strip_inline_markdown_noise(line)
                    for m in _BARE_ISSUE_REF_RE.finditer(cleaned):
                        if _CSS_COLOR_PREFIX_RE.search(cleaned[: m.start()]):
                            continue
                        num = m.group(1)
                        violations.append(
                            f"[SpecBareIssueRef] {rel_doc}:{lineno}: bare issue reference '#{num}' "
                            f"(qualify as 'owner/repo#{num}' or use an explicit link)"
                        )
    return violations


def decision_frontmatter_has_amendment_rationale(fm: Mapping[str, Any]) -> Tuple[bool, List[str]]:
    """Inspect a `DEC-*.md` frontmatter mapping for valid `amendment_rationale` or `amendment_history` rationale."""
    issues: List[str] = []
    has_top_rationale = False
    if "amendment_rationale" in fm:
        raw_rat = fm.get("amendment_rationale")
        if isinstance(raw_rat, str) and raw_rat.strip():
            has_top_rationale = True
        else:
            issues.append("'amendment_rationale' must be a non-empty string")

    has_valid_history = False
    if "amendment_history" in fm:
        raw_hist = fm.get("amendment_history")
        if not isinstance(raw_hist, list) or not raw_hist:
            issues.append("'amendment_history' must be a non-empty list with rationale entries")
        else:
            hist_ok = True
            for idx, item in enumerate(raw_hist):
                if isinstance(item, dict):
                    r_val = item.get("rationale")
                    if not (isinstance(r_val, str) and r_val.strip()):
                        r_val = item.get("amendment_rationale")
                    if not (isinstance(r_val, str) and r_val.strip()):
                        issues.append(f"amendment_history[{idx}] is missing a non-empty 'rationale'")
                        hist_ok = False
                elif isinstance(item, str) and item.strip():
                    continue
                else:
                    issues.append(
                        f"amendment_history[{idx}] must be a non-empty rationale string or mapping with 'rationale'"
                    )
                    hist_ok = False
            if hist_ok:
                has_valid_history = True

    return (has_top_rationale or has_valid_history), issues


def audit_amendment_rationale(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    spec_dir: Optional[str] = None,
    force: bool = False,
) -> List[str]:
    """Flag `DEC-*.md` files declaring `amended_at`/`amendment_history` without non-empty rationale."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if not force and getattr(cfg.spec, "amendment_rationale_policy", "off") == "off":
        return []

    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="amendment_rationale")
    except SpecGuardError as exc:
        return [f"[SpecAmendmentRationaleMissing] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecAmendmentRationaleMissing] Spec directory does not exist: {eff_spec_dir}"]

    dec_dir = spec_path / "decisions"
    try:
        resolved_dir, _ = ensure_path_inside_root(dec_dir, root, source=f"{eff_spec_dir}/decisions")
    except SpecGuardError as exc:
        return [f"[SpecAmendmentRationaleMissing] {exc}"]
    if not resolved_dir.is_dir():
        return []

    violations: List[str] = []
    for dec_file in sorted(resolved_dir.glob("DEC-*.md")):
        try:
            resolved_dec, rel = ensure_path_inside_root(
                dec_file, root, source=f"{eff_spec_dir}/decisions/{dec_file.name}"
            )
            raw = resolved_dec.read_text(encoding="utf-8-sig")
            parsed = parse_yaml_subset_frontmatter(
                raw,
                source=rel,
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
            )
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            violations.append(f"[SpecAmendmentRationaleMissing] {exc}")
            continue

        fm = parsed.frontmatter
        did = str(fm.get("id") or dec_file.stem).strip()
        has_amended_at = "amended_at" in fm and fm["amended_at"] is not None and bool(str(fm["amended_at"]).strip())
        has_history_key = "amendment_history" in fm
        has_rationale_key = "amendment_rationale" in fm
        if not (has_amended_at or has_history_key or has_rationale_key):
            continue

        has_valid_rat, detail_issues = decision_frontmatter_has_amendment_rationale(fm)
        for msg in detail_issues:
            violations.append(f"[SpecAmendmentRationaleMissing] {rel} ({did}): {msg}")
        if has_amended_at and not has_valid_rat and not detail_issues:
            violations.append(
                f"[SpecAmendmentRationaleMissing] {rel} ({did}): declares 'amended_at' without a non-empty "
                "'amendment_rationale' or rationale entries in 'amendment_history'"
            )
    return violations


def apply_validate_spec_hygiene_policies(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_spec_dir: str,
    eff_hazards_dir: Optional[str],
    errors: List[str],
    warnings: List[str],
    audit_prose_fn: Callable[..., List[str]],
    audit_leaf_fn: Callable[..., List[str]],
    audit_links_fn: Callable[..., List[str]],
) -> None:
    """Apply opt-in spec hygiene policies during `validate_spec`."""
    if resolve_prose_code_ref_hygiene_policy(cfg.spec) == "enforce":
        errors.extend(audit_prose_fn(root, cfg, spec_dir=eff_spec_dir, hazards_dir=eff_hazards_dir))
    if getattr(cfg.spec, "leaf_doc_max_bytes_policy", "advise") == "enforce":
        errors.extend(audit_leaf_fn(root, cfg, spec_dir=eff_spec_dir))
    if getattr(cfg.spec, "check_spec_links", False):
        errors.extend(audit_links_fn(root, cfg, spec_dir=eff_spec_dir, hazards_dir=eff_hazards_dir))

    bare_ref_policy = str(getattr(cfg.spec, "bare_issue_ref_policy", "off") or "off")
    if bare_ref_policy != "off":
        bare_findings = audit_bare_issue_refs(root, cfg, spec_dir=eff_spec_dir, hazards_dir=eff_hazards_dir)
        if bare_findings:
            (errors if bare_ref_policy == "error" else warnings).extend(bare_findings)

    amend_rat_policy = str(getattr(cfg.spec, "amendment_rationale_policy", "off") or "off")
    if amend_rat_policy != "off":
        rat_findings = audit_amendment_rationale(root, cfg, spec_dir=eff_spec_dir)
        if rat_findings:
            (errors if amend_rat_policy == "error" else warnings).extend(rat_findings)


def dispatch_hygiene_and_machine_cli_checks(
    args: Any,
    *,
    root: Path,
    cfg: ProjectConfig,
    eff_spec_dir: str,
    record_audit_fn: Callable[[str, List[str], str], None],
    audit_prose_fn: Callable[..., List[str]],
    audit_leaf_fn: Callable[..., List[str]],
    audit_links_fn: Callable[..., List[str]],
    audit_accepted_fn: Callable[..., Dict[str, Any]],
) -> None:
    """Dispatch opt-in hygiene and declarative state-machine CLI checks for `sdid spec`."""
    if args.check_prose_code_ref_hygiene:
        record_audit_fn(
            "check_prose_code_ref_hygiene",
            audit_prose_fn(
                root,
                cfg,
                spec_dir=eff_spec_dir,
                hazards_dir=args.hazards_dir,
                max_refs_per_doc=args.max_prose_code_refs_per_doc,
                force=True,
            ),
            f"OK: 0 prose code-ref hygiene violations in {root}",
        )
    if args.check_leaf_doc_size:
        record_audit_fn(
            "check_leaf_doc_size",
            audit_leaf_fn(
                root,
                cfg,
                spec_dir=eff_spec_dir,
                threshold_bytes=args.max_leaf_doc_bytes,
                force=True,
            ),
            f"OK: 0 leaf spec doc bloat violations in {root}",
        )
    if args.check_spec_links:
        record_audit_fn(
            "check_spec_links",
            audit_links_fn(root, cfg, spec_dir=eff_spec_dir, hazards_dir=args.hazards_dir, force=True),
            f"OK: 0 broken spec link violations in {root}",
        )
    if args.check_bare_issue_refs:
        record_audit_fn(
            "check_bare_issue_refs",
            audit_bare_issue_refs(root, cfg, spec_dir=eff_spec_dir, hazards_dir=args.hazards_dir, force=True),
            f"OK: 0 bare issue reference violations in {root}",
        )
    if args.check_amendment_rationale and not args.check_accepted_amendments:
        rat_viols = audit_amendment_rationale(root, cfg, spec_dir=eff_spec_dir, force=True)
        if args.base_ref:
            am_rat_res = audit_accepted_fn(
                root,
                base_ref=args.base_ref,
                spec_dir=eff_spec_dir,
                hazards_dir=args.hazards_dir,
                config=cfg,
                fail_on_unacked=False,
                check_amendment_rationale=True,
            )
            for err in am_rat_res["errors"]:
                if "[SpecAmendmentRationaleMissing]" in err and err not in rat_viols:
                    rat_viols.append(err)
        record_audit_fn(
            "check_amendment_rationale",
            rat_viols,
            f"OK: 0 missing amendment rationale violations in {root}",
        )
    if args.check_machines:
        from sdid.machines import audit_machines_and_locks

        mach_map, mach_errors = audit_machines_and_locks(root, cfg, spec_dir=eff_spec_dir)
        record_audit_fn(
            "check_machines",
            mach_errors,
            f"OK: {len(mach_map)} declarative state machine(s) validated in {eff_spec_dir}/machines",
        )
