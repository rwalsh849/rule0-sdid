"""Validation and lineage checks for optional `DEC-*.md` tradeoff, envelope, and lineage metadata (`DEC-019`).

Pure Python standard library; depends only on `rule0._spec_yaml`.
"""

from __future__ import annotations

from contextlib import contextmanager
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union
import uuid

try:
    import fcntl as _fcntl
except ImportError:  # Windows
    _fcntl = None  # type: ignore[assignment]

try:
    import msvcrt as _msvcrt
except ImportError:  # POSIX
    _msvcrt = None  # type: ignore[assignment]

from sdid._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SIM_COVERAGE_STRUCTURED_KEYS,
    SpecGuardError,
    collect_field,
    parse_yaml_subset_frontmatter,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
)

VALID_ALTERNATIVE_STATUSES: frozenset[str] = frozenset(
    {
        "selected",
        "rejected",
        "deferred",
        "superseded",
    }
)

VALID_ALTERNATIVE_KEYS: frozenset[str] = frozenset(
    {
        "option",
        "status",
        "tradeoffs",
        "rejected_reason",
    }
)

NON_EMPIRICAL_EVIDENCE_PREFIXES: Tuple[str, ...] = (
    "datasheet:",
    "estimate:",
    "assumption:",
)

_ENVELOPE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_DEC_ID_RE = re.compile(r"^DEC-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$")
_ISSUE_OR_PR_REF_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#?([1-9][0-9]*)$")
_TICKET_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


_GIT_REF_CHECK_TIMEOUT_S = 10.0


def _strip_leading_dot_slash(raw: str) -> str:
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _find_gitignored_untracked_relpaths(repo_root: Path, rel_paths: Sequence[str]) -> Set[str]:
    """Return subset of `rel_paths` that match `.gitignore` and are not tracked in Git.

    No-ops cleanly when `repo_root` is not a Git repository (e.g., non-Git temp directories in tests).
    """
    if not rel_paths:
        return set()
    root = Path(repo_root).resolve()
    if not (root / ".git").exists():
        return set()
    unique_paths = sorted({_strip_leading_dot_slash(p) for p in rel_paths if p})
    if not unique_paths:
        return set()
    stdin_payload = ("\x00".join(unique_paths) + "\x00").encode("utf-8")
    try:
        ign_proc = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "-z", "--stdin"],
            input=stdin_payload,
            capture_output=True,
            check=False,
            timeout=_GIT_REF_CHECK_TIMEOUT_S,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"WARNING: git check-ignore failed for evidence_refs in {root}: {exc}\n")
        return set()
    if ign_proc.returncode == 1 or not ign_proc.stdout:
        return set()
    if ign_proc.returncode != 0:
        detail = ign_proc.stderr.decode("utf-8", errors="replace").strip()
        sys.stderr.write(f"WARNING: git check-ignore exited {ign_proc.returncode} in {root}: {detail}\n")
        return set()
    ignored = {
        _strip_leading_dot_slash(tok.decode("utf-8", errors="replace"))
        for tok in ign_proc.stdout.split(b"\x00")
        if tok
    }
    if not ignored:
        return set()
    try:
        ls_proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--", *sorted(ignored)],
            capture_output=True,
            check=False,
            timeout=_GIT_REF_CHECK_TIMEOUT_S,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"WARNING: git ls-files failed for evidence_refs in {root}: {exc}\n")
        return ignored
    if ls_proc.returncode != 0:
        return ignored
    tracked = {
        _strip_leading_dot_slash(tok.decode("utf-8", errors="replace"))
        for tok in ls_proc.stdout.split(b"\x00")
        if tok
    }
    return ignored - tracked


def validate_decision_evidence_refs(
    *,
    did: str,
    rel: str,
    status: str,
    evidence_refs: Sequence[str],
    repo_root: Any,
    ledger_outcomes: Optional[Mapping[str, Set[str]]],
    errors: List[str],
) -> None:
    """Validate `DEC-*.md` evidence_refs prefixes, file existence, gitignore hygiene, ledger outcomes, and accepted-status backing."""
    cited_ledger_runs: List[str] = []
    existing_file_refs: List[Tuple[str, str, str]] = []
    concrete_ref_count = 0
    root_path = Path(repo_root).resolve()
    for ref in evidence_refs:
        if ref.startswith("run:"):
            concrete_ref_count += 1
            run_id = ref[len("run:") :].strip()
            if not run_id:
                errors.append(f"[Decisions] {rel}: empty run_id in evidence_ref {ref!r}")
                continue
            cited_ledger_runs.append(run_id)
            if ledger_outcomes is not None and run_id not in ledger_outcomes:
                errors.append(f"[Decisions] {rel}: evidence_ref {ref!r} (run_id={run_id!r}) not found in ledger(s)")
        elif ref.startswith("pr:"):
            concrete_ref_count += 1
            val = ref[len("pr:") :].strip()
            if not _ISSUE_OR_PR_REF_RE.match(val):
                errors.append(
                    f"[Decisions] {rel}: invalid pr evidence_ref {ref!r} (expected positive integer or owner/repo#N)"
                )
        elif ref.startswith("issue:"):
            concrete_ref_count += 1
            val = ref[len("issue:") :].strip()
            if not (_ISSUE_OR_PR_REF_RE.match(val) or _TICKET_KEY_RE.match(val)):
                errors.append(
                    f"[Decisions] {rel}: invalid issue evidence_ref {ref!r} "
                    "(expected positive integer, owner/repo#N, or ticket key like ENG-142 / bd-a1b2)"
                )
        elif ref.startswith("commit:"):
            concrete_ref_count += 1
            sha = ref[len("commit:") :].strip()
            if not _COMMIT_SHA_RE.match(sha):
                errors.append(f"[Decisions] {rel}: invalid commit evidence_ref {ref!r} (expected 7-40 hex chars)")
        elif ref.startswith(("doc:", "test:", "audit:")):
            concrete_ref_count += 1
            prefix, rel_target = ref.split(":", 1)
            rel_target = rel_target.strip()
            if not rel_target:
                errors.append(f"[Decisions] {rel}: empty path in {prefix} evidence_ref {ref!r}")
                continue
            try:
                resolved = resolve_inside_root(rel_target, repo_root, field=f"evidence_refs[{prefix}]", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Decisions] {exc}")
                continue
            if not resolved.is_file():
                errors.append(f"[Decisions] {rel}: {prefix} evidence_ref {ref!r} does not exist on disk")
            else:
                try:
                    canon_rel = resolved.relative_to(root_path).as_posix()
                except ValueError:
                    canon_rel = _strip_leading_dot_slash(rel_target)
                existing_file_refs.append((ref, prefix, canon_rel))
        elif ref.startswith(NON_EMPIRICAL_EVIDENCE_PREFIXES):
            prefix, raw_val = ref.split(":", 1)
            if not raw_val.strip():
                errors.append(f"[Decisions] {rel}: empty reference in {prefix} evidence_ref {ref!r}")
        else:
            # Bare unprefixed reference defaults to a ledger run_id for backwards compatibility
            concrete_ref_count += 1
            cited_ledger_runs.append(ref)
            if ledger_outcomes is not None and ref not in ledger_outcomes:
                errors.append(f"[Decisions] {rel}: evidence_ref {ref!r} not found in ledger run_ids")

    if existing_file_refs:
        ignored_untracked = _find_gitignored_untracked_relpaths(
            root_path, [canon_rel for _, _, canon_rel in existing_file_refs]
        )
        for ref, prefix, canon_rel in existing_file_refs:
            if canon_rel in ignored_untracked:
                errors.append(
                    f"[Decisions] {rel}: {prefix} evidence_ref {ref!r} points to a gitignored untracked path "
                    f"({canon_rel}) that will fail in clean CI checkouts"
                )

    if status == "accepted" and evidence_refs and concrete_ref_count == 0:
        errors.append(
            f"[Decisions] {rel}: accepted decision {did!r} cannot rely solely on non-empirical evidence_refs "
            "(include at least one run:, test:, doc:, audit:, pr:, issue:, or commit: reference)"
        )

    # Semantic outcome check: an accepted decision citing ledger runs cannot rely solely on rejected_dead_end runs
    if status == "accepted" and ledger_outcomes is not None and cited_ledger_runs:
        present_runs = [rid for rid in cited_ledger_runs if rid in ledger_outcomes]
        if present_runs and all(
            ledger_outcomes[rid] and ledger_outcomes[rid] <= {"rejected_dead_end"} for rid in present_runs
        ):
            errors.append(
                f"[Decisions] {rel}: accepted decision {did!r} cites only rejected_dead_end ledger run(s): {present_runs}"
            )


def _validate_alternatives_considered(
    fm: Mapping[str, Any],
    *,
    rel: str,
    errors: List[str],
) -> List[Dict[str, str]]:
    if "alternatives_considered" not in fm or fm["alternatives_considered"] is None:
        return []
    raw_alts = fm["alternatives_considered"]
    if not isinstance(raw_alts, list):
        errors.append(f"[Decisions] {rel}: Field 'alternatives_considered' must be a list of objects")
        return []

    parsed_alts: List[Dict[str, str]] = []
    seen_options: Set[str] = set()
    for idx, raw_alt in enumerate(raw_alts):
        alt_src = f"{rel}:alternatives_considered[{idx}]"
        if not isinstance(raw_alt, dict):
            errors.append(f"[Decisions] {alt_src}: entry must be a mapping object")
            continue
        unknown = sorted(set(raw_alt.keys()) - VALID_ALTERNATIVE_KEYS)
        if unknown:
            errors.append(f"[Decisions] {alt_src}: unknown key(s) {unknown}")
            continue

        if "option" not in raw_alt:
            errors.append(f"[Decisions] {alt_src}: missing required field 'option'")
            ok_opt, option = False, ""
        else:
            ok_opt, option = collect_field(
                require_nonempty_str, raw_alt["option"], field="option", source=alt_src, errors=errors, prefix="[Decisions]", default=""
            )
        if ok_opt and option in seen_options:
            errors.append(f"[Decisions] {alt_src}: duplicate alternative option {option!r}")
            ok_opt = False
        elif ok_opt:
            seen_options.add(option)

        if "status" not in raw_alt:
            errors.append(f"[Decisions] {alt_src}: missing required field 'status'")
            ok_st, status = False, ""
        else:
            ok_st, status = collect_field(
                require_nonempty_str, raw_alt["status"], field="status", source=alt_src, errors=errors, prefix="[Decisions]", default=""
            )
            if ok_st and status not in VALID_ALTERNATIVE_STATUSES:
                errors.append(
                    f"[Decisions] {alt_src}: invalid status {status!r}; allowed={sorted(VALID_ALTERNATIVE_STATUSES)}"
                )
                ok_st = False

        if "tradeoffs" not in raw_alt:
            errors.append(f"[Decisions] {alt_src}: missing required field 'tradeoffs'")
            ok_tr, tradeoffs = False, ""
        else:
            ok_tr, tradeoffs = collect_field(
                require_nonempty_str, raw_alt["tradeoffs"], field="tradeoffs", source=alt_src, errors=errors, prefix="[Decisions]", default=""
            )

        rejected_reason: str | None = None
        ok_rr = True
        if "rejected_reason" in raw_alt and raw_alt["rejected_reason"] is not None:
            ok_rr, rejected_reason = collect_field(
                require_nonempty_str,
                raw_alt["rejected_reason"],
                field="rejected_reason",
                source=alt_src,
                errors=errors,
                prefix="[Decisions]",
            )
        elif ok_st and status == "rejected":
            errors.append(f"[Decisions] {alt_src}: status 'rejected' requires non-empty 'rejected_reason'")
            ok_rr = False

        if all([ok_opt, ok_st, ok_tr, ok_rr]):
            item: Dict[str, str] = {
                "option": option,
                "status": status,
                "tradeoffs": tradeoffs,
            }
            if rejected_reason is not None:
                item["rejected_reason"] = rejected_reason
            parsed_alts.append(item)

    return parsed_alts


def _validate_operating_envelope(
    fm: Mapping[str, Any],
    *,
    rel: str,
    errors: List[str],
) -> Dict[str, Union[int, float, str]] | None:
    if "operating_envelope" not in fm or fm["operating_envelope"] is None:
        return None
    raw_env = fm["operating_envelope"]
    if not isinstance(raw_env, dict):
        errors.append(f"[Decisions] {rel}: Field 'operating_envelope' must be a flat key/value mapping")
        return None
    if not raw_env:
        errors.append(f"[Decisions] {rel}: Field 'operating_envelope' must be non-empty when provided")
        return None

    out: Dict[str, Union[int, float, str]] = {}
    ok_all = True
    for raw_k in sorted(raw_env.keys()):
        if not isinstance(raw_k, str) or not _ENVELOPE_KEY_RE.match(raw_k.strip()):
            errors.append(f"[Decisions] {rel}: invalid operating_envelope key {raw_k!r}")
            ok_all = False
            continue
        k = raw_k.strip()
        v = raw_env[raw_k]
        if isinstance(v, bool) or v is None:
            errors.append(
                f"[Decisions] {rel}: operating_envelope[{k!r}] must be a finite number or non-empty string, got {v!r}"
            )
            ok_all = False
            continue
        if isinstance(v, int):
            out[k] = v
        elif isinstance(v, float):
            if not math.isfinite(v):
                errors.append(f"[Decisions] {rel}: operating_envelope[{k!r}] must be finite, got {v!r}")
                ok_all = False
                continue
            out[k] = v
        elif isinstance(v, str) and v.strip():
            out[k] = v.strip()
        else:
            errors.append(
                f"[Decisions] {rel}: operating_envelope[{k!r}] must be a finite number or non-empty string, got {v!r}"
            )
            ok_all = False
    return out if ok_all else None


def _validate_lineage_ref_list(
    fm: Mapping[str, Any],
    *,
    field: str,
    did: str,
    rel: str,
    errors: List[str],
) -> List[str] | None:
    if field not in fm or fm[field] is None:
        return None
    ok, refs = collect_field(
        require_str_list,
        fm[field],
        field=field,
        source=rel,
        allow_empty=True,
        errors=errors,
        prefix="[Decisions]",
        default=[],
    )
    if not ok:
        return None
    deduped: List[str] = []
    seen: Set[str] = set()
    valid = True
    for ref in refs:
        if not _DEC_ID_RE.match(ref):
            errors.append(f"[Decisions] {rel}: invalid decision ID {ref!r} in '{field}' (expected DEC-*)")
            valid = False
            continue
        if ref == did:
            errors.append(f"[CrossLink] {rel}: Decision {did!r} cannot reference itself in '{field}'")
            valid = False
            continue
        if ref not in seen:
            seen.add(ref)
            deduped.append(ref)
    if not valid or not deduped:
        return None
    return sorted(deduped)


def validate_decision_metadata(
    fm: Mapping[str, Any],
    *,
    did: str,
    rel: str,
    errors: List[str],
) -> Dict[str, Any]:
    """Validate optional `DEC-019` frontmatter keys (`alternatives_considered`, `operating_envelope`, `extends`, `supersedes`)."""
    meta: Dict[str, Any] = {}
    alts = _validate_alternatives_considered(fm, rel=rel, errors=errors)
    if alts:
        meta["alternatives_considered"] = alts
    envelope = _validate_operating_envelope(fm, rel=rel, errors=errors)
    if envelope is not None:
        meta["operating_envelope"] = envelope
    for field in ("extends", "supersedes"):
        refs = _validate_lineage_ref_list(fm, field=field, did=did, rel=rel, errors=errors)
        if refs is not None:
            meta[field] = refs
    return meta


def _find_lineage_cycles(
    decs: Mapping[str, Mapping[str, Any]],
    *,
    fields: Tuple[str, ...],
    label: str,
    errors: List[str],
) -> bool:
    state: Dict[str, int] = {}
    stack: List[str] = []
    found_cycle = False

    def _visit(node: str) -> None:
        nonlocal found_cycle
        st = state.get(node, 0)
        if st == 2:
            return
        if st == 1:
            start = stack.index(node)
            cycle = " -> ".join([*stack[start:], node])
            errors.append(f"[CrossLink] Cycle detected in decision lineage ({label}): {cycle}")
            found_cycle = True
            return
        state[node] = 1
        stack.append(node)
        dec = decs.get(node) or {}
        neighbors: List[str] = []
        for field in fields:
            for nxt in dec.get(field) or ():
                if nxt in decs and nxt not in neighbors:
                    neighbors.append(nxt)
        for nxt in sorted(neighbors):
            _visit(nxt)
        stack.pop()
        state[node] = 2

    for did in sorted(decs):
        if state.get(did, 0) == 0:
            _visit(did)
    return found_cycle


def validate_decision_lineage(
    decs: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> None:
    """Validate `extends` / `supersedes` targets exist and form an acyclic lineage DAG."""
    for did, dec in sorted(decs.items()):
        for field in ("extends", "supersedes"):
            for target in dec.get(field) or ():
                if target not in decs:
                    errors.append(
                        f"[CrossLink] Decision {did!r} references unknown decision {target!r} in '{field}'"
                    )

    had_extends_cycle = _find_lineage_cycles(decs, fields=("extends",), label="extends", errors=errors)
    had_supersedes_cycle = _find_lineage_cycles(decs, fields=("supersedes",), label="supersedes", errors=errors)
    if not had_extends_cycle and not had_supersedes_cycle:
        _find_lineage_cycles(decs, fields=("extends", "supersedes"), label="extends/supersedes", errors=errors)


def format_sim_coverage_context_line(sc: Mapping[str, Any]) -> str:
    """Render a concise single-line `sim_coverage` summary for `--context-for` Markdown slices."""
    mode = str(sc.get("mode") or "")
    parts = [f"mode=`{mode}`"]
    sim_tests = list(sc.get("sim_tests") or ())
    if sim_tests:
        parts.append(f"sim_tests=[{', '.join(sim_tests)}]")
    hw_refs = list(sc.get("hw_gate_refs") or ())
    if hw_refs:
        parts.append(f"hw_gate_refs=[{', '.join(hw_refs)}]")
    cal_flag = sc.get("calibration_flag")
    if cal_flag:
        parts.append(f"calibration_flag=`{cal_flag}`")
    return f"  - sim_coverage: {'; '.join(parts)}"


def render_decision_metadata_context_lines(dec: Mapping[str, Any]) -> List[str]:
    """Render optional `DEC-019` lineage, operating_envelope, alternatives, and `sim_coverage` lines for `--context-for`."""
    lines: List[str] = []
    if dec.get("extends"):
        lines.append(f"  - extends: {', '.join(dec['extends'])}")
    if dec.get("supersedes"):
        lines.append(f"  - supersedes: {', '.join(dec['supersedes'])}")
    if dec.get("operating_envelope"):
        env_str = ", ".join(f"{k}={v}" for k, v in sorted(dec["operating_envelope"].items()))
        lines.append(f"  - operating_envelope: {env_str}")
    if isinstance(dec.get("sim_coverage"), Mapping):
        lines.append(format_sim_coverage_context_line(dec["sim_coverage"]))
    if dec.get("alternatives_considered"):
        lines.append("  - alternatives_considered:")
        for alt in dec["alternatives_considered"]:
            rr = f" — rejected: {alt['rejected_reason']}" if alt.get("rejected_reason") else ""
            lines.append(f"    - `{alt['option']}` (`{alt['status']}`): {alt['tradeoffs']}{rr}")
    return lines


def render_decision_lineage_and_alternatives_index_lines(
    decisions: Sequence[Mapping[str, Any]],
    md_cell_fn: Any,
) -> List[str]:
    """Render optional `SPEC_INDEX.md` sections for `DEC-019` lineage, envelopes, and alternatives."""
    lines: List[str] = []
    lineage_or_env_decs = [
        dec for dec in decisions if dec.get("extends") or dec.get("supersedes") or dec.get("operating_envelope")
    ]
    if lineage_or_env_decs:
        lines.extend(
            [
                "",
                "### Decision Lineage & Operating Envelopes",
                "",
                "| Decision ID | Extends | Supersedes | Operating Envelope |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for dec in lineage_or_env_decs:
            env_str = (
                ", ".join(f"{k}={v}" for k, v in sorted(dec["operating_envelope"].items()))
                if dec.get("operating_envelope")
                else "-"
            )
            lines.append(
                f"| `{md_cell_fn(dec['id'])}` | "
                f"{md_cell_fn(', '.join(dec.get('extends') or ()) or '-')} | "
                f"{md_cell_fn(', '.join(dec.get('supersedes') or ()) or '-')} | "
                f"{md_cell_fn(env_str)} |"
            )

    alt_decs = [dec for dec in decisions if dec.get("alternatives_considered")]
    if alt_decs:
        lines.extend(
            [
                "",
                "### Decision Alternatives & Tradeoffs",
                "",
                "| Decision ID | Option | Status | Tradeoffs | Rejected Reason |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for dec in alt_decs:
            for alt in dec["alternatives_considered"]:
                lines.append(
                    f"| `{md_cell_fn(dec['id'])}` | {md_cell_fn(alt['option'])} | `{md_cell_fn(alt['status'])}` | "
                    f"{md_cell_fn(alt['tradeoffs'])} | {md_cell_fn(alt.get('rejected_reason') or '-')} |"
                )
    return lines


_INACTIVE_DECISION_STATUSES: frozenset[str] = frozenset({"superseded", "rejected"})
_HAZARD_SEVERITY_ORDER: Dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def compute_spec_fingerprint(
    root: Path,
    spec_dir: str = "spec",
    hazards_dir: Optional[str] = None,
) -> str:
    """Compute a fast deterministic SHA-256 fingerprint over `spec/` source definitions."""
    root_res = Path(root).resolve()
    hasher = hashlib.sha256()
    try:
        spec_path = resolve_inside_root(spec_dir, root_res, field="spec_dir", source="SpecFingerprint")
    except SpecGuardError:
        return "invalid-spec-dir"
    entries: List[str] = []
    if not spec_path.is_symlink() and spec_path.is_dir():
        for sub_name in ("architecture", "schemas", "capabilities", "decisions", "contracts", "hazards"):
            sub_dir = spec_path / sub_name
            if sub_dir.is_symlink() or not sub_dir.is_dir():
                continue
            for fp in sorted(sub_dir.rglob("*")):
                if fp.is_symlink() or not fp.is_file():
                    continue
                try:
                    rel = fp.resolve().relative_to(root_res).as_posix()
                    st = fp.stat()
                except (OSError, ValueError):
                    continue
                entries.append(f"{rel}:{st.st_size}:{st.st_mtime_ns}")
    if hazards_dir:
        try:
            haz_path = resolve_inside_root(hazards_dir, root_res, field="hazards_dir", source="SpecFingerprint")
            if not haz_path.is_symlink() and haz_path.is_dir():
                for fp in sorted(haz_path.glob("HAZ-*.md")):
                    if fp.is_symlink() or not fp.is_file():
                        continue
                    try:
                        rel = fp.resolve().relative_to(root_res).as_posix()
                        st = fp.stat()
                    except (OSError, ValueError):
                        continue
                    entries.append(f"{rel}:{st.st_size}:{st.st_mtime_ns}")
        except SpecGuardError as exc:
            sys.stderr.write(f"WARNING: invalid hazards_dir for per-node fingerprint ({exc})\n")
    hasher.update("\n".join(sorted(set(entries))).encode("utf-8"))
    return hasher.hexdigest()


def _hash_spec_file_signature(fp: Path, root_res: Path) -> Tuple[str, str, bytes]:
    """Return `(rel_posix, signature, raw_bytes)` for a regular non-symlink spec file."""
    rel = fp.resolve().relative_to(root_res).as_posix()
    raw = fp.read_bytes()
    sig = f"{rel}:{len(raw)}:{hashlib.sha256(raw).hexdigest()}"
    return rel, sig, raw


def _collect_str_set(raw: Any) -> Set[str]:
    if not isinstance(raw, list):
        return set()
    return {str(item).strip() for item in raw if isinstance(item, str) and str(item).strip()}


def _normalize_rel_ref(raw: str) -> str:
    return _strip_leading_dot_slash(raw.strip())


def compute_node_spec_fingerprints(
    root: Path,
    spec_dir: str = "spec",
    hazards_dir: Optional[str] = None,
) -> Dict[str, str]:
    """Compute deterministic per-node SHA-256 digests scoped to each node's spec subgraph.

    Each node digest covers its `system_graph.json` definition + direct neighbor topology and
    only the `CAP-*`, `DEC-*`, `HAZ-*`, `CONTRACT-*`, and schema files linked to that node.
    Unparseable spec leaves are hashed into every node so malformed spec edits fail closed.
    Returns `{}` when `system_graph.json` is missing, symlinked, or unreadable (fail closed).
    """
    root_res = Path(root).resolve()
    try:
        spec_path = resolve_inside_root(spec_dir, root_res, field="spec_dir", source="NodeSpecFingerprint")
    except SpecGuardError as exc:
        sys.stderr.write(f"WARNING: invalid spec_dir for per-node fingerprint ({exc})\n")
        return {}
    if _is_symlink_or_junction(spec_path) or not spec_path.is_dir():
        return {}

    arch_dir = spec_path / "architecture"
    graph_path = arch_dir / "system_graph.json"
    if (
        _is_symlink_or_junction(arch_dir)
        or _is_symlink_or_junction(graph_path)
        or not graph_path.is_file()
    ):
        return {}
    try:
        graph_resolved = graph_path.resolve()
        if not graph_resolved.is_relative_to(root_res):
            return {}
        graph_payload = json.loads(
            graph_resolved.read_text(encoding="utf-8"),
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Non-finite JSON constant: {c}")),
        )
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: unreadable system_graph.json for per-node fingerprint ({exc})\n")
        return {}
    if not isinstance(graph_payload, Mapping) or not isinstance(graph_payload.get("nodes"), list):
        return {}

    nodes_by_id: Dict[str, Mapping[str, Any]] = {}
    for raw_node in graph_payload["nodes"]:
        if not isinstance(raw_node, Mapping):
            return {}
        raw_id = raw_node.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            return {}
        nid = raw_id.strip()
        if nid in nodes_by_id:
            return {}
        nodes_by_id[nid] = raw_node
    if not nodes_by_id:
        return {}

    node_entries: Dict[str, Set[str]] = {nid: set() for nid in nodes_by_id}
    node_caps: Dict[str, Set[str]] = {
        nid: _collect_str_set(node.get("capabilities")) for nid, node in nodes_by_id.items()
    }
    node_decs: Dict[str, Set[str]] = {nid: set() for nid in nodes_by_id}
    node_schema_refs: Dict[str, Set[str]] = {nid: set() for nid in nodes_by_id}
    node_contract_refs: Dict[str, Set[str]] = {nid: set() for nid in nodes_by_id}
    global_fallback_entries: Set[str] = set()

    # 1. Capabilities (`spec/capabilities/**/*.md`)
    cap_dir = spec_path / "capabilities"
    cap_sigs: Dict[str, str] = {}
    cap_decs: Dict[str, Set[str]] = {}
    cap_schemas: Dict[str, Set[str]] = {}
    cap_contracts: Dict[str, Set[str]] = {}
    if not _is_symlink_or_junction(cap_dir) and cap_dir.is_dir():
        for fp in sorted(cap_dir.rglob("*.md")):
            if _is_symlink_or_junction(fp) or not fp.is_file():
                continue
            try:
                rel, sig, raw = _hash_spec_file_signature(fp, root_res)
                parsed = parse_yaml_subset_frontmatter(raw.decode("utf-8"), source=rel)
            except (OSError, UnicodeDecodeError, ValueError, SpecGuardError):
                try:
                    _, sig, _ = _hash_spec_file_signature(fp, root_res)
                    global_fallback_entries.add(sig)
                except (OSError, ValueError):
                    global_fallback_entries.add(f"unreadable:{fp.name}")
                continue
            fm = parsed.frontmatter
            cid = str(fm.get("id") or fp.stem).strip()
            owner_node = str(fm.get("owner_node") or "").strip()
            cap_sigs[cid] = sig
            cap_decs[cid] = _collect_str_set(fm.get("decisions")) | _collect_str_set(fm.get("retired_decisions"))
            cap_schemas[cid] = {_normalize_rel_ref(s) for s in _collect_str_set(fm.get("schemas"))}
            cap_contracts[cid] = {_normalize_rel_ref(c) for c in _collect_str_set(fm.get("contracts"))}
            if owner_node in nodes_by_id:
                node_caps[owner_node].add(cid)

    for nid, cids in node_caps.items():
        for cid in cids:
            if cid in cap_sigs:
                node_entries[nid].add(cap_sigs[cid])
            node_decs[nid].update(cap_decs.get(cid, ()))
            node_schema_refs[nid].update(cap_schemas.get(cid, ()))
            node_contract_refs[nid].update(cap_contracts.get(cid, ()))

    # 2. Hazards (`spec/hazards/**/*.md` + optional custom `hazards_dir/HAZ-*.md`)
    hazard_files: List[Path] = []
    seen_haz_resolved: Set[Path] = set()
    spec_haz_dir = spec_path / "hazards"
    if not _is_symlink_or_junction(spec_haz_dir) and spec_haz_dir.is_dir():
        for fp in sorted(spec_haz_dir.rglob("*.md")):
            if not _is_symlink_or_junction(fp) and fp.is_file():
                res = fp.resolve()
                if res not in seen_haz_resolved:
                    seen_haz_resolved.add(res)
                    hazard_files.append(fp)
    if hazards_dir:
        try:
            custom_haz = resolve_inside_root(hazards_dir, root_res, field="hazards_dir", source="NodeSpecFingerprint")
            if not _is_symlink_or_junction(custom_haz) and custom_haz.is_dir():
                for fp in sorted(custom_haz.glob("HAZ-*.md")):
                    if not _is_symlink_or_junction(fp) and fp.is_file():
                        res = fp.resolve()
                        if res not in seen_haz_resolved:
                            seen_haz_resolved.add(res)
                            hazard_files.append(fp)
        except SpecGuardError as exc:
            sys.stderr.write(f"WARNING: invalid hazards_dir for per-node fingerprint ({exc})\n")

    for fp in hazard_files:
        try:
            rel, sig, raw = _hash_spec_file_signature(fp, root_res)
            parsed = parse_yaml_subset_frontmatter(
                raw.decode("utf-8"),
                source=rel,
                structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
            )
        except (OSError, UnicodeDecodeError, ValueError, SpecGuardError):
            try:
                _, sig, _ = _hash_spec_file_signature(fp, root_res)
                global_fallback_entries.add(sig)
            except (OSError, ValueError):
                global_fallback_entries.add(f"unreadable:{fp.name}")
            continue
        fm = parsed.frontmatter
        aff_nodes = _collect_str_set(fm.get("affected_nodes"))
        haz_caps = _collect_str_set(fm.get("capabilities"))
        mit_decs = _collect_str_set(fm.get("mitigated_by_decisions"))
        mit_contracts = {_normalize_rel_ref(c) for c in _collect_str_set(fm.get("mitigating_contracts"))}
        for nid in nodes_by_id:
            if nid in aff_nodes or (haz_caps & node_caps[nid]):
                node_entries[nid].add(sig)
                node_decs[nid].update(mit_decs)
                node_contract_refs[nid].update(mit_contracts)

    # 3. Decisions (`spec/decisions/**/*.md`)
    dec_dir = spec_path / "decisions"
    if not _is_symlink_or_junction(dec_dir) and dec_dir.is_dir():
        for fp in sorted(dec_dir.rglob("*.md")):
            if _is_symlink_or_junction(fp) or not fp.is_file():
                continue
            try:
                rel, sig, raw = _hash_spec_file_signature(fp, root_res)
                parsed = parse_yaml_subset_frontmatter(
                    raw.decode("utf-8"),
                    source=rel,
                    flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
                    structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS,
                )
            except (OSError, UnicodeDecodeError, ValueError, SpecGuardError):
                try:
                    _, sig, _ = _hash_spec_file_signature(fp, root_res)
                    global_fallback_entries.add(sig)
                except (OSError, ValueError):
                    global_fallback_entries.add(f"unreadable:{fp.name}")
                continue
            fm = parsed.frontmatter
            did = str(fm.get("id") or fp.stem).strip()
            dec_caps = _collect_str_set(fm.get("capabilities"))
            for nid in nodes_by_id:
                if did in node_decs[nid] or (dec_caps & node_caps[nid]):
                    node_entries[nid].add(sig)

    # 4. Contracts (`spec/contracts/**/*`) — supports both plain Markdown and YAML-governed contracts
    contracts_dir = spec_path / "contracts"
    if not _is_symlink_or_junction(contracts_dir) and contracts_dir.is_dir():
        for fp in sorted(contracts_dir.rglob("*")):
            if _is_symlink_or_junction(fp) or not fp.is_file():
                continue
            try:
                rel, sig, raw = _hash_spec_file_signature(fp, root_res)
            except (OSError, ValueError):
                global_fallback_entries.add(f"unreadable:{fp.name}")
                continue
            gov_nodes: Set[str] = set()
            gov_schemas: Set[str] = set()
            gov_id = ""
            if fp.suffix.lower() == ".md":
                text = raw.decode("utf-8", errors="replace")
                if text.lstrip("\ufeff").startswith("---"):
                    try:
                        parsed = parse_yaml_subset_frontmatter(text, source=rel)
                        fm = parsed.frontmatter
                        gov_id = str(fm.get("id") or "").strip()
                        prod = str(fm.get("producer_node") or "").strip()
                        if prod:
                            gov_nodes.add(prod)
                        gov_nodes.update(_collect_str_set(fm.get("consumer_nodes")))
                        gov_nodes.update(_collect_str_set(fm.get("forbidden_consumers")))
                        for s_key in ("schema", "schema_path"):
                            sv = fm.get(s_key)
                            if isinstance(sv, str) and sv.strip():
                                gov_schemas.add(_normalize_rel_ref(sv))
                        gov_schemas.update(_normalize_rel_ref(s) for s in _collect_str_set(fm.get("schemas")))
                    except SpecGuardError:
                        global_fallback_entries.add(sig)
                        continue
            norm_rel = _normalize_rel_ref(rel)
            stem = fp.stem
            name = fp.name
            for nid in nodes_by_id:
                refs = node_contract_refs[nid]
                ref_match = (
                    norm_rel in refs
                    or name in refs
                    or stem in refs
                    or (bool(gov_id) and gov_id in refs)
                )
                if ref_match or nid in gov_nodes:
                    node_entries[nid].add(sig)
                    node_schema_refs[nid].update(gov_schemas)

    # 5. Schemas (`spec/schemas/**/*`)
    schemas_dir = spec_path / "schemas"
    if not _is_symlink_or_junction(schemas_dir) and schemas_dir.is_dir():
        for fp in sorted(schemas_dir.rglob("*")):
            if _is_symlink_or_junction(fp) or not fp.is_file():
                continue
            try:
                rel, sig, _raw = _hash_spec_file_signature(fp, root_res)
            except (OSError, ValueError):
                global_fallback_entries.add(f"unreadable:{fp.name}")
                continue
            norm_rel = _normalize_rel_ref(rel)
            for nid in nodes_by_id:
                if norm_rel in node_schema_refs[nid] or fp.name in node_schema_refs[nid]:
                    node_entries[nid].add(sig)

    # 6. Combine each node's canonical system_graph.json slice + neighbor topology + linked spec leaves
    out: Dict[str, str] = {}
    sorted_global_fallback = sorted(global_fallback_entries)
    for nid, node in sorted(nodes_by_id.items()):
        depends_on = sorted(_collect_str_set(node.get("depends_on")))
        forbidden_deps = sorted(_collect_str_set(node.get("forbidden_deps")))
        graph_slice = {
            "node": node,
            "depends_on_globs": {
                dep: nodes_by_id[dep].get("module_globs") if dep in nodes_by_id else None
                for dep in depends_on
            },
            "forbidden_deps_globs": {
                fdep: nodes_by_id[fdep].get("module_globs") if fdep in nodes_by_id else None
                for fdep in forbidden_deps
            },
            "dependent_nodes": {
                oid: onode.get("module_globs")
                for oid, onode in sorted(nodes_by_id.items())
                if oid != nid and nid in _collect_str_set(onode.get("depends_on"))
            },
            "forbidden_by": {
                oid: onode.get("module_globs")
                for oid, onode in sorted(nodes_by_id.items())
                if nid in _collect_str_set(onode.get("forbidden_deps"))
            },
        }
        payload_parts = [
            "graph:" + json.dumps(graph_slice, sort_keys=True, separators=(",", ":"), allow_nan=False),
            *sorted(node_entries[nid]),
            *sorted_global_fallback,
        ]
        out[nid] = hashlib.sha256("\n".join(payload_parts).encode("utf-8")).hexdigest()
    return out


def compute_path_receipt_digest(
    matched_nodes: Sequence[str],
    node_fingerprints: Mapping[str, str],
    fallback_fingerprint: str,
) -> str:
    """Compute a deterministic digest for a source path from its owning node fingerprints."""
    uniq = sorted({str(n).strip() for n in matched_nodes if isinstance(n, str) and str(n).strip()})
    if not uniq or not all(nid in node_fingerprints for nid in uniq):
        return fallback_fingerprint
    if len(uniq) == 1:
        return node_fingerprints[uniq[0]]
    joined = "\n".join(f"{nid}={node_fingerprints[nid]}" for nid in uniq)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def build_reopen_triggers_from_validated(
    root: Path,
    validated: Mapping[str, Any],
    *,
    targets: Sequence[str] = (),
    context_builder: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Extract active `DEC-*` and Layer-6 `HAZ-*` `reopen_triggers` from a validated spec (or `--context-for` slice)."""
    if not validated.get("ok"):
        return {
            "ok": False,
            "errors": list(validated.get("errors") or ()),
            "spec_dir": validated.get("spec_dir", ""),
            "targets": [],
            "count": 0,
            "trigger_count": 0,
            "items": [],
        }

    resolved_targets: List[Dict[str, Any]] = []
    if targets:
        if context_builder is None:
            raise ValueError("context_builder is required when targets are supplied")
        ctx = context_builder(root, targets, validated, include_bodies=False)
        if not ctx["ok"]:
            return {
                "ok": False,
                "errors": list(ctx["errors"]),
                "spec_dir": ctx["spec_dir"],
                "targets": list(ctx.get("targets") or ()),
                "count": 0,
                "trigger_count": 0,
                "items": [],
            }
        resolved_targets = list(ctx.get("targets") or ())
        dec_source = list(ctx.get("decisions") or ())
        haz_source = list(ctx.get("hazards") or ())
    else:
        dec_source = [dict(v) for _, v in sorted((validated.get("decisions") or {}).items())]
        haz_source = sorted(
            (dict(v) for v in (validated.get("hazards") or {}).values()),
            key=lambda h: (_HAZARD_SEVERITY_ORDER.get(str(h.get("severity") or ""), 99), str(h.get("id") or "")),
        )

    items: List[Dict[str, Any]] = []
    for dec in sorted(dec_source, key=lambda d: str(d.get("id") or "")):
        status = str(dec.get("status") or "").strip()
        triggers = [str(t) for t in (dec.get("reopen_triggers") or ()) if str(t).strip()]
        if status in _INACTIVE_DECISION_STATUSES or not triggers:
            continue
        items.append(
            {
                "kind": "decision",
                "id": str(dec.get("id") or ""),
                "title": str(dec.get("title") or ""),
                "status": status,
                "path": str(dec.get("path") or ""),
                "capabilities": list(dec.get("capabilities") or ()),
                "reopen_triggers": triggers,
            }
        )

    for haz in sorted(
        haz_source,
        key=lambda h: (_HAZARD_SEVERITY_ORDER.get(str(h.get("severity") or ""), 99), str(h.get("id") or "")),
    ):
        triggers = [str(t) for t in (haz.get("reopen_triggers") or ()) if str(t).strip()]
        if not triggers:
            continue
        items.append(
            {
                "kind": "hazard",
                "id": str(haz.get("id") or ""),
                "title": str(haz.get("title") or ""),
                "severity": str(haz.get("severity") or ""),
                "status": str(haz.get("status") or ""),
                "path": str(haz.get("path") or ""),
                "affected_nodes": list(haz.get("affected_nodes") or ()),
                "capabilities": list(haz.get("capabilities") or ()),
                "reopen_triggers": triggers,
            }
        )

    return {
        "ok": True,
        "errors": [],
        "spec_dir": validated["spec_dir"],
        "targets": resolved_targets,
        "count": len(items),
        "trigger_count": sum(len(item["reopen_triggers"]) for item in items),
        "items": items,
    }


def render_reopen_triggers_markdown(rt_res: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown summary of active `DEC-*` and `HAZ-*` `reopen_triggers`."""
    targets = list(rt_res.get("targets") or ())
    scope_suffix = f" ({', '.join(t['target'] for t in targets)})" if targets else ""
    lines: List[str] = [f"# Active Reopen Triggers{scope_suffix}", ""]
    items = list(rt_res.get("items") or ())
    if not items:
        lines.append("- None")
        return "\n".join(lines)
    for item in items:
        if item.get("kind") == "hazard":
            lines.append(
                f"- `{item['id']}` (`hazard`, `{item['severity']}`, `{item['status']}`) — {item['title']} (`{item['path']}`)"
            )
        else:
            lines.append(
                f"- `{item['id']}` (`decision`, `{item['status']}`) — {item['title']} (`{item['path']}`)"
            )
        for trig in item.get("reopen_triggers") or ():
            lines.append(f"  - reopen_trigger: {trig}")
    return "\n".join(lines)


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            return bool(is_junc(path))
        except OSError:
            return False
    return False


@contextmanager
def lock_receipt_file_with_contention(receipt_path: Path) -> Iterator[bool]:
    """Cross-platform advisory lock around context receipts; yields True if another caller held the lock."""
    lock_path = receipt_path.with_name(f"{receipt_path.name}.lock")
    if _is_symlink_or_junction(lock_path) or _is_symlink_or_junction(receipt_path.parent):
        raise OSError(f"Refusing symlinked context receipt lock path: {lock_path}")
    if _fcntl is None and _msvcrt is None:
        yield False
        return
    fd: Optional[int] = None
    locked_windows = False
    was_contended = False
    try:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lock_path), flags, 0o600)
        if _fcntl is not None:
            try:
                _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                    was_contended = True
                    _fcntl.flock(fd, _fcntl.LOCK_EX)
                else:
                    raise
        elif _msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                locked_windows = True
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN, getattr(errno, "EDEADLK", -1)):
                    was_contended = True
                    os.lseek(fd, 0, os.SEEK_SET)
                    _msvcrt.locking(fd, _msvcrt.LK_LOCK, 1)
                    locked_windows = True
                else:
                    raise
    except OSError:
        if fd is not None:
            close_fd = fd
            fd = None
            try:
                os.close(close_fd)
            except OSError:
                pass
        raise
    try:
        yield was_contended
    finally:
        if fd is not None:
            if _fcntl is not None:
                try:
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
                except OSError:
                    pass
            elif locked_windows and _msvcrt is not None:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            close_fd = fd
            fd = None
            try:
                os.close(close_fd)
            except OSError:
                pass


@contextmanager
def _lock_receipt_file(receipt_path: Path) -> Iterator[None]:
    """Cross-platform advisory lock around read/merge/write of context receipts."""
    with lock_receipt_file_with_contention(receipt_path):
        yield


def _load_context_receipts_raw_unlocked(
    receipt_path: Path,
    expected_fingerprint: str,
    *,
    node_fingerprints: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, List[str]]]:
    """Read `(paths_map, nodes_map, path_nodes_map)` without acquiring the advisory lock."""
    if _is_symlink_or_junction(receipt_path) or _is_symlink_or_junction(receipt_path.parent):
        return {}, {}, {}
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(receipt_path), flags)
    except FileNotFoundError:
        return {}, {}, {}
    except OSError as exc:
        sys.stderr.write(f"WARNING: ignoring unreadable context receipt {receipt_path}: {exc}\n")
        return {}, {}, {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return {}, {}, {}
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read()
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring corrupt context receipt {receipt_path}: {exc}\n")
        return {}, {}, {}
    if not isinstance(doc, Mapping):
        return {}, {}, {}

    schema_ver = doc.get("schema_version", 1)
    is_v2 = isinstance(schema_ver, int) and not isinstance(schema_ver, bool) and schema_ver >= 2
    doc_global_fp = doc.get("spec_fingerprint")
    raw_paths = doc.get("paths")
    raw_nodes = doc.get("nodes")
    raw_path_nodes = doc.get("path_nodes")

    paths_out: Dict[str, str] = {}
    nodes_out: Dict[str, str] = {}
    path_nodes_out: Dict[str, List[str]] = {}

    if node_fingerprints is None:
        if doc_global_fp != expected_fingerprint:
            return {}, {}, {}
        if isinstance(raw_paths, Mapping):
            for k, v in raw_paths.items():
                if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip():
                    if is_v2 or v == expected_fingerprint:
                        paths_out[k.strip().replace("\\", "/")] = v
        if isinstance(raw_nodes, Mapping):
            for k, v in raw_nodes.items():
                if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip():
                    if is_v2 or v == expected_fingerprint:
                        nodes_out[k.strip()] = v
        if isinstance(raw_path_nodes, Mapping):
            for k, v in raw_path_nodes.items():
                if isinstance(k, str) and k.strip() and isinstance(v, list):
                    norm_k = k.strip().replace("\\", "/")
                    if norm_k in paths_out:
                        cleaned_n = sorted({str(n).strip() for n in v if isinstance(n, str) and str(n).strip()})
                        if cleaned_n:
                            path_nodes_out[norm_k] = cleaned_n
        return paths_out, nodes_out, path_nodes_out

    # Per-node scoped validation
    if not is_v2:
        # Legacy v1 receipt: valid only when the global spec fingerprint still matches
        if doc_global_fp != expected_fingerprint:
            return {}, {}, {}
        if isinstance(raw_paths, Mapping):
            for k, v in raw_paths.items():
                if isinstance(k, str) and k.strip() and isinstance(v, str) and v == expected_fingerprint:
                    paths_out[k.strip().replace("\\", "/")] = v
        if isinstance(raw_nodes, Mapping):
            for k, v in raw_nodes.items():
                if isinstance(k, str) and k.strip() and isinstance(v, str) and v == expected_fingerprint:
                    nid = k.strip()
                    nodes_out[nid] = node_fingerprints.get(nid, v)
        return paths_out, nodes_out, path_nodes_out

    # Schema v2 receipt: validate each node independently against its per-node digest
    if isinstance(raw_nodes, Mapping):
        for k, v in raw_nodes.items():
            if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip():
                nid = k.strip()
                exp_node_fp = node_fingerprints.get(nid)
                if exp_node_fp is not None and v == exp_node_fp:
                    nodes_out[nid] = v
    if isinstance(raw_paths, Mapping):
        pnodes_map = raw_path_nodes if isinstance(raw_path_nodes, Mapping) else {}
        for k, v in raw_paths.items():
            if not (isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()):
                continue
            norm_k = k.strip().replace("\\", "/")
            raw_owners = pnodes_map.get(norm_k)
            if isinstance(raw_owners, list):
                owners = sorted({str(n).strip() for n in raw_owners if isinstance(n, str) and str(n).strip()})
                if owners and all(n in node_fingerprints for n in owners):
                    exp_path_fp = compute_path_receipt_digest(owners, node_fingerprints, expected_fingerprint)
                    if v == exp_path_fp:
                        paths_out[norm_k] = v
                        path_nodes_out[norm_k] = owners
            elif doc_global_fp == expected_fingerprint and v == expected_fingerprint:
                paths_out[norm_k] = v
    return paths_out, nodes_out, path_nodes_out


def load_context_receipts_unlocked(
    receipt_path: Path,
    expected_fingerprint: str,
    *,
    node_fingerprints: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Read `(paths_map, nodes_map)` without acquiring the advisory lock (caller holds lock or read-only)."""
    paths_out, nodes_out, _ = _load_context_receipts_raw_unlocked(
        receipt_path,
        expected_fingerprint,
        node_fingerprints=node_fingerprints,
    )
    return paths_out, nodes_out


def load_context_receipts(
    receipt_path: Path,
    expected_fingerprint: str,
    *,
    node_fingerprints: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Load `(paths_map, nodes_map)` from a context receipt file for `expected_fingerprint` / `node_fingerprints`."""
    if _is_symlink_or_junction(receipt_path) or _is_symlink_or_junction(receipt_path.parent):
        return {}, {}
    if not receipt_path.exists():
        return {}, {}
    try:
        with _lock_receipt_file(receipt_path):
            return load_context_receipts_unlocked(
                receipt_path,
                expected_fingerprint,
                node_fingerprints=node_fingerprints,
            )
    except OSError as exc:
        sys.stderr.write(f"WARNING: ignoring unreadable context receipt {receipt_path}: {exc}\n")
        return {}, {}


def save_context_receipts_unlocked(
    receipt_path: Path,
    fingerprint: str,
    *,
    paths: Sequence[str] = (),
    nodes: Sequence[str] = (),
    node_fingerprints: Optional[Mapping[str, str]] = None,
    path_nodes: Optional[Mapping[str, Sequence[str]]] = None,
) -> None:
    """Atomically read-merge-write context receipts while caller already holds `lock_receipt_file_with_contention`."""
    if _is_symlink_or_junction(receipt_path) or _is_symlink_or_junction(receipt_path.parent):
        return
    norm_paths = [str(p).strip().replace("\\", "/") for p in paths if isinstance(p, str) and str(p).strip()]
    norm_nodes = [str(n).strip() for n in nodes if isinstance(n, str) and str(n).strip()]
    if not norm_paths and not norm_nodes:
        return
    paths_map, nodes_map, existing_path_nodes = _load_context_receipts_raw_unlocked(
        receipt_path,
        fingerprint,
        node_fingerprints=node_fingerprints,
    )
    if node_fingerprints is not None:
        norm_pnodes_in: Dict[str, List[str]] = {}
        if path_nodes:
            for raw_p, raw_ns in path_nodes.items():
                if isinstance(raw_p, str) and raw_p.strip():
                    cleaned_ns = sorted({str(n).strip() for n in raw_ns if isinstance(n, str) and str(n).strip()})
                    if cleaned_ns:
                        norm_pnodes_in[raw_p.strip().replace("\\", "/")] = cleaned_ns
        for p in norm_paths:
            owners = norm_pnodes_in.get(p) or existing_path_nodes.get(p)
            if owners and all(n in node_fingerprints for n in owners):
                paths_map[p] = compute_path_receipt_digest(owners, node_fingerprints, fingerprint)
                existing_path_nodes[p] = owners
            else:
                paths_map[p] = fingerprint
        for n in norm_nodes:
            nodes_map[n] = node_fingerprints.get(n, fingerprint)
        doc: Dict[str, Any] = {
            "schema_version": 2,
            "spec_fingerprint": fingerprint,
            "paths": paths_map,
            "nodes": nodes_map,
            "path_nodes": {p: existing_path_nodes[p] for p in sorted(existing_path_nodes) if p in paths_map},
        }
    else:
        for p in norm_paths:
            paths_map[p] = fingerprint
        for n in norm_nodes:
            nodes_map[n] = fingerprint
        doc = {
            "schema_version": 1,
            "spec_fingerprint": fingerprint,
            "paths": paths_map,
            "nodes": nodes_map,
        }
    payload = json.dumps(doc, separators=(",", ":"), allow_nan=False).encode("utf-8")
    tmp = receipt_path.with_name(
        f"{receipt_path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}"
    )
    try:
        flags = (
            os.O_CREAT
            | os.O_EXCL
            | os.O_WRONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
        )
        fd = os.open(str(tmp), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
        if _is_symlink_or_junction(receipt_path):
            tmp.unlink(missing_ok=True)
            return
        for attempt in range(5):
            try:
                os.replace(tmp, receipt_path)
                break
            except PermissionError:
                if attempt >= 4:
                    raise
                time.sleep(0.01 * (attempt + 1))
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def merge_and_save_context_receipts(
    receipt_path: Path,
    fingerprint: str,
    *,
    paths: Sequence[str] = (),
    nodes: Sequence[str] = (),
    node_fingerprints: Optional[Mapping[str, str]] = None,
    path_nodes: Optional[Mapping[str, Sequence[str]]] = None,
) -> None:
    """Atomically read-merge-write path and node context receipts under an advisory file lock."""
    if _is_symlink_or_junction(receipt_path) or _is_symlink_or_junction(receipt_path.parent):
        return
    norm_paths = [str(p).strip().replace("\\", "/") for p in paths if isinstance(p, str) and str(p).strip()]
    norm_nodes = [str(n).strip() for n in nodes if isinstance(n, str) and str(n).strip()]
    if not norm_paths and not norm_nodes:
        return
    try:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        with _lock_receipt_file(receipt_path):
            save_context_receipts_unlocked(
                receipt_path,
                fingerprint,
                paths=norm_paths,
                nodes=norm_nodes,
                node_fingerprints=node_fingerprints,
                path_nodes=path_nodes,
            )
    except OSError as exc:
        sys.stderr.write(f"WARNING: failed saving context receipt {receipt_path}: {exc}\n")


def record_cli_context_receipts(
    repo_root: Path,
    ctx: Mapping[str, Any],
    *,
    spec_dir: str,
    hazards_dir: Optional[str],
) -> None:
    """Best-effort CLI receipt cache inside `<common_gitdir>` when `sdid spec --context-for` succeeds."""
    if not ctx.get("ok"):
        return
    root = Path(repo_root).resolve()
    git_entry = root / ".git"
    if _is_symlink_or_junction(git_entry) or not git_entry.exists():
        return
    git_dir: Optional[Path] = None
    if git_entry.is_dir():
        git_dir = git_entry.resolve()
    elif git_entry.is_file():
        try:
            lines = git_entry.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        if lines and lines[0].strip().lower().startswith("gitdir:"):
            raw_dir = lines[0].split(":", 1)[1].strip()
            if raw_dir:
                cand = Path(raw_dir)
                resolved_cand = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
                if resolved_cand.is_dir():
                    git_dir = resolved_cand
    if git_dir is None:
        return
    common_dir = git_dir
    commondir_file = git_dir / "commondir"
    if commondir_file.is_file() and not _is_symlink_or_junction(commondir_file):
        try:
            raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            raw_common = ""
        if raw_common:
            common_cand = Path(raw_common)
            resolved_common = common_cand.resolve() if common_cand.is_absolute() else (git_dir / common_cand).resolve()
            if resolved_common.is_dir():
                common_dir = resolved_common

    receipt_path = common_dir / "rule0_context_receipts_cli.json"
    if _is_symlink_or_junction(receipt_path):
        return
    fingerprint = compute_spec_fingerprint(root, spec_dir=spec_dir, hazards_dir=hazards_dir)
    node_fingerprints = compute_node_spec_fingerprints(root, spec_dir=spec_dir, hazards_dir=hazards_dir)
    cli_paths: List[str] = []
    cli_nodes: List[str] = []
    cli_path_nodes: Dict[str, List[str]] = {}
    for entry in ctx.get("targets") or ():
        if not isinstance(entry, Mapping):
            continue
        matched_by = entry.get("matched_by")
        entry_matches = [str(nid).strip() for nid in (entry.get("matches") or ()) if isinstance(nid, str) and nid.strip()]
        # Only cache paths/nodes when the query resolved a mapped module or full node slice.
        if matched_by == "module_glob":
            norm = entry.get("normalized") or entry.get("target")
            if isinstance(norm, str) and norm.strip():
                norm_p = norm.strip().replace("\\", "/")
                cli_paths.append(norm_p)
                if entry_matches:
                    cli_path_nodes[norm_p] = sorted(set(entry_matches))
        if matched_by in ("node_id", "module_glob"):
            cli_nodes.extend(entry_matches)
    merge_and_save_context_receipts(
        receipt_path,
        fingerprint,
        paths=cli_paths,
        nodes=cli_nodes,
        node_fingerprints=node_fingerprints or None,
        path_nodes=cli_path_nodes or None,
    )

