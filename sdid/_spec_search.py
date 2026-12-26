"""Pure-stdlib lexical BM25F search across SDID specifications (`rwalsh849/rule0-sdid#50`).

Designed for cold-start topic discovery *before* an agent knows which file or
`system_graph.json` node to edit (`sdid spec --search "<query>"`):
  - Zero third-party dependencies, `0s` startup, always consistent with Git HEAD.
  - Reads compiled `spec/spec_graph.json` when present (or falls back to live
    `validate_spec()`), plus safe in-root Markdown section heading/line ranges.
  - Self-chains into `sdid spec --context-for <owner_node>` so discovery hands
    directly off to deterministic graph-sliced invariants.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from sdid._spec_yaml import SpecGuardError, ensure_path_inside_root, resolve_inside_root
from sdid.config import ProjectConfig, load_config

VALID_SEARCH_KINDS: Tuple[str, ...] = (
    "NODE",
    "CAP",
    "DEC",
    "HAZ",
    "CONTRACT",
    "EVAL",
    "ANTI",
    "SCHEMA",
)

_KIND_PRIORITY: Dict[str, int] = {
    "HAZ": 0,
    "ANTI": 1,
    "DEC": 2,
    "CAP": 3,
    "CONTRACT": 4,
    "NODE": 5,
    "EVAL": 6,
    "SCHEMA": 7,
}

_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "in",
        "into",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "their",
        "this",
        "to",
        "was",
        "were",
        "will",
        "with",
    }
)

_WORD_RE = re.compile(r"[a-z0-9]+")
_IDENT_RE = re.compile(r"[a-z][a-z0-9]*(?:[-_][a-z0-9]+)+")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")


@dataclass(frozen=True)
class _SectionSpan:
    heading: str
    start_line: int
    end_line: int
    text: str


@dataclass(frozen=True)
class _SearchDocument:
    doc_id: str
    kind: str
    title: str
    status: str
    path: str
    owner_nodes: Tuple[str, ...]
    title_text: str
    invariant_text: str
    metadata_text: str
    body_text: str
    sections: Tuple[_SectionSpan, ...]


def _tokenize(text: str) -> List[str]:
    """Tokenize text preserving hyphen/underscore IDs (e.g. `dec-014`) alongside sub-tokens."""
    lower = text.lower()
    tokens: List[str] = []
    for ident in _IDENT_RE.findall(lower):
        tokens.append(ident)
    for word in _WORD_RE.findall(lower):
        if len(word) >= 2 and word not in _STOPWORDS:
            tokens.append(word)
    return tokens


def _extract_markdown_sections(raw_text: str) -> Tuple[_SectionSpan, ...]:
    """Parse 1-based line-bounded Markdown sections after optional YAML frontmatter."""
    lines = raw_text.splitlines()
    if not lines:
        return ()

    start_idx = 0
    if lines[0].strip() == "---":
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                start_idx = i + 1
                break

    spans: List[_SectionSpan] = []
    cur_heading = "(frontmatter / intro)"
    cur_start = start_idx + 1
    cur_lines: List[str] = []

    def _flush(end_ln: int) -> None:
        body = "\n".join(cur_lines).strip()
        if body or cur_heading != "(frontmatter / intro)":
            spans.append(
                _SectionSpan(
                    heading=cur_heading,
                    start_line=max(1, cur_start),
                    end_line=max(max(1, cur_start), end_ln),
                    text=body,
                )
            )

    for idx in range(start_idx, len(lines)):
        ln_no = idx + 1
        m = _HEADING_RE.match(lines[idx])
        if m:
            _flush(ln_no - 1)
            cur_heading = f"{m.group(1)} {m.group(2).strip()}"
            cur_start = ln_no
            cur_lines = [m.group(2).strip()]
        else:
            cur_lines.append(lines[idx])
    _flush(len(lines))
    return tuple(spans)


def _safe_read_in_root_markdown(root: Path, rel_path: str) -> Optional[str]:
    if not rel_path or not rel_path.endswith(".md"):
        return None
    candidate = root / rel_path
    if candidate.is_symlink():
        return None
    try:
        resolved, _ = ensure_path_inside_root(candidate, root, source=rel_path)
    except SpecGuardError:
        return None
    if not resolved.is_file() or resolved.is_symlink():
        return None
    try:
        return resolved.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def _compact_snippet(text: str, query_tokens: Set[str], *, limit: int = 180) -> str:
    """Pick the most query-dense line/sentence and clamp cleanly to `limit` chars."""
    raw_lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not raw_lines:
        collapsed = " ".join(text.strip().split())
        return collapsed if len(collapsed) <= limit else collapsed[: limit - 3] + "..."

    best_line = raw_lines[0]
    best_hits = -1
    for ln in raw_lines:
        hits = sum(1 for tok in _tokenize(ln) if tok in query_tokens)
        if hits > best_hits:
            best_hits = hits
            best_line = ln
    collapsed = " ".join(best_line.split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3].rstrip() + "..."


def _normalize_search_kinds(raw_kinds: Sequence[str]) -> Tuple[Tuple[str, ...], List[str]]:
    if not raw_kinds:
        return (), []
    out: List[str] = []
    seen: Set[str] = set()
    errors: List[str] = []
    for raw in raw_kinds:
        for part in str(raw or "").split(","):
            norm = part.strip().upper()
            if not norm:
                continue
            if norm not in VALID_SEARCH_KINDS:
                errors.append(
                    f"[SpecSearch] Invalid --search-kind {part!r}; expected one of {list(VALID_SEARCH_KINDS)}"
                )
                continue
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
    return tuple(out), errors


def _load_corpus_state(
    root: Path,
    *,
    spec_rel: str,
    hazards_dir: Optional[str],
    cfg: ProjectConfig,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    use_cache: bool = True,
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Load compiled `spec_graph.json` when available, else fall back to `validate_spec()`."""
    graph_candidate = root / spec_rel / "spec_graph.json"
    if graph_candidate.is_symlink():
        return None, [f"[SpecSearch] Refusing symlinked spec_graph.json: {spec_rel}/spec_graph.json"]
    if graph_candidate.is_file():
        try:
            resolved_graph, _ = ensure_path_inside_root(
                graph_candidate, root, source=f"{spec_rel}/spec_graph.json"
            )
            raw_doc = json.loads(resolved_graph.read_text(encoding="utf-8"))
        except (SpecGuardError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            err_msg = f"[SpecSearch] Failed reading {spec_rel}/spec_graph.json: {exc}"
            return {}, [err_msg]
        if isinstance(raw_doc, dict) and isinstance(raw_doc.get("nodes"), list):
            return raw_doc, []

    validated = validate_spec_fn(
        root,
        spec_dir=spec_rel,
        hazards_dir=hazards_dir,
        config=cfg,
        use_cache=use_cache,
    )
    if not validated.get("ok"):
        return None, list(validated.get("errors") or ["[SpecSearch] Spec validation failed"])

    nodes = [validated["nodes"][k] for k in sorted(validated["nodes"])]
    schemas = [validated["schemas"][k] for k in sorted(validated["schemas"])]
    capabilities = [validated["capabilities"][k] for k in sorted(validated["capabilities"])]
    decisions = [validated["decisions"][k] for k in sorted(validated["decisions"])]
    hazards = [validated["hazards"][k] for k in sorted(validated.get("hazards") or ())]
    evals = [validated["evals"][k] for k in sorted(validated.get("evals") or ())]
    anti_specs: List[Dict[str, str]] = []
    for dec in decisions:
        for anti in dec.get("anti_specs") or ():
            anti_specs.append({"decision_id": dec["id"], "status": dec["status"], "anti_spec": anti})
    return {
        "spec_dir": validated["spec_dir"],
        "nodes": nodes,
        "schemas": schemas,
        "capabilities": capabilities,
        "decisions": decisions,
        "contracts": list(validated.get("contracts") or ()),
        "hazards": hazards,
        "evals": evals,
        "anti_specs": anti_specs,
    }, []


def _build_documents(root: Path, corpus: Mapping[str, Any], spec_rel: str) -> List[_SearchDocument]:
    docs: List[_SearchDocument] = []
    nodes = [n for n in (corpus.get("nodes") or ()) if isinstance(n, Mapping)]
    caps = [c for c in (corpus.get("capabilities") or ()) if isinstance(c, Mapping)]
    decs = [d for d in (corpus.get("decisions") or ()) if isinstance(d, Mapping)]
    hazards = [h for h in (corpus.get("hazards") or ()) if isinstance(h, Mapping)]
    evals = [e for e in (corpus.get("evals") or ()) if isinstance(e, Mapping)]
    schemas = [s for s in (corpus.get("schemas") or ()) if isinstance(s, Mapping)]
    contracts = [str(c) for c in (corpus.get("contracts") or ()) if str(c).strip()]

    cap_owner: Dict[str, str] = {
        str(c.get("id") or ""): str(c.get("owner_node") or "")
        for c in caps
        if c.get("id") and c.get("owner_node")
    }
    dec_owners: Dict[str, Tuple[str, ...]] = {}
    dec_path_map: Dict[str, str] = {}

    for node in nodes:
        nid = str(node.get("id") or "")
        name = str(node.get("name") or nid)
        purpose = str(node.get("purpose") or "")
        meta = " ".join(
            [
                str(node.get("tier") or ""),
                str(node.get("development_track") or ""),
                " ".join(str(x) for x in (node.get("capabilities") or ())),
                " ".join(str(x) for x in (node.get("module_globs") or ())),
                " ".join(str(x) for x in (node.get("depends_on") or ())),
            ]
        )
        forb = " ".join(str(x) for x in (node.get("forbidden_deps") or ()))
        docs.append(
            _SearchDocument(
                doc_id=nid,
                kind="NODE",
                title=f"{name}: {purpose}" if purpose else name,
                status=str(node.get("tier") or "node"),
                path=f"{spec_rel}/architecture/system_graph.json",
                owner_nodes=(nid,) if nid else (),
                title_text=f"{nid} {name} {purpose}",
                invariant_text=forb,
                metadata_text=meta,
                body_text=purpose,
                sections=(),
            )
        )

    for cap in caps:
        cid = str(cap.get("id") or "")
        cpath = str(cap.get("path") or "")
        owner = str(cap.get("owner_node") or "")
        raw_md = _safe_read_in_root_markdown(root, cpath)
        sections = _extract_markdown_sections(raw_md) if raw_md else ()
        headings_txt = " ".join(sec.heading for sec in sections)
        body_txt = "\n".join(sec.text for sec in sections)
        meta = " ".join(
            [
                owner,
                str(cap.get("tier") or ""),
                " ".join(str(x) for x in (cap.get("schemas") or ())),
                " ".join(str(x) for x in (cap.get("decisions") or ())),
                " ".join(str(x) for x in (cap.get("contracts") or ())),
            ]
        )
        docs.append(
            _SearchDocument(
                doc_id=cid,
                kind="CAP",
                title=str(cap.get("title") or cid),
                status=str(cap.get("status") or ""),
                path=cpath,
                owner_nodes=(owner,) if owner else (),
                title_text=f"{cid} {cap.get('title') or ''}",
                invariant_text=headings_txt,
                metadata_text=meta,
                body_text=body_txt,
                sections=sections,
            )
        )

    for dec in decs:
        did = str(dec.get("id") or "")
        dpath = str(dec.get("path") or "")
        owners = tuple(sorted({cap_owner[cid] for cid in (dec.get("capabilities") or ()) if cid in cap_owner}))
        dec_owners[did] = owners
        dec_path_map[did] = dpath
        raw_md = _safe_read_in_root_markdown(root, dpath)
        sections = _extract_markdown_sections(raw_md) if raw_md else ()
        headings_txt = " ".join(sec.heading for sec in sections)
        body_txt = "\n".join(sec.text for sec in sections)
        inv_txt = " ".join(
            [
                headings_txt,
                " ".join(str(x) for x in (dec.get("anti_specs") or ())),
                " ".join(str(x) for x in (dec.get("reopen_triggers") or ())),
            ]
        )
        meta = " ".join(
            [
                " ".join(owners),
                " ".join(str(x) for x in (dec.get("capabilities") or ())),
                " ".join(str(x) for x in (dec.get("evidence_refs") or ())),
                " ".join(str(x) for x in (dec.get("verification_tests") or ())),
            ]
        )
        docs.append(
            _SearchDocument(
                doc_id=did,
                kind="DEC",
                title=str(dec.get("title") or did),
                status=str(dec.get("status") or ""),
                path=dpath,
                owner_nodes=owners,
                title_text=f"{did} {dec.get('title') or ''}",
                invariant_text=inv_txt,
                metadata_text=meta,
                body_text=body_txt,
                sections=sections,
            )
        )

    for idx, anti in enumerate(corpus.get("anti_specs") or (), start=1):
        if not isinstance(anti, Mapping):
            continue
        did = str(anti.get("decision_id") or "")
        text = str(anti.get("anti_spec") or "")
        if not text:
            continue
        owners = dec_owners.get(did, ())
        dpath = dec_path_map.get(did, f"{spec_rel}/spec_graph.json")
        docs.append(
            _SearchDocument(
                doc_id=f"{did}#anti-{idx}",
                kind="ANTI",
                title=text,
                status=str(anti.get("status") or "active"),
                path=dpath,
                owner_nodes=owners,
                title_text=f"{did} {text}",
                invariant_text=text,
                metadata_text=" ".join(owners),
                body_text=text,
                sections=(),
            )
        )

    for haz in hazards:
        hid = str(haz.get("id") or "")
        hpath = str(haz.get("path") or "")
        owners = tuple(sorted(str(x) for x in (haz.get("affected_nodes") or ()) if str(x).strip()))
        raw_md = _safe_read_in_root_markdown(root, hpath)
        sections = _extract_markdown_sections(raw_md) if raw_md else ()
        headings_txt = " ".join(sec.heading for sec in sections)
        body_txt = "\n".join(sec.text for sec in sections)
        inv_txt = " ".join(
            [
                headings_txt,
                str(haz.get("severity") or ""),
                " ".join(str(x) for x in (haz.get("reopen_triggers") or ())),
            ]
        )
        meta = " ".join(
            [
                " ".join(owners),
                " ".join(str(x) for x in (haz.get("mitigated_by_decisions") or ())),
                " ".join(str(x) for x in (haz.get("verification_tests") or ())),
            ]
        )
        docs.append(
            _SearchDocument(
                doc_id=hid,
                kind="HAZ",
                title=str(haz.get("title") or hid),
                status=f"{haz.get('severity', 'unknown')}/{haz.get('status', 'open')}",
                path=hpath,
                owner_nodes=owners,
                title_text=f"{hid} {haz.get('title') or ''}",
                invariant_text=inv_txt,
                metadata_text=meta,
                body_text=body_txt,
                sections=sections,
            )
        )

    for ev in evals:
        eid = str(ev.get("id") or "")
        epath = str(ev.get("path") or "")
        owners = tuple(
            sorted(
                {
                    nd
                    for did in (ev.get("decisions") or ())
                    for nd in dec_owners.get(str(did), ())
                }
            )
        )
        raw_md = _safe_read_in_root_markdown(root, epath)
        sections = _extract_markdown_sections(raw_md) if raw_md else ()
        headings_txt = " ".join(sec.heading for sec in sections)
        body_txt = "\n".join(sec.text for sec in sections)
        inv_txt = " ".join(
            [
                headings_txt,
                " ".join(str(x) for x in (ev.get("anti_specs") or ())),
                " ".join(str(x) for x in (ev.get("invalid_for") or ())),
                " ".join(str(x) for x in (ev.get("hard_case_slices") or ())),
            ]
        )
        meta = " ".join(
            [
                str(ev.get("eval_suite") or ""),
                str(ev.get("eval_kind") or ""),
                str(ev.get("grounding") or ""),
                " ".join(str(x) for x in (ev.get("valid_for") or ())),
                " ".join(str(x) for x in (ev.get("measures_metrics") or ())),
            ]
        )
        docs.append(
            _SearchDocument(
                doc_id=eid,
                kind="EVAL",
                title=str(ev.get("title") or eid),
                status=str(ev.get("grounding") or "eval"),
                path=epath,
                owner_nodes=owners,
                title_text=f"{eid} {ev.get('title') or ''}",
                invariant_text=inv_txt,
                metadata_text=meta,
                body_text=body_txt,
                sections=sections,
            )
        )

    contract_owners: Dict[str, Set[str]] = {}
    for cap in caps:
        owner = str(cap.get("owner_node") or "")
        if owner:
            for c_rel in cap.get("contracts") or ():
                contract_owners.setdefault(str(c_rel), set()).add(owner)

    for c_rel in sorted(set(contracts)):
        raw_md = _safe_read_in_root_markdown(root, c_rel)
        sections = _extract_markdown_sections(raw_md) if raw_md else ()
        headings_txt = " ".join(sec.heading for sec in sections)
        body_txt = "\n".join(sec.text for sec in sections)
        stem = Path(c_rel).stem
        title_line = sections[0].heading.lstrip("# ").strip() if sections else stem
        owners = tuple(sorted(contract_owners.get(c_rel, ())))
        docs.append(
            _SearchDocument(
                doc_id=stem,
                kind="CONTRACT",
                title=title_line,
                status="active",
                path=c_rel,
                owner_nodes=owners,
                title_text=f"{stem} {title_line}",
                invariant_text=headings_txt,
                metadata_text=" ".join(owners),
                body_text=body_txt,
                sections=sections,
            )
        )

    schema_owners: Dict[str, Set[str]] = {}
    for cap in caps:
        owner = str(cap.get("owner_node") or "")
        if owner:
            for s_rel in cap.get("schemas") or ():
                schema_owners.setdefault(str(s_rel), set()).add(owner)

    for sch in schemas:
        spath = str(sch.get("path") or "")
        stitle = str(sch.get("title") or Path(spath).name)
        props = " ".join(str(p) for p in (sch.get("properties") or ()))
        owners = tuple(sorted(schema_owners.get(spath, ())))
        docs.append(
            _SearchDocument(
                doc_id=Path(spath).name,
                kind="SCHEMA",
                title=stitle,
                status=str(sch.get("type") or "schema"),
                path=spath,
                owner_nodes=owners,
                title_text=f"{Path(spath).stem} {stitle}",
                invariant_text="",
                metadata_text=f"{props} {' '.join(owners)}",
                body_text=props,
                sections=(),
            )
        )

    return docs


def search_spec_corpus(
    repo_root: Path,
    query: str,
    *,
    kinds: Sequence[str] = (),
    top_k: int = 8,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    validate_spec_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """Run deterministic pure-stdlib BM25F lexical search over SDID specs."""
    q_clean = str(query or "").strip()
    if not q_clean:
        return {"ok": False, "errors": ["[SpecSearch] --search query must not be empty"], "hits": []}
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
        return {"ok": False, "errors": [f"[SpecSearch] --top-k must be an integer >= 1, got {top_k!r}"], "hits": []}

    norm_kinds, kind_errors = _normalize_search_kinds(kinds)
    if kind_errors:
        return {"ok": False, "errors": kind_errors, "hits": []}

    q_tokens = _tokenize(q_clean)
    if not q_tokens:
        return {
            "ok": False,
            "errors": [f"[SpecSearch] Query {q_clean!r} contains no searchable alphanumeric terms"],
            "hits": [],
        }
    q_token_set = set(q_tokens)
    q_lower = q_clean.lower()

    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    eff_haz_dir = hazards_dir if hazards_dir is not None else cfg.spec.hazards_dir

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="SpecSearch")
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[SpecSearch] {exc}"], "hits": []}
    if not spec_path.is_dir():
        return {"ok": False, "errors": [f"[SpecSearch] Spec directory does not exist: {eff_spec_dir}"], "hits": []}
    spec_rel = spec_path.relative_to(root).as_posix()

    if validate_spec_fn is None:
        from sdid.spec import validate_spec as _default_validate_spec

        validate_spec_fn = _default_validate_spec

    corpus, load_errors = _load_corpus_state(
        root,
        spec_rel=spec_rel,
        hazards_dir=eff_haz_dir,
        cfg=cfg,
        validate_spec_fn=validate_spec_fn,
        use_cache=use_cache,
    )
    if corpus is None or load_errors:
        return {"ok": False, "errors": load_errors or ["[SpecSearch] Could not load spec corpus"], "hits": []}

    all_docs = _build_documents(root, corpus, spec_rel)
    if norm_kinds:
        kind_set = set(norm_kinds)
        docs = [d for d in all_docs if d.kind in kind_set]
    else:
        docs = all_docs

    if not docs:
        return {
            "ok": True,
            "errors": [],
            "query": q_clean,
            "kinds": list(norm_kinds),
            "top_k": top_k,
            "total_indexed": 0,
            "total_matches": 0,
            "recommended_context_targets": [],
            "hits": [],
        }

    # Build per-field token frequencies and corpus IDF across indexed docs
    doc_field_counts: List[Tuple[Counter[str], Counter[str], Counter[str], Counter[str], int]] = []
    df: Counter[str] = Counter()
    total_len = 0

    for doc in docs:
        c_title = Counter(_tokenize(doc.title_text))
        c_inv = Counter(_tokenize(doc.invariant_text))
        c_meta = Counter(_tokenize(doc.metadata_text))
        c_body = Counter(_tokenize(doc.body_text))
        dlen = sum(c_title.values()) + sum(c_inv.values()) + sum(c_meta.values()) + sum(c_body.values())
        total_len += max(1, dlen)
        doc_field_counts.append((c_title, c_inv, c_meta, c_body, max(1, dlen)))
        for tok in set(c_title) | set(c_inv) | set(c_meta) | set(c_body):
            df[tok] += 1

    n_docs = len(docs)
    avg_len = max(1.0, total_len / n_docs)
    k1 = 1.5
    b = 0.75

    scored: List[Tuple[float, _SearchDocument, Optional[_SectionSpan], List[str]]] = []
    for doc, (c_title, c_inv, c_meta, c_body, dlen) in zip(docs, doc_field_counts):
        score = 0.0
        matched_terms: List[str] = []
        if doc.doc_id.lower() == q_lower:
            score += 12.0
            matched_terms.append(doc.doc_id)

        for tok in sorted(q_token_set):
            tf_w = (
                3.0 * c_title.get(tok, 0)
                + 2.2 * c_inv.get(tok, 0)
                + 1.5 * c_meta.get(tok, 0)
                + 1.0 * c_body.get(tok, 0)
            )
            if tf_w <= 0.0:
                continue
            matched_terms.append(tok)
            doc_freq = df.get(tok, 0)
            idf = math.log(1.0 + (n_docs - doc_freq + 0.5) / (doc_freq + 0.5))
            denom = tf_w + k1 * (1.0 - b + b * (dlen / avg_len))
            score += idf * ((tf_w * (k1 + 1.0)) / denom)

        if score <= 0.0:
            continue

        # Multi-term coverage boost when multiple distinct query tokens hit the same doc
        unique_hits = len(set(matched_terms) & q_token_set)
        if len(q_token_set) > 1 and unique_hits > 1:
            score *= 1.0 + 0.15 * (unique_hits / len(q_token_set))

        best_sec: Optional[_SectionSpan] = None
        if doc.sections:
            best_sec_score = -1.0
            for sec in doc.sections:
                h_hits = sum(1 for t in _tokenize(sec.heading) if t in q_token_set)
                b_hits = sum(1 for t in _tokenize(sec.text) if t in q_token_set)
                sec_score = 2.5 * h_hits + 1.0 * b_hits
                if sec_score > best_sec_score:
                    best_sec_score = sec_score
                    best_sec = sec

        scored.append((score, doc, best_sec, sorted(set(matched_terms))))

    scored.sort(
        key=lambda item: (
            -round(item[0], 6),
            _KIND_PRIORITY.get(item[1].kind, 99),
            item[1].doc_id,
            item[1].path,
        )
    )

    hits: List[Dict[str, Any]] = []
    rec_nodes: List[str] = []
    seen_nodes: Set[str] = set()

    for score, doc, best_sec, matched_terms in scored[:top_k]:
        for nd in doc.owner_nodes:
            if nd not in seen_nodes and len(rec_nodes) < 3:
                seen_nodes.add(nd)
                rec_nodes.append(nd)
        snippet_src = best_sec.text if best_sec is not None else (doc.body_text or doc.title)
        hit: Dict[str, Any] = {
            "id": doc.doc_id,
            "kind": doc.kind,
            "title": doc.title,
            "status": doc.status,
            "path": doc.path,
            "owner_nodes": list(doc.owner_nodes),
            "score": round(score, 4),
            "matched_terms": matched_terms,
            "snippet": _compact_snippet(snippet_src, q_token_set),
        }
        if best_sec is not None:
            hit["matched_section"] = best_sec.heading
            hit["start_line"] = best_sec.start_line
            hit["end_line"] = best_sec.end_line
            hit["location"] = f"{doc.path}:{best_sec.start_line}-{best_sec.end_line}"
        else:
            hit["matched_section"] = None
            hit["start_line"] = None
            hit["end_line"] = None
            hit["location"] = doc.path
        hits.append(hit)

    return {
        "ok": True,
        "errors": [],
        "query": q_clean,
        "kinds": list(norm_kinds),
        "top_k": top_k,
        "total_indexed": len(docs),
        "total_matches": len(scored),
        "recommended_context_targets": rec_nodes,
        "hits": hits,
    }


def render_search_markdown(result: Mapping[str, Any]) -> str:
    """Render compact, self-chaining Markdown results for `sdid spec --search`."""
    query = str(result.get("query") or "")
    hits = list(result.get("hits") or ())
    total_matches = int(result.get("total_matches") or len(hits))
    total_indexed = int(result.get("total_indexed") or 0)
    kinds = list(result.get("kinds") or ())
    kind_suffix = f" [kinds={','.join(kinds)}]" if kinds else ""

    lines: List[str] = [
        f"# SDID Spec Search (`{query}`){kind_suffix} — {len(hits)} shown / {total_matches} matched ({total_indexed} indexed)",
        "",
    ]
    if not hits:
        lines.append("No matching specs found. Try broader keywords or remove `--search-kind` filters.")
        return "\n".join(lines)

    for idx, hit in enumerate(hits, start=1):
        status_txt = f"`{hit['status']}`, " if hit.get("status") else ""
        lines.append(
            f"{idx}. **[{hit['kind']}]** `{hit['id']}` ({status_txt}score={hit['score']:.2f}) — {hit['title']}"
        )
        loc = hit.get("location") or hit.get("path") or ""
        sec = f" (section: `{hit['matched_section']}`)" if hit.get("matched_section") else ""
        nodes = ", ".join(f"`{n}`" for n in (hit.get("owner_nodes") or ())) or "-"
        lines.append(f"   - Location: `{loc}`{sec} | nodes: {nodes}")
        if hit.get("snippet"):
            lines.append(f"   - Snippet: {hit['snippet']}")

    rec_nodes = list(result.get("recommended_context_targets") or ())
    lines.append("")
    if rec_nodes:
        ctx_flags = " ".join(f"--context-for {nd}" for nd in rec_nodes)
        lines.append(f"Next before editing: `sdid spec --repo-root . {ctx_flags}` (or pass the target file path).")
    else:
        lines.append("Next before editing: `sdid spec --repo-root . --context-for <path_or_id>`.")
    lines.append("To inspect full rationale, read only the listed `path:start-end` line ranges.")
    return "\n".join(lines)
