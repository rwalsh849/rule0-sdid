"""Deterministic clean-room license provenance and zero-encumbrance verifier for SDID pattern cards (#126).

Pure Python standard library; owned by `spec_engine` (`sdid/_spec_*.py`).
Enforces that built-in pattern cards are 100% originally authored under `rule0-sdid`'s
own license (`Apache-2.0`, `authorship: "original-clean-room"`), restricts optional
bibliographic `references` to URL-only links on allowlisted open-licensed technical
catalogs, and fails closed on copyleft, proprietary, or copied-source contamination.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any, Dict, List, Optional, Tuple
import unicodedata
from urllib.parse import unquote, urlsplit

CLEAN_ROOM_AUTHORSHIP_CANONICAL: str = "original-clean-room"
VALID_CLEAN_ROOM_AUTHORSHIPS: frozenset[str] = frozenset(
    {"original-clean-room", "clean_room_original"}
)
ALLOWED_BUILTIN_LICENSES: frozenset[str] = frozenset({"Apache-2.0"})
PROVENANCE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"license", "sources", "authorship", "references"}
)

# Approved open-licensed technical catalogs permitted ONLY as optional URL-only
# bibliographic references on built-in clean-room cards (zero prose/code copied).
APPROVED_REFERENCE_ALLOWLIST: Tuple[Tuple[str, str], ...] = (
    # Python PEPs & CPython Stdlib Docs
    ("peps.python.org", "/"),
    ("docs.python.org", "/"),
    ("github.com", "/python/peps/"),
    ("github.com", "/python/cpython/"),
    # NASA SWEHB / JPL / NIST SP 800-160 Vol. 2
    ("swehb.nasa.gov", "/"),
    ("ntrs.nasa.gov", "/"),
    ("csrc.nist.gov", "/"),
    ("nvlpubs.nist.gov", "/"),
    # Microsoft Azure Cloud Design Patterns
    ("learn.microsoft.com", "/en-us/azure/architecture/patterns/"),
    ("github.com", "/MicrosoftDocs/architecture-center/"),
    # Rust API Guidelines, Clippy Lint Docs & Rust Stdlib Docs
    ("rust-lang.github.io", "/api-guidelines/"),
    ("github.com", "/rust-lang/api-guidelines/"),
    ("rust-lang.github.io", "/rust-clippy/"),
    ("github.com", "/rust-lang/rust-clippy/"),
    ("doc.rust-lang.org", "/"),
    # C++ Core Guidelines
    ("isocpp.github.io", "/CppCoreGuidelines/"),
    ("github.com", "/isocpp/CppCoreGuidelines/"),
)

# Hosts/path-prefixes strictly forbidden as pattern-card reference URLs
# (CC BY-SA dumps, commercial pattern sites, MPL-2.0 pattern repos).
FORBIDDEN_REFERENCE_HOSTS: Tuple[str, ...] = (
    "wikipedia.org",
    "wikimedia.org",
    "refactoring.guru",
    "sourcemaking.com",
    "rust-unofficial.github.io",
)
FORBIDDEN_REFERENCE_HOST_PATHS: Tuple[Tuple[str, str], ...] = (
    ("github.com", "/rust-unofficial/patterns"),
    ("raw.githubusercontent.com", "/rust-unofficial/patterns"),
)

# Deterministic case-insensitive patterns identifying copyleft/restricted licenses,
# third-party copyright notices, verbatim-copy declarations, or forbidden sources.
_FORBIDDEN_ENCUMBRANCE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "cc-by-sa",
        re.compile(r"\bcc[-_ ]?by[-_ ]?sa(?:[-_ ]?[0-9]+(?:\.[0-9]+)?)?\b", re.IGNORECASE),
    ),
    (
        "cc-by",
        re.compile(r"\bcc[-_ ]?by(?:[-_ ]?(?:nc|nd))?(?:[-_ ]?[0-9]+(?:\.[0-9]+)?)?\b", re.IGNORECASE),
    ),
    (
        "creative-commons",
        re.compile(r"\bcreative\s+commons\b", re.IGNORECASE),
    ),
    (
        "mpl-2.0",
        re.compile(r"\bmpl[-_ ]?v?[0-9]+(?:\.[0-9]+)?\b|\bmozilla\s+public\s+license\b", re.IGNORECASE),
    ),
    (
        "gpl-copyleft",
        re.compile(
            r"\b(?:a|l)?gpl(?:[-_ ]?v?[0-9]+(?:\.[0-9]+)?)?\b|\bgnu\s+(?:lesser\s+|affero\s+)?general\s+public\s+license\b|\bcopyleft\b",
            re.IGNORECASE,
        ),
    ),
    (
        "all-rights-reserved",
        re.compile(r"\ball[-_ ]+rights[-_ ]+reserved\b", re.IGNORECASE),
    ),
    (
        "third-party-copyright",
        re.compile(
            r"©|\bcopyright\s*(?:\(c\)|19\d\d|20\d\d)|\bcopyright\s+[a-z0-9][^\n;]{0,60}\b(?:19|20)\d\d\b",
            re.IGNORECASE,
        ),
    ),
    (
        "verbatim-copy-marker",
        re.compile(
            r"\b(?:copied|excerpted|reproduced|adapted|verbatim|ported|borrowed)\s+from\b",
            re.IGNORECASE,
        ),
    ),
    (
        "forbidden-source-domain",
        re.compile(
            r"(?:wikipedia\.org|wikimedia\.org|refactoring\.guru|sourcemaking\.com|rust-unofficial(?:\.github\.io|/patterns))",
            re.IGNORECASE,
        ),
    ),
    (
        "commercial-book-marker",
        re.compile(
            r"(?:design\s+patterns:\s+elements\s+of\s+reusable|pattern-oriented\s+software\s+architecture|enterprise\s+integration\s+patterns|release\s+it!)",
            re.IGNORECASE,
        ),
    ),
)

_WHITESPACE_COLLAPSE_RE = re.compile(r"\s+")


def _normalize_scan_text(text: str) -> str:
    # Strip invisible Unicode format characters (Cf: zero-width spaces, soft hyphens, BOM),
    # NFKC-normalize compatibility forms, and fold all Unicode dashes to ASCII '-'.
    stripped = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    nfkc = unicodedata.normalize("NFKC", stripped)
    folded = "".join(
        "-" if (unicodedata.category(ch) == "Pd" or ch == "\u2212") else ch
        for ch in nfkc
    )
    return _WHITESPACE_COLLAPSE_RE.sub(" ", folded).strip()


def scan_text_for_encumbrance_markers(text: str) -> List[str]:
    """Return sorted unique forbidden license/copied-source marker labels found in `text`."""
    if not isinstance(text, str) or not text.strip():
        return []
    normalized = _normalize_scan_text(text)
    hits: List[str] = []
    for label, regex in _FORBIDDEN_ENCUMBRANCE_PATTERNS:
        if regex.search(normalized):
            hits.append(label)
    return sorted(set(hits))


def _host_matches_suffix(hostname: str, suffix: str) -> bool:
    return hostname == suffix or hostname.endswith("." + suffix)


def _path_matches_prefix(path: str, prefix: str) -> bool:
    if prefix == "/":
        return True
    bare = prefix.rstrip("/")
    return path == bare or path.startswith(bare + "/")


def _canonicalize_reference_url(raw_url: str) -> str:
    parsed = urlsplit(raw_url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    frag = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{parsed.scheme.lower()}://{host}{path}{query}{frag}"


def validate_reference_url(
    raw_url: Any,
    *,
    field: str,
    source: str,
    require_allowlisted_host: bool = False,
) -> List[str]:
    """Validate a single bibliographic reference entry as a strict URL-only `https://` link."""
    errors: List[str] = []
    if not isinstance(raw_url, str):
        return [f"[PatternProvenance] {source}: {field} must contain only URL strings, got {type(raw_url).__name__}"]
    if not raw_url or raw_url != raw_url.strip():
        return [f"[PatternProvenance] {source}: {field} URL must be a trimmed non-empty URL with no surrounding prose/whitespace: {raw_url!r}"]
    if any(ch.isspace() or ord(ch) < 32 for ch in raw_url):
        return [f"[PatternProvenance] {source}: {field} must be URL-only with no whitespace or embedded prose: {raw_url!r}"]
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E or unicodedata.category(ch) == "Cf" for ch in raw_url):
        return [f"[PatternProvenance] {source}: {field} URL must contain only printable ASCII characters: {raw_url!r}"]
    if "\\" in raw_url:
        return [f"[PatternProvenance] {source}: {field} URL must not contain backslashes: {raw_url!r}"]

    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError as exc:
        return [f"[PatternProvenance] {source}: {field} malformed URL ({exc}): {raw_url!r}"]

    if parsed.scheme.lower() != "https":
        errors.append(
            f"[PatternProvenance] {source}: {field} must use https:// scheme (got {parsed.scheme!r}): {raw_url!r}"
        )
        return errors
    if parsed.username is not None or parsed.password is not None:
        errors.append(
            f"[PatternProvenance] {source}: {field} URL must not embed credentials/userinfo: {raw_url!r}"
        )
        return errors
    if port is not None or ":" in parsed.netloc:
        errors.append(
            f"[PatternProvenance] {source}: {field} URL must not specify an explicit port: {raw_url!r}"
        )
        return errors
    hostname = (parsed.hostname or "").lower()
    if (
        not hostname
        or "." not in hostname
        or hostname.startswith(".")
        or hostname.endswith(".")
        or ".." in hostname
    ):
        errors.append(
            f"[PatternProvenance] {source}: {field} URL has invalid hostname {hostname!r}: {raw_url!r}"
        )
        return errors

    path = parsed.path or "/"
    lower_path = path.lower()
    decoded_path = unquote(path)
    path_segments = path.split("/")
    decoded_segments = decoded_path.split("/")
    if (
        ".." in path_segments
        or "." in path_segments
        or ".." in decoded_segments
        or "." in decoded_segments
        or "//" in path
        or "//" in decoded_path
        or "%2e" in lower_path
        or "%2f" in lower_path
        or "%5c" in lower_path
        or "%00" in lower_path
        or "\\" in decoded_path
    ):
        errors.append(
            f"[PatternProvenance] {source}: {field} URL contains forbidden path-traversal/encoded-separator sequence: {raw_url!r}"
        )
        return errors

    for bad_host in FORBIDDEN_REFERENCE_HOSTS:
        if _host_matches_suffix(hostname, bad_host):
            errors.append(
                f"[PatternProvenance] {source}: {field} references forbidden host {bad_host!r}: {raw_url!r}"
            )
            return errors
    decoded_lower_path = decoded_path.lower()
    for bad_host, bad_prefix in FORBIDDEN_REFERENCE_HOST_PATHS:
        if _host_matches_suffix(hostname, bad_host) and _path_matches_prefix(decoded_lower_path, bad_prefix.lower()):
            errors.append(
                f"[PatternProvenance] {source}: {field} references forbidden source {bad_host}{bad_prefix}: {raw_url!r}"
            )
            return errors

    url_encumbrance_hits = scan_text_for_encumbrance_markers(unquote(raw_url))
    if url_encumbrance_hits:
        errors.append(
            f"[PatternProvenance] {source}: {field} URL contains forbidden encumbrance marker(s) {url_encumbrance_hits}: {raw_url!r}"
        )
        return errors

    if require_allowlisted_host:
        allowlisted = any(
            hostname == allowed_host and _path_matches_prefix(decoded_path, allowed_prefix)
            for allowed_host, allowed_prefix in APPROVED_REFERENCE_ALLOWLIST
        )
        if not allowlisted:
            errors.append(
                f"[PatternProvenance] {source}: {field} URL {raw_url!r} is not on the approved open-licensed catalog allowlist"
            )
    return errors


def _iter_card_text_fields(card: Mapping[str, Any]) -> List[Tuple[str, str]]:
    """Collect `(field_path, text)` pairs across all textual Tier A and Tier B card fields."""
    out: List[Tuple[str, str]] = []
    scalar_fields = (
        "title",
        "pattern",
        "intent",
        "problem_force",
        "invariant_contract",
        "when_not_to_use",
        "anti_pattern",
        "choke_point_guidance",
        "python_idiom",
        "rust_idiom",
    )
    for key in scalar_fields:
        val = card.get(key)
        if isinstance(val, str):
            out.append((key, val))

    smells = card.get("structural_smells")
    if isinstance(smells, Sequence) and not isinstance(smells, (str, bytes)):
        for idx, item in enumerate(smells):
            if isinstance(item, str):
                out.append((f"structural_smells[{idx}]", item))

    reals = card.get("realizations")
    if isinstance(reals, Mapping):
        for lang, entry in sorted(reals.items(), key=lambda kv: str(kv[0])):
            if not isinstance(entry, Mapping):
                continue
            for sub_key in ("guidance", "idiom"):
                sub_val = entry.get(sub_key)
                if isinstance(sub_val, str):
                    out.append((f"realizations.{lang}.{sub_key}", sub_val))
            for list_key in ("stdlib_primitives", "linter_rules"):
                sub_list = entry.get(list_key)
                if isinstance(sub_list, Sequence) and not isinstance(sub_list, (str, bytes)):
                    for idx, item in enumerate(sub_list):
                        if isinstance(item, str):
                            out.append((f"realizations.{lang}.{list_key}[{idx}]", item))
    return out


def validate_pattern_provenance(
    card: Mapping[str, Any],
    *,
    source: str = "<pattern_card>",
    require_clean_room: bool = False,
) -> List[str]:
    """Deterministically verify zero-encumbrance provenance metadata and card content (#126).

    Returns a sorted-deterministic list of `[PatternProvenance]` error messages (empty when valid).
    When `require_clean_room=True` (enforced for all built-in catalog cards), requires:
      - `provenance` mapping present with `license` in `ALLOWED_BUILTIN_LICENSES` (`Apache-2.0`),
      - `provenance.authorship` in `VALID_CLEAN_ROOM_AUTHORSHIPS` (`original-clean-room`),
      - optional `provenance.references` strictly URL-only `https://` links on `APPROVED_REFERENCE_ALLOWLIST`,
      - zero forbidden copyleft, copyright, commercial-book, or copied-source markers across all card fields.
    """
    if not isinstance(card, Mapping):
        return [f"[PatternProvenance] {source}: Pattern card must be a mapping"]

    errors: List[str] = []
    raw_prov = card.get("provenance")

    if raw_prov is None:
        if require_clean_room:
            errors.append(
                f"[PatternProvenance] {source}: Built-in pattern card missing required 'provenance' metadata"
            )
    elif not isinstance(raw_prov, Mapping) or not raw_prov:
        errors.append(f"[PatternProvenance] {source}: Field 'provenance' must be a non-empty mapping")
    else:
        bad_keys = [k for k in raw_prov.keys() if not isinstance(k, str)]
        if bad_keys:
            errors.append(
                f"[PatternProvenance] {source}: Field 'provenance' contains non-string keys {bad_keys!r}"
            )
        unknown = sorted(k for k in raw_prov.keys() if isinstance(k, str) and k not in PROVENANCE_ALLOWED_KEYS)
        if unknown:
            errors.append(
                f"[PatternProvenance] {source}: Field 'provenance' has unknown keys {unknown}; "
                f"allowed={sorted(PROVENANCE_ALLOWED_KEYS)}"
            )

        raw_license = raw_prov.get("license")
        if raw_license is None:
            if require_clean_room:
                errors.append(
                    f"[PatternProvenance] {source}: Built-in pattern card missing required 'provenance.license'"
                )
        elif not isinstance(raw_license, str) or not raw_license.strip():
            errors.append(
                f"[PatternProvenance] {source}: Field 'provenance.license' must be a non-empty string"
            )
        else:
            lic_clean = raw_license.strip()
            lic_hits = scan_text_for_encumbrance_markers(lic_clean)
            if lic_hits:
                errors.append(
                    f"[PatternProvenance] {source}: Forbidden license/encumbrance marker(s) {lic_hits} in 'provenance.license' ({lic_clean!r})"
                )
            if require_clean_room and lic_clean not in ALLOWED_BUILTIN_LICENSES:
                errors.append(
                    f"[PatternProvenance] {source}: Built-in 'provenance.license' must be one of "
                    f"{sorted(ALLOWED_BUILTIN_LICENSES)}, got {lic_clean!r}"
                )

        raw_authorship = raw_prov.get("authorship")
        if raw_authorship is None:
            if require_clean_room:
                errors.append(
                    f"[PatternProvenance] {source}: Built-in pattern card missing required 'provenance.authorship' "
                    f"(expected {CLEAN_ROOM_AUTHORSHIP_CANONICAL!r})"
                )
        elif not isinstance(raw_authorship, str) or not raw_authorship.strip():
            errors.append(
                f"[PatternProvenance] {source}: Field 'provenance.authorship' must be a non-empty string"
            )
        else:
            auth_clean = raw_authorship.strip()
            auth_hits = scan_text_for_encumbrance_markers(auth_clean)
            if auth_hits:
                errors.append(
                    f"[PatternProvenance] {source}: Forbidden encumbrance marker(s) {auth_hits} in 'provenance.authorship' ({auth_clean!r})"
                )
            if require_clean_room and auth_clean not in VALID_CLEAN_ROOM_AUTHORSHIPS:
                errors.append(
                    f"[PatternProvenance] {source}: Built-in 'provenance.authorship' must be one of "
                    f"{sorted(VALID_CLEAN_ROOM_AUTHORSHIPS)}, got {auth_clean!r}"
                )

        if "sources" in raw_prov:
            raw_sources = raw_prov["sources"]
            if not isinstance(raw_sources, list) or not raw_sources:
                errors.append(
                    f"[PatternProvenance] {source}: Field 'provenance.sources' must be a non-empty list of strings"
                )
            else:
                for idx, entry in enumerate(raw_sources):
                    if not isinstance(entry, str) or not entry.strip():
                        errors.append(
                            f"[PatternProvenance] {source}: Field 'provenance.sources[{idx}]' must be a non-empty string"
                        )
                        continue
                    src_hits = scan_text_for_encumbrance_markers(entry)
                    if src_hits:
                        errors.append(
                            f"[PatternProvenance] {source}: Forbidden encumbrance marker(s) {src_hits} in 'provenance.sources[{idx}]'"
                        )

        if "references" in raw_prov:
            raw_refs = raw_prov["references"]
            if not isinstance(raw_refs, list):
                errors.append(
                    f"[PatternProvenance] {source}: Field 'provenance.references' must be a list of URL strings"
                )
            else:
                seen_refs: set[str] = set()
                for idx, ref in enumerate(raw_refs):
                    ref_errs = validate_reference_url(
                        ref,
                        field=f"provenance.references[{idx}]",
                        source=source,
                        require_allowlisted_host=require_clean_room,
                    )
                    errors.extend(ref_errs)
                    if isinstance(ref, str) and not ref_errs:
                        canon_ref = _canonicalize_reference_url(ref)
                        if canon_ref in seen_refs:
                            errors.append(
                                f"[PatternProvenance] {source}: Duplicate URL in 'provenance.references[{idx}]': {ref!r}"
                            )
                        seen_refs.add(canon_ref)

        if not any(
            bool(raw_prov.get(k))
            for k in ("license", "authorship", "sources", "references")
        ):
            errors.append(
                f"[PatternProvenance] {source}: Field 'provenance' must declare at least one non-empty provenance key"
            )

    # Scan all Tier A / Tier B prose and snippet fields for license/copyright/copy contamination.
    for field_path, text in _iter_card_text_fields(card):
        hits = scan_text_for_encumbrance_markers(text)
        if hits:
            errors.append(
                f"[PatternProvenance] {source}: Forbidden encumbrance/copied-source marker(s) {hits} in field {field_path!r}"
            )

    return errors


def verify_pattern_catalog_provenance(
    catalog: Mapping[str, Mapping[str, Any]],
    *,
    builtin_catalog: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Audit provenance and zero-encumbrance compliance across built-in and repo pattern cards (#126)."""
    errors: List[str] = []
    builtin_checked = 0
    repo_checked = 0

    if builtin_catalog is not None:
        for pid, card in sorted(builtin_catalog.items()):
            builtin_checked += 1
            errors.extend(
                validate_pattern_provenance(
                    card,
                    source=f"builtin:{pid}",
                    require_clean_room=True,
                )
            )

    for pid, card in sorted(catalog.items()):
        if not isinstance(card, Mapping):
            repo_checked += 1
            errors.append(f"[PatternProvenance] card:{pid}: Pattern card must be a mapping")
            continue
        card_source = str(card.get("source") or f"card:{pid}")
        if card_source == "builtin":
            if builtin_catalog is None or pid not in builtin_catalog or card != builtin_catalog[pid]:
                builtin_checked += 1
                errors.extend(
                    validate_pattern_provenance(
                        card,
                        source=f"builtin:{pid}",
                        require_clean_room=True,
                    )
                )
        else:
            repo_checked += 1
            errors.extend(
                validate_pattern_provenance(
                    card,
                    source=f"{card_source} ({pid})",
                    require_clean_room=False,
                )
            )

    return {
        "ok": not errors,
        "builtin_cards_checked": builtin_checked,
        "repo_cards_checked": repo_checked,
        "total_cards_checked": builtin_checked + repo_checked,
        "errors": errors,
    }


def collect_provenance_summary(catalog: Mapping[str, Mapping[str, Any]]) -> Dict[str, Any]:
    """Return a deterministic metadata summary (counts by category and license) for CLI reporting."""
    by_category: Dict[str, int] = {}
    by_license: Dict[str, int] = {}
    norvig_annotated: List[str] = []
    for pid, card in sorted(catalog.items()):
        cat = str(card.get("category") or "uncategorized")
        by_category[cat] = by_category.get(cat, 0) + 1
        prov = card.get("provenance")
        lic = str(prov.get("license") or "undeclared") if isinstance(prov, Mapping) else "undeclared"
        by_license[lic] = by_license.get(lic, 0) + 1
        if card.get("norvig_dissolution"):
            norvig_annotated.append(pid)
    return {
        "total_cards": len(catalog),
        "by_category": dict(sorted(by_category.items())),
        "by_license": dict(sorted(by_license.items())),
        "norvig_annotated_ids": norvig_annotated,
    }


def format_provenance_audit_lines(
    report: Mapping[str, Any],
    *,
    summary: Optional[Mapping[str, Any]] = None,
) -> List[str]:
    """Format a deterministic human-readable report for `--check-pattern-provenance`."""
    lines: List[str] = []
    if report.get("ok"):
        lines.append(
            f"OK: Pattern catalog clean-room provenance verified "
            f"(builtin={report.get('builtin_cards_checked', 0)}, "
            f"repo={report.get('repo_cards_checked', 0)}, errors=0)"
        )
    else:
        lines.append(
            f"FAIL: Pattern catalog provenance check found {len(report.get('errors') or ())} violation(s) "
            f"(builtin={report.get('builtin_cards_checked', 0)}, repo={report.get('repo_cards_checked', 0)})"
        )
    if summary:
        cats = ", ".join(f"{k}={v}" for k, v in (summary.get("by_category") or {}).items())
        lines.append(f"  Categories: {cats}")
        norvig_ids: Sequence[str] = summary.get("norvig_annotated_ids") or ()
        if norvig_ids:
            lines.append(f"  Norvig-dissolution cards ({len(norvig_ids)}): {', '.join(norvig_ids)}")
    for err in report.get("errors") or ():
        lines.append(f"SPEC VIOLATION: {err}")
    return lines
