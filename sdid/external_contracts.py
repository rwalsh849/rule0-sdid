"""Generalizable external upstream protocol & vendor contract locks, enum-exhaustiveness gate, and fail-closed upgrade-diff engine (`CAP-005`, `#38`).

Pure Python standard library (`0s` startup). Complements first-party `CONTRACT-*.md` / `contracts.lock.json`
by locking external wire protocols, agency/vendor schemas, and third-party runtime/CLI contracts that a
repository consumes but does not author.
"""

from __future__ import annotations

import ast
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple
import xml.etree.ElementTree as ET

from sdid._spec_yaml import SpecGuardError, ensure_path_inside_root, resolve_inside_root
from sdid.config import ProjectConfig, load_config

EXTERNAL_LOCK_SCHEMA_VERSION = "1.0"
DEFAULT_EXTERNAL_LOCK_FILENAME = "external_contracts.lock.json"
VALID_DISPOSITION_ACTIONS: frozenset[str] = frozenset({"handle", "fail_closed", "explicit_ignore"})
_CONTRACT_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{1,127}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CHECKSUM_FIELD_KEYS: Tuple[str, ...] = ("crc_extra", "checksum", "wire_checksum", "sha256")
_UNSAFE_XML_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

ExternalSpecExtractor = Callable[[Path], Mapping[str, Any]]
_CUSTOM_EXTRACTORS: Dict[str, ExternalSpecExtractor] = {}


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden in external contract lock: {token!r}")


def compute_artifact_sha256(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of an upstream spec artifact file."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def register_external_extractor(name: str, fn: ExternalSpecExtractor) -> None:
    """Register a custom named extractor for `extract_external_spec()` / `diff_external_lock()`."""
    key = str(name or "").strip().lower()
    if not key:
        raise ValueError("Extractor name must be a non-empty string")
    if not callable(fn):
        raise TypeError(f"Extractor for {key!r} must be callable")
    _CUSTOM_EXTRACTORS[key] = fn


def _normalize_enum_table(
    raw_enum: Any,
    *,
    enum_name: str,
    context: str,
    errors: List[str],
) -> Tuple[Dict[str, str], bool]:
    """Normalize an enum entry into `(code_to_member, is_bitmask)` and record schema errors."""
    if not isinstance(raw_enum, Mapping):
        errors.append(f"[ExternalContractSchema] {context}: enum {enum_name!r} must be a JSON object")
        return {}, False

    is_bitmask = False
    if "members" in raw_enum and isinstance(raw_enum["members"], Mapping):
        raw_bitmask = raw_enum.get("bitmask", False)
        if not isinstance(raw_bitmask, bool):
            errors.append(
                f"[ExternalContractSchema] {context}: enum {enum_name!r} 'bitmask' must be boolean"
            )
        else:
            is_bitmask = raw_bitmask
        raw_members = raw_enum["members"]
    else:
        raw_members = raw_enum

    if not raw_members:
        errors.append(f"[ExternalContractSchema] {context}: enum {enum_name!r} must declare at least one member")
        return {}, is_bitmask

    code_to_member: Dict[str, str] = {}
    seen_members: Dict[str, str] = {}
    for raw_code, raw_member in raw_members.items():
        code_s = str(raw_code).strip()
        if not code_s:
            errors.append(f"[ExternalContractSchema] {context}: enum {enum_name!r} has empty code key")
            continue
        if not isinstance(raw_member, str) or not raw_member.strip():
            errors.append(
                f"[ExternalContractSchema] {context}: enum {enum_name!r} code {code_s!r} must map to a non-empty member string"
            )
            continue
        member = raw_member.strip()
        if member in seen_members:
            errors.append(
                f"[ExternalContractSchema] {context}: enum {enum_name!r} has duplicate member name {member!r} "
                f"(codes {seen_members[member]!r} and {code_s!r})"
            )
            continue
        seen_members[member] = code_s
        code_to_member[code_s] = member
    return code_to_member, is_bitmask


def _extract_normalized_json(path: Path) -> Dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    doc = json.loads(raw_text, parse_constant=_reject_non_finite_json)
    if not isinstance(doc, Mapping):
        raise ValueError(f"Expected JSON object in {path}")
    return {
        "messages_or_schemas": dict(doc.get("messages_or_schemas") or {}),
        "error_and_status_enums": dict(doc.get("error_and_status_enums") or {}),
        "pinned_version": str(doc.get("pinned_version") or "").strip() or None,
    }


def _extract_json_schema(path: Path) -> Dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    doc = json.loads(raw_text, parse_constant=_reject_non_finite_json)
    if not isinstance(doc, Mapping):
        raise ValueError(f"Expected JSON Schema object in {path}")

    messages: Dict[str, Any] = {}
    enums: Dict[str, Dict[str, str]] = {}

    def _collect_schema(schema_name: str, schema_obj: Mapping[str, Any]) -> None:
        raw_props = schema_obj.get("properties")
        fields: Dict[str, Any] = {}
        req_set = {str(r) for r in (schema_obj.get("required") or ()) if isinstance(r, str)}
        if isinstance(raw_props, Mapping):
            for prop_name, prop_def in sorted(raw_props.items()):
                if not isinstance(prop_def, Mapping):
                    continue
                field_meta: Dict[str, Any] = {
                    "type": prop_def.get("type"),
                    "required": prop_name in req_set,
                }
                for extra_k in ("format", "minimum", "maximum", "x-si-unit", "unit"):
                    if extra_k in prop_def:
                        field_meta[extra_k] = prop_def[extra_k]
                fields[str(prop_name)] = field_meta
                raw_enum_vals = prop_def.get("enum")
                if isinstance(raw_enum_vals, list) and raw_enum_vals:
                    enum_key = f"{schema_name}.{prop_name}"
                    enums[enum_key] = {str(idx): str(val) for idx, val in enumerate(raw_enum_vals)}
        entry: Dict[str, Any] = {"fields": fields}
        if schema_obj.get("type") is not None:
            entry["type"] = schema_obj["type"]
        messages[schema_name] = entry

    defs = doc.get("$defs") or doc.get("definitions")
    if isinstance(defs, Mapping):
        for name, sub in sorted(defs.items()):
            if isinstance(sub, Mapping):
                _collect_schema(str(name), sub)
    components = doc.get("components")
    if isinstance(components, Mapping) and isinstance(components.get("schemas"), Mapping):
        for name, sub in sorted(components["schemas"].items()):
            if isinstance(sub, Mapping):
                _collect_schema(str(name), sub)
    if isinstance(doc.get("properties"), Mapping):
        root_name = str(doc.get("title") or path.stem).strip() or path.stem
        _collect_schema(root_name, doc)

    return {
        "messages_or_schemas": messages,
        "error_and_status_enums": enums,
        "pinned_version": str(doc.get("version") or "").strip() or None,
    }


def _extract_xml_dialect(path: Path) -> Dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    if _UNSAFE_XML_DECL_RE.search(raw_text):
        raise ValueError(f"Unsafe XML DOCTYPE/ENTITY declaration forbidden in {path}")
    root = ET.fromstring(raw_text)

    enums: Dict[str, Any] = {}
    for enum_el in root.findall(".//enums/enum"):
        ename = str(enum_el.attrib.get("name") or "").strip()
        if not ename:
            continue
        is_bitmask = str(enum_el.attrib.get("bitmask") or "").strip().lower() in ("true", "1", "yes")
        members: Dict[str, str] = {}
        auto_idx = 0
        for entry_el in enum_el.findall("entry"):
            mname = str(entry_el.attrib.get("name") or "").strip()
            if not mname:
                continue
            val = str(entry_el.attrib.get("value") or "").strip()
            if not val:
                val = str(auto_idx)
                auto_idx += 1
            else:
                try:
                    auto_idx = int(val, 0) + 1
                except ValueError:
                    auto_idx += 1
            members[val] = mname
        if members:
            enums[ename] = {"bitmask": True, "members": members} if is_bitmask else members

    messages: Dict[str, Any] = {}
    for msg_el in root.findall(".//messages/message"):
        mname = str(msg_el.attrib.get("name") or "").strip()
        if not mname:
            continue
        msg_obj: Dict[str, Any] = {}
        raw_id = str(msg_el.attrib.get("id") or "").strip()
        if raw_id:
            try:
                msg_obj["id"] = int(raw_id, 0)
            except ValueError:
                msg_obj["id"] = raw_id
        raw_crc = str(msg_el.attrib.get("crc_extra") or "").strip()
        if raw_crc:
            try:
                msg_obj["crc_extra"] = int(raw_crc, 0)
            except ValueError:
                msg_obj["crc_extra"] = raw_crc
        fields: Dict[str, Any] = {}
        for fld_el in msg_el.findall("field"):
            fname = str(fld_el.attrib.get("name") or "").strip()
            if not fname:
                continue
            finfo: Dict[str, Any] = {"type": str(fld_el.attrib.get("type") or "").strip()}
            for attr_k in ("enum", "units", "bitmask"):
                if fld_el.attrib.get(attr_k):
                    finfo[attr_k] = str(fld_el.attrib[attr_k]).strip()
            fields[fname] = finfo
        msg_obj["fields"] = fields
        messages[mname] = msg_obj

    ver_el = root.find("version")
    pinned_ver = (ver_el.text or "").strip() if ver_el is not None and ver_el.text else None
    return {
        "messages_or_schemas": messages,
        "error_and_status_enums": enums,
        "pinned_version": pinned_ver,
    }


def _extract_tabular(path: Path) -> Dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    delim = "\t" if path.suffix.lower() == ".tsv" else ","
    reader = csv.DictReader(io.StringIO(raw_text), delimiter=delim)
    fieldnames = [str(f).strip() for f in (reader.fieldnames or ()) if str(f).strip()]
    if not fieldnames:
        raise ValueError(f"Tabular schema file {path} has empty header row")

    fields: Dict[str, Any] = {}
    enums: Dict[str, Dict[str, str]] = {}
    rows = list(reader)
    # Support column-specification tables (`column`/`name`, `type`, `start`/`width`, `enum_values`)
    lower_headers = {h.lower(): h for h in fieldnames}
    if ("column" in lower_headers or "field" in lower_headers or "name" in lower_headers) and rows:
        name_col = lower_headers.get("column") or lower_headers.get("field") or lower_headers["name"]
        type_col = lower_headers.get("type")
        width_col = lower_headers.get("width")
        start_col = lower_headers.get("start")
        enum_col = lower_headers.get("enum_values") or lower_headers.get("allowed_values")
        for idx, row in enumerate(rows):
            col_name = str(row.get(name_col) or "").strip()
            if not col_name:
                continue
            spec: Dict[str, Any] = {"index": idx}
            if type_col and str(row.get(type_col) or "").strip():
                spec["type"] = str(row[type_col]).strip()
            if start_col and str(row.get(start_col) or "").strip():
                spec["start"] = str(row[start_col]).strip()
            if width_col and str(row.get(width_col) or "").strip():
                spec["width"] = str(row[width_col]).strip()
            fields[col_name] = spec
            if enum_col and str(row.get(enum_col) or "").strip():
                vals = [v.strip() for v in str(row[enum_col]).split("|") if v.strip()]
                if vals:
                    enums[col_name] = {str(i): v for i, v in enumerate(vals)}
    else:
        for idx, col_name in enumerate(fieldnames):
            fields[col_name] = {"index": idx, "type": "string"}

    return {
        "messages_or_schemas": {path.stem: {"fields": fields}},
        "error_and_status_enums": enums,
        "pinned_version": None,
    }


_BUILTIN_EXTRACTORS: Dict[str, ExternalSpecExtractor] = {
    "normalized_json": _extract_normalized_json,
    "json_schema": _extract_json_schema,
    "xml_dialect": _extract_xml_dialect,
    "tabular": _extract_tabular,
}


def extract_external_spec(
    candidate_path: Path,
    *,
    extractor: Optional[str | ExternalSpecExtractor] = None,
) -> Dict[str, Any]:
    """Extract normalized `{messages_or_schemas, error_and_status_enums, pinned_version}` from an upstream artifact."""
    path = Path(candidate_path)
    if not path.is_file():
        raise FileNotFoundError(f"External spec artifact does not exist: {path}")

    if callable(extractor):
        raw_out = extractor(path)
    elif isinstance(extractor, str) and extractor.strip():
        key = extractor.strip().lower()
        fn = _CUSTOM_EXTRACTORS.get(key) or _BUILTIN_EXTRACTORS.get(key)
        if fn is None:
            valid = sorted(set(_BUILTIN_EXTRACTORS) | set(_CUSTOM_EXTRACTORS))
            raise ValueError(f"Unknown external contract extractor {extractor!r}; valid: {valid}")
        raw_out = fn(path)
    else:
        suffix = path.suffix.lower()
        if suffix == ".xml":
            raw_out = _extract_xml_dialect(path)
        elif suffix in (".csv", ".tsv"):
            raw_out = _extract_tabular(path)
        elif suffix == ".json":
            doc = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_non_finite_json)
            if isinstance(doc, Mapping) and (
                "messages_or_schemas" in doc or "error_and_status_enums" in doc
            ):
                raw_out = _extract_normalized_json(path)
            else:
                raw_out = _extract_json_schema(path)
        else:
            raise ValueError(
                f"Cannot auto-detect extractor for {path.name!r}; pass explicit --extractor "
                f"({sorted(set(_BUILTIN_EXTRACTORS) | set(_CUSTOM_EXTRACTORS))})"
            )

    if not isinstance(raw_out, Mapping):
        raise ValueError(f"Extractor for {path} must return a mapping")
    return {
        "messages_or_schemas": dict(raw_out.get("messages_or_schemas") or {}),
        "error_and_status_enums": dict(raw_out.get("error_and_status_enums") or {}),
        "pinned_version": raw_out.get("pinned_version"),
    }


def _strip_c_style_comments(source: str) -> str:
    """Remove `//` line comments and `/* ... */` block comments (Rust/C/Go/TS) while preserving strings."""
    out: List[str] = []
    i = 0
    n = len(source)
    in_str = False
    str_ch = ""
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            str_ch = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i : i + 2] == "/*":
                    depth += 1
                    i += 2
                elif source[i : i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _python_symbol_exists(source: str, symbol_spec: str, rel_posix: str) -> bool:
    tree = ast.parse(source, filename=rel_posix)
    parts = [p for p in re.split(r"::|\.", symbol_spec.strip()) if p]
    if not parts:
        return False

    def _find_in_body(body: Sequence[ast.stmt], segs: Sequence[str]) -> bool:
        head, tail = segs[0], segs[1:]
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == head:
                return not tail or _find_in_body(node.body, tail)
            if isinstance(node, ast.ClassDef) and node.name == head:
                return not tail or _find_in_body(node.body, tail)
            if isinstance(node, ast.Assign) and not tail:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == head:
                        return True
            if isinstance(node, ast.AnnAssign) and not tail:
                if isinstance(node.target, ast.Name) and node.target.id == head:
                    return True
        return False

    return _find_in_body(tree.body, parts)


def _rust_symbol_exists(source: str, symbol_spec: str) -> bool:
    cleaned = _strip_c_style_comments(source)
    spec = symbol_spec.strip()
    if not spec:
        return False
    if "::" in spec:
        if re.search(rf"\b{re.escape(spec)}\b", cleaned):
            return True
        parts = [p.strip() for p in spec.split("::") if p.strip()]
        return bool(parts) and all(re.search(rf"\b{re.escape(p)}\b", cleaned) for p in parts)
    return bool(re.search(rf"\b{re.escape(spec)}\b", cleaned))


def _generic_symbol_exists(source: str, symbol_spec: str) -> bool:
    cleaned = _strip_c_style_comments(source)
    parts = [p for p in re.split(r"::|\.", symbol_spec.strip()) if p]
    return bool(parts) and all(re.search(rf"\b{re.escape(p)}\b", cleaned) for p in parts)


def verify_handler_ref(
    repo_root: Path,
    handler_ref: str,
    *,
    context: str,
) -> List[str]:
    """Verify a polyglot handler reference (`path/to/file.rs::symbol` or `path/to/mod.py::fn`) exists inside `repo_root`."""
    raw = str(handler_ref or "").strip()
    if not raw:
        return [f"[ExternalContractHandlerMissing] {context}: empty handler_ref"]

    if "::" in raw:
        file_part, sym_part = raw.split("::", 1)
    else:
        file_part, sym_part = raw, ""
    file_part = file_part.strip()
    sym_part = sym_part.strip()

    try:
        target = resolve_inside_root(file_part, repo_root, field="handler_ref", source=context)
    except SpecGuardError as exc:
        return [f"[ExternalContractHandlerMissing] {context}: {exc}"]

    if not target.is_file():
        return [f"[ExternalContractHandlerMissing] {context}: handler file does not exist: {file_part}"]

    if not sym_part:
        return []

    try:
        source = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"[ExternalContractHandlerMissing] {context}: unreadable handler file {file_part}: {exc}"]

    suffix = target.suffix.lower()
    if suffix == ".py":
        try:
            found = _python_symbol_exists(source, sym_part, file_part)
        except SyntaxError as exc:
            return [f"[ExternalContractHandlerMissing] {context}: syntax error parsing {file_part}: {exc}"]
    elif suffix == ".rs":
        found = _rust_symbol_exists(source, sym_part)
    else:
        found = _generic_symbol_exists(source, sym_part)

    if not found:
        return [
            f"[ExternalContractHandlerMissing] {context}: symbol {sym_part!r} not found in {file_part}"
        ]
    return []


def verify_enum_exhaustiveness(
    contract: Mapping[str, Any],
    *,
    repo_root: Optional[Path] = None,
    verify_handlers: bool = True,
) -> List[str]:
    """Fail-closed 100% enum exhaustiveness & disposition verifier for a single external contract entry."""
    cid = str(contract.get("contract_id") or "<unnamed>").strip() or "<unnamed>"
    errors: List[str] = []

    raw_enums = contract.get("error_and_status_enums")
    if raw_enums is None:
        raw_enums = {}
    if not isinstance(raw_enums, Mapping):
        return [f"[ExternalContractSchema] {cid}: 'error_and_status_enums' must be a JSON object"]

    raw_disps = contract.get("dispositions")
    if raw_disps is None:
        raw_disps = {}
    if not isinstance(raw_disps, Mapping):
        return [f"[ExternalContractSchema] {cid}: 'dispositions' must be a JSON object"]

    normalized_enums: Dict[str, Dict[str, str]] = {}
    for enum_name, raw_enum in sorted(raw_enums.items()):
        ename = str(enum_name).strip()
        if not ename:
            errors.append(f"[ExternalContractSchema] {cid}: enum name must be non-empty")
            continue
        code_map, _is_bitmask = _normalize_enum_table(raw_enum, enum_name=ename, context=cid, errors=errors)
        if code_map:
            normalized_enums[ename] = code_map

    extra_disp_enums = sorted(set(str(k) for k in raw_disps.keys()) - set(normalized_enums.keys()))
    if extra_disp_enums:
        errors.append(
            f"[ExternalContractDispositionStale] {cid}: dispositions declare unknown enum(s) {extra_disp_enums}"
        )

    for ename, code_map in sorted(normalized_enums.items()):
        enum_disps = raw_disps.get(ename)
        if not isinstance(enum_disps, Mapping):
            errors.append(
                f"[ExternalContractEnumUnhandled] {cid}: enum {ename!r} is missing dispositions table "
                f"(unhandled members: {sorted(code_map.values())})"
            )
            continue

        expected_members = set(code_map.values())
        declared_members = {str(k).strip() for k in enum_disps.keys() if str(k).strip()}

        missing = sorted(expected_members - declared_members)
        if missing:
            errors.append(
                f"[ExternalContractEnumUnhandled] {cid}: enum {ename!r} has unhandled member(s) without disposition: {missing}"
            )

        stale = sorted(declared_members - expected_members)
        if stale:
            errors.append(
                f"[ExternalContractDispositionStale] {cid}: enum {ename!r} has stale disposition(s) not in enum: {stale}"
            )

        for member in sorted(expected_members & declared_members):
            disp = enum_disps[member]
            mctx = f"{cid} {ename}.{member}"
            if not isinstance(disp, Mapping):
                errors.append(
                    f"[ExternalContractDispositionInvalid] {mctx}: disposition must be an object "
                    "with 'action' in {'handle', 'fail_closed', 'explicit_ignore'}"
                )
                continue
            action = str(disp.get("action") or "").strip()
            if action not in VALID_DISPOSITION_ACTIONS:
                errors.append(
                    f"[ExternalContractDispositionInvalid] {mctx}: action {action!r} must be one of "
                    f"{sorted(VALID_DISPOSITION_ACTIONS)}"
                )
                continue
            handler_ref = str(disp.get("handler_ref") or "").strip()
            rationale = str(disp.get("rationale") or "").strip()
            if action == "explicit_ignore":
                if not rationale:
                    errors.append(
                        f"[ExternalContractDispositionInvalid] {mctx}: action='explicit_ignore' requires a non-empty 'rationale'"
                    )
            else:
                if not handler_ref and not rationale:
                    errors.append(
                        f"[ExternalContractDispositionInvalid] {mctx}: action={action!r} requires a non-empty "
                        "'handler_ref' or 'rationale'"
                    )
                if handler_ref and verify_handlers and repo_root is not None:
                    errors.extend(verify_handler_ref(repo_root, handler_ref, context=mctx))

    return errors


def load_external_lock(lock_path: Path) -> Dict[str, Any]:
    """Load and structurally validate an `external_contracts.lock.json` file."""
    path = Path(lock_path)
    if not path.is_file():
        raise FileNotFoundError(f"External contracts lockfile does not exist: {path}")
    doc = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_non_finite_json)
    if not isinstance(doc, Mapping):
        raise ValueError(f"External contracts lockfile {path} must be a JSON object")
    if doc.get("schema_version") != EXTERNAL_LOCK_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported external contracts lock schema_version {doc.get('schema_version')!r} "
            f"(expected {EXTERNAL_LOCK_SCHEMA_VERSION!r})"
        )
    contracts = doc.get("contracts")
    if not isinstance(contracts, list):
        raise ValueError(f"External contracts lockfile {path} must contain a 'contracts' list")
    return dict(doc)


def resolve_external_lock_path(
    repo_root: Path,
    *,
    lock_path: Optional[Path | str] = None,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Optional[Path]:
    """Resolve explicit, configured, or default `<spec_dir>/external_contracts.lock.json` path (confined to repo_root)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if lock_path is not None and str(lock_path).strip():
        cand = Path(str(lock_path).strip())
        if cand.is_absolute():
            resolved = cand.resolve()
            ensure_path_inside_root(resolved, root, source="external_lock")
            return resolved
        return resolve_inside_root(str(lock_path).strip(), root, field="external_lock", source="ExternalContracts")
    configured = getattr(cfg.spec, "external_contracts_lock", None)
    if configured is not None and str(configured).strip():
        return resolve_inside_root(
            str(configured).strip(), root, field="spec.external_contracts_lock", source="config"
        )
    eff_spec = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    default_cand = resolve_inside_root(
        f"{eff_spec.rstrip('/')}/{DEFAULT_EXTERNAL_LOCK_FILENAME}",
        root,
        field="external_lock",
        source="ExternalContracts",
    )
    return default_cand if default_cand.is_file() else None


def verify_external_locks(
    repo_root: Path,
    *,
    lock_path: Optional[Path | str] = None,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    verify_handlers: bool = True,
) -> Dict[str, Any]:
    """Verify external upstream contract lockfile schema, SHA-256 digests, and 100% enum exhaustiveness."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    try:
        resolved_lock = resolve_external_lock_path(root, lock_path=lock_path, spec_dir=spec_dir, config=cfg)
    except SpecGuardError as exc:
        return {"ok": False, "lock_path": None, "verified_contracts": 0, "errors": [f"[ExternalContractLock] {exc}"]}

    if resolved_lock is None:
        return {
            "ok": False,
            "lock_path": None,
            "verified_contracts": 0,
            "errors": [
                f"[ExternalContractLock] External contracts lockfile not found (expected "
                f"{cfg.spec.spec_dir.rstrip('/')}/{DEFAULT_EXTERNAL_LOCK_FILENAME})"
            ],
        }

    lock_rel = resolved_lock.relative_to(root).as_posix()
    errors: List[str] = []
    try:
        doc = load_external_lock(resolved_lock)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        errors.append(f"[ExternalContractLock] {lock_rel}: {exc}")
        return {"ok": False, "lock_path": lock_rel, "verified_contracts": 0, "errors": errors}

    seen_ids: Set[str] = set()
    contracts_raw = doc["contracts"]
    verified_ids: List[str] = []

    for idx, entry in enumerate(contracts_raw):
        ectx = f"{lock_rel}[{idx}]"
        if not isinstance(entry, Mapping):
            errors.append(f"[ExternalContractSchema] {ectx}: contract entry must be a JSON object")
            continue

        cid = str(entry.get("contract_id") or "").strip()
        if not cid or not _CONTRACT_ID_RE.match(cid):
            errors.append(
                f"[ExternalContractSchema] {ectx}: contract_id {cid!r} must match {_CONTRACT_ID_RE.pattern}"
            )
            continue
        if cid in seen_ids:
            errors.append(f"[ExternalContractSchema] {lock_rel}: duplicate contract_id {cid!r}")
            continue
        seen_ids.add(cid)

        upstream = str(entry.get("upstream_source") or "").strip()
        if not upstream:
            errors.append(f"[ExternalContractSchema] {cid}: 'upstream_source' must be a non-empty string")

        pinned_ver = str(entry.get("pinned_version") or "").strip()
        if not pinned_ver:
            errors.append(f"[ExternalContractSchema] {cid}: 'pinned_version' must be a non-empty immutable version")

        src_sha = str(entry.get("source_sha256") or "").strip()
        if not _HEX64_RE.match(src_sha):
            errors.append(
                f"[ExternalContractSchema] {cid}: 'source_sha256' must be a 64-char lowercase hex SHA-256"
            )

        src_artifact = entry.get("source_artifact_path")
        if src_artifact is not None:
            if not isinstance(src_artifact, str) or not src_artifact.strip():
                errors.append(f"[ExternalContractSchema] {cid}: 'source_artifact_path' must be a non-empty string")
            else:
                try:
                    art_path = resolve_inside_root(src_artifact.strip(), root, field="source_artifact_path", source=cid)
                except SpecGuardError as exc:
                    errors.append(f"[ExternalContractDigest] {cid}: {exc}")
                else:
                    if not art_path.is_file():
                        errors.append(
                            f"[ExternalContractDigest] {cid}: vendored source_artifact_path does not exist: {src_artifact}"
                        )
                    else:
                        actual_sha = compute_artifact_sha256(art_path)
                        if _HEX64_RE.match(src_sha) and actual_sha != src_sha:
                            errors.append(
                                f"[ExternalContractDigest] {cid}: source_sha256 mismatch for {src_artifact} "
                                f"(pinned={src_sha[:12]}, actual={actual_sha[:12]})"
                            )

        msgs = entry.get("messages_or_schemas")
        if msgs is not None and not isinstance(msgs, Mapping):
            errors.append(f"[ExternalContractSchema] {cid}: 'messages_or_schemas' must be a JSON object")

        enum_errs = verify_enum_exhaustiveness(entry, repo_root=root, verify_handlers=verify_handlers)
        errors.extend(enum_errs)
        verified_ids.append(cid)

    return {
        "ok": not errors,
        "lock_path": lock_rel,
        "verified_contracts": len(verified_ids),
        "contract_ids": verified_ids,
        "errors": errors,
    }


def _extract_checksum(msg_obj: Any) -> Optional[Any]:
    if not isinstance(msg_obj, Mapping):
        return None
    for k in _CHECKSUM_FIELD_KEYS:
        if k in msg_obj and msg_obj[k] is not None:
            return msg_obj[k]
    return None


def _extract_fields_map(msg_obj: Any) -> Dict[str, Any]:
    if not isinstance(msg_obj, Mapping):
        return {}
    raw_fields = msg_obj.get("fields")
    if isinstance(raw_fields, Mapping):
        return {str(k): v for k, v in raw_fields.items()}
    return {}


def diff_external_lock(
    repo_root: Path,
    contract_id: str,
    candidate_path: Path | str,
    *,
    lock_path: Optional[Path | str] = None,
    spec_dir: Optional[str] = None,
    extractor: Optional[str | ExternalSpecExtractor] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Fail-closed upgrade diff comparing a candidate upstream spec against a pinned lock entry."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)

    try:
        resolved_lock = resolve_external_lock_path(root, lock_path=lock_path, spec_dir=spec_dir, config=cfg)
    except SpecGuardError as exc:
        return {"ok": False, "contract_id": contract_id, "classification": "error", "errors": [str(exc)]}
    if resolved_lock is None:
        return {
            "ok": False,
            "contract_id": contract_id,
            "classification": "error",
            "errors": ["[ExternalContractDiff] External contracts lockfile not found"],
        }

    diff_errors: List[str] = []
    try:
        lock_doc = load_external_lock(resolved_lock)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        diff_errors.append(f"[ExternalContractDiff] {exc}")
        return {"ok": False, "contract_id": contract_id, "classification": "error", "errors": diff_errors}

    pinned = next(
        (c for c in lock_doc["contracts"] if isinstance(c, Mapping) and str(c.get("contract_id") or "").strip() == contract_id),
        None,
    )
    if pinned is None:
        return {
            "ok": False,
            "contract_id": contract_id,
            "classification": "error",
            "errors": [f"[ExternalContractDiff] Unknown contract_id {contract_id!r} in {resolved_lock.name}"],
        }

    cand_raw = Path(str(candidate_path))
    cand_resolved = cand_raw.resolve() if cand_raw.is_absolute() else (root / cand_raw).resolve()
    if not cand_resolved.is_file():
        return {
            "ok": False,
            "contract_id": contract_id,
            "classification": "error",
            "errors": [f"[ExternalContractDiff] Candidate spec file does not exist: {candidate_path}"],
        }

    eff_extractor = extractor if extractor is not None else pinned.get("format")
    try:
        candidate = extract_external_spec(cand_resolved, extractor=eff_extractor)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError, ET.ParseError) as exc:
        diff_errors.append(f"[ExternalContractDiff] Failed extracting candidate spec: {exc}")
        return {"ok": False, "contract_id": contract_id, "classification": "error", "errors": diff_errors}

    candidate_sha = compute_artifact_sha256(cand_resolved)
    pinned_sha = str(pinned.get("source_sha256") or "").strip()

    parse_errs: List[str] = []
    pinned_enums: Dict[str, Dict[str, str]] = {}
    for ename, raw_e in sorted((pinned.get("error_and_status_enums") or {}).items()):
        cmap, _bm = _normalize_enum_table(raw_e, enum_name=str(ename), context=f"{contract_id}(pinned)", errors=parse_errs)
        pinned_enums[str(ename)] = cmap

    cand_enums: Dict[str, Dict[str, str]] = {}
    for ename, raw_e in sorted((candidate.get("error_and_status_enums") or {}).items()):
        cmap, _bm = _normalize_enum_table(raw_e, enum_name=str(ename), context=f"{contract_id}(candidate)", errors=parse_errs)
        cand_enums[str(ename)] = cmap

    pinned_disps = pinned.get("dispositions") if isinstance(pinned.get("dispositions"), Mapping) else {}

    added_enum_members: List[Dict[str, Any]] = []
    removed_enum_members: List[Dict[str, Any]] = []
    changed_enum_codes: List[Dict[str, Any]] = []
    renamed_enum_members: List[Dict[str, Any]] = []
    unaddressed_enum_members: List[Dict[str, Any]] = []

    all_enum_names = sorted(set(pinned_enums) | set(cand_enums))
    for ename in all_enum_names:
        old_c2m = pinned_enums.get(ename, {})
        new_c2m = cand_enums.get(ename, {})
        old_m2c = {m: c for c, m in old_c2m.items()}
        new_m2c = {m: c for c, m in new_c2m.items()}
        enum_disp_map = pinned_disps.get(ename) if isinstance(pinned_disps.get(ename), Mapping) else {}

        for m, new_code in sorted(new_m2c.items()):
            if m not in old_m2c:
                # Check if code existed under a different member name (rename)
                if new_code in old_c2m and old_c2m[new_code] not in new_m2c:
                    renamed_enum_members.append(
                        {"enum": ename, "code": new_code, "old_member": old_c2m[new_code], "new_member": m}
                    )
                else:
                    added_enum_members.append({"enum": ename, "code": new_code, "member": m})
            elif old_m2c[m] != new_code:
                changed_enum_codes.append(
                    {"enum": ename, "member": m, "old_code": old_m2c[m], "new_code": new_code}
                )
            if m not in enum_disp_map:
                unaddressed_enum_members.append({"enum": ename, "code": new_code, "member": m})

        for m, old_code in sorted(old_m2c.items()):
            if m not in new_m2c:
                if not (old_code in new_c2m and new_c2m[old_code] not in old_m2c):
                    removed_enum_members.append({"enum": ename, "code": old_code, "member": m})

    pinned_msgs = pinned.get("messages_or_schemas") if isinstance(pinned.get("messages_or_schemas"), Mapping) else {}
    cand_msgs = candidate.get("messages_or_schemas") if isinstance(candidate.get("messages_or_schemas"), Mapping) else {}

    added_messages = sorted(set(cand_msgs) - set(pinned_msgs))
    removed_messages = sorted(set(pinned_msgs) - set(cand_msgs))
    changed_checksums: List[Dict[str, Any]] = []
    changed_message_ids: List[Dict[str, Any]] = []
    added_fields: List[Dict[str, Any]] = []
    removed_fields: List[Dict[str, Any]] = []
    changed_fields: List[Dict[str, Any]] = []

    for mname in sorted(set(pinned_msgs) & set(cand_msgs)):
        old_m = pinned_msgs[mname]
        new_m = cand_msgs[mname]
        old_crc = _extract_checksum(old_m)
        new_crc = _extract_checksum(new_m)
        if old_crc != new_crc:
            changed_checksums.append({"message": mname, "old": old_crc, "new": new_crc})
        old_id = old_m.get("id") if isinstance(old_m, Mapping) else None
        new_id = new_m.get("id") if isinstance(new_m, Mapping) else None
        if old_id != new_id:
            changed_message_ids.append({"message": mname, "old": old_id, "new": new_id})
        old_f = _extract_fields_map(old_m)
        new_f = _extract_fields_map(new_m)
        for fn in sorted(set(new_f) - set(old_f)):
            added_fields.append({"message": mname, "field": fn, "spec": new_f[fn]})
        for fn in sorted(set(old_f) - set(new_f)):
            removed_fields.append({"message": mname, "field": fn, "spec": old_f[fn]})
        for fn in sorted(set(old_f) & set(new_f)):
            if old_f[fn] != new_f[fn]:
                changed_fields.append({"message": mname, "field": fn, "old": old_f[fn], "new": new_f[fn]})

    breaking_reasons: List[str] = list(parse_errs)
    if removed_enum_members:
        breaking_reasons.append(
            f"[ExternalContractBreaking] {contract_id}: removed enum member(s): "
            + ", ".join(f"{x['enum']}.{x['member']}({x['code']})" for x in removed_enum_members)
        )
    if changed_enum_codes:
        breaking_reasons.append(
            f"[ExternalContractBreaking] {contract_id}: changed enum code(s): "
            + ", ".join(f"{x['enum']}.{x['member']}({x['old_code']}->{x['new_code']})" for x in changed_enum_codes)
        )
    if renamed_enum_members:
        breaking_reasons.append(
            f"[ExternalContractBreaking] {contract_id}: renamed enum member(s): "
            + ", ".join(f"{x['enum']}[{x['code']}]({x['old_member']}->{x['new_member']})" for x in renamed_enum_members)
        )
    if removed_messages:
        breaking_reasons.append(
            f"[ExternalContractBreaking] {contract_id}: removed message/schema(s): {removed_messages}"
        )
    if changed_checksums:
        breaking_reasons.append(
            f"[ExternalContractBreaking] {contract_id}: wire checksum / CRC_EXTRA drift: "
            + ", ".join(f"{x['message']}({x['old']}->{x['new']})" for x in changed_checksums)
        )
    if changed_message_ids:
        breaking_reasons.append(
            f"[ExternalContractBreaking] {contract_id}: changed message ID(s): "
            + ", ".join(f"{x['message']}({x['old']}->{x['new']})" for x in changed_message_ids)
        )
    if removed_fields:
        breaking_reasons.append(
            f"[ExternalContractBreaking] {contract_id}: removed field(s): "
            + ", ".join(f"{x['message']}.{x['field']}" for x in removed_fields)
        )
    if changed_fields:
        breaking_reasons.append(
            f"[ExternalContractBreaking] {contract_id}: mutated field definition(s): "
            + ", ".join(f"{x['message']}.{x['field']}" for x in changed_fields)
        )
    if unaddressed_enum_members:
        breaking_reasons.append(
            f"[ExternalContractDispositionRequired] {contract_id}: candidate introduces enum member(s) "
            "without explicit dispositions in lockfile: "
            + ", ".join(f"{x['enum']}.{x['member']}({x['code']})" for x in unaddressed_enum_members)
        )

    has_additive = bool(added_enum_members or added_messages or added_fields)
    if breaking_reasons:
        classification = "breaking" if (
            removed_enum_members
            or changed_enum_codes
            or renamed_enum_members
            or removed_messages
            or changed_checksums
            or changed_message_ids
            or removed_fields
            or changed_fields
            or parse_errs
        ) else "disposition_required"
    elif has_additive:
        classification = "additive"
    else:
        classification = "no_change"

    return {
        "ok": len(breaking_reasons) == 0,
        "contract_id": contract_id,
        "classification": classification,
        "pinned_version": pinned.get("pinned_version"),
        "candidate_version": candidate.get("pinned_version"),
        "pinned_source_sha256": pinned_sha,
        "candidate_source_sha256": candidate_sha,
        "source_sha256_changed": pinned_sha != candidate_sha,
        "added_enum_members": added_enum_members,
        "removed_enum_members": removed_enum_members,
        "changed_enum_codes": changed_enum_codes,
        "renamed_enum_members": renamed_enum_members,
        "unaddressed_enum_members": unaddressed_enum_members,
        "added_messages": added_messages,
        "removed_messages": removed_messages,
        "changed_checksums": changed_checksums,
        "changed_message_ids": changed_message_ids,
        "added_fields": added_fields,
        "removed_fields": removed_fields,
        "changed_fields": changed_fields,
        "errors": breaking_reasons,
    }


def render_external_diff_markdown(report: Mapping[str, Any]) -> str:
    """Render deterministic Markdown summary for `diff_external_lock()`."""
    lines = [f"# External Contract Upgrade Diff — `{report.get('contract_id', '-')}`", ""]
    lines.append(
        f"- Classification: `{report.get('classification', 'unknown')}` | "
        f"Status: `{'PASS' if report.get('ok') else 'BLOCKED (fail-closed)'}`"
    )
    if report.get("pinned_version") or report.get("candidate_version"):
        lines.append(
            f"- Version: `{report.get('pinned_version') or '-'}` -> `{report.get('candidate_version') or '-'}`"
        )
    if report.get("pinned_source_sha256"):
        lines.append(
            f"- Source SHA-256: `{str(report.get('pinned_source_sha256'))[:12]}` -> "
            f"`{str(report.get('candidate_source_sha256') or '')[:12]}` "
            f"({'changed' if report.get('source_sha256_changed') else 'unchanged'})"
        )
    lines.append(
        f"- Enums: +{len(report.get('added_enum_members') or ())} added, "
        f"-{len(report.get('removed_enum_members') or ())} removed, "
        f"~{len(report.get('changed_enum_codes') or ())} code-changed, "
        f"~{len(report.get('renamed_enum_members') or ())} renamed, "
        f"{len(report.get('unaddressed_enum_members') or ())} unaddressed"
    )
    lines.append(
        f"- Messages/Schemas: +{len(report.get('added_messages') or ())} added, "
        f"-{len(report.get('removed_messages') or ())} removed, "
        f"{len(report.get('changed_checksums') or ())} checksum/CRC_EXTRA drift, "
        f"+{len(report.get('added_fields') or ())}/-{len(report.get('removed_fields') or ())}/~{len(report.get('changed_fields') or ())} fields"
    )
    errs = report.get("errors") or ()
    if errs:
        lines.append("")
        lines.append("## Blocking Drift & Required Dispositions")
        for err in errs:
            lines.append(f"- {err}")
    return "\n".join(lines) + "\n"
