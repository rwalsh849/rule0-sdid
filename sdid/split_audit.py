"""Reusable, domain-neutral split-leakage audit & checkpoint provenance helper (pure stdlib).

Prevents correlated/duplicate records from leaking between training and evaluation splits:
  - Exact content-hash disjointness (`sha256` / `md5`), failing closed on broken symlinks,
    missing files/labels, or empty splits.
  - Group-key disjointness via a record field or repo-supplied `group_fn`.
  - Optional perceptual/near-duplicate hook (e.g., 64-bit dHash hex strings + Hamming radius).
  - Canonical `split_audit` provenance block with an unkeyed SHA-256 integrity checksum
    (`audit_sha256`, detects accidental edits or corruption — not cryptographic anti-tamper).
  - Checkpoint-side `eval_groups ∩ locked_train_groups == ∅` verification even when training
    media lives on an offline drive.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

VALID_HASH_ALGORITHMS: Tuple[str, ...] = ("sha256", "md5")
_MAX_OVERLAP_SAMPLES = 20
_READ_CHUNK_BYTES = 65536
_STRICT_HEX_RE = re.compile(r"^[0-9a-f]+$")


def _reject_bad_json_constant(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden: {const_str!r}")


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _canonical_json_sha256(payload: Any) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_content_hash(path: Path, algorithm: str = "sha256") -> str:
    """Compute a content digest (`sha256` or `md5`), failing closed on broken symlinks or missing files."""
    alg = str(algorithm or "").strip().lower()
    if alg not in VALID_HASH_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm {algorithm!r}; expected one of {VALID_HASH_ALGORITHMS}")
    target = Path(path)
    if target.is_symlink() and not target.exists():
        raise FileNotFoundError(f"Broken symlink: {target}")
    if not target.is_file():
        raise FileNotFoundError(f"Missing or non-file path: {target}")
    hasher = hashlib.new(alg)
    with target.open("rb") as fh:
        while True:
            chunk = fh.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def hamming_distance_hex(h1: str, h2: str) -> int:
    """Return Hamming distance between two equal-length non-empty hexadecimal digest strings."""
    if not isinstance(h1, str) or not isinstance(h2, str):
        raise ValueError(f"Perceptual hashes must be hex strings, got {h1!r} and {h2!r}")
    s1 = h1.strip().lower()
    s2 = h2.strip().lower()
    if not s1 or not s2 or len(s1) != len(s2) or not _STRICT_HEX_RE.match(s1) or not _STRICT_HEX_RE.match(s2):
        raise ValueError(f"Perceptual hashes must be equal-length non-empty hex strings, got {h1!r} and {h2!r}")
    return (int(s1, 16) ^ int(s2, 16)).bit_count()


def compute_split_audit_sha256(block: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 over a `split_audit` dict excluding `audit_sha256`."""
    payload = {k: v for k, v in block.items() if k != "audit_sha256"}
    return _canonical_json_sha256(payload)


def _resolve_record_path(raw_path: Any, base_dir: Optional[Path]) -> Path:
    cand = Path(str(raw_path))
    if not cand.is_absolute() and base_dir is not None:
        return base_dir / cand
    return cand


def _collect_split_state(
    split_name: str,
    records: Sequence[Mapping[str, Any]],
    *,
    group_fn: Optional[Callable[[Mapping[str, Any]], str]],
    hash_algorithm: str,
    perceptual_hash_fn: Optional[Callable[[Path], str]],
    base_dir: Optional[Path],
    require_groups: bool,
    issues: List[str],
) -> Tuple[Set[str], Set[str], List[Tuple[str, str]], List[Tuple[str, str]]]:
    content_hashes: Set[str] = set()
    groups: Set[str] = set()
    manifest_pairs: List[Tuple[str, str]] = []
    perceptual_entries: List[Tuple[str, str]] = []

    if not records:
        issues.append(f"Empty {split_name} split (0 records)")
        return content_hashes, groups, manifest_pairs, perceptual_entries

    for idx, rec in enumerate(records, start=1):
        if not isinstance(rec, Mapping):
            issues.append(f"{split_name}[{idx}]: record must be a mapping, got {type(rec).__name__}")
            continue

        raw_path = rec.get("path")
        raw_label = rec.get("label_path")
        resolved_path: Optional[Path] = None
        record_label = f"{split_name}[{idx}]"
        if raw_path is not None and str(raw_path).strip():
            resolved_path = _resolve_record_path(raw_path, base_dir)
            record_label = f"{split_name}[{idx}]({resolved_path.name})"

        if raw_label is not None and str(raw_label).strip():
            label_p = _resolve_record_path(raw_label, base_dir)
            if label_p.is_symlink() and not label_p.exists():
                issues.append(f"{record_label}: broken label symlink {label_p}")
            elif not label_p.is_file():
                issues.append(f"{record_label}: missing label file {label_p}")

        # Content hash
        raw_hash = rec.get("content_hash")
        digest = ""
        if raw_hash is not None and str(raw_hash).strip():
            digest = str(raw_hash).strip().lower()
        elif resolved_path is not None:
            try:
                digest = compute_content_hash(resolved_path, algorithm=hash_algorithm)
            except (OSError, ValueError) as exc:
                issues.append(f"{record_label}: {exc}")
                continue
        else:
            issues.append(f"{record_label}: missing both 'path' and 'content_hash'")
            continue
        content_hashes.add(digest)

        # Group key
        grp = ""
        if group_fn is not None:
            try:
                grp = str(group_fn(rec) or "").strip()
            except (KeyError, TypeError, ValueError) as exc:
                issues.append(f"{record_label}: group_fn failed ({exc})")
                continue
        elif rec.get("group") is not None:
            grp = str(rec["group"]).strip()

        if require_groups and not grp:
            issues.append(f"{record_label}: missing required group key")
            continue
        if grp:
            groups.add(grp)
        manifest_pairs.append((grp, digest))

        # Optional perceptual hash
        phash = ""
        raw_phash = rec.get("perceptual_hash")
        if raw_phash is not None and str(raw_phash).strip():
            phash = str(raw_phash).strip().lower()
        elif perceptual_hash_fn is not None and resolved_path is not None:
            try:
                raw_computed = perceptual_hash_fn(resolved_path)
            except (OSError, ValueError) as exc:
                issues.append(f"{record_label}: perceptual_hash_fn failed ({exc})")
                continue
            phash = str(raw_computed or "").strip().lower()
            if not phash:
                issues.append(f"{record_label}: perceptual_hash_fn returned empty hash")
                continue
        if phash:
            if not _STRICT_HEX_RE.match(phash):
                issues.append(f"{record_label}: invalid perceptual hex hash {phash!r}")
                continue
            perceptual_entries.append((record_label, phash))

    return content_hashes, groups, manifest_pairs, perceptual_entries


def audit_splits(
    train_records: Sequence[Mapping[str, Any]],
    eval_records: Sequence[Mapping[str, Any]],
    *,
    group_fn: Optional[Callable[[Mapping[str, Any]], str]] = None,
    hash_algorithm: str = "sha256",
    perceptual_hash_fn: Optional[Callable[[Path], str]] = None,
    perceptual_max_hamming: int = 0,
    base_dir: Optional[Path] = None,
    require_groups: bool = True,
) -> Dict[str, Any]:
    """Audit `(train_records, eval_records)` for exact, group, and optional perceptual leakage."""
    alg = str(hash_algorithm or "").strip().lower()
    if alg not in VALID_HASH_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm {hash_algorithm!r}; expected one of {VALID_HASH_ALGORITHMS}")
    if isinstance(perceptual_max_hamming, bool) or not isinstance(perceptual_max_hamming, int) or perceptual_max_hamming < 0:
        raise ValueError(f"perceptual_max_hamming must be a non-negative integer, got {perceptual_max_hamming!r}")

    issues: List[str] = []
    train_hashes, train_groups, train_pairs, train_ph = _collect_split_state(
        "train",
        train_records,
        group_fn=group_fn,
        hash_algorithm=alg,
        perceptual_hash_fn=perceptual_hash_fn,
        base_dir=base_dir,
        require_groups=require_groups,
        issues=issues,
    )
    eval_hashes, eval_groups, eval_pairs, eval_ph = _collect_split_state(
        "eval",
        eval_records,
        group_fn=group_fn,
        hash_algorithm=alg,
        perceptual_hash_fn=perceptual_hash_fn,
        base_dir=base_dir,
        require_groups=require_groups,
        issues=issues,
    )

    content_overlap = sorted(train_hashes & eval_hashes)
    group_overlap = sorted(train_groups & eval_groups)
    perceptual_hits: List[Dict[str, Any]] = []
    if train_ph and eval_ph:
        def _parse_ph_list(items: Sequence[Tuple[str, str]], split_name: str) -> List[Tuple[str, int, int]]:
            parsed: List[Tuple[str, int, int]] = []
            for label, raw_hex in items:
                clean = raw_hex.strip().lower().removeprefix("0x")
                if not clean or not _STRICT_HEX_RE.match(clean):
                    issues.append(f"Invalid perceptual hash in {split_name} ({label}): {raw_hex!r}")
                    continue
                parsed.append((label, int(clean, 16), len(clean) * 4))
            return parsed

        train_parsed = _parse_ph_list(train_ph, "train")
        eval_parsed = _parse_ph_list(eval_ph, "eval")
        if perceptual_max_hamming == 0:
            train_index: Dict[Tuple[int, int], List[str]] = {}
            for t_label, t_val, t_bits in train_parsed:
                train_index.setdefault((t_bits, t_val), []).append(t_label)
            for e_label, e_val, e_bits in eval_parsed:
                for t_label in train_index.get((e_bits, e_val), ()):
                    perceptual_hits.append({"train": t_label, "eval": e_label, "distance": 0})
        else:
            seen_len_mismatch: Set[Tuple[str, str]] = set()
            for t_label, t_val, t_bits in train_parsed:
                for e_label, e_val, e_bits in eval_parsed:
                    if t_bits != e_bits:
                        pair = (t_label, e_label)
                        if pair not in seen_len_mismatch:
                            seen_len_mismatch.add(pair)
                            issues.append(
                                f"Invalid perceptual hash pair ({t_label}, {e_label}): "
                                f"bit-length mismatch ({t_bits} vs {e_bits})"
                            )
                        continue
                    dist = (t_val ^ e_val).bit_count()
                    if dist <= perceptual_max_hamming:
                        perceptual_hits.append(
                            {"train": t_label, "eval": e_label, "distance": dist}
                        )

    if content_overlap:
        issues.append(f"Detected {len(content_overlap)} exact {alg} content-hash overlap(s) across train/eval")
    if group_overlap:
        issues.append(f"Detected {len(group_overlap)} group-key overlap(s) across train/eval: {group_overlap[:5]}")
    if perceptual_hits:
        issues.append(
            f"Detected {len(perceptual_hits)} perceptual near-duplicate overlap(s) (max_hamming={perceptual_max_hamming})"
        )

    zero_leakage = not issues
    block: Dict[str, Any] = {
        "schema_version": "1.0",
        "zero_leakage_verified": zero_leakage,
        "hash_algorithm": alg,
        "train_count": len(train_records),
        "eval_count": len(eval_records),
        "train_groups": sorted(train_groups),
        "eval_groups": sorted(eval_groups),
        "train_split_manifest_sha256": _canonical_json_sha256(sorted(train_pairs)),
        "eval_split_manifest_sha256": _canonical_json_sha256(sorted(eval_pairs)),
        "content_hash_overlaps": len(content_overlap),
        "group_overlaps": len(group_overlap),
        "perceptual_overlaps": len(perceptual_hits),
        "overlap_samples": {
            "content": content_overlap[:_MAX_OVERLAP_SAMPLES],
            "groups": group_overlap[:_MAX_OVERLAP_SAMPLES],
            "perceptual": perceptual_hits[:_MAX_OVERLAP_SAMPLES],
        },
        "issues": issues,
    }
    block["audit_sha256"] = compute_split_audit_sha256(block)
    return block


def verify_split_audit_block(
    block: Any,
    *,
    require_verified: bool = True,
    context: str = "split_audit",
) -> List[str]:
    """Validate structure, integrity hash, and optional zero-leakage invariants of a `split_audit` block."""
    if not isinstance(block, dict):
        return [f"[SplitAuditInvalid] {context}: expected dict, got {type(block).__name__}"]

    issues: List[str] = []
    zv = block.get("zero_leakage_verified")
    if not isinstance(zv, bool):
        issues.append(f"[SplitAuditInvalid] {context}: 'zero_leakage_verified' must be a boolean")

    for count_field in ("content_hash_overlaps", "group_overlaps"):
        raw = block.get(count_field)
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            issues.append(f"[SplitAuditInvalid] {context}: '{count_field}' must be a non-negative integer")

    if "perceptual_overlaps" in block:
        raw_po = block["perceptual_overlaps"]
        if isinstance(raw_po, bool) or not isinstance(raw_po, int) or raw_po < 0:
            issues.append(f"[SplitAuditInvalid] {context}: 'perceptual_overlaps' must be a non-negative integer")

    for list_field in ("train_groups", "eval_groups"):
        raw_list = block.get(list_field)
        if not isinstance(raw_list, list) or not all(isinstance(x, str) and x.strip() for x in raw_list):
            issues.append(f"[SplitAuditInvalid] {context}: '{list_field}' must be a list of non-empty strings")

    stored_sha = block.get("audit_sha256")
    if stored_sha is None:
        if require_verified:
            issues.append(f"[SplitAuditInvalid] {context}: missing required 'audit_sha256'")
    elif not isinstance(stored_sha, str) or not stored_sha.strip():
        issues.append(f"[SplitAuditInvalid] {context}: 'audit_sha256' must be a non-empty string")
    else:
        try:
            expected_sha = compute_split_audit_sha256(block)
        except (TypeError, ValueError) as exc:
            issues.append(f"[SplitAuditInvalid] {context}: failed computing audit_sha256 ({exc})")
        else:
            if stored_sha.strip() != expected_sha:
                issues.append(
                    f"[SplitAuditInvalid] {context}: audit_sha256 mismatch (stored={stored_sha!r}, expected={expected_sha!r})"
                )

    if "issues" in block and not isinstance(block["issues"], list):
        issues.append(f"[SplitAuditInvalid] {context}: 'issues' must be a list")

    if require_verified:
        if zv is not True:
            issues.append(f"[SplitAuditInvalid] {context}: zero_leakage_verified is not True")
        if block.get("content_hash_overlaps") not in (0,):
            issues.append(f"[SplitAuditInvalid] {context}: content_hash_overlaps must be 0")
        if block.get("group_overlaps") not in (0,):
            issues.append(f"[SplitAuditInvalid] {context}: group_overlaps must be 0")
        if block.get("perceptual_overlaps", 0) not in (0,):
            issues.append(f"[SplitAuditInvalid] {context}: perceptual_overlaps must be 0")
        if isinstance(block.get("issues"), list) and block["issues"]:
            issues.append(f"[SplitAuditInvalid] {context}: split_audit carries unresolved issues: {block['issues'][:3]}")
        tg = block.get("train_groups")
        eg = block.get("eval_groups")
        if isinstance(tg, list) and not tg:
            issues.append(f"[SplitAuditInvalid] {context}: train_groups must be non-empty")
        if isinstance(eg, list) and not eg:
            issues.append(f"[SplitAuditInvalid] {context}: eval_groups must be non-empty")
        if (
            isinstance(tg, list)
            and isinstance(eg, list)
            and all(isinstance(x, str) and x.strip() for x in tg)
            and all(isinstance(x, str) and x.strip() for x in eg)
        ):
            grp_overlap = sorted({x.strip() for x in tg} & {x.strip() for x in eg})
            if grp_overlap:
                issues.append(
                    f"[SplitAuditInvalid] {context}: train_groups and eval_groups overlap: {grp_overlap[:10]}"
                )
    return issues


FORBIDDEN_MINING_SOURCE_SPLITS: frozenset[str] = frozenset(
    {
        "eval",
        "evaluation",
        "test",
        "holdout",
        "val",
        "validation",
        "zero_shot",
        "unseen",
    }
)


def audit_hard_negative_mining(
    mined_records: Sequence[Mapping[str, Any]],
    eval_records: Sequence[Mapping[str, Any]],
    *,
    mining_round: int = 1,
    mined_from_run_id: str = "",
    source_split: str = "train",
    positive_count: Optional[int] = None,
    hash_algorithm: str = "sha256",
    perceptual_max_hamming: int = 0,
    base_dir: Optional[Path] = None,
    require_groups: bool = True,
) -> Dict[str, Any]:
    """Audit hard-negative mining provenance against eval/holdout splits (`mined ∩ eval == ∅`) with canonical SHA-256."""
    issues: List[str] = []
    if isinstance(mining_round, bool) or not isinstance(mining_round, int) or mining_round < 1:
        raise ValueError(f"mining_round must be an integer >= 1, got {mining_round!r}")
    src_split = str(source_split or "").strip()
    if not src_split:
        issues.append("source_split must be a non-empty string")
    elif src_split.lower() in FORBIDDEN_MINING_SOURCE_SPLITS:
        issues.append(
            f"source_split {src_split!r} is a forbidden evaluation/holdout split "
            "(hard negatives must be mined strictly from train or a disjoint mining pool)"
        )

    neg_ratio: Optional[float] = None
    if positive_count is not None:
        if isinstance(positive_count, bool) or not isinstance(positive_count, int) or positive_count <= 0:
            raise ValueError(f"positive_count must be a positive integer when provided, got {positive_count!r}")
        total = len(mined_records) + positive_count
        if total > 0 and len(mined_records) > 0:
            neg_ratio = round(len(mined_records) / total, 6)

    base_audit = audit_splits(
        mined_records,
        eval_records,
        hash_algorithm=hash_algorithm,
        perceptual_max_hamming=perceptual_max_hamming,
        base_dir=base_dir,
        require_groups=require_groups,
    )
    for item in base_audit.get("issues") or ():
        issues.append(str(item).replace("train[", "mined[", 1))
    if base_audit["content_hash_overlaps"] > 0:
        issues.append(
            f"Hard-negative holdout leakage: {base_audit['content_hash_overlaps']} mined content hash(es) overlap eval"
        )
    if base_audit["group_overlaps"] > 0:
        issues.append(
            f"Hard-negative holdout leakage: {base_audit['group_overlaps']} mined group(s) overlap eval_groups"
        )
    if base_audit["perceptual_overlaps"] > 0:
        issues.append(
            f"Hard-negative holdout leakage: {base_audit['perceptual_overlaps']} near-duplicate perceptual overlap(s) with eval"
        )

    block: Dict[str, Any] = {
        "schema_version": "1.0",
        "zero_holdout_leakage_verified": not issues,
        "hash_algorithm": base_audit["hash_algorithm"],
        "source_split": src_split,
        "mining_round": mining_round,
        "mined_from_run_id": str(mined_from_run_id or "").strip(),
        "mined_count": base_audit["train_count"],
        "eval_count": base_audit["eval_count"],
        "negative_ratio": neg_ratio,
        "mined_from_groups": list(base_audit["train_groups"]),
        "eval_groups": list(base_audit["eval_groups"]),
        "mined_manifest_sha256": base_audit["train_split_manifest_sha256"],
        "eval_manifest_sha256": base_audit["eval_split_manifest_sha256"],
        "content_hash_overlaps": base_audit["content_hash_overlaps"],
        "group_overlaps": base_audit["group_overlaps"],
        "perceptual_overlaps": base_audit["perceptual_overlaps"],
        "overlap_samples": dict(base_audit["overlap_samples"]),
        "issues": issues,
    }
    block["audit_sha256"] = compute_split_audit_sha256(block)
    return block


def verify_hard_negative_audit_block(
    block: Any,
    *,
    require_verified: bool = True,
    context: str = "hard_negative_audit",
) -> List[str]:
    """Validate structure, integrity SHA-256, and zero-holdout-leakage invariants of a `hard_negative_audit` block."""
    if not isinstance(block, dict):
        return [f"[HardNegativeAuditInvalid] {context}: expected dict, got {type(block).__name__}"]

    issues: List[str] = []
    zv = block.get("zero_holdout_leakage_verified")
    if not isinstance(zv, bool):
        issues.append(f"[HardNegativeAuditInvalid] {context}: 'zero_holdout_leakage_verified' must be a boolean")

    src_split = block.get("source_split")
    if not isinstance(src_split, str) or not src_split.strip():
        issues.append(f"[HardNegativeAuditInvalid] {context}: 'source_split' must be a non-empty string")
    elif src_split.strip().lower() in FORBIDDEN_MINING_SOURCE_SPLITS:
        issues.append(
            f"[HardNegativeAuditInvalid] {context}: source_split {src_split!r} is a forbidden evaluation/holdout split"
        )

    mround = block.get("mining_round")
    if isinstance(mround, bool) or not isinstance(mround, int) or mround < 1:
        issues.append(f"[HardNegativeAuditInvalid] {context}: 'mining_round' must be an integer >= 1")

    for count_field in ("content_hash_overlaps", "group_overlaps", "perceptual_overlaps"):
        raw = block.get(count_field, 0 if count_field == "perceptual_overlaps" else None)
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            issues.append(f"[HardNegativeAuditInvalid] {context}: '{count_field}' must be a non-negative integer")

    neg_ratio = block.get("negative_ratio")
    if neg_ratio is not None:
        if (
            isinstance(neg_ratio, bool)
            or not isinstance(neg_ratio, (int, float))
            or not (0.0 < float(neg_ratio) < 1.0)
        ):
            issues.append(
                f"[HardNegativeAuditInvalid] {context}: 'negative_ratio' must be a finite number strictly in (0, 1)"
            )

    for list_field in ("mined_from_groups", "eval_groups"):
        raw_list = block.get(list_field)
        if not isinstance(raw_list, list) or not all(isinstance(x, str) and x.strip() for x in raw_list):
            issues.append(f"[HardNegativeAuditInvalid] {context}: '{list_field}' must be a list of non-empty strings")

    stored_sha = block.get("audit_sha256")
    if stored_sha is None:
        if require_verified:
            issues.append(f"[HardNegativeAuditInvalid] {context}: missing required 'audit_sha256'")
    elif not isinstance(stored_sha, str) or not stored_sha.strip():
        issues.append(f"[HardNegativeAuditInvalid] {context}: 'audit_sha256' must be a non-empty string")
    else:
        try:
            expected_sha = compute_split_audit_sha256(block)
        except (TypeError, ValueError) as exc:
            issues.append(f"[HardNegativeAuditInvalid] {context}: failed computing audit_sha256 ({exc})")
        else:
            if stored_sha.strip() != expected_sha:
                issues.append(
                    f"[HardNegativeAuditInvalid] {context}: audit_sha256 mismatch "
                    f"(stored={stored_sha!r}, expected={expected_sha!r})"
                )

    if "issues" in block and not isinstance(block["issues"], list):
        issues.append(f"[HardNegativeAuditInvalid] {context}: 'issues' must be a list")

    if require_verified:
        if zv is not True:
            issues.append(f"[HardNegativeAuditInvalid] {context}: zero_holdout_leakage_verified is not True")
        if block.get("content_hash_overlaps") not in (0,):
            issues.append(f"[HardNegativeAuditInvalid] {context}: content_hash_overlaps must be 0")
        if block.get("group_overlaps") not in (0,):
            issues.append(f"[HardNegativeAuditInvalid] {context}: group_overlaps must be 0")
        if block.get("perceptual_overlaps", 0) not in (0,):
            issues.append(f"[HardNegativeAuditInvalid] {context}: perceptual_overlaps must be 0")
        if isinstance(block.get("issues"), list) and block["issues"]:
            issues.append(
                f"[HardNegativeAuditInvalid] {context}: hard_negative_audit carries unresolved issues: {block['issues'][:3]}"
            )
        mg = block.get("mined_from_groups")
        eg = block.get("eval_groups")
        if isinstance(mg, list) and not mg:
            issues.append(f"[HardNegativeAuditInvalid] {context}: mined_from_groups must be non-empty")
        if isinstance(eg, list) and not eg:
            issues.append(f"[HardNegativeAuditInvalid] {context}: eval_groups must be non-empty")
        if (
            isinstance(mg, list)
            and isinstance(eg, list)
            and all(isinstance(x, str) and x.strip() for x in mg)
            and all(isinstance(x, str) and x.strip() for x in eg)
        ):
            grp_overlap = sorted({x.strip() for x in mg} & {x.strip() for x in eg})
            if grp_overlap:
                issues.append(
                    f"[HardNegativeAuditInvalid] {context}: mined_from_groups and eval_groups overlap: {grp_overlap[:10]}"
                )
    return issues


def _normalize_group_list(raw: Any, field_name: str, issues: List[str]) -> List[str]:
    if isinstance(raw, (str, bytes)) or not isinstance(raw, (list, tuple, set, frozenset)):
        issues.append(f"{field_name} must be a list/sequence of non-empty strings, got {type(raw).__name__}")
        return []
    cleaned: Set[str] = set()
    for idx, item in enumerate(raw, start=1):
        if not isinstance(item, str) or not item.strip():
            issues.append(f"{field_name}[{idx}] must be a non-empty string, got {item!r}")
            continue
        cleaned.add(item.strip())
    return sorted(cleaned)


def verify_eval_groups_disjoint(
    eval_groups: Any,
    locked_train_groups: Any,
) -> Dict[str, Any]:
    """Fail-closed check that `eval_groups ∩ locked_train_groups == ∅` (both sets must be non-empty)."""
    issues: List[str] = []
    eval_set = _normalize_group_list(eval_groups, "eval_groups", issues)
    train_set = _normalize_group_list(locked_train_groups, "locked train_groups", issues)
    if not eval_set and not issues:
        issues.append("eval_groups is empty")
    elif isinstance(eval_groups, (list, tuple, set, frozenset)) and not eval_set:
        if not any("eval_groups is empty" in i for i in issues):
            issues.append("eval_groups is empty")
    if not train_set and isinstance(locked_train_groups, (list, tuple, set, frozenset)):
        issues.append("locked train_groups is empty (cannot verify zero-shot disjointness)")
    overlaps = sorted(set(eval_set) & set(train_set))
    if overlaps:
        issues.append(f"Group overlap with locked checkpoint train_groups: {overlaps[:10]}")
    return {
        "ok": not issues,
        "overlap_groups": overlaps,
        "eval_group_count": len(eval_set),
        "train_group_count": len(train_set),
        "issues": issues,
    }


def load_records_manifest(
    manifest_path: Path,
    *,
    path_field: str = "path",
    group_field: str = "group",
    label_field: str = "label_path",
    hash_field: str = "content_hash",
    perceptual_field: str = "perceptual_hash",
) -> List[Dict[str, Any]]:
    """Load split records from a `.json` or `.jsonl` manifest into normalized mappings."""
    path = Path(manifest_path)
    if not path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {path}")
    text = path.read_text(encoding="utf-8")
    raw_items: List[Any]
    if path.suffix.lower() == ".jsonl":
        raw_items = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped, parse_constant=_reject_bad_json_constant)
            if not isinstance(item, dict):
                raise ValueError(f"Expected JSON object at {path}:{lineno}, got {type(item).__name__}")
            raw_items.append(item)
    else:
        parsed = json.loads(text, parse_constant=_reject_bad_json_constant)
        if isinstance(parsed, list):
            raw_items = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
            raw_items = parsed["records"]
        else:
            raise ValueError(f"Manifest {path} must be a JSON list or an object with a 'records' list")

    normalized: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_items, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Manifest {path} record #{idx} must be an object, got {type(item).__name__}")
        rec = dict(item)
        for canonical_key, src_key in (
            ("path", path_field),
            ("group", group_field),
            ("label_path", label_field),
            ("content_hash", hash_field),
            ("perceptual_hash", perceptual_field),
        ):
            if src_key != canonical_key:
                if src_key in item:
                    rec[canonical_key] = item[src_key]
                else:
                    rec.pop(canonical_key, None)
        normalized.append(rec)
    return normalized


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="rule0 Split-Leakage Audit & Checkpoint Provenance CLI")
    parser.add_argument("--train-manifest", type=Path, default=None, help="JSON/JSONL manifest of training records")
    parser.add_argument(
        "--mined-manifest",
        type=Path,
        default=None,
        help="JSON/JSONL manifest of mined hard-negative records to verify zero holdout leakage against --eval-manifest",
    )
    parser.add_argument("--eval-manifest", type=Path, required=True, help="JSON/JSONL manifest of eval records")
    parser.add_argument("--mining-round", type=int, default=1, help="With --mined-manifest, mining round >= 1")
    parser.add_argument("--mined-from-run-id", default="", help="With --mined-manifest, source model ledger run_id")
    parser.add_argument("--source-split", default="train", help="With --mined-manifest, source split name (must not be eval/holdout)")
    parser.add_argument("--positive-count", type=int, default=None, help="With --mined-manifest, positive training sample count for negative_ratio")
    parser.add_argument("--hash-algorithm", choices=VALID_HASH_ALGORITHMS, default="sha256")
    parser.add_argument("--base-dir", type=Path, default=None, help="Base directory for relative paths in manifests")
    parser.add_argument("--path-field", default="path")
    parser.add_argument("--group-field", default="group")
    parser.add_argument("--label-field", default="label_path")
    parser.add_argument("--hash-field", default="content_hash")
    parser.add_argument("--perceptual-field", default="perceptual_hash")
    parser.add_argument("--perceptual-max-hamming", type=int, default=0)
    parser.add_argument("--allow-missing-groups", action="store_true")
    parser.add_argument("--output", type=Path, default=None, help="Optional path to write canonical JSON output atomically")
    parser.add_argument("--verify-checkpoint-lock", type=Path, default=None, help="Path to locked_checkpoints.json")
    parser.add_argument("--lock-id", default=None, help="Lock ID inside locked_checkpoints.json")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    eval_records = load_records_manifest(
        args.eval_manifest,
        path_field=args.path_field,
        group_field=args.group_field,
        label_field=args.label_field,
        hash_field=args.hash_field,
        perceptual_field=args.perceptual_field,
    )

    if args.verify_checkpoint_lock is not None:
        if not args.lock_id:
            raise ValueError("--verify-checkpoint-lock requires --lock-id")
        lock_doc = json.loads(
            args.verify_checkpoint_lock.read_text(encoding="utf-8"),
            parse_constant=_reject_bad_json_constant,
        )
        locks = lock_doc.get("locks") if isinstance(lock_doc, dict) else None
        if not isinstance(locks, list):
            raise ValueError(f"Malformed locked checkpoints manifest: {args.verify_checkpoint_lock}")
        entry = next((lk for lk in locks if isinstance(lk, dict) and str(lk.get("lock_id") or "") == args.lock_id), None)
        if entry is None:
            raise ValueError(f"Unknown lock_id {args.lock_id!r} in {args.verify_checkpoint_lock}")

        pre_issues: List[str] = []
        stored_sha = entry.get("content_sha256")
        expected_sha = _canonical_json_sha256({k: v for k, v in entry.items() if k != "content_sha256"})
        if not isinstance(stored_sha, str) or not stored_sha.strip() or stored_sha.strip() != expected_sha:
            pre_issues.append(f"Checkpoint lock {args.lock_id!r}: content_sha256 missing or mismatch (manifest tampered)")

        eval_groups: List[str] = []
        for idx, rec in enumerate(eval_records, start=1):
            raw_grp = rec.get("group")
            if isinstance(raw_grp, str) and raw_grp.strip():
                eval_groups.append(raw_grp.strip())
            elif not args.allow_missing_groups:
                pre_issues.append(f"eval[{idx}]: missing required group key")

        if pre_issues:
            raw_tg = entry.get("train_groups")
            train_count = len(raw_tg) if isinstance(raw_tg, (list, tuple, set, frozenset)) else 0
            result: Dict[str, Any] = {
                "mode": "verify_checkpoint_lock",
                "lock_id": args.lock_id,
                "ok": False,
                "overlap_groups": [],
                "eval_group_count": len(set(eval_groups)),
                "train_group_count": train_count,
                "issues": pre_issues,
            }
        else:
            result = {
                "mode": "verify_checkpoint_lock",
                "lock_id": args.lock_id,
                **verify_eval_groups_disjoint(eval_groups, entry.get("train_groups")),
            }
        rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            atomic_write_text(args.output, rendered)
        sys.stdout.write(rendered)
        return 0 if result["ok"] else 1

    if args.mined_manifest is not None:
        mined_records = load_records_manifest(
            args.mined_manifest,
            path_field=args.path_field,
            group_field=args.group_field,
            label_field=args.label_field,
            hash_field=args.hash_field,
            perceptual_field=args.perceptual_field,
        )
        hn_audit = audit_hard_negative_mining(
            mined_records,
            eval_records,
            mining_round=args.mining_round,
            mined_from_run_id=args.mined_from_run_id,
            source_split=args.source_split,
            positive_count=args.positive_count,
            hash_algorithm=args.hash_algorithm,
            perceptual_max_hamming=args.perceptual_max_hamming,
            base_dir=args.base_dir,
            require_groups=not args.allow_missing_groups,
        )
        rendered = json.dumps(hn_audit, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            atomic_write_text(args.output, rendered)
        sys.stdout.write(rendered)
        return 0 if hn_audit["zero_holdout_leakage_verified"] else 1

    if args.train_manifest is None:
        raise ValueError("Provide --train-manifest, --mined-manifest, or --verify-checkpoint-lock")
    train_records = load_records_manifest(
        args.train_manifest,
        path_field=args.path_field,
        group_field=args.group_field,
        label_field=args.label_field,
        hash_field=args.hash_field,
        perceptual_field=args.perceptual_field,
    )
    audit = audit_splits(
        train_records,
        eval_records,
        hash_algorithm=args.hash_algorithm,
        perceptual_max_hamming=args.perceptual_max_hamming,
        base_dir=args.base_dir,
        require_groups=not args.allow_missing_groups,
    )
    rendered = json.dumps(audit, indent=2, ensure_ascii=False) + "\n"
    if args.output is not None:
        atomic_write_text(args.output, rendered)
    sys.stdout.write(rendered)
    return 0 if audit["zero_leakage_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
