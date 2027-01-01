"""Tests for deterministic Python & Rust stdlib-reinvention gates, monotonic ratchet, and DEC/CONTRACT stdlib-first frontmatter (#127)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_pattern_ratchet import build_pattern_duplication_report, check_pattern_ratchet
from sdid._spec_stdlib_idioms import (
    STDLIB_IDIOM_DETECTORS,
    audit_python_stdlib_idioms,
    audit_rust_stdlib_idioms,
    audit_stdlib_first_frontmatter,
    audit_stdlib_idioms,
    build_stdlib_idioms_report,
    check_stdlib_ratchet_section,
    resolve_stdlib_first_policy,
    write_stdlib_ratchet_manifest,
)
from sdid._spec_yaml import SpecGuardError
from sdid.config import ConfigError, ProjectConfig, SpecConfig, load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import compile_index, main as spec_main, validate_spec


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_json(path: Path, payload: object) -> None:
    _write(path, json.dumps(payload, indent=2) + "\n")


def _scaffold_repo(
    root: Path,
    *,
    extra_spec_cfg: dict | None = None,
    nodes: list | None = None,
) -> None:
    spec_cfg: dict = {"spec_dir": "spec"}
    if extra_spec_cfg:
        spec_cfg.update(extra_spec_cfg)
    _write_json(
        root / ".agents/rule0.json",
        {
            "schema_version": "1.0",
            "repo_name": "demo_stdlib_gates",
            "rule0": {
                "scan_dirs": ["src", "rust_core/src"],
                "strict_src_dirs": ["src", "rust_core/src"],
            },
            "spec": spec_cfg,
        },
    )
    _write_json(
        root / "spec/architecture/system_graph.json",
        {
            "schema_version": "1.0",
            "nodes": nodes
            or [
                {
                    "id": "core_svc",
                    "name": "Core Service",
                    "tier": "service",
                    "purpose": "Core domain logic.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-001"],
                    "module_globs": ["src/**/*.py", "rust_core/src/**/*.rs"],
                    "pattern_archetypes": ["bounded-queue"],
                }
            ],
        },
    )
    _write_json(
        root / "spec/schemas/event.schema.json",
        {"title": "Event", "type": "object", "properties": {"id": {"type": "string"}}},
    )
    _write(
        root / "spec/capabilities/CAP-001.md",
        "---\n"
        "id: CAP-001\n"
        "title: Core Capability\n"
        "status: active\n"
        "owner_node: core_svc\n"
        "tier: service\n"
        "schemas: [spec/schemas/event.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nCore behavior.\n\n"
        "## Fail-Closed Invariants\nFail closed.\n\n"
        "## Abstract Operator Affordances\nCLI.\n",
    )
    _write(
        root / "spec/decisions/DEC-001.md",
        "---\n"
        "id: DEC-001\n"
        "title: Accepted Legacy Decision\n"
        "status: accepted\n"
        "evidence_refs: [issue:1]\n"
        "reopen_triggers: [If bounds change]\n"
        "anti_specs: [Never allocate unbounded queues]\n"
        "capabilities: [CAP-001]\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Context & Evidence\nLegacy.\n\n"
        "## Decision\nBounded.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- Never allocate unbounded queues.\n",
    )


class TestStdlibReinventionGates127(unittest.TestCase):
    def test_python_stdlib_detectors_positive_hits_and_catalog_links(self) -> None:
        src = (
            "from enum import Enum\n"
            "import math\n\n"
            "VALID_MODES = ('alpha', 'beta', 'gamma', 'delta')\n\n"
            "class LegacyMode(str, Enum):\n"
            "    A = 'a'\n\n"
            "def push_item(buf, item, limit):\n"
            "    buf.append(item)\n"
            "    if len(buf) > limit:\n"
            "        buf.pop(0)\n"
            "    buf = buf[-limit:]\n\n"
            "def push_del(q, limit):\n"
            "    if len(q) >= limit:\n"
            "        del q[0]\n\n"
            "def find_interval(xs, t):\n"
            "    for i in range(len(xs) - 1):\n"
            "        if xs[i] <= t <= xs[i + 1]:\n"
            "            return i\n"
            "    return -1\n\n"
            "def manual_bsearch(arr, target):\n"
            "    lo, hi = 0, len(arr) - 1\n"
            "    while lo <= hi:\n"
            "        mid = (lo + hi) // 2\n"
            "        if arr[mid] < target:\n"
            "            lo = mid + 1\n"
            "        else:\n"
            "            hi = mid - 1\n"
            "    return lo\n\n"
            "def enter_all(cms):\n"
            "    entered = []\n"
            "    try:\n"
            "        for cm in cms:\n"
            "            entered.append(cm.__enter__())\n"
            "    finally:\n"
            "        for cm in reversed(entered):\n"
            "            cm.__exit__(None, None, None)\n\n"
            "def dispatch_val(x):\n"
            "    if isinstance(x, int):\n"
            "        return 1\n"
            "    elif isinstance(x, str):\n"
            "        return 2\n"
            "    elif isinstance(x, float):\n"
            "        return 3\n"
            "    elif isinstance(x, bytes):\n"
            "        return 4\n"
            "    elif x is None:\n"
            "        return -1\n"
            "    return 0\n\n"
            "_MEMO = {}\n"
            "def compute_cached(k):\n"
            "    if k in _MEMO:\n"
            "        return _MEMO[k]\n"
            "    res = k * 2\n"
            "    _MEMO[k] = res\n"
            "    return res\n\n"
            "def verify_auth(api_key, stored_key, signature, expected_sig, user_token, expected_token):\n"
            "    ok1 = api_key == stored_key\n"
            "    ok2 = signature != expected_sig\n"
            "    ok3 = user_token == expected_token\n"
            "    return ok1 and not ok2 and ok3\n\n"
            "def nearly_equal(a, b, eps):\n"
            "    c1 = abs(a - b) < 1e-6\n"
            "    c2 = abs(a - b) <= eps\n"
            "    c3 = eps >= math.fabs(a - b)\n"
            "    return c1 or c2 or c3\n\n"
            "def check_mode(m):\n"
            "    return m in VALID_MODES\n"
        )
        hits = audit_python_stdlib_idioms(src, "src/util.py")
        by_rule: dict[str, list[dict]] = {}
        for h in hits:
            by_rule.setdefault(h["rule_id"], []).append(h)

        expected_py_rules = {
            rid for rid, meta in STDLIB_IDIOM_DETECTORS.items() if meta["language"] == "python"
        }
        self.assertEqual(set(by_rule.keys()), expected_py_rules, by_rule)
        self.assertEqual(len(by_rule["py-bounded-list-truncation"]), 3)
        self.assertEqual(len(by_rule["py-manual-bisect"]), 2)
        self.assertEqual(len(by_rule["py-dynamic-exit-stack"]), 2)
        # 4-branch isinstance chain emits exactly 1 finding at outermost `if`
        self.assertEqual(len(by_rule["py-isinstance-dispatch"]), 1)
        self.assertEqual(len(by_rule["py-manual-memoization"]), 1)
        self.assertEqual(len(by_rule["py-unsafe-secret-compare"]), 3)
        self.assertEqual(len(by_rule["py-manual-float-isclose"]), 3)
        self.assertEqual(len(by_rule["py-closed-string-enum"]), 2)
        self.assertTrue(all(h["severity"] == "advisory" for h in by_rule["py-closed-string-enum"]))

        # Verify Tier B catalog linkage to BUILTIN_PATTERN_CATALOG
        deque_hit = by_rule["py-bounded-list-truncation"][0]
        self.assertEqual(deque_hit["catalog_archetype"], "bounded-queue")
        self.assertIn("collections.deque", deque_hit["catalog_stdlib_primitives"])
        enum_hit = by_rule["py-closed-string-enum"][0]
        self.assertEqual(enum_hit["catalog_archetype"], "state-machine")
        self.assertIn("enum.Enum", enum_hit["catalog_stdlib_primitives"])

    def test_python_stdlib_detectors_negative_false_positive_guardrails(self) -> None:
        clean_src = (
            "from collections import deque\n"
            "from contextlib import ExitStack\n"
            "from enum import StrEnum\n"
            "from functools import cache\n"
            "import hmac\n"
            "import math\n\n"
            "# if len(buf) > 10: buf.pop(0)\n"
            "DOC = 'if api_key == secret: abs(a - b) < 1e-6'\n\n"
            "VALID_SMALL = ('a', 'b', 'c')\n"
            "VALID_UNUSED = ('a', 'b', 'c', 'd')\n"
            "VALID_INTS = (1, 2, 3, 4)\n\n"
            "class CleanMode(StrEnum):\n"
            "    A = 'a'\n\n"
            "def safe_ops(buf, other, xs, i, j, token, token_count, raw_token, rust_tokens, d, k):\n"
            "    ring = deque(maxlen=10)\n"
            "    ring.append(1)\n"
            "    other = buf[-5:]\n"
            "    buf.pop()\n"
            "    buf = buf[:-1]\n"
            "    diffs = [xs[idx + 1] - xs[idx] for idx in range(len(xs) - 1)]\n"
            "    while i < j:\n"
            "        i += 1\n"
            "    if isinstance(k, int):\n"
            "        pass\n"
            "    elif isinstance(k, str):\n"
            "        pass\n"
            "    if isinstance(i, int) and i > 0:\n"
            "        pass\n"
            "    elif isinstance(j, str):\n"
            "        pass\n"
            "    elif isinstance(k, float):\n"
            "        pass\n"
            "    if token == '' or token is None or token == None:\n"
            "        pass\n"
            "    if token_count == 0 or raw_token == '(' or rust_tokens == ['a']:\n"
            "        pass\n"
            "    cur_token = 'a'\n"
            "    next_token = 'b'\n"
            "    _ = cur_token == next_token\n"
            "    _ = hmac.compare_digest(token, 'expected')\n"
            "    _ = abs(i - j) <= 1\n"
            "    _ = abs(len(xs) - len(buf)) <= 2\n"
            "    _ = abs(i - j) < 0.5\n"
            "    _ = math.isclose(1.0, 1.0, abs_tol=1e-6)\n"
            "    _ = k in VALID_SMALL and k in VALID_INTS\n"
            "    if k in d:\n"
            "        return d[k]\n"
            "    with ExitStack() as stack:\n"
            "        _ = stack\n"
            "    for _ in range(2):\n"
            "        class LocalCtx:\n"
            "            def __enter__(self):\n"
            "                return super().__enter__()\n"
            "        _ = LocalCtx\n"
            "    return diffs, other\n\n"
            "def get_or_create(store, k):\n"
            "    if k in store:\n"
            "        return store[k]\n"
            "    store[k] = k * 2\n"
            "    return store[k]\n\n"
            "class InstanceCache:\n"
            "    def __init__(self):\n"
            "        self._cache = {}\n"
            "    def fetch(self, k):\n"
            "        if k in self._cache:\n"
            "            return self._cache[k]\n"
            "        self._cache[k] = k + 1\n"
            "        return self._cache[k]\n\n"
            "def suppressed(buf, a, b, secret, expected):\n"
            "    buf = buf[-4:]  # rule0-ok: intentional slice copy\n"
            "    # rule0-ok: test fixture tolerance\n"
            "    _ = abs(a - b) < 1e-6\n"
            "    _ = secret == expected  # rule0-ok: non-secret public label\n"
        )
        self.assertEqual(audit_python_stdlib_idioms(clean_src, "src/clean.py"), [])

    def test_rust_stdlib_detectors_positive_and_negative_guardrails(self) -> None:
        rs_pos = (
            "use std::sync::{Mutex, Once};\n\n"
            "static GLOBAL_CACHE: Mutex<Option<String>> = Mutex::new(None);\n"
            "static INIT_ONCE: Once = Once::new();\n"
            "static mut LEGACY_SINGLETON: Option<u64> = None;\n\n"
            "pub fn clamp_val(x: f64, lo: f64, hi: f64) -> f64 {\n"
            "    if x < lo { lo } else if x > hi { hi } else { x }\n"
            "}\n\n"
            "pub fn clamp_rev(v: i32, lo: i32, hi: i32) -> i32 {\n"
            "    if v > hi { hi } else if v < lo { lo } else { v }\n"
            "}\n\n"
            "pub fn in_bounds(v: i32, lo: i32, hi: i32) -> bool {\n"
            "    v >= lo && v <= hi\n"
            "}\n\n"
            "pub fn half_open(idx: usize, limit: usize) -> bool {\n"
            "    0usize <= idx && idx < 0xff\n"
            "}\n\n"
            "pub fn clamp_float_lit(x: f64) -> f64 {\n"
            "    if x < 0.0f64 { 0.0f64 } else if x > 1_000.0f64 { 1_000.0f64 } else { x }\n"
            "}\n\n"
            "pub struct Record(u32);\n\n"
            "impl Record {\n"
            "    pub fn from_str(s: &str) -> Result<Self, ()> { let _ = s; Ok(Self(0)) }\n"
            "    pub fn try_from_raw(v: u32) -> Result<Self, ()> { Ok(Self(v)) }\n"
            "}\n\n"
            "pub struct GenericWrap<T>(T);\n"
            "impl<T> GenericWrap<T> where T: for<'a> Fn(&'a str) {\n"
            "    pub fn try_from(v: T) -> Result<Self, ()> { Ok(Self(v)) }\n"
            "}\n"
        )
        hits = audit_rust_stdlib_idioms(rs_pos, "rust_core/src/lib.rs")
        by_rule: dict[str, list[dict]] = {}
        for h in hits:
            by_rule.setdefault(h["rule_id"], []).append(h)

        expected_rs_rules = {
            rid for rid, meta in STDLIB_IDIOM_DETECTORS.items() if meta["language"] == "rust"
        }
        self.assertEqual(set(by_rule.keys()), expected_rs_rules, by_rule)
        self.assertEqual(len(by_rule["rs-manual-clamp"]), 3)
        self.assertIn("NaN", by_rule["rs-manual-clamp"][0]["message"])
        self.assertEqual(len(by_rule["rs-manual-range-contains"]), 2)
        self.assertEqual(len(by_rule["rs-manual-once-lock"]), 2)
        self.assertEqual(len(by_rule["rs-inherent-from-str-try-from"]), 3)
        self.assertEqual(by_rule["rs-inherent-from-str-try-from"][0]["catalog_archetype"], "boundary-validator")
        self.assertIn("std::convert::TryFrom", by_rule["rs-inherent-from-str-try-from"][0]["catalog_stdlib_primitives"])

        rs_clean = (
            "use std::str::FromStr;\n"
            "use std::sync::OnceLock;\n\n"
            "// if x < lo { lo } else if x > hi { hi } else { x }\n"
            "/* static BAD: Mutex<Option<u8>> = Mutex::new(None); */\n"
            "const DOC: &str = \"x >= lo && x <= hi\";\n"
            "const RAW: &str = r#\"impl Foo { fn from_str(s: &str) {} }\"#;\n\n"
            "static CELL: OnceLock<u32> = OnceLock::new();\n\n"
            "pub struct Holder { pub cache: std::sync::Mutex<Option<u32>> }\n"
            "pub struct Good(u32);\n\n"
            "impl FromStr for Good {\n"
            "    type Err = ();\n"
            "    fn from_str(_s: &str) -> Result<Self, Self::Err> { Ok(Self(1)) }\n"
            "}\n\n"
            "impl std::convert::TryFrom<u32> for Good {\n"
            "    type Error = ();\n"
            "    fn try_from(v: u32) -> Result<Self, Self::Error> { Ok(Self(v)) }\n"
            "}\n\n"
            "pub fn free_try_from_raw(v: u32) -> Good { Good(v) }\n"
            "pub fn accepts_impl(_x: impl Clone, _arr: [impl Copy; 4]) -> impl Iterator<Item = u8> {\n"
            "    fn from_str(_s: &str) -> u32 { 0 }\n"
            "    std::iter::empty()\n"
            "}\n"
            "pub fn ok_checks(x: i32, y: i32, lo: i32, hi: i32, offset: i32, items: &[i32]) -> bool {\n"
            "    let _ = x >= lo && y <= hi;\n"
            "    let _ = x < lo || x > hi;\n"
            "    let _ = offset + x >= lo && x <= hi;\n"
            "    let _ = x >= lo && x <= items.len() as i32;\n"
            "    let _ = x >= lo && x <= hi + 1;\n"
            "    let _ = x >= lo && x <= hi; // rule0-ok: intentional hot-path check\n"
            "    (lo..=hi).contains(&x)\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    fn in_test(x: i32, lo: i32, hi: i32) -> i32 {\n"
            "        if x < lo { lo } else if x > hi { hi } else { x }\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(audit_rust_stdlib_idioms(rs_clean, "rust_core/src/clean.rs"), [])

    def test_monotonic_stdlib_ratchet_cli_backwards_compat_and_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root, extra_spec_cfg={"pattern_ratchet_path": ".agents/sdid_pattern_ratchet.json"})
            _write(
                root / "src/history.py",
                "def keep(buf, n):\n"
                "    if len(buf) > n:\n"
                "        buf.pop(0)\n"
                "    return buf\n",
            )
            _write(
                root / "rust_core/src/math.rs",
                "pub fn bound(x: i32, lo: i32, hi: i32) -> i32 {\n"
                "    if x < lo { lo } else if x > hi { hi } else { x }\n"
                "}\n",
            )

            # 1. Legacy v1.0 ratchet manifest without `stdlib_reinventions` stays 100% backwards-compatible
            ratchet_file = root / ".agents/sdid_pattern_ratchet.json"
            _write_json(
                ratchet_file,
                {"schema_version": "1.0", "layer1_bypasses": {"src/legacy.py": 1}, "layer2_clones": {}},
            )
            buf_legacy = io.StringIO()
            with contextlib.redirect_stdout(buf_legacy):
                rc_legacy = spec_main(["--repo-root", str(root), "--check-pattern-ratchet", "--json"])
            self.assertEqual(rc_legacy, 0, buf_legacy.getvalue())

            # 2. Write stdlib ratchet merges cleanly while preserving existing layer1_bypasses
            buf_w = io.StringIO()
            with contextlib.redirect_stdout(buf_w):
                rc_w = spec_main(["--repo-root", str(root), "--audit-stdlib-idioms", "--write-stdlib-ratchet", "--json"])
            self.assertEqual(rc_w, 0, buf_w.getvalue())
            manifest = json.loads(ratchet_file.read_text(encoding="utf-8"))
            self.assertEqual(manifest["layer1_bypasses"], {"src/legacy.py": 1})
            self.assertEqual(
                manifest["stdlib_reinventions"],
                {
                    "rust_core/src/math.rs": {"rs-manual-clamp": 1},
                    "src/history.py": {"py-bounded-list-truncation": 1},
                },
            )

            # 3. `--check-stdlib-ratchet`, `--check-pattern-ratchet`, and `SdidPlugin.on_check` all pass at baseline
            buf_c = io.StringIO()
            with contextlib.redirect_stdout(buf_c):
                rc_c = spec_main(["--repo-root", str(root), "--check-stdlib-ratchet", "--json"])
            self.assertEqual(rc_c, 0, buf_c.getvalue())
            self.assertEqual(SdidPlugin().on_check(root, load_config(root)), [])

            # 4. `--write-pattern-ratchet` preserves existing `stdlib_reinventions`
            buf_pw = io.StringIO()
            with contextlib.redirect_stdout(buf_pw):
                rc_pw = spec_main(["--repo-root", str(root), "--audit-pattern-duplication", "--write-pattern-ratchet", "--json"])
            self.assertEqual(rc_pw, 0, buf_pw.getvalue())
            self.assertIn("stdlib_reinventions", json.loads(ratchet_file.read_text(encoding="utf-8")))

            # 5. Swapping a fixed rule for a NEW rule in the same file still fails closed ([StdlibRatchetRegression])
            _write(
                root / "src/history.py",
                "def check_secret(api_key, expected_key):\n"
                "    return api_key == expected_key\n",
            )
            buf_reg = io.StringIO()
            with contextlib.redirect_stdout(buf_reg):
                rc_reg = spec_main(["--repo-root", str(root), "--check-stdlib-ratchet", "--json"])
            self.assertEqual(rc_reg, 1)
            reg_doc = json.loads(buf_reg.getvalue())
            self.assertTrue(any("StdlibRatchetRegression" in e for e in reg_doc["stdlib_idioms"]["errors"]), reg_doc)

            plugin_viols = SdidPlugin().on_check(root, load_config(root))
            self.assertTrue(any("StdlibRatchetRegression" in v for v in plugin_viols), plugin_viols)

            # 6. Eliminating the stdlib reinvention passes with a burn-down notice;
            # omitting live_stdlib_snapshot on a manifest containing `stdlib_reinventions` fails closed (never silent pass!)
            _write(root / "src/history.py", "from collections import deque\n")
            cfg = load_config(root)
            live_std = build_stdlib_idioms_report(root, cfg)["stdlib_reinventions"]
            dup_rep = build_pattern_duplication_report(root, [], cfg)
            missing_live_errs, _ = check_pattern_ratchet(ratchet_file, dup_rep)
            self.assertTrue(any("[PatternRatchetInvalid]" in e for e in missing_live_errs), missing_live_errs)
            r_errs, r_notices = check_pattern_ratchet(ratchet_file, dup_rep, live_stdlib_snapshot=live_std)
            self.assertEqual(r_errs, [])
            self.assertTrue(any("Burn-down complete" in n and "src/history.py" in n for n in r_notices), r_notices)

            # 7. Non-advisory filter excludes advisory rules
            _write(root / "src/modes.py", "from enum import Enum\nclass M(str, Enum):\n    A = 'a'\n")
            all_hits = audit_stdlib_idioms(root, cfg, include_advisory=True)
            strict_hits = audit_stdlib_idioms(root, cfg, include_advisory=False)
            self.assertTrue(any(h["rule_id"] == "py-closed-string-enum" for h in all_hits))
            self.assertFalse(any(h["rule_id"] == "py-closed-string-enum" for h in strict_hits))

    def test_dec_and_contract_stdlib_first_frontmatter_policies_and_grandfathering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root, extra_spec_cfg={"pattern_commitment_policy": "advise"})
            # Add a provisional DEC-002 and draft CONTRACT-001 omitting `language_feature_or_stdlib`
            _write(
                root / "spec/decisions/DEC-002.md",
                "---\n"
                "id: DEC-002\n"
                "title: Provisional Ring Buffer\n"
                "status: provisional\n"
                "design_pattern: bounded-queue\n"
                "rejected_antipattern: unbounded list\n"
                "evidence_refs: [issue:2]\n"
                "reopen_triggers: [If capacity changes]\n"
                "anti_specs: [Never grow unbounded]\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nNew.\n\n"
                "## Decision\nUse bounded queue.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never grow unbounded.\n",
            )
            cap1 = (root / "spec/capabilities/CAP-001.md").read_text(encoding="utf-8")
            _write(
                root / "spec/capabilities/CAP-001.md",
                cap1.replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]").replace(
                    "contracts: []", "contracts: [spec/contracts/CONTRACT-001.md]"
                ),
            )
            _write(
                root / "spec/contracts/CONTRACT-001.md",
                "---\n"
                "id: CONTRACT-001\n"
                "title: Event Queue Contract\n"
                "version: 1.0.0\n"
                "status: draft\n"
                "producer_node: core_svc\n"
                "consumer_nodes: [core_svc]\n"
                "compatibility: backward_compatible\n"
                "schemas: [spec/schemas/event.schema.json]\n"
                "design_pattern: bounded-queue\n"
                "rejected_antipattern: unbounded queue\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Interface Surface\nQueue API.\n\n"
                "## Behavioral Guarantees\nBounded.\n",
            )

            # Default advise: ok=True with warnings on provisional DEC-002 & draft CONTRACT-001; accepted DEC-001 grandfathered
            val_adv = validate_spec(root)
            self.assertTrue(val_adv["ok"], val_adv["errors"])
            warns = val_adv.get("warnings") or []
            self.assertTrue(any("DEC-002" in w and "StdlibFirstMissing" in w for w in warns), warns)
            self.assertTrue(any("CONTRACT-001" in w and "StdlibFirstMissing" in w for w in warns), warns)
            self.assertFalse(any("DEC-001" in w for w in warns), warns)

            # Explicit `stdlib_first_policy: "warn"` aliases advise; `"off"` silences completely
            _scaffold_repo(root, extra_spec_cfg={"pattern_commitment_policy": "enforce", "stdlib_first_policy": "warn"})
            _write(
                root / "spec/capabilities/CAP-001.md",
                cap1.replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]").replace(
                    "contracts: []", "contracts: [spec/contracts/CONTRACT-001.md]"
                ),
            )
            val_warn = validate_spec(root)
            self.assertTrue(val_warn["ok"], val_warn["errors"])
            self.assertTrue(any("StdlibFirstMissing" in w for w in (val_warn.get("warnings") or ())))

            _scaffold_repo(root, extra_spec_cfg={"pattern_commitment_policy": "enforce", "stdlib_first_policy": "off"})
            _write(
                root / "spec/capabilities/CAP-001.md",
                cap1.replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]").replace(
                    "contracts: []", "contracts: [spec/contracts/CONTRACT-001.md]"
                ),
            )
            val_off = validate_spec(root)
            self.assertTrue(val_off["ok"], val_off["errors"])
            self.assertFalse(any("StdlibFirstMissing" in w for w in (val_off.get("warnings") or ())))

            # Enforce mode fails closed on both DEC-002 and CONTRACT-001 while grandfathering accepted DEC-001
            _scaffold_repo(root, extra_spec_cfg={"pattern_commitment_policy": "enforce", "stdlib_first_policy": "enforce"})
            _write(
                root / "spec/capabilities/CAP-001.md",
                cap1.replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]").replace(
                    "contracts: []", "contracts: [spec/contracts/CONTRACT-001.md]"
                ),
            )
            val_enf = validate_spec(root)
            self.assertFalse(val_enf["ok"])
            self.assertTrue(any("DEC-002" in e and "StdlibFirstMissing" in e for e in val_enf["errors"]), val_enf["errors"])
            self.assertTrue(any("CONTRACT-001" in e and "StdlibFirstMissing" in e for e in val_enf["errors"]), val_enf["errors"])
            self.assertFalse(any("DEC-001" in e for e in val_enf["errors"]), val_enf["errors"])

            # Providing `language_feature_or_stdlib` (string on DEC, list on CONTRACT) passes enforce & compiles cleanly
            _write(
                root / "spec/decisions/DEC-002.md",
                (root / "spec/decisions/DEC-002.md").read_text(encoding="utf-8").replace(
                    "rejected_antipattern: unbounded list\n",
                    "rejected_antipattern: unbounded list\n"
                    "language_feature_or_stdlib: collections.deque(maxlen=N) used directly\n",
                ),
            )
            _write(
                root / "spec/contracts/CONTRACT-001.md",
                (root / "spec/contracts/CONTRACT-001.md").read_text(encoding="utf-8").replace(
                    "rejected_antipattern: unbounded queue\n",
                    "rejected_antipattern: unbounded queue\n"
                    "language_feature_or_stdlib: [collections.deque, std::collections::VecDeque]\n",
                ),
            )
            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])
            gdoc = json.loads((root / "spec/spec_graph.json").read_text(encoding="utf-8"))
            decs_by_id = {d["id"]: d for d in gdoc["decisions"]}
            self.assertNotIn("language_feature_or_stdlib", decs_by_id["DEC-001"])
            self.assertEqual(
                decs_by_id["DEC-002"]["language_feature_or_stdlib"],
                "collections.deque(maxlen=N) used directly",
            )

            # Git diff mode (`on_check_diff`) enforces newly added accepted DEC-* without `language_feature_or_stdlib`
            subprocess.run(["git", "-C", str(root), "init", "-q"], check=True, timeout=15.0)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, timeout=15.0)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True, timeout=15.0)
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, timeout=15.0)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "base"], check=True, timeout=15.0)

            _write(
                root / "spec/decisions/DEC-003.md",
                "---\n"
                "id: DEC-003\n"
                "title: Newly Added Accepted Decision\n"
                "status: accepted\n"
                "design_pattern: bounded-queue\n"
                "rejected_antipattern: unbounded list\n"
                "evidence_refs: [issue:3]\n"
                "reopen_triggers: [If bounds change]\n"
                "anti_specs: [Never grow unbounded]\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [3]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nNew.\n\n"
                "## Decision\nUse ring.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never grow unbounded.\n",
            )
            _write(
                root / "spec/capabilities/CAP-001.md",
                (root / "spec/capabilities/CAP-001.md").read_text(encoding="utf-8").replace(
                    "[DEC-001, DEC-002]", "[DEC-001, DEC-002, DEC-003]"
                ),
            )
            _write(
                root / "spec/contracts/CONTRACT-002.md",
                "---\n"
                "id: CONTRACT-002\n"
                "title: Newly Added Active Contract\n"
                "version: 1.0.0\n"
                "status: active\n"
                "producer_node: core_svc\n"
                "consumer_nodes: [core_svc]\n"
                "compatibility: backward_compatible\n"
                "schemas: [spec/schemas/event.schema.json]\n"
                "design_pattern: bounded-queue\n"
                "rejected_antipattern: unbounded queue\n"
                "source_issues: [4]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Interface Surface\nQueue API.\n\n"
                "## Behavioral Guarantees\nBounded.\n",
            )
            diff_viols = SdidPlugin().on_check_diff(
                root,
                load_config(root),
                staged=False,
                base_ref="HEAD",
                resolved_base="HEAD",
                diff_files=["spec/decisions/DEC-003.md", "spec/contracts/CONTRACT-002.md"],
                diff_entries=[("A", "spec/decisions/DEC-003.md"), ("A", "spec/contracts/CONTRACT-002.md")],
            )
            self.assertTrue(any("DEC-003" in v and "StdlibFirstMissing" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("CONTRACT-002" in v and "StdlibFirstMissing" in v for v in diff_viols), diff_viols)

    def test_negative_stdlib_ratchet_frontmatter_and_config_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside_tmp:
            root = Path(tmp)
            outside = Path(outside_tmp)
            _write_json(
                outside / "ext.json",
                {"schema_version": "1.0", "layer1_bypasses": {}, "layer2_clones": {}, "stdlib_reinventions": {}},
            )

            # 1. Invalid stdlib_first_policy fails closed in load_config and programmatically
            _scaffold_repo(root, extra_spec_cfg={"stdlib_first_policy": "invalid_mode"})
            with self.assertRaises(ConfigError):
                load_config(root)
            with self.assertRaises(ValueError):
                resolve_stdlib_first_policy(ProjectConfig(spec=SpecConfig(stdlib_first_policy="bogus")))

            # 2. Invalid `language_feature_or_stdlib` frontmatter fails closed on BOTH DEC-* and CONTRACT-*
            _scaffold_repo(root)
            _write(
                root / "spec/decisions/DEC-001.md",
                (root / "spec/decisions/DEC-001.md").read_text(encoding="utf-8").replace(
                    "status: accepted\n",
                    "status: accepted\nlanguage_feature_or_stdlib: []\n",
                ),
            )
            _write(
                root / "spec/contracts/CONTRACT-001.md",
                "---\n"
                "id: CONTRACT-001\n"
                "title: Bad Contract\n"
                "version: 1.0.0\n"
                "status: draft\n"
                "producer_node: core_svc\n"
                "consumer_nodes: [core_svc]\n"
                "compatibility: backward_compatible\n"
                "schemas: [spec/schemas/event.schema.json]\n"
                "language_feature_or_stdlib: true\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Interface Surface\nAPI.\n\n"
                "## Behavioral Guarantees\nBounded.\n",
            )
            val_bad_fm = validate_spec(root)
            self.assertFalse(val_bad_fm["ok"])
            self.assertTrue(any("DEC-001" in e and "language_feature_or_stdlib" in e for e in val_bad_fm["errors"]), val_bad_fm["errors"])
            self.assertTrue(any("CONTRACT-001" in e and "language_feature_or_stdlib" in e for e in val_bad_fm["errors"]), val_bad_fm["errors"])
            (root / "spec/contracts/CONTRACT-001.md").unlink()

            # 3. Mutually exclusive write+check flag combinations (same & cross-layer) fail closed without mutating disk
            _scaffold_repo(root)
            for combo in (
                ["--write-stdlib-ratchet", "--check-stdlib-ratchet"],
                ["--check-pattern-ratchet", "--write-stdlib-ratchet"],
                ["--write-pattern-ratchet", "--check-stdlib-ratchet"],
            ):
                buf_mx = io.StringIO()
                with contextlib.redirect_stdout(buf_mx):
                    rc_mx = spec_main(["--repo-root", str(root), *combo, "--json"])
                self.assertEqual(rc_mx, 1, (combo, buf_mx.getvalue()))
                self.assertIn("mutually exclusive", buf_mx.getvalue())
            self.assertFalse((root / ".agents/sdid_pattern_ratchet.json").exists())

            # 3b. write_stdlib_ratchet_manifest fails closed on corrupt or unsupported-version existing manifest
            corrupt_path = root / ".agents/corrupt_ratchet.json"
            _write_json(corrupt_path, {"schema_version": "9.9", "layer1_bypasses": {}, "layer2_clones": {}})
            with self.assertRaises(SpecGuardError):
                write_stdlib_ratchet_manifest(corrupt_path, {})
            _write(corrupt_path, "{not valid json\n")
            with self.assertRaises(SpecGuardError):
                write_stdlib_ratchet_manifest(corrupt_path, {})

            # 4. Missing manifest and missing `stdlib_reinventions` section fail closed under `--check-stdlib-ratchet`
            buf_miss = io.StringIO()
            with contextlib.redirect_stdout(buf_miss):
                rc_miss = spec_main(["--repo-root", str(root), "--check-stdlib-ratchet", "--json"])
            self.assertEqual(rc_miss, 1)
            self.assertIn("StdlibRatchetMissing", buf_miss.getvalue())

            _write_json(
                root / ".agents/sdid_pattern_ratchet.json",
                {"schema_version": "1.0", "layer1_bypasses": {}, "layer2_clones": {}},
            )
            buf_nosec = io.StringIO()
            with contextlib.redirect_stdout(buf_nosec):
                rc_nosec = spec_main(["--repo-root", str(root), "--check-stdlib-ratchet", "--json"])
            self.assertEqual(rc_nosec, 1)
            self.assertIn("StdlibRatchetMissing", buf_nosec.getvalue())

            # 5. Corrupt `stdlib_reinventions` caps fail closed upfront
            for bad_section in (
                ["not-a-dict"],
                {"": {"py-manual-float-isclose": 1}},
                {"src/a.py": "not-a-dict"},
                {"src/a.py": {"": 1}},
                {"src/a.py": {"py-manual-float-isclose": -1}},
                {"src/a.py": {"py-manual-float-isclose": True}},
            ):
                b_errs, _ = check_stdlib_ratchet_section(bad_section, {})
                self.assertTrue(any("[PatternRatchetInvalid]" in e for e in b_errs), (bad_section, b_errs))

            # 6. Path-traversal & symlink escape on `--pattern-ratchet-path` fail closed
            buf_esc = io.StringIO()
            with contextlib.redirect_stdout(buf_esc):
                rc_esc = spec_main(
                    ["--repo-root", str(root), "--check-stdlib-ratchet", "--pattern-ratchet-path", "../escape.json", "--json"]
                )
            self.assertEqual(rc_esc, 1)
            self.assertIn("PatternRatchetInvalid", buf_esc.getvalue())

            (root / ".agents/symlink_ratchet.json").symlink_to(outside / "ext.json")
            buf_sym = io.StringIO()
            with contextlib.redirect_stdout(buf_sym):
                rc_sym = spec_main(
                    [
                        "--repo-root",
                        str(root),
                        "--check-stdlib-ratchet",
                        "--pattern-ratchet-path",
                        ".agents/symlink_ratchet.json",
                        "--json",
                    ]
                )
            self.assertEqual(rc_sym, 1)
            self.assertIn("PatternRatchetInvalid", buf_sym.getvalue())

            # 7. Invalid leading-dash base_ref fails closed under enforce
            _scaffold_repo(root, extra_spec_cfg={"stdlib_first_policy": "enforce"})
            cfg_enf = load_config(root)
            errs_ref, _ = audit_stdlib_first_frontmatter(
                root,
                nodes={"n": {"pattern_archetypes": ["bounded-queue"]}},
                caps={},
                decs={},
                governed_contracts={},
                cfg=cfg_enf,
                base_ref="--exec=bad",
            )
            self.assertTrue(any("[StdlibFirstGitError]" in e for e in errs_ref), errs_ref)


if __name__ == "__main__":
    unittest.main()
