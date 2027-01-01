"""Tests for hybrid Python+Rust pattern catalog (#118), pattern commitment (#119), canonical_bases (#120), and duplication ratchet (#121)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_pattern_ratchet import (
    audit_canonical_base_bypasses,
    audit_structural_clones,
    build_pattern_duplication_report,
    check_pattern_ratchet,
)
from sdid._spec_patterns import (
    BUILTIN_PATTERN_CATALOG,
    PATTERN_CARD_ALLOWED_KEYS,
    VALID_PATTERN_CATEGORIES,
    VALID_PATTERN_LANGUAGES,
    VALID_REALIZATION_STATUSES,
    audit_pattern_commitments,
    infer_pattern_language,
    load_pattern_catalog,
    render_patterns_and_bases_context_markdown,
    validate_pattern_card,
)
from sdid._spec_yaml import SpecGuardError
from sdid.config import ConfigError, load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import (
    compile_index,
    main as spec_main,
    query_spec_context,
    render_context_markdown,
    validate_spec,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_json(path: Path, payload: object) -> None:
    _write(path, json.dumps(payload, indent=2) + "\n")


def _scaffold_min_spec_repo(
    root: Path,
    *,
    extra_spec_cfg: dict | None = None,
    nodes: list | None = None,
    canonical_bases: list | None = None,
    scan_dirs: list | None = None,
    strict_src_dirs: list | None = None,
) -> None:
    spec_cfg = {"spec_dir": "spec"}
    if extra_spec_cfg:
        spec_cfg.update(extra_spec_cfg)
    _write_json(
        root / ".agents/rule0.json",
        {
            "schema_version": "1.0",
            "repo_name": "demo_polyglot",
            "rule0": {
                "scan_dirs": scan_dirs or ["src", "rust_core/src", "scripts"],
                "strict_src_dirs": strict_src_dirs or ["src", "rust_core/src"],
            },
            "spec": spec_cfg,
        },
    )
    graph: dict = {
        "schema_version": "1.0",
        "nodes": nodes
        or [
            {
                "id": "py_guard",
                "name": "Python Guard Node",
                "tier": "service",
                "purpose": "Python AST checks and snapshot DTOs.",
                "depends_on": [],
                "forbidden_deps": [],
                "capabilities": ["CAP-001"],
                "module_globs": ["src/**/*.py", "scripts/*.py"],
                "pattern_archetypes": ["ast-guard"],
            },
            {
                "id": "rust_core",
                "name": "Rust Telemetry Core",
                "tier": "core",
                "purpose": "Rust validated snapshots and proc gateway.",
                "depends_on": [],
                "forbidden_deps": [],
                "capabilities": ["CAP-002"],
                "module_globs": ["rust_core/src/**/*.rs"],
                "pattern_archetypes": ["snapshot-dto"],
            },
        ],
    }
    if canonical_bases is not None:
        graph["canonical_bases"] = canonical_bases
    _write_json(root / "spec/architecture/system_graph.json", graph)
    _write_json(
        root / "spec/schemas/sample.schema.json",
        {"title": "Sample", "type": "object", "properties": {"id": {"type": "string"}}},
    )
    _write(
        root / "spec/capabilities/CAP-001.md",
        "---\n"
        "id: CAP-001\n"
        "title: Python Guard Capability\n"
        "status: active\n"
        "owner_node: py_guard\n"
        "tier: service\n"
        "schemas: [spec/schemas/sample.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nPython guard.\n\n"
        "## Fail-Closed Invariants\nFail closed.\n\n"
        "## Abstract Operator Affordances\nCLI.\n",
    )
    _write(
        root / "spec/capabilities/CAP-002.md",
        "---\n"
        "id: CAP-002\n"
        "title: Rust Snapshot Capability\n"
        "status: active\n"
        "owner_node: rust_core\n"
        "tier: core\n"
        "schemas: [spec/schemas/sample.schema.json]\n"
        "decisions: []\n"
        "contracts: []\n"
        "source_issues: [2]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nRust core.\n\n"
        "## Fail-Closed Invariants\nFail closed.\n\n"
        "## Abstract Operator Affordances\nRust API.\n",
    )
    _write(
        root / "spec/decisions/DEC-001.md",
        "---\n"
        "id: DEC-001\n"
        "title: Legacy Accepted Decision\n"
        "status: accepted\n"
        "evidence_refs: [issue:1]\n"
        "reopen_triggers: [If architecture changes]\n"
        "anti_specs: [Never bypass guard]\n"
        "capabilities: [CAP-001]\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Context & Evidence\nLegacy.\n\n"
        "## Decision\nUse guard.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- Never bypass guard.\n",
    )


class TestPatternsBasesAndDuplicationRatchet(unittest.TestCase):
    def test_hybrid_python_and_rust_pattern_triggers_and_repo_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_min_spec_repo(root)
            _write(
                root / "scripts/rule0_repo_checks.py",
                "import ast\n\ndef check(tree):\n    return list(ast.walk(tree))\n",
            )
            _write(
                root / "rust_core/src/telemetry.rs",
                "#[derive(Serialize, Deserialize)]\n"
                "pub struct FrameSnapshot {\n"
                "    pub alt_m: f64,\n"
                "}\n"
                "pub trait BackendPort {\n"
                "    fn send(&self);\n"
                "}\n",
            )
            # Repo-local override for `ast-guard` + brand-new custom pattern
            _write(
                root / "spec/patterns/ast-guard.md",
                "---\n"
                "id: ast-guard\n"
                "title: Custom Repo Choke-Point Guard\n"
                "languages: [python, rust]\n"
                "pattern: Route all /proc reads through safe_proc_read.\n"
                "python_idiom: Call safe_proc_read() and ban raw open().\n"
                "rust_idiom: Use crate::gateway::read_proc_safe().\n"
                "anti_pattern: Hand-rolled 600-line CFG dataflow solver.\n"
                "---\n",
            )

            val = validate_spec(root)
            self.assertTrue(val["ok"], val["errors"])

            # Python target -> receives Python idiom only + custom repo override title
            py_ctx = query_spec_context(root, ["scripts/rule0_repo_checks.py"])
            self.assertTrue(py_ctx["ok"], py_ctx)
            py_pats = {p["id"]: p for p in py_ctx.get("design_patterns") or ()}
            self.assertIn("ast-guard", py_pats)
            self.assertEqual(py_pats["ast-guard"]["title"], "Custom Repo Choke-Point Guard")
            self.assertIn("python_idiom", py_pats["ast-guard"])
            self.assertNotIn("rust_idiom", py_pats["ast-guard"])
            self.assertIn("Design Patterns (Triggered)", render_context_markdown(py_ctx))

            # Rust target -> receives Rust idiom only for both `snapshot-dto` and `multi-backend`
            rs_ctx = query_spec_context(root, ["rust_core/src/telemetry.rs"])
            self.assertTrue(rs_ctx["ok"], rs_ctx)
            rs_pats = {p["id"]: p for p in rs_ctx.get("design_patterns") or ()}
            self.assertIn("snapshot-dto", rs_pats)
            self.assertIn("multi-backend", rs_pats)
            self.assertIn("rust_idiom", rs_pats["snapshot-dto"])
            self.assertNotIn("python_idiom", rs_pats["snapshot-dto"])
            md = render_context_markdown(rs_ctx)
            self.assertIn("TryFrom", md)

    def test_scoped_pattern_commitment_advise_vs_enforce_and_grandfathering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_min_spec_repo(root, extra_spec_cfg={"pattern_commitment_policy": "advise"})
            # Add provisional DEC-002 targeting archetype-tagged py_guard without design_pattern
            _write(
                root / "spec/decisions/DEC-002.md",
                "---\n"
                "id: DEC-002\n"
                "title: New Provisional Guard Design\n"
                "status: provisional\n"
                "evidence_refs: [issue:2]\n"
                "reopen_triggers: [If guard changes]\n"
                "anti_specs: [Never write CFG]\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nNew.\n\n"
                "## Decision\nPending.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never write CFG.\n",
            )
            # Wire DEC-002 into CAP-001
            cap1 = (root / "spec/capabilities/CAP-001.md").read_text(encoding="utf-8")
            _write(root / "spec/capabilities/CAP-001.md", cap1.replace("[DEC-001]", "[DEC-001, DEC-002]"))

            # Advise default: passes ok=True with actionable warning; legacy accepted DEC-001 is grandfathered
            val_adv = validate_spec(root)
            self.assertTrue(val_adv["ok"], val_adv["errors"])
            warns = val_adv.get("warnings") or []
            self.assertTrue(any("DEC-002" in w and "PatternCommitmentMissing" in w for w in warns), warns)
            self.assertFalse(any("DEC-001" in w for w in warns), warns)

            # Enforce mode: fails closed on provisional DEC-002 while still grandfathering accepted DEC-001
            _scaffold_min_spec_repo(root, extra_spec_cfg={"pattern_commitment_policy": "enforce"})
            _write(root / "spec/capabilities/CAP-001.md", cap1.replace("[DEC-001]", "[DEC-001, DEC-002]"))
            val_enf = validate_spec(root)
            self.assertFalse(val_enf["ok"])
            self.assertTrue(any("DEC-002" in e and "PatternCommitmentMissing" in e for e in val_enf["errors"]), val_enf["errors"])
            self.assertFalse(any("DEC-001" in e for e in val_enf["errors"]), val_enf["errors"])

            # Declaring both design_pattern and rejected_antipattern passes enforce cleanly
            _write(
                root / "spec/decisions/DEC-002.md",
                "---\n"
                "id: DEC-002\n"
                "title: New Provisional Guard Design\n"
                "status: provisional\n"
                "design_pattern: ast-guard (Trusted Choke-Point / Gateway)\n"
                "rejected_antipattern: Hand-rolled CFG dataflow verifier\n"
                "evidence_refs: [issue:2]\n"
                "reopen_triggers: [If guard changes]\n"
                "anti_specs: [Never write CFG]\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nNew.\n\n"
                "## Decision\nUse choke-point.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never write CFG.\n",
            )
            val_ok = validate_spec(root)
            self.assertTrue(val_ok["ok"], val_ok["errors"])

    def test_canonical_bases_python_and_rust_injection_and_choke_point_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bases = [
                {
                    "id": "py_proc_gateway",
                    "language": "python",
                    "archetype": "ast-guard",
                    "symbol": "safe_read_proc",
                    "module": "src/gateway.py",
                    "required_for_globs": ["src/collectors/*.py"],
                    "forbidden_raw_calls": ["open"],
                    "enforcement": "enforce",
                    "description": "All /proc reads must go through safe_read_proc.",
                },
                {
                    "id": "rs_proc_gateway",
                    "language": "rust",
                    "archetype": "ast-guard",
                    "symbol": "read_proc_safe",
                    "module": "rust_core/src/gateway.rs",
                    "required_for_globs": ["rust_core/src/collectors/*.rs"],
                    "forbidden_raw_calls": ["std::fs::File::open"],
                    "enforcement": "enforce",
                },
            ]
            _scaffold_min_spec_repo(root, canonical_bases=bases)
            # Gateway modules themselves are exempt from forbidden_raw_calls
            _write(root / "src/gateway.py", "def safe_read_proc(p):\n    return open(p).read()\n")
            _write(
                root / "rust_core/src/gateway.rs",
                "pub fn read_proc_safe(p: &str) { let _ = std::fs::File::open(p); }\n",
            )
            # Bypassing Python collector + bypassing Rust collector
            _write(root / "src/collectors/cpu.py", "def read_cpu():\n    return open('/proc/stat').read()\n")
            _write(
                root / "rust_core/src/collectors/mem.rs",
                "// std::fs::File::open(\"ignored in comment\")\n"
                "pub fn read_mem() {\n"
                "    let _ = std::fs::File::open(\"/proc/meminfo\");\n"
                "}\n",
            )

            # Context injection surfaces canonical_bases before line 1
            ctx_py = query_spec_context(root, ["src/collectors/cpu.py"])
            self.assertTrue(ctx_py["ok"], ctx_py)
            self.assertEqual([b["id"] for b in ctx_py.get("canonical_bases") or ()], ["py_proc_gateway"])
            self.assertIn("Canonical Repo Bases", render_context_markdown(ctx_py))

            cfg = load_config(root)
            bypasses = audit_canonical_base_bypasses(root, bases, cfg)
            kinds = {(b["language"], b["kind"], b["file"]) for b in bypasses}
            self.assertIn(("python", "CanonicalBaseBypass", "src/collectors/cpu.py"), kinds)
            self.assertIn(("python", "ChokePointBypass", "src/collectors/cpu.py"), kinds)
            self.assertIn(("rust", "CanonicalBaseBypass", "rust_core/src/collectors/mem.rs"), kinds)
            self.assertIn(("rust", "ChokePointBypass", "rust_core/src/collectors/mem.rs"), kinds)
            # Comment line 1 in Rust MUST NOT be flagged
            self.assertFalse(any(b["file"].endswith("mem.rs") and b["kind"] == "ChokePointBypass" and b["line"] == 1 for b in bypasses))

            # SdidPlugin.on_check surfaces enforced canonical base violations automatically
            plugin_viols = SdidPlugin().on_check(root, cfg)
            self.assertTrue(any("ChokePointBypass" in v and "cpu.py" in v for v in plugin_viols), plugin_viols)
            self.assertTrue(any("ChokePointBypass" in v and "mem.rs" in v for v in plugin_viols), plugin_viols)

            # Fixing both collectors via canonical gateways clears all bypasses
            _write(root / "src/collectors/cpu.py", "from src.gateway import safe_read_proc\ndef read_cpu():\n    return safe_read_proc('/proc/stat')\n")
            _write(
                root / "rust_core/src/collectors/mem.rs",
                "use crate::gateway::read_proc_safe;\npub fn read_mem() { read_proc_safe(\"/proc/meminfo\"); }\n",
            )
            self.assertEqual(audit_canonical_base_bypasses(root, bases, cfg), [])

    def test_two_layer_python_and_rust_clone_detection_and_one_way_ratchet_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_min_spec_repo(root)
            py_fn_a = (
                "def validate_alpha(values, limit):\n"
                "    acc = 0.0\n"
                "    for v in values:\n"
                "        if isinstance(v, bool):\n"
                "            raise ValueError('bool')\n"
                "        if v < 0.0 or v > limit:\n"
                "            raise ValueError('range')\n"
                "        acc += v\n"
                "    if acc > limit * 2:\n"
                "        return limit\n"
                "    return acc\n"
            )
            py_fn_b = (
                "def validate_beta(samples, cap):\n"
                "    total = 0.0\n"
                "    for s in samples:\n"
                "        if isinstance(s, bool):\n"
                "            raise ValueError('bad')\n"
                "        if s < 0.0 or s > cap:\n"
                "            raise ValueError('oob')\n"
                "        total += s\n"
                "    if total > cap * 2:\n"
                "        return cap\n"
                "    return total\n"
            )
            rs_fn_a = (
                "pub fn check_alpha(vals: &[f64], cap: f64) -> Result<f64, &'static str> {\n"
                "    let mut acc = 0.0;\n"
                "    for v in vals {\n"
                "        if !v.is_finite() {\n"
                "            return Err(\"nan\");\n"
                "        }\n"
                "        if *v < 0.0 || *v > cap {\n"
                "            return Err(\"range\");\n"
                "        }\n"
                "        acc += *v;\n"
                "    }\n"
                "    if acc > cap {\n"
                "        return Ok(cap);\n"
                "    }\n"
                "    Ok(acc)\n"
                "}\n"
            )
            rs_fn_b = (
                "pub fn check_beta(xs: &[f64], max_v: f64) -> Result<f64, &'static str> {\n"
                "    // Different comment and variable names, identical structure\n"
                "    let mut sum = 0.0;\n"
                "    for x in xs {\n"
                "        if !x.is_finite() {\n"
                "            return Err(\"non_finite\");\n"
                "        }\n"
                "        if *x < 0.0 || *x > max_v {\n"
                "            return Err(\"bounds\");\n"
                "        }\n"
                "        sum += *x;\n"
                "    }\n"
                "    if sum > max_v {\n"
                "        return Ok(max_v);\n"
                "    }\n"
                "    Ok(sum)\n"
                "}\n"
            )
            _write(root / "src/a.py", py_fn_a)
            _write(root / "src/b.py", py_fn_b)
            _write(root / "rust_core/src/a.rs", rs_fn_a)
            _write(root / "rust_core/src/b.rs", rs_fn_b)

            cfg = load_config(root)
            clones = audit_structural_clones(root, cfg)
            langs = {c["language"] for c in clones}
            self.assertEqual(langs, {"python", "rust"}, clones)

            # Write ratchet via CLI and verify check passes at baseline
            buf_w = io.StringIO()
            with contextlib.redirect_stdout(buf_w):
                rc_w = spec_main(["--repo-root", str(root), "--audit-pattern-duplication", "--write-pattern-ratchet", "--json"])
            self.assertEqual(rc_w, 0, buf_w.getvalue())
            ratchet_file = root / ".agents/sdid_pattern_ratchet.json"
            self.assertTrue(ratchet_file.is_file())

            buf_c = io.StringIO()
            with contextlib.redirect_stdout(buf_c):
                rc_c = spec_main(["--repo-root", str(root), "--check-pattern-ratchet", "--json"])
            self.assertEqual(rc_c, 0, buf_c.getvalue())

            # Adding a 3rd duplicate file fails closed ([PatternRatchetRegression])
            _write(root / "src/c.py", py_fn_b.replace("validate_beta", "validate_gamma"))
            buf_fail = io.StringIO()
            with contextlib.redirect_stdout(buf_fail):
                rc_fail = spec_main(["--repo-root", str(root), "--check-pattern-ratchet", "--json"])
            self.assertEqual(rc_fail, 1)
            fail_doc = json.loads(buf_fail.getvalue())
            self.assertTrue(
                any("PatternRatchetRegression" in e for e in fail_doc["pattern_duplication"]["errors"]),
                fail_doc,
            )

            # Removing both src/c.py and src/b.py shrinks Python clones to 0 -> passes with burn-down notice
            (root / "src/c.py").unlink()
            (root / "src/b.py").unlink()
            report_after = build_pattern_duplication_report(root, [], cfg)
            r_errs, r_notices = check_pattern_ratchet(ratchet_file, report_after)
            self.assertEqual(r_errs, [])
            self.assertTrue(any("Burn-down complete" in n for n in r_notices), r_notices)

    def test_negative_invalid_patterns_bases_and_config_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_min_spec_repo(
                root,
                canonical_bases=[
                    {
                        "id": "bad_base",
                        "language": "go",
                        "archetype": "ast-guard",
                        "symbol": "X",
                        "module": "../escape.go",
                    }
                ],
            )
            _write(root / "spec/patterns/broken.md", "---\nid: bad\n---\n")
            val = validate_spec(root)
            self.assertFalse(val["ok"])
            self.assertTrue(any("[CanonicalBases]" in e for e in val["errors"]), val["errors"])
            self.assertTrue(any("[Patterns]" in e for e in val["errors"]), val["errors"])

            # Invalid pattern_commitment_policy fails closed in load_config
            _scaffold_min_spec_repo(root, extra_spec_cfg={"pattern_commitment_policy": "invalid_mode"})
            with self.assertRaises(ConfigError):
                load_config(root)

            # Missing ratchet manifest fails closed
            errs, _ = check_pattern_ratchet(root / ".agents/missing_ratchet.json", {"ratchet_snapshot": {}})
            self.assertTrue(any("[PatternRatchetMissing]" in e for e in errs), errs)

            # Corrupt/stale ratchet entries (bool-as-int, non-list files, negative caps) fail closed
            bad_ratchet = root / ".agents/bad_ratchet.json"
            for bad_payload in (
                {"schema_version": "1.0", "layer1_bypasses": {"src/old.py": True}, "layer2_clones": {}},
                {"schema_version": "1.0", "layer1_bypasses": {"src/old.py": -1}, "layer2_clones": {}},
                {
                    "schema_version": "1.0",
                    "layer1_bypasses": {},
                    "layer2_clones": {"py:deadbeef": {"count": 2, "files": "src/a.py"}},
                },
                {
                    "schema_version": "1.0",
                    "layer1_bypasses": {},
                    "layer2_clones": {"py:deadbeef": {"count": True, "files": ["src/a.py"]}},
                },
            ):
                _write_json(bad_ratchet, bad_payload)
                b_errs, _ = check_pattern_ratchet(bad_ratchet, {"ratchet_snapshot": {"layer1_bypasses": {}, "layer2_clones": {}}})
                self.assertTrue(any("[PatternRatchetInvalid]" in e for e in b_errs), (bad_payload, b_errs))

            # Path-traversal on --pattern-ratchet-path fails closed via CLI with structured JSON
            _scaffold_min_spec_repo(root)
            buf_esc = io.StringIO()
            with contextlib.redirect_stdout(buf_esc):
                rc_esc = spec_main(
                    ["--repo-root", str(root), "--check-pattern-ratchet", "--pattern-ratchet-path", "../escape.json", "--json"]
                )
            self.assertEqual(rc_esc, 1)
            esc_doc = json.loads(buf_esc.getvalue())
            self.assertFalse(esc_doc["ok"])
            self.assertTrue(any("[PatternRatchetInvalid]" in e for e in esc_doc["pattern_duplication"]["errors"]), esc_doc)

    def test_hardened_rust_cfg_test_arrays_global_paths_rule0_ok_contracts_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside_tmp:
            root = Path(tmp)
            outside = Path(outside_tmp)
            _write(outside / "secret.py", "import ast\n")
            _write_json(outside / "ext_ratchet.json", {"schema_version": "1.0", "layer1_bypasses": {}, "layer2_clones": {}})

            bases = [
                {
                    "id": "py_gw",
                    "language": "python",
                    "archetype": "ast-guard",
                    "symbol": "safe_open",
                    "module": "src/gw.py",
                    "required_for_globs": ["src/workers/*.py"],
                    "forbidden_raw_calls": ["open"],
                    "enforcement": "enforce",
                },
                {
                    "id": "rs_gw",
                    "language": "rust",
                    "archetype": "ast-guard",
                    "symbol": "read_safe",
                    "module": "rust_core/src/gw.rs",
                    "required_for_globs": ["rust_core/src/workers/*.rs"],
                    "forbidden_raw_calls": ["std::fs::File::open"],
                    "enforcement": "enforce",
                },
            ]
            # Nodes without pattern_archetypes, but a CONTRACT-* declares its own pattern_archetypes
            _scaffold_min_spec_repo(
                root,
                extra_spec_cfg={"pattern_commitment_policy": "enforce"},
                nodes=[
                    {
                        "id": "py_guard",
                        "name": "Python Guard",
                        "tier": "service",
                        "purpose": "Python workers.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/**/*.py"],
                    },
                    {
                        "id": "rust_core",
                        "name": "Rust Core",
                        "tier": "core",
                        "purpose": "Rust workers.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-002"],
                        "module_globs": ["rust_core/src/**/*.rs"],
                    },
                ],
                canonical_bases=bases,
            )
            # Contract-level pattern_archetypes must be checked even when nodes have none
            _write(
                root / "spec/contracts/CONTRACT-001-io.md",
                "---\n"
                "id: CONTRACT-001-io\n"
                "title: IO Gateway Contract\n"
                "version: 1.0.0\n"
                "status: draft\n"
                "producer_node: py_guard\n"
                "consumer_nodes: [rust_core]\n"
                "schemas: [spec/schemas/sample.schema.json]\n"
                "compatibility: backward_compatible\n"
                "pattern_archetypes: [ast-guard]\n"
                "---\n\n"
                "## Behavioral Invariants\nFail closed.\n",
            )
            val_c = validate_spec(root)
            self.assertFalse(val_c["ok"])
            self.assertTrue(
                any("CONTRACT-001-io" in e and "PatternCommitmentMissing" in e for e in val_c["errors"]),
                val_c["errors"],
            )

            # Rust: mid-file #[cfg(test)] block must NOT blind clones below it, must NOT cause false-positive
            # Layer 1 bypasses inside tests, must catch `::std::fs::File::open(...)`, and must parse `[u8; 64]` params.
            rs_worker_a = (
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn helper() {\n"
                "        let _ = std::fs::File::open(\"/tmp/t\");\n"
                "        let _ = read_safe(\"/tmp/t\");\n"
                "    }\n"
                "}\n"
                "pub fn parse_a(buf: &[u8; 64], limit: usize) -> Result<usize, &'static str> {\n"
                "    let mut acc = 0usize;\n"
                "    for b in buf.iter() {\n"
                "        if *b == 0 {\n"
                "            return Err(\"zero\");\n"
                "        }\n"
                "        if acc > limit {\n"
                "            return Err(\"cap\");\n"
                "        }\n"
                "        acc += *b as usize;\n"
                "    }\n"
                "    let _ = ::std::fs::File::open(\"/proc/cpuinfo\");\n"
                "    Ok(acc)\n"
                "}\n"
            )
            rs_worker_b = (
                "use crate::gw::read_safe;\n"
                "pub fn parse_b(raw: &[u8; 64], cap: usize) -> Result<usize, &'static str> {\n"
                "    let mut total = 0usize;\n"
                "    for byte in raw.iter() {\n"
                "        if *byte == 0 {\n"
                "            return Err(\"z\");\n"
                "        }\n"
                "        if total > cap {\n"
                "            return Err(\"c\");\n"
                "        }\n"
                "        total += *byte as usize;\n"
                "    }\n"
                "    let _ = read_safe(\"/proc/cpuinfo\");\n"
                "    let _ = ::std::fs::File::open(\"/proc/ok\"); // rule0-ok: audited probe\n"
                "    Ok(total)\n"
                "}\n"
            )
            _write(root / "rust_core/src/workers/a.rs", rs_worker_a)
            _write(root / "rust_core/src/workers/b.rs", rs_worker_b)
            # Python bare `# rule0-ok:` (no reason) MUST still fail; justified `# rule0-ok: reason` exempts
            _write(
                root / "src/workers/p.py",
                "from src.gw import safe_open\n"
                "def f():\n"
                "    open('/a')  # rule0-ok:\n"
                "    open('/b')  # rule0-ok: intentional legacy shim\n"
                "    return safe_open('/c')\n",
            )

            cfg = load_config(root)
            bypasses = audit_canonical_base_bypasses(root, bases, cfg)
            # a.rs: read_safe only inside #[cfg(test)] -> CanonicalBaseBypass; ::std::fs::File::open on prod line -> ChokePointBypass (NOT test line 4!)
            a_hits = [b for b in bypasses if b["file"] == "rust_core/src/workers/a.rs"]
            self.assertEqual({h["kind"] for h in a_hits}, {"CanonicalBaseBypass", "ChokePointBypass"}, a_hits)
            self.assertTrue(all(h["line"] != 4 for h in a_hits if h["kind"] == "ChokePointBypass"), a_hits)
            # b.rs: justified `// rule0-ok: audited probe` exempts cleanly
            self.assertEqual([b for b in bypasses if b["file"] == "rust_core/src/workers/b.rs"], [])
            # p.py: bare `# rule0-ok:` on line 3 still flagged, justified line 4 exempt
            p_hits = [b for b in bypasses if b["file"] == "src/workers/p.py"]
            self.assertEqual([h["line"] for h in p_hits], [3], p_hits)

            # Layer 2 catches Rust `[u8; 64]` clones AFTER mid-file `#[cfg(test)]` block!
            # (Note: b.rs has extra lines so make a matching clone with `[u8; 64]` in c.rs)
            _write(root / "rust_core/src/workers/c.rs", rs_worker_a.replace("parse_a", "parse_c"))
            clones = audit_structural_clones(root, cfg)
            self.assertTrue(any(c["language"] == "rust" and "rust_core/src/workers/a.rs" in c["files"] for c in clones), clones)

            # Symlink escape on pattern_ratchet_path fails closed inside SdidPlugin.on_check
            (root / ".agents/link_ratchet.json").symlink_to(outside / "ext_ratchet.json")
            _scaffold_min_spec_repo(
                root,
                extra_spec_cfg={"pattern_ratchet_path": ".agents/link_ratchet.json"},
                canonical_bases=bases,
            )
            plugin_viols = SdidPlugin().on_check(root, load_config(root))
            self.assertTrue(any("[PatternRatchetInvalid]" in v for v in plugin_viols), plugin_viols)

            # Invalid base_ref (leading dash) fails closed in audit_pattern_commitments
            errs_ref, _ = audit_pattern_commitments(
                root,
                nodes={"py_guard": {"pattern_archetypes": ["ast-guard"]}},
                caps={},
                decs={},
                governed_contracts={},
                cfg=load_config(root),
                base_ref="--option-injection",
            )
            # With default advise, surfaces warning; verify enforce returns error
            _scaffold_min_spec_repo(root, extra_spec_cfg={"pattern_commitment_policy": "enforce"})
            errs_ref2, _ = audit_pattern_commitments(
                root,
                nodes={"py_guard": {"pattern_archetypes": ["ast-guard"]}},
                caps={},
                decs={},
                governed_contracts={},
                cfg=load_config(root),
                base_ref="--option-injection",
            )
            self.assertTrue(any("[PatternCommitmentGitError]" in e for e in errs_ref2), errs_ref2)

            # Git base_ref correctly checks newly added CONTRACT-* by file path (not contract ID)
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15.0)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True, capture_output=True, timeout=15.0)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True, capture_output=True, timeout=15.0)
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True, timeout=15.0)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True, timeout=15.0)
            _write(
                root / "spec/contracts/CONTRACT-002-new.md",
                "---\n"
                "id: CONTRACT-002-new\n"
                "title: New Active Contract\n"
                "version: 1.0.0\n"
                "status: active\n"
                "producer_node: py_guard\n"
                "consumer_nodes: [rust_core]\n"
                "schemas: [spec/schemas/sample.schema.json]\n"
                "compatibility: backward_compatible\n"
                "pattern_archetypes: [ast-guard]\n"
                "---\n\n"
                "## Behavioral Invariants\nFail closed.\n",
            )
            val_new = validate_spec(root)
            c_errs, _ = audit_pattern_commitments(
                root,
                nodes=val_new["nodes"],
                caps=val_new["capabilities"],
                decs=val_new["decisions"],
                governed_contracts=val_new.get("governed_contracts") or {},
                cfg=load_config(root),
                base_ref="HEAD",
            )
            self.assertTrue(any("CONTRACT-002-new" in e and "PatternCommitmentMissing" in e for e in c_errs), c_errs)

    def test_prerelease_hardening_rust_use_import_unknown_archetypes_cli_warnings_and_mutex_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bases = [
                {
                    "id": "rs_io",
                    "language": "rust",
                    "archetype": "ast-guard",
                    "symbol": "safe_open",
                    "module": "rust_core/src/gw.rs",
                    "required_for_globs": ["rust_core/src/app/*.rs"],
                    "forbidden_raw_calls": ["std::fs::File::open"],
                    "enforcement": "enforce",
                }
            ]
            _scaffold_min_spec_repo(root, canonical_bases=bases)
            # Idiomatic Rust `use std::fs::File; File::open(...)` MUST be caught by `std::fs::File::open`
            _write(
                root / "rust_core/src/app/use_import.rs",
                "use std::fs::File;\nuse crate::gw::safe_open;\npub fn f() { let _ = File::open(\"/proc/a\"); safe_open(); }\n",
            )
            cfg = load_config(root)
            hits = audit_canonical_base_bypasses(root, bases, cfg)
            self.assertEqual(len(hits), 1, hits)
            self.assertEqual(hits[0]["kind"], "ChokePointBypass")

            # `canonical_bases` compiles into `spec_graph.json` when present
            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])
            gdoc = json.loads((root / "spec/spec_graph.json").read_text(encoding="utf-8"))
            self.assertEqual([b["id"] for b in gdoc.get("canonical_bases") or ()], ["rs_io"])

            # `--write-pattern-ratchet` + `--check-pattern-ratchet` together fails closed
            buf_mx = io.StringIO()
            with contextlib.redirect_stdout(buf_mx):
                rc_mx = spec_main(["--repo-root", str(root), "--write-pattern-ratchet", "--check-pattern-ratchet", "--json"])
            self.assertEqual(rc_mx, 1)
            self.assertIn("mutually exclusive", buf_mx.getvalue())

            # Unknown `pattern_archetypes` typo fails closed in `validate_spec`
            _scaffold_min_spec_repo(
                root,
                nodes=[
                    {
                        "id": "py_guard",
                        "name": "G",
                        "tier": "service",
                        "purpose": "G",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/*.py"],
                        "pattern_archetypes": ["ast_guard_typo"],
                    }
                ],
            )
            (root / "spec/capabilities/CAP-002.md").unlink()
            val_typo = validate_spec(root)
            self.assertFalse(val_typo["ok"])
            self.assertTrue(any("ast_guard_typo" in e for e in val_typo["errors"]), val_typo["errors"])

    def test_classic_repo_compiled_index_omits_optional_pattern_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_min_spec_repo(
                root,
                nodes=[
                    {
                        "id": "core",
                        "name": "Core",
                        "tier": "core",
                        "purpose": "Classic node.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/*.py"],
                    }
                ],
            )
            (root / "spec/capabilities/CAP-002.md").unlink()
            cap1 = (root / "spec/capabilities/CAP-001.md").read_text(encoding="utf-8")
            _write(root / "spec/capabilities/CAP-001.md", cap1.replace("owner_node: py_guard", "owner_node: core"))

            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])
            graph_doc = json.loads((root / "spec/spec_graph.json").read_text(encoding="utf-8"))
            self.assertNotIn("canonical_bases", graph_doc)
            core_node = next(n for n in graph_doc["nodes"] if n["id"] == "core")
            self.assertNotIn("pattern_archetypes", core_node)

    def test_builtin_catalog_two_tier_schema_and_all_five_languages(self) -> None:
        self.assertEqual(
            VALID_PATTERN_LANGUAGES,
            frozenset({"python", "rust", "typescript", "cpp", "gdscript"}),
        )
        self.assertEqual(
            VALID_PATTERN_CATEGORIES,
            frozenset({"creational", "structural", "behavioral", "concurrency", "resilience", "safety-systems"}),
        )
        self.assertEqual(
            VALID_REALIZATION_STATUSES,
            frozenset({"native_feature", "stdlib", "idiom", "pattern_needed", "anti_pattern"}),
        )
        for key in (
            "category",
            "intent",
            "problem_force",
            "invariant_contract",
            "structural_smells",
            "when_not_to_use",
            "provenance",
            "realizations",
        ):
            self.assertIn(key, PATTERN_CARD_ALLOWED_KEYS)

        self.assertGreaterEqual(len(BUILTIN_PATTERN_CATALOG), 27)
        for pid, card in BUILTIN_PATTERN_CATALOG.items():
            validated = validate_pattern_card(card, source=f"builtin:{pid}", allow_source_meta=True)
            self.assertEqual(validated["id"], pid)
            self.assertIn(validated["category"], VALID_PATTERN_CATEGORIES)
            self.assertTrue(validated["problem_force"])
            self.assertTrue(validated["invariant_contract"])
            self.assertTrue(validated["structural_smells"])
            self.assertTrue(validated["when_not_to_use"])
            self.assertEqual(validated["provenance"]["license"], "Apache-2.0")
            # Legacy v0.18.0 idioms preserved on all 8 built-in cards
            self.assertTrue(validated["python_idiom"])
            self.assertTrue(validated["rust_idiom"])
            # Tier B realizations cover all 5 canonical languages
            reals = validated["realizations"]
            self.assertEqual(set(reals.keys()), VALID_PATTERN_LANGUAGES)
            for lang, entry in reals.items():
                self.assertIn(entry["status"], VALID_REALIZATION_STATUSES, (pid, lang))
                self.assertTrue(entry["guidance"], (pid, lang))
                self.assertIsInstance(entry.get("stdlib_primitives"), list)
                self.assertTrue(entry["stdlib_primitives"], (pid, lang))

        # Language extension inference covers all 5 languages and returns None for unknown extensions
        self.assertEqual(infer_pattern_language("src/a.py"), "python")
        self.assertEqual(infer_pattern_language("src/a.pyi"), "python")
        self.assertEqual(infer_pattern_language("core/src/a.rs"), "rust")
        self.assertEqual(infer_pattern_language("web/src/a.ts"), "typescript")
        self.assertEqual(infer_pattern_language("web/src/a.tsx"), "typescript")
        self.assertEqual(infer_pattern_language("engine/a.cpp"), "cpp")
        self.assertEqual(infer_pattern_language("engine/a.hpp"), "cpp")
        self.assertEqual(infer_pattern_language("engine/a.h"), "cpp")
        self.assertEqual(infer_pattern_language("scenes/a.gd"), "gdscript")
        self.assertIsNone(infer_pattern_language("README.md"))

        # Deep-copy isolation: mutating loaded catalog does not pollute BUILTIN_PATTERN_CATALOG
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            errs: list[str] = []
            loaded = load_pattern_catalog(root / "spec", root, "spec", errs)
            self.assertEqual(errs, [])
            loaded["ast-guard"]["realizations"]["python"]["status"] = "anti_pattern"
            self.assertEqual(BUILTIN_PATTERN_CATALOG["ast-guard"]["realizations"]["python"]["status"], "idiom")

    def test_two_tier_custom_cards_five_languages_all_statuses_and_context_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nodes = [
                {
                    "id": "polyglot_svc",
                    "name": "Polyglot Service",
                    "tier": "service",
                    "purpose": "Exercises all 5 pattern languages.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-001"],
                    "module_globs": [
                        "src/**/*.py",
                        "rust_core/**/*.rs",
                        "web/**/*.ts",
                        "cpp_core/**/*.cpp",
                        "scripts_gd/**/*.gd",
                    ],
                    "pattern_archetypes": ["global-singleton", "legacy-card", "snapshot-dto"],
                }
            ]
            _scaffold_min_spec_repo(root, nodes=nodes)
            (root / "spec/capabilities/CAP-002.md").unlink()
            cap1 = (root / "spec/capabilities/CAP-001.md").read_text(encoding="utf-8")
            _write(root / "spec/capabilities/CAP-001.md", cap1.replace("owner_node: py_guard", "owner_node: polyglot_svc"))

            # Two-tier custom card exercising `intent` alias, provenance, all 5 languages, and all 5 statuses
            _write(
                root / "spec/patterns/global-singleton.md",
                "---\n"
                "id: global-singleton\n"
                "title: Explicit Dependency Injection Over Global Singleton\n"
                "category: creational\n"
                "intent: Pass shared dependencies explicitly at construction time instead of mutable process-global state.\n"
                "problem_force: Mutable global singletons hide coupling and leak state across concurrent tests.\n"
                "invariant_contract: Shared collaborators are injected via explicit constructor/context arguments.\n"
                "structural_smells:\n"
                "  - mutable-global-singleton\n"
                "  - hidden-service-locator\n"
                "when_not_to_use: Read-only immutable compile-time constants or process-wide logging sinks.\n"
                "provenance:\n"
                "  license: Apache-2.0\n"
                "  sources:\n"
                "    - Clean-room engineering taxonomy\n"
                "anti_pattern: Hidden mutable class-level `_instance` singletons mutated lazily across modules.\n"
                "realizations:\n"
                "  python:\n"
                "    status: anti_pattern\n"
                "    guidance: Prefer module-level immutable constants or explicit constructor injection over metaclass singletons.\n"
                "    stdlib_primitives: []\n"
                "    linter_rules: [PLW0603]\n"
                "  rust:\n"
                "    status: stdlib\n"
                "    guidance: Prefer explicit `&Context` borrowing; if truly immutable process-wide init is needed, use `std::sync::OnceLock`.\n"
                "    stdlib_primitives:\n"
                "      - std::sync::OnceLock\n"
                "      - std::sync::LazyLock\n"
                "    linter_rules: [clippy::mut_mut]\n"
                "  typescript:\n"
                "    status: native_feature\n"
                "    idiom: Use ES module factory functions passing dependencies explicitly instead of global `window` state.\n"
                "    stdlib_primitives: [ES modules]\n"
                "  cpp:\n"
                "    status: idiom\n"
                "    guidance: Pass references/pointers via constructor injection; avoid Meyer's mutable global singletons across translation units.\n"
                "    stdlib_primitives: [std::reference_wrapper]\n"
                "    linter_rules: [cppcoreguidelines-avoid-non-const-global-variables]\n"
                "  gdscript:\n"
                "    status: pattern_needed\n"
                "    guidance: Inject scene dependencies via exported properties or init methods rather than mutable global autoload bags.\n"
                "    stdlib_primitives: [Node]\n"
                "---\n",
            )
            # Legacy v0.18.0 custom card without any Tier A/B keys remains 100% valid
            _write(
                root / "spec/patterns/legacy-card.md",
                "---\n"
                "id: legacy-card\n"
                "title: Legacy v0.18 Pattern Card\n"
                "pattern: Keep legacy card behavior intact.\n"
                "python_idiom: Use plain Python functions.\n"
                "rust_idiom: Use plain Rust functions.\n"
                "anti_pattern: Unnecessary abstraction layers.\n"
                "---\n",
            )
            # Partial built-in override updating only Python realization keeps other 4 languages
            _write(
                root / "spec/patterns/snapshot-dto.md",
                "---\n"
                "id: snapshot-dto\n"
                "title: Project Snapshot DTO\n"
                "pattern: Immutable validated snapshot.\n"
                "anti_pattern: Mutable dict snapshots.\n"
                "realizations:\n"
                "  python:\n"
                "    status: stdlib\n"
                "    guidance: Use frozen dataclass with finite float checks.\n"
                "    stdlib_primitives: [dataclasses.dataclass, math.isfinite]\n"
                "---\n",
            )

            _write(root / "src/app.py", "x = 1\n")
            _write(root / "rust_core/app.rs", "pub fn f() {}\n")
            _write(root / "web/app.ts", "export const x = 1;\n")
            _write(root / "cpp_core/app.cpp", "int f() { return 1; }\n")
            _write(root / "scripts_gd/app.gd", "extends Node\n")

            val = validate_spec(root)
            self.assertTrue(val["ok"], val["errors"])

            # Verify each of the 5 languages gets filtered to ONLY its own realization in --context-for
            lang_targets = [
                ("src/app.py", "python", "anti_pattern", "Python"),
                ("rust_core/app.rs", "rust", "stdlib", "Rust"),
                ("web/app.ts", "typescript", "native_feature", "TypeScript"),
                ("cpp_core/app.cpp", "cpp", "idiom", "C++"),
                ("scripts_gd/app.gd", "gdscript", "pattern_needed", "GDScript"),
            ]
            for rel_path, expected_lang, expected_status, display_name in lang_targets:
                ctx = query_spec_context(root, [rel_path])
                self.assertTrue(ctx["ok"], (rel_path, ctx))
                pats = {p["id"]: p for p in ctx.get("design_patterns") or ()}
                self.assertIn("global-singleton", pats, rel_path)
                gs = pats["global-singleton"]
                self.assertEqual(gs["category"], "creational")
                self.assertIn("mutable-global-singleton", gs["structural_smells"])
                self.assertEqual(list(gs["realizations"].keys()), [expected_lang])
                self.assertEqual(gs["realizations"][expected_lang]["status"], expected_status)
                self.assertTrue(gs["realizations"][expected_lang]["guidance"])

                # Built-in partial override retained all 5 languages while updating python guidance
                self.assertIn("snapshot-dto", pats, rel_path)
                self.assertEqual(list(pats["snapshot-dto"]["realizations"].keys()), [expected_lang])
                if expected_lang == "python":
                    self.assertEqual(
                        pats["snapshot-dto"]["realizations"]["python"]["guidance"],
                        "Use frozen dataclass with finite float checks.",
                    )
                    self.assertEqual(
                        pats["snapshot-dto"]["python_idiom"],
                        "Use frozen dataclass with finite float checks.",
                    )
                    # Legacy card only matches python/rust default languages
                    self.assertIn("legacy-card", pats)
                    self.assertNotIn("realizations", pats["legacy-card"])
                elif expected_lang == "rust":
                    self.assertIn("legacy-card", pats)
                else:
                    self.assertNotIn("legacy-card", pats)

                md = render_context_markdown(ctx)
                self.assertIn("[creational]", md)
                self.assertIn("**Invariant:**", md)
                self.assertIn("**Problem Force:**", md)
                self.assertIn("**When Not To Use:**", md)
                self.assertIn(f"**{display_name}** (`{expected_status}`):", md)
                if expected_lang == "rust":
                    self.assertIn("`std::sync::OnceLock`", md)
                if expected_lang == "python":
                    self.assertIn("**Python:** Use plain Python functions.", md)

            # Compact trimming pins Invariant and Anti-Pattern while omitting verbose realization prose
            ctx_ts = query_spec_context(root, ["web/app.ts"])
            trimmed = "\n".join(render_patterns_and_bases_context_markdown(ctx_ts, trim_non_invariants=True))
            self.assertIn("**Invariant:**", trimmed)
            self.assertIn("**Anti-Pattern:**", trimmed)
            self.assertNotIn("**Problem Force:**", trimmed)
            self.assertNotIn("**TypeScript**", trimmed)

            # Mixed card (realizations for python + legacy rust_idiom) renders both in Markdown
            mixed_md = "\n".join(
                render_patterns_and_bases_context_markdown(
                    {
                        "design_patterns": [
                            {
                                "id": "mixed-card",
                                "title": "Mixed Realization + Legacy Idiom",
                                "pattern": "Combine both cleanly.",
                                "anti_pattern": "Drop legacy idiom.",
                                "triggered_by": ["node_tag:polyglot_svc"],
                                "realizations": {
                                    "python": {"status": "stdlib", "guidance": "Use stdlib."},
                                },
                                "rust_idiom": "Use TryFrom in Rust.",
                            }
                        ]
                    }
                )
            )
            self.assertIn("**Python** (`stdlib`): Use stdlib.", mixed_md)
            self.assertIn("**Rust:** Use TryFrom in Rust.", mixed_md)

            # End-to-end CLI check on TypeScript target (JSON + Markdown)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = spec_main(["--repo-root", str(root), "--context-for", "web/app.ts", "--json"])
            self.assertEqual(rc, 0, buf.getvalue())
            cli_doc = json.loads(buf.getvalue())
            cli_gs = next(p for p in cli_doc["context_for"]["design_patterns"] if p["id"] == "global-singleton")
            self.assertEqual(list(cli_gs["realizations"].keys()), ["typescript"])

            buf_md = io.StringIO()
            with contextlib.redirect_stdout(buf_md):
                rc_md = spec_main(["--repo-root", str(root), "--context-for", "web/app.ts"])
            self.assertEqual(rc_md, 0, buf_md.getvalue())
            self.assertIn("**TypeScript** (`native_feature`):", buf_md.getvalue())
            self.assertIn("`ES modules`", buf_md.getvalue())

    def test_negative_two_tier_pattern_card_validation_fails_closed(self) -> None:
        base_card = {
            "id": "sample-pat",
            "title": "Sample Pattern",
            "pattern": "Do the right thing.",
            "anti_pattern": "Do the wrong thing.",
        }

        # Direct validate_pattern_card fail-closed matrix
        bad_cards = [
            ({**base_card, "category": "unknown-cat"}, "invalid category"),
            ({**base_card, "category": True}, "category"),
            ({**base_card, "problem_force": ""}, "problem_force"),
            ({**base_card, "invariant_contract": 123}, "invariant_contract"),
            ({**base_card, "when_not_to_use": False}, "when_not_to_use"),
            ({**base_card, "structural_smells": "not-a-list"}, "structural_smells"),
            ({**base_card, "structural_smells": [True]}, "structural_smells"),
            ({**base_card, "structural_smells": [""]}, "structural_smells"),
            ({**base_card, "provenance": {}}, "provenance"),
            ({**base_card, "provenance": {"unknown": "x"}}, "unknown keys"),
            ({**base_card, "provenance": {"sources": []}}, "provenance.sources"),
            ({**base_card, "provenance": {"license": True}}, "provenance.license"),
            ({**base_card, "realizations": {}}, "non-empty language mapping"),
            ({**base_card, "realizations": ["python"]}, "non-empty language mapping"),
            (
                {**base_card, "realizations": {"go": {"status": "idiom", "guidance": "Use channels."}}},
                "invalid realization language",
            ),
            (
                {**base_card, "realizations": {"python": {"status": "magic", "guidance": "Nope."}}},
                "invalid realization status",
            ),
            (
                {**base_card, "realizations": {"python": {"status": True, "guidance": "Nope."}}},
                "realizations.python.status",
            ),
            (
                {**base_card, "realizations": {"python": {"guidance": "Missing status."}}},
                "missing required key 'status'",
            ),
            (
                {**base_card, "realizations": {"python": {"status": "idiom"}}},
                "guidance",
            ),
            (
                {**base_card, "realizations": {"python": {"status": "idiom", "guidance": "   "}}},
                "realizations.python.guidance",
            ),
            (
                {
                    **base_card,
                    "realizations": {
                        "python": {"status": "stdlib", "guidance": "Ok.", "stdlib_primitives": "math.isfinite"}
                    },
                },
                "stdlib_primitives",
            ),
            (
                {
                    **base_card,
                    "realizations": {
                        "python": {"status": "stdlib", "guidance": "Ok.", "stdlib_primitives": [123]}
                    },
                },
                "stdlib_primitives",
            ),
            (
                {
                    **base_card,
                    "realizations": {
                        "python": {"status": "stdlib", "guidance": "Ok.", "stdlib_primitives": [True]}
                    },
                },
                "stdlib_primitives",
            ),
            (
                {
                    **base_card,
                    "realizations": {
                        "python": {"status": "stdlib", "guidance": "Ok.", "stdlib_primitives": [""]}
                    },
                },
                "stdlib_primitives",
            ),
            (
                {
                    **base_card,
                    "realizations": {
                        "python": {"status": "stdlib", "guidance": "Ok.", "linter_rules": [False]}
                    },
                },
                "linter_rules",
            ),
            (
                {
                    **base_card,
                    "realizations": {
                        "python": {"status": "stdlib", "guidance": "Ok.", "extra_key": "nope"}
                    },
                },
                "unknown keys",
            ),
            (
                {
                    **base_card,
                    "languages": ["python"],
                    "realizations": {"rust": {"status": "idiom", "guidance": "Use TryFrom."}},
                },
                "not listed in 'languages'",
            ),
            ({**base_card, 42: "non-str-key"}, "non-string keys"),
            ({**base_card, "unknown_top": "bad"}, "unknown frontmatter keys"),
            ({"id": "x", "title": "X", "anti_pattern": "Bad"}, "missing required"),
        ]
        for bad_card, expected_substr in bad_cards:
            with self.assertRaises(SpecGuardError, msg=f"Should fail: {bad_card!r}") as cm:
                validate_pattern_card(bad_card, source="test_card.md")
            self.assertIn(expected_substr, str(cm.exception), (bad_card, str(cm.exception)))

        # YAML frontmatter fail-closed cases through validate_spec / load_pattern_catalog
        yaml_bad_cases = [
            (
                "bad_status.md",
                "---\n"
                "id: bad-status\n"
                "title: Bad Status\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "  python:\n"
                "    status: unsupported_enum\n"
                "    guidance: Bad status.\n"
                "---\n",
                "invalid realization status",
            ),
            (
                "bad_lang.md",
                "---\n"
                "id: bad-lang\n"
                "title: Bad Lang\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "  java:\n"
                "    status: idiom\n"
                "    guidance: Unsupported language.\n"
                "---\n",
                "invalid realization language",
            ),
            (
                "bad_bool_prim.md",
                "---\n"
                "id: bad-bool\n"
                "title: Bad Bool Primitive\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "  python:\n"
                "    status: stdlib\n"
                "    guidance: Has bool primitive.\n"
                "    stdlib_primitives: [true, math.isfinite]\n"
                "---\n",
                "stdlib_primitives",
            ),
            (
                "bad_inline_real.md",
                "---\n"
                "id: bad-inline\n"
                "title: Bad Inline Realization\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "  python: stdlib\n"
                "---\n",
                "Expected nested mapping",
            ),
            (
                "bad_three_level.md",
                "---\n"
                "id: bad-depth\n"
                "title: Bad 3-Level Nesting\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "  python:\n"
                "    status: stdlib\n"
                "    guidance: Ok.\n"
                "    stdlib_primitives:\n"
                "      nested: bad\n"
                "---\n",
                "Nested mappings/blocks are unsupported",
            ),
            (
                "bad_dup_lang.md",
                "---\n"
                "id: bad-dup-lang\n"
                "title: Duplicate Realization Language\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "  python:\n"
                "    status: stdlib\n"
                "    guidance: First.\n"
                "  python:\n"
                "    status: idiom\n"
                "    guidance: Duplicate.\n"
                "---\n",
                "Duplicate key 'python'",
            ),
            (
                "bad_empty_reals.md",
                "---\n"
                "id: bad-empty-reals\n"
                "title: Empty Realizations Block\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "---\n",
                "has empty value and no mapping entries",
            ),
            (
                "bad_empty_lang_block.md",
                "---\n"
                "id: bad-empty-lang\n"
                "title: Empty Inner Language Block\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "  python:\n"
                "  rust:\n"
                "    status: idiom\n"
                "    guidance: Ok.\n"
                "---\n",
                "has empty value and no mapping entries",
            ),
            (
                "bad_tab_indent.md",
                "---\n"
                "id: bad-tab\n"
                "title: Tab Indent Inside Realizations\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "\tpython:\n"
                "\t  status: idiom\n"
                "\t  guidance: Tab.\n"
                "---\n",
                "Tab indentation is forbidden",
            ),
            (
                "bad_misaligned_indent.md",
                "---\n"
                "id: bad-indent\n"
                "title: Misaligned Indent Inside Realizations\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "realizations:\n"
                "  python:\n"
                "    status: idiom\n"
                "    guidance: Ok.\n"
                "   rust:\n"
                "     status: idiom\n"
                "     guidance: Misaligned.\n"
                "---\n",
                "Unexpected indentation",
            ),
        ]
        for fname, content, expected_substr in yaml_bad_cases:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _scaffold_min_spec_repo(root)
                _write(root / f"spec/patterns/{fname}", content)
                val = validate_spec(root)
                self.assertFalse(val["ok"], (fname, val))
                self.assertTrue(
                    any(expected_substr in e for e in val["errors"]),
                    (fname, expected_substr, val["errors"]),
                )


if __name__ == "__main__":
    unittest.main()
