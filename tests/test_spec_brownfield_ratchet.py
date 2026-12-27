"""Dual-profile unit tests for brownfield `spec_first` node ratchet, `--advise`, and `--scaffold-missing-caps` (`DEC-018`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid.config import ConfigError, load_config
from sdid.rule0_plugin import SdidPlugin


def audit_diff_rule0_invariants(root: Path, *, base_ref: str = "main"):
    return SdidPlugin().on_check_diff(
        root,
        load_config(root),
        staged=False,
        base_ref=base_ref,
        resolved_base=base_ref,
        diff_files=(),
        diff_entries=(),
    )


def build_adoption_advice(root: Path):
    return {"recommendations": SdidPlugin().on_advise(root, load_config(root))}
from sdid.spec import audit_spec_first_diff, compile_index, main as spec_main, scaffold_missing_caps, validate_spec


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Rule0 Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Rule0 Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    return env


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, env=_git_env(), timeout=15.0)


def _write_cap(root: Path, cap_id: str, owner_node: str, tier: str = "core") -> None:
    cap_p = root / "spec" / "capabilities" / f"{cap_id}.md"
    cap_p.parent.mkdir(parents=True, exist_ok=True)
    cap_p.write_text(
        f"---\n"
        f"id: {cap_id}\n"
        f"title: {cap_id} Title\n"
        f"status: active\n"
        f"owner_node: {owner_node}\n"
        f"tier: {tier}\n"
        f"schemas: []\n"
        f"decisions: []\n"
        f"contracts: []\n"
        f"source_issues: []\n"
        f"source_prs: []\n"
        f"---\n\n"
        f"## Purpose & Behavior\n\nOwns `{owner_node}`.\n\n"
        f"## Fail-Closed Invariants\n\n- Rejects bad input.\n\n"
        f"## Abstract Operator Affordances\n\n- Deterministic API.\n",
        encoding="utf-8",
    )


class TestBrownfieldSpecFirstConfig(unittest.TestCase):
    def test_config_loads_valid_ratchet_fields_and_deduplicates_legacy_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {
                            "workflow_mode": "spec_first",
                            "unspecd_node_cap": 2,
                            "spec_first_legacy_nodes": ["legacy_a", "legacy_b", "legacy_a"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(cfg.spec.unspecd_node_cap, 2)
            self.assertEqual(cfg.spec.spec_first_legacy_nodes, ("legacy_a", "legacy_b"))

    def test_config_rejects_boolean_or_negative_unspecd_node_cap_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            for bad_cap in (True, -1, "2"):
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps({"schema_version": "1.0", "spec": {"unspecd_node_cap": bad_cap}}),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)


class TestBrownfieldSpecFirstRatchetAndScaffolder(unittest.TestCase):
    def _init_profile_a_repo(self, root: Path, *, unspecd_cap: int | None = 1, legacy_nodes: list[str] | None = None) -> None:
        (root / ".agents").mkdir(parents=True, exist_ok=True)
        (root / "src" / "core_pkg").mkdir(parents=True, exist_ok=True)
        (root / "src" / "legacy_pkg").mkdir(parents=True, exist_ok=True)
        (root / "tests").mkdir(parents=True, exist_ok=True)
        (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
        (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
        (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
        (root / "spec" / "contracts").mkdir(parents=True, exist_ok=True)

        spec_cfg: dict[str, object] = {
            "workflow_mode": "spec_first",
            "unspecd_node_cap": unspecd_cap,
        }
        if legacy_nodes is not None:
            spec_cfg["spec_first_legacy_nodes"] = legacy_nodes

        (root / ".agents" / "rule0.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                    "spec": spec_cfg,
                    "test_audit": {"test_dirs": ["tests"]},
                }
            ),
            encoding="utf-8",
        )
        (root / "src" / "core_pkg" / "service.py").write_text("def run_core() -> int:\n    return 1\n", encoding="utf-8")
        (root / "src" / "legacy_pkg" / "worker.py").write_text("def run_legacy() -> int:\n    return 2\n", encoding="utf-8")
        (root / "tests" / "test_legacy_worker.py").write_text(
            "import unittest\nfrom legacy_pkg.worker import run_legacy\n\n"
            "class TestLegacy(unittest.TestCase):\n    def test_ok(self) -> None:\n        self.assertEqual(run_legacy(), 2)\n",
            encoding="utf-8",
        )
        (root / "spec" / "architecture" / "system_graph.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "nodes": [
                        {
                            "id": "core_node",
                            "name": "Core Service Node",
                            "tier": "core",
                            "purpose": "Specified core service.",
                            "depends_on": [],
                            "forbidden_deps": ["legacy_node"],
                            "capabilities": ["CAP-001"],
                            "module_globs": ["src/core_pkg/**"],
                        },
                        {
                            "id": "legacy_node",
                            "name": "Legacy Brownfield Worker",
                            "tier": "core",
                            "purpose": "Legacy brownfield worker awaiting CAP distillation.",
                            "depends_on": [],
                            "forbidden_deps": [],
                            "capabilities": [],
                            "module_globs": ["src/legacy_pkg/**"],
                        },
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        _write_cap(root, "CAP-001", "core_node", tier="core")
        comp = compile_index(root)
        self.assertTrue(comp["ok"], comp["errors"])

        _git(root, "init", "-b", "main")
        _git(root, "config", "user.name", "Rule0 Test")
        _git(root, "config", "user.email", "test@example.com")
        _git(root, "add", "-A")
        _git(root, "commit", "-m", "initial brownfield baseline")

    def test_profile_a_ratchet_exempts_legacy_node_while_enforcing_specd_sibling_and_new_node_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_profile_a_repo(root, unspecd_cap=1, legacy_nodes=["legacy_node"])
            _git(root, "checkout", "-b", "feat/legacy-helper")

            # 1. Adding a new public symbol on the legacy unspec'd node passes under ratchet
            (root / "src" / "legacy_pkg" / "worker.py").write_text(
                "def run_legacy() -> int:\n    return 2\n\ndef new_legacy_helper() -> int:\n    return 3\n",
                encoding="utf-8",
            )
            _git(root, "add", "src/legacy_pkg/worker.py")
            _git(root, "commit", "-m", "chore: add legacy helper")
            self.assertEqual(audit_spec_first_diff(root, base_ref="main"), [])
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="main"), [])

            # 2. Bundling a brand-new CAP-001/CAP-002 spec on the ALREADY-SPEC'D sibling core_node alongside new public API fails closed
            _write_cap(root, "CAP-002", "core_node", tier="core")
            graph = json.loads((root / "spec" / "architecture" / "system_graph.json").read_text(encoding="utf-8"))
            graph["nodes"][0]["capabilities"] = ["CAP-001", "CAP-002"]
            (root / "spec" / "architecture" / "system_graph.json").write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            (root / "src" / "core_pkg" / "service.py").write_text(
                "def run_core() -> int:\n    return 1\n\ndef brand_new_core_api() -> int:\n    return 9\n",
                encoding="utf-8",
            )
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "feat: bundle new cap with core api")
            viols = audit_spec_first_diff(root, base_ref="main")
            self.assertTrue(any("[SpecFirstMissingSpec]" in v and "core_node" in v for v in viols), viols)

    def test_cap_exceeded_invalid_legacy_node_and_already_specd_legacy_node_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_profile_a_repo(root, unspecd_cap=1)

            # 1. Lowering unspecd_node_cap to 0 while legacy_node still has capabilities: [] fails closed
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"workflow_mode": "spec_first", "unspecd_node_cap": 0}}),
                encoding="utf-8",
            )
            res_cap = validate_spec(root)
            self.assertFalse(res_cap["ok"])
            self.assertTrue(any("[SpecUnspecdNodeCap]" in e for e in res_cap["errors"]), res_cap["errors"])

            # 2. Unknown node ID or already-spec'd node ID in spec_first_legacy_nodes fails closed
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {
                            "workflow_mode": "spec_first",
                            "unspecd_node_cap": 1,
                            "spec_first_legacy_nodes": ["nonexistent_node", "core_node"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            res_leg = validate_spec(root)
            self.assertFalse(res_leg["ok"])
            self.assertTrue(any("[SpecLegacyNodeInvalid]" in e for e in res_leg["errors"]), res_leg["errors"])
            self.assertTrue(any("[SpecLegacyNodeAlreadySpecd]" in e for e in res_leg["errors"]), res_leg["errors"])

    def test_profile_b_monorepo_advise_and_scaffold_missing_caps_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir(parents=True)
            (root / "backend" / "billing").mkdir(parents=True)
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "tests").mkdir(parents=True)
            (root / "spec" / "architecture").mkdir(parents=True)
            (root / "spec" / "schemas").mkdir(parents=True)
            (root / "spec" / "capabilities").mkdir(parents=True)
            (root / "spec" / "decisions").mkdir(parents=True)
            (root / "spec" / "contracts").mkdir(parents=True)

            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                        "spec": {"workflow_mode": "spec_first", "unspecd_node_cap": 2},
                        "test_audit": {"test_dirs": ["tests"]},
                    }
                ),
                encoding="utf-8",
            )
            (root / "backend" / "billing" / "invoice.py").write_text("def bill() -> int:\n    return 10\n", encoding="utf-8")
            (root / "frontend" / "src" / "app.ts").write_text("export const ok = true;\n", encoding="utf-8")
            (root / "tests" / "test_billing.py").write_text(
                "import unittest\nfrom backend.billing.invoice import bill\n\n"
                "class TestBill(unittest.TestCase):\n    def test_bill(self) -> None:\n        self.assertEqual(bill(), 10)\n",
                encoding="utf-8",
            )
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [
                            {
                                "id": "backend_billing",
                                "name": "Backend Billing Engine",
                                "tier": "service",
                                "purpose": "Compute invoices deterministically.",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["backend/billing/**"],
                            },
                            {
                                "id": "frontend_ui",
                                "name": "Frontend UI",
                                "tier": "interface",
                                "purpose": "Render operator views.",
                                "depends_on": ["backend_billing"],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["frontend/src/**"],
                            },
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])

            # 1. --advise reports sdid_unspecd_graph_nodes with both unspec'd nodes
            advice_before = build_adoption_advice(root)
            rec_before = next((r for r in advice_before["recommendations"] if r["id"] == "sdid_unspecd_graph_nodes"), None)
            self.assertIsNotNone(rec_before)
            assert rec_before is not None
            self.assertEqual(rec_before["unspecd_nodes"], ["backend_billing", "frontend_ui"])

            # 2. Dry-run previews CAP-001 & CAP-002 without writing files
            dry = scaffold_missing_caps(root, dry_run=True)
            self.assertTrue(dry["ok"], dry["errors"])
            self.assertEqual(len(dry["scaffolded"]), 2)
            self.assertFalse((root / "spec" / "capabilities" / "CAP-001.md").exists())

            # 3. Scaffold only backend_billing via CLI (--scaffold-missing-caps --nodes backend_billing)
            rc = spec_main(["--repo-root", str(root), "--scaffold-missing-caps", "--nodes", "backend_billing"])
            self.assertEqual(rc, 0)
            cap1_text = (root / "spec" / "capabilities" / "CAP-001.md").read_text(encoding="utf-8")
            self.assertIn("status: provisional", cap1_text)
            self.assertIn("tests/test_billing.py", cap1_text)
            self.assertTrue(validate_spec(root)["ok"])

            # 4. --advise now recommends tightening spec.unspecd_node_cap from 2 -> 1
            advice_mid = build_adoption_advice(root)
            rec_mid = next((r for r in advice_mid["recommendations"] if r["id"] == "sdid_unspecd_graph_nodes"), None)
            self.assertIsNotNone(rec_mid)
            assert rec_mid is not None
            self.assertEqual(rec_mid["suggested_unspecd_node_cap"], 1)

            # 5. Requesting --nodes backend_billing again fails closed (never overwrites existing CAP)
            dup = scaffold_missing_caps(root, target_nodes=["backend_billing"])
            self.assertFalse(dup["ok"])
            self.assertTrue(any("already owns capability" in e for e in dup["errors"]), dup["errors"])

    def test_ratchet_blocks_detached_cap_upward_cap_loosening_and_rolls_back_failed_scaffold(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_profile_a_repo(root, unspecd_cap=1, legacy_nodes=["legacy_node"])
            _git(root, "checkout", "-b", "feat/ratchet-attacks")

            # 1. Raising unspecd_node_cap from 1 -> 2 against main fails closed with [SpecUnspecdNodeCap]
            cfg_path = root / ".agents" / "rule0.json"
            orig_cfg_raw = cfg_path.read_text(encoding="utf-8")
            loosened = json.loads(orig_cfg_raw)
            loosened["spec"]["unspecd_node_cap"] = 2
            cfg_path.write_text(json.dumps(loosened, indent=2) + "\n", encoding="utf-8")
            viols_loosen = audit_spec_first_diff(root, base_ref="main")
            self.assertTrue(any("[SpecUnspecdNodeCap]" in v and "increased from 1" in v for v in viols_loosen), viols_loosen)
            cfg_path.write_text(orig_cfg_raw, encoding="utf-8")

            # 2. Swapping CAP-001 from core_node -> legacy_node (keeping total unspec'd count == 1 <= cap) still blocks core_node via base_specd_nodes!
            _write_cap(root, "CAP-001", "legacy_node", tier="core")
            graph_p = root / "spec" / "architecture" / "system_graph.json"
            orig_graph_raw = graph_p.read_text(encoding="utf-8")
            g_doc = json.loads(orig_graph_raw)
            g_doc["nodes"][0]["capabilities"] = []
            g_doc["nodes"][1]["capabilities"] = ["CAP-001"]
            graph_p.write_text(json.dumps(g_doc, indent=2) + "\n", encoding="utf-8")
            det_cfg = json.loads(orig_cfg_raw)
            det_cfg["spec"]["unspecd_node_cap"] = 1
            det_cfg["spec"].pop("spec_first_legacy_nodes", None)
            cfg_path.write_text(json.dumps(det_cfg, indent=2) + "\n", encoding="utf-8")
            comp_swap = compile_index(root)
            self.assertTrue(comp_swap["ok"], comp_swap["errors"])
            (root / "src" / "core_pkg" / "service.py").write_text(
                "def run_core() -> int:\n    return 1\n\ndef sneaky_unspecd() -> int:\n    return 42\n",
                encoding="utf-8",
            )
            viols_detach = audit_spec_first_diff(root, base_ref="main")
            self.assertTrue(
                any("[SpecFirstMissingSpec]" in v and "core_node" in v for v in viols_detach),
                viols_detach,
            )

            # Reset working tree cleanly to main
            _git(root, "checkout", "--", ".")

            # 3. Atomic rollback on post-write compile_index failure leaves 0 CAP-002.md files and restores graph & config
            broken_dec = root / "spec" / "decisions" / "DEC-999.md"
            broken_dec.write_text("---\nid: DEC-999\ntitle: Broken\nstatus: invalid_status\n---\n\nBody.\n", encoding="utf-8")
            failed_scaf = scaffold_missing_caps(root)
            self.assertFalse(failed_scaf["ok"])
            self.assertFalse((root / "spec" / "capabilities" / "CAP-002.md").exists())
            self.assertEqual(graph_p.read_text(encoding="utf-8"), orig_graph_raw)
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), orig_cfg_raw)
            broken_dec.unlink()

            # 4. Clean scaffold_missing_caps auto-prunes legacy_node from spec.spec_first_legacy_nodes and validates!
            ok_scaf = scaffold_missing_caps(root)
            self.assertTrue(ok_scaf["ok"], ok_scaf["errors"])
            self.assertTrue((root / "spec" / "capabilities" / "CAP-002.md").is_file())
            updated_cfg = load_config(root, require_config=True)
            self.assertEqual(updated_cfg.spec.spec_first_legacy_nodes, ())
            self.assertTrue(validate_spec(root)["ok"])

    def test_missing_base_system_graph_does_not_auto_exempt_new_unspecd_node(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir(parents=True)
            (root / "src" / "pkg").mkdir(parents=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            (root / "src" / "pkg" / "mod.py").write_text("def base_fn() -> int:\n    return 1\n", encoding="utf-8")
            _git(root, "init", "-b", "main")
            _git(root, "config", "user.name", "Rule0 Test")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "pre-sdid baseline without system_graph.json")

            _git(root, "checkout", "-b", "feat/bootstrap-graph-with-new-code")
            for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
                (root / "spec" / sub).mkdir(parents=True, exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "spec": {"workflow_mode": "spec_first", "unspecd_node_cap": 1},
                    }
                ),
                encoding="utf-8",
            )
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [
                            {
                                "id": "brand_new_node",
                                "name": "Brand New Node",
                                "tier": "core",
                                "purpose": "Added in same PR as system_graph.json.",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["src/pkg/**"],
                            }
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])
            (root / "src" / "pkg" / "mod.py").write_text(
                "def base_fn() -> int:\n    return 1\n\ndef brand_new_api() -> int:\n    return 2\n",
                encoding="utf-8",
            )
            viols = audit_spec_first_diff(root, base_ref="main")
            self.assertTrue(any("[SpecFirstMissingSpec]" in v and "brand_new_node" in v for v in viols), viols)

    def test_strip_leading_dot_slash_preserves_dot_directories_and_agents_config(self) -> None:
        from sdid._spec_brownfield import diff_touches_any_spec_prefix, match_module_glob
        from sdid.config import ProjectConfig, resolve_prose_code_ref_hygiene_policy, strip_leading_dot_slash

        self.assertEqual(strip_leading_dot_slash(".agents/rule0.json"), ".agents/rule0.json")
        self.assertEqual(strip_leading_dot_slash("./.agents/rule0.json"), ".agents/rule0.json")
        self.assertEqual(strip_leading_dot_slash("././.github/workflows/ci.yml"), ".github/workflows/ci.yml")
        self.assertTrue(match_module_glob("./.internal/mod.py", ".internal/*.py"))
        self.assertFalse(match_module_glob(".internal/mod.py", "internal/*.py"))
        self.assertTrue(
            diff_touches_any_spec_prefix(
                [("M", ".agents/rule0.json", ".agents/rule0.json")],
                spec_rel="spec",
                cfg=ProjectConfig(),
            )
        )
        # Cross-package duck-type compatibility when callers pass a foreign SpecConfig/SpecRefConfig
        self.assertEqual(resolve_prose_code_ref_hygiene_policy(object()), "off")


if __name__ == "__main__":
    unittest.main()
