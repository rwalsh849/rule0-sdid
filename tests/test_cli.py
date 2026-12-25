"""Unit tests for standalone `sdid.cli` and `sdid.config` (zero `rule0` runtime dependency)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid import __version__
from sdid.cli import main as cli_main
from sdid.config import ConfigError, coerce_project_config, load_config


class TestSdidCliAndConfig(unittest.TestCase):
    def test_cli_version_and_standalone_dispatch(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["version"])
        self.assertEqual(rc, 0)
        self.assertIn(f"sdid {__version__}", buf.getvalue())

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_bad = cli_main(["unknown-cmd"])
        self.assertEqual(rc_bad, 2)
        self.assertIn("ERROR: Unknown sdid subcommand", err_buf.getvalue())

    def test_loads_sdid_json_and_rule0_json_with_plugins_sdid_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "demo-repo",
                        "rule0": {"scan_dirs": ["src", "probes"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "workflow_mode": "spec_first"},
                        "plugins": {
                            "sdid": {
                                "evals_dir": "spec/evals",
                                "probe_dirs": ["probes", "experiments/sim"],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(cfg.repo_name, "demo-repo")
            self.assertEqual(cfg.spec.workflow_mode, "spec_first")
            self.assertEqual(cfg.spec.evals_dir, "spec/evals")
            self.assertEqual(cfg.spec.probe_dirs, ("probes", "experiments/sim"))

            # Prefer .agents/sdid.json when present alongside .agents/rule0.json
            (root / ".agents" / "sdid.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "sdid-native",
                        "spec": {"probe_dirs": ["sandbox_probes"]},
                    }
                ),
                encoding="utf-8",
            )
            cfg_native = load_config(root, require_config=True)
            self.assertEqual(cfg_native.repo_name, "sdid-native")
            self.assertEqual(cfg_native.spec.probe_dirs, ("sandbox_probes",))

    def test_probe_dirs_overlapping_strict_src_dirs_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".agents").mkdir()
            (root / ".agents" / "sdid.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"strict_src_dirs": ["src"]},
                        "spec": {"probe_dirs": ["src/probes"]},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError) as cm:
                load_config(root, require_config=True)
            self.assertIn("must be disjoint", str(cm.exception))

    def test_coerce_project_config_merges_duck_typed_rule0_plugins(self) -> None:
        class _FakeR0:
            scan_dirs = ("src", "probes")
            strict_src_dirs = ("src",)
            skip_dirs = (".git",)
            use_ast_cache = True
            friction_telemetry = False

        class _FakeSpec:
            spec_dir = "spec"
            workflow_mode = "iterative"

        class _FakeCfg:
            schema_version = "1.0"
            repo_name = "duck-repo"
            github_repo = ""
            rule0 = _FakeR0()
            spec = _FakeSpec()
            ledger = None
            plugins = {"sdid": {"probe_dirs": ["probes"], "evals_dir": "spec/evals"}}
            config_path = None

        with tempfile.TemporaryDirectory() as tmp:
            coerced = coerce_project_config(_FakeCfg(), Path(tmp))
            self.assertEqual(coerced.repo_name, "duck-repo")
            self.assertEqual(coerced.spec.probe_dirs, ("probes",))
            self.assertEqual(coerced.spec.evals_dir, "spec/evals")

    def test_plugin_and_diagnostic_suggestions_use_sdid_cli_not_removed_rule0_commands(self) -> None:
        from sdid._spec_brownfield import build_spec_first_unspecd_advice
        from sdid._spec_pending import check_no_pending_fragments_impl
        from sdid.rule0_plugin import SdidPlugin

        stale_markers = ("rule0/spec.py", "rule0/ledger.py", "rule0-ledger", "rule0-split-audit", "rule0 spec ")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".agents").mkdir()
            (root / ".agents" / "sdid.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "cli-diag-demo",
                        "spec": {"spec_dir": "spec", "workflow_mode": "spec_first"},
                        "ledger": {"default_ledger_relpath": "experiments/ledger.jsonl"},
                    }
                ),
                encoding="utf-8",
            )
            (root / "spec" / "architecture").mkdir(parents=True)
            (root / "spec" / "architecture" / "system_graph.json").write_text("{corrupt", encoding="utf-8")
            (root / "experiments").mkdir()
            (root / "experiments" / "ledger.jsonl").write_text("{bad json\n", encoding="utf-8")
            (root / "spec" / "pending").mkdir(parents=True)
            (root / "spec" / "pending" / "frag.md").write_text("# pending\n", encoding="utf-8")

            cfg = load_config(root, require_config=True)
            recs = SdidPlugin().on_advise(root, cfg)
            by_id = {r["id"]: r["suggestion"] for r in recs}
            self.assertIn("sdid spec --check", by_id["sdid_system_graph_corrupt"])
            self.assertIn("sdid spec --verify-ledger", by_id["sdid_ledger_verify"])
            self.assertIn("sdid ledger --ledger", by_id["ledger_corrupt"])
            self.assertIn("sdid ledger --ledger", by_id["ledger_markdown_summary"])

            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [{"id": "core", "tier": "core", "capabilities": [], "module_globs": ["src/**"]}],
                    }
                ),
                encoding="utf-8",
            )
            unspecd = build_spec_first_unspecd_advice(root, cfg)
            assert unspecd is not None
            self.assertIn("sdid spec --scaffold-missing-caps", unspecd["suggestion"])

            pending_msgs = check_no_pending_fragments_impl(root, config=cfg)
            self.assertTrue(any("sdid spec --repo-root . --defrag" in m for m in pending_msgs), pending_msgs)

            combined = "\n".join([*by_id.values(), unspecd["suggestion"], *pending_msgs])
            for stale in stale_markers:
                self.assertNotIn(stale, combined)


if __name__ == "__main__":
    unittest.main()
