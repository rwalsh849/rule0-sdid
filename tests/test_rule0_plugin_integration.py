"""Integration tests verifying `sdid.rule0_plugin` both standalone and loaded inside `rule0`."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

from sdid.config import load_config
from sdid.rule0_plugin import SdidPlugin, create_plugin

SDID_REPO_ROOT = Path(__file__).resolve().parent.parent
SIBLING_RULE0_ROOT = SDID_REPO_ROOT.parent / "rule0"


class TestSdidRule0PluginIntegration(unittest.TestCase):
    def test_plugin_works_standalone_and_resolves_sdid_spec_cli(self) -> None:
        plugin = create_plugin(SDID_REPO_ROOT, load_config(SDID_REPO_ROOT))
        self.assertIsInstance(plugin, SdidPlugin)
        self.assertEqual(plugin.name, "sdid")

        cli = plugin.resolve_spec_cli(SDID_REPO_ROOT, load_config(SDID_REPO_ROOT))
        self.assertIsNotNone(cli)
        assert cli is not None
        self.assertTrue(Path(cli[1]).name == "spec.py")
        self.assertEqual(Path(cli[1]).parent.name, "sdid")

        verify_res = plugin.on_verify(
            SDID_REPO_ROOT,
            load_config(SDID_REPO_ROOT),
            staged=False,
            base_ref=None,
            use_cache=False,
        )
        self.assertIsNotNone(verify_res)
        assert verify_res is not None
        self.assertTrue(verify_res["ok"], verify_res)
        self.assertEqual(verify_res["slot"], "spec")

    def test_rule0_dogfoods_external_sdid_plugin_via_entry_point_and_plugin_modules(self) -> None:
        if not (SIBLING_RULE0_ROOT / "rule0" / "plugins.py").is_file():
            self.skipTest("Sibling rule0 repository not present next to sdid")

        added_path = False
        if str(SIBLING_RULE0_ROOT) not in sys.path:
            sys.path.insert(0, str(SIBLING_RULE0_ROOT))
            added_path = True
        try:
            # Reload rule0_plugin after rule0 is importable so SdidPlugin inherits Rule0Plugin
            import importlib
            import sdid.rule0_plugin as rp_mod
            importlib.reload(rp_mod)

            from rule0.config import load_config as r0_load_config
            from rule0.plugins import Rule0Plugin, load_plugins, run_plugin_verify

            class _FakeEP:
                name = "sdid"
                value = "sdid.rule0_plugin:create_plugin"

                def load(self):
                    return rp_mod.create_plugin

            r0_cfg = r0_load_config(SIBLING_RULE0_ROOT)
            plugins = load_plugins(
                SIBLING_RULE0_ROOT,
                r0_cfg,
                include_builtins=True,
                include_entry_points=True,
                entry_points_override=[_FakeEP()],
            )
            self.assertEqual(len(plugins), 1)
            self.assertIsInstance(plugins[0], Rule0Plugin)
            self.assertEqual(plugins[0].__class__.__module__, "sdid.rule0_plugin")

            # Verify external sdid plugin passes rule0's own spec!
            v_results = run_plugin_verify(
                SIBLING_RULE0_ROOT,
                r0_cfg,
                staged=False,
                base_ref=None,
                use_cache=False,
                plugins=plugins,
            )
            self.assertEqual(len(v_results), 1)
            self.assertTrue(v_results[0]["ok"], v_results[0])

            # Also verify zero-install submodule loading via rule0.plugin_modules
            import shutil

            with tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / ".agents").mkdir()
                shutil.copytree(SDID_REPO_ROOT / "sdid", repo / ".sdid" / "sdid")
                (repo / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {"plugin_modules": [".sdid/sdid/rule0_plugin.py"]},
                        }
                    ),
                    encoding="utf-8",
                )
                sub_plugins = load_plugins(
                    repo,
                    r0_load_config(repo),
                    include_builtins=False,
                    include_entry_points=False,
                )
                self.assertEqual([p.name for p in sub_plugins], ["sdid"])
                self.assertIsInstance(sub_plugins[0], Rule0Plugin)
        finally:
            if added_path and str(SIBLING_RULE0_ROOT) in sys.path:
                sys.path.remove(str(SIBLING_RULE0_ROOT))


if __name__ == "__main__":
    unittest.main()
