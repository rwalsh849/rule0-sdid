"""Unit & negative tests for Logic-First / Presentation-as-Projection tier-inversion guards (`#39`)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_validators import audit_interface_raw_ingest_imports, validate_logic_first_decision_scope
from sdid.config import ConfigError, load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import audit_spec_graph_imports, audit_tier_inversion, compile_index, main as spec_main, validate_spec


def _write_layered_repo(
    root: Path,
    *,
    spec_cfg: dict[str, object],
    ui_code: str,
    dec_caps: list[str],
    dec_body: str,
    dec_anti_specs: list[str],
    dec_extra_fm: str = "",
) -> None:
    (root / "src" / "parsers").mkdir(parents=True, exist_ok=True)
    (root / "src" / "service").mkdir(parents=True, exist_ok=True)
    (root / "src" / "ui").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "capabilities").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
    (root / ".agents").mkdir(parents=True, exist_ok=True)

    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                "spec": {"spec_dir": "spec", **spec_cfg},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "src" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "parsers" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "parsers" / "raw_feed.py").write_text(
        "def load_raw_obstacles() -> list[dict]:\n    return []\n",
        encoding="utf-8",
    )
    (root / "src" / "service" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "service" / "geofence.py").write_text(
        "from src.parsers.raw_feed import load_raw_obstacles\n\n"
        "def get_geofence_view_model() -> dict:\n"
        "    return {'obstacles': load_raw_obstacles()}\n",
        encoding="utf-8",
    )
    (root / "src" / "ui" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "ui" / "overlay.py").write_text(ui_code, encoding="utf-8")
    (root / "tests" / "test_geofence.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        encoding="utf-8",
    )

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "ingest_layer",
                        "name": "Raw Feed Parsers",
                        "tier": "data",
                        "purpose": "Parse external obstacle feeds",
                        "depends_on": [],
                        "forbidden_deps": ["ui_overlay"],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/parsers/*.py"],
                    },
                    {
                        "id": "safety_service",
                        "name": "Authoritative Geofence Service",
                        "tier": "service",
                        "purpose": "Enforce hard geofence exclusions and project view-models",
                        "depends_on": ["ingest_layer"],
                        "forbidden_deps": ["ui_overlay"],
                        "capabilities": ["CAP-002"],
                        "module_globs": ["src/service/*.py"],
                    },
                    {
                        "id": "ui_overlay",
                        "name": "Presentation Overlay",
                        "tier": "interface",
                        "purpose": "Read-only projection of safety_service outputs",
                        "depends_on": ["safety_service"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-003"],
                        "module_globs": ["src/ui/*.py"],
                    },
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    cap_decs = {
        "CAP-001": ["DEC-001"] if "CAP-001" in dec_caps else [],
        "CAP-002": ["DEC-001"] if "CAP-002" in dec_caps else [],
        "CAP-003": ["DEC-001"] if "CAP-003" in dec_caps else [],
    }
    cap_meta = [
        ("CAP-001", "Raw Ingest", "ingest_layer", "data"),
        ("CAP-002", "Hard Geofence Enforcement", "safety_service", "service"),
        ("CAP-003", "Video Overlay Projection", "ui_overlay", "interface"),
    ]
    for cid, title, owner, tier in cap_meta:
        (root / "spec" / "capabilities" / f"{cid}.md").write_text(
            f"---\n"
            f"id: {cid}\n"
            f"title: {title}\n"
            f"status: implemented\n"
            f"owner_node: {owner}\n"
            f"tier: {tier}\n"
            f"schemas: []\n"
            f"decisions: {json.dumps(cap_decs[cid])}\n"
            f"contracts: []\n"
            f"source_issues: []\n"
            f"source_prs: []\n"
            f"---\n\n"
            f"## Purpose & Behavior\n{title}.\n\n"
            f"## Fail-Closed Invariants\nEnforce boundaries.\n\n"
            f"## Abstract Operator Affordances\nTelemetry.\n",
            encoding="utf-8",
        )

    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        f"---\n"
        f"id: DEC-001\n"
        f"title: Obstacle Constraint Architecture\n"
        f"status: accepted\n"
        f"evidence_refs: [test:tests/test_geofence.py]\n"
        f"reopen_triggers: ['New constraint source added']\n"
        f"anti_specs: {json.dumps(dec_anti_specs)}\n"
        f"capabilities: {json.dumps(dec_caps)}\n"
        f"source_issues: []\n"
        f"source_prs: []\n"
        f"{dec_extra_fm}"
        f"---\n\n"
        f"## Context & Evidence\nReal-world safety constraints.\n\n"
        f"## Decision\n{dec_body}\n\n"
        f"## Anti-Specs (Do Not Rebuild)\nDo not invert presentation and logic.\n",
        encoding="utf-8",
    )


class TestLogicFirstTierInversionGuards(unittest.TestCase):
    def test_properly_layered_service_to_interface_and_advisory_only_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1) Properly layered: service -> interface, hard-constraint DEC includes tier='service' CAP-002
            _write_layered_repo(
                root,
                spec_cfg={
                    "enforce_logic_first_decisions": True,
                    "raw_ingest_modules": ["src/parsers/*.py"],
                    "authoritative_domain_layers": ["safety_service"],
                },
                ui_code=(
                    "from src.service.geofence import get_geofence_view_model\n\n"
                    "def render_overlay() -> dict:\n"
                    "    return get_geofence_view_model()\n"
                ),
                dec_caps=["CAP-002", "CAP-003"],
                dec_body="Enforce hard geofence exclusion and ceiling limits in safety_service; ui_overlay projects read-only.",
                dec_anti_specs=["Never bypass safety_service veto logic"],
            )
            cfg = load_config(root)
            val = validate_spec(root, config=cfg)
            self.assertTrue(val["ok"], val["errors"])
            self.assertNotIn("warnings", val)
            self.assertTrue(compile_index(root, config=cfg)["ok"])
            self.assertEqual(audit_interface_raw_ingest_imports(root, config=cfg), [])
            self.assertEqual(audit_spec_graph_imports(root, config=cfg), [])

            ti = audit_tier_inversion(root, config=cfg)
            self.assertTrue(ti["ok"], ti)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(["--repo-root", str(root), "--check-tier-inversion", "--json"])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertTrue(json.loads(buf.getvalue())["check_tier_inversion"]["ok"])

            # 2) Purely advisory presentation-only DEC marked `advisory_only: true` passes cleanly
            _write_layered_repo(
                root,
                spec_cfg={
                    "enforce_logic_first_decisions": True,
                    "raw_ingest_modules": ["src.parsers"],
                },
                ui_code="def render_basemap() -> dict:\n    return {'layer': 'advisory'}\n",
                dec_caps=["CAP-003"],
                dec_body="Render advisory-only exclusion reference labels on the map overlay.",
                dec_anti_specs=["Never treat advisory overlay as authoritative geofence"],
                dec_extra_fm="advisory_only: true\n",
            )
            cfg2 = load_config(root)
            val2 = validate_spec(root, config=cfg2)
            self.assertTrue(val2["ok"], val2["errors"])
            self.assertTrue(audit_tier_inversion(root, config=cfg2)["ok"])

            # 3) Backward compatibility: unconfigured repo with no raw_ingest_modules has zero import errors
            _write_layered_repo(
                root,
                spec_cfg={},
                ui_code="from src.parsers.raw_feed import load_raw_obstacles\n",
                dec_caps=["CAP-003"],
                dec_body="Display simple telemetry widget formatting.",
                dec_anti_specs=["Avoid flicker"],
            )
            cfg3 = load_config(root)
            self.assertTrue(validate_spec(root, config=cfg3)["ok"])
            self.assertEqual(audit_interface_raw_ingest_imports(root, config=cfg3), [])

    def test_tier_inversion_decision_scope_and_raw_ingest_imports_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Hard-constraint DEC linked ONLY to tier='interface' CAP-003 AND ui_overlay directly imports raw_feed
            _write_layered_repo(
                root,
                spec_cfg={
                    "enforce_logic_first_decisions": False,
                    "raw_ingest_modules": ["src/parsers/**"],
                    "authoritative_domain_layers": ["safety_service"],
                },
                ui_code=(
                    "from src.parsers.raw_feed import load_raw_obstacles\n\n"
                    "def render_overlay() -> list:\n"
                    "    return load_raw_obstacles()\n"
                ),
                dec_caps=["CAP-003"],
                dec_body="Enforce hard geofence no-fly exclusion and altitude ceiling directly in overlay.",
                dec_anti_specs=["Never allow unverified obstacle to skip veto check"],
            )
            cfg_soft = load_config(root)

            # Default enforce_logic_first_decisions=False emits non-blocking advisory warning (backward compatible)
            val_soft = validate_spec(root, config=cfg_soft)
            self.assertTrue(val_soft["ok"], val_soft["errors"])
            self.assertTrue(
                any("[SpecTierInversionDecision]" in w for w in val_soft.get("warnings") or ()),
                val_soft,
            )

            # Direct helper & strict --check-tier-inversion fail closed on BOTH decision scope and raw-ingest import
            dec_findings = validate_logic_first_decision_scope(root, val_soft["capabilities"], val_soft["decisions"])
            self.assertEqual(len(dec_findings), 1, dec_findings)
            self.assertIn("[SpecTierInversionDecision]", dec_findings[0])

            imp_findings = audit_interface_raw_ingest_imports(root, config=cfg_soft)
            self.assertEqual(len(imp_findings), 1, imp_findings)
            self.assertIn("[SpecTierInversionImport]", imp_findings[0])
            self.assertIn("safety_service", imp_findings[0])

            # Also caught automatically by audit_spec_graph_imports, SdidPlugin.on_check, and SdidPlugin.on_verify
            self.assertTrue(any("[SpecTierInversionImport]" in v for v in audit_spec_graph_imports(root, config=cfg_soft)))
            plugin = SdidPlugin()
            check_viols = plugin.on_check(root, cfg_soft, use_cache=False)
            self.assertTrue(any("[SpecTierInversionImport]" in v for v in check_viols), check_viols)
            ver_res = plugin.on_verify(root, cfg_soft, staged=False, base_ref=None, use_cache=False)
            self.assertFalse(ver_res["ok"])
            self.assertTrue(any("[SpecTierInversionImport]" in v for v in ver_res["violations"]), ver_res)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(["--repo-root", str(root), "--check-tier-inversion", "--json"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())["check_tier_inversion"]
            self.assertFalse(payload["ok"])
            self.assertEqual(len(payload["decision_scope_violations"]), 1)
            self.assertEqual(len(payload["raw_ingest_import_violations"]), 1)

            # Opt-in enforce_logic_first_decisions=True fails validate_spec() (`sdid spec --check`) directly
            _write_layered_repo(
                root,
                spec_cfg={
                    "enforce_logic_first_decisions": True,
                    "raw_ingest_modules": ["src.parsers.raw_feed"],
                },
                ui_code="import src.parsers.raw_feed as rf\n",
                dec_caps=["CAP-003"],
                dec_body="Hard limit ceiling enforcement inside UI.",
                dec_anti_specs=["Never exceed hard limit"],
            )
            cfg_strict = load_config(root)
            val_strict = validate_spec(root, config=cfg_strict)
            self.assertFalse(val_strict["ok"])
            self.assertTrue(any("[SpecTierInversionDecision]" in e for e in val_strict["errors"]), val_strict["errors"])
            self.assertTrue(
                any("[SpecTierInversionImport]" in e for e in audit_interface_raw_ingest_imports(root, config=cfg_strict))
            )

            # Invalid non-boolean advisory_only & invalid config types fail closed
            _write_layered_repo(
                root,
                spec_cfg={"enforce_logic_first_decisions": True},
                ui_code="x = 1\n",
                dec_caps=["CAP-003"],
                dec_body="Advisory display.",
                dec_anti_specs=[],
                dec_extra_fm="advisory_only: yes\n",
            )
            bad_adv = validate_spec(root, config=load_config(root))
            self.assertFalse(bad_adv["ok"])
            self.assertTrue(any("advisory_only" in e for e in bad_adv["errors"]), bad_adv["errors"])

            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"enforce_logic_first_decisions": "true"}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root, require_config=True)


if __name__ == "__main__":
    unittest.main()
