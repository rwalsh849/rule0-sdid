"""Regression tests for #107 (default index freshness on --check) and #108 (contract surfaces & parity mirrors)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid.config import ProjectConfig
from sdid.rule0_plugin import _is_pre_edit_context_enforced
from sdid.spec import main as spec_main, query_spec_context, render_context_markdown


def _write_polyglot_spec_repo(root: Path) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "manifest.py").write_text("DEFAULT_MIN_POWER_DBM = 27.0\n", encoding="utf-8")
    (root / "rta_core" / "src").mkdir(parents=True, exist_ok=True)
    (root / "rta_core" / "src" / "prearm_manifest.rs").write_text("pub const MIN_POWER_DBM: f64 = 27.0;\n", encoding="utf-8")
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "test_manifest.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    spec = root / "spec"
    (spec / "architecture").mkdir(parents=True, exist_ok=True)
    (spec / "capabilities").mkdir(parents=True, exist_ok=True)
    (spec / "decisions").mkdir(parents=True, exist_ok=True)
    (spec / "schemas").mkdir(parents=True, exist_ok=True)
    (spec / "contracts").mkdir(parents=True, exist_ok=True)

    (spec / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "runtime_manifest",
                        "name": "Runtime Manifest",
                        "tier": "core",
                        "purpose": "Pre-arm manifest parity across Python and Rust",
                        "module_globs": ["src/manifest.py", "rta_core/src/*.rs"],
                        "capabilities": ["CAP-001"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (spec / "schemas" / "parity_report.schema.json").write_text(
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "ParityReport",
                "type": "object",
                "properties": {
                    "backend": {"type": "string", "enum": ["local", "firestore", "static"]},
                    "status": {"type": "string", "enum": ["OK", "C2_RADIO_TX_POWER_UNVERIFIED"]},
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (spec / "contracts" / "CONTRACT-001-manifest.md").write_text(
        "# Manifest Contract\n\n"
        "- Export `validate_hardware_profile()`, `HardwareParityReport`, and `DEFAULT_MIN_POWER_DBM`.\n"
        "- Fail closed with `C2_RADIO_TX_POWER_UNVERIFIED` or `C2_RADIO_TX_POWER_TOO_LOW`.\n",
        encoding="utf-8",
    )
    (spec / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Pre-Arm Manifest Parity\n"
        "status: active\n"
        "owner_node: runtime_manifest\n"
        "tier: core\n"
        "schemas:\n"
        "  - spec/schemas/parity_report.schema.json\n"
        "contracts:\n"
        "  - spec/contracts/CONTRACT-001-manifest.md\n"
        "decisions:\n"
        "  - DEC-001\n"
        "source_issues:\n"
        "  - \"#108\"\n"
        "source_prs:\n"
        "  - \"#108\"\n"
        "verification_tests:\n"
        "  - tests/test_manifest.py\n"
        "---\n"
        "# CAP-001\n\n"
        "## Purpose & Behavior\n"
        "Maintains parity across Python and Rust pre-arm manifests.\n\n"
        "## Fail-Closed Invariants\n"
        "Fails closed when TX power is unverified.\n\n"
        "## Abstract Operator Affordances\n"
        "None.\n",
        encoding="utf-8",
    )
    (spec / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Fail-Closed Manifest Parity\n"
        "status: accepted\n"
        "date: 2026-01-01\n"
        "capabilities:\n"
        "  - CAP-001\n"
        "anti_specs:\n"
        "  - Never bypass Rust parity\n"
        "evidence_refs:\n"
        "  - tests/test_manifest.py\n"
        "reopen_triggers:\n"
        "  - If manifest format changes\n"
        "source_issues:\n"
        "  - \"#108\"\n"
        "source_prs:\n"
        "  - \"#108\"\n"
        "verification_tests:\n"
        "  - tests/test_manifest.py\n"
        "---\n"
        "# DEC-001\n\n"
        "## Context & Evidence\n"
        "Observed parity drift.\n\n"
        "## Decision\n"
        "Pin Python and Rust manifest constants in lockstep.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n"
        "- Never bypass Rust parity.\n",
        encoding="utf-8",
    )


class TestDefaultIndexFreshAndContextSurfaces(unittest.TestCase):
    def test_check_enforces_index_freshness_by_default_when_compiled_index_exists(self) -> None:
        """#107: `sdid spec --check` fails closed on stale compiled index unless `--no-check-index-fresh`."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_polyglot_spec_repo(root)

            # Before any compiled index exists, `--check` passes without requiring compiled index files
            out0 = io.StringIO()
            with contextlib.redirect_stdout(out0):
                rc0 = spec_main(["--repo-root", str(root), "--check", "--no-cache"])
            self.assertEqual(rc0, 0)

            # Compile index -> `--check` passes and reports fresh index
            rc_comp = spec_main(["--repo-root", str(root), "--compile-index"])
            self.assertEqual(rc_comp, 0)
            out1 = io.StringIO()
            with contextlib.redirect_stdout(out1):
                rc1 = spec_main(["--repo-root", str(root), "--check", "--no-cache"])
            self.assertEqual(rc1, 0)
            self.assertIn("fresh", out1.getvalue().lower())

            # Mutate CAP-001 without recompiling index -> default `--check` fails closed with INDEX STALE
            cap_path = root / "spec" / "capabilities" / "CAP-001.md"
            cap_path.write_text(
                cap_path.read_text(encoding="utf-8").replace("Pre-Arm Manifest Parity", "Updated Manifest Parity"),
                encoding="utf-8",
            )
            out_stale = io.StringIO()
            with contextlib.redirect_stdout(out_stale):
                rc_stale = spec_main(["--repo-root", str(root), "--check", "--no-cache"])
            self.assertEqual(rc_stale, 1)
            self.assertIn("INDEX STALE:", out_stale.getvalue())

            # Explicit `--no-check-index-fresh` opts out cleanly
            out_optout = io.StringIO()
            with contextlib.redirect_stdout(out_optout):
                rc_optout = spec_main(["--repo-root", str(root), "--check", "--no-check-index-fresh", "--no-cache"])
            self.assertEqual(rc_optout, 0)
            self.assertNotIn("INDEX STALE:", out_optout.getvalue())

            # Mutual exclusion fail-closed
            with self.assertRaises(SystemExit) as cm:
                with contextlib.redirect_stderr(io.StringIO()):
                    spec_main(["--repo-root", str(root), "--check-index-fresh", "--no-check-index-fresh"])
            self.assertEqual(cm.exception.code, 2)

            # Escaping --spec-dir must fail cleanly with JSON/exit 1 (no unhandled SpecGuardError traceback, P1 cold audit)
            out_esc = io.StringIO()
            with contextlib.redirect_stdout(out_esc):
                rc_esc = spec_main(["--repo-root", str(root), "--spec-dir", "../outside", "--check", "--json", "--no-cache"])
            self.assertEqual(rc_esc, 1)
            esc_payload = json.loads(out_esc.getvalue())
            self.assertFalse(esc_payload["check"]["ok"])
            self.assertNotIn("check_index_fresh", esc_payload)

    def test_context_for_surfaces_contract_symbols_error_codes_enums_and_polyglot_mirrors(self) -> None:
        """#108: `--context-for` surfaces pinned symbols, error codes, schema enums, and polyglot parity mirrors."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_polyglot_spec_repo(root)

            ctx = query_spec_context(root, ["src/manifest.py"])
            self.assertTrue(ctx["ok"])

            surfaces = ctx.get("contract_surfaces") or []
            self.assertTrue(surfaces)
            by_path = {s["path"]: s for s in surfaces}
            ctr_surf = by_path["spec/contracts/CONTRACT-001-manifest.md"]
            self.assertIn("validate_hardware_profile", ctr_surf["symbols"])
            self.assertIn("HardwareParityReport", ctr_surf["symbols"])
            self.assertIn("DEFAULT_MIN_POWER_DBM", ctr_surf["error_codes"])
            self.assertIn("C2_RADIO_TX_POWER_UNVERIFIED", ctr_surf["error_codes"])
            self.assertIn("C2_RADIO_TX_POWER_TOO_LOW", ctr_surf["error_codes"])

            sch_surf = by_path["spec/schemas/parity_report.schema.json"]
            self.assertIn("firestore", sch_surf["schema_enums"])
            self.assertIn("C2_RADIO_TX_POWER_UNVERIFIED", sch_surf["schema_enums"])

            mirrors = ctx.get("parity_mirrors") or []
            self.assertEqual([m["language"] for m in mirrors], ["python", "rust"])
            self.assertIn("rta_core/src/*.rs", mirrors[1]["globs"])

            md = render_context_markdown(ctx)
            self.assertIn("## Pinned Contract Symbols, Error Codes & Schema Enums", md)
            self.assertIn("`C2_RADIO_TX_POWER_UNVERIFIED`", md)
            self.assertIn("## Polyglot Parity Mirrors (Update in Lockstep)", md)
            self.assertIn("**rust**", md)

            # Matching #375: plugin pre-edit enforcement auto-activates when system_graph.json exists
            cfg = ProjectConfig()
            self.assertTrue(_is_pre_edit_context_enforced(cfg, repo_root=root))

            # Escaping spec_dir must fail closed to False (P1 cold audit)
            from dataclasses import replace
            cfg_esc = replace(cfg, spec=replace(cfg.spec, spec_dir="../outside"))
            self.assertFalse(_is_pre_edit_context_enforced(cfg_esc, repo_root=root))


if __name__ == "__main__":
    unittest.main()
