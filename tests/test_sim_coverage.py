"""Unit and fail-closed negative tests for native sim_coverage compilation and uncalibrated-sim accepted gate (#82)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid.config import ConfigError, load_config
from sdid.ledger import upsert_experiment_run, verify_ledger_file
from sdid.spec import compile_index, main as spec_main, query_spec_context, validate_spec


def _init_sim_repo(
    root: Path,
    *,
    spec_cfg: dict | None = None,
    dec_extra_fm: str = "",
    dec_status: str = "provisional",
    dec_evidence_refs: list[str] | None = None,
    dec_reopen_triggers: list[str] | None = None,
    haz_extra_fm: str = "",
    include_hazard: bool = True,
    ledger_rows: list[dict] | None = None,
) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "controller.py").write_text("def step(x: float) -> float:\n    return x\n", encoding="utf-8")
    (root / "docs").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "BENCHTOP_TESTING.md").write_text("# Benchtop Testing\n", encoding="utf-8")
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "test_sim_contract.py").write_text(
        "import unittest\n\n"
        "def test_sim_step():\n"
        "    assert True\n\n"
        "def test_sim_reject_oob():\n"
        "    assert False is False\n",
        encoding="utf-8",
    )

    cfg_doc: dict = {
        "schema_version": "1.0",
        "repo_name": "sim_demo",
        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
        "plugins": {"sdid": {"spec": spec_cfg or {}}},
    }
    cfg_path = root / ".agents" / "rule0.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg_doc, indent=2) + "\n", encoding="utf-8")

    spec_dir = root / "spec"
    (spec_dir / "architecture").mkdir(parents=True, exist_ok=True)
    (spec_dir / "capabilities").mkdir(parents=True, exist_ok=True)
    (spec_dir / "decisions").mkdir(parents=True, exist_ok=True)
    (spec_dir / "schemas").mkdir(parents=True, exist_ok=True)

    (spec_dir / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "spec_version": "1.0.0",
                "nodes": [
                    {
                        "id": "ctrl_core",
                        "name": "Controller Core",
                        "tier": "domain",
                        "purpose": "Closed-loop physical controller",
                        "module_globs": ["src/*.py"],
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    (spec_dir / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        'title: "Closed-Loop Control"\n'
        "status: active\n"
        "owner_node: ctrl_core\n"
        "tier: domain\n"
        "schemas: []\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nControls physical actuators.\n\n"
        "## Fail-Closed Invariants\nMust halt on fault.\n\n"
        "## Abstract Operator Affordances\nstep(x).\n",
        encoding="utf-8",
    )

    ev_list = dec_evidence_refs if dec_evidence_refs is not None else ["doc:docs/BENCHTOP_TESTING.md"]
    rt_list = dec_reopen_triggers if dec_reopen_triggers is not None else ["Reopen when requirements change"]
    ev_yaml = "\n".join(f'  - "{e}"' for e in ev_list)
    rt_yaml = "\n".join(f'  - "{r}"' for r in rt_list)
    (spec_dir / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        'title: "Control Loop Gain Selection"\n'
        f"status: {dec_status}\n"
        "evidence_refs:\n"
        f"{ev_yaml}\n"
        "reopen_triggers:\n"
        f"{rt_yaml}\n"
        "anti_specs:\n"
        '  - "Never disable fault latch"\n'
        "capabilities: [CAP-001]\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        f"{dec_extra_fm}"
        "---\n\n"
        "## Context & Evidence\nControl loop parameters.\n\n"
        "## Decision\nUse bounded PID gains.\n\n"
        "## Anti-Specs (Do Not Rebuild)\nNever bypass safety limits.\n",
        encoding="utf-8",
    )

    if include_hazard:
        (spec_dir / "hazards").mkdir(parents=True, exist_ok=True)
        (spec_dir / "hazards" / "HAZ-001.md").write_text(
            "---\n"
            "id: HAZ-001\n"
            'title: "Actuator Overcurrent"\n'
            "severity: high\n"
            "status: mitigated\n"
            "affected_nodes: [ctrl_core]\n"
            "capabilities: [CAP-001]\n"
            "mitigated_by_decisions: [DEC-001]\n"
            "mitigating_contracts: []\n"
            "verification_tests:\n"
            "  - tests/test_sim_contract.py::test_sim_step\n"
            "negative_verification_tests:\n"
            "  - tests/test_sim_contract.py::test_sim_reject_oob\n"
            "reopen_triggers:\n"
            '  - "Hardware benchtop thermal drift exceeds 10C"\n'
            f"{haz_extra_fm}"
            "---\n\n"
            "Overcurrent mitigation safety case.\n",
            encoding="utf-8",
        )

    if ledger_rows is not None:
        ledger_path = root / "experiments" / "ledger.jsonl"
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger_path.write_text(
            "\n".join(json.dumps(r) for r in ledger_rows) + "\n",
            encoding="utf-8",
        )


class TestSimCoverageAndUncalibratedGate(unittest.TestCase):
    def test_all_three_sim_coverage_modes_compile_and_surface_in_context_scorecard_audit_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dec_sc = (
                "sim_coverage:\n"
                "  mode: sim_modeled_uncalibrated\n"
                "  sim_tests:\n"
                "    - tests/test_sim_contract.py::test_sim_step\n"
                "  hw_gate_refs:\n"
                '    - "issue:123"\n'
                '    - "doc:docs/BENCHTOP_TESTING.md"\n'
                '  calibration_flag: "modeled_before_calibration"\n'
            )
            haz_sc = (
                "sim_coverage:\n"
                "  mode: hw_only_not_sim_modelable\n"
                "  hw_gate_refs:\n"
                '    - "doc:docs/BENCHTOP_TESTING.md"\n'
                '    - "issue:124"\n'
            )
            _init_sim_repo(
                root,
                spec_cfg={
                    "require_sim_coverage_on_hazards": True,
                    "require_sim_coverage_on_decisions": True,
                    "forbid_uncalibrated_sim_for_accepted": True,
                },
                dec_status="provisional",
                dec_extra_fm=dec_sc,
                haz_extra_fm=haz_sc,
            )

            # Add a second accepted decision with mode == sim_executable
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                (root / "spec" / "capabilities" / "CAP-001.md")
                .read_text(encoding="utf-8")
                .replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]"),
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                "---\n"
                "id: DEC-002\n"
                'title: "Deterministic Estimator"\n'
                "status: accepted\n"
                "evidence_refs:\n"
                '  - "test:tests/test_sim_contract.py"\n'
                "reopen_triggers:\n"
                '  - "Sensor rate changes"\n'
                "anti_specs:\n"
                '  - "Never skip state clamping"\n'
                "capabilities: [CAP-001]\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "sim_coverage:\n"
                "  mode: sim_executable\n"
                "  sim_tests:\n"
                "    - tests/test_sim_contract.py::test_sim_step\n"
                "---\n\n"
                "## Context & Evidence\nVerified in sim.\n\n"
                "## Decision\nRun estimator.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNever skip clamping.\n",
                encoding="utf-8",
            )

            val = validate_spec(root, use_cache=False)
            self.assertTrue(val["ok"], val["errors"])
            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])

            graph = json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            decs_by_id = {d["id"]: d for d in graph["decisions"]}
            hazs_by_id = {h["id"]: h for h in graph["hazards"]}
            self.assertEqual(decs_by_id["DEC-001"]["sim_coverage"]["mode"], "sim_modeled_uncalibrated")
            self.assertEqual(
                decs_by_id["DEC-001"]["sim_coverage"]["calibration_flag"], "modeled_before_calibration"
            )
            self.assertEqual(decs_by_id["DEC-002"]["sim_coverage"]["mode"], "sim_executable")
            self.assertEqual(
                decs_by_id["DEC-002"]["sim_coverage"]["sim_tests"],
                ["tests/test_sim_contract.py::test_sim_step"],
            )
            self.assertEqual(hazs_by_id["HAZ-001"]["sim_coverage"]["mode"], "hw_only_not_sim_modelable")

            # 1. --context-for surfaces sim_coverage in JSON and Markdown (full & compact)
            ctx = query_spec_context(root, ["src/controller.py"])
            self.assertTrue(ctx["ok"])
            buf_ctx = io.StringIO()
            with redirect_stdout(buf_ctx):
                rc_ctx = spec_main(["--repo-root", str(root), "--context-for", "src/controller.py"])
            self.assertEqual(rc_ctx, 0)
            ctx_md = buf_ctx.getvalue()
            self.assertIn("sim_coverage: mode=`sim_modeled_uncalibrated`", ctx_md)
            self.assertIn("sim_coverage: mode=`sim_executable`", ctx_md)
            self.assertIn("sim_coverage: mode=`hw_only_not_sim_modelable`", ctx_md)

            buf_compact = io.StringIO()
            with redirect_stdout(buf_compact):
                rc_compact = spec_main(["--repo-root", str(root), "--context-for", "src/controller.py", "--compact"])
            self.assertEqual(rc_compact, 0)
            self.assertIn("[sim_coverage: `sim_executable`]", buf_compact.getvalue())

            # 2. --scorecard surfaces sim_coverage summary
            buf_sc = io.StringIO()
            with redirect_stdout(buf_sc):
                rc_sc = spec_main(["--repo-root", str(root), "--scorecard", "--json"])
            self.assertEqual(rc_sc, 0)
            sc_payload = json.loads(buf_sc.getvalue())["scorecard"]
            self.assertTrue(sc_payload["sim_coverage"]["applicable"])
            self.assertEqual(sc_payload["sim_coverage"]["decisions_by_mode"]["sim_executable"], 1)
            self.assertEqual(sc_payload["sim_coverage"]["decisions_by_mode"]["sim_modeled_uncalibrated"], 1)
            self.assertEqual(sc_payload["sim_coverage"]["hazards_by_mode"]["hw_only_not_sim_modelable"], 1)

            # 3. --audit-gaps surfaces sim_coverage status and zero missing required classifications
            buf_gaps = io.StringIO()
            with redirect_stdout(buf_gaps):
                rc_gaps = spec_main(["--repo-root", str(root), "--audit-gaps", "--json"])
            self.assertEqual(rc_gaps, 0)
            gaps_payload = json.loads(buf_gaps.getvalue())["audit_gaps"]
            self.assertTrue(gaps_payload["sim_coverage"]["applicable"])
            self.assertEqual(gaps_payload["missing_required_sim_coverage_ids"], [])

            buf_gaps_md = io.StringIO()
            with redirect_stdout(buf_gaps_md):
                rc_gaps_md = spec_main(["--repo-root", str(root), "--audit-gaps"])
            self.assertEqual(rc_gaps_md, 0)
            self.assertIn("Simulation & Hardware Coverage (`sim_coverage`)", buf_gaps_md.getvalue())

    def test_classic_repo_omitting_sim_coverage_stays_clean_and_omits_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(root, dec_status="accepted")
            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])
            graph = json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            self.assertNotIn("sim_coverage", graph["decisions"][0])
            self.assertNotIn("sim_coverage", graph["hazards"][0])

    def test_forbid_uncalibrated_sim_for_accepted_and_ledger_calibration_status(self) -> None:
        # 1. Accepted decision with sim_modeled_uncalibrated fails closed
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dec_sc = (
                "sim_coverage:\n"
                "  mode: sim_modeled_uncalibrated\n"
                "  sim_tests:\n"
                "    - tests/test_sim_contract.py::test_sim_step\n"
                "  hw_gate_refs:\n"
                '    - "issue:123"\n'
                '  calibration_flag: "modeled_before_calibration"\n'
            )
            _init_sim_repo(
                root,
                spec_cfg={"forbid_uncalibrated_sim_for_accepted": True},
                dec_status="accepted",
                dec_extra_fm=dec_sc,
                dec_evidence_refs=["test:tests/test_sim_contract.py"],
            )
            val = validate_spec(root, use_cache=False)
            self.assertFalse(val["ok"])
            self.assertTrue(any("[SpecUncalibratedSimAccepted]" in e for e in val["errors"]), val["errors"])

        # 2. Accepted decision citing modeled_uncalibrated ledger run without empirical run/test/audit fails closed
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(
                root,
                spec_cfg={"forbid_uncalibrated_sim_for_accepted": True},
                dec_status="accepted",
                dec_evidence_refs=["run:sim-sweep-01"],
                ledger_rows=[
                    {
                        "schema_version": "1.0",
                        "run_id": "sim-sweep-01",
                        "status": "promoted",
                        "calibration_status": "modeled_uncalibrated",
                        "metrics": {"loss": 0.1},
                    }
                ],
            )
            val = validate_spec(root, verify_ledger=True, use_cache=False)
            self.assertFalse(val["ok"])
            self.assertTrue(any("[SpecUncalibratedSimAccepted]" in e and "sim-sweep-01" in e for e in val["errors"]), val["errors"])

            # Adding an empirical calibration ledger run allows acceptance
            ledger_path = root / "experiments" / "ledger.jsonl"
            upsert_experiment_run(
                {
                    "run_id": "bench-cal-01",
                    "status": "promoted",
                    "calibration_status": "empirical",
                    "metrics": {"loss": 0.08},
                },
                ledger_path=ledger_path,
            )
            ver_ok = verify_ledger_file(ledger_path)
            self.assertTrue(ver_ok["ok"], ver_ok["issues"])

            dec_path = root / "spec" / "decisions" / "DEC-001.md"
            dec_path.write_text(
                dec_path.read_text(encoding="utf-8").replace(
                    '  - "run:sim-sweep-01"',
                    '  - "run:sim-sweep-01"\n  - "run:bench-cal-01"',
                ),
                encoding="utf-8",
            )
            val_ok = validate_spec(root, verify_ledger=True, use_cache=False)
            self.assertTrue(val_ok["ok"], val_ok["errors"])

            # Invalid calibration_status fails closed in ledger upsert & verify
            with self.assertRaises(ValueError):
                upsert_experiment_run(
                    {"run_id": "bad-cal", "status": "ablation", "calibration_status": "guesstimate"},
                    ledger_path=ledger_path,
                )
            with ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"run_id": "bad-raw", "status": "ablation", "calibration_status": "wrong"}) + "\n")
            ver_bad = verify_ledger_file(ledger_path)
            self.assertFalse(ver_bad["ok"])
            self.assertTrue(any("calibration_status" in iss for iss in ver_bad["issues"]), ver_bad["issues"])

        # 3. Accepted decision citing assumption: + doc: (no empirical run/test/audit) fails closed
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(
                root,
                spec_cfg={"forbid_uncalibrated_sim_for_accepted": True},
                dec_status="accepted",
                dec_evidence_refs=["assumption:drag_model_v1", "doc:docs/BENCHTOP_TESTING.md"],
            )
            val = validate_spec(root, use_cache=False)
            self.assertFalse(val["ok"])
            self.assertTrue(any("[SpecUncalibratedSimAccepted]" in e and "assumption:" in e for e in val["errors"]), val["errors"])

    def test_negative_invalid_missing_sim_coverage_and_required_config_gates_fail_closed(self) -> None:
        # 1. Invalid mode & unknown key
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(
                root,
                dec_extra_fm="sim_coverage:\n  mode: bogus_mode\n  extra_key: 1\n",
            )
            val = validate_spec(root, use_cache=False)
            self.assertFalse(val["ok"])
            self.assertTrue(any("unknown key" in e for e in val["errors"]), val["errors"])
            self.assertTrue(any("invalid sim_coverage.mode" in e for e in val["errors"]), val["errors"])

        # 2. sim_executable missing sim_tests & nonexistent AST node ID
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(
                root,
                dec_extra_fm="sim_coverage:\n  mode: sim_executable\n  sim_tests: []\n",
                haz_extra_fm=(
                    "sim_coverage:\n"
                    "  mode: sim_executable\n"
                    "  sim_tests:\n"
                    "    - tests/test_sim_contract.py::does_not_exist\n"
                ),
            )
            val = validate_spec(root, use_cache=False)
            self.assertFalse(val["ok"])
            self.assertTrue(any("requires non-empty 'sim_tests'" in e for e in val["errors"]), val["errors"])
            self.assertTrue(any("does_not_exist" in e for e in val["errors"]), val["errors"])

        # 3. sim_modeled_uncalibrated missing hw_gate_refs/calibration trigger and missing calibration_flag/assumption
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(
                root,
                dec_extra_fm=(
                    "sim_coverage:\n"
                    "  mode: sim_modeled_uncalibrated\n"
                    "  sim_tests:\n"
                    "    - tests/test_sim_contract.py::test_sim_step\n"
                ),
                dec_reopen_triggers=["Reopen on API rename"],
            )
            val = validate_spec(root, use_cache=False)
            self.assertFalse(val["ok"])
            self.assertTrue(any("hw_gate_refs" in e for e in val["errors"]), val["errors"])
            self.assertTrue(any("calibration_flag" in e for e in val["errors"]), val["errors"])

        # 4. hw_only_not_sim_modelable missing hw_gate_refs and missing doc file
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(
                root,
                dec_extra_fm="sim_coverage:\n  mode: hw_only_not_sim_modelable\n",
                haz_extra_fm=(
                    "sim_coverage:\n"
                    "  mode: hw_only_not_sim_modelable\n"
                    "  hw_gate_refs:\n"
                    '    - "doc:docs/MISSING_BENCH.md"\n'
                ),
            )
            val = validate_spec(root, use_cache=False)
            self.assertFalse(val["ok"])
            self.assertTrue(any("requires non-empty 'hw_gate_refs'" in e for e in val["errors"]), val["errors"])
            self.assertTrue(any("MISSING_BENCH.md" in e for e in val["errors"]), val["errors"])

        # 5. require_sim_coverage_on_decisions & require_sim_coverage_on_hazards fail closed and report in --audit-gaps
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(
                root,
                spec_cfg={
                    "require_sim_coverage_on_decisions": True,
                    "require_sim_coverage_on_hazards": True,
                },
            )
            val = validate_spec(root, use_cache=False)
            self.assertFalse(val["ok"])
            self.assertTrue(any("[SpecSimCoverageMissing]" in e and "DEC-001" in e for e in val["errors"]), val["errors"])
            self.assertTrue(any("[SpecSimCoverageMissing]" in e and "HAZ-001" in e for e in val["errors"]), val["errors"])

            buf_gaps = io.StringIO()
            with redirect_stdout(buf_gaps):
                rc_gaps = spec_main(["--repo-root", str(root), "--audit-gaps", "--json"])
            self.assertEqual(rc_gaps, 0)
            gaps_data = json.loads(buf_gaps.getvalue())["audit_gaps"]
            self.assertEqual(gaps_data["missing_required_sim_coverage_ids"], ["DEC-001", "HAZ-001"])

        # 6. Non-bool config values fail closed with ConfigError
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_sim_repo(root, spec_cfg={"forbid_uncalibrated_sim_for_accepted": "yes"})
            with self.assertRaises(ConfigError):
                load_config(root)


if __name__ == "__main__":
    unittest.main()
