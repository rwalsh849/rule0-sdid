"""Unit and fail-closed negative tests for native sim_coverage compilation and uncalibrated-sim accepted gate (#82)."""

from __future__ import annotations

import ast
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_review_pillars import compute_sdid_review_pack_pillars
from sdid._spec_scorecard import build_sdid_scorecard
from sdid.config import ConfigError, load_config
from sdid.ledger import upsert_experiment_run, verify_ledger_file
from sdid.spec import (
    audit_accepted_spec_amendments,
    compile_index,
    defrag_pending_fragments,
    export_assurance_brief,
    main as spec_main,
    query_spec_context,
    validate_spec,
)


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

    def test_sim_coverage_frontmatter_supported_across_all_six_spec_surfaces(self) -> None:
        """Issue #90: sim_coverage on DEC-*/HAZ-*.md works across amendments, context bodies, assurance, defrag, review-pack, and scorecard."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dec_sim = (
                "sim_coverage:\n"
                "  mode: sim_executable\n"
                "  sim_tests:\n"
                '    - "tests/test_sim_contract.py::test_sim_step"\n'
            )
            haz_sim = (
                "sim_coverage:\n"
                "  mode: sim_modeled_uncalibrated\n"
                "  sim_tests:\n"
                '    - "tests/test_sim_contract.py::test_sim_reject_oob"\n'
                "  hw_gate_refs:\n"
                '    - "doc:docs/BENCHTOP_TESTING.md"\n'
                '  calibration_flag: "uncalibrated thermal model"\n'
            )
            _init_sim_repo(
                root,
                dec_status="accepted",
                dec_evidence_refs=["test:tests/test_sim_contract.py"],
                dec_extra_fm=dec_sim,
                haz_extra_fm="",
            )
            compile_index(root)

            def _git(*args: str) -> str:
                proc = subprocess.run(
                    ["git", "-C", str(root), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15.0,
                )
                return proc.stdout.strip()

            _git("init", "-b", "main")
            _git("config", "user.email", "test@example.com")
            _git("config", "user.name", "Test")
            _git("add", "-A")
            _git("commit", "-m", "init with accepted DEC sim_coverage")
            base_sha = _git("rev-parse", "HEAD")

            # Commit 2: add sim_coverage to HAZ-001.md AND edit DEC-001.md anti_specs + HAZ-001.md reopen_triggers
            haz_path = root / "spec" / "hazards" / "HAZ-001.md"
            haz_text = haz_path.read_text(encoding="utf-8")
            self.assertIn('  - "Hardware benchtop thermal drift exceeds 10C"\n', haz_text)
            haz_text = haz_text.replace(
                '  - "Hardware benchtop thermal drift exceeds 10C"\n',
                f'  - "Hardware benchtop thermal drift exceeds 10C"\n  - "Thermal model drift exceeds 5%"\n{haz_sim}',
            )
            haz_path.write_text(haz_text, encoding="utf-8")

            dec_path = root / "spec" / "decisions" / "DEC-001.md"
            dec_text = dec_path.read_text(encoding="utf-8")
            self.assertIn('  - "Never disable fault latch"\n', dec_text)
            dec_text = dec_text.replace(
                '  - "Never disable fault latch"\n',
                '  - "Never disable fault latch"\n  - "Never disable watchdog"\n',
            )
            dec_path.write_text(dec_text, encoding="utf-8")
            compile_index(root)
            _git("add", "-A")
            _git("commit", "-m", "add sim_coverage to HAZ-001 and update triggers/anti_specs")
            head_sha = _git("rev-parse", "HEAD")

            cfg = load_config(root)

            # 1. _spec_diff_audits.py: audit_accepted_spec_amendments parses both DEC & HAZ sim_coverage cleanly
            amend_res = audit_accepted_spec_amendments(
                root, base_ref=base_sha, config=cfg, fail_on_unacked=False
            )
            self.assertEqual(
                [e for e in amend_res.get("errors", ()) if "[SpecAmendments]" in e],
                [],
                amend_res,
            )

            # 2. _spec_analysis.py: --context-for --include-bodies succeeds on DEC + HAZ with sim_coverage
            ctx = query_spec_context(root, ["src/controller.py"], include_bodies=True, config=cfg)
            self.assertTrue(ctx["ok"], ctx)
            self.assertTrue(any(d["id"] == "DEC-001" and d.get("body") for d in ctx["decisions"]))
            self.assertTrue(any(h["id"] == "HAZ-001" and h.get("body") for h in ctx["hazards"]))

            # 3. _spec_assurance.py: --export-assurance-brief leak screening succeeds on DEC + HAZ with sim_coverage
            brief_res = export_assurance_brief(root, redaction_level="public", config=cfg)
            self.assertTrue(brief_res["ok"], brief_res)

            # 4. _spec_review_pillars.py: anti_spec / reopen_trigger edits on sim_coverage docs are NOT silently skipped
            pillars = compute_sdid_review_pack_pillars(
                root,
                cfg,
                {
                    "eff_base_ref": base_sha,
                    "merge_base_sha": base_sha,
                    "git_head_sha": head_sha,
                    "diff_entries": [
                        ("M", "spec/decisions/DEC-001.md", "spec/decisions/DEC-001.md"),
                        ("M", "spec/hazards/HAZ-001.md", "spec/hazards/HAZ-001.md"),
                    ],
                },
            )
            pillar_design = pillars.get("pillar_design") or {}
            tamper_alerts = pillar_design.get("tamper_alerts") or {}
            anti_edits = tamper_alerts.get("anti_spec_or_trigger_edits") or []
            self.assertTrue(any("DEC-001" in e for e in anti_edits), pillar_design)
            self.assertTrue(any("HAZ-001" in e for e in anti_edits), pillar_design)

            # 5. _spec_scorecard.py: historical DEC-001 with sim_coverage parses with 0 stderr warnings
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                sc = build_sdid_scorecard(root, config=cfg)
            self.assertNotIn("skipping malformed historical DEC", err_buf.getvalue())
            self.assertGreaterEqual(sc["design_survival"]["total_decisions_tracked"], 1)

            # 6. _spec_pending.py: --defrag appends structured fields to DEC-001 & HAZ-001 while preserving sim_coverage
            pending_dir = root / "spec" / "pending"
            pending_dir.mkdir(parents=True, exist_ok=True)
            (pending_dir / "001_dec_delta.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 10\n"
                "evidence_refs: [issue:90]\n"
                "reopen_triggers: [If hardware revision changes]\n"
                "---\n",
                encoding="utf-8",
            )
            (pending_dir / "002_haz_delta.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [HAZ-001]\n"
                "source_pr: 10\n"
                "reopen_triggers: [If enclosure airflow changes]\n"
                "---\n",
                encoding="utf-8",
            )
            defrag_res = defrag_pending_fragments(root, dry_run=False, config=cfg)
            self.assertTrue(defrag_res["ok"], defrag_res)
            self.assertIn("If hardware revision changes", dec_path.read_text(encoding="utf-8"))
            self.assertIn("sim_coverage:", dec_path.read_text(encoding="utf-8"))
            self.assertIn("If enclosure airflow changes", haz_path.read_text(encoding="utf-8"))
            self.assertIn("sim_coverage:", haz_path.read_text(encoding="utf-8"))
            val_after = validate_spec(root, use_cache=False)
            self.assertTrue(val_after["ok"], val_after["errors"])

    def test_ast_guard_all_dec_frontmatter_callers_pass_structured_mapping_keys(self) -> None:
        """Issue #90 defense-loop guard: every parse_yaml_subset_frontmatter() caller passing flat_mapping_keys must also pass structured_mapping_keys."""
        sdid_dir = Path(__file__).resolve().parent.parent / "sdid"
        missing: list[str] = []
        for py_path in sorted(sdid_dir.glob("*.py")):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
                if name != "parse_yaml_subset_frontmatter":
                    continue
                kw_names = {kw.arg for kw in node.keywords if kw.arg}
                if "flat_mapping_keys" in kw_names and "structured_mapping_keys" not in kw_names:
                    missing.append(f"{py_path.name}:{node.lineno}")
        self.assertEqual(missing, [], f"DEC/HAZ frontmatter callers missing structured_mapping_keys: {missing}")


if __name__ == "__main__":
    unittest.main()
