"""Unit tests for proactive SDID `--advise` signals and `EVAL-*` FP error-audit gates (`#59`, `#60`)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_evals import analyze_hill_climbing, render_hill_climbing_markdown
from sdid.config import load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import validate_spec
from sdid.split_audit import audit_hard_negative_mining


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _scaffold_ml_repo(
    root: Path,
    *,
    eval_extra_fm: str = "",
    ledger_rows: list[dict],
    project_goals: str = '  - "false_positives_per_100 <= 2.0"\n  - "recall_at_op_point >= 0.90"\n',
    bsf_run_id: str = "run-001",
    bsf_status: str = "below_goal",
) -> None:
    _write_json(
        root / ".agents" / "sdid.json",
        {
            "schema_version": "1.0",
            "spec": {
                "spec_dir": "spec",
                "ledger_paths": ["experiments/ledger.jsonl"],
            },
            "ledger": {
                "default_ledger_relpath": "experiments/ledger.jsonl",
            },
        },
    )
    _write_json(
        root / "spec" / "architecture" / "system_graph.json",
        {
            "schema_version": "1.0",
            "nodes": [
                {
                    "id": "detector",
                    "name": "Detector",
                    "tier": "domain",
                    "development_track": "research",
                    "purpose": "Object detector",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-001"],
                    "module_globs": ["src/*.py"],
                }
            ],
        },
    )
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    _write_text(root / "src" / "detector.py", "def detect():\n    return []\n")
    _write_text(
        root / "spec" / "capabilities" / "CAP-001.md",
        "---\n"
        "id: CAP-001\n"
        "title: Detector\n"
        "status: active\n"
        "owner_node: detector\n"
        "tier: domain\n"
        "schemas: []\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nDetects targets.\n\n"
        "## Fail-Closed Invariants\n- Reject malformed frames.\n\n"
        "## Abstract Operator Affordances\n- Run detector.\n",
    )
    _write_text(
        root / "spec" / "evals" / "EVAL-DET-001.md",
        "---\n"
        "id: EVAL-DET-001\n"
        "title: Detector Offline Eval\n"
        "eval_suite: det_v1\n"
        "eval_kind: ml_dataset\n"
        "grounding: offline_real_data\n"
        "valid_for: [detector_selection]\n"
        "invalid_for: [live_deployment]\n"
        "measures_metrics: [false_positives_per_100, recall_at_op_point, mAP50_95]\n"
        "watch_paths: [src/detector.py]\n"
        "anti_specs:\n"
        '  - "Never tune thresholds on locked holdout"\n'
        "requires_split_audit: false\n"
        f"{eval_extra_fm}"
        "---\n\n"
        "## Protocol & Grounding\nOffline real-data evaluation.\n\n"
        "## Anti-Specs (How Not to Measure)\nNever peek at locked holdout.\n",
    )
    _write_text(
        root / "spec" / "decisions" / "DEC-001.md",
        "---\n"
        "id: DEC-001\n"
        "title: Detector Hill-Climb Track\n"
        "status: provisional\n"
        "capabilities: [CAP-001]\n"
        "anti_specs:\n"
        '  - "Never accept recall collapse"\n'
        "reopen_triggers:\n"
        '  - "Goal gap closes"\n'
        'evidence_refs: ["run:run-001"]\n'
        "source_issues: [1]\n"
        "source_prs: []\n"
        "resolution_mode: metric_then_human\n"
        "eval_ref: EVAL-DET-001\n"
        "project_goals:\n"
        f"{project_goals}"
        "objective: minimize:false_positives_per_100\n"
        "best_so_far:\n"
        f"  run_id: {bsf_run_id}\n"
        f"  status: {bsf_status}\n"
        "---\n\n"
        "## Decision\nTrack hill-climbing runs.\n\n"
        "## Context & Evidence\nOptimize detector precision while keeping recall floor.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- Never accept recall collapse.\n",
    )
    ledger_path = root / "experiments" / "ledger.jsonl"
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text(
        "\n".join(json.dumps(r) for r in ledger_rows) + ("\n" if ledger_rows else ""),
        encoding="utf-8",
    )


class TestSdidAdviseBurndownAndMlGates(unittest.TestCase):
    def test_numeric_ratchet_burndown_and_empty_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_json(
                root / ".agents" / "sdid.json",
                {
                    "schema_version": "1.0",
                    "spec": {
                        "spec_dir": "spec",
                        "enforce_numeric_bounds": True,
                        "enforce_si_units": True,
                        "numeric_audit_ratchet": "spec/numeric_ratchet.json",
                    },
                },
            )
            _write_json(
                root / "spec" / "numeric_ratchet.json",
                {
                    "bounds_allowlist": [
                        "spec/schemas/a.schema.json#properties.speed",
                        "spec/schemas/a.schema.json#properties.accel",
                    ],
                    "units_allowlist": [
                        "spec/schemas/a.schema.json#properties.speed",
                        "spec/capabilities/CAP-001.md:14#timeout",
                        "spec/decisions/DEC-001.md#threshold",
                    ],
                },
            )
            plugin = SdidPlugin()
            recs = plugin.on_advise(root, load_config(root))
            rec_by_id = {r["id"]: r for r in recs}
            self.assertIn("sdid_numeric_ratchet_burndown", rec_by_id)
            rec = rec_by_id["sdid_numeric_ratchet_burndown"]
            self.assertEqual(rec["level"], 2)
            self.assertEqual(rec["priority"], "medium")
            self.assertEqual(rec["priority_rank"], 34)
            self.assertEqual(rec["bounds_allowlist_count"], 2)
            self.assertEqual(rec["units_allowlist_count"], 3)
            self.assertEqual(rec["units_schema_count"], 1)
            self.assertEqual(rec["units_markdown_count"], 2)
            self.assertEqual(rec["file_count"], 3)
            self.assertEqual(rec["top_files"][0], {"file": "spec/schemas/a.schema.json", "count": 3})

            # Empty allowlists suppress the advisory completely
            _write_json(
                root / "spec" / "numeric_ratchet.json",
                {"bounds_allowlist": [], "units_allowlist": []},
            )
            recs_empty = plugin.on_advise(root, load_config(root))
            self.assertNotIn("sdid_numeric_ratchet_burndown", {r["id"] for r in recs_empty})

    def test_unmapped_sibling_modules_and_wildcard_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_json(
                root / ".agents" / "sdid.json",
                {
                    "schema_version": "1.0",
                    "spec": {
                        "spec_dir": "spec",
                        "source_extensions": [".py"],
                        "module_coverage_ignore_globs": ["**/__init__.py"],
                    },
                },
            )
            _write_json(
                root / "spec" / "architecture" / "system_graph.json",
                {
                    "schema_version": "1.0",
                    "nodes": [
                        {
                            "id": "tooling",
                            "module_globs": ["scripts/a.py", "scripts/b.py"],
                        },
                        {
                            "id": "wildcard_pkg",
                            "module_globs": ["pkg/*.py", "pkg/one.py", "pkg/two.py"],
                        },
                    ],
                },
            )
            for rel in (
                "scripts/a.py",
                "scripts/b.py",
                "scripts/c.py",
                "scripts/__init__.py",
                "scripts/notes.md",
                "pkg/one.py",
                "pkg/two.py",
                "pkg/three.py",
            ):
                _write_text(root / rel, "# file\n")

            plugin = SdidPlugin()
            recs = plugin.on_advise(root, load_config(root))
            rec_by_id = {r["id"]: r for r in recs}
            self.assertIn("sdid_unmapped_sibling_modules", rec_by_id)
            sib = rec_by_id["sdid_unmapped_sibling_modules"]
            self.assertEqual(sib["level"], 2)
            self.assertEqual(sib["priority"], "low")
            self.assertEqual(sib["priority_rank"], 37)
            self.assertEqual(
                sib["unmapped_siblings"],
                [{"file": "scripts/c.py", "directory": "scripts", "candidate_nodes": ["tooling"]}],
            )

            # Adding wildcard glob to `scripts/` suppresses the advisory
            _write_json(
                root / "spec" / "architecture" / "system_graph.json",
                {
                    "schema_version": "1.0",
                    "nodes": [
                        {
                            "id": "tooling",
                            "module_globs": ["scripts/a.py", "scripts/b.py", "scripts/*.py"],
                        },
                    ],
                },
            )
            recs_wc = plugin.on_advise(root, load_config(root))
            self.assertNotIn("sdid_unmapped_sibling_modules", {r["id"] for r in recs_wc})

    def test_ml_unmined_fp_gap_and_missing_section7_gates_and_capacity_wall_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _scaffold_ml_repo(
                root,
                ledger_rows=[
                    {
                        "run_id": "run-001",
                        "eval_suite": "det_v1",
                        "status": "promoted",
                        "params": {"pretrain_weights": "weights/base.pt"},
                        "metrics": {"false_positives_per_100": 6.5, "recall_at_op_point": 0.94},
                    }
                ],
            )
            cfg = load_config(root)
            val = validate_spec(root, config=cfg)
            self.assertTrue(val["ok"], msg=val["errors"])
            hc = analyze_hill_climbing(root, val, cfg)
            self.assertEqual(hc["counts"]["unmined_fp_gap_advisories"], 1)
            self.assertIsNotNone(hc["tracks"][0]["unmined_fp_gap_advisory"])
            md = render_hill_climbing_markdown(hc)
            self.assertIn("ML_UNMINED_FP_GAP", md)

            plugin = SdidPlugin()
            recs = plugin.on_advise(root, cfg)
            rec_by_id = {r["id"]: r for r in recs}
            self.assertIn("sdid_ml_unmined_fp_gap", rec_by_id)
            self.assertEqual(rec_by_id["sdid_ml_unmined_fp_gap"]["priority"], "medium")
            self.assertIn("sdid_eval_missing_warmstart_or_selection_gate", rec_by_id)
            missing_gates = rec_by_id["sdid_eval_missing_warmstart_or_selection_gate"]["tracks"][0]["missing_gates"]
            self.assertIn("reject_noop_warmstart_export", missing_gates)
            self.assertIn("selection_metric_allowlist", missing_gates)
            self.assertIn("hard_negative_metrics", missing_gates)
            self.assertIn("requires_hard_negative_audit", missing_gates)

            # Logging a verified follow-up mining_round=1 suppresses `sdid_ml_unmined_fp_gap`
            verified_hna = audit_hard_negative_mining(
                [{"group": "train_g1", "content_hash": "a" * 64}],
                [{"group": "eval_g1", "content_hash": "b" * 64}],
                mining_round=1,
                source_split="train",
            )
            _scaffold_ml_repo(
                root,
                eval_extra_fm=(
                    "hard_negative_metrics: [false_positives_per_100]\n"
                    "positive_anchor_metrics: [recall_at_op_point]\n"
                    "requires_hard_negative_audit: true\n"
                    "reject_noop_warmstart_export: true\n"
                    "selection_metric_allowlist: [false_positives_per_100]\n"
                ),
                ledger_rows=[
                    {
                        "run_id": "run-001",
                        "eval_suite": "det_v1",
                        "status": "promoted",
                        "params": {"pretrain_weights": "weights/base.pt", "exported_epoch": 5, "warmup_epochs": 1},
                        "metrics": {"false_positives_per_100": 6.5, "recall_at_op_point": 0.94},
                    },
                    {
                        "run_id": "run-002",
                        "eval_suite": "det_v1",
                        "status": "completed",
                        "hard_negative_audit": verified_hna,
                        "metrics": {"false_positives_per_100": 3.5, "recall_at_op_point": 0.93},
                    },
                ],
            )
            cfg2 = load_config(root)
            recs2 = plugin.on_advise(root, cfg2)
            rec_ids2 = {r["id"] for r in recs2}
            self.assertNotIn("sdid_ml_unmined_fp_gap", rec_ids2)
            self.assertNotIn("sdid_eval_missing_warmstart_or_selection_gate", rec_ids2)

            # Capacity-wall stop rule suppresses `sdid_ml_unmined_fp_gap` even with mining_round=0
            _scaffold_ml_repo(
                root,
                ledger_rows=[
                    {
                        "run_id": "run-001",
                        "eval_suite": "det_v1",
                        "status": "promoted",
                        "metrics": {"false_positives_per_100": 6.5, "recall_at_op_point": 0.94},
                    },
                    *[
                        {
                            "run_id": f"run-dead-{idx}",
                            "eval_suite": "det_v1",
                            "status": "rejected_dead_end",
                            "metrics": {"false_positives_per_100": 7.0, "recall_at_op_point": 0.90},
                        }
                        for idx in range(5)
                    ],
                ],
            )
            val_cw = validate_spec(root, config=load_config(root))
            hc_cw = analyze_hill_climbing(root, val_cw, load_config(root))
            self.assertTrue(hc_cw["tracks"][0]["capacity_wall_warning"])
            self.assertIsNone(hc_cw["tracks"][0]["unmined_fp_gap_advisory"])

    def test_requires_fp_error_audit_fail_closed_and_holdout_leak_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Missing fp_audit_summary on promoted run fails closed in validate_spec & blocks candidate in hill-climb
            _scaffold_ml_repo(
                root,
                eval_extra_fm="requires_fp_error_audit: true\n",
                ledger_rows=[
                    {
                        "run_id": "run-001",
                        "eval_suite": "det_v1",
                        "status": "promoted",
                        "metrics": {"false_positives_per_100": 5.0, "recall_at_op_point": 0.92},
                    },
                    {
                        "run_id": "run-002",
                        "eval_suite": "det_v1",
                        "status": "completed",
                        "metrics": {"false_positives_per_100": 1.5, "recall_at_op_point": 0.93},
                    },
                ],
            )
            cfg = load_config(root)
            val_missing = validate_spec(root, config=cfg)
            self.assertFalse(val_missing["ok"])
            self.assertTrue(any("EvalFPErrorAuditMissing" in e for e in val_missing["errors"]))
            hc_missing = analyze_hill_climbing(root, val_missing, cfg)
            self.assertEqual(hc_missing["tracks"][0]["blocked_candidates"][0]["run_id"], "run-002")
            self.assertIn(
                "missing_or_invalid_fp_error_audit",
                hc_missing["tracks"][0]["blocked_candidates"][0]["block_reasons"],
            )

            # 2. Holdout split in fp_audit_summary fails closed with [EvalFPErrorAuditHoldoutLeak]
            _scaffold_ml_repo(
                root,
                eval_extra_fm="requires_fp_error_audit: true\n",
                ledger_rows=[
                    {
                        "run_id": "run-001",
                        "eval_suite": "det_v1",
                        "status": "promoted",
                        "fp_audit_summary": {"split": "locked_holdout", "top_fp_slices": {"glare": 12}},
                        "metrics": {"false_positives_per_100": 5.0, "recall_at_op_point": 0.92},
                    }
                ],
            )
            val_leak = validate_spec(root, config=load_config(root))
            self.assertFalse(val_leak["ok"])
            self.assertTrue(any("EvalFPErrorAuditHoldoutLeak" in e for e in val_leak["errors"]))

            # 3. Valid train/val-only fp_audit_summary passes cleanly
            _scaffold_ml_repo(
                root,
                eval_extra_fm="requires_fp_error_audit: true\n",
                ledger_rows=[
                    {
                        "run_id": "run-001",
                        "eval_suite": "det_v1",
                        "status": "promoted",
                        "fp_audit_summary": {"split": "val", "top_fp_slices": {"glare": 12, "shadow": 4}},
                        "metrics": {"false_positives_per_100": 1.4, "recall_at_op_point": 0.93},
                    }
                ],
                bsf_status="meets_goal",
            )
            val_ok = validate_spec(root, config=load_config(root))
            self.assertTrue(val_ok["ok"], msg=val_ok["errors"])

            # 4. Non-boolean requires_fp_error_audit fails closed
            _scaffold_ml_repo(
                root,
                eval_extra_fm='requires_fp_error_audit: "yes"\n',
                ledger_rows=[],
            )
            val_bad_type = validate_spec(root, config=load_config(root))
            self.assertFalse(val_bad_type["ok"])
            self.assertTrue(any("requires_fp_error_audit must be boolean" in e for e in val_bad_type["errors"]))

    def test_cold_audit_regressions_polyglot_siblings_metric_regex_and_fp_audit_hardening(self) -> None:
        from sdid._spec_advise import is_fp_or_precision_metric, validate_fp_error_audit_block

        # 1. `p_at` must not match `map_at_50`, `ap_at_50`, `overlap_at_50`, `gap_at_op_point`
        for non_fp in ("map_at_50", "mAP_at_50", "ap_at_50", "overlap_at_50", "gap_at_op_point", "cap_at_100"):
            self.assertFalse(is_fp_or_precision_metric(non_fp), msg=f"False positive on {non_fp!r}")
        for fp_m in ("p_at_5", "val_p_at_10", "precision_at_op_point", "false_positives_per_100"):
            self.assertTrue(is_fp_or_precision_metric(fp_m), msg=f"Missed FP/precision metric {fp_m!r}")

        # 2. Hardened validate_fp_error_audit_block rejects string holdout, type-mismatched split/splits, and dual-key bypass
        for bad_row in (
            {"run_id": "r1", "fp_audit_summary": "reports/locked_holdout_fp.md"},
            {"run_id": "r2", "fp_audit_summary": {"split": ["locked_holdout"]}},
            {"run_id": "r3", "fp_audit_summary": {"splits": "locked_holdout"}},
            {"run_id": "r4", "fp_audit_summary": {"mined_source_split": "locked_holdout"}},
            {"run_id": "r5", "fp_audit_summary": "ok_train_val.md", "fp_error_audit": {"split": "locked_holdout"}},
        ):
            errs = validate_fp_error_audit_block(bad_row)
            self.assertTrue(errs, msg=f"Expected fail-closed error for {bad_row!r}")

        # 3. Polyglot wildcard on `.py` must NOT suppress unmapped `.ts` siblings in the same directory
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_json(
                root / ".agents" / "sdid.json",
                {
                    "schema_version": "1.0",
                    "spec": {
                        "spec_dir": "spec",
                        "source_extensions": [".py", ".ts"],
                    },
                },
            )
            _write_json(
                root / "spec" / "architecture" / "system_graph.json",
                {
                    "schema_version": "1.0",
                    "nodes": [
                        {"id": "py_node", "module_globs": ["app/*.py"]},
                        {"id": "ts_node", "module_globs": ["app/a.ts", "app/b.ts"]},
                    ],
                },
            )
            for rel in ("app/m.py", "app/a.ts", "app/b.ts", "app/c.ts"):
                _write_text(root / rel, "// file\n")
            recs = SdidPlugin().on_advise(root, load_config(root))
            sib = next(r for r in recs if r["id"] == "sdid_unmapped_sibling_modules")
            self.assertEqual(
                sib["unmapped_siblings"],
                [{"file": "app/c.ts", "directory": "app", "candidate_nodes": ["ts_node"]}],
            )


if __name__ == "__main__":
    unittest.main()
