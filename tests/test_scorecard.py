"""Unit tests for SDID Design Survival / Design Redos Scorecard (`sdid spec --scorecard`, `SdidPlugin.on_scorecard`, `#46`)."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid import spec
from sdid._spec_scorecard import (
    _classify_design_vs_code_quadrant,
    build_sdid_scorecard,
    render_sdid_scorecard_markdown,
)
from sdid.rule0_plugin import SdidPlugin


def _git_commit_at(repo: Path, msg: str, ts: int) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "bot@example.com",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "bot@example.com",
        "GIT_AUTHOR_DATE": f"{ts} +0000",
        "GIT_COMMITTER_DATE": f"{ts} +0000",
    }
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True, timeout=15)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", msg], check=True, capture_output=True, env=env, timeout=15)
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, timeout=15).strip()


def _write_minimal_spec_repo(root: Path) -> None:
    (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "capabilities").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "contracts").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "sdid.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                "spec": {"spec_dir": "spec"},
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
                        "id": "core",
                        "name": "Core",
                        "tier": "core",
                        "purpose": "Core logic",
                        "depends_on": [],
                        "forbidden_deps": ["adapter"],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/core.py"],
                    },
                    {
                        "id": "adapter",
                        "name": "Adapter",
                        "tier": "adapter",
                        "purpose": "Adapter layer",
                        "depends_on": ["core"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/adapter.py"],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Core Capability\n"
        "status: active\n"
        "owner_node: core\n"
        "tier: core\n"
        "schemas: []\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nCore behavior.\n\n"
        "## Fail-Closed Invariants\n- Fail closed.\n\n"
        "## Abstract Operator Affordances\n- Run core.\n",
        encoding="utf-8",
    )


def _dec_md(
    dec_id: str,
    status: str,
    *,
    decision_text: str,
    evidence_refs: str = "[]",
    verification_tests: str = "[]",
    reopen_triggers: str = "[]",
) -> str:
    return (
        "---\n"
        f"id: {dec_id}\n"
        f"title: Decision {dec_id}\n"
        f"status: {status}\n"
        "owner_node: core\n"
        "tier: core\n"
        f"evidence_refs: {evidence_refs}\n"
        f"verification_tests: {verification_tests}\n"
        f"reopen_triggers: {reopen_triggers}\n"
        "operating_envelope:\n"
        "  max_latency_ms: 50\n"
        "---\n\n"
        "## Decision\n"
        f"{decision_text}\n\n"
        "## Rationale\nDeterministic choice.\n\n"
        "## Consequences\nBounded complexity.\n"
    )


class TestSdidDesignScorecard(unittest.TestCase):
    def test_dec_survival_lifecycle_vs_triggered_vs_unplanned_right_censoring_and_blast_radius(self) -> None:
        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            _write_minimal_spec_repo(root)

            # Day 0: DEC-001 starts provisional; DEC-002 accepted; DEC-003 accepted; DEC-004 stays stalled provisional
            (root / "src" / "core.py").write_text("\n".join(f"line_{i} = {i}" for i in range(10)) + "\n", encoding="utf-8")
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                _dec_md("DEC-001", "provisional", decision_text="Use exact hash table."),
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                _dec_md("DEC-002", "accepted", decision_text="Threshold is 0.5.", reopen_triggers='["EVAL-001 drops"]'),
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-003.md").write_text(
                _dec_md("DEC-003", "accepted", decision_text="Store payload in single column."),
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-004.md").write_text(
                _dec_md("DEC-004", "provisional", decision_text="Unresolved caching policy."),
                encoding="utf-8",
            )
            _git_commit_at(root, "feat: initial spec and core", base_ts)

            # Day 1 (24h later): DEC-001 promoted provisional -> accepted (T_design = 24h, NOT a redo!)
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                _dec_md("DEC-001", "accepted", decision_text="Use exact hash table."),
                encoding="utf-8",
            )
            _git_commit_at(root, "docs(spec): promote DEC-001 to accepted", base_ts + 1 * day)

            # Day 3: DEC-001 gets verification_tests + evidence_refs appended (lifecycle progression -> NOT a redo!)
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                _dec_md(
                    "DEC-001",
                    "accepted",
                    decision_text="Use exact hash table.",
                    evidence_refs='["doc:spec/capabilities/CAP-001.md"]',
                    verification_tests='["tests/test_core.py::test_ok"]',
                ),
                encoding="utf-8",
            )
            _git_commit_at(root, "docs(spec): attach evidence_refs to DEC-001", base_ts + 3 * day)

            # Day 4: DEC-002 amended citing EVAL-001 reopen_trigger (Triggered Twin-Loop Reopen -> NOT unplanned redo!)
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                _dec_md(
                    "DEC-002",
                    "accepted",
                    decision_text="Threshold adjusted to 0.65 per EVAL-001.",
                    evidence_refs='["ledger:experiments/ledger.jsonl#run-42"]',
                    reopen_triggers='["EVAL-001 drops"]',
                ),
                encoding="utf-8",
            )
            _git_commit_at(root, "docs(spec): reopen DEC-002 on EVAL-001 reopen_trigger", base_ts + 4 * day)

            # Day 5: DEC-003 has an UNPLANNED core decision reversal + rewrites 4 lines of src/core.py (same commit)
            (root / "spec" / "decisions" / "DEC-003.md").write_text(
                _dec_md("DEC-003", "accepted", decision_text="Split payload across three normalized tables."),
                encoding="utf-8",
            )
            (root / "src" / "core.py").write_text(
                "\n".join(f"line_{i} = {i}" for i in range(6)) + "\n" + "\n".join(f"new_{i} = {i}" for i in range(4)) + "\n",
                encoding="utf-8",
            )
            _git_commit_at(root, "fix: redo DEC-003 storage layout", base_ts + 5 * day)

            # Day 6 (24h after DEC-003 redo, within 72h blast window): 2 more prod lines rewritten in src/core.py
            (root / "src" / "core.py").write_text(
                "\n".join(f"line_{i} = {i}" for i in range(4))
                + "\n"
                + "\n".join(f"v2_{i} = {i}" for i in range(2))
                + "\n"
                + "\n".join(f"new_{i} = {i}" for i in range(4))
                + "\n",
                encoding="utf-8",
            )
            _git_commit_at(root, "fix: finish DEC-003 follow-up migration", base_ts + 6 * day)

            # Day 12: DEC-005 newly accepted (only 3d old at as_of=Day 15 -> strictly right-censored from 7d/14d/30d!)
            (root / "spec" / "decisions" / "DEC-005.md").write_text(
                _dec_md("DEC-005", "accepted", decision_text="Fresh accepted decision."),
                encoding="utf-8",
            )
            _git_commit_at(root, "docs(spec): add DEC-005", base_ts + 12 * day)

            rep = build_sdid_scorecard(
                root,
                window_days=30,
                as_of_ts=base_ts + 15 * day,
                code_redos={"14d_pct": 10.0},
            )
            self.assertTrue(rep["human_diagnostic_only"])

            h7 = rep["design_survival"]["horizons"]["7d"]
            h14 = rep["design_survival"]["horizons"]["14d"]
            # At Day 15: DEC-001 (Day 1 -> 14d old), DEC-002 (Day 0 -> 15d), DEC-003 (Day 0 -> 15d) are observed (3).
            # DEC-005 (Day 12 -> 3d old) is strictly right-censored!
            self.assertEqual(h7["observed_accepted_decisions"], 3)
            self.assertEqual(h7["right_censored_decisions"], 1)
            self.assertEqual(h7["unplanned_redo_count"], 1)  # ONLY DEC-003
            self.assertEqual(h7["triggered_reopen_count"], 1)  # DEC-002
            self.assertEqual(h7["lifecycle_progression_count"], 1)  # DEC-001
            self.assertEqual(h7["unplanned_redo_pct"], 33.33)
            self.assertEqual(h7["survival_pct"], 66.67)
            self.assertEqual(h14["observed_accepted_decisions"], 3)
            self.assertEqual(h14["right_censored_decisions"], 1)

            # Blast radius: 4 lines in Day 5 commit + 2 lines in Day 6 commit = 6 prod LOC!
            br = rep["design_redo_blast_radius"]
            self.assertEqual(br["unplanned_redo_events_in_window"], 1)
            self.assertEqual(br["median_blast_radius_loc"], 6.0)
            self.assertEqual(br["max_blast_radius_loc"], 6)

            # T_design: DEC-001 took 24.0h; DEC-004 stalled >14d (15d old provisional)
            self.assertEqual(rep["median_t_design_hours"], 24.0)
            self.assertEqual(rep["provisional_stall"]["stalled_over_14d_count"], 1)
            self.assertEqual(rep["provisional_stall"]["stalled_ids"], ["DEC-004"])
            self.assertEqual(rep["provisional_stall"]["provisional_stall_rate_pct"], 100.0)

    def test_contract_schema_survival_system_graph_stability_coupling_and_hill_climbing_yield(self) -> None:
        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            _write_minimal_spec_repo(root)
            (root / "src" / "core.py").write_text("x = 1\n", encoding="utf-8")
            (root / "src" / "adapter.py").write_text("y = 2\n", encoding="utf-8")
            (root / "src" / "unmapped.py").write_text("z = 3\n", encoding="utf-8")
            (root / "spec" / "schemas" / "payload.schema.json").write_text(
                json.dumps(
                    {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "mode": {"type": "string", "enum": ["fast", "safe"]},
                        },
                        "required": ["id"],
                    }
                ),
                encoding="utf-8",
            )
            (root / "spec" / "contracts" / "CONTRACT-001-api.md").write_text(
                "## Invariants\n- Keep stable response\n- Never drop id field\n",
                encoding="utf-8",
            )
            _git_commit_at(root, "feat: baseline schemas contracts and graph", base_ts)

            # Day 2: Additive system_graph edit (adds new node `service`) -> healthy additive edit
            graph = json.loads((root / "spec" / "architecture" / "system_graph.json").read_text(encoding="utf-8"))
            graph["nodes"].append(
                {
                    "id": "service",
                    "name": "Service",
                    "tier": "domain",
                    "purpose": "Service layer",
                    "depends_on": ["core"],
                    "forbidden_deps": ["adapter"],
                    "capabilities": ["CAP-001"],
                    "module_globs": ["src/service.py"],
                }
            )
            (root / "spec" / "architecture" / "system_graph.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")
            (root / "src" / "service.py").write_text("s = 1\n", encoding="utf-8")
            _git_commit_at(root, "feat: add service node", base_ts + 2 * day)

            # Day 4: Boundary churn in system_graph (re-homes src/adapter.py to service AND relaxes core forbidden_deps)
            graph["nodes"][0]["forbidden_deps"] = []  # relaxed forbidden_dep!
            graph["nodes"][1]["module_globs"] = []
            graph["nodes"][2]["module_globs"].append("src/adapter.py")  # re-homed!
            (root / "spec" / "architecture" / "system_graph.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")
            # Breaking schema edit (removes enum member "safe")
            (root / "spec" / "schemas" / "payload.schema.json").write_text(
                json.dumps(
                    {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "mode": {"type": "string", "enum": ["fast"]},
                        },
                        "required": ["id"],
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_at(root, "refactor: re-home adapter and narrow schema enum", base_ts + 4 * day)

            # Day 5: feat commit touching both core.py and service.py (scatter = 2 nodes)
            (root / "src" / "core.py").write_text("x = 2\n", encoding="utf-8")
            (root / "src" / "service.py").write_text("s = 2\n", encoding="utf-8")
            _git_commit_at(root, "feat: wire core and service", base_ts + 5 * day)

            # Seed experiments/ledger.jsonl with 4 runs (2 promoted, 1 WARMSTART_NOOP_EPOCH0, 1 ENV_DRIFT + split_audit fail)
            (root / "experiments").mkdir(parents=True, exist_ok=True)
            t1 = "2025-10-12T00:00:00Z"
            t2 = "2025-10-19T00:00:00Z"
            rows = [
                {"run_id": "r1", "timestamp": t1, "status": "promoted", "metrics": {"f1": 0.70}},
                {"run_id": "r2", "timestamp": t1, "status": "rejected", "reason": "WARMSTART_NOOP_EPOCH0"},
                {
                    "run_id": "r3",
                    "timestamp": t2,
                    "status": "rejected",
                    "reason": "ENV_DRIFT",
                    "split_audit": {"ok": False},
                },
                {"run_id": "r4", "timestamp": t2, "status": "promoted", "metrics": {"f1": 0.84}},
            ]
            (root / "experiments" / "ledger.jsonl").write_text(
                "\n".join(json.dumps(r) for r in rows) + "\n",
                encoding="utf-8",
            )

            rep = build_sdid_scorecard(root, window_days=30, as_of_ts=base_ts + 16 * day, code_redos={"14d_pct": 5.0})

            # Contract/Schema survival: 1 of 2 (schema broke, contract survived) -> 50%
            cs7 = rep["contract_and_schema_survival"]["horizons"]["7d"]
            self.assertEqual(cs7["observed_artifacts"], 2)
            self.assertEqual(cs7["breaking_edit_count"], 1)
            self.assertEqual(cs7["survival_pct"], 50.0)

            # Architecture graph stability: 1 additive + 1 boundary churn (rehoming=1, forbidden_dep_relaxations=1) -> 50%
            ag14 = rep["architecture_graph_stability"]["windows"]["14d"]
            self.assertEqual(ag14["additive_edits"], 1)
            self.assertEqual(ag14["boundary_churn_edits"], 1)
            self.assertEqual(ag14["module_rehoming_count"], 1)
            self.assertEqual(ag14["forbidden_dep_relaxations"], 1)
            self.assertEqual(ag14["stability_pct"], 50.0)

            # Architectural coupling & module coverage: 3 covered (core, service, adapter) / 4 total (+ unmapped) = 75%
            ac = rep["architectural_coupling"]
            self.assertEqual(ac["module_coverage_pct"], 75.0)
            self.assertEqual(ac["total_graph_nodes"], 3)
            self.assertGreaterEqual(ac["max_nodes_per_feat_commit"], 2)
            self.assertIsNotNone(ac["avg_graph_pct_per_feat_commit"])

            # Hill-climbing yield & wasted-run avoidance
            hc = rep["hill_climbing_yield"]
            self.assertTrue(hc["applicable"])
            self.assertEqual(hc["total_runs"], 4)
            self.assertEqual(hc["promoted_runs"], 2)
            self.assertEqual(hc["promotion_yield_pct"], 50.0)
            self.assertEqual(hc["wasted_run_avoidance"]["warmstart_noop_epoch0"], 1)
            self.assertEqual(hc["wasted_run_avoidance"]["env_drift"], 1)
            self.assertEqual(hc["wasted_run_avoidance"]["split_leakage"], 1)
            self.assertEqual(hc["wasted_run_avoidance"]["total"], 3)
            self.assertIsNotNone(hc["validated_primary_metric_lift_per_week"])

    def test_four_quadrant_diagnosis_cli_and_sdid_plugin_on_scorecard(self) -> None:
        # Directly verify all 4 Design-vs-Code Redo quadrants + insufficient_data
        self.assertEqual(_classify_design_vs_code_quadrant(5.0, 8.0)["quadrant"], "target_state")
        self.assertEqual(_classify_design_vs_code_quadrant(25.0, 5.0)["quadrant"], "cheap_stage0_iteration")
        self.assertEqual(_classify_design_vs_code_quadrant(5.0, 30.0)["quadrant"], "spec_theater")
        self.assertEqual(_classify_design_vs_code_quadrant(25.0, 30.0)["quadrant"], "late_design_discovery")
        self.assertEqual(_classify_design_vs_code_quadrant(None, 10.0)["quadrant"], "insufficient_data")

        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            _write_minimal_spec_repo(root)
            (root / "src" / "core.py").write_text("a = 1\n", encoding="utf-8")
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                _dec_md("DEC-001", "accepted", decision_text="Stable core decision."),
                encoding="utf-8",
            )
            _git_commit_at(root, "feat: baseline", base_ts)

            # Test SdidPlugin.on_scorecard()
            plugin = SdidPlugin()
            res = plugin.on_scorecard(
                root,
                None,
                {"window_days": 30, "as_of_ts": base_ts + 15 * day, "code_redos": {"14d_pct": 4.0}},
            )
            self.assertIsNotNone(res)
            assert res is not None
            self.assertTrue(res["human_diagnostic_only"])
            self.assertEqual(res["design_vs_code_quadrant"], "target_state")
            md = render_sdid_scorecard_markdown(res)
            self.assertIn("# SDID Design Goodness Scorecard", md)
            self.assertIn("target_state", md)

            # Test CLI `sdid spec --scorecard --window-days 30 --json` and Markdown mode
            buf_j = io.StringIO()
            with contextlib.redirect_stdout(buf_j):
                rc_j = spec.main(["--repo-root", str(root), "--scorecard", "--window-days", "30", "--json"])
            self.assertEqual(rc_j, 0)
            payload = json.loads(buf_j.getvalue())
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["scorecard"]["human_diagnostic_only"])

            buf_m = io.StringIO()
            with contextlib.redirect_stdout(buf_m):
                rc_m = spec.main(["--repo-root", str(root), "--scorecard"])
            self.assertEqual(rc_m, 0)
            self.assertIn("# SDID Design Goodness Scorecard", buf_m.getvalue())

    def test_negative_invalid_window_days_and_missing_spec_dir_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            with self.assertRaises(ValueError):
                build_sdid_scorecard(root, window_days=0)
            with self.assertRaises(ValueError):
                build_sdid_scorecard(root, window_days=True)  # type: ignore[arg-type]

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as cm:
                spec.main(["--repo-root", str(root), "--scorecard", "--window-days", "0"])
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("--window-days", err_buf.getvalue())

            err_buf2 = io.StringIO()
            with contextlib.redirect_stderr(err_buf2), self.assertRaises(SystemExit) as cm2:
                spec.main(["--repo-root", str(root), "--window-days", "14"])
            self.assertEqual(cm2.exception.code, 2)
            self.assertIn("--scorecard", err_buf2.getvalue())

            # Plugin returns None gracefully when repo has no spec/ directory
            self.assertIsNone(SdidPlugin().on_scorecard(root, None, {"window_days": 30}))

    def test_calibration_bulk_hygiene_in_place_contract_clarification_and_affected_nodes_blast(self) -> None:
        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            _write_minimal_spec_repo(root)
            (root / "src" / "core.py").write_text("\n".join(f"c{i} = {i}" for i in range(10)) + "\n", encoding="utf-8")
            (root / "src" / "adapter.py").write_text("\n".join(f"a{i} = {i}" for i in range(10)) + "\n", encoding="utf-8")
            # Seed 5 accepted DEC-* files (using affected_nodes instead of owner_node) + 1 CONTRACT-*
            for idx in range(1, 6):
                (root / "spec" / "decisions" / f"DEC-00{idx}.md").write_text(
                    "---\n"
                    f"id: DEC-00{idx}\n"
                    f"title: Decision {idx}\n"
                    "status: accepted\n"
                    "affected_nodes: [core]\n"
                    "tier: core\n"
                    "---\n\n"
                    "## Decision\nLatency cap is 500 ms.\n\n"
                    "## Rationale\nBounded.\n\n"
                    "## Consequences\nDeterministic.\n",
                    encoding="utf-8",
                )
            (root / "spec" / "contracts" / "CONTRACT-001-timing.md").write_text(
                "## Timing Invariants\n- **Watchdog:** timeout is 500 ms.\n",
                encoding="utf-8",
            )
            _git_commit_at(root, "feat: baseline decisions and contract", base_ts)

            # Day 2: Bulk SI-unit annotation chore across all 5 DEC-* + in-place bullet clarification in CONTRACT-*
            for idx in range(1, 6):
                (root / "spec" / "decisions" / f"DEC-00{idx}.md").write_text(
                    "---\n"
                    f"id: DEC-00{idx}\n"
                    f"title: Decision {idx}\n"
                    "status: accepted\n"
                    "affected_nodes: [core]\n"
                    "tier: core\n"
                    "---\n\n"
                    "## Decision\nLatency cap is 500 ms (0.50 s).\n\n"
                    "## Rationale\nBounded.\n\n"
                    "## Consequences\nDeterministic.\n\n"
                    "*(SI-unit equivalence annotation only — no policy altered.)*\n",
                    encoding="utf-8",
                )
            (root / "spec" / "contracts" / "CONTRACT-001-timing.md").write_text(
                "## Timing Invariants\n- **Watchdog:** timeout is 500 ms (0.50 s).\n",
                encoding="utf-8",
            )
            _git_commit_at(root, "chore(sdid): add SI-unit annotations", base_ts + 2 * day)

            # Day 4: Genuine unplanned redo of DEC-001 (docs-only) followed 1d later by unrelated adapter.py rewrite
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Decision 1\n"
                "status: accepted\n"
                "affected_nodes: [core]\n"
                "tier: core\n"
                "---\n\n"
                "## Decision\nCompletely replace policy with async queue.\n\n"
                "## Rationale\nReversal.\n\n"
                "## Consequences\nNew architecture.\n",
                encoding="utf-8",
            )
            _git_commit_at(root, "fix: reverse DEC-001 policy", base_ts + 4 * day)

            # Day 5: Unrelated rewrite in adapter.py (NOT in DEC-001's affected_nodes: [core])
            (root / "src" / "adapter.py").write_text("\n".join(f"b{i} = {i}" for i in range(10)) + "\n", encoding="utf-8")
            _git_commit_at(root, "refactor: rewrite adapter", base_ts + 5 * day)

            rep = build_sdid_scorecard(root, window_days=30, as_of_ts=base_ts + 12 * day, code_redos={"14d_pct": 5.0})
            h7 = rep["design_survival"]["horizons"]["7d"]
            # Only DEC-001 had a genuine unplanned redo (1/5 = 20%); the 4 others stayed clean despite the bulk chore!
            self.assertEqual(h7["observed_accepted_decisions"], 5)
            self.assertEqual(h7["unplanned_redo_count"], 1)
            self.assertEqual(h7["unplanned_redo_pct"], 20.0)
            # In-place wording clarification in CONTRACT-001 must NOT trigger a breaking contract edit!
            self.assertEqual(rep["contract_and_schema_survival"]["breaking_edits_in_window"], 0)
            self.assertEqual(rep["contract_and_schema_survival"]["horizons"]["7d"]["survival_pct"], 100.0)
            # Blast radius for DEC-001 (affected_nodes=[core]) must exclude unrelated adapter.py deletions -> 0 LOC (Stage-0 catch!)
            self.assertEqual(rep["design_redo_blast_radius"]["median_blast_radius_loc"], 0.0)
            self.assertEqual(rep["design_redo_blast_radius"]["stage0_zero_blast_catches"], 1)

            # Cold-audit P1 regression (Probe 9): huge >308-digit ints & NaN/Infinity never crash json.dumps(..., allow_nan=False)
            (root / "experiments").mkdir(parents=True, exist_ok=True)
            (root / "experiments" / "ledger.jsonl").write_text(
                '{"run_id":"huge","status":"promoted","metrics":{"big":' + ("9" * 400) + ',"bad":NaN}}\n',
                encoding="utf-8",
            )
            rep_safe = build_sdid_scorecard(
                root,
                window_days=30,
                as_of_ts=base_ts + 12 * day,
                code_redos={"14d_pct": float("nan"), "7d_pct": 10**400},
            )
            serialized = json.dumps(rep_safe, allow_nan=False)
            self.assertIn('"human_diagnostic_only": true', serialized)

    def test_s5_to_s0_graduation_unmeasured_partial_complete_and_symlink_rejection(self) -> None:
        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-q", "-b", "main"], check=True, timeout=15)
            _write_minimal_spec_repo(root)
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                _dec_md("DEC-001", "accepted", decision_text="Use strict validation."),
                encoding="utf-8",
            )
            (root / "src" / "core.py").write_text("x = 1\n", encoding="utf-8")
            (root / "src" / "adapter.py").write_text("y = 2\n", encoding="utf-8")
            _git_commit_at(root, "feat: baseline", base_ts)

            # 1. No incident log -> fail closed as unmeasured (graduation_pct = None, never 100%!)
            rep0 = build_sdid_scorecard(root, window_days=30, as_of_ts=base_ts + 2 * day)
            self.assertEqual(rep0["s5_to_s0_graduation"]["observability"], "unmeasured")
            self.assertIsNone(rep0["s5_to_s0_graduation"]["graduation_pct"])

            # 2. Two S5 incidents logged; only issue #901 is encoded in HAZ-001 -> 50% graduation
            import datetime as _dt

            inc_ts = _dt.datetime.fromtimestamp(base_ts + day, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            (root / ".agents" / "prod_incidents.jsonl").write_text(
                json.dumps({"ts": inc_ts, "kind": "deploy_rollback", "issue": 901, "ref": "rel_20251010_010000"}) + "\n"
                + json.dumps({"ts": inc_ts, "kind": "cx_impact", "issue": 902, "ref": "rel_20251010_020000"}) + "\n",
                encoding="utf-8",
            )
            (root / "spec" / "hazards").mkdir(parents=True, exist_ok=True)
            (root / "spec" / "hazards" / "HAZ-001.md").write_text(
                "---\n"
                "id: HAZ-001\n"
                "title: Canary Rollback Hazard\n"
                "status: mitigated\n"
                "severity: high\n"
                "affected_nodes: [core]\n"
                "mitigated_by_decisions: [DEC-001]\n"
                "tracking_issues: [901]\n"
                "---\n\n"
                "## Failure Mode\nCanary rollback captured for issue 901.\n",
                encoding="utf-8",
            )
            rep1 = build_sdid_scorecard(root, window_days=30, as_of_ts=base_ts + 2 * day)
            g1 = rep1["s5_to_s0_graduation"]
            self.assertEqual(g1["observability"], "instrumented")
            self.assertEqual(g1["incidents_in_window"], 2)
            self.assertEqual(g1["graduated_to_s0_count"], 1)
            self.assertEqual(g1["graduation_pct"], 50.0)
            self.assertEqual(len(g1["ungraduated_incidents"]), 1)
            self.assertIn("S5→S0 Negative-Memory Graduation", render_sdid_scorecard_markdown(rep1))

            # 3. Symlinked incident log MUST be rejected fail-closed as unmeasured
            outside = root.parent / "outside_inc.jsonl"
            outside.write_text(json.dumps({"ts": inc_ts, "kind": "prod_bug", "issue": 901}) + "\n", encoding="utf-8")
            (root / ".agents" / "prod_incidents.jsonl").unlink()
            (root / ".agents" / "prod_incidents.jsonl").symlink_to(outside)
            rep_sym = build_sdid_scorecard(root, window_days=30, as_of_ts=base_ts + 2 * day)
            self.assertFalse(rep_sym["s5_to_s0_graduation"]["incident_log_exists"])
            self.assertEqual(rep_sym["s5_to_s0_graduation"]["observability"], "unmeasured")
            self.assertIsNone(rep_sym["s5_to_s0_graduation"]["graduation_pct"])

    def test_series_cache_reuses_git_scans_with_exact_parity_and_repo_isolation(self) -> None:
        from unittest import mock
        from sdid import _spec_scorecard as ssc
        from sdid.rule0_plugin import SdidPlugin

        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td).resolve()
            root_a = td_path / "repo_a"
            root_b = td_path / "repo_b"
            root_a.mkdir()
            root_b.mkdir()
            subprocess.run(["git", "-C", str(root_a), "init", "-q", "-b", "main"], check=True, timeout=15)
            subprocess.run(["git", "-C", str(root_b), "init", "-q", "-b", "main"], check=True, timeout=15)

            _write_minimal_spec_repo(root_a)
            (root_a / "spec" / "decisions" / "DEC-001.md").write_text(
                _dec_md("DEC-001", "provisional", decision_text="Initial draft."),
                encoding="utf-8",
            )
            (root_a / "src" / "core.py").write_text("x = 1\n", encoding="utf-8")
            (root_a / "src" / "adapter.py").write_text("y = 1\n", encoding="utf-8")
            _git_commit_at(root_a, "feat: baseline spec", base_ts)

            (root_a / "spec" / "decisions" / "DEC-001.md").write_text(
                _dec_md("DEC-001", "accepted", decision_text="Accepted baseline."),
                encoding="utf-8",
            )
            _git_commit_at(root_a, "feat: accept DEC-001", base_ts + 2 * day)

            (root_a / "src" / "core.py").write_text("x = 2\n", encoding="utf-8")
            _git_commit_at(root_a, "fix: refine core", base_ts + 5 * day)

            # Repo B has a different spec & commit history to verify zero cross-repo cache leakage
            _write_minimal_spec_repo(root_b)
            (root_b / "spec" / "decisions" / "DEC-001.md").write_text(
                _dec_md("DEC-001", "accepted", decision_text="Repo B policy."),
                encoding="utf-8",
            )
            (root_b / "src" / "core.py").write_text("b = 1\n", encoding="utf-8")
            (root_b / "src" / "adapter.py").write_text("b2 = 2\n", encoding="utf-8")
            _git_commit_at(root_b, "feat: repo b baseline", base_ts)

            timestamps = [base_ts + 12 * day, base_ts + 6 * day, base_ts + 3 * day]
            uncached = [
                build_sdid_scorecard(root_a, window_days=30, as_of_ts=ts, code_redos={"14d_pct": 5.0})
                for ts in timestamps
            ]

            plugin = SdidPlugin()
            shared_cache: dict[str, object] = {}
            with (
                mock.patch.object(ssc, "_collect_all_prod_commits", wraps=ssc._collect_all_prod_commits) as spy_prod,
                mock.patch.object(
                    ssc, "_collect_path_history_commits", wraps=ssc._collect_path_history_commits
                ) as spy_hist,
                mock.patch.object(ssc, "_git_show_text", wraps=ssc._git_show_text) as spy_show,
            ):
                cached = [
                    plugin.on_scorecard(
                        root_a,
                        None,
                        {
                            "window_days": 30,
                            "as_of_ts": ts,
                            "code_redos": {"14d_pct": 5.0},
                            "series_cache": shared_cache,
                        },
                    )
                    for ts in timestamps
                ]
                first_pass_show_calls = spy_show.call_count
                # Call again at the same timestamps: 0 additional git log or git show calls!
                _ = plugin.on_scorecard(
                    root_a,
                    None,
                    {
                        "window_days": 30,
                        "as_of_ts": timestamps[1],
                        "code_redos": {"14d_pct": 5.0},
                        "series_cache": shared_cache,
                    },
                )

            self.assertEqual(spy_prod.call_count, 1)
            # 5 distinct pathspecs (decisions, capabilities, contracts, schemas, system_graph.json) called once each
            self.assertEqual(spy_hist.call_count, 5)
            self.assertEqual(spy_show.call_count, first_pass_show_calls)
            self.assertEqual(cached, uncached)

            # Reusing the same shared_cache dict on Repo B MUST NOT leak Repo A's repo_root or history
            rep_b_cached = plugin.on_scorecard(
                root_b,
                None,
                {
                    "window_days": 30,
                    "as_of_ts": timestamps[0],
                    "code_redos": {"14d_pct": 5.0},
                    "series_cache": shared_cache,
                },
            )
            rep_b_uncached = build_sdid_scorecard(
                root_b, window_days=30, as_of_ts=timestamps[0], code_redos={"14d_pct": 5.0}
            )
            self.assertEqual(rep_b_cached, rep_b_uncached)
            self.assertNotEqual(rep_b_cached["repo_root"], cached[0]["repo_root"])


if __name__ == "__main__":
    unittest.main()
