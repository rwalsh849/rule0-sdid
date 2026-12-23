"""Unit tests for Twin-Loop SDID Design Development primitives (`EVAL-*`, 4-mode resolution, cascade staleness, probe_dirs, development_track, `--design-maturity`)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_evals import (
    analyze_design_maturity,
    analyze_stale_decisions,
    compute_watch_paths_sha256,
    parse_goal_constraint,
)
from sdid.config import load_config
from sdid.spec import (
    audit_spec_module_coverage,
    compile_index,
    main as spec_main,
    validate_spec,
)


def _write_mixed_mode_repo(root: Path, *, include_design_dev: bool = True) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    cfg_doc = {
        "schema_version": "1.0",
        "repo_name": "mixed-demo",
        "rule0": {
            "scan_dirs": ["src", "probes"],
            "strict_src_dirs": ["src"],
        },
        "spec": {
            "spec_dir": "spec",
            "enforce_module_coverage": True,
            "ledger_paths": ["experiments/ledger.jsonl"],
        },
    }
    if include_design_dev:
        cfg_doc["spec"]["probe_dirs"] = ["probes"]
    (root / ".agents" / "sdid.json").write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

    (root / "src" / "api").mkdir(parents=True, exist_ok=True)
    (root / "src" / "api" / "server.py").write_text("def serve() -> int:\n    return 200\n", encoding="utf-8")
    (root / "src" / "ml").mkdir(parents=True, exist_ok=True)
    (root / "src" / "ml" / "ranker.py").write_text("def score(x: float) -> float:\n    return x\n", encoding="utf-8")
    (root / "probes").mkdir(parents=True, exist_ok=True)
    (root / "probes" / "sweep_thresholds.py").write_text("# disposable probe\n", encoding="utf-8")
    (root / "sim_env").mkdir(parents=True, exist_ok=True)
    (root / "sim_env" / "world.json").write_text('{"version": 1}\n', encoding="utf-8")
    (root / "docs").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "API.md").write_text("# API\n", encoding="utf-8")

    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)

    nodes = [
        {
            "id": "api_service",
            "name": "API Service",
            "tier": "service",
            "purpose": "Straightforward HTTP API.",
            "depends_on": ["ml_ranker"],
            "forbidden_deps": [],
            "capabilities": ["CAP-001"],
            "module_globs": ["src/api/*.py"],
        },
        {
            "id": "ml_ranker",
            "name": "ML Ranker",
            "tier": "domain",
            "purpose": "Empirical ranking model.",
            "depends_on": [],
            "forbidden_deps": ["api_service"],
            "capabilities": ["CAP-002"],
            "module_globs": ["src/ml/*.py"],
        },
    ]
    if include_design_dev:
        nodes[0]["development_track"] = "engineering"
        nodes[1]["development_track"] = "research"

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps({"schema_version": "1.0", "nodes": nodes}, indent=2),
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "score.schema.json").write_text(
        json.dumps({"title": "Score", "type": "object", "properties": {"score": {"type": "number"}}}),
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\nid: CAP-001\ntitle: HTTP API\nstatus: implemented\nowner_node: api_service\ntier: service\n"
        "schemas: [spec/schemas/score.schema.json]\ndecisions: [DEC-001]\ncontracts: []\n"
        "source_issues: []\nsource_prs: []\n---\n\n"
        "## Purpose & Behavior\nServes scores.\n\n"
        "## Fail-Closed Invariants\nRejects invalid inputs.\n\n"
        "## Abstract Operator Affordances\nGET /score.\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-002.md").write_text(
        "---\nid: CAP-002\ntitle: ML Ranking\nstatus: implemented\nowner_node: ml_ranker\ntier: domain\n"
        "schemas: [spec/schemas/score.schema.json]\ndecisions: [DEC-002, DEC-003]\ncontracts: []\n"
        "source_issues: []\nsource_prs: []\n---\n\n"
        "## Purpose & Behavior\nRanks candidates.\n\n"
        "## Fail-Closed Invariants\nFalls back on uncalibrated slices.\n\n"
        "## Abstract Operator Affordances\nBatch rank.\n",
        encoding="utf-8",
    )
    # Engineering decision (classic SDID, zero Design Development fields)
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        "---\nid: DEC-001\ntitle: REST JSON Wire Contract\nstatus: accepted\n"
        "evidence_refs: [doc:docs/API.md]\nreopen_triggers: ['gRPC migration']\n"
        "anti_specs: ['Never accept NaN scores']\ncapabilities: [CAP-001]\n"
        "source_issues: []\nsource_prs: []\n---\n\n"
        "## Context & Evidence\nStandard HTTP JSON.\n\n"
        "## Decision\nUse strict JSON.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- No NaN.\n",
        encoding="utf-8",
    )

    if not include_design_dev:
        (root / "spec" / "decisions" / "DEC-002.md").write_text(
            "---\nid: DEC-002\ntitle: Ranker Backbone\nstatus: accepted\n"
            "evidence_refs: [doc:docs/API.md]\nreopen_triggers: ['Latency > 50ms']\n"
            "anti_specs: ['No uncalibrated thresholds']\ncapabilities: [CAP-002]\n"
            "source_issues: []\nsource_prs: []\n---\n\n"
            "## Context & Evidence\nBaseline.\n\n## Decision\nLinear.\n\n## Anti-Specs (Do Not Rebuild)\n- None.\n",
            encoding="utf-8",
        )
        (root / "spec" / "decisions" / "DEC-003.md").write_text(
            "---\nid: DEC-003\ntitle: Calibration Threshold\nstatus: accepted\n"
            "evidence_refs: [doc:docs/API.md]\nreopen_triggers: ['Recall drop']\n"
            "anti_specs: ['No post-hoc leakage']\ncapabilities: [CAP-002]\n"
            "source_issues: []\nsource_prs: []\n---\n\n"
            "## Context & Evidence\nBaseline.\n\n## Decision\n0.5.\n\n## Anti-Specs (Do Not Rebuild)\n- None.\n",
            encoding="utf-8",
        )
        return

    # Layer 7 governed evaluation contract
    (root / "spec" / "evals").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "evals" / "EVAL-001.md").write_text(
        "---\nid: EVAL-001\ntitle: Offline Held-Out Ranking Benchmark\n"
        "eval_suite: ranker_v1\neval_kind: ml_dataset\ngrounding: offline_real_data\n"
        "valid_for: [recall_at_k, latency_p95]\ninvalid_for: [online_ctr_lift]\n"
        "measures_metrics: [recall_at_10, latency_ms]\nwatch_paths: [sim_env/world.json]\n"
        "hard_case_slices: [low_contrast_night, rare_tail_queries]\n"
        "anti_specs: ['Never evaluate on overlapping train groups']\n"
        "decisions: [DEC-002]\n---\n\n"
        "## Protocol & Grounding\nOffline held-out evaluation on real labeled cohorts.\n\n"
        "## Anti-Specs (How Not to Measure)\n- Never pool train and validation groups.\n",
        encoding="utf-8",
    )

    # Research decision 1: provisional auto_by_metric currently below_goal
    (root / "spec" / "decisions" / "DEC-002.md").write_text(
        "---\nid: DEC-002\ntitle: Reranker Model Selection\nstatus: provisional\n"
        "resolution_mode: auto_by_metric\neval_ref: EVAL-001\n"
        "project_goals: ['recall_at_10 >= 0.85', 'latency_ms <= 40']\n"
        "objective: maximize:recall_at_10\ntie_breaker: minimize:latency_ms\nmin_margin: 0.01\n"
        "best_so_far:\n  run_id: run_001\n  status: below_goal\n"
        "regime_graduation:\n  - slice: standard_daylight\n    status: graduated\n"
        "  - slice: low_contrast_night\n    status: below_goal\n    fallback: safe_scouting\n"
        "evidence_refs: [assumption:initial_reranker_hypothesis]\n"
        "reopen_triggers: ['New hard-case slice drops recall below 0.85']\n"
        "anti_specs: ['Never lower recall floor without human ratification']\n"
        "capabilities: [CAP-002]\nsource_issues: []\nsource_prs: []\n---\n\n"
        "## Context & Evidence\nEvaluating candidate rerankers.\n\n"
        "## Decision\nCandidate run_001 is best_so_far (0.78 recall) but remains below_goal.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- Never relax floor silently.\n",
        encoding="utf-8",
    )

    # Research decision 2: downstream decision extending DEC-002 (should classify blocked_upstream)
    (root / "spec" / "decisions" / "DEC-003.md").write_text(
        "---\nid: DEC-003\ntitle: Production Cutoff Threshold\nstatus: provisional\n"
        "extends: [DEC-002]\nresolution_mode: metric_then_human\neval_ref: EVAL-001\n"
        "evidence_refs: [assumption:depends_on_reranker]\n"
        "reopen_triggers: ['Reranker backbone changes']\n"
        "anti_specs: ['Never ship threshold tuned on stale backbone']\n"
        "capabilities: [CAP-002]\nsource_issues: []\nsource_prs: []\n---\n\n"
        "## Context & Evidence\nDepends on DEC-002.\n\n"
        "## Decision\nPending DEC-002 convergence.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- None.\n",
        encoding="utf-8",
    )

    # Write matching ledger run (recall_at_10=0.78 < 0.85 -> below_goal)
    watch_sha = compute_watch_paths_sha256(root, ["sim_env/world.json"])
    (root / "experiments").mkdir(parents=True, exist_ok=True)
    row = {
        "run_id": "run_001",
        "eval_suite": "ranker_v1",
        "status": "completed",
        "metrics": {"recall_at_10": 0.78, "latency_ms": 28.0},
        "env_provenance": {"env_world_sha256": watch_sha},
    }
    (root / "experiments" / "ledger.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")


class TestTwinLoopDesignDevelopment(unittest.TestCase):
    def test_classic_sdid_repo_stays_byte_identical_without_evals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=False)
            res = validate_spec(root)
            self.assertTrue(res["ok"], res["errors"])
            self.assertNotIn("evals", res)
            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])
            graph = json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            self.assertNotIn("evals", graph)
            self.assertNotIn("development_track", graph["nodes"][0])
            self.assertNotIn("resolution_mode", graph["decisions"][0])

    def test_eval_contract_goal_gap_staleness_and_design_maturity_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)
            cfg = load_config(root)

            # 1. Validate spec + probe_dirs coverage exemption
            res = validate_spec(root, config=cfg)
            self.assertTrue(res["ok"], res["errors"])
            self.assertIn("EVAL-001", res["evals"])
            self.assertEqual(audit_spec_module_coverage(root, config=cfg), [])

            # 2. Compile index includes Layer 7 EVAL-* section
            comp = compile_index(root, config=cfg)
            self.assertTrue(comp["ok"], comp["errors"])
            index_md = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            self.assertIn("Governed Evaluation Contracts (`EVAL-*`)", index_md)
            self.assertIn("EVAL-001", index_md)

            # 3. Mechanical cascade staleness: DEC-002 is below_goal with exact delta; DEC-003 is blocked_upstream!
            stale_all = analyze_stale_decisions(root, res, cfg)
            by_id = {d["id"]: d for d in stale_all["decisions"]}
            self.assertEqual(by_id["DEC-001"]["state"], "resolved")
            self.assertEqual(by_id["DEC-002"]["state"], "below_goal")
            self.assertEqual(by_id["DEC-002"]["goal_gaps"][0]["metric"], "recall_at_10")
            self.assertAlmostEqual(by_id["DEC-002"]["goal_gaps"][0]["delta"], -0.07)
            self.assertEqual(by_id["DEC-003"]["state"], "blocked_upstream")

            # Node filter isolates ml_ranker research track cleanly from api_service engineering track!
            stale_ml = analyze_stale_decisions(root, res, cfg, node_filter="ml_ranker")
            self.assertEqual([d["id"] for d in stale_ml["decisions"]], ["DEC-002", "DEC-003"])

            # 4. Mutate watch_paths file -> watch_paths_sha256 drifts -> staleness detects env drift!
            # First promote ledger run to pass goals so staleness (not below_goal) triggers on DEC-002.
            old_sha = compute_watch_paths_sha256(root, ["sim_env/world.json"])
            (root / "experiments" / "ledger.jsonl").write_text(
                json.dumps(
                    {
                        "run_id": "run_002",
                        "eval_suite": "ranker_v1",
                        "status": "completed",
                        "metrics": {"recall_at_10": 0.90, "latency_ms": 25.0},
                        "env_provenance": {"env_world_sha256": old_sha},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            # Mark DEC-002 best_so_far meets_goal, then mutate sim_env/world.json
            dec2_text = (root / "spec" / "decisions" / "DEC-002.md").read_text(encoding="utf-8")
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                dec2_text.replace("status: below_goal", "status: meets_goal", 1),
                encoding="utf-8",
            )
            (root / "sim_env" / "world.json").write_text('{"version": 2}\n', encoding="utf-8")
            res2 = validate_spec(root, config=cfg)
            self.assertTrue(res2["ok"], res2["errors"])
            stale_drift = analyze_stale_decisions(root, res2, cfg)
            d2_drift = {d["id"]: d for d in stale_drift["decisions"]}["DEC-002"]
            self.assertEqual(d2_drift["state"], "stale")
            self.assertTrue(any("watch_paths hash drifted" in r for r in d2_drift["reasons"]), d2_drift)

            # 5. Epistemic design maturity CLI (--design-maturity --node ml_ranker --json)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(["--repo-root", str(root), "--design-maturity", "--node", "ml_ranker", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            dm = payload["design_maturity"]
            self.assertEqual(dm["nodes"][0]["development_track"], "research")
            self.assertEqual(dm["eval_count"], 1)

            # 6. --fail-on-unverified-assumptions blocks an accepted decision backed only by assumption:*
            dec1_text = (root / "spec" / "decisions" / "DEC-001.md").read_text(encoding="utf-8")
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                dec1_text.replace("evidence_refs: [doc:docs/API.md]", "evidence_refs: [assumption:unverified_guess]"),
                encoding="utf-8",
            )
            res3 = validate_spec(root, config=cfg)
            dm_fail = analyze_design_maturity(root, res3, cfg, fail_on_unverified_assumptions=True)
            self.assertFalse(dm_fail["ok"])
            self.assertEqual(dm_fail["unverified_accepted"][0]["id"], "DEC-001")

    def test_auto_by_metric_weak_grounding_and_below_goal_acceptance_fail_closed(self) -> None:
        self.assertIsNone(parse_goal_constraint("__import__('os').system('echo pwn') >= 1"))
        self.assertEqual(parse_goal_constraint("recall_at_10 >= 0.85"), ("recall_at_10", ">=", 0.85))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)
            cfg = load_config(root)

            # Case A: Weak grounding (synthetic) cannot back an accepted auto_by_metric decision
            ev_path = root / "spec" / "evals" / "EVAL-001.md"
            ev_path.write_text(
                ev_path.read_text(encoding="utf-8").replace("grounding: offline_real_data", "grounding: synthetic"),
                encoding="utf-8",
            )
            dec2_path = root / "spec" / "decisions" / "DEC-002.md"
            dec2_path.write_text(
                dec2_path.read_text(encoding="utf-8")
                .replace("status: provisional", "status: accepted", 1)
                .replace("regime_graduation:\n  - slice: standard_daylight\n    status: graduated\n  - slice: low_contrast_night\n    status: below_goal\n    fallback: safe_scouting\n", ""),
                encoding="utf-8",
            )
            res_fail = validate_spec(root, config=cfg)
            self.assertFalse(res_fail["ok"])
            self.assertTrue(any("[EvalGrounding]" in e for e in res_fail["errors"]), res_fail["errors"])
            self.assertTrue(any("cannot be marked 'accepted'" in e for e in res_fail["errors"]), res_fail["errors"])

            # Case B: Overlapping valid_for / invalid_for on EVAL-* fails closed
            ev_path.write_text(
                ev_path.read_text(encoding="utf-8").replace(
                    "invalid_for: [online_ctr_lift]", "invalid_for: [recall_at_k]"
                ),
                encoding="utf-8",
            )
            res_overlap = validate_spec(root, config=cfg)
            self.assertFalse(res_overlap["ok"])
            self.assertTrue(any("valid_for and invalid_for must be disjoint" in e for e in res_overlap["errors"]))


if __name__ == "__main__":
    unittest.main()
