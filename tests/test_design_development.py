"""Unit tests for Twin-Loop SDID Design Development primitives (`EVAL-*`, 4-mode resolution, cascade staleness, probe_dirs, development_track, `--design-maturity`)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_evals import (
    analyze_design_maturity,
    analyze_stale_decisions,
    audit_probe_to_production_distillation,
    audit_research_to_engineering_graduation,
    compute_watch_paths_sha256,
    parse_goal_constraint,
)
from sdid.config import load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import (
    audit_accepted_spec_amendments,
    audit_probe_dir_imports,
    audit_spec_first_diff,
    audit_spec_graph_imports,
    audit_spec_module_coverage,
    compile_index,
    main as spec_main,
    validate_spec,
)


def _git_init_and_commit(root: Path, msg: str = "chore: init") -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", msg], check=True, capture_output=True)


def _git_commit_all(root: Path, msg: str) -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", msg], check=True, capture_output=True)


def _write_real_verification_tests(root: Path) -> None:
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "test_ranker.py").write_text(
        "import unittest\n\n"
        "class TestRanker(unittest.TestCase):\n"
        "    def test_ranker_scores_valid_input(self) -> None:\n"
        "        self.assertEqual(1 + 1, 2)\n\n"
        "    def test_ranker_rejects_invalid_input(self) -> None:\n"
        "        with self.assertRaises(ValueError):\n"
        "            raise ValueError('bad input')\n",
        encoding="utf-8",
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

    def test_design_maturity_flags_estimate_and_datasheet_without_empirical_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)
            cfg = load_config(root)

            # 1. estimate:-only accepted decision (plus doc: ref so validate_spec passes DEC-019) fails --fail-on-unverified-assumptions
            dec1_path = root / "spec" / "decisions" / "DEC-001.md"
            orig_dec1 = dec1_path.read_text(encoding="utf-8")
            dec1_path.write_text(
                orig_dec1.replace(
                    "evidence_refs: [doc:docs/API.md]",
                    "evidence_refs: [doc:docs/API.md, estimate:latency_budget_v1]",
                ),
                encoding="utf-8",
            )
            res_est = validate_spec(root, config=cfg)
            self.assertTrue(res_est["ok"], res_est["errors"])
            dm_est = analyze_design_maturity(root, res_est, cfg, fail_on_unverified_assumptions=True)
            self.assertFalse(dm_est["ok"])
            self.assertTrue(
                any(u["id"] == "DEC-001" and u["kind"] == "non_empirical_only" for u in dm_est["unverified_accepted"]),
                dm_est["unverified_accepted"],
            )
            api_node = next(n for n in dm_est["nodes"] if n["id"] == "api_service")
            self.assertEqual(api_node["assumption_only_count"], 0)
            self.assertEqual(api_node["non_empirical_only_count"], 1)

            # 2. datasheet:-only accepted decision (zero run:/test:) also fails closed
            dec1_path.write_text(
                orig_dec1.replace(
                    "evidence_refs: [doc:docs/API.md]",
                    "evidence_refs: [doc:docs/API.md, datasheet:sensor_spec_rev2]",
                ),
                encoding="utf-8",
            )
            res_ds = validate_spec(root, config=cfg)
            self.assertTrue(res_ds["ok"], res_ds["errors"])
            dm_ds = analyze_design_maturity(root, res_ds, cfg, fail_on_unverified_assumptions=True)
            self.assertFalse(dm_ds["ok"])
            self.assertTrue(
                any(u["id"] == "DEC-001" and u["kind"] == "non_empirical_only" for u in dm_ds["unverified_accepted"]),
                dm_ds["unverified_accepted"],
            )
            dec1_rep = next(d for d in dm_ds["decisions"] if d["id"] == "DEC-001")
            self.assertEqual(dec1_rep["datasheet_refs"], ["datasheet:sensor_spec_rev2"])
            self.assertEqual(dec1_rep["non_empirical_refs"], ["datasheet:sensor_spec_rev2"])

            # 3. Adding an empirical run:/test: ref clears the unverified flag cleanly
            dec1_path.write_text(
                orig_dec1.replace(
                    "evidence_refs: [doc:docs/API.md]",
                    "evidence_refs: [doc:docs/API.md, datasheet:sensor_spec_rev2, run:run_001]",
                ),
                encoding="utf-8",
            )
            res_ok = validate_spec(root, config=cfg)
            self.assertTrue(res_ok["ok"], res_ok["errors"])
            dm_ok = analyze_design_maturity(root, res_ok, cfg, fail_on_unverified_assumptions=True)
            self.assertTrue(dm_ok["ok"], dm_ok["unverified_accepted"])

    def test_probe_dir_import_leak_guard_dual_profile(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                if not monorepo:
                    _write_mixed_mode_repo(root, include_design_dev=True)
                    src_file = root / "src" / "ml" / "ranker.py"
                    probe_file = root / "probes" / "sweep_thresholds.py"
                    probe_file.write_text("THRESHOLD = 0.5\n", encoding="utf-8")
                    (root / "probes" / "helper.py").write_text("from probes import sweep_thresholds\n", encoding="utf-8")
                    # Clean initially
                    cfg = load_config(root)
                    self.assertEqual(audit_probe_dir_imports(root, config=cfg), [])
                    self.assertEqual(audit_spec_graph_imports(root, config=cfg), [])

                    # Production module importing from probe_dirs fails closed
                    src_file.write_text(
                        "from probes.sweep_thresholds import THRESHOLD\n\ndef score(x: float) -> float:\n    return x * THRESHOLD\n",
                        encoding="utf-8",
                    )
                    viols = audit_spec_graph_imports(root, config=cfg)
                    self.assertTrue(any("[SpecProbeImportLeak]" in v and "probes" in v for v in viols), viols)

                    # SdidPlugin.on_check also catches it even when enforce_graph_imports=False
                    plugin_viols = SdidPlugin().on_check(root, cfg)
                    self.assertTrue(any("[SpecProbeImportLeak]" in v for v in plugin_viols), plugin_viols)

                    # Inline # rule0-ok: escape hatch allows explicit audited exception
                    src_file.write_text(
                        "from probes.sweep_thresholds import THRESHOLD  # rule0-ok: audited offline export\n\n"
                        "def score(x: float) -> float:\n    return x * THRESHOLD\n",
                        encoding="utf-8",
                    )
                    self.assertEqual(audit_probe_dir_imports(root, config=cfg), [])
                else:
                    # Monorepo profile: backend/src -> backend/probes
                    (root / ".agents").mkdir(parents=True, exist_ok=True)
                    (root / ".agents" / "sdid.json").write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "repo_name": "mono-probe",
                                "rule0": {
                                    "scan_dirs": ["backend"],
                                    "strict_src_dirs": ["backend/src"],
                                },
                                "spec": {
                                    "spec_dir": "spec",
                                    "probe_dirs": ["backend/probes"],
                                },
                            },
                            indent=2,
                        ),
                        encoding="utf-8",
                    )
                    (root / "backend" / "src").mkdir(parents=True, exist_ok=True)
                    (root / "backend" / "probes").mkdir(parents=True, exist_ok=True)
                    (root / "backend" / "probes" / "exp.py").write_text("VAL = 1\n", encoding="utf-8")
                    (root / "backend" / "src" / "app.py").write_text("from probes import exp\n", encoding="utf-8")
                    (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
                    (root / "spec" / "architecture" / "system_graph.json").write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "nodes": [
                                    {
                                        "id": "backend_app",
                                        "name": "Backend App",
                                        "tier": "service",
                                        "purpose": "Service",
                                        "depends_on": [],
                                        "forbidden_deps": [],
                                        "capabilities": [],
                                        "module_globs": ["backend/src/*.py"],
                                    }
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    cfg = load_config(root)
                    viols = audit_spec_graph_imports(root, config=cfg)
                    self.assertTrue(
                        any("[SpecProbeImportLeak]" in v and "backend/probes" in v for v in viols),
                        viols,
                    )

    def test_research_to_engineering_graduation_gate_blocks_unready_and_passes_ready(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)
            _write_real_verification_tests(root)
            self.assertTrue(compile_index(root)["ok"])
            _git_init_and_commit(root, "chore: baseline mixed-mode research repo")

            subprocess.run(["git", "-C", str(root), "checkout", "-b", "feat/graduate-ranker"], check=True, capture_output=True)

            # 1. Flip ml_ranker research -> engineering while DEC-002/DEC-003 are provisional/below_goal/untested -> FAIL CLOSED
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph_doc = json.loads(graph_path.read_text(encoding="utf-8"))
            for node in graph_doc["nodes"]:
                if node["id"] == "ml_ranker":
                    node["development_track"] = "engineering"
            graph_path.write_text(json.dumps(graph_doc, indent=2), encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _git_commit_all(root, "feat: premature graduation of ml_ranker")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_fail = spec_main(["--repo-root", str(root), "--check", "--base-ref", "main", "--json"])
            self.assertEqual(rc_fail, 1, buf.getvalue())
            errs = json.loads(buf.getvalue())["check"]["errors"]
            self.assertTrue(any("[SpecResearchGraduation]" in e and "DEC-002" in e and "status='provisional'" in e for e in errs), errs)
            self.assertTrue(any("[SpecResearchGraduation]" in e and "below_goal" in e for e in errs), errs)
            self.assertTrue(any("[SpecResearchGraduation]" in e and "CAP-002" in e and "verification_tests" in e for e in errs), errs)
            self.assertTrue(any("[SpecResearchGraduation]" in e and "CAP-002" in e and "negative_verification_tests" in e for e in errs), errs)

            # 2. Satisfy goals, accept DEC-002/DEC-003 with empirical run: refs + positive/negative verification tests,
            #    but set EVAL-001 grounding to weak 'uncalibrated_sim' (on metric_then_human DEC-003) -> STILL FAILS CLOSED
            watch_sha = compute_watch_paths_sha256(root, ["sim_env/world.json"])
            (root / "experiments" / "ledger.jsonl").write_text(
                json.dumps(
                    {
                        "run_id": "run_002",
                        "eval_suite": "ranker_v1",
                        "status": "completed",
                        "metrics": {"recall_at_10": 0.91, "latency_ms": 22.0},
                        "env_provenance": {"env_world_sha256": watch_sha},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "spec" / "capabilities" / "CAP-002.md").write_text(
                "---\nid: CAP-002\ntitle: ML Ranking\nstatus: implemented\nowner_node: ml_ranker\ntier: domain\n"
                "schemas: [spec/schemas/score.schema.json]\ndecisions: [DEC-002, DEC-003]\ncontracts: []\n"
                "source_issues: []\nsource_prs: []\n"
                "verification_tests: [tests/test_ranker.py::TestRanker::test_ranker_scores_valid_input]\n"
                "negative_verification_tests: [tests/test_ranker.py::TestRanker::test_ranker_rejects_invalid_input]\n"
                "---\n\n"
                "## Purpose & Behavior\nRanks candidates.\n\n"
                "## Fail-Closed Invariants\nFalls back on uncalibrated slices.\n\n"
                "## Abstract Operator Affordances\nBatch rank.\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                "---\nid: DEC-002\ntitle: Reranker Model Selection\nstatus: accepted\n"
                "resolution_mode: metric_then_human\neval_ref: EVAL-001\n"
                "project_goals: ['recall_at_10 >= 0.85', 'latency_ms <= 40']\n"
                "objective: maximize:recall_at_10\ntie_breaker: minimize:latency_ms\nmin_margin: 0.01\n"
                "best_so_far:\n  run_id: run_002\n  status: meets_goal\n"
                "evidence_refs: [run:run_002]\n"
                "reopen_triggers: ['New hard-case slice drops recall below 0.85']\n"
                "anti_specs: ['Never lower recall floor without human ratification']\n"
                "capabilities: [CAP-002]\nsource_issues: []\nsource_prs: []\n"
                "verification_tests: [tests/test_ranker.py::TestRanker::test_ranker_scores_valid_input]\n"
                "negative_verification_tests: [tests/test_ranker.py::TestRanker::test_ranker_rejects_invalid_input]\n"
                "---\n\n"
                "## Context & Evidence\nVerified run_002 meets all goals.\n\n"
                "## Decision\nPromote run_002.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never relax floor silently.\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-003.md").write_text(
                "---\nid: DEC-003\ntitle: Production Cutoff Threshold\nstatus: accepted\n"
                "extends: [DEC-002]\nresolution_mode: metric_then_human\neval_ref: EVAL-001\n"
                "evidence_refs: [run:run_002]\n"
                "reopen_triggers: ['Reranker backbone changes']\n"
                "anti_specs: ['Never ship threshold tuned on stale backbone']\n"
                "capabilities: [CAP-002]\nsource_issues: []\nsource_prs: []\n"
                "verification_tests: [tests/test_ranker.py::TestRanker::test_ranker_scores_valid_input]\n"
                "negative_verification_tests: [tests/test_ranker.py::TestRanker::test_ranker_rejects_invalid_input]\n"
                "---\n\n"
                "## Context & Evidence\nVerified on run_002.\n\n"
                "## Decision\nSet threshold 0.62.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never ship stale threshold.\n",
                encoding="utf-8",
            )
            ev_path = root / "spec" / "evals" / "EVAL-001.md"
            ev_orig = ev_path.read_text(encoding="utf-8")
            ev_path.write_text(ev_orig.replace("grounding: offline_real_data", "grounding: uncalibrated_sim"), encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _git_commit_all(root, "chore: weak grounding graduation check")

            weak_res = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertFalse(weak_res["ok"])
            self.assertTrue(
                any("[SpecResearchGraduation]" in e and "weak evaluator grounding 'uncalibrated_sim'" in e for e in weak_res["errors"]),
                weak_res["errors"],
            )

            # 3. Restore strong offline_real_data grounding -> graduation passes cleanly!
            ev_path.write_text(ev_orig, encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _git_commit_all(root, "feat: full verified graduation to engineering")

            ok_res = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertTrue(ok_res["ok"], ok_res["errors"])
            self.assertEqual(len(ok_res["track_graduations"]), 1)
            self.assertEqual(ok_res["track_graduations"][0]["node_id"], "ml_ranker")
            self.assertTrue(ok_res["track_graduations"][0]["ok"])

            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = spec_main(["--repo-root", str(root), "--check", "--base-ref", "main", "--json"])
            self.assertEqual(rc_ok, 0, buf_ok.getvalue())

    def test_probe_to_production_distillation_goal_gap_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)
            # Enable spec_first mode to verify both --check --base-ref AND --check-spec-first --base-ref
            cfg_path = root / ".agents" / "sdid.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["workflow_mode"] = "spec_first"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _git_init_and_commit(root, "chore: baseline with below_goal ml_ranker and probe")

            subprocess.run(["git", "-C", str(root), "checkout", "-b", "feat/distill-probe"], check=True, capture_output=True)

            # Distill probes/sweep_thresholds.py into src/ml/distilled_ranker.py while DEC-002 is still below_goal
            (root / "probes" / "sweep_thresholds.py").unlink()
            (root / "src" / "ml" / "distilled_ranker.py").write_text(
                "def distilled_score(x: float) -> float:\n    return x * 0.5\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "feat: distill probe into strict_src_dirs prematurely")

            # Both --check --base-ref main AND --check-spec-first --base-ref main fail closed with [SpecDistillationGoalGap]
            amend_fail = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertFalse(amend_fail["ok"])
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-002" in e and "below_goal" in e for e in amend_fail["errors"]),
                amend_fail["errors"],
            )
            sf_fail = audit_spec_first_diff(root, base_ref="main")
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-002" in e for e in sf_fail),
                sf_fail,
            )

            # Satisfy DEC-002 + DEC-003 goals on verified ledger run -> distillation gate passes!
            watch_sha = compute_watch_paths_sha256(root, ["sim_env/world.json"])
            (root / "experiments" / "ledger.jsonl").write_text(
                json.dumps(
                    {
                        "run_id": "run_002",
                        "eval_suite": "ranker_v1",
                        "status": "completed",
                        "metrics": {"recall_at_10": 0.90, "latency_ms": 20.0},
                        "env_provenance": {"env_world_sha256": watch_sha},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            dec2_p = root / "spec" / "decisions" / "DEC-002.md"
            dec2_p.write_text(
                dec2_p.read_text(encoding="utf-8")
                .replace("status: provisional", "status: accepted", 1)
                .replace("status: below_goal", "status: meets_goal", 1)
                .replace("run_id: run_001", "run_id: run_002", 1)
                .replace("evidence_refs: [assumption:initial_reranker_hypothesis]", "evidence_refs: [run:run_002]"),
                encoding="utf-8",
            )
            dec3_p = root / "spec" / "decisions" / "DEC-003.md"
            dec3_p.write_text(
                dec3_p.read_text(encoding="utf-8")
                .replace("status: provisional", "status: accepted", 1)
                .replace("evidence_refs: [assumption:depends_on_reranker]", "evidence_refs: [run:run_002]"),
                encoding="utf-8",
            )
            _write_real_verification_tests(root)
            for dp in (dec2_p, dec3_p):
                txt = dp.read_text(encoding="utf-8")
                dp.write_text(
                    txt.replace(
                        "source_prs: []\n---",
                        "source_prs: []\n"
                        "verification_tests: [tests/test_ranker.py::TestRanker::test_ranker_scores_valid_input]\n"
                        "negative_verification_tests: [tests/test_ranker.py::TestRanker::test_ranker_rejects_invalid_input]\n---",
                    ),
                    encoding="utf-8",
                )
            self.assertTrue(compile_index(root)["ok"])
            _git_commit_all(root, "feat: satisfy DEC-002/DEC-003 goals for distilled ranker")

            amend_ok = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertTrue(amend_ok["ok"], amend_ok["errors"])
            sf_ok = audit_spec_first_diff(root, base_ref="main")
            self.assertEqual(sf_ok, [])

    def test_dec002_development_track_context_and_index_scoping_and_invalid_track_fails_closed(self) -> None:
        # 1. Classic SDID repo without development_track omits Track column and track= badges completely
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=False)
            self.assertTrue(compile_index(root)["ok"])
            index_md = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            self.assertNotIn("| Track |", index_md)

            buf_classic = io.StringIO()
            with redirect_stdout(buf_classic):
                rc_classic = spec_main(["--repo-root", str(root), "--context-for", "api_service"])
            self.assertEqual(rc_classic, 0, buf_classic.getvalue())
            self.assertNotIn("track=", buf_classic.getvalue())
            self.assertNotIn("Governed Evaluation Contracts", buf_classic.getvalue())

        # 2. Mixed-mode repo surfaces Track column in SPEC_INDEX.md and track= + EVAL-* in --context-for
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)
            self.assertTrue(compile_index(root)["ok"])
            index_md = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            self.assertIn("| Track |", index_md)
            self.assertIn("`engineering`", index_md)
            self.assertIn("`research`", index_md)

            buf_ml = io.StringIO()
            with redirect_stdout(buf_ml):
                rc_ml = spec_main(["--repo-root", str(root), "--context-for", "ml_ranker"])
            self.assertEqual(rc_ml, 0, buf_ml.getvalue())
            self.assertIn("`track=research`", buf_ml.getvalue())
            self.assertIn("Governed Evaluation Contracts (EVAL-*)", buf_ml.getvalue())
            self.assertIn("EVAL-001", buf_ml.getvalue())

            buf_api = io.StringIO()
            with redirect_stdout(buf_api):
                rc_api = spec_main(["--repo-root", str(root), "--context-for", "api_service"])
            self.assertEqual(rc_api, 0, buf_api.getvalue())
            self.assertIn("`track=engineering`", buf_api.getvalue())
            self.assertNotIn("EVAL-001", buf_api.getvalue())

            # 3. Invalid development_track value fails closed with negative assertion
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            doc = json.loads(graph_path.read_text(encoding="utf-8"))
            doc["nodes"][0]["development_track"] = "invalid_track"
            graph_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            res_bad = validate_spec(root)
            self.assertFalse(res_bad["ok"])
            self.assertTrue(
                any("development_track 'invalid_track' must be one of" in e for e in res_bad["errors"]),
                res_bad["errors"],
            )

    def test_compute_watch_paths_sha256_skips_cache_dirs_and_bytecode_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            watched = root / "backend" / "eval"
            (watched / "sub").mkdir(parents=True)
            (watched / "runner.py").write_text("SCORE = 1\n", encoding="utf-8")
            (watched / "sub" / "helper.py").write_text("FACTOR = 2\n", encoding="utf-8")

            baseline = compute_watch_paths_sha256(root, ["backend/eval"])
            self.assertIsNotNone(baseline)

            # Populate cache/bytecode directories and stray .pyc/.pyo files inside the watched directory.
            for cache_rel, content in (
                ("__pycache__/runner.cpython-312.pyc", b"\x00\x01bytecode"),
                ("sub/__pycache__/helper.cpython-312.pyc", b"\x02\x03nested"),
                ("stale.pyc", b"\x04\x05pyc"),
                ("stale.pyo", b"\x06\x07pyo"),
                (".pytest_cache/v/cache/lastfailed", b"{}"),
                (".mypy_cache/3.12/runner.meta.json", b"{}"),
                (".ruff_cache/0.1.0/cache", b"x"),
                (".git/HEAD", b"ref: refs/heads/main\n"),
                ("node_modules/pkg/index.js", b"module.exports = 1;\n"),
            ):
                p = watched / cache_rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)

            after_caches = compute_watch_paths_sha256(root, ["backend/eval"])
            self.assertEqual(after_caches, baseline)

            # Mutating bytecode contents must not alter the digest.
            (watched / "__pycache__" / "runner.cpython-312.pyc").write_bytes(b"\xff\xfemutated")
            self.assertEqual(compute_watch_paths_sha256(root, ["backend/eval"]), baseline)

            # Mutating a real watched source file MUST alter the digest.
            (watched / "runner.py").write_text("SCORE = 2\n", encoding="utf-8")
            self.assertNotEqual(compute_watch_paths_sha256(root, ["backend/eval"]), baseline)

            # Negative case: directory containing only cache/bytecode artifacts hashes 0 real files -> None.
            only_cache = root / "only_cache"
            (only_cache / "__pycache__").mkdir(parents=True)
            (only_cache / "__pycache__" / "mod.cpython-312.pyc").write_bytes(b"\x00\x01")
            (only_cache / "orphan.pyo").write_bytes(b"\x02\x03")
            self.assertIsNone(compute_watch_paths_sha256(root, ["only_cache"]))

    def test_corrupt_ledger_surfaces_diagnostics_and_malformed_base_graph_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)
            cfg = load_config(root)
            validated = validate_spec(root)
            self.assertTrue(validated["ok"], validated["errors"])

            # 1. Corrupt ledger JSONL records an explicit [SpecLedgerUnreadable] warning instead of silent skip.
            (root / "experiments" / "ledger.jsonl").write_text("{corrupt-json\n", encoding="utf-8")
            stale = analyze_stale_decisions(root, validated, cfg)
            self.assertTrue(
                any("[SpecLedgerUnreadable]" in w and "ledger.jsonl" in w for w in stale.get("warnings", [])),
                stale,
            )

            # 2. Probe-to-production distillation fails closed when configured ledger is corrupt.
            distill_viols = audit_probe_to_production_distillation(
                root,
                validated,
                cfg,
                diff_entries=[("A", None, "src/ml/new_mod.py")],
            )
            self.assertTrue(
                any("[SpecLedgerUnreadable]" in v for v in distill_viols),
                distill_viols,
            )

            # 3. Malformed base_graph_text fails closed in research -> engineering graduation audit.
            grad = audit_research_to_engineering_graduation(
                root,
                validated,
                cfg,
                base_graph_text="{not valid json",
                base_ref="origin/main",
            )
            self.assertFalse(grad["ok"])
            self.assertTrue(
                any("[SpecResearchGraduation]" in e and "malformed JSON" in e for e in grad["errors"]),
                grad,
            )

    def test_intra_node_engineering_refactor_passes_while_probe_distillation_fails_closed_issue_78(self) -> None:
        """Pure intra-node split in an engineering-track node with zero probe_dirs changes passes;
        distilling/co-modifying probe_dirs fails closed with [SpecDistillationGoalGap] (#78).
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)

            # Configure an engineering-track node owning a capability with a legitimate
            # hardware-/field-pending provisional decision (`needs_data`, `best_so_far.status: unverified`).
            (root / "src" / "app_runtime.py").write_text(
                "def _helper(val: int) -> int:\n    return val + 1\n\n"
                "def run_app(val: int) -> int:\n    return _helper(val)\n",
                encoding="utf-8",
            )
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"].append(
                {
                    "id": "app_runtime",
                    "name": "App Runtime",
                    "tier": "service",
                    "development_track": "engineering",
                    "purpose": "Runtime coordinator with a pending field-capture decision.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-003"],
                    "module_globs": ["src/app_runtime.py"],
                }
            )
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")

            (root / "spec" / "capabilities" / "CAP-003.md").write_text(
                "---\n"
                "id: CAP-003\n"
                "title: App Runtime\n"
                "status: active\n"
                "owner_node: app_runtime\n"
                "tier: service\n"
                "schemas: []\n"
                "decisions: [DEC-004]\n"
                "contracts: []\n"
                "source_issues: [78]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\nCoordinates runtime execution.\n\n"
                "## Fail-Closed Invariants\n- Rejects invalid inputs.\n\n"
                "## Abstract Operator Affordances\n- `run_app(val)`.\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-004.md").write_text(
                "---\n"
                "id: DEC-004\n"
                "title: Field Calibration Threshold\n"
                "status: provisional\n"
                "resolution_mode: needs_data\n"
                "capabilities: [CAP-003]\n"
                "evidence_refs: [issue:78]\n"
                "reopen_triggers:\n"
                "  - 'Field calibration dataset is captured'\n"
                "anti_specs:\n"
                "  - 'Never ship uncalibrated field constants'\n"
                "project_goals:\n"
                "  - 'recall_at_10 >= 0.85'\n"
                "best_so_far:\n"
                "  status: unverified\n"
                "  notes: 'Awaiting hardware capture'\n"
                "source_issues: [78]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nAwaiting field hardware capture.\n\n"
                "## Decision\nProvisional until field capture completes.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never ship uncalibrated field constants.\n",
                encoding="utf-8",
            )
            cfg_path = root / ".agents" / "sdid.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["workflow_mode"] = "spec_first"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _git_init_and_commit(root, "chore: baseline engineering node with needs_data provisional DEC-004")

            # 1. Positive case: pure intra-node split (zero probe_dirs changes) passes all distillation & spec-first gates
            subprocess.run(["git", "-C", str(root), "checkout", "-b", "refactor/split-app-runtime"], check=True, capture_output=True)
            (root / "src" / "app_helpers.py").write_text(
                "def helper(val: int) -> int:\n    return val + 1\n",
                encoding="utf-8",
            )
            (root / "src" / "app_runtime.py").write_text(
                "from src.app_helpers import helper\n\n"
                "def run_app(val: int) -> int:\n    return helper(val)\n",
                encoding="utf-8",
            )
            for node in graph["nodes"]:
                if node["id"] == "app_runtime":
                    node["module_globs"] = ["src/app_runtime.py", "src/app_helpers.py"]
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _git_commit_all(root, "refactor: split pure helper out of app_runtime without touching probe_dirs")

            cfg = load_config(root)
            validated = validate_spec(root)
            self.assertTrue(validated["ok"], validated["errors"])

            direct_ok = audit_probe_to_production_distillation(
                root,
                validated,
                cfg,
                diff_entries=[("M", "src/app_runtime.py", "src/app_runtime.py"), ("A", None, "src/app_helpers.py")],
            )
            self.assertEqual(direct_ok, [], direct_ok)
            amend_ok = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertTrue(amend_ok["ok"], amend_ok["errors"])
            sf_ok = audit_spec_first_diff(root, base_ref="main")
            self.assertEqual(sf_ok, [], sf_ok)

            # 2. Negative case A: moving/distilling directly from probe_dirs into strict_src_dirs fails closed
            move_fail = audit_probe_to_production_distillation(
                root,
                validated,
                cfg,
                diff_entries=[("R100", "probes/sweep_thresholds.py", "src/app_helpers.py")],
            )
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-004" in e and "unverified" in e for e in move_fail),
                move_fail,
            )

            # 3. Negative case B: co-modifying probe_dirs alongside adding a new strict_src_dirs module fails closed
            (root / "probes" / "sweep_thresholds.py").write_text(
                "# modified probe\nSCORE = 0.5\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "feat: co-modify probe alongside new engineering module")
            amend_fail = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertFalse(amend_fail["ok"])
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-004" in e and "unverified" in e for e in amend_fail["errors"]),
                amend_fail["errors"],
            )
            sf_fail = audit_spec_first_diff(root, base_ref="main")
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-004" in e for e in sf_fail),
                sf_fail,
            )

    def test_import_only_probe_refactor_avoids_false_positive_distillation_goal_gap(self) -> None:
        """Issue #99: import-only probe AST refactor alongside extracted src/ module passes; logic edits & syntax errors fail closed."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_mixed_mode_repo(root, include_design_dev=True)
            cfg_path = root / ".agents" / "sdid.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["workflow_mode"] = "spec_first"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

            probe_file = root / "probes" / "sweep_thresholds.py"
            probe_file.write_text(
                '"""Sweep probe docstring."""\n'
                "from __future__ import annotations\n\n"
                "from src.ml.ranker import score\n\n"
                "def run_probe(val: float) -> float:\n"
                "    return score(val) + 0.1\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])
            _git_init_and_commit(root, "chore: baseline with below_goal ml_ranker and probe importing score")

            subprocess.run(["git", "-C", str(root), "checkout", "-b", "refactor/extract-helper"], check=True, capture_output=True)

            # (a) Positive case: extract helper into new src/ml/score_utils.py and update ONLY imports in probes/sweep_thresholds.py
            (root / "src" / "ml" / "score_utils.py").write_text(
                "def score(x: float) -> float:\n    return x\n",
                encoding="utf-8",
            )
            (root / "src" / "ml" / "ranker.py").write_text(
                "from src.ml.score_utils import score\n",
                encoding="utf-8",
            )
            probe_file.write_text(
                '"""Sweep probe docstring."""\n'
                "from __future__ import annotations\n\n"
                "# updated import after extraction\n"
                "from src.ml.score_utils import score\n\n"
                "def run_probe(val: float) -> float:\n"
                "    return score(val) + 0.1\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "refactor: extract score helper and update probe import only")

            amend_ok = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertTrue(amend_ok["ok"], amend_ok["errors"])
            sf_ok = audit_spec_first_diff(root, base_ref="main")
            self.assertEqual(sf_ok, [], sf_ok)

            # (b) Negative case: actual logic change in probes/sweep_thresholds.py STILL triggers [SpecDistillationGoalGap]
            probe_file.write_text(
                '"""Sweep probe docstring."""\n'
                "from __future__ import annotations\n\n"
                "from src.ml.score_utils import score\n\n"
                "def run_probe(val: float) -> float:\n"
                "    return score(val) + 0.25\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "feat: change probe algorithm logic alongside new src module")

            amend_logic_fail = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertFalse(amend_logic_fail["ok"])
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-002" in e for e in amend_logic_fail["errors"]),
                amend_logic_fail["errors"],
            )
            sf_logic_fail = audit_spec_first_diff(root, base_ref="main")
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-002" in e for e in sf_logic_fail),
                sf_logic_fail,
            )

            # (c) Negative fail-closed case: unparseable Python in probe fails closed and STILL triggers [SpecDistillationGoalGap]
            probe_file.write_text("from src.ml.score_utils import (\n", encoding="utf-8")
            _git_commit_all(root, "test: syntax error in probe fails closed")

            amend_syn_fail = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertFalse(amend_syn_fail["ok"])
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-002" in e for e in amend_syn_fail["errors"]),
                amend_syn_fail["errors"],
            )

            # (d) P1-2 unit & integration regressions: alias symbol swap, __future__ toggle, and pure re-export file
            from sdid._spec_hygiene import is_python_import_only_diff

            # Same leaf symbol moved across modules with same alias IS import-only
            self.assertTrue(
                is_python_import_only_diff(
                    "from src.old import score as fn\n\ndef run(x):\n    return fn(x)\n",
                    "from src.new import score as fn\n\ndef run(x):\n    return fn(x)\n",
                )
            )
            # Swapping imported leaf symbol under same alias is SUBSTANTIVE (False!)
            self.assertFalse(
                is_python_import_only_diff(
                    "from src.ml.ranker import real_score as fn\n\ndef run(x):\n    return fn(x)\n",
                    "from src.ml.ranker import fake_score as fn\n\ndef run(x):\n    return fn(x)\n",
                )
            )
            # Toggling `from __future__ import annotations` is SUBSTANTIVE (False!)
            self.assertFalse(
                is_python_import_only_diff(
                    "from src.old import score\n\ndef run(x: int) -> int:\n    return score(x)\n",
                    "from __future__ import annotations\nfrom src.new import score\n\ndef run(x: int) -> int:\n    return score(x)\n",
                )
            )
            # Pure import/re-export file (no non-import statements) is SUBSTANTIVE (False!)
            self.assertFalse(
                is_python_import_only_diff(
                    '"""Re-exports."""\nfrom src.old import score\n',
                    '"""Re-exports."""\nfrom src.new import score\n',
                )
            )

            # End-to-end check: swapping `score` to `other_score as score` in probe triggers [SpecDistillationGoalGap]
            probe_file.write_text(
                '"""Sweep probe docstring."""\n'
                "from __future__ import annotations\n\n"
                "from src.ml.score_utils import other_score as score\n\n"
                "def run_probe(val: float) -> float:\n"
                "    return score(val) + 0.1\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "test: alias swap in probe must trigger distillation gate")
            amend_swap_fail = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertFalse(amend_swap_fail["ok"])
            self.assertTrue(
                any("[SpecDistillationGoalGap]" in e and "DEC-002" in e for e in amend_swap_fail["errors"]),
                amend_swap_fail["errors"],
            )


if __name__ == "__main__":
    unittest.main()
