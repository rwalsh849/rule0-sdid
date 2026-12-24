"""Unit tests for IP-Safe Requirements Assurance Brief (`CAP-004`, `DEC-003`, `rwalsh849/rule0-sdid#8`)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_assurance import _collect_sensitive_leak_corpus, audit_assurance_brief_for_leaks
from sdid._spec_snapshot import compute_spec_tree_sha256
from sdid._spec_yaml import SpecGuardError
from sdid.config import load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import (
    compile_index,
    export_assurance_brief,
    main as spec_main,
)
from sdid.split_audit import compute_split_audit_sha256


def _git_init_and_commit(root: Path, msg: str = "chore: init") -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", msg], check=True, capture_output=True)


def _write_proprietary_spec_repo(root: Path) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "sdid.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "secret-project",
                "rule0": {"scan_dirs": ["src", "probes"], "strict_src_dirs": ["src"]},
                "spec": {
                    "spec_dir": "spec",
                    "probe_dirs": ["probes"],
                    "enforce_numeric_bounds": True,
                    "enforce_si_units": True,
                    "ledger_paths": ["experiments/ledger.jsonl"],
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "src" / "secret_algo").mkdir(parents=True, exist_ok=True)
    (root / "src" / "secret_algo" / "kalman_fusion.py").write_text("def fuse(x: float) -> float:\n    return x\n", encoding="utf-8")
    (root / "probes").mkdir(parents=True, exist_ok=True)
    (root / "probes" / "sweep.py").write_text("# probe\n", encoding="utf-8")
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "test_fusion.py").write_text(
        "import unittest\n\nclass TestFusion(unittest.TestCase):\n"
        "    def test_ok(self) -> None:\n        self.assertTrue(True)\n"
        "    def test_reject(self) -> None:\n        with self.assertRaises(ValueError):\n            raise ValueError('bad')\n",
        encoding="utf-8",
    )
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts", "hazards", "evals"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "spec_version": "1.2.0",
                "nodes": [
                    {
                        "id": "hyper_secret_fusion_node",
                        "name": "Proprietary Kalman Fusion Engine",
                        "tier": "core",
                        "development_track": "research",
                        "public_summary": "Multi-sensor state estimation subsystem with bounded physical parameters.",
                        "purpose": "Implements our confidential nonlinear EKF covariance tuning for custom optics.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/secret_algo/*.py"],
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "fusion.schema.json").write_text(
        json.dumps(
            {
                "title": "SecretFusionParams",
                "type": "object",
                "properties": {
                    "proprietary_gain_coeff": {
                        "type": "number",
                        "minimum": 0.1,
                        "maximum": 2.5,
                        "x-si-unit": "ratio",
                    },
                    "coverage": {
                        "type": "number",
                        "minimum": 0.0,
                        "maximum": 1.0,
                        "x-si-unit": "ratio",
                    },
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\nid: CAP-001\ntitle: Proprietary Nonlinear Optics Fusion\nstatus: implemented\n"
        "owner_node: hyper_secret_fusion_node\ntier: core\n"
        "public_summary: Real-time state estimation with formal fail-closed safety envelopes.\n"
        "schemas: [spec/schemas/fusion.schema.json]\ndecisions: [DEC-001]\ncontracts: []\n"
        "source_issues: []\nsource_prs: []\n"
        "verification_tests: [tests/test_fusion.py::TestFusion::test_ok]\n"
        "negative_verification_tests: [tests/test_fusion.py::TestFusion::test_reject]\n"
        "---\n\n"
        "## Purpose & Behavior\nUses secret_optics_kernel_v9 with magic_gain = 1.73 ratio to outperform competitors.\n\n"
        "## Fail-Closed Invariants\nRejects diverging covariances immediately.\n\n"
        "## Abstract Operator Affordances\nTelemetry stream.\n",
        encoding="utf-8",
    )
    (root / "spec" / "evals" / "EVAL-001.md").write_text(
        "---\nid: EVAL-001\ntitle: Confidential Field Flight Corpus\n"
        "eval_suite: secret_flight_suite\neval_kind: ml_dataset\ngrounding: offline_real_data\n"
        "valid_for: [precision]\ninvalid_for: [indoor_gps_denied]\n"
        "measures_metrics: [recall_at_5]\nwatch_paths: [src/secret_algo/kalman_fusion.py]\n"
        "hard_case_slices: [night_fog_glare, high_wind_shear]\n"
        "anti_specs: ['Never evaluate on overlapping proprietary flight zones']\n"
        "decisions: [DEC-001]\n---\n\n"
        "## Protocol & Grounding\nEvaluated on proprietary flight telemetry dataset alpha_zeta_9.\n\n"
        "## Anti-Specs (How Not to Measure)\n- Never leak flight zone splits.\n",
        encoding="utf-8",
    )
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        "---\nid: DEC-001\ntitle: Confidential Covariance Filter Architecture\nstatus: accepted\n"
        "resolution_mode: metric_then_human\neval_ref: EVAL-001\n"
        "project_goals: ['recall_at_5 >= 0.92']\n"
        "operating_envelope:\n"
        "  max_crosswind_mps: 14.5\n"
        "  thermal_ceiling_label: custom_optics_envelope_v4\n"
        "best_so_far:\n"
        "  run_id: run_secret_01\n"
        "  status: meets_goal\n"
        "  note: Proprietary optical fusion baseline exceeds target recall\n"
        "regime_graduation:\n"
        "  - slice: daylight_clear_corridor\n"
        "    status: graduated\n"
        "    note: Validated on confidential highland flight range\n"
        "evidence_refs: [run:run_secret_01]\n"
        "reopen_triggers: ['Hardware sensor revision changes noise floor']\n"
        "anti_specs: ['Never ship secret_optics_kernel_v9 without calibrated bench test']\n"
        "capabilities: [CAP-001]\nsource_issues: []\nsource_prs: []\n"
        "verification_tests: [tests/test_fusion.py::TestFusion::test_ok]\n"
        "negative_verification_tests: [tests/test_fusion.py::TestFusion::test_reject]\n"
        "---\n\n"
        "## Context & Evidence\nProprietary internal benchmark notes comparing vendor X vs vendor Y.\n\n"
        "## Decision\nSelected custom nonlinear filter.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- Never relax bounds.\n",
        encoding="utf-8",
    )
    (root / "spec" / "hazards" / "HAZ-001.md").write_text(
        "---\nid: HAZ-001\ntitle: Confidential Sensor Saturation Fault\nseverity: critical\nstatus: mitigated\n"
        "affected_nodes: [hyper_secret_fusion_node]\ncapabilities: [CAP-001]\n"
        "mitigated_by_decisions: [DEC-001]\nmitigating_contracts: []\n"
        "verification_tests: [tests/test_fusion.py::TestFusion::test_ok]\n"
        "negative_verification_tests: [tests/test_fusion.py::TestFusion::test_reject]\n"
        "reopen_triggers: ['New IMU firmware']\ntracking_issues: []\n---\n\n"
        "## Failure Mode & Impact\nProprietary IMU saturation edge case details.\n\n"
        "## Mechanical Mitigation\nClamps and trips fail-safe immediately.\n",
        encoding="utf-8",
    )
    (root / "experiments").mkdir(parents=True, exist_ok=True)
    split_block = {
        "zero_leakage_verified": True,
        "content_hash_overlaps": 0,
        "group_overlaps": 0,
        "train_groups": ["flight_zone_a"],
        "eval_groups": ["flight_zone_b"],
    }
    split_block["audit_sha256"] = compute_split_audit_sha256(split_block)
    (root / "experiments" / "ledger.jsonl").write_text(
        json.dumps(
            {
                "run_id": "run_secret_01",
                "eval_suite": "secret_flight_suite",
                "status": "promoted",
                "metrics": {"recall_at_5": 0.96},
                "split_audit": split_block,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert compile_index(root)["ok"]


class TestRequirementsAssuranceBrief(unittest.TestCase):
    def test_assurance_brief_redaction_tiers_and_plugin_composition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            _write_proprietary_spec_repo(root)
            _git_init_and_commit(root, "chore: baseline clean proprietary repo")

            expected_tree_sha = compute_spec_tree_sha256(root, spec_dir="spec")["spec_tree_sha256"]

            # 1. Public tier: certified, bound to spec_tree_sha256, rich metrics, ZERO proprietary IP!
            res_pub = export_assurance_brief(root, redaction_level="public")
            self.assertTrue(res_pub["ok"], res_pub["errors"])
            brief_pub = res_pub["brief"]
            self.assertTrue(brief_pub["certified"])
            self.assertTrue(brief_pub["gate_receipt"]["spec_valid"])
            self.assertTrue(brief_pub["gate_receipt"]["index_fresh"])
            self.assertTrue(brief_pub["gate_receipt"]["graph_imports_clean"])
            self.assertTrue(brief_pub["gate_receipt"]["probe_isolation_clean"])
            self.assertTrue(brief_pub["gate_receipt"]["module_coverage_clean"])
            self.assertTrue(brief_pub["gate_receipt"]["zero_blocking_release_decisions"])
            self.assertEqual(brief_pub["cryptographic_binding"]["spec_tree_sha256"], expected_tree_sha)
            self.assertEqual(brief_pub["cryptographic_binding"]["spec_version"], "1.2.0")
            self.assertNotIn("git_commit_sha", brief_pub["cryptographic_binding"])
            self.assertEqual(brief_pub["architecture"]["node_count"], 1)
            self.assertEqual(brief_pub["requirements_and_decisions"]["three_way_parity"]["capability_parity_pct"], 100.0)
            self.assertEqual(brief_pub["safety_and_bounds"]["hazard_count"], 1)
            self.assertEqual(brief_pub["safety_and_bounds"]["hazard_mitigation_pct"], 100.0)
            self.assertEqual(brief_pub["empirical_evaluation"]["eval_contract_count"], 1)
            self.assertEqual(brief_pub["empirical_evaluation"]["hard_case_slice_count"], 2)
            self.assertEqual(brief_pub["empirical_evaluation"]["split_audit_verified_runs"], 1)

            combined_pub = res_pub["json_text"] + "\n" + res_pub["markdown"]
            for secret in (
                "hyper_secret_fusion_node",
                "secret_algo",
                "kalman_fusion.py",
                "proprietary_gain_coeff",
                "secret_optics_kernel_v9",
                "secret_flight_suite",
                "night_fog_glare",
                "alpha_zeta_9",
                "vendor X",
                "max_crosswind_mps",
                "custom_optics_envelope_v4",
                "run_secret_01",
                "Proprietary optical fusion baseline",
                "daylight_clear_corridor",
                "CAP-001",
                "DEC-001",
                "HAZ-001",
                "EVAL-001",
            ):
                self.assertNotIn(secret, combined_pub, f"Secret {secret!r} leaked into public brief!")

            # 2. Partner tier: includes opt-in public_summary & git_commit_sha, still strips all secrets & IDs
            res_partner = export_assurance_brief(root, redaction_level="partner")
            self.assertTrue(res_partner["ok"], res_partner["errors"])
            self.assertIn("git_commit_sha", res_partner["brief"]["cryptographic_binding"])
            self.assertEqual(len(res_partner["brief"]["domain_summaries"]), 2)
            self.assertIn("Multi-sensor state estimation subsystem", res_partner["markdown"])
            self.assertNotIn("secret_optics_kernel_v9", res_partner["markdown"])
            self.assertNotIn("kalman_fusion.py", res_partner["markdown"])

            # 3. Auditor tier: includes opaque IDs/statuses/parity, still strips titles, bodies, paths, and thresholds
            res_aud = export_assurance_brief(root, redaction_level="auditor")
            self.assertTrue(res_aud["ok"], res_aud["errors"])
            self.assertEqual(res_aud["brief"]["inventory"]["capabilities"][0]["id"], "CAP-001")
            self.assertEqual(res_aud["brief"]["inventory"]["hazards"][0]["id"], "HAZ-001")
            self.assertNotIn("Proprietary Nonlinear Optics Fusion", res_aud["json_text"])
            self.assertNotIn("secret_optics_kernel_v9", res_aud["json_text"])
            self.assertNotIn("kalman_fusion.py", res_aud["json_text"])

            # 4. CLI --export-assurance-brief --format md --output <md> --json writes MARKDOWN to file & JSON to stdout
            out_file = root / "out_brief.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(
                    [
                        "--repo-root",
                        str(root),
                        "--export-assurance-brief",
                        "--redaction-level",
                        "public",
                        "--format",
                        "md",
                        "--output",
                        str(out_file),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertTrue(out_file.is_file())
            written_md = out_file.read_text(encoding="utf-8")
            self.assertTrue(written_md.startswith("# Requirements Assurance Brief"))
            self.assertIn(expected_tree_sha, written_md)
            cli_env = json.loads(buf.getvalue())
            self.assertTrue(cli_env["ok"])
            self.assertEqual(cli_env["assurance_brief"]["brief"]["empirical_evaluation"]["split_audit_verified_runs"], 1)
            out_file.unlink()

            plugin_res = SdidPlugin().on_assurance_brief(root, load_config(root), redaction_level="public")
            self.assertIsNotNone(plugin_res)
            self.assertTrue(plugin_res["ok"], plugin_res.get("errors"))
            self.assertEqual(plugin_res["brief"]["cryptographic_binding"]["spec_tree_sha256"], expected_tree_sha)

    def test_assurance_leak_guard_and_dirty_tree_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            _write_proprietary_spec_repo(root)
            _git_init_and_commit(root, "chore: baseline clean proprietary repo")

            # 1. Dirty tree fails closed by default ([AssuranceDirtyTree]); --allow-dirty emits certified=False
            (root / "probes" / "untracked_note.txt").write_text("dirty\n", encoding="utf-8")
            res_dirty = export_assurance_brief(root, redaction_level="public", allow_dirty=False)
            self.assertFalse(res_dirty["ok"])
            self.assertTrue(any("[AssuranceDirtyTree]" in e for e in res_dirty["errors"]), res_dirty["errors"])

            res_allow = export_assurance_brief(root, redaction_level="public", allow_dirty=True)
            self.assertTrue(res_allow["ok"], res_allow["errors"])
            self.assertFalse(res_allow["brief"]["certified"])
            self.assertTrue(res_allow["brief"]["dirty"])

            # 2. If a user accidentally puts a confidential term inside opt-in public_summary,
            #    --forbid-terms-file fails closed and writes NOTHING to --output!
            terms_file = root / "confidential_terms.txt"
            terms_file.write_text("# confidential list\nMulti-sensor\n", encoding="utf-8")
            blocked_out = root / "must_not_exist.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_leak = spec_main(
                    [
                        "--repo-root",
                        str(root),
                        "--export-assurance-brief",
                        "--redaction-level",
                        "partner",
                        "--allow-dirty",
                        "--forbid-terms-file",
                        str(terms_file),
                        "--output",
                        str(blocked_out),
                    ]
                )
            self.assertEqual(rc_leak, 1, buf.getvalue())
            self.assertIn("[AssuranceLeakGuard]", buf.getvalue())
            self.assertNotIn("Multi-sensor", buf.getvalue())
            self.assertFalse(blocked_out.exists())

            # 2b. Empty --forbid-terms-file "" fails closed (never silently disables filtering)
            buf_empty = io.StringIO()
            with redirect_stdout(buf_empty):
                rc_empty = spec_main(
                    ["--repo-root", str(root), "--export-assurance-brief", "--allow-dirty", "--forbid-terms-file", ""]
                )
            self.assertEqual(rc_empty, 1, buf_empty.getvalue())
            self.assertIn("[AssuranceLeakGuard]", buf_empty.getvalue())

            # 2c. Symlink --output target fails closed
            target_real = root / "real_target.md"
            target_real.write_text("do not overwrite\n", encoding="utf-8")
            sym_out = root / "sym_brief.md"
            sym_out.symlink_to(target_real)
            buf_sym = io.StringIO()
            with redirect_stdout(buf_sym):
                rc_sym = spec_main(
                    ["--repo-root", str(root), "--export-assurance-brief", "--allow-dirty", "--output", str(sym_out)]
                )
            self.assertEqual(rc_sym, 1, buf_sym.getvalue())
            self.assertEqual(target_real.read_text(encoding="utf-8"), "do not overwrite\n")

            # 2d. Tampered split_audit (forged audit_sha256) fails closed with [SplitAuditInvalid]
            orig_ledger = (root / "experiments" / "ledger.jsonl").read_text(encoding="utf-8")
            (root / "experiments" / "ledger.jsonl").write_text(
                json.dumps(
                    {
                        "run_id": "run_secret_01",
                        "eval_suite": "secret_flight_suite",
                        "status": "promoted",
                        "metrics": {"recall_at_5": 0.96},
                        "split_audit": {
                            "zero_leakage_verified": True,
                            "content_hash_overlaps": 0,
                            "group_overlaps": 0,
                            "train_groups": ["a"],
                            "eval_groups": ["b"],
                            "audit_sha256": "0" * 64,
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            res_forged = export_assurance_brief(root, redaction_level="public", allow_dirty=True)
            self.assertFalse(res_forged["ok"])
            self.assertTrue(any("[SplitAuditInvalid]" in e for e in res_forged["errors"]), res_forged["errors"])
            (root / "experiments" / "ledger.jsonl").write_text(orig_ledger, encoding="utf-8")

            # 2e. Partner/Auditor tiers still block node_id / schema_property / title leaked in public_summary
            cap_p = root / "spec" / "capabilities" / "CAP-001.md"
            cap_p.write_text(
                cap_p.read_text(encoding="utf-8").replace(
                    "public_summary: Real-time state estimation with formal fail-closed safety envelopes.",
                    "public_summary: Exposes proprietary_gain_coeff inside hyper_secret_fusion_node.",
                ),
                encoding="utf-8",
            )
            for tier in ("partner", "auditor"):
                res_tier_leak = export_assurance_brief(root, redaction_level=tier, allow_dirty=True)
                self.assertFalse(res_tier_leak["ok"], f"{tier} tier failed to block leaked public_summary")
                self.assertTrue(any("[AssuranceLeakGuard]" in e for e in res_tier_leak["errors"]))

            # 2f. Leaking best_so_far.note or operating_envelope values in public_summary fails closed
            cap_orig = cap_p.read_text(encoding="utf-8")
            cap_p.write_text(
                cap_orig.replace(
                    "public_summary: Exposes proprietary_gain_coeff inside hyper_secret_fusion_node.",
                    "public_summary: Tuned for custom_optics_envelope_v4 with Proprietary optical fusion baseline.",
                ),
                encoding="utf-8",
            )
            for tier in ("partner", "auditor"):
                res_bsf_leak = export_assurance_brief(root, redaction_level=tier, allow_dirty=True)
                self.assertFalse(res_bsf_leak["ok"], f"{tier} tier failed to block leaked best_so_far/operating_envelope")
                self.assertTrue(any("[AssuranceLeakGuard]" in e for e in res_bsf_leak["errors"]))

            # 2g. Malformed DEC frontmatter still fails closed when corpus builder parses it
            dec_p = root / "spec" / "decisions" / "DEC-001.md"
            dec_orig = dec_p.read_text(encoding="utf-8")
            dec_p.write_text(
                dec_orig.replace(
                    "operating_envelope:\n",
                    "unsupported_nested_block:\n  nested_key: nope\noperating_envelope:\n",
                ),
                encoding="utf-8",
            )
            res_bad_fm = export_assurance_brief(root, redaction_level="public", allow_dirty=True)
            self.assertFalse(res_bad_fm["ok"])
            self.assertTrue(
                any("unsupported_nested_block" in e or "[AssuranceLeakGuard]" in e for e in res_bad_fm["errors"]),
                res_bad_fm["errors"],
            )
            with self.assertRaises(SpecGuardError) as ctx_bad_fm:
                _collect_sensitive_leak_corpus(
                    root,
                    {"decisions": {"DEC-001": {"path": "spec/decisions/DEC-001.md", "title": "Bad"}}},
                    redaction_level="public",
                )
            self.assertIn("[AssuranceLeakGuard]", str(ctx_bad_fm.exception))
            dec_p.write_text(dec_orig, encoding="utf-8")

            # 3. Direct unit check of audit_assurance_brief_for_leaks rejects leaked paths and body excerpts
            leaks = audit_assurance_brief_for_leaks(
                ["Safe summary mentioning src/secret_algo/kalman_fusion.py accidentally"],
                sensitive_corpus=[("module_glob", "src/secret_algo/kalman_fusion.py")],
            )
            self.assertEqual(len(leaks), 1)
            self.assertIn("[AssuranceLeakGuard]", leaks[0])

    def test_assurance_brief_globbed_ledger_paths_and_cli_ledger_path_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            _write_proprietary_spec_repo(root)

            # Move ledger into a globbed multi-eval directory layout (rwalsh849/rule0-sdid#12)
            orig_ledger_text = (root / "experiments" / "ledger.jsonl").read_text(encoding="utf-8")
            (root / "experiments" / "ledger.jsonl").unlink()
            glob_dir = root / "evals" / "suite_a"
            glob_dir.mkdir(parents=True, exist_ok=True)
            glob_ledger = glob_dir / "experiment_ledger.jsonl"
            glob_ledger.write_text(orig_ledger_text, encoding="utf-8")

            cfg_path = root / ".agents" / "sdid.json"
            cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_data["spec"]["ledger_paths"] = ["evals/*/experiment_ledger.jsonl"]
            cfg_path.write_text(json.dumps(cfg_data, indent=2), encoding="utf-8")
            _git_init_and_commit(root, "chore: use globbed ledger_paths")

            # 1. Globbed spec.ledger_paths works cleanly in export_assurance_brief & SdidPlugin
            res_glob = export_assurance_brief(root, redaction_level="public")
            self.assertTrue(res_glob["ok"], res_glob["errors"])
            self.assertEqual(res_glob["brief"]["empirical_evaluation"]["ledger_files_checked"], 1)
            self.assertEqual(res_glob["brief"]["empirical_evaluation"]["split_audit_verified_runs"], 1)

            plugin_res = SdidPlugin().on_assurance_brief(root, load_config(root), redaction_level="public")
            self.assertIsNotNone(plugin_res)
            self.assertTrue(plugin_res["ok"], plugin_res.get("errors"))
            self.assertEqual(plugin_res["brief"]["empirical_evaluation"]["ledger_files_checked"], 1)

            # 2. CLI --export-assurance-brief --ledger-path <path> passes list[str] cleanly without TypeError
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(
                    [
                        "--repo-root",
                        str(root),
                        "--export-assurance-brief",
                        "--ledger-path",
                        "evals/suite_a/experiment_ledger.jsonl",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            cli_data = json.loads(buf.getvalue())
            self.assertTrue(cli_data["ok"])
            self.assertEqual(cli_data["assurance_brief"]["brief"]["empirical_evaluation"]["ledger_files_checked"], 1)

            # 3. Globbed symlink escaping repo root still fails closed
            with tempfile.TemporaryDirectory() as outside_tmp:
                outside_file = Path(outside_tmp).resolve() / "escaped.jsonl"
                outside_file.write_text(orig_ledger_text, encoding="utf-8")
                esc_dir = root / "evals" / "suite_escape"
                esc_dir.mkdir(parents=True, exist_ok=True)
                (esc_dir / "experiment_ledger.jsonl").symlink_to(outside_file)
                res_esc = export_assurance_brief(root, redaction_level="public", allow_dirty=True)
                self.assertFalse(res_esc["ok"])
                self.assertTrue(any("escapes repository root" in e or "AssuranceBrief" in e for e in res_esc["errors"]), res_esc["errors"])


if __name__ == "__main__":
    unittest.main()
