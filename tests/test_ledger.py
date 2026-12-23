"""Unit tests for rule0.ledger JSONL ledger, provenance, and golden checkpoint vault."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid.ledger import (
    VALID_RUN_STATUSES,
    audit_ledger_prf1,
    audit_ledger_split_provenance,
    check_metrics_prf1_consistency,
    collect_git_provenance,
    detect_suspicious_metric_jumps,
    flatten_numeric_metrics,
    load_ledger_entries,
    lock_checkpoint,
    restore_locked_checkpoint,
    sanitize_mlflow_key,
    upsert_experiment_run,
    validate_ledger_row_status,
    verify_eval_against_locked_checkpoint,
    verify_ledger_file,
    verify_locked_checkpoints,
)
from sdid.split_audit import compute_split_audit_sha256


class TestLedgerCore(unittest.TestCase):
    def test_strict_finite_json_and_upsert_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "experiment_ledger.jsonl"
            with self.assertRaises(ValueError):
                upsert_experiment_run(
                    {"run_id": "bad-nan", "status": "ablation", "metrics": {"score": float("nan")}},
                    ledger_path=ledger,
                )

            upsert_experiment_run(
                {"run_id": "run-001", "status": "baseline", "metrics": {"f1": 0.8123456}},
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {"run_id": "run-001", "status": "promoted", "metrics": {"f1": 0.901}},
                ledger_path=ledger,
            )
            rows = load_ledger_entries(ledger)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "promoted")
            self.assertEqual(rows[0]["metrics"]["f1"], 0.901)
            self.assertTrue(verify_ledger_file(ledger)["ok"])

    def test_checkpoint_vault_lock_verify_tamper_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bench = root / "bench"
            vault = root / "vault"
            (root / "models").mkdir()
            bench.mkdir()

            artifact = root / "models" / "detector.bin"
            artifact.write_bytes(b"golden-weights-v1")

            ledger = bench / "experiment_ledger.jsonl"
            upsert_experiment_run(
                {"run_id": "run-gold", "status": "promoted", "metrics": {"mAP": 0.92}},
                ledger_path=ledger,
            )
            entry = lock_checkpoint(
                "gold_v1",
                run_id="run-gold",
                component="detector",
                artifact_relpaths=["models/detector.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertEqual(entry["lock_id"], "gold_v1")
            self.assertTrue(verify_locked_checkpoints(bench, vault_root=vault, require_vault_files=True)["ok"])

            # Protected run_id cannot be overwritten silently
            with self.assertRaises(ValueError):
                upsert_experiment_run(
                    {"run_id": "run-gold", "status": "ablation", "metrics": {"mAP": 0.5}},
                    ledger_path=ledger,
                )

            # Corrupt working copy and restore cleanly from read-only vault
            artifact.write_bytes(b"corrupted-experiment")
            restored = restore_locked_checkpoint("gold_v1", bench_dir=bench, repo_root=root, vault_root=vault)
            self.assertEqual(restored, ["models/detector.bin"])
            self.assertEqual(artifact.read_bytes(), b"golden-weights-v1")

    def test_git_provenance_and_metric_flattening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True, capture_output=True)
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("A = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)

            clean_prov = collect_git_provenance(root, watch_paths=("src",))
            self.assertFalse(clean_prov["git_tree_dirty"])
            self.assertTrue(len(clean_prov["git_commit_sha"]) >= 7)

            (root / "src" / "a.py").write_text("A = 2\n", encoding="utf-8")
            dirty_prov = collect_git_provenance(root, watch_paths=("src",))
            self.assertTrue(dirty_prov["git_tree_dirty"])
            self.assertTrue(bool(dirty_prov["code_diff_sha256"]))

        flat = flatten_numeric_metrics({"eval": {"p@1": 0.95, "flag": True, "bad": float("inf")}})
        self.assertEqual(flat, {"eval.p_at_1": 0.95})
        self.assertEqual(sanitize_mlflow_key("a<->b %"), "a_vs_b_pct")

    def test_lock_and_verify_prefer_default_ledger_jsonl_filename(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bench = root / "experiments"
            vault = root / "vault"
            (root / "models").mkdir()
            bench.mkdir()
            artifact = root / "models" / "m.bin"
            artifact.write_bytes(b"weights")
            ledger = bench / "ledger.jsonl"
            upsert_experiment_run(
                {"run_id": "run-std", "status": "promoted", "metrics": {"acc": 0.91}},
                ledger_path=ledger,
            )
            lock_checkpoint(
                "std_v1",
                run_id="run-std",
                component="model",
                artifact_relpaths=["models/m.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertTrue(verify_locked_checkpoints(bench, vault_root=vault, require_vault_files=True)["ok"])

    def test_prf1_harmonic_mean_consistency_guard(self) -> None:
        # Exact motivating mixed-matcher defect from Issue #13
        bad_metrics = {
            "precision_at_035": 0.8037,
            "recall_at_035": 0.4538,
            "f1_at_035": 0.6531,
        }
        issues = check_metrics_prf1_consistency(bad_metrics, run_id="run-mix")
        self.assertEqual(len(issues), 1)
        self.assertIn("[LedgerPrecisionRecallF1Mismatch]", issues[0])
        self.assertIn("expected_f1=0.5801", issues[0])

        # Valid fraction, zero, percentage, prefixed, unqualified, nested, and partial keys pass
        good_metrics = {
            "precision_at_035": 0.8037,
            "recall_at_035": 0.4538,
            "f1_at_035": 0.5801,
            "iou50_precision_at_035": 0.8037,
            "iou50_recall_at_035": 0.4538,
            "iou50_f1_at_035": 0.5801,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "only_precision_at_090": 0.99,
            "val": {"macro_precision": 80.4, "macro_recall": 45.4, "macro_f1": 58.0},
        }
        self.assertEqual(check_metrics_prf1_consistency(good_metrics, run_id="run-ok"), [])

        # Percentage mismatch, bool/string member, and nested mismatch all fail closed
        self.assertEqual(
            len(check_metrics_prf1_consistency({"precision": 80.4, "recall": 45.4, "f1": 65.3}, run_id="pct-bad")),
            1,
        )
        self.assertEqual(
            len(check_metrics_prf1_consistency({"precision": 0.8, "recall": 0.8, "f1": True}, run_id="bool-bad")),
            1,
        )
        self.assertEqual(
            len(
                check_metrics_prf1_consistency(
                    {"nested": {"precision_at_05": 0.9, "recall_at_05": 0.1, "f1_at_05": 0.5}},
                    run_id="nested-bad",
                )
            ),
            1,
        )

        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            # upsert_experiment_run fails closed before writing
            with self.assertRaises(ValueError) as ctx:
                upsert_experiment_run(
                    {"run_id": "run-bad", "status": "ablation", "metrics": bad_metrics},
                    ledger_path=ledger,
                )
            self.assertIn("[LedgerPrecisionRecallF1Mismatch]", str(ctx.exception))
            self.assertFalse(ledger.exists())

            # Raw JSONL row with mismatch fails both verify_ledger_file and audit_ledger_prf1
            upsert_experiment_run(
                {"run_id": "run-good", "status": "baseline", "metrics": good_metrics},
                ledger_path=ledger,
            )
            with ledger.open("a", encoding="utf-8") as fh:
                fh.write(
                    '{"run_id": "run-legacy-bad", "status": "ablation", '
                    '"metrics": {"precision_at_035": 0.8037, "recall_at_035": 0.4538, "f1_at_035": 0.6531}}\n'
                )
            vres = verify_ledger_file(ledger)
            self.assertFalse(vres["ok"])
            self.assertTrue(any("[LedgerPrecisionRecallF1Mismatch]" in x for x in vres["issues"]))
            self.assertTrue(any("[LedgerPrecisionRecallF1Mismatch]" in x for x in audit_ledger_prf1(ledger)))

    def test_checkpoint_train_groups_split_provenance_gate_and_jump_advisory(self) -> None:
        def _make_clean_audit(train_groups: list[str], eval_groups: list[str], train_count: int = 100) -> dict:
            blk = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": train_count,
                "eval_count": 20,
                "train_groups": train_groups,
                "eval_groups": eval_groups,
                "train_split_manifest_sha256": "abc123",
                "eval_split_manifest_sha256": "def456",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            blk["audit_sha256"] = compute_split_audit_sha256(blk)
            return blk

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bench = root / "experiments"
            vault = root / "vault"
            (root / "models").mkdir()
            bench.mkdir()
            model = root / "models" / "det.bin"
            model.write_bytes(b"det-weights")
            ledger = bench / "ledger.jsonl"

            clean_sa = _make_clean_audit(["site_a", "site_b"], ["site_holdout"])
            upsert_experiment_run(
                {
                    "run_id": "base-clean",
                    "status": "baseline",
                    "params": {"architecture": "det_v1", "imgsz": 640},
                    "metrics": {"map50": 0.3940},
                    "split_audit": clean_sa,
                },
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {
                    "run_id": "jump-suspect",
                    "status": "promoted",
                    "params": {"architecture": "det_v1", "imgsz": 640},
                    "metrics": {"map50": 0.8351},
                },
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {
                    "run_id": "jump-explained-res",
                    "status": "ablation",
                    "params": {"architecture": "det_v1", "imgsz": 1280},
                    "metrics": {"map50": 0.85},
                },
                ledger_path=ledger,
            )

            # Checkpoint locks train_groups automatically from split_audit and verifies eval disjointness
            lk = lock_checkpoint(
                "base_v1",
                run_id="base-clean",
                component="detector",
                artifact_relpaths=["models/det.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertEqual(lk["train_groups"], ["site_a", "site_b"])
            self.assertEqual(lk["train_split_manifest_sha256"], "abc123")
            self.assertTrue(verify_eval_against_locked_checkpoint("base_v1", ["site_c"], bench_dir=bench)["ok"])
            self.assertFalse(verify_eval_against_locked_checkpoint("base_v1", ["site_b"], bench_dir=bench)["ok"])

            # Ratcheted split_audit gate catches promoted run missing split_audit unless exempted
            viols = audit_ledger_split_provenance(ledger)
            self.assertTrue(any("[LedgerSplitAuditMissing]" in v and "jump-suspect" in v for v in viols))
            self.assertEqual(audit_ledger_split_provenance(ledger, legacy_run_ids=["jump-suspect"]), [])

            # Jump advisory flags unexplained +44pp jump on matched baseline, ignores imgsz change
            jumps = detect_suspicious_metric_jumps(ledger, jump_threshold_pp=20.0)
            self.assertEqual(len(jumps), 1)
            self.assertIn("jump-suspect", jumps[0])
            self.assertIn("[LedgerMetricJumpAdvisory]", jumps[0])

            # Bare string train_groups rejected in lock_checkpoint
            with self.assertRaises(ValueError):
                lock_checkpoint(
                    "bad_tg",
                    run_id="base-clean",
                    component="detector",
                    artifact_relpaths=["models/det.bin"],
                    train_groups="site_a",  # type: ignore[arg-type]
                    bench_dir=bench,
                    repo_root=root,
                    vault_root=vault,
                )

            # Tampered locked_checkpoints.json content_sha256 fails closed
            import json as _json

            lock_file = bench / "locked_checkpoints.json"
            ldoc = _json.loads(lock_file.read_text(encoding="utf-8"))
            ldoc["locks"][0]["train_groups"] = ["site_other"]
            lock_file.write_text(_json.dumps(ldoc), encoding="utf-8")
            tamp_res = verify_eval_against_locked_checkpoint("base_v1", ["site_a"], bench_dir=bench)
            self.assertFalse(tamp_res["ok"])
            self.assertIn("eval_group_count", tamp_res)
            self.assertTrue(any("content_sha256" in i for i in tamp_res["issues"]))

            # Unknown lock_id includes counts consistently
            unk_res = verify_eval_against_locked_checkpoint("nope", ["site_a"], bench_dir=bench)
            self.assertFalse(unk_res["ok"])
            self.assertIn("eval_group_count", unk_res)
            self.assertIn("train_group_count", unk_res)

    def test_cli_check_split_audit_and_check_jumps(self) -> None:
        from contextlib import redirect_stdout
        import io
        import json as _json

        from sdid.ledger import main as ledger_main

        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            clean_sa = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": 50,
                "eval_count": 10,
                "train_groups": ["g1"],
                "eval_groups": ["g2"],
                "train_split_manifest_sha256": "aaa",
                "eval_split_manifest_sha256": "bbb",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            clean_sa["audit_sha256"] = compute_split_audit_sha256(clean_sa)
            upsert_experiment_run(
                {
                    "run_id": "base-1",
                    "status": "baseline",
                    "params": {"architecture": "m1"},
                    "metrics": {"f1": 0.40},
                    "split_audit": clean_sa,
                },
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {
                    "run_id": "promo-1",
                    "status": "promoted",
                    "params": {"architecture": "m1"},
                    "metrics": {"f1": 0.72},
                },
                ledger_path=ledger,
            )

            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = ledger_main(["--ledger", str(ledger), "--check-split-audit"])
            self.assertEqual(rc_fail, 1)
            doc_fail = _json.loads(buf_fail.getvalue())
            self.assertFalse(doc_fail["ok"])
            self.assertTrue(any("promo-1" in v for v in doc_fail["violations"]))

            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = ledger_main(
                    ["--ledger", str(ledger), "--check-split-audit", "--legacy-run-id", "promo-1"]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(_json.loads(buf_ok.getvalue())["ok"])

            buf_jump = io.StringIO()
            with redirect_stdout(buf_jump):
                rc_jump = ledger_main(["--ledger", str(ledger), "--check-jumps", "--jump-threshold-pp", "5.0"])
            self.assertEqual(rc_jump, 0)
            doc_jump = _json.loads(buf_jump.getvalue())
            self.assertGreaterEqual(doc_jump["advisory_count"], 1)

    def test_prf1_skips_macro_weighted_harmonic_check_but_keeps_finite_and_binary_checks(self) -> None:
        from sdid.ledger import check_metrics_prf1_consistency

        # Mathematically valid macro/weighted metrics where F1 != harmonic mean(P, R)
        self.assertEqual(
            check_metrics_prf1_consistency(
                {
                    "macro_precision": 0.75,
                    "macro_recall": 0.75,
                    "macro_f1": 0.667,
                    "weighted_precision": 0.80,
                    "weighted_recall": 0.60,
                    "weighted_f1": 0.55,
                    "macro": {"precision": 0.75, "recall": 0.75, "f1": 0.667},
                }
            ),
            [],
        )
        # Non-finite / non-numeric values inside macro_* MUST still fail closed
        bad_macro = check_metrics_prf1_consistency(
            {"macro_precision": 0.75, "macro_recall": float("nan"), "macro_f1": 0.667}
        )
        self.assertTrue(any("LedgerPrecisionRecallF1Mismatch" in v for v in bad_macro), bad_macro)
        # Standard binary and micro_* triples MUST still enforce harmonic mean
        bad_micro = check_metrics_prf1_consistency(
            {"micro_precision": 0.90, "micro_recall": 0.90, "micro_f1": 0.50}
        )
        self.assertTrue(any("LedgerPrecisionRecallF1Mismatch" in v for v in bad_micro), bad_micro)

    def test_restore_locked_checkpoint_verifies_sha_and_confines_vault_relpath(self) -> None:
        import json as _json
        from sdid.ledger import (
            LOCKED_CHECKPOINTS_FILENAME,
            _lock_payload_for_hash,
            compute_canonical_json_sha256,
            lock_checkpoint,
            render_ledger_markdown,
            write_ledger_markdown,
        )

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            repo = base / "repo"
            bench = repo / "experiments"
            vault = base / "vault"
            bench.mkdir(parents=True)
            artifact = repo / "model.bin"
            artifact.write_bytes(b"weights")
            ledger = bench / "ledger.jsonl"
            upsert_experiment_run(
                {"run_id": "r-lock", "status": "promoted", "metrics": {"f1": 0.85}},
                ledger_path=ledger,
            )
            lock_checkpoint(
                "lk-1",
                run_id="r-lock",
                component="core",
                artifact_relpaths=["model.bin"],
                bench_dir=bench,
                ledger_filename="ledger.jsonl",
                repo_root=repo,
                vault_root=vault,
            )
            manifest_path = bench / LOCKED_CHECKPOINTS_FILENAME
            orig_doc = _json.loads(manifest_path.read_text(encoding="utf-8"))

            # 1. Tampered content_sha256 fails closed
            bad_sha_doc = _json.loads(_json.dumps(orig_doc))
            bad_sha_doc["locks"][0]["content_sha256"] = "0" * 64
            manifest_path.write_text(_json.dumps(bad_sha_doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "content_sha256"):
                restore_locked_checkpoint("lk-1", bench_dir=bench, repo_root=repo, vault_root=vault)

            # 2. Traversal vault_relpath fails closed even when content_sha256 is recomputed
            escape_file = base / "secret.txt"
            escape_file.write_bytes(b"secret")
            trav_doc = _json.loads(_json.dumps(orig_doc))
            trav_doc["locks"][0]["artifacts"][0]["vault_relpath"] = "../../secret.txt"
            trav_doc["locks"][0]["content_sha256"] = compute_canonical_json_sha256(
                _lock_payload_for_hash(trav_doc["locks"][0])
            )
            manifest_path.write_text(_json.dumps(trav_doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "escapes vault_dir"):
                restore_locked_checkpoint("lk-1", bench_dir=bench, repo_root=repo, vault_root=vault)

            # 3. Deterministic Markdown ledger renderer & CLI
            md_out = bench / "LEDGER.md"
            md_text = render_ledger_markdown(load_ledger_entries(ledger), title="Demo Ledger")
            self.assertIn("# Demo Ledger", md_text)
            self.assertIn("`r-lock`", md_text)
            self.assertIn("f1=0.85", md_text)
            write_ledger_markdown(ledger, md_out, title="Demo Ledger")
            self.assertEqual(md_out.read_text(encoding="utf-8"), md_text)

            from contextlib import redirect_stdout
            import io
            from sdid.ledger import main as ledger_main
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ledger_main(["--ledger", str(ledger), "--render-markdown", str(bench / "CLI_LEDGER.md")])
            self.assertEqual(rc, 0)
            self.assertTrue((bench / "CLI_LEDGER.md").is_file())

            # 4. render_ledger_markdown reads flat git_commit_sha / git_tree_dirty (matching collect_git_provenance)
            md_flat = render_ledger_markdown(
                [
                    {"run_id": "r-clean", "status": "baseline", "git_commit_sha": "abcdef1234567890", "git_tree_dirty": False},
                    {"run_id": "r-dirty", "status": "ablation", "git_commit_sha": "9999888877776666", "git_tree_dirty": True},
                ]
            )
            self.assertIn("`abcdef1234`", md_flat)
            self.assertNotIn("`abcdef1234` (dirty)", md_flat)
            self.assertIn("`9999888877` (dirty)", md_flat)

            # 5. verify_locked_checkpoints also confines vault_relpath inside vault_dir
            v_res = verify_locked_checkpoints(bench, vault_root=vault, ledger_filename="ledger.jsonl", require_vault_files=True)
            self.assertFalse(v_res["ok"])
            self.assertTrue(any("escapes vault_dir" in m for m in v_res["issues"]), v_res["issues"])

    def test_scoped_split_audit_gating_and_outcome_schema_drift(self) -> None:
        from contextlib import redirect_stdout
        import io
        import json as _json

        from sdid.ledger import main as ledger_main

        def _clean_sa() -> dict:
            blk = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": 40,
                "eval_count": 10,
                "train_groups": ["g_train"],
                "eval_groups": ["g_eval"],
                "train_split_manifest_sha256": "111",
                "eval_split_manifest_sha256": "222",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            blk["audit_sha256"] = compute_split_audit_sha256(blk)
            return blk

        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            rows = [
                # Valid ML promoted row with split_audit
                {
                    "run_id": "ml-ok",
                    "status": "promoted",
                    "phase": "ml_eval",
                    "run_kind": "ml_eval",
                    "split_audit": _clean_sa(),
                },
                # ML promoted row missing split_audit
                {
                    "run_id": "ml-missing",
                    "status": "promoted",
                    "phase": "ml_train",
                    "run_kind": "ml_train",
                },
                # Non-ML promoted benchmark (no dataset split)
                {
                    "run_id": "sim-bench",
                    "status": "promoted",
                    "phase": "physics_sim",
                    "run_kind": "system_bench",
                },
                # Untagged promoted row
                {
                    "run_id": "untagged-promo",
                    "status": "promoted",
                },
                # Non-promoted row with benign outcome metadata (must NOT trigger drift)
                {
                    "run_id": "ablation-pass",
                    "status": "ablation",
                    "outcome": "pass",
                },
                # Canonical promoted row that also carries redundant outcome: promoted + valid split_audit
                {
                    "run_id": "ml-both-ok",
                    "status": "promoted",
                    "outcome": "promoted",
                    "phase": "ml_eval",
                    "run_kind": "ml_eval",
                    "split_audit": _clean_sa(),
                },
            ]
            ledger.write_text("\n".join(_json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            # 1. Backwards-compatible default (all filters empty): flags ml-missing, sim-bench, untagged-promo
            default_viols = audit_ledger_split_provenance(ledger)
            self.assertEqual(len(default_viols), 3, default_viols)
            joined_default = "\n".join(default_viols)
            self.assertIn("ml-missing", joined_default)
            self.assertIn("sim-bench", joined_default)
            self.assertIn("untagged-promo", joined_default)
            self.assertNotIn("ml-ok", joined_default)
            self.assertNotIn("ml-both-ok", joined_default)
            self.assertNotIn("ablation-pass", joined_default)

            # 2. exempt_phases skips physics_sim but keeps ml-missing and untagged-promo fail-closed
            ex_phase_viols = audit_ledger_split_provenance(ledger, exempt_phases=["physics_sim"])
            self.assertEqual(len(ex_phase_viols), 2, ex_phase_viols)
            self.assertFalse(any("sim-bench" in v for v in ex_phase_viols))
            self.assertTrue(any("ml-missing" in v for v in ex_phase_viols))
            self.assertTrue(any("untagged-promo" in v for v in ex_phase_viols))

            # 3. exempt_run_kinds skips system_bench while keeping ml-missing and untagged-promo
            ex_kind_viols = audit_ledger_split_provenance(ledger, exempt_run_kinds=["system_bench"])
            self.assertEqual(len(ex_kind_viols), 2, ex_kind_viols)
            self.assertFalse(any("sim-bench" in v for v in ex_kind_viols))

            # 4. required_phases scopes strictly to matching phases
            req_phase_ok = audit_ledger_split_provenance(ledger, required_phases=["ml_eval"])
            self.assertEqual(req_phase_ok, [])
            req_phase_hit = audit_ledger_split_provenance(ledger, required_phases=["ml_eval", "ml_train"])
            self.assertEqual(len(req_phase_hit), 1, req_phase_hit)
            self.assertIn("ml-missing", req_phase_hit[0])

            # 5. required_run_kinds scopes strictly to matching run_kinds
            req_kind_ok = audit_ledger_split_provenance(ledger, required_run_kinds=["ml_eval"])
            self.assertEqual(req_kind_ok, [])
            req_kind_hit = audit_ledger_split_provenance(ledger, required_run_kinds=["ml_train"])
            self.assertEqual(len(req_kind_hit), 1, req_kind_hit)
            self.assertIn("ml-missing", req_kind_hit[0])

            # 6. Combined required_phases + exempt_run_kinds (exemption overrides required phase)
            combo_viols = audit_ledger_split_provenance(
                ledger,
                required_phases=["ml_train", "physics_sim"],
                exempt_run_kinds=["system_bench"],
            )
            self.assertEqual(len(combo_viols), 1, combo_viols)
            self.assertIn("ml-missing", combo_viols[0])

            # 7. Conjunctive required_phases + required_run_kinds
            conj_ok = audit_ledger_split_provenance(
                ledger,
                required_phases=["ml_train"],
                required_run_kinds=["ml_eval"],
            )
            self.assertEqual(conj_ok, [])

            # 8. Contradictory overlap & bare-string arguments fail closed with ValueError
            with self.assertRaises(ValueError):
                audit_ledger_split_provenance(ledger, required_phases=["ml_eval"], exempt_phases=["ml_eval"])
            with self.assertRaises(ValueError):
                audit_ledger_split_provenance(ledger, required_run_kinds=["ml_eval"], exempt_run_kinds=["ml_eval"])
            with self.assertRaises(ValueError):
                audit_ledger_split_provenance(ledger, required_phases="ml_eval")  # type: ignore[arg-type]

            # 9. CLI flags on rule0/ledger.py --check-split-audit
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = ledger_main(
                    ["--ledger", str(ledger), "--check-split-audit", "--required-phase", "ml_eval"]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(_json.loads(buf_ok.getvalue())["ok"])

            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = ledger_main(
                    [
                        "--ledger",
                        str(ledger),
                        "--check-split-audit",
                        "--required-phase",
                        "ml_train",
                        "--exempt-run-kind",
                        "system_bench",
                    ]
                )
            self.assertEqual(rc_fail, 1)
            doc_fail = _json.loads(buf_fail.getvalue())
            self.assertFalse(doc_fail["ok"])
            self.assertTrue(any("ml-missing" in v for v in doc_fail["violations"]))

            # 10. Problem 2: fail-closed [LedgerSchemaDrift] on outcome-vs-status drift & bad types
            drift_ledger = Path(td) / "drift.jsonl"
            drift_rows = [
                {"run_id": "drift-missing-status", "outcome": "promoted"},
                {"run_id": "drift-blank-status", "status": "  ", "outcome": "promoted"},
                {"run_id": "drift-conflict", "status": "ablation", "outcome": "promoted"},
                {"run_id": "drift-casing", "status": "PROMOTED"},
                {"run_id": "bad-phase-type", "status": "promoted", "phase": 42},
                {"run_id": "bad-kind-type", "status": "promoted", "run_kind": ["ml"]},
            ]
            drift_ledger.write_text("\n".join(_json.dumps(r) for r in drift_rows) + "\n", encoding="utf-8")

            drift_viols = audit_ledger_split_provenance(
                drift_ledger,
                exempt_phases=["physics_sim"],
                exempt_run_kinds=["system_bench"],
            )
            joined_drift = "\n".join(drift_viols)
            for rid in (
                "drift-missing-status",
                "drift-blank-status",
                "drift-conflict",
                "drift-casing",
                "bad-phase-type",
                "bad-kind-type",
            ):
                self.assertTrue(
                    any("[LedgerSchemaDrift]" in v and rid in v for v in drift_viols),
                    f"Missing [LedgerSchemaDrift] for {rid}: {joined_drift}",
                )

            # verify_ledger_file / --verify also catches outcome-vs-status drift fail-closed
            vres = verify_ledger_file(drift_ledger)
            self.assertFalse(vres["ok"])
            self.assertTrue(
                any("[LedgerSchemaDrift]" in v and "drift-missing-status" in v for v in vres["issues"]),
                vres["issues"],
            )
            buf_verify = io.StringIO()
            with redirect_stdout(buf_verify):
                rc_verify = ledger_main(["--ledger", str(drift_ledger), "--verify"])
            self.assertEqual(rc_verify, 1)
            self.assertIn("[LedgerSchemaDrift]", buf_verify.getvalue())

    def test_verify_ledger_requires_canonical_status_and_catches_all_outcome_drift(self) -> None:
        import json as _json

        with tempfile.TemporaryDirectory() as td:
            drift_ledger = Path(td) / "all_drift.jsonl"
            drift_rows = [
                {"run_id": "missing-status"},
                {"run_id": "null-status", "status": None},
                {"run_id": "blank-status", "status": "  "},
                {"run_id": "int-status", "status": 42},
                {"run_id": "case-ablation", "status": "ABLATION"},
                {"run_id": "case-promoted", "status": "PROMOTED"},
                {"run_id": "unknown-status", "status": "bogus"},
                {"run_id": "outcome-only-deadend", "outcome": "rejected_dead_end"},
                {"run_id": "outcome-only-promo", "outcome": "promoted"},
                {"run_id": "rev-conflict", "status": "promoted", "outcome": "rejected_dead_end"},
                {"run_id": "fwd-conflict", "status": "ablation", "outcome": "promoted"},
                {"run_id": "outcome-case", "status": "promoted", "outcome": "PROMOTED"},
                {"run_id": "bad-outcome-type", "status": "promoted", "outcome": ["promoted"]},
            ]
            drift_ledger.write_text("\n".join(_json.dumps(r) for r in drift_rows) + "\n", encoding="utf-8")
            vres = verify_ledger_file(drift_ledger)
            self.assertFalse(vres["ok"])
            for row in drift_rows:
                rid = row["run_id"]
                self.assertTrue(
                    any("[LedgerSchemaDrift]" in iss and rid in iss for iss in vres["issues"]),
                    f"Missing [LedgerSchemaDrift] for {rid}: {vres['issues']}",
                )
            sa_viols = audit_ledger_split_provenance(drift_ledger)
            for rid in ("missing-status", "outcome-only-deadend", "rev-conflict"):
                self.assertTrue(
                    any("[LedgerSchemaDrift]" in v and rid in v for v in sa_viols),
                    f"Missing [LedgerSchemaDrift] in audit_ledger_split_provenance for {rid}: {sa_viols}",
                )

            # Benign non-status outcome metadata and matching redundant outcome pass cleanly
            ok_ledger = Path(td) / "ok.jsonl"
            ok_rows = [
                {"run_id": "benign-meta", "status": "ablation", "outcome": "pass"},
                {"run_id": "benign-deadend-meta", "status": "rejected_dead_end", "outcome": "fail"},
                {"run_id": "redundant-match", "status": "promoted", "outcome": "promoted"},
                {"run_id": "null-outcome", "status": "baseline", "outcome": None},
                {"run_id": "blank-outcome", "status": "baseline", "outcome": "   "},
            ]
            ok_ledger.write_text("\n".join(_json.dumps(r) for r in ok_rows) + "\n", encoding="utf-8")
            ok_res = verify_ledger_file(ok_ledger)
            self.assertTrue(ok_res["ok"], ok_res["issues"])
            self.assertEqual(ok_res["issues"], [])

    def test_cli_verify_no_check_prf1_and_lock_checkpoint_watch_paths(self) -> None:
        from contextlib import redirect_stdout
        import io
        import json as _json

        from sdid.ledger import main as ledger_main, write_ledger_markdown

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            bench = root / "bench"
            vault = root / "vault"
            (root / "src").mkdir()
            (root / "custom").mkdir()
            (root / "models").mkdir()
            bench.mkdir()
            (root / "src" / "a.py").write_text("A = 1\n", encoding="utf-8")
            (root / "custom" / "b.py").write_text("B = 1\n", encoding="utf-8")
            (root / "models" / "w.bin").write_bytes(b"weights")

            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)

            # 1. --no-check-prf1 skips harmonic-mean mismatch during --verify
            ledger = bench / "ledger.jsonl"
            ledger.write_text(
                _json.dumps(
                    {
                        "run_id": "bad-prf1",
                        "status": "ablation",
                        "metrics": {"precision": 0.80, "recall": 0.45, "f1": 0.65},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = ledger_main(["--ledger", str(ledger), "--verify"])
            self.assertEqual(rc_fail, 1)
            self.assertIn("[LedgerPrecisionRecallF1Mismatch]", buf_fail.getvalue())

            buf_skip = io.StringIO()
            with redirect_stdout(buf_skip):
                rc_skip = ledger_main(["--ledger", str(ledger), "--verify", "--no-check-prf1"])
            self.assertEqual(rc_skip, 0)
            self.assertTrue(_json.loads(buf_skip.getvalue())["ok"])

            # 2. write_ledger_markdown leaves no leftover temp files via _atomic_write_text
            md_path = bench / "nested" / "SUMMARY.md"
            write_ledger_markdown(ledger, md_path, title="Summary")
            self.assertTrue(md_path.is_file())
            self.assertEqual(list(md_path.parent.glob("*.tmp")), [])

            # 3. lock_checkpoint forwards optional watch_paths to collect_git_provenance
            (root / "src" / "a.py").write_text("A = 2\n", encoding="utf-8")
            lk_clean = lock_checkpoint(
                "watch_clean",
                run_id="bad-prf1",
                component="m",
                artifact_relpaths=["models/w.bin"],
                watch_paths=("custom",),
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertFalse(lk_clean["git_tree_dirty"])

            (root / "custom" / "b.py").write_text("B = 2\n", encoding="utf-8")
            lk_dirty = lock_checkpoint(
                "watch_dirty",
                run_id="bad-prf1",
                component="m",
                artifact_relpaths=["models/w.bin"],
                watch_paths=("custom",),
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertTrue(lk_dirty["git_tree_dirty"])

    def test_validate_ledger_row_status_public_helper_and_upsert_write_parity(self) -> None:
        # 1. Public helper contract: canonical lowercase status + outcome drift/type checks
        for st in sorted(VALID_RUN_STATUSES):
            canon, errs = validate_ledger_row_status({"run_id": f"r-{st}", "status": st})
            self.assertEqual(canon, st)
            self.assertEqual(errs, [])

        # Benign non-status outcome metadata and matching redundant outcome succeed
        self.assertEqual(
            validate_ledger_row_status({"run_id": "r-pass", "status": "ablation", "outcome": "pass"}),
            ("ablation", []),
        )
        self.assertEqual(
            validate_ledger_row_status({"run_id": "r-match", "status": "promoted", "outcome": "promoted"}),
            ("promoted", []),
        )
        self.assertEqual(
            validate_ledger_row_status({"run_id": "r-null-out", "status": "baseline", "outcome": None}),
            ("baseline", []),
        )

        # Invalid status cases return (None, [issue])
        invalid_status_rows = [
            {"run_id": "no-status"},
            {"run_id": "null-status", "status": None},
            {"run_id": "blank-status", "status": "   "},
            {"run_id": "bool-status", "status": False},
            {"run_id": "int-status", "status": 42},
            {"run_id": "upper-status", "status": "PROMOTED"},
            {"run_id": "unknown-status", "status": "bogus"},
            {"run_id": "outcome-without-status", "outcome": "promoted"},
            {"run_id": "outcome-ablation-without-status", "outcome": "ablation"},
        ]
        for rec in invalid_status_rows:
            canon, errs = validate_ledger_row_status(rec, row_label=f"Row ({rec['run_id']})")
            self.assertIsNone(canon, rec)
            self.assertEqual(len(errs), 1, rec)
            self.assertIn("[LedgerSchemaDrift]", errs[0])
            self.assertIn(rec["run_id"], errs[0])

        # Valid status + bad/conflicting outcome returns (canonical_status, [issue]) for spec.py ADR gate drop-in
        canon_conf, errs_conf = validate_ledger_row_status(
            {"run_id": "r-deadend-spoof", "status": "rejected_dead_end", "outcome": "promoted"},
            row_label="ledger.jsonl Row 1 (r-deadend-spoof)",
        )
        self.assertEqual(canon_conf, "rejected_dead_end")
        self.assertEqual(len(errs_conf), 1)
        self.assertIn("[LedgerSchemaDrift]", errs_conf[0])

        canon_type, errs_type = validate_ledger_row_status(
            {"run_id": "r-out-type", "status": "promoted", "outcome": ["promoted"]}
        )
        self.assertEqual(canon_type, "promoted")
        self.assertEqual(len(errs_type), 1)
        self.assertIn("field 'outcome' must be a string", errs_type[0])

        # Non-mapping input fails closed cleanly
        canon_non_map, errs_non_map = validate_ledger_row_status(["not", "a", "dict"])  # type: ignore[arg-type]
        self.assertIsNone(canon_non_map)
        self.assertEqual(len(errs_non_map), 1)
        self.assertIn("[LedgerSchemaDrift]", errs_non_map[0])

        # 2. Write-path parity across Profile A (src/ + experiments/) and Profile B (backend/ + frontend/)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            prof_a_ledger = base / "profile_a" / "experiments" / "ledger.jsonl"
            prof_b_ledger = base / "profile_b" / "backend" / "evals" / "suite_1" / "ledger.jsonl"
            (base / "profile_a" / "src").mkdir(parents=True)
            (base / "profile_a" / "scripts").mkdir(parents=True)
            (base / "profile_b" / "backend" / "evals" / "suite_1").mkdir(parents=True)
            (base / "profile_b" / "frontend").mkdir(parents=True)

            for ledger in (prof_a_ledger, prof_b_ledger):
                # Absent ledger returns [] from load_ledger_entries before first upsert
                self.assertEqual(load_ledger_entries(ledger), [])

                # Every write that would fail verify_ledger_file() / spec.py is rejected BEFORE creating the file
                rejected_writes = [
                    {"run_id": "w-outcome-only-promo", "outcome": "promoted"},
                    {"run_id": "w-outcome-only-ablation", "outcome": "ablation"},
                    {"run_id": "w-outcome-only-pass", "outcome": "pass"},
                    {"run_id": "w-null-status", "status": None},
                    {"run_id": "w-empty-status", "status": ""},
                    {"run_id": "w-blank-status", "status": "   "},
                    {"run_id": "w-bool-status", "status": False},
                    {"run_id": "w-int-status", "status": 99},
                    {"run_id": "w-case-status", "status": "PROMOTED"},
                    {"run_id": "w-conflict-fwd", "status": "ablation", "outcome": "promoted"},
                    {"run_id": "w-conflict-rev", "status": "promoted", "outcome": "rejected_dead_end"},
                    {"run_id": "w-outcome-case", "status": "promoted", "outcome": "PROMOTED"},
                    {"run_id": "w-outcome-int", "status": "promoted", "outcome": 123},
                    {"run_id": "w-outcome-list", "status": "promoted", "outcome": ["promoted"]},
                    {"run_id": "w-outcome-obj", "status": "promoted", "outcome": object()},
                ]
                for bad_rec in rejected_writes:
                    with self.assertRaises(ValueError) as ctx:
                        upsert_experiment_run(bad_rec, ledger_path=ledger)
                    self.assertIn("[LedgerSchemaDrift]", str(ctx.exception), bad_rec)
                self.assertFalse(ledger.exists())

                # Default omitted "status" (with no conflicting outcome) still defaults cleanly to "ablation"
                written_default = upsert_experiment_run(
                    {"run_id": "w-default-ablation", "metrics": {"loss": 0.25}},
                    ledger_path=ledger,
                )
                self.assertEqual(written_default["status"], "ablation")

                # Benign non-status "outcome" metadata and matching redundant "outcome" are preserved
                written_benign = upsert_experiment_run(
                    {"run_id": "w-benign-outcome", "status": "ablation", "outcome": "pass", "metrics": {"acc": 0.9}},
                    ledger_path=ledger,
                )
                self.assertEqual(written_benign["status"], "ablation")
                self.assertEqual(written_benign["outcome"], "pass")

                written_match = upsert_experiment_run(
                    {"run_id": "w-matching-outcome", "status": "promoted", "outcome": "promoted"},
                    ledger_path=ledger,
                )
                self.assertEqual(written_match["status"], "promoted")
                self.assertEqual(written_match["outcome"], "promoted")

                vres = verify_ledger_file(ledger)
                self.assertTrue(vres["ok"], vres["issues"])
                self.assertEqual(vres["row_count"], 3)

    def test_cli_error_boundary_and_missing_ledger_fail_closed(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout
        import io
        import json as _json

        from sdid.ledger import main as ledger_main

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            missing_ledger = root / "nonexistent_typo.jsonl"

            # 1. Direct library calls fail closed on missing file for verify / split-audit / prf1
            with self.assertRaises(FileNotFoundError):
                verify_ledger_file(missing_ledger)
            with self.assertRaises(FileNotFoundError):
                audit_ledger_split_provenance(missing_ledger)
            with self.assertRaises(FileNotFoundError):
                audit_ledger_prf1(missing_ledger)
            # While load_ledger_entries keeps empty-initialization [] behavior
            self.assertEqual(load_ledger_entries(missing_ledger), [])

            # 2. --verify and --check-split-audit on missing --ledger fail closed (text + --json)
            for flag in ("--verify", "--check-split-audit"):
                out_txt = io.StringIO()
                err_txt = io.StringIO()
                with redirect_stdout(out_txt), redirect_stderr(err_txt):
                    rc_txt = ledger_main(["--ledger", str(missing_ledger), flag])
                self.assertEqual(rc_txt, 1, flag)
                self.assertEqual(out_txt.getvalue(), "")
                self.assertIn("ERROR: Ledger file does not exist", err_txt.getvalue())
                self.assertNotIn("Traceback", err_txt.getvalue())

                out_js = io.StringIO()
                err_js = io.StringIO()
                with redirect_stdout(out_js), redirect_stderr(err_js):
                    rc_js = ledger_main(["--ledger", str(missing_ledger), flag, "--json"])
                self.assertEqual(rc_js, 1, flag)
                self.assertEqual(err_js.getvalue(), "")
                doc_js = _json.loads(out_js.getvalue())
                self.assertFalse(doc_js["ok"])
                self.assertIn("Ledger file does not exist", doc_js["error"])

            # 3. CLI ValueError boundaries: missing --vault-root and overlapping phase/run_kind flags
            valid_ledger = root / "ledger.jsonl"
            upsert_experiment_run({"run_id": "r1", "status": "baseline"}, ledger_path=valid_ledger)

            cli_error_cases = [
                (["--ledger", str(valid_ledger), "--verify-locks"], "--verify-locks requires --vault-root"),
                (
                    [
                        "--ledger",
                        str(valid_ledger),
                        "--check-split-audit",
                        "--required-phase",
                        "ml_eval",
                        "--exempt-phase",
                        "ml_eval",
                    ],
                    "required_phases and exempt_phases must be disjoint",
                ),
                (
                    [
                        "--ledger",
                        str(valid_ledger),
                        "--check-split-audit",
                        "--required-run-kind",
                        "ml_train",
                        "--exempt-run-kind",
                        "ml_train",
                    ],
                    "required_run_kinds and exempt_run_kinds must be disjoint",
                ),
            ]
            for argv, expected_msg in cli_error_cases:
                out_err = io.StringIO()
                err_err = io.StringIO()
                with redirect_stdout(out_err), redirect_stderr(err_err):
                    rc_err = ledger_main(argv)
                self.assertEqual(rc_err, 1, argv)
                self.assertIn(f"ERROR: {expected_msg}", err_err.getvalue())
                self.assertNotIn("Traceback", err_err.getvalue())

                out_j = io.StringIO()
                err_j = io.StringIO()
                with redirect_stdout(out_j), redirect_stderr(err_j):
                    rc_j = ledger_main([*argv, "--json"])
                self.assertEqual(rc_j, 1, argv)
                self.assertEqual(err_j.getvalue(), "")
                doc_j = _json.loads(out_j.getvalue())
                self.assertFalse(doc_j["ok"])
                self.assertIn(expected_msg, doc_j["error"])

            # 4. Corrupt JSONL syntax, non-UTF-8 binary file, and directory path caught cleanly by CLI error boundary
            corrupt_ledger = root / "corrupt.jsonl"
            corrupt_ledger.write_text("{not valid json\n", encoding="utf-8")
            binary_ledger = root / "weights.bin"
            binary_ledger.write_bytes(b"\xff\xfe\xfd\x80")
            for bad_path in (corrupt_ledger, binary_ledger, root):
                out_bad = io.StringIO()
                err_bad = io.StringIO()
                with redirect_stdout(out_bad), redirect_stderr(err_bad):
                    rc_bad = ledger_main(["--ledger", str(bad_path), "--verify", "--json"])
                self.assertEqual(rc_bad, 1, bad_path)
                self.assertEqual(err_bad.getvalue(), "")
                self.assertFalse(_json.loads(out_bad.getvalue())["ok"])

            # 5. --list and --render-markdown honor --json cleanly on valid ledger
            out_list = io.StringIO()
            with redirect_stdout(out_list):
                rc_list = ledger_main(["--ledger", str(valid_ledger), "--list", "--json"])
            self.assertEqual(rc_list, 0)
            list_doc = _json.loads(out_list.getvalue())
            self.assertTrue(list_doc["ok"])
            self.assertEqual(list_doc["row_count"], 1)

            md_target = root / "OUT.md"
            out_md = io.StringIO()
            with redirect_stdout(out_md):
                rc_md = ledger_main(["--ledger", str(valid_ledger), "--render-markdown", str(md_target), "--json"])
            self.assertEqual(rc_md, 0)
            md_doc = _json.loads(out_md.getvalue())
            self.assertTrue(md_doc["ok"])
            self.assertTrue(md_target.is_file())

    def test_missing_ledger_fails_closed_across_all_actions_and_preserves_markdown(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout
        import io
        import json as _json

        from sdid.ledger import (
            _execute_ledger_cli,
            build_parser,
            main as ledger_main,
            write_ledger_markdown,
        )

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            prof_a_missing = base / "profile_a" / "experiments" / "missing.jsonl"
            prof_b_missing = base / "profile_b" / "backend" / "evals" / "suite_1" / "missing.jsonl"
            prof_a_missing.parent.mkdir(parents=True)
            prof_b_missing.parent.mkdir(parents=True)
            vault_dir = base / "vault"
            vault_dir.mkdir()

            for missing_ledger in (prof_a_missing, prof_b_missing):
                existing_md = missing_ledger.parent / "EXISTING_SUMMARY.md"
                sentinel = "# Sentinel Existing Summary\n\nTotal runs: `7` — DO NOT OVERWRITE!\n"
                existing_md.write_text(sentinel, encoding="utf-8")
                new_md = missing_ledger.parent / "NEW_SUMMARY.md"

                # Direct library helpers fail closed with FileNotFoundError and preserve existing_md
                with self.assertRaises(FileNotFoundError):
                    detect_suspicious_metric_jumps(missing_ledger)
                with self.assertRaises(FileNotFoundError):
                    write_ledger_markdown(missing_ledger, existing_md)
                self.assertEqual(existing_md.read_text(encoding="utf-8"), sentinel)
                with self.assertRaises(FileNotFoundError):
                    verify_locked_checkpoints(
                        missing_ledger.parent,
                        vault_root=vault_dir,
                        ledger_filename=missing_ledger.name,
                    )

                # Direct _execute_ledger_cli raises FileNotFoundError on every missing-ledger flag combination
                missing_argvs = [
                    ["--ledger", str(missing_ledger), "--render-markdown", str(existing_md)],
                    ["--ledger", str(missing_ledger), "--render-markdown", str(new_md)],
                    ["--ledger", str(missing_ledger), "--check-jumps"],
                    ["--ledger", str(missing_ledger), "--list"],
                    ["--ledger", str(missing_ledger), "--verify-locks", "--vault-root", str(vault_dir)],
                    ["--ledger", str(missing_ledger)],
                ]
                for argv in missing_argvs:
                    parsed = build_parser().parse_args(argv)
                    with self.assertRaises(FileNotFoundError):
                        _execute_ledger_cli(Path(parsed.ledger).resolve(), parsed)

                    out_txt = io.StringIO()
                    err_txt = io.StringIO()
                    with redirect_stdout(out_txt), redirect_stderr(err_txt):
                        rc_txt = ledger_main(argv)
                    self.assertEqual(rc_txt, 1, argv)
                    self.assertEqual(out_txt.getvalue(), "", argv)
                    self.assertIn("ERROR: Ledger file does not exist", err_txt.getvalue(), argv)

                    out_js = io.StringIO()
                    err_js = io.StringIO()
                    with redirect_stdout(out_js), redirect_stderr(err_js):
                        rc_js = ledger_main([*argv, "--json"])
                    self.assertEqual(rc_js, 1, argv)
                    self.assertEqual(err_js.getvalue(), "", argv)
                    err_doc = _json.loads(out_js.getvalue())
                    self.assertFalse(err_doc["ok"])
                    self.assertIn("Ledger file does not exist", err_doc["error"])

                self.assertEqual(existing_md.read_text(encoding="utf-8"), sentinel)
                self.assertFalse(new_md.exists())

            # Existing ledger with zero action flags also fails closed instead of printing empty output
            valid_ledger = base / "profile_a" / "experiments" / "valid.jsonl"
            upsert_experiment_run({"run_id": "r-ok", "status": "baseline"}, ledger_path=valid_ledger)
            out_no_act = io.StringIO()
            err_no_act = io.StringIO()
            with redirect_stdout(out_no_act), redirect_stderr(err_no_act):
                rc_no_act = ledger_main(["--ledger", str(valid_ledger), "--json"])
            self.assertEqual(rc_no_act, 1)
            self.assertEqual(err_no_act.getvalue(), "")
            no_act_doc = _json.loads(out_no_act.getvalue())
            self.assertFalse(no_act_doc["ok"])
            self.assertIn("At least one action flag is required", no_act_doc["error"])

    def test_multi_flag_json_emits_single_valid_json_document(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout
        import io
        import json as _json

        from sdid.ledger import main as ledger_main

        def _clean_sa() -> dict:
            blk = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": 50,
                "eval_count": 10,
                "train_groups": ["g_train"],
                "eval_groups": ["g_eval"],
                "train_split_manifest_sha256": "aaa",
                "eval_split_manifest_sha256": "bbb",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            blk["audit_sha256"] = compute_split_audit_sha256(blk)
            return blk

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            bench = root / "experiments"
            vault = root / "vault"
            (root / "models").mkdir(parents=True)
            (root / "models" / "w.bin").write_bytes(b"weights-v1")
            ledger = bench / "ledger.jsonl"

            upsert_experiment_run(
                {"run_id": "base-1", "status": "baseline", "metrics": {"acc": 0.70}, "split_audit": _clean_sa()},
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {"run_id": "promo-1", "status": "promoted", "metrics": {"acc": 0.96}, "split_audit": _clean_sa()},
                ledger_path=ledger,
            )
            lock_checkpoint(
                "golden-v1",
                run_id="promo-1",
                component="detector",
                artifact_relpaths=["models/w.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )

            # 1. All 6 action flags combined with --json emit ONE single valid JSON object (ok=True)
            md_out = bench / "SUMMARY.md"
            buf_all = io.StringIO()
            err_all = io.StringIO()
            with redirect_stdout(buf_all), redirect_stderr(err_all):
                rc_all = ledger_main(
                    [
                        "--ledger",
                        str(ledger),
                        "--verify",
                        "--list",
                        "--verify-locks",
                        "--vault-root",
                        str(vault),
                        "--require-vault",
                        "--check-split-audit",
                        "--check-jumps",
                        "--jump-threshold-pp",
                        "10.0",
                        "--render-markdown",
                        str(md_out),
                        "--json",
                    ]
                )
            self.assertEqual(rc_all, 0, buf_all.getvalue())
            self.assertEqual(err_all.getvalue(), "")
            doc_all = _json.loads(buf_all.getvalue())
            self.assertTrue(doc_all["ok"])
            self.assertEqual(doc_all["ledger"], str(ledger.resolve()))
            self.assertEqual(doc_all["verify"]["row_count"], 2)
            self.assertEqual(doc_all["list"]["row_count"], 2)
            self.assertEqual(doc_all["verify_locks"]["lock_count"], 1)
            self.assertTrue(doc_all["check_split_audit"]["ok"])
            self.assertEqual(doc_all["check_jumps"]["advisory_count"], 1)
            self.assertEqual(doc_all["render_markdown"]["markdown_path"], str(md_out))
            self.assertTrue(md_out.is_file())

            # 2. Failing check combined with passing checks under --json still emits ONE single JSON object (ok=False)
            upsert_experiment_run(
                {"run_id": "promo-unverified", "status": "promoted", "metrics": {"acc": 0.97}},
                ledger_path=ledger,
            )
            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = ledger_main(
                    ["--ledger", str(ledger), "--verify", "--list", "--check-split-audit", "--json"]
                )
            self.assertEqual(rc_fail, 1)
            doc_fail = _json.loads(buf_fail.getvalue())
            self.assertFalse(doc_fail["ok"])
            self.assertTrue(doc_fail["verify"]["ok"])
            self.assertEqual(doc_fail["list"]["row_count"], 3)
            self.assertFalse(doc_fail["check_split_audit"]["ok"])
            self.assertTrue(doc_fail["check_split_audit"]["violations"])

            # 3. Precondition error mid-combination (--verify + --verify-locks without --vault-root) emits ONE error JSON object
            buf_pre = io.StringIO()
            err_pre = io.StringIO()
            with redirect_stdout(buf_pre), redirect_stderr(err_pre):
                rc_pre = ledger_main(["--ledger", str(ledger), "--verify", "--verify-locks", "--json"])
            self.assertEqual(rc_pre, 1)
            self.assertEqual(err_pre.getvalue(), "")
            doc_pre = _json.loads(buf_pre.getvalue())
            self.assertFalse(doc_pre["ok"])
            self.assertIn("--verify-locks requires --vault-root", doc_pre["error"])


if __name__ == "__main__":
    unittest.main()
