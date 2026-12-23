"""Unit tests for rule0.split_audit split-leakage checks, provenance hashes, and CLI."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from sdid.ledger import lock_checkpoint, upsert_experiment_run
from sdid.split_audit import (
    audit_splits,
    compute_content_hash,
    hamming_distance_hex,
    main as split_audit_main,
    verify_eval_groups_disjoint,
    verify_split_audit_block,
)


class TestSplitAudit(unittest.TestCase):
    def test_clean_disjoint_splits_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            t_img = root / "train_a.bin"
            e_img = root / "eval_b.bin"
            t_lbl = root / "train_a.txt"
            e_lbl = root / "eval_b.txt"
            t_img.write_bytes(b"frame-from-site-alpha")
            e_img.write_bytes(b"frame-from-site-beta")
            t_lbl.write_text("0 0.5 0.5 0.2 0.2\n", encoding="utf-8")
            e_lbl.write_text("0 0.4 0.4 0.1 0.1\n", encoding="utf-8")

            res = audit_splits(
                [{"path": t_img, "label_path": t_lbl, "group": "site_alpha"}],
                [{"path": e_img, "label_path": e_lbl, "group": "site_beta"}],
                hash_algorithm="sha256",
            )
            self.assertTrue(res["zero_leakage_verified"], res["issues"])
            self.assertEqual(res["content_hash_overlaps"], 0)
            self.assertEqual(res["group_overlaps"], 0)
            self.assertEqual(res["train_groups"], ["site_alpha"])
            self.assertEqual(res["eval_groups"], ["site_beta"])
            self.assertEqual(verify_split_audit_block(res, require_verified=True), [])

            tampered = dict(res)
            tampered["train_groups"] = ["site_gamma"]
            tamp_issues = verify_split_audit_block(tampered, require_verified=True)
            self.assertTrue(any("audit_sha256 mismatch" in m for m in tamp_issues), tamp_issues)

    def test_detects_exact_md5_duplicate_and_group_overlap_and_custom_group_fn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            t1 = root / "t1.bin"
            e_dup = root / "e_dup.bin"
            e_grp = root / "e_grp.bin"
            t1.write_bytes(b"identical-bytes")
            e_dup.write_bytes(b"identical-bytes")
            e_grp.write_bytes(b"unique-bytes")

            res = audit_splits(
                [{"path": t1, "site": "flight_01"}],
                [{"path": e_dup, "site": "flight_02"}, {"path": e_grp, "site": "flight_01"}],
                group_fn=lambda r: str(r["site"]),
                hash_algorithm="md5",
            )
            self.assertFalse(res["zero_leakage_verified"])
            self.assertEqual(res["content_hash_overlaps"], 1)
            self.assertEqual(res["group_overlaps"], 1)
            self.assertEqual(res["overlap_samples"]["groups"], ["flight_01"])
            self.assertEqual(res["overlap_samples"]["content"], [compute_content_hash(t1, "md5")])

    def test_fails_closed_on_broken_symlink_missing_label_and_empty_split(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.bin"
            real.write_bytes(b"data")
            broken = root / "broken.bin"
            os.symlink(root / "does_not_exist.bin", broken)

            res_broken = audit_splits(
                [{"path": real, "group": "g1"}],
                [{"path": broken, "group": "g2"}],
            )
            self.assertFalse(res_broken["zero_leakage_verified"])
            self.assertTrue(any("Broken symlink" in i for i in res_broken["issues"]))

            res_lbl = audit_splits(
                [{"path": real, "label_path": root / "missing.txt", "group": "g1"}],
                [{"path": real, "group": "g2"}],
            )
            self.assertFalse(res_lbl["zero_leakage_verified"])
            self.assertTrue(any("missing label file" in i for i in res_lbl["issues"]))

            res_empty = audit_splits([], [{"path": real, "group": "g2"}])
            self.assertFalse(res_empty["zero_leakage_verified"])
            self.assertTrue(any("Empty train split" in i for i in res_empty["issues"]))

    def test_perceptual_hash_hook_catches_near_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            t1 = root / "orig.jpg"
            e1 = root / "recompressed.jpg"
            t1.write_bytes(b"jpeg-v1")
            e1.write_bytes(b"jpeg-v2-recompressed")

            ph_map = {t1.name: "0000000000000000", e1.name: "0000000000000003"}
            self.assertEqual(hamming_distance_hex(ph_map[t1.name], ph_map[e1.name]), 2)

            res_fail = audit_splits(
                [{"path": t1, "group": "g1"}],
                [{"path": e1, "group": "g2"}],
                perceptual_hash_fn=lambda p: ph_map[p.name],
                perceptual_max_hamming=4,
            )
            self.assertFalse(res_fail["zero_leakage_verified"])
            self.assertEqual(res_fail["content_hash_overlaps"], 0)
            self.assertEqual(res_fail["perceptual_overlaps"], 1)

            res_ok = audit_splits(
                [{"path": t1, "group": "g1"}],
                [{"path": e1, "group": "g2"}],
                perceptual_hash_fn=lambda p: ph_map[p.name],
                perceptual_max_hamming=1,
            )
            self.assertTrue(res_ok["zero_leakage_verified"])

    def test_cli_manifest_audit_and_checkpoint_lock_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bench = root / "experiments"
            vault = root / "vault"
            (root / "models").mkdir()
            bench.mkdir()
            model = root / "models" / "m.bin"
            model.write_bytes(b"weights")

            t_file = root / "t.bin"
            e_clean = root / "ec.bin"
            e_leak = root / "el.bin"
            t_file.write_bytes(b"train-bytes")
            e_clean.write_bytes(b"eval-clean-bytes")
            e_leak.write_bytes(b"eval-leak-bytes")

            train_mf = root / "train.json"
            eval_clean_mf = root / "eval_clean.jsonl"
            eval_leak_mf = root / "eval_leak.json"
            train_mf.write_text(json.dumps([{"path": "t.bin", "group": "site_a"}]), encoding="utf-8")
            eval_clean_mf.write_text(json.dumps({"path": "ec.bin", "group": "site_b"}) + "\n", encoding="utf-8")
            eval_leak_mf.write_text(json.dumps([{"path": "el.bin", "group": "site_a"}]), encoding="utf-8")

            out_json = root / "audit_out.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_ok = split_audit_main(
                    [
                        "--train-manifest",
                        str(train_mf),
                        "--eval-manifest",
                        str(eval_clean_mf),
                        "--base-dir",
                        str(root),
                        "--output",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc_ok, 0)
            audit_doc = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(audit_doc["zero_leakage_verified"])

            # Lock checkpoint carrying split_audit train_groups
            upsert_experiment_run(
                {
                    "run_id": "run-clean",
                    "status": "promoted",
                    "metrics": {"acc": 0.9},
                    "split_audit": audit_doc,
                },
                ledger_path=bench / "ledger.jsonl",
            )
            lock_checkpoint(
                "clean_v1",
                run_id="run-clean",
                component="model",
                artifact_relpaths=["models/m.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )

            # Verify eval disjointness using locked checkpoint ONLY (no train manifest!)
            buf_lock_ok = io.StringIO()
            with redirect_stdout(buf_lock_ok):
                rc_lock_ok = split_audit_main(
                    [
                        "--eval-manifest",
                        str(eval_clean_mf),
                        "--verify-checkpoint-lock",
                        str(bench / "locked_checkpoints.json"),
                        "--lock-id",
                        "clean_v1",
                    ]
                )
            self.assertEqual(rc_lock_ok, 0)

            buf_lock_bad = io.StringIO()
            with redirect_stdout(buf_lock_bad):
                rc_lock_bad = split_audit_main(
                    [
                        "--eval-manifest",
                        str(eval_leak_mf),
                        "--verify-checkpoint-lock",
                        str(bench / "locked_checkpoints.json"),
                        "--lock-id",
                        "clean_v1",
                    ]
                )
            self.assertEqual(rc_lock_bad, 1)
            self.assertEqual(verify_eval_groups_disjoint(["site_a"], ["site_a"])["overlap_groups"], ["site_a"])

    def test_cold_audit_fail_closed_edge_cases(self) -> None:
        # 1. Missing or null audit_sha256 fails closed when require_verified=True
        base_ok = {
            "schema_version": "1.0",
            "zero_leakage_verified": True,
            "content_hash_overlaps": 0,
            "group_overlaps": 0,
            "perceptual_overlaps": 0,
            "train_groups": ["g_train"],
            "eval_groups": ["g_eval"],
            "issues": [],
        }
        self.assertTrue(any("missing required 'audit_sha256'" in i for i in verify_split_audit_block(base_ok)))
        self.assertTrue(
            any("missing required 'audit_sha256'" in i for i in verify_split_audit_block({**base_ok, "audit_sha256": None}))
        )

        # 2. Overlapping train_groups / eval_groups fails closed even if group_overlaps claims 0
        from sdid.split_audit import compute_split_audit_sha256, load_records_manifest

        lying = {**base_ok, "eval_groups": ["g_train"]}
        lying["audit_sha256"] = compute_split_audit_sha256(lying)
        self.assertTrue(any("overlap" in i for i in verify_split_audit_block(lying)))

        # 3. Bare string or [None] rejected in verify_eval_groups_disjoint
        self.assertFalse(verify_eval_groups_disjoint(["g_eval"], "g_train")["ok"])
        self.assertFalse(verify_eval_groups_disjoint([None], ["g_train"])["ok"])

        # 4. Strict hex check rejects signed/prefixed inputs
        with self.assertRaises(ValueError):
            hamming_distance_hex("-001", "0001")
        with self.assertRaises(ValueError):
            hamming_distance_hex("0x01", "0x02")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 5. Custom --group-field overrides existing 'group' key and fails closed when missing
            mf = root / "custom.json"
            mf.write_text(
                json.dumps(
                    [
                        {"path": "a.bin", "group": "animal", "site_id": "site_01"},
                        {"path": "b.bin", "group": "animal"},
                    ]
                ),
                encoding="utf-8",
            )
            loaded = load_records_manifest(mf, group_field="site_id")
            self.assertEqual(loaded[0]["group"], "site_01")
            self.assertNotIn("group", loaded[1])

            # 6. CLI --verify-checkpoint-lock rejects tampered lock & missing eval group
            bench = root / "experiments"
            vault = root / "vault"
            (root / "models").mkdir()
            bench.mkdir()
            (root / "models" / "m.bin").write_bytes(b"w")
            (root / "t.bin").write_bytes(b"tb")
            (root / "e.bin").write_bytes(b"eb")
            audit_ok = audit_splits(
                [{"path": root / "t.bin", "group": "site_a"}],
                [{"path": root / "e.bin", "group": "site_b"}],
            )
            upsert_experiment_run(
                {"run_id": "r1", "status": "promoted", "metrics": {"acc": 0.9}, "split_audit": audit_ok},
                ledger_path=bench / "ledger.jsonl",
            )
            lock_checkpoint(
                "lk1",
                run_id="r1",
                component="m",
                artifact_relpaths=["models/m.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )

            # Missing group in eval manifest fails closed without --allow-missing-groups
            eval_missing_grp = root / "eval_missing.json"
            eval_missing_grp.write_text(
                json.dumps([{"path": "e.bin", "group": "site_b"}, {"path": "e.bin"}]),
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()):
                rc_mg = split_audit_main(
                    [
                        "--eval-manifest",
                        str(eval_missing_grp),
                        "--verify-checkpoint-lock",
                        str(bench / "locked_checkpoints.json"),
                        "--lock-id",
                        "lk1",
                    ]
                )
            self.assertEqual(rc_mg, 1)

            # Tampered content_sha256 fails closed in CLI
            lock_file = bench / "locked_checkpoints.json"
            doc = json.loads(lock_file.read_text(encoding="utf-8"))
            doc["locks"][0]["train_groups"] = ["site_fake"]
            lock_file.write_text(json.dumps(doc), encoding="utf-8")
            eval_clean = root / "eval_clean.json"
            eval_clean.write_text(json.dumps([{"path": "e.bin", "group": "site_a"}]), encoding="utf-8")
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_tamp = split_audit_main(
                    [
                        "--eval-manifest",
                        str(eval_clean),
                        "--verify-checkpoint-lock",
                        str(lock_file),
                        "--lock-id",
                        "lk1",
                    ]
                )
            self.assertEqual(rc_tamp, 1)
            self.assertIn("content_sha256", out_buf.getvalue())

    def test_perceptual_hash_exact_dict_lookup_hamming_and_single_invalid_error(self) -> None:
        train = [
            {"id": "t1", "group": "g1", "content_hash": "a" * 64, "perceptual_hash": "0000000000000000"},
            {"id": "t2", "group": "g2", "content_hash": "b" * 64, "perceptual_hash": "zzzz"},
        ]
        eval_exact = [
            {"id": "e1", "group": "g3", "content_hash": "c" * 64, "perceptual_hash": "0000000000000000"},
            {"id": "e2", "group": "g4", "content_hash": "d" * 64, "perceptual_hash": "0000000000000003"},
        ]
        res0 = audit_splits(
            train,
            eval_exact,
            perceptual_max_hamming=0,
        )
        self.assertFalse(res0["zero_leakage_verified"])
        self.assertEqual(res0["perceptual_overlaps"], 1)
        invalid_msgs = [m for m in res0["issues"] if "invalid perceptual hex hash" in m.lower()]
        self.assertEqual(len(invalid_msgs), 1, res0["issues"])

        res2 = audit_splits(
            train[:1],
            eval_exact,
            perceptual_max_hamming=2,
        )
        self.assertEqual(res2["perceptual_overlaps"], 2)


if __name__ == "__main__":
    unittest.main()
