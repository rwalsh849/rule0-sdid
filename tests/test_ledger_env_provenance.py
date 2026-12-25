"""Dual-profile unit tests for DEC-011 4-layer env_provenance, dirty-tree guard & ENV_DRIFT comparator."""

from __future__ import annotations

import ast
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from sdid.config import ConfigError, LedgerConfig, load_config
from sdid.rule0_plugin import SdidPlugin


def audit_repo_rule0_invariants(root: Path, *, use_cache: bool = True):
    return SdidPlugin().on_check(root, load_config(root), use_cache=use_cache)
from sdid.ledger import (
    audit_ledger_env_provenance,
    build_env_provenance,
    compare_ledger_runs,
    compute_canonical_json_sha256,
    compute_env_provenance_sha256,
    main as ledger_main,
    upsert_experiment_run,
    verify_env_provenance_block,
    verify_ledger_file,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
HEAD_SHA_A = "a" * 40
HEAD_SHA_B = "b" * 40
HASH_1 = "1" * 64
HASH_2 = "2" * 64
HASH_3 = "3" * 64
HASH_4 = "4" * 64


def _init_git_repo(root: Path, files: dict[str, str]) -> str:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Tester"], check=True, capture_output=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)
    res = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    )
    return res.stdout.strip()


def _make_valid_block(**overrides: object) -> dict[str, object]:
    cap_snap = overrides.pop("capabilities_snapshot", {"feature_a": True, "threshold": 0.123456789})
    cap_sha = compute_canonical_json_sha256(cap_snap)
    block: dict[str, object] = {
        "schema_version": "1.0",
        "env_world_sha256": HASH_1,
        "capabilities_sha256": cap_sha,
        "capabilities_snapshot": cap_snap,
        "artifacts_sha256": {"detector.pt": HASH_2},
        "runtime_code_sha256": HASH_3,
        "git_head_sha": HEAD_SHA_A,
        "git_dirty": False,
    }
    block.update(overrides)
    if "provenance_sha256" not in overrides:
        block["provenance_sha256"] = compute_env_provenance_sha256(block)
    return block


class TestEnvProvenanceConfigAndIsolation(unittest.TestCase):
    def test_ledger_config_defaults_and_strict_validation(self) -> None:
        defaults = LedgerConfig()
        self.assertFalse(defaults.require_env_provenance_for_promoted)
        self.assertFalse(defaults.forbid_dirty_tree_for_promoted)
        self.assertEqual(defaults.env_world_watch_paths, ())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "ledger": {
                            "require_env_provenance_for_promoted": True,
                            "forbid_dirty_tree_for_promoted": True,
                            "env_world_watch_paths": ["env/world.json", "configs/scenarios"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertTrue(cfg.ledger.require_env_provenance_for_promoted)
            self.assertTrue(cfg.ledger.forbid_dirty_tree_for_promoted)
            self.assertEqual(cfg.ledger.env_world_watch_paths, ("env/world.json", "configs/scenarios"))

            bad_cases = [
                {"require_env_provenance_for_promoted": "true"},
                {"forbid_dirty_tree_for_promoted": 1},
                {"env_world_watch_paths": "env/world.json"},
                {"env_world_watch_paths": ["ok", ""]},
            ]
            for bad_ledger in bad_cases:
                cfg_path.write_text(json.dumps({"schema_version": "1.0", "ledger": bad_ledger}), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)

    def test_ledger_engine_has_zero_internal_imports(self) -> None:
        allowed_internal = {"sdid.split_audit", "split_audit", "sdid._ledger_hill_climb"}
        for filename in ("ledger.py", "_ledger_hill_climb.py", "split_audit.py"):
            path = REPO_ROOT / "sdid" / filename
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=filename)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if (alias.name.startswith("sdid.") and alias.name not in allowed_internal) or alias.name.startswith("rule0"):
                            self.fail(f"{filename} imports forbidden internal module {alias.name}")
                        if alias.name == "sdid":
                            self.fail(f"{filename} imports top-level sdid")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if (node.module.startswith("sdid.") and node.module not in allowed_internal) or node.module.startswith("rule0"):
                        self.fail(f"{filename} imports from forbidden internal module {node.module}")
                    if node.module == "sdid":
                        self.fail(f"{filename} imports from top-level sdid")
                    if node.level > 0:
                        self.fail(f"{filename} uses relative import {node.module}")


class TestEnvProvenanceProfileA(unittest.TestCase):
    """Profile A: single-package `src/` + `scripts/` layout."""

    def test_build_verify_and_roundtrip_upsert_preserves_precision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = _init_git_repo(
                root,
                {
                    "src/app.py": "print('hello')\n",
                    "scripts/run.py": "pass\n",
                    "env/world.json": '{"gravity": 9.81}\n',
                },
            )
            block = build_env_provenance(
                root,
                env_world_watch_paths=["env/world.json"],
                engine_version="sim-2.1.0",
                scenario_manifest={"seed": 42, "wind": 0.123456789},
                capabilities_snapshot={"gpu": False, "gamma": 0.987654321},
                artifacts_sha256={"weights.bin": HASH_2},
                runtime_watch_paths=("src", "scripts"),
            )
            self.assertEqual(block["git_head_sha"], head_sha)
            self.assertIs(block["git_dirty"], False)
            self.assertEqual(verify_env_provenance_block(block), [])

            ledger = root / "experiments" / "ledger.jsonl"
            upsert_experiment_run(
                {
                    "run_id": "run-a1",
                    "status": "promoted",
                    "metrics": {"f1": 0.9},
                    "env_provenance": block,
                },
                ledger_path=ledger,
                require_env_provenance_for_promoted=True,
                forbid_dirty_tree_for_promoted=True,
            )
            res = verify_ledger_file(
                ledger,
                require_env_provenance_for_promoted=True,
                forbid_dirty_tree_for_promoted=True,
            )
            self.assertTrue(res["ok"], res["issues"])

            # Mutating watched world file changes env_world_sha256
            (root / "env" / "world.json").write_text('{"gravity": 3.72}\n', encoding="utf-8")
            block_drifted = build_env_provenance(
                root,
                env_world_watch_paths=["env/world.json"],
                engine_version="sim-2.1.0",
                scenario_manifest={"seed": 42, "wind": 0.123456789},
                capabilities_snapshot={"gpu": False, "gamma": 0.987654321},
                artifacts_sha256={"weights.bin": HASH_2},
                runtime_watch_paths=("src", "scripts"),
            )
            self.assertNotEqual(block["env_world_sha256"], block_drifted["env_world_sha256"])

    def test_rejects_tampered_provenance_and_capabilities_sha256(self) -> None:
        tampered_world = _make_valid_block()
        tampered_world["env_world_sha256"] = HASH_4
        errs = verify_env_provenance_block(tampered_world)
        self.assertTrue(any("provenance_sha256 mismatch" in e for e in errs), errs)

        tampered_cap = _make_valid_block()
        tampered_cap["capabilities_snapshot"] = {"feature_a": False}
        tampered_cap["provenance_sha256"] = compute_env_provenance_sha256(tampered_cap)
        cap_errs = verify_env_provenance_block(tampered_cap)
        self.assertTrue(any("capabilities_sha256 mismatch" in e for e in cap_errs), cap_errs)

        # Tampered block written directly to JSONL is rejected even when opt-in flags are False
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            row = {"run_id": "tampered", "status": "ablation", "metrics": {}, "env_provenance": tampered_world}
            ledger.write_text(json.dumps(row) + "\n", encoding="utf-8")
            res = verify_ledger_file(ledger)
            self.assertFalse(res["ok"])
            self.assertTrue(any("provenance_sha256 mismatch" in i for i in res["issues"]), res["issues"])

    def test_rejects_malformed_hashes_non_bool_dirty_and_bad_artifacts(self) -> None:
        cases = [
            ("non-64-hex env_world_sha256", {"env_world_sha256": "deadbeef"}, "env_world_sha256"),
            ("uppercase capabilities_sha256", {"capabilities_sha256": "A" * 64}, "capabilities_sha256"),
            ("short runtime_code_sha256", {"runtime_code_sha256": "abc"}, "runtime_code_sha256"),
            ("short git_head_sha", {"git_head_sha": "a" * 10}, "git_head_sha"),
            ("int git_dirty", {"git_dirty": 0}, "git_dirty"),
            ("str git_dirty", {"git_dirty": "false"}, "git_dirty"),
            ("list artifacts_sha256", {"artifacts_sha256": ["a"]}, "artifacts_sha256"),
            ("blank artifact key", {"artifacts_sha256": {"": HASH_2}}, "key must be"),
            ("whitespace artifact key", {"artifacts_sha256": {" model": HASH_2}}, "key must be"),
            ("bad artifact digest", {"artifacts_sha256": {"model": "not-a-sha"}}, "artifacts_sha256"),
        ]
        for label, overrides, expected in cases:
            with self.subTest(label=label):
                blk = _make_valid_block(**overrides)
                errs = verify_env_provenance_block(blk)
                self.assertTrue(any(expected in e for e in errs), f"{label}: {errs}")

        # upsert_experiment_run must reject malformed env_provenance even when flags are False
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            with self.assertRaises(ValueError):
                upsert_experiment_run(
                    {"run_id": "bad-dirty", "status": "ablation", "env_provenance": _make_valid_block(git_dirty=1)},
                    ledger_path=ledger,
                )

    def test_opt_in_promoted_gates_and_legacy_backwards_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            legacy_row = {"run_id": "legacy-001", "status": "promoted", "metrics": {"acc": 0.8}, "git_tree_dirty": True}
            upsert_experiment_run(legacy_row, ledger_path=ledger)

            # Default flags (False) preserve full backwards compatibility
            self.assertTrue(verify_ledger_file(ledger)["ok"])
            self.assertEqual(audit_ledger_env_provenance(ledger), [])

            # Opt-in require_env_provenance_for_promoted rejects legacy promoted row
            res_missing = verify_ledger_file(ledger, require_env_provenance_for_promoted=True)
            self.assertFalse(res_missing["ok"])
            self.assertTrue(any("[LedgerEnvProvenanceMissing]" in i for i in res_missing["issues"]))
            with self.assertRaises(ValueError):
                upsert_experiment_run(
                    {"run_id": "new-missing", "status": "promoted", "metrics": {}},
                    ledger_path=ledger,
                    require_env_provenance_for_promoted=True,
                )

            # Opt-in forbid_dirty_tree_for_promoted rejects both top-level and env_provenance dirty flags
            res_dirty = verify_ledger_file(ledger, forbid_dirty_tree_for_promoted=True)
            self.assertFalse(res_dirty["ok"])
            self.assertTrue(any("[LedgerDirtyTreePromoted]" in i for i in res_dirty["issues"]))

            dirty_blk = _make_valid_block(git_dirty=True)
            with self.assertRaises(ValueError):
                upsert_experiment_run(
                    {"run_id": "dirty-promoted", "status": "promoted", "env_provenance": dirty_blk},
                    ledger_path=ledger,
                    forbid_dirty_tree_for_promoted=True,
                )
            # Non-promoted dirty ablation is still allowed
            upsert_experiment_run(
                {"run_id": "dirty-ablation", "status": "ablation", "env_provenance": dirty_blk},
                ledger_path=ledger,
                forbid_dirty_tree_for_promoted=True,
            )

    def test_compare_detects_env_drift_and_layer_diffs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            prov_a = _make_valid_block(
                env_world_sha256=HASH_1,
                capabilities_snapshot={"cap_x": 1, "cap_y": True},
                artifacts_sha256={"model_a": HASH_2, "old_pack": HASH_3},
                runtime_code_sha256=HASH_3,
                git_head_sha=HEAD_SHA_A,
                git_dirty=False,
            )
            prov_b_same_world = _make_valid_block(
                env_world_sha256=HASH_1,
                capabilities_snapshot={"cap_x": 2, "cap_z": "on"},
                artifacts_sha256={"model_a": HASH_4, "new_pack": HASH_2},
                runtime_code_sha256=HASH_4,
                git_head_sha=HEAD_SHA_B,
                git_dirty=False,
            )
            prov_c_drifted = _make_valid_block(
                env_world_sha256=HASH_2,
                capabilities_snapshot={"cap_x": 1, "cap_y": True},
                artifacts_sha256={"model_a": HASH_2, "old_pack": HASH_3},
                runtime_code_sha256=HASH_3,
                git_head_sha=HEAD_SHA_A,
                git_dirty=False,
            )
            upsert_experiment_run({"run_id": "run-a", "status": "baseline", "env_provenance": prov_a}, ledger_path=ledger)
            upsert_experiment_run(
                {"run_id": "run-b", "status": "ablation", "env_provenance": prov_b_same_world}, ledger_path=ledger
            )
            upsert_experiment_run(
                {"run_id": "run-c", "status": "ablation", "env_provenance": prov_c_drifted}, ledger_path=ledger
            )
            upsert_experiment_run({"run_id": "run-legacy", "status": "ablation"}, ledger_path=ledger)

            same_world = compare_ledger_runs(ledger, "run-a", "run-b", strict_env_match=True)
            self.assertTrue(same_world["ok"])
            self.assertEqual(same_world["status"], "MATCH")
            self.assertFalse(same_world["capabilities"]["match"])
            self.assertEqual(same_world["capabilities"]["added"], {"cap_z": "on"})
            self.assertEqual(same_world["capabilities"]["removed"], {"cap_y": True})
            self.assertEqual(same_world["capabilities"]["changed"], {"cap_x": {"a": 1, "b": 2}})
            self.assertFalse(same_world["artifacts"]["match"])
            self.assertEqual(same_world["artifacts"]["added"], {"new_pack": HASH_2})
            self.assertEqual(same_world["artifacts"]["removed"], {"old_pack": HASH_3})
            self.assertEqual(same_world["artifacts"]["changed"], {"model_a": {"a": HASH_2, "b": HASH_4}})
            self.assertFalse(same_world["runtime_code"]["match"])

            drifted = compare_ledger_runs(ledger, "run-a", "run-c", strict_env_match=False)
            self.assertTrue(drifted["ok"])
            self.assertEqual(drifted["status"], "ENV_DRIFT")
            self.assertTrue(any("[ENV_DRIFT]" in i for i in drifted["issues"]))

            drifted_strict = compare_ledger_runs(ledger, "run-a", "run-c", strict_env_match=True)
            self.assertFalse(drifted_strict["ok"])
            self.assertEqual(drifted_strict["status"], "ENV_DRIFT")

            missing_strict = compare_ledger_runs(ledger, "run-a", "run-legacy", strict_env_match=True)
            self.assertFalse(missing_strict["ok"])
            self.assertEqual(missing_strict["status"], "ENV_PROVENANCE_MISSING")

    def test_cli_compare_and_verify_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            upsert_experiment_run(
                {"run_id": "r1", "status": "promoted", "env_provenance": _make_valid_block(env_world_sha256=HASH_1)},
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {
                    "run_id": "r2",
                    "status": "promoted",
                    "env_provenance": _make_valid_block(env_world_sha256=HASH_2, git_dirty=True),
                },
                ledger_path=ledger,
            )

            cmd_base = [sys.executable, str(REPO_ROOT / "sdid" / "ledger.py"), "--ledger", str(ledger), "--json"]

            p_cmp_soft = subprocess.run([*cmd_base, "--compare", "r1", "r2"], capture_output=True, text=True, check=False)
            self.assertEqual(p_cmp_soft.returncode, 0, p_cmp_soft.stderr)
            payload_soft = json.loads(p_cmp_soft.stdout)
            self.assertEqual(payload_soft["status"], "ENV_DRIFT")

            p_cmp_strict = subprocess.run(
                [*cmd_base, "--compare", "r1", "r2", "--strict-env-match"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_cmp_strict.returncode, 0)
            payload_strict = json.loads(p_cmp_strict.stdout)
            self.assertFalse(payload_strict["ok"])
            self.assertEqual(payload_strict["status"], "ENV_DRIFT")

            p_ver_dirty = subprocess.run(
                [*cmd_base, "--verify", "--require-env-provenance", "--forbid-dirty-tree"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_ver_dirty.returncode, 0)
            ver_payload = json.loads(p_ver_dirty.stdout)
            self.assertTrue(any("[LedgerDirtyTreePromoted]" in i for i in ver_payload["issues"]), ver_payload)

            # Invalid modifier flag combinations fail closed (both plain and --json)
            for bad_args, expected_msg in (
                (["--ledger", str(ledger), "--strict-env-match"], "--strict-env-match requires --compare"),
                (["--ledger", str(ledger), "--list", "--strict-env-match"], "--strict-env-match requires --compare"),
                (["--ledger", str(ledger), "--require-env-provenance"], "--require-env-provenance requires --verify"),
                (
                    ["--ledger", str(ledger), "--list", "--require-env-provenance"],
                    "--require-env-provenance requires --verify",
                ),
                (["--ledger", str(ledger), "--forbid-dirty-tree"], "--forbid-dirty-tree requires --verify"),
                (["--ledger", str(ledger), "--list", "--forbid-dirty-tree"], "--forbid-dirty-tree requires --verify"),
            ):
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    self.assertEqual(ledger_main(bad_args), 1, bad_args)
                self.assertIn(expected_msg, err_buf.getvalue())

                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    self.assertEqual(ledger_main([*bad_args, "--json"]), 1, bad_args)
                err_doc = json.loads(out_buf.getvalue())
                self.assertFalse(err_doc["ok"])
                self.assertIn(expected_msg, err_doc["error"])


class TestEnvProvenanceProfileB(unittest.TestCase):
    """Profile B: monorepo `backend/` + `frontend/` layout wired through `rule0.guard.audit_repo`."""

    def _make_monorepo(self, root: Path, *, ledger_cfg: dict[str, object]) -> None:
        _init_git_repo(
            root,
            {
                "backend/service.py": "VALUE = 1\n",
                "frontend/src/index.ts": "export const value = 1;\n",
                "sim/world/scene.json": '{"obstacles": 3}\n',
                "sim/shaders/base.frag": "void main() {}\n",
                "spec/spec_graph.json": '{"nodes": []}\n',
                ".agents/rule0.json": json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend"],
                            "strict_src_dirs": ["backend"],
                            "check_runtime_airgap": False,
                        },
                        "ledger": ledger_cfg,
                    }
                ),
            },
        )

    def test_monorepo_guard_enforces_opt_in_env_provenance_and_dirty_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_monorepo(
                root,
                ledger_cfg={
                    "require_env_provenance_for_promoted": True,
                    "forbid_dirty_tree_for_promoted": True,
                    "env_world_watch_paths": ["sim/world", "sim/shaders"],
                },
            )
            ledger = root / "experiments" / "ledger.jsonl"
            dirty_prov = _make_valid_block(git_dirty=True)
            upsert_experiment_run(
                {"run_id": "mono-missing", "status": "promoted", "metrics": {}},
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {"run_id": "mono-dirty", "status": "promoted", "metrics": {}, "env_provenance": dirty_prov},
                ledger_path=ledger,
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[LedgerEnvProvenanceMissing]" in v and "mono-missing" in v for v in viols), viols)
            self.assertTrue(any("[LedgerDirtyTreePromoted]" in v and "mono-dirty" in v for v in viols), viols)

    def test_monorepo_env_world_watch_paths_directory_and_spec_graph_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_monorepo(
                root,
                ledger_cfg={"env_world_watch_paths": ["sim/world", "sim/shaders"]},
            )
            sg = root / "spec" / "spec_graph.json"
            b1 = build_env_provenance(
                root,
                env_world_watch_paths=["sim/world", "sim/shaders"],
                spec_graph_path=sg,
                runtime_watch_paths=("backend",),
            )
            self.assertIn("spec_graph_sha256", b1["capabilities_snapshot"])

            (root / "sim" / "shaders" / "base.frag").write_text("void main() { int x = 1; }\n", encoding="utf-8")
            b2 = build_env_provenance(
                root,
                env_world_watch_paths=["sim/world", "sim/shaders"],
                spec_graph_path=sg,
                runtime_watch_paths=("backend",),
            )
            self.assertNotEqual(b1["env_world_sha256"], b2["env_world_sha256"])

            sg.write_text('{"nodes": ["n1"]}\n', encoding="utf-8")
            b3 = build_env_provenance(
                root,
                env_world_watch_paths=["sim/world", "sim/shaders"],
                spec_graph_path=sg,
                runtime_watch_paths=("backend",),
            )
            self.assertNotEqual(b2["capabilities_sha256"], b3["capabilities_sha256"])
            self.assertEqual(b2["env_world_sha256"], b3["env_world_sha256"])

    def test_monorepo_legacy_rows_pass_guard_when_flags_false(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_monorepo(root, ledger_cfg={})
            ledger = root / "experiments" / "ledger.jsonl"
            upsert_experiment_run(
                {"run_id": "mono-legacy", "status": "promoted", "metrics": {}, "git_tree_dirty": True},
                ledger_path=ledger,
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            ledger_viols = [
                v for v in viols if "LedgerEnvProvenance" in v or "LedgerDirtyTree" in v or "EnvProvenance" in v
            ]
            self.assertEqual(ledger_viols, [], ledger_viols)


if __name__ == "__main__":
    unittest.main()
