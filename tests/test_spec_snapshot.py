"""Unit tests for DEC-007 tamper-evident SDID compliance snapshots & tag-verified `spec_version`."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from sdid import __version__ as RULE0_VERSION
from sdid._spec_snapshot import (
    SNAPSHOT_CHECKSUMS_FILENAME,
    SNAPSHOT_JSON_FILENAME,
    SNAPSHOT_LEDGER_FILENAME,
    SNAPSHOT_MD_FILENAME,
    compute_spec_tree_sha256,
    verify_snapshot_ledger,
)
from sdid.ledger import build_env_provenance, upsert_experiment_run
from sdid.spec import compile_index, main as spec_main, validate_spec
from sdid.split_audit import compute_split_audit_sha256


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=15.0,
    )
    return proc.stdout.strip()


def _init_git_repo(root: Path) -> None:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Rule0 Test")


def _commit_all(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", message)
    return _git(root, "rev-parse", "HEAD")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = spec_main(argv)
    return rc, buf.getvalue()


def _write_profile_a_repo(root: Path, *, spec_version: str | None = "1.0.0") -> None:
    """Create a Profile A single-package repo (`src/`, `scripts/`, `spec/`, ledger)."""
    (root / "src").mkdir(parents=True)
    (root / "scripts").mkdir(parents=True)
    (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "scripts" / "run.py").write_text("from src import app\n\ndef main() -> int:\n    return app.VALUE\n", encoding="utf-8")

    (root / ".agents").mkdir(parents=True)
    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile_a_demo",
                "rule0": {"strict_src_dirs": ["src", "scripts"]},
                "spec": {"spec_dir": "spec"},
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    spec = root / "spec"
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (spec / sub).mkdir(parents=True)

    graph: dict = {
        "schema_version": "1.0",
        "nodes": [
            {
                "id": "app_core",
                "name": "App Core",
                "tier": "core",
                "purpose": "Single-package core module",
                "depends_on": [],
                "forbidden_deps": ["cli_scripts"],
                "capabilities": ["CAP-001"],
                "module_globs": ["src/*.py"],
            },
            {
                "id": "cli_scripts",
                "name": "CLI Scripts",
                "tier": "interface",
                "purpose": "Operator script entrypoints",
                "depends_on": ["app_core"],
                "forbidden_deps": [],
                "capabilities": [],
                "module_globs": ["scripts/*.py"],
            },
        ],
    }
    if spec_version is not None:
        graph["spec_version"] = spec_version
    (spec / "architecture" / "system_graph.json").write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")

    (spec / "schemas" / "payload.schema.json").write_text(
        json.dumps(
            {"title": "Payload", "type": "object", "properties": {"value": {"type": "integer"}}},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (spec / "contracts" / "CONTRACT-001.md").write_text("# Contract\n\nFail closed.\n", encoding="utf-8")
    (spec / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Core Value Service\n"
        "status: active\n"
        "owner_node: app_core\n"
        "tier: core\n"
        "schemas: [spec/schemas/payload.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: [spec/contracts/CONTRACT-001.md]\n"
        "source_issues: [1]\n"
        "source_prs: [2]\n"
        "---\n\n"
        "## Purpose & Behavior\n\nReturn deterministic value.\n\n"
        "## Fail-Closed Invariants\n\nReject invalid inputs.\n\n"
        "## Abstract Operator Affordances\n\nExpose scalar value.\n",
        encoding="utf-8",
    )
    (spec / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Initial Baseline\n"
        "status: accepted\n"
        "evidence_refs: [run:run-a-01]\n"
        "reopen_triggers:\n"
        '  - "Latency exceeds 10 ms"\n'
        "anti_specs:\n"
        '  - "Do not ignore missing config"\n'
        "capabilities: [CAP-001]\n"
        "source_issues: [1]\n"
        "source_prs: [2]\n"
        "---\n\n"
        "## Context & Evidence\n\nValidated by run-a-01.\n\n"
        "## Decision\n\nKeep VALUE deterministic.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n- No silent fallback.\n",
        encoding="utf-8",
    )
    ledger = root / "experiments" / "ledger.jsonl"
    upsert_experiment_run({"run_id": "run-a-01", "status": "promoted", "metrics": {"acc": 0.99}}, ledger_path=ledger)
    res = compile_index(root, verify_ledger=True)
    assert res["ok"], res["errors"]


def _write_profile_b_repo(root: Path, *, spec_version: str | None = "1.0.0") -> None:
    """Create a Profile B monorepo (`backend/`, `frontend/src/`, polyglot, no ledger)."""
    (root / "backend").mkdir(parents=True)
    (root / "frontend" / "src").mkdir(parents=True)
    (root / "backend" / "service.py").write_text("STATUS = 'ok'\n", encoding="utf-8")
    (root / "frontend" / "src" / "view.ts").write_text("export const view = 'ok';\n", encoding="utf-8")

    (root / ".agents").mkdir(parents=True)
    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile_b_demo",
                "rule0": {"strict_src_dirs": ["backend", "frontend/src"]},
                "spec": {"spec_dir": "spec", "source_extensions": [".py", ".ts"]},
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    spec = root / "spec"
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (spec / sub).mkdir(parents=True)

    graph: dict = {
        "schema_version": "1.0",
        "nodes": [
            {
                "id": "backend_svc",
                "name": "Backend Service",
                "tier": "service",
                "purpose": "Backend API service",
                "depends_on": [],
                "forbidden_deps": ["frontend_ui"],
                "capabilities": ["CAP-001"],
                "module_globs": ["backend/*.py"],
            },
            {
                "id": "frontend_ui",
                "name": "Frontend UI",
                "tier": "interface",
                "purpose": "Web UI client",
                "depends_on": ["backend_svc"],
                "forbidden_deps": [],
                "capabilities": [],
                "module_globs": ["frontend/src/*.ts"],
            },
        ],
    }
    if spec_version is not None:
        graph["spec_version"] = spec_version
    (spec / "architecture" / "system_graph.json").write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")

    (spec / "schemas" / "api.schema.json").write_text(
        json.dumps(
            {"title": "ApiResponse", "type": "object", "properties": {"status": {"type": "string"}}},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (spec / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Health Status\n"
        "status: active\n"
        "owner_node: backend_svc\n"
        "tier: service\n"
        "schemas: [spec/schemas/api.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [10]\n"
        "source_prs: [11]\n"
        "---\n\n"
        "## Purpose & Behavior\n\nExpose health status.\n\n"
        "## Fail-Closed Invariants\n\nReturn error when degraded.\n\n"
        "## Abstract Operator Affordances\n\nHealth readout.\n",
        encoding="utf-8",
    )
    (spec / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Strict Backend Isolation\n"
        "status: accepted\n"
        "evidence_refs: [issue:10]\n"
        "reopen_triggers:\n"
        '  - "SSR rendering requires shared package"\n'
        "anti_specs:\n"
        '  - "Do not import frontend from backend"\n'
        "capabilities: [CAP-001]\n"
        "source_issues: [10]\n"
        "source_prs: [11]\n"
        "---\n\n"
        "## Context & Evidence\n\nMonorepo boundary.\n\n"
        "## Decision\n\nForbid backend -> frontend imports.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n- No cross-tier leak.\n",
        encoding="utf-8",
    )
    res = compile_index(root)
    assert res["ok"], res["errors"]


class TestSpecSnapshot(unittest.TestCase):
    def test_profile_a_certified_snapshot_archive_checksums_and_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td)
            out_dir = Path(out_td)
            _init_git_repo(root)
            _write_profile_a_repo(root, spec_version="1.0.0")
            commit_sha = _commit_all(root, "initial profile a spec")
            _git(root, "tag", "-a", "spec-v1.0.0", "-m", "Spec baseline 1.0.0")

            rc, out = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--export-snapshot",
                    "--output-dir",
                    str(out_dir),
                    "--snapshot-archive",
                    "--snapshot-ledger",
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, out)
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            snap_res = payload["export_snapshot"]
            snap = snap_res["snapshot"]
            self.assertTrue(snap["certified"])
            self.assertFalse(snap["dirty"])
            self.assertEqual(snap["spec_version"], "1.0.0")
            self.assertEqual(snap["provenance"]["git_commit_sha"], commit_sha)
            self.assertEqual(snap["provenance"]["git_tag"], "spec-v1.0.0")
            self.assertEqual(snap["provenance"]["tag_type"], "annotated")
            self.assertEqual(snap["provenance"]["rule0_version"], RULE0_VERSION)
            self.assertEqual(snap["validation_receipt"]["verify_ledger"]["status"], "passed")
            self.assertTrue(snap["validation_receipt"]["ok"])

            # Verify archive contents and SHA256SUMS.txt
            archive_path = Path(snap_res["archive"]["archive_path"])
            sums_path = Path(snap_res["archive"]["checksums_path"])
            self.assertTrue(archive_path.is_file())
            self.assertTrue(sums_path.is_file())
            with tarfile.open(archive_path, "r:gz") as tf:
                names = sorted(tf.getnames())
            self.assertIn(SNAPSHOT_JSON_FILENAME, names)
            self.assertIn(SNAPSHOT_MD_FILENAME, names)
            self.assertIn("spec/architecture/system_graph.json", names)

            sum_lines = [line.strip() for line in sums_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(sum_lines), 3)
            for line in sum_lines:
                expected_hex, filename = line.split("  ", 1)
                self.assertEqual(_sha256_file(out_dir / filename), expected_hex)

            # Verify ledger written and valid, and excluded from spec_tree_sha256
            ledger_path = root / "spec" / SNAPSHOT_LEDGER_FILENAME
            self.assertTrue(ledger_path.is_file())
            ver = verify_snapshot_ledger(ledger_path)
            self.assertTrue(ver["ok"], ver["errors"])
            self.assertEqual(ver["count"], 1)
            self.assertEqual(ver["entries"][0]["spec_tree_sha256"], snap["spec_tree_sha256"])

            # Recomputing spec_tree_sha256 with transient files inside spec/ must match identically
            (root / "spec" / SNAPSHOT_MD_FILENAME).write_text("transient", encoding="utf-8")
            (root / "spec" / SNAPSHOT_JSON_FILENAME).write_text("{}", encoding="utf-8")
            (root / "spec" / SNAPSHOT_CHECKSUMS_FILENAME).write_text("abc", encoding="utf-8")
            (root / "spec" / "SDID_SNAPSHOT-deadbeef1234.tar.gz").write_bytes(b"gz")
            recomputed = compute_spec_tree_sha256(root)
            self.assertEqual(recomputed["spec_tree_sha256"], snap["spec_tree_sha256"])

    def test_dirty_tree_refused_by_default_and_allow_dirty_marks_uncertified(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td)
            out_dir = Path(out_td)
            _init_git_repo(root)
            _write_profile_a_repo(root, spec_version="1.0.0")
            _commit_all(root, "baseline")

            # Add an untracked file to dirty the working tree
            (root / "scratch.txt").write_text("dirty\n", encoding="utf-8")

            rc_refused, out_refused = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--output-dir", str(out_dir), "--json"]
            )
            self.assertEqual(rc_refused, 1)
            refused = json.loads(out_refused)["export_snapshot"]
            self.assertFalse(refused["ok"])
            self.assertFalse(refused["certified"])
            self.assertTrue(refused["dirty"])
            self.assertTrue(any("[SpecSnapshotDirtyTree]" in e for e in refused["errors"]))
            self.assertFalse((out_dir / SNAPSHOT_JSON_FILENAME).exists())

            # --allow-dirty emits uncertified snapshot
            rc_allow, out_allow = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--export-snapshot",
                    "--output-dir",
                    str(out_dir),
                    "--allow-dirty",
                    "--json",
                ]
            )
            self.assertEqual(rc_allow, 0, out_allow)
            allowed = json.loads(out_allow)["export_snapshot"]
            self.assertFalse(allowed["certified"])
            self.assertTrue(allowed["dirty"])
            self.assertIn("UNCERTIFIED", (out_dir / SNAPSHOT_MD_FILENAME).read_text(encoding="utf-8"))

            # Refuses to append uncertified snapshot into compliance ledger
            rc_led, out_led = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--export-snapshot",
                    "--output-dir",
                    str(out_dir),
                    "--allow-dirty",
                    "--snapshot-ledger",
                    "--json",
                ]
            )
            self.assertEqual(rc_led, 1)
            led_res = json.loads(out_led)["export_snapshot"]
            self.assertTrue(any("[SpecSnapshotUncertified]" in e for e in led_res["errors"]))
            self.assertFalse((root / "spec" / SNAPSHOT_LEDGER_FILENAME).exists())

    def test_spec_version_tag_verification_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            _write_profile_a_repo(root, spec_version="1.0.0")
            _commit_all(root, "spec 1.0.0")
            _git(root, "tag", "spec-v1.0.0")

            # Exact match passes
            rc_ok, out_ok = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertEqual(json.loads(out_ok)["verify_spec_version"]["status"], "matches_tag")
            sha_v1 = json.loads(out_ok)["verify_spec_version"]["spec_tree_sha256"]

            # Code-only commit keeps spec_tree_sha256 identical and passes
            (root / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            _commit_all(root, "code only change")
            rc_code, out_code = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_code, 0, out_code)
            self.assertEqual(json.loads(out_code)["verify_spec_version"]["spec_tree_sha256"], sha_v1)

            # Mutate spec without bumping spec_version -> FAIL CLOSED
            cap_path = root / "spec" / "capabilities" / "CAP-001.md"
            cap_path.write_text(cap_path.read_text(encoding="utf-8") + "\nUpdated invariant.\n", encoding="utf-8")
            compile_index(root, verify_ledger=True)
            _commit_all(root, "spec drift without bump")
            rc_drift, out_drift = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_drift, 1)
            drift = json.loads(out_drift)["verify_spec_version"]
            self.assertEqual(drift["status"], "drifted")
            self.assertTrue(any("[SpecVersionDrift]" in e for e in drift["errors"]))

            # Remove spec_version while spec-v1.0.0 exists -> FAIL CLOSED (drifted_unversioned)
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            del graph["spec_version"]
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            compile_index(root, verify_ledger=True)
            rc_unver, out_unver = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_unver, 1)
            self.assertEqual(json.loads(out_unver)["verify_spec_version"]["status"], "drifted_unversioned")

            # Lower spec_version than latest tag -> FAIL CLOSED (regressed_or_unbumped)
            graph["spec_version"] = "0.9.0"
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            compile_index(root, verify_ledger=True)
            rc_reg, out_reg = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_reg, 1)
            self.assertEqual(json.loads(out_reg)["verify_spec_version"]["status"], "regressed_or_unbumped")

            # Bump spec_version strictly above latest tag -> PASS (bumped_untagged)
            graph["spec_version"] = "1.1.0"
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            compile_index(root, verify_ledger=True)
            rc_bump, out_bump = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_bump, 0, out_bump)
            self.assertEqual(json.loads(out_bump)["verify_spec_version"]["status"], "bumped_untagged")

    def test_profile_b_historical_ref_byte_identical_reexport_and_dirty_immunity(self) -> None:
        with (
            tempfile.TemporaryDirectory() as td,
            tempfile.TemporaryDirectory() as out1_td,
            tempfile.TemporaryDirectory() as out2_td,
            tempfile.TemporaryDirectory() as out3_td,
        ):
            root = Path(td)
            out1, out2, out3 = Path(out1_td), Path(out2_td), Path(out3_td)
            _init_git_repo(root)
            _write_profile_b_repo(root, spec_version="1.0.0")
            c1 = _commit_all(root, "profile b baseline")
            _git(root, "tag", "spec-v1.0.0")

            # Code-only commit after tag
            (root / "frontend" / "src" / "view.ts").write_text("export const view = 'updated';\n", encoding="utf-8")
            c2 = _commit_all(root, "frontend code change")

            # Dirty working tree should NOT affect historical --ref exports
            (root / "untracked_wip.txt").write_text("wip\n", encoding="utf-8")

            rc1, _ = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--ref", "spec-v1.0.0", "--output-dir", str(out1), "--snapshot-archive"]
            )
            rc2, _ = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--ref", c1, "--output-dir", str(out2), "--snapshot-archive"]
            )
            rc3, out3_txt = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--ref", c2, "--output-dir", str(out3), "--json"]
            )
            self.assertEqual((rc1, rc2, rc3), (0, 0, 0), out3_txt)

            snap1 = json.loads((out1 / SNAPSHOT_JSON_FILENAME).read_text(encoding="utf-8"))
            snap2 = json.loads((out2 / SNAPSHOT_JSON_FILENAME).read_text(encoding="utf-8"))
            snap3 = json.loads((out3 / SNAPSHOT_JSON_FILENAME).read_text(encoding="utf-8"))

            self.assertTrue(snap1["certified"])
            self.assertFalse(snap1["dirty"])
            self.assertEqual(snap1["validation_receipt"]["verify_ledger"]["status"], "skipped")
            self.assertEqual(snap1["spec_tree_sha256"], snap2["spec_tree_sha256"])
            self.assertEqual(snap1["spec_tree_sha256"], snap3["spec_tree_sha256"])
            self.assertNotEqual(snap1["provenance"]["git_commit_sha"], snap3["provenance"]["git_commit_sha"])

            # Byte-identical archive and SHA256SUMS across re-exports of the same commit
            gz1 = next(out1.glob("*.tar.gz")).read_bytes()
            gz2 = next(out2.glob("*.tar.gz")).read_bytes()
            self.assertEqual(gz1, gz2)
            self.assertEqual(
                (out1 / SNAPSHOT_CHECKSUMS_FILENAME).read_bytes(),
                (out2 / SNAPSHOT_CHECKSUMS_FILENAME).read_bytes(),
            )

    def test_snapshot_ledger_dedup_append_and_corruption_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td)
            out_dir = Path(out_td)
            _init_git_repo(root)
            _write_profile_b_repo(root, spec_version="1.0.0")
            _commit_all(root, "v1")
            _git(root, "tag", "spec-v1.0.0")

            # First export appends 1 entry
            rc1, out1 = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--output-dir", str(out_dir), "--snapshot-ledger", "--json"]
            )
            self.assertEqual(rc1, 0, out1)
            self.assertTrue(json.loads(out1)["export_snapshot"]["ledger"]["appended"])

            # Re-exporting same commit deduplicates cleanly (count remains 1)
            rc_dup, out_dup = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--ref", "HEAD", "--output-dir", str(out_dir), "--snapshot-ledger", "--json"]
            )
            self.assertEqual(rc_dup, 0, out_dup)
            led_dup = json.loads(out_dup)["export_snapshot"]["ledger"]
            self.assertFalse(led_dup["appended"])
            self.assertTrue(led_dup["duplicate"])

            # Commit v1.1.0 and append second entry
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["spec_version"] = "1.1.0"
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            compile_index(root)
            _commit_all(root, "v1.1.0")
            rc2, out2 = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--ref", "HEAD", "--output-dir", str(out_dir), "--snapshot-ledger", "--json"]
            )
            self.assertEqual(rc2, 0, out2)
            self.assertTrue(json.loads(out2)["export_snapshot"]["ledger"]["appended"])

            ledger_path = root / "spec" / SNAPSHOT_LEDGER_FILENAME
            ver = verify_snapshot_ledger(ledger_path)
            self.assertTrue(ver["ok"], ver["errors"])
            self.assertEqual(ver["count"], 2)

            # Corrupt ledger fails closed
            with ledger_path.open("a", encoding="utf-8") as fh:
                fh.write('{"certified":true,"spec_tree_sha256":"bad"}\n')
            bad_ver = verify_snapshot_ledger(ledger_path)
            self.assertFalse(bad_ver["ok"])
            rc_bad, _ = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--ref", "HEAD", "--output-dir", str(out_dir), "--snapshot-ledger"]
            )
            self.assertEqual(rc_bad, 1)

    def test_invalid_semver_pending_fragment_stale_index_and_cli_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td)
            out_dir = Path(out_td)
            _init_git_repo(root)
            _write_profile_b_repo(root, spec_version="1.0.0")
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            for bad_ver in ("not-semver", "", 123, "1.0.0-01"):
                graph["spec_version"] = bad_ver
                graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
                bad_check = validate_spec(root)
                self.assertFalse(bad_check["ok"], bad_ver)
                self.assertTrue(any("spec_version" in e for e in bad_check["errors"]), bad_check["errors"])
            graph["spec_version"] = "not-semver"
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            _commit_all(root, "bad semver")

            rc_chk, out_chk = _run_cli(["--repo-root", str(root), "--check", "--json"])
            self.assertEqual(rc_chk, 1)
            self.assertFalse(json.loads(out_chk)["check"]["ok"])

            rc_sem, out_sem = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_sem, 1)
            self.assertIn("[SpecVersion]", json.loads(out_sem)["verify_spec_version"]["errors"][0])

            # Fix semver and verify validate_spec accepts spec_version
            graph["spec_version"] = "1.0.0"
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            self.assertTrue(validate_spec(root)["ok"])

            # Stale index blocks --export-snapshot
            cap_path = root / "spec" / "capabilities" / "CAP-001.md"
            cap_path.write_text(
                cap_path.read_text(encoding="utf-8").replace("title: Health Status", "title: Health Status Updated"),
                encoding="utf-8",
            )
            rc_stale, out_stale = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--output-dir", str(out_dir), "--allow-dirty", "--json"]
            )
            self.assertEqual(rc_stale, 1)
            self.assertTrue(any("[IndexFreshness]" in e for e in json.loads(out_stale)["export_snapshot"]["errors"]))

            # Recompile, add pending fragment -> blocks --export-snapshot
            compile_index(root)
            pending = root / "spec" / "pending"
            pending.mkdir(parents=True)
            (pending / "pr-1.md").write_text("---\nkind: delta\ntargets: [CAP-001]\n---\n\nPending.\n", encoding="utf-8")
            rc_pend, out_pend = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--output-dir", str(out_dir), "--allow-dirty", "--json"]
            )
            self.assertEqual(rc_pend, 1)
            self.assertTrue(any("[SpecPendingFragments]" in e for e in json.loads(out_pend)["export_snapshot"]["errors"]))

            # Invalid flag combinations fail via parser.error
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    spec_main(["--repo-root", str(root), "--allow-dirty"])
                with self.assertRaises(SystemExit):
                    spec_main(["--repo-root", str(root), "--output-dir", str(out_dir)])
                with self.assertRaises(SystemExit):
                    spec_main(["--repo-root", str(root), "--snapshot-archive"])
                with self.assertRaises(SystemExit):
                    spec_main(["--repo-root", str(root), "--snapshot-ledger"])
                with self.assertRaises(SystemExit):
                    spec_main(["--repo-root", str(root), "--ref", "HEAD"])

    def test_spec_verify_ledger_enforces_duplicates_split_audit_env_provenance_and_dirty_promoted(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td)
            out_dir = Path(out_td)
            _init_git_repo(root)
            _write_profile_a_repo(root, spec_version="1.0.0")
            cfg_path = root / ".agents" / "rule0.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["ledger"] = {
                "require_env_provenance_for_promoted": True,
                "forbid_dirty_tree_for_promoted": True,
            }
            cfg_path.write_text(json.dumps(cfg_doc, indent=2) + "\n", encoding="utf-8")
            commit_sha = _commit_all(root, "enable strict ledger provenance")
            ledger = root / "experiments" / "ledger.jsonl"

            valid_env = build_env_provenance(
                root,
                runtime_watch_paths=("src", "scripts"),
                git_head_sha=commit_sha,
                git_dirty=False,
                runtime_code_sha256="a" * 64,
            )
            valid_sa = {
                "zero_leakage_verified": True,
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "train_groups": ["g1"],
                "eval_groups": ["g2"],
                "issues": [],
            }
            valid_sa["audit_sha256"] = compute_split_audit_sha256(valid_sa)

            # 1. Tampered env_provenance (`provenance_sha256: null`) fails --check --verify-ledger & snapshot receipt
            tampered_env = dict(valid_env, provenance_sha256=None)
            ledger.write_text(
                json.dumps({"run_id": "run-a-01", "status": "promoted", "metrics": {"acc": 0.99}, "env_provenance": tampered_env}) + "\n",
                encoding="utf-8",
            )
            rc_env, out_env = _run_cli(["--repo-root", str(root), "--check", "--verify-ledger", "--json"])
            self.assertEqual(rc_env, 1)
            self.assertTrue(any("[EnvProvenanceInvalid]" in e for e in json.loads(out_env)["check"]["errors"]))

            rc_snap_env, out_snap_env = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--output-dir", str(out_dir), "--allow-dirty", "--json"]
            )
            self.assertEqual(rc_snap_env, 1)
            exp_env = json.loads(out_snap_env)["export_snapshot"]
            self.assertFalse(exp_env["certified"])
            self.assertEqual(exp_env["snapshot"]["validation_receipt"]["verify_ledger"]["status"], "failed")
            self.assertTrue(
                any("[EnvProvenanceInvalid]" in e for e in exp_env["snapshot"]["validation_receipt"]["verify_ledger"]["errors"])
            )

            # 2. Tampered split_audit (`audit_sha256` mismatch) fails --check --verify-ledger & snapshot receipt
            tampered_sa = dict(valid_sa, audit_sha256="f" * 64)
            ledger.write_text(
                json.dumps(
                    {
                        "run_id": "run-a-01",
                        "status": "promoted",
                        "metrics": {"acc": 0.99},
                        "env_provenance": valid_env,
                        "split_audit": tampered_sa,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            rc_sa, out_sa = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--output-dir", str(out_dir), "--allow-dirty", "--json"]
            )
            self.assertEqual(rc_sa, 1)
            exp_sa = json.loads(out_sa)["export_snapshot"]
            self.assertFalse(exp_sa["certified"])
            self.assertEqual(exp_sa["snapshot"]["validation_receipt"]["verify_ledger"]["status"], "failed")
            self.assertTrue(
                any("[SplitAuditInvalid]" in e for e in exp_sa["snapshot"]["validation_receipt"]["verify_ledger"]["errors"])
            )

            # 3. Dirty-tree promoted row and duplicate run_id both fail closed
            dirty_env = build_env_provenance(
                root,
                runtime_watch_paths=("src", "scripts"),
                git_head_sha=commit_sha,
                git_dirty=True,
                runtime_code_sha256="b" * 64,
            )
            row_dirty = {"run_id": "run-a-01", "status": "promoted", "metrics": {"acc": 0.99}, "env_provenance": dirty_env}
            ledger.write_text(json.dumps(row_dirty) + "\n" + json.dumps(row_dirty) + "\n", encoding="utf-8")
            rc_dup, out_dup = _run_cli(["--repo-root", str(root), "--check", "--verify-ledger", "--json"])
            self.assertEqual(rc_dup, 1)
            errs_dup = json.loads(out_dup)["check"]["errors"]
            self.assertTrue(any("[LedgerDirtyTreePromoted]" in e for e in errs_dup), errs_dup)
            self.assertTrue(any("[LedgerDuplicateRunId]" in e for e in errs_dup), errs_dup)

            # 4. Clean verified row passes --check --verify-ledger
            ledger.write_text(
                json.dumps(
                    {
                        "run_id": "run-a-01",
                        "status": "promoted",
                        "metrics": {"acc": 0.99},
                        "env_provenance": valid_env,
                        "split_audit": valid_sa,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            rc_clean, out_clean = _run_cli(["--repo-root", str(root), "--check", "--verify-ledger", "--json"])
            self.assertEqual(rc_clean, 0, out_clean)

    def test_snapshot_ledger_strict_validation_atomic_newline_and_cli_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td)
            out_dir = Path(out_td)
            _init_git_repo(root)
            _write_profile_b_repo(root, spec_version="1.0.0")
            commit_sha = _commit_all(root, "v1.0.0")
            _git(root, "tag", "spec-v1.0.0")

            # Seed an existing valid entry WITHOUT a trailing newline to test atomic newline normalization
            ledger_path = root / "spec" / SNAPSHOT_LEDGER_FILENAME
            prior_entry = {
                "schema_version": "1.0",
                "certified": True,
                "validation_ok": True,
                "spec_dir": "spec",
                "spec_tree_sha256": "1" * 64,
                "spec_version": "0.9.0",
                "git_commit_sha": "a" * 40,
                "git_tag": "spec-v0.9.0",
                "rule0_version": "0.20.0",
                "file_count": 5,
            }
            ledger_path.write_text(json.dumps(prior_entry, separators=(",", ":")), encoding="utf-8")
            # Ignore untracked snapshots.jsonl via .git/info/exclude so working tree remains clean
            (root / ".git" / "info" / "exclude").write_text("spec/snapshots.jsonl\n", encoding="utf-8")

            rc_exp, out_exp = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--output-dir", str(out_dir), "--snapshot-ledger", "--json"]
            )
            self.assertEqual(rc_exp, 0, out_exp)
            raw_lines = ledger_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(raw_lines), 2)
            self.assertTrue(ledger_path.read_bytes().endswith(b"\n"))

            # `--verify-snapshot-ledger` passes on valid ledger (both default and explicit path)
            rc_v1, out_v1 = _run_cli(["--repo-root", str(root), "--verify-snapshot-ledger", "--json"])
            self.assertEqual(rc_v1, 0, out_v1)
            self.assertEqual(json.loads(out_v1)["verify_snapshot_ledger"]["count"], 2)

            # `spec.py --check` also validates `<spec_dir>/snapshots.jsonl` when present
            rc_chk_ok, _ = _run_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc_chk_ok, 0)

            # Tampered `certified: false`, `validation_ok: false`, `certified: 1`, or `schema_version: "2.0"` fail closed
            for bad_patch in (
                {"certified": False},
                {"certified": 1},
                {"validation_ok": False},
                {"validation_ok": 1},
                {"schema_version": "2.0"},
            ):
                bad_row = {**prior_entry, "git_commit_sha": commit_sha, **bad_patch}
                ledger_path.write_text(json.dumps(bad_row) + "\n", encoding="utf-8")
                self.assertFalse(verify_snapshot_ledger(ledger_path)["ok"], bad_patch)
                rc_v_bad, _ = _run_cli(["--repo-root", str(root), "--verify-snapshot-ledger"])
                self.assertEqual(rc_v_bad, 1, bad_patch)
                rc_chk_bad, out_chk_bad = _run_cli(["--repo-root", str(root), "--check", "--json"])
                self.assertEqual(rc_chk_bad, 1, bad_patch)
                self.assertTrue(
                    any("[SnapshotLedger]" in e for e in json.loads(out_chk_bad)["check"]["errors"]),
                    bad_patch,
                )

    def test_custom_spec_dir_archive_cross_dir_sha256sums_and_nested_snapshot_ledger(self) -> None:
        with (
            tempfile.TemporaryDirectory() as td,
            tempfile.TemporaryDirectory() as out_td,
            tempfile.TemporaryDirectory() as arc_td,
        ):
            root = Path(td)
            out_dir = Path(out_td)
            arc_dir = Path(arc_td)
            _init_git_repo(root)
            _write_profile_b_repo(root, spec_version="1.0.0")
            # Relocate `spec/` -> `docs/spec/` to test non-default spec_dir in archive & ledger
            (root / "docs").mkdir()
            (root / "spec").rename(root / "docs" / "spec")
            for rel_doc in ("capabilities/CAP-001.md",):
                p = root / "docs" / "spec" / rel_doc
                p.write_text(p.read_text(encoding="utf-8").replace("spec/schemas/", "docs/spec/schemas/"), encoding="utf-8")
            cfg_path = root / ".agents" / "rule0.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["spec_dir"] = "docs/spec"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2) + "\n", encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _commit_all(root, "custom docs/spec layout")
            _git(root, "tag", "spec-v1.0.0")

            archive_target = arc_dir / "SDID_SNAPSHOT-custom.tar.gz"
            nested_ledger_rel = "docs/spec/audit/snapshots.jsonl"
            (root / ".git" / "info" / "exclude").write_text("docs/spec/audit/\n", encoding="utf-8")

            rc_exp, out_exp = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--export-snapshot",
                    "--output-dir",
                    str(out_dir),
                    "--snapshot-archive",
                    str(archive_target),
                    "--snapshot-ledger",
                    nested_ledger_rel,
                    "--json",
                ]
            )
            self.assertEqual(rc_exp, 0, out_exp)
            exp_payload = json.loads(out_exp)["export_snapshot"]
            snap_sha = exp_payload["snapshot"]["spec_tree_sha256"]

            # Archive stores files under `docs/spec/...` rather than hardcoded `spec/...`
            with tarfile.open(archive_target, "r:gz") as tf:
                names = set(tf.getnames())
            self.assertIn("docs/spec/architecture/system_graph.json", names)
            self.assertFalse(any(n.startswith("spec/") for n in names), names)

            # SHA256SUMS.txt in `arc_dir` resolves every target (including SDID_SNAPSHOT.{json,md} in `out_dir`)
            sums_path = arc_dir / SNAPSHOT_CHECKSUMS_FILENAME
            sum_lines = [ln.strip() for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(sum_lines), 3)
            for line in sum_lines:
                expected_hex, rel_target = line.split("  ", 1)
                resolved_target = (sums_path.parent / rel_target).resolve()
                self.assertTrue(resolved_target.is_file(), rel_target)
                self.assertEqual(_sha256_file(resolved_target), expected_hex)

            # Nested `docs/spec/audit/snapshots.jsonl` is excluded consistently in `--verify-spec-version`
            rc_ver, out_ver = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_ver, 0, out_ver)
            self.assertEqual(json.loads(out_ver)["verify_spec_version"]["spec_tree_sha256"], snap_sha)

            rc_vsl, out_vsl = _run_cli(
                ["--repo-root", str(root), "--verify-snapshot-ledger", nested_ledger_rel, "--json"]
            )
            self.assertEqual(rc_vsl, 0, out_vsl)
            self.assertEqual(json.loads(out_vsl)["verify_snapshot_ledger"]["count"], 1)

    def test_ref_materialization_gitattributes_immunity_and_symlink_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td)
            out_dir = Path(out_td)
            _init_git_repo(root)
            _write_profile_a_repo(root, spec_version="1.0.0")
            # Add aggressive `.gitattributes` rules (`export-ignore` and `export-subst`) that break `git archive`,
            # plus an executable script and a valid intra-repo symlink.
            (root / ".gitattributes").write_text(
                "spec/** export-ignore\n"
                "src/** export-ignore\n"
                "experiments/** export-ignore\n"
                "spec/capabilities/CAP-001.md export-subst\n",
                encoding="utf-8",
            )
            exec_script = root / "scripts" / "tool.py"
            exec_script.write_text("#!/usr/bin/env python3\nfrom src import app\nX = app.VALUE\n", encoding="utf-8")
            exec_script.chmod(0o755)
            os.symlink("README_TARGET.md", root / "README_LINK.md")
            (root / "README_TARGET.md").write_text("# target\n", encoding="utf-8")
            self.assertTrue(compile_index(root, verify_ledger=True)["ok"])
            _commit_all(root, "gitattributes export-ignore + symlink")
            _git(root, "tag", "spec-v1.0.0")

            rc_ok, out_ok = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--ref", "spec-v1.0.0", "--output-dir", str(out_dir), "--json"]
            )
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertTrue(json.loads(out_ok)["export_snapshot"]["certified"])

            # Commit an escaping symlink (`../../outside_secret`) and verify `--ref HEAD` fails closed
            os.symlink("../../outside_secret", root / "escape_link")
            _commit_all(root, "escaping symlink")
            rc_esc, out_esc = _run_cli(
                ["--repo-root", str(root), "--export-snapshot", "--ref", "HEAD", "--output-dir", str(out_dir), "--json"]
            )
            self.assertEqual(rc_esc, 1)
            self.assertTrue(
                any("Link escape" in e for e in json.loads(out_esc)["export_snapshot"]["errors"]),
                out_esc,
            )

    def test_verify_spec_version_older_tag_missing_spec_dir_returns_structured_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            # Tag spec-v1.0.0 on a commit where `custom_spec/` does not exist
            (root / "README.md").write_text("pre-spec\n", encoding="utf-8")
            _commit_all(root, "pre-spec commit")
            _git(root, "tag", "spec-v1.0.0")

            # Now create valid spec under `spec/` with `spec_version = "1.0.0"` and a newer tag `spec-v2.0.0`,
            # then query with `--spec-dir missing_at_v1` by relocating to `custom_spec/` after `spec-v1.0.0`
            _write_profile_b_repo(root, spec_version="2.0.0")
            (root / "spec").rename(root / "custom_spec")
            cap_p = root / "custom_spec" / "capabilities" / "CAP-001.md"
            cap_p.write_text(cap_p.read_text(encoding="utf-8").replace("spec/schemas/", "custom_spec/schemas/"), encoding="utf-8")
            cfg_p = root / ".agents" / "rule0.json"
            cfg_d = json.loads(cfg_p.read_text(encoding="utf-8"))
            cfg_d["spec"]["spec_dir"] = "custom_spec"
            cfg_p.write_text(json.dumps(cfg_d, indent=2) + "\n", encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _commit_all(root, "v2.0.0 in custom_spec")
            _git(root, "tag", "spec-v2.0.0")

            # Point current `spec_version` back to `"1.0.0"` (where `expected_tag != latest_tag` and `custom_spec/` didn't exist)
            # Wait: empty ls-tree returns 0 files; force an invalid/corrupt tag or missing spec_dir error by mocking compute_spec_tree_sha256 for expected_tag
            graph_p = root / "custom_spec" / "architecture" / "system_graph.json"
            graph_d = json.loads(graph_p.read_text(encoding="utf-8"))
            graph_d["spec_version"] = "1.0.0"
            graph_p.write_text(json.dumps(graph_d, indent=2) + "\n", encoding="utf-8")
            from sdid._spec_yaml import SpecGuardError
            import sdid._spec_snapshot as snap_mod

            orig_compute = snap_mod.compute_spec_tree_sha256

            def _guarded_compute(*args, **kwargs):
                if kwargs.get("ref") == "spec-v1.0.0":
                    raise SpecGuardError("simulated unreadable spec-v1.0.0 tree")
                return orig_compute(*args, **kwargs)

            with mock.patch.object(snap_mod, "compute_spec_tree_sha256", side_effect=_guarded_compute):
                rc_err, out_err = _run_cli(["--repo-root", str(root), "--verify-spec-version", "--json"])
            self.assertEqual(rc_err, 1)
            ver_err = json.loads(out_err)["verify_spec_version"]
            self.assertFalse(ver_err["ok"])
            self.assertEqual(ver_err["status"], "error")
            self.assertTrue(any("spec-v1.0.0" in e for e in ver_err["errors"]), ver_err)


if __name__ == "__main__":
    unittest.main()
