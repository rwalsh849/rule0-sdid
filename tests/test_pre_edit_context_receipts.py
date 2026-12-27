"""Tests for atomic locked node-level PreToolUse & CLI SDID context receipts (`rwalsh849/rule0-sdid#68`)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from pathlib import Path

from sdid._spec_decision_meta import (
    load_context_receipts,
    merge_and_save_context_receipts,
)
from sdid.config import load_config
from sdid.rule0_plugin import evaluate_pre_edit_context_gate
from sdid.spec import compute_spec_fingerprint
from sdid.spec import main as spec_main


def _write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_fixture_repo(
    root: Path,
    *,
    strict_src_dirs: list[str],
    nodes: list[dict[str, object]],
    caps: list[dict[str, object]],
) -> None:
    (root / ".git").mkdir(parents=True, exist_ok=True)
    for subdir in ("schemas", "decisions", "contracts"):
        (root / "spec" / subdir).mkdir(parents=True, exist_ok=True)
    _write_file(
        root / ".agents" / "rule0.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "rule0": {"strict_src_dirs": strict_src_dirs},
                "spec": {
                    "workflow_mode": "spec_first",
                    "enforce_pre_edit_context": True,
                    "source_extensions": [".py", ".ts"],
                },
            }
        ),
    )
    norm_nodes = []
    for n in nodes:
        nid = str(n["id"])
        item = dict(n)
        item.setdefault("name", nid.replace("_", " ").title())
        item.setdefault("purpose", str(item.pop("description", f"Purpose of {nid}")))
        norm_nodes.append(item)
    _write_file(
        root / "spec" / "architecture" / "system_graph.json",
        json.dumps({"schema_version": "1.0", "nodes": norm_nodes}, indent=2),
    )
    for cap in caps:
        cid = str(cap["id"])
        owner = str(cap["owner_node"])
        title = str(cap.get("title") or cid)
        _write_file(
            root / "spec" / "capabilities" / f"{cid}.md",
            (
                f"---\n"
                f"id: {cid}\n"
                f'title: "{title}"\n'
                f"status: implemented\n"
                f"owner_node: {owner}\n"
                f"tier: domain\n"
                f"schemas: []\n"
                f"decisions: []\n"
                f"contracts: []\n"
                f"source_issues: []\n"
                f"source_prs: []\n"
                f"---\n\n"
                f"## Purpose & Behavior\n{title}.\n\n"
                f"## Fail-Closed Invariants\n- Fail closed.\n\n"
                f"## Abstract Operator Affordances\n- None.\n"
            ),
        )


class TestPreEditContextReceipts(unittest.TestCase):
    def test_node_level_session_receipt_covers_siblings_and_cli_prewarm_dual_profile(self) -> None:
        profiles = [
            (
                "profile_a",
                ["src"],
                [
                    {
                        "id": "auth_core",
                        "tier": "domain",
                        "description": "Auth core",
                        "module_globs": ["src/auth/*.py"],
                        "capabilities": ["CAP-001"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                    {
                        "id": "billing_core",
                        "tier": "domain",
                        "description": "Billing core",
                        "module_globs": ["src/billing/*.py"],
                        "capabilities": ["CAP-002"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                ],
                "src/auth/login.py",
                "src/auth/tokens.py",
                "src/billing/invoice.py",
                "auth_core",
            ),
            (
                "profile_b",
                ["backend", "frontend"],
                [
                    {
                        "id": "backend_auth",
                        "tier": "domain",
                        "description": "Backend auth",
                        "module_globs": ["backend/auth/*.py"],
                        "capabilities": ["CAP-001"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                    {
                        "id": "frontend_ui",
                        "tier": "interface",
                        "description": "Frontend UI",
                        "module_globs": ["frontend/ui/*.ts"],
                        "capabilities": ["CAP-002"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                ],
                "backend/auth/login.py",
                "backend/auth/tokens.py",
                "frontend/ui/panel.ts",
                "backend_auth",
            ),
        ]

        for label, src_dirs, nodes, file_a, file_b, file_other, first_node in profiles:
            with self.subTest(profile=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "repo"
                art_dir = Path(tmp) / "artifacts"
                art_dir.mkdir(parents=True, exist_ok=True)
                _build_fixture_repo(
                    root,
                    strict_src_dirs=src_dirs,
                    nodes=nodes,
                    caps=[
                        {"id": "CAP-001", "owner_node": nodes[0]["id"], "title": "First cap"},
                        {"id": "CAP-002", "owner_node": nodes[1]["id"], "title": "Second cap"},
                    ],
                )
                for rel in (file_a, file_b, file_other):
                    _write_file(root / rel, "x = 1\n")

                cfg = load_config(root)

                def _gate(
                    target_path: str,
                    conv: str = "conv-1",
                    adir: str | None = str(art_dir),
                    _root: Path = root,
                    _cfg: object = cfg,
                ) -> str | None:
                    payload: dict[str, object] = {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv,
                        "toolCall": {"name": "edit_file", "args": {"Path": target_path}},
                    }
                    if adir is not None:
                        payload["artifactDirectoryPath"] = adir
                    return evaluate_pre_edit_context_gate(
                        payload,
                        repo_root=_root,
                        hook_root=_root,
                        config=_cfg,  # type: ignore[arg-type]
                        cmd_worktree=_root,
                    )

                # 1. First edit on file_a surfaces context and records both path & node receipts
                first_deny = _gate(file_a)
                self.assertIsNotNone(first_deny)
                assert first_deny is not None
                self.assertIn("[SpecPreEditContext]", first_deny)
                self.assertIn(first_node, first_deny)

                # 2. Retry on file_a and first edit on sibling file_b (same node) both pass immediately
                self.assertIsNone(_gate(file_a))
                self.assertIsNone(_gate(file_b))

                # 3. Editing a file in a different node still surfaces that node's context once
                other_deny = _gate(file_other)
                self.assertIsNotNone(other_deny)
                assert other_deny is not None
                self.assertIn("[SpecPreEditContext]", other_deny)
                self.assertIsNone(_gate(file_other))

                # 4. Modifying spec/ invalidates both path and node receipts
                cap_path = root / "spec" / "capabilities" / "CAP-001.md"
                cap_path.write_text(cap_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
                stale_deny = _gate(file_b)
                self.assertIsNotNone(stale_deny)
                assert stale_deny is not None
                self.assertIn("[SpecPreEditContext]", stale_deny)

                # 5. Pre-warming via CLI `--context-for <file_a>` covers sibling `file_b` in a fresh session
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = spec_main(["--repo-root", str(root), "--context-for", file_a, "--json"])
                self.assertEqual(rc, 0)
                self.assertIsNone(_gate(file_b, conv="conv-fresh-cli-file", adir=None))

                # 6. Pre-warming via CLI `--context-for <node_id>` also covers all files in that node
                cli_receipt = root / ".git" / "rule0_context_receipts_cli.json"
                cli_receipt.unlink()
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = spec_main(["--repo-root", str(root), "--context-for", first_node, "--json"])
                self.assertEqual(rc2, 0)
                self.assertIsNone(_gate(file_b, conv="conv-fresh-cli-node", adir=None))

    def test_parallel_pre_edit_receipts_preserve_all_concurrent_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            art_dir = Path(tmp) / "artifacts"
            art_dir.mkdir(parents=True, exist_ok=True)
            node_count = 8
            nodes = [
                {
                    "id": f"node_{i}",
                    "tier": "domain",
                    "description": f"Node {i}",
                    "module_globs": [f"src/mod_{i}/*.py"],
                    "capabilities": [f"CAP-00{i + 1}"],
                    "depends_on": [],
                    "forbidden_deps": [],
                }
                for i in range(node_count)
            ]
            caps = [
                {"id": f"CAP-00{i + 1}", "owner_node": f"node_{i}", "title": f"Capability {i}"}
                for i in range(node_count)
            ]
            _build_fixture_repo(root, strict_src_dirs=["src"], nodes=nodes, caps=caps)
            primary_files = [f"src/mod_{i}/main.py" for i in range(node_count)]
            sibling_files = [f"src/mod_{i}/helper.py" for i in range(node_count)]
            for rel in primary_files + sibling_files:
                _write_file(root / rel, "v = 1\n")

            cfg = load_config(root)

            def _call(rel: str) -> str | None:
                return evaluate_pre_edit_context_gate(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "conv-parallel-batch",
                        "artifactDirectoryPath": str(art_dir),
                        "toolCall": {"name": "edit_file", "args": {"Path": rel}},
                    },
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                )

            # Fire all 8 distinct node edits concurrently (simulating a parallel edit_file batch)
            with ThreadPoolExecutor(max_workers=node_count) as pool:
                first_results = list(pool.map(_call, primary_files))

            for res in first_results:
                self.assertIsNotNone(res)
                assert res is not None
                self.assertIn("[SpecPreEditContext]", res)

            # Verify zero lost writes: every single path and node must be present in the receipt JSON
            receipt_file = art_dir / "scratch" / "rule0_context_receipts.json"
            fp = compute_spec_fingerprint(root, spec_dir="spec", hazards_dir=None)
            paths_map, nodes_map = load_context_receipts(receipt_file, fp)
            self.assertEqual(set(paths_map.keys()), set(primary_files))
            self.assertEqual(set(nodes_map.keys()), {f"node_{i}" for i in range(node_count)})

            # No orphaned .tmp.* files left behind
            leftover_tmps = list((art_dir / "scratch").glob("*.tmp.*"))
            self.assertEqual(leftover_tmps, [])

            # Retrying all 8 primary files and all 8 sibling files must produce ZERO duplicate denies
            for rel in primary_files + sibling_files:
                self.assertIsNone(_call(rel), f"Unexpected duplicate deny for {rel}")

    def test_negative_multi_owner_unmapped_partial_cli_and_symlink_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            art_dir = Path(tmp) / "artifacts"
            art_dir.mkdir(parents=True, exist_ok=True)
            _build_fixture_repo(
                root,
                strict_src_dirs=["src"],
                nodes=[
                    {
                        "id": "node_a",
                        "tier": "domain",
                        "description": "Node A",
                        "module_globs": ["src/a/*.py", "src/shared/*.py"],
                        "capabilities": ["CAP-001", "CAP-002"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                    {
                        "id": "node_b",
                        "tier": "domain",
                        "description": "Node B",
                        "module_globs": ["src/b/*.py", "src/shared/*.py"],
                        "capabilities": ["CAP-003"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                ],
                caps=[
                    {"id": "CAP-001", "owner_node": "node_a", "title": "Cap A1"},
                    {"id": "CAP-002", "owner_node": "node_a", "title": "Cap A2"},
                    {"id": "CAP-003", "owner_node": "node_b", "title": "Cap B1"},
                ],
            )
            for rel in ("src/a/one.py", "src/a/two.py", "src/b/one.py", "src/shared/bridge.py", "src/orphan.py"):
                _write_file(root / rel, "x = 1\n")

            cfg = load_config(root)

            def _gate(rel: str, conv: str, adir: Path | None = None) -> str | None:
                payload: dict[str, object] = {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv,
                    "toolCall": {"name": "edit_file", "args": {"Path": rel}},
                }
                if adir is not None:
                    payload["artifactDirectoryPath"] = str(adir)
                return evaluate_pre_edit_context_gate(
                    payload,
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                )

            # 1. Multi-owner file (`src/shared/bridge.py`) is NOT unlocked when only `node_a` was surfaced
            deny_a = _gate("src/a/one.py", "conv-multi", art_dir)
            self.assertIsNotNone(deny_a)
            assert deny_a is not None
            self.assertIn("[SpecPreEditContext]", deny_a)

            deny_shared = _gate("src/shared/bridge.py", "conv-multi", art_dir)
            self.assertIsNotNone(deny_shared)
            assert deny_shared is not None
            self.assertIn("[SpecPreEditContext]", deny_shared)
            self.assertIn("node_b", deny_shared)
            # After surfacing shared (which covers node_b too), both bridge.py and src/b/one.py are allowed
            self.assertIsNone(_gate("src/shared/bridge.py", "conv-multi", art_dir))
            self.assertIsNone(_gate("src/b/one.py", "conv-multi", art_dir))

            # 2. Unmapped file under strict_src_dirs ALWAYS fails closed with [SpecUnmappedTarget],
            # even if a stale/poisoned receipt explicitly lists the unmapped path
            fp = compute_spec_fingerprint(root, spec_dir="spec", hazards_dir=None)
            merge_and_save_context_receipts(
                art_dir / "scratch" / "rule0_context_receipts.json",
                fp,
                paths=["src/orphan.py"],
            )
            for _ in range(2):
                unmapped = _gate("src/orphan.py", "conv-multi", art_dir)
                self.assertIsNotNone(unmapped)
                assert unmapped is not None
                self.assertIn("[SpecUnmappedTarget]", unmapped)

            # 3. Partial CLI query (`--context-for CAP-001`) must NOT pre-warm full `node_a`
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(["--repo-root", str(root), "--context-for", "CAP-001", "--json"])
            self.assertEqual(rc, 0)
            partial_deny = _gate("src/a/two.py", "conv-after-cap-query", None)
            self.assertIsNotNone(partial_deny)
            assert partial_deny is not None
            self.assertIn("[SpecPreEditContext]", partial_deny)

            # 4. Legacy v1 receipt (paths only, no nodes key) loads cleanly for that path & still gates siblings
            legacy_art = Path(tmp) / "legacy_art"
            legacy_receipt = legacy_art / "scratch" / "rule0_context_receipts.json"
            _write_file(
                legacy_receipt,
                json.dumps({"schema_version": 1, "spec_fingerprint": fp, "paths": {"src/a/one.py": fp}}),
            )
            self.assertIsNone(_gate("src/a/one.py", "conv-legacy", legacy_art))
            legacy_sib_deny = _gate("src/a/two.py", "conv-legacy", legacy_art)
            self.assertIsNotNone(legacy_sib_deny)
            assert legacy_sib_deny is not None
            self.assertIn("[SpecPreEditContext]", legacy_sib_deny)

            # 5. Corrupt JSON receipt degrades cleanly to cache miss and rewrites valid JSON
            corrupt_art = Path(tmp) / "corrupt_art"
            corrupt_receipt = corrupt_art / "scratch" / "rule0_context_receipts.json"
            _write_file(corrupt_receipt, "{not-valid-json")
            corrupt_deny = _gate("src/a/one.py", "conv-corrupt", corrupt_art)
            self.assertIsNotNone(corrupt_deny)
            assert corrupt_deny is not None
            self.assertIn("[SpecPreEditContext]", corrupt_deny)
            repaired_paths, repaired_nodes = load_context_receipts(corrupt_receipt, fp)
            self.assertIn("src/a/one.py", repaired_paths)
            self.assertIn("node_a", repaired_nodes)

            # 6. Symlinked context receipt file and symlinked lockfile fail closed on POSIX
            if os.name != "nt":
                sym_art = Path(tmp) / "sym_art"
                (sym_art / "scratch").mkdir(parents=True, exist_ok=True)
                decoy = Path(tmp) / "decoy.json"
                _write_file(decoy, "{}")
                sym_receipt = sym_art / "scratch" / "rule0_context_receipts.json"
                os.symlink(decoy, sym_receipt)
                sym_deny = _gate("src/a/one.py", "conv-sym", sym_art)
                self.assertIsNotNone(sym_deny)
                assert sym_deny is not None
                self.assertIn("[SpecPreEditContext]", sym_deny)
                self.assertIn("symlink", sym_deny.lower())
                # Direct merge helper must also refuse symlink target without mutating decoy
                merge_and_save_context_receipts(sym_receipt, fp, paths=["src/a/one.py"], nodes=["node_a"])
                self.assertEqual(decoy.read_text(encoding="utf-8"), "{}")

                # Symlinked .lock file refuses unlocked write without creating receipt
                lock_sym_dir = Path(tmp) / "lock_sym_art" / "scratch"
                lock_sym_dir.mkdir(parents=True, exist_ok=True)
                lock_sym_receipt = lock_sym_dir / "rule0_context_receipts.json"
                os.symlink(decoy, lock_sym_dir / "rule0_context_receipts.json.lock")
                merge_and_save_context_receipts(lock_sym_receipt, fp, paths=["src/a/one.py"], nodes=["node_a"])
                self.assertFalse(lock_sym_receipt.exists())


if __name__ == "__main__":
    unittest.main()
