"""Tests for atomic locked node-level PreToolUse & CLI SDID context receipts (`rwalsh849/rule0-sdid#68`)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from pathlib import Path

from sdid._spec_decision_meta import (
    load_context_receipts,
    lock_receipt_file_with_contention,
    merge_and_save_context_receipts,
    save_context_receipts_unlocked,
)
from sdid._spec_gaps import _extract_context_for_targets_from_command
from sdid.config import load_config
from sdid.rule0_plugin import (
    SdidPlugin,
    evaluate_pre_edit_context_gate,
    evaluate_read_prewarm_context,
)
from sdid.spec import compute_node_spec_fingerprints, compute_spec_fingerprint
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

    def test_read_file_prewarm_stamps_node_receipt_and_prevents_edit_deny_dual_profile(self) -> None:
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

        plugin = SdidPlugin()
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

                def _read_payload(
                    rel: str,
                    conv: str = "conv-prewarm",
                    tool: str = "read_file",
                    _root: Path = root,
                    _art_dir: Path = art_dir,
                ) -> dict[str, object]:
                    return {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv,
                        "artifactDirectoryPath": str(_art_dir),
                        "toolCall": {"name": tool, "args": {"Path": str(_root / rel)}},
                        "_rule0_hook_root": str(_root),
                        "_rule0_repo_root": str(_root),
                        "_rule0_cmd_worktree": str(_root),
                    }

                def _edit_gate(
                    rel: str,
                    conv: str = "conv-prewarm",
                    _root: Path = root,
                    _art_dir: Path = art_dir,
                    _cfg: object = cfg,
                ) -> str | None:
                    return evaluate_pre_edit_context_gate(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": conv,
                            "artifactDirectoryPath": str(_art_dir),
                            "toolCall": {"name": "edit_file", "args": {"Path": rel}},
                        },
                        repo_root=_root,
                        hook_root=_root,
                        config=_cfg,  # type: ignore[arg-type]
                        cmd_worktree=_root,
                    )

                # 1. Reading file_a auto-injects SDID context (non-blocking allow) and stamps node receipt
                pre_res = plugin.on_read_tool_use(root, cfg, _read_payload(file_a))
                self.assertIsNotNone(pre_res)
                assert pre_res is not None
                self.assertEqual(pre_res["decision"], "allow")
                self.assertIn("[SpecPreEditContext]", pre_res["additionalContext"])
                self.assertIn("Auto-loaded SDID context on read", pre_res["additionalContext"])
                self.assertIn(first_node, pre_res["additionalContext"])

                # 2. Reading sibling file_b in the same node emits zero duplicate context
                self.assertIsNone(plugin.on_read_tool_use(root, cfg, _read_payload(file_b)))

                # 3. Editing file_a AND sibling file_b immediately pass with ZERO [SpecPreEditContext] denies!
                self.assertIsNone(_edit_gate(file_a))
                self.assertIsNone(_edit_gate(file_b))

                # 4. Blind edit on an unread node (file_other) still fails closed
                other_deny = _edit_gate(file_other)
                self.assertIsNotNone(other_deny)
                assert other_deny is not None
                self.assertIn("[SpecPreEditContext]", other_deny)

                # 5. Modifying spec/ invalidates the read-prewarmed receipt
                cap_path = root / "spec" / "capabilities" / "CAP-001.md"
                cap_path.write_text(cap_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
                stale_deny = _edit_gate(file_b)
                self.assertIsNotNone(stale_deny)
                assert stale_deny is not None
                self.assertIn("[SpecPreEditContext]", stale_deny)

                # 6. Combined spec_gap_telemetry + enforce_pre_edit_context preserves BOTH signals on cold read
                cfg_doc = json.loads((root / ".agents" / "rule0.json").read_text(encoding="utf-8"))
                cfg_doc["spec"]["spec_gap_telemetry"] = True
                (root / ".agents" / "rule0.json").write_text(json.dumps(cfg_doc), encoding="utf-8")
                cfg_both = load_config(root)
                fresh_art = Path(tmp) / "art_both"
                fresh_art.mkdir(parents=True, exist_ok=True)
                both_payload = {
                    "hookEventName": "PreToolUse",
                    "conversationId": "conv-both",
                    "artifactDirectoryPath": str(fresh_art),
                    "toolCall": {"name": "Read", "args": {"file_path": str(root / file_a)}},
                    "_rule0_hook_root": str(root),
                    "_rule0_repo_root": str(root),
                    "_rule0_cmd_worktree": str(root),
                }
                both_res = plugin.on_pre_tool_use(root, cfg_both, both_payload)
                self.assertIsNotNone(both_res)
                assert both_res is not None
                self.assertEqual(both_res["decision"], "allow")
                self.assertIn("[SpecPreEditContext]", both_res["additionalContext"])
                self.assertIn("[SdidDesignFirst]", both_res["additionalContext"])

    def test_parallel_same_node_edits_deduplicate_and_prevent_blind_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            art_dir = Path(tmp) / "artifacts"
            art_dir.mkdir(parents=True, exist_ok=True)
            _build_fixture_repo(
                root,
                strict_src_dirs=["src"],
                nodes=[
                    {
                        "id": "auth_core",
                        "tier": "domain",
                        "description": "Auth core",
                        "module_globs": ["src/auth/*.py"],
                        "capabilities": ["CAP-001"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    }
                ],
                caps=[{"id": "CAP-001", "owner_node": "auth_core", "title": "Auth cap"}],
            )
            files = [f"src/auth/mod_{i}.py" for i in range(6)]
            for rel in files:
                _write_file(root / rel, "x = 1\n")

            cfg = load_config(root)

            # 1. Deterministic lock-contention handoff: holder stamps receipt while waiter blocks on lock ->
            #    waiter MUST return concise 1-line deduplicated deny (never blind allow, never duplicate full dump).
            receipt_file = art_dir / "scratch" / "rule0_context_receipts.json"
            fp = compute_spec_fingerprint(root, spec_dir="spec", hazards_dir=None)
            lock_acquired = threading.Event()
            waiter_result: list[str | None] = []

            def _holder() -> None:
                with lock_receipt_file_with_contention(receipt_file):
                    lock_acquired.set()
                    time.sleep(0.08)
                    save_context_receipts_unlocked(
                        receipt_file,
                        fp,
                        paths=["src/auth/mod_0.py"],
                        nodes=["auth_core"],
                    )

            def _waiter() -> None:
                lock_acquired.wait(timeout=5.0)
                res = evaluate_pre_edit_context_gate(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "conv-dedup",
                        "artifactDirectoryPath": str(art_dir),
                        "toolCall": {"name": "edit_file", "args": {"Path": "src/auth/mod_1.py"}},
                    },
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                )
                waiter_result.append(res)

            t_holder = threading.Thread(target=_holder)
            t_waiter = threading.Thread(target=_waiter)
            t_holder.start()
            t_waiter.start()
            t_holder.join(timeout=10.0)
            t_waiter.join(timeout=10.0)
            self.assertEqual(len(waiter_result), 1)
            dedup_msg = waiter_result[0]
            self.assertIsNotNone(dedup_msg)
            assert dedup_msg is not None
            self.assertIn("[SpecPreEditContext] Context for node(s) auth_core", dedup_msg)
            self.assertIn("concurrent tool call", dedup_msg)
            self.assertNotIn("Loaded SDID context", dedup_msg)

            # 2. Next-turn sequential retry passes immediately (0 denies)
            for rel in files:
                self.assertIsNone(
                    evaluate_pre_edit_context_gate(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": "conv-dedup",
                            "artifactDirectoryPath": str(art_dir),
                            "toolCall": {"name": "edit_file", "args": {"Path": rel}},
                        },
                        repo_root=root,
                        hook_root=root,
                        config=cfg,
                        cmd_worktree=root,
                    )
                )

            # 3. Live parallel burst of 6 simultaneous edits to a fresh session's same node:
            #    EXACTLY 1 full "Loaded SDID context" dump; zero duplicate full dumps!
            burst_art = Path(tmp) / "art_burst"
            burst_art.mkdir(parents=True, exist_ok=True)
            barrier = threading.Barrier(len(files))

            def _burst_call(rel: str) -> str | None:
                barrier.wait(timeout=5.0)
                return evaluate_pre_edit_context_gate(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "conv-burst",
                        "artifactDirectoryPath": str(burst_art),
                        "toolCall": {"name": "edit_file", "args": {"Path": rel}},
                    },
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                )

            with ThreadPoolExecutor(max_workers=len(files)) as pool:
                burst_results = list(pool.map(_burst_call, files))

            full_dumps = [r for r in burst_results if r is not None and "Loaded SDID context" in r]
            self.assertEqual(len(full_dumps), 1, f"Expected exactly 1 full context dump, got {len(full_dumps)}")

    def test_negative_read_prewarm_fail_open_unmapped_and_parallel_read_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            art_dir = Path(tmp) / "artifacts"
            art_dir.mkdir(parents=True, exist_ok=True)
            _build_fixture_repo(
                root,
                strict_src_dirs=["src"],
                nodes=[
                    {
                        "id": "auth_core",
                        "tier": "domain",
                        "description": "Auth core",
                        "module_globs": ["src/auth/*.py"],
                        "capabilities": ["CAP-001"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    }
                ],
                caps=[{"id": "CAP-001", "owner_node": "auth_core", "title": "Auth cap"}],
            )
            for rel in ("src/auth/a.py", "src/auth/b.py", "src/auth/c.py", "src/orphan.py"):
                _write_file(root / rel, "x = 1\n")

            cfg = load_config(root)

            # 1. Reading an unmapped file is a silent no-op and NEVER unlocks [SpecUnmappedTarget] on edit
            orphan_read = evaluate_read_prewarm_context(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "conv-neg",
                    "artifactDirectoryPath": str(art_dir),
                    "toolCall": {"name": "read_file", "args": {"Path": "src/orphan.py"}},
                },
                repo_root=root,
                hook_root=root,
                config=cfg,
                cmd_worktree=root,
            )
            self.assertIsNone(orphan_read)
            orphan_edit = evaluate_pre_edit_context_gate(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "conv-neg",
                    "artifactDirectoryPath": str(art_dir),
                    "toolCall": {"name": "edit_file", "args": {"Path": "src/orphan.py"}},
                },
                repo_root=root,
                hook_root=root,
                config=cfg,
                cmd_worktree=root,
            )
            self.assertIsNotNone(orphan_edit)
            assert orphan_edit is not None
            self.assertIn("[SpecUnmappedTarget]", orphan_edit)

            # 2. Directory/search tools (grep_search) do NOT trigger read pre-warm
            grep_read = evaluate_read_prewarm_context(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "conv-neg",
                    "artifactDirectoryPath": str(art_dir),
                    "toolCall": {"name": "grep_search", "args": {"SearchPath": "src/auth/a.py"}},
                },
                repo_root=root,
                hook_root=root,
                config=cfg,
                cmd_worktree=root,
            )
            self.assertIsNone(grep_read)

            # 3. Parallel read_file calls on the same node inject additionalContext ONCE (zero duplicate context)
            par_art = Path(tmp) / "art_par_read"
            par_art.mkdir(parents=True, exist_ok=True)
            read_files = ["src/auth/a.py", "src/auth/b.py", "src/auth/c.py"]
            barrier = threading.Barrier(len(read_files))

            def _par_read(rel: str) -> dict[str, object] | None:
                barrier.wait(timeout=5.0)
                return evaluate_read_prewarm_context(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "conv-par-read",
                        "artifactDirectoryPath": str(par_art),
                        "toolCall": {"name": "read_file", "args": {"Path": rel}},
                    },
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                )

            with ThreadPoolExecutor(max_workers=len(read_files)) as pool:
                read_results = list(pool.map(_par_read, read_files))

            injected = [r for r in read_results if r is not None]
            self.assertEqual(len(injected), 1, f"Expected exactly 1 read pre-warm injection, got {len(injected)}")
            self.assertEqual(injected[0]["decision"], "allow")

            # 4. Broken spec fails OPEN on read_file (returns None, never blocks reading), while edit_file still fails CLOSED
            (root / "spec" / "capabilities" / "CAP-001.md").write_text("not valid frontmatter\n", encoding="utf-8")
            broken_art = Path(tmp) / "art_broken"
            broken_art.mkdir(parents=True, exist_ok=True)
            self.assertIsNone(
                evaluate_read_prewarm_context(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "conv-broken",
                        "artifactDirectoryPath": str(broken_art),
                        "toolCall": {"name": "read_file", "args": {"Path": "src/auth/a.py"}},
                    },
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                )
            )
            broken_edit = evaluate_pre_edit_context_gate(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "conv-broken",
                    "artifactDirectoryPath": str(broken_art),
                    "toolCall": {"name": "edit_file", "args": {"Path": "src/auth/a.py"}},
                },
                repo_root=root,
                hook_root=root,
                config=cfg,
                cmd_worktree=root,
            )
            self.assertIsNotNone(broken_edit)
            assert broken_edit is not None
            self.assertIn("[SpecPreEditContext] Spec validation failed", broken_edit)

    def test_per_node_receipt_invalidation_and_batch_cli_prewarm_dual_profile(self) -> None:
        """Issue #93: mutating spec/ leaves for Node A invalidates only Node A while keeping Node B warm."""
        profiles = [
            (
                "profile_a",
                ["src"],
                "auth_core",
                "billing_core",
                "src/auth/*.py",
                "src/billing/*.py",
                "src/shared/*.py",
                "src/auth/login.py",
                "src/auth/tokens.py",
                "src/billing/invoice.py",
                "src/billing/tax.py",
                "src/shared/bridge.py",
            ),
            (
                "profile_b",
                ["backend", "frontend"],
                "backend_auth",
                "frontend_ui",
                "backend/auth/*.py",
                "frontend/ui/*.ts",
                "backend/shared/*.py",
                "backend/auth/login.py",
                "backend/auth/tokens.py",
                "frontend/ui/panel.ts",
                "frontend/ui/chart.ts",
                "backend/shared/bridge.py",
            ),
        ]

        for (
            label,
            src_dirs,
            node_a,
            node_b,
            glob_a,
            glob_b,
            glob_shared,
            file_a1,
            file_a2,
            file_b1,
            file_b2,
            file_shared,
        ) in profiles:
            with self.subTest(profile=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "repo"
                art_dir = Path(tmp) / "artifacts"
                art_dir.mkdir(parents=True, exist_ok=True)
                _build_fixture_repo(
                    root,
                    strict_src_dirs=src_dirs,
                    nodes=[
                        {
                            "id": node_a,
                            "tier": "domain",
                            "description": "Node A",
                            "module_globs": [glob_a, glob_shared],
                            "capabilities": ["CAP-001"],
                            "depends_on": [],
                            "forbidden_deps": [],
                        },
                        {
                            "id": node_b,
                            "tier": "domain",
                            "description": "Node B",
                            "module_globs": [glob_b, glob_shared],
                            "capabilities": ["CAP-002"],
                            "depends_on": [],
                            "forbidden_deps": [],
                        },
                    ],
                    caps=[
                        {"id": "CAP-001", "owner_node": node_a, "title": "Cap A"},
                        {"id": "CAP-002", "owner_node": node_b, "title": "Cap B"},
                    ],
                )
                # Wire DEC, CONTRACT, HAZ, and schemas exclusively to CAP-001 (Node A), plus one shared schema
                _write_file(
                    root / "spec" / "schemas" / "a_only.schema.json",
                    json.dumps({"type": "object", "title": "A", "properties": {"id": {"type": "string"}}}),
                )
                _write_file(
                    root / "spec" / "schemas" / "shared.schema.json",
                    json.dumps({"type": "object", "title": "Shared", "properties": {"id": {"type": "string"}}}),
                )
                _write_file(root / "spec" / "contracts" / "CONTRACT-001-auth.md", "# Auth Contract\n\nUnit: seconds.\n")
                _write_file(
                    root / "spec" / "decisions" / "DEC-001.md",
                    (
                        "---\n"
                        "id: DEC-001\n"
                        'title: "Auth Decision"\n'
                        "status: accepted\n"
                        "capabilities: [CAP-001]\n"
                        "anti_specs: []\n"
                        "open_questions: []\n"
                        'reopen_triggers: ["Auth protocol changes"]\n'
                        "evidence_refs: [issue:1]\n"
                        "source_issues: []\n"
                        "source_prs: []\n"
                        "---\n\n"
                        "## Context & Evidence\nAuth decision context.\n\n"
                        "## Decision\nUse signed tokens.\n\n"
                        "## Anti-Specs (Do Not Rebuild)\n- Never skip verification.\n"
                    ),
                )
                _write_file(
                    root / "spec" / "hazards" / "HAZ-001.md",
                    (
                        "---\n"
                        "id: HAZ-001\n"
                        'title: "Auth Hazard"\n'
                        "severity: high\n"
                        "status: open\n"
                        'tracking_issues: ["#1"]\n'
                        f"affected_nodes: [{node_a}]\n"
                        "capabilities: [CAP-001]\n"
                        "mitigated_by_decisions: [DEC-001]\n"
                        "mitigating_contracts: [spec/contracts/CONTRACT-001-auth.md]\n"
                        "verification_tests: []\n"
                        'reopen_triggers: ["Token lifetime policy changes"]\n'
                        "---\n\n"
                        "## Hazard\nToken expiry.\n"
                    ),
                )
                # Update CAP-001 & CAP-002 frontmatter to link schemas/decisions/contracts
                _write_file(
                    root / "spec" / "capabilities" / "CAP-001.md",
                    (
                        "---\n"
                        "id: CAP-001\n"
                        'title: "Cap A"\n'
                        "status: implemented\n"
                        f"owner_node: {node_a}\n"
                        "tier: domain\n"
                        "schemas: [spec/schemas/a_only.schema.json, spec/schemas/shared.schema.json]\n"
                        "decisions: [DEC-001]\n"
                        "contracts: [spec/contracts/CONTRACT-001-auth.md]\n"
                        "source_issues: []\n"
                        "source_prs: []\n"
                        "---\n\n"
                        "## Purpose & Behavior\nCap A.\n\n"
                        "## Fail-Closed Invariants\n- Fail closed.\n\n"
                        "## Abstract Operator Affordances\n- None.\n"
                    ),
                )
                _write_file(
                    root / "spec" / "capabilities" / "CAP-002.md",
                    (
                        "---\n"
                        "id: CAP-002\n"
                        'title: "Cap B"\n'
                        "status: implemented\n"
                        f"owner_node: {node_b}\n"
                        "tier: domain\n"
                        "schemas: [spec/schemas/shared.schema.json]\n"
                        "decisions: []\n"
                        "contracts: []\n"
                        "source_issues: []\n"
                        "source_prs: []\n"
                        "---\n\n"
                        "## Purpose & Behavior\nCap B.\n\n"
                        "## Fail-Closed Invariants\n- Fail closed.\n\n"
                        "## Abstract Operator Affordances\n- None.\n"
                    ),
                )
                for rel in (file_a1, file_a2, file_b1, file_b2, file_shared):
                    _write_file(root / rel, "x = 1\n")

                cfg = load_config(root)

                def _edit(rel: str, conv: str = "conv-per-node", adir: Path | None = art_dir) -> str | None:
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

                # 1. Warm both Node A and Node B in session; verify batch --context-for tip is surfaced
                deny_a = _edit(file_a1)
                self.assertIsNotNone(deny_a)
                assert deny_a is not None
                self.assertIn("[SpecPreEditContext]", deny_a)
                self.assertIn("sdid spec --repo-root . --context-for <path1> <path2> ...", deny_a)
                deny_b = _edit(file_b1)
                self.assertIsNotNone(deny_b)
                self.assertIsNone(_edit(file_a2))
                self.assertIsNone(_edit(file_b2))
                self.assertIsNone(_edit(file_shared))

                # 2. Mutating CAP-001 (linked only to Node A) invalidates Node A & shared file,
                #    while keeping Node B warm (even AFTER Node A re-warms and rewrites receipt JSON!)
                cap_a = root / "spec" / "capabilities" / "CAP-001.md"
                cap_a.write_text(cap_a.read_text(encoding="utf-8") + "\n- Extra note.\n", encoding="utf-8")
                self.assertIsNone(_edit(file_b1))
                self.assertIsNone(_edit(file_b2))
                self.assertIsNotNone(_edit(file_shared))  # multi-owner file depends on Node A too
                self.assertIsNone(_edit(file_a1))  # re-warmed via shared edit above
                self.assertIsNone(_edit(file_b1))  # Node B STILL warm after receipt rewrite!

                # 3. Mutating DEC-001, CONTRACT-001-auth.md, HAZ-001, and a_only.schema.json (all Node A only)
                #    each invalidates Node A while leaving Node B warm
                for rel_leaf, extra in (
                    ("spec/decisions/DEC-001.md", "\nExtra rationale.\n"),
                    ("spec/contracts/CONTRACT-001-auth.md", "\nUnit: milliseconds.\n"),
                    ("spec/hazards/HAZ-001.md", "\nExtra mitigation.\n"),
                    ("spec/schemas/a_only.schema.json", " "),
                ):
                    before_fps = compute_node_spec_fingerprints(root, spec_dir="spec")
                    leaf = root / rel_leaf
                    leaf.write_text(leaf.read_text(encoding="utf-8") + extra, encoding="utf-8")
                    after_fps = compute_node_spec_fingerprints(root, spec_dir="spec")
                    self.assertNotEqual(before_fps[node_a], after_fps[node_a], f"{rel_leaf} must invalidate {node_a}")
                    self.assertEqual(before_fps[node_b], after_fps[node_b], f"{rel_leaf} must NOT invalidate {node_b}")
                    self.assertIsNone(_edit(file_b2), f"Node B unexpectedly invalidated by {rel_leaf}")
                    self.assertIsNotNone(_edit(file_a1), f"Node A failed to invalidate on {rel_leaf}")
                    self.assertIsNone(_edit(file_a2))
                    self.assertIsNone(_edit(file_b1))

                # 4. Mutating system_graph.json ONLY for Node A invalidates Node A while preserving Node B
                graph_fp = root / "spec" / "architecture" / "system_graph.json"
                graph_doc = json.loads(graph_fp.read_text(encoding="utf-8"))
                graph_doc["nodes"][0]["purpose"] = "Updated Node A purpose"
                graph_fp.write_text(json.dumps(graph_doc, indent=2), encoding="utf-8")
                self.assertIsNone(_edit(file_b1))
                self.assertIsNotNone(_edit(file_a1))
                self.assertIsNone(_edit(file_a1))
                self.assertIsNone(_edit(file_b2))

                # 5. Mutating a SHARED schema linked to BOTH nodes invalidates BOTH Node A and Node B fail-closed
                shared_schema = root / "spec" / "schemas" / "shared.schema.json"
                shared_schema.write_text(
                    json.dumps({"type": "object", "title": "Shared v2", "properties": {"id": {"type": "string"}}}),
                    encoding="utf-8",
                )
                self.assertIsNotNone(_edit(file_a1))
                self.assertIsNotNone(_edit(file_b1))

                # 6. Multi-path CLI pre-warming (`--context-for <path1> <path2>`) warms BOTH nodes in one call,
                #    and subsequent edits to Node A's contract keep Node B's CLI receipt warm!
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = spec_main(["--repo-root", str(root), "--context-for", file_a1, file_b1, "--json"])
                self.assertEqual(rc, 0)
                self.assertIsNone(_edit(file_a2, conv="conv-cli-batch", adir=None))
                self.assertIsNone(_edit(file_b2, conv="conv-cli-batch", adir=None))
                contract_a = root / "spec" / "contracts" / "CONTRACT-001-auth.md"
                contract_a.write_text(contract_a.read_text(encoding="utf-8") + "\nUnit: us.\n", encoding="utf-8")
                self.assertIsNone(_edit(file_b2, conv="conv-cli-batch", adir=None))
                self.assertIsNotNone(_edit(file_a2, conv="conv-cli-batch", adir=None))

                # 7. Corrupting frontmatter in CAP-001 fails closed across ALL nodes (including Node B)
                cap_a.write_text("---\n: invalid: yaml: [\n---\n", encoding="utf-8")
                self.assertIsNotNone(_edit(file_b1, conv="conv-per-node", adir=art_dir))

    def test_negative_per_node_digest_edge_cases_sim_coverage_contracts_symlinks_v1_upgrade_and_gap_extractor(self) -> None:
        """Issue #93 Mode B hardening: HAZ sim_coverage, governed contracts, corrupt/symlinked graph, v1->v2 upgrade, batch gap hook."""
        # 1. Batch --context-for shell extractor preserves ALL multi-path targets (prevents spec-gap telemetry under-counting)
        extracted = _extract_context_for_targets_from_command(
            "sdid spec --repo-root . --context-for src/auth/login.py src/billing/invoice.py --json"
        )
        self.assertEqual(extracted, ["src/auth/login.py", "src/billing/invoice.py"])
        extracted_rep = _extract_context_for_targets_from_command(
            "sdid spec --context-for src/a.py --context-for=src/b.py --reopen-triggers"
        )
        self.assertEqual(extracted_rep, ["src/a.py", "src/b.py"])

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
                        "module_globs": ["src/a/*.py"],
                        "capabilities": ["CAP-001"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                    {
                        "id": "node_b",
                        "tier": "domain",
                        "description": "Node B",
                        "module_globs": ["src/b/*.py"],
                        "capabilities": ["CAP-002"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                    {
                        "id": "node_c",
                        "tier": "domain",
                        "description": "Node C",
                        "module_globs": ["src/c/*.py"],
                        "capabilities": ["CAP-003"],
                        "depends_on": [],
                        "forbidden_deps": [],
                    },
                ],
                caps=[
                    {"id": "CAP-001", "owner_node": "node_a", "title": "Cap A"},
                    {"id": "CAP-002", "owner_node": "node_b", "title": "Cap B"},
                    {"id": "CAP-003", "owner_node": "node_c", "title": "Cap C"},
                ],
            )
            _write_file(
                root / "spec" / "schemas" / "gov.schema.json",
                json.dumps({"type": "object", "title": "Gov", "properties": {"id": {"type": "string"}}}),
            )
            _write_file(
                root / "spec" / "contracts" / "CONTRACT-001-gov.md",
                (
                    "---\n"
                    "id: CONTRACT-001-gov\n"
                    'title: "A to B Contract"\n'
                    "version: 1.0.0\n"
                    "status: active\n"
                    "compatibility: backward_compatible\n"
                    "producer_node: node_a\n"
                    "consumer_nodes: [node_b]\n"
                    "schemas: [spec/schemas/gov.schema.json]\n"
                    "---\n\n"
                    "## Contract\nPayload contract.\n"
                ),
            )
            _write_file(
                root / "spec" / "contracts" / "CONTRACT-002-haz.md",
                "# Hazard Mitigating Contract\n\nInitial.\n",
            )
            _write_file(
                root / "spec" / "hazards" / "HAZ-001.md",
                (
                    "---\n"
                    "id: HAZ-001\n"
                    'title: "Sim-covered Hazard"\n'
                    "severity: high\n"
                    "status: open\n"
                    'tracking_issues: ["#1"]\n'
                    "affected_nodes: [node_a]\n"
                    "capabilities: [CAP-001]\n"
                    "mitigated_by_decisions: []\n"
                    "mitigating_contracts: [spec/contracts/CONTRACT-002-haz.md]\n"
                    "verification_tests: []\n"
                    'reopen_triggers: ["Physics changes"]\n'
                    "sim_coverage:\n"
                    "  mode: hw_only_not_sim_modelable\n"
                    '  hw_gate_refs: ["issue:1"]\n'
                    "---\n\n"
                    "## Hazard\nSim-covered hazard.\n"
                ),
            )
            for rel in ("src/a/one.py", "src/b/one.py", "src/c/one.py"):
                _write_file(root / rel, "x = 1\n")

            cfg = load_config(root)

            def _edit(rel: str, conv: str = "conv-edge", adir: Path = art_dir) -> str | None:
                return evaluate_pre_edit_context_gate(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv,
                        "artifactDirectoryPath": str(adir),
                        "toolCall": {"name": "edit_file", "args": {"Path": rel}},
                    },
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                )

            # 2. HAZ-*.md with nested sim_coverage parses cleanly: mutating its mitigating contract invalidates
            #    node_a ONLY, leaving node_b and node_c warm!
            fps_before = compute_node_spec_fingerprints(root, spec_dir="spec")
            self.assertEqual(set(fps_before.keys()), {"node_a", "node_b", "node_c"})
            haz_ctr = root / "spec" / "contracts" / "CONTRACT-002-haz.md"
            haz_ctr.write_text(haz_ctr.read_text(encoding="utf-8") + "\nUpdated.\n", encoding="utf-8")
            fps_after_haz = compute_node_spec_fingerprints(root, spec_dir="spec")
            self.assertNotEqual(fps_before["node_a"], fps_after_haz["node_a"])
            self.assertEqual(fps_before["node_b"], fps_after_haz["node_b"])
            self.assertEqual(fps_before["node_c"], fps_after_haz["node_c"])

            # 3. Governed YAML CONTRACT-001 (producer=node_a, consumer=node_b) & its schema invalidate
            #    node_a + node_b while leaving unrelated node_c untouched
            gov_ctr = root / "spec" / "contracts" / "CONTRACT-001-gov.md"
            gov_ctr.write_text(gov_ctr.read_text(encoding="utf-8") + "\nField note.\n", encoding="utf-8")
            fps_after_gov = compute_node_spec_fingerprints(root, spec_dir="spec")
            self.assertNotEqual(fps_after_haz["node_a"], fps_after_gov["node_a"])
            self.assertNotEqual(fps_after_haz["node_b"], fps_after_gov["node_b"])
            self.assertEqual(fps_after_haz["node_c"], fps_after_gov["node_c"])

            gov_sch = root / "spec" / "schemas" / "gov.schema.json"
            gov_sch.write_text(
                json.dumps({"type": "object", "title": "Gov v2", "properties": {"id": {"type": "string"}}}),
                encoding="utf-8",
            )
            fps_after_sch = compute_node_spec_fingerprints(root, spec_dir="spec")
            self.assertNotEqual(fps_after_gov["node_a"], fps_after_sch["node_a"])
            self.assertNotEqual(fps_after_gov["node_b"], fps_after_sch["node_b"])
            self.assertEqual(fps_after_gov["node_c"], fps_after_sch["node_c"])

            # 4. Schema v1 receipt is accepted while valid, upgrades to v2 on subsequent node merge,
            #    and fails closed when stale
            v1_art = Path(tmp) / "v1_upgrade_art"
            v1_receipt = v1_art / "scratch" / "rule0_context_receipts.json"
            gfp = compute_spec_fingerprint(root, spec_dir="spec")
            _write_file(
                v1_receipt,
                json.dumps({"schema_version": 1, "spec_fingerprint": gfp, "paths": {}, "nodes": {"node_c": gfp}}),
            )
            self.assertIsNone(_edit("src/c/one.py", conv="conv-v1", adir=v1_art))
            self.assertIsNotNone(_edit("src/a/one.py", conv="conv-v1", adir=v1_art))
            upgraded_doc = json.loads(v1_receipt.read_text(encoding="utf-8"))
            self.assertEqual(upgraded_doc["schema_version"], 2)
            self.assertIn("node_c", upgraded_doc["nodes"])
            self.assertIn("node_a", upgraded_doc["nodes"])
            self.assertIsNone(_edit("src/c/one.py", conv="conv-v1", adir=v1_art))

            # 5. CLI batch --context-for works alongside --reopen-triggers, --include-bodies, and --session-id
            for extra_args in (
                ["--reopen-triggers"],
                ["--include-bodies", "--session-id", "sess-batch-93"],
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = spec_main(
                        ["--repo-root", str(root), "--context-for", "src/a/one.py", "src/c/one.py", *extra_args, "--json"]
                    )
                self.assertEqual(rc, 0, extra_args)

            # 6. Corrupt system_graph.json (non-dict node, duplicate node ID, NaN) fails closed (returns {})
            graph_fp = root / "spec" / "architecture" / "system_graph.json"
            orig_graph_text = graph_fp.read_text(encoding="utf-8")
            try:
                bad_dup = json.loads(orig_graph_text)
                bad_dup["nodes"].append(dict(bad_dup["nodes"][0]))
                graph_fp.write_text(json.dumps(bad_dup), encoding="utf-8")
                self.assertEqual(compute_node_spec_fingerprints(root, spec_dir="spec"), {})
                self.assertIsNotNone(_edit("src/c/one.py", conv="conv-v1", adir=v1_art))

                graph_fp.write_text('{"schema_version": "1.0", "nodes": [null]}', encoding="utf-8")
                self.assertEqual(compute_node_spec_fingerprints(root, spec_dir="spec"), {})

                graph_fp.write_text(
                    '{"schema_version": "1.0", "nodes": [{"id": "node_a", "val": NaN}]}',
                    encoding="utf-8",
                )
                self.assertEqual(compute_node_spec_fingerprints(root, spec_dir="spec"), {})
                # Read prewarm must stay fail-open (returns None, never raises ValueError)
                self.assertIsNone(
                    evaluate_read_prewarm_context(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": "conv-nan",
                            "artifactDirectoryPath": str(v1_art),
                            "toolCall": {"name": "read_file", "args": {"Path": "src/a/one.py"}},
                        },
                        repo_root=root,
                        hook_root=root,
                        config=cfg,
                        cmd_worktree=root,
                    )
                )
            finally:
                graph_fp.write_text(orig_graph_text, encoding="utf-8")

            # 7. Symlinked spec/architecture escaping repo_root fails closed (returns {})
            if os.name != "nt":
                outside_dir = Path(tmp) / "outside_arch"
                outside_dir.mkdir(parents=True, exist_ok=True)
                _write_file(outside_dir / "system_graph.json", orig_graph_text)
                sym_repo = Path(tmp) / "sym_arch_repo"
                (sym_repo / "spec").mkdir(parents=True, exist_ok=True)
                os.symlink(outside_dir, sym_repo / "spec" / "architecture")
                self.assertEqual(compute_node_spec_fingerprints(sym_repo, spec_dir="spec"), {})


if __name__ == "__main__":
    unittest.main()
