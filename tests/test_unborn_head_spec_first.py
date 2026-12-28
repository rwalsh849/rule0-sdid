"""Dual-profile regression tests for unborn-HEAD (0-commit) repos in `spec_first` mode (`#87`)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from sdid._spec_pending import (
    GIT_EMPTY_TREE_SHA,
    GIT_EMPTY_TREE_SHA256,
    is_unborn_head_worktree,
    resolve_merge_base,
)
from sdid._spec_pr_backstop import audit_spec_first_pr_backstop
from sdid.config import load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import audit_spec_first_diff


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _init_unborn_sdid_repo(
    base: Path,
    *,
    profile: str,
    object_format: str | None = None,
    name: str | None = None,
) -> Path:
    root = base / (name or f"repo_{profile}_{object_format or 'sha1'}")
    root.mkdir(parents=True)
    cmd = ["git", "-C", str(root), "init"]
    if object_format:
        cmd.append(f"--object-format={object_format}")
    subprocess.run(cmd, check=True, capture_output=True, timeout=15.0)
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)

    if profile == "profile_a":
        src_dirs = ["src"]
        node_id = "auth_core"
        module_globs = ["src/*.py"]
    else:
        src_dirs = ["backend", "frontend"]
        node_id = "backend_core"
        module_globs = ["backend/*.py", "frontend/*.ts"]

    _write(
        root / ".agents" / "rule0.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "rule0": {"scan_dirs": src_dirs, "strict_src_dirs": src_dirs},
                "spec": {
                    "workflow_mode": "spec_first",
                    "source_extensions": [".py", ".ts"],
                },
            },
            indent=2,
        ),
    )
    _write(
        root / "spec" / "architecture" / "system_graph.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": node_id,
                        "name": node_id.replace("_", " ").title(),
                        "tier": "domain",
                        "purpose": "Core domain",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": module_globs,
                    }
                ],
            },
            indent=2,
        ),
    )
    _write(
        root / "spec" / "capabilities" / "CAP-001.md",
        (
            "---\n"
            "id: CAP-001\n"
            'title: "Core Capability"\n'
            "status: active\n"
            f"owner_node: {node_id}\n"
            "tier: domain\n"
            "schemas: []\n"
            "decisions: [DEC-001]\n"
            "contracts: []\n"
            "source_issues: [1]\n"
            "source_prs: []\n"
            "---\n\n"
            "## Purpose & Behavior\nCore behavior.\n\n"
            "## Fail-Closed Invariants\n- Fail closed.\n\n"
            "## Abstract Operator Affordances\n- None.\n"
        ),
    )
    _write(
        root / "spec" / "decisions" / "DEC-001.md",
        (
            "---\n"
            "id: DEC-001\n"
            'title: "Core Decision"\n'
            "status: accepted\n"
            "evidence_refs: [issue:1]\n"
            "reopen_triggers: [If requirements change]\n"
            "anti_specs: [Never bypass checks]\n"
            "capabilities: [CAP-001]\n"
            "source_issues: [1]\n"
            "source_prs: []\n"
            "---\n\n"
            "## Context & Evidence\nInitial design.\n\n"
            "## Decision\nUse strict checks.\n\n"
            "## Anti-Specs (Do Not Rebuild)\n- Never bypass checks.\n"
        ),
    )
    return root


class TestUnbornHeadSpecFirstDiff(unittest.TestCase):
    def test_unborn_head_spec_first_stage1_passes_and_bundled_code_fails_closed_dual_profile(self) -> None:
        plugin = SdidPlugin()
        for profile in ("profile_a", "profile_b"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                root = _init_unborn_sdid_repo(Path(tmp), profile=profile)
                cfg = load_config(root)

                self.assertTrue(is_unborn_head_worktree(root))
                mb, err = resolve_merge_base(root, GIT_EMPTY_TREE_SHA)
                self.assertIsNone(err)
                self.assertEqual(mb, GIT_EMPTY_TREE_SHA)

                # 1. Greenfield Stage-1 spec-only commit (0 governed code files) passes cleanly across all diff gates
                spec_diff_files = [
                    "spec/architecture/system_graph.json",
                    "spec/capabilities/CAP-001.md",
                    "spec/decisions/DEC-001.md",
                ]
                self.assertEqual(
                    audit_spec_first_diff(root, base_ref=GIT_EMPTY_TREE_SHA, config=cfg, use_cache=False),
                    [],
                )
                self.assertEqual(
                    audit_spec_first_pr_backstop(
                        root,
                        base_ref=None,
                        resolved_base=GIT_EMPTY_TREE_SHA,
                        config=cfg,
                        use_cache=False,
                    ),
                    [],
                )
                plugin_viols = plugin.on_check_diff(
                    root,
                    cfg,
                    staged=False,
                    base_ref=None,
                    resolved_base=GIT_EMPTY_TREE_SHA,
                    diff_files=spec_diff_files,
                    diff_entries=[("A", rel) for rel in spec_diff_files],
                    use_cache=False,
                )
                self.assertEqual(plugin_viols, [])

                # 2. Bundling governed production code on unborn HEAD (before landing spec/) fails closed
                #    with [SpecFirstMissingSpec] (NOT a commit-type rev-parse crash)
                code_rel = "src/app.py" if profile == "profile_a" else "backend/app.py"
                _write(root / code_rel, "def run() -> int:\n    return 1\n")
                bundled_viols = plugin.on_check_diff(
                    root,
                    cfg,
                    staged=False,
                    base_ref=None,
                    resolved_base=GIT_EMPTY_TREE_SHA,
                    diff_files=[*spec_diff_files, code_rel],
                    diff_entries=[("A", rel) for rel in (*spec_diff_files, code_rel)],
                    use_cache=False,
                )
                joined = "\n".join(bundled_viols)
                self.assertIn("[SpecFirstMissingSpec]", joined)
                self.assertIn(code_rel, joined)
                self.assertNotIn("expected commit type", joined)
                self.assertNotIn("Cannot resolve --base-ref", joined)

    def test_unborn_head_sha256_repo_uses_sha256_empty_tree(self) -> None:
        plugin = SdidPlugin()
        with tempfile.TemporaryDirectory() as tmp:
            root = _init_unborn_sdid_repo(Path(tmp), profile="profile_a", object_format="sha256")
            cfg = load_config(root)

            mb, err = resolve_merge_base(root, GIT_EMPTY_TREE_SHA256)
            self.assertIsNone(err)
            self.assertEqual(mb, GIT_EMPTY_TREE_SHA256)

            # SHA-1 empty tree MUST fail closed on a SHA-256 repository
            bad_mb, bad_err = resolve_merge_base(root, GIT_EMPTY_TREE_SHA)
            self.assertIsNone(bad_mb)
            self.assertIsNotNone(bad_err)

            viols = plugin.on_check_diff(
                root,
                cfg,
                staged=False,
                base_ref=None,
                resolved_base=GIT_EMPTY_TREE_SHA256,
                diff_files=["spec/capabilities/CAP-001.md"],
                diff_entries=[("A", "spec/capabilities/CAP-001.md")],
                use_cache=False,
            )
            self.assertEqual(viols, [])

    def test_negative_invalid_ref_nongit_and_corrupt_head_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1. Non-git directory fails closed on empty-tree SHA
            non_git = base / "not_a_git_repo"
            non_git.mkdir()
            self.assertFalse(is_unborn_head_worktree(non_git))
            mb_ng, err_ng = resolve_merge_base(non_git, GIT_EMPTY_TREE_SHA)
            self.assertIsNone(mb_ng)
            self.assertIsNotNone(err_ng)

            # 2. Corrupt detached HEAD inside a real Git repo fails closed (never falls back)
            corrupt_det = _init_unborn_sdid_repo(base, profile="profile_a", name="corrupt_detached")
            (corrupt_det / ".git" / "HEAD").write_text(
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n",
                encoding="utf-8",
            )
            self.assertFalse(is_unborn_head_worktree(corrupt_det))
            mb_cd, err_cd = resolve_merge_base(corrupt_det, GIT_EMPTY_TREE_SHA)
            self.assertIsNone(mb_cd)
            self.assertIsNotNone(err_cd)
            cfg_cd = load_config(corrupt_det)
            viols_cd = audit_spec_first_diff(corrupt_det, base_ref=GIT_EMPTY_TREE_SHA, config=cfg_cd, use_cache=False)
            self.assertTrue(any("[SpecFirstMissingSpec]" in v for v in viols_cd), viols_cd)
            bp_cd = audit_spec_first_pr_backstop(
                corrupt_det,
                base_ref=None,
                resolved_base=GIT_EMPTY_TREE_SHA,
                config=cfg_cd,
                use_cache=False,
            )
            self.assertTrue(any("[SpecFirstMissingSpec]" in v for v in bp_cd), bp_cd)

            # 3. Corrupt branch ref pointing to missing object fails closed
            corrupt_ref = _init_unborn_sdid_repo(base, profile="profile_b", name="corrupt_ref")
            sym = subprocess.run(
                ["git", "-C", str(corrupt_ref), "symbolic-ref", "--quiet", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
                timeout=10.0,
            ).stdout.strip()
            ref_file = corrupt_ref / ".git" / sym
            ref_file.parent.mkdir(parents=True, exist_ok=True)
            ref_file.write_text("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n", encoding="utf-8")
            self.assertFalse(is_unborn_head_worktree(corrupt_ref))
            mb_cr, err_cr = resolve_merge_base(corrupt_ref, GIT_EMPTY_TREE_SHA)
            self.assertIsNone(mb_cr)
            self.assertIsNotNone(err_cr)

            # 4. Bogus branch ref on a valid unborn repo still fails closed
            valid_unborn = _init_unborn_sdid_repo(base, profile="profile_a", name="valid_unborn")
            mb_bad, err_bad = resolve_merge_base(valid_unborn, "nonexistent-branch-xyz")
            self.assertIsNone(mb_bad)
            self.assertIsNotNone(err_bad)


if __name__ == "__main__":
    unittest.main()
