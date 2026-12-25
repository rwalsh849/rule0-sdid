"""Regression tests for review-pack train-aware spec_first (#32), gitignored evidence_refs & verify parity (#33), and hill-climbing / brownfield env_provenance ratchet (#34)."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_evals import analyze_hill_climbing, analyze_stale_decisions, render_hill_climbing_markdown
from sdid._spec_review_pillars import collect_diff_name_status, compute_sdid_review_pack_pillars
from sdid.config import ConfigError, load_config
from sdid.ledger import (
    analyze_ledger_hill_climbing,
    audit_ledger_env_provenance,
    build_env_provenance,
    main as ledger_main,
    render_ledger_hill_climbing_markdown,
    verify_ledger_file,
)
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import compile_index, main as spec_main, validate_spec
from sdid.split_audit import (
    audit_hard_negative_mining,
    audit_splits,
    main as split_audit_main,
    verify_hard_negative_audit_block,
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "ci-test@example.com")
    _git(repo, "config", "user.name", "CI Test")


def _commit_all(repo: Path, msg: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _write_minimal_spec_repo(
    repo: Path,
    *,
    workflow_mode: str = "spec_first",
    with_cap: bool = True,
    with_dec: bool = True,
    dec_evidence_refs: list[str] | None = None,
    ledger_paths: list[str] | None = None,
    compile_spec: bool = True,
) -> None:
    (repo / ".agents").mkdir(parents=True, exist_ok=True)
    cfg_doc: dict[str, object] = {
        "schema_version": "1.0",
        "repo_name": "sample_repo",
        "rule0": {
            "scan_dirs": ["src"],
            "strict_src_dirs": ["src"],
        },
        "spec": {
            "spec_dir": "spec",
            "workflow_mode": workflow_mode,
            "enforce_module_coverage": True,
            **({"ledger_paths": ledger_paths} if ledger_paths else {}),
        },
    }
    (repo / ".agents" / "sdid.json").write_text(json.dumps(cfg_doc, indent=2) + "\n", encoding="utf-8")

    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "core.py").write_text("DEFAULT_LIMIT = 10\n\ndef run_core() -> int:\n    return DEFAULT_LIMIT\n", encoding="utf-8")
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "tests" / "test_core.py").write_text("def test_ok() -> None:\n    assert 1 == 1\n", encoding="utf-8")

    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (repo / "spec" / sub).mkdir(parents=True, exist_ok=True)

    caps_list = ["CAP-001"] if with_cap else []
    (repo / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core_node",
                        "name": "Core Node",
                        "tier": "core",
                        "purpose": "Core business logic.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": caps_list,
                        "module_globs": ["src/*.py"],
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    if with_cap:
        decs_yaml = "[DEC-001]" if with_dec else "[]"
        (repo / "spec" / "capabilities" / "CAP-001.md").write_text(
            "---\n"
            "id: CAP-001\n"
            "title: Core Capability\n"
            "status: implemented\n"
            "owner_node: core_node\n"
            "tier: core\n"
            "schemas: []\n"
            f"decisions: {decs_yaml}\n"
            "contracts: []\n"
            "source_issues: []\n"
            "source_prs: []\n"
            "verification_tests:\n"
            "  - tests/test_core.py::test_ok\n"
            "---\n\n"
            "## Purpose & Behavior\n"
            "Provides `run_core` and `DEFAULT_LIMIT`.\n\n"
            "## Fail-Closed Invariants\n"
            "- Rejects invalid input.\n\n"
            "## Abstract Operator Affordances\n"
            "- Runs core logic.\n",
            encoding="utf-8",
        )

    if with_dec:
        refs = dec_evidence_refs if dec_evidence_refs is not None else ["test:tests/test_core.py"]
        refs_yaml = "\n".join(f"  - {r}" for r in refs)
        (repo / "spec" / "decisions" / "DEC-001.md").write_text(
            "---\n"
            "id: DEC-001\n"
            "title: Core Design Decision\n"
            "status: accepted\n"
            "evidence_refs:\n"
            f"{refs_yaml}\n"
            "reopen_triggers:\n"
            "  - Scale exceeds 100x baseline\n"
            "anti_specs:\n"
            "  - Never bypass validation\n"
            "capabilities: [CAP-001]\n"
            "source_issues: []\n"
            "source_prs: []\n"
            "---\n\n"
            "## Context & Evidence\n"
            "Verified by tests.\n\n"
            "## Decision\n"
            "Use core implementation.\n\n"
            "## Anti-Specs (Do Not Rebuild)\n"
            "- Never bypass validation.\n",
            encoding="utf-8",
        )

    if compile_spec:
        comp = compile_index(repo, config=load_config(repo))
        if not comp["ok"]:
            raise AssertionError(f"compile_index failed in fixture: {comp['errors']}")


class TestSdidCiAndHillClimbing(unittest.TestCase):
    # ------------------------------------------------------------------
    # Issue #32: missing collect_diff_name_status / is_under_any_dir_prefix
    # ------------------------------------------------------------------

    def test_train_aware_spec_first_passes_when_merge1_lands_spec_and_merge2_lands_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _write_minimal_spec_repo(repo, workflow_mode="spec_first", with_cap=True, with_dec=True)
            base_sha = _commit_all(repo, "chore: initial main with core_node")

            # Create train branch with two --no-ff merges:
            # Merge 1 adds a new node + CAP-002 spec only (spec-first).
            # Merge 2 adds the implementation module for that new node.
            _git(repo, "checkout", "-b", "integrate/train")

            _git(repo, "checkout", "-b", "spec/worker-cap")
            graph_p = repo / "spec" / "architecture" / "system_graph.json"
            graph_doc = json.loads(graph_p.read_text(encoding="utf-8"))
            graph_doc["nodes"].append(
                {
                    "id": "worker_node",
                    "name": "Worker Node",
                    "tier": "domain",
                    "purpose": "Background worker.",
                    "depends_on": ["core_node"],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-002"],
                    "module_globs": ["src/worker/*.py"],
                }
            )
            graph_p.write_text(json.dumps(graph_doc, indent=2) + "\n", encoding="utf-8")
            (repo / "spec" / "capabilities" / "CAP-002.md").write_text(
                "---\n"
                "id: CAP-002\n"
                "title: Worker Capability\n"
                "status: draft\n"
                "owner_node: worker_node\n"
                "tier: domain\n"
                "schemas: []\n"
                "decisions: []\n"
                "contracts: []\n"
                "source_issues: []\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\n"
                "Runs `execute_job` in `src/worker/runner.py`.\n\n"
                "## Fail-Closed Invariants\n"
                "- Rejects empty job IDs.\n\n"
                "## Abstract Operator Affordances\n"
                "- Dispatches jobs.\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(repo, config=load_config(repo))["ok"])
            _commit_all(repo, "spec: add worker_node and CAP-002")

            _git(repo, "checkout", "integrate/train")
            _git(repo, "merge", "--no-ff", "spec/worker-cap", "-m", "Merge spec/worker-cap")

            _git(repo, "checkout", "-b", "feat/worker-impl")
            (repo / "src" / "worker").mkdir(parents=True, exist_ok=True)
            (repo / "src" / "worker" / "__init__.py").write_text("", encoding="utf-8")
            (repo / "src" / "worker" / "runner.py").write_text(
                "def execute_job(job_id: str) -> str:\n    return job_id\n",
                encoding="utf-8",
            )
            _commit_all(repo, "feat: implement src/worker/runner.py")

            _git(repo, "checkout", "integrate/train")
            _git(repo, "merge", "--no-ff", "feat/worker-impl", "-m", "Merge feat/worker-impl")
            head_sha = _git(repo, "rev-parse", "HEAD")

            diff_entries = collect_diff_name_status(repo, base_sha, head_sha)
            res = compute_sdid_review_pack_pillars(
                repo,
                load_config(repo),
                {
                    "eff_base_ref": "main",
                    "merge_base_sha": base_sha,
                    "git_head_sha": head_sha,
                    "diff_entries": diff_entries,
                    "spec_dir_override": None,
                    "hazards_dir_override": None,
                    "no_spec_change_manifest": None,
                },
            )
            design = res["pillar_design"]
            spec_first_errs = [v for v in design["violations"] if "[SpecFirstMissingSpec]" in v]
            self.assertEqual(spec_first_errs, [], design["violations"])

    def test_train_aware_spec_first_fails_closed_on_unspecd_merge_step(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _write_minimal_spec_repo(repo, workflow_mode="spec_first", with_cap=True, with_dec=True)
            base_sha = _commit_all(repo, "chore: initial main")

            _git(repo, "checkout", "-b", "integrate/train")
            # Merge 1 lands BOTH new CAP-002 AND implementation code in the same step (spec_first violation).
            _git(repo, "checkout", "-b", "feat/unspecd-same-step")
            graph_p = repo / "spec" / "architecture" / "system_graph.json"
            graph_doc = json.loads(graph_p.read_text(encoding="utf-8"))
            graph_doc["nodes"].append(
                {
                    "id": "rogue_node",
                    "name": "Rogue Node",
                    "tier": "domain",
                    "purpose": "Added together with code.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-002"],
                    "module_globs": ["src/rogue/*.py"],
                }
            )
            graph_p.write_text(json.dumps(graph_doc, indent=2) + "\n", encoding="utf-8")
            (repo / "spec" / "capabilities" / "CAP-002.md").write_text(
                "---\n"
                "id: CAP-002\n"
                "title: Rogue Capability\n"
                "status: implemented\n"
                "owner_node: rogue_node\n"
                "tier: domain\n"
                "schemas: []\n"
                "decisions: []\n"
                "contracts: []\n"
                "source_issues: []\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\n"
                "Provides `rogue_fn`.\n\n"
                "## Fail-Closed Invariants\n"
                "- None.\n\n"
                "## Abstract Operator Affordances\n"
                "- None.\n",
                encoding="utf-8",
            )
            (repo / "src" / "rogue").mkdir(parents=True, exist_ok=True)
            (repo / "src" / "rogue" / "mod.py").write_text("def rogue_fn() -> int:\n    return 1\n", encoding="utf-8")
            self.assertTrue(compile_index(repo, config=load_config(repo))["ok"])
            _commit_all(repo, "feat: land spec and code together")

            _git(repo, "checkout", "integrate/train")
            _git(repo, "merge", "--no-ff", "feat/unspecd-same-step", "-m", "Merge feat/unspecd-same-step")
            head_sha = _git(repo, "rev-parse", "HEAD")

            diff_entries = collect_diff_name_status(repo, base_sha, head_sha)
            res = compute_sdid_review_pack_pillars(
                repo,
                load_config(repo),
                {
                    "eff_base_ref": "main",
                    "merge_base_sha": base_sha,
                    "git_head_sha": head_sha,
                    "diff_entries": diff_entries,
                    "spec_dir_override": None,
                    "hazards_dir_override": None,
                    "no_spec_change_manifest": None,
                },
            )
            design = res["pillar_design"]
            self.assertFalse(design["ok"])
            self.assertTrue(
                any("[SpecFirstMissingSpec]" in v for v in design["violations"]),
                design["violations"],
            )

    # ------------------------------------------------------------------
    # Issue #33: gitignored evidence_refs + on_verify vs on_review_pack parity
    # ------------------------------------------------------------------

    def test_gitignored_untracked_evidence_ref_fails_closed_while_tracked_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / ".gitignore").write_text("local_artifacts/\n", encoding="utf-8")
            (repo / "local_artifacts").mkdir()
            (repo / "local_artifacts" / "report.json").write_text('{"ok": true}\n', encoding="utf-8")
            _write_minimal_spec_repo(
                repo,
                workflow_mode="iterative",
                dec_evidence_refs=["doc:local_artifacts/report.json", "test:tests/test_core.py"],
                compile_spec=False,
            )
            _commit_all(repo, "chore: commit spec with gitignored doc ref")

            # Must fail closed because local_artifacts/report.json is gitignored & untracked.
            res_bad = validate_spec(repo, config=load_config(repo))
            self.assertFalse(res_bad["ok"])
            self.assertTrue(
                any("gitignored untracked path" in e and "local_artifacts/report.json" in e for e in res_bad["errors"]),
                res_bad["errors"],
            )

            # Force-tracking the file makes it available in clean CI checkouts -> passes.
            _git(repo, "add", "-f", "local_artifacts/report.json")
            res_forced = validate_spec(repo, config=load_config(repo))
            self.assertTrue(res_forced["ok"], res_forced["errors"])

    def test_on_verify_and_on_review_pack_agree_on_spec_api_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _write_minimal_spec_repo(repo, workflow_mode="spec_first")
            base_sha = _commit_all(repo, "chore: initial main")

            # Feature branch modifies top-level UPPER_SNAKE constant without touching spec/
            _git(repo, "checkout", "-b", "feat/const-change")
            (repo / "src" / "core.py").write_text(
                "DEFAULT_LIMIT = 25\n\ndef run_core() -> int:\n    return DEFAULT_LIMIT\n",
                encoding="utf-8",
            )
            head_sha = _commit_all(repo, "feat: bump DEFAULT_LIMIT without spec update")

            cfg = load_config(repo)
            plugin = SdidPlugin()
            verify_res = plugin.on_verify(repo, cfg, staged=False, base_ref="main", use_cache=False)
            assert verify_res is not None
            self.assertFalse(verify_res["ok"])
            self.assertIn("check_api_drift", verify_res["checks_run"])
            self.assertTrue(any("[SpecApiDrift]" in v for v in verify_res["violations"]), verify_res["violations"])

            diff_entries = collect_diff_name_status(repo, base_sha, head_sha)
            pack_res = plugin.on_review_pack(
                repo,
                cfg,
                {
                    "eff_base_ref": "main",
                    "merge_base_sha": base_sha,
                    "git_head_sha": head_sha,
                    "diff_entries": diff_entries,
                    "spec_dir_override": None,
                    "hazards_dir_override": None,
                    "no_spec_change_manifest": None,
                },
            )
            assert pack_res is not None
            self.assertFalse(pack_res["pillar_design"]["api_drift"]["ok"])
            self.assertEqual(
                any("[SpecApiDrift]" in v for v in verify_res["violations"]),
                any("[SpecApiDrift]" in v for v in pack_res["pillar_design"]["api_drift"]["violations"]),
            )

            # Updating CAP-001.md + recompiling index clears both on_verify and on_review_pack.
            cap_p = repo / "spec" / "capabilities" / "CAP-001.md"
            cap_p.write_text(
                cap_p.read_text(encoding="utf-8") + "\n- Updated `DEFAULT_LIMIT` to 25.\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(repo, config=cfg)["ok"])
            head_sha2 = _commit_all(repo, "docs(spec): update CAP-001 for DEFAULT_LIMIT=25")

            verify_ok = plugin.on_verify(repo, cfg, staged=False, base_ref="main", use_cache=False)
            assert verify_ok is not None
            self.assertTrue(verify_ok["ok"], verify_ok["violations"])
            pack_ok = plugin.on_review_pack(
                repo,
                cfg,
                {
                    "eff_base_ref": "main",
                    "merge_base_sha": base_sha,
                    "git_head_sha": head_sha2,
                    "diff_entries": collect_diff_name_status(repo, base_sha, head_sha2),
                    "spec_dir_override": None,
                    "hazards_dir_override": None,
                    "no_spec_change_manifest": None,
                },
            )
            assert pack_ok is not None
            self.assertTrue(pack_ok["pillar_design"]["api_drift"]["ok"], pack_ok["pillar_design"]["api_drift"])

            # Citing an already-accepted DEC-001 via Spec-Ref MUST NOT waive [SpecApiDrift]
            _git(repo, "checkout", "-b", "feat/accepted-ref-bypass", "main")
            (repo / "src" / "core.py").write_text(
                "DEFAULT_LIMIT = 99\n\ndef run_core() -> int:\n    return DEFAULT_LIMIT\n",
                encoding="utf-8",
            )
            _commit_all(repo, "feat: bump DEFAULT_LIMIT\n\nSpec-Ref: DEC-001")
            verify_bypass = plugin.on_verify(repo, cfg, staged=False, base_ref="main", use_cache=False)
            assert verify_bypass is not None
            self.assertFalse(verify_bypass["ok"])
            self.assertTrue(any("[SpecApiDrift]" in v for v in verify_bypass["violations"]), verify_bypass["violations"])

            # Stage-2 spec_first commit citing an active Stage-1 provisional DEC-002 on the touched node passes
            _git(repo, "checkout", "-b", "spec/stage1-provisional", "main")
            (repo / "spec" / "capabilities" / "CAP-001.md").write_text(
                (repo / "spec" / "capabilities" / "CAP-001.md")
                .read_text(encoding="utf-8")
                .replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]"),
                encoding="utf-8",
            )
            (repo / "spec" / "decisions" / "DEC-002.md").write_text(
                "---\n"
                "id: DEC-002\n"
                "title: Provisional Stage-1 Spec\n"
                "status: provisional\n"
                "evidence_refs: [test:tests/test_core.py]\n"
                "reopen_triggers: ['Scale shifts']\n"
                "anti_specs: ['Never skip checks']\n"
                "capabilities: [CAP-001]\n"
                "source_issues: []\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nStage 1.\n\n"
                "## Decision\nAuthorize Stage 2.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNever skip checks.\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(repo, config=cfg)["ok"])
            stage1_sha = _commit_all(repo, "docs(spec): stage-1 provisional DEC-002")
            _git(repo, "checkout", "-b", "feat/stage2-impl", stage1_sha)
            (repo / "src" / "helper.py").write_text("def stage2_helper() -> int:\n    return 2\n", encoding="utf-8")
            _commit_all(repo, "feat: implement DEC-002\n\nSpec-Ref: DEC-002")
            verify_s2 = plugin.on_verify(repo, cfg, staged=False, base_ref=stage1_sha, use_cache=False)
            assert verify_s2 is not None
            self.assertTrue(verify_s2["ok"], verify_s2["violations"])

    # ------------------------------------------------------------------
    # Issue #34: brownfield env_provenance ratchet + suite/champion + --hill-climb
    # ------------------------------------------------------------------

    def test_env_provenance_and_dirty_tree_brownfield_ratchet_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".agents").mkdir()
            (repo / "experiments").mkdir()
            (repo / "src").mkdir()
            (repo / "src" / "model.py").write_text("X = 1\n", encoding="utf-8")

            valid_prov = build_env_provenance(
                repo_root=repo,
                env_world_watch_paths=["src/model.py"],
                engine_version="1.0.0",
                scenario_manifest={"seed": 42},
                capabilities_snapshot={"mode": "v1"},
                artifacts_sha256={"weights.bin": "a" * 64},
                git_head_sha="b" * 40,
                git_dirty=False,
                runtime_code_sha256="c" * 64,
            )
            tampered_prov = dict(valid_prov)
            tampered_prov["provenance_sha256"] = "0" * 64

            ledger_p = repo / "experiments" / "ledger.jsonl"
            rows = [
                {
                    "run_id": "legacy_prom_01",
                    "status": "promoted",
                    "suite": "bench_a",
                    "phase": "ml_train",
                    "git_tree_dirty": True,
                    "metrics": {"f1": 0.80},
                },
                {
                    "run_id": "exempt_bench_01",
                    "status": "promoted",
                    "suite": "bench_sys",
                    "phase": "latency_sweep",
                    "run_kind": "system_bench",
                    "git_tree_dirty": False,
                    "metrics": {"p95_ms": 12.0},
                },
                {
                    "run_id": "new_clean_prom_02",
                    "status": "promoted",
                    "suite": "bench_a",
                    "phase": "ml_train",
                    "git_tree_dirty": False,
                    "env_provenance": valid_prov,
                    "metrics": {"f1": 0.85},
                },
            ]
            ledger_p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            # Without grandfathering -> fails on legacy_prom_01 & exempt_bench_01
            viols_strict = audit_ledger_env_provenance(
                ledger_p,
                require_env_provenance_for_promoted=True,
                forbid_dirty_tree_for_promoted=True,
            )
            self.assertTrue(any("[LedgerEnvProvenanceMissing]" in v and "legacy_prom_01" in v for v in viols_strict))
            self.assertTrue(any("[LedgerDirtyTreePromoted]" in v and "legacy_prom_01" in v for v in viols_strict))

            # With brownfield grandfathering + exempt_run_kinds -> passes 0 violations
            viols_ratcheted = audit_ledger_env_provenance(
                ledger_p,
                require_env_provenance_for_promoted=True,
                forbid_dirty_tree_for_promoted=True,
                legacy_run_ids=["legacy_prom_01"],
                dirty_tree_legacy_run_ids=["legacy_prom_01"],
                exempt_run_kinds=["system_bench"],
            )
            self.assertEqual(viols_ratcheted, [])

            # Overlapping required/exempt filters must fail closed
            with self.assertRaises(ValueError):
                audit_ledger_env_provenance(
                    ledger_p,
                    require_env_provenance_for_promoted=True,
                    required_phases=["ml_train"],
                    exempt_phases=["ml_train"],
                )

            # Config disjointness check must fail closed
            (repo / ".agents" / "sdid.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "ledger": {
                            "require_env_provenance_for_promoted": True,
                            "env_provenance_required_run_kinds": ["ml_eval"],
                            "env_provenance_exempt_run_kinds": ["ml_eval"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(repo)

            # Valid config passes SdidPlugin.on_check()
            (repo / ".agents" / "sdid.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "ledger": {
                            "require_env_provenance_for_promoted": True,
                            "forbid_dirty_tree_for_promoted": True,
                            "env_provenance_legacy_run_ids": ["legacy_prom_01"],
                            "forbid_dirty_tree_legacy_run_ids": ["legacy_prom_01"],
                            "env_provenance_exempt_run_kinds": ["system_bench"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(repo)
            self.assertEqual(SdidPlugin().on_check(repo, cfg, use_cache=False), [])

            # Tampered env_provenance on a GRANDFATHERED legacy run MUST STILL FAIL CLOSED!
            rows[0]["env_provenance"] = tampered_prov
            ledger_p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            tamper_viols = verify_ledger_file(
                ledger_p,
                require_env_provenance_for_promoted=True,
                forbid_dirty_tree_for_promoted=True,
                legacy_run_ids=["legacy_prom_01"],
                dirty_tree_legacy_run_ids=["legacy_prom_01"],
                exempt_run_kinds=["system_bench"],
            )
            self.assertFalse(tamper_viols["ok"])
            self.assertTrue(
                any("provenance_sha256" in issue or "EnvProvenance" in issue for issue in tamper_viols["issues"]),
                tamper_viols["issues"],
            )

    def test_suite_champion_ledger_resolution_and_best_so_far_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_minimal_spec_repo(
                repo,
                workflow_mode="iterative",
                ledger_paths=["data/eval/*/experiment_ledger.jsonl"],
            )
            (repo / "spec" / "evals").mkdir(parents=True, exist_ok=True)
            (repo / "spec" / "evals" / "EVAL-RETRIEVAL-01.md").write_text(
                "---\n"
                "id: EVAL-RETRIEVAL-01\n"
                "title: Retrieval Evaluator\n"
                "eval_suite: retrieval_suite\n"
                "eval_kind: ml_dataset\n"
                "grounding: offline_real_data\n"
                "requires_split_audit: false\n"
                "valid_for: ['offline ranking']\n"
                "invalid_for: ['synthetic tests']\n"
                "measures_metrics: [nested.recall, latency_ms]\n"
                "watch_paths: [src/core.py]\n"
                "anti_specs: ['Never leak labels']\n"
                "decisions: [DEC-001]\n"
                "---\n\n"
                "## Protocol & Grounding\nReal cohort.\n\n"
                "## Anti-Specs (How Not to Measure)\nNo leakage.\n",
                encoding="utf-8",
            )
            # Ledger uses canonical "suite" key (NOT "eval_suite") + nested metrics + trailing rejected_dead_end
            ldir = repo / "data" / "eval" / "retrieval"
            ldir.mkdir(parents=True, exist_ok=True)
            (ldir / "experiment_ledger.jsonl").write_text(
                "\n".join(
                    json.dumps(r)
                    for r in [
                        {
                            "run_id": "run_champ_01",
                            "suite": "retrieval_suite",
                            "status": "promoted",
                            "metrics": {"nested": {"recall": 0.90}, "latency_ms": 4.0},
                        },
                        {
                            "run_id": "run_dead_end_02",
                            "suite": "retrieval_suite",
                            "status": "rejected_dead_end",
                            "metrics": {"nested": {"recall": 0.20}, "latency_ms": 50.0},
                        },
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # 1) Valid best_so_far pointing at run_champ_01 -> trailing rejected_dead_end must NOT clobber it!
            dec_p = repo / "spec" / "decisions" / "DEC-001.md"
            dec_p.write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Retrieval Decision\n"
                "status: accepted\n"
                "evidence_refs: [run:run_champ_01, test:tests/test_core.py]\n"
                "reopen_triggers: ['Recall drops below 0.85']\n"
                "anti_specs: ['Never leak labels']\n"
                "capabilities: [CAP-001]\n"
                "source_issues: []\n"
                "source_prs: []\n"
                "resolution_mode: metric_then_human\n"
                "eval_ref: EVAL-RETRIEVAL-01\n"
                "objective: maximize:nested.recall\n"
                "project_goals:\n"
                "  - nested.recall >= 0.85\n"
                "  - latency_ms <= 10.0\n"
                "best_so_far:\n"
                "  run_id: run_champ_01\n"
                "  status: meets_goal\n"
                "---\n\n"
                "## Context & Evidence\nVerified.\n\n"
                "## Decision\nPromote champion.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNever leak labels.\n",
                encoding="utf-8",
            )
            cfg = load_config(repo)
            val_ok = validate_spec(repo, verify_ledger=True, config=cfg)
            self.assertTrue(val_ok["ok"], val_ok["errors"])
            stale = analyze_stale_decisions(repo, val_ok, cfg)
            self.assertEqual(stale["counts"]["below_goal"], 0, stale)
            self.assertEqual(stale["counts"]["resolved"], 1, stale)

            # 2) best_so_far.run_id missing from ledger with status=meets_goal -> fails closed under verify_ledger=True
            dec_p.write_text(dec_p.read_text(encoding="utf-8").replace("run_id: run_champ_01", "run_id: run_missing_99"), encoding="utf-8")
            val_missing = validate_spec(repo, verify_ledger=True, config=cfg)
            self.assertFalse(val_missing["ok"])
            self.assertTrue(
                any("best_so_far.run_id 'run_missing_99' not found in ledger" in e for e in val_missing["errors"]),
                val_missing["errors"],
            )

            # 3) best_so_far.status='meets_goal' citing rejected_dead_end -> fails closed
            dec_p.write_text(dec_p.read_text(encoding="utf-8").replace("run_id: run_missing_99", "run_id: run_dead_end_02"), encoding="utf-8")
            val_dead = validate_spec(repo, verify_ledger=True, config=cfg)
            self.assertFalse(val_dead["ok"])
            self.assertTrue(
                any("cites a rejected_dead_end ledger run" in e for e in val_dead["errors"]),
                val_dead["errors"],
            )

            # 4) status='unverified' placeholder run_id is explicitly permitted before first physical run
            dec_p.write_text(
                dec_p.read_text(encoding="utf-8")
                .replace("run_id: run_dead_end_02", "run_id: none_pending_run")
                .replace("status: meets_goal", "status: unverified"),
                encoding="utf-8",
            )
            val_unv = validate_spec(repo, verify_ledger=True, config=cfg)
            self.assertTrue(val_unv["ok"], val_unv["errors"])

    def test_spec_hill_climb_ready_to_promote_env_drift_split_audit_and_capacity_wall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_minimal_spec_repo(repo, workflow_mode="iterative", ledger_paths=["experiments/ledger.jsonl"])
            (repo / "spec" / "evals").mkdir(parents=True, exist_ok=True)
            (repo / "spec" / "evals" / "EVAL-DET-01.md").write_text(
                "---\n"
                "id: EVAL-DET-01\n"
                "title: Detector Evaluator\n"
                "eval_suite: det_suite\n"
                "eval_kind: ml_dataset\n"
                "grounding: offline_real_data\n"
                "requires_split_audit: true\n"
                "valid_for: ['unseen holdout']\n"
                "invalid_for: ['synthetic']\n"
                "measures_metrics: [recall, fpr]\n"
                "watch_paths: [src/core.py]\n"
                "anti_specs: ['Never tune on holdout']\n"
                "decisions: [DEC-001]\n"
                "---\n\n"
                "## Protocol & Grounding\nUnseen holdout.\n\n"
                "## Anti-Specs (How Not to Measure)\nNo tuning on holdout.\n",
                encoding="utf-8",
            )
            (repo / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Detector Hill Climb\n"
                "status: provisional\n"
                "evidence_refs: [run:run_base, test:tests/test_core.py]\n"
                "reopen_triggers: ['Recall below 0.80']\n"
                "anti_specs: ['Never tune on holdout']\n"
                "capabilities: [CAP-001]\n"
                "source_issues: []\n"
                "source_prs: []\n"
                "resolution_mode: metric_then_human\n"
                "eval_ref: EVAL-DET-01\n"
                "objective: maximize:recall\n"
                "tie_breaker: minimize:fpr\n"
                "min_margin: 0.02\n"
                "project_goals:\n"
                "  - recall >= 0.80\n"
                "  - fpr <= 0.05\n"
                "best_so_far:\n"
                "  run_id: run_base\n"
                "  status: below_goal\n"
                "---\n\n"
                "## Context & Evidence\nInitial baseline.\n\n"
                "## Decision\nClimb recall while holding FPR.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNever tune on holdout.\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(repo, config=load_config(repo))["ok"])

            prov_world_a = build_env_provenance(
                repo_root=repo,
                env_world_watch_paths=["src/core.py"],
                engine_version="1.0",
                scenario_manifest={"split": "v1"},
                capabilities_snapshot={"k": 1},
                artifacts_sha256={"m.onnx": "1" * 64},
                git_head_sha="a" * 40,
                git_dirty=False,
                runtime_code_sha256="2" * 64,
            )
            prov_world_b = build_env_provenance(
                repo_root=repo,
                env_world_watch_paths=["src/core.py"],
                engine_version="2.0",
                scenario_manifest={"split": "v2"},
                capabilities_snapshot={"k": 1},
                artifacts_sha256={"m.onnx": "1" * 64},
                git_head_sha="a" * 40,
                git_dirty=False,
                runtime_code_sha256="2" * 64,
            )
            good_sa = audit_splits(
                [{"group": "g1", "content_hash": "a" * 64}, {"group": "g2", "content_hash": "b" * 64}],
                [{"group": "g3", "content_hash": "c" * 64}, {"group": "g4", "content_hash": "d" * 64}],
            )

            (repo / "experiments").mkdir(parents=True, exist_ok=True)
            ledger_rows = [
                {
                    "run_id": "run_base",
                    "suite": "det_suite",
                    "status": "baseline",
                    "split_audit": good_sa,
                    "env_provenance": prov_world_a,
                    "metrics": {"recall": 0.78, "fpr": 0.04},
                },
                # Blocked: passes goals and margin, but lacks split_audit
                {
                    "run_id": "cand_no_split_audit",
                    "suite": "det_suite",
                    "status": "ablation",
                    "env_provenance": prov_world_a,
                    "metrics": {"recall": 0.85, "fpr": 0.03},
                },
                # Blocked: passes goals and split_audit, but env_world_sha256 drifted
                {
                    "run_id": "cand_env_drift",
                    "suite": "det_suite",
                    "status": "ablation",
                    "split_audit": good_sa,
                    "env_provenance": prov_world_b,
                    "metrics": {"recall": 0.86, "fpr": 0.03},
                },
                # Ready to promote: passes goals, margin (+0.04 >= 0.02), split_audit, and world match
                {
                    "run_id": "cand_ready",
                    "suite": "det_suite",
                    "status": "pareto_tradeoff",
                    "split_audit": good_sa,
                    "env_provenance": prov_world_a,
                    "metrics": {"recall": 0.82, "fpr": 0.03},
                },
                # 3 trailing rejected_dead_end runs to trigger capacity_wall_warning at threshold=3
                {"run_id": "dead_1", "suite": "det_suite", "status": "rejected_dead_end", "metrics": {"recall": 0.70, "fpr": 0.09}},
                {"run_id": "dead_2", "suite": "det_suite", "status": "rejected_dead_end", "metrics": {"recall": 0.71, "fpr": 0.08}},
                {"run_id": "dead_3", "suite": "det_suite", "status": "rejected_dead_end", "metrics": {"recall": 0.72, "fpr": 0.08}},
            ]
            (repo / "experiments" / "ledger.jsonl").write_text(
                "\n".join(json.dumps(r) for r in ledger_rows) + "\n", encoding="utf-8"
            )

            cfg = load_config(repo)
            val = validate_spec(repo, verify_ledger=True, config=cfg)
            self.assertTrue(val["ok"], val["errors"])

            hc = analyze_hill_climbing(repo, val, cfg, stagnation_threshold=3, fail_on_goal_gap=True)
            self.assertFalse(hc["ok"])
            self.assertEqual(hc["counts"]["total_tracks"], 1)
            self.assertEqual(hc["counts"]["below_goal"], 1)
            self.assertEqual(hc["counts"]["ready_to_promote"], 1)
            self.assertEqual(hc["counts"]["capacity_wall_warnings"], 1)
            self.assertEqual(hc["counts"]["env_drift_candidates"], 1)

            tr = hc["tracks"][0]
            self.assertEqual([c["run_id"] for c in tr["ready_to_promote_candidates"]], ["cand_ready"])
            blocked_map = {b["run_id"]: b["block_reasons"] for b in tr["blocked_candidates"]}
            self.assertEqual(blocked_map["cand_no_split_audit"], ["missing_or_invalid_split_audit"])
            self.assertEqual(blocked_map["cand_env_drift"], ["env_drift"])
            self.assertTrue(tr["capacity_wall_warning"])
            md = render_hill_climbing_markdown(hc)
            self.assertIn("READY_TO_PROMOTE=[cand_ready]", md)
            self.assertIn("CAPACITY_WALL", md)

            # CLI --hill-climb --fail-on-goal-gap --json exits 1
            buf_out = io.StringIO()
            with redirect_stdout(buf_out):
                rc = spec_main(["--repo-root", str(repo), "--hill-climb", "--stagnation-threshold", "3", "--fail-on-goal-gap", "--json"])
            self.assertEqual(rc, 1)
            cli_payload = json.loads(buf_out.getvalue())
            self.assertFalse(cli_payload["ok"])
            self.assertEqual(cli_payload["hill_climb"]["counts"]["ready_to_promote"], 1)

            # SdidPlugin.on_advise() surfaces ready-to-promote advisory (and capacity wall at >= 5)
            advs = SdidPlugin().on_advise(repo, cfg)
            adv_ids = {a["id"] for a in advs}
            self.assertIn("sdid_hill_climb_ready_to_promote", adv_ids)

    def test_ledger_hill_climb_standalone_for_classic_and_monolithic_ledgers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / "ledger.jsonl"
            rows = [
                {"run_id": "cal_01", "suite": "calibration", "status": "baseline", "metrics": {"rmse": 1.70, "closure_mae": 0.05}},
                {"run_id": "cal_02", "suite": "calibration", "status": "promoted", "metrics": {"rmse": 1.25, "closure_mae": 0.01}},
                {"run_id": "cal_03", "suite": "calibration", "status": "ablation", "metrics": {"rmse": 1.18, "closure_mae": 0.02}},
                {"run_id": "p_dead_1", "phase": "phase_x", "status": "rejected_dead_end", "metrics": {"rmse": 2.1, "closure_mae": 0.03}},
                {"run_id": "p_dead_2", "phase": "phase_x", "status": "rejected_dead_end", "metrics": {"rmse": 2.2, "closure_mae": 0.03}},
                {"run_id": "p_dead_3", "phase": "phase_x", "status": "rejected_dead_end", "metrics": {"rmse": 2.3, "closure_mae": 0.03}},
            ]
            lp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            rep = analyze_ledger_hill_climbing(
                lp,
                objective="minimize:rmse",
                goals=["closure_mae <= 0.1"],
                stagnation_threshold=3,
            )
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["track_count"], 2)
            by_track = {t["track"]: t for t in rep["tracks"]}
            self.assertEqual(by_track["calibration"]["best_objective_run_id"], "cal_03")
            self.assertEqual(by_track["calibration"]["unpromoted_improvement_run_id"], "cal_03")
            self.assertFalse(by_track["calibration"]["capacity_wall_warning"])
            self.assertTrue(by_track["phase_x"]["capacity_wall_warning"])
            self.assertIn("WARN (Tier 3 review)", render_ledger_hill_climbing_markdown(rep))

            # CLI JSON output
            buf_out = io.StringIO()
            with redirect_stdout(buf_out):
                rc = ledger_main([
                    "--ledger", str(lp), "--hill-climb", "--suite", "calibration",
                    "--objective", "minimize:rmse", "--goal", "closure_mae <= 0.1", "--json",
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(buf_out.getvalue())
            self.assertEqual(payload["track_count"], 1)

            # Negative: invalid objective & stagnation_threshold fail closed
            with self.assertRaises(ValueError):
                analyze_ledger_hill_climbing(lp, objective="bad_obj")
            with self.assertRaises(ValueError):
                analyze_ledger_hill_climbing(lp, stagnation_threshold=0)
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc_bad = ledger_main(["--ledger", str(lp), "--hill-climb", "--goal", "not a goal"])
            self.assertEqual(rc_bad, 1)

    def test_hard_negative_mining_audit_and_recall_collapse_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_minimal_spec_repo(repo, workflow_mode="iterative", ledger_paths=["experiments/ledger.jsonl"])

            # 1) audit_hard_negative_mining: clean train-only vs holdout leakage vs forbidden source_split
            mined_clean = [
                {"group": "train_g1", "content_hash": "1" * 64},
                {"group": "train_g2", "content_hash": "2" * 64},
            ]
            eval_recs = [
                {"group": "eval_g1", "content_hash": "3" * 64},
                {"group": "eval_g2", "content_hash": "4" * 64},
            ]
            hna_ok = audit_hard_negative_mining(
                mined_clean,
                eval_recs,
                mining_round=2,
                mined_from_run_id="run_champ_r1",
                source_split="train",
                positive_count=8,
            )
            self.assertTrue(hna_ok["zero_holdout_leakage_verified"], hna_ok)
            self.assertAlmostEqual(hna_ok["negative_ratio"], 0.2, places=6)
            self.assertEqual(verify_hard_negative_audit_block(hna_ok, require_verified=True), [])

            # Leaking eval group or forbidden source_split='holdout' fails closed
            hna_leak = audit_hard_negative_mining(
                [{"group": "eval_g1", "content_hash": "9" * 64}],
                eval_recs,
                mining_round=1,
                source_split="holdout",
            )
            self.assertFalse(hna_leak["zero_holdout_leakage_verified"])
            leak_errs = verify_hard_negative_audit_block(hna_leak, require_verified=True)
            self.assertTrue(any("forbidden evaluation/holdout split" in e for e in leak_errs), leak_errs)
            self.assertTrue(any("mined_from_groups and eval_groups overlap" in e for e in leak_errs), leak_errs)

            # Tampered audit_sha256 fails closed
            hna_tampered = dict(hna_ok)
            hna_tampered["audit_sha256"] = "0" * 64
            self.assertTrue(
                any("audit_sha256 mismatch" in e for e in verify_hard_negative_audit_block(hna_tampered, require_verified=True))
            )

            # CLI --mined-manifest positive (exit 0) and negative (exit 1)
            mined_p = repo / "mined.json"
            eval_p = repo / "eval.json"
            mined_p.write_text(json.dumps(mined_clean), encoding="utf-8")
            eval_p.write_text(json.dumps(eval_recs), encoding="utf-8")
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_cli_ok = split_audit_main([
                    "--mined-manifest", str(mined_p), "--eval-manifest", str(eval_p),
                    "--mining-round", "2", "--source-split", "train", "--positive-count", "8",
                ])
            self.assertEqual(rc_cli_ok, 0)
            self.assertTrue(json.loads(buf_ok.getvalue())["zero_holdout_leakage_verified"])

            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_cli_fail = split_audit_main([
                    "--mined-manifest", str(mined_p), "--eval-manifest", str(eval_p),
                    "--source-split", "eval",
                ])
            self.assertEqual(rc_cli_fail, 1)

            # 2) EVAL-* validation rejects overlapping hard_negative_metrics & positive_anchor_metrics
            (repo / "spec" / "evals").mkdir(parents=True, exist_ok=True)
            eval_doc_p = repo / "spec" / "evals" / "EVAL-HN-01.md"
            eval_doc_p.write_text(
                "---\n"
                "id: EVAL-HN-01\n"
                "title: Hard Negative Mining Evaluator\n"
                "eval_suite: hn_suite\n"
                "eval_kind: ml_dataset\n"
                "grounding: offline_real_data\n"
                "requires_split_audit: true\n"
                "requires_hard_negative_audit: true\n"
                "valid_for: ['hard-negative FPR gating']\n"
                "invalid_for: ['similarity-sorted candidate cohorts']\n"
                "measures_metrics: [hn_fpr, recall, slice_recall]\n"
                "hard_negative_metrics: [hn_fpr, recall]\n"
                "positive_anchor_metrics: [recall]\n"
                "watch_paths: [src/core.py]\n"
                "anti_specs: ['Never mine from holdout splits']\n"
                "decisions: [DEC-001]\n"
                "---\n\n"
                "## Protocol & Grounding\nReal holdout.\n\n"
                "## Anti-Specs (How Not to Measure)\nNo similarity-sorted cohorts.\n",
                encoding="utf-8",
            )
            bad_eval_val = validate_spec(repo, config=load_config(repo))
            self.assertFalse(bad_eval_val["ok"])
            self.assertTrue(
                any("hard_negative_metrics and positive_anchor_metrics must be disjoint" in e for e in bad_eval_val["errors"]),
                bad_eval_val["errors"],
            )

            # Fix EVAL-HN-01 cleanly with max_anchor_regression=0.01
            eval_doc_p.write_text(
                eval_doc_p.read_text(encoding="utf-8").replace(
                    "hard_negative_metrics: [hn_fpr, recall]\npositive_anchor_metrics: [recall]\n",
                    "hard_negative_metrics: [hn_fpr]\npositive_anchor_metrics: [recall, slice_recall]\nmax_anchor_regression: 0.01\n",
                ),
                encoding="utf-8",
            )
            (repo / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Cut Hard-Negative FPR Without Recall Collapse\n"
                "status: provisional\n"
                "evidence_refs: [run:run_champ_r1, test:tests/test_core.py]\n"
                "reopen_triggers: ['HN FPR exceeds 0.05']\n"
                "anti_specs: ['Never accept HN FPR drops via recall collapse']\n"
                "capabilities: [CAP-001]\n"
                "source_issues: []\n"
                "source_prs: []\n"
                "resolution_mode: metric_then_human\n"
                "eval_ref: EVAL-HN-01\n"
                "objective: minimize:hn_fpr\n"
                "project_goals:\n"
                "  - hn_fpr <= 0.05\n"
                "  - recall >= 0.75\n"
                "best_so_far:\n"
                "  run_id: run_champ_r1\n"
                "  status: below_goal\n"
                "---\n\n"
                "## Context & Evidence\nBaseline before HN round 2.\n\n"
                "## Decision\nMine train-only hard negatives while holding recall anchors.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNever collapse positive recall.\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(repo, config=load_config(repo))["ok"])

            good_sa = audit_splits(mined_clean, eval_recs)
            (repo / "experiments").mkdir(parents=True, exist_ok=True)
            lp = repo / "experiments" / "ledger.jsonl"
            rows = [
                {
                    "run_id": "run_champ_r1",
                    "suite": "hn_suite",
                    "status": "baseline",
                    "split_audit": good_sa,
                    "metrics": {"hn_fpr": 0.12, "recall": 0.85, "slice_recall": 0.82},
                },
                # Blocked: cuts hn_fpr to 0.02 (passes project_goals), but collapses recall 0.85 -> 0.78 (drop 0.07 > 0.01)
                {
                    "run_id": "cand_recall_collapse",
                    "suite": "hn_suite",
                    "status": "ablation",
                    "split_audit": good_sa,
                    "hard_negative_audit": hna_ok,
                    "metrics": {"hn_fpr": 0.02, "recall": 0.78, "slice_recall": 0.81},
                },
                # Blocked: mined candidate (params.train_negative_fraction > 0) missing hard_negative_audit
                {
                    "run_id": "cand_missing_hna",
                    "suite": "hn_suite",
                    "status": "ablation",
                    "params": {"train_negative_fraction": 0.15},
                    "split_audit": good_sa,
                    "metrics": {"hn_fpr": 0.03, "recall": 0.85, "slice_recall": 0.82},
                },
                # Ready to promote: cuts hn_fpr to 0.03, holds recall & slice_recall within 0.01, verified split + HN audit
                {
                    "run_id": "cand_hn_clean_win",
                    "suite": "hn_suite",
                    "status": "pareto_tradeoff",
                    "split_audit": good_sa,
                    "hard_negative_audit": hna_ok,
                    "metrics": {"hn_fpr": 0.03, "recall": 0.845, "slice_recall": 0.82},
                },
            ]
            lp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            cfg = load_config(repo)
            val = validate_spec(repo, verify_ledger=True, config=cfg)
            self.assertTrue(val["ok"], val["errors"])
            hc = analyze_hill_climbing(repo, val, cfg)
            self.assertEqual(hc["counts"]["ready_to_promote"], 1)
            self.assertEqual(hc["counts"]["recall_collapse_candidates"], 1)
            self.assertEqual(hc["counts"]["hard_negative_audit_failures"], 1)
            tr = hc["tracks"][0]
            self.assertEqual(tr["max_mining_round"], 2)
            self.assertEqual([c["run_id"] for c in tr["ready_to_promote_candidates"]], ["cand_hn_clean_win"])
            blocked_map = {b["run_id"]: b["block_reasons"] for b in tr["blocked_candidates"]}
            self.assertIn("recall_collapse_on_hn_mining", blocked_map["cand_recall_collapse"])
            self.assertIn("missing_hard_negative_audit", blocked_map["cand_missing_hna"])

            # Standalone ledger --hill-climb reports hard_negative_audit_verified_count & max_mining_round
            lhc = analyze_ledger_hill_climbing(lp, suite_filter="hn_suite", objective="minimize:hn_fpr")
            self.assertEqual(lhc["tracks"][0]["hard_negative_audit_verified_count"], 2)
            self.assertEqual(lhc["tracks"][0]["max_mining_round"], 2)

            # Tampered hard_negative_audit in ledger fails verify_ledger_file() & SdidPlugin.on_check()
            rows[-1]["hard_negative_audit"] = hna_tampered
            lp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            self.assertFalse(verify_ledger_file(lp)["ok"])
            plugin_viols = SdidPlugin().on_check(repo, cfg, use_cache=False)
            self.assertTrue(any("[HardNegativeAuditInvalid]" in v for v in plugin_viols), plugin_viols)

    def test_warmstart_noop_epoch0_detection_override_and_post_warmup_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / "ledger.jsonl"
            rows = [
                # Warm-started Epoch-0 export (warmup_epochs=1.0 -> cutoff=1) -> triggers WARMSTART_NOOP_EPOCH0
                {
                    "run_id": "ws_epoch0",
                    "suite": "ft_suite",
                    "status": "ablation",
                    "params": {
                        "pretrain_weights": "checkpoints/base_v1.pth",
                        "warmup_epochs": 1.0,
                        "exported_epoch": 0,
                        "epochs_completed": 5,
                        "selection_metric": "val/ema_mAP_50_95",
                    },
                    "metrics": {"froc_nauc_030": 0.61, "fp_per_100": 24.4},
                },
                # Warm-started Epoch-1 export with fractional warmup_epochs=0.5 (ceil=1) -> also triggers
                {
                    "run_id": "ws_epoch1_frac",
                    "suite": "ft_suite",
                    "status": "promoted",
                    "checkpoint_selection": {
                        "pretrain_weights": "checkpoints/base_v1.pth",
                        "warmup_epochs": 0.5,
                        "exported_epoch": 1,
                        "epochs_completed": 5,
                        "metric": "val/ema_mAP_50_95",
                    },
                    "metrics": {"froc_nauc_030": 0.62, "fp_per_100": 22.0},
                },
                # Explicitly acknowledged warm-start Epoch-0 export -> clean
                {
                    "run_id": "ws_epoch0_acked",
                    "suite": "ft_suite",
                    "status": "ablation",
                    "params": {
                        "pretrain_weights": "checkpoints/base_v1.pth",
                        "warmup_epochs": 1.0,
                        "exported_epoch": 0,
                        "epochs_completed": 5,
                        "allow_noop_warmstart_export": True,
                    },
                    "metrics": {"froc_nauc_030": 0.61, "fp_per_100": 24.4},
                },
                # Post-warmup Epoch-5 export -> clean
                {
                    "run_id": "ws_epoch5_win",
                    "suite": "ft_suite",
                    "status": "promoted",
                    "params": {
                        "pretrain_weights": "checkpoints/base_v1.pth",
                        "warmup_epochs": 1.0,
                        "exported_epoch": 5,
                        "epochs_completed": 5,
                        "selection_metric": "val/froc_nauc_030",
                    },
                    "metrics": {"froc_nauc_030": 0.67, "fp_per_100": 14.4},
                },
                # From-scratch run (no pretrain_weights) exporting Epoch 0 -> clean
                {
                    "run_id": "scratch_epoch0",
                    "suite": "ft_suite",
                    "status": "baseline",
                    "params": {"warmup_epochs": 1.0, "exported_epoch": 0, "epochs_completed": 5},
                    "metrics": {"froc_nauc_030": 0.55, "fp_per_100": 30.0},
                },
                # Documented dead-end warm-start Epoch-0 run -> never fails closed
                {
                    "run_id": "ws_dead_end_epoch0",
                    "suite": "ft_suite",
                    "status": "rejected_dead_end",
                    "params": {
                        "pretrain_weights": "checkpoints/base_v1.pth",
                        "warmup_epochs": 1.0,
                        "exported_epoch": 0,
                        "epochs_completed": 5,
                    },
                    "metrics": {"froc_nauc_030": 0.60, "fp_per_100": 25.0},
                },
            ]
            lp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            # Default verify_ledger_file: ok=True with structured warnings for ws_epoch0 & ws_epoch1_frac only
            soft = verify_ledger_file(lp)
            self.assertTrue(soft["ok"], soft)
            self.assertEqual(len(soft["warnings"]), 2, soft["warnings"])
            self.assertTrue(all("[WARMSTART_NOOP_EPOCH0]" in w for w in soft["warnings"]))
            self.assertTrue(any("ws_epoch0" in w for w in soft["warnings"]))
            self.assertTrue(any("ws_epoch1_frac" in w for w in soft["warnings"]))
            self.assertFalse(any("ws_epoch0_acked" in w for w in soft["warnings"]))
            self.assertFalse(any("ws_epoch5_win" in w for w in soft["warnings"]))
            self.assertFalse(any("scratch_epoch0" in w for w in soft["warnings"]))
            self.assertFalse(any("ws_dead_end_epoch0" in w for w in soft["warnings"]))

            # Strict opt-in reject_noop_warmstart_export=True fails closed
            strict = verify_ledger_file(lp, reject_noop_warmstart_export=True)
            self.assertFalse(strict["ok"])
            self.assertEqual(len(strict["issues"]), 2, strict["issues"])
            self.assertTrue(all("[WARMSTART_NOOP_EPOCH0]" in i for i in strict["issues"]))

            # CLI --verify --reject-noop-warmstart-export exits 1; modifier without --verify fails closed
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_strict = ledger_main(["--ledger", str(lp), "--verify", "--reject-noop-warmstart-export", "--json"])
            self.assertEqual(rc_strict, 1)
            self.assertFalse(json.loads(out_buf.getvalue())["ok"])

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_bad_mod = ledger_main(["--ledger", str(lp), "--list", "--reject-noop-warmstart-export"])
            self.assertEqual(rc_bad_mod, 1)
            self.assertIn("--reject-noop-warmstart-export requires --verify", err_buf.getvalue())

            # Negative: malformed warm-start / checkpoint_selection fields fail closed even without strict flag
            bad_cases = [
                {"checkpoint_selection": "not-a-dict"},
                {"params": {"pretrain_weights": "w.pth", "warmup_epochs": -0.5, "exported_epoch": 0}},
                {"params": {"pretrain_weights": "w.pth", "exported_epoch": True}},
                {"params": {"pretrain_weights": "w.pth", "exported_epoch": 6, "epochs_completed": 5}},
                {"params": {"pretrain_weights": "w.pth", "epochs_completed": 0}},
                {"params": {"pretrain_weights": "w.pth", "exported_epoch": 0, "allow_noop_warmstart_export": "true"}},
            ]
            for idx, extra in enumerate(bad_cases):
                bad_lp = Path(tmp) / f"bad_{idx}.jsonl"
                bad_row = {"run_id": f"bad_{idx}", "status": "ablation", "metrics": {}, **extra}
                bad_lp.write_text(json.dumps(bad_row) + "\n", encoding="utf-8")
                bad_res = verify_ledger_file(bad_lp)
                self.assertFalse(bad_res["ok"], f"Expected failure for {extra}")
                self.assertTrue(
                    any("[LedgerCheckpointSelectionInvalid]" in i for i in bad_res["issues"]),
                    bad_res["issues"],
                )

    def test_selection_metric_misalignment_and_eval_opt_in_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_minimal_spec_repo(repo, workflow_mode="iterative", ledger_paths=["experiments/ledger.jsonl"])
            (repo / "spec" / "evals").mkdir(parents=True, exist_ok=True)
            eval_doc_p = repo / "spec" / "evals" / "EVAL-FT-01.md"

            # 1) Negative: invalid EVAL-* frontmatter values fail closed
            eval_doc_p.write_text(
                "---\n"
                "id: EVAL-FT-01\n"
                "title: Fine-Tune Operational Evaluator\n"
                "eval_suite: ft_suite\n"
                "eval_kind: ml_dataset\n"
                "grounding: offline_real_data\n"
                "requires_split_audit: false\n"
                "reject_noop_warmstart_export: yes\n"
                "primary_metric: unknown_metric\n"
                "selection_metric_allowlist: []\n"
                "valid_for: ['post-warmup fine-tune evaluation']\n"
                "invalid_for: ['holdout checkpoint selection']\n"
                "measures_metrics: [froc_nauc_030, fp_per_100]\n"
                "watch_paths: [src/core.py]\n"
                "anti_specs: ['Never select checkpoints on locked holdouts']\n"
                "decisions: [DEC-001]\n"
                "---\n\n"
                "## Protocol & Grounding\nReal operational holdout.\n\n"
                "## Anti-Specs (How Not to Measure)\nNever leak holdouts.\n",
                encoding="utf-8",
            )
            bad_val = validate_spec(repo, config=load_config(repo))
            self.assertFalse(bad_val["ok"])
            self.assertTrue(any("reject_noop_warmstart_export must be boolean" in e for e in bad_val["errors"]), bad_val["errors"])
            self.assertTrue(any("primary_metric 'unknown_metric' is not in measures_metrics" in e for e in bad_val["errors"]), bad_val["errors"])
            self.assertTrue(any("selection_metric_allowlist" in e for e in bad_val["errors"]), bad_val["errors"])

            # 2) Valid EVAL-FT-01 with reject_noop_warmstart_export=true + primary_metric + selection_metric_allowlist
            eval_doc_p.write_text(
                "---\n"
                "id: EVAL-FT-01\n"
                "title: Fine-Tune Operational Evaluator\n"
                "eval_suite: ft_suite\n"
                "eval_kind: ml_dataset\n"
                "grounding: offline_real_data\n"
                "requires_split_audit: false\n"
                "reject_noop_warmstart_export: true\n"
                "primary_metric: froc_nauc_030\n"
                "selection_metric_allowlist: [val/froc_nauc_030]\n"
                "valid_for: ['post-warmup fine-tune evaluation']\n"
                "invalid_for: ['holdout checkpoint selection']\n"
                "measures_metrics: [froc_nauc_030, fp_per_100]\n"
                "watch_paths: [src/core.py]\n"
                "anti_specs: ['Never select checkpoints on locked holdouts']\n"
                "decisions: [DEC-001]\n"
                "---\n\n"
                "## Protocol & Grounding\nReal operational holdout.\n\n"
                "## Anti-Specs (How Not to Measure)\nNever leak holdouts.\n",
                encoding="utf-8",
            )
            (repo / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Improve Operational FROC nAUC Under FP Budget\n"
                "status: provisional\n"
                "evidence_refs: [run:ft_base, test:tests/test_core.py]\n"
                "reopen_triggers: ['FP/100 exceeds 15.0']\n"
                "anti_specs: ['Never export an untrained Epoch-0 warm-start checkpoint']\n"
                "capabilities: [CAP-001]\n"
                "source_issues: []\n"
                "source_prs: []\n"
                "resolution_mode: metric_then_human\n"
                "eval_ref: EVAL-FT-01\n"
                "objective: maximize:froc_nauc_030\n"
                "project_goals:\n"
                "  - froc_nauc_030 >= 0.65\n"
                "  - fp_per_100 <= 15.0\n"
                "best_so_far:\n"
                "  run_id: ft_base\n"
                "  status: below_goal\n"
                "---\n\n"
                "## Context & Evidence\nBaseline before warm-start fine-tuning.\n\n"
                "## Decision\nFine-tune with post-warmup validation checkpoint selection.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNever export untrained Epoch-0 warm-start checkpoints.\n",
                encoding="utf-8",
            )

            (repo / "experiments").mkdir(parents=True, exist_ok=True)
            lp = repo / "experiments" / "ledger.jsonl"
            rows = [
                {
                    "run_id": "ft_base",
                    "suite": "ft_suite",
                    "status": "baseline",
                    "metrics": {"froc_nauc_030": 0.61, "fp_per_100": 24.4},
                },
                {
                    "run_id": "ft_noop_epoch0",
                    "suite": "ft_suite",
                    "status": "ablation",
                    "checkpoint_selection": {
                        "pretrain_weights": "checkpoints/base.pth",
                        "warmup_epochs": 1.0,
                        "exported_epoch": 0,
                        "epochs_completed": 5,
                        "metric": "val/ema_mAP_50_95",
                    },
                    "metrics": {"froc_nauc_030": 0.66, "fp_per_100": 14.8},
                },
                {
                    "run_id": "ft_epoch5_winner",
                    "suite": "ft_suite",
                    "status": "ablation",
                    "checkpoint_selection": {
                        "pretrain_weights": "checkpoints/base.pth",
                        "warmup_epochs": 1.0,
                        "exported_epoch": 5,
                        "epochs_completed": 5,
                        "metric": "val/froc_nauc_030",
                    },
                    "metrics": {"froc_nauc_030": 0.67, "fp_per_100": 14.4},
                },
            ]
            lp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            # Standalone ledger --hill-climb flags both WARMSTART_NOOP_EPOCH0 and SELECTION_METRIC_MISALIGNMENT
            lhc = analyze_ledger_hill_climbing(
                lp,
                suite_filter="ft_suite",
                objective="maximize:froc_nauc_030",
                goals=["fp_per_100 <= 15.0"],
            )
            self.assertEqual(lhc["warmstart_noop_warning_count"], 1, lhc)
            self.assertEqual(lhc["selection_metric_warning_count"], 1, lhc)
            self.assertEqual(lhc["tracks"][0]["warmstart_noop_warnings"][0]["run_id"], "ft_noop_epoch0")
            self.assertEqual(lhc["tracks"][0]["selection_metric_warnings"][0]["run_id"], "ft_noop_epoch0")
            self.assertEqual(lhc["tracks"][0]["selection_metric_warnings"][0]["code"], "SELECTION_METRIC_MISALIGNMENT")
            md = render_ledger_hill_climbing_markdown(lhc)
            self.assertIn("WARMSTART_NOOP_EPOCH0", md)
            self.assertIn("SELECTION_METRIC_MISALIGNMENT", md)
            self.assertIn("validation splits only", md)

            # Explicit allowlist matching val/ema_mAP_50_95 clears misalignment on ft_noop_epoch0 and flags ft_epoch5_winner
            lhc_allow = analyze_ledger_hill_climbing(
                lp,
                suite_filter="ft_suite",
                selection_metric_allowlist=["val/ema_mAP_50_95"],
            )
            self.assertEqual(lhc_allow["selection_metric_warning_count"], 1)
            self.assertEqual(lhc_allow["tracks"][0]["selection_metric_warnings"][0]["run_id"], "ft_epoch5_winner")

            # sdid spec --check fails closed because EVAL-FT-01 sets reject_noop_warmstart_export: true
            cfg = load_config(repo)
            val_fail = validate_spec(repo, verify_ledger=True, config=cfg)
            self.assertFalse(val_fail["ok"])
            self.assertTrue(
                any("[WARMSTART_NOOP_EPOCH0]" in e and "ft_noop_epoch0" in e for e in val_fail["errors"]),
                val_fail["errors"],
            )

            # analyze_hill_climbing blocks ft_noop_epoch0 with warmstart_noop_epoch0 while promoting ft_epoch5_winner
            hc = analyze_hill_climbing(repo, val_fail, cfg)
            self.assertEqual(hc["counts"]["warmstart_noop_warnings"], 1)
            self.assertEqual(hc["counts"]["selection_metric_warnings"], 1)
            tr = hc["tracks"][0]
            self.assertEqual([c["run_id"] for c in tr["ready_to_promote_candidates"]], ["ft_epoch5_winner"])
            blk_map = {b["run_id"]: b["block_reasons"] for b in tr["blocked_candidates"]}
            self.assertIn("warmstart_noop_epoch0", blk_map["ft_noop_epoch0"])
            spec_md = render_hill_climbing_markdown(hc)
            self.assertIn("WARMSTART_NOOP_EPOCH0", spec_md)
            self.assertIn("SELECTION_METRIC_MISALIGNMENT", spec_md)

            # Marking ft_noop_epoch0 as rejected_dead_end passes sdid spec --check with 0 warnings
            rows[1]["status"] = "rejected_dead_end"
            lp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            val_ok = validate_spec(repo, verify_ledger=True, config=cfg)
            self.assertTrue(val_ok["ok"], val_ok["errors"])
            self.assertTrue(compile_index(repo, verify_ledger=True, config=cfg)["ok"])
            hc_clean = analyze_hill_climbing(repo, val_ok, cfg)
            self.assertEqual(hc_clean["counts"]["warmstart_noop_warnings"], 0)
            self.assertEqual(hc_clean["counts"]["selection_metric_warnings"], 0)
            self.assertEqual(
                [c["run_id"] for c in hc_clean["tracks"][0]["ready_to_promote_candidates"]],
                ["ft_epoch5_winner"],
            )


if __name__ == "__main__":
    unittest.main()
