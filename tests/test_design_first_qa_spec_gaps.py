"""Dual-profile unit tests for Design-First Q&A, opt-in Spec-Gap telemetry, and prose hygiene (`#63`)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_gaps import (
    SPEC_GAP_LOG_FILENAME,
    advise_prose_code_ref_hygiene,
    advise_spec_backfill_gaps,
    evaluate_read_before_spec_hook,
    record_manual_spec_gap,
    record_spec_lookup_receipt,
    scrub_query_terms,
    summarize_spec_gaps,
)
from sdid._spec_scorecard import build_sdid_scorecard, render_sdid_scorecard_markdown
from sdid.config import ConfigError, load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import main as spec_main


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout


def _init_repo(root: Path) -> None:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "tester@example.com")
    _git(root, "config", "user.name", "SDID Tester")


def _commit_all(root: Path, msg: str) -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", msg)


def _run_spec_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = spec_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _scaffold_sdid_repo(
    root: Path,
    *,
    spec_gap_telemetry: bool = True,
    search_miss_score_threshold: float = 0.0,
    prose_code_ref_hygiene: bool = False,
) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "capabilities").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "contracts").mkdir(parents=True, exist_ok=True)

    (root / ".agents" / "sdid.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "design-first-qa-63",
                "rule0": {
                    "scan_dirs": ["src"],
                    "strict_src_dirs": ["src"],
                },
                "spec": {
                    "spec_dir": "spec",
                    "spec_gap_telemetry": spec_gap_telemetry,
                    "search_miss_score_threshold": search_miss_score_threshold,
                    "prose_code_ref_hygiene": prose_code_ref_hygiene,
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "src" / "auth.py").write_text("def verify(tok: str) -> bool:\n    return bool(tok)\n", encoding="utf-8")
    (root / "src" / "billing.py").write_text("def charge(cents: int) -> int:\n    return cents\n", encoding="utf-8")
    (root / "src" / "router.py").write_text("def route(path: str) -> str:\n    return path\n", encoding="utf-8")
    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "nodes": [
                    {
                        "id": "auth_core",
                        "name": "Auth Core",
                        "tier": "core",
                        "purpose": "Token verification",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/auth.py", "src/router.py"],
                    },
                    {
                        "id": "billing_svc",
                        "name": "Billing Service",
                        "tier": "service",
                        "purpose": "Payment charging",
                        "depends_on": ["auth_core"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-002"],
                        "module_globs": ["src/billing.py"],
                    },
                ]
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "auth.schema.json").write_text(
        json.dumps({"title": "Auth", "type": "object", "properties": {"token": {"type": "string"}}}) + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Token Verification\n"
        "status: active\n"
        "owner_node: auth_core\n"
        "tier: core\n"
        "schemas: [spec/schemas/auth.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nVerifies caller authentication tokens.\n\n"
        "## Fail-Closed Invariants\nRejects empty tokens.\n\n"
        "## Abstract Operator Affordances\nReturns boolean decision.\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-002.md").write_text(
        "---\n"
        "id: CAP-002\n"
        "title: Billing Charges\n"
        "status: active\n"
        "owner_node: billing_svc\n"
        "tier: service\n"
        "schemas: [spec/schemas/auth.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [2]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nCharges integer cents.\n\n"
        "## Fail-Closed Invariants\nRejects negative amounts.\n\n"
        "## Abstract Operator Affordances\nReturns receipt.\n",
        encoding="utf-8",
    )
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Fail-Closed Token Checks\n"
        "status: accepted\n"
        "evidence_refs: [issue:1]\n"
        "reopen_triggers: [If token format changes]\n"
        "anti_specs: [Never accept empty tokens]\n"
        "capabilities: [CAP-001, CAP-002]\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Context & Evidence\nAuth must fail closed.\n\n"
        "## Decision\nReject empty tokens.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- Never accept empty tokens.\n",
        encoding="utf-8",
    )


class TestDesignFirstQaAndSpecGaps(unittest.TestCase):
    def test_search_miss_manual_record_gap_read_hook_advise_and_scorecard_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_sdid_repo(root, spec_gap_telemetry=True, search_miss_score_threshold=0.0)
            _init_repo(root)
            _commit_all(root, "initial sdid repo")

            # 1. --search with 0 hits logs both spec_lookup and search_miss
            rc_miss, out_miss, err_miss = _run_spec_cli(
                ["--repo-root", str(root), "--search", "nonexistent_quantum_flux_capacitor", "--json"]
            )
            self.assertEqual(rc_miss, 0, err_miss)
            self.assertEqual(json.loads(out_miss)["search"]["hits"], [])

            # 2. --search with hits logs spec_lookup only (not a miss)
            rc_hit, out_hit, err_hit = _run_spec_cli(
                ["--repo-root", str(root), "--search", "token verification", "--json"]
            )
            self.assertEqual(rc_hit, 0, err_hit)
            self.assertTrue(len(json.loads(out_hit)["search"]["hits"]) >= 1)

            # 3. --record-gap maps files to system_graph NODE-* and logs metadata-only manual_gap
            rc_gap, out_gap, err_gap = _run_spec_cli(
                [
                    "--repo-root",
                    str(root),
                    "--record-gap",
                    "--topic",
                    "retry backoff policy",
                    "--files",
                    "src/billing.py",
                    "--json",
                ]
            )
            self.assertEqual(rc_gap, 0, err_gap)
            gap_doc = json.loads(out_gap)["record_gap"]
            self.assertTrue(gap_doc["ok"])
            self.assertEqual(gap_doc["matched_nodes"], ["billing_svc"])

            # 4. SdidPlugin.on_read_tool_use emits strictly non-blocking advisory before lookup, deduplicates in cooldown, and suppresses after lookup
            plugin = SdidPlugin()
            cfg = load_config(root, require_config=True)
            t0 = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
            payload_fresh = {
                "hookEventName": "PreToolUse",
                "conversationId": "conv-fresh-read",
                "toolCall": {"name": "Read", "args": {"file_path": str(root / "src" / "auth.py")}},
                "_rule0_hook_root": str(root),
                "_rule0_repo_root": str(root),
                "_rule0_cmd_worktree": str(root),
            }
            adv1 = evaluate_read_before_spec_hook(
                payload_fresh, repo_root=root, hook_root=root, config=cfg, cmd_worktree=root, now=t0
            )
            self.assertIsNotNone(adv1)
            assert adv1 is not None
            self.assertEqual(adv1["decision"], "allow")
            self.assertIn("[SdidDesignFirst]", adv1["additionalContext"])
            self.assertIn("auth_core", adv1["additionalContext"])

            # Same node inside cooldown window is deduplicated (returns None)
            adv2 = evaluate_read_before_spec_hook(
                payload_fresh,
                repo_root=root,
                hook_root=root,
                config=cfg,
                cmd_worktree=root,
                now=t0 + timedelta(seconds=30),
            )
            self.assertIsNone(adv2)

            # Once a spec lookup is recorded for this conversation, read hook stays completely silent!
            record_spec_lookup_receipt(root, cfg, kind="search", conversation_id="conv-fresh-read", now=t0)
            payload_other_node = {
                **payload_fresh,
                "toolCall": {"name": "Read", "args": {"file_path": str(root / "src" / "billing.py")}},
            }
            self.assertIsNone(
                evaluate_read_before_spec_hook(
                    payload_other_node,
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                    now=t0 + timedelta(seconds=600),
                )
            )

            # Also verify SdidPlugin.on_read_tool_use & on_pre_tool_use read passthrough never block
            # (Unrelated CLI search without --session-id does NOT leak across sessions!)
            payload_plugin = {
                "hookEventName": "PreToolUse",
                "conversationId": "conv-plugin-check",
                "toolCall": {"name": "Read", "args": {"file_path": str(root / "src" / "billing.py")}},
                "_rule0_hook_root": str(root),
                "_rule0_repo_root": str(root),
                "_rule0_cmd_worktree": str(root),
            }
            plugin_res = plugin.on_read_tool_use(root, cfg, payload_plugin)
            self.assertIsNotNone(plugin_res)
            assert plugin_res is not None
            self.assertEqual(plugin_res["decision"], "allow")

            # 5. SdidPlugin.on_advise() surfaces [SdidBackfillGap] aggregated by node
            recs = plugin.on_advise(root, cfg)
            gap_recs = [r for r in recs if r.get("id") == "sdid_backfill_gap"]
            self.assertEqual(len(gap_recs), 1, recs)
            self.assertIn("[SdidBackfillGap]", gap_recs[0]["reason"])
            self.assertIn("billing_svc", gap_recs[0]["reason"])

            # 6. sdidspec --scorecard includes spec_self_sufficiency & renders it cleanly
            sc = build_sdid_scorecard(root, config=cfg, window_days=30, as_of_ts=int(datetime.now(timezone.utc).timestamp()) + 60)
            ss = sc["spec_self_sufficiency"]
            self.assertTrue(ss["log_exists"])
            self.assertGreaterEqual(ss["search_misses"], 1)
            self.assertGreaterEqual(ss["manual_gaps"], 1)
            self.assertGreaterEqual(ss["code_fallback_reads"], 2)
            self.assertIsNotNone(ss["spec_self_sufficiency_pct"])
            self.assertIsNotNone(ss["code_fallback_rate_pct"])
            md = render_sdid_scorecard_markdown(sc)
            self.assertIn("Spec Self-Sufficiency (Design-First Q&A)", md)

            # 7. When spec_gap_telemetry is disabled, advise emits zero noise
            _scaffold_sdid_repo(root, spec_gap_telemetry=False)
            cfg_off = load_config(root, require_config=True)
            self.assertIsNone(advise_spec_backfill_gaps(root, cfg_off))
            self.assertIsNone(
                evaluate_read_before_spec_hook(
                    payload_plugin, repo_root=root, hook_root=root, config=cfg_off, cmd_worktree=root
                )
            )

    def test_prose_code_ref_hygiene_opt_in_skips_frontmatter_and_fences(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_sdid_repo(root, spec_gap_telemetry=False, prose_code_ref_hygiene=False)
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                "---\n"
                "id: CAP-001\n"
                "title: Overloaded Cap\n"
                "status: active\n"
                "owner_node: auth_core\n"
                "tier: core\n"
                "schemas: [spec/schemas/auth.schema.json]\n"
                "decisions: [DEC-001]\n"
                "contracts: []\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\n"
                "Implemented in `src/auth.py`, `src/router.py`, and `src/billing.py` directly in prose.\n\n"
                "## Fail-Closed Invariants\nRejects empty tokens.\n\n"
                "## Abstract Operator Affordances\nReturns boolean.\n",
                encoding="utf-8",
            )
            # Clean doc with refs ONLY inside a fenced code block should NOT be flagged
            (root / "spec" / "capabilities" / "CAP-002.md").write_text(
                "---\n"
                "id: CAP-002\n"
                "title: Clean Fence Cap\n"
                "status: active\n"
                "owner_node: billing_svc\n"
                "tier: service\n"
                "schemas: [spec/schemas/auth.schema.json]\n"
                "decisions: [DEC-001]\n"
                "contracts: []\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\n"
                "Charges integer cents.\n\n"
                "```text\n"
                "src/auth.py src/router.py src/billing.py\n"
                "```\n\n"
                "## Fail-Closed Invariants\nRejects negatives.\n\n"
                "## Abstract Operator Affordances\nReturns receipt.\n",
                encoding="utf-8",
            )

            # Default-off: returns None
            cfg_off = load_config(root, require_config=True)
            self.assertIsNone(advise_prose_code_ref_hygiene(root, cfg_off))

            # Opted in: flags CAP-001 only (CAP-002 refs are inside code fence and skipped!)
            cfg_doc = json.loads((root / ".agents" / "sdid.json").read_text(encoding="utf-8"))
            cfg_doc["spec"]["prose_code_ref_hygiene"] = True
            (root / ".agents" / "sdid.json").write_text(json.dumps(cfg_doc) + "\n", encoding="utf-8")
            cfg_on = load_config(root, require_config=True)
            rec = advise_prose_code_ref_hygiene(root, cfg_on)
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertEqual(rec["id"], "sdid_prose_code_ref_hygiene")
            flagged_files = [item["file"] for item in rec["files"]]
            self.assertEqual(flagged_files, ["spec/capabilities/CAP-001.md"])

    def test_negative_config_cli_symlink_and_privacy_scrubbing_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_sdid_repo(root, spec_gap_telemetry=True)
            _init_repo(root)

            # 1. Fail-closed config validation
            for bad_spec in (
                {"spec_gap_telemetry": "yes"},
                {"prose_code_ref_hygiene": 1},
                {"search_miss_score_threshold": -0.5},
                {"search_miss_score_threshold": True},
                {"search_miss_score_threshold": 10**400},
            ):
                (root / ".agents" / "sdid.json").write_text(
                    json.dumps({"schema_version": "1.0", "spec": bad_spec}) + "\n",
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad_spec!r}"):
                    load_config(root, require_config=True)

            # Restore valid config
            _scaffold_sdid_repo(root, spec_gap_telemetry=True)
            cfg = load_config(root, require_config=True)

            # 2. --record-gap without --topic exits 2 (argparse error)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                with self.assertRaises(SystemExit) as ctx_exit:
                    spec_main(["--repo-root", str(root), "--record-gap"])
            self.assertEqual(ctx_exit.exception.code, 2)

            # 3. Privacy scrubbing: absolute paths, secrets, and key=value tokens never enter JSONL
            scrubbed = scrub_query_terms(
                "how does /Users/alice/secret/repo/foo.py handle token=ghp_1234567890abcdef1234567890 retry logic?"
            )
            self.assertIn("retry", scrubbed)
            self.assertIn("logic", scrubbed)
            for term in scrubbed:
                self.assertNotIn("alice", term)
                self.assertNotIn("ghp_", term)
                self.assertNotIn("/", term)

            record_manual_spec_gap(
                root,
                cfg,
                topic="check /abs/path/secret.py api_key=sk-supersecret1234567890 cache ttl",
                files=["src/auth.py"],
            )
            log_text = (root / ".git" / SPEC_GAP_LOG_FILENAME).read_text(encoding="utf-8")
            self.assertNotIn("/abs/path", log_text)
            self.assertNotIn("sk-supersecret", log_text)
            self.assertNotIn("src/auth.py", log_text)
            self.assertIn("auth_core", log_text)

            # 4. Symlinked log file is rejected cleanly (never read or written)
            outside = Path(td).resolve() / "outside.jsonl"
            outside.write_text('{"ts":"2026-12-26T00:00:00Z","kind":"manual_gap","node_id":"auth_core"}\n', encoding="utf-8")
            gap_log = root / ".git" / SPEC_GAP_LOG_FILENAME
            gap_log.unlink()
            gap_log.symlink_to(outside)
            sym_summary = summarize_spec_gaps(root, window_days=14)
            self.assertFalse(sym_summary["log_exists"])
            self.assertEqual(sym_summary["total_gap_events"], 0)

    def test_cold_audit_hardening_cli_suppression_owner_nodes_secret_tails_bom_and_fences(self) -> None:
        """Regression tests for Tier 2 Pre-Release Cold Audit P1/P2 findings (`v0.11.0`)."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_sdid_repo(
                root,
                spec_gap_telemetry=True,
                search_miss_score_threshold=9999.0,  # Force below-threshold miss on real CAP hit
                prose_code_ref_hygiene=True,
            )
            _init_repo(root)
            _commit_all(root, "initial")
            cfg = load_config(root, require_config=True)

            # P1 #3: >32-char secrets and 40-hex SHAs must never leak suffix tails
            scrubbed = scrub_query_terms(
                "check ghp_1234567890abcdef1234567890abcdef1234 "
                "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890 "
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef retry"
            )
            self.assertEqual(scrubbed, ["check", "retry"])

            # P1 #2: record_search_outcome extracts owner_nodes (plural list) on CAP hits
            rc_s, out_s, err_s = _run_spec_cli(
                ["--repo-root", str(root), "--search", "token verification", "--json"]
            )
            self.assertEqual(rc_s, 0, err_s)
            self.assertTrue(len(json.loads(out_s)["search"]["hits"]) >= 1)
            gap_lines = [
                json.loads(ln)
                for ln in (root / ".git" / SPEC_GAP_LOG_FILENAME).read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            miss_events = [ev for ev in gap_lines if ev["kind"] == "search_miss"]
            self.assertEqual(len(miss_events), 1)
            self.assertEqual(miss_events[0]["node_id"], "auth_core")

            # P1 #1 (clean per-session fix, zero TTL file):
            # (a) CLI --search --session-id suppresses ONLY that exact session (never another parallel tab!)
            now_live = datetime.now(timezone.utc)
            rc_sid, _osid, esid = _run_spec_cli(
                ["--repo-root", str(root), "--search", "token verification", "--session-id", "sess-tab-a", "--json"]
            )
            self.assertEqual(rc_sid, 0, esid)
            payload_tab_a = {
                "hookEventName": "PreToolUse",
                "conversationId": "sess-tab-a",
                "toolCall": {"name": "Read", "args": {"file_path": str(root / "src" / "auth.py")}},
                "_rule0_hook_root": str(root),
                "_rule0_repo_root": str(root),
                "_rule0_cmd_worktree": str(root),
            }
            self.assertIsNone(
                evaluate_read_before_spec_hook(
                    payload_tab_a, repo_root=root, hook_root=root, config=cfg, cmd_worktree=root, now=now_live
                )
            )
            # Parallel tab B is completely unaffected (strict per-session isolation!)
            payload_tab_b = {**payload_tab_a, "conversationId": "sess-tab-b"}
            adv_tab_b = evaluate_read_before_spec_hook(
                payload_tab_b, repo_root=root, hook_root=root, config=cfg, cmd_worktree=root, now=now_live
            )
            self.assertIsNotNone(adv_tab_b)
            assert adv_tab_b is not None
            self.assertEqual(adv_tab_b["decision"], "allow")

            # (b) PreToolUse on Bash/run_command running `sdid spec --search` stamps that exact Claude Code / Antigravity session!
            plugin_inst = SdidPlugin()
            plugin_inst.on_pre_tool_use(
                root,
                cfg,
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "sess-claude-bash",
                    "toolCall": {
                        "name": "Bash",
                        "args": {"CommandLine": "sdid spec --repo-root . --search 'token verification'"},
                    },
                    "_rule0_hook_root": str(root),
                    "_rule0_repo_root": str(root),
                    "_rule0_cmd_worktree": str(root),
                },
            )
            self.assertIsNone(
                evaluate_read_before_spec_hook(
                    {**payload_tab_a, "conversationId": "sess-claude-bash"},
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                    now=now_live,
                )
            )

            # (c) Direct Read into `spec/` marks that exact session as having consulted `spec/`!
            self.assertIsNone(
                evaluate_read_before_spec_hook(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "sess-direct-spec-read",
                        "toolCall": {"name": "Read", "args": {"file_path": str(root / "spec" / "capabilities" / "CAP-001.md")}},
                        "_rule0_hook_root": str(root),
                        "_rule0_repo_root": str(root),
                        "_rule0_cmd_worktree": str(root),
                    },
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                    now=now_live,
                )
            )
            self.assertIsNone(
                evaluate_read_before_spec_hook(
                    {**payload_tab_a, "conversationId": "sess-direct-spec-read"},
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                    now=now_live,
                )
            )

            # (d) Antigravity env var ANTIGRAVITY_CONVERSATION_ID is picked up automatically by CLI `--search`
            import os
            prev_agy = os.environ.get("ANTIGRAVITY_CONVERSATION_ID")
            os.environ["ANTIGRAVITY_CONVERSATION_ID"] = "sess-agy-env"
            try:
                rc_env, _oenv, eenv = _run_spec_cli(
                    ["--repo-root", str(root), "--search", "token verification", "--json"]
                )
                self.assertEqual(rc_env, 0, eenv)
            finally:
                if prev_agy is None:
                    os.environ.pop("ANTIGRAVITY_CONVERSATION_ID", None)
                else:
                    os.environ["ANTIGRAVITY_CONVERSATION_ID"] = prev_agy
            self.assertIsNone(
                evaluate_read_before_spec_hook(
                    {**payload_tab_a, "conversationId": "sess-agy-env"},
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                    now=now_live,
                )
            )

            # P1 #4: Embedded NUL in artifactDirectoryPath & invalid plugins.sdid stay strictly non-blocking
            bad_nul_payload = {
                **payload_tab_a,
                "conversationId": "conv-nul",
                "artifactDirectoryPath": "/tmp/bad\x00dir",
            }
            res_nul = evaluate_read_before_spec_hook(
                bad_nul_payload,
                repo_root=root,
                hook_root=root,
                config=cfg,
                cmd_worktree=root,
                now=now_live + timedelta(seconds=3700),
            )
            self.assertIsNotNone(res_nul)
            assert res_nul is not None
            self.assertEqual(res_nul["decision"], "allow")

            class _BadPluginConfig:
                plugins = {"sdid": {"nonexistent_key_xyz": True}}

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                res_bad_cfg = SdidPlugin().on_read_tool_use(root, _BadPluginConfig(), payload_tab_a)
            self.assertIsNone(res_bad_cfg)
            self.assertIn("WARNING:", err_buf.getvalue())

            # P2 #1: summarize_spec_gaps reports 0.0% self-sufficiency (not None) when search_misses > 0 and spec_lookups == 0
            gap_log = root / ".git" / SPEC_GAP_LOG_FILENAME
            gap_log.write_text(
                json.dumps({"ts": now_live.strftime("%Y-%m-%dT%H:%M:%SZ"), "kind": "search_miss", "node_id": "auth_core"}) + "\n",
                encoding="utf-8",
            )
            summ = summarize_spec_gaps(root, window_days=14, now=now_live + timedelta(seconds=10))
            self.assertEqual(summ["spec_self_sufficiency_pct"], 0.0)
            self.assertEqual(summ["code_fallback_rate_pct"], 100.0)

            # P2 #2: UTF-8 BOM frontmatter & 4-backtick nested code fences are stripped cleanly in prose hygiene
            (root / "spec" / "capabilities" / "CAP-002.md").write_bytes(
                (
                    "\ufeff---\n"
                    "id: CAP-002\n"
                    "title: BOM & 4-Backtick Fence\n"
                    "status: active\n"
                    "owner_node: billing_svc\n"
                    "tier: service\n"
                    "schemas: [spec/schemas/auth.schema.json]\n"
                    "decisions: [DEC-001]\n"
                    "contracts: []\n"
                    "source_issues: [2]\n"
                    "source_prs: []\n"
                    "evidence_refs: [src/auth.py, src/router.py, src/billing.py]\n"
                    "---\n\n"
                    "## Purpose & Behavior\nClean behavioral description.\n\n"
                    "````markdown\n"
                    "```text\n"
                    "example\n"
                    "```\n"
                    "src/auth.py src/router.py src/billing.py\n"
                    "````\n\n"
                    "## Fail-Closed Invariants\nRejects negatives.\n\n"
                    "## Abstract Operator Affordances\nReturns receipt.\n"
                ).encode("utf-8")
            )
            self.assertIsNone(advise_prose_code_ref_hygiene(root, cfg))

            # RULE0_DISABLE_TELEMETRY=1 suppresses spec_gap JSONL writes even when spec_gap_telemetry=True
            from unittest import mock
            from sdid._spec_gaps import record_search_outcome

            gap_log.unlink()
            with mock.patch.dict(os.environ, {"RULE0_DISABLE_TELEMETRY": "1"}, clear=False):
                self.assertFalse(
                    record_spec_lookup_receipt(root, cfg, kind="context_for", node_ids=["auth_core"], now=now_live)
                )
                self.assertFalse(
                    record_search_outcome(
                        root, cfg, query="missing topic", hits=[], now=now_live
                    )
                )
                self.assertFalse(gap_log.exists())


if __name__ == "__main__":
    unittest.main()
