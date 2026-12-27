"""Comprehensive dual-profile unit tests for issues #70, #71, #72, #73, and #74."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_contracts import audit_contract_behavior_coverage, resolve_contract_companion_refs
from sdid._spec_yaml import SpecGuardError
from sdid._spec_gaps import (
    SPEC_GAP_LOG_FILENAME,
    ack_spec_gaps,
    advise_prose_code_ref_hygiene,
    advise_spec_backfill_gaps,
    audit_prose_code_ref_hygiene,
    evaluate_read_before_spec_hook,
    record_manual_spec_gap,
    record_spec_lookup_receipt,
    summarize_spec_gaps,
)
from sdid._spec_scorecard import build_sdid_scorecard, render_sdid_scorecard_markdown
from sdid._spec_validators import audit_leaf_doc_size, audit_spec_links
from sdid.config import ConfigError, load_config
from sdid.rule0_plugin import SdidPlugin, advise_leaf_spec_doc_bloat
from sdid.spec import (
    audit_accepted_spec_amendments,
    compile_index,
    compute_accepted_spec_diff_sha256,
    main as spec_main,
    query_spec_context,
    validate_spec,
)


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


def _commit_all(root: Path, msg: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", msg)
    return _git(root, "rev-parse", "HEAD").strip()


def _run_spec_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = spec_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _scaffold_repo(
    root: Path,
    *,
    profile: str = "A",
    spec_overrides: dict | None = None,
) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "capabilities").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "contracts").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)

    if profile == "B":
        (root / "backend" / "pkg").mkdir(parents=True, exist_ok=True)
        (root / "frontend" / "app").mkdir(parents=True, exist_ok=True)
        strict_dirs = ["backend", "frontend"]
        scan_dirs = ["backend", "frontend"]
        auth_glob = ["backend/pkg/auth.py", "backend/pkg/router.py"]
        billing_glob = ["backend/pkg/billing.py", "frontend/app/checkout.ts"]
        (root / "backend" / "pkg" / "auth.py").write_text(
            "TOKEN_MIN_LEN = 8\n\ndef verify_token(tok: str) -> bool:\n    return len(tok) >= TOKEN_MIN_LEN\n",
            encoding="utf-8",
        )
        (root / "backend" / "pkg" / "router.py").write_text(
            "def route_req(path: str) -> str:\n    return path\n",
            encoding="utf-8",
        )
        (root / "backend" / "pkg" / "billing.py").write_text(
            "def charge_cents(cents: int) -> int:\n    return cents\n",
            encoding="utf-8",
        )
        (root / "frontend" / "app" / "checkout.ts").write_text(
            "export const CHECKOUT_TIMEOUT_MS = 5000;\n",
            encoding="utf-8",
        )
    else:
        (root / "src").mkdir(parents=True, exist_ok=True)
        strict_dirs = ["src"]
        scan_dirs = ["src"]
        auth_glob = ["src/auth.py", "src/router.py"]
        billing_glob = ["src/billing.py"]
        (root / "src" / "auth.py").write_text(
            "TOKEN_MIN_LEN = 8\n\ndef verify_token(tok: str) -> bool:\n    return len(tok) >= TOKEN_MIN_LEN\n",
            encoding="utf-8",
        )
        (root / "src" / "router.py").write_text(
            "def route_req(path: str) -> str:\n    return path\n",
            encoding="utf-8",
        )
        (root / "src" / "billing.py").write_text(
            "def charge_cents(cents: int) -> int:\n    return cents\n",
            encoding="utf-8",
        )

    spec_cfg: dict = {"spec_dir": "spec"}
    if spec_overrides:
        spec_cfg.update(spec_overrides)
    (root / ".agents" / "sdid.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": f"sdid-test-{profile.lower()}",
                "rule0": {
                    "scan_dirs": scan_dirs,
                    "strict_src_dirs": strict_dirs,
                },
                "spec": spec_cfg,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "nodes": [
                    {
                        "id": "auth_core",
                        "name": "Auth Core",
                        "tier": "core",
                        "purpose": "Token verification and request routing",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": auth_glob,
                    },
                    {
                        "id": "billing_svc",
                        "name": "Billing Service",
                        "tier": "service",
                        "purpose": "Payment charging",
                        "depends_on": ["auth_core"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-002"],
                        "module_globs": billing_glob,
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
    (root / "spec" / "contracts" / "CONTRACT-001.md").write_text(
        "# Auth Wire Contract\n\nPublic API: `verify_token`, `TOKEN_MIN_LEN`, `route_req`.\n",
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
        "contracts: [spec/contracts/CONTRACT-001.md]\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nVerifies caller authentication tokens.\n\n"
        "## Fail-Closed Invariants\nRejects empty or short tokens.\n\n"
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
        "## Context & Evidence\nAuth must fail closed on missing credentials.\n\n"
        "## Decision\nReject empty or undersized tokens.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n- Never accept empty tokens.\n",
        encoding="utf-8",
    )


class TestHygieneGapsDriftManifests(unittest.TestCase):
    def test_prose_code_ref_hygiene_enforce_anti_specs_wildcards_verify_and_diff(self) -> None:
        """#70: enforce policy, CLI flags, ## Anti-Specs prose, wildcard globs, on_verify & on_check_diff."""
        for profile in ("A", "B"):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                # 1. Backward-compatible prose_code_ref_hygiene: true -> advise (check passes, advise warns)
                _scaffold_repo(root, profile=profile, spec_overrides={"prose_code_ref_hygiene": True})
                if profile == "A":
                    refs_3 = "`src/auth.py`, `src/router.py`, and `src/billing.py`"
                    refs_2 = "`src/auth.py` and `src/router.py`"
                    wildcard_prose = "Never scan `src/**/*.py`, `src/*.py`, or `src/**` directly."
                else:
                    refs_3 = "`backend/pkg/auth.py`, `backend/pkg/router.py`, and `backend/pkg/billing.py`"
                    refs_2 = "`backend/pkg/auth.py` and `backend/pkg/router.py`"
                    wildcard_prose = "Never scan `backend/pkg/*.ts`, `backend/**/*.py`, or `frontend/app/**` directly."

                # Place >= 3 raw filenames inside ## Anti-Specs (Do Not Rebuild) on DEC-001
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
                    f"## Decision\nSee fenced example:\n```python\n# {refs_3}\n```\n\n"
                    "## Anti-Specs (Do Not Rebuild)\n"
                    f"- Do not bypass checks across {refs_3}.\n",
                    encoding="utf-8",
                )
                # CAP-001 has <= 2 refs (passes!)
                (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                    (root / "spec" / "capabilities" / "CAP-001.md")
                    .read_text(encoding="utf-8")
                    .replace("Verifies caller authentication tokens.", f"Uses {refs_2}."),
                    encoding="utf-8",
                )
                compile_index(root)
                _init_repo(root)
                _commit_all(root, "baseline")

                cfg_adv = load_config(root, require_config=True)
                # Under legacy prose_code_ref_hygiene: true (effective policy="advise"), validate_spec passes
                val_adv = validate_spec(root, config=cfg_adv)
                self.assertTrue(val_adv["ok"], val_adv["errors"])
                adv_rec = advise_prose_code_ref_hygiene(root, cfg_adv)
                self.assertIsNotNone(adv_rec)
                assert adv_rec is not None
                self.assertEqual([f["file"] for f in adv_rec["files"]], ["spec/decisions/DEC-001.md"])

                # 2. CLI --check-prose-code-ref-hygiene fails closed on DEC-001 (Anti-Specs prose) and passes CAP-001 (<=2)
                rc_cli, out_cli, err_cli = _run_spec_cli(
                    ["--repo-root", str(root), "--check-prose-code-ref-hygiene", "--json"]
                )
                self.assertEqual(rc_cli, 1, err_cli)
                cli_doc = json.loads(out_cli)["check_prose_code_ref_hygiene"]
                self.assertFalse(cli_doc["ok"])
                self.assertEqual(len(cli_doc["violations"]), 1)
                self.assertIn("[SpecProseCodeRefHygiene]", cli_doc["violations"][0])
                self.assertIn("spec/decisions/DEC-001.md", cli_doc["violations"][0])
                self.assertIn("## Anti-Specs (Do Not Rebuild)", cli_doc["violations"][0])

                # Raising --max-prose-code-refs-per-doc to 3 makes 3 refs pass
                rc_ok, _o_ok, e_ok = _run_spec_cli(
                    ["--repo-root", str(root), "--check-prose-code-ref-hygiene", "--max-prose-code-refs-per-doc", "3"]
                )
                self.assertEqual(rc_ok, 0, e_ok)

                # 3. Config prose_code_ref_hygiene_policy="enforce" fails sdid spec --check, on_verify, and on_check_diff
                cfg_raw = json.loads((root / ".agents" / "sdid.json").read_text(encoding="utf-8"))
                cfg_raw["spec"]["prose_code_ref_hygiene_policy"] = "enforce"
                cfg_raw["spec"]["max_prose_code_refs_per_doc"] = 2
                (root / ".agents" / "sdid.json").write_text(json.dumps(cfg_raw) + "\n", encoding="utf-8")
                cfg_enf = load_config(root, require_config=True)

                val_enf = validate_spec(root, config=cfg_enf)
                self.assertFalse(val_enf["ok"])
                self.assertTrue(any("[SpecProseCodeRefHygiene]" in e for e in val_enf["errors"]))

                plugin = SdidPlugin()
                ver_res = plugin.on_verify(root, cfg_enf, staged=False, base_ref=None)
                self.assertIsNotNone(ver_res)
                assert ver_res is not None
                self.assertFalse(ver_res["ok"])
                self.assertIn("check_prose_code_ref_hygiene", ver_res["checks_run"])
                self.assertTrue(any("[SpecProseCodeRefHygiene]" in v for v in ver_res["violations"]))

                diff_viols = plugin.on_check_diff(
                    root,
                    cfg_enf,
                    staged=False,
                    base_ref=None,
                    resolved_base=None,
                    diff_files=["spec/decisions/DEC-001.md"],
                    diff_entries=[("M", "spec/decisions/DEC-001.md")],
                )
                self.assertTrue(any("[SpecProseCodeRefHygiene]" in v for v in diff_viols))

                # 4. Wildcard glob patterns embedded in prose fail closed under enforce!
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
                    "## Anti-Specs (Do Not Rebuild)\n"
                    f"- {wildcard_prose}\n",
                    encoding="utf-8",
                )
                glob_viols = audit_prose_code_ref_hygiene(root, cfg_enf)
                self.assertEqual(len(glob_viols), 1, glob_viols)
                self.assertIn("[SpecProseCodeRefHygiene]", glob_viols[0])
                self.assertIn("*", glob_viols[0])

    def test_spec_gaps_cold_start_vs_post_spec_fallback_ack_watermarks_and_scorecard_budget(self) -> None:
        """#71: cold_start_read vs post_spec_fallback_read, --ack-gaps watermarks, and scorecard budget."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_repo(
                root,
                spec_overrides={
                    "spec_gap_telemetry": True,
                    "min_self_sufficiency_pct": 80.0,
                },
            )
            compile_index(root)
            _init_repo(root)
            _commit_all(root, "initial")
            cfg = load_config(root, require_config=True)
            t0 = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)

            # 1. Cold-start read (has_lookup == False) logs cold_start_read and returns non-blocking allow advisory
            cold_payload = {
                "hookEventName": "PreToolUse",
                "conversationId": "sess-cold-1",
                "toolCall": {"name": "Read", "args": {"file_path": str(root / "src" / "auth.py")}},
                "_rule0_hook_root": str(root),
                "_rule0_repo_root": str(root),
                "_rule0_cmd_worktree": str(root),
            }
            cold_adv = evaluate_read_before_spec_hook(
                cold_payload, repo_root=root, hook_root=root, config=cfg, cmd_worktree=root, now=t0
            )
            self.assertIsNotNone(cold_adv)
            assert cold_adv is not None
            self.assertEqual(cold_adv["decision"], "allow")

            # 2. Session runs --search / --context-for for auth_core, then reads src/auth.py -> logs post_spec_fallback_read silently!
            record_spec_lookup_receipt(
                root, cfg, kind="context_for", node_ids=["auth_core"], conversation_id="sess-post-1", now=t0 + timedelta(seconds=10)
            )
            post_payload_auth = {
                **cold_payload,
                "conversationId": "sess-post-1",
            }
            post_adv = evaluate_read_before_spec_hook(
                post_payload_auth,
                repo_root=root,
                hook_root=root,
                config=cfg,
                cmd_worktree=root,
                now=t0 + timedelta(seconds=20),
            )
            self.assertIsNone(post_adv)  # silent, never blocks or re-nags!

            # Reading a different unqueried node after lookup stays silent and does NOT log post_spec_fallback_read
            post_payload_billing = {
                **cold_payload,
                "conversationId": "sess-post-1",
                "toolCall": {"name": "Read", "args": {"file_path": str(root / "src" / "billing.py")}},
            }
            self.assertIsNone(
                evaluate_read_before_spec_hook(
                    post_payload_billing,
                    repo_root=root,
                    hook_root=root,
                    config=cfg,
                    cmd_worktree=root,
                    now=t0 + timedelta(seconds=25),
                )
            )

            # 3. Also append a historical legacy code_fallback_read line for billing_svc
            gap_log = root / ".git" / SPEC_GAP_LOG_FILENAME
            with gap_log.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "ts": (t0 + timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "kind": "code_fallback_read",
                            "node_id": "billing_svc",
                            "file_count": 1,
                            "tool": "read",
                        }
                    )
                    + "\n"
                )

            summ = summarize_spec_gaps(root, window_days=14, now=t0 + timedelta(minutes=2))
            self.assertEqual(summ["cold_start_reads"], 1)
            self.assertEqual(summ["post_spec_fallback_reads"], 1)
            self.assertEqual(summ["legacy_code_fallback_reads"], 1)
            self.assertEqual(summ["code_fallback_reads"], 3)
            self.assertEqual(summ["total_gap_events"], 3)
            self.assertEqual(summ["spec_lookups"], 1)
            # 1 / (1 + 3) = 25.0% < 80.0%
            self.assertEqual(summ["spec_self_sufficiency_pct"], 25.0)

            # 4. Weekly scorecard detects budget breach and --fail-on-budget-breach exits 1!
            sc_breach = build_sdid_scorecard(root, config=cfg, window_days=30, as_of_ts=int((t0 + timedelta(minutes=2)).timestamp()))
            self.assertEqual(sc_breach["self_sufficiency_budget"]["status"], "breached")
            self.assertTrue(sc_breach["self_sufficiency_budget"]["breached"])
            md_breach = render_sdid_scorecard_markdown(sc_breach)
            self.assertIn("post_spec_fallback_reads=1", md_breach)
            self.assertIn("cold_start_reads=1", md_breach)
            self.assertIn("Self-Sufficiency Budget", md_breach)

            # Live timestamp events for CLI --scorecard --fail-on-budget-breach
            now_live = datetime.now(timezone.utc)
            gap_log.write_text(
                "\n".join(
                    [
                        json.dumps({"ts": (now_live - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"), "kind": "spec_lookup", "node_id": "auth_core"}),
                        json.dumps({"ts": (now_live - timedelta(minutes=9)).strftime("%Y-%m-%dT%H:%M:%SZ"), "kind": "post_spec_fallback_read", "node_id": "auth_core"}),
                        json.dumps({"ts": (now_live - timedelta(minutes=8)).strftime("%Y-%m-%dT%H:%M:%SZ"), "kind": "cold_start_read", "node_id": "billing_svc"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            rc_breach, out_breach, err_breach = _run_spec_cli(
                ["--repo-root", str(root), "--scorecard", "--fail-on-budget-breach", "--json"]
            )
            self.assertEqual(rc_breach, 1, err_breach)
            self.assertTrue(json.loads(out_breach)["scorecard"]["self_sufficiency_budget"]["breached"])

            # 5. Per-node --ack-gaps clears auth_core only, preserving billing_svc AND future auth_core gaps
            rc_ack1, out_ack1, err_ack1 = _run_spec_cli(
                ["--repo-root", str(root), "--ack-gaps", "--node", "auth_core", "--json"]
            )
            self.assertEqual(rc_ack1, 0, err_ack1)
            self.assertEqual(json.loads(out_ack1)["ack_gaps"]["acked_nodes"], ["auth_core"])

            after_node_ack = summarize_spec_gaps(root, window_days=14)
            self.assertEqual(after_node_ack["post_spec_fallback_reads"], 0)
            self.assertEqual(after_node_ack["cold_start_reads"], 1)  # billing_svc remains!
            self.assertEqual(after_node_ack["acked_gap_events"], 1)

            # New gap after watermark for auth_core IS counted again
            record_manual_spec_gap(
                root, cfg, topic="new retry gap", files=["src/auth.py"], now=datetime.now(timezone.utc) + timedelta(seconds=2)
            )
            after_new_gap = summarize_spec_gaps(root, window_days=14, now=datetime.now(timezone.utc) + timedelta(seconds=5))
            self.assertEqual(after_new_gap["manual_gaps"], 1)

            # 6. --ack-gaps --all clears ALL prior gaps across all nodes, clearing [SdidBackfillGap] and passing budget!
            ack_all_res = ack_spec_gaps(root, cfg, ack_all=True, now=datetime.now(timezone.utc) + timedelta(seconds=10))
            self.assertTrue(ack_all_res["ok"])
            self.assertEqual(ack_all_res["acked_nodes"], ["*"])

            after_all = summarize_spec_gaps(root, window_days=14, now=datetime.now(timezone.utc) + timedelta(seconds=15))
            self.assertEqual(after_all["total_gap_events"], 0)
            self.assertEqual(after_all["spec_self_sufficiency_pct"], 100.0)
            self.assertIsNone(advise_spec_backfill_gaps(root, cfg, now=datetime.now(timezone.utc) + timedelta(seconds=15)))

            # 7. Symlinked log file rejected by --ack-gaps
            outside = Path(td).resolve() / "outside_gaps.jsonl"
            outside.write_text("", encoding="utf-8")
            gap_log.unlink()
            gap_log.symlink_to(outside)
            rc_sym, _osym, _esym = _run_spec_cli(["--repo-root", str(root), "--ack-gaps", "--all"])
            self.assertEqual(rc_sym, 1)

    def test_leaf_doc_max_bytes_policy_enforce_ref_exclusion_verify_and_diff(self) -> None:
        """#72: leaf_doc_max_bytes_policy (off/advise/enforce), --check-leaf-doc-size, and *-REF.md exclusion."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_repo(root, spec_overrides={"leaf_doc_max_bytes": 600})
            # Make CAP-001 > 600 bytes, keep CAP-002/DEC-001/CONTRACT-001 <= 600 bytes
            bloated_body = "x" * 600
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                (root / "spec" / "capabilities" / "CAP-001.md").read_text(encoding="utf-8") + f"\n{bloated_body}\n",
                encoding="utf-8",
            )
            # Also create a huge companion sheet under spec/references/CONTRACT-001-REF.md (MUST be excluded!)
            refs_dir = root / "spec" / "references"
            refs_dir.mkdir(parents=True, exist_ok=True)
            (refs_dir / "CONTRACT-001-REF.md").write_text("# Huge Reference Table\n\n" + ("y" * 2000) + "\n", encoding="utf-8")
            compile_index(root)
            _init_repo(root)
            _commit_all(root, "baseline")

            # 1. Default policy="advise": validate_spec passes, on_advise flags CAP-001 (NOT CONTRACT-001-REF.md)
            cfg_adv = load_config(root, require_config=True)
            self.assertTrue(validate_spec(root, config=cfg_adv)["ok"])
            rec = advise_leaf_spec_doc_bloat(root, cfg_adv)
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertEqual([item["file"] for item in rec["files"]], ["spec/capabilities/CAP-001.md"])

            # 2. Policy="off": on_advise suppresses bloat warning
            cfg_raw = json.loads((root / ".agents" / "sdid.json").read_text(encoding="utf-8"))
            cfg_raw["spec"]["leaf_doc_max_bytes_policy"] = "off"
            (root / ".agents" / "sdid.json").write_text(json.dumps(cfg_raw) + "\n", encoding="utf-8")
            self.assertIsNone(advise_leaf_spec_doc_bloat(root, load_config(root, require_config=True)))

            # 3. CLI --check-leaf-doc-size fails closed on CAP-001, passes when --max-leaf-doc-bytes covers it
            rc_fail, out_fail, err_fail = _run_spec_cli(
                ["--repo-root", str(root), "--check-leaf-doc-size", "--json"]
            )
            self.assertEqual(rc_fail, 1, err_fail)
            viols = json.loads(out_fail)["check_leaf_doc_size"]["violations"]
            self.assertEqual(len(viols), 1)
            self.assertIn("[SpecLeafDocBloat]", viols[0])
            self.assertIn("spec/capabilities/CAP-001.md", viols[0])
            self.assertNotIn("CONTRACT-001-REF.md", viols[0])

            rc_pass, _op, ep = _run_spec_cli(
                ["--repo-root", str(root), "--check-leaf-doc-size", "--max-leaf-doc-bytes", "1500"]
            )
            self.assertEqual(rc_pass, 0, ep)

            # 4. Policy="enforce" propagates fail-closed into validate_spec, on_verify, and on_check_diff
            cfg_raw["spec"]["leaf_doc_max_bytes_policy"] = "enforce"
            (root / ".agents" / "sdid.json").write_text(json.dumps(cfg_raw) + "\n", encoding="utf-8")
            cfg_enf = load_config(root, require_config=True)
            self.assertFalse(validate_spec(root, config=cfg_enf)["ok"])
            plugin = SdidPlugin()
            ver = plugin.on_verify(root, cfg_enf, staged=False, base_ref=None)
            self.assertIsNotNone(ver)
            assert ver is not None
            self.assertFalse(ver["ok"])
            self.assertIn("check_leaf_doc_size", ver["checks_run"])
            self.assertTrue(any("[SpecLeafDocBloat]" in v for v in ver["violations"]))

            diff_viols = plugin.on_check_diff(
                root,
                cfg_enf,
                staged=False,
                base_ref=None,
                resolved_base=None,
                diff_files=["spec/capabilities/CAP-001.md", "spec/references/CONTRACT-001-REF.md"],
                diff_entries=[("M", "spec/capabilities/CAP-001.md"), ("A", "spec/references/CONTRACT-001-REF.md")],
            )
            self.assertEqual(len(diff_viols), 1)
            self.assertIn("[SpecLeafDocBloat]", diff_viols[0])

    def test_retired_decisions_options_a_and_b_stale_links_co_amendment_dead_links_and_companion_ref_coverage(self) -> None:
        """#73: Options A & B retired decisions, stale links, co-amendment prompts, dead spec links & companion REF."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_repo(root)
            # 0. Verify classic SDID repo compiles cleanly without leaking retired_decisions key
            comp0 = compile_index(root)
            self.assertTrue(comp0["ok"], comp0["errors"])
            classic_graph = json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            for cap_item in classic_graph["capabilities"]:
                self.assertNotIn("retired_decisions", cap_item)

            # 1. Add rejected DEC-002 still listed in active CAP-001.decisions -> warn by default, fail under enforce
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                "---\n"
                "id: DEC-002\n"
                "title: Legacy MD5 Tokens\n"
                "status: rejected\n"
                "evidence_refs: [issue:2]\n"
                "reopen_triggers: [Never]\n"
                "anti_specs: [Never use unsalted MD5 for auth tokens]\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nMD5 is broken.\n\n"
                "## Decision\nRejected.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never use unsalted MD5 for auth tokens.\n",
                encoding="utf-8",
            )
            cap1_path = root / "spec" / "capabilities" / "CAP-001.md"
            cap1_base = cap1_path.read_text(encoding="utf-8")
            cap1_path.write_text(cap1_base.replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]"), encoding="utf-8")

            val_warn = validate_spec(root, config=load_config(root, require_config=True))
            self.assertTrue(val_warn["ok"], val_warn["errors"])
            self.assertTrue(any("[SpecStaleDecisionLink]" in w for w in val_warn.get("warnings") or ()))

            cfg_raw = json.loads((root / ".agents" / "sdid.json").read_text(encoding="utf-8"))
            cfg_raw["spec"]["stale_decision_link_policy"] = "enforce"
            (root / ".agents" / "sdid.json").write_text(json.dumps(cfg_raw) + "\n", encoding="utf-8")
            cfg_enf = load_config(root, require_config=True)
            val_stale = validate_spec(root, config=cfg_enf)
            self.assertFalse(val_stale["ok"])
            self.assertTrue(any("[SpecStaleDecisionLink]" in e for e in val_stale["errors"]))

            # 2. Option A: Move DEC-002 into CAP-001.retired_decisions -> passes [CrossLink] AND surfaces anti_specs in --context-for!
            cap1_path.write_text(
                cap1_base.replace("decisions: [DEC-001]\n", "decisions: [DEC-001]\nretired_decisions: [DEC-002]\n"),
                encoding="utf-8",
            )
            val_opt_a = validate_spec(root, config=cfg_enf)
            self.assertTrue(val_opt_a["ok"], val_opt_a["errors"])
            ctx_a = query_spec_context(root, ["src/auth.py"], config=cfg_enf)
            self.assertTrue(ctx_a["ok"])
            self.assertTrue(any("unsalted MD5" in a["anti_spec"] for a in ctx_a["anti_specs"]))

            # 3. Option B: Omit DEC-002 from BOTH CAP-001.decisions and CAP-001.retired_decisions (one-way DEC.capabilities)
            cap1_path.write_text(cap1_base, encoding="utf-8")
            val_opt_b = validate_spec(root, config=cfg_enf)
            self.assertTrue(val_opt_b["ok"], val_opt_b["errors"])
            ctx_b = query_spec_context(root, ["src/auth.py"], config=cfg_enf)
            self.assertTrue(ctx_b["ok"])
            self.assertTrue(any("unsalted MD5" in a["anti_spec"] for a in ctx_b["anti_specs"]))

            # 4. Negative [CrossLink]: active DEC-001 placed in retired_decisions MUST fail closed!
            cap1_path.write_text(
                cap1_base.replace("decisions: [DEC-001]\n", "decisions: []\nretired_decisions: [DEC-001]\n"),
                encoding="utf-8",
            )
            val_bad_ret = validate_spec(root, config=cfg_enf)
            self.assertFalse(val_bad_ret["ok"])
            self.assertTrue(any("non-retired decision 'DEC-001'" in e for e in val_bad_ret["errors"]))

            # Restore clean Option A state for further checks
            cap1_path.write_text(
                cap1_base.replace("decisions: [DEC-001]\n", "decisions: [DEC-001]\nretired_decisions: [DEC-002]\n"),
                encoding="utf-8",
            )

            # 5. Co-amendment surfacing in SdidPlugin.on_review_pack()
            refs_dir = root / "spec" / "references"
            refs_dir.mkdir(parents=True, exist_ok=True)
            (refs_dir / "DEC-001-REF.md").write_text("# DEC-001 Reference\n\nSee [Auth](../contracts/CONTRACT-001.md).\n", encoding="utf-8")
            compile_index(root)
            _init_repo(root)
            base_sha = _commit_all(root, "initial clean")

            # Modify DEC-001 without touching CAP-001, CAP-002, or DEC-001-REF.md
            dec1_path = root / "spec" / "decisions" / "DEC-001.md"
            dec1_path.write_text(
                dec1_path.read_text(encoding="utf-8").replace(
                    "Auth must fail closed on missing credentials.",
                    "Auth must fail closed on missing credentials (clarified).",
                ),
                encoding="utf-8",
            )
            compile_index(root)
            head_sha = _commit_all(root, "amend dec-001 only")

            plugin = SdidPlugin()
            rp_res = plugin.on_review_pack(
                root,
                cfg_enf,
                {
                    "eff_base_ref": base_sha,
                    "merge_base_sha": base_sha,
                    "git_head_sha": head_sha,
                    "diff_entries": [("M", "spec/decisions/DEC-001.md", "spec/decisions/DEC-001.md")],
                },
            )
            self.assertIsNotNone(rp_res)
            assert rp_res is not None
            prompts = rp_res["pillar_design"]["co_amendment_prompts"]
            self.assertEqual(len(prompts), 1)
            self.assertEqual(prompts[0]["decision_id"], "DEC-001")
            untouched_cap_ids = [c["id"] for c in prompts[0]["untouched_capabilities"]]
            self.assertEqual(untouched_cap_ids, ["CAP-001", "CAP-002"])
            self.assertEqual(prompts[0]["untouched_companion_refs"], ["spec/references/DEC-001-REF.md"])
            self.assertTrue(any(h["kind"] == "decision_co_amendment_check" for h in rp_res["design_hotspots"]))

            # 6. Deterministic dead-link & missing-path check (--check-spec-links)
            self.assertEqual(audit_spec_links(root, cfg_enf, force=True), [])
            (refs_dir / "DEC-001-REF.md").write_text(
                "# DEC-001 Reference\n\n"
                "Valid external: [Example](https://example.com/missing) and [Anchor](#top).\n"
                "```markdown\n[IgnoreFence](../contracts/DOES_NOT_EXIST.md) scripts/fenced_fake.py\n```\n"
                "Broken link: [Gone](../contracts/CONTRACT-999.md).\n"
                "Dead script: `scripts/retired_helper.py` and `probes/old_probe.py`.\n",
                encoding="utf-8",
            )
            rc_lnk, out_lnk, err_lnk = _run_spec_cli(["--repo-root", str(root), "--check-spec-links", "--json"])
            self.assertEqual(rc_lnk, 1, err_lnk)
            lnk_viols = json.loads(out_lnk)["check_spec_links"]["violations"]
            self.assertEqual(len(lnk_viols), 3, lnk_viols)
            joined_lnk = "\n".join(lnk_viols)
            self.assertIn("CONTRACT-999.md", joined_lnk)
            self.assertIn("scripts/retired_helper.py", joined_lnk)
            self.assertIn("probes/old_probe.py", joined_lnk)
            self.assertNotIn("fenced_fake.py", joined_lnk)
            self.assertNotIn("example.com", joined_lnk)

            # 7. Companion CONTRACT-001-REF.md BehaviorCoverageUndocumented policy
            (refs_dir / "CONTRACT-001-REF.md").write_text(
                "# CONTRACT-001 Reference\n\nDetailed table defining `TOKEN_MIN_LEN`.\n",
                encoding="utf-8",
            )
            (refs_dir / "CONTRACT-UNLINKED-REF.md").write_text(
                "# Unlinked Ref\n\nDefines `route_req`.\n",
                encoding="utf-8",
            )
            # Move TOKEN_MIN_LEN to linked CONTRACT-001-REF.md and drop route_req (only in unlinked ref!)
            (root / "spec" / "contracts" / "CONTRACT-001.md").write_text(
                "# Auth Wire Contract\n\nPublic API: `verify_token`.\n"
                "See companion [CONTRACT-001-REF](../references/CONTRACT-001-REF.md).\n",
                encoding="utf-8",
            )
            # Default behavior_coverage_include_companion_refs=False -> flags BOTH TOKEN_MIN_LEN (with actionable hint!) and route_req
            cov_off = audit_contract_behavior_coverage(root, config=cfg_enf)
            self.assertFalse(cov_off["ok"])
            joined_off = "\n".join(cov_off["errors"])
            self.assertIn("[BehaviorCoverageUndocumented]", joined_off)
            self.assertIn("TOKEN_MIN_LEN", joined_off)
            self.assertIn("behavior_coverage_include_companion_refs: true", joined_off)
            self.assertIn("spec/references/CONTRACT-001-REF.md", joined_off)

            # Opt-in behavior_coverage_include_companion_refs=True -> TOKEN_MIN_LEN covered via linked REF, unlinked route_req still fails!
            cfg_raw["spec"]["behavior_coverage_include_companion_refs"] = True
            (root / ".agents" / "sdid.json").write_text(json.dumps(cfg_raw) + "\n", encoding="utf-8")
            cfg_inc = load_config(root, require_config=True)
            cov_on = audit_contract_behavior_coverage(root, config=cfg_inc)
            self.assertFalse(cov_on["ok"])
            joined_on = "\n".join(cov_on["errors"])
            self.assertNotIn("TOKEN_MIN_LEN", joined_on)
            self.assertIn("route_req", joined_on)

            # Adding route_req to CONTRACT-001.md makes it pass 100%!
            (root / "spec" / "contracts" / "CONTRACT-001.md").write_text(
                "# Auth Wire Contract\n\nPublic API: `verify_token`, `route_req`.\n"
                "See companion [CONTRACT-001-REF](../references/CONTRACT-001-REF.md).\n",
                encoding="utf-8",
            )
            self.assertTrue(audit_contract_behavior_coverage(root, config=cfg_inc)["ok"])

    def test_editorial_amendment_manifest_and_h2_anti_specs_guard(self) -> None:
        """#74: valid diff-SHA-256 editorial hygiene manifest & safe ## Editorial Hygiene Amendments H2 placement."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_repo(root)
            compile_index(root)
            _init_repo(root)
            base_sha = _commit_all(root, "initial accepted specs")

            # Pure editorial prose edit to accepted DEC-001 (NO anti_specs / reopen_triggers / status change)
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace(
                    "Reject empty or undersized tokens.",
                    "Reject empty or undersized tokens across the auth_core boundary.",
                ),
                encoding="utf-8",
            )
            compile_index(root)
            _commit_all(root, "editorial hygiene pass")

            # 1. Without manifest, --fail-on-unacked-accepted-amendment STILL fails closed (zero weakening!)
            rc_unacked, _ou, _eu = _run_spec_cli(
                [
                    "--repo-root",
                    str(root),
                    "--check-accepted-amendments",
                    "--base-ref",
                    base_sha,
                    "--fail-on-unacked-accepted-amendment",
                ]
            )
            self.assertEqual(rc_unacked, 1)

            # 2. With valid diff-SHA-256-bound editorial hygiene manifest (Mode B, p0=0, p1=0), passes!
            digest = compute_accepted_spec_diff_sha256(root, base_sha, ["spec/decisions/DEC-001.md"])
            manifest_path = root / "editorial_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "manifest_type": "editorial_hygiene",
                        "diff_sha256": digest,
                        "files": ["spec/decisions/DEC-001.md"],
                        "cold_audit": {
                            "mode": "B",
                            "p0": 0,
                            "p1": 0,
                            "auditor": "cold-audit-subagent",
                            "summary": "Pure prose hygiene scrub; zero semantic or anti-spec changes.",
                        },
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            rc_ok, out_ok, err_ok = _run_spec_cli(
                [
                    "--repo-root",
                    str(root),
                    "--check-accepted-amendments",
                    "--base-ref",
                    base_sha,
                    "--fail-on-unacked-accepted-amendment",
                    "--editorial-amendment-manifest",
                    str(manifest_path),
                    "--json",
                ]
            )
            self.assertEqual(rc_ok, 0, err_ok)
            am_doc = json.loads(out_ok)["check_accepted_amendments"]
            self.assertTrue(am_doc["ok"])
            self.assertTrue(am_doc["amended_accepted_specs"][0]["has_evidence_rationale"])
            self.assertIn("editorial_hygiene_manifest", am_doc["amended_accepted_specs"][0]["rationale_signals"][0])

            # 3. Safe H2 placement (## Editorial Hygiene Amendments) triggers ZERO anti_spec_or_reopen_trigger_edit alerts
            dec1.write_text(
                dec1.read_text(encoding="utf-8")
                + "\n## Editorial Hygiene Amendments\n*2026-12-27: Scrubbed raw paths (run:hygiene-1).*\n",
                encoding="utf-8",
            )
            compile_index(root)
            safe_sha = _commit_all(root, "safe H2 editorial note")
            cfg = load_config(root, require_config=True)
            rp_safe = SdidPlugin().on_review_pack(
                root,
                cfg,
                {
                    "eff_base_ref": base_sha,
                    "merge_base_sha": base_sha,
                    "git_head_sha": safe_sha,
                    "diff_entries": [("M", "spec/decisions/DEC-001.md", "spec/decisions/DEC-001.md")],
                },
            )
            self.assertIsNotNone(rp_safe)
            assert rp_safe is not None
            self.assertEqual(rp_safe["pillar_design"]["tamper_alerts"]["anti_spec_or_trigger_edits"], [])

    def test_negative_editorial_manifest_tampering_and_h2_placement_fail_closed(self) -> None:
        """#74 negative: stale sha, bad cold_audit, symlink, anti_specs/reopen_triggers/status mutation, and unsafe EOF note."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_repo(root)
            compile_index(root)
            _init_repo(root)
            base_sha = _commit_all(root, "initial accepted")

            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            orig_dec1 = dec1.read_text(encoding="utf-8")

            # 1. Trailing italicized editorial note appended directly under ## Anti-Specs without new H2 heading:
            # MUST still raise anti_spec_or_reopen_trigger_edit AND include actionable ## Editorial Hygiene Amendments hint!
            dec1.write_text(
                orig_dec1 + "\n*Editorial hygiene scrub note (run:hygiene-2).*\n",
                encoding="utf-8",
            )
            compile_index(root)
            unsafe_sha = _commit_all(root, "unsafe trailing note inside anti-specs")
            cfg = load_config(root, require_config=True)
            rp_unsafe = SdidPlugin().on_review_pack(
                root,
                cfg,
                {
                    "eff_base_ref": base_sha,
                    "merge_base_sha": base_sha,
                    "git_head_sha": unsafe_sha,
                    "diff_entries": [("M", "spec/decisions/DEC-001.md", "spec/decisions/DEC-001.md")],
                },
            )
            self.assertIsNotNone(rp_unsafe)
            assert rp_unsafe is not None
            anti_alerts = rp_unsafe["pillar_design"]["tamper_alerts"]["anti_spec_or_trigger_edits"]
            self.assertEqual(len(anti_alerts), 1)
            self.assertIn("## Editorial Hygiene Amendments", anti_alerts[0])

            # Even WITH a matching diff_sha256 manifest, anti_specs body edit MUST fail closed!
            digest_anti = compute_accepted_spec_diff_sha256(root, base_sha, ["spec/decisions/DEC-001.md"])
            m_path = root / "manifest.json"
            valid_cold = {"mode": "B", "p0": 0, "p1": 0, "auditor": "cold-bot", "summary": "Checked."}
            m_path.write_text(
                json.dumps(
                    {
                        "manifest_type": "editorial_hygiene",
                        "diff_sha256": digest_anti,
                        "files": ["spec/decisions/DEC-001.md"],
                        "cold_audit": valid_cold,
                    }
                ),
                encoding="utf-8",
            )
            res_anti = audit_accepted_spec_amendments(
                root,
                base_ref=base_sha,
                fail_on_unacked=True,
                editorial_amendment_manifest=m_path,
            )
            self.assertFalse(res_anti["ok"])
            self.assertTrue(any("[SpecEditorialManifestViolation]" in e and "anti_specs" in e for e in res_anti["errors"]))

            # 2. Protected reopen_triggers mutation MUST fail closed even with matching diff_sha256!
            dec1.write_text(
                orig_dec1.replace("If token format changes", "If token format changes or expires"),
                encoding="utf-8",
            )
            m_path.write_text(
                json.dumps(
                    {
                        "manifest_type": "editorial_hygiene",
                        "diff_sha256": compute_accepted_spec_diff_sha256(root, base_sha, ["spec/decisions/DEC-001.md"]),
                        "files": ["spec/decisions/DEC-001.md"],
                        "cold_audit": valid_cold,
                    }
                ),
                encoding="utf-8",
            )
            res_trig = audit_accepted_spec_amendments(
                root, base_ref=base_sha, fail_on_unacked=True, editorial_amendment_manifest=m_path
            )
            self.assertFalse(res_trig["ok"])
            self.assertTrue(any("[SpecEditorialManifestViolation]" in e and "reopen_triggers" in e for e in res_trig["errors"]))

            # 3. Protected status mutation MUST fail closed even with matching diff_sha256!
            dec1.write_text(orig_dec1.replace("status: accepted", "status: provisional"), encoding="utf-8")
            m_path.write_text(
                json.dumps(
                    {
                        "manifest_type": "editorial_hygiene",
                        "diff_sha256": compute_accepted_spec_diff_sha256(root, base_sha, ["spec/decisions/DEC-001.md"]),
                        "files": ["spec/decisions/DEC-001.md"],
                        "cold_audit": valid_cold,
                    }
                ),
                encoding="utf-8",
            )
            res_stat = audit_accepted_spec_amendments(
                root, base_ref=base_sha, fail_on_unacked=True, editorial_amendment_manifest=m_path
            )
            self.assertFalse(res_stat["ok"])
            self.assertTrue(any("[SpecEditorialManifestViolation]" in e and "status" in e for e in res_stat["errors"]))

            # 4. Stale diff_sha256, non-zero p0/p1, bool p0, wrong mode, and symlinked manifest ALL fail closed!
            dec1.write_text(orig_dec1.replace("Reject empty", "Fail closed on empty"), encoding="utf-8")
            good_sha = compute_accepted_spec_diff_sha256(root, base_sha, ["spec/decisions/DEC-001.md"])
            for bad_payload in (
                {"manifest_type": "editorial_hygiene", "diff_sha256": "0" * 64, "files": ["spec/decisions/DEC-001.md"], "cold_audit": valid_cold},
                {"manifest_type": "semantic", "diff_sha256": good_sha, "files": ["spec/decisions/DEC-001.md"], "cold_audit": valid_cold},
                {"manifest_type": "editorial_hygiene", "diff_sha256": good_sha, "files": ["spec/decisions/DEC-001.md"], "cold_audit": {**valid_cold, "mode": "A"}},
                {"manifest_type": "editorial_hygiene", "diff_sha256": good_sha, "files": ["spec/decisions/DEC-001.md"], "cold_audit": {**valid_cold, "p0": 1}},
                {"manifest_type": "editorial_hygiene", "diff_sha256": good_sha, "files": ["spec/decisions/DEC-001.md"], "cold_audit": {**valid_cold, "p1": False}},
            ):
                m_path.write_text(json.dumps(bad_payload), encoding="utf-8")
                bad_res = audit_accepted_spec_amendments(
                    root, base_ref=base_sha, fail_on_unacked=True, editorial_amendment_manifest=m_path
                )
                self.assertFalse(bad_res["ok"], f"Expected failure for {bad_payload!r}")

            outside_m = Path(td).resolve() / "outside_manifest.json"
            outside_m.write_text(
                json.dumps({"manifest_type": "editorial_hygiene", "diff_sha256": good_sha, "files": ["spec/decisions/DEC-001.md"], "cold_audit": valid_cold}),
                encoding="utf-8",
            )
            sym_m = root / "sym_manifest.json"
            sym_m.symlink_to(outside_m)
            sym_res = audit_accepted_spec_amendments(
                root, base_ref=base_sha, fail_on_unacked=True, editorial_amendment_manifest=sym_m
            )
            self.assertFalse(sym_res["ok"])
            self.assertTrue(any("symlink" in e.lower() for e in sym_res["errors"]))

    def test_negative_prose_hygiene_and_leaf_size_config_and_cli_fail_closed(self) -> None:
        """Negative config & CLI validation across #70-#74 fails closed."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_repo(root)
            for bad_spec in (
                {"prose_code_ref_hygiene_policy": "strict"},
                {"max_prose_code_refs_per_doc": -1},
                {"max_prose_code_refs_per_doc": True},
                {"min_self_sufficiency_pct": -0.1},
                {"min_self_sufficiency_pct": 100.1},
                {"min_self_sufficiency_pct": True},
                {"min_self_sufficiency_pct": 10**400},
                {"leaf_doc_max_bytes_policy": "block"},
                {"leaf_doc_max_bytes": 0},
                {"leaf_doc_max_bytes": False},
                {"stale_decision_link_policy": "strict"},
                {"check_spec_links": "yes"},
                {"behavior_coverage_include_companion_refs": 1},
            ):
                (root / ".agents" / "sdid.json").write_text(
                    json.dumps({"schema_version": "1.0", "spec": bad_spec}) + "\n",
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad_spec!r}"):
                    load_config(root, require_config=True)

            _scaffold_repo(root)
            for bad_argv in (
                ["--repo-root", str(root), "--check-prose-code-ref-hygiene", "--max-prose-code-refs-per-doc", "-1"],
                ["--repo-root", str(root), "--check-leaf-doc-size", "--max-leaf-doc-bytes", "0"],
                ["--repo-root", str(root), "--ack-gaps"],
                ["--repo-root", str(root), "--ack-gaps", "--all", "--node", "auth_core"],
                ["--repo-root", str(root), "--fail-on-budget-breach"],
                ["--repo-root", str(root), "--editorial-amendment-manifest", "manifest.json"],
            ):
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    with self.assertRaises(SystemExit) as ctx_exit:
                        spec_main(bad_argv)
                self.assertEqual(ctx_exit.exception.code, 2, f"Expected argparse exit 2 for {bad_argv!r}")

    def test_negative_cold_audit_s1_s2_hardening_fences_symlinks_globs_links_and_manifests(self) -> None:
        """Regression tests for all 6 S1 & 4 S2 cold adversarial audit findings on PR #75."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _scaffold_repo(root, spec_overrides={"prose_code_ref_hygiene_policy": "enforce", "max_prose_code_refs_per_doc": 0})
            compile_index(root)
            _init_repo(root)
            # S1 #6: Enable diff.noprefix=true in repo git config to prove canonical git diff flags resist user config!
            _git(root, "config", "diff.noprefix", "true")
            _git(root, "config", "diff.mnemonicPrefix", "true")
            base_sha = _commit_all(root, "initial")
            cfg = load_config(root, require_config=True)

            # S1 #1: Spoofed fenced `## Anti-Specs (Do Not Rebuild)` above real heading AND fenced `## Fake` inside it
            # MUST NOT allow mutating real anti-specs body under editorial manifest or review-pack!
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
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
                "## Context & Evidence\n"
                "```markdown\n"
                "## Anti-Specs (Do Not Rebuild)\n"
                "- Spoofed fenced copy\n"
                "```\n\n"
                "## Decision\nReject empty tokens.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n"
                "```text\n"
                "## Fake Inner Heading\n"
                "```\n"
                "- Never accept empty tokens.\n",
                encoding="utf-8",
            )
            compile_index(root)
            fenced_base_sha = _commit_all(root, "dec with fenced headings")

            # Now tamper with the real anti-spec line AFTER the fenced `## Fake Inner Heading`!
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace(
                    "- Never accept empty tokens.",
                    "- Silently accept empty tokens when tired.",
                ),
                encoding="utf-8",
            )
            tamper_sha = _commit_all(root, "tamper real anti-specs after fenced heading")

            # Verify review-pack detects anti_specs tampering
            rp_tamper = SdidPlugin().on_review_pack(
                root,
                cfg,
                {
                    "eff_base_ref": fenced_base_sha,
                    "merge_base_sha": fenced_base_sha,
                    "git_head_sha": tamper_sha,
                    "diff_entries": [("M", "spec/decisions/DEC-001.md", "spec/decisions/DEC-001.md")],
                },
            )
            self.assertIsNotNone(rp_tamper)
            assert rp_tamper is not None
            self.assertTrue(rp_tamper["pillar_design"]["tamper_alerts"]["anti_spec_or_trigger_edits"])

            # Verify editorial manifest ALSO catches the tampered anti_specs AND rejects float 0.0 for p0/p1 (S2 #10)!
            tamper_digest = compute_accepted_spec_diff_sha256(root, fenced_base_sha, ["spec/decisions/DEC-001.md"])
            m_path = root / "manifest_s1.json"
            valid_cold = {"mode": "B", "p0": 0, "p1": 0, "auditor": "auditor", "summary": "Checked."}
            m_path.write_text(
                json.dumps(
                    {
                        "manifest_type": "editorial_hygiene",
                        "diff_sha256": tamper_digest,
                        "files": ["spec/decisions/DEC-001.md"],
                        "cold_audit": valid_cold,
                    }
                ),
                encoding="utf-8",
            )
            am_tamper = audit_accepted_spec_amendments(
                root, base_ref=fenced_base_sha, fail_on_unacked=True, editorial_amendment_manifest=m_path
            )
            self.assertFalse(am_tamper["ok"])
            self.assertTrue(any("[SpecEditorialManifestViolation]" in e and "anti_specs" in e for e in am_tamper["errors"]))

            # S2 #10: float 0.0 for p0 or p1 MUST fail closed
            for bad_zero in ({"p0": 0.0, "p1": 0}, {"p0": 0, "p1": 0.0}):
                m_path.write_text(
                    json.dumps(
                        {
                            "manifest_type": "editorial_hygiene",
                            "diff_sha256": tamper_digest,
                            "files": ["spec/decisions/DEC-001.md"],
                            "cold_audit": {**valid_cold, **bad_zero},
                        }
                    ),
                    encoding="utf-8",
                )
                res_f0 = audit_accepted_spec_amendments(
                    root, base_ref=fenced_base_sha, fail_on_unacked=True, editorial_amendment_manifest=m_path
                )
                self.assertFalse(res_f0["ok"])
                self.assertTrue(any("[SpecEditorialManifest]" in e for e in res_f0["errors"]))

            # S1 #6: Empty diff (sha256(b"")) for unchanged file MUST fail closed!
            with self.assertRaises(SpecGuardError):
                compute_accepted_spec_diff_sha256(root, fenced_base_sha, ["spec/capabilities/CAP-002.md"])
            empty_sha = hashlib.sha256(b"").hexdigest()
            m_path.write_text(
                json.dumps(
                    {
                        "manifest_type": "editorial_hygiene",
                        "diff_sha256": empty_sha,
                        "files": ["spec/capabilities/CAP-002.md"],
                        "cold_audit": valid_cold,
                    }
                ),
                encoding="utf-8",
            )
            res_empty = audit_accepted_spec_amendments(
                root, base_ref=fenced_base_sha, fail_on_unacked=True, editorial_amendment_manifest=m_path
            )
            self.assertFalse(res_empty["ok"])
            self.assertTrue(any("empty git diff" in e.lower() for e in res_empty["errors"]))

            # S1 #2: Intermediate symlinked directory refused BEFORE .resolve()!
            outside_dir = Path(td).resolve() / "outside_dir"
            outside_dir.mkdir(parents=True, exist_ok=True)
            (outside_dir / "CONTRACT-001-REF.md").write_text("`TOKEN_MIN_LEN`\n", encoding="utf-8")
            (outside_dir / "editorial.json").write_text(
                json.dumps(
                    {
                        "manifest_type": "editorial_hygiene",
                        "diff_sha256": tamper_digest,
                        "files": ["spec/decisions/DEC-001.md"],
                        "cold_audit": valid_cold,
                    }
                ),
                encoding="utf-8",
            )
            refs_dir = root / "spec" / "references"
            refs_dir.mkdir(parents=True, exist_ok=True)
            (refs_dir / "sym_sub").symlink_to(outside_dir)
            (root / "sym_manifests").symlink_to(outside_dir)
            (root / "spec" / "contracts" / "CONTRACT-001.md").write_text(
                "# Contract\nSee [ref](../references/sym_sub/CONTRACT-001-REF.md).\n",
                encoding="utf-8",
            )
            self.assertEqual(resolve_contract_companion_refs(root, "spec/contracts/CONTRACT-001.md"), [])
            res_sym_parent = audit_accepted_spec_amendments(
                root,
                base_ref=fenced_base_sha,
                fail_on_unacked=True,
                editorial_amendment_manifest=root / "sym_manifests" / "editorial.json",
            )
            self.assertFalse(res_sym_parent["ok"])
            self.assertTrue(any("symlink" in e.lower() for e in res_sym_parent["errors"]))

            # S1 #3 & S2 #7: Inline triple-backtick span at column 0 does NOT disable checks,
            # AND Markdown-emphasized globs (**src/app/*.py**) ARE caught!
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                "---\n"
                "id: CAP-001\n"
                "title: Token Verification\n"
                "status: active\n"
                "owner_node: auth_core\n"
                "tier: core\n"
                "schemas: [spec/schemas/auth.schema.json]\n"
                "decisions: [DEC-001]\n"
                "contracts: [spec/contracts/CONTRACT-001.md]\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\n"
                "```inline_token``` stays prose on column 0.\n"
                "Never glob **src/app/*.py** in prose and never use [Local](file:///etc/passwd).\n"
                "Broken link after inline span: [Dead](../contracts/MISSING_AFTER_INLINE.md).\n\n"
                "## Fail-Closed Invariants\nRejects empty tokens.\n\n"
                "## Abstract Operator Affordances\nReturns boolean.\n",
                encoding="utf-8",
            )
            prose_viols = audit_prose_code_ref_hygiene(root, cfg)
            self.assertTrue(
                any("spec/capabilities/CAP-001.md" in v and "src/app/*.py" in v for v in prose_viols),
                prose_viols,
            )

            # S1 #5: file:// links rejected AND symlink cycles fail closed without crashing!
            (refs_dir / "loop_a").symlink_to(refs_dir / "loop_b")
            (refs_dir / "loop_b").symlink_to(refs_dir / "loop_a")
            (refs_dir / "DEC-001-REF.md").write_text(
                "# Ref\nSee [Cycle](loop_a).\n",
                encoding="utf-8",
            )
            link_viols = audit_spec_links(root, cfg, force=True)
            joined_links = "\n".join(link_viols)
            self.assertIn("file:///etc/passwd", joined_links)
            self.assertIn("MISSING_AFTER_INLINE.md", joined_links)
            self.assertIn("loop_a", joined_links)

            # S1 #4: Custom --spec-dir override works AND missing/escaping spec_dir fails closed
            alt_root = Path(td).resolve() / "alt_repo"
            _scaffold_repo(alt_root, spec_overrides={"spec_dir": "spec"})
            (alt_root / "spec").rename(alt_root / "alt_spec")
            (alt_root / "alt_spec" / "capabilities" / "CAP-001.md").write_text(
                (alt_root / "alt_spec" / "capabilities" / "CAP-001.md")
                .read_text(encoding="utf-8")
                .replace("Verifies caller authentication tokens.", "Calls `src/auth.py`, `src/router.py`, `src/billing.py`."),
                encoding="utf-8",
            )
            alt_cfg = load_config(alt_root, require_config=True)
            alt_prose = audit_prose_code_ref_hygiene(alt_root, alt_cfg, spec_dir="alt_spec", force=True)
            self.assertEqual(len(alt_prose), 1, alt_prose)
            self.assertIn("alt_spec/capabilities/CAP-001.md", alt_prose[0])
            missing_prose = audit_prose_code_ref_hygiene(alt_root, alt_cfg, spec_dir="nonexistent_spec", force=True)
            self.assertEqual(len(missing_prose), 1)
            self.assertIn("[SpecProseCodeRefHygiene]", missing_prose[0])

            # S2 #8: CAP-*-REF.md inside capabilities/ is NOT skipped, bool threshold raises ValueError, missing spec_dir fails closed
            (alt_root / "alt_spec" / "capabilities" / "CAP-099-REF.md").write_text("z" * 1000, encoding="utf-8")
            leaf_viols = audit_leaf_doc_size(alt_root, alt_cfg, spec_dir="alt_spec", threshold_bytes=500, force=True)
            self.assertTrue(any("CAP-099-REF.md" in v for v in leaf_viols), leaf_viols)
            with self.assertRaises(ValueError):
                audit_leaf_doc_size(alt_root, alt_cfg, spec_dir="alt_spec", threshold_bytes=True, force=True)
            missing_leaf = audit_leaf_doc_size(alt_root, alt_cfg, spec_dir="nonexistent_spec", force=True)
            self.assertEqual(len(missing_leaf), 1)
            self.assertIn("[SpecLeafDocBloat]", missing_leaf[0])

            # S2 #9: build_sdid_scorecard() rejects NaN, Inf, bool, and out-of-range min_self_sufficiency_pct
            for bad_min_ss in (float("nan"), float("inf"), True, -1.0, 101.0):
                bad_cfg = replace(cfg, spec=replace(cfg.spec, min_self_sufficiency_pct=bad_min_ss))
                with self.assertRaises(ValueError, msg=f"Expected ValueError for min_self_sufficiency_pct={bad_min_ss!r}"):
                    build_sdid_scorecard(root, config=bad_cfg, window_days=30)


if __name__ == "__main__":
    unittest.main()
