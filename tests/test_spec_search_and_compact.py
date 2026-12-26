"""Dual-profile unit tests for pure-stdlib `sdid spec --search`, compact `SPEC_INDEX.md`, and `--context-for` budget mode (`#50`)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_analysis import render_context_markdown
from sdid._spec_yaml import SpecGuardError
from sdid.config import ConfigError, load_config
from sdid.rule0_plugin import SdidPlugin, advise_spec_index_bloat
from sdid.spec import (
    check_index_fresh,
    compile_index,
    main as spec_main,
    query_spec_context,
    render_search_markdown,
    search_spec_corpus,
)


def _run_spec_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        try:
            rc = spec_main(argv)
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _write_profile_a_search_repo(root: Path) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "sdid.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile-a-search-demo",
                "spec": {"spec_dir": "spec"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts", "hazards"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "retry_core",
                        "name": "Retry Backoff Core",
                        "tier": "core",
                        "purpose": "Deterministic exponential backoff and circuit breaker policy.",
                        "depends_on": [],
                        "forbidden_deps": ["ui_shell"],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/retry.py"],
                    },
                    {
                        "id": "ui_shell",
                        "name": "Operator Shell",
                        "tier": "interface",
                        "purpose": "Thin operator status projection.",
                        "depends_on": ["retry_core"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-002"],
                        "module_globs": ["src/ui.py"],
                    },
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "retry_policy.schema.json").write_text(
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "Retry Policy Schema",
                "type": "object",
                "properties": {
                    "max_attempts": {"type": "integer"},
                    "jitter_ratio": {"type": "number"},
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "contracts" / "CONTRACT-RETRY-WIRE.md").write_text(
        "# Retry Wire Contract\n\n"
        "## Deadlines\n\n"
        "Every outbound request must carry an explicit finite deadline header.\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Bounded Retry Backoff Engine\n"
        "status: active\n"
        "owner_node: retry_core\n"
        "tier: core\n"
        "schemas: [spec/schemas/retry_policy.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: [spec/contracts/CONTRACT-RETRY-WIRE.md]\n"
        "source_issues: [10]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\n\nComputes bounded jittered backoff delays.\n\n"
        "## Fail-Closed Invariants\n\n- Never retry non-idempotent writes without an idempotency key.\n\n"
        "## Abstract Operator Affordances\n\n- Inspect current circuit state.\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-002.md").write_text(
        "---\n"
        "id: CAP-002\n"
        "title: Operator Status Projection\n"
        "status: active\n"
        "owner_node: ui_shell\n"
        "tier: interface\n"
        "schemas: []\n"
        "decisions: []\n"
        "contracts: []\n"
        "source_issues: [11]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\n\nDisplays summary health indicators.\n\n"
        "## Fail-Closed Invariants\n\n- Read-only presentation layer.\n\n"
        "## Abstract Operator Affordances\n\n- View health cards.\n",
        encoding="utf-8",
    )
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Full-Jitter Exponential Backoff With Circuit Breaker\n"
        "status: accepted\n"
        "evidence_refs: [issue:10]\n"
        "reopen_triggers:\n"
        "  - 'Upstream p99 latency exceeds 500ms budget'\n"
        "anti_specs:\n"
        "  - 'Never use fixed-interval tight retry loops that cause thundering herds'\n"
        "capabilities: [CAP-001]\n"
        "source_issues: [10]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Context & Evidence\n\nFixed retries caused synchronized load spikes.\n\n"
        "## Decision\n\nUse full-jitter exponential backoff capped at 30 seconds with a 5-failure circuit breaker.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n- Never use fixed-interval tight retry loops that cause thundering herds.\n",
        encoding="utf-8",
    )
    (root / "spec" / "hazards" / "HAZ-001.md").write_text(
        "---\n"
        "id: HAZ-001\n"
        "title: Retry Storm Thundering Herd Exhausts Connection Pool\n"
        "severity: critical\n"
        "status: open\n"
        "affected_nodes: [retry_core]\n"
        "capabilities: [CAP-001]\n"
        "mitigated_by_decisions: [DEC-001]\n"
        "mitigating_contracts: [spec/contracts/CONTRACT-RETRY-WIRE.md]\n"
        "verification_tests: []\n"
        "tracking_issues: [10]\n"
        "reopen_triggers:\n"
        "  - 'Connection pool saturation above 85%'\n"
        "---\n\n"
        "## Hazard Scenario\n\nSynchronized client retries saturate backend sockets.\n\n"
        "## Failure Mode & Impact\n\nConnection pool exhaustion causes cascading 503 outages.\n\n"
        "## Required Fail-Closed Mitigations\n\nEnforce full-jitter backoff and trip circuit breaker.\n",
        encoding="utf-8",
    )


def _write_profile_b_hub_repo(root: Path, *, num_decisions: int = 18, index_max_bytes: int = 4096) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "sdid.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile-b-hub-monorepo",
                "rule0": {"scan_dirs": ["backend", "frontend"], "strict_src_dirs": ["backend"]},
                "test_audit": {"test_dirs": ["backend/tests"]},
                "spec": {
                    "spec_dir": "spec",
                    "index_mode": "auto",
                    "index_max_bytes": index_max_bytes,
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts", "hazards"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)

    dec_ids = [f"DEC-{i:03d}" for i in range(1, num_decisions + 1)]
    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "hub_orchestrator",
                        "name": "Hub Orchestrator",
                        "tier": "domain",
                        "purpose": "Coordinates multi-stage ingestion, routing, and deployment state across workers.",
                        "depends_on": ["storage_leaf"],
                        "forbidden_deps": ["frontend_view"],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["backend/hub/*.py"],
                    },
                    {
                        "id": "storage_leaf",
                        "name": "Storage Leaf",
                        "tier": "core",
                        "purpose": "Atomic transactional persistence layer.",
                        "depends_on": [],
                        "forbidden_deps": ["hub_orchestrator"],
                        "capabilities": ["CAP-002"],
                        "module_globs": ["backend/storage/*.py"],
                    },
                    {
                        "id": "frontend_view",
                        "name": "Frontend View",
                        "tier": "interface",
                        "purpose": "Read-only web dashboard.",
                        "depends_on": ["hub_orchestrator"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-003"],
                        "module_globs": ["frontend/src/*.ts"],
                    },
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "contracts" / "CONTRACT-HUB-EVENT.md").write_text(
        "# Hub Event Wire Contract\n\n## Guarantees\n\nEvery event includes monotonic sequence_id.\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Hub Orchestration Control Plane\n"
        "status: active\n"
        "owner_node: hub_orchestrator\n"
        "tier: domain\n"
        "schemas: []\n"
        f"decisions: [{', '.join(dec_ids)}]\n"
        "contracts: [spec/contracts/CONTRACT-HUB-EVENT.md]\n"
        "source_issues: [100]\n"
        "source_prs: [200]\n"
        "---\n\n"
        "## Purpose & Behavior\n\nOrchestrates pipelines.\n\n"
        "## Fail-Closed Invariants\n\n- Reject out-of-order epochs.\n\n"
        "## Abstract Operator Affordances\n\n- Inspect active queue.\n",
        encoding="utf-8",
    )
    for cid, nid, title in (
        ("CAP-002", "storage_leaf", "Transactional Storage"),
        ("CAP-003", "frontend_view", "Dashboard Projection"),
    ):
        (root / "spec" / "capabilities" / f"{cid}.md").write_text(
            f"---\nid: {cid}\ntitle: {title}\nstatus: active\nowner_node: {nid}\ntier: core\n"
            "schemas: []\ndecisions: []\ncontracts: []\nsource_issues: []\nsource_prs: []\n---\n\n"
            "## Purpose & Behavior\n\nCore behavior.\n\n"
            "## Fail-Closed Invariants\n\n- Fail closed.\n\n"
            "## Abstract Operator Affordances\n\n- Inspect status.\n",
            encoding="utf-8",
        )

    for idx in range(1, num_decisions + 1):
        did = f"DEC-{idx:03d}"
        is_last = idx == num_decisions
        if is_last:
            # One active pending_decision to prove pending decisions stay pinned verbatim under compaction!
            (root / "spec" / "decisions" / f"{did}.md").write_text(
                f"---\nid: {did}\ntitle: Active Pending Queue Timeout Policy\nstatus: pending_decision\n"
                "default_in_code: 'fail_closed_30s'\nblocking_for: release\n"
                "options: ['30s hard fail', '60s grace window']\n"
                f"evidence_refs: [issue:{100 + idx}]\n"
                "reopen_triggers: ['Worker heartbeat timeout budget changes']\n"
                "anti_specs: ['Never leave unbounded worker leases without heartbeat expiry']\n"
                f"capabilities: [CAP-001]\nsource_issues: [{100 + idx}]\nsource_prs: [{200 + idx}]\n---\n\n"
                "## Context & Evidence\n\nPending release decision.\n\n"
                "## Decision\n\nDefault fail-closed 30s timeout until release sign-off.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\n- Never leave unbounded worker leases without heartbeat expiry.\n",
                encoding="utf-8",
            )
        else:
            (root / "spec" / "decisions" / f"{did}.md").write_text(
                f"---\nid: {did}\ntitle: Settled Pipeline Invariant Policy Number {idx}\nstatus: accepted\n"
                f"evidence_refs: [issue:{100 + idx}, pr:{200 + idx}, doc:spec/contracts/CONTRACT-HUB-EVENT.md]\n"
                f"reopen_triggers: ['Throughput SLA shifts for settled stage {idx} beyond 2x envelope']\n"
                f"anti_specs: ['Do not bypass deterministic validation gate #{idx}']\n"
                f"capabilities: [CAP-001]\nsource_issues: [{100 + idx}]\nsource_prs: [{200 + idx}]\n---\n\n"
                f"## Context & Evidence\n\nDetailed evidence for policy {idx}.\n\n"
                f"## Decision\n\nEnforce deterministic gate {idx}.\n\n"
                f"## Anti-Specs (Do Not Rebuild)\n\n- Do not bypass deterministic validation gate #{idx}.\n",
                encoding="utf-8",
            )

    (root / "spec" / "hazards" / "HAZ-009.md").write_text(
        "---\n"
        "id: HAZ-009\n"
        "title: Split-Brain Epoch Corruption Under Concurrent Failover\n"
        "severity: critical\n"
        "status: open\n"
        "affected_nodes: [hub_orchestrator]\n"
        "capabilities: [CAP-001]\n"
        "mitigated_by_decisions: [DEC-001]\n"
        "mitigating_contracts: [spec/contracts/CONTRACT-HUB-EVENT.md]\n"
        "verification_tests: []\n"
        "tracking_issues: [109]\n"
        "reopen_triggers: ['Leader lease protocol changes']\n"
        "---\n\n"
        "## Hazard Scenario\n\nDual leaders write conflicting epochs.\n\n"
        "## Failure Mode & Impact\n\nSilent state divergence across replicas.\n\n"
        "## Required Fail-Closed Mitigations\n\nFence writes with monotonic epoch tokens.\n",
        encoding="utf-8",
    )


class TestSpecSearchAndCompactIndex(unittest.TestCase):
    def test_lexical_search_ranking_section_ranges_kind_filter_and_self_chaining(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_search_repo(root)

            # 1. Works BEFORE spec_graph.json is compiled (live validate_spec fallback)
            res_live = search_spec_corpus(root, "thundering herd circuit breaker", top_k=5)
            self.assertTrue(res_live["ok"], res_live["errors"])
            self.assertGreaterEqual(len(res_live["hits"]), 2)
            top_ids = [h["id"] for h in res_live["hits"]]
            self.assertTrue(any(tid in top_ids[:3] for tid in ("HAZ-001", "DEC-001")))
            self.assertIn("retry_core", res_live["recommended_context_targets"])

            # 2. Compile index (full stays byte-identical on small repos; compact emits Line-1 banner) and search via CLI
            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])
            comp_c = compile_index(root, index_mode="compact")
            self.assertTrue(comp_c["ok"], comp_c["errors"])
            idx_text = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            self.assertIn('sdid spec --search "<query>"', idx_text)
            self.assertIn("sdid spec --context-for <path_or_id>", idx_text)
            # Restore auto mode cleanly
            self.assertTrue(compile_index(root)["ok"])

            rc_cli, out_md, err_cli = _run_spec_cli(
                ["--repo-root", str(root), "--search", "exponential backoff circuit breaker", "--top-k", "4"]
            )
            self.assertEqual(rc_cli, 0, err_cli or out_md)
            self.assertIn("DEC-001", out_md)
            self.assertIn("spec/decisions/DEC-001.md:", out_md)
            self.assertIn("## Decision", out_md)
            self.assertIn("Next before editing: `sdid spec --repo-root . --context-for retry_core`", out_md)

            # 3. Verify exact 1-based line range points at the real `## Decision` section in DEC-001.md
            res_dec = search_spec_corpus(root, "full-jitter exponential backoff 30 seconds", kinds=("DEC",), top_k=3)
            self.assertTrue(res_dec["ok"])
            self.assertEqual(len(res_dec["hits"]), 1)
            hit = res_dec["hits"][0]
            self.assertEqual(hit["id"], "DEC-001")
            self.assertEqual(hit["matched_section"], "## Decision")
            dec_lines = (root / "spec" / "decisions" / "DEC-001.md").read_text(encoding="utf-8").splitlines()
            sliced = "\n".join(dec_lines[hit["start_line"] - 1 : hit["end_line"]])
            self.assertIn("## Decision", sliced)
            self.assertIn("30 seconds", sliced)

            # 4. Kind filter (comma-separated and repeatable) + exact ID query boost + JSON output
            rc_j, out_j, err_j = _run_spec_cli(
                [
                    "--repo-root",
                    str(root),
                    "--search",
                    "HAZ-001",
                    "--search-kind",
                    "HAZ,ANTI",
                    "--json",
                ]
            )
            self.assertEqual(rc_j, 0, err_j or out_j)
            payload = json.loads(out_j)["search"]
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["hits"][0]["id"], "HAZ-001")
            self.assertEqual(payload["hits"][0]["kind"], "HAZ")
            self.assertTrue(all(h["kind"] in ("HAZ", "ANTI") for h in payload["hits"]))

            # 5. Zero-match query returns ok=True with clean helpful message
            res_empty = search_spec_corpus(root, "nonexistent_quantum_flux_capacitor")
            self.assertTrue(res_empty["ok"])
            self.assertEqual(res_empty["hits"], [])
            self.assertIn("No matching specs found", render_search_markdown(res_empty))

    def test_compact_spec_index_auto_diet_and_hub_node_budget_pins_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_b_hub_repo(root, num_decisions=18, index_max_bytes=4096)

            # 1. Full mode exceeds 4096 B, while auto mode compacts strictly <= 4096 B
            comp_full = compile_index(root, index_mode="full")
            self.assertTrue(comp_full["ok"], comp_full["errors"])
            full_bytes = (root / "spec" / "SPEC_INDEX.md").stat().st_size
            self.assertGreater(full_bytes, 4096)

            # `advise_spec_index_bloat` + SdidPlugin.on_advise surface bloated SPEC_INDEX.md
            bloat_adv = advise_spec_index_bloat(root)
            self.assertIsNotNone(bloat_adv)
            assert bloat_adv is not None
            self.assertEqual(bloat_adv["id"], "sdid_spec_index_bloat")
            plugin_recs = SdidPlugin().on_advise(root, load_config(root))
            self.assertTrue(any(r.get("id") == "sdid_spec_index_bloat" for r in plugin_recs))

            # Now recompile with configured `index_mode="auto"` -> shrinks strictly <= 4096 B!
            comp_auto = compile_index(root)
            self.assertTrue(comp_auto["ok"], comp_auto["errors"])
            compact_md = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            compact_bytes = len(compact_md.encode("utf-8"))
            self.assertLessEqual(compact_bytes, 4096)
            self.assertIn("# Clean-Room Specification Index (Compact)", compact_md)
            self.assertIn('sdid spec --search "<query>"', compact_md)
            self.assertIn("HAZ-009", compact_md)
            self.assertIn("hub_orchestrator", compact_md)

            # Full data remains 100% intact in spec_graph.json
            graph_doc = json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            self.assertEqual(len(graph_doc["decisions"]), 18)
            self.assertEqual(len(graph_doc["anti_specs"]), 18)

            # Freshness check agrees with auto compact mode, and bloat advisory clears!
            fresh = check_index_fresh(root)
            self.assertTrue(fresh["ok"], fresh["errors"])
            self.assertIsNone(advise_spec_index_bloat(root))

            # 2. Hub-node `--context-for` `--compact` and `--budget-bytes` pin invariants verbatim
            ctx = query_spec_context(root, ["hub_orchestrator"])
            self.assertTrue(ctx["ok"], ctx["errors"])
            full_ctx_md = render_context_markdown(ctx)
            compact_ctx_md = render_context_markdown(ctx, compact=True)
            budget_ctx_md = render_context_markdown(ctx, budget_bytes=2048)

            self.assertLess(len(compact_ctx_md.encode("utf-8")), len(full_ctx_md.encode("utf-8")))
            self.assertLessEqual(len(budget_ctx_md.encode("utf-8")), len(compact_ctx_md.encode("utf-8")))

            # Every critical invariant MUST stay pinned verbatim even under tight budget!
            for md_variant in (compact_ctx_md, budget_ctx_md):
                self.assertIn("HAZ-009", md_variant)
                self.assertIn("Split-Brain Epoch Corruption", md_variant)
                self.assertIn("Forbidden Deps (Do Not Import)", md_variant)
                self.assertIn("frontend_view", md_variant)
                self.assertIn("CONTRACT-HUB-EVENT.md", md_variant)
                self.assertIn("Never leave unbounded worker leases without heartbeat expiry", md_variant)
                self.assertIn("DEC-018", md_variant)
                self.assertIn("fail_closed_30s", md_variant)
                self.assertIn("Compact context slice", md_variant)
            # Settled decision verbose evidence_refs are dropped in compact/budget mode
            self.assertIn("issue:101", full_ctx_md)
            self.assertNotIn("issue:101", compact_ctx_md)

            # CLI `--context-for ... --compact --budget-bytes 2048 --json` returns compacted metrics cleanly
            rc_ctx, out_ctx, err_ctx = _run_spec_cli(
                [
                    "--repo-root",
                    str(root),
                    "--context-for",
                    "hub_orchestrator",
                    "--compact",
                    "--budget-bytes",
                    "2048",
                    "--json",
                ]
            )
            self.assertEqual(rc_ctx, 0, err_ctx or out_ctx)
            ctx_json = json.loads(out_ctx)["context_for"]
            self.assertTrue(ctx_json["compact"])
            self.assertEqual(ctx_json["budget_bytes"], 2048)
            self.assertIn("HAZ-009", ctx_json["rendered_markdown"])

    def test_negative_search_and_budget_validation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_search_repo(root)

            # 1. Empty / punctuation-only queries fail closed
            res_blank = search_spec_corpus(root, "   ")
            self.assertFalse(res_blank["ok"])
            res_punct = search_spec_corpus(root, "!!! ???")
            self.assertFalse(res_punct["ok"])
            rc_blank, _o, _e = _run_spec_cli(["--repo-root", str(root), "--search", "   "])
            self.assertEqual(rc_blank, 1)

            # 2. Unknown --search-kind fails closed
            res_kind = search_spec_corpus(root, "retry", kinds=("UNKNOWN_KIND",))
            self.assertFalse(res_kind["ok"])
            self.assertIn("Invalid --search-kind", res_kind["errors"][0])

            # 3. Invalid --top-k (0 or bool) fails closed
            self.assertFalse(search_spec_corpus(root, "retry", top_k=0)["ok"])
            self.assertFalse(search_spec_corpus(root, "retry", top_k=True)["ok"])
            rc_tk, _o2, err_tk = _run_spec_cli(["--repo-root", str(root), "--search", "retry", "--top-k", "0"])
            self.assertNotEqual(rc_tk, 0)
            self.assertIn("--top-k", err_tk)

            # 4. Invalid --budget-bytes (< 1024 or bool) fails closed
            ctx = query_spec_context(root, ["retry_core"])
            with self.assertRaises(SpecGuardError):
                render_context_markdown(ctx, budget_bytes=512)
            with self.assertRaises(SpecGuardError):
                render_context_markdown(ctx, budget_bytes=True)
            rc_bb, _o3, err_bb = _run_spec_cli(
                ["--repo-root", str(root), "--context-for", "retry_core", "--budget-bytes", "512"]
            )
            self.assertNotEqual(rc_bb, 0)
            self.assertIn("--budget-bytes", err_bb)

            # 5. Invalid config `spec.index_mode` and `spec.index_max_bytes` fail closed with ConfigError
            (root / ".agents" / "sdid.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"index_mode": "bogus"}}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root)

            (root / ".agents" / "sdid.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"index_max_bytes": 100}}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root)

            # 6. Symlinked spec_graph.json escaping repo root fails closed
            (root / ".agents" / "sdid.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"spec_dir": "spec"}}) + "\n",
                encoding="utf-8",
            )
            with tempfile.TemporaryDirectory() as outside_td:
                ext_graph = Path(outside_td) / "evil.json"
                ext_graph.write_text('{"nodes": []}\n', encoding="utf-8")
                (root / "spec" / "spec_graph.json").symlink_to(ext_graph)
                res_sym = search_spec_corpus(root, "retry")
                self.assertFalse(res_sym["ok"])
                self.assertIn("symlink", res_sym["errors"][0].lower())


if __name__ == "__main__":
    unittest.main()
