"""Unit tests for rule0.spec (5-layer Spec-Driven Iterative Development / SDID validator & index compiler)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid.config import load_config
from sdid.rule0_plugin import SdidPlugin


def audit_repo_rule0_invariants(root: Path, *, use_cache: bool = True):
    return SdidPlugin().on_check(root, load_config(root), use_cache=use_cache)
from sdid.ledger import upsert_experiment_run
from sdid.spec import (
    SpecGuardError,
    audit_accepted_spec_amendments,
    audit_spec_api_drift,
    audit_spec_first_diff,
    audit_spec_graph_imports,
    audit_spec_module_coverage,
    audit_unmapped_source_roots,
    check_index_fresh,
    check_no_pending_fragments,
    compile_index,
    compute_pending_diff_sha256,
    compute_spec_diff_sha256,
    defrag_pending_fragments,
    elicit_decision,
    main as spec_guard_main,
    match_module_glob,
    parse_yaml_subset_frontmatter,
    query_spec_context,
    render_elicit_decision_markdown,
    validate_pending_fragments,
    validate_spec,
)


def _write_valid_spec_fixture(root: Path, *, with_ledger: bool = True) -> Path:
    """Create a complete, valid 5-layer spec/ tree (plus optional JSONL ledger) under root."""
    spec = root / "spec"
    (spec / "architecture").mkdir(parents=True)
    (spec / "schemas").mkdir(parents=True)
    (spec / "capabilities").mkdir(parents=True)
    (spec / "decisions").mkdir(parents=True)
    (spec / "contracts").mkdir(parents=True)

    (spec / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "nodes": [
                    {
                        "id": "core_kernel",
                        "name": "Core Kernel",
                        "tier": "core",
                        "purpose": "Deterministic core state machine",
                        "depends_on": [],
                        "forbidden_deps": ["edge_adapter"],
                        "capabilities": ["CAP-001"],
                    },
                    {
                        "id": "edge_adapter",
                        "name": "Edge Adapter",
                        "tier": "adapter",
                        "purpose": "External transport adapter",
                        "depends_on": ["core_kernel"],
                        "forbidden_deps": [],
                        "capabilities": [],
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (spec / "schemas" / "telemetry.schema.json").write_text(
        json.dumps(
            {
                "title": "TelemetryPayload",
                "type": "object",
                "properties": {
                    "timestamp_ms": {"type": "integer"},
                    "healthy": {"type": "boolean"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (spec / "contracts" / "CONTRACT-001.md").write_text(
        "# Watchdog Timing Contract\n\nFail closed after 500 ms stale telemetry.\n",
        encoding="utf-8",
    )

    (spec / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        'title: "Fail-Closed Watchdog Supervisor"\n'
        "status: active\n"
        "owner_node: core_kernel\n"
        "tier: core\n"
        "schemas: [spec/schemas/telemetry.schema.json]\n"
        "decisions:\n"
        "  - DEC-001\n"
        "  - DEC-002\n"
        "contracts:\n"
        "  - spec/contracts/CONTRACT-001.md\n"
        "source_issues: [12, '#15']\n"
        "source_prs: [21]\n"
        "---\n\n"
        "## Purpose & Behavior\n\n"
        "Enforce deterministic hold when telemetry age exceeds 500 ms.\n\n"
        "## Fail-Closed Invariants\n\n"
        "Missing or corrupt telemetry triggers safe hold immediately.\n\n"
        "## Abstract Operator Affordances\n\n"
        "Expose active state, age_ms, and override reset intent.\n",
        encoding="utf-8",
    )

    (spec / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Fixed 500ms Watchdog Timeout\n"
        "status: accepted\n"
        "evidence_refs: [run-watchdog-01]\n"
        "reopen_triggers:\n"
        '  - "Link jitter P99 exceeds 420 ms in field logs"\n'
        "anti_specs:\n"
        '  - "Do not auto-extend timeout dynamically under packet loss"\n'
        "capabilities: [CAP-001]\n"
        "source_issues: ['#12', 18]\n"
        "source_prs: [21, 25]\n"
        "---\n\n"
        "## Context & Evidence\n\n"
        "Measured across `run-watchdog-01`.\n\n"
        "## Decision\n\n"
        "Lock watchdog threshold at 500 ms.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n"
        "- Adaptive timeout scaling on dropped packets.\n",
        encoding="utf-8",
    )

    (spec / "decisions" / "DEC-002.md").write_text(
        "---\n"
        "id: DEC-002\n"
        "title: Reject Median Smoothing on Watchdog Timestamp\n"
        "status: rejected\n"
        "evidence_refs:\n"
        "  - run-median-deadend\n"
        "reopen_triggers:\n"
        '  - "Hardware clock skew exceeds 50 ms"\n'
        "anti_specs:\n"
        '  - "Median-filtered telemetry timestamps hide stall onset by 300 ms"\n'
        "capabilities: [CAP-001]\n"
        "source_issues: [18]\n"
        "source_prs: [25]\n"
        "---\n\n"
        "## Context & Evidence\n\n"
        "Rejected after `run-median-deadend`.\n\n"
        "## Decision\n\n"
        "Rejected; use raw monotonic delta.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n"
        "- Do not smooth telemetry age timestamps.\n",
        encoding="utf-8",
    )

    ledger = root / "experiments" / "ledger.jsonl"
    if with_ledger:
        upsert_experiment_run(
            {"run_id": "run-watchdog-01", "status": "promoted", "metrics": {"false_trip": 0.0}},
            ledger_path=ledger,
        )
        upsert_experiment_run(
            {"run_id": "run-median-deadend", "status": "rejected_dead_end", "metrics": {"delay_ms": 300}},
            ledger_path=ledger,
        )
    return ledger


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = spec_guard_main(argv)
    return rc, buf.getvalue()


class TestSpecGuard(unittest.TestCase):
    def test_valid_spec_compile_freshness_ledger_and_coverage_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = _write_valid_spec_fixture(root, with_ledger=True)

            rc_check, out_check = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--check",
                    "--ledger-path",
                    str(ledger),
                    "--json",
                ]
            )
            self.assertEqual(rc_check, 0, out_check)
            payload = json.loads(out_check)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["check"]["counts"]["capabilities"], 1)
            self.assertEqual(payload["check"]["counts"]["decisions"], 2)

            rc_comp, out_comp = _run_cli(["--repo-root", str(root), "--compile-index", "--json"])
            self.assertEqual(rc_comp, 0, out_comp)
            self.assertTrue((root / "spec" / "spec_graph.json").is_file())
            self.assertTrue((root / "spec" / "SPEC_INDEX.md").is_file())

            rc_fresh, out_fresh = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--check-index-fresh",
                    "--ledger-path",
                    str(ledger),
                    "--json",
                ]
            )
            self.assertEqual(rc_fresh, 0, out_fresh)
            self.assertTrue(json.loads(out_fresh)["check_index_fresh"]["ok"])

            rc_cov, out_cov = _run_cli(["--repo-root", str(root), "--coverage-report", "--json"])
            self.assertEqual(rc_cov, 0, out_cov)
            cov = json.loads(out_cov)["coverage_report"]
            self.assertEqual(cov["source_issues"], ["12", "15", "18"])
            self.assertEqual(cov["source_prs"], ["21", "25"])
            self.assertEqual(cov["issue_count"], 3)
            self.assertEqual(cov["pr_count"], 2)

    def test_stale_or_missing_index_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)

            # Missing index fails closed
            missing_res = check_index_fresh(root)
            self.assertFalse(missing_res["ok"])
            self.assertEqual(len(missing_res["stale_files"]), 2)

            # Compile then tamper with SPEC_INDEX.md
            self.assertTrue(compile_index(root)["ok"])
            self.assertTrue(check_index_fresh(root)["ok"])

            index_md = root / "spec" / "SPEC_INDEX.md"
            index_md.write_text(index_md.read_text(encoding="utf-8") + "\n<!-- stale -->\n", encoding="utf-8")
            rc, out = _run_cli(["--repo-root", str(root), "--check-index-fresh", "--json"])
            self.assertEqual(rc, 1)
            self.assertIn("spec/SPEC_INDEX.md", json.loads(out)["check_index_fresh"]["stale_files"])

    def test_dangling_refs_and_path_traversal_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            outside = root.parent / f"{root.name}_outside.schema.json"
            outside.write_text('{"title":"X","type":"object","properties":{}}', encoding="utf-8")
            try:
                cap_path = root / "spec" / "capabilities" / "CAP-001.md"
                cap_text = cap_path.read_text(encoding="utf-8")
                bad_cap = (
                    cap_text.replace("owner_node: core_kernel", "owner_node: ghost_node")
                    .replace("spec/schemas/telemetry.schema.json", f"../{outside.name}")
                    .replace("spec/contracts/CONTRACT-001.md", "spec/contracts/MISSING.md")
                    .replace("  - DEC-002\n", "  - DEC-002\n  - DEC-999\n")
                )
                cap_path.write_text(bad_cap, encoding="utf-8")

                res = validate_spec(root)
                self.assertFalse(res["ok"])
                joined = "\n".join(res["errors"])
                self.assertIn("ghost_node", joined)
                self.assertIn("escapes repo_root", joined)
                self.assertIn("MISSING.md", joined)
                self.assertIn("DEC-999", joined)
            finally:
                if outside.exists():
                    outside.unlink()

    def test_asymmetric_graph_links_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            dec_path = root / "spec" / "decisions" / "DEC-002.md"
            dec_path.write_text(
                dec_path.read_text(encoding="utf-8").replace("capabilities: [CAP-001]", "capabilities: []"),
                encoding="utf-8",
            )
            res = validate_spec(root)
            self.assertFalse(res["ok"])
            self.assertIn("omits 'CAP-001'", "\n".join(res["errors"]))

    def test_empty_reopen_triggers_and_empty_evidence_refs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            dec_path = root / "spec" / "decisions" / "DEC-001.md"
            dec_path.write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Empty Triggers\n"
                "status: accepted\n"
                "evidence_refs: []\n"
                "reopen_triggers: []\n"
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: []\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\n\nText\n\n"
                "## Decision\n\nText\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\nNone\n",
                encoding="utf-8",
            )
            res = validate_spec(root)
            self.assertFalse(res["ok"])
            joined = "\n".join(res["errors"])
            self.assertIn("evidence_refs", joined)
            self.assertIn("reopen_triggers", joined)

    def test_ledger_verification_missing_ref_and_corrupt_nan_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = _write_valid_spec_fixture(root, with_ledger=False)
            upsert_experiment_run(
                {"run_id": "run-watchdog-01", "status": "promoted", "metrics": {"false_trip": 0.0}},
                ledger_path=ledger,
            )
            # DEC-002 references run-median-deadend which is absent from ledger
            res = validate_spec(root, ledger_path=ledger)
            self.assertFalse(res["ok"])
            self.assertIn("run-median-deadend", "\n".join(res["errors"]))

            # NaN corrupt ledger row fails closed
            ledger.write_text('{"run_id": "run-watchdog-01", "metrics": {"x": NaN}}\n', encoding="utf-8")
            res_nan = validate_spec(root, ledger_path=ledger)
            self.assertFalse(res_nan["ok"])
            self.assertIn("Ledger", "\n".join(res_nan["errors"]))

    def test_system_graph_cycle_and_forbidden_dep_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            graph_file = root / "spec" / "architecture" / "system_graph.json"
            graph_file.write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core",
                                "tier": "core",
                                "purpose": "Core",
                                "depends_on": ["mid_service"],
                                "forbidden_deps": ["edge_adapter"],
                                "capabilities": ["CAP-001"],
                            },
                            {
                                "id": "mid_service",
                                "name": "Mid",
                                "tier": "service",
                                "purpose": "Mid",
                                "depends_on": ["edge_adapter"],
                                "forbidden_deps": [],
                                "capabilities": [],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge",
                                "tier": "adapter",
                                "purpose": "Edge",
                                "depends_on": ["core_kernel"],
                                "forbidden_deps": [],
                                "capabilities": [],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            res = validate_spec(root)
            self.assertFalse(res["ok"])
            joined = "\n".join(res["errors"])
            self.assertIn("Dependency cycle detected", joined)
            self.assertIn("transitively depends on forbidden node 'edge_adapter'", joined)

    def test_missing_required_body_section_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            cap_path = root / "spec" / "capabilities" / "CAP-001.md"
            # Put heading only inside a fenced code block to ensure code blocks do not satisfy headings
            cap_text = cap_path.read_text(encoding="utf-8").replace(
                "## Abstract Operator Affordances",
                "```markdown\n## Abstract Operator Affordances\n```",
            )
            cap_path.write_text(cap_text, encoding="utf-8")

            res = validate_spec(root)
            self.assertFalse(res["ok"])
            self.assertIn("missing required body heading '## Abstract Operator Affordances'", "\n".join(res["errors"]))

    def test_yaml_subset_parser_rejects_malformed_frontmatter(self) -> None:
        for bad in (
            "no opening fence\n---\n",
            "---\nid: CAP-001\n",
            "---\n\tid: CAP-001\n---\n",
            "---\nid: CAP-001\nid: CAP-002\n---\n",
            "---\nnested:\n  child: true\n---\n",
        ):
            with self.assertRaises(SpecGuardError):
                parse_yaml_subset_frontmatter(bad, source="bad.md")

    def test_symlink_escapes_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "repo"
            outside = base / "outside"
            outside.mkdir()
            _write_valid_spec_fixture(root)

            ext_graph = outside / "graph.json"
            ext_graph.write_text((root / "spec" / "architecture" / "system_graph.json").read_text(encoding="utf-8"), encoding="utf-8")
            ext_schema = outside / "leak.schema.json"
            ext_schema.write_text((root / "spec" / "schemas" / "telemetry.schema.json").read_text(encoding="utf-8"), encoding="utf-8")
            ext_cap = outside / "CAP-002.md"
            ext_cap.write_text((root / "spec" / "capabilities" / "CAP-001.md").read_text(encoding="utf-8"), encoding="utf-8")
            ext_dec = outside / "DEC-003.md"
            ext_dec.write_text((root / "spec" / "decisions" / "DEC-001.md").read_text(encoding="utf-8"), encoding="utf-8")
            ext_contract = outside / "CONTRACT-002.md"
            ext_contract.write_text("# External", encoding="utf-8")
            ext_index = outside / "SPEC_INDEX.md"
            ext_index.write_text("sentinel", encoding="utf-8")

            # Replace system_graph, schema, add escaping cap/dec/contract symlinks
            (root / "spec" / "architecture" / "system_graph.json").unlink()
            (root / "spec" / "architecture" / "system_graph.json").symlink_to(ext_graph)
            (root / "spec" / "schemas" / "telemetry.schema.json").unlink()
            (root / "spec" / "schemas" / "telemetry.schema.json").symlink_to(ext_schema)
            (root / "spec" / "capabilities" / "CAP-002.md").symlink_to(ext_cap)
            (root / "spec" / "decisions" / "DEC-003.md").symlink_to(ext_dec)
            (root / "spec" / "contracts" / "CONTRACT-002.md").symlink_to(ext_contract)

            res = validate_spec(root)
            self.assertFalse(res["ok"])
            joined = "\n".join(res["errors"])
            self.assertIn("escapes repo_root", joined)
            self.assertIn("[Architecture]", joined)
            self.assertIn("[Schemas]", joined)
            self.assertIn("[Capabilities]", joined)
            self.assertIn("[Decisions]", joined)
            self.assertIn("[Contracts]", joined)

            # Reset valid spec tree and test compiled index symlink escape
            root2 = base / "repo2"
            _write_valid_spec_fixture(root2)
            (root2 / "spec" / "SPEC_INDEX.md").symlink_to(ext_index)
            comp_res = compile_index(root2)
            self.assertFalse(comp_res["ok"])
            self.assertIn("escapes repo_root", "\n".join(comp_res["errors"]))
            self.assertEqual(ext_index.read_text(encoding="utf-8"), "sentinel")

            fresh_res = check_index_fresh(root2)
            self.assertFalse(fresh_res["ok"])
            self.assertIn("escapes repo_root", "\n".join(fresh_res["errors"]))

    def test_json_float_overflow_1e999_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            schema_file = root / "spec" / "schemas" / "telemetry.schema.json"
            schema_file.write_text(
                '{"title": "Telemetry", "type": "object", "properties": {"x": {"default": 1e999}}}',
                encoding="utf-8",
            )
            res = validate_spec(root)
            self.assertFalse(res["ok"])
            self.assertIn("Non-finite JSON float overflow is forbidden", "\n".join(res["errors"]))

    def test_ledger_duplicate_run_ids_fail_closed_and_upserted_unique_run_ids_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = _write_valid_spec_fixture(root, with_ledger=False)
            ledger.parent.mkdir(parents=True, exist_ok=True)
            dup_rows = [
                {"run_id": "run-watchdog-01", "status": "ablation", "timestamp_utc": "2026-01-01T00:00:00Z"},
                {"run_id": "run-watchdog-01", "status": "promoted", "timestamp_utc": "2026-01-02T00:00:00Z"},
                {"run_id": "run-median-deadend", "status": "rejected_dead_end", "timestamp_utc": "2026-01-03T00:00:00Z"},
            ]
            ledger.write_text("\n".join(json.dumps(r) for r in dup_rows) + "\n", encoding="utf-8")

            rc_dup, out_dup = _run_cli(["--repo-root", str(root), "--check", "--ledger-path", str(ledger), "--json"])
            self.assertEqual(rc_dup, 1, out_dup)
            dup_doc = json.loads(out_dup)
            self.assertFalse(dup_doc["ok"])
            self.assertTrue(any("[LedgerDuplicateRunId]" in e for e in dup_doc["check"]["errors"]), dup_doc)

            clean_rows = dup_rows[1:]
            ledger.write_text("\n".join(json.dumps(r) for r in clean_rows) + "\n", encoding="utf-8")
            rc_ok, out_ok = _run_cli(["--repo-root", str(root), "--check", "--ledger-path", str(ledger), "--json"])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertTrue(json.loads(out_ok)["ok"])

    def test_v050_multi_ledger_globs_config_discovery_typed_refs_and_dead_end_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / "docs").mkdir(exist_ok=True)
            (root / "docs" / "architecture_note.md").write_text("# Note\n", encoding="utf-8")

            # Two separate suite ledgers discovered via glob in .agents/rule0.json
            l1 = root / "data" / "eval" / "suite_a" / "experiment_ledger.jsonl"
            l2 = root / "data" / "eval" / "suite_b" / "experiment_ledger.jsonl"
            l1.parent.mkdir(parents=True)
            l2.parent.mkdir(parents=True)
            l1.write_text(
                json.dumps({"run_id": "run-watchdog-01", "status": "promoted", "timestamp_utc": "2026-01-01T00:00:00Z"}) + "\n",
                encoding="utf-8",
            )
            l2.write_text(
                json.dumps({"run_id": "run-median-deadend", "status": "rejected_dead_end", "timestamp_utc": "2026-01-02T00:00:00Z"}) + "\n"
                + json.dumps({"run_id": "run-suite-b-win", "status": "promoted", "timestamp_utc": "2026-01-03T00:00:00Z"}) + "\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {
                            "spec_dir": "spec",
                            "ledger_paths": ["data/eval/*/experiment_ledger.jsonl"],
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Update DEC-001 to mix typed run:, pr:, issue:, commit:, and doc: refs across both ledgers
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Watchdog & Architecture Decision\n"
                "status: accepted\n"
                "evidence_refs:\n"
                "  - run:run-watchdog-01\n"
                "  - run:run-suite-b-win\n"
                "  - pr:42\n"
                "  - issue:12\n"
                "  - commit:abcdef1234\n"
                "  - doc:docs/architecture_note.md\n"
                "reopen_triggers: [latency > 500ms]\n"
                "anti_specs: [never skip watchdog]\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [12]\n"
                "source_prs: [42]\n"
                "---\n"
                "## Context & Evidence\nMulti-suite + arch.\n"
                "## Decision\nEnforce watchdog.\n"
                "## Anti-Specs (Do Not Rebuild)\nNo silent pass.\n",
                encoding="utf-8",
            )

            # 1. --verify-ledger auto-discovers both ledgers via glob and passes
            res_ok = validate_spec(root, verify_ledger=True)
            self.assertTrue(res_ok["ok"], res_ok["errors"])
            rc, out = _run_cli(["--repo-root", str(root), "--check", "--verify-ledger"])
            self.assertEqual(rc, 0, out)

            # 2. Invalid typed refs (bad pr, bad commit, traversal doc) fail closed
            dec1.write_text(
                dec1.read_text(encoding="utf-8")
                .replace("pr:42", "pr:notanumber")
                .replace("commit:abcdef1234", "commit:xyz")
                .replace("doc:docs/architecture_note.md", "doc:../escape.md"),
                encoding="utf-8",
            )
            res_bad_refs = validate_spec(root, verify_ledger=True)
            self.assertFalse(res_bad_refs["ok"])
            joined_bad = "\n".join(res_bad_refs["errors"])
            self.assertIn("invalid pr evidence_ref", joined_bad)
            self.assertIn("invalid commit evidence_ref", joined_bad)
            self.assertIn("escapes repo_root", joined_bad)

            # 3. Accepted decision citing ONLY rejected_dead_end run fails closed
            dec1.write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Bad Accepted Dead-End\n"
                "status: accepted\n"
                "evidence_refs: [run:run-median-deadend]\n"
                "reopen_triggers: [new sensor]\n"
                "anti_specs: [none]\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [12]\n"
                "source_prs: [42]\n"
                "---\n"
                "## Context & Evidence\nDead end.\n"
                "## Decision\nOops.\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            res_dead = validate_spec(root, verify_ledger=True)
            self.assertFalse(res_dead["ok"])
            self.assertIn("cites only rejected_dead_end", "\n".join(res_dead["errors"]))

            # 4. Glob matching 0 files fails closed
            res_empty_glob = validate_spec(root, ledger_paths=["data/nonexistent/*.jsonl"])
            self.assertFalse(res_empty_glob["ok"])
            self.assertIn("matched 0 files", "\n".join(res_empty_glob["errors"]))

    def test_v050_system_graph_forbidden_deps_ast_import_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / "src" / "api" / "routes").mkdir(parents=True)
            (root / "src" / "offline").mkdir(parents=True)
            (root / "src" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "api" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "api" / "routes" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "offline" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "offline" / "trainer.py").write_text("EPOCHS = 10\n", encoding="utf-8")
            (root / "src" / "api" / "clean.py").write_text("OK = True\n", encoding="utf-8")

            # Add module_globs + forbidden_deps to system_graph.json
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"][0]["module_globs"] = ["src/api/**"]
            graph["nodes"][0]["forbidden_deps"] = ["NODE-OFFLINE"]
            graph["nodes"].append(
                {
                    "id": "NODE-OFFLINE",
                    "name": "Offline Trainer",
                    "tier": "eval",
                    "purpose": "Offline GPU training only",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["src/offline/**"],
                }
            )
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "enforce_graph_imports": True},
                    }
                ),
                encoding="utf-8",
            )

            # Clean repo passes both spec --check-graph-imports and guard.py
            self.assertEqual(audit_spec_graph_imports(root), [])
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # Introduce forbidden absolute + relative imports + an explicit # rule0-ok: exception
            (root / "src" / "api" / "bad_abs.py").write_text("from src.offline import trainer\n", encoding="utf-8")
            (root / "src" / "api" / "routes" / "bad_rel.py").write_text("from ...offline import trainer\n", encoding="utf-8")
            (root / "src" / "api" / "allowed.py").write_text("import src.offline.trainer  # rule0-ok: admin CLI bridge\n", encoding="utf-8")

            gi_v = audit_spec_graph_imports(root)
            joined = "\n".join(gi_v)
            self.assertIn("[SpecForbiddenImport]", joined)
            self.assertIn("src/api/bad_abs.py", joined)
            self.assertIn("src/api/routes/bad_rel.py", joined)
            self.assertNotIn("src/api/allowed.py", joined)

            # CLI exit code is 1 and guard.py enforces it automatically via spec.enforce_graph_imports
            rc, _out = _run_cli(["--repo-root", str(root), "--check-graph-imports"])
            self.assertEqual(rc, 1)
            guard_v = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[SpecForbiddenImport]" in v for v in guard_v))

    def test_match_module_glob_double_star_slash_semantics(self) -> None:
        self.assertTrue(match_module_glob("__init__.py", "**/__init__.py"))
        self.assertTrue(match_module_glob("src/__init__.py", "**/__init__.py"))
        self.assertTrue(match_module_glob("src/pkg/sub/__init__.py", "**/__init__.py"))
        self.assertFalse(match_module_glob("src/my__init__.py", "**/__init__.py"))
        self.assertTrue(match_module_glob("src/foo.py", "src/**/foo*.py"))
        self.assertTrue(match_module_glob("src/a/b/foo_bar.py", "src/**/foo*.py"))
        self.assertFalse(match_module_glob("scripts/foo.py", "src/**/foo*.py"))
        self.assertTrue(match_module_glob("src/api/routes.py", "src/api/**"))

    def test_module_coverage_gate_profile_a_single_package(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / "src" / "sub").mkdir(parents=True)
            (root / "scripts").mkdir(parents=True)
            (root / "src" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "sub" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "core.py").write_text("X = 1\n", encoding="utf-8")
            (root / "scripts" / "tool.py").write_text("Y = 2\n", encoding="utf-8")

            graph_path = root / "spec" / "architecture" / "system_graph.json"
            base_graph = json.loads(graph_path.read_text(encoding="utf-8"))
            cfg_path = root / ".agents" / "rule0.json"

            # Empty module_globs across all nodes MUST still fail closed for strict_src_dirs modules
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "enforce_module_coverage": False},
                    }
                ),
                encoding="utf-8",
            )
            empty_v = audit_spec_module_coverage(root)
            self.assertEqual(len(empty_v), 1)
            self.assertIn("src/core.py", empty_v[0])
            # Brownfield default enforce_module_coverage=false keeps guard.py green
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # Register src/core.py; scripts/tool.py and __init__.py are not flagged
            base_graph["nodes"][0]["module_globs"] = ["src/core.py"]
            graph_path.write_text(json.dumps(base_graph, indent=2), encoding="utf-8")
            self.assertEqual(audit_spec_module_coverage(root), [])

            # Disabling default ignore globs flags __init__.py at every depth
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "spec": {
                            "spec_dir": "spec",
                            "enforce_module_coverage": True,
                            "module_coverage_ignore_globs": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            init_v = audit_spec_module_coverage(root)
            self.assertTrue(any("src/__init__.py" in v for v in init_v))
            self.assertTrue(any("src/sub/__init__.py" in v for v in init_v))

            # Restore default ignore globs, add unmapped + custom-ignored modules
            (root / "src" / "unmapped.py").write_text("Z = 3\n", encoding="utf-8")
            (root / "src" / "generated_pb2.py").write_text("G = 4\n", encoding="utf-8")
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "spec": {
                            "spec_dir": "spec",
                            "enforce_module_coverage": True,
                            "module_coverage_ignore_globs": ["**/__init__.py", "**/*_pb2.py"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            rc, out = _run_cli(["--repo-root", str(root), "--check-module-coverage", "--json"])
            self.assertEqual(rc, 1)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertFalse(payload["check_module_coverage"]["ok"])
            viols = payload["check_module_coverage"]["violations"]
            self.assertEqual(len(viols), 1)
            self.assertIn("[SpecModuleCoverage]", viols[0])
            self.assertIn("src/unmapped.py", viols[0])

            # guard.py enforces automatically when spec.enforce_module_coverage is true
            guard_v = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[SpecModuleCoverage]" in v and "src/unmapped.py" in v for v in guard_v))

            # Ambiguous ownership (>1 node matches) allowed by default, blocked via config or CLI flag
            (root / "src" / "unmapped.py").unlink()
            base_graph["nodes"][0]["module_globs"] = ["src/**"]
            base_graph["nodes"].append(
                {
                    "id": "NODE-OVERLAP",
                    "name": "Overlap Node",
                    "tier": "service",
                    "purpose": "Overlaps core.py",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["src/core.py"],
                }
            )
            graph_path.write_text(json.dumps(base_graph, indent=2), encoding="utf-8")
            rc_ok, out_ok = _run_cli(["--repo-root", str(root), "--check-module-coverage"])
            self.assertEqual(rc_ok, 0, out_ok)
            rc_amb, out_amb = _run_cli(
                ["--repo-root", str(root), "--check-module-coverage", "--disallow-ambiguous-ownership"]
            )
            self.assertEqual(rc_amb, 1)
            self.assertIn("[SpecAmbiguousModuleOwnership]", out_amb)
            self.assertIn("src/core.py", out_amb)

            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "spec": {
                            "spec_dir": "spec",
                            "enforce_module_coverage": True,
                            "enforce_unique_module_ownership": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            amb_cfg_v = audit_spec_module_coverage(root)
            self.assertTrue(any("[SpecAmbiguousModuleOwnership]" in v for v in amb_cfg_v))

            # --disallow-ambiguous-ownership without --check-module-coverage fails via argparse
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                spec_guard_main(["--repo-root", str(root), "--disallow-ambiguous-ownership"])
            self.assertNotEqual(ctx.exception.code, 0)

    def test_module_coverage_gate_profile_b_monorepo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / "backend" / "app" / "api").mkdir(parents=True)
            (root / "backend" / "app" / "workers").mkdir(parents=True)
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "backend" / "app" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "app" / "api" / "routes.py").write_text("OK = True\n", encoding="utf-8")
            (root / "backend" / "app" / "workers" / "jobs.py").write_text("JOB = True\n", encoding="utf-8")

            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"][0]["module_globs"] = ["backend/app/api/**"]
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend/app"],
                            "strict_src_dirs": ["backend/app"],
                        },
                        "spec": {
                            "spec_dir": "spec",
                            "enforce_module_coverage": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            viols = audit_spec_module_coverage(root)
            self.assertEqual(len(viols), 1)
            self.assertIn("backend/app/workers/jobs.py", viols[0])
            self.assertNotIn("backend/app/api/routes.py", viols[0])

    def test_pending_decision_and_open_questions_compile_cli_and_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=True)

            # Register DEC-003 in CAP-001 decisions list
            cap1 = root / "spec" / "capabilities" / "CAP-001.md"
            cap1.write_text(
                cap1.read_text(encoding="utf-8").replace("  - DEC-002\n", "  - DEC-002\n  - DEC-003\n"),
                encoding="utf-8",
            )

            # Add open_questions (block list options + inline list options + defaulted id) to accepted DEC-001
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace(
                    "source_prs: [21, 25]\n",
                    "source_prs: [21, 25]\n"
                    "open_questions:\n"
                    "  - id: OQ-RETRY\n"
                    '    question: "Allow one bounded retry before hold?"\n'
                    '    default_in_code: "0 retries (immediate safe hold)"\n'
                    "    blocking_for: none\n"
                    "    options:\n"
                    '      - "0 retries"\n'
                    '      - "1 retry within 100ms"\n'
                    "    tracking_issue: https://github.com/acme/repo/issues/77\n"
                    '  - question: "Persist stall trace to disk?"\n'
                    '    default_in_code: "In-memory ring buffer only"\n'
                    "    blocking_for: preprod\n"
                    '    options: ["ring buffer", "append-only jsonl"]\n'
                    '    tracking_issue: "acme/repo#88"\n',
                ),
                encoding="utf-8",
            )

            # Add whole pending_decision ADR (DEC-003) blocking release
            dec3 = root / "spec" / "decisions" / "DEC-003.md"
            dec3.write_text(
                "---\n"
                "id: DEC-003\n"
                "title: Choose Telemetry Wire Codec\n"
                "status: pending_decision\n"
                "evidence_refs: [issue:91]\n"
                'reopen_triggers: ["Wire bandwidth exceeds 50 kbps"]\n'
                'anti_specs: ["Never serialize unversioned pickle frames"]\n'
                "capabilities: [CAP-001]\n"
                "source_issues: [91]\n"
                "source_prs: []\n"
                'default_in_code: "Canonical UTF-8 JSON with strict schema check"\n'
                "blocking_for: release\n"
                'options: ["canonical JSON", "CBOR deterministic"]\n'
                "tracking_issue: 91\n"
                "---\n\n"
                "## Context & Evidence\n\n"
                "Pending codec trade-off tracked in issue 91.\n\n"
                "## Decision\n\n"
                "Deferred; JSON default remains active fail-closed.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\n"
                "- Do not use unversioned pickle payloads.\n",
                encoding="utf-8",
            )

            # Compile and verify SPEC_INDEX.md + spec_graph.json
            rc_comp, out_comp = _run_cli(["--repo-root", str(root), "--compile-index", "--json"])
            self.assertEqual(rc_comp, 0, out_comp)
            index_md = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            self.assertIn("## Pending Decisions & Open Questions", index_md)
            self.assertIn("OQ-RETRY", index_md)
            self.assertIn("DEC-001-OQ2", index_md)
            self.assertIn("DEC-003", index_md)
            self.assertIn("Canonical UTF-8 JSON with strict schema check", index_md)
            self.assertIn("https://github.com/acme/repo/issues/77", index_md)

            graph_doc = json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            self.assertEqual(len(graph_doc["pending_decisions"]), 3)
            self.assertEqual(
                [item["item_id"] for item in graph_doc["pending_decisions"]],
                ["DEC-001-OQ2", "OQ-RETRY", "DEC-003"],
            )

            # Freshness passes; mutating a pending decision field invalidates index freshness
            self.assertTrue(check_index_fresh(root)["ok"])
            dec3.write_text(
                dec3.read_text(encoding="utf-8").replace("blocking_for: release", "blocking_for: none"),
                encoding="utf-8",
            )
            self.assertFalse(check_index_fresh(root)["ok"])
            dec3.write_text(
                dec3.read_text(encoding="utf-8").replace("blocking_for: none", "blocking_for: release"),
                encoding="utf-8",
            )
            self.assertTrue(check_index_fresh(root)["ok"])

            # --pending-decisions plain & JSON
            rc_pd, out_pd = _run_cli(["--repo-root", str(root), "--pending-decisions"])
            self.assertEqual(rc_pd, 0, out_pd)
            self.assertIn("Pending decisions & open questions (3):", out_pd)
            self.assertIn("blocking_for=release", out_pd)
            self.assertIn("blocking_for=preprod", out_pd)
            self.assertIn("[tracking_issue: 91]", out_pd)

            rc_pd_j, out_pd_j = _run_cli(["--repo-root", str(root), "--pending-decisions", "--json"])
            self.assertEqual(rc_pd_j, 0, out_pd_j)
            pd_payload = json.loads(out_pd_j)["pending_decisions"]
            self.assertTrue(pd_payload["ok"])
            self.assertEqual(pd_payload["count"], 3)

            # --fail-on-blocking-decisions release / preprod (exact milestone match)
            rc_rel, out_rel = _run_cli(
                ["--repo-root", str(root), "--fail-on-blocking-decisions", "release", "--json"]
            )
            self.assertEqual(rc_rel, 1, out_rel)
            rel_blk = json.loads(out_rel)["blocking_decisions"]
            self.assertFalse(rel_blk["ok"])
            self.assertEqual(rel_blk["count"], 1)
            self.assertEqual(rel_blk["items"][0]["decision_id"], "DEC-003")

            rc_ff, out_ff = _run_cli(
                ["--repo-root", str(root), "--fail-on-blocking-decisions", "preprod"]
            )
            self.assertEqual(rc_ff, 1, out_ff)
            self.assertIn("BLOCKING DECISION (preprod): DEC-001 (open_question:DEC-001-OQ2)", out_ff)
            self.assertNotIn("DEC-003", out_ff)

            # Removing blockers clears both gates cleanly
            dec3.write_text(
                dec3.read_text(encoding="utf-8").replace("blocking_for: release", "blocking_for: none"),
                encoding="utf-8",
            )
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace("blocking_for: preprod", "blocking_for: none"),
                encoding="utf-8",
            )
            rc_rel_ok, out_rel_ok = _run_cli(
                ["--repo-root", str(root), "--fail-on-blocking-decisions", "release"]
            )
            self.assertEqual(rc_rel_ok, 0, out_rel_ok)
            self.assertIn("OK: 0 decisions blocking 'release'.", out_rel_ok)
            rc_ff_ok, out_ff_ok = _run_cli(
                ["--repo-root", str(root), "--fail-on-blocking-decisions", "preprod"]
            )
            self.assertEqual(rc_ff_ok, 0, out_ff_ok)
            self.assertIn("OK: 0 decisions blocking 'preprod'.", out_ff_ok)

    def test_pending_decision_and_open_questions_fail_closed_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            cap1 = root / "spec" / "capabilities" / "CAP-001.md"
            cap1.write_text(
                cap1.read_text(encoding="utf-8").replace("  - DEC-002\n", "  - DEC-002\n  - DEC-003\n"),
                encoding="utf-8",
            )

            # 1. pending_decision missing required anti-bloat fields
            dec3 = root / "spec" / "decisions" / "DEC-003.md"
            dec3.write_text(
                "---\n"
                "id: DEC-003\n"
                "title: Missing Fields\n"
                "status: pending_decision\n"
                "evidence_refs: [issue:10]\n"
                'reopen_triggers: ["trigger"]\n'
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [10]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nCtx.\n\n"
                "## Decision\nPending.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            res_missing = validate_spec(root)
            self.assertFalse(res_missing["ok"])
            joined_missing = "\n".join(res_missing["errors"])
            self.assertIn("default_in_code", joined_missing)
            self.assertIn("blocking_for", joined_missing)
            self.assertIn("options", joined_missing)

            # 2. Invalid blocking_for, empty default_in_code, empty options, bad tracking_issue
            dec3.write_text(
                "---\n"
                "id: DEC-003\n"
                "title: Bad Pending Fields\n"
                "status: pending_decision\n"
                "evidence_refs: [issue:10]\n"
                'reopen_triggers: ["trigger"]\n'
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [10]\n"
                "source_prs: []\n"
                'default_in_code: ""\n'
                "blocking_for: maybe\n"
                "options: []\n"
                "tracking_issue: ftp://bad.example/1\n"
                "---\n\n"
                "## Context & Evidence\nCtx.\n\n"
                "## Decision\nPending.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            res_bad = validate_spec(root)
            self.assertFalse(res_bad["ok"])
            joined_bad = "\n".join(res_bad["errors"])
            self.assertIn("default_in_code", joined_bad)
            self.assertIn("Invalid blocking_for 'maybe'", joined_bad)
            self.assertIn("'options' must be a non-empty list", joined_bad)
            self.assertIn("tracking_issue", joined_bad)

            # 3. Invalid open_questions entries (unknown key, dup id, missing fields, bad tracking_issue)
            dec3.write_text(
                "---\n"
                "id: DEC-003\n"
                "title: Bad Open Questions\n"
                "status: accepted\n"
                "evidence_refs: [issue:10]\n"
                'reopen_triggers: ["trigger"]\n'
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [10]\n"
                "source_prs: []\n"
                "open_questions:\n"
                "  - id: DUP-1\n"
                '    question: "First?"\n'
                '    default_in_code: "off"\n'
                "    blocking_for: none\n"
                '    options: ["off", "on"]\n'
                "    tracking_issue: 0\n"
                "  - id: DUP-1\n"
                '    question: ""\n'
                '    default_in_code: ""\n'
                "    blocking_for: invalid_gate\n"
                "    options: []\n"
                "  - id: BAD-KEY\n"
                "    extra_key: nope\n"
                "---\n\n"
                "## Context & Evidence\nCtx.\n\n"
                "## Decision\nAccepted with open questions.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            res_oq = validate_spec(root)
            self.assertFalse(res_oq["ok"])
            joined_oq = "\n".join(res_oq["errors"])
            self.assertIn("duplicate open_question id 'DUP-1'", joined_oq)
            self.assertIn("integer issue ID must be > 0", joined_oq)
            self.assertIn("Field 'question' must be a non-empty string", joined_oq)
            self.assertIn("Invalid blocking_for 'invalid_gate'", joined_oq)
            self.assertIn("unknown key(s) ['extra_key']", joined_oq)

            # 4. Non-list open_questions fails closed
            dec3.write_text(
                dec3.read_text(encoding="utf-8").split("open_questions:")[0]
                + 'open_questions: "not-a-list"\n---\n\n'
                "## Context & Evidence\nCtx.\n\n"
                "## Decision\nAccepted.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            res_nonlist = validate_spec(root)
            self.assertFalse(res_nonlist["ok"])
            self.assertIn("'open_questions' must be a list of objects", "\n".join(res_nonlist["errors"]))

    def test_yaml_subset_parser_mapping_list_edge_cases(self) -> None:
        # Valid scalar refs with colons (run:, https://) remain plain scalars
        parsed = parse_yaml_subset_frontmatter(
            "---\n"
            "evidence_refs:\n"
            "  - run:abc123\n"
            "  - https://github.com/acme/repo/issues/5\n"
            "open_questions:\n"
            "  - id: OQ-1\n"
            '    options: ["a", "b"]\n'
            "---\n",
            source="ok.md",
        )
        self.assertEqual(parsed.frontmatter["evidence_refs"], ["run:abc123", "https://github.com/acme/repo/issues/5"])
        self.assertEqual(parsed.frontmatter["open_questions"], [{"id": "OQ-1", "options": ["a", "b"]}])

        # Reject mixed scalar & mapping, duplicate key in item, bad indentation, and tab indentation
        for bad in (
            "---\nitems:\n  - scalar\n  - id: OQ-1\n---\n",
            "---\nitems:\n  - id: OQ-1\n    id: OQ-2\n---\n",
            "---\nitems:\n  - id: OQ-1\n      bad: indent\n---\n",
            "---\nitems:\n  - id: OQ-1\n\tbad: tab\n---\n",
            "---\nitems:\n  - id: OQ-1\n    options:\n      - a\n        extra: nested\n---\n",
        ):
            with self.assertRaises(SpecGuardError):
                parse_yaml_subset_frontmatter(bad, source="bad.md")

    def test_context_for_profile_a_minimal_subgraph_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / "src" / "core").mkdir(parents=True)
            (root / "src" / "core" / "watchdog.py").write_text("TIMEOUT_MS = 500\n", encoding="utf-8")

            # Expand system_graph with module_globs + offline_trainer + second capability on edge_adapter
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"][0]["module_globs"] = ["src/core/**"]
            graph["nodes"][0]["forbidden_deps"] = ["offline_trainer"]
            graph["nodes"][1]["module_globs"] = ["src/edge/**"]
            graph["nodes"][1]["capabilities"] = ["CAP-002"]
            graph["nodes"].append(
                {
                    "id": "offline_trainer",
                    "name": "Offline Trainer",
                    "tier": "eval",
                    "purpose": "Offline GPU training only",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["src/offline/**"],
                }
            )
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

            # Add open_questions on DEC-001 (core_kernel)
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace(
                    "source_prs: [21, 25]\n",
                    "source_prs: [21, 25]\n"
                    "open_questions:\n"
                    "  - id: OQ-CORE-1\n"
                    '    question: "Allow bounded retry before safe hold?"\n'
                    '    default_in_code: "0 retries"\n'
                    "    blocking_for: preprod\n"
                    '    options: ["0 retries", "1 retry"]\n'
                    "    tracking_issue: 42\n",
                ),
                encoding="utf-8",
            )

            # Add unrelated CAP-002 + DEC-003 on edge_adapter
            (root / "spec" / "capabilities" / "CAP-002.md").write_text(
                "---\n"
                "id: CAP-002\n"
                'title: "Edge Transport Adapter"\n'
                "status: active\n"
                "owner_node: edge_adapter\n"
                "tier: adapter\n"
                "schemas: []\n"
                "decisions: [DEC-003]\n"
                "contracts: []\n"
                "source_issues: [30]\n"
                "source_prs: [31]\n"
                "---\n\n"
                "## Purpose & Behavior\nTransport framing.\n\n"
                "## Fail-Closed Invariants\nReject corrupt frames.\n\n"
                "## Abstract Operator Affordances\nExpose link status.\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-003.md").write_text(
                "---\n"
                "id: DEC-003\n"
                "title: Edge Backpressure Policy\n"
                "status: accepted\n"
                "evidence_refs: [issue:30]\n"
                'reopen_triggers: ["Drop rate > 1%"]\n'
                'anti_specs: ["Never drop control frames silently"]\n'
                "capabilities: [CAP-002]\n"
                "source_issues: [30]\n"
                "source_prs: [31]\n"
                "open_questions:\n"
                "  - id: OQ-EDGE-1\n"
                '    question: "Resize edge buffer?"\n'
                '    default_in_code: "64 KB fixed"\n'
                "    blocking_for: none\n"
                '    options: ["64 KB", "128 KB"]\n'
                "---\n\n"
                "## Context & Evidence\nIssue 30.\n\n"
                "## Decision\nBounded queue.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNo silent drops.\n",
                encoding="utf-8",
            )

            # 1. Query by existing AND not-yet-created file under src/core/**
            for q_path in ("src/core/watchdog.py", "src/core/new_guard.py"):
                rc, out = _run_cli(["--repo-root", str(root), "--context-for", q_path, "--json"])
                self.assertEqual(rc, 0, out)
                ctx = json.loads(out)["context_for"]
                self.assertTrue(ctx["ok"])
                self.assertEqual([n["id"] for n in ctx["nodes"]], ["core_kernel"])
                self.assertEqual([n["id"] for n in ctx["neighbors"]["dependent_nodes"]], ["edge_adapter"])
                self.assertEqual([n["id"] for n in ctx["neighbors"]["forbidden_deps"]], ["offline_trainer"])
                self.assertEqual(ctx["neighbors"]["forbidden_deps"][0]["module_globs"], ["src/offline/**"])
                self.assertEqual([c["id"] for c in ctx["capabilities"]], ["CAP-001"])
                self.assertEqual([d["id"] for d in ctx["decisions"]], ["DEC-001", "DEC-002"])
                self.assertNotIn("body", ctx["capabilities"][0])
                self.assertNotIn("body", ctx["decisions"][0])
                self.assertEqual([a["decision_id"] for a in ctx["anti_specs"]], ["DEC-001", "DEC-002"])
                self.assertEqual([p["item_id"] for p in ctx["pending_decisions"]], ["OQ-CORE-1"])
                # Unrelated edge_adapter items MUST NOT leak into core_kernel slice
                self.assertNotIn("CAP-002", out)
                self.assertNotIn("DEC-003", out)
                self.assertNotIn("OQ-EDGE-1", out)

            # 2. Plain-text rendering with --include-bodies
            rc_md, out_md = _run_cli(
                ["--repo-root", str(root), "--context-for", "src/core/watchdog.py", "--include-bodies"]
            )
            self.assertEqual(rc_md, 0, out_md)
            self.assertIn("# SDID Context Slice (src/core/watchdog.py)", out_md)
            self.assertIn("Forbidden Deps (Do Not Import):", out_md)
            self.assertIn("offline_trainer", out_md)
            self.assertIn("## Anti-Specs (Do Not Rebuild)", out_md)
            self.assertIn("## Pending Decisions & Open Questions", out_md)
            self.assertIn("OQ-CORE-1", out_md)
            self.assertIn("Enforce deterministic hold when telemetry age exceeds 500 ms.", out_md)
            self.assertIn("Lock watchdog threshold at 500 ms.", out_md)

            # 3. Query by node ID, capability ID, decision ID, schema path, contract path, and multiple targets
            self.assertEqual(
                [n["id"] for n in query_spec_context(root, ["core_kernel"])["nodes"]],
                ["core_kernel"],
            )
            self.assertEqual(
                [c["id"] for c in query_spec_context(root, ["CAP-001"])["capabilities"]],
                ["CAP-001"],
            )
            self.assertEqual(
                [d["id"] for d in query_spec_context(root, ["DEC-001"])["decisions"]],
                ["DEC-001", "DEC-002"],
            )
            self.assertEqual(
                [c["id"] for c in query_spec_context(root, ["spec/schemas/telemetry.schema.json"])["capabilities"]],
                ["CAP-001"],
            )
            self.assertEqual(
                [c["id"] for c in query_spec_context(root, ["spec/contracts/CONTRACT-001.md"])["capabilities"]],
                ["CAP-001"],
            )
            multi = query_spec_context(root, ["src/core/watchdog.py", "edge_adapter"])
            self.assertTrue(multi["ok"])
            self.assertEqual([n["id"] for n in multi["nodes"]], ["core_kernel", "edge_adapter"])
            self.assertEqual([c["id"] for c in multi["capabilities"]], ["CAP-001", "CAP-002"])

            # 4. Fail-closed on unmapped path, unknown ID, path traversal, and absolute escape
            for bad_target, expected_msg in (
                ("src/unknown.py", "matched 0 nodes"),
                ("NOPE_NODE", "matched 0 nodes"),
                ("../escape.py", "escapes repo_root"),
                ("/etc/passwd", "escapes repo_root"),
            ):
                rc_bad, out_bad = _run_cli(["--repo-root", str(root), "--context-for", bad_target, "--json"])
                self.assertEqual(rc_bad, 1, out_bad)
                err_txt = "\n".join(json.loads(out_bad)["context_for"]["errors"])
                self.assertIn(expected_msg, err_txt)

            # 5. --include-bodies without --context-for fails via argparse
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx_err:
                spec_guard_main(["--repo-root", str(root), "--include-bodies"])
            self.assertNotEqual(ctx_err.exception.code, 0)

    def test_context_for_profile_b_monorepo_custom_spec_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = root / "docs" / "spec"
            (spec / "architecture").mkdir(parents=True)
            (spec / "schemas").mkdir(parents=True)
            (spec / "capabilities").mkdir(parents=True)
            (spec / "decisions").mkdir(parents=True)
            (spec / "contracts").mkdir(parents=True)
            (root / ".agents").mkdir(parents=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["backend/app"], "strict_src_dirs": ["backend/app"]},
                        "spec": {"spec_dir": "docs/spec"},
                    }
                ),
                encoding="utf-8",
            )
            (spec / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "api",
                                "name": "API Service",
                                "tier": "service",
                                "purpose": "HTTP API layer",
                                "depends_on": [],
                                "forbidden_deps": ["billing"],
                                "capabilities": ["CAP-API"],
                                "module_globs": ["backend/app/api/**"],
                            },
                            {
                                "id": "billing",
                                "name": "Billing Service",
                                "tier": "service",
                                "purpose": "Payments engine",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-BILL"],
                                "module_globs": ["backend/app/billing/**"],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            for cid, nid, title in (("CAP-API", "api", "API"), ("CAP-BILL", "billing", "Billing")):
                (spec / "capabilities" / f"{cid}.md").write_text(
                    f"---\nid: {cid}\ntitle: {title}\nstatus: active\nowner_node: {nid}\n"
                    "tier: service\nschemas: []\ndecisions: []\ncontracts: []\n"
                    "source_issues: []\nsource_prs: []\n---\n\n"
                    "## Purpose & Behavior\nP.\n\n## Fail-Closed Invariants\nI.\n\n"
                    "## Abstract Operator Affordances\nA.\n",
                    encoding="utf-8",
                )

            ctx = query_spec_context(root, ["backend/app/api/routes.py"])
            self.assertTrue(ctx["ok"], ctx["errors"])
            self.assertEqual([n["id"] for n in ctx["nodes"]], ["api"])
            self.assertEqual([c["id"] for c in ctx["capabilities"]], ["CAP-API"])
            self.assertEqual([n["id"] for n in ctx["neighbors"]["forbidden_deps"]], ["billing"])

    def test_neutralized_sdid_names_and_legacy_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=True)

            # New neutral status 'provisional' is accepted
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            orig_dec1 = dec1.read_text(encoding="utf-8")
            dec1.write_text(orig_dec1.replace("status: accepted", "status: provisional"), encoding="utf-8")
            ok_res = validate_spec(root)
            self.assertTrue(ok_res["ok"], ok_res["errors"])

            # Legacy decision status fails closed (zero shims)
            dec1.write_text(
                orig_dec1.replace("status: accepted", "status: provisional_pending_field_test"),
                encoding="utf-8",
            )
            bad_status = validate_spec(root)
            self.assertFalse(bad_status["ok"])
            self.assertIn("invalid status 'provisional_pending_field_test'", "\n".join(bad_status["errors"]))

            # Legacy blocking_for value fails closed (zero shims)
            dec1.write_text(
                orig_dec1.replace(
                    "source_prs: [21, 25]\n",
                    "source_prs: [21, 25]\n"
                    "open_questions:\n"
                    "  - id: OQ-LEGACY\n"
                    '    question: "Q?"\n'
                    '    default_in_code: "safe default"\n'
                    "    blocking_for: field_flight\n"
                    '    options: ["a", "b"]\n',
                ),
                encoding="utf-8",
            )
            bad_blk = validate_spec(root)
            self.assertFalse(bad_blk["ok"])
            self.assertIn("Invalid blocking_for 'field_flight'", "\n".join(bad_blk["errors"]))

            # Legacy CAP heading fails closed (zero shims)
            dec1.write_text(orig_dec1, encoding="utf-8")
            cap1 = root / "spec" / "capabilities" / "CAP-001.md"
            cap1.write_text(
                cap1.read_text(encoding="utf-8").replace("## Purpose & Behavior", "## Purpose & Physics"),
                encoding="utf-8",
            )
            bad_heading = validate_spec(root)
            self.assertFalse(bad_heading["ok"])
            self.assertIn("missing required body heading '## Purpose & Behavior'", "\n".join(bad_heading["errors"]))

    def test_module_coverage_multilang_source_extensions_profile_b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / "frontend" / "src" / "views").mkdir(parents=True)
            (root / "frontend" / "src" / "components").mkdir(parents=True)
            (root / "frontend" / "src" / "views" / "Home.tsx").write_text("export const Home = () => null;\n", encoding="utf-8")
            (root / "frontend" / "src" / "components" / "Chart.ts").write_text("export const chart = 1;\n", encoding="utf-8")
            # .py file should be ignored when source_extensions is strictly [".ts", ".tsx"]
            (root / "frontend" / "src" / "helper.py").write_text("X = 1\n", encoding="utf-8")

            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"][0]["module_globs"] = ["frontend/src/views/**"]
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["frontend/src"],
                            "strict_src_dirs": ["frontend/src"],
                        },
                        "spec": {
                            "spec_dir": "spec",
                            "source_extensions": [".ts", ".tsx"],
                            "enforce_module_coverage": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            viols = audit_spec_module_coverage(root)
            self.assertEqual(len(viols), 1)
            self.assertIn("frontend/src/components/Chart.ts", viols[0])
            self.assertNotIn("Home.tsx", viols[0])
            self.assertNotIn("helper.py", viols[0])

            # Registering components/** passes cleanly
            graph["nodes"][0]["module_globs"] = ["frontend/src/views/**", "frontend/src/components/**"]
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")
            self.assertEqual(audit_spec_module_coverage(root), [])

    def test_ticket_keys_accepted_on_issue_refs_and_tracking_issue_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            orig = dec1.read_text(encoding="utf-8")

            # Valid ticket keys on issue: and tracking_issue
            dec1.write_text(
                orig.replace(
                    "evidence_refs: [run-watchdog-01]",
                    "evidence_refs: [issue:ENG-142, issue:bd-a1b2.1, issue:LOCAL-1]",
                ).replace(
                    "source_prs: [21, 25]\n",
                    "source_prs: [21, 25]\n"
                    "open_questions:\n"
                    "  - id: OQ-TICKET\n"
                    '    question: "Use Linear key?"\n'
                    '    default_in_code: "strict"\n'
                    "    blocking_for: none\n"
                    '    options: ["a", "b"]\n'
                    "    tracking_issue: ENG-142\n"
                    "  - id: OQ-BEADS\n"
                    '    question: "Use Beads key?"\n'
                    '    default_in_code: "strict"\n'
                    "    blocking_for: none\n"
                    '    options: ["a", "b"]\n'
                    "    tracking_issue: bd-a1b2\n",
                ),
                encoding="utf-8",
            )
            ok_res = validate_spec(root)
            self.assertTrue(ok_res["ok"], ok_res["errors"])

            # Invalid: pr: must remain numeric, bare words still fail closed
            for bad_ev in ("pr:ENG-142", "pr:notanumber", "issue:notanumber"):
                dec1.write_text(
                    orig.replace("evidence_refs: [run-watchdog-01]", f"evidence_refs: [{bad_ev}]"),
                    encoding="utf-8",
                )
                bad_res = validate_spec(root)
                self.assertFalse(bad_res["ok"], f"Expected failure for {bad_ev}")

            dec1.write_text(
                orig.replace("evidence_refs: [run-watchdog-01]", "evidence_refs: [issue:ENG-142]").replace(
                    "source_prs: [21, 25]\n",
                    "source_prs: [21, 25]\n"
                    "open_questions:\n"
                    "  - id: OQ-BAD\n"
                    '    question: "Bad tracking?"\n'
                    '    default_in_code: "strict"\n'
                    "    blocking_for: none\n"
                    '    options: ["a", "b"]\n'
                    "    tracking_issue: notanumber\n",
                ),
                encoding="utf-8",
            )
            bad_ti = validate_spec(root)
            self.assertFalse(bad_ti["ok"])
            self.assertIn("tracking_issue", "\n".join(bad_ti["errors"]))

    def test_compiled_spec_graph_and_json_cli_preserve_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            sample_text = "日本語ステータス — verificación rápida"

            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"][0]["purpose"] = sample_text
            graph_path.write_text(json.dumps(graph, indent=2, ensure_ascii=False), encoding="utf-8")

            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace(
                    "title: Fixed 500ms Watchdog Timeout",
                    f"title: {sample_text}",
                ),
                encoding="utf-8",
            )

            rc, out = _run_cli(["--repo-root", str(root), "--compile-index", "--context-for", "DEC-001", "--json"])
            self.assertEqual(rc, 0, out)
            self.assertIn(sample_text, out)
            self.assertNotIn("\\u65e5", out)

            compiled_graph = (root / "spec" / "spec_graph.json").read_text(encoding="utf-8")
            self.assertIn(sample_text, compiled_graph)
            self.assertNotIn("\\u65e5", compiled_graph)
            self.assertTrue(check_index_fresh(root)["ok"])

    def test_spec_graph_imports_detects_src_layout_and_backend_absolute_imports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src", "backend"],
                            "strict_src_dirs": ["src", "backend"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"] = [
                {
                    "id": "online_core",
                    "name": "Online Core",
                    "tier": "core",
                    "purpose": "Online serving.",
                    "depends_on": [],
                    "forbidden_deps": ["offline_jobs"],
                    "capabilities": ["CAP-001"],
                    "module_globs": ["src/mypkg/online/**", "backend/app/online/**"],
                },
                {
                    "id": "offline_jobs",
                    "name": "Offline Jobs",
                    "tier": "domain",
                    "purpose": "Offline batch jobs.",
                    "depends_on": ["online_core"],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-002"],
                    "module_globs": ["src/mypkg/offline/**", "backend/app/offline/**"],
                },
            ]
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

            (root / "src" / "mypkg" / "online").mkdir(parents=True)
            (root / "src" / "mypkg" / "offline").mkdir(parents=True)
            (root / "src" / "mypkg" / "offline" / "trainer.py").write_text("X = 1\n", encoding="utf-8")
            (root / "src" / "mypkg" / "online" / "service.py").write_text(
                "from mypkg.offline import trainer\n", encoding="utf-8"
            )

            (root / "backend" / "app" / "online").mkdir(parents=True)
            (root / "backend" / "app" / "offline").mkdir(parents=True)
            (root / "backend" / "app" / "offline" / "batch.py").write_text("Y = 1\n", encoding="utf-8")
            (root / "backend" / "app" / "online" / "api.py").write_text(
                "import app.offline.batch\n", encoding="utf-8"
            )

            viols = audit_spec_graph_imports(root)
            self.assertTrue(
                any("[SpecForbiddenImport]" in v and "src/mypkg/online/service.py" in v for v in viols),
                viols,
            )
            self.assertTrue(
                any("[SpecForbiddenImport]" in v and "backend/app/online/api.py" in v for v in viols),
                viols,
            )

    def test_verify_ledger_catches_prf1_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=True)
            ledger = root / "experiments" / "ledger.jsonl"
            ledger.parent.mkdir(parents=True, exist_ok=True)
            with ledger.open("a", encoding="utf-8") as fh:
                fh.write(
                    '{"run_id": "run-prf1-bad", "status": "ablation", '
                    '"metrics": {"precision_at_035": 0.8037, "recall_at_035": 0.4538, "f1_at_035": 0.6531}}\n'
                )
            res = validate_spec(root, ledger_path=ledger, verify_ledger=True)
            self.assertFalse(res["ok"])
            self.assertTrue(
                any("[LedgerPrecisionRecallF1Mismatch]" in e for e in res["errors"]),
                res["errors"],
            )

    def test_layer6_hazards_validation_index_readout_and_context_injection(self) -> None:
        from contextlib import redirect_stdout
        import io
        import json as _json

        from sdid.spec import check_index_fresh, compile_index, main as spec_main, query_spec_context, render_context_markdown

        def _write_haz(root: Path, filename: str, content: str) -> Path:
            hdir = root / "spec" / "hazards"
            hdir.mkdir(parents=True, exist_ok=True)
            hp = hdir / filename
            hp.write_text(content, encoding="utf-8")
            return hp

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            # Get real node/cap/dec IDs from the fixture
            base_res = validate_spec(root)
            self.assertTrue(base_res["ok"], base_res["errors"])
            self.assertEqual(base_res["hazards"], {})
            node_id = next(iter(base_res["nodes"]))
            cap_id = next(iter(base_res["capabilities"]))
            dec_id = next(iter(base_res["decisions"]))
            contract_rel = base_res["contracts"][0] if base_res["contracts"] else "spec/contracts/CONTRACT-001.md"
            if not (root / contract_rel).is_file():
                (root / contract_rel).parent.mkdir(parents=True, exist_ok=True)
                (root / contract_rel).write_text("# Contract\n", encoding="utf-8")
            test_rel = "tests/test_haz.py"
            (root / test_rel).parent.mkdir(parents=True, exist_ok=True)
            (root / test_rel).write_text(
                "def test_ok():\n    assert True\n\ndef test_rejects_replay():\n    ok = False\n    assert not ok\n",
                encoding="utf-8",
            )

            # Valid mitigated hazard + valid open medium hazard (tracking_issues optional for medium)
            _write_haz(
                root,
                "HAZ-CORE-01.md",
                "---\n"
                "id: HAZ-CORE-01\n"
                "title: Duplicate command replay on link drop\n"
                "severity: critical\n"
                "status: mitigated\n"
                f"affected_nodes: [{node_id}]\n"
                f"capabilities: [{cap_id}]\n"
                f"mitigated_by_decisions: [{dec_id}]\n"
                f"mitigating_contracts: [{contract_rel}]\n"
                f"verification_tests: [{test_rel}]\n"
                f"negative_verification_tests: [{test_rel}::test_rejects_replay]\n"
                "reopen_triggers:\n"
                "  - Retry logic added without idempotency keys\n"
                "---\n\n"
                "Replaying relative commands after timeout causes unintended drift.\n",
            )
            _write_haz(
                root,
                "HAZ-CORE-02.md",
                "---\n"
                "id: HAZ-CORE-02\n"
                "title: Unbounded log growth under verbose telemetry\n"
                "severity: medium\n"
                "status: open\n"
                f"affected_nodes: [{node_id}]\n"
                "capabilities: []\n"
                "mitigated_by_decisions: []\n"
                "mitigating_contracts: []\n"
                "verification_tests: []\n"
                "reopen_triggers:\n"
                "  - Telemetry rate raised above 10 Hz\n"
                "---\n\n"
                "Disk fills on long soak runs if rotation is disabled.\n",
            )

            res = validate_spec(root)
            self.assertTrue(res["ok"], res["errors"])
            self.assertEqual(sorted(res["hazards"].keys()), ["HAZ-CORE-01", "HAZ-CORE-02"])

            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])
            self.assertTrue(check_index_fresh(root)["ok"])
            graph_doc = _json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            self.assertEqual(len(graph_doc["hazards"]), 2)
            self.assertEqual(graph_doc["hazards"][0]["id"], "HAZ-CORE-01")  # critical before medium
            index_md = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            self.assertIn("## Hazard / FMEA Registry", index_md)

            # --hazards CLI readout (Markdown & JSON)
            md_buf = io.StringIO()
            with redirect_stdout(md_buf):
                rc_md = spec_main(["--repo-root", str(root), "--hazards"])
            self.assertEqual(rc_md, 0)
            self.assertIn(f"## Node: `{node_id}`", md_buf.getvalue())
            self.assertIn("HAZ-CORE-01", md_buf.getvalue())

            js_buf = io.StringIO()
            with redirect_stdout(js_buf):
                rc_js = spec_main(["--repo-root", str(root), "--hazards", "--json"])
            self.assertEqual(rc_js, 0)
            js_doc = _json.loads(js_buf.getvalue())
            self.assertEqual(js_doc["hazards"]["count"], 2)
            self.assertIn(node_id, js_doc["hazards"]["by_node"])

            # --context-for injects hazards for owning node AND resolves direct HAZ-* ID with body
            ctx_node = query_spec_context(root, [node_id], include_bodies=True)
            self.assertTrue(ctx_node["ok"], ctx_node["errors"])
            self.assertEqual([h["id"] for h in ctx_node["hazards"]], ["HAZ-CORE-01", "HAZ-CORE-02"])
            self.assertIn("Replaying relative commands", ctx_node["hazards"][0]["body"])
            ctx_md = render_context_markdown(ctx_node)
            self.assertIn("## Hazards (FMEA — Do Not Reintroduce)", ctx_md)

            ctx_haz = query_spec_context(root, ["HAZ-CORE-01"])
            self.assertTrue(ctx_haz["ok"], ctx_haz["errors"])
            self.assertEqual(ctx_haz["targets"][0]["matched_by"], "hazard_id")

    def test_layer6_hazards_fail_closed_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            base_res = validate_spec(root)
            node_id = next(iter(base_res["nodes"]))
            cap_id = next(iter(base_res["capabilities"]))
            dec_id = next(iter(base_res["decisions"]))
            hdir = root / "spec" / "hazards"
            hdir.mkdir(parents=True, exist_ok=True)

            # Explicit configured hazards_dir missing on disk must fail closed
            miss_res = validate_spec(root, hazards_dir="spec/missing_hazards")
            self.assertFalse(miss_res["ok"])
            self.assertTrue(any("[Hazards]" in e and "does not exist" in e for e in miss_res["errors"]))

            # Broken refs, path escape, mitigated without tests/decs, open critical without tracking_issues
            (hdir / "HAZ-BAD-01.md").write_text(
                "---\n"
                "id: HAZ-BAD-01\n"
                "title: Broken mitigated hazard\n"
                "severity: high\n"
                "status: mitigated\n"
                "affected_nodes: [no_such_node]\n"
                "capabilities: [CAP-999]\n"
                "mitigated_by_decisions: []\n"
                "mitigating_contracts: [../escape.md]\n"
                "verification_tests: []\n"
                "reopen_triggers: [x]\n"
                "---\n\nBody.\n",
                encoding="utf-8",
            )
            (hdir / "HAZ-BAD-02.md").write_text(
                "---\n"
                "id: HAZ-BAD-02\n"
                "title: Open critical without tracking issue\n"
                "severity: critical\n"
                "status: open\n"
                f"affected_nodes: [{node_id}]\n"
                f"capabilities: [{cap_id}]\n"
                f"mitigated_by_decisions: [{dec_id}]\n"
                "mitigating_contracts: []\n"
                "verification_tests: [tests/does_not_exist.py]\n"
                "reopen_triggers: [x]\n"
                "---\n\nBody.\n",
                encoding="utf-8",
            )
            bad_res = validate_spec(root)
            self.assertFalse(bad_res["ok"])
            joined = "\n".join(bad_res["errors"])
            self.assertIn("unknown affected_node 'no_such_node'", joined)
            self.assertIn("unknown capability 'CAP-999'", joined)
            self.assertIn("escapes repo_root", joined)
            self.assertIn("requires non-empty 'mitigated_by_decisions'", joined)
            self.assertIn("requires non-empty 'verification_tests'", joined)
            self.assertIn("verification_test does not exist", joined)
            self.assertIn("requires non-empty 'tracking_issues'", joined)

    def test_spec_graph_imports_rule0_ok_requires_reason_and_is_case_insensitive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root)
            (root / "src" / "app").mkdir(parents=True, exist_ok=True)
            (root / "src" / "eval").mkdir(parents=True, exist_ok=True)
            (root / "src" / "app" / "empty_reason.py").write_text(
                "import src.eval.metrics  # rule0-ok:\n", encoding="utf-8"
            )
            (root / "src" / "app" / "with_reason.py").write_text(
                "import src.eval.metrics  # RULE0-OK: approved boundary test\n", encoding="utf-8"
            )
            gpath = root / "spec" / "architecture" / "system_graph.json"
            gdoc = json.loads(gpath.read_text(encoding="utf-8"))
            for node in gdoc["nodes"]:
                if node["id"] == "core_kernel":
                    node["module_globs"] = ["src/app/**"]
                    node["forbidden_deps"] = ["edge_adapter"]
                elif node["id"] == "edge_adapter":
                    node["module_globs"] = ["src/eval/**"]
            gpath.write_text(json.dumps(gdoc, indent=2), encoding="utf-8")

            viols = audit_spec_graph_imports(root)
            self.assertTrue(any("empty_reason.py" in v for v in viols), viols)
            self.assertFalse(any("with_reason.py" in v for v in viols), viols)

    def test_verify_ledger_respects_check_prf1_consistency_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = _write_valid_spec_fixture(root, with_ledger=False)
            ledger.parent.mkdir(parents=True, exist_ok=True)
            ledger.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "run_id": "run-watchdog-01",
                                "status": "promoted",
                                "metrics": {"precision": 0.9, "recall": 0.9, "f1": 0.2},
                            }
                        ),
                        json.dumps({"run_id": "run-median-deadend", "status": "rejected_dead_end"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (root / ".agents").mkdir(exist_ok=True)
            # Default (true) fails closed on mismatched P/R/F1
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "ledger": {"check_prf1_consistency": True}}),
                encoding="utf-8",
            )
            res_on = validate_spec(root, ledger_path=ledger)
            self.assertFalse(res_on["ok"])
            self.assertTrue(any("LedgerPrecisionRecallF1Mismatch" in e for e in res_on["errors"]), res_on["errors"])

            # Opting out (false) skips P/R/F1 harmonic-mean check cleanly
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "ledger": {"check_prf1_consistency": False}}),
                encoding="utf-8",
            )
            res_off = validate_spec(root, ledger_path=ledger)
            self.assertTrue(res_off["ok"], res_off["errors"])

    def test_spec_graph_imports_no_phantom_paths_from_package_strict_src_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend", "shared_core"],
                            "strict_src_dirs": ["backend/app", "shared_core"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"] = [
                {
                    "id": "shared_core_engine",
                    "name": "Shared Core",
                    "tier": "core",
                    "purpose": "Shared core.",
                    "depends_on": [],
                    "forbidden_deps": ["serving_api_boundary"],
                    "capabilities": ["CAP-001"],
                    "module_globs": ["shared_core/**"],
                },
                {
                    "id": "serving_api_boundary",
                    "name": "Serving API",
                    "tier": "runtime",
                    "purpose": "Serving API.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["backend/app/**"],
                },
            ]
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

            (root / "backend" / "app").mkdir(parents=True)
            (root / "shared_core").mkdir(parents=True)
            (root / "backend" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "app" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "app" / "server.py").write_text("APP = 1\n", encoding="utf-8")
            (root / "shared_core" / "__init__.py").write_text("", encoding="utf-8")
            (root / "shared_core" / "sdk.py").write_text("SDK = 1\n", encoding="utf-8")
            (root / "shared_core" / "sub.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
            (root / "shared_core" / "cli.py").write_text(
                "from typing import Any\n"
                "import requests\n"
                "import shared_core.sdk\n"
                "from .sub import helper\n",
                encoding="utf-8",
            )

            self.assertEqual(audit_spec_graph_imports(root), [])

            (root / "shared_core" / "bad.py").write_text(
                "from backend.app import server\n",
                encoding="utf-8",
            )
            viols = audit_spec_graph_imports(root)
            self.assertTrue(viols)
            self.assertTrue(
                all("[SpecForbiddenImport]" in v and "shared_core/bad.py" in v and "serving_api_boundary" in v for v in viols),
                viols,
            )
            self.assertTrue(any("backend.app.server" in v for v in viols), viols)

    def test_spec_graph_imports_subpackage_and_stdlib_shadowing_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend"],
                            "strict_src_dirs": ["backend/app", "backend/pipeline"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"] = [
                {
                    "id": "mcp_interface",
                    "name": "MCP Interface",
                    "tier": "interface",
                    "purpose": "MCP API.",
                    "depends_on": [],
                    "forbidden_deps": ["deploy_bridge", "sqlite_storage"],
                    "capabilities": ["CAP-001"],
                    "module_globs": ["backend/app/**"],
                },
                {
                    "id": "deploy_bridge",
                    "name": "Deploy Bridge",
                    "tier": "infra",
                    "purpose": "Deploy tooling.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["backend/pipeline/**"],
                },
                {
                    "id": "sqlite_storage",
                    "name": "SQLite Storage",
                    "tier": "data",
                    "purpose": "Forbidden stdlib sqlite3 boundary.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["sqlite3.py", "sqlite3/__init__.py"],
                },
            ]
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

            (root / "backend" / "app").mkdir(parents=True)
            (root / "backend" / "pipeline").mkdir(parents=True)
            (root / "backend" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "app" / "__init__.py").write_text("", encoding="utf-8")
            pipe_init = root / "backend" / "pipeline" / "__init__.py"
            pipe_init.write_text("", encoding="utf-8")
            (root / "backend" / "pipeline" / "secrets.py").write_text("TOKEN = 'x'\n", encoding="utf-8")
            (root / "backend" / "app" / "mcp.py").write_text("import secrets\n", encoding="utf-8")

            self.assertEqual(audit_spec_graph_imports(root), [])

            # Ancestor backend/__init__.py still disqualifies backend/pipeline as a sys.path root
            pipe_init.unlink()
            self.assertEqual(audit_spec_graph_imports(root), [])

            # Real forbidden import and virtual stdlib boundary glob still fail closed
            pipe_init.write_text("", encoding="utf-8")
            (root / "backend" / "app" / "bad_secrets.py").write_text(
                "from backend.pipeline import secrets\n", encoding="utf-8"
            )
            viols_secrets = audit_spec_graph_imports(root)
            self.assertTrue(viols_secrets)
            self.assertTrue(
                all("[SpecForbiddenImport]" in v and "backend/app/bad_secrets.py" in v and "deploy_bridge" in v for v in viols_secrets),
                viols_secrets,
            )
            self.assertTrue(any("backend.pipeline.secrets" in v for v in viols_secrets), viols_secrets)

            (root / "backend" / "app" / "bad_sqlite.py").write_text(
                "import sqlite3\n", encoding="utf-8"
            )
            viols_all = audit_spec_graph_imports(root)
            self.assertTrue(
                any(
                    "[SpecForbiddenImport]" in v and "bad_sqlite.py" in v and "sqlite_storage" in v
                    for v in viols_all
                ),
                viols_all,
            )

    def test_spec_graph_imports_non_package_source_root_stdlib_guard_and_pep517_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src", "backend"],
                            "strict_src_dirs": ["src", "backend"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            graph["nodes"] = [
                {
                    "id": "caller",
                    "name": "Caller",
                    "tier": "service",
                    "purpose": "Caller.",
                    "depends_on": [],
                    "forbidden_deps": ["forbidden_secrets", "forbidden_pkg", "forbidden_backend"],
                    "capabilities": ["CAP-001"],
                    "module_globs": ["src/caller/**"],
                },
                {
                    "id": "forbidden_secrets",
                    "name": "Forbidden Secrets",
                    "tier": "infra",
                    "purpose": "Secrets helper.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["src/secrets.py"],
                },
                {
                    "id": "forbidden_pkg",
                    "name": "Forbidden Pkg",
                    "tier": "domain",
                    "purpose": "PEP 517 forbidden package.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["src/forbidden_pkg/**"],
                },
                {
                    "id": "forbidden_backend",
                    "name": "Forbidden Backend",
                    "tier": "adapter",
                    "purpose": "Backend forbidden module.",
                    "depends_on": [],
                    "forbidden_deps": [],
                    "capabilities": [],
                    "module_globs": ["backend/app/**"],
                },
            ]
            graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

            # Non-package source roots: neither src/ nor backend/ has __init__.py
            (root / "src" / "caller").mkdir(parents=True)
            (root / "src" / "forbidden_pkg").mkdir(parents=True)
            (root / "backend" / "app").mkdir(parents=True)
            (root / "src" / "secrets.py").write_text("SECRET = 1\n", encoding="utf-8")
            (root / "src" / "forbidden_pkg" / "mod.py").write_text("def func():\n    return 1\n", encoding="utf-8")
            (root / "backend" / "app" / "forbidden.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            (root / "src" / "caller" / "helper.py").write_text("OK = True\n", encoding="utf-8")
            (root / "src" / "caller" / "main.py").write_text(
                "import secrets\n"
                "from typing import Any\n"
                "import third_party_lib\n"
                "from . import helper\n",
                encoding="utf-8",
            )

            self.assertEqual(audit_spec_graph_imports(root), [])

            (root / "src" / "caller" / "bad_pep517.py").write_text(
                "from forbidden_pkg.mod import func\n", encoding="utf-8"
            )
            (root / "src" / "caller" / "bad_backend.py").write_text(
                "from app.forbidden import run\n", encoding="utf-8"
            )
            (root / "src" / "caller" / "bad_explicit.py").write_text(
                "import src.secrets\n", encoding="utf-8"
            )
            (root / "src" / "caller" / "bad_rel.py").write_text(
                "from ..forbidden_pkg import mod\n", encoding="utf-8"
            )

            viols = audit_spec_graph_imports(root)
            self.assertTrue(
                any("bad_pep517.py" in v and "forbidden_pkg" in v for v in viols), viols
            )
            self.assertTrue(
                any("bad_backend.py" in v and "forbidden_backend" in v for v in viols), viols
            )
            self.assertTrue(
                any("bad_explicit.py" in v and "forbidden_secrets" in v for v in viols), viols
            )
            self.assertTrue(
                any("bad_rel.py" in v and "forbidden_pkg" in v for v in viols), viols
            )

    def test_spec_graph_imports_deduplicates_base_mod_and_alias_while_preserving_multi_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir(exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "backend"], "strict_src_dirs": ["src", "backend"]},
                    }
                ),
                encoding="utf-8",
            )
            nodes = [
                ("caller", "core", ["serving_api", "worker_jobs", "secret_mod"], ["CAP-001"], ["src/caller/**"]),
                ("serving_api", "runtime", [], [], ["backend/app/**"]),
                ("worker_jobs", "domain", [], [], ["backend/workers/**", "src/offline/**"]),
                ("secret_mod", "infra", [], [], ["src/secret_mod.py", "backend/__init__.py"]),
            ]
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": nid,
                                "name": nid,
                                "tier": tier,
                                "purpose": nid,
                                "depends_on": [],
                                "forbidden_deps": fdeps,
                                "capabilities": caps,
                                "module_globs": globs,
                            }
                            for nid, tier, fdeps, caps, globs in nodes
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            for rel_dir in ("src/caller", "src/offline", "backend/app", "backend/workers"):
                (root / rel_dir).mkdir(parents=True)
            for pkg in ("src", "src/caller", "src/offline", "backend", "backend/app", "backend/workers"):
                (root / pkg / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "app" / "server.py").write_text("APP = 1\n", encoding="utf-8")
            (root / "backend" / "app" / "routes.py").write_text("ROUTES = 1\n", encoding="utf-8")
            (root / "backend" / "workers" / "queue.py").write_text("Q = 1\n", encoding="utf-8")
            (root / "src" / "offline" / "trainer.py").write_text("T = 1\n", encoding="utf-8")
            (root / "src" / "secret_mod.py").write_text("KEY = 'k'\n", encoding="utf-8")
            (root / "src" / "caller" / "bad.py").write_text(
                "from backend.app import server\n"
                "from backend.app import server, routes\n"
                "from ..offline import trainer\n"
                "from backend import app, workers\n"
                "from src.secret_mod import KEY\n"
                "from backend.app import *\n",
                encoding="utf-8",
            )
            viols = audit_spec_graph_imports(root)
            self.assertEqual(len(viols), 8, viols)
            self.assertIn("bad.py:1 (node 'caller') imports `backend.app.server` (node 'serving_api')", viols[0])
            self.assertIn("bad.py:2 (node 'caller') imports `backend.app.server` (node 'serving_api')", viols[1])
            self.assertIn("bad.py:3 (node 'caller') imports `src.offline.trainer` (node 'worker_jobs')", viols[2])
            self.assertIn("bad.py:4 (node 'caller') imports `backend` (node 'secret_mod')", viols[3])
            self.assertIn("bad.py:4 (node 'caller') imports `backend.app` (node 'serving_api')", viols[4])
            self.assertIn("bad.py:4 (node 'caller') imports `backend.workers` (node 'worker_jobs')", viols[5])
            self.assertIn("bad.py:5 (node 'caller') imports `src.secret_mod` (node 'secret_mod')", viols[6])
            self.assertIn("bad.py:6 (node 'caller') imports `backend.app` (node 'serving_api')", viols[7])

    def test_load_ledger_outcomes_requires_canonical_status_and_fails_closed_on_outcome_drift(self) -> None:
        # Profile A: single-package layout (src/ + scripts/)
        with tempfile.TemporaryDirectory() as td:
            root_a = Path(td)
            (root_a / "src").mkdir()
            (root_a / "scripts").mkdir()
            ledger_a = _write_valid_spec_fixture(root_a, with_ledger=False)
            ledger_a.parent.mkdir(parents=True, exist_ok=True)

            # 1. Legacy "outcome"-only rows and missing/blank/bad-type/bad-casing "status" fail closed
            drift_rows = [
                {"run_id": "run-watchdog-01", "outcome": "promoted"},
                {"run_id": "run-median-deadend", "outcome": "rejected_dead_end"},
                {"run_id": "run-blank-status", "status": "  ", "outcome": "promoted"},
                {"run_id": "run-missing-status"},
                {"run_id": "run-bad-status-type", "status": 42},
                {"run_id": "run-bad-status-case", "status": "PROMOTED"},
                {"run_id": "run-invalid-status", "status": "unknown_state"},
            ]
            ledger_a.write_text("\n".join(json.dumps(r) for r in drift_rows) + "\n", encoding="utf-8")
            res_drift = validate_spec(root_a, ledger_path=ledger_a)
            self.assertFalse(res_drift["ok"])
            for rid in (
                "run-watchdog-01",
                "run-median-deadend",
                "run-blank-status",
                "run-missing-status",
                "run-bad-status-type",
                "run-bad-status-case",
                "run-invalid-status",
            ):
                self.assertTrue(
                    any("[LedgerSchemaDrift]" in e and rid in e for e in res_drift["errors"]),
                    f"Expected [LedgerSchemaDrift] for {rid} in {res_drift['errors']}",
                )

            # 2. Conflicting "outcome" + "status" rows fail closed and cannot bypass ADR dead-end gate
            conflict_rows = [
                {"run_id": "run-watchdog-01", "status": "rejected_dead_end", "outcome": "promoted"},
                {"run_id": "run-median-deadend", "status": "rejected_dead_end"},
                {"run_id": "run-ablation-spoof", "status": "ablation", "outcome": "promoted"},
                {"run_id": "run-reverse-conflict", "status": "promoted", "outcome": "rejected_dead_end"},
                {"run_id": "run-bad-outcome-type", "status": "promoted", "outcome": ["promoted"]},
            ]
            ledger_a.write_text("\n".join(json.dumps(r) for r in conflict_rows) + "\n", encoding="utf-8")
            res_conflict = validate_spec(root_a, ledger_path=ledger_a)
            self.assertFalse(res_conflict["ok"])
            for rid in ("run-watchdog-01", "run-ablation-spoof", "run-reverse-conflict", "run-bad-outcome-type"):
                self.assertTrue(
                    any("[LedgerSchemaDrift]" in e and rid in e for e in res_conflict["errors"]),
                    f"Expected [LedgerSchemaDrift] for {rid} in {res_conflict['errors']}",
                )
            # Stale "outcome": "promoted" MUST NOT mask canonical "status": "rejected_dead_end" on DEC-001
            self.assertTrue(
                any("cites only rejected_dead_end ledger run(s): ['run-watchdog-01']" in e for e in res_conflict["errors"]),
                res_conflict["errors"],
            )

            # 3. Matching redundant outcome: promoted and benign non-status outcome metadata align with ledger.py
            aligned_rows = [
                {"run_id": "run-watchdog-01", "status": "promoted", "outcome": "promoted"},
                {"run_id": "run-median-deadend", "status": "rejected_dead_end", "outcome": "pass"},
                {"run_id": "run-ablation-meta", "status": "ablation", "outcome": "pass"},
            ]
            ledger_a.write_text("\n".join(json.dumps(r) for r in aligned_rows) + "\n", encoding="utf-8")
            res_aligned = validate_spec(root_a, ledger_path=ledger_a)
            self.assertTrue(res_aligned["ok"], res_aligned["errors"])

            # Benign non-status "outcome": "pass" never masks canonical "status": "rejected_dead_end"
            dec1 = root_a / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace("run-watchdog-01", "run-median-deadend"),
                encoding="utf-8",
            )
            res_dead_meta = validate_spec(root_a, ledger_path=ledger_a)
            self.assertFalse(res_dead_meta["ok"])
            self.assertTrue(
                any("cites only rejected_dead_end ledger run(s): ['run-median-deadend']" in e for e in res_dead_meta["errors"]),
                res_dead_meta["errors"],
            )

        # Profile B: monorepo layout (backend/ + frontend/) with spec.ledger_paths glob via --verify-ledger
        with tempfile.TemporaryDirectory() as td:
            root_b = Path(td)
            (root_b / "backend" / "evals" / "suite_1").mkdir(parents=True)
            (root_b / "frontend" / "src").mkdir(parents=True)
            (root_b / ".agents").mkdir()
            _write_valid_spec_fixture(root_b, with_ledger=False)
            (root_b / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {"spec_dir": "spec", "ledger_paths": ["backend/evals/*/ledger.jsonl"]},
                    }
                ),
                encoding="utf-8",
            )
            mono_ledger = root_b / "backend" / "evals" / "suite_1" / "ledger.jsonl"
            mono_ledger.write_text(
                json.dumps({"run_id": "run-watchdog-01", "outcome": "promoted"}) + "\n"
                + json.dumps({"run_id": "run-median-deadend", "status": "rejected_dead_end"}) + "\n",
                encoding="utf-8",
            )
            rc_fail, out_fail = _run_cli(["--repo-root", str(root_b), "--check", "--verify-ledger", "--json"])
            self.assertEqual(rc_fail, 1, out_fail)
            self.assertIn("[LedgerSchemaDrift]", out_fail)

            mono_ledger.write_text(
                json.dumps({"run_id": "run-watchdog-01", "status": "promoted"}) + "\n"
                + json.dumps({"run_id": "run-median-deadend", "status": "rejected_dead_end"}) + "\n",
                encoding="utf-8",
            )
            rc_ok, out_ok = _run_cli(["--repo-root", str(root_b), "--check", "--verify-ledger", "--json"])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertTrue(json.loads(out_ok)["ok"])


def _git_run(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=15.0,
    )
    return proc.stdout.strip()


def _init_git_spec_repo(root: Path, *, monorepo: bool = False) -> None:
    _write_valid_spec_fixture(root, with_ledger=False)
    src_glob = "backend/core/*.py" if monorepo else "src/core/*.py"
    edge_glob = "backend/edge/*.py" if monorepo else "src/edge/*.py"
    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "nodes": [
                    {
                        "id": "core_kernel",
                        "name": "Core Kernel",
                        "tier": "core",
                        "purpose": "Deterministic core state machine",
                        "depends_on": [],
                        "forbidden_deps": ["edge_adapter"],
                        "capabilities": ["CAP-001"],
                        "module_globs": [src_glob],
                    },
                    {
                        "id": "edge_adapter",
                        "name": "Edge Adapter",
                        "tier": "adapter",
                        "purpose": "External transport adapter",
                        "depends_on": ["core_kernel"],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": [edge_glob],
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    if monorepo:
        (root / ".agents").mkdir(exist_ok=True)
        (root / ".agents" / "rule0.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                    "spec": {"spec_dir": "spec"},
                }
            ),
            encoding="utf-8",
        )
        (root / "backend" / "core").mkdir(parents=True)
        (root / "backend" / "edge").mkdir(parents=True)
        (root / "backend" / "core" / "engine.py").write_text(
            "DEFAULT_TIMEOUT_MS = 500\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n",
            encoding="utf-8",
        )
        (root / "backend" / "edge" / "client.py").write_text("CLIENT_VERSION = 1\n", encoding="utf-8")
    else:
        (root / "src" / "core").mkdir(parents=True)
        (root / "src" / "edge").mkdir(parents=True)
        (root / "src" / "core" / "engine.py").write_text(
            "DEFAULT_TIMEOUT_MS = 500\nMAX_RETRIES: int = 3\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n",
            encoding="utf-8",
        )
        (root / "src" / "edge" / "client.py").write_text("CLIENT_VERSION = 1\n", encoding="utf-8")

    _git_run(root, "init", "-b", "main")
    _git_run(root, "config", "user.email", "test@example.com")
    _git_run(root, "config", "user.name", "Test Author")
    _git_run(root, "add", ".")
    _git_run(root, "commit", "-m", "chore: initial baseline")


class TestSpecStrictDepsApiDriftAndPolyglotRoots(unittest.TestCase):
    def test_strict_undeclared_deps_enforces_depends_on_across_profiles(self) -> None:
        # Profile A: single-package (src/ + scripts/)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core Kernel",
                                "tier": "core",
                                "purpose": "Core",
                                "depends_on": [],
                                "forbidden_deps": ["edge_adapter"],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["src/core/*.py"],
                            },
                            {
                                "id": "helper_lib",
                                "name": "Helper Lib",
                                "tier": "domain",
                                "purpose": "Helper",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["src/helper/*.py"],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge Adapter",
                                "tier": "adapter",
                                "purpose": "Adapter",
                                "depends_on": ["core_kernel"],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["src/edge/*.py"],
                            },
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            for pkg in ("src", "src/core", "src/helper", "src/edge"):
                (root / pkg).mkdir(parents=True, exist_ok=True)
                (root / pkg / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "core" / "a.py").write_text("VAL = 1\n", encoding="utf-8")
            (root / "src" / "core" / "b.py").write_text(
                "from src.core import a\n"
                "from src.helper import util\n"
                "from src.edge import api\n",
                encoding="utf-8",
            )
            (root / "src" / "helper" / "util.py").write_text("U = 1\n", encoding="utf-8")
            (root / "src" / "edge" / "api.py").write_text(
                "from src.core import a\n"
                "from src.helper import util  # rule0-ok: intentional bridge\n",
                encoding="utf-8",
            )

            # Default mode checks only forbidden_deps
            default_viols = audit_spec_graph_imports(root)
            self.assertEqual(len(default_viols), 1, default_viols)
            self.assertIn("[SpecForbiddenImport]", default_viols[0])
            self.assertIn("node 'edge_adapter'", default_viols[0])

            # Strict mode adds [SpecUndeclaredImport] for helper_lib without double-reporting forbidden edge_adapter
            strict_viols = audit_spec_graph_imports(root, strict_undeclared_deps=True)
            self.assertEqual(len(strict_viols), 2, strict_viols)
            self.assertTrue(any("[SpecUndeclaredImport]" in v and "node 'helper_lib'" in v for v in strict_viols))
            self.assertTrue(any("[SpecForbiddenImport]" in v and "node 'edge_adapter'" in v for v in strict_viols))
            self.assertFalse(any("[SpecUndeclaredImport]" in v and "node 'edge_adapter'" in v for v in strict_viols))
            # Intra-node (core->core), declared depends_on (edge->core), and # rule0-ok line are clean
            self.assertFalse(any("src/edge/api.py" in v for v in strict_viols))

            # CLI wiring & parser guard
            rc, out = _run_cli(["--repo-root", str(root), "--check-graph-imports", "--strict-undeclared-deps", "--json"])
            self.assertEqual(rc, 1, out)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(len(payload["check_graph_imports"]["violations"]), 2)

            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    spec_guard_main(["--repo-root", str(root), "--strict-undeclared-deps"])
            self.assertEqual(cm.exception.code, 2)

        # Profile B: monorepo (backend/ + frontend/) with undeclared import on node having empty forbidden_deps
        with tempfile.TemporaryDirectory() as td:
            root_b = Path(td)
            _write_valid_spec_fixture(root_b, with_ledger=False)
            (root_b / ".agents").mkdir()
            (root_b / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]}}),
                encoding="utf-8",
            )
            (root_b / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core",
                                "tier": "core",
                                "purpose": "Core",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["backend/core/*.py"],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge",
                                "tier": "adapter",
                                "purpose": "Edge",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["backend/edge/*.py"],
                            },
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            for pkg in ("backend", "backend/core", "backend/edge"):
                (root_b / pkg).mkdir(parents=True, exist_ok=True)
                (root_b / pkg / "__init__.py").write_text("", encoding="utf-8")
            (root_b / "backend" / "core" / "svc.py").write_text("X = 1\n", encoding="utf-8")
            (root_b / "backend" / "edge" / "handler.py").write_text("from backend.core import svc\n", encoding="utf-8")

            self.assertEqual(audit_spec_graph_imports(root_b), [])
            viols_b = audit_spec_graph_imports(root_b, strict_undeclared_deps=True)
            self.assertEqual(len(viols_b), 1, viols_b)
            self.assertIn("[SpecUndeclaredImport]", viols_b[0])
            self.assertIn("node 'edge_adapter'", viols_b[0])
            self.assertIn("node 'core_kernel'", viols_b[0])

    def test_api_drift_detects_public_symbols_constants_and_ignores_private_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_spec_repo(root)

            # Fail closed on unresolvable base ref or option-injection ref
            bad_ref_viols = audit_spec_api_drift(root, base_ref="nonexistent-ref-xyz")
            self.assertEqual(len(bad_ref_viols), 1)
            self.assertIn("[SpecApiDrift]", bad_ref_viols[0])
            dash_ref_viols = audit_spec_api_drift(root, base_ref="--all")
            self.assertEqual(len(dash_ref_viols), 1)
            self.assertIn("[SpecApiDrift]", dash_ref_viols[0])

            # Branch off main; private helpers & unchanged constant formatting must pass cleanly
            _git_run(root, "checkout", "-b", "feat/drift-test")
            (root / "src" / "core" / "engine.py").write_text(
                "DEFAULT_TIMEOUT_MS = 500  # formatting/comment only\n"
                "MAX_RETRIES: int = 3\n"
                "_PRIVATE_CONST = 99\n"
                "local_var = 'ignored'\n\n"
                "def _private_helper() -> int:\n    return _PRIVATE_CONST\n\n"
                "class _PrivateBox:\n    pass\n\n"
                "def existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n",
                encoding="utf-8",
            )
            _git_run(root, "commit", "-am", "refactor: private helpers only")
            self.assertEqual(audit_spec_api_drift(root, base_ref="main"), [])

            # Advance main independently (merge-base check per Probe 6: unrelated commit on main must not trigger drift)
            _git_run(root, "checkout", "main")
            (root / "src" / "edge" / "client.py").write_text(
                "CLIENT_VERSION = 2\n\ndef main_only_fn() -> None:\n    pass\n",
                encoding="utf-8",
            )
            _git_run(root, "commit", "-am", "feat: advance main independently")
            _git_run(root, "checkout", "feat/drift-test")
            self.assertEqual(audit_spec_api_drift(root, base_ref="main"), [])

            # Now add public func, async func, public class, and modify/add UPPER_SNAKE_CASE constants
            (root / "src" / "core" / "engine.py").write_text(
                "DEFAULT_TIMEOUT_MS = 750\n"
                "MAX_RETRIES: int = 5\n"
                "NEW_LIMIT = 42\n\n"
                "def existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n\n"
                "def new_public_api() -> int:\n    return NEW_LIMIT\n\n"
                "async def new_async_api() -> int:\n    return MAX_RETRIES\n\n"
                "class PublicSupervisor:\n    pass\n",
                encoding="utf-8",
            )
            _git_run(root, "commit", "-am", "feat: add public api and bump defaults")

            viols = audit_spec_api_drift(root, base_ref="main")
            self.assertEqual(len(viols), 6, viols)
            joined = "\n".join(viols)
            for expected_fragment in (
                "(const `DEFAULT_TIMEOUT_MS`, node 'core_kernel')",
                "(const `MAX_RETRIES`, node 'core_kernel')",
                "(const `NEW_LIMIT`, node 'core_kernel')",
                "(func `new_public_api`, node 'core_kernel')",
                "(func `new_async_api`, node 'core_kernel')",
                "(class `PublicSupervisor`, node 'core_kernel')",
            ):
                self.assertIn(expected_fragment, joined)
            # Ensure main-only symbol did NOT leak into feature branch drift
            self.assertNotIn("main_only_fn", joined)

    def test_api_drift_satisfied_by_spec_update_or_diff_sha_bound_ack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_spec_repo(root, monorepo=True)
            _git_run(root, "checkout", "-b", "feat/ack-and-sync")

            (root / "backend" / "core" / "engine.py").write_text(
                "DEFAULT_TIMEOUT_MS = 900\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n\n"
                "def launch_watchdog() -> bool:\n    return True\n",
                encoding="utf-8",
            )
            _git_run(root, "commit", "-am", "feat: change timeout and add launch_watchdog")

            # 1. Corrupt JSON or stale/mismatched SHA in spec/.sdid_ack.json MUST fail closed
            ack_path = root / "spec" / ".sdid_ack.json"
            ack_path.write_text("{corrupt json", encoding="utf-8")
            corrupt_viols = audit_spec_api_drift(root, base_ref="main")
            self.assertTrue(any("Failed reading no_spec_change manifest" in v for v in corrupt_viols), corrupt_viols)

            ack_path.write_text(
                json.dumps({"diff_sha256": "0" * 64, "no_spec_change": "stale sha"}),
                encoding="utf-8",
            )
            stale_viols = audit_spec_api_drift(root, base_ref="main")
            self.assertTrue(any("Stale or mismatched diff_sha256" in v for v in stale_viols), stale_viols)
            self.assertTrue(any("launch_watchdog" in v for v in stale_viols), stale_viols)

            # 2. Matching SHA with empty rationale MUST fail closed
            diff_sha = compute_spec_diff_sha256(root, "main")
            ack_path.write_text(
                json.dumps({"diff_sha256": diff_sha, "no_spec_change": "   "}),
                encoding="utf-8",
            )
            empty_rat_viols = audit_spec_api_drift(root, base_ref="main")
            self.assertTrue(any("non-empty string 'no_spec_change'" in v for v in empty_rat_viols), empty_rat_viols)

            # 3. Matching SHA with valid rationale committed in spec/.sdid_ack.json satisfies drift cleanly
            ack_path.write_text(
                json.dumps({"diff_sha256": diff_sha, "no_spec_change": "Deferred to promotion-gate SDID distill"}),
                encoding="utf-8",
            )
            _git_run(root, "add", "spec/.sdid_ack.json")
            _git_run(root, "commit", "-m", "chore: stamp diff-SHA-bound sdid ack")
            rc_ack, out_ack = _run_cli(["--repo-root", str(root), "--check-api-drift", "--base-ref", "main", "--json"])
            self.assertEqual(rc_ack, 0, out_ack)
            self.assertTrue(json.loads(out_ack)["ok"])

            # 4. External --no-spec-change-manifest with no_spec_change=true + rationale also works, and missing path fails closed
            ext_manifest = root.parent / "ext_sdid_ack.json"
            ext_manifest.write_text(
                json.dumps({"diff_sha256": diff_sha, "no_spec_change": True, "rationale": "Internal rollout"}),
                encoding="utf-8",
            )
            self.assertEqual(
                audit_spec_api_drift(root, base_ref="main", no_spec_change_manifest=ext_manifest),
                [],
            )
            missing_viols = audit_spec_api_drift(root, base_ref="main", no_spec_change_manifest=root.parent / "missing.json")
            self.assertTrue(any("does not exist" in v for v in missing_viols), missing_viols)

            # 5. Any subsequent code edit invalidates the committed diff SHA (fail closed!)
            (root / "backend" / "core" / "engine.py").write_text(
                "DEFAULT_TIMEOUT_MS = 950\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n\n"
                "def launch_watchdog() -> bool:\n    return True\n",
                encoding="utf-8",
            )
            _git_run(root, "commit", "-am", "feat: bump timeout again without refreshing ack")
            stale_after_edit = audit_spec_api_drift(root, base_ref="main")
            self.assertTrue(any("Stale or mismatched diff_sha256" in v for v in stale_after_edit), stale_after_edit)

            # 5b. Editing ONLY compiled SPEC_INDEX.md or an unrelated spec doc MUST NOT satisfy drift
            ack_path.unlink()
            (root / "spec" / "SPEC_INDEX.md").write_text("# dummy index edit\n", encoding="utf-8")
            (root / "spec" / "contracts" / "CONTRACT-999-unrelated.md").write_text(
                "# Unrelated Contract\n\nNo mention of touched subsystem.\n",
                encoding="utf-8",
            )
            _git_run(root, "add", "-A")
            _git_run(root, "commit", "-m", "docs: unrelated spec touch")
            unrelated_viols = audit_spec_api_drift(root, base_ref="main")
            self.assertTrue(any("launch_watchdog" in v for v in unrelated_viols), unrelated_viols)

            # 6. Updating owning CAP-001.md satisfies drift cleanly
            cap1 = root / "spec" / "capabilities" / "CAP-001.md"
            cap1.write_text(
                cap1.read_text(encoding="utf-8") + "\nUpdated timeout to 950 ms and added launch_watchdog().\n",
                encoding="utf-8",
            )
            _git_run(root, "add", "-A")
            _git_run(root, "commit", "-m", "docs(sdid): sync CAP-001 with timeout and launch_watchdog")
            self.assertEqual(audit_spec_api_drift(root, base_ref="main"), [])

            # CLI parser guards for --check-api-drift / --base-ref / --no-spec-change-manifest
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm1:
                    spec_guard_main(["--repo-root", str(root), "--check-api-drift"])
                with self.assertRaises(SystemExit) as cm2:
                    spec_guard_main(["--repo-root", str(root), "--base-ref", "main"])
            self.assertEqual(cm1.exception.code, 2)
            self.assertEqual(cm2.exception.code, 2)

    def test_polyglot_roots_detects_unmapped_rust_ts_go_and_allows_mapped_or_configured(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)

            # Unmapped Rust, TypeScript, and Go top-level roots
            (root / "rust_core" / "src").mkdir(parents=True)
            (root / "rust_core" / "Cargo.toml").write_text('[package]\nname = "rust_core"\n', encoding="utf-8")
            (root / "rust_core" / "src" / "lib.rs").write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")

            (root / "frontend" / "src").mkdir(parents=True)
            (root / "frontend" / "package.json").write_text('{"name": "frontend"}\n', encoding="utf-8")
            (root / "frontend" / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")

            (root / "go_worker").mkdir(parents=True)
            (root / "go_worker" / "go.mod").write_text("module example.com/worker\n", encoding="utf-8")
            (root / "go_worker" / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")

            # Ignored / tooling-only dirs MUST NOT false-positive
            (root / "docs" / "demo").mkdir(parents=True)
            (root / "docs" / "package.json").write_text('{"name": "docs"}\n', encoding="utf-8")
            (root / "docs" / "demo" / "sample.ts").write_text("export const d = 1;\n", encoding="utf-8")
            (root / "tooling_cfg").mkdir(parents=True)
            (root / "tooling_cfg" / "package.json").write_text('{"name": "cfg-only"}\n', encoding="utf-8")

            rc_fail, out_fail = _run_cli(["--repo-root", str(root), "--check-polyglot-roots", "--json"])
            self.assertEqual(rc_fail, 1, out_fail)
            viols = json.loads(out_fail)["check_polyglot_roots"]["violations"]
            self.assertEqual(len(viols), 3, viols)
            joined = "\n".join(viols)
            self.assertIn("[SpecUnmappedSourceRoot] Top-level directory 'rust_core/'", joined)
            self.assertIn("Cargo.toml", joined)
            self.assertIn(".rs", joined)
            self.assertIn("Top-level directory 'frontend/'", joined)
            self.assertIn("package.json", joined)
            self.assertIn(".ts", joined)
            self.assertIn("Top-level directory 'go_worker/'", joined)
            self.assertIn("go.mod", joined)
            self.assertIn(".go", joined)
            self.assertNotIn("docs/", joined)
            self.assertNotIn("tooling_cfg/", joined)

            # Now map rust_core/** in system_graph.json, add .ts to spec.source_extensions, and ignore go_worker/**
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core Kernel",
                                "tier": "core",
                                "purpose": "Core + Rust crate",
                                "depends_on": [],
                                "forbidden_deps": ["edge_adapter"],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["rust_core/**"],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge Adapter",
                                "tier": "adapter",
                                "purpose": "Adapter",
                                "depends_on": ["core_kernel"],
                                "forbidden_deps": [],
                                "capabilities": [],
                            },
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (root / ".agents").mkdir(exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {
                            "spec_dir": "spec",
                            "source_extensions": [".py", ".ts"],
                            "module_coverage_ignore_globs": ["**/__init__.py", "go_worker/**"],
                        },
                    }
                ),
                encoding="utf-8",
            )

            self.assertEqual(audit_unmapped_source_roots(root), [])
            rc_ok, out_ok = _run_cli(["--repo-root", str(root), "--check-polyglot-roots", "--json"])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertTrue(json.loads(out_ok)["ok"])


def _setup_merge_order_pending_repo(root: Path) -> None:
    """Create a real git repo where z_first.md (PR #20) merges BEFORE a_second.md (PR #10)."""
    _init_git_spec_repo(root)
    _git_run(root, "checkout", "-b", "integrate/train")

    # Feature branch PR #20 adds z_first.md (alphabetically LAST, higher PR number)
    _git_run(root, "checkout", "-b", "pr-20")
    pending = root / "spec" / "pending"
    pending.mkdir(parents=True, exist_ok=True)
    (pending / "z_first.md").write_text(
        "---\n"
        "kind: delta\n"
        "targets: [DEC-001, CAP-001]\n"
        "source_pr: 20\n"
        "evidence_refs:\n"
        "  - pr:20\n"
        "anti_specs:\n"
        '  - "Never reintroduce first-merged shortcut"\n'
        "reopen_triggers:\n"
        '  - "First trigger fires"\n'
        "source_issues: [201]\n"
        "source_prs: [20]\n"
        "---\n",
        encoding="utf-8",
    )
    _git_run(root, "add", ".")
    _git_run(root, "commit", "-m", "feat: pr 20 pending fragment")

    # Feature branch PR #10 (branched from integrate/train before pr-20) adds a_second.md (alphabetically FIRST)
    _git_run(root, "checkout", "integrate/train")
    _git_run(root, "checkout", "-b", "pr-10")
    pending.mkdir(parents=True, exist_ok=True)
    (pending / "a_second.md").write_text(
        "---\n"
        "kind: delta\n"
        "targets: [DEC-001, CAP-001]\n"
        "source_pr: 10\n"
        "evidence_refs:\n"
        "  - pr:10\n"
        "  - pr:20\n"
        "anti_specs:\n"
        '  - "Never reintroduce second-merged shortcut"\n'
        "reopen_triggers:\n"
        '  - "Second trigger fires"\n'
        "source_issues: [101, 201]\n"
        "source_prs: [10]\n"
        "---\n",
        encoding="utf-8",
    )
    _git_run(root, "add", ".")
    _git_run(root, "commit", "-m", "feat: pr 10 pending fragment")

    # Merge PR #20 first, then PR #10 second, then add a valid diff-SHA-bound no_spec_change fragment
    _git_run(root, "checkout", "integrate/train")
    _git_run(root, "merge", "--no-ff", "pr-20", "-m", "Merge PR #20 into integrate/train")
    _git_run(root, "merge", "--no-ff", "pr-10", "-m", "Merge PR #10 into integrate/train")
    nosc_sha = compute_spec_diff_sha256(root, "main")
    (pending / "m_nosc.md").write_text(
        "---\n"
        "kind: no_spec_change\n"
        "targets: []\n"
        "source_pr: 30\n"
        f"diff_sha256: {nosc_sha}\n"
        'rationale: "Internal comment cleanup only"\n'
        "---\n",
        encoding="utf-8",
    )
    _git_run(root, "add", ".")
    _git_run(root, "commit", "-m", "chore: pr 30 no_spec_change fragment")


class TestSpecPendingFragmentsAndDefrag(unittest.TestCase):
    def test_pending_fragments_validation_and_fail_on_pending_fragments(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)

            # Absent spec/pending/ passes cleanly
            self.assertTrue(validate_pending_fragments(root)["ok"])
            self.assertEqual(check_no_pending_fragments(root), [])

            # Path-escape pending_dir fails closed
            self.assertFalse(validate_pending_fragments(root, pending_dir="../outside")["ok"])
            self.assertTrue(any("[SpecPendingFragments]" in v for v in check_no_pending_fragments(root, pending_dir="../outside")))

            pending = root / "spec" / "pending"
            pending.mkdir(parents=True)
            (pending / ".gitkeep").write_text("", encoding="utf-8")
            self.assertEqual(check_no_pending_fragments(root), [])

            # Valid delta + no_spec_change fragments
            (pending / "pr-50.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001, CAP-001]\n"
                "source_pr: 50\n"
                "evidence_refs: [pr:50]\n"
                "source_prs: [50]\n"
                "---\n",
                encoding="utf-8",
            )
            (pending / "pr-51.md").write_text(
                "---\n"
                "kind: no_spec_change\n"
                "targets: []\n"
                "source_pr: ENG-51\n"
                f'diff_sha256: "{"0" * 64}"\n'
                'rationale: "Refactor internal helper without behavioral change"\n'
                "---\n",
                encoding="utf-8",
            )
            val_ok = validate_pending_fragments(root)
            self.assertTrue(val_ok["ok"], val_ok["errors"])
            self.assertEqual(len(val_ok["fragments"]), 2)

            # --fail-on-pending-fragments blocks when any fragment remains
            leftovers = check_no_pending_fragments(root)
            self.assertEqual(len(leftovers), 1)
            self.assertIn("[SpecPendingFragments]", leftovers[0])
            self.assertIn("--defrag", leftovers[0])

            # Invalid fragment cases fail closed
            invalid_cases = [
                ("bad_kind.md", "---\nkind: bogus\ntargets: [DEC-001]\n---\nbody\n", "Invalid kind"),
                ("bad_key.md", "---\nkind: delta\ntargets: [DEC-001]\nunknown_key: 1\n---\nbody\n", "Unknown frontmatter"),
                ("bad_target.md", "---\nkind: delta\ntargets: [DEC-999]\n---\nbody\n", "does not exist"),
                ("bad_nosc_sha.md", "---\nkind: no_spec_change\nrationale: ok\ndiff_sha256: nothex\n---\n", "64-char"),
                ("bad_nosc_rat.md", f"---\nkind: no_spec_change\ndiff_sha256: {'b' * 64}\n---\n", "rationale"),
                ("bad_nosc_struct.md", f"---\nkind: no_spec_change\nrationale: ok\ndiff_sha256: {'b' * 64}\nsource_prs: [1]\n---\n", "cannot carry structured"),
                ("bad_field_target.md", "---\nkind: delta\ntargets: [CAP-001]\nevidence_refs: [pr:1]\n---\n", "not supported by target"),
                ("empty_delta.md", "---\nkind: delta\ntargets: [DEC-001]\n---\n", "must contain structured"),
            ]
            for fname, content, expected in invalid_cases:
                bad_path = pending / fname
                bad_path.write_text(content, encoding="utf-8")
                res = validate_pending_fragments(root)
                self.assertFalse(res["ok"], f"Expected failure for {fname}")
                self.assertTrue(any(expected in e for e in res["errors"]), f"{fname}: {res['errors']}")
                bad_path.unlink()

            # Non-markdown file in pending_dir fails closed
            (pending / "stray.txt").write_text("oops\n", encoding="utf-8")
            self.assertFalse(validate_pending_fragments(root)["ok"])
            (pending / "stray.txt").unlink()

    def test_no_spec_change_diff_sha256_binding_and_stale_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_spec_repo(root)
            _git_run(root, "checkout", "-b", "feat/nosc")
            (root / "src" / "core" / "engine.py").write_text(
                "DEFAULT_TIMEOUT_MS = 500\nMAX_RETRIES: int = 3\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS + 0\n",
                encoding="utf-8",
            )
            _git_run(root, "commit", "-am", "refactor: no-op tweak")

            digest = compute_pending_diff_sha256(root, "main")
            self.assertEqual(len(digest), 64)
            pending = root / "spec" / "pending"
            pending.mkdir(parents=True)
            (pending / "pr-77.md").write_text(
                "---\n"
                "kind: no_spec_change\n"
                "targets: []\n"
                "source_pr: 77\n"
                f"diff_sha256: {digest}\n"
                'rationale: "Verified formatting/no-op tweak only"\n'
                "---\n",
                encoding="utf-8",
            )
            _git_run(root, "add", ".")
            _git_run(root, "commit", "-m", "chore: add diff-bound no_spec_change fragment")

            # Valid when diff matches (pending dir excluded from diff hash)
            res_ok = validate_pending_fragments(root, base_ref="main")
            self.assertTrue(res_ok["ok"], res_ok["errors"])

            # Mutating code invalidates diff_sha256 fail-closed
            (root / "src" / "core" / "engine.py").write_text(
                "DEFAULT_TIMEOUT_MS = 999\nMAX_RETRIES: int = 3\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n",
                encoding="utf-8",
            )
            _git_run(root, "commit", "-am", "feat: mutate code without updating diff_sha256")
            res_stale = validate_pending_fragments(root, base_ref="main")
            self.assertFalse(res_stale["ok"])
            self.assertTrue(any("Stale or mismatched diff_sha256" in e for e in res_stale["errors"]), res_stale["errors"])

    def test_defrag_respects_git_merge_order_over_alphabetical_filenames(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _setup_merge_order_pending_repo(root)

            # Missing --base-ref when no_spec_change fragment is present MUST fail closed without unlinking
            no_base = defrag_pending_fragments(root, dry_run=False)
            self.assertFalse(no_base["ok"])
            self.assertTrue(any("--base-ref" in e for e in no_base["errors"]), no_base["errors"])
            self.assertTrue((root / "spec" / "pending" / "m_nosc.md").is_file())

            # Dry run with --base-ref reports exact merge order without modifying files or writing .sdid_ack.json
            dry = defrag_pending_fragments(root, base_ref="main", dry_run=True)
            self.assertTrue(dry["ok"], dry["errors"])
            self.assertEqual(
                dry["ordered_fragments"],
                ["spec/pending/z_first.md", "spec/pending/a_second.md", "spec/pending/m_nosc.md"],
            )
            self.assertTrue((root / "spec" / "pending" / "z_first.md").is_file())
            self.assertTrue((root / "spec" / "pending" / "a_second.md").is_file())
            self.assertFalse((root / "spec" / ".sdid_ack.json").exists())

            # Real defrag with --base-ref folds in merge order, deduplicates, writes .sdid_ack.json, and compiles indexes
            res = defrag_pending_fragments(root, base_ref="main", dry_run=False)
            self.assertTrue(res["ok"], res["errors"])
            self.assertEqual(
                res["folded_fragments"],
                ["spec/pending/z_first.md", "spec/pending/a_second.md"],
            )
            self.assertEqual(len(res["cleared_no_spec_change"]), 1)
            self.assertEqual(res["ack_manifest"], "spec/.sdid_ack.json")
            self.assertTrue((root / "spec" / ".sdid_ack.json").is_file())
            self.assertEqual(res["manual_review_required"], [])
            self.assertIn("spec/decisions/DEC-001.md", res["updated_targets"])
            self.assertIn("spec/capabilities/CAP-001.md", res["updated_targets"])
            self.assertEqual(check_no_pending_fragments(root), [])
            self.assertTrue(check_index_fresh(root)["ok"])

            dec_fm = parse_yaml_subset_frontmatter(
                (root / "spec" / "decisions" / "DEC-001.md").read_text(encoding="utf-8"),
                source="DEC-001.md",
            ).frontmatter
            # Merge order preserved: pr:20 (z_first.md) BEFORE pr:10 (a_second.md), deduplicated
            self.assertLess(dec_fm["evidence_refs"].index("pr:20"), dec_fm["evidence_refs"].index("pr:10"))
            self.assertEqual(dec_fm["evidence_refs"].count("pr:20"), 1)
            self.assertLess(
                dec_fm["anti_specs"].index("Never reintroduce first-merged shortcut"),
                dec_fm["anti_specs"].index("Never reintroduce second-merged shortcut"),
            )
            self.assertLess(
                dec_fm["reopen_triggers"].index("First trigger fires"),
                dec_fm["reopen_triggers"].index("Second trigger fires"),
            )
            self.assertLess(dec_fm["source_prs"].index(20), dec_fm["source_prs"].index(10))
            self.assertEqual(dec_fm["source_issues"].count(201), 1)

    def test_defrag_prose_fragment_fail_closed_and_config_wiring(self) -> None:
        # Profile B: monorepo (backend/ + frontend/) with custom pending_dir and config-driven strict gates
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_valid_spec_fixture(root, with_ledger=False)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                        "spec": {
                            "spec_dir": "spec",
                            "pending_dir": "spec/pending_custom",
                            "enforce_declared_depends_on": True,
                            "enforce_polyglot_roots": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core",
                                "tier": "core",
                                "purpose": "Core",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["backend/core/*.py"],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge",
                                "tier": "adapter",
                                "purpose": "Edge",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["backend/edge/*.py"],
                            },
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            for pkg in ("backend", "backend/core", "backend/edge"):
                (root / pkg).mkdir(parents=True, exist_ok=True)
                (root / pkg / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "core" / "svc.py").write_text("X = 1\n", encoding="utf-8")
            (root / "backend" / "edge" / "handler.py").write_text("from backend.core import svc\n", encoding="utf-8")
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
            (root / "frontend" / "src" / "app.ts").write_text("export const a = 1;\n", encoding="utf-8")

            # Config enforce_declared_depends_on + enforce_polyglot_roots fire automatically without extra flags
            rc_cfg, out_cfg = _run_cli(["--repo-root", str(root), "--check", "--check-graph-imports", "--json"])
            self.assertEqual(rc_cfg, 1, out_cfg)
            cfg_payload = json.loads(out_cfg)
            self.assertTrue(any("[SpecUndeclaredImport]" in v for v in cfg_payload["check_graph_imports"]["violations"]))
            self.assertTrue(any("[SpecUnmappedSourceRoot]" in v for v in cfg_payload["check_polyglot_roots"]["violations"]))

            # Prose fragment in custom pending_dir must NOT be silently deleted on --defrag
            pdir = root / "spec" / "pending_custom"
            pdir.mkdir(parents=True)
            prose_frag = pdir / "pr-88-prose.md"
            prose_frag.write_text(
                "---\n"
                "kind: delta\n"
                "targets: [CAP-001]\n"
                "source_pr: 88\n"
                "source_prs: [88]\n"
                "---\n\n"
                "Update ## Fail-Closed Invariants to document retry backoff bounds.\n",
                encoding="utf-8",
            )
            struct_frag = pdir / "pr-89-struct.md"
            struct_frag.write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 89\n"
                "evidence_refs: [pr:89]\n"
                "---\n",
                encoding="utf-8",
            )

            # --defrag --dry-run exits 0 and reports manual_review_required cleanly
            rc_dry, out_dry = _run_cli(["--repo-root", str(root), "--defrag", "--dry-run", "--json"])
            self.assertEqual(rc_dry, 0, out_dry)
            dry_data = json.loads(out_dry)["defrag"]
            self.assertEqual(len(dry_data["manual_review_required"]), 1)
            self.assertEqual(dry_data["manual_review_required"][0]["path"], "spec/pending_custom/pr-88-prose.md")
            self.assertTrue(struct_frag.is_file())
            self.assertTrue(prose_frag.is_file())

            # --defrag folds purely-structured fragment but exits 1 and preserves prose fragment on disk
            rc_defrag, out_defrag = _run_cli(["--repo-root", str(root), "--defrag", "--json"])
            self.assertEqual(rc_defrag, 1, out_defrag)
            defrag_data = json.loads(out_defrag)["defrag"]
            self.assertFalse(defrag_data["ok"])
            self.assertEqual(defrag_data["folded_fragments"], ["spec/pending_custom/pr-89-struct.md"])
            self.assertFalse(struct_frag.is_file())
            self.assertTrue(prose_frag.is_file())

            # CLI parser rejects --dry-run without --defrag
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    spec_guard_main(["--repo-root", str(root), "--dry-run"])
            self.assertEqual(cm.exception.code, 2)

    def test_defrag_no_spec_change_requires_base_ref_rejects_stale_and_hands_off_sdid_ack_to_promotion_gate(self) -> None:
        try:
            from rule0.plugins import (
                register_builtin_plugin_factory,
                unregister_builtin_plugin_factory,
            )
            from rule0.train import main as train_main
        except ImportError:
            self.skipTest("rule0.train not installed in standalone sdid environment")

        from sdid.rule0_plugin import create_plugin

        register_builtin_plugin_factory("sdid", create_plugin)
        self.addCleanup(unregister_builtin_plugin_factory, "sdid")

        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _init_git_spec_repo(root, monorepo=monorepo)
                src_prefix = "backend" if monorepo else "src"
                if not monorepo:
                    (root / ".agents").mkdir(exist_ok=True)
                    (root / ".agents" / "rule0.json").write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                                "spec": {"spec_dir": "spec"},
                            }
                        ),
                        encoding="utf-8",
                    )
                for pkg in (src_prefix, f"{src_prefix}/core", f"{src_prefix}/edge"):
                    (root / pkg / "__init__.py").write_text("", encoding="utf-8")
                self.assertTrue(compile_index(root)["ok"])
                _git_run(root, "add", ".")
                _git_run(root, "commit", "-m", "chore: baseline package init and compiled index")

                _git_run(root, "checkout", "-b", "integrate/train")
                engine_py = root / src_prefix / "core" / "engine.py"
                engine_py.write_text(
                    "DEFAULT_TIMEOUT_MS = 777\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n\n"
                    "def helper_probe_api() -> int:\n    return DEFAULT_TIMEOUT_MS\n",
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "feat: internal helper api and constant tweak")

                pending_dir = root / "spec" / "pending"
                pending_dir.mkdir(parents=True, exist_ok=True)
                frag_path = pending_dir / "pr-105.md"

                # 1. Bogus "0"*64 digest: --defrag without --base-ref AND --defrag --base-ref main both fail closed without unlinking
                frag_path.write_text(
                    "---\n"
                    "kind: no_spec_change\n"
                    "targets: []\n"
                    "source_pr: 105\n"
                    f'diff_sha256: "{"0" * 64}"\n'
                    'rationale: "Internal diagnostic probe; external capability contract unchanged"\n'
                    "---\n",
                    encoding="utf-8",
                )
                _git_run(root, "add", ".")
                _git_run(root, "commit", "-m", "chore: add bogus-sha no_spec_change fragment")

                rc_no_base, out_no_base = _run_cli(["--repo-root", str(root), "--defrag", "--json"])
                self.assertEqual(rc_no_base, 1, out_no_base)
                self.assertIn("--base-ref", out_no_base)
                self.assertTrue(frag_path.is_file())
                self.assertFalse((root / "spec" / ".sdid_ack.json").exists())

                rc_bogus, out_bogus = _run_cli(["--repo-root", str(root), "--defrag", "--base-ref", "main", "--json"])
                self.assertEqual(rc_bogus, 1, out_bogus)
                self.assertIn("Stale or mismatched diff_sha256", out_bogus)
                self.assertTrue(frag_path.is_file())
                self.assertFalse((root / "spec" / ".sdid_ack.json").exists())

                # 2. Valid diff_sha256 rendered stale by subsequent code edit also fails closed without unlinking
                valid_sha_1 = compute_pending_diff_sha256(root, "main")
                frag_path.write_text(
                    "---\n"
                    "kind: no_spec_change\n"
                    "targets: [core_kernel]\n"
                    "source_pr: 105\n"
                    f'diff_sha256: "{valid_sha_1}"\n'
                    'rationale: "Internal diagnostic probe; external capability contract unchanged"\n'
                    "---\n",
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "chore: stamp valid diff_sha256")
                engine_py.write_text(
                    "DEFAULT_TIMEOUT_MS = 888\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n\n"
                    "def helper_probe_api() -> int:\n    return DEFAULT_TIMEOUT_MS\n",
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "feat: subsequent code change invalidating fragment sha")

                rc_stale, out_stale = _run_cli(["--repo-root", str(root), "--defrag", "--base-ref", "main", "--json"])
                self.assertEqual(rc_stale, 1, out_stale)
                self.assertIn("Stale or mismatched diff_sha256", out_stale)
                self.assertTrue(frag_path.is_file())
                self.assertFalse((root / "spec" / ".sdid_ack.json").exists())

                # 3. Refresh diff_sha256 -> --defrag --base-ref main unlinks fragment, writes spec/.sdid_ack.json, and promotion gate passes!
                valid_sha_2 = compute_pending_diff_sha256(root, "main")
                frag_path.write_text(
                    "---\n"
                    "kind: no_spec_change\n"
                    "targets: [core_kernel]\n"
                    "source_pr: 105\n"
                    f'diff_sha256: "{valid_sha_2}"\n'
                    'rationale: "Internal diagnostic probe; external capability contract unchanged"\n'
                    "---\n",
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "chore: refresh diff_sha256 after code change")

                rc_ok, out_ok = _run_cli(["--repo-root", str(root), "--defrag", "--base-ref", "main", "--json"])
                self.assertEqual(rc_ok, 0, out_ok)
                defrag_doc = json.loads(out_ok)["defrag"]
                self.assertTrue(defrag_doc["ok"])
                self.assertEqual(defrag_doc["ack_manifest"], "spec/.sdid_ack.json")
                self.assertFalse(frag_path.exists())
                ack_file = root / "spec" / ".sdid_ack.json"
                self.assertTrue(ack_file.is_file())
                ack_json = json.loads(ack_file.read_text(encoding="utf-8"))
                self.assertEqual(ack_json["diff_sha256"], valid_sha_2)
                self.assertEqual(ack_json["nodes"], ["core_kernel"])

                # Promotion gate + --check-api-drift passes immediately right after --defrag AND after committing defrag
                gate_out_1 = io.StringIO()
                with contextlib.redirect_stdout(gate_out_1):
                    rc_gate_1 = train_main(
                        ["--repo-dir", str(root), "--check-promotion-gate", "--check-api-drift", "--base-ref", "main"]
                    )
                self.assertEqual(rc_gate_1, 0, gate_out_1.getvalue())
                self.assertTrue(json.loads(gate_out_1.getvalue())["promotion_sdid_ok"])

                _git_run(root, "add", "-A")
                _git_run(root, "commit", "-m", "chore(sdid): commit defragged spec and sdid ack")
                gate_out_2 = io.StringIO()
                with contextlib.redirect_stdout(gate_out_2):
                    rc_gate_2 = train_main(
                        ["--repo-dir", str(root), "--check-promotion-gate", "--check-api-drift", "--base-ref", "main"]
                    )
                self.assertEqual(rc_gate_2, 0, gate_out_2.getvalue())

                # Any subsequent unacknowledged code edit invalidates spec/.sdid_ack.json fail-closed
                engine_py.write_text(
                    "DEFAULT_TIMEOUT_MS = 999\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n\n"
                    "def helper_probe_api() -> int:\n    return DEFAULT_TIMEOUT_MS\n",
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "feat: unacknowledged post-defrag drift")
                gate_err = io.StringIO()
                with contextlib.redirect_stderr(gate_err):
                    rc_gate_fail = train_main(
                        ["--repo-dir", str(root), "--check-promotion-gate", "--check-api-drift", "--base-ref", "main"]
                    )
                self.assertEqual(rc_gate_fail, 1)
                self.assertIn("[SpecApiDrift]", gate_err.getvalue())

    def test_defrag_zero_indented_yaml_block_lists_deduplicated_without_leftovers(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _write_valid_spec_fixture(root, with_ledger=False)
                pending_rel = "spec/pending_mono" if monorepo else "spec/pending"
                if monorepo:
                    (root / ".agents").mkdir()
                    (root / ".agents" / "rule0.json").write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                                "spec": {"spec_dir": "spec", "pending_dir": pending_rel},
                            }
                        ),
                        encoding="utf-8",
                    )

                # Rewrite DEC-001.md and CAP-001.md with valid 0-indented YAML block lists
                dec1 = root / "spec" / "decisions" / "DEC-001.md"
                dec1.write_text(
                    "---\n"
                    "id: DEC-001\n"
                    "title: Fixed 500ms Watchdog Timeout\n"
                    "status: accepted\n"
                    "evidence_refs:\n"
                    "- pr:5\n"
                    "- doc:spec/contracts/CONTRACT-001.md\n"
                    "# Preserved section comment\n"
                    "reopen_triggers:\n"
                    '- "Link jitter P99 exceeds 420 ms in field logs"\n'
                    "anti_specs:\n"
                    '- "Do not auto-extend timeout dynamically under packet loss"\n'
                    "capabilities:\n"
                    "- CAP-001\n"
                    "source_issues:\n"
                    "- 12\n"
                    "source_prs:\n"
                    "- 5\n"
                    "---\n\n"
                    "## Context & Evidence\n\nBaseline.\n\n## Decision\n\nHold 500 ms.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n",
                    encoding="utf-8",
                )
                cap1 = root / "spec" / "capabilities" / "CAP-001.md"
                cap1.write_text(
                    "---\n"
                    "id: CAP-001\n"
                    'title: "Fail-Closed Watchdog Supervisor"\n'
                    "status: active\n"
                    "owner_node: core_kernel\n"
                    "tier: core\n"
                    "schemas: [spec/schemas/telemetry.schema.json]\n"
                    "decisions: [DEC-001, DEC-002]\n"
                    "contracts: [spec/contracts/CONTRACT-001.md]\n"
                    "source_issues:\n"
                    "- 12\n"
                    "source_prs:\n"
                    "- 5\n"
                    "---\n\n"
                    "## Purpose & Behavior\n\nSupervisor.\n\n## Fail-Closed Invariants\n\nHold.\n\n## Abstract Operator Affordances\n\nCLI.\n",
                    encoding="utf-8",
                )
                self.assertTrue(validate_spec(root)["ok"])

                pdir = root / pending_rel
                pdir.mkdir(parents=True)
                (pdir / "pr-103.md").write_text(
                    "---\n"
                    "kind: delta\n"
                    "targets: [DEC-001, CAP-001]\n"
                    "source_pr: 103\n"
                    "evidence_refs:\n"
                    "- pr:5\n"
                    "- pr:103\n"
                    "reopen_triggers:\n"
                    '- "Link jitter P99 exceeds 420 ms in field logs"\n'
                    '- "New trigger fires"\n'
                    "anti_specs:\n"
                    '- "Do not auto-extend timeout dynamically under packet loss"\n'
                    '- "Never duplicate 0-indented block items"\n'
                    "source_issues: ['#12', 103]\n"
                    "source_prs: [5, 103]\n"
                    "---\n",
                    encoding="utf-8",
                )

                res = defrag_pending_fragments(root)
                self.assertTrue(res["ok"], res["errors"])
                dec_text = dec1.read_text(encoding="utf-8")
                self.assertIn("# Preserved section comment", dec_text)
                dec_fm = parse_yaml_subset_frontmatter(dec_text, source="DEC-001.md").frontmatter
                self.assertEqual(dec_fm["evidence_refs"], ["pr:5", "doc:spec/contracts/CONTRACT-001.md", "pr:103"])
                self.assertEqual(
                    dec_fm["reopen_triggers"],
                    ["Link jitter P99 exceeds 420 ms in field logs", "New trigger fires"],
                )
                self.assertEqual(
                    dec_fm["anti_specs"],
                    [
                        "Do not auto-extend timeout dynamically under packet loss",
                        "Never duplicate 0-indented block items",
                    ],
                )
                self.assertEqual(dec_fm["source_issues"], [12, 103])
                self.assertEqual(dec_fm["source_prs"], [5, 103])

                cap_fm = parse_yaml_subset_frontmatter(cap1.read_text(encoding="utf-8"), source="CAP-001.md").frontmatter
                self.assertEqual(cap_fm["source_issues"], [12, 103])
                self.assertEqual(cap_fm["source_prs"], [5, 103])
                self.assertTrue(validate_spec(root)["ok"])
                self.assertTrue(compile_index(root)["ok"])
                self.assertTrue(check_index_fresh(root)["ok"])

    def test_pending_fragments_eagerly_validate_evidence_refs_prefixes_and_path_confinement(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                outer = Path(td)
                outside_secret = outer / "outside_secret.md"
                outside_secret.write_text("secret\n", encoding="utf-8")
                root = outer / ("mono_repo" if monorepo else "single_repo")
                root.mkdir()
                _write_valid_spec_fixture(root, with_ledger=False)
                if monorepo:
                    (root / ".agents").mkdir()
                    (root / ".agents" / "rule0.json").write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                                "spec": {"spec_dir": "spec", "pending_dir": "spec/pending_b"},
                            }
                        ),
                        encoding="utf-8",
                    )
                    pdir = root / "spec" / "pending_b"
                else:
                    pdir = root / "spec" / "pending"
                pdir.mkdir(parents=True)
                (root / "tests").mkdir(exist_ok=True)
                (root / "tests" / "test_smoke.py").write_text("X = 1\n", encoding="utf-8")
                (root / "docs").mkdir(exist_ok=True)
                (root / "docs" / "audit.md").write_text("# Audit\n", encoding="utf-8")

                # Positive: all 7 typed evidence_ref prefixes pass --check-pending-fragments
                good_frag = pdir / "good.md"
                good_frag.write_text(
                    "---\n"
                    "kind: delta\n"
                    "targets: [DEC-001]\n"
                    "source_pr: 103\n"
                    "evidence_refs:\n"
                    "  - run:exp-baseline-01\n"
                    "  - pr:103\n"
                    "  - pr:rwalsh849/rule0#103\n"
                    "  - issue:88\n"
                    "  - issue:ENG-142\n"
                    "  - issue:bd-a1b2.1\n"
                    "  - commit:702cda4bf51e\n"
                    "  - doc:spec/contracts/CONTRACT-001.md\n"
                    "  - test:tests/test_smoke.py\n"
                    "  - audit:docs/audit.md\n"
                    "---\n",
                    encoding="utf-8",
                )
                rc_ok, out_ok = _run_cli(["--repo-root", str(root), "--check-pending-fragments", "--json"])
                self.assertEqual(rc_ok, 0, out_ok)
                self.assertTrue(json.loads(out_ok)["check_pending_fragments"]["ok"])
                good_frag.unlink()

                # Negative: untyped, unknown-prefixed, malformed payloads, and path-escaping/missing doc/test/audit refs fail eagerly
                escape_symlink = root / "docs" / "escape_link.md"
                escape_symlink.symlink_to(outside_secret)
                bad_evidence_cases = [
                    ("unprefixed-run-id", "must start with one of"),
                    ("docs:docs/audit.md", "must start with one of"),
                    ("https://example.com/pr/1", "must start with one of"),
                    ('"run:   "', "empty run_id"),
                    ("pr:0", "invalid pr evidence_ref"),
                    ("pr:ENG-142", "invalid pr evidence_ref"),
                    ("pr:notanumber", "invalid pr evidence_ref"),
                    ("issue:0", "invalid issue evidence_ref"),
                    ("issue:notanumber", "invalid issue evidence_ref"),
                    ("commit:xyz1234", "invalid commit evidence_ref"),
                    ("commit:abc12", "invalid commit evidence_ref"),
                    ("doc:../outside_secret.md", "escapes repo_root"),
                    (f"test:{outside_secret.as_posix()}", "must be repo-relative"),
                    ("doc:docs/escape_link.md", "escapes repo_root"),
                    ("audit:docs/missing_report.md", "does not exist on disk"),
                    ("doc:spec/contracts", "does not exist on disk"),
                ]
                for bad_ref, expected_err in bad_evidence_cases:
                    bad_frag = pdir / "bad.md"
                    bad_frag.write_text(
                        f"---\nkind: delta\ntargets: [DEC-001]\nevidence_refs:\n  - {bad_ref}\n---\n",
                        encoding="utf-8",
                    )
                    res_bad = validate_pending_fragments(root)
                    self.assertFalse(res_bad["ok"], f"Expected failure for {bad_ref}")
                    self.assertTrue(
                        any(expected_err in err for err in res_bad["errors"]),
                        f"{bad_ref}: expected {expected_err!r} in {res_bad['errors']}",
                    )
                    bad_frag.unlink()

    def test_api_drift_shared_schema_and_shared_adr_do_not_blanket_waive_unrelated_nodes(self) -> None:
        # Dogfood check on sdid's own CAP-002.md prose sync
        real_cap2 = (Path(__file__).resolve().parent.parent / "spec" / "capabilities" / "CAP-002.md").read_text(
            encoding="utf-8"
        )
        for required_tok in (
            "EVAL-*",
            "Rule0Plugin",
            "auto_by_metric",
            "--stale-decisions",
            "--design-maturity",
        ):
            self.assertIn(required_tok, real_cap2)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_spec_repo(root, monorepo=True)
            # Wire edge_adapter to CAP-002 sharing telemetry.schema.json and DEC-001 with core_kernel (CAP-001),
            # plus node-specific DEC-003 owned solely by edge_adapter.
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core Kernel",
                                "tier": "core",
                                "purpose": "Core",
                                "depends_on": [],
                                "forbidden_deps": ["edge_adapter"],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["backend/core/*.py"],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge Adapter",
                                "tier": "adapter",
                                "purpose": "Edge",
                                "depends_on": ["core_kernel"],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-002"],
                                "module_globs": ["backend/edge/*.py"],
                            },
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (root / "spec" / "capabilities" / "CAP-002.md").write_text(
                "---\n"
                "id: CAP-002\n"
                'title: "Edge Transport Adapter"\n'
                "status: active\n"
                "owner_node: edge_adapter\n"
                "tier: adapter\n"
                "schemas: [spec/schemas/telemetry.schema.json]\n"
                "decisions: [DEC-001, DEC-003]\n"
                "contracts: []\n"
                "source_issues: [12]\n"
                "source_prs: [21]\n"
                "---\n\n"
                "## Purpose & Behavior\n\nEdge.\n\n## Fail-Closed Invariants\n\nStrict.\n\n## Abstract Operator Affordances\n\nCLI.\n",
                encoding="utf-8",
            )
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
                dec1.read_text(encoding="utf-8")
                .replace("capabilities: [CAP-001]", "capabilities: [CAP-001, CAP-002]")
                .replace("Measured across `run-watchdog-01`.", "Measured across `run-watchdog-01` and `test_client.py`."),
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-003.md").write_text(
                "---\n"
                "id: DEC-003\n"
                "title: Edge-Specific Retry Policy\n"
                "status: accepted\n"
                "evidence_refs: [pr:21]\n"
                'reopen_triggers: ["Edge transport changes"]\n'
                'anti_specs: ["Never drop transport errors"]\n'
                "capabilities: [CAP-002]\n"
                "source_issues: [12]\n"
                "source_prs: [21]\n"
                "---\n\n"
                "## Context & Evidence\n\nEdge.\n\n## Decision\n\nStrict.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n",
                encoding="utf-8",
            )
            _git_run(root, "add", "-A")
            _git_run(root, "commit", "-m", "chore: baseline shared schema and shared DEC-001")

            _git_run(root, "checkout", "-b", "feat/shared-schema-drift")
            (root / "backend" / "core" / "engine.py").write_text(
                "DEFAULT_TIMEOUT_MS = 500\n\ndef existing_fn() -> int:\n    return DEFAULT_TIMEOUT_MS\n\n"
                "def new_core_api() -> int:\n    return 1\n",
                encoding="utf-8",
            )
            (root / "backend" / "edge" / "client.py").write_text(
                "CLIENT_VERSION = 1\n\ndef new_edge_api() -> int:\n    return CLIENT_VERSION\n",
                encoding="utf-8",
            )
            # 1. Touching ONLY shared telemetry.schema.json (even mentioning node names) + shared DEC-001 (unrelated line)
            #    + CAP-001.md waives core_kernel, but MUST NOT waive edge_adapter!
            (root / "spec" / "schemas" / "telemetry.schema.json").write_text(
                json.dumps(
                    {
                        "title": "TelemetryPayload (shared by core_kernel and edge_adapter)",
                        "type": "object",
                        "properties": {
                            "timestamp_ms": {"type": "integer"},
                            "healthy": {"type": "boolean"},
                            "seq": {"type": "integer"},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            dec1.write_text(dec1.read_text(encoding="utf-8") + "\nAdded core telemetry seq note.\n", encoding="utf-8")
            cap1 = root / "spec" / "capabilities" / "CAP-001.md"
            cap1.write_text(cap1.read_text(encoding="utf-8") + "\nDocumented new_core_api().\n", encoding="utf-8")
            _git_run(root, "add", "-A")
            _git_run(root, "commit", "-m", "feat: drift both nodes while touching shared schema + CAP-001 only")

            viols_partial = audit_spec_api_drift(root, base_ref="main")
            self.assertEqual(len(viols_partial), 1, viols_partial)
            self.assertIn("new_edge_api", viols_partial[0])
            self.assertIn("node 'edge_adapter'", viols_partial[0])
            self.assertNotIn("new_core_api", viols_partial[0])

            # 2. Scoped spec/.sdid_ack.json for edge_adapter satisfies drift without waiving other unacked nodes
            diff_sha = compute_spec_diff_sha256(root, "main")
            ack_path = root / "spec" / ".sdid_ack.json"
            ack_path.write_text(
                json.dumps({"diff_sha256": diff_sha, "no_spec_change": "Edge internal helper", "nodes": ["core_kernel"]}),
                encoding="utf-8",
            )
            self.assertEqual(len(audit_spec_api_drift(root, base_ref="main")), 1)
            ack_path.write_text(
                json.dumps({"diff_sha256": diff_sha, "no_spec_change": "Edge internal helper", "nodes": ["edge_adapter"]}),
                encoding="utf-8",
            )
            self.assertEqual(audit_spec_api_drift(root, base_ref="main"), [])
            ack_path.unlink()

            # 3. Updating edge_adapter's node-specific DEC-003.md satisfies edge_adapter drift cleanly
            dec3 = root / "spec" / "decisions" / "DEC-003.md"
            dec3.write_text(dec3.read_text(encoding="utf-8") + "\nUpdated retry policy.\n", encoding="utf-8")
            _git_run(root, "add", "-A")
            _git_run(root, "commit", "-m", "docs(sdid): update node-specific DEC-003 for edge_adapter")
            self.assertEqual(audit_spec_api_drift(root, base_ref="main"), [])

    def test_polyglot_roots_detects_repo_root_manifests_and_depth2_workspaces(self) -> None:
        # Profile A: repo-root manifests (Cargo.toml + package.json + go.mod) with src/, rust/, and root .go files
        with tempfile.TemporaryDirectory() as td:
            root_a = Path(td)
            _write_valid_spec_fixture(root_a, with_ledger=False)
            (root_a / "Cargo.toml").write_text('[package]\nname = "hybrid"\n', encoding="utf-8")
            (root_a / "package.json").write_text('{"name": "hybrid-ui"}\n', encoding="utf-8")
            (root_a / "go.mod").write_text("module example.com/hybrid\n", encoding="utf-8")
            (root_a / "src").mkdir()
            (root_a / "rust").mkdir()
            (root_a / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
            (root_a / "rust" / "ffi.rs").write_text("pub fn g() {}\n", encoding="utf-8")
            (root_a / "src" / "widget.tsx").write_text("export const W = 1;\n", encoding="utf-8")
            (root_a / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
            # Non-code skipped top dirs must NOT trigger even under repo-root manifests
            (root_a / "docs").mkdir()
            (root_a / "docs" / "sample.ts").write_text("export const s = 1;\n", encoding="utf-8")
            (root_a / "tests").mkdir()
            (root_a / "tests" / "fixture.rs").write_text("pub fn t() {}\n", encoding="utf-8")

            viols_a = audit_unmapped_source_roots(root_a)
            self.assertEqual(len(viols_a), 1, viols_a)
            self.assertIn("Repository root './'", viols_a[0])
            self.assertIn("Cargo.toml, go.mod, package.json", viols_a[0])
            for ext in ("'.go'", "'.rs'", "'.tsx'"):
                self.assertIn(ext, viols_a[0])

            # Mapping src/** + rust/** in system_graph.json and ignoring main.go resolves repo-root violation
            (root_a / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core",
                                "tier": "core",
                                "purpose": "Core",
                                "depends_on": [],
                                "forbidden_deps": ["edge_adapter"],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["src/**", "rust/**"],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge",
                                "tier": "adapter",
                                "purpose": "Edge",
                                "depends_on": ["core_kernel"],
                                "forbidden_deps": [],
                                "capabilities": [],
                            },
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (root_a / ".agents").mkdir()
            (root_a / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {"spec_dir": "spec", "module_coverage_ignore_globs": ["main.go"]},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(audit_unmapped_source_roots(root_a), [])

        # Profile B: monorepo depth-2 workspace dirs (crates/*, packages/*) + workspace root Cargo.toml (no duplicate hits)
        with tempfile.TemporaryDirectory() as td:
            root_b = Path(td)
            _write_valid_spec_fixture(root_b, with_ledger=False)
            (root_b / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/*"]\n', encoding="utf-8")
            (root_b / "crates" / "engine" / "src").mkdir(parents=True)
            (root_b / "crates" / "engine" / "Cargo.toml").write_text('[package]\nname = "engine"\n', encoding="utf-8")
            (root_b / "crates" / "engine" / "src" / "lib.rs").write_text("pub fn run() {}\n", encoding="utf-8")
            (root_b / "packages" / "web" / "src").mkdir(parents=True)
            (root_b / "packages" / "web" / "package.json").write_text('{"name": "@app/web"}\n', encoding="utf-8")
            (root_b / "packages" / "web" / "src" / "app.ts").write_text("export const app = 1;\n", encoding="utf-8")

            viols_b = audit_unmapped_source_roots(root_b)
            self.assertEqual(len(viols_b), 2, viols_b)
            joined_b = "\n".join(viols_b)
            self.assertIn("Workspace directory 'crates/engine/'", joined_b)
            self.assertIn("Workspace directory 'packages/web/'", joined_b)
            self.assertNotIn("Repository root './'", joined_b)

            (root_b / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core",
                                "tier": "core",
                                "purpose": "Core",
                                "depends_on": [],
                                "forbidden_deps": ["edge_adapter"],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["crates/engine/**"],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge",
                                "tier": "adapter",
                                "purpose": "Edge",
                                "depends_on": ["core_kernel"],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["packages/web/**"],
                            },
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            self.assertEqual(audit_unmapped_source_roots(root_b), [])


class TestSpecPendingRemovalsAndElicitDecision(unittest.TestCase):
    def test_pending_removal_verbs_across_block_and_inline_lists_and_hazards(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _write_valid_spec_fixture(root, with_ledger=False)
                pending_rel = "spec/pending_mono" if monorepo else "spec/pending"
                if monorepo:
                    (root / ".agents").mkdir()
                    (root / ".agents" / "rule0.json").write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                                "spec": {"spec_dir": "spec", "pending_dir": pending_rel},
                            }
                        ),
                        encoding="utf-8",
                    )

                # Configure DEC-001 with 0-indented block reopen_triggers, 2-space block anti_specs, and inline evidence_refs
                dec1 = root / "spec" / "decisions" / "DEC-001.md"
                dec1.write_text(
                    "---\n"
                    "id: DEC-001\n"
                    "title: Fixed 500ms Watchdog Timeout\n"
                    "status: accepted\n"
                    "evidence_refs: [pr:10, pr:21]\n"
                    "# Section comment preserved\n"
                    "reopen_triggers:\n"
                    '- "Obsolete trigger to retire"\n'
                    '- "Link jitter P99 exceeds 420 ms in field logs"\n'
                    "anti_specs:\n"
                    '  - "Superseded anti-spec"\n'
                    "capabilities: [CAP-001]\n"
                    "source_issues: [12]\n"
                    "source_prs: [21]\n"
                    "---\n\n"
                    "## Context & Evidence\n\nMeasured.\n\n## Decision\n\nHold 500 ms.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n",
                    encoding="utf-8",
                )

                # Add Layer 6 hazard with two reopen_triggers (inline list style)
                (root / "tests").mkdir(exist_ok=True)
                (root / "tests" / "test_ok.py").write_text(
                    "X = 1\n\ndef test_rejects_replay():\n    ok = False\n    assert not ok\n",
                    encoding="utf-8",
                )
                hdir = root / "spec" / "hazards"
                hdir.mkdir(parents=True, exist_ok=True)
                haz1 = hdir / "HAZ-CORE-01.md"
                haz1.write_text(
                    "---\n"
                    "id: HAZ-CORE-01\n"
                    "title: Stale command replay\n"
                    "severity: high\n"
                    "status: mitigated\n"
                    "affected_nodes: [core_kernel]\n"
                    "capabilities: [CAP-001]\n"
                    "mitigated_by_decisions: [DEC-001]\n"
                    "mitigating_contracts: [spec/contracts/CONTRACT-001.md]\n"
                    "verification_tests: [tests/test_ok.py]\n"
                    "negative_verification_tests: [tests/test_ok.py::test_rejects_replay]\n"
                    'reopen_triggers: ["Retired hazard trigger", "Replay nonce removed"]\n'
                    "---\n\n"
                    "Replay mitigation details.\n",
                    encoding="utf-8",
                )
                self.assertTrue(validate_spec(root)["ok"])

                pdir = root / pending_rel
                pdir.mkdir(parents=True, exist_ok=True)
                # Removal-only fragment on DEC-001 (emptying optional anti_specs -> [], pruning inline evidence_refs & 0-indented reopen_triggers)
                (pdir / "01-prune-dec.md").write_text(
                    "---\n"
                    "kind: delta\n"
                    "targets: [DEC-001]\n"
                    "source_pr: 111\n"
                    "resolve_reopen_triggers:\n"
                    '  - "Obsolete trigger to retire"\n'
                    "remove_anti_specs:\n"
                    '  - "Superseded anti-spec"\n'
                    "remove_evidence_refs:\n"
                    "  - pr:10\n"
                    "---\n",
                    encoding="utf-8",
                )
                # Removal fragment on HAZ-CORE-01 (pruning inline reopen_triggers)
                (pdir / "02-prune-haz.md").write_text(
                    "---\n"
                    "kind: delta\n"
                    "targets: [HAZ-CORE-01]\n"
                    "source_pr: 112\n"
                    'resolve_reopen_triggers: ["Retired hazard trigger"]\n'
                    "---\n",
                    encoding="utf-8",
                )

                rc_chk, out_chk = _run_cli(["--repo-root", str(root), "--check-pending-fragments", "--json"])
                self.assertEqual(rc_chk, 0, out_chk)
                chk_doc = json.loads(out_chk)["check_pending_fragments"]
                self.assertTrue(chk_doc["ok"])
                self.assertEqual(len(chk_doc["fragments"]), 2)

                rc_def, out_def = _run_cli(["--repo-root", str(root), "--defrag", "--json"])
                self.assertEqual(rc_def, 0, out_def)
                def_doc = json.loads(out_def)["defrag"]
                self.assertTrue(def_doc["ok"])
                self.assertEqual(len(def_doc["folded_fragments"]), 2)
                self.assertEqual(check_no_pending_fragments(root), [])
                self.assertTrue(check_index_fresh(root)["ok"])

                dec_raw = dec1.read_text(encoding="utf-8")
                self.assertIn("# Section comment preserved", dec_raw)
                self.assertIn("anti_specs: []", dec_raw)
                self.assertIn("evidence_refs: [pr:21]", dec_raw)
                dec_fm = parse_yaml_subset_frontmatter(dec_raw, source="DEC-001.md").frontmatter
                self.assertEqual(dec_fm["reopen_triggers"], ["Link jitter P99 exceeds 420 ms in field logs"])
                self.assertEqual(dec_fm["anti_specs"], [])
                self.assertEqual(dec_fm["evidence_refs"], ["pr:21"])

                haz_raw = haz1.read_text(encoding="utf-8")
                self.assertIn('reopen_triggers: ["Replay nonce removed"]', haz_raw)
                haz_fm = parse_yaml_subset_frontmatter(haz_raw, source="HAZ-CORE-01.md").frontmatter
                self.assertEqual(haz_fm["reopen_triggers"], ["Replay nonce removed"])

    def test_pending_removal_verbs_fail_closed_invariants_and_atomic_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = _write_valid_spec_fixture(root, with_ledger=True)
            (root / "tests").mkdir(exist_ok=True)
            (root / "tests" / "test_ok.py").write_text(
                "X = 1\n\ndef test_rejects_invalid():\n    ok = False\n    assert not ok\n",
                encoding="utf-8",
            )
            hdir = root / "spec" / "hazards"
            hdir.mkdir(parents=True, exist_ok=True)
            (hdir / "HAZ-CORE-01.md").write_text(
                "---\n"
                "id: HAZ-CORE-01\n"
                "title: Single-trigger hazard\n"
                "severity: medium\n"
                "status: open\n"
                "affected_nodes: [core_kernel]\n"
                "capabilities: [CAP-001]\n"
                "mitigated_by_decisions: []\n"
                "mitigating_contracts: []\n"
                "verification_tests: []\n"
                'reopen_triggers: ["Sole hazard trigger"]\n'
                "---\n\n"
                "Body.\n",
                encoding="utf-8",
            )
            pdir = root / "spec" / "pending"
            pdir.mkdir(parents=True, exist_ok=True)

            bad_cases = [
                (
                    "nonexistent_trigger.md",
                    '---\nkind: delta\ntargets: [DEC-001]\nresolve_reopen_triggers: ["Does not exist"]\n---\n',
                    "does not exist in target DEC-001",
                ),
                (
                    "nonexistent_anti.md",
                    '---\nkind: delta\ntargets: [DEC-001]\nremove_anti_specs: ["Missing anti-spec"]\n---\n',
                    "does not exist in target DEC-001",
                ),
                (
                    "nonexistent_ev.md",
                    "---\nkind: delta\ntargets: [DEC-001]\nremove_evidence_refs: [pr:999]\n---\n",
                    "does not exist in target DEC-001",
                ),
                (
                    "duplicate_removal.md",
                    '---\nkind: delta\ntargets: [DEC-001]\nremove_anti_specs:\n  - "Do not auto-extend timeout dynamically under packet loss"\n  - "Do not auto-extend timeout dynamically under packet loss"\n---\n',
                    "does not exist in target DEC-001",
                ),
                (
                    "empty_dec_reopen.md",
                    '---\nkind: delta\ntargets: [DEC-001]\nresolve_reopen_triggers: ["Link jitter P99 exceeds 420 ms in field logs"]\n---\n',
                    "would leave required non-empty field 'reopen_triggers' empty",
                ),
                (
                    "empty_dec_evidence.md",
                    "---\nkind: delta\ntargets: [DEC-001]\nremove_evidence_refs: [run-watchdog-01]\n---\n",
                    "would leave required non-empty field 'evidence_refs' empty",
                ),
                (
                    "empty_haz_reopen.md",
                    '---\nkind: delta\ntargets: [HAZ-CORE-01]\nresolve_reopen_triggers: ["Sole hazard trigger"]\n---\n',
                    "would leave required non-empty field 'reopen_triggers' empty",
                ),
                (
                    "unsupported_cap_remove.md",
                    '---\nkind: delta\ntargets: [CAP-001]\nresolve_reopen_triggers: ["x"]\n---\n',
                    "is not supported by target(s) ['CAP-001']",
                ),
                (
                    "unsupported_haz_anti.md",
                    '---\nkind: delta\ntargets: [HAZ-CORE-01]\nremove_anti_specs: ["x"]\n---\n',
                    "is not supported by target(s) ['HAZ-CORE-01']",
                ),
                (
                    "nosc_with_remove.md",
                    f'---\nkind: no_spec_change\nrationale: ok\ndiff_sha256: "{"a" * 64}"\nremove_anti_specs: ["x"]\n---\n',
                    "cannot carry structured",
                ),
            ]
            for fname, content, expected_err in bad_cases:
                fpath = pdir / fname
                fpath.write_text(content, encoding="utf-8")
                res = validate_pending_fragments(root)
                self.assertFalse(res["ok"], f"Expected failure for {fname}")
                self.assertTrue(
                    any(expected_err in err for err in res["errors"]),
                    f"{fname}: expected {expected_err!r} in {res['errors']}",
                )
                def_res = defrag_pending_fragments(root)
                self.assertFalse(def_res["ok"])
                self.assertTrue(fpath.is_file())
                fpath.unlink()

            # Simultaneous replacement of sole reopen_triggers & sole evidence_refs in the SAME fragment succeeds
            replace_frag = pdir / "simultaneous-replace.md"
            replace_frag.write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 111\n"
                'resolve_reopen_triggers: ["Link jitter P99 exceeds 420 ms in field logs"]\n'
                'reopen_triggers: ["Link jitter P99 exceeds 350 ms in field logs"]\n'
                "remove_evidence_refs: [run-watchdog-01]\n"
                "evidence_refs: [run:run-watchdog-01, run:run-median-deadend]\n"
                "---\n",
                encoding="utf-8",
            )
            self.assertTrue(validate_pending_fragments(root)["ok"])
            self.assertTrue(defrag_pending_fragments(root)["ok"])
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1_fm = parse_yaml_subset_frontmatter(dec1.read_text(encoding="utf-8"), source="DEC-001.md").frontmatter
            self.assertEqual(dec1_fm["reopen_triggers"], ["Link jitter P99 exceeds 350 ms in field logs"])
            self.assertEqual(dec1_fm["evidence_refs"], ["run:run-watchdog-01", "run:run-median-deadend"])

            # Atomic rollback on post-defrag validation failure (removing promoted run leaves accepted DEC-001 citing only rejected_dead_end)
            (root / ".agents").mkdir(exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {"spec_dir": "spec", "ledger_paths": [ledger.relative_to(root).as_posix()]},
                    }
                ),
                encoding="utf-8",
            )
            before_dec1 = dec1.read_text(encoding="utf-8")
            bad_post_frag = pdir / "remove-only-promoted-run.md"
            bad_post_frag.write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "remove_evidence_refs: [run:run-watchdog-01]\n"
                "---\n",
                encoding="utf-8",
            )
            self.assertTrue(validate_pending_fragments(root)["ok"])
            rollback_res = defrag_pending_fragments(root)
            self.assertFalse(rollback_res["ok"])
            self.assertTrue(
                any("cites only rejected_dead_end" in err for err in rollback_res["errors"]),
                rollback_res["errors"],
            )
            # DEC-001.md rolled back byte-for-byte and pending fragment preserved on disk
            self.assertEqual(dec1.read_text(encoding="utf-8"), before_dec1)
            self.assertTrue(bad_post_frag.is_file())

    def test_pending_removals_git_merge_order_append_then_remove_and_remove_then_append(self) -> None:
        # 1. Append-then-Remove: z_first.md (PR #20, merged first) adds items that a_second.md (PR #10, merged second) removes
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_spec_repo(root)
            _git_run(root, "checkout", "-b", "integrate/train")

            _git_run(root, "checkout", "-b", "pr-20")
            pdir = root / "spec" / "pending"
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "z_first.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 20\n"
                'reopen_triggers: ["Transient rollout trigger"]\n'
                'anti_specs: ["Temporary rollout guard"]\n'
                "evidence_refs: [pr:20]\n"
                "---\n",
                encoding="utf-8",
            )
            _git_run(root, "add", ".")
            _git_run(root, "commit", "-m", "feat: pr-20 append transient entries")

            _git_run(root, "checkout", "integrate/train")
            _git_run(root, "checkout", "-b", "pr-10")
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "a_second.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 10\n"
                'resolve_reopen_triggers: ["Transient rollout trigger"]\n'
                'remove_anti_specs: ["Temporary rollout guard"]\n'
                "remove_evidence_refs: [pr:20]\n"
                "evidence_refs: [pr:10]\n"
                "---\n",
                encoding="utf-8",
            )
            _git_run(root, "add", ".")
            _git_run(root, "commit", "-m", "feat: pr-10 retire transient entries")

            # Alone on pr-10 (without pr-20 merged before it), --check-pending-fragments MUST fail closed!
            alone_res = validate_pending_fragments(root)
            self.assertFalse(alone_res["ok"])
            self.assertTrue(any("Transient rollout trigger" in e for e in alone_res["errors"]), alone_res["errors"])

            # Merge pr-20 FIRST, then pr-10 SECOND onto integrate/train -> both validation and defrag pass!
            _git_run(root, "checkout", "integrate/train")
            _git_run(root, "merge", "--no-ff", "pr-20", "-m", "Merge PR #20")
            _git_run(root, "merge", "--no-ff", "pr-10", "-m", "Merge PR #10")

            merged_check = validate_pending_fragments(root)
            self.assertTrue(merged_check["ok"], merged_check["errors"])
            defrag_res = defrag_pending_fragments(root)
            self.assertTrue(defrag_res["ok"], defrag_res["errors"])
            self.assertEqual(defrag_res["ordered_fragments"], ["spec/pending/z_first.md", "spec/pending/a_second.md"])

            dec_fm = parse_yaml_subset_frontmatter(
                (root / "spec" / "decisions" / "DEC-001.md").read_text(encoding="utf-8"),
                source="DEC-001.md",
            ).frontmatter
            self.assertNotIn("Transient rollout trigger", dec_fm["reopen_triggers"])
            self.assertNotIn("Temporary rollout guard", dec_fm["anti_specs"])
            self.assertNotIn("pr:20", dec_fm["evidence_refs"])
            self.assertIn("pr:10", dec_fm["evidence_refs"])

        # 2. Remove-then-Append: z_first.md (merged first) removes existing entry; a_second.md (merged second) re-appends it
        with tempfile.TemporaryDirectory() as td:
            root2 = Path(td)
            _init_git_spec_repo(root2, monorepo=True)
            _git_run(root2, "checkout", "-b", "integrate/train")

            _git_run(root2, "checkout", "-b", "pr-30")
            pdir2 = root2 / "spec" / "pending"
            pdir2.mkdir(parents=True, exist_ok=True)
            (pdir2 / "z_first.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 30\n"
                'remove_anti_specs: ["Do not auto-extend timeout dynamically under packet loss"]\n'
                "---\n",
                encoding="utf-8",
            )
            _git_run(root2, "add", ".")
            _git_run(root2, "commit", "-m", "feat: pr-30 remove anti-spec")

            _git_run(root2, "checkout", "integrate/train")
            _git_run(root2, "checkout", "-b", "pr-15")
            pdir2.mkdir(parents=True, exist_ok=True)
            (pdir2 / "a_second.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 15\n"
                'anti_specs: ["Keep strict timeout floor", "Do not auto-extend timeout dynamically under packet loss"]\n'
                "---\n",
                encoding="utf-8",
            )
            _git_run(root2, "add", ".")
            _git_run(root2, "commit", "-m", "feat: pr-15 re-append anti-spec after new rule")

            _git_run(root2, "checkout", "integrate/train")
            _git_run(root2, "merge", "--no-ff", "pr-30", "-m", "Merge PR #30")
            _git_run(root2, "merge", "--no-ff", "pr-15", "-m", "Merge PR #15")

            self.assertTrue(validate_pending_fragments(root2)["ok"])
            res2 = defrag_pending_fragments(root2)
            self.assertTrue(res2["ok"], res2["errors"])
            dec2_fm = parse_yaml_subset_frontmatter(
                (root2 / "spec" / "decisions" / "DEC-001.md").read_text(encoding="utf-8"),
                source="DEC-001.md",
            ).frontmatter
            # Because remove ran BEFORE append, the re-appended anti-spec survives at the tail!
            self.assertEqual(
                dec2_fm["anti_specs"],
                ["Keep strict timeout floor", "Do not auto-extend timeout dynamically under packet loss"],
            )

    def test_elicit_decision_markdown_json_and_fail_closed(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _write_valid_spec_fixture(root, with_ledger=False)
                if monorepo:
                    (root / ".agents").mkdir()
                    (root / ".agents" / "rule0.json").write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                                "spec": {"spec_dir": "spec"},
                            }
                        ),
                        encoding="utf-8",
                    )

                cap1 = root / "spec" / "capabilities" / "CAP-001.md"
                cap1.write_text(
                    cap1.read_text(encoding="utf-8").replace("  - DEC-002\n", "  - DEC-002\n  - DEC-003\n"),
                    encoding="utf-8",
                )

                # Add 2 open_questions on accepted DEC-001
                dec1 = root / "spec" / "decisions" / "DEC-001.md"
                dec1.write_text(
                    dec1.read_text(encoding="utf-8").replace(
                        "source_prs: [21, 25]\n",
                        "source_prs: [21, 25]\n"
                        "open_questions:\n"
                        "  - id: OQ-RETRY\n"
                        '    question: "Allow one bounded retry before safe hold?"\n'
                        '    default_in_code: "0 retries (immediate safe hold)"\n'
                        "    blocking_for: preprod\n"
                        '    options: ["0 retries", "1 retry within 100ms"]\n'
                        "    tracking_issue: 77\n"
                        "  - id: OQ-TRACE\n"
                        '    question: "Persist stall trace to disk?"\n'
                        '    default_in_code: "In-memory ring buffer only"\n'
                        "    blocking_for: none\n"
                        '    options: ["ring buffer", "append-only jsonl"]\n',
                    ),
                    encoding="utf-8",
                )

                # Add pending_decision ADR DEC-003 (with empty anti_specs to test empty-anti_specs prompt branch)
                dec3 = root / "spec" / "decisions" / "DEC-003.md"
                dec3.write_text(
                    "---\n"
                    "id: DEC-003\n"
                    "title: Choose Telemetry Wire Codec\n"
                    "status: pending_decision\n"
                    "evidence_refs: [issue:91]\n"
                    'reopen_triggers: ["Wire bandwidth exceeds 50 kbps"]\n'
                    "anti_specs: []\n"
                    "capabilities: [CAP-001]\n"
                    "source_issues: [91]\n"
                    "source_prs: []\n"
                    'default_in_code: "Canonical UTF-8 JSON with strict schema check"\n'
                    "blocking_for: release\n"
                    'options: ["canonical JSON", "CBOR deterministic"]\n'
                    "tracking_issue: ENG-91\n"
                    "---\n\n"
                    "## Context & Evidence\n\nCodec trade-off.\n\n## Decision\n\nDeferred.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n",
                    encoding="utf-8",
                )

                # 1. Markdown output for pending_decision ADR (DEC-003)
                rc_md, out_md = _run_cli(["--repo-root", str(root), "--elicit-decision", "DEC-003"])
                self.assertEqual(rc_md, 0, out_md)
                self.assertIn("# ADR 3-Question Elicitation: `DEC-003` — Choose Telemetry Wire Codec", out_md)
                self.assertIn("### 1. Trade-off & Options", out_md)
                self.assertIn("Option 1: `canonical JSON`", out_md)
                self.assertIn("Option 2: `CBOR deterministic`", out_md)
                self.assertIn("### 2. Active Fail-Closed Default", out_md)
                self.assertIn("`Canonical UTF-8 JSON with strict schema check`", out_md)
                self.assertIn("`release`", out_md)
                self.assertIn("### 3. Falsifiable `reopen_triggers` & `anti_specs` to Lock Upon Resolution", out_md)
                self.assertIn("Wire bandwidth exceeds 50 kbps", out_md)
                self.assertIn("ENG-91", out_md)

                # 2. JSON output for accepted ADR with multiple open_questions (DEC-001)
                rc_js, out_js = _run_cli(["--repo-root", str(root), "--elicit-decision", "DEC-001", "--json"])
                self.assertEqual(rc_js, 0, out_js)
                payload = json.loads(out_js)
                self.assertTrue(payload["ok"])
                el = payload["elicit_decision"]
                self.assertTrue(el["ok"])
                self.assertEqual(el["decision_id"], "DEC-001")
                self.assertEqual(el["count"], 2)
                self.assertEqual([c["item_id"] for c in el["cards"]], ["OQ-RETRY", "OQ-TRACE"])
                q_first = el["cards"][0]["questions"]
                self.assertEqual(q_first["tradeoff_and_options"]["options"], ["0 retries", "1 retry within 100ms"])
                self.assertEqual(
                    q_first["active_fail_closed_default"]["default_in_code"],
                    "0 retries (immediate safe hold)",
                )
                self.assertEqual(q_first["active_fail_closed_default"]["blocking_for"], "preprod")
                self.assertEqual(
                    q_first["reopen_triggers_and_anti_specs"]["current_reopen_triggers"],
                    ["Link jitter P99 exceeds 420 ms in field logs"],
                )
                self.assertIn("## Item 2: `OQ-TRACE`", render_elicit_decision_markdown(el))

                # 3. Fail-closed on unknown DEC-ID, empty DEC-ID, and resolved DEC-002 with no open_questions
                for bad_id, expected_msg in (
                    ("DEC-999", "Unknown decision ID 'DEC-999'"),
                    ("   ", "Decision ID must be a non-empty string"),
                    ("DEC-002", "has no unresolved pending_decision or open_questions"),
                ):
                    res_bad = elicit_decision(root, bad_id)
                    self.assertFalse(res_bad["ok"])
                    self.assertTrue(any(expected_msg in e for e in res_bad["errors"]), res_bad["errors"])
                    rc_bad, out_bad = _run_cli(["--repo-root", str(root), "--elicit-decision", bad_id, "--json"])
                    self.assertEqual(rc_bad, 1, out_bad)
                    bad_doc = json.loads(out_bad)
                    self.assertFalse(bad_doc["ok"])
                    self.assertTrue(any(expected_msg in e for e in bad_doc["elicit_decision"]["errors"]))


class TestSpecFirstDriftAmendmentsAndIdempotentDefrag(unittest.TestCase):
    def test_api_drift_default_params_enum_members_and_allowlists(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _init_git_spec_repo(root, monorepo=monorepo)
                src_dir = root / ("backend" if monorepo else "src") / "core"
                engine_py = src_dir / "engine.py"
                engine_py.write_text(
                    "from enum import Enum, IntEnum, StrEnum\n\n"
                    "ALLOWED_MODES = ('safe', 'hold')\n"
                    "ALLOWED_TAGS = frozenset({'alpha', 'beta'})\n"
                    "REMOVABLE_ALLOW = {'x', 'y'}\n\n"
                    "class State(Enum):\n"
                    "    IDLE = 'idle'\n"
                    "    ACTIVE = 'active'\n"
                    "    RETIRED = 'retired'\n\n"
                    "class Code(IntEnum):\n"
                    "    OK = 0\n\n"
                    "class Mode(StrEnum):\n"
                    "    STRICT = 'strict'\n\n"
                    "def run_check(strict: bool = False, limit: int = 10, *, label: str = 'v1', tags: tuple = ('a',)) -> bool:\n"
                    "    return strict\n\n"
                    "def _private_fn(flag: bool = False) -> bool:\n"
                    "    return flag\n\n"
                    "class EngineClient:\n"
                    "    def __init__(self, fail_closed: bool = True) -> None:\n"
                    "        self.fail_closed = fail_closed\n\n"
                    "    def send(self, retries: int = 3, *, timeout: float | None = None) -> int:\n"
                    "        return retries\n\n"
                    "    def _internal(self, flag: bool = False) -> bool:\n"
                    "        return flag\n\n"
                    "class _PrivateClient:\n"
                    "    def send(self, retries: int = 1) -> int:\n"
                    "        return retries\n",
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "feat: baseline defaults, enums, and allowlists")
                _git_run(root, "checkout", "-b", "feat/ast-drift-tighter")

                # 1. Changing only private defaults must produce 0 drift violations
                engine_py.write_text(
                    engine_py.read_text(encoding="utf-8")
                    .replace("def _private_fn(flag: bool = False)", "def _private_fn(flag: bool = True)")
                    .replace("def _internal(self, flag: bool = False)", "def _internal(self, flag: bool = True)")
                    .replace("def send(self, retries: int = 1)", "def send(self, retries: int = 9)"),
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "refactor: private default tweaks only")
                self.assertEqual(audit_spec_api_drift(root, base_ref="main"), [])

                # 2. Mutate public function/method defaults, enum members, and allowlist constants
                engine_py.write_text(
                    "from enum import Enum, IntEnum, StrEnum\n\n"
                    "ALLOWED_MODES = ('safe', 'hold', 'bypass')\n"
                    "ALLOWED_TAGS = frozenset({'alpha', 'gamma'})\n\n"
                    "class State(Enum):\n"
                    "    IDLE = 'idle_v2'\n"
                    "    ACTIVE = 'active'\n"
                    "    FAULT = 'fault'\n\n"
                    "class Code(IntEnum):\n"
                    "    OK = 0\n"
                    "    WARN = 1\n\n"
                    "class Mode(StrEnum):\n"
                    "    STRICT = 'relaxed'\n\n"
                    "def run_check(strict: bool = True, limit: int = 25, *, label: str = 'v2', tags: tuple = ('a', 'b')) -> bool:\n"
                    "    return strict\n\n"
                    "def _private_fn(flag: bool = True) -> bool:\n"
                    "    return flag\n\n"
                    "class EngineClient:\n"
                    "    def __init__(self, fail_closed: bool = False) -> None:\n"
                    "        self.fail_closed = fail_closed\n\n"
                    "    def send(self, retries: int = 3, *, timeout: float | None = 5.0) -> int:\n"
                    "        return retries\n",
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "feat: mutate defaults, enums, and allowlists")

                viols = audit_spec_api_drift(root, base_ref="main")
                joined = "\n".join(viols)
                for expected in (
                    "(const `ALLOWED_MODES`, node 'core_kernel')",
                    "(const `ALLOWED_TAGS`, node 'core_kernel')",
                    "(allowlist `REMOVABLE_ALLOW`, node 'core_kernel')",
                    "(default_param `run_check(strict)`, node 'core_kernel')",
                    "(default_param `run_check(limit)`, node 'core_kernel')",
                    "(default_param `run_check(label)`, node 'core_kernel')",
                    "(default_param `run_check(tags)`, node 'core_kernel')",
                    "(default_param `EngineClient.__init__(fail_closed)`, node 'core_kernel')",
                    "(default_param `EngineClient.send(timeout)`, node 'core_kernel')",
                    "(enum `State.IDLE`, node 'core_kernel')",
                    "(enum `State.RETIRED`, node 'core_kernel')",
                    "(enum `State.FAULT`, node 'core_kernel')",
                    "(enum `Code.WARN`, node 'core_kernel')",
                    "(enum `Mode.STRICT`, node 'core_kernel')",
                ):
                    self.assertIn(expected, joined, f"Missing {expected} in:\n{joined}")
                self.assertNotIn("_private_fn", joined)
                self.assertNotIn("_internal", joined)
                self.assertNotIn("_PrivateClient", joined)

                # 3. Syncing owning CAP-001.md resolves drift cleanly
                cap1 = root / "spec" / "capabilities" / "CAP-001.md"
                cap1.write_text(cap1.read_text(encoding="utf-8") + "\nSynced defaults and enums.\n", encoding="utf-8")
                _git_run(root, "commit", "-am", "docs(spec): sync CAP-001")
                self.assertEqual(audit_spec_api_drift(root, base_ref="main"), [])

    def test_verification_tests_static_validation_and_promotion_transition_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_spec_repo(root)
            (root / "tests").mkdir(exist_ok=True)
            (root / "tests" / "test_ok.py").write_text(
                "X = 1\n\ndef test_rejects_invalid():\n    ok = False\n    assert not ok\n",
                encoding="utf-8",
            )

            # Set CAP-001 provisional, DEC-002 provisional, and add open Layer-6 HAZ-CORE-01 on main
            cap1 = root / "spec" / "capabilities" / "CAP-001.md"
            cap1.write_text(cap1.read_text(encoding="utf-8").replace("status: active", "status: provisional"), encoding="utf-8")
            dec2 = root / "spec" / "decisions" / "DEC-002.md"
            dec2.write_text(dec2.read_text(encoding="utf-8").replace("status: rejected", "status: provisional"), encoding="utf-8")
            hdir = root / "spec" / "hazards"
            hdir.mkdir(parents=True, exist_ok=True)
            haz1 = hdir / "HAZ-CORE-01.md"
            haz1.write_text(
                "---\n"
                "id: HAZ-CORE-01\n"
                "title: Unbounded stall\n"
                "severity: medium\n"
                "status: open\n"
                "affected_nodes: [core_kernel]\n"
                "capabilities: [CAP-001]\n"
                "mitigated_by_decisions: []\n"
                "mitigating_contracts: []\n"
                "verification_tests: []\n"
                'reopen_triggers: ["Watchdog bypass added"]\n'
                "---\n\n"
                "Hazard details.\n",
                encoding="utf-8",
            )
            _git_run(root, "add", ".")
            _git_run(root, "commit", "-m", "docs(spec): provisional CAP-001 and open HAZ-CORE-01")
            _git_run(root, "checkout", "-b", "feat/promote-specs")

            # Static validate_spec fails closed on nonexistent or path-escaping verification_tests on CAP/DEC
            dec2_orig = dec2.read_text(encoding="utf-8")
            dec2.write_text(dec2_orig.replace("source_prs: [25]", "source_prs: [25]\nverification_tests: [tests/missing.py]"), encoding="utf-8")
            val_missing = validate_spec(root)
            self.assertFalse(val_missing["ok"])
            self.assertTrue(any("verification_test does not exist" in e for e in val_missing["errors"]), val_missing["errors"])

            dec2.write_text(dec2_orig.replace("source_prs: [25]", "source_prs: [25]\nverification_tests: [../outside.py]"), encoding="utf-8")
            val_escape = validate_spec(root)
            self.assertFalse(val_escape["ok"])
            self.assertTrue(any("escapes repo_root" in e for e in val_escape["errors"]), val_escape["errors"])

            # Transition DEC-002 and CAP-001 provisional -> accepted WITHOUT verification_tests -> fails closed!
            dec2.write_text(dec2_orig.replace("status: provisional", "status: accepted"), encoding="utf-8")
            cap1_orig = cap1.read_text(encoding="utf-8")
            cap1.write_text(cap1_orig.replace("status: provisional", "status: accepted").replace("source_prs: [21]", "source_prs: [21]\nverification_tests: []"), encoding="utf-8")
            haz1.write_text(
                haz1.read_text(encoding="utf-8").replace("status: open", "status: mitigated").replace("mitigated_by_decisions: []", "mitigated_by_decisions: [DEC-002]"),
                encoding="utf-8",
            )

            rc_fail, out_fail = _run_cli(["--repo-root", str(root), "--check", "--base-ref", "main", "--json"])
            self.assertEqual(rc_fail, 1, out_fail)
            self.assertIn("verification_tests", out_fail)

            # Fix HAZ-CORE-01 so validate_spec passes, then check DEC-002 & CAP-001 transition gate via --check --base-ref
            haz1.write_text(
                haz1.read_text(encoding="utf-8").replace(
                    "verification_tests: []",
                    "verification_tests: [tests/test_ok.py]\nnegative_verification_tests: [tests/test_ok.py::test_rejects_invalid]",
                ),
                encoding="utf-8",
            )
            rc_trans, out_trans = _run_cli(["--repo-root", str(root), "--check", "--base-ref", "main", "--json"])
            self.assertEqual(rc_trans, 1, out_trans)
            chk_errs = json.loads(out_trans)["check"]["errors"]
            self.assertTrue(any("[SpecVerificationTests]" in e and "DEC-002" in e for e in chk_errs), chk_errs)
            self.assertTrue(any("[SpecVerificationTests]" in e and "CAP-001" in e for e in chk_errs), chk_errs)

            # Add valid existing verification_tests (and negative_verification_tests for DEC-002 with anti_specs) -> passes cleanly!
            dec2.write_text(
                dec2_orig.replace("status: provisional", "status: accepted").replace(
                    "source_prs: [25]",
                    "source_prs: [25]\nverification_tests: [tests/test_ok.py]\nnegative_verification_tests: [tests/test_ok.py::test_rejects_invalid]",
                ),
                encoding="utf-8",
            )
            cap1.write_text(
                cap1_orig.replace("status: provisional", "status: accepted").replace("source_prs: [21]", "source_prs: [21]\nverification_tests: [tests/test_ok.py]"),
                encoding="utf-8",
            )
            _git_run(root, "commit", "-am", "docs(spec): promote DEC-002, CAP-001, HAZ-CORE-01 with verification_tests")

            rc_ok, out_ok = _run_cli(["--repo-root", str(root), "--check", "--base-ref", "main", "--json"])
            self.assertEqual(rc_ok, 0, out_ok)
            am = audit_accepted_spec_amendments(root, base_ref="main")
            self.assertTrue(am["ok"], am["errors"])
            promo_ids = {p["id"] for p in am["conformance_promotions"]}
            self.assertEqual(promo_ids, {"CAP-001", "DEC-002", "HAZ-CORE-01"})
            self.assertEqual(am["amended_accepted_specs"], [])

    def test_spec_first_diff_blocks_unspecd_and_allows_provisional_and_exempt_tiers(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _init_git_spec_repo(root, monorepo=monorepo)
                src_prefix = "backend" if monorepo else "src"

                # Make CAP-001 provisional on main and add a runtime_worker node with NO capabilities
                cap1 = root / "spec" / "capabilities" / "CAP-001.md"
                cap1.write_text(cap1.read_text(encoding="utf-8").replace("status: active", "status: provisional"), encoding="utf-8")
                graph_path = root / "spec" / "architecture" / "system_graph.json"
                graph_doc = json.loads(graph_path.read_text(encoding="utf-8"))
                graph_doc["nodes"].append(
                    {
                        "id": "runtime_worker",
                        "name": "Runtime Worker",
                        "tier": "runtime",
                        "purpose": "Background worker",
                        "depends_on": ["core_kernel"],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": [f"{src_prefix}/runtime/*.py"],
                    }
                )
                graph_path.write_text(json.dumps(graph_doc, indent=2), encoding="utf-8")
                (root / src_prefix / "runtime").mkdir(parents=True, exist_ok=True)
                (root / src_prefix / "runtime" / "worker.py").write_text("def base_loop() -> None:\n    pass\n", encoding="utf-8")
                (root / ".agents").mkdir(exist_ok=True)
                cfg_path = root / ".agents" / "rule0.json"

                def _write_cfg(workflow_mode: str, tiers: list[str]) -> None:
                    cfg_path.write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "rule0": {"scan_dirs": [src_prefix, "scripts"], "strict_src_dirs": [src_prefix]},
                                "spec": {"spec_dir": "spec", "workflow_mode": workflow_mode, "spec_first_tiers": tiers},
                            }
                        ),
                        encoding="utf-8",
                    )

                _write_cfg("iterative", ["core", "runtime"])
                _git_run(root, "add", ".")
                _git_run(root, "commit", "-m", "chore: baseline spec_first repo")

                # Feature branch adds: research script, exempt-tier module, core module (pre-existing provisional CAP-001)
                _git_run(root, "checkout", "-b", "feat/spec-first-check")
                (root / "scripts").mkdir(exist_ok=True)
                (root / "scripts" / "research_spike.py").write_text("def explore() -> int:\n    return 1\n", encoding="utf-8")
                (root / src_prefix / "edge" / "adapter_ext.py").write_text("def edge_api() -> int:\n    return 2\n", encoding="utf-8")
                (root / src_prefix / "core" / "cap1_impl.py").write_text("def run_cap1() -> int:\n    return 3\n", encoding="utf-8")
                _git_run(root, "add", ".")
                _git_run(root, "commit", "-m", "feat: research, exempt tier, and pre-existing provisional cap impl")

                # Iterative mode is a no-op; spec_first with tiers=['core','runtime'] ALSO passes here!
                self.assertEqual(audit_spec_first_diff(root, base_ref="main"), [])
                _write_cfg("spec_first", ["core", "runtime"])
                self.assertEqual(audit_spec_first_diff(root, base_ref="main"), [])

                # With empty spec_first_tiers (all tiers), exempt edge_adapter (capabilities=[]) NOW fails closed!
                _write_cfg("spec_first", [])
                all_tier_viols = audit_spec_first_diff(root, base_ref="main")
                self.assertTrue(any("[SpecFirstMissingSpec]" in v and "adapter_ext.py" in v for v in all_tier_viols), all_tier_viols)

                # Restore tiers=['core', 'runtime'] and add unspec'd public fn in runtime_worker -> fails closed!
                _write_cfg("spec_first", ["core", "runtime"])
                (root / src_prefix / "runtime" / "worker.py").write_text(
                    "def base_loop() -> None:\n    pass\n\ndef unspecd_runner() -> int:\n    return 4\n",
                    encoding="utf-8",
                )
                _git_run(root, "commit", "-am", "feat: add unspecd public fn in runtime tier")
                rc_sf, out_sf = _run_cli(["--repo-root", str(root), "--check-spec-first", "--base-ref", "main", "--json"])
                self.assertEqual(rc_sf, 1, out_sf)
                sf_viols = json.loads(out_sf)["check_spec_first"]["violations"]
                self.assertTrue(any("[SpecFirstMissingSpec]" in v and "unspecd_runner" in v and "runtime_worker" in v for v in sf_viols), sf_viols)

                # Adding a brand-new CAP-002 in the SAME PR for runtime_worker still fails Spec-First!
                (root / "spec" / "capabilities" / "CAP-002.md").write_text(
                    "---\n"
                    "id: CAP-002\n"
                    "title: Runtime Runner\n"
                    "status: provisional\n"
                    "owner_node: runtime_worker\n"
                    "tier: runtime\n"
                    "schemas: []\n"
                    "decisions: []\n"
                    "contracts: []\n"
                    "source_issues: [99]\n"
                    "source_prs: [99]\n"
                    "---\n\n"
                    "## Purpose & Behavior\n\nRuns.\n\n## Fail-Closed Invariants\n\nFail closed.\n\n## Abstract Operator Affordances\n\nStatus.\n",
                    encoding="utf-8",
                )
                graph_doc["nodes"][-1]["capabilities"] = ["CAP-002"]
                graph_path.write_text(json.dumps(graph_doc, indent=2), encoding="utf-8")
                _git_run(root, "add", ".")
                _git_run(root, "commit", "-m", "feat: try to bundle new CAP-002 in same PR")
                same_pr_viols = audit_spec_first_diff(root, base_ref="main")
                self.assertTrue(any("[SpecFirstMissingSpec]" in v and "runtime_worker" in v for v in same_pr_viols), same_pr_viols)

    def test_accepted_spec_amendments_surfacing_and_fail_on_unacked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_spec_repo(root)
            (root / "tests").mkdir(exist_ok=True)
            (root / "tests" / "test_watchdog.py").write_text("X = 1\n", encoding="utf-8")
            cap1 = root / "spec" / "capabilities" / "CAP-001.md"
            cap1.write_text(cap1.read_text(encoding="utf-8").replace("status: active", "status: accepted"), encoding="utf-8")
            _git_run(root, "add", ".")
            _git_run(root, "commit", "-m", "docs(spec): mark CAP-001 accepted on main")
            _git_run(root, "checkout", "-b", "feat/amend-accepted")

            # 1. Silent amendment to already-accepted DEC-001 and CAP-001 (and fake nonexistent test: ref)
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1_orig = dec1.read_text(encoding="utf-8")
            dec1.write_text(dec1_orig.replace("Lock watchdog threshold at 500 ms.", "Lock watchdog threshold at 750 ms (test:tests/nonexistent.py)."), encoding="utf-8")
            cap1_orig = cap1.read_text(encoding="utf-8")
            cap1.write_text(cap1_orig + "\nSilent tweak.\n", encoding="utf-8")

            res_warn = audit_accepted_spec_amendments(root, base_ref="main", fail_on_unacked=False)
            self.assertTrue(res_warn["ok"], res_warn["errors"])
            amended_map = {item["id"]: item for item in res_warn["amended_accepted_specs"]}
            self.assertEqual(set(amended_map), {"CAP-001", "DEC-001"})
            self.assertFalse(amended_map["DEC-001"]["has_evidence_rationale"])
            self.assertFalse(amended_map["CAP-001"]["has_evidence_rationale"])

            rc_fail, out_fail = _run_cli(
                ["--repo-root", str(root), "--check-accepted-amendments", "--base-ref", "main", "--fail-on-unacked-accepted-amendment", "--json"]
            )
            self.assertEqual(rc_fail, 1, out_fail)
            fail_doc = json.loads(out_fail)["check_accepted_amendments"]
            self.assertTrue(any("[SpecAcceptedAmendment]" in e and "DEC-001" in e for e in fail_doc["errors"]))
            self.assertTrue(any("[SpecAcceptedAmendment]" in e and "CAP-001" in e for e in fail_doc["errors"]))

            # 2. Evidence rationale via run:<id> on DEC-001 and existing test:<path> on CAP-001 passes fail_on_unacked
            dec1.write_text(dec1_orig.replace("Lock watchdog threshold at 500 ms.", "Lock watchdog threshold at 750 ms per run:run-watchdog-02."), encoding="utf-8")
            cap1.write_text(cap1_orig + "\nVerified by test:tests/test_watchdog.py.\n", encoding="utf-8")
            rc_ok, out_ok = _run_cli(
                ["--repo-root", str(root), "--check-accepted-amendments", "--base-ref", "main", "--fail-on-unacked-accepted-amendment", "--json"]
            )
            self.assertEqual(rc_ok, 0, out_ok)
            ok_doc = json.loads(out_ok)["check_accepted_amendments"]
            ok_map = {item["id"]: item for item in ok_doc["amended_accepted_specs"]}
            self.assertTrue(ok_map["DEC-001"]["has_evidence_rationale"])
            self.assertIn("run:run-watchdog-02", ok_map["DEC-001"]["rationale_signals"])
            self.assertTrue(ok_map["CAP-001"]["has_evidence_rationale"])
            self.assertIn("test:tests/test_watchdog.py", ok_map["CAP-001"]["rationale_signals"])

            # 3. Rationale via referenced reopen_trigger in a targeting spec/pending fragment also satisfies DEC-001
            dec1.write_text(dec1_orig.replace("Lock watchdog threshold at 500 ms.", "Lock watchdog threshold at 750 ms."), encoding="utf-8")
            pdir = root / "spec" / "pending"
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "pr-121-reopen.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 121\n"
                "---\n\n"
                "Reopen trigger tripped: Link jitter P99 exceeds 420 ms in field logs.\n",
                encoding="utf-8",
            )
            res_trig = audit_accepted_spec_amendments(root, base_ref="main", fail_on_unacked=True)
            self.assertTrue(res_trig["ok"], res_trig["errors"])
            dec_sig = next(i for i in res_trig["amended_accepted_specs"] if i["id"] == "DEC-001")
            self.assertTrue(dec_sig["has_evidence_rationale"])
            self.assertTrue(any(s.startswith("reopen_trigger:") for s in dec_sig["rationale_signals"]))

            # CLI parser guards
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm1:
                    spec_guard_main(["--repo-root", str(root), "--fail-on-unacked-accepted-amendment"])
                with self.assertRaises(SystemExit) as cm2:
                    spec_guard_main(["--repo-root", str(root), "--check-spec-first"])
            self.assertEqual(cm1.exception.code, 2)
            self.assertEqual(cm2.exception.code, 2)

    def test_defrag_prose_with_removal_verbs_is_idempotent(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _write_valid_spec_fixture(root, with_ledger=False)
                if monorepo:
                    (root / ".agents").mkdir()
                    (root / ".agents" / "rule0.json").write_text(
                        json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]}}),
                        encoding="utf-8",
                    )
                dec1 = root / "spec" / "decisions" / "DEC-001.md"
                dec1.write_text(
                    "---\n"
                    "id: DEC-001\n"
                    "title: Fixed 500ms Watchdog Timeout\n"
                    "status: accepted\n"
                    "evidence_refs: [pr:10, pr:21]\n"
                    "reopen_triggers:\n"
                    '  - "Obsolete trigger to retire"\n'
                    '  - "Link jitter P99 exceeds 420 ms in field logs"\n'
                    "anti_specs:\n"
                    '  - "Superseded anti-spec"\n'
                    "capabilities: [CAP-001]\n"
                    "source_issues: [12]\n"
                    "source_prs: [21]\n"
                    "---\n\n"
                    "## Context & Evidence\n\nMeasured.\n\n## Decision\n\nHold 500 ms.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n",
                    encoding="utf-8",
                )
                before_dec1 = dec1.read_text(encoding="utf-8")

                pdir = root / "spec" / "pending"
                pdir.mkdir(parents=True, exist_ok=True)
                prose_rem_frag = pdir / "01-prose-and-remove.md"
                prose_rem_frag.write_text(
                    "---\n"
                    "kind: delta\n"
                    "targets: [DEC-001]\n"
                    "source_pr: 123\n"
                    'resolve_reopen_triggers: ["Obsolete trigger to retire"]\n'
                    'remove_anti_specs: ["Superseded anti-spec"]\n'
                    "remove_evidence_refs: [pr:10]\n"
                    "---\n\n"
                    "Also update ## Decision prose to note the retired trigger.\n",
                    encoding="utf-8",
                )
                struct_frag = pdir / "02-pure-struct.md"
                struct_frag.write_text(
                    "---\n"
                    "kind: delta\n"
                    "targets: [CAP-001]\n"
                    "source_pr: 124\n"
                    "source_prs: [124]\n"
                    "---\n",
                    encoding="utf-8",
                )

                # First --defrag: folds pure-struct fragment, skips disk mutation for prose+removal fragment
                res1 = defrag_pending_fragments(root)
                self.assertFalse(res1["ok"])
                self.assertEqual(res1["errors"], [])
                self.assertEqual(res1["folded_fragments"], ["spec/pending/02-pure-struct.md"])
                self.assertEqual(len(res1["manual_review_required"]), 1)
                self.assertFalse(struct_frag.is_file())
                self.assertTrue(prose_rem_frag.is_file())
                # Target DEC-001 MUST NOT have been mutated on disk!
                self.assertEqual(dec1.read_text(encoding="utf-8"), before_dec1)

                # Subsequent --check-pending-fragments and --defrag remain cleanly idempotent!
                chk_after = validate_pending_fragments(root)
                self.assertTrue(chk_after["ok"], chk_after["errors"])
                res2 = defrag_pending_fragments(root)
                self.assertFalse(res2["ok"])
                self.assertEqual(res2["errors"], [])
                self.assertEqual(len(res2["manual_review_required"]), 1)
                self.assertEqual(dec1.read_text(encoding="utf-8"), before_dec1)


if __name__ == "__main__":
    unittest.main()
