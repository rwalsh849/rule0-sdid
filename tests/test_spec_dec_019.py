"""Unit tests for DEC-019 structured tradeoff matrices, non-empirical evidence prefixes, operating envelopes, and decision lineage."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_yaml import DEC_FLAT_MAPPING_KEYS, SpecGuardError, parse_yaml_subset_frontmatter
from sdid.spec import (
    compile_index,
    defrag_pending_fragments,
    query_spec_context,
    render_context_markdown,
    validate_pending_fragments,
    validate_spec,
)


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Rule0 Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Rule0 Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    return env


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, env=_git_env(), timeout=15.0)


def _write_minimal_spec_repo(
    root: Path,
    *,
    decisions: list[tuple[str, str]],
    cap_decisions: list[str],
) -> None:
    (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "capabilities").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "contracts").mkdir(parents=True, exist_ok=True)
    (root / "docs").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "design.md").write_text("# Design\n", encoding="utf-8")

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core",
                        "name": "Core",
                        "tier": "core",
                        "purpose": "Core runtime",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "sample.schema.json").write_text(
        json.dumps(
            {
                "title": "Sample",
                "type": "object",
                "properties": {"id": {"type": "string"}},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "contracts" / "CONTRACT-001.md").write_text("# Contract\n", encoding="utf-8")
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Core Capability\n"
        "status: active\n"
        "owner_node: core\n"
        "tier: core\n"
        "schemas: [spec/schemas/sample.schema.json]\n"
        f"decisions: [{', '.join(cap_decisions)}]\n"
        "contracts: [spec/contracts/CONTRACT-001.md]\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\n\nCore behavior.\n\n"
        "## Fail-Closed Invariants\n\nFail closed.\n\n"
        "## Abstract Operator Affordances\n\nCLI only.\n",
        encoding="utf-8",
    )
    for dec_id, content in decisions:
        (root / "spec" / "decisions" / f"{dec_id}.md").write_text(content, encoding="utf-8")


class TestDecisionMetadataAndLineage(unittest.TestCase):
    def test_valid_tradeoff_matrix_envelope_evidence_prefixes_and_lineage_compile_and_query(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec1 = (
                "---\n"
                "id: DEC-001\n"
                "title: Baseline Sensor Architecture\n"
                "status: accepted\n"
                "evidence_refs:\n"
                "  - doc:docs/design.md\n"
                "  - datasheet:TI-ADS1299-revC\n"
                "reopen_triggers:\n"
                "  - \"Latency exceeds 20 ms\"\n"
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "operating_envelope:\n"
                "  max_latency_ms: 15\n"
                "  power_budget_w: 12.5\n"
                "  ambient_limit: \"45 C\"\n"
                "---\n\n"
                "## Context & Evidence\n\nBaseline context.\n\n"
                "## Decision\n\nUse baseline.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\n- None.\n"
            )
            dec2 = (
                "---\n"
                "id: DEC-002\n"
                "title: Low-Jitter Bus Upgrade\n"
                "status: provisional\n"
                "evidence_refs:\n"
                "  - estimate:roofline-latency-model\n"
                "  - assumption:ambient-temp-45c\n"
                "reopen_triggers:\n"
                "  - \"DMA overhead exceeds 5%\"\n"
                "anti_specs:\n"
                "  - \"Never use polling SPI loops\"\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "extends: [DEC-001]\n"
                "supersedes: []\n"
                "operating_envelope:\n"
                "  max_latency_ms: 8\n"
                "  max_memory_mb: 512\n"
                "alternatives_considered:\n"
                "  - option: Polling SPI\n"
                "    status: rejected\n"
                "    tradeoffs: \"Simple firmware, +14 ms jitter\"\n"
                "    rejected_reason: Exceeds 8 ms max_latency_ms budget\n"
                "  - option: DMA Ring Buffer\n"
                "    status: selected\n"
                "    tradeoffs: \"Sub-2 ms latency, +12 KB SRAM\"\n"
                "---\n\n"
                "## Context & Evidence\n\nUpgrade evaluation.\n\n"
                "## Decision\n\nUse DMA ring buffer.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\n- Never use polling SPI loops.\n"
            )
            _write_minimal_spec_repo(
                root,
                decisions=[("DEC-001", dec1), ("DEC-002", dec2)],
                cap_decisions=["DEC-001", "DEC-002"],
            )

            compiled = compile_index(root)
            self.assertTrue(compiled["ok"], compiled["errors"])
            graph = json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            decs_by_id = {d["id"]: d for d in graph["decisions"]}
            self.assertEqual(
                decs_by_id["DEC-001"]["operating_envelope"],
                {"ambient_limit": "45 C", "max_latency_ms": 15, "power_budget_w": 12.5},
            )
            self.assertEqual(decs_by_id["DEC-002"]["extends"], ["DEC-001"])
            self.assertNotIn("supersedes", decs_by_id["DEC-002"])
            self.assertEqual(len(decs_by_id["DEC-002"]["alternatives_considered"]), 2)

            index_md = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            self.assertIn("### Decision Lineage & Operating Envelopes", index_md)
            self.assertIn("### Decision Alternatives & Tradeoffs", index_md)
            self.assertIn("Polling SPI", index_md)
            self.assertIn("max_latency_ms=8, max_memory_mb=512", index_md)

            ctx = query_spec_context(root, targets=["DEC-002"], include_bodies=True)
            self.assertTrue(ctx["ok"], ctx["errors"])
            ctx_md = render_context_markdown(ctx)
            self.assertIn("extends: DEC-001", ctx_md)
            self.assertIn("operating_envelope: max_latency_ms=8, max_memory_mb=512", ctx_md)
            self.assertIn("`Polling SPI` (`rejected`): Simple firmware, +14 ms jitter — rejected: Exceeds 8 ms max_latency_ms budget", ctx_md)

    def test_backward_compatibility_omits_extended_sections_when_unused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            legacy_dec = (
                "---\n"
                "id: DEC-001\n"
                "title: Legacy Decision\n"
                "status: accepted\n"
                "evidence_refs: [doc:docs/design.md]\n"
                "reopen_triggers: [\"Scope changes\"]\n"
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\n\nLegacy.\n\n"
                "## Decision\n\nKeep legacy.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\n- None.\n"
            )
            _write_minimal_spec_repo(root, decisions=[("DEC-001", legacy_dec)], cap_decisions=["DEC-001"])
            compiled = compile_index(root)
            self.assertTrue(compiled["ok"], compiled["errors"])
            graph = json.loads((root / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            dec_obj = graph["decisions"][0]
            for opt_key in ("alternatives_considered", "operating_envelope", "extends", "supersedes"):
                self.assertNotIn(opt_key, dec_obj)
            index_md = (root / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8")
            self.assertNotIn("### Decision Lineage & Operating Envelopes", index_md)
            self.assertNotIn("### Decision Alternatives & Tradeoffs", index_md)

    def test_parser_isolates_flat_mapping_keys_and_rejects_arbitrary_nested_blocks(self) -> None:
        with self.assertRaises(SpecGuardError):
            parse_yaml_subset_frontmatter("---\nnested:\n  child: true\n---\n", source="bad.md")
        with self.assertRaises(SpecGuardError):
            parse_yaml_subset_frontmatter(
                "---\noperating_envelope:\n  max_latency_ms: 10\n---\n",
                source="no_opt_in.md",
            )
        parsed = parse_yaml_subset_frontmatter(
            "---\noperating_envelope:\n  max_latency_ms: 10\n---\n",
            source="DEC-001.md",
            flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
        )
        self.assertEqual(parsed.frontmatter["operating_envelope"], {"max_latency_ms": 10})
        for bad_env in (
            "---\noperating_envelope:\n  nested:\n    deep: 1\n---\n",
            "---\noperating_envelope:\n  items: [1, 2]\n---\n",
            "---\noperating_envelope:\n  a: 1\n  a: 2\n---\n",
            "---\noperating_envelope:\n---\n",
        ):
            with self.assertRaises(SpecGuardError):
                parse_yaml_subset_frontmatter(bad_env, source="DEC-001.md", flat_mapping_keys=DEC_FLAT_MAPPING_KEYS)

    def test_non_empirical_evidence_refs_validation_and_accepted_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            accepted_only_est = (
                "---\n"
                "id: DEC-001\n"
                "title: Estimate Only Accepted\n"
                "status: accepted\n"
                "evidence_refs: [estimate:hand-calc, datasheet:COTS-123, assumption:nominal]\n"
                "reopen_triggers: [\"Measured run disagrees\"]\n"
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\n\nC.\n\n## Decision\n\nD.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n"
            )
            _write_minimal_spec_repo(root, decisions=[("DEC-001", accepted_only_est)], cap_decisions=["DEC-001"])
            res_acc = validate_spec(root)
            self.assertFalse(res_acc["ok"])
            self.assertIn("cannot rely solely on non-empirical evidence_refs", "\n".join(res_acc["errors"]))

            empty_pref = accepted_only_est.replace("status: accepted", "status: provisional").replace(
                "estimate:hand-calc", "estimate:   "
            )
            (root / "spec" / "decisions" / "DEC-001.md").write_text(empty_pref, encoding="utf-8")
            res_empty = validate_spec(root)
            self.assertFalse(res_empty["ok"])
            self.assertIn("empty reference in estimate evidence_ref", "\n".join(res_empty["errors"]))

    def test_invalid_alternatives_and_operating_envelope_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_dec = (
                "---\n"
                "id: DEC-001\n"
                "title: Invalid Metadata Cases\n"
                "status: provisional\n"
                "evidence_refs: [doc:docs/design.md]\n"
                "reopen_triggers: [\"Trigger\"]\n"
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "{extra}\n"
                "---\n\n"
                "## Context & Evidence\n\nC.\n\n## Decision\n\nD.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n"
            )
            _write_minimal_spec_repo(
                root,
                decisions=[("DEC-001", base_dec.format(extra=""))],
                cap_decisions=["DEC-001"],
            )

            bad_cases = [
                ("alternatives_considered: bad_scalar", "must be a list of objects"),
                (
                    "alternatives_considered:\n  - option: OptA\n    status: rejected\n    tradeoffs: \"Fast\"",
                    "requires non-empty 'rejected_reason'",
                ),
                (
                    "alternatives_considered:\n  - option: OptA\n    status: unknown_state\n    tradeoffs: \"Fast\"",
                    "invalid status 'unknown_state'",
                ),
                (
                    "alternatives_considered:\n  - option: OptA\n    status: selected\n    tradeoffs: \"A\"\n  - option: OptA\n    status: deferred\n    tradeoffs: \"B\"",
                    "duplicate alternative option 'OptA'",
                ),
                (
                    "alternatives_considered:\n  - option: OptA\n    status: selected\n    tradeoffs: \"A\"\n    rogue_key: 1",
                    "unknown key(s) ['rogue_key']",
                ),
                ("operating_envelope: true", "must be a flat key/value mapping"),
                ("operating_envelope:\n  flag: true", "must be a finite number or non-empty string"),
                ("operating_envelope:\n  empty: \"   \"", "must be a finite number or non-empty string"),
            ]
            for extra_yaml, expected_err in bad_cases:
                (root / "spec" / "decisions" / "DEC-001.md").write_text(
                    base_dec.format(extra=extra_yaml),
                    encoding="utf-8",
                )
                res = validate_spec(root)
                self.assertFalse(res["ok"], f"Expected failure for {extra_yaml!r}")
                self.assertIn(expected_err, "\n".join(res["errors"]))

    def test_lineage_unknown_self_loop_and_cycles_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            def _make_dec(did: str, extra: str) -> str:
                return (
                    f"---\n"
                    f"id: {did}\n"
                    f"title: Decision {did}\n"
                    f"status: provisional\n"
                    f"evidence_refs: [doc:docs/design.md]\n"
                    f"reopen_triggers: [\"Trigger\"]\n"
                    f"anti_specs: []\n"
                    f"capabilities: [CAP-001]\n"
                    f"source_issues: [1]\n"
                    f"source_prs: []\n"
                    f"{extra}\n"
                    f"---\n\n"
                    f"## Context & Evidence\n\nC.\n\n## Decision\n\nD.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n"
                )

            _write_minimal_spec_repo(
                root,
                decisions=[
                    ("DEC-001", _make_dec("DEC-001", "extends: [DEC-999]")),
                    ("DEC-002", _make_dec("DEC-002", "supersedes: [DEC-002]")),
                ],
                cap_decisions=["DEC-001", "DEC-002"],
            )
            res_bad = validate_spec(root)
            self.assertFalse(res_bad["ok"])
            joined_bad = "\n".join(res_bad["errors"])
            self.assertIn("references unknown decision 'DEC-999' in 'extends'", joined_bad)
            self.assertIn("cannot reference itself in 'supersedes'", joined_bad)

            # Combined cycle: DEC-001 extends DEC-002, DEC-002 supersedes DEC-001
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                _make_dec("DEC-001", "extends: [DEC-002]"),
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                _make_dec("DEC-002", "supersedes: [DEC-001]"),
                encoding="utf-8",
            )
            res_cycle = validate_spec(root)
            self.assertFalse(res_cycle["ok"])
            self.assertIn("Cycle detected in decision lineage (extends/supersedes): DEC-001 -> DEC-002 -> DEC-001", "\n".join(res_cycle["errors"]))

    def test_pending_fragment_and_defrag_preserve_operating_envelope_and_accept_estimates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec1 = (
                "---\n"
                "id: DEC-001\n"
                "title: Envelope Target\n"
                "status: accepted\n"
                "evidence_refs:\n"
                "  - doc:docs/design.md\n"
                "reopen_triggers:\n"
                "  - \"Envelope exceeded\"\n"
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "operating_envelope:\n"
                "  max_latency_ms: 15\n"
                "alternatives_considered:\n"
                "  - option: Polling\n"
                "    status: rejected\n"
                "    tradeoffs: \"Too slow\"\n"
                "    rejected_reason: Latency over 15 ms\n"
                "---\n\n"
                "## Context & Evidence\n\nC.\n\n## Decision\n\nD.\n\n## Anti-Specs (Do Not Rebuild)\n\n- None.\n"
            )
            _write_minimal_spec_repo(root, decisions=[("DEC-001", dec1)], cap_decisions=["DEC-001"])
            (root / "spec" / "pending").mkdir(parents=True, exist_ok=True)
            (root / "spec" / "pending" / "pr-10.md").write_text(
                "---\n"
                "kind: delta\n"
                "targets: [DEC-001]\n"
                "source_pr: 10\n"
                "evidence_refs:\n"
                "  - estimate:thermal-margin-v2\n"
                "  - datasheet:VENDOR-XYZ\n"
                "---\n",
                encoding="utf-8",
            )
            _git(root, "init")
            _git(root, "add", ".")
            _git(root, "commit", "-m", "init")

            pend = validate_pending_fragments(root)
            self.assertTrue(pend["ok"], pend["errors"])

            defrag = defrag_pending_fragments(root)
            self.assertTrue(defrag["ok"], defrag["errors"])
            updated = parse_yaml_subset_frontmatter(
                (root / "spec" / "decisions" / "DEC-001.md").read_text(encoding="utf-8"),
                source="DEC-001.md",
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS,
            )
            self.assertIn("estimate:thermal-margin-v2", updated.frontmatter["evidence_refs"])
            self.assertEqual(updated.frontmatter["operating_envelope"], {"max_latency_ms": 15})
