"""Unit tests for governed cross-component contracts, anti-contracts, Option A breaking gate, and cross-repo lockfiles (CAP-005, DEC-004, #13)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid.config import load_config
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import (
    check_contracts,
    compile_index,
    export_assurance_brief,
    export_contract_lock,
    main as spec_main,
    query_spec_context,
    validate_spec,
    verify_contract_lock,
)


def _git_init_and_commit(root: Path, msg: str = "chore: baseline") -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", msg], check=True, capture_output=True)


def _write_multi_component_repo(root: Path) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "sdid.json").write_text(
        json.dumps({"schema_version": "1.0", "repo_name": "contracts-demo", "spec": {"spec_dir": "spec"}}, indent=2),
        encoding="utf-8",
    )
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)
    (root / "src" / "producer").mkdir(parents=True, exist_ok=True)
    (root / "src" / "consumer").mkdir(parents=True, exist_ok=True)
    (root / "src" / "public_web").mkdir(parents=True, exist_ok=True)
    (root / "src" / "producer" / "api.py").write_text("def emit() -> dict:\n    return {'limit': 10}\n", encoding="utf-8")
    (root / "src" / "consumer" / "client.py").write_text("def read(x: dict) -> int:\n    return int(x['limit'])\n", encoding="utf-8")
    (root / "src" / "public_web" / "page.py").write_text("def render() -> str:\n    return 'ok'\n", encoding="utf-8")

    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "test_producer_contract.py").write_text(
        "import unittest\n\nclass TestProdContract(unittest.TestCase):\n    def test_emit(self) -> None:\n        self.assertTrue(True)\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_consumer_contract.py").write_text(
        "import unittest\n\nclass TestConsContract(unittest.TestCase):\n    def test_read(self) -> None:\n        self.assertTrue(True)\n",
        encoding="utf-8",
    )

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "orders_service",
                        "name": "Orders Producer Service",
                        "tier": "domain",
                        "purpose": "Publishes order event payloads.",
                        "depends_on": [],
                        "forbidden_deps": ["billing_consumer"],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/producer/*.py"],
                    },
                    {
                        "id": "billing_consumer",
                        "name": "Billing Consumer Service",
                        "tier": "domain",
                        "purpose": "Consumes order event payloads for invoicing.",
                        "depends_on": ["orders_service"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-002"],
                        "module_globs": ["src/consumer/*.py"],
                    },
                    {
                        "id": "public_web",
                        "name": "Public Web UI",
                        "tier": "interface",
                        "purpose": "Browser UI forbidden from internal contracts.",
                        "depends_on": [],
                        "forbidden_deps": ["orders_service"],
                        "capabilities": ["CAP-003"],
                        "module_globs": ["src/public_web/*.py"],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "order_event.schema.json").write_text(
        json.dumps(
            {
                "title": "OrderEvent",
                "type": "object",
                "required": ["order_id", "amount_cents"],
                "additionalProperties": True,
                "properties": {
                    "order_id": {"type": "string"},
                    "amount_cents": {"type": "integer", "minimum": 0, "maximum": 1000000},
                    "currency": {"type": "string", "enum": ["USD", "EUR"]},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    # 1. Governed CONTRACT-001 with frontmatter, anti-contracts, and producer/consumer tests
    (root / "spec" / "contracts" / "CONTRACT-001-order-event.md").write_text(
        "---\n"
        "id: CONTRACT-001-order-event\n"
        "title: Orders-to-Billing Event Wire Contract\n"
        "version: 1.0.0\n"
        "status: active\n"
        "producer_node: orders_service\n"
        "consumer_nodes: [billing_consumer]\n"
        "producer_team: team-orders\n"
        "consumer_teams: [team-billing]\n"
        "schemas: [spec/schemas/order_event.schema.json]\n"
        "compatibility: backward_compatible\n"
        "producer_verification_tests: [tests/test_producer_contract.py::TestProdContract::test_emit]\n"
        "consumer_verification_tests: [tests/test_consumer_contract.py::TestConsContract::test_read]\n"
        "forbidden_consumers: [public_web, team-external-partner]\n"
        "anti_specs:\n"
        "  - Never assume event delivery order across partitions\n"
        "---\n\n"
        "## Behavioral Invariants\nAt-least-once delivery with idempotency key `order_id`.\n",
        encoding="utf-8",
    )
    # 2. Classic plain-Markdown CONTRACT-002 (zero frontmatter) shared across two CAP-* nodes
    (root / "spec" / "contracts" / "CONTRACT-002-legacy-plain.md").write_text(
        "# Legacy Shared Markdown Contract\n\nZero YAML frontmatter — must stay 100% valid.\n",
        encoding="utf-8",
    )

    for cid, owner, title, ctrs in (
        ("CAP-001", "orders_service", "Order Event Emission", ["spec/contracts/CONTRACT-001-order-event.md", "spec/contracts/CONTRACT-002-legacy-plain.md"]),
        ("CAP-002", "billing_consumer", "Billing Event Consumption", ["spec/contracts/CONTRACT-001-order-event.md", "spec/contracts/CONTRACT-002-legacy-plain.md"]),
        ("CAP-003", "public_web", "Public Landing Page", []),
    ):
        (root / "spec" / "capabilities" / f"{cid}.md").write_text(
            f"---\nid: {cid}\ntitle: {title}\nstatus: implemented\nowner_node: {owner}\ntier: domain\n"
            f"schemas: [spec/schemas/order_event.schema.json]\ndecisions: []\ncontracts: {json.dumps(ctrs)}\n"
            "source_issues: []\nsource_prs: []\n---\n\n"
            "## Purpose & Behavior\nHandles boundary.\n\n## Fail-Closed Invariants\nStrict.\n\n## Abstract Operator Affordances\nAPI.\n",
            encoding="utf-8",
        )
    assert compile_index(root)["ok"]


class TestGovernedCrossComponentContracts(unittest.TestCase):
    def test_governed_contract_lifecycle_option_a_gate_and_context_blast_radius(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            _write_multi_component_repo(root)
            _git_init_and_commit(root, "chore: baseline governed + plain contracts")

            # 1. Baseline validation passes (plain-Markdown CONTRACT-002 + governed CONTRACT-001)
            val = validate_spec(root)
            self.assertTrue(val["ok"], val["errors"])
            self.assertIn("CONTRACT-001-order-event", val["governed_contracts"])
            self.assertTrue(val["contract_blast_radius"]["spec/contracts/CONTRACT-002-legacy-plain.md"]["is_cross_node"])

            # 2. --context-for surfaces governed consumers, forbidden_consumers, contract anti_specs, and implicit cross-node blast radius
            ctx = query_spec_context(root, ["src/producer/api.py"])
            self.assertTrue(ctx["ok"], ctx["errors"])
            self.assertTrue(any("Never assume event delivery order" in a["anti_spec"] for a in ctx["anti_specs"]))
            self.assertTrue(any(item["id"] == "CONTRACT-002-legacy-plain" and item["is_cross_node"] for item in ctx["contract_blast_radius"]))

            # 3. Assurance brief exposes aggregate contract rigor without leaking contract details
            brief_res = export_assurance_brief(root, redaction_level="public")
            self.assertTrue(brief_res["ok"], brief_res["errors"])
            self.assertEqual(brief_res["brief"]["architecture"]["governed_contract_count"], 1)
            self.assertEqual(brief_res["brief"]["architecture"]["contracts_with_consumer_tests_pct"], 100.0)

            # 4. Additive schema change requires minor SemVer bump (passes once bumped 1.0.0 -> 1.1.0)
            schema_p = root / "spec" / "schemas" / "order_event.schema.json"
            schema_obj = json.loads(schema_p.read_text(encoding="utf-8"))
            schema_obj["properties"]["region"] = {"type": "string"}
            schema_p.write_text(json.dumps(schema_obj, indent=2), encoding="utf-8")
            cc_add_fail = check_contracts(root, base_ref="main")
            self.assertFalse(cc_add_fail["ok"])
            self.assertTrue(any("[SpecContractVersionBump]" in e for e in cc_add_fail["errors"]), cc_add_fail["errors"])

            ctr_p = root / "spec" / "contracts" / "CONTRACT-001-order-event.md"
            ctr_p.write_text(ctr_p.read_text(encoding="utf-8").replace("version: 1.0.0", "version: 1.1.0"), encoding="utf-8")
            cc_add_ok = check_contracts(root, base_ref="main")
            self.assertTrue(cc_add_ok["ok"], cc_add_ok["errors"])

            # 5. Breaking schema change (remove property `currency`) passes Option A ONLY with major bump + both tests + consumer_acks
            del schema_obj["properties"]["currency"]
            schema_p.write_text(json.dumps(schema_obj, indent=2), encoding="utf-8")
            ctr_p.write_text(
                ctr_p.read_text(encoding="utf-8").replace(
                    "version: 1.1.0\n",
                    "version: 2.0.0\n"
                    "consumer_acks:\n"
                    "  - consumer: billing_consumer\n"
                    "    version: 2.0.0\n"
                    "  - consumer: team-billing\n"
                    "    version: 2.0.0\n",
                ),
                encoding="utf-8",
            )
            (root / "tests" / "test_producer_contract.py").write_text(
                (root / "tests" / "test_producer_contract.py").read_text(encoding="utf-8") + "# updated for v2\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_consumer_contract.py").write_text(
                (root / "tests" / "test_consumer_contract.py").read_text(encoding="utf-8") + "# updated for v2\n",
                encoding="utf-8",
            )
            cc_break_ok = check_contracts(root, base_ref="main")
            self.assertTrue(cc_break_ok["ok"], cc_break_ok["errors"])
            self.assertEqual(cc_break_ok["impacted_contracts"][0]["classification"], "breaking")

    def test_contract_anti_contracts_and_breaking_gate_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            _write_multi_component_repo(root)
            _git_init_and_commit(root, "chore: baseline")

            # 1. Breaking change (remove `currency`) without major bump, tests, or consumer_acks fails closed on all Option A gates
            schema_p = root / "spec" / "schemas" / "order_event.schema.json"
            orig_schema = schema_p.read_text(encoding="utf-8")
            schema_obj = json.loads(orig_schema)
            del schema_obj["properties"]["currency"]
            schema_p.write_text(json.dumps(schema_obj, indent=2), encoding="utf-8")

            cc_fail = check_contracts(root, base_ref="main")
            self.assertFalse(cc_fail["ok"])
            self.assertTrue(any("major SemVer bump" in e for e in cc_fail["errors"]), cc_fail["errors"])
            self.assertTrue(any("producer_verification_tests" in e for e in cc_fail["errors"]), cc_fail["errors"])
            self.assertTrue(any("consumer_verification_tests" in e for e in cc_fail["errors"]), cc_fail["errors"])
            self.assertTrue(any("missing explicit consumer_acks" in e for e in cc_fail["errors"]), cc_fail["errors"])

            # SdidPlugin.on_check_diff enforces contract gate automatically
            plugin_viols = SdidPlugin().on_check_diff(
                root,
                load_config(root),
                staged=False,
                base_ref="main",
                resolved_base="main",
                diff_files=["spec/schemas/order_event.schema.json"],
                diff_entries=[("M", "spec/schemas/order_event.schema.json")],
            )
            self.assertTrue(any("[SpecContractBreakingChange]" in v for v in plugin_viols), plugin_viols)
            schema_p.write_text(orig_schema, encoding="utf-8")

            # 2. Behavioral section edit without version + test bump fails with [SpecContractBehaviorChange]
            ctr_p = root / "spec" / "contracts" / "CONTRACT-001-order-event.md"
            orig_ctr = ctr_p.read_text(encoding="utf-8")
            ctr_p.write_text(orig_ctr + "Now strictly FIFO ordering.\n", encoding="utf-8")
            cc_beh = check_contracts(root, base_ref="main")
            self.assertFalse(cc_beh["ok"])
            self.assertTrue(any("[SpecContractBehaviorChange]" in e for e in cc_beh["errors"]), cc_beh["errors"])
            ctr_p.write_text(orig_ctr, encoding="utf-8")

            # 3. Forbidden consumer referenced by CAP-003 (owned by public_web) fails closed with [SpecContractForbiddenConsumer]
            cap3_p = root / "spec" / "capabilities" / "CAP-003.md"
            orig_cap3 = cap3_p.read_text(encoding="utf-8")
            cap3_p.write_text(
                orig_cap3.replace("contracts: []", 'contracts: ["spec/contracts/CONTRACT-001-order-event.md"]'),
                encoding="utf-8",
            )
            val_forb = validate_spec(root)
            self.assertFalse(val_forb["ok"])
            self.assertTrue(any("[SpecContractForbiddenConsumer]" in e for e in val_forb["errors"]), val_forb["errors"])
            cap3_p.write_text(orig_cap3, encoding="utf-8")

    def test_cross_repo_contract_lock_export_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            _write_multi_component_repo(root)
            _git_init_and_commit(root, "chore: baseline")

            lock_path = root / "contracts.lock.json"
            exp = export_contract_lock(root, output_path=lock_path)
            self.assertTrue(exp["ok"], exp["errors"])
            self.assertTrue(lock_path.is_file())
            # Lockfile is IP-safe: zero internal producer source paths
            lock_txt = lock_path.read_text(encoding="utf-8")
            self.assertNotIn("src/producer/api.py", lock_txt)
            self.assertIn("CONTRACT-001-order-event", lock_txt)

            # Allowed consumer verifies cleanly via CLI --verify-contract-lock
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(
                    [
                        "--repo-root",
                        str(root),
                        "--verify-contract-lock",
                        str(lock_path),
                        "--consumer-id",
                        "billing_consumer",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())

            # Forbidden consumer fails closed with [SpecContractForbiddenConsumer]
            ver_forb = verify_contract_lock(root, lock_path, consumer_id="team-external-partner")
            self.assertFalse(ver_forb["ok"])
            self.assertTrue(any("[SpecContractForbiddenConsumer]" in e for e in ver_forb["errors"]), ver_forb["errors"])

            # Mutating local schema causes [SpecContractLockDrift]
            schema_p = root / "spec" / "schemas" / "order_event.schema.json"
            schema_p.write_text(schema_p.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            ver_drift = verify_contract_lock(root, lock_path, consumer_id="billing_consumer")
            self.assertFalse(ver_drift["ok"])
            self.assertTrue(any("[SpecContractLockDrift]" in e for e in ver_drift["errors"]), ver_drift["errors"])

            # Forged lockfile with path traversal, empty contracts, or non-list forbidden_consumers fails closed (B2)
            forged_path = root / "forged.lock.json"
            forged_path.write_text(
                json.dumps({"schema_version": "1.0", "contracts": []}),
                encoding="utf-8",
            )
            self.assertFalse(verify_contract_lock(root, forged_path)["ok"])

            forged_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "contracts": [
                            {
                                "id": "../../../etc/passwd",
                                "version": "1.0.0",
                                "contract_sha256": "a" * 64,
                                "forbidden_consumers": "team-bad",
                                "schemas": [{"name": "/etc/passwd", "sha256": "a" * 64}],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            ver_trav = verify_contract_lock(root, forged_path, consumer_id="team-bad")
            self.assertFalse(ver_trav["ok"])
            self.assertTrue(any("[SpecContractLock]" in e for e in ver_trav["errors"]), ver_trav["errors"])

    def test_schema_diff_combinators_exclusive_bounds_and_deleted_contract_fail_closed(self) -> None:
        from sdid._spec_contracts import classify_schema_diff

        # exclusiveMinimum / $defs / anyOf breaking changes (H2)
        d_excl = classify_schema_diff(
            {"type": "number", "minimum": 0, "maximum": 10},
            {"type": "number", "exclusiveMinimum": 0, "maximum": 10},
        )
        self.assertEqual(d_excl["classification"], "breaking")

        d_defs = classify_schema_diff(
            {"$defs": {"Item": {"type": "object", "properties": {"a": {"type": "integer"}}}}},
            {"$defs": {"Item": {"type": "object", "properties": {}}}},
        )
        self.assertEqual(d_defs["classification"], "breaking")

        d_any = classify_schema_diff(
            {"anyOf": [{"type": "integer"}, {"type": "null"}]},
            {"anyOf": [{"type": "integer"}]},
        )
        self.assertEqual(d_any["classification"], "breaking")

        # Deleting a governed contract fails closed with [SpecContractBreakingChange] (H3)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            _write_multi_component_repo(root)
            _git_init_and_commit(root, "chore: baseline")
            (root / "spec" / "contracts" / "CONTRACT-001-order-event.md").unlink()
            for cap_id in ("CAP-001", "CAP-002"):
                cp = root / "spec" / "capabilities" / f"{cap_id}.md"
                cp.write_text(
                    cp.read_text(encoding="utf-8").replace('"spec/contracts/CONTRACT-001-order-event.md", ', ""),
                    encoding="utf-8",
                )
            cc_del = check_contracts(root, base_ref="main")
            self.assertFalse(cc_del["ok"])
            self.assertTrue(any("deleted" in e for e in cc_del["errors"]), cc_del["errors"])


if __name__ == "__main__":
    unittest.main()
