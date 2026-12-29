"""Tests for Issue #105: pure YAML-only declarative state machine specs, runtime engine, conformance & SHA-256 lock."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid.cli import main as sdid_cli_main
from sdid.machines import (
    AfterInvariantError,
    BeforeCheckError,
    DeclarativeStateMachine,
    InvalidTransitionError,
    SpecMachineError,
    load_fsm_spec,
    parse_safe_yaml,
    validate_fsm_spec,
    verify_fsm_spec_conformance,
)
from sdid.spec import compile_index, main as spec_main, validate_spec


SAMPLE_ORDER_FSM_YAML = """\
id: FSM-ORDER-LIFECYCLE
version: "1.0.0"
description: "Deterministic order processing lifecycle state machine."
initial_state: DRAFT
states:
  DRAFT:
    terminal: false
    description: "Initial unsubmitted order."
    derived_flags:
      editable: true
      billable: false
      active: false
  SUBMITTED:
    terminal: false
    derived_flags:
      editable: false
      billable: true
      active: true
  COMPLETED:
    terminal: true
    derived_flags:
      editable: false
      billable: true
      active: false
  CANCELLED:
    terminal: true
    derived_flags:
      editable: false
      billable: false
      active: false
events:
  - SUBMIT
  - COMPLETE
  - CANCEL
  - EMERGENCY_ABORT
transitions:
  - from: DRAFT
    event: SUBMIT
    to: SUBMITTED
    priority: 10
    description: "Submit a validated order."
    before_checks:
      actor_role_in: [customer, operator]
      fields_non_empty: [order_id]
      fields_equal:
        verified: true
      fields_in:
        currency: [USD, EUR]
      numeric_bounds:
        total_cents: {min: 100, max: 1000000}
        discount_pct: {exclusive_min: 0.0, exclusive_max: 50.0}
      named_guards: [has_inventory]
    after_checks:
      fields_non_null: [submitted_at]
      fields_null: [cancelled_reason]
      fields_equal:
        verified: true
      fields_in:
        currency: [USD, EUR]
      derived_flags_match: true
      named_invariants: [audit_trail_present]
  - from: SUBMITTED
    event: COMPLETE
    to: COMPLETED
    before_checks:
      actor_role_in: [operator]
      fields_non_empty: [receipt_id]
    after_checks:
      fields_non_null: [receipt_id]
      derived_flags_match: true
  - from: [DRAFT, SUBMITTED]
    event: CANCEL
    to: CANCELLED
    priority: 5
    before_checks:
      actor_role_in: [customer, operator, supervisor]
      fields_non_empty: [cancelled_reason]
    after_checks:
      fields_non_null: [cancelled_reason]
  - from: "*"
    event: EMERGENCY_ABORT
    to: CANCELLED
    priority: 100
    before_checks:
      actor_role_in: [supervisor]
    after_checks:
      fields_non_null: [cancelled_reason]
invariants:
  - when_state: SUBMITTED
    fields_non_null: [order_id, submitted_at]
    derived_flags_match: true
  - when_state: "*"
    fields_non_null: [tenant_id]
cross_repo_contract:
  owner: platform-core
  consumers: [billing-service, fulfillment-worker]
  air_gap_safe: true
"""


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_cli(fn, argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(argv)
    return rc, buf.getvalue()


def _create_minimal_spec_repo(root: Path, *, repo_role: str | None = None) -> None:
    _write(
        root / ".agents" / "sdid.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "fsm-fixture",
                "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
            },
            indent=2,
        )
        + "\n",
    )
    graph: dict = {
        "schema_version": "1.0",
        "nodes": [
            {
                "id": "core",
                "name": "Core",
                "tier": "core",
                "purpose": "Core module.",
                "depends_on": [],
                "forbidden_deps": [],
                "capabilities": ["CAP-001"],
                "module_globs": ["src/core.py"],
            }
        ],
    }
    if repo_role == "abstract":
        graph.update(
            {
                "repo_role": "abstract",
                "component_id": "order-fsm-base",
                "base_repo": "org/order-fsm-base",
                "package_name": "order-fsm-base",
                "package_version": "1.0.0",
                "spec_version": "1.0.0",
            }
        )
    elif repo_role == "concrete":
        graph["repo_role"] = "concrete"
    _write(root / "spec" / "architecture" / "system_graph.json", json.dumps(graph, indent=2) + "\n")
    _write(
        root / "spec" / "schemas" / "order.schema.json",
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "Order",
                "type": "object",
                "properties": {"id": {"type": "string"}},
            },
            indent=2,
        )
        + "\n",
    )
    _write(root / "src" / "core.py", "def handle(x: int) -> int:\n    return x\n")
    _write(
        root / "tests" / "test_core.py",
        "import unittest\n\nclass TestCore(unittest.TestCase):\n"
        "    def test_ok(self):\n        self.assertEqual(1, 1)\n"
        "    def test_neg(self):\n        self.assertNotEqual(1, 2)\n",
    )
    _write(
        root / "spec" / "capabilities" / "CAP-001.md",
        "---\n"
        "id: CAP-001\n"
        'title: "Order Engine"\n'
        "status: accepted\n"
        "owner_node: core\n"
        "tier: core\n"
        "schemas: [spec/schemas/order.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: []\n"
        "source_prs: []\n"
        "verification_tests: [tests/test_core.py::TestCore::test_ok]\n"
        "---\n\n"
        "## Purpose & Behavior\n"
        "Core order engine.\n\n"
        "## Fail-Closed Invariants\n"
        "- Atomic state transitions.\n\n"
        "## Abstract Operator Affordances\n"
        "- Transition API.\n",
    )
    _write(
        root / "spec" / "decisions" / "DEC-001.md",
        "---\n"
        "id: DEC-001\n"
        'title: "Declarative Transitions"\n'
        "status: accepted\n"
        "evidence_refs: [test:tests/test_core.py]\n"
        'reopen_triggers: ["State count exceeds 50"]\n'
        'anti_specs: ["Never mutate state on rejected transitions"]\n'
        "capabilities: [CAP-001]\n"
        "source_issues: []\n"
        "source_prs: []\n"
        "verification_tests: [tests/test_core.py::TestCore::test_ok]\n"
        "negative_verification_tests: [tests/test_core.py::TestCore::test_neg]\n"
        "---\n\n"
        "## Context & Evidence\n"
        "Declarative FSM.\n\n"
        "## Decision\n"
        "Use pure YAML FSM spec.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n"
        "- Never mutate state on rejected transitions.\n\n"
        "## Reopen Triggers\n"
        "- State count exceeds 50.\n",
    )


class TestDeclarativeStateMachines(unittest.TestCase):
    def test_safe_yaml_parser_rejects_tags_dupes_tabs_and_non_finite_floats(self) -> None:
        for bad_yaml in (
            "id: !!python/object/apply:os.system ['echo pwn']\n",
            "id: !custom_tag foo\n",
            "a: &anchor 1\nb: *anchor\n",
            "id: A\n\tversion: '1.0'\n",
            "id: A\nid: B\n",
            "bounds: {min: 1, min: 2}\n",
            "val: .nan\n",
            "val: .inf\n",
        ):
            with self.assertRaises(SpecMachineError, msg=f"Should reject unsafe YAML: {bad_yaml!r}"):
                parse_safe_yaml(bad_yaml, source="bad.fsm.yaml")

    def test_schema_validation_rejects_unknown_keys_nondeterminism_and_terminal_exits(self) -> None:
        base = parse_safe_yaml(SAMPLE_ORDER_FSM_YAML, source="order.fsm.yaml")
        spec = validate_fsm_spec(base, source="order.fsm.yaml")
        self.assertEqual(spec.id, "FSM-ORDER-LIFECYCLE")
        self.assertEqual(len(spec.spec_sha256), 64)

        # Unknown top-level key
        bad_unknown = dict(base, extra_field=True)
        with self.assertRaises(SpecMachineError):
            validate_fsm_spec(bad_unknown)

        # Fewer than 2 states
        bad_states = dict(base, states={"DRAFT": {"terminal": False}})
        with self.assertRaises(SpecMachineError):
            validate_fsm_spec(bad_states)

        # Nondeterministic duplicate (from_state, event) with same priority
        dup_tr = list(base["transitions"]) + [
            {"from": "DRAFT", "event": "SUBMIT", "to": "CANCELLED", "priority": 10}
        ]
        with self.assertRaises(SpecMachineError):
            validate_fsm_spec(dict(base, transitions=dup_tr))

        # Transition out of terminal state without allow_from_terminal: true
        term_exit = list(base["transitions"]) + [
            {"from": "COMPLETED", "event": "CANCEL", "to": "CANCELLED"}
        ]
        with self.assertRaises(SpecMachineError):
            validate_fsm_spec(dict(base, transitions=term_exit))

        # Transition out of terminal state WITH allow_from_terminal: true succeeds
        term_exit_ok = list(base["transitions"]) + [
            {"from": "COMPLETED", "event": "CANCEL", "to": "CANCELLED", "allow_from_terminal": True}
        ]
        spec_ok = validate_fsm_spec(dict(base, transitions=term_exit_ok))
        self.assertIn(("COMPLETED", "CANCEL"), spec_ok.transition_table)

        # Boolean rejected in numeric_bounds
        bad_bounds = parse_safe_yaml(SAMPLE_ORDER_FSM_YAML, source="order.fsm.yaml")
        bad_bounds["transitions"][0]["before_checks"]["numeric_bounds"]["total_cents"]["min"] = True
        with self.assertRaises(SpecMachineError):
            validate_fsm_spec(bad_bounds)

        # P2-1: Unreachable dead state from initial_state fails closed
        bad_unreach = parse_safe_yaml(SAMPLE_ORDER_FSM_YAML, source="order.fsm.yaml")
        bad_unreach["states"]["ORPHAN_DEAD"] = {"terminal": True}
        with self.assertRaises(SpecMachineError) as cm_unreach:
            validate_fsm_spec(bad_unreach)
        self.assertIn("unreachable", str(cm_unreach.exception))

    def test_runtime_engine_before_after_checks_and_atomic_rollback(self) -> None:
        spec = validate_fsm_spec(parse_safe_yaml(SAMPLE_ORDER_FSM_YAML, source="order.fsm.yaml"))
        sm = DeclarativeStateMachine(
            spec,
            initial_context={"tenant_id": "t-1"},
            guards={"has_inventory": lambda ctx: bool(ctx.get("in_stock"))},
            invariants={"audit_trail_present": lambda state, ctx: bool(ctx.get("audit_id"))},
            max_history=2,
        )
        self.assertEqual(sm.state, "DRAFT")
        self.assertFalse(sm.is_terminal)
        self.assertTrue(sm.derived_flag("editable"))
        self.assertEqual(sm.transition_seq, 0)

        # 1. Undeclared transition -> InvalidTransitionError + zero mutation
        with self.assertRaises(InvalidTransitionError):
            sm.transition("COMPLETE", actor_role="operator")
        self.assertEqual(sm.state, "DRAFT")
        self.assertEqual(sm.transition_seq, 0)

        # 2. Failed before_checks (wrong role, bool in numeric_bounds, unbound/failing guard) -> BeforeCheckError + zero mutation
        with self.assertRaises(BeforeCheckError) as cm_role:
            sm.transition(
                "SUBMIT",
                actor_role="guest",
                updates={
                    "order_id": "ORD-1",
                    "verified": True,
                    "currency": "USD",
                    "total_cents": True,  # bool rejected in numeric_bounds!
                    "discount_pct": 10.0,
                    "in_stock": False,
                },
            )
        self.assertIn("actor_role_in", str(cm_role.exception))
        self.assertIn("numeric_bounds", str(cm_role.exception))
        self.assertIn("has_inventory", str(cm_role.exception))
        self.assertEqual(sm.state, "DRAFT")
        self.assertEqual(sm.context, {"tenant_id": "t-1"})
        self.assertEqual(sm.transition_seq, 0)

        # 3. Unbound named_guard fails closed
        sm_unbound = DeclarativeStateMachine(spec, initial_context={"tenant_id": "t-1"})
        with self.assertRaises(BeforeCheckError) as cm_unb:
            sm_unbound.transition(
                "SUBMIT",
                actor_role="customer",
                updates={
                    "order_id": "ORD-1",
                    "verified": True,
                    "currency": "USD",
                    "total_cents": 500,
                    "discount_pct": 5.0,
                },
            )
        self.assertIn("unbound", str(cm_unb.exception))

        # 4. Atomic rollback on AfterInvariantError (missing submitted_at / failing named invariant / contradictory derived flag)
        with self.assertRaises(AfterInvariantError) as cm_after:
            sm.transition(
                "SUBMIT",
                actor_role="customer",
                updates={
                    "order_id": "ORD-1",
                    "verified": True,
                    "currency": "USD",
                    "total_cents": 500,
                    "discount_pct": 5.0,
                    "in_stock": True,
                    "editable": True,  # contradicts SUBMITTED.derived_flags.editable == False!
                },
            )
        self.assertIn("submitted_at", str(cm_after.exception))
        self.assertIn("derived_flags_match", str(cm_after.exception))
        self.assertIn("audit_trail_present", str(cm_after.exception))
        # Verify complete atomic rollback!
        self.assertEqual(sm.state, "DRAFT")
        self.assertEqual(sm.context, {"tenant_id": "t-1"})
        self.assertEqual(sm.transition_seq, 0)
        self.assertEqual(sm.history, ())

        # 5. Legal SUBMIT commits atomically and updates derived_flags + history
        rec1 = sm.transition(
            "SUBMIT",
            actor_roles=["viewer", "customer"],
            updates={
                "order_id": "ORD-1",
                "verified": True,
                "currency": "USD",
                "total_cents": 500,
                "discount_pct": 10.0,
                "in_stock": True,
                "submitted_at": "2026-03-01T10:00:00Z",
                "audit_id": "AUD-1",
            },
            reason="customer checkout",
        )
        self.assertEqual(rec1.seq, 1)
        self.assertEqual(sm.state, "SUBMITTED")
        self.assertFalse(sm.derived_flag("editable"))
        self.assertTrue(sm.derived_flag("billable"))

        # 6. Universal preemption EMERGENCY_ABORT from SUBMITTED lands in terminal CANCELLED
        rec2 = sm.transition(
            "EMERGENCY_ABORT",
            actor_role="supervisor",
            updates={"cancelled_reason": "fraud alert"},
            reason="risk stop",
        )
        self.assertEqual(rec2.seq, 2)
        self.assertEqual(sm.state, "CANCELLED")
        self.assertTrue(sm.is_terminal)
        self.assertEqual(len(sm.history), 2)

    def test_named_guards_and_invariants_receive_readonly_context_copy(self) -> None:
        """P2-2: guards & invariants cannot mutate committed machine context (MappingProxyType + deepcopy)."""
        spec = validate_fsm_spec(parse_safe_yaml(SAMPLE_ORDER_FSM_YAML, source="order.fsm.yaml"))

        def mutating_top_guard(ctx) -> bool:
            ctx["injected"] = True  # must raise TypeError on MappingProxyType
            return True

        sm1 = DeclarativeStateMachine(
            spec,
            initial_context={"tenant_id": "t-1", "tags": ["orig"]},
            guards={"has_inventory": mutating_top_guard},
            invariants={"audit_trail_present": lambda st, ctx: True},
        )
        with self.assertRaises(BeforeCheckError) as cm_g:
            sm1.transition(
                "SUBMIT",
                actor_role="customer",
                updates={
                    "order_id": "ORD-1",
                    "verified": True,
                    "currency": "USD",
                    "total_cents": 500,
                    "discount_pct": 10.0,
                    "submitted_at": "2026-03-01T10:00:00Z",
                },
            )
        self.assertIn("TypeError", str(cm_g.exception))
        self.assertNotIn("injected", sm1.context)

        def mutating_nested_guard(ctx) -> bool:
            ctx["tags"].append("mutated_in_guard")
            return True

        def mutating_nested_inv(state, ctx) -> bool:
            ctx["tags"].append("mutated_in_inv")
            return True

        sm2 = DeclarativeStateMachine(
            spec,
            initial_context={"tenant_id": "t-1", "tags": ["orig"]},
            guards={"has_inventory": mutating_nested_guard},
            invariants={"audit_trail_present": mutating_nested_inv},
        )
        sm2.transition(
            "SUBMIT",
            actor_role="customer",
            updates={
                "order_id": "ORD-1",
                "verified": True,
                "currency": "USD",
                "total_cents": 500,
                "discount_pct": 10.0,
                "submitted_at": "2026-03-01T10:00:00Z",
            },
        )
        self.assertEqual(sm2.context["tags"], ["orig"])

    def test_exhaustive_conformance_helper(self) -> None:
        spec = validate_fsm_spec(parse_safe_yaml(SAMPLE_ORDER_FSM_YAML, source="order.fsm.yaml"))

        def factory(state: str, init_ctx=None) -> DeclarativeStateMachine:
            base_ctx = {"tenant_id": "t-1"}
            if init_ctx:
                base_ctx.update(init_ctx)
            return DeclarativeStateMachine(
                spec,
                initial_state=state,
                initial_context=base_ctx,
                guards={"has_inventory": lambda ctx: bool(ctx.get("in_stock"))},
                invariants={"audit_trail_present": lambda st, ctx: bool(ctx.get("audit_id"))},
            )

        legal_cases = [
            {
                "from_state": "DRAFT",
                "event": "SUBMIT",
                "actor_role": "customer",
                "updates": {
                    "order_id": "ORD-1",
                    "verified": True,
                    "currency": "USD",
                    "total_cents": 250,
                    "discount_pct": 10.0,
                    "in_stock": True,
                    "submitted_at": "2026-03-01T10:00:00Z",
                    "audit_id": "AUD-1",
                },
            },
            {
                "from_state": "SUBMITTED",
                "event": "COMPLETE",
                "actor_role": "operator",
                "initial_context": {"order_id": "ORD-1", "submitted_at": "2026-03-01T10:00:00Z"},
                "updates": {"receipt_id": "REC-1"},
            },
            {
                "from_state": "DRAFT",
                "event": "CANCEL",
                "actor_role": "customer",
                "updates": {"cancelled_reason": "changed mind"},
            },
            {
                "from_state": "SUBMITTED",
                "event": "CANCEL",
                "actor_role": "operator",
                "updates": {"cancelled_reason": "out of stock"},
            },
            {
                "from_state": "DRAFT",
                "event": "EMERGENCY_ABORT",
                "actor_role": "supervisor",
                "updates": {"cancelled_reason": "abort"},
            },
            {
                "from_state": "SUBMITTED",
                "event": "EMERGENCY_ABORT",
                "actor_role": "supervisor",
                "updates": {"cancelled_reason": "abort"},
            },
        ]
        before_neg = [
            {
                "from_state": "DRAFT",
                "event": "SUBMIT",
                "actor_role": "customer",
                "updates": {
                    "order_id": "ORD-1",
                    "verified": 1,  # int 1 must NOT match bool True!
                    "currency": "USD",
                    "total_cents": 250,
                    "discount_pct": 10.0,
                    "in_stock": True,
                },
                "expected_error_substring": "fields_equal",
            }
        ]
        after_neg = [
            {
                "from_state": "DRAFT",
                "event": "SUBMIT",
                "actor_role": "customer",
                "updates": {
                    "order_id": "ORD-1",
                    "verified": True,
                    "currency": "USD",
                    "total_cents": 250,
                    "discount_pct": 10.0,
                    "in_stock": True,
                    "submitted_at": None,
                    "audit_id": "AUD-1",
                },
                "expected_error_substring": "submitted_at",
            }
        ]
        report = verify_fsm_spec_conformance(
            spec,
            factory=factory,
            legal_cases=legal_cases,
            before_negative_cases=before_neg,
            after_negative_cases=after_neg,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["legal_edges_verified"], 6)
        # 4 states * 4 events = 16 total pairs -> 16 - 6 = 10 undeclared pairs automatically verified!
        self.assertEqual(report["undeclared_pairs_rejected"], 10)

        # Missing a legal edge must fail conformance
        with self.assertRaises(AssertionError):
            verify_fsm_spec_conformance(spec, factory=factory, legal_cases=legal_cases[:-1])

    def test_spec_compiler_byte_identity_cli_and_cross_repo_sha256_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # 1. Classic repo without spec/machines/ has no 'machines' key in spec_graph.json
            classic = td / "classic"
            _create_minimal_spec_repo(classic)
            self.assertTrue(compile_index(classic)["ok"])
            graph_doc = json.loads((classic / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            self.assertNotIn("machines", graph_doc)
            self.assertNotIn("Declarative State Machines", (classic / "spec" / "SPEC_INDEX.md").read_text(encoding="utf-8"))

            # 2. Abstract base repo WITH spec/machines/order.fsm.yaml exports machines SHA-256 in base_spec.lock.json
            base_repo = td / "base_repo"
            _create_minimal_spec_repo(base_repo, repo_role="abstract")
            fsm_path = base_repo / "spec" / "machines" / "order.fsm.yaml"
            _write(fsm_path, SAMPLE_ORDER_FSM_YAML)
            fsm_spec = load_fsm_spec(fsm_path)

            val_base = validate_spec(base_repo)
            self.assertTrue(val_base["ok"], val_base["errors"])
            self.assertIn("FSM-ORDER-LIFECYCLE", val_base["machines"])
            self.assertTrue(compile_index(base_repo)["ok"])
            base_graph = json.loads((base_repo / "spec" / "spec_graph.json").read_text(encoding="utf-8"))
            self.assertEqual(len(base_graph["machines"]), 1)
            self.assertEqual(base_graph["machines"][0]["sha256"], fsm_spec.spec_sha256)

            # CLI: `sdid machines --check --json` and `sdid spec --check-machines --json`
            rc_m, out_m = _run_cli(sdid_cli_main, ["machines", "--repo-root", str(base_repo), "--check", "--json"])
            self.assertEqual(rc_m, 0, out_m)
            self.assertEqual(json.loads(out_m)["count"], 1)

            rc_sm, out_sm = _run_cli(spec_main, ["--repo-root", str(base_repo), "--check-machines", "--json"])
            self.assertEqual(rc_sm, 0, out_sm)
            self.assertTrue(json.loads(out_sm)["ok"])

            # Export lockfile via `--lock-base` alias
            subprocess.run(["git", "-C", str(base_repo), "init", "-q", "-b", "main"], check=True)
            subprocess.run(["git", "-C", str(base_repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(base_repo), "config", "user.name", "T"], check=True)
            subprocess.run(["git", "-C", str(base_repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(base_repo), "commit", "-q", "-m", "chore: base"], check=True)

            rc_lock, out_lock = _run_cli(
                spec_main,
                ["--repo-root", str(base_repo), "--lock-base", "--json"],
            )
            self.assertEqual(rc_lock, 0, out_lock)
            lock_payload = json.loads(out_lock)["export_base_spec"]
            self.assertIn("machines", lock_payload)
            self.assertEqual(
                lock_payload["machines"]["FSM-ORDER-LIFECYCLE"],
                {
                    "path": "spec/machines/order.fsm.yaml",
                    "version": "1.0.0",
                    "sha256": fsm_spec.spec_sha256,
                },
            )

            # 3. Concrete consumer repo with matching machine SHA-256 passes; tampered machine fails with [SpecMachineLockMismatch]
            consumer = td / "consumer"
            _create_minimal_spec_repo(consumer, repo_role="concrete")
            _write(consumer / "spec" / "machines" / "order.fsm.yaml", SAMPLE_ORDER_FSM_YAML)
            _write(
                consumer / "spec" / "locks" / "order_base.lock.json",
                json.dumps(lock_payload, indent=2) + "\n",
            )
            _write(
                consumer / "spec" / "specializations" / "order_base.md",
                "---\n"
                "id: SPEC-ORDER-001\n"
                "base_component: order-fsm-base\n"
                "base_repo: org/order-fsm-base\n"
                "pinned_lock: spec/locks/order_base.lock.json\n"
                'pinned_package_version: "1.0.0"\n'
                "slot_bindings: []\n"
                "conformance_tests: [tests/test_core.py::TestCore::test_ok]\n"
                "machine_locks:\n"
                "  - id: FSM-ORDER-LIFECYCLE\n"
                f'    sha256: "{fsm_spec.spec_sha256}"\n'
                "---\n\n"
                "## Specialization\n"
                "Pins order FSM.\n",
            )

            rc_c_ok, out_c_ok = _run_cli(
                spec_main, ["--repo-root", str(consumer), "--check-specialization", "--json"]
            )
            self.assertEqual(rc_c_ok, 0, out_c_ok)

            # Mutate local machine YAML -> SHA-256 drift fails closed with [SpecMachineLockMismatch]
            _write(
                consumer / "spec" / "machines" / "order.fsm.yaml",
                SAMPLE_ORDER_FSM_YAML + "# tampered comment\n",
            )
            rc_c_bad, out_c_bad = _run_cli(
                spec_main, ["--repo-root", str(consumer), "--check-specialization", "--json"]
            )
            self.assertEqual(rc_c_bad, 1, out_c_bad)
            c_errs = json.loads(out_c_bad)["check_specialization"]["errors"]
            self.assertTrue(any("[SpecMachineLockMismatch]" in e for e in c_errs), c_errs)

            # `sdid machines --check` on consumer ALSO catches the lock mismatch
            rc_mc_bad, out_mc_bad = _run_cli(
                sdid_cli_main, ["machines", "--repo-root", str(consumer), "--check", "--json"]
            )
            self.assertEqual(rc_mc_bad, 1, out_mc_bad)
            self.assertTrue(any("[SpecMachineLockMismatch]" in e for e in json.loads(out_mc_bad)["errors"]))

            # Invalid YAML tag inside spec/machines/ fails validate_spec with [SpecMachineInvalid]
            _write(
                consumer / "spec" / "machines" / "evil.fsm.yaml",
                "id: !!python/object/apply:os.system ['id']\n",
            )
            val_evil = validate_spec(consumer)
            self.assertFalse(val_evil["ok"])
            self.assertTrue(any("[SpecMachineInvalid]" in e for e in val_evil["errors"]), val_evil["errors"])

            # P1-1a: Deleting locked local machine fails closed on BOTH --check-specialization AND `sdid machines --check`
            (consumer / "spec" / "machines" / "evil.fsm.yaml").unlink()
            (consumer / "spec" / "machines" / "order.fsm.yaml").unlink()
            rc_del_spec, out_del_spec = _run_cli(
                spec_main, ["--repo-root", str(consumer), "--check-specialization", "--json"]
            )
            self.assertEqual(rc_del_spec, 1, out_del_spec)
            del_errs = json.loads(out_del_spec)["check_specialization"]["errors"]
            self.assertTrue(
                any("[SpecMachineLockMismatch]" in e and "missing from spec/machines/" in e for e in del_errs),
                del_errs,
            )
            rc_del_m, out_del_m = _run_cli(
                sdid_cli_main, ["machines", "--repo-root", str(consumer), "--check", "--json"]
            )
            self.assertEqual(rc_del_m, 1, out_del_m)
            self.assertTrue(
                any("[SpecMachineLockMismatch]" in e and "missing from spec/machines/" in e for e in json.loads(out_del_m)["errors"])
            )

            # P1-1b: Missing pinned_lock or bad machine_locks in specialization manifest fails `sdid machines --check`
            (consumer / "spec" / "locks" / "order_base.lock.json").unlink()
            rc_miss_lock, out_miss_lock = _run_cli(
                sdid_cli_main, ["machines", "--repo-root", str(consumer), "--check", "--json"]
            )
            self.assertEqual(rc_miss_lock, 1, out_miss_lock)
            self.assertTrue(
                any("[SpecMachineLockMismatch]" in e and "pinned_lock does not exist" in e for e in json.loads(out_miss_lock)["errors"])
            )

            # P1-1c: Standalone consumer with spec/base_spec.lock.json fails closed when spec/machines/ is absent OR lock JSON is corrupted
            standalone_consumer = td / "standalone_consumer"
            _create_minimal_spec_repo(standalone_consumer, repo_role="concrete")
            _write(
                standalone_consumer / "spec" / "base_spec.lock.json",
                json.dumps(lock_payload, indent=2) + "\n",
            )
            # spec/machines/ does NOT exist at all -> must fail closed because base_spec.lock.json pins FSM-ORDER-LIFECYCLE
            val_no_dir = validate_spec(standalone_consumer)
            self.assertFalse(val_no_dir["ok"])
            self.assertTrue(
                any("[SpecMachineLockMismatch]" in e and "missing from spec/machines/" in e for e in val_no_dir["errors"]),
                val_no_dir["errors"],
            )
            # Corrupted spec/base_spec.lock.json -> must fail closed (never swallowed!)
            _write(standalone_consumer / "spec" / "base_spec.lock.json", "{corrupt json\n")
            val_corrupt = validate_spec(standalone_consumer)
            self.assertFalse(val_corrupt["ok"])
            self.assertTrue(
                any("[SpecMachineLockMismatch]" in e for e in val_corrupt["errors"]),
                val_corrupt["errors"],
            )


if __name__ == "__main__":
    unittest.main()
