"""Tests for rwalsh849/rule0-sdid#112 (SI threshold_refs & --check-si-units) and #111 (--check-product)."""

from __future__ import annotations

import contextlib
import io
import json
import math
from pathlib import Path
import tempfile
import unittest

from sdid.cli import main as sdid_cli_main
from sdid.machines import (
    BeforeCheckError,
    DeclarativeStateMachine,
    SpecMachineError,
    parse_safe_yaml,
    validate_fsm_spec,
)


THERMAL_SI_FSM_YAML = """\
id: FSM-THERMAL-GUARD
version: "1.0.0"
description: >-
  Symbolic SI threshold-parameterized thermal supervision FSM verifying
  monotonic thermal boundaries without hardcoded board numbers.
initial_state: NOMINAL
threshold_refs:
  soc_temp_stage1_c:
    unit: degC
    source: ThermalEnvelope.soc_temp_stage1_c
    direction: upper_bound
    epsilon: 0.1
  soc_temp_stage2_c:
    unit: degC
    source: ThermalEnvelope.soc_temp_stage2_c
    direction: upper_bound
    epsilon: 0.1
  soc_temp_stage3_c:
    unit: degC
    source: ThermalEnvelope.soc_temp_stage3_c
    direction: upper_bound
    epsilon: 0.1
  min_agl_m:
    unit: m
    source: FlightEnvelope.min_agl_m
    direction: lower_bound
  battery_rtb_pct:
    unit: pct
    source: PowerEnvelope.battery_rtb_pct
    direction: lower_bound
  rf_loss_timeout_s:
    unit: s
    source: CommsEnvelope.rf_loss_timeout_s
    direction: upper_bound
ordered_boundaries:
  - [soc_temp_stage1_c, soc_temp_stage2_c, soc_temp_stage3_c]
states:
  NOMINAL:
    terminal: false
    derived_flags:
      throttled: false
      rtb_active: false
  THROTTLED:
    terminal: false
    derived_flags:
      throttled: true
      rtb_active: false
  THERMAL_RTB:
    terminal: false
    derived_flags:
      throttled: true
      rtb_active: true
  EMERGENCY_LAND:
    terminal: true
    derived_flags:
      throttled: true
      rtb_active: false
events:
  - enter_stage1
  - recover_nominal
  - enter_stage2
  - enter_stage3
transitions:
  - from: NOMINAL
    event: enter_stage1
    to: THROTTLED
    priority: 10
    before_checks:
      threshold_refs: [soc_temp_stage1_c]
      threshold_guards:
        soc_temp_c:
          gte: soc_temp_stage1_c
          lt: soc_temp_stage2_c
  - from: THROTTLED
    event: recover_nominal
    to: NOMINAL
    priority: 10
    before_checks:
      threshold_guards:
        soc_temp_c:
          lt: soc_temp_stage1_c
  - from: [NOMINAL, THROTTLED]
    event: enter_stage2
    to: THERMAL_RTB
    priority: 20
    before_checks:
      threshold_refs: [soc_temp_stage2_c]
      threshold_guards:
        soc_temp_c:
          gte: soc_temp_stage2_c
          lt: soc_temp_stage3_c
  - from: [NOMINAL, THROTTLED, THERMAL_RTB]
    event: enter_stage3
    to: EMERGENCY_LAND
    priority: 30
    before_checks:
      threshold_refs: [soc_temp_stage3_c]
      threshold_guards:
        soc_temp_c:
          gte: soc_temp_stage3_c
"""

SUPERVISOR_FSM_YAML = """\
id: FSM-SUPERVISOR
version: "1.0.0"
description: "Minimal safety supervisor FSM for product verification tests."
initial_state: IDLE
states:
  IDLE:
    terminal: false
  ACTIVE:
    terminal: false
  FAULTED:
    terminal: false
events:
  - start
  - stop
  - fault
  - reset
transitions:
  - from: IDLE
    event: start
    to: ACTIVE
  - from: ACTIVE
    event: stop
    to: IDLE
  - from: [IDLE, ACTIVE]
    event: fault
    to: FAULTED
  - from: FAULTED
    event: reset
    to: IDLE
"""

ACTUATOR_FSM_YAML = """\
id: FSM-ACTUATOR
version: "1.0.0"
description: "Minimal actuator FSM coupled to supervisor."
initial_state: DISARMED
states:
  DISARMED:
    terminal: false
  ENGAGED:
    terminal: false
events:
  - engage
  - disengage
transitions:
  - from: DISARMED
    event: engage
    to: ENGAGED
  - from: ENGAGED
    event: disengage
    to: DISARMED
"""


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_machines_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = sdid_cli_main(["machines", *argv])
    return rc, buf.getvalue()


def _create_minimal_repo(root: Path) -> None:
    _write(
        root / ".agents" / "sdid.json",
        json.dumps({"schema_version": "1.0", "repo_name": "machines-test"}, indent=2) + "\n",
    )


class TestMachineThresholdRefsAndSIUnits(unittest.TestCase):
    def test_valid_si_threshold_refs_ordered_boundaries_runtime_and_json_export(self) -> None:
        parsed = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
        spec = validate_fsm_spec(parsed, source="thermal.fsm.yaml")
        self.assertIn("soc_temp_stage1_c", spec.threshold_refs)
        self.assertEqual(spec.threshold_refs["soc_temp_stage1_c"].unit, "degC")
        self.assertEqual(
            spec.ordered_boundaries,
            (("soc_temp_stage1_c", "soc_temp_stage2_c", "soc_temp_stage3_c"),),
        )

        # Runtime boundary probes: (T - eps, T, T + eps) + NaN/Inf/bool fail closed with zero mutation
        profile = {
            "soc_temp_stage1_c": 70.0,
            "soc_temp_stage2_c": 78.0,
            "soc_temp_stage3_c": 83.0,
        }
        sm = DeclarativeStateMachine(spec, thresholds=profile)
        # Below T1 (T1 - eps) fails enter_stage1
        with self.assertRaises(BeforeCheckError):
            sm.transition("enter_stage1", context={"soc_temp_c": 69.9})
        self.assertEqual(sm.state, "NOMINAL")
        # Non-finite and bool values fail closed with zero mutation
        for bad_val in (float("nan"), float("inf"), float("-inf"), True, False, None, "75"):
            with self.assertRaises(BeforeCheckError):
                sm.transition("enter_stage1", context={"soc_temp_c": bad_val})
            self.assertEqual(sm.state, "NOMINAL")
        # Exact boundary T1 passes enter_stage1
        sm.transition("enter_stage1", context={"soc_temp_c": 70.0})
        self.assertEqual(sm.state, "THROTTLED")
        # Exact boundary T2 fails enter_stage1's upper bound if called from NOMINAL, passes enter_stage2
        sm.transition("enter_stage2", context={"soc_temp_c": 78.0})
        self.assertEqual(sm.state, "THERMAL_RTB")
        # Exact boundary T3 passes enter_stage3
        sm.transition("enter_stage3", context={"soc_temp_c": 83.0})
        self.assertEqual(sm.state, "EMERGENCY_LAND")
        self.assertTrue(sm.is_terminal)

        # CLI `--check --check-si-units --json` exports threshold_refs, ordered_boundaries & transition bindings
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_minimal_repo(root)
            _write(root / "spec" / "machines" / "thermal.fsm.yaml", THERMAL_SI_FSM_YAML)
            rc, out = _run_machines_cli(["--repo-root", str(root), "--check", "--check-si-units", "--json"])
            self.assertEqual(rc, 0, out)
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["si_units"]["threshold_refs_count"], 6)
            self.assertEqual(payload["si_units"]["ordered_boundaries_count"], 1)
            m_entry = payload["machines"]["FSM-THERMAL-GUARD"]
            self.assertEqual(m_entry["threshold_refs"]["soc_temp_stage1_c"]["unit"], "degC")
            self.assertEqual(
                m_entry["ordered_boundaries"],
                [["soc_temp_stage1_c", "soc_temp_stage2_c", "soc_temp_stage3_c"]],
            )
            self.assertEqual(len(m_entry["transition_threshold_refs"]), 4)

    def test_negative_imperial_units_unknown_units_dangling_refs_and_cycles_fail_closed(self) -> None:
        base = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")

        # 1. Every imperial unit fails closed with [SpecMachineSIUnit]
        for imperial in ("degF", "F", "ft", "in", "mi", "mph", "kts", "lb", "psi", "FT", "MPH"):
            mutated = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
            mutated["threshold_refs"]["min_agl_m"]["unit"] = imperial
            with self.assertRaises(SpecMachineError, msg=f"Should reject imperial unit {imperial!r}") as cm:
                validate_fsm_spec(mutated, source="thermal.fsm.yaml")
            self.assertIn("[SpecMachineSIUnit]", str(cm.exception))

        # 2. Unknown unit fails closed
        mut_unknown = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
        mut_unknown["threshold_refs"]["min_agl_m"]["unit"] = "furlongs"
        with self.assertRaises(SpecMachineError) as cm_u:
            validate_fsm_spec(mut_unknown, source="thermal.fsm.yaml")
        self.assertIn("[SpecMachineSIUnit]", str(cm_u.exception))

        # 3. Dangling threshold_ref in transition before_checks.threshold_refs
        mut_dangling = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
        mut_dangling["transitions"][0]["before_checks"]["threshold_refs"] = ["nonexistent_threshold"]
        with self.assertRaises(SpecMachineError) as cm_d:
            validate_fsm_spec(mut_dangling, source="thermal.fsm.yaml")
        self.assertIn("dangling threshold_ref", str(cm_d.exception))

        # 4. Dangling threshold_ref in transition before_checks.threshold_guards
        mut_dg = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
        mut_dg["transitions"][0]["before_checks"]["threshold_guards"]["soc_temp_c"]["gte"] = "ghost_ref"
        with self.assertRaises(SpecMachineError) as cm_dg:
            validate_fsm_spec(mut_dg, source="thermal.fsm.yaml")
        self.assertIn("dangling threshold_ref", str(cm_dg.exception))

        # 5. Mismatched units in ordered_boundaries
        mut_mix = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
        mut_mix["ordered_boundaries"] = [["soc_temp_stage1_c", "min_agl_m"]]
        with self.assertRaises(SpecMachineError) as cm_m:
            validate_fsm_spec(mut_mix, source="thermal.fsm.yaml")
        self.assertIn("incompatible SI unit", str(cm_m.exception))

        # 6. Contradictory cycle in ordered_boundaries
        mut_cyc = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
        mut_cyc["ordered_boundaries"] = [
            ["soc_temp_stage1_c", "soc_temp_stage2_c"],
            ["soc_temp_stage2_c", "soc_temp_stage1_c"],
        ]
        with self.assertRaises(SpecMachineError) as cm_c:
            validate_fsm_spec(mut_cyc, source="thermal.fsm.yaml")
        self.assertIn("cyclic ordering", str(cm_c.exception))

        # 7. Invalid epsilon (bool, zero, negative) fails closed
        for bad_eps in (True, 0, -0.5):
            mut_eps = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
            mut_eps["threshold_refs"]["soc_temp_stage1_c"]["epsilon"] = bad_eps
            with self.assertRaises(SpecMachineError):
                validate_fsm_spec(mut_eps, source="thermal.fsm.yaml")

        # 8. Unbound runtime threshold fails closed with zero mutation
        spec = validate_fsm_spec(base, source="thermal.fsm.yaml")
        sm_missing = DeclarativeStateMachine(spec, thresholds={"soc_temp_stage1_c": 70.0})
        with self.assertRaises(BeforeCheckError) as cm_unb:
            sm_missing.transition("enter_stage1", context={"soc_temp_c": 72.0})
        self.assertIn("unbound", str(cm_unb.exception))
        self.assertEqual(sm_missing.state, "NOMINAL")
        self.assertTrue(math.isfinite(72.0))


class TestMachineProductVerification(unittest.TestCase):
    def test_check_product_passes_valid_coupled_cluster_and_pairwise_summary(self) -> None:
        invariants_yaml = """\
schema_version: "1.0"
id: TEST-CROSS-FSM
description: >-
  Coupled supervisor and actuator safety invariant verifying actuator cannot
  be engaged while supervisor is faulted or idle, with clean escape to IDLE/DISARMED.
safe_terminal_states:
  supervisor: [IDLE, FAULTED]
  actuator: [DISARMED]
clusters:
  - id: safety_and_actuator
    description: "Coupled supervisor x actuator cluster"
    machines: [supervisor, actuator]
    forbidden_joint_states:
      - id: FJS-001
        description: "Actuator must never be ENGAGED while supervisor is IDLE or FAULTED."
        rationale: "Actuator authority requires ACTIVE supervisor."
        when:
          actuator: [ENGAGED]
          supervisor: [IDLE, FAULTED]
    coupling_guards:
      - id: CG-001
        machine: actuator
        events: [engage]
        block_when:
          supervisor: [IDLE, FAULTED]
        rationale: "Block actuator engage unless supervisor is ACTIVE."
      - id: CG-002
        machine: supervisor
        events: [stop, fault]
        block_when:
          actuator: [ENGAGED]
        rationale: "Stop/fault must atomically disengage actuator via coupled transition."
    coupled_transitions:
      - id: CT-001
        description: "Atomic supervisor fault + actuator disengage."
        when:
          supervisor: [ACTIVE]
          actuator: [ENGAGED]
        steps:
          supervisor: fault
          actuator: disengage
      - id: CT-002
        description: "Atomic supervisor stop + actuator disengage."
        when:
          supervisor: [ACTIVE]
          actuator: [ENGAGED]
        steps:
          supervisor: stop
          actuator: disengage
global_forbidden_joint_states:
  - id: GFJS-001
    description: "Global invariant mirroring FJS-001."
    when:
      actuator: [ENGAGED]
      supervisor: [FAULTED]
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_minimal_repo(root)
            _write(root / "spec" / "machines" / "supervisor.fsm.yaml", SUPERVISOR_FSM_YAML)
            _write(root / "spec" / "machines" / "actuator.fsm.yaml", ACTUATOR_FSM_YAML)
            _write(root / "spec" / "machines" / "cross_fsm_invariants.yaml", invariants_yaml)

            rc, out = _run_machines_cli(["--repo-root", str(root), "--check-product", "--json"])
            self.assertEqual(rc, 0, out)
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            prod = payload["product"]
            self.assertTrue(prod["ok"])
            self.assertEqual(prod["clusters_verified"], 1)
            self.assertEqual(prod["clusters"][0]["reachable_states"], 4)
            self.assertEqual(prod["clusters"][0]["forbidden_violations"], 0)
            self.assertEqual(prod["clusters"][0]["deadlock_states"], 0)
            self.assertEqual(prod["pairwise"]["total_t2_pairs"], 6)

    def test_negative_forbidden_joint_state_and_deadlock_trap_fail_closed(self) -> None:
        # 1. Missing coupling guard allows reaching forbidden joint state (IDLE, ENGAGED) -> FAILS CLOSED
        broken_invariants = """\
schema_version: "1.0"
id: BROKEN-CROSS-FSM
safe_terminal_states:
  supervisor: [IDLE, FAULTED]
  actuator: [DISARMED]
clusters:
  - id: unguarded_cluster
    machines: [supervisor, actuator]
    forbidden_joint_states:
      - id: FJS-BREACH
        description: "Actuator ENGAGED while supervisor IDLE is forbidden."
        when:
          actuator: [ENGAGED]
          supervisor: [IDLE]
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_minimal_repo(root)
            _write(root / "spec" / "machines" / "supervisor.fsm.yaml", SUPERVISOR_FSM_YAML)
            _write(root / "spec" / "machines" / "actuator.fsm.yaml", ACTUATOR_FSM_YAML)
            _write(root / "spec" / "machines" / "cross_fsm_invariants.yaml", broken_invariants)

            rc, out = _run_machines_cli(["--repo-root", str(root), "--check-product", "--json"])
            self.assertEqual(rc, 1, out)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertTrue(
                any("[SpecMachineProductViolation]" in e and "FJS-BREACH" in e for e in payload["errors"]),
                payload["errors"],
            )
            self.assertEqual(payload["product"]["clusters"][0]["forbidden_samples"][0]["witness_path"], ["actuator:engage"])

        # 2. Joint deadlock / inescapable trap state fails closed with [SpecMachineProductDeadlock]
        deadlock_invariants = """\
schema_version: "1.0"
id: DEADLOCK-CROSS-FSM
safe_terminal_states:
  supervisor: [IDLE]
  actuator: [DISARMED]
clusters:
  - id: deadlocked_cluster
    machines: [supervisor, actuator]
    coupling_guards:
      - id: CG-TRAP-1
        machine: actuator
        events: [disengage]
        block_when:
          supervisor: [ACTIVE]
      - id: CG-TRAP-2
        machine: supervisor
        events: [stop, fault]
        block_when:
          actuator: [ENGAGED]
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_minimal_repo(root)
            _write(root / "spec" / "machines" / "supervisor.fsm.yaml", SUPERVISOR_FSM_YAML)
            _write(root / "spec" / "machines" / "actuator.fsm.yaml", ACTUATOR_FSM_YAML)
            _write(root / "spec" / "machines" / "cross_fsm_invariants.yaml", deadlock_invariants)

            rc_d, out_d = _run_machines_cli(["--repo-root", str(root), "--check-product", "--json"])
            self.assertEqual(rc_d, 1, out_d)
            payload_d = json.loads(out_d)
            self.assertFalse(payload_d["ok"])
            self.assertTrue(
                any("[SpecMachineProductDeadlock]" in e for e in payload_d["errors"]),
                payload_d["errors"],
            )
            self.assertGreaterEqual(payload_d["product"]["clusters"][0]["deadlock_states"], 1)

        # 3. Missing cross_fsm_invariants.yaml fails closed
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_minimal_repo(root)
            _write(root / "spec" / "machines" / "supervisor.fsm.yaml", SUPERVISOR_FSM_YAML)
            rc_m, out_m = _run_machines_cli(["--repo-root", str(root), "--check-product", "--json"])
            self.assertEqual(rc_m, 1, out_m)
            self.assertTrue(
                any("[SpecMachineProductInvalid]" in e for e in json.loads(out_m)["errors"])
            )

    def test_cold_audit_hardening_block_scalar_monotonicity_global_product_and_confinement(self) -> None:
        # P0-1: Dedent inside block scalar fails closed (cannot swallow guards into prose)
        bad_dedent = "id: FSM-X\ndescription: >-\n    line one\n  swallowed_guard: true\n"
        with self.assertRaises(SpecMachineError) as cm_bd:
            parse_safe_yaml(bad_dedent, source="bad_dedent.fsm.yaml")
        self.assertIn("Invalid dedent", str(cm_bd.exception))

        # P2-12: Literal/folded block scalar lines with --- / ... / % parse safely as prose
        prose_doc = parse_safe_yaml(
            "id: FSM-P\ndescription: |\n  ---\n  % not a directive\n  ...\n",
            source="prose.fsm.yaml",
        )
        self.assertIn("---", prose_doc["description"])
        self.assertIn("% not a directive", prose_doc["description"])

        # P1-4: Inverted ordered_boundaries fails closed at __init__ AND runtime context override
        spec = validate_fsm_spec(parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml"))
        with self.assertRaises(ValueError) as cm_inv:
            DeclarativeStateMachine(
                spec,
                thresholds={"soc_temp_stage1_c": 85.0, "soc_temp_stage2_c": 78.0, "soc_temp_stage3_c": 83.0},
            )
        self.assertIn("ordered_boundaries violated", str(cm_inv.exception))

        sm_ok = DeclarativeStateMachine(
            spec,
            thresholds={"soc_temp_stage1_c": 70.0, "soc_temp_stage2_c": 78.0, "soc_temp_stage3_c": 83.0},
        )
        with self.assertRaises(BeforeCheckError) as cm_rt:
            sm_ok.transition(
                "enter_stage1",
                context={"soc_temp_c": 72.0, "thresholds": {"soc_temp_stage2_c": 65.0}},
            )
        self.assertIn("ordered_boundaries violated", str(cm_rt.exception))
        self.assertEqual(sm_ok.state, "NOMINAL")

        # P2-11: Huge overflowing integer fails closed without OverflowError crash
        with self.assertRaises(BeforeCheckError):
            sm_ok.transition("enter_stage1", context={"soc_temp_c": 10**400})
        self.assertEqual(sm_ok.state, "NOMINAL")

        # P1-5: Mixing SI units on the same field fails closed
        mix_field = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
        mix_field["transitions"][0]["before_checks"]["threshold_guards"]["soc_temp_c"]["lt"] = "min_agl_m"
        with self.assertRaises(SpecMachineError) as cm_mf:
            validate_fsm_spec(mix_field, source="thermal.fsm.yaml")
        self.assertIn("mixes incompatible SI units", str(cm_mf.exception))

        # P1-9: Explicit null threshold_guards / threshold_refs fails closed
        null_tg = parse_safe_yaml(THERMAL_SI_FSM_YAML, source="thermal.fsm.yaml")
        null_tg["transitions"][0]["before_checks"]["threshold_guards"] = None
        with self.assertRaises(SpecMachineError):
            validate_fsm_spec(null_tg, source="thermal.fsm.yaml")

        # P0-2, P1-3, P1-6, P1-7, P1-8: Product verifier hardening
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_minimal_repo(root)
            _write(root / "spec" / "machines" / "supervisor.fsm.yaml", SUPERVISOR_FSM_YAML)
            _write(root / "spec" / "machines" / "actuator.fsm.yaml", ACTUATOR_FSM_YAML)

            # P0-2: Reachable global_forbidden_joint_states fails closed beyond initial state
            _write(
                root / "spec" / "machines" / "cross_fsm_invariants.yaml",
                "schema_version: '1.0'\nid: GLOBAL-BREACH\nsafe_terminal_states:\n"
                "  supervisor: [IDLE, FAULTED]\n  actuator: [DISARMED]\n"
                "clusters:\n  - id: c1\n    machines: [supervisor, actuator]\n"
                "global_forbidden_joint_states:\n  - id: GF-001\n    description: 'Never ENGAGED while FAULTED'\n"
                "    when:\n      actuator: [ENGAGED]\n      supervisor: [FAULTED]\n",
            )
            rc_g, out_g = _run_machines_cli(["--repo-root", str(root), "--check-product", "--json"])
            self.assertEqual(rc_g, 1, out_g)
            self.assertTrue(any("GF-001" in e for e in json.loads(out_g)["errors"]))

            # P1-3: Unknown top-level key fails closed
            _write(
                root / "spec" / "machines" / "cross_fsm_invariants.yaml",
                "schema_version: '1.0'\nsafe_terminals:\n  supervisor: [IDLE]\n"
                "clusters:\n  - id: c1\n    machines: [supervisor, actuator]\n",
            )
            rc_u, out_u = _run_machines_cli(["--repo-root", str(root), "--check-product", "--json"])
            self.assertEqual(rc_u, 1, out_u)
            self.assertTrue(any("unknown schema key" in e for e in json.loads(out_u)["errors"]))

            # P1-6: Partial safe_terminal_states fails closed
            _write(
                root / "spec" / "machines" / "cross_fsm_invariants.yaml",
                "schema_version: '1.0'\nsafe_terminal_states:\n  supervisor: [IDLE]\n"
                "clusters:\n  - id: c1\n    machines: [supervisor, actuator]\n",
            )
            rc_p, out_p = _run_machines_cli(["--repo-root", str(root), "--check-product", "--json"])
            self.assertEqual(rc_p, 1, out_p)
            self.assertTrue(any("partial safe_terminal_states" in e for e in json.loads(out_p)["errors"]))

            # P1-7: Stem-vs-ID alias collision in coupled_transitions.steps fails closed
            _write(
                root / "spec" / "machines" / "cross_fsm_invariants.yaml",
                "schema_version: '1.0'\nsafe_terminal_states:\n  supervisor: [IDLE]\n  actuator: [DISARMED]\n"
                "clusters:\n  - id: c1\n    machines: [supervisor, actuator]\n"
                "    coupled_transitions:\n      - id: CT-DUP\n        steps:\n"
                "          supervisor: stop\n          FSM-SUPERVISOR: fault\n",
            )
            rc_a, out_a = _run_machines_cli(["--repo-root", str(root), "--check-product", "--json"])
            self.assertEqual(rc_a, 1, out_a)
            self.assertTrue(any("duplicate machine reference" in e for e in json.loads(out_a)["errors"]))

            # P1-8: Outside-root --invariants fails confinement before existence check
            rc_o, out_o = _run_machines_cli(
                ["--repo-root", str(root), "--check-product", "--invariants", "/nonexistent/outside.yaml", "--json"]
            )
            self.assertEqual(rc_o, 1, out_o)
            self.assertTrue(
                any("escapes" in e or "outside" in e or "repo" in e.lower() for e in json.loads(out_o)["errors"]),
                json.loads(out_o)["errors"],
            )


if __name__ == "__main__":
    unittest.main()
