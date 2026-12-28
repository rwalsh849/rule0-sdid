"""Tests for Cross-Repo Abstract/Specialization Primitives, Purity, Multi-Level Inheritance & Upgrade Diff (`CAP-007`, `DEC-005`)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import unittest

from sdid._spec_specialization import (
    audit_abstract_purity,
    audit_base_leaks,
    build_base_spec_lock_payload,
    check_base_release_diff,
    diff_base_upgrade,
    validate_specializations,
)
from sdid.spec import main as spec_main, query_spec_context, render_context_markdown, validate_spec


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(root), check=True, timeout=10)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(root), check=True, timeout=10)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(root), check=True, timeout=10)


def _git_commit_all(root: Path, msg: str) -> None:
    subprocess.run(["git", "add", "."], cwd=str(root), check=True, timeout=10)
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=str(root), check=True, timeout=10)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _make_abstract_repo(root: Path, *, pkg_ver: str = "1.0.0", extra_slot: bool = False, extra_envelope: bool = False) -> None:
    _write(
        root / "spec/architecture/system_graph.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_role": "abstract",
                "component_id": "widget_platform",
                "base_repo": "org/widget-core",
                "package_name": "widget-core",
                "package_version": pkg_ver,
                "spec_version": pkg_ver,
                "overridable_envelopes": {
                    "max_speed_ms": {"policy": "narrow_only", "min": 0.5, "max": 10.0, "unit": "m/s"},
                    "sensor_modes": {"policy": "subset_only", "allowed_values": ["rgb", "lwir", "nir"]},
                    **({"max_alt_m": {"policy": "narrow_only", "min": 5.0, "max": 120.0, "unit": "m"}} if extra_envelope else {}),
                },
                "nodes": [
                    {
                        "id": "core_runtime",
                        "name": "Core Runtime",
                        "tier": "core",
                        "purpose": "Abstract runtime skeleton.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-BASE-01"],
                        "module_globs": ["src/base.py"],
                    }
                ],
            },
            indent=2,
        ),
    )
    _write(
        root / "spec/schemas/plugin_config.schema.json",
        json.dumps({"title": "PluginConfig", "type": "object", "properties": {"mode": {"type": "string"}}}, indent=2),
    )
    extra_slot_yaml = (
        "\n  - slot_id: SLOT-TELEMETRY\n"
        "    required_protocol: widget_core.protocols:TelemetrySink\n"
        "    required: true\n"
        if extra_slot
        else ""
    )
    _write(
        root / "spec/capabilities/CAP-BASE-01.md",
        f"""---
id: CAP-BASE-01
title: Abstract Platform Skeleton
status: active
owner_node: core_runtime
tier: core
inheritance: abstract
schemas: [spec/schemas/plugin_config.schema.json]
decisions: [DEC-BASE-01]
contracts: []
source_issues: []
source_prs: []
abstract_slots:
  - slot_id: SLOT-PIPELINE
    required_protocol: widget_core.protocols:PipelinePlugin
    required_schema: spec/schemas/plugin_config.schema.json
    conformance_suite: widget_core.conformance.test_pipeline
    required: true{extra_slot_yaml}
---

## Purpose & Behavior
Provides base pipeline orchestration.

## Fail-Closed Invariants
- Never bypass safety checks.

## Abstract Operator Affordances
- Execute configured pipeline.
""",
    )
    _write(
        root / "spec/decisions/DEC-BASE-01.md",
        """---
id: DEC-BASE-01
title: Fail-Closed Core Safety Law
status: accepted
inheritance: final
evidence_refs: [doc:spec/capabilities/CAP-BASE-01.md]
reopen_triggers: ["Hardware safety contract changes"]
anti_specs: ["Never disable hardware watchdog"]
capabilities: [CAP-BASE-01]
source_issues: []
source_prs: []
---

## Context & Evidence
Safety baseline.

## Decision
Keep watchdog mandatory.

## Anti-Specs (Do Not Rebuild)
- Never disable hardware watchdog.
""",
    )
    _write(
        root / "spec/hazards/HAZ-CORE-01.md",
        """---
id: HAZ-CORE-01
title: Watchdog Timeout Failure
severity: critical
status: mitigated
affected_nodes: [core_runtime]
capabilities: [CAP-BASE-01]
mitigated_by_decisions: [DEC-BASE-01]
mitigating_contracts: []
verification_tests: [tests/test_base.py::test_watchdog_ok]
negative_verification_tests: [tests/test_base.py::test_watchdog_rejects_stale]
reopen_triggers: ["Watchdog latency exceeds 500 ms"]
---

Mitigated via hard watchdog.
""",
    )
    _write(root / "src/base.py", "def run_base():\n    return True\n")
    _write(
        root / "tests/test_base.py",
        "import pytest\n\ndef test_watchdog_ok():\n    assert True\n\ndef test_watchdog_rejects_stale():\n    with pytest.raises(ValueError):\n        raise ValueError('stale')\n",
    )


def _make_concrete_repo(root: Path, base_lock: dict) -> None:
    _write(root / "spec/specializations/widget-core.lock.json", json.dumps(base_lock, indent=2))
    _write(
        root / "spec/architecture/system_graph.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_role": "concrete",
                "component_id": "widget_alpha",
                "nodes": [
                    {
                        "id": "alpha_pipeline",
                        "name": "Alpha Pipeline",
                        "tier": "domain",
                        "purpose": "Concrete Alpha specialization.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-ALPHA-01"],
                        "module_globs": ["src/alpha.py"],
                    }
                ],
            },
            indent=2,
        ),
    )
    _write(root / "spec/schemas/alpha.schema.json", json.dumps({"title": "Alpha", "type": "object", "properties": {"id": {"type": "string"}}}))
    _write(
        root / "spec/capabilities/CAP-ALPHA-01.md",
        """---
id: CAP-ALPHA-01
title: Concrete Alpha Pipeline
status: active
owner_node: alpha_pipeline
tier: domain
schemas: [spec/schemas/alpha.schema.json]
decisions: [DEC-ALPHA-01]
contracts: []
source_issues: []
source_prs: []
---

## Purpose & Behavior
Implements Alpha pipeline.

## Fail-Closed Invariants
- Reject invalid inputs.

## Abstract Operator Affordances
- Run Alpha pipeline.
""",
    )
    _write(
        root / "spec/decisions/DEC-ALPHA-01.md",
        """---
id: DEC-ALPHA-01
title: Narrow Alpha Speed Envelope
status: accepted
evidence_refs: [test:tests/test_alpha.py]
reopen_triggers: ["New actuator permits higher speed"]
anti_specs: ["Never exceed narrowed Alpha speed cap"]
capabilities: [CAP-ALPHA-01]
source_issues: []
source_prs: []
---

## Context & Evidence
Alpha requires lower speed.

## Decision
Cap speed at 5.0 m/s.

## Anti-Specs (Do Not Rebuild)
- Never exceed narrowed Alpha speed cap.
""",
    )
    _write(root / "src/alpha.py", "class AlphaPipeline:\n    def run(self):\n        return True\n")
    _write(
        root / "tests/test_alpha.py",
        "import pytest\n\n"
        "def test_alpha_ok():\n    assert True\n\n"
        "def test_alpha_rejects_bad():\n    with pytest.raises(ValueError):\n        raise ValueError('bad')\n",
    )
    _write(
        root / "tests/test_conformance.py",
        "# Executes widget_core.conformance.test_pipeline against AlphaPipeline\n"
        "def test_widget_core_conformance():\n    assert 'widget_core.conformance.test_pipeline'\n",
    )
    _write(
        root / "spec/specializations/widget-core.md",
        f"""---
id: SPEC-WIDGET-CORE
base_component: widget_platform
base_repo: org/widget-core
pinned_lock: spec/specializations/widget-core.lock.json
pinned_package_version: "{base_lock['package_version']}"
slot_bindings:
  - slot_id: SLOT-PIPELINE
    concrete_cap: CAP-ALPHA-01
    concrete_node: alpha_pipeline
    handler_ref: src/alpha.py::AlphaPipeline
    verification_tests: [tests/test_alpha.py::test_alpha_ok]
    negative_verification_tests: [tests/test_alpha.py::test_alpha_rejects_bad]
envelope_overrides:
  - key: max_speed_ms
    specialized_min: 1.0
    specialized_max: 5.0
    dec_ref: DEC-ALPHA-01
  - key: sensor_modes
    specialized_values: [rgb, lwir]
conformance_tests:
  - tests/test_conformance.py::test_widget_core_conformance
---

Concrete Alpha specialization binding for `org/widget-core`.
""",
    )


class TestCrossRepoSpecialization(unittest.TestCase):
    def test_abstract_export_concrete_specialization_and_inherited_context(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "base"
            conc_dir = Path(tmp) / "concrete"
            _make_abstract_repo(base_dir)
            _init_git_repo(base_dir)
            _git_commit_all(base_dir, "init base")

            v_base = validate_spec(base_dir)
            self.assertTrue(v_base["ok"], v_base["errors"])
            purity = audit_abstract_purity(base_dir, v_base)
            self.assertTrue(purity["ok"], purity["errors"])

            lock = build_base_spec_lock_payload(base_dir, v_base)
            self.assertTrue(lock["certified"])
            self.assertEqual(lock["component_id"], "widget_platform")
            self.assertEqual([s["slot_id"] for s in lock["abstract_slots"]], ["SLOT-PIPELINE"])
            self.assertEqual([h["id"] for h in lock["inherited_hazards"]], ["HAZ-CORE-01"])

            _make_concrete_repo(conc_dir, lock)
            v_conc = validate_spec(conc_dir)
            self.assertTrue(v_conc["ok"], v_conc["errors"])
            self.assertIn("widget-core", v_conc["specializations"])

            # Verify --context-for injects inherited base hazards, final invariants, and anti-specs
            ctx = query_spec_context(conc_dir, ["src/alpha.py"])
            self.assertTrue(ctx["ok"])
            self.assertEqual(len(ctx["inherited_bases"]), 1)
            md = render_context_markdown(ctx)
            self.assertIn("Inherited Base Invariants, Hazards & Anti-Specs", md)
            self.assertIn("HAZ-CORE-01", md)
            self.assertIn("Never disable hardware watchdog", md)

            # Verify CLI --export-base-spec and --check-specialization succeed
            out_lock = base_dir / "exported.lock.json"
            rc_exp = spec_main(["--repo-root", str(base_dir), "--export-base-spec", "--output", str(out_lock)])
            self.assertEqual(rc_exp, 0)
            self.assertTrue(out_lock.is_file())
            rc_chk = spec_main(["--repo-root", str(conc_dir), "--check-specialization"])
            self.assertEqual(rc_chk, 0)

    def test_fail_closed_unimplemented_slot_envelope_tamper_conformance_and_version_skew(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "base"
            conc_dir = Path(tmp) / "concrete"
            _make_abstract_repo(base_dir)
            _init_git_repo(base_dir)
            _git_commit_all(base_dir, "init base")
            lock = build_base_spec_lock_payload(base_dir, validate_spec(base_dir))
            _make_concrete_repo(conc_dir, lock)

            # 1. Unimplemented slot + widened envelope + tampered final hazard + missing conformance
            _write(
                conc_dir / "spec/specializations/widget-core.md",
                """---
id: SPEC-WIDGET-CORE
base_component: widget_platform
base_repo: org/widget-core
pinned_lock: spec/specializations/widget-core.lock.json
pinned_package_version: "1.0.0"
slot_bindings: []
envelope_overrides:
  - key: max_speed_ms
    specialized_min: 0.1
    specialized_max: 25.0
  - key: HAZ-CORE-01
    specialized_min: 0.0
    specialized_max: 1.0
  - key: sensor_modes
    specialized_values: [rgb, radar_illegal]
conformance_tests: []
---
Broken specialization.
""",
            )
            v_bad = validate_spec(conc_dir)
            self.assertFalse(v_bad["ok"])
            joined = "\n".join(v_bad["errors"])
            self.assertIn("[SpecAbstractUnimplemented]", joined)
            self.assertIn("[SpecOverrideOutOfEnvelope]", joined)
            self.assertIn("[SpecFinalInvariantTamper]", joined)
            self.assertIn("[SpecConformanceMissing]", joined)

            # 2. Installed package version skew check
            _make_concrete_repo(conc_dir, lock)
            skew_errs: list[str] = []
            v_ok = validate_spec(conc_dir)
            validate_specializations(
                conc_dir / "spec",
                conc_dir,
                "spec",
                v_ok["nodes"],
                v_ok["capabilities"],
                v_ok["decisions"],
                skew_errs,
                repo_role="concrete",
                verify_installed_base=True,
                installed_versions_override={"widget-core": "2.0.0"},
            )
            self.assertTrue(any("[SpecBaseVersionSkew]" in e for e in skew_errs), skew_errs)

    def test_zero_leak_denylist_rejection_and_private_side_leak_audit(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "base"
            _make_abstract_repo(base_dir)

            # Committing forbidden_domain_terms in abstract system_graph.json MUST fail closed
            sg_path = base_dir / "spec/architecture/system_graph.json"
            sg = json.loads(sg_path.read_text(encoding="utf-8"))
            sg["forbidden_domain_terms"] = ["secret_vineyard_term"]
            _write(sg_path, json.dumps(sg, indent=2))
            v_leak = validate_spec(base_dir)
            self.assertFalse(v_leak["ok"])
            self.assertTrue(any("[SpecAbstractDenylistLeak]" in e for e in v_leak["errors"]))

            # Remove denylist key; now inject a confidential term into base src and catch via private-side audit
            del sg["forbidden_domain_terms"]
            _write(sg_path, json.dumps(sg, indent=2))
            _write(base_dir / "src/base.py", "SECRET_DOMAIN_WORD = 'proprietary_alpha_token'\n")
            priv_terms = Path(tmp) / "private_terms.txt"
            _write(priv_terms, "proprietary_alpha_token\n")

            audit_res = audit_base_leaks(base_dir, priv_terms, target_base_dir=base_dir)
            self.assertFalse(audit_res["ok"])
            self.assertTrue(any("[SpecAbstractConcreteLeak]" in e for e in audit_res["errors"]))

            # Placing --forbid-terms-file inside abstract spec/ MUST also fail closed
            in_spec_terms = base_dir / "spec/private_terms.txt"
            _write(in_spec_terms, "proprietary_alpha_token\n")
            bad_loc = audit_base_leaks(base_dir, in_spec_terms, target_base_dir=base_dir)
            self.assertFalse(bad_loc["ok"])
            self.assertTrue(any("[SpecAbstractDenylistLeak]" in e for e in bad_loc["errors"]))

    def test_upgrade_diff_and_upstream_semver_release_gate(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "base"
            conc_dir = Path(tmp) / "concrete"
            _make_abstract_repo(base_dir, pkg_ver="1.0.0")
            _init_git_repo(base_dir)
            lock_v1 = build_base_spec_lock_payload(base_dir, validate_spec(base_dir), allow_dirty=True)
            _write(base_dir / "spec/base_spec.lock.json", json.dumps(lock_v1, indent=2))
            _git_commit_all(base_dir, "release v1.0.0")
            subprocess.run(["git", "tag", "v1.0.0"], cwd=str(base_dir), check=True, timeout=10)

            _make_concrete_repo(conc_dir, lock_v1)

            # Minor additive update (new overridable envelope, version 1.1.0) -> minor_compatible
            _make_abstract_repo(base_dir, pkg_ver="1.1.0", extra_envelope=True)
            lock_v11 = build_base_spec_lock_payload(base_dir, validate_spec(base_dir), allow_dirty=True)
            cand_v11 = Path(tmp) / "v11.lock.json"
            _write(cand_v11, json.dumps(lock_v11, indent=2))
            d_minor = diff_base_upgrade(conc_dir, "widget-core", cand_v11)
            self.assertTrue(d_minor["ok"], d_minor)
            self.assertEqual(d_minor["classification"], "minor_compatible")

            # Breaking update (new required abstract slot) without MAJOR bump -> SemVer gate fails
            _make_abstract_repo(base_dir, pkg_ver="1.2.0", extra_slot=True)
            rel_fail = check_base_release_diff(base_dir, "v1.0.0", validate_spec(base_dir))
            self.assertFalse(rel_fail["ok"])
            self.assertTrue(any("[SpecBaseSemverViolation]" in e for e in rel_fail["errors"]))

            # With MAJOR bump (2.0.0) -> upstream release gate passes, downstream diff flags major_breaking
            _make_abstract_repo(base_dir, pkg_ver="2.0.0", extra_slot=True)
            rel_ok = check_base_release_diff(base_dir, "v1.0.0", validate_spec(base_dir))
            self.assertTrue(rel_ok["ok"], rel_ok["errors"])
            lock_v2 = build_base_spec_lock_payload(base_dir, validate_spec(base_dir), allow_dirty=True)
            cand_v2 = Path(tmp) / "v2.lock.json"
            _write(cand_v2, json.dumps(lock_v2, indent=2))
            d_major = diff_base_upgrade(conc_dir, "widget-core", cand_v2)
            self.assertFalse(d_major["ok"])
            self.assertEqual(d_major["classification"], "major_breaking")
            self.assertTrue(any("[SpecUpgradeBreaking]" in e for e in d_major["errors"]))

    def test_multilevel_abstract_inheritance_transitivity(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp) / "root_abs"
            mid_dir = Path(tmp) / "mid_abs"
            _make_abstract_repo(root_dir, pkg_ver="1.0.0")
            _init_git_repo(root_dir)
            _git_commit_all(root_dir, "init root")
            root_lock = build_base_spec_lock_payload(root_dir, validate_spec(root_dir))

            # Intermediate abstract repo specializes root_abs while keeping SLOT-PIPELINE unbound
            (mid_dir / "spec/decisions").mkdir(parents=True, exist_ok=True)
            _write(mid_dir / "spec/specializations/widget-core.lock.json", json.dumps(root_lock, indent=2))
            _write(
                mid_dir / "spec/architecture/system_graph.json",
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_role": "abstract",
                        "component_id": "widget_mid",
                        "base_repo": "org/widget-mid",
                        "package_name": "widget-mid",
                        "package_version": "1.0.0",
                        "spec_version": "1.0.0",
                        "nodes": [
                            {
                                "id": "mid_node",
                                "name": "Mid Node",
                                "tier": "core",
                                "purpose": "Intermediate abstract layer.",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-MID-01"],
                                "module_globs": ["src/mid.py"],
                            }
                        ],
                    },
                    indent=2,
                ),
            )
            _write(mid_dir / "spec/schemas/mid.schema.json", json.dumps({"title": "Mid", "type": "object", "properties": {"x": {"type": "string"}}}))
            _write(
                mid_dir / "spec/capabilities/CAP-MID-01.md",
                """---
id: CAP-MID-01
title: Mid Layer Extension
status: active
owner_node: mid_node
tier: core
inheritance: abstract
schemas: [spec/schemas/mid.schema.json]
decisions: []
contracts: []
source_issues: []
source_prs: []
abstract_slots:
  - slot_id: SLOT-MID-EXT
    required_protocol: widget_mid:MidExt
    required: true
---

## Purpose & Behavior
Adds mid-layer abstract slot.

## Fail-Closed Invariants
- Inherit all root invariants.

## Abstract Operator Affordances
- Implement mid extension.
""",
            )
            _write(
                mid_dir / "spec/specializations/widget-core.md",
                """---
id: SPEC-WIDGET-CORE
base_component: widget_platform
base_repo: org/widget-core
pinned_lock: spec/specializations/widget-core.lock.json
pinned_package_version: "1.0.0"
slot_bindings: []
conformance_tests: []
---
Intermediate abstract layer deferring SLOT-PIPELINE to leaf concrete repos.
""",
            )
            _init_git_repo(mid_dir)
            _git_commit_all(mid_dir, "init mid")
            v_mid = validate_spec(mid_dir)
            self.assertTrue(v_mid["ok"], v_mid["errors"])
            mid_lock = build_base_spec_lock_payload(mid_dir, v_mid)
            self.assertEqual(
                sorted(s["slot_id"] for s in mid_lock["abstract_slots"]),
                ["SLOT-MID-EXT", "SLOT-PIPELINE"],
            )
            self.assertEqual([h["id"] for h in mid_lock["inherited_hazards"]], ["HAZ-CORE-01"])
            self.assertIn("parent_bases", mid_lock)

    def test_cold_audit_hardening_standalone_purity_security_semver_and_cli(self) -> None:
        import contextlib
        import io
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Standalone repo with `spec_version` must NOT get `repo_inheritance` in compiled spec_graph.json
            sa = Path(tmp) / "standalone"
            for sub in ("spec/decisions", "spec/schemas", "spec/capabilities"):
                (sa / sub).mkdir(parents=True, exist_ok=True)
            _write(
                sa / "spec/architecture/system_graph.json",
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec_version": "1.0.0",
                        "nodes": [
                            {
                                "id": "core",
                                "name": "Core",
                                "tier": "core",
                                "purpose": "Standalone node.",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["src/core.py"],
                            }
                        ],
                    },
                    indent=2,
                ),
            )
            v_sa = validate_spec(sa)
            self.assertTrue(v_sa["ok"], v_sa["errors"])
            self.assertNotIn("repo_inheritance", v_sa)

            # 2. Abstract repo: DEC-* with operating_envelope/sim_coverage still registers final_invariant,
            #    spec_tree_sha256 excludes base_spec.lock.json, and --export-base-spec --allow-dirty works via CLI
            base_dir = Path(tmp) / "base"
            _make_abstract_repo(base_dir, pkg_ver="1.0.0")
            _write(
                base_dir / "spec/decisions/DEC-BASE-01.md",
                """---
id: DEC-BASE-01
title: Core Decision With Envelope And Sim Coverage
status: accepted
inheritance: final
extends: []
capabilities: [CAP-BASE-01]
evidence_refs: [doc:spec/capabilities/CAP-BASE-01.md]
reopen_triggers:
  - "Reopen if physics changes"
anti_specs:
  - "Never bypass core validator"
source_issues: []
source_prs: []
alternatives_considered:
  - option: "Strict core"
    status: selected
    tradeoffs: "Safe."
operating_envelope:
  altitude_m: "10..120"
sim_coverage:
  mode: hw_only_not_sim_modelable
  hw_gate_refs: ["run:flight-bench-01"]
---
## Context & Evidence
Test.
## Decision
Enforce strict core.
## Anti-Specs (Do Not Rebuild)
- Never bypass core validator.
""",
            )
            _init_git_repo(base_dir)
            _git_commit_all(base_dir, "init base")
            v_b1 = validate_spec(base_dir)
            self.assertTrue(v_b1["ok"], v_b1["errors"])
            lock1 = build_base_spec_lock_payload(base_dir, v_b1)
            self.assertTrue(any(f["id"] == "DEC-BASE-01" for f in lock1["final_invariants"]))
            _write(base_dir / "spec/base_spec.lock.json", json.dumps(lock1, indent=2))
            _git_commit_all(base_dir, "commit lock")
            lock2 = build_base_spec_lock_payload(base_dir, validate_spec(base_dir))
            self.assertEqual(lock1["spec_tree_sha256"], lock2["spec_tree_sha256"])

            # 3. check_base_release_diff fails closed on bad/flag-injection base_ref and SemVer downgrade
            bad_ref = check_base_release_diff(base_dir, "--exec=evil", validate_spec(base_dir))
            self.assertFalse(bad_ref["ok"])
            missing_ref = check_base_release_diff(base_dir, "refs/tags/does-not-exist", validate_spec(base_dir))
            self.assertFalse(missing_ref["ok"])

            # 4. Path traversal in diff_base_upgrade & audit_base_leaks, plus 0-file fail-closed & redacted leak output
            trav = diff_base_upgrade(base_dir, "../escape", base_dir / "spec/base_spec.lock.json")
            self.assertFalse(trav["ok"])
            priv_terms = Path(tmp) / "priv_terms.txt"
            _write(priv_terms, "vineyard\n")
            zero_files = audit_base_leaks(base_dir, priv_terms, base_id="nonexistent")
            self.assertFalse(zero_files["ok"])
            _write(base_dir / "src/base.py", "def vineyard_controller():\n    return 1\n")
            sub_hit = audit_base_leaks(base_dir, priv_terms, target_base_dir=base_dir)
            self.assertFalse(sub_hit["ok"])
            self.assertTrue(any("sha256:" in e and "vineyard" not in e.lower() for e in sub_hit["errors"]))
            # Placing terms file inside target_base_dir MUST fail closed even when repo_root is standalone
            in_target = base_dir / "hidden_terms.txt"
            _write(in_target, "vineyard\n")
            t_leak = audit_base_leaks(sa, in_target, target_base_dir=base_dir)
            self.assertFalse(t_leak["ok"])
            self.assertTrue(any("[SpecAbstractDenylistLeak]" in e for e in t_leak["errors"]))

            # 5. CLI --export-base-spec --allow-dirty --json + --check-abstract-purity --json yields ONE valid JSON doc
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = spec_main(
                    [
                        "--repo-root",
                        str(base_dir),
                        "--check-abstract-purity",
                        "--export-base-spec",
                        "--allow-dirty",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            parsed_json = json.loads(buf.getvalue())
            self.assertTrue(parsed_json["ok"])
            self.assertIn("check_abstract_purity", parsed_json)
            self.assertIn("export_base_spec", parsed_json)


if __name__ == "__main__":
    unittest.main()
