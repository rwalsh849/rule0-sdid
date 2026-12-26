"""Unit tests for opt-in numeric [min, max] bounds ratchet and SI unit enforcement (`rwalsh849/rule0-sdid#3`)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid._spec_numeric import (
    _extract_schema_numeric_signature,
    audit_schema_bounds_api_drift,
    audit_schema_numeric_bounds_and_units,
)
from sdid._spec_yaml import SpecGuardError
from sdid.config import load_config
from sdid.spec import (
    audit_spec_api_drift,
    compile_index,
    main as spec_main,
    validate_spec,
)


def _git_init_and_commit(root: Path, msg: str = "chore: init") -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", msg], check=True, capture_output=True)


def _git_commit_all(root: Path, msg: str) -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", msg], check=True, capture_output=True)


def _write_robotics_repo(
    root: Path,
    *,
    monorepo: bool = False,
    enforce_bounds: bool = True,
    enforce_units: bool = True,
    ratchet_path: str | None = None,
    schema_props: dict | None = None,
    cap_body_extra: str = "",
) -> None:
    src_dir = "backend/src" if monorepo else "src"
    test_dir = "backend/tests" if monorepo else "tests"
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    spec_cfg: dict = {
        "spec_dir": "spec",
        "enforce_numeric_bounds": enforce_bounds,
        "enforce_si_units": enforce_units,
    }
    if ratchet_path is not None:
        spec_cfg["numeric_audit_ratchet"] = ratchet_path
    (root / ".agents" / "sdid.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "robotics-demo",
                "rule0": {"scan_dirs": [src_dir], "strict_src_dirs": [src_dir]},
                "test_audit": {"test_dirs": [test_dir]},
                "spec": spec_cfg,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / src_dir).mkdir(parents=True, exist_ok=True)
    (root / src_dir / "controller.py").write_text(
        "MAX_VELOCITY_MPS = 12.0\n\ndef clamp_vel(v: float) -> float:\n    return v\n",
        encoding="utf-8",
    )
    (root / test_dir).mkdir(parents=True, exist_ok=True)
    (root / test_dir / "test_controller.py").write_text(
        "import unittest\n\nclass TestCtrl(unittest.TestCase):\n    def test_ok(self) -> None:\n        self.assertTrue(True)\n",
        encoding="utf-8",
    )
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "motion_ctrl",
                        "name": "Motion Controller",
                        "tier": "core",
                        "purpose": "Velocity and attitude control.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": [f"{src_dir}/*.py"],
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    props = schema_props or {
        "max_velocity": {"type": "number", "minimum": 0.0, "maximum": 15.0, "x-si-unit": "m/s"},
        "yaw_limit": {"type": "number", "minimum": -180.0, "maximum": 180.0, "unit": "deg", "x-si-equivalent": "rad"},
        "retry_count": {"type": "integer", "minimum": 0, "maximum": 5, "x-si-unit": "count"},
    }
    (root / "spec" / "schemas" / "controller.schema.json").write_text(
        json.dumps({"title": "ControllerConfig", "type": "object", "properties": props}, indent=2),
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\nid: CAP-001\ntitle: Motion Control\nstatus: implemented\nowner_node: motion_ctrl\ntier: core\n"
        "schemas: [spec/schemas/controller.schema.json]\ndecisions: []\ncontracts: []\n"
        "source_issues: []\nsource_prs: []\n---\n\n"
        "## Purpose & Behavior\nControls velocity with `max_velocity = 12.0 m/s` and `timeout = 0.5 s`.\n"
        f"{cap_body_extra}\n"
        "## Fail-Closed Invariants\nRejects out-of-range inputs.\n\n"
        "## Abstract Operator Affordances\nCLI setpoint.\n",
        encoding="utf-8",
    )


class TestNumericBoundsAndSIUnits(unittest.TestCase):
    def test_disabled_by_default_has_zero_impact_on_unbounded_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_robotics_repo(
                root,
                enforce_bounds=False,
                enforce_units=False,
                schema_props={"unbounded_scalar": {"type": "number"}},
                cap_body_extra="Unannotated `naked_limit = 42` is ignored when disabled.\n",
            )
            res = validate_spec(root)
            self.assertTrue(res["ok"], res["errors"])

            # Ad-hoc CLI --check-numeric-bounds / --check-si-units flags activate enforcement on demand
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(["--repo-root", str(root), "--check-numeric-bounds", "--check-si-units", "--json"])
            self.assertEqual(rc, 1, buf.getvalue())
            errs = json.loads(buf.getvalue())["check"]["errors"]
            self.assertTrue(any("[SpecNumericBounds]" in e for e in errs), errs)
            self.assertTrue(any("[SpecSIUnit]" in e for e in errs), errs)
            self.assertTrue(any("[SpecLiteralSIUnit]" in e for e in errs), errs)

    def test_schema_numeric_bounds_si_units_and_ratchet_dual_profile(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                # 1. Compliant SI + legacy-with-x-si-equivalent + dimensionless passes cleanly
                _write_robotics_repo(root, monorepo=monorepo, enforce_bounds=True, enforce_units=True)
                res_ok = validate_spec(root)
                self.assertTrue(res_ok["ok"], res_ok["errors"])

                # 2. One-sided bound + missing unit + legacy unit without x-si-equivalent fail closed
                schema_path = root / "spec" / "schemas" / "controller.schema.json"
                schema_path.write_text(
                    json.dumps(
                        {
                            "title": "ControllerConfig",
                            "type": "object",
                            "properties": {
                                "one_sided": {"type": "number", "minimum": 0.0, "x-si-unit": "m/s"},
                                "no_unit": {"type": "number", "minimum": 0.0, "maximum": 10.0},
                                "legacy_no_equiv": {"type": "number", "minimum": 0.0, "maximum": 500.0, "unit": "ms"},
                                "nested": {
                                    "type": "object",
                                    "properties": {
                                        "bad_unit": {"type": "number", "minimum": 1, "maximum": 5, "x-si-unit": "furlongs"}
                                    },
                                },
                            },
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                res_fail = validate_spec(root)
                self.assertFalse(res_fail["ok"])
                self.assertTrue(any("[SpecNumericBounds]" in e and "one_sided" in e for e in res_fail["errors"]), res_fail["errors"])
                self.assertTrue(any("[SpecSIUnit]" in e and "no_unit" in e for e in res_fail["errors"]), res_fail["errors"])
                self.assertTrue(any("[SpecSIUnit]" in e and "legacy_no_equiv" in e and "x-si-equivalent" in e for e in res_fail["errors"]), res_fail["errors"])
                self.assertTrue(any("[SpecSIUnit]" in e and "bad_unit" in e for e in res_fail["errors"]), res_fail["errors"])

                # 3. Brownfield monotonic ratchet allows grandfathered keys while rejecting any new unratcheted violation
                ratchet_file = root / "spec" / "numeric_ratchet.json"
                ratchet_file.write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "bounds_allowlist": ["spec/schemas/controller.schema.json#properties.one_sided"],
                            "units_allowlist": [
                                "spec/schemas/controller.schema.json#properties.no_unit",
                                "spec/schemas/controller.schema.json#properties.legacy_no_equiv",
                                "spec/schemas/controller.schema.json#properties.nested.properties.bad_unit",
                            ],
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                cfg_path = root / ".agents" / "sdid.json"
                cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
                cfg_doc["spec"]["numeric_audit_ratchet"] = "spec/numeric_ratchet.json"
                cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

                res_ratcheted = validate_spec(root)
                self.assertTrue(res_ratcheted["ok"], res_ratcheted["errors"])

                # Adding a brand-new unbounded field NOT in the ratchet fails closed immediately
                cur_schema = json.loads(schema_path.read_text(encoding="utf-8"))
                cur_schema["properties"]["new_unbounded"] = {"type": "number", "x-si-unit": "m"}
                schema_path.write_text(json.dumps(cur_schema, indent=2), encoding="utf-8")
                res_new_fail = validate_spec(root)
                self.assertFalse(res_new_fail["ok"])
                self.assertTrue(
                    any("[SpecNumericBounds]" in e and "new_unbounded" in e for e in res_new_fail["errors"]),
                    res_new_fail["errors"],
                )

    def test_markdown_literal_unit_audit_and_invalid_bounds_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_robotics_repo(
                root,
                enforce_bounds=True,
                enforce_units=True,
                schema_props={
                    "inverted": {"type": "number", "minimum": 10.0, "maximum": 5.0, "x-si-unit": "m"},
                    "bool_bound": {"type": "number", "minimum": False, "maximum": 5.0, "x-si-unit": "m"},
                    "excl_equal": {"type": "number", "exclusiveMinimum": 5.0, "maximum": 5.0, "x-si-unit": "m"},
                },
                cap_body_extra=(
                    "Bare literal `cruise_speed = 8.5` must fail closed.\n"
                    "Exempt literal `retry_factor = 3` (sdid-unit-ok) is allowed.\n"
                ),
            )
            res = validate_spec(root)
            self.assertFalse(res["ok"])
            self.assertTrue(any("[SpecNumericBounds]" in e and "inverted" in e for e in res["errors"]), res["errors"])
            self.assertTrue(any("[SpecNumericBounds]" in e and "bool_bound" in e for e in res["errors"]), res["errors"])
            self.assertTrue(any("[SpecNumericBounds]" in e and "excl_equal" in e for e in res["errors"]), res["errors"])
            self.assertTrue(any("[SpecLiteralSIUnit]" in e and "cruise_speed" in e for e in res["errors"]), res["errors"])
            self.assertFalse(any("retry_factor" in e for e in res["errors"]), res["errors"])
            # Negative assertion verifying invalid config ratchet fails closed
            cfg_path = root / ".agents" / "sdid.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["numeric_audit_ratchet"] = "spec/does_not_exist.json"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")
            res_missing = validate_spec(root)
            self.assertFalse(res_missing["ok"])
            self.assertTrue(any("[SpecNumericRatchet]" in e for e in res_missing["errors"]), res_missing["errors"])

    def test_api_drift_requires_negative_boundary_tests_and_strips_ratchet_on_modified_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_robotics_repo(
                root,
                enforce_bounds=True,
                enforce_units=True,
                ratchet_path="spec/numeric_ratchet.json",
                schema_props={
                    "max_velocity": {"type": "number", "minimum": 0.0, "maximum": 15.0, "x-si-unit": "m/s"},
                    "legacy_gain": {"type": "number", "minimum": 0.0, "x-si-unit": "ratio"},
                },
            )
            (root / "spec" / "numeric_ratchet.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "bounds_allowlist": ["spec/schemas/controller.schema.json#properties.legacy_gain"],
                        "units_allowlist": [],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])
            _git_init_and_commit(root, "chore: baseline robotics spec")

            subprocess.run(["git", "-C", str(root), "checkout", "-b", "feat/raise-vel"], check=True, capture_output=True)

            # 1. Modify max_velocity maximum without touching tests -> [SpecBoundsDrift]
            schema_path = root / "spec" / "schemas" / "controller.schema.json"
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["properties"]["max_velocity"]["maximum"] = 20.0
            # Also modify legacy_gain (still missing maximum) -> ratchet exemption stripped on modified property!
            doc["properties"]["legacy_gain"]["minimum"] = 1.0
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            _git_commit_all(root, "feat: change bounds without boundary tests")

            viols_no_test = audit_spec_api_drift(root, base_ref="main")
            self.assertTrue(any("[SpecBoundsDrift]" in v and "without updating tests" in v for v in viols_no_test), viols_no_test)
            self.assertTrue(any("[SpecNumericBounds]" in v and "legacy_gain" in v for v in viols_no_test), viols_no_test)

            # 2. Fix legacy_gain upper bound and update tests with positive-only assertion -> still flags missing negative boundary test
            doc["properties"]["legacy_gain"]["maximum"] = 10.0
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            (root / "tests" / "test_controller.py").write_text(
                "import unittest\n\nclass TestCtrl(unittest.TestCase):\n    def test_valid_vel(self) -> None:\n        self.assertEqual(20.0, 20.0)\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])
            _git_commit_all(root, "test: positive-only test update")

            viols_pos_only = audit_spec_api_drift(root, base_ref="main")
            self.assertTrue(any("[SpecBoundsDrift]" in v and "negative boundary" in v for v in viols_pos_only), viols_pos_only)

            # 3. Add negative boundary test verifying out-of-range/NaN fails closed -> passes cleanly!
            (root / "tests" / "test_controller.py").write_text(
                "import unittest\n\nclass TestCtrl(unittest.TestCase):\n"
                "    def test_rejects_out_of_range_and_nan(self) -> None:\n"
                "        with self.assertRaises(ValueError):\n"
                "            raise ValueError('velocity > maximum')\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "test: add fail-closed negative boundary assertions")

            viols_ok = audit_spec_api_drift(root, base_ref="main")
            self.assertEqual(viols_ok, [])

    def test_malformed_and_escaping_schema_files_fail_closed_in_numeric_audits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir()
            _write_robotics_repo(root, enforce_bounds=True, enforce_units=True)
            cfg = load_config(root)

            # 1. Malformed JSON schema file fails closed with [SpecSchemaNumeric].
            (root / "spec" / "schemas" / "broken.schema.json").write_text("{not-json", encoding="utf-8")
            errs_malformed: list[str] = []
            audit_schema_numeric_bounds_and_units(root / "spec", root, "spec", cfg, errs_malformed)
            self.assertTrue(
                any("[SpecSchemaNumeric]" in e and "broken.schema.json" in e for e in errs_malformed),
                errs_malformed,
            )
            (root / "spec" / "schemas" / "broken.schema.json").unlink()

            # 2. Root-escaping symlink schema file fails closed with [SpecSchemaNumeric].
            outside = base / "outside.schema.json"
            outside.write_text('{"type": "object", "properties": {}}', encoding="utf-8")
            escape_link = root / "spec" / "schemas" / "escape.schema.json"
            escape_link.symlink_to(outside)
            errs_escape: list[str] = []
            audit_schema_numeric_bounds_and_units(root / "spec", root, "spec", cfg, errs_escape)
            self.assertTrue(
                any("[SpecSchemaNumeric]" in e and "escape.schema.json" in e for e in errs_escape),
                errs_escape,
            )
            escape_link.unlink()

            # 3. Malformed base or HEAD schema JSON fails closed with [SpecBoundsDrift].
            with self.assertRaises(SpecGuardError):
                _extract_schema_numeric_signature("{not-json", source="test.schema.json")

            def _fake_git_show(_root: Path, rev: str, rel: str) -> str:
                if rev == "HEAD":
                    return json.dumps(
                        {
                            "type": "object",
                            "properties": {
                                "max_velocity": {"type": "number", "minimum": 0.0, "maximum": 15.0, "x-si-unit": "m/s"}
                            },
                        }
                    )
                return "{corrupt-base-json"

            drift_viols = audit_schema_bounds_api_drift(
                root,
                cfg,
                spec_rel="spec",
                diff_entries=[("M", "spec/schemas/controller.schema.json", "spec/schemas/controller.schema.json")],
                git_show_fn=_fake_git_show,
                merge_base="abc1234",
            )
            self.assertTrue(
                any("[SpecBoundsDrift]" in v and "malformed JSON" in v for v in drift_viols),
                drift_viols,
            )

    def test_issue_53_markdown_false_positives_si_suffixes_derived_units_and_ratchet(self) -> None:
        """Issue #53: hex/prose/math filters, SI-suffixed params, expanded VALID_SI_UNITS, and markdown ratchet."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_robotics_repo(
                root,
                enforce_bounds=True,
                enforce_units=True,
                schema_props={
                    "tx_power": {"type": "number", "minimum": -40.0, "maximum": 30.0, "x-si-unit": "dBm"},
                    "solar_irradiance": {"type": "number", "minimum": 0.0, "maximum": 1400.0, "x-si-unit": "W/m^2"},
                    "laser_fluence": {"type": "number", "minimum": 0.0, "maximum": 100.0, "x-si-unit": "J/m^2"},
                    "path_curvature": {"type": "number", "minimum": 0.0, "maximum": 10.0, "x-si-unit": "1/m"},
                    "ground_sample_dist": {"type": "number", "minimum": 0.001, "maximum": 5.0, "x-si-unit": "m/px"},
                    "ring_buffer_kb": {"type": "integer", "minimum": 1, "maximum": 1024, "x-si-unit": "KB"},
                    "cache_cap": {"type": "integer", "minimum": 1, "maximum": 4096, "x-si-unit": "MiB"},
                    "disk_quota": {"type": "integer", "minimum": 1, "maximum": 512, "x-si-unit": "GB"},
                },
                cap_body_extra=(
                    "Digest: `sha256 = 0c88362b62b1bc82` and hex `mask_hex = 0x1a2b3c4d`.\n"
                    "Condition: `fallback_val = 0 if degraded else 1` and `retry_opt = 2 or 3`.\n"
                    "Algebra: `poly_y = 2ax` and `noise_sigma = 3*mu` and `scaled_z = 4 * delta`.\n"
                    "SI-suffixed params: `lookahead_m = 1.5`, `max_decel_mps2 = 3.5`, "
                    "`reaction_time_s = 0.35`, `target_speed_mps = 1.6`, `sample_rate_hz = 20`, "
                    "`tx_gain_dbm = 14.0`, `img_width_px = 1920`, `error_rate_pct = 1.5`, `retry_count = 3`.\n"
                    "Expanded derived units: `tx_power = 20 dBm`, `flux = 800 W/m^2`, `fluence = 1.2 J/m^2`, "
                    "`curvature = 0.25 1/m`, `gsd = 0.05 m/px`, `buf = 64 KiB`, `ram = 2 GiB`, `log = 10 MB`.\n"
                ),
            )
            res_clean = validate_spec(root)
            self.assertTrue(res_clean["ok"], res_clean["errors"])

            # Negative: unrecognized unit on SI-suffixed param MUST still fail closed
            dec_hdr = (
                "---\nid: DEC-010\ntitle: Legacy Thresholds\nstatus: accepted\n"
                "affected_nodes: [motion_ctrl]\ncapabilities: []\n"
                "evidence_refs: [unit_test]\nreopen_triggers: ['Legacy threshold changes']\n"
                "anti_specs: ['Never drop unit checks on edited lines']\n"
                "source_issues: []\nsource_prs: []\n---\n\n"
            )
            dec_path = root / "spec" / "decisions" / "DEC-010.md"
            dec_path.write_text(
                dec_hdr
                + "## Context & Evidence\nHistorical accepted decision.\n\n"
                "## Decision\n"
                "Legacy bare `legacy_threshold = 42`.\n"
                "Bad unit on suffixed param `lookahead_m = 1.5 furlongs`.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            res_fail = validate_spec(root)
            self.assertFalse(res_fail["ok"])
            self.assertTrue(any("legacy_threshold" in e for e in res_fail["errors"]), res_fail["errors"])
            self.assertTrue(any("furlongs" in e for e in res_fail["errors"]), res_fail["errors"])

            # Brownfield markdown ratchet allows grandfathered DEC-010#legacy_threshold while still rejecting lookahead_m=1.5 furlongs
            dec_path.write_text(
                dec_hdr
                + "## Context & Evidence\nHistorical accepted decision.\n\n"
                "## Decision\n"
                "Legacy bare `legacy_threshold = 42`.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            (root / "spec" / "numeric_ratchet.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "bounds_allowlist": [],
                        "units_allowlist": ["spec/decisions/DEC-010.md#legacy_threshold"],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            cfg_path = root / ".agents" / "sdid.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["numeric_audit_ratchet"] = "spec/numeric_ratchet.json"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

            self.assertTrue(validate_spec(root)["ok"], validate_spec(root)["errors"])
            self.assertTrue(compile_index(root)["ok"])
            _git_init_and_commit(root, "chore: baseline with ratcheted legacy markdown threshold")

            # Editing the ratcheted markdown line in a PR diff strips its ratchet exemption fail-closed!
            subprocess.run(["git", "-C", str(root), "checkout", "-b", "feat/edit-dec"], check=True, capture_output=True)
            dec_path.write_text(
                dec_hdr
                + "## Context & Evidence\nHistorical accepted decision.\n\n"
                "## Decision\n"
                "Legacy bare `legacy_threshold = 99`.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])
            _git_commit_all(root, "docs(spec): modify ratcheted threshold line without adding unit")

            drift_viols = audit_spec_api_drift(root, base_ref="main")
            self.assertTrue(
                any("[SpecLiteralSIUnit]" in v and "legacy_threshold" in v for v in drift_viols),
                drift_viols,
            )


if __name__ == "__main__":
    unittest.main()
