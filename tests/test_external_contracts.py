"""Unit & negative tests for external upstream protocol/vendor contract locks (`sdid/external_contracts.py`, `#38`)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid.config import load_config
from sdid.external_contracts import (
    compute_artifact_sha256,
    diff_external_lock,
    extract_external_spec,
    load_external_lock,
    register_external_extractor,
    render_external_diff_markdown,
    verify_enum_exhaustiveness,
    verify_external_locks,
)
from sdid.rule0_plugin import SdidPlugin
from sdid.spec import compile_index, main as spec_main


def _init_git_repo(root: Path) -> str:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)
    proc = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def _write_minimal_repo(root: Path) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "crates" / "core" / "src").mkdir(parents=True, exist_ok=True)
    (root / "vendor").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "capabilities").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
    (root / ".agents").mkdir(parents=True, exist_ok=True)

    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                "spec": {"spec_dir": "spec"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "src" / "ingest.py").write_text(
        "class RecordValidator:\n"
        "    def reject_unknown(self, code: str) -> None:\n"
        "        raise ValueError(code)\n\n"
        "def parse_record(raw: str) -> dict:\n"
        "    return {'raw': raw}\n",
        encoding="utf-8",
    )
    (root / "crates" / "core" / "src" / "wire.rs").write_text(
        "// fn commented_out_only() {}\n"
        "pub enum WireResult {\n"
        "    Accepted,\n"
        "    Denied,\n"
        "    Failed,\n"
        "}\n"
        "pub fn handle_ack(r: WireResult) -> bool {\n"
        "    match r {\n"
        "        WireResult::Accepted => true,\n"
        "        WireResult::Denied | WireResult::Failed => false,\n"
        "    }\n"
        "}\n"
        "pub fn fail_closed_sensor_fault() {}\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_ingest.py").write_text(
        "import unittest\n"
        "class T(unittest.TestCase):\n"
        "    def test_ok(self):\n"
        "        self.assertTrue(True)\n",
        encoding="utf-8",
    )
    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core",
                        "name": "Core",
                        "tier": "core",
                        "purpose": "Core ingest",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/*.py"],
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Core Ingest\n"
        "status: implemented\n"
        "owner_node: core\n"
        "tier: core\n"
        "schemas: []\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: []\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nIngest records.\n\n"
        "## Fail-Closed Invariants\nReject unknown codes.\n\n"
        "## Abstract Operator Affordances\nStatus telemetry.\n",
        encoding="utf-8",
    )
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Pin External Protocols\n"
        "status: accepted\n"
        "evidence_refs: [test:tests/test_ingest.py]\n"
        "reopen_triggers: ['Upstream protocol major version change']\n"
        "anti_specs: ['Never silently drop unknown wire error codes']\n"
        "capabilities: [CAP-001]\n"
        "source_issues: []\n"
        "source_prs: []\n"
        "---\n\n"
        "## Context & Evidence\nPinned.\n\n"
        "## Decision\nPin protocols.\n\n"
        "## Anti-Specs (Do Not Rebuild)\nNever drop error codes.\n",
        encoding="utf-8",
    )


_WIRE_XML_V1 = """<protocol>
  <version>2.0.0</version>
  <enums>
    <enum name="WIRE_RESULT">
      <entry value="0" name="ACCEPTED"/>
      <entry value="2" name="DENIED"/>
      <entry value="4" name="FAILED"/>
      <entry value="5" name="IN_PROGRESS"/>
    </enum>
    <enum name="SENSOR_HEALTH" bitmask="true">
      <entry value="1" name="GYRO_OK"/>
      <entry value="2" name="ACCEL_OK"/>
    </enum>
  </enums>
  <messages>
    <message id="77" name="COMMAND_ACK" crc_extra="143">
      <field type="uint16_t" name="command"/>
      <field type="uint8_t" name="result" enum="WIRE_RESULT"/>
    </message>
  </messages>
</protocol>
"""


def _write_valid_lock(root: Path) -> Path:
    xml_path = root / "vendor" / "wire_v1.xml"
    xml_path.write_text(_WIRE_XML_V1, encoding="utf-8")
    xml_sha = compute_artifact_sha256(xml_path)
    extracted = extract_external_spec(xml_path)

    lock_doc = {
        "schema_version": "1.0",
        "contracts": [
            {
                "contract_id": "EXT-WIRE-V2",
                "upstream_source": "https://example.org/wire/v2.0.0/protocol.xml",
                "pinned_version": "2.0.0",
                "source_sha256": xml_sha,
                "source_artifact_path": "vendor/wire_v1.xml",
                "format": "xml_dialect",
                "messages_or_schemas": extracted["messages_or_schemas"],
                "error_and_status_enums": extracted["error_and_status_enums"],
                "dispositions": {
                    "WIRE_RESULT": {
                        "ACCEPTED": {"action": "handle", "handler_ref": "crates/core/src/wire.rs::handle_ack"},
                        "DENIED": {"action": "fail_closed", "handler_ref": "crates/core/src/wire.rs::WireResult::Denied"},
                        "FAILED": {"action": "fail_closed", "handler_ref": "crates/core/src/wire.rs::WireResult::Failed"},
                        "IN_PROGRESS": {"action": "explicit_ignore", "rationale": "Interim heartbeat progress ack"},
                    },
                    "SENSOR_HEALTH": {
                        "GYRO_OK": {"action": "fail_closed", "handler_ref": "crates/core/src/wire.rs::fail_closed_sensor_fault"},
                        "ACCEL_OK": {"action": "fail_closed", "handler_ref": "crates/core/src/wire.rs::fail_closed_sensor_fault"},
                    },
                },
            },
            {
                "contract_id": "EXT-VENDOR-FEED",
                "upstream_source": "https://example.org/vendor/feed-v1.json",
                "pinned_version": "2026-01",
                "source_sha256": "a" * 64,
                "messages_or_schemas": {
                    "ObstacleRow": {"fields": {"id": {"type": "string"}, "status": {"type": "string"}}}
                },
                "error_and_status_enums": {
                    "RECORD_STATUS": {"0": "VERIFIED", "1": "UNVERIFIED"}
                },
                "dispositions": {
                    "RECORD_STATUS": {
                        "VERIFIED": {"action": "handle", "handler_ref": "src/ingest.py::parse_record"},
                        "UNVERIFIED": {"action": "fail_closed", "handler_ref": "src/ingest.py::RecordValidator.reject_unknown"},
                    }
                },
            },
        ],
    }
    lock_p = root / "spec" / "external_contracts.lock.json"
    lock_p.write_text(json.dumps(lock_doc, indent=2) + "\n", encoding="utf-8")
    return lock_p


class TestExternalContractLocks(unittest.TestCase):
    def test_verify_external_locks_xml_json_tabular_and_polyglot_handlers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            self.assertTrue(compile_index(root)["ok"])
            cfg = load_config(root)

            # Repo without external_contracts.lock.json: on_verify has zero impact & does not run check_external_locks
            head_sha = _init_git_repo(root)
            plugin = SdidPlugin()
            ver_no_lock = plugin.on_verify(root, cfg, staged=False, base_ref=None, use_cache=False)
            self.assertIsNotNone(ver_no_lock)
            self.assertTrue(ver_no_lock["ok"], ver_no_lock)
            self.assertNotIn("check_external_locks", ver_no_lock["checks_run"])

            # Add valid external_contracts.lock.json (Rust + Python handler refs, bitmask + standard enums)
            lock_p = _write_valid_lock(root)
            loaded = load_external_lock(lock_p)
            self.assertEqual(len(loaded["contracts"]), 2)
            for c in loaded["contracts"]:
                self.assertEqual(verify_enum_exhaustiveness(c, repo_root=root), [])

            res = verify_external_locks(root, config=cfg)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verified_contracts"], 2)

            # CLI --check-external-locks --json passes
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_main(["--repo-root", str(root), "--check-external-locks", "--json"])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertTrue(json.loads(buf.getvalue())["check_external_locks"]["ok"])

            # Auto-activates in SdidPlugin.on_verify() and on_review_pack() Pillar 1
            ver_with_lock = plugin.on_verify(root, cfg, staged=False, base_ref=None, use_cache=False)
            self.assertTrue(ver_with_lock["ok"], ver_with_lock)
            self.assertIn("check_external_locks", ver_with_lock["checks_run"])

            rp = plugin.on_review_pack(
                root,
                cfg,
                {
                    "eff_base_ref": "main",
                    "merge_base_sha": head_sha,
                    "git_head_sha": head_sha,
                    "diff_entries": [],
                },
            )
            self.assertTrue(rp["pillar_design"]["ok"], rp["pillar_design"])
            self.assertTrue(rp["pillar_design"]["external_contracts"]["ok"])
            self.assertEqual(rp["pillar_design"]["external_contracts"]["verified_contracts"], 2)

            # Built-in json_schema, tabular, and custom extractors
            js_p = root / "vendor" / "vendor.schema.json"
            js_p.write_text(
                json.dumps(
                    {
                        "title": "VendorMsg",
                        "type": "object",
                        "required": ["code"],
                        "properties": {
                            "code": {"type": "string", "enum": ["OK", "ERR_TIMEOUT"]},
                            "height_m": {"type": "number", "minimum": 0, "maximum": 1000},
                        },
                    }
                ),
                encoding="utf-8",
            )
            ex_js = extract_external_spec(js_p)
            self.assertIn("VendorMsg", ex_js["messages_or_schemas"])
            self.assertEqual(ex_js["error_and_status_enums"]["VendorMsg.code"], {"0": "OK", "1": "ERR_TIMEOUT"})

            csv_p = root / "vendor" / "fixed_width.csv"
            csv_p.write_text(
                "column,type,start,width,enum_values\n"
                "obs_id,str,1,10,\n"
                "lighting,enum,11,1,R|D|N\n",
                encoding="utf-8",
            )
            ex_csv = extract_external_spec(csv_p)
            self.assertEqual(ex_csv["error_and_status_enums"]["lighting"], {"0": "R", "1": "D", "2": "N"})

            register_external_extractor(
                "custom_demo",
                lambda p: {"messages_or_schemas": {"M": {"fields": {"x": "u8"}}}, "error_and_status_enums": {}},
            )
            ex_custom = extract_external_spec(csv_p, extractor="custom_demo")
            self.assertIn("M", ex_custom["messages_or_schemas"])

    def test_diff_external_lock_detects_enum_checksum_and_field_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            _write_valid_lock(root)

            # 1) Identical candidate -> ok=True, classification='no_change'
            same_res = diff_external_lock(root, "EXT-WIRE-V2", "vendor/wire_v1.xml")
            self.assertTrue(same_res["ok"], same_res)
            self.assertEqual(same_res["classification"], "no_change")

            # 2) Additive candidate with a new unhandled enum member -> fails closed (disposition_required)
            cand_add = root / "vendor" / "wire_v2_add.xml"
            cand_add.write_text(
                _WIRE_XML_V1.replace(
                    '<entry value="5" name="IN_PROGRESS"/>',
                    '<entry value="5" name="IN_PROGRESS"/>\n      <entry value="6" name="CANCELLED"/>',
                ),
                encoding="utf-8",
            )
            add_res = diff_external_lock(root, "EXT-WIRE-V2", cand_add)
            self.assertFalse(add_res["ok"])
            self.assertEqual(add_res["classification"], "disposition_required")
            self.assertEqual(add_res["added_enum_members"], [{"enum": "WIRE_RESULT", "code": "6", "member": "CANCELLED"}])
            self.assertEqual(add_res["unaddressed_enum_members"], [{"enum": "WIRE_RESULT", "code": "6", "member": "CANCELLED"}])

            buf_md = io.StringIO()
            with redirect_stdout(buf_md):
                rc_add = spec_main(
                    ["--repo-root", str(root), "--diff-external-lock", "EXT-WIRE-V2", "--candidate", str(cand_add)]
                )
            self.assertEqual(rc_add, 1)
            self.assertIn("CANCELLED", buf_md.getvalue())
            self.assertIn("BLOCKED", buf_md.getvalue())

            # 3) Breaking candidate: crc_extra drift, removed member, changed code, renamed member, field type mutation
            cand_brk = root / "vendor" / "wire_v3_break.xml"
            cand_brk.write_text(
                """<protocol>
  <version>3.0.0</version>
  <enums>
    <enum name="WIRE_RESULT">
      <entry value="0" name="ACCEPTED"/>
      <entry value="2" name="REJECTED_HARD"/>
      <entry value="9" name="FAILED"/>
    </enum>
    <enum name="SENSOR_HEALTH" bitmask="true">
      <entry value="1" name="GYRO_OK"/>
      <entry value="2" name="ACCEL_OK"/>
    </enum>
  </enums>
  <messages>
    <message id="77" name="COMMAND_ACK" crc_extra="201">
      <field type="uint32_t" name="command"/>
    </message>
  </messages>
</protocol>
""",
                encoding="utf-8",
            )
            brk_res = diff_external_lock(root, "EXT-WIRE-V2", cand_brk)
            self.assertFalse(brk_res["ok"])
            self.assertEqual(brk_res["classification"], "breaking")
            self.assertEqual(brk_res["changed_checksums"], [{"message": "COMMAND_ACK", "old": 143, "new": 201}])
            self.assertTrue(any(x["member"] == "FAILED" and x["new_code"] == "9" for x in brk_res["changed_enum_codes"]))
            self.assertTrue(
                any(x["old_member"] == "DENIED" and x["new_member"] == "REJECTED_HARD" for x in brk_res["renamed_enum_members"])
            )
            self.assertTrue(any(x["member"] == "IN_PROGRESS" for x in brk_res["removed_enum_members"]))
            self.assertTrue(any(x["field"] == "result" for x in brk_res["removed_fields"]))
            self.assertTrue(any(x["field"] == "command" for x in brk_res["changed_fields"]))
            md = render_external_diff_markdown(brk_res)
            self.assertIn("CRC_EXTRA", md)

    def test_external_lock_rejects_unhandled_enum_stale_disp_bad_digest_and_missing_handlers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            self.assertTrue(compile_index(root)["ok"])
            lock_p = _write_valid_lock(root)
            head_sha = _init_git_repo(root)
            cfg = load_config(root)

            # Mutate vendored XML on disk -> source_sha256 digest mismatch fails closed
            (root / "vendor" / "wire_v1.xml").write_text(_WIRE_XML_V1 + "\n<!-- drift -->\n", encoding="utf-8")
            drift_res = verify_external_locks(root, config=cfg)
            self.assertFalse(drift_res["ok"])
            self.assertTrue(any("[ExternalContractDigest]" in e for e in drift_res["errors"]), drift_res["errors"])

            # Restore vendored XML and inject multiple disposition/handler defects
            (root / "vendor" / "wire_v1.xml").write_text(_WIRE_XML_V1, encoding="utf-8")
            doc = json.loads(lock_p.read_text(encoding="utf-8"))
            c0 = doc["contracts"][0]
            # 1) Unhandled enum member (drop FAILED)
            del c0["dispositions"]["WIRE_RESULT"]["FAILED"]
            # 2) Stale disposition member not in enum
            c0["dispositions"]["WIRE_RESULT"]["PHANTOM_CODE"] = {"action": "explicit_ignore", "rationale": "stale"}
            # 3) explicit_ignore with empty rationale
            c0["dispositions"]["WIRE_RESULT"]["IN_PROGRESS"] = {"action": "explicit_ignore", "rationale": "   "}
            # 4) Rust handler ref pointing only to a commented-out function
            c0["dispositions"]["WIRE_RESULT"]["ACCEPTED"] = {
                "action": "handle",
                "handler_ref": "crates/core/src/wire.rs::commented_out_only",
            }
            # 5) Python handler ref pointing to missing symbol + path traversal
            c1 = doc["contracts"][1]
            c1["dispositions"]["RECORD_STATUS"]["VERIFIED"] = {
                "action": "handle",
                "handler_ref": "src/ingest.py::does_not_exist",
            }
            c1["dispositions"]["RECORD_STATUS"]["UNVERIFIED"] = {
                "action": "fail_closed",
                "handler_ref": "../../etc/passwd",
            }
            lock_p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

            bad_res = verify_external_locks(root, config=cfg)
            self.assertFalse(bad_res["ok"])
            errs = bad_res["errors"]
            self.assertTrue(any("[ExternalContractEnumUnhandled]" in e and "FAILED" in e for e in errs), errs)
            self.assertTrue(any("[ExternalContractDispositionStale]" in e and "PHANTOM_CODE" in e for e in errs), errs)
            self.assertTrue(any("[ExternalContractDispositionInvalid]" in e and "explicit_ignore" in e for e in errs), errs)
            self.assertTrue(any("[ExternalContractHandlerMissing]" in e and "commented_out_only" in e for e in errs), errs)
            self.assertTrue(any("[ExternalContractHandlerMissing]" in e and "does_not_exist" in e for e in errs), errs)
            self.assertTrue(any("[ExternalContractHandlerMissing]" in e and "escape" in e.lower() for e in errs), errs)

            # Both SdidPlugin.on_verify() and on_review_pack() fail closed when lockfile is broken
            plugin = SdidPlugin()
            ver_bad = plugin.on_verify(root, cfg, staged=False, base_ref=None, use_cache=False)
            self.assertFalse(ver_bad["ok"])
            self.assertTrue(any("[ExternalContractEnumUnhandled]" in v for v in ver_bad["violations"]))

            rp_bad = plugin.on_review_pack(
                root,
                cfg,
                {
                    "eff_base_ref": "main",
                    "merge_base_sha": head_sha,
                    "git_head_sha": head_sha,
                    "diff_entries": [],
                },
            )
            self.assertFalse(rp_bad["pillar_design"]["ok"])
            self.assertFalse(rp_bad["pillar_design"]["external_contracts"]["ok"])

            # Unsafe XML DOCTYPE/ENTITY declaration rejected fail-closed
            xxe_p = root / "vendor" / "xxe.xml"
            xxe_p.write_text('<!DOCTYPE foo [<!ENTITY xxe "bad">]><protocol/>', encoding="utf-8")
            with self.assertRaises(ValueError):
                extract_external_spec(xxe_p)
            xxe_diff = diff_external_lock(root, "EXT-WIRE-V2", xxe_p)
            self.assertFalse(xxe_diff["ok"])
            self.assertTrue(any("DOCTYPE/ENTITY" in e for e in xxe_diff["errors"]))


if __name__ == "__main__":
    unittest.main()
