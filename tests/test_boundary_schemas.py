"""Unit tests for contract-driven external boundary JSON-Schema validation and parity (rwalsh849/rule0-sdid#7)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

from sdid.spec import compile_index, validate_spec


def _write_minimal_spec_repo(root: Path, *, spec_extra: dict) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    spec_cfg = {"spec_dir": "spec", "enforce_numeric_bounds": True, **spec_extra}
    (root / ".agents" / "sdid.json").write_text(
        json.dumps({"schema_version": "1.0", "repo_name": "boundary-test", "spec": spec_cfg}, indent=2),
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
                        "id": "api_gateway",
                        "name": "API Gateway",
                        "tier": "interface",
                        "purpose": "Validates external HTTP request payloads.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": [],
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "search_request.schema.json").write_text(
        json.dumps(
            {
                "title": "SearchRequest",
                "type": "object",
                "properties": {
                    "top_k": {"type": "integer", "minimum": 1, "maximum": 100, "x-si-unit": "count"},
                    "min_score": {"type": "number", "minimum": 0.0, "maximum": 1.0, "x-si-unit": "ratio"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\nid: CAP-001\ntitle: Search Request Boundary\nstatus: implemented\nowner_node: api_gateway\ntier: interface\n"
        "schemas: [spec/schemas/search_request.schema.json]\ndecisions: []\ncontracts: []\nsource_issues: []\nsource_prs: []\n---\n\n"
        "## Purpose & Behavior\nValidates search limits.\n\n## Fail-Closed Invariants\nRejects out-of-range inputs.\n\n"
        "## Abstract Operator Affordances\nAPI.\n",
        encoding="utf-8",
    )
    assert compile_index(root)["ok"]


class TestBoundarySchemaParity(unittest.TestCase):
    def test_pre_exported_boundary_schema_bounds_and_parity_pass_and_catch_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "schemas_out").mkdir(parents=True, exist_ok=True)
            boundary_file = root / "schemas_out" / "search_api.json"

            # 1. Valid stricter-or-equal boundary schema passes
            boundary_file.write_text(
                json.dumps(
                    {
                        "title": "SearchRequest",
                        "x-spec-schema": "spec/schemas/search_request.schema.json",
                        "type": "object",
                        "properties": {
                            "top_k": {"type": "integer", "minimum": 1, "maximum": 50},
                            "min_score": {"type": "number", "minimum": 0.1, "maximum": 1.0},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            _write_minimal_spec_repo(root, spec_extra={"boundary_schemas": ["schemas_out/search_api.json"]})
            res_ok = validate_spec(root)
            self.assertTrue(res_ok["ok"], res_ok["errors"])

            # 2. Widening maximum (200 > 100) and omitting minimum on min_score fails closed
            boundary_file.write_text(
                json.dumps(
                    {
                        "title": "SearchRequest",
                        "x-spec-schema": "spec/schemas/search_request.schema.json",
                        "type": "object",
                        "properties": {
                            "top_k": {"type": "integer", "minimum": 1, "maximum": 200},
                            "min_score": {"type": "number", "maximum": 1.0},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            res_bad = validate_spec(root)
            self.assertFalse(res_bad["ok"])
            self.assertTrue(any("[SpecSchemaCodeBoundsDrift]" in e for e in res_bad["errors"]), res_bad["errors"])
            self.assertTrue(any("[SpecBoundaryNumericBounds]" in e for e in res_bad["errors"]), res_bad["errors"])

    def test_runtime_schema_command_exports_and_fails_closed_on_widening_or_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            script = root / "export_boundary.py"
            script.write_text(
                "import json\n"
                "print(json.dumps({\n"
                "  'schemas': [{\n"
                "    'name': 'SearchRequestRuntime',\n"
                "    'spec_schema': 'spec/schemas/search_request.schema.json',\n"
                "    'schema': {\n"
                "      'type': 'object',\n"
                "      'properties': {\n"
                "        'top_k': {'type': 'integer', 'minimum': 1, 'maximum': 100},\n"
                "        'min_score': {'type': 'number', 'minimum': 0.0, 'maximum': 1.0}\n"
                "      }\n"
                "    }\n"
                "  }]\n"
                "}))\n",
                encoding="utf-8",
            )
            _write_minimal_spec_repo(
                root,
                spec_extra={"runtime_schema_command": [sys.executable, "export_boundary.py"]},
            )
            res_ok = validate_spec(root)
            self.assertTrue(res_ok["ok"], res_ok["errors"])

            # Non-zero exit code from runtime_schema_command fails closed
            script.write_text("import sys; sys.exit(2)\n", encoding="utf-8")
            res_crash = validate_spec(root)
            self.assertFalse(res_crash["ok"])
            self.assertTrue(any("[SpecBoundaryNumericBounds]" in e for e in res_crash["errors"]), res_crash["errors"])

            # Empty JSON list/object from runtime_schema_command fails closed (H4)
            script.write_text("print('[]')\n", encoding="utf-8")
            res_empty = validate_spec(root)
            self.assertFalse(res_empty["ok"])
            self.assertTrue(any("empty" in e.lower() for e in res_empty["errors"]), res_empty["errors"])

            # Pydantic v2 Optional[int] (`anyOf`) widened upper bound is caught by parity check (H4)
            script.write_text(
                "import json\n"
                "print(json.dumps({\n"
                "  'title': 'SearchRequest',\n"
                "  'x-spec-schema': 'spec/schemas/search_request.schema.json',\n"
                "  'type': 'object',\n"
                "  'properties': {\n"
                "    'top_k': {'anyOf': [{'type': 'integer', 'minimum': 1, 'maximum': 500}, {'type': 'null'}]},\n"
                "    'min_score': {'type': 'number', 'minimum': 0.0, 'maximum': 1.0}\n"
                "  }\n"
                "}))\n",
                encoding="utf-8",
            )
            res_anyof = validate_spec(root)
            self.assertFalse(res_anyof["ok"])
            self.assertTrue(any("[SpecSchemaCodeBoundsDrift]" in e for e in res_anyof["errors"]), res_anyof["errors"])


if __name__ == "__main__":
    unittest.main()
