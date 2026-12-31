"""Positive and negative unit tests for Rust (`*.rs`) polyglot behavior coverage & graph imports (`#114`)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_contracts import audit_contract_behavior_coverage
from sdid._spec_rust import (
    extract_rust_public_symbols,
    strip_rust_cfg_test_blocks,
    strip_rust_comments_and_literals,
)
from sdid.spec import audit_spec_graph_imports


class RustPolyglotParityTests(unittest.TestCase):
    """Verify comment/string/`#[cfg(test)]` masking, behavior coverage, and Rust `use` import boundaries."""

    def test_strip_comments_literals_lifetimes_and_cfg_test(self) -> None:
        src = "\n".join(
            [
                "// pub const COMMENTED_OUT: u32 = 1;",
                "/* outer /* nested pub const NESTED_OUT: u32 = 2; */ still comment */",
                'pub const REAL_CONST: &str = r#"pub const IN_RAW_STR: u32 = 3;"#;',
                "pub fn with_lifetime<'a>(x: &'a str, ch: char) -> &'a str { let _ = 'z'; x }",
                "#[cfg(test)]",
                "mod tests {",
                "    use crate::forbidden_mod::Secret;",
                "    pub const TEST_ONLY_CONST: u32 = 99;",
                "}",
            ]
        )
        stripped = strip_rust_comments_and_literals(src)
        self.assertEqual(stripped.count("\n"), src.count("\n"))
        self.assertNotIn("COMMENTED_OUT", stripped)
        self.assertNotIn("NESTED_OUT", stripped)
        self.assertNotIn("IN_RAW_STR", stripped)
        self.assertIn("REAL_CONST", stripped)
        self.assertIn("'a", stripped)  # Lifetimes preserved
        self.assertNotIn("'z'", stripped)  # Char literal masked

        cleaned = strip_rust_cfg_test_blocks(stripped)
        self.assertEqual(cleaned.count("\n"), src.count("\n"))
        self.assertNotIn("TEST_ONLY_CONST", cleaned)
        self.assertNotIn("forbidden_mod", cleaned)
        self.assertIn("with_lifetime", cleaned)

    def test_rust_behavior_token_coverage_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["crates"], "strict_src_dirs": ["crates"]},
                        "spec": {"spec_dir": "spec", "source_extensions": [".py", ".rs"]},
                    }
                ),
                encoding="utf-8",
            )
            rs_file = root / "crates" / "rta_core" / "src" / "guard.rs"
            rs_file.parent.mkdir(parents=True)
            rs_file.write_text(
                "\n".join(
                    [
                        "// pub const IGNORED_COMMENT: f64 = 1.0;",
                        "pub const MAX_SPEED_MPS: f64 = 12.5;",
                        "pub static DEFAULT_TIMEOUT_MS: u64 = 500;",
                        "pub(crate) const INTERNAL_ONLY: u32 = 7;",
                        "pub enum SafetyMode {",
                        "    Nominal,",
                        "    FallbackStop(u32),",
                        "}",
                        "pub fn enforce_envelope(v: f64) -> bool { v <= MAX_SPEED_MPS }",
                        "#[cfg(test)]",
                        "mod tests {",
                        "    pub const TEST_CONST_IGNORED: u32 = 1;",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            extracted = extract_rust_public_symbols(rs_file)
            self.assertEqual(
                extracted,
                ["MAX_SPEED_MPS", "DEFAULT_TIMEOUT_MS", "SafetyMode", "Nominal", "FallbackStop", "enforce_envelope"],
            )

            # Build valid spec/ layout with a contract missing `DEFAULT_TIMEOUT_MS` and `FallbackStop`
            (root / "spec" / "architecture").mkdir(parents=True)
            (root / "spec" / "capabilities").mkdir(parents=True)
            (root / "spec" / "contracts").mkdir(parents=True)
            (root / "spec" / "schemas").mkdir(parents=True)
            (root / "spec" / "decisions").mkdir(parents=True)
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [
                            {
                                "id": "rta_core",
                                "name": "RTA Core",
                                "tier": "core",
                                "purpose": "Safety guard crate",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["crates/rta_core/src/**/*.rs"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                "---\nid: CAP-001\ntitle: RTA Core\nstatus: active\nowner_node: rta_core\ntier: core\n"
                "schemas: []\ndecisions: []\nsource_issues: [114]\nsource_prs: []\n"
                "contracts:\n  - spec/contracts/CONTRACT-001-rta.md\n---\n\n"
                "## Purpose & Behavior\nBody.\n\n## Fail-Closed Invariants\n- Invariant.\n",
                encoding="utf-8",
            )
            contract_fp = root / "spec" / "contracts" / "CONTRACT-001-rta.md"
            contract_fp.write_text(
                "# CONTRACT-001\n\nCovers `MAX_SPEED_MPS`, `SafetyMode`, `Nominal`, and `enforce_envelope`.\n",
                encoding="utf-8",
            )

            res_fail = audit_contract_behavior_coverage(root)
            self.assertFalse(res_fail["ok"])
            joined = "\n".join(res_fail["errors"])
            self.assertIn("[BehaviorCoverageUndocumented]", joined)
            self.assertIn("DEFAULT_TIMEOUT_MS", joined)
            self.assertIn("FallbackStop", joined)
            self.assertNotIn("INTERNAL_ONLY", joined)
            self.assertNotIn("TEST_CONST_IGNORED", joined)

            # Document remaining symbols -> passes cleanly
            contract_fp.write_text(
                "# CONTRACT-001\n\nCovers `MAX_SPEED_MPS`, `DEFAULT_TIMEOUT_MS`, `SafetyMode::Nominal`, "
                "`SafetyMode::FallbackStop`, and `enforce_envelope`.\n",
                encoding="utf-8",
            )
            res_ok = audit_contract_behavior_coverage(root)
            self.assertTrue(res_ok["ok"], res_ok["errors"])

    def test_rust_graph_imports_forbidden_undeclared_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["crates"], "strict_src_dirs": ["crates"]},
                        "spec": {
                            "spec_dir": "spec",
                            "source_extensions": [".py", ".rs"],
                            "enforce_graph_imports": True,
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Two workspace crates: `rta-core` (core, forbids `rta_ui`) and `rta-ui` (interface)
            core_dir = root / "crates" / "rta_core"
            ui_dir = root / "crates" / "rta_ui"
            (core_dir / "src").mkdir(parents=True)
            (ui_dir / "src").mkdir(parents=True)
            (core_dir / "Cargo.toml").write_text('[package]\nname = "rta-core"\nversion = "0.1.0"\n', encoding="utf-8")
            (ui_dir / "Cargo.toml").write_text('[package]\nname = "rta-ui"\nversion = "0.1.0"\n', encoding="utf-8")
            (ui_dir / "src" / "panel.rs").write_text("pub fn render() {}\n", encoding="utf-8")
            (core_dir / "src" / "helper.rs").write_text("pub fn calc() {}\n", encoding="utf-8")
            (core_dir / "src" / "lib.rs").write_text(
                "\n".join(
                    [
                        "use rta_ui::panel::render;",
                        "use crate::helper::calc;",
                        "// use rta_ui::panel::ignored_comment;",
                        'const S: &str = "use rta_ui::panel::ignored_str;";',
                        "use rta_ui::panel; // rule0-ok: intentional bridge exemption",
                        "#[cfg(test)]",
                        "mod tests {",
                        "    use rta_ui::panel::render;",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )

            (root / "spec" / "architecture").mkdir(parents=True)
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [
                            {
                                "id": "rta_core",
                                "name": "RTA Core",
                                "tier": "core",
                                "purpose": "Core safety crate",
                                "depends_on": [],
                                "forbidden_deps": ["rta_ui"],
                                "capabilities": [],
                                "module_globs": ["crates/rta_core/src/**/*.rs"],
                            },
                            {
                                "id": "rta_ui",
                                "name": "RTA UI",
                                "tier": "interface",
                                "purpose": "UI crate",
                                "depends_on": ["rta_core"],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["crates/rta_ui/src/**/*.rs"],
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            viols = audit_spec_graph_imports(root)
            self.assertEqual(len(viols), 1, viols)
            self.assertIn("[SpecForbiddenImport]", viols[0])
            self.assertIn("crates/rta_core/src/lib.rs:1", viols[0])
            self.assertIn("rta_ui::panel::render", viols[0])

            # Removing line 1 leaves only comment, string, rule0-ok, and #[cfg(test)] -> 0 violations
            (core_dir / "src" / "lib.rs").write_text(
                "\n".join(
                    [
                        "use crate::helper::calc;",
                        "// use rta_ui::panel::ignored_comment;",
                        'const S: &str = "use rta_ui::panel::ignored_str;";',
                        "use rta_ui::panel; // rule0-ok: intentional bridge exemption",
                        "#[cfg(test)]",
                        "mod tests {",
                        "    use rta_ui::panel::render;",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            self.assertEqual(audit_spec_graph_imports(root), [])


if __name__ == "__main__":
    unittest.main()
