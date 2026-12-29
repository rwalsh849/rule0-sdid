"""Tests for Issue #97: Java support for --check-graph-imports and JUnit verification/negative test parity."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_parity import (
    java_method_has_negative_assertion,
    parse_test_ref,
    strip_java_comments_and_literals,
    validate_verification_test_refs,
)
from sdid.spec import audit_spec_graph_imports, compile_index, validate_spec


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_java_fixture_repo(root: Path) -> None:
    _write(
        root / ".agents" / "sdid.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "java-fixture",
                "rule0": {"scan_dirs": ["src/main/java"], "strict_src_dirs": ["src/main/java"]},
                "spec": {
                    "source_extensions": [".java"],
                    "hazards_dir": "spec/hazards",
                },
            },
            indent=2,
        )
        + "\n",
    )
    _write(
        root / "spec" / "architecture" / "system_graph.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "domain_core",
                        "name": "Java Domain Core",
                        "tier": "core",
                        "purpose": "Pure domain validation and calculations.",
                        "depends_on": [],
                        "forbidden_deps": ["infra_adapter"],
                        "capabilities": ["CAP-001"],
                        "module_globs": [
                            "src/main/java/com/example/core/**",
                            "src/main/java/com/example/shared/CoreModel.java",
                        ],
                    },
                    {
                        "id": "service_layer",
                        "name": "Java Service Layer",
                        "tier": "domain",
                        "purpose": "Coordinates domain operations.",
                        "depends_on": ["domain_core"],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": [
                            "src/main/java/com/example/service/**",
                            "src/main/java/com/example/shared/SiblingHelper.java",
                        ],
                    },
                    {
                        "id": "infra_adapter",
                        "name": "Java Infra Adapter",
                        "tier": "adapter",
                        "purpose": "External I/O adapter.",
                        "depends_on": ["service_layer"],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": ["src/main/java/com/example/infra/**"],
                    },
                ],
            },
            indent=2,
        )
        + "\n",
    )
    _write(
        root / "spec" / "schemas" / "order.schema.json",
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "Order",
                "type": "object",
                "properties": {"amount": {"type": "number"}},
            },
            indent=2,
        )
        + "\n",
    )
    _write(
        root / "src" / "main" / "java" / "com" / "example" / "core" / "OrderValidator.java",
        "package com.example.core;\n\n"
        "public class OrderValidator {\n"
        "    public void validate(int amount) {\n"
        "        if (amount <= 0) throw new IllegalArgumentException(\"invalid\");\n"
        "    }\n"
        "}\n",
    )
    _write(
        root / "src" / "main" / "java" / "com" / "example" / "shared" / "CoreModel.java",
        "package com.example.shared;\n\n"
        "public class CoreModel {\n"
        "    public int value() { return 1; }\n"
        "}\n",
    )
    _write(
        root / "src" / "main" / "java" / "com" / "example" / "shared" / "SiblingHelper.java",
        "package com.example.shared;\n\n"
        "public class SiblingHelper {\n"
        "    public static int help() { return 42; }\n"
        "}\n",
    )
    _write(
        root / "src" / "main" / "java" / "com" / "example" / "service" / "OrderService.java",
        "package com.example.service;\n\n"
        "import com.example.core.OrderValidator;\n\n"
        "public class OrderService {\n"
        "    private final OrderValidator validator = new OrderValidator();\n"
        "    public void submit(int amount) { validator.validate(amount); }\n"
        "}\n",
    )
    _write(
        root / "src" / "main" / "java" / "com" / "example" / "infra" / "SecretClient.java",
        "package com.example.infra;\n\n"
        "import com.example.service.OrderService;\n\n"
        "public class SecretClient {\n"
        "    public static final String TOKEN = \"t\";\n"
        "    public void run(OrderService svc) { svc.submit(10); }\n"
        "}\n",
    )
    _write(
        root / "src" / "test" / "java" / "com" / "example" / "OrderValidatorTest.java",
        "package com.example;\n\n"
        "import org.junit.jupiter.api.Test;\n"
        "import org.junit.jupiter.params.ParameterizedTest;\n"
        "import static org.junit.jupiter.api.Assertions.*;\n\n"
        "public class OrderValidatorTest {\n"
        "    @Test\n"
        "    void testAcceptsPositiveAmount() {\n"
        "        // assertThrows(IllegalArgumentException.class, () -> {});\n"
        "        String decoy = \"assertFalse(true)\";\n"
        "        String tb = \"\"\"\n"
        "            assertNotEquals(1, 2);\n"
        "            \"\"\";\n"
        "        assertEquals(1, 1);\n"
        "    }\n\n"
        "    @ParameterizedTest\n"
        "    void testRejectsInvalidInput(int bad) {\n"
        "        assertThrows(IllegalArgumentException.class, () -> {\n"
        "            throw new IllegalArgumentException(\"bad\");\n"
        "        });\n"
        "    }\n"
        "}\n",
    )
    _write(
        root / "spec" / "capabilities" / "CAP-001.md",
        "---\n"
        "id: CAP-001\n"
        'title: "Order Validation"\n'
        "status: accepted\n"
        "owner_node: domain_core\n"
        "tier: core\n"
        "schemas: [spec/schemas/order.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: []\n"
        "source_prs: []\n"
        "verification_tests:\n"
        "  - src/test/java/com/example/OrderValidatorTest.java::testAcceptsPositiveAmount\n"
        "negative_verification_tests:\n"
        "  - src/test/java/com/example/OrderValidatorTest.java::OrderValidatorTest::testRejectsInvalidInput\n"
        "---\n\n"
        "## Purpose & Behavior\n"
        "Validates order amounts.\n\n"
        "## Fail-Closed Invariants\n"
        "- Rejects non-positive amounts.\n\n"
        "## Abstract Operator Affordances\n"
        "- Validation entry point.\n",
    )
    _write(
        root / "spec" / "decisions" / "DEC-001.md",
        "---\n"
        "id: DEC-001\n"
        'title: "Reject Non-Positive Orders"\n'
        "status: accepted\n"
        "evidence_refs: [test:src/test/java/com/example/OrderValidatorTest.java]\n"
        'reopen_triggers: ["Negative credit memos supported"]\n'
        'anti_specs: ["Never silently coerce non-positive amounts to 1"]\n'
        "capabilities: [CAP-001]\n"
        "source_issues: []\n"
        "source_prs: []\n"
        "verification_tests:\n"
        "  - src/test/java/com/example/OrderValidatorTest.java::testAcceptsPositiveAmount\n"
        "negative_verification_tests:\n"
        "  - src/test/java/com/example/OrderValidatorTest.java::testRejectsInvalidInput\n"
        "---\n\n"
        "## Context & Evidence\n"
        "Fail closed on invalid amounts.\n\n"
        "## Decision\n"
        "Throw IllegalArgumentException.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n"
        "- Never silently coerce non-positive amounts to 1.\n\n"
        "## Reopen Triggers\n"
        "- Negative credit memos supported.\n",
    )
    _write(
        root / "spec" / "hazards" / "HAZ-001.md",
        "---\n"
        "id: HAZ-001\n"
        'title: "Unvalidated Negative Order Amount"\n'
        "severity: critical\n"
        "status: mitigated\n"
        "affected_nodes: [domain_core]\n"
        "capabilities: [CAP-001]\n"
        "mitigated_by_decisions: [DEC-001]\n"
        "mitigating_contracts: []\n"
        'reopen_triggers: ["Negative credit memos supported"]\n'
        "verification_tests:\n"
        "  - src/test/java/com/example/OrderValidatorTest.java::testRejectsInvalidInput\n"
        "negative_verification_tests:\n"
        "  - src/test/java/com/example/OrderValidatorTest.java::OrderValidatorTest::testRejectsInvalidInput\n"
        "tracking_issues: []\n"
        "---\n\n"
        "## Failure Mode & Effect\n"
        "Negative amount corrupts ledger totals.\n\n"
        "## Mitigation & Verification\n"
        "Verified via JUnit assertThrows.\n",
    )


class TestJavaPolyglotGraphImportsAndJUnitParity(unittest.TestCase):
    def test_java_comment_string_and_text_block_stripping_preserves_lines(self) -> None:
        src = (
            "package com.example;\n"
            "// import com.example.infra.SecretClient;\n"
            "/* multi-line\n"
            " * import com.example.infra.SecretClient;\n"
            " */\n"
            'String s = "import com.example.infra.SecretClient;";\n'
            "char q = '\"';\n"
            'String tb = """\n'
            "    import com.example.infra.SecretClient;\n"
            '    """;\n'
            "int realCode = 1;\n"
        )
        stripped = strip_java_comments_and_literals(src)
        self.assertEqual(len(stripped.splitlines()), len(src.splitlines()))
        self.assertNotIn("SecretClient", stripped)
        self.assertIn("int realCode = 1;", stripped)

    def test_java_graph_imports_forbidden_undeclared_sibling_and_comments_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_java_fixture_repo(root)

            # 1. Clean baseline passes both normal and --strict-undeclared-deps
            self.assertEqual(audit_spec_graph_imports(root, strict_undeclared_deps=True), [])

            # 2. Comments, strings, char literals, and text blocks referencing forbidden/sibling classes produce 0 violations
            validator = root / "src" / "main" / "java" / "com" / "example" / "core" / "OrderValidator.java"
            validator.write_text(
                "package com.example.core;\n\n"
                "// import com.example.infra.SecretClient;\n"
                "/* import com.example.infra.*; */\n"
                "public class OrderValidator {\n"
                '    String a = "import com.example.infra.SecretClient;";\n'
                '    String b = """\n'
                "        com.example.infra.SecretClient.TOKEN\n"
                '        """;\n'
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_spec_graph_imports(root, strict_undeclared_deps=True), [])

            # 3. Explicit forbidden import + static import + wildcard import fail closed
            validator.write_text(
                "package com.example.core;\n\n"
                "import com.example.infra.SecretClient;\n"
                "import static com.example.infra.SecretClient.TOKEN;\n"
                "import com.example.infra.*;\n"
                "public class OrderValidator {}\n",
                encoding="utf-8",
            )
            viols_f = audit_spec_graph_imports(root, strict_undeclared_deps=False)
            self.assertEqual(len(viols_f), 3, viols_f)
            self.assertTrue(all("[SpecForbiddenImport]" in v and "domain_core" in v and "infra_adapter" in v for v in viols_f))

            # 4. Inline // rule0-ok: suppresses specific audited import line
            validator.write_text(
                "package com.example.core;\n\n"
                "import com.example.infra.SecretClient; // rule0-ok: audited bridge\n"
                "public class OrderValidator {}\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_spec_graph_imports(root, strict_undeclared_deps=True), [])

            # 5. Undeclared cross-node explicit import fails under strict_undeclared_deps
            validator.write_text(
                "package com.example.core;\n\n"
                "import com.example.service.OrderService;\n"
                "public class OrderValidator {}\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_spec_graph_imports(root, strict_undeclared_deps=False), [])
            viols_u = audit_spec_graph_imports(root, strict_undeclared_deps=True)
            self.assertEqual(len(viols_u), 1, viols_u)
            self.assertIn("[SpecUndeclaredImport]", viols_u[0])
            self.assertIn("service_layer", viols_u[0])

            # Reset validator clean and test intra-package sibling class-name reference!
            validator.write_text("package com.example.core;\npublic class OrderValidator {}\n", encoding="utf-8")
            core_model = root / "src" / "main" / "java" / "com" / "example" / "shared" / "CoreModel.java"
            # Comment/string mentioning SiblingHelper is ignored
            core_model.write_text(
                "package com.example.shared;\n"
                "public class CoreModel {\n"
                '    // SiblingHelper.help();\n'
                '    String s = "SiblingHelper";\n'
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_spec_graph_imports(root, strict_undeclared_deps=True), [])

            # Real intra-package reference to SiblingHelper (owned by service_layer, undeclared for domain_core!) fails closed
            core_model.write_text(
                "package com.example.shared;\n"
                "public class CoreModel {\n"
                "    public int value() {\n"
                "        return SiblingHelper.help();\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            viols_sib = audit_spec_graph_imports(root, strict_undeclared_deps=True)
            self.assertEqual(len(viols_sib), 1, viols_sib)
            self.assertIn("[SpecUndeclaredImport]", viols_sib[0])
            self.assertIn("CoreModel.java:4", viols_sib[0])
            self.assertIn("com.example.shared.SiblingHelper", viols_sib[0])

    def test_junit_parse_test_ref_method_parity_and_negative_assertions(self) -> None:
        self.assertEqual(
            parse_test_ref("src/test/java/com/example/FooTest.java::testRejectsInvalidInput"),
            ("src/test/java/com/example/FooTest.java", ("testRejectsInvalidInput",), None),
        )
        self.assertEqual(
            parse_test_ref("src/test/java/com/example/FooTest.java::FooTest::testRejectsInvalidInput"),
            ("src/test/java/com/example/FooTest.java", ("FooTest", "testRejectsInvalidInput"), None),
        )
        _, _, bad_ext_err = parse_test_ref("src/test/FooTest.txt::testFoo")
        self.assertIsNotNone(bad_ext_err)

        # Verify every required JUnit/AssertJ/Mockito negative assertion pattern
        for expr in (
            "assertThrows(IllegalArgumentException.class, () -> fn());",
            "assertThrowsExactly(IllegalStateException.class, () -> fn());",
            "assertFalse(result.isValid());",
            "assertNotEquals(expected, actual);",
            "assertNotSame(a, b);",
            'fail("should have rejected");',
            "verify(repo, never()).save(any());",
            "assertThatThrownBy(() -> fn()).isInstanceOf(RuntimeException.class);",
            "assertThatExceptionOfType(IOException.class).isThrownBy(() -> fn());",
            "assertThatIllegalArgumentException().isThrownBy(() -> fn());",
            "assertThatIllegalStateException().isThrownBy(() -> fn());",
            "assertThat(ok).isFalse();",
            "assertThat(code).isNotEqualTo(200);",
        ):
            self.assertTrue(java_method_has_negative_assertion(expr), f"Expected negative match for: {expr}")

        self.assertFalse(java_method_has_negative_assertion("assertEquals(200, code); assertTrue(ok);"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_java_fixture_repo(root)

            # Valid method & valid negative assertion pass
            errs_ok: list[str] = []
            validate_verification_test_refs(
                [
                    "src/test/java/com/example/OrderValidatorTest.java::testRejectsInvalidInput",
                    "src/test/java/com/example/OrderValidatorTest.java::OrderValidatorTest::testRejectsInvalidInput",
                ],
                repo_root=root,
                rel="spec/hazards/HAZ-001.md",
                prefix="[Hazards]",
                field="negative_verification_tests",
                errors=errs_ok,
                require_node_id=True,
                require_negative_assertion=True,
            )
            self.assertEqual(errs_ok, [])

            # Missing method & missing class fail closed with [SpecMissingVerificationTest]
            errs_missing: list[str] = []
            validate_verification_test_refs(
                [
                    "src/test/java/com/example/OrderValidatorTest.java::doesNotExist",
                    "src/test/java/com/example/OrderValidatorTest.java::WrongClass::testRejectsInvalidInput",
                ],
                repo_root=root,
                rel="spec/hazards/HAZ-001.md",
                prefix="[Hazards]",
                field="verification_tests",
                errors=errs_missing,
            )
            self.assertEqual(len(errs_missing), 2, errs_missing)
            self.assertTrue(all("[SpecMissingVerificationTest]" in e for e in errs_missing))

            # Happy-path-only @Test (even with commented-out/string-literal assertThrows!) fails negative assertion check
            errs_happy: list[str] = []
            validate_verification_test_refs(
                ["src/test/java/com/example/OrderValidatorTest.java::testAcceptsPositiveAmount"],
                repo_root=root,
                rel="spec/hazards/HAZ-001.md",
                prefix="[Hazards]",
                field="negative_verification_tests",
                errors=errs_happy,
                require_node_id=True,
                require_negative_assertion=True,
            )
            self.assertEqual(len(errs_happy), 1, errs_happy)
            self.assertIn("[SpecNegativeVerificationTest]", errs_happy[0])

            # P2-4: JUnit 4 @Test(expected = ...) followed by array-valued @SuppressWarnings({"unchecked"}) is preserved
            junit4_test = root / "src" / "test" / "java" / "com" / "example" / "JUnit4OrderTest.java"
            _write(
                junit4_test,
                "package com.example;\n\n"
                "import org.junit.Test;\n\n"
                "public class JUnit4OrderTest {\n"
                "    @Test(expected = IllegalArgumentException.class)\n"
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                "    public void testRejectsViaJUnit4Expected() {\n"
                "        throw new IllegalArgumentException(\"bad\");\n"
                "    }\n"
                "}\n",
            )
            errs_j4: list[str] = []
            validate_verification_test_refs(
                ["src/test/java/com/example/JUnit4OrderTest.java::testRejectsViaJUnit4Expected"],
                repo_root=root,
                rel="spec/hazards/HAZ-001.md",
                prefix="[Hazards]",
                field="negative_verification_tests",
                errors=errs_j4,
                require_node_id=True,
                require_negative_assertion=True,
            )
            self.assertEqual(errs_j4, [], errs_j4)

    def test_end_to_end_pure_java_hazard_mitigated_validation_and_compile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_java_fixture_repo(root)

            res = validate_spec(root)
            self.assertTrue(res["ok"], res["errors"])
            self.assertIn("HAZ-001", res["hazards"])
            self.assertEqual(res["hazards"]["HAZ-001"]["status"], "mitigated")
            self.assertTrue(compile_index(root)["ok"])
            self.assertEqual(audit_spec_graph_imports(root, strict_undeclared_deps=True), [])

            # Pointing HAZ-001 negative_verification_tests at the happy-path-only JUnit method fails closed
            haz_path = root / "spec" / "hazards" / "HAZ-001.md"
            haz_path.write_text(
                haz_path.read_text(encoding="utf-8").replace(
                    "OrderValidatorTest::testRejectsInvalidInput",
                    "OrderValidatorTest::testAcceptsPositiveAmount",
                ),
                encoding="utf-8",
            )
            res_bad = validate_spec(root)
            self.assertFalse(res_bad["ok"])
            self.assertTrue(
                any("[SpecNegativeVerificationTest]" in e and "HAZ-001" in e for e in res_bad["errors"]),
                res_bad["errors"],
            )


if __name__ == "__main__":
    unittest.main()
