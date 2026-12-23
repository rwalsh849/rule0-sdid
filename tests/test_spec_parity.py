"""Profile A & Profile B tests for DEC-009 3-way Design-Test-Code parity (`rule0/_spec_parity.py`)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sdid._spec_parity import (
    parse_test_ref,
    test_node_has_negative_assertion,
    validate_verification_test_refs,
)
from sdid.spec import audit_accepted_spec_amendments, compile_index, validate_spec


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def _init_repo(root: Path, *, monorepo: bool = False) -> Path:
    """Create a minimal valid SDID repo for Profile A (single-package) or Profile B (monorepo)."""
    src_glob = "backend/app/**" if monorepo else "src/**"
    test_dir = "backend/tests" if monorepo else "tests"
    spec_dir = root / "spec"
    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts", "hazards"):
        (spec_dir / sub).mkdir(parents=True, exist_ok=True)
    (root / test_dir).mkdir(parents=True, exist_ok=True)
    if monorepo:
        (root / "backend" / "app").mkdir(parents=True, exist_ok=True)
        (root / "frontend").mkdir(parents=True, exist_ok=True)
    else:
        (root / "src").mkdir(parents=True, exist_ok=True)

    (spec_dir / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core",
                        "name": "Core Engine",
                        "tier": "core",
                        "purpose": "Core invariant enforcement.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": [src_glob],
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (spec_dir / "schemas" / "payload.schema.json").write_text(
        json.dumps({"title": "Payload", "type": "object", "properties": {"ok": {"type": "boolean"}}}) + "\n",
        encoding="utf-8",
    )
    (spec_dir / "contracts" / "CONTRACT-001.md").write_text("# Contract 001\n\nFail closed.\n", encoding="utf-8")
    (spec_dir / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Core Guard\n"
        "status: active\n"
        "owner_node: core\n"
        "tier: core\n"
        "schemas: [spec/schemas/payload.schema.json]\n"
        "decisions: [DEC-001, DEC-002]\n"
        "contracts: [spec/contracts/CONTRACT-001.md]\n"
        "source_issues: [1]\n"
        "source_prs: [2]\n"
        "---\n\n"
        "## Purpose & Behavior\nGuards core invariants.\n\n"
        "## Fail-Closed Invariants\nRejects invalid input.\n\n"
        "## Abstract Operator Affordances\nReturns structured errors.\n",
        encoding="utf-8",
    )
    # Legacy already-accepted ADR with anti_specs and NO negative_verification_tests (backwards compat)
    (spec_dir / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Legacy Accepted ADR\n"
        "status: accepted\n"
        "evidence_refs: [issue:1]\n"
        'reopen_triggers: ["Latency budget exceeded"]\n'
        'anti_specs: ["Never swallow validation errors"]\n'
        "capabilities: [CAP-001]\n"
        "source_issues: [1]\n"
        "source_prs: [2]\n"
        "---\n\n"
        "## Context & Evidence\nHistorical ADR.\n\n"
        "## Decision\nFail closed.\n\n"
        "## Anti-Specs (Do Not Rebuild)\nNever swallow validation errors.\n",
        encoding="utf-8",
    )
    # Provisional ADR with anti_specs ready for promotion testing
    (spec_dir / "decisions" / "DEC-002.md").write_text(
        "---\n"
        "id: DEC-002\n"
        "title: Provisional Invariant ADR\n"
        "status: provisional\n"
        "evidence_refs: [issue:3]\n"
        'reopen_triggers: ["False positive rate exceeds 5%"]\n'
        'anti_specs: ["Never accept bare file paths for negative_verification_tests"]\n'
        "capabilities: [CAP-001]\n"
        "source_issues: [3]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Context & Evidence\nNew invariant.\n\n"
        "## Decision\nRequire AST node IDs.\n\n"
        "## Anti-Specs (Do Not Rebuild)\nNever accept bare file paths.\n",
        encoding="utf-8",
    )
    # Sample test suite inside the profile's test directory
    (root / test_dir / "test_sample.py").write_text(
        "import unittest\n\n"
        "def test_top_level_happy():\n"
        "    assert 1 + 1 == 2\n\n"
        "def test_top_level_negative_not():\n"
        "    ok = False\n"
        "    assert not ok\n\n"
        "def test_top_level_negative_rc():\n"
        "    returncode = 2\n"
        "    assert returncode != 0\n\n"
        "def test_top_level_negative_pytest_raises():\n"
        "    with pytest.raises(ValueError):\n"
        "        raise ValueError('bad')\n\n"
        "class SampleTests(unittest.TestCase):\n"
        "    def test_happy_only(self):\n"
        "        self.assertEqual(2, 2)\n"
        "        self.assertIsNotNone('value')\n\n"
        "    def test_assert_raises(self):\n"
        "        with self.assertRaises(ValueError):\n"
        "            raise ValueError('boom')\n\n"
        "    def test_assert_false(self):\n"
        "        self.assertFalse(False)\n\n"
        "    def test_assert_not_equal(self):\n"
        "        self.assertNotEqual(1, 2)\n\n"
        "    def test_assert_not_in(self):\n"
        "        self.assertNotIn('bad', 'good')\n\n"
        "    def test_rc_eq_nonzero(self):\n"
        "        res = {'returncode': 1}\n"
        "        self.assertEqual(res['returncode'], 1)\n\n"
        "    def test_error_keyword_in_assert(self):\n"
        "        out = 'Access denied violation'\n"
        "        self.assertIn('violation', out)\n\n"
        "    async def test_async_happy(self):\n"
        "        assert True\n",
        encoding="utf-8",
    )
    return root / test_dir


def _init_git(root: Path) -> None:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Test User")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "chore: baseline spec")


def _has_neg_for_src(source: str, fn_name: str = "test_case") -> bool:
    tree = ast.parse(source)
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == fn_name:
            return test_node_has_negative_assertion(stmt)
    raise AssertionError(f"function {fn_name} not found")


class SpecParityUnitTests(unittest.TestCase):
    def test_parse_test_ref_valid_and_invalid(self) -> None:
        self.assertEqual(parse_test_ref("tests/test_a.py"), ("tests/test_a.py", (), None))
        self.assertEqual(parse_test_ref("tests/test_a.py::test_fn"), ("tests/test_a.py", ("test_fn",), None))
        self.assertEqual(
            parse_test_ref("tests/test_a.py::Suite::test_method"),
            ("tests/test_a.py", ("Suite", "test_method"), None),
        )
        for bad in ("", "::test_fn", "tests/test_a.py::", "tests/test_a.py::A::", "tests/test_a.py::123", "tests/a.js::test_fn"):
            _, _, err = parse_test_ref(bad)
            self.assertIsNotNone(err, f"expected parse error for {bad!r}")

    def test_negative_assertion_heuristics_accept_real_and_reject_happy_path(self) -> None:
        accepted_cases = {
            "assert_raises": "def test_case(self):\n    with self.assertRaises(ValueError):\n        f()\n",
            "assert_raises_regex": "def test_case(self):\n    with self.assertRaisesRegex(ValueError, 'bad'):\n        f()\n",
            "pytest_raises": "def test_case():\n    with pytest.raises(RuntimeError):\n        f()\n",
            "assert_false": "def test_case(self):\n    self.assertFalse(res['ok'])\n",
            "assert_not_equal": "def test_case(self):\n    self.assertNotEqual(rc, 0)\n",
            "assert_not_in": "def test_case(self):\n    self.assertNotIn('secret', out)\n",
            "assert_not": "def test_case():\n    assert not ok\n",
            "assert_neq": "def test_case():\n    assert rc != 0\n",
            "assert_rc_eq_1": "def test_case(self):\n    self.assertEqual(proc.returncode, 1)\n",
            "assert_rc_gt_0": "def test_case():\n    assert proc.returncode > 0\n",
            "assert_eq_false": "def test_case(self):\n    self.assertEqual(res['ok'], False)\n",
            "assert_in_violation": "def test_case(self):\n    self.assertIn('violation', msg)\n",
            "assert_in_denied": "def test_case():\n    assert 'denied' in output\n",
            "assert_any_error": "def test_case(self):\n    self.assertTrue(any('error' in e for e in errs))\n",
            "assert_status_blocked": "def test_case(self):\n    self.assertEqual(res['status'], 'blocked')\n",
            "assert_regex_forbidden": "def test_case(self):\n    self.assertRegex(out, r'forbidden')\n",
        }
        for label, src in accepted_cases.items():
            with self.subTest(accepted=label):
                self.assertTrue(_has_neg_for_src(src), f"expected negative match for {label}")

        rejected_cases = {
            "pass_only": "def test_case():\n    pass\n",
            "assert_is_not_none": "def test_case(self):\n    self.assertIsNotNone(result)\n",
            "assert_equal_happy": "def test_case(self):\n    self.assertEqual(1 + 1, 2)\n",
            "assert_true_ok": "def test_case(self):\n    self.assertTrue(res['ok'])\n",
            "assert_rc_zero": "def test_case(self):\n    self.assertEqual(proc.returncode, 0)\n",
            "assert_msg_only_unittest": "def test_case(self):\n    self.assertTrue(res['ok'], 'unexpected error')\n",
            "assert_msg_only_stmt": "def test_case():\n    assert res['ok'], 'should not fail'\n",
            "assert_errors_empty_list": "def test_case(self):\n    self.assertEqual(res['errors'], [])\n",
            "assert_error_is_none": "def test_case(self):\n    self.assertEqual(res['error'], None)\n",
            "assert_len_errors_zero": "def test_case(self):\n    self.assertEqual(len(res['errors']), 0)\n",
        }
        for label, src in rejected_cases.items():
            with self.subTest(rejected=label):
                self.assertFalse(_has_neg_for_src(src), f"expected rejection of happy-path {label}")

    def test_node_resolution_missing_and_path_escape_dual_profiles(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                tdir = _init_repo(root, monorepo=monorepo)
                trel = tdir.relative_to(root).as_posix() + "/test_sample.py"

                # Valid bare file path, top-level fn, class method, and async method
                errs: list[str] = []
                norm = validate_verification_test_refs(
                    [
                        trel,
                        f"{trel}::test_top_level_happy",
                        f"{trel}::SampleTests::test_assert_raises",
                        f"{trel}::SampleTests::test_async_happy",
                    ],
                    repo_root=root,
                    rel="spec/decisions/DEC-002.md",
                    prefix="[Decisions]",
                    field="verification_tests",
                    errors=errs,
                )
                self.assertEqual(errs, [])
                self.assertEqual(len(norm), 4)

                # Missing file, missing class, missing method, wrong scope, and path escape
                bad_refs = [
                    f"{tdir.relative_to(root).as_posix()}/missing.py::test_x",
                    f"{trel}::NoSuchClass::test_x",
                    f"{trel}::SampleTests::test_nonexistent",
                    f"{trel}::test_assert_raises",  # method exists only inside class
                    "../escape.py::test_x",
                    str((root / trel).resolve()) + "::test_top_level_happy",
                ]
                for bad in bad_refs:
                    bad_errs: list[str] = []
                    validate_verification_test_refs(
                        [bad],
                        repo_root=root,
                        rel="spec/decisions/DEC-002.md",
                        prefix="[Decisions]",
                        field="verification_tests",
                        errors=bad_errs,
                    )
                    self.assertTrue(
                        any("[SpecMissingVerificationTest]" in e for e in bad_errs),
                        f"expected [SpecMissingVerificationTest] for {bad!r}, got {bad_errs}",
                    )

                # Symlink escape outside repo_root fails closed
                with tempfile.TemporaryDirectory() as ext_td:
                    ext_file = Path(ext_td) / "test_ext.py"
                    ext_file.write_text("def test_ext():\n    assert False\n", encoding="utf-8")
                    link = root / tdir.relative_to(root) / "test_link.py"
                    link.symlink_to(ext_file)
                    link_errs: list[str] = []
                    validate_verification_test_refs(
                        [f"{tdir.relative_to(root).as_posix()}/test_link.py::test_ext"],
                        repo_root=root,
                        rel="spec/decisions/DEC-002.md",
                        prefix="[Decisions]",
                        field="verification_tests",
                        errors=link_errs,
                    )
                    self.assertTrue(any("[SpecMissingVerificationTest]" in e for e in link_errs), link_errs)

    def test_negative_verification_tests_field_and_hazard_mitigation_dual_profiles(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                tdir = _init_repo(root, monorepo=monorepo)
                trel = tdir.relative_to(root).as_posix() + "/test_sample.py"
                haz_path = root / "spec" / "hazards" / "HAZ-CORE-01.md"

                # Baseline with legacy accepted DEC-001 (no negative_verification_tests) passes!
                self.assertTrue(validate_spec(root)["ok"])

                # Mitigated hazard without negative_verification_tests fails closed
                haz_base = (
                    "---\n"
                    "id: HAZ-CORE-01\n"
                    "title: Invariant bypass\n"
                    "severity: high\n"
                    "status: mitigated\n"
                    "affected_nodes: [core]\n"
                    "capabilities: [CAP-001]\n"
                    "mitigated_by_decisions: [DEC-001]\n"
                    "mitigating_contracts: [spec/contracts/CONTRACT-001.md]\n"
                    f"verification_tests: [{trel}::SampleTests::test_assert_raises]\n"
                    'reopen_triggers: ["Bypass path added"]\n'
                    "{neg_line}"
                    "---\n\n"
                    "Prevents invariant bypass.\n"
                )
                haz_path.write_text(haz_base.format(neg_line=""), encoding="utf-8")
                res_missing_neg = validate_spec(root)
                self.assertFalse(res_missing_neg["ok"])
                self.assertTrue(any("negative_verification_tests" in e for e in res_missing_neg["errors"]), res_missing_neg["errors"])

                # Bare file path rejected in negative_verification_tests
                haz_path.write_text(haz_base.format(neg_line=f"negative_verification_tests: [{trel}]\n"), encoding="utf-8")
                res_bare = validate_spec(root)
                self.assertFalse(res_bare["ok"])
                self.assertTrue(any("[SpecNegativeVerificationTest]" in e for e in res_bare["errors"]), res_bare["errors"])

                # Happy-path-only node rejected in negative_verification_tests
                haz_path.write_text(
                    haz_base.format(neg_line=f"negative_verification_tests: [{trel}::SampleTests::test_happy_only]\n"),
                    encoding="utf-8",
                )
                res_happy = validate_spec(root)
                self.assertFalse(res_happy["ok"])
                self.assertTrue(any("negative/rejection assertion" in e for e in res_happy["errors"]), res_happy["errors"])

                # Valid negative node IDs pass and compile cleanly
                haz_path.write_text(
                    haz_base.format(
                        neg_line=(
                            "negative_verification_tests:\n"
                            f"  - {trel}::SampleTests::test_assert_raises\n"
                            f"  - {trel}::test_top_level_negative_rc\n"
                        )
                    ),
                    encoding="utf-8",
                )
                res_ok = validate_spec(root)
                self.assertTrue(res_ok["ok"], res_ok["errors"])
                self.assertEqual(
                    res_ok["hazards"]["HAZ-CORE-01"]["negative_verification_tests"],
                    sorted([f"{trel}::SampleTests::test_assert_raises", f"{trel}::test_top_level_negative_rc"]),
                )
                self.assertTrue(compile_index(root)["ok"])

    def test_provisional_to_accepted_with_anti_specs_requires_negative_tests(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                tdir = _init_repo(root, monorepo=monorepo)
                trel = tdir.relative_to(root).as_posix() + "/test_sample.py"
                _init_git(root)
                _git(root, "checkout", "-b", "feat/promote-dec-002")

                dec2 = root / "spec" / "decisions" / "DEC-002.md"
                dec2_orig = dec2.read_text(encoding="utf-8")

                # Transition DEC-002 (has anti_specs) with verification_tests only -> FAILS closed!
                dec2.write_text(
                    dec2_orig.replace("status: provisional", "status: accepted").replace(
                        "source_prs: []",
                        f"source_prs: []\nverification_tests: [{trel}::SampleTests::test_assert_raises]",
                    ),
                    encoding="utf-8",
                )
                am_fail = audit_accepted_spec_amendments(root, base_ref="main")
                self.assertFalse(am_fail["ok"])
                self.assertTrue(
                    any("[SpecNegativeVerificationTest]" in e and "DEC-002" in e for e in am_fail["errors"]),
                    am_fail["errors"],
                )

                # Transition with missing node ID in verification_tests -> [SpecMissingVerificationTest]
                dec2.write_text(
                    dec2_orig.replace("status: provisional", "status: accepted").replace(
                        "source_prs: []",
                        f"source_prs: []\nverification_tests: [{trel}::SampleTests::test_deleted]\n"
                        f"negative_verification_tests: [{trel}::SampleTests::test_assert_raises]",
                    ),
                    encoding="utf-8",
                )
                am_missing = audit_accepted_spec_amendments(root, base_ref="main")
                self.assertFalse(am_missing["ok"])
                self.assertTrue(any("[SpecMissingVerificationTest]" in e for e in am_missing["errors"]), am_missing["errors"])

                # Transition with valid node-level verification_tests + negative_verification_tests -> PASSES!
                dec2.write_text(
                    dec2_orig.replace("status: provisional", "status: accepted").replace(
                        "source_prs: []",
                        f"source_prs: []\nverification_tests: [{trel}::SampleTests::test_assert_raises]\n"
                        f"negative_verification_tests: [{trel}::SampleTests::test_assert_raises]",
                    ),
                    encoding="utf-8",
                )
                am_ok = audit_accepted_spec_amendments(root, base_ref="main")
                self.assertTrue(am_ok["ok"], am_ok["errors"])
                self.assertEqual(len(am_ok["conformance_promotions"]), 1)
                self.assertEqual(
                    am_ok["conformance_promotions"][0]["negative_verification_tests"],
                    [f"{trel}::SampleTests::test_assert_raises"],
                )


if __name__ == "__main__":
    unittest.main()
