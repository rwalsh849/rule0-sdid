"""Tests for Issue #100: opt-in bare #NNNN issue ref lint & missing amendment_rationale guards."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from sdid.config import ConfigError, load_config
from sdid.spec import (
    audit_accepted_spec_amendments,
    audit_amendment_rationale,
    audit_bare_issue_refs,
    compile_index,
    main as spec_main,
    validate_spec,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = spec_main(argv)
    return rc, buf.getvalue()


def _create_base_repo(root: Path, *, spec_cfg: dict | None = None, dec_body: str = "", dec_extra_fm: str = "") -> None:
    cfg = {
        "schema_version": "1.0",
        "repo_name": "fixture-repo",
        "spec": spec_cfg or {},
        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
    }
    _write(root / ".agents" / "sdid.json", json.dumps(cfg, indent=2) + "\n")
    _write(
        root / "spec" / "architecture" / "system_graph.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core",
                        "name": "Core Engine",
                        "tier": "core",
                        "purpose": "Core logic.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/core.py"],
                    }
                ],
            },
            indent=2,
        )
        + "\n",
    )
    _write(
        root / "spec" / "schemas" / "item.schema.json",
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "Item",
                "type": "object",
                "properties": {"id": {"type": "string"}},
            },
            indent=2,
        )
        + "\n",
    )
    _write(
        root / "src" / "core.py",
        "def compute(x: int) -> int:\n    return x + 1\n",
    )
    _write(
        root / "tests" / "test_core.py",
        "import unittest\n\nclass TestCore(unittest.TestCase):\n"
        "    def test_ok(self):\n        self.assertEqual(1, 1)\n"
        "    def test_reject(self):\n        self.assertNotEqual(1, 2)\n",
    )
    _write(
        root / "spec" / "capabilities" / "CAP-001.md",
        "---\n"
        "id: CAP-001\n"
        'title: "Core Compute"\n'
        "status: accepted\n"
        "owner_node: core\n"
        "tier: core\n"
        "schemas: [spec/schemas/item.schema.json]\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [10]\n"
        "source_prs: []\n"
        "verification_tests: [tests/test_core.py::TestCore::test_ok]\n"
        "---\n\n"
        "## Purpose & Behavior\n"
        "Computes deterministic values.\n\n"
        "## Fail-Closed Invariants\n"
        "- Rejects negative values.\n\n"
        "## Abstract Operator Affordances\n"
        "- CLI invocation.\n",
    )
    _write(
        root / "spec" / "decisions" / "DEC-001.md",
        "---\n"
        "id: DEC-001\n"
        'title: "Deterministic Core (#999 in frontmatter)"\n'
        "status: accepted\n"
        "evidence_refs: [test:tests/test_core.py]\n"
        'reopen_triggers: ["Latency exceeds 10 ms"]\n'
        'anti_specs: ["Never mutate global state"]\n'
        "capabilities: [CAP-001]\n"
        "source_issues: [10]\n"
        "source_prs: []\n"
        "verification_tests: [tests/test_core.py::TestCore::test_ok]\n"
        "negative_verification_tests: [tests/test_core.py::TestCore::test_reject]\n"
        f"{dec_extra_fm}"
        "---\n\n"
        "## Context & Evidence\n"
        f"{dec_body or 'Baseline context.'}\n\n"
        "## Decision\n"
        "Use pure deterministic functions.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n"
        "- Never mutate global state.\n\n"
        "## Reopen Triggers\n"
        "- Latency exceeds 10 ms.\n",
    )


class TestBareIssueRefsAndAmendmentRationale(unittest.TestCase):
    def test_bare_issue_ref_default_off_warn_error_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dec_prose = (
                "## Ignored Heading #777\n"
                "Qualified org/repo#123 and owner/sub-repo#456 are valid.\n"
                "Inline code `#111` and ``#222`` are ignored.\n"
                "Markdown links [#333](https://github.com/org/repo/issues/333) and "
                "[anchor](https://example.com/page#444) and bare https://example.com/p#555 are ignored.\n"
                "HTML <a href=\"#666\">link</a> and entity &#123; are ignored.\n"
                "CSS hex colors #112233, #fff, #a1b2c3, and color: #333 are ignored.\n"
                "```python\n"
                "#888 inside fenced code block\n"
                "```\n"
                "~~~text\n"
                "#889 inside tilde fence\n"
                "~~~\n"
                "This line has a bare #42 and another (#105) reference.\n"
            )
            _create_base_repo(root, dec_body=dec_prose)

            # 1. Default policy ('off') preserves 100% backwards compatibility on sdid spec --check
            res_default = validate_spec(root)
            self.assertTrue(res_default["ok"], res_default["errors"])
            self.assertEqual(audit_bare_issue_refs(root), [])

            # 2. Policy 'warn' passes validate_spec with warnings
            cfg_path = root / ".agents" / "sdid.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["bare_issue_ref_policy"] = "warn"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

            res_warn = validate_spec(root)
            self.assertTrue(res_warn["ok"], res_warn["errors"])
            warns = res_warn.get("warnings") or []
            self.assertEqual(len(warns), 2, warns)
            self.assertTrue(all("[SpecBareIssueRef]" in w for w in warns), warns)
            self.assertTrue(any("#42" in w and "DEC-001.md:" in w for w in warns), warns)
            self.assertTrue(any("#105" in w and "DEC-001.md:" in w for w in warns), warns)

            # 3. Policy 'error' fails validate_spec with exact file:line diagnostics and zero false positives
            cfg_doc["spec"]["bare_issue_ref_policy"] = "error"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

            res_err = validate_spec(root)
            self.assertFalse(res_err["ok"])
            self.assertEqual(len(res_err["errors"]), 2, res_err["errors"])
            self.assertTrue(all("[SpecBareIssueRef]" in e for e in res_err["errors"]))
            # Verify none of the excluded patterns leaked into errors
            for skipped in ("#111", "#222", "#333", "#444", "#555", "#666", "#777", "#888", "#889", "#999", "#123", "#112233"):
                self.assertFalse(any(skipped in e for e in res_err["errors"]), f"False positive on {skipped}: {res_err['errors']}")

            # 4. CLI --check-bare-issue-refs forces error mode even when config is 'off'
            cfg_doc["spec"]["bare_issue_ref_policy"] = "off"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")
            rc_fail, out_fail = _run_cli(["--repo-root", str(root), "--check-bare-issue-refs", "--json"])
            self.assertEqual(rc_fail, 1, out_fail)
            payload = json.loads(out_fail)
            self.assertFalse(payload["ok"])
            self.assertEqual(len(payload["check_bare_issue_refs"]["violations"]), 2)

            # 5. Qualify both bare refs -> passes cleanly
            dec_path = root / "spec" / "decisions" / "DEC-001.md"
            dec_path.write_text(
                dec_path.read_text(encoding="utf-8")
                .replace("bare #42", "qualified org/repo#42")
                .replace("(#105)", "(org/repo#105)"),
                encoding="utf-8",
            )
            rc_ok, out_ok = _run_cli(["--repo-root", str(root), "--check-bare-issue-refs", "--json"])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertTrue(json.loads(out_ok)["ok"])

    def test_amendment_rationale_static_frontmatter_and_diff_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Static check: amended_at without amendment_rationale or amendment_history
            _create_base_repo(root, dec_extra_fm='amended_at: "2026-03-01"\n')

            # Default policy 'off' does not fail
            self.assertTrue(validate_spec(root)["ok"])
            self.assertEqual(audit_amendment_rationale(root), [])

            # CLI --check-amendment-rationale forces error mode
            rc_fail, out_fail = _run_cli(["--repo-root", str(root), "--check-amendment-rationale", "--json"])
            self.assertEqual(rc_fail, 1, out_fail)
            viols = json.loads(out_fail)["check_amendment_rationale"]["violations"]
            self.assertTrue(any("[SpecAmendmentRationaleMissing]" in v and "DEC-001" in v for v in viols), viols)

            # Config policy 'warn' surfaces warning without failing validate_spec
            cfg_path = root / ".agents" / "sdid.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["amendment_rationale_policy"] = "warn"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")
            res_warn = validate_spec(root)
            self.assertTrue(res_warn["ok"], res_warn["errors"])
            self.assertTrue(any("[SpecAmendmentRationaleMissing]" in w for w in (res_warn.get("warnings") or ())))

            # Config policy 'error' fails validate_spec
            cfg_doc["spec"]["amendment_rationale_policy"] = "error"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")
            res_err = validate_spec(root)
            self.assertFalse(res_err["ok"])
            self.assertTrue(any("[SpecAmendmentRationaleMissing]" in e for e in res_err["errors"]))

            # amendment_history with missing rationale entry fails closed
            _create_base_repo(
                root,
                spec_cfg={"amendment_rationale_policy": "error"},
                dec_extra_fm=(
                    'amended_at: "2026-03-01"\n'
                    "amendment_history:\n"
                    '  - date: "2026-03-01"\n'
                    '    author: "eng"\n'
                ),
            )
            res_bad_hist = validate_spec(root)
            self.assertFalse(res_bad_hist["ok"])
            self.assertTrue(
                any("[SpecAmendmentRationaleMissing]" in e and "amendment_history[0]" in e for e in res_bad_hist["errors"]),
                res_bad_hist["errors"],
            )

            # Valid amendment_history with rationale passes
            _create_base_repo(
                root,
                spec_cfg={"amendment_rationale_policy": "error"},
                dec_extra_fm=(
                    'amended_at: "2026-03-01"\n'
                    "amendment_history:\n"
                    '  - date: "2026-03-01"\n'
                    '    rationale: "Verified lower tail latency via benchmark."\n'
                ),
            )
            res_good_hist = validate_spec(root)
            self.assertTrue(res_good_hist["ok"], res_good_hist["errors"])

    def test_amendment_rationale_diff_guard_with_check_accepted_amendments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_base_repo(root, spec_cfg={"amendment_rationale_policy": "off"})
            self.assertTrue(compile_index(root)["ok"])
            _git(root, "init", "-q", "-b", "main")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test User")
            _git(root, "add", ".")
            _git(root, "commit", "-q", "-m", "chore: baseline accepted DEC-001")
            _git(root, "checkout", "-q", "-b", "feat/amend-dec")

            # Modify accepted DEC-001 without amendment_rationale in frontmatter (citing test: so existing gate passes)
            dec_path = root / "spec" / "decisions" / "DEC-001.md"
            orig = dec_path.read_text(encoding="utf-8")
            dec_path.write_text(
                orig.replace("Use pure deterministic functions.", "Use pure deterministic functions (test:tests/test_core.py)."),
                encoding="utf-8",
            )

            # Default --check-accepted-amendments without --check-amendment-rationale keeps backwards compat
            res_compat = audit_accepted_spec_amendments(root, base_ref="main", fail_on_unacked=True)
            self.assertTrue(res_compat["ok"], res_compat["errors"])

            # P2-3: policy 'warn' prints SPEC WARNING in non-JSON --check-accepted-amendments output
            cfg_path = root / ".agents" / "sdid.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["spec"]["amendment_rationale_policy"] = "warn"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")
            rc_warn_txt, out_warn_txt = _run_cli(
                ["--repo-root", str(root), "--check-accepted-amendments", "--base-ref", "main"]
            )
            self.assertEqual(rc_warn_txt, 0, out_warn_txt)
            self.assertIn("SPEC WARNING:", out_warn_txt)
            self.assertIn("[SpecAmendmentRationaleMissing]", out_warn_txt)
            cfg_doc["spec"]["amendment_rationale_policy"] = "off"
            cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

            # Standalone --check-amendment-rationale --base-ref main reports only [SpecAmendmentRationaleMissing]
            rc_standalone, out_standalone = _run_cli(
                ["--repo-root", str(root), "--check-amendment-rationale", "--base-ref", "main", "--json"]
            )
            self.assertEqual(rc_standalone, 1, out_standalone)
            sa_viols = json.loads(out_standalone)["check_amendment_rationale"]["violations"]
            self.assertTrue(sa_viols and all("[SpecAmendmentRationaleMissing]" in v for v in sa_viols), sa_viols)

            # With --check-amendment-rationale active -> fails closed with [SpecAmendmentRationaleMissing]
            rc_fail, out_fail = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--check-accepted-amendments",
                    "--check-amendment-rationale",
                    "--base-ref",
                    "main",
                    "--json",
                ]
            )
            self.assertEqual(rc_fail, 1, out_fail)
            am_doc = json.loads(out_fail)["check_accepted_amendments"]
            self.assertTrue(
                any("[SpecAmendmentRationaleMissing]" in e and "DEC-001" in e for e in am_doc["errors"]),
                am_doc["errors"],
            )

            # Adding non-empty amendment_rationale satisfies the guard
            dec_path.write_text(
                dec_path.read_text(encoding="utf-8").replace(
                    "status: accepted\n",
                    'status: accepted\namendment_rationale: "Updated determinism contract after test coverage expansion."\n',
                    1,
                ),
                encoding="utf-8",
            )
            rc_ok, out_ok = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--check-accepted-amendments",
                    "--check-amendment-rationale",
                    "--base-ref",
                    "main",
                    "--json",
                ]
            )
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertTrue(json.loads(out_ok)["ok"])

    def test_invalid_policy_config_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / ".agents" / "sdid.json",
                json.dumps({"schema_version": "1.0", "spec": {"bare_issue_ref_policy": "invalid_mode"}}),
            )
            with self.assertRaises(ConfigError):
                load_config(root)

            _write(
                root / ".agents" / "sdid.json",
                json.dumps({"schema_version": "1.0", "spec": {"amendment_rationale_policy": "enforce"}}),
            )
            with self.assertRaises(ConfigError):
                load_config(root)


if __name__ == "__main__":
    unittest.main()
