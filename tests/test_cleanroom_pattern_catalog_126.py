"""Tests for Phase 1b clean-room pattern cards and zero-encumbrance provenance verifier (#126)."""

from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_pattern_catalog_extended import (
    EXTENDED_BUILTIN_PATTERN_CATALOG,
    VALID_NORVIG_DISSOLUTION_TAGS,
    build_extended_builtin_pattern_catalog,
)
from sdid._spec_pattern_provenance import (
    APPROVED_REFERENCE_ALLOWLIST,
    CLEAN_ROOM_AUTHORSHIP_CANONICAL,
    PROVENANCE_ALLOWED_KEYS,
    collect_provenance_summary,
    format_provenance_audit_lines,
    scan_text_for_encumbrance_markers,
    validate_pattern_provenance,
    validate_reference_url,
    verify_pattern_catalog_provenance,
)
from sdid._spec_patterns import (
    BUILTIN_PATTERN_CATALOG,
    VALID_PATTERN_CATEGORIES,
    VALID_PATTERN_LANGUAGES,
    VALID_REALIZATION_STATUSES,
    load_pattern_catalog,
    render_patterns_and_bases_context_markdown,
    validate_pattern_card,
)
from sdid._spec_yaml import SpecGuardError
from sdid.spec import main as spec_main, query_spec_context, render_context_markdown, validate_spec


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _scaffold_spec_repo(root: Path, *, archetypes: list[str] | None = None) -> None:
    node = {
        "id": "app_svc",
        "name": "Application Service",
        "tier": "service",
        "purpose": "Exercises clean-room pattern catalog and provenance checks.",
        "depends_on": [],
        "forbidden_deps": [],
        "capabilities": ["CAP-001"],
        "module_globs": [
            "src/**/*.py",
            "rust_core/**/*.rs",
            "web/**/*.ts",
            "cpp_core/**/*.cpp",
            "scenes/**/*.gd",
        ],
    }
    if archetypes:
        node["pattern_archetypes"] = list(archetypes)
    _write(
        root / "spec/architecture/system_graph.json",
        json.dumps({"schema_version": "1.0", "nodes": [node]}, indent=2) + "\n",
    )
    (root / "spec/schemas").mkdir(parents=True, exist_ok=True)
    (root / "spec/decisions").mkdir(parents=True, exist_ok=True)
    (root / "spec/contracts").mkdir(parents=True, exist_ok=True)
    _write(
        root / "spec/capabilities/CAP-001.md",
        "---\n"
        "id: CAP-001\n"
        "title: Sample Service Capability\n"
        "status: implemented\n"
        "owner_node: app_svc\n"
        "tier: service\n"
        "schemas: []\n"
        "decisions: []\n"
        "contracts: []\n"
        "source_issues: []\n"
        "source_prs: []\n"
        "verification_tests: []\n"
        "negative_verification_tests: []\n"
        "---\n\n"
        "## Purpose & Behavior\nSample.\n\n"
        "## Fail-Closed Invariants\n- Fail closed.\n\n"
        "## Abstract Operator Affordances\n- None.\n",
    )


class TestCleanRoomPatternCatalogAndProvenance(unittest.TestCase):
    def test_builtin_cleanroom_catalog_coverage_categories_norvig_and_provenance(self) -> None:
        required_gof_cards = {
            "strategy",
            "visitor",
            "builder",
            "iterator",
            "singleton-antipattern",
            "adapter-ports",
        }
        required_resilience_cards = {
            "circuit-breaker",
            "persistent-ingest-circuit-breaker",
            "bulkhead",
            "transactional-outbox",
            "retry-backoff",
            "anti-corruption-layer",
            "strangler-fig",
            "idempotent-receiver",
            "throttling-rate-limit",
            "health-endpoint-monitoring",
        }
        required_safety_cards = {
            "watchdog-fail-closed",
            "typestate-lifecycle",
            "newtype-units",
            "bounded-loop-budget",
        }
        expected_new = required_gof_cards | required_resilience_cards | required_safety_cards
        self.assertTrue(expected_new.issubset(set(EXTENDED_BUILTIN_PATTERN_CATALOG.keys())))
        self.assertTrue(expected_new.issubset(set(BUILTIN_PATTERN_CATALOG.keys())))
        self.assertGreaterEqual(len(BUILTIN_PATTERN_CATALOG), 28)

        # Deep-copy helper isolation
        ext_copy = build_extended_builtin_pattern_catalog()
        ext_copy["strategy"]["title"] = "Mutated"
        self.assertNotEqual(EXTENDED_BUILTIN_PATTERN_CATALOG["strategy"]["title"], "Mutated")

        categories_seen: set[str] = set()
        for pid, card in BUILTIN_PATTERN_CATALOG.items():
            validated = validate_pattern_card(card, source=f"builtin:{pid}", allow_source_meta=True)
            self.assertEqual(validated["id"], pid)
            self.assertIn(validated["category"], VALID_PATTERN_CATEGORIES)
            categories_seen.add(validated["category"])
            self.assertTrue(validated["problem_force"], pid)
            self.assertTrue(validated["invariant_contract"], pid)
            self.assertTrue(validated["structural_smells"], pid)
            self.assertTrue(validated["when_not_to_use"], pid)
            self.assertTrue(validated["python_idiom"], pid)
            self.assertTrue(validated["rust_idiom"], pid)

            prov = validated["provenance"]
            self.assertEqual(prov["license"], "Apache-2.0", pid)
            self.assertEqual(prov["authorship"], CLEAN_ROOM_AUTHORSHIP_CANONICAL, pid)
            self.assertTrue(prov.get("sources"), pid)
            self.assertTrue(prov.get("references"), f"Expected allowlisted bibliographic references on {pid}")

            prov_errs = validate_pattern_provenance(
                validated,
                source=f"builtin:{pid}",
                require_clean_room=True,
            )
            self.assertEqual(prov_errs, [], (pid, prov_errs))

            reals = validated["realizations"]
            self.assertEqual(set(reals.keys()), VALID_PATTERN_LANGUAGES, pid)
            for lang, entry in reals.items():
                self.assertIn(entry["status"], VALID_REALIZATION_STATUSES, (pid, lang))
                self.assertTrue(entry["guidance"], (pid, lang))
                self.assertTrue(entry["stdlib_primitives"], (pid, lang))
                self.assertTrue(entry["linter_rules"], (pid, lang))

        # Every one of the 6 canonical categories has multiple cards
        self.assertEqual(categories_seen, VALID_PATTERN_CATEGORIES)

        # GoF cards explicitly carry Norvig language-dissolution tags
        for gof_id in required_gof_cards:
            tags = BUILTIN_PATTERN_CATALOG[gof_id].get("norvig_dissolution")
            self.assertIsInstance(tags, list, gof_id)
            self.assertTrue(tags, gof_id)
            for tag in tags:
                self.assertIn(tag, VALID_NORVIG_DISSOLUTION_TAGS, (gof_id, tag))
        self.assertEqual(BUILTIN_PATTERN_CATALOG["singleton-antipattern"]["realizations"]["python"]["status"], "anti_pattern")
        self.assertEqual(BUILTIN_PATTERN_CATALOG["strategy"]["realizations"]["python"]["status"], "native_feature")
        self.assertEqual(BUILTIN_PATTERN_CATALOG["visitor"]["realizations"]["rust"]["status"], "native_feature")
        self.assertEqual(BUILTIN_PATTERN_CATALOG["iterator"]["realizations"]["python"]["status"], "native_feature")

        # Full catalog provenance audit passes with zero violations
        report = verify_pattern_catalog_provenance(
            BUILTIN_PATTERN_CATALOG,
            builtin_catalog=BUILTIN_PATTERN_CATALOG,
        )
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["builtin_cards_checked"], len(BUILTIN_PATTERN_CATALOG))
        self.assertEqual(report["repo_cards_checked"], 0)

        summary = collect_provenance_summary(BUILTIN_PATTERN_CATALOG)
        self.assertEqual(summary["total_cards"], len(BUILTIN_PATTERN_CATALOG))
        self.assertEqual(summary["by_license"], {"Apache-2.0": len(BUILTIN_PATTERN_CATALOG)})
        self.assertTrue(required_gof_cards.issubset(set(summary["norvig_annotated_ids"])))
        lines = format_provenance_audit_lines(report, summary=summary)
        self.assertTrue(lines[0].startswith("OK:"))

    def test_context_for_and_cli_check_pattern_provenance_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_spec_repo(
                root,
                archetypes=["strategy", "circuit-breaker", "watchdog-fail-closed"],
            )
            _write(root / "src/router_strategy.py", "def select(x):\n    return x\n")
            _write(root / "rust_core/watchdog.rs", "pub struct Watchdog;\n")
            _write(root / "web/breaker.ts", "export const ok = true;\n")
            _write(root / "cpp_core/units.cpp", "int main() { return 0; }\n")
            _write(root / "scenes/lifecycle.gd", "extends Node\n")

            # Add a valid clean-room custom repo card with allowlisted URL-only references
            _write(
                root / "spec/patterns/custom-clean.md",
                "---\n"
                "id: custom-clean\n"
                "title: Custom Clean-Room Card\n"
                "category: resilience\n"
                "norvig_dissolution: [first-class-functions]\n"
                "pattern: Use explicit bounded operations.\n"
                "problem_force: Unbounded operations risk resource exhaustion.\n"
                "invariant_contract: All operations enforce explicit caps.\n"
                "structural_smells: [unbounded-call]\n"
                "when_not_to_use: Trivial pure helpers.\n"
                "provenance:\n"
                "  license: Apache-2.0\n"
                "  authorship: original-clean-room\n"
                "  sources:\n"
                "    - Clean-room internal card\n"
                "  references:\n"
                "    - https://peps.python.org/pep-0544/\n"
                "    - https://learn.microsoft.com/en-us/azure/architecture/patterns/circuit-breaker\n"
                "anti_pattern: Unbounded loops.\n"
                "realizations:\n"
                "  python:\n"
                "    status: stdlib\n"
                "    guidance: Use itertools.islice.\n"
                "    stdlib_primitives: [itertools.islice]\n"
                "---\n",
            )

            val = validate_spec(root)
            self.assertTrue(val["ok"], val["errors"])

            # Verify --context-for renders Norvig dissolution tags + language-filtered Tier B
            ctx = query_spec_context(root, ["src/router_strategy.py"])
            self.assertTrue(ctx["ok"], ctx)
            pats = {p["id"]: p for p in ctx["design_patterns"]}
            self.assertIn("strategy", pats)
            self.assertEqual(pats["strategy"]["norvig_dissolution"], ["first-class-functions", "structural-protocols-traits"])
            self.assertEqual(list(pats["strategy"]["realizations"].keys()), ["python"])
            md = render_context_markdown(ctx)
            self.assertIn("**Norvig Dissolution:** `first-class-functions`, `structural-protocols-traits`", md)

            # Trimmed compact output omits Norvig Dissolution metadata while pinning Invariant & Anti-Pattern
            trimmed = "\n".join(render_patterns_and_bases_context_markdown(ctx, trim_non_invariants=True))
            self.assertIn("**Invariant:**", trimmed)
            self.assertIn("**Anti-Pattern:**", trimmed)
            self.assertNotIn("**Norvig Dissolution:**", trimmed)

            # CLI --check-pattern-provenance (JSON + text) passes
            buf_json = io.StringIO()
            with contextlib.redirect_stdout(buf_json):
                rc_json = spec_main(["--repo-root", str(root), "--check-pattern-provenance", "--json"])
            self.assertEqual(rc_json, 0, buf_json.getvalue())
            payload = json.loads(buf_json.getvalue())
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["pattern_provenance"]["ok"])
            self.assertEqual(payload["pattern_provenance"]["builtin_cards_checked"], len(BUILTIN_PATTERN_CATALOG))
            self.assertEqual(payload["pattern_provenance"]["repo_cards_checked"], 1)

            buf_txt = io.StringIO()
            with contextlib.redirect_stdout(buf_txt):
                rc_txt = spec_main(["--repo-root", str(root), "--check-pattern-provenance"])
            self.assertEqual(rc_txt, 0, buf_txt.getvalue())
            self.assertIn("OK: Pattern catalog clean-room provenance verified", buf_txt.getvalue())

    def test_negative_provenance_encumbrance_and_url_evasion_fail_closed(self) -> None:
        self.assertEqual(PROVENANCE_ALLOWED_KEYS, frozenset({"license", "sources", "authorship", "references"}))
        self.assertTrue(APPROVED_REFERENCE_ALLOWLIST)

        clean_card = copy.deepcopy(BUILTIN_PATTERN_CATALOG["strategy"])

        # 1. Forbidden copyleft, proprietary, copyright, and verbatim-copy markers fail closed
        encumbered_mutations = [
            ("license", "CC-BY-SA-4.0", "cc-by-sa"),
            ("license", "CC BY 4.0", "cc-by"),
            ("license", "Creative Commons Attribution 4.0", "creative-commons"),
            ("license", "MPL-2.0", "mpl-2.0"),
            ("license", "Mozilla Public License 2.0", "mpl-2.0"),
            ("license", "GPL-3.0-only", "gpl-copyleft"),
            ("license", "LGPL-2.1", "gpl-copyleft"),
            ("license", "AGPL-3.0", "gpl-copyleft"),
            ("license", "All-Rights-Reserved", "all-rights-reserved"),
            ("license", "Proprietary - All Rights Reserved", "all-rights-reserved"),
            ("sources", ["Copyright (c) 2020 Example Publisher"], "third-party-copyright"),
            ("sources", ["© 2021 External Author"], "third-party-copyright"),
            ("sources", ["Copied from Refactoring.Guru"], "verbatim-copy-marker"),
            ("sources", ["Adapted from rust-unofficial/patterns"], "verbatim-copy-marker"),
            ("sources", ["https://en.wikipedia.org/wiki/Strategy_pattern"], "forbidden-source-domain"),
        ]
        for key, bad_val, expected_marker in encumbered_mutations:
            mutated = copy.deepcopy(clean_card)
            mutated["provenance"][key] = bad_val
            errs = validate_pattern_provenance(mutated, source="mutated", require_clean_room=True)
            self.assertTrue(errs, (key, bad_val))
            self.assertTrue(
                any(expected_marker in e for e in errs),
                (key, bad_val, expected_marker, errs),
            )
            # Also rejected fail-closed by validate_pattern_card
            with self.assertRaises(SpecGuardError):
                validate_pattern_card(mutated, source="mutated.md", allow_source_meta=True)

        # 2. Hidden contamination in Tier A / Tier B prose fields is caught
        hidden_prose_cases = [
            ("problem_force", "Excerpted from Design Patterns: Elements of Reusable Object-Oriented Software."),
            ("invariant_contract", "Reproduced from Enterprise Integration Patterns."),
            ("when_not_to_use", "Verbatim from Pattern-Oriented Software Architecture."),
            ("anti_pattern", "See Release It! for copied text."),
            ("realizations_gdscript", "Borrowed from refactoring.guru/design-patterns/strategy"),
        ]
        for target_field, bad_text in hidden_prose_cases:
            mutated = copy.deepcopy(clean_card)
            if target_field == "realizations_gdscript":
                mutated["realizations"]["gdscript"]["guidance"] = bad_text
            else:
                mutated[target_field] = bad_text
            errs = validate_pattern_provenance(mutated, source="prose_leak", require_clean_room=True)
            self.assertTrue(errs, (target_field, bad_text))
            self.assertTrue(scan_text_for_encumbrance_markers(bad_text), bad_text)

        # 3. URL-only references enforcement & spoofing/evasion rejection
        bad_urls = [
            ("See https://peps.python.org/pep-0544/", "URL-only"),
            ("https://peps.python.org/pep-0544/ (PEP 544)", "URL-only"),
            (" https://peps.python.org/pep-0544/", "trimmed"),
            ("http://peps.python.org/pep-0544/", "https://"),
            ("file:///etc/passwd", "https://"),
            ("javascript:alert(1)", "https://"),
            ("https://peps.python.org@evil.example/pep-0544/", "credentials"),
            ("https://peps.python.org:8443/pep-0544/", "explicit port"),
            ("https://github.com/python/peps/../../evil/repo", "path-traversal"),
            ("https://github.com/python/peps/%2e%2e/evil/repo", "path-traversal"),
            ("https://github.com/python/peps\\evil", "backslashes"),
            ("https://en.wikipedia.org/wiki/Circuit_breaker_design_pattern", "forbidden host"),
            ("https://upload.wikimedia.org/wikipedia/commons/diagram.png", "forbidden host"),
            ("https://refactoring.guru/design-patterns/strategy", "forbidden host"),
            ("https://rust-unofficial.github.io/patterns/idioms/ctor.html", "forbidden host"),
            ("https://github.com/rust-unofficial/patterns/blob/main/README.md", "forbidden source"),
            ("https://unapproved.example.com/patterns/foo", "approved open-licensed catalog allowlist"),
            (True, "URL strings"),
            (123, "URL strings"),
        ]
        for bad_url, expected_substr in bad_urls:
            u_errs = validate_reference_url(
                bad_url,
                field="provenance.references[0]",
                source="url_test",
                require_allowlisted_host=True,
            )
            self.assertTrue(u_errs, (bad_url, expected_substr))
            self.assertTrue(
                any(expected_substr in e for e in u_errs),
                (bad_url, expected_substr, u_errs),
            )

        # Duplicate reference URLs fail closed
        dup_card = copy.deepcopy(clean_card)
        dup_card["provenance"]["references"] = [
            "https://peps.python.org/pep-0544/",
            "https://peps.python.org/pep-0544/",
        ]
        dup_errs = validate_pattern_provenance(dup_card, source="dup", require_clean_room=True)
        self.assertTrue(any("Duplicate URL" in e for e in dup_errs), dup_errs)

        # 4. Built-in clean-room strict checks fail closed on missing provenance / authorship / wrong license
        missing_prov = copy.deepcopy(clean_card)
        del missing_prov["provenance"]
        self.assertTrue(validate_pattern_provenance(missing_prov, require_clean_room=True))

        missing_auth = copy.deepcopy(clean_card)
        del missing_auth["provenance"]["authorship"]
        self.assertTrue(
            any("provenance.authorship" in e for e in validate_pattern_provenance(missing_auth, require_clean_room=True))
        )

        wrong_auth = copy.deepcopy(clean_card)
        wrong_auth["provenance"]["authorship"] = "third-party-port"
        self.assertTrue(
            any("provenance.authorship" in e for e in validate_pattern_provenance(wrong_auth, require_clean_room=True))
        )

        wrong_lic = copy.deepcopy(clean_card)
        wrong_lic["provenance"]["license"] = "MIT"
        self.assertTrue(
            any("provenance.license" in e for e in validate_pattern_provenance(wrong_lic, require_clean_room=True))
        )

        # 5. Invalid norvig_dissolution tags fail closed
        for bad_tags in ([], ["not-a-real-tag"], [True], "first-class-functions"):
            bad_norvig = copy.deepcopy(clean_card)
            bad_norvig["norvig_dissolution"] = bad_tags
            with self.assertRaises(SpecGuardError):
                validate_pattern_card(bad_norvig, source="bad_norvig.md", allow_source_meta=True)

        # 6. End-to-end CLI `--check-pattern-provenance` and `validate_spec` fail closed on encumbered repo card
        encumbered_yaml_cards = [
            (
                "bad_cc_by_sa.md",
                "---\n"
                "id: bad-cc-by-sa\n"
                "title: Encumbered CC-BY-SA Card\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "provenance:\n"
                "  license: CC-BY-SA-4.0\n"
                "  sources: [External dump]\n"
                "---\n",
                "cc-by-sa",
            ),
            (
                "bad_wiki_ref.md",
                "---\n"
                "id: bad-wiki-ref\n"
                "title: Wikipedia Reference Card\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "provenance:\n"
                "  license: Apache-2.0\n"
                "  references:\n"
                "    - https://en.wikipedia.org/wiki/Singleton_pattern\n"
                "---\n",
                "forbidden host",
            ),
            (
                "bad_prose_ref.md",
                "---\n"
                "id: bad-prose-ref\n"
                "title: Prose Inside References Card\n"
                "pattern: Do X.\n"
                "anti_pattern: Do Y.\n"
                "provenance:\n"
                "  license: Apache-2.0\n"
                "  references:\n"
                "    - \"See https://peps.python.org/pep-0544/ for details\"\n"
                "---\n",
                "URL-only",
            ),
        ]
        for fname, content, expected_substr in encumbered_yaml_cards:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _scaffold_spec_repo(root)
                _write(root / f"spec/patterns/{fname}", content)

                val = validate_spec(root)
                self.assertFalse(val["ok"], (fname, val))
                self.assertTrue(
                    any(expected_substr in e for e in val["errors"]),
                    (fname, expected_substr, val["errors"]),
                )

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = spec_main(["--repo-root", str(root), "--check-pattern-provenance", "--json"])
                self.assertEqual(rc, 1, (fname, buf.getvalue()))
                doc = json.loads(buf.getvalue())
                self.assertFalse(doc["ok"])
                self.assertFalse(doc["pattern_provenance"]["ok"])
                self.assertTrue(
                    any(expected_substr in e for e in doc["pattern_provenance"]["errors"]),
                    (fname, doc["pattern_provenance"]["errors"]),
                )

                # Also verify load_pattern_catalog surfaces the error directly
                errs: list[str] = []
                load_pattern_catalog(root / "spec", root, "spec", errs)
                self.assertTrue(any(expected_substr in e for e in errs), (fname, errs))

    def test_negative_cold_audit_url_unicode_body_and_cli_hardening_fail_closed(self) -> None:
        # 1. Malformed port / IPv6 / empty-colon URLs return errors without raising ValueError
        malformed_urls = [
            ("https://peps.python.org:abc/pep-0544/", "malformed URL"),
            ("https://peps.python.org:99999/pep-0544/", "malformed URL"),
            ("https://[invalid/pep", "malformed URL"),
            ("https://peps.python.org:/pep-0544/", "explicit port"),
        ]
        for bad_url, expected_substr in malformed_urls:
            errs = validate_reference_url(
                bad_url,
                field="provenance.references[0]",
                source="malformed",
                require_allowlisted_host=False,
            )
            self.assertTrue(errs, bad_url)
            self.assertTrue(any(expected_substr in e for e in errs), (bad_url, errs))

        # 2. Trailing DNS dot, subdomain/path/percent/zero-width evasion, and query/fragment smuggling
        evasion_urls = [
            ("https://en.wikipedia.org./wiki/Strategy_pattern", "invalid hostname"),
            ("https://refactoring.guru./design-patterns/strategy", "invalid hostname"),
            ("https://github.com./rust-unofficial/patterns", "invalid hostname"),
            ("https://www.github.com/rust-unofficial/patterns", "forbidden source"),
            ("https://raw.githubusercontent.com/rust-unofficial/patterns/main/README.md", "forbidden source"),
            ("https://github.com//rust-unofficial/patterns", "path-traversal"),
            ("https://github.com/rust-unofficial/./patterns", "path-traversal"),
            ("https://github.com/rust-unofficial/%70atterns", "forbidden source"),
            ("https://en.wikipedia.org\u200b/wiki/Strategy_pattern", "printable ASCII"),
            ("https://peps.python.org/pep-0544/?copied=from-wikipedia.org#cc-by-sa-4.0", "encumbrance marker"),
        ]
        for bad_url, expected_substr in evasion_urls:
            errs = validate_reference_url(
                bad_url,
                field="provenance.references[0]",
                source="evasion",
                require_allowlisted_host=True,
            )
            self.assertTrue(errs, bad_url)
            self.assertTrue(any(expected_substr in e for e in errs), (bad_url, expected_substr, errs))

        # 3. Unicode dash, soft-hyphen, zero-width space, and named-holder copyright evasion
        unicode_evasions = [
            ("CC\u2011BY\u2011SA 4.0", "cc-by-sa"),
            ("CC\u2013BY\u2013SA", "cc-by-sa"),
            ("GPL\u20113.0", "gpl-copyleft"),
            ("MPL\u20112.0", "mpl-2.0"),
            ("CC\u200b-BY-SA-4.0", "cc-by-sa"),
            ("C\u00adopyright 2024 Example Corp", "third-party-copyright"),
            ("Copyright Acme Corp. 2024", "third-party-copyright"),
        ]
        for bad_text, expected_marker in unicode_evasions:
            hits = scan_text_for_encumbrance_markers(bad_text)
            self.assertIn(expected_marker, hits, (bad_text, hits))

        # 4. Case-insensitive duplicate URL, empty references-only provenance, tuple sequence, injected builtin
        clean_card = copy.deepcopy(BUILTIN_PATTERN_CATALOG["strategy"])
        case_dup = copy.deepcopy(clean_card)
        case_dup["provenance"]["references"] = [
            "https://PEPS.PYTHON.ORG/pep-0544/",
            "https://peps.python.org/pep-0544/",
        ]
        self.assertTrue(
            any("Duplicate URL" in e for e in validate_pattern_provenance(case_dup, require_clean_room=True))
        )
        self.assertTrue(
            validate_pattern_provenance({"provenance": {"references": []}}, require_clean_room=False)
        )
        tuple_smells = copy.deepcopy(clean_card)
        tuple_smells["structural_smells"] = ("copied from wikipedia.org",)
        self.assertTrue(validate_pattern_provenance(tuple_smells, require_clean_room=True))

        injected_report = verify_pattern_catalog_provenance(
            {
                "injected": {"source": "builtin", "provenance": {"license": "GPL-3.0"}},
                "not_a_map": "corrupt",  # type: ignore[dict-item]
            },
            builtin_catalog=BUILTIN_PATTERN_CATALOG,
        )
        self.assertFalse(injected_report["ok"])
        self.assertTrue(any("gpl-copyleft" in e for e in injected_report["errors"]), injected_report)
        self.assertTrue(any("must be a mapping" in e for e in injected_report["errors"]), injected_report)

        # 5. Markdown body contamination, regular-file spec/patterns, missing --spec-dir, and override provenance isolation
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_spec_repo(root)
            _write(
                root / "spec/patterns/clean_fm_dirty_body.md",
                "---\n"
                "id: clean-fm-dirty-body\n"
                "title: Clean Frontmatter Dirty Body\n"
                "pattern: Use bounded loops.\n"
                "anti_pattern: Unbounded loops.\n"
                "---\n\n"
                "Copied from Wikipedia (CC-BY-SA-4.0). Copyright Acme Corp. 2024.\n",
            )
            val = validate_spec(root)
            self.assertFalse(val["ok"])
            self.assertTrue(any("Markdown body" in e for e in val["errors"]), val["errors"])

            buf_body = io.StringIO()
            with contextlib.redirect_stdout(buf_body):
                rc_body = spec_main(["--repo-root", str(root), "--check-pattern-provenance", "--json"])
            self.assertEqual(rc_body, 1, buf_body.getvalue())
            self.assertIn("Markdown body", buf_body.getvalue())

            # Missing --spec-dir typo fails closed on --check-pattern-provenance
            buf_missing = io.StringIO()
            with contextlib.redirect_stdout(buf_missing):
                rc_missing = spec_main(
                    ["--repo-root", str(root), "--spec-dir", "nonexistent_spec", "--check-pattern-provenance", "--json"]
                )
            self.assertEqual(rc_missing, 1, buf_missing.getvalue())
            self.assertIn("does not exist or is not a directory", buf_missing.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_spec_repo(root)
            _write(root / "spec/patterns", "not a directory\n")
            val_file = validate_spec(root)
            self.assertFalse(val_file["ok"])
            self.assertTrue(any("must be a directory" in e for e in val_file["errors"]), val_file["errors"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_spec_repo(root)
            _write(
                root / "spec/patterns/strategy.md",
                "---\n"
                "id: strategy\n"
                "title: Repo Custom Strategy Override\n"
                "pattern: Repo-authored strategy rule.\n"
                "anti_pattern: Repo-authored anti-pattern.\n"
                "---\n",
            )
            errs: list[str] = []
            loaded = load_pattern_catalog(root / "spec", root, "spec", errs)
            self.assertEqual(errs, [])
            self.assertNotIn("provenance", loaded["strategy"])

    def test_persistent_ingest_circuit_breaker_schema_strenum_and_context_triggers_136(self) -> None:
        # 1. Verify both circuit-breaker and persistent-ingest-circuit-breaker use enum.StrEnum in Python
        for pid in ("circuit-breaker", "persistent-ingest-circuit-breaker"):
            self.assertIn(pid, BUILTIN_PATTERN_CATALOG)
            card = BUILTIN_PATTERN_CATALOG[pid]
            validated = validate_pattern_card(card, source=f"builtin:{pid}", allow_source_meta=True)
            self.assertEqual(validated["category"], "resilience")
            self.assertEqual(validated["provenance"]["license"], "Apache-2.0")
            self.assertEqual(validated["provenance"]["authorship"], CLEAN_ROOM_AUTHORSHIP_CANONICAL)
            self.assertEqual(
                validate_pattern_provenance(validated, source=f"builtin:{pid}", require_clean_room=True),
                [],
            )
            self.assertEqual(set(validated["realizations"].keys()), VALID_PATTERN_LANGUAGES)
            self.assertIn("enum.StrEnum", validated["python_idiom"])
            py_real = validated["realizations"]["python"]
            self.assertIn("enum.StrEnum", py_real["guidance"])
            self.assertIn("enum.StrEnum", py_real["stdlib_primitives"])
            self.assertNotIn("enum.Enum", py_real["stdlib_primitives"])

        picb = BUILTIN_PATTERN_CATALOG["persistent-ingest-circuit-breaker"]
        self.assertEqual(
            set(picb["structural_smells"]),
            {
                "ephemeral-breaker-in-scheduled-job",
                "premature-header-only-breaker-success",
                "cursor-advance-on-tripped-breaker",
                "shared-cross-source-breaker",
                "auth-expiry-swallowed-by-breaker",
            },
        )
        self.assertIn("persistent-ingest-circuit-breaker", BUILTIN_PATTERN_CATALOG["circuit-breaker"]["when_not_to_use"])
        self.assertIn("circuit-breaker", picb["when_not_to_use"])

        # 2. Positive --context-for triggers across ingestion, connector, harvester, watermark-store, sync, and AST/Rust signals
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_spec_repo(root)

            # Path-glob targets across Python + Rust + TypeScript + C++ + GDScript
            glob_targets = [
                ("src/ingest/pipeline.py", "python"),
                ("src/connectors/upstream_feed.py", "python"),
                ("src/harvester_job.py", "python"),
                ("src/watermark_store.py", "python"),
                ("src/incremental_sync.py", "python"),
                ("src/sync_worker.py", "python"),
                ("rust_core/connectors/rss.rs", "rust"),
                ("web/watermark_store.ts", "typescript"),
                ("cpp_core/ingest_runner.cpp", "cpp"),
                ("scenes/feed_ingest.gd", "gdscript"),
            ]
            for rel_path, expected_lang in glob_targets:
                _write(root / rel_path, "// stub\n" if not rel_path.endswith(".py") else "x = 1\n")
                ctx = query_spec_context(root, [rel_path])
                self.assertTrue(ctx["ok"], (rel_path, ctx))
                pats = {p["id"]: p for p in ctx["design_patterns"]}
                self.assertIn("persistent-ingest-circuit-breaker", pats, (rel_path, pats.keys()))
                card_out = pats["persistent-ingest-circuit-breaker"]
                self.assertEqual(list(card_out["realizations"].keys()), [expected_lang], rel_path)
                self.assertIn(f"path_glob:{rel_path}", card_out["triggered_by"])

            # Python AST trigger on generic filename (no path-glob match) combining breaker + atomic persistence
            _write(
                root / "src/feed_job.py",
                "from enum import StrEnum\n"
                "import os\n"
                "class State(StrEnum):\n"
                "    CLOSED = 'closed'\n"
                "    OPEN = 'open'\n"
                "    HALF_OPEN = 'half_open'\n"
                "def save_state(tmp_path: str, dst_path: str) -> None:\n"
                "    os.replace(tmp_path, dst_path)\n",
            )
            ctx_py_ast = query_spec_context(root, ["src/feed_job.py"])
            self.assertTrue(ctx_py_ast["ok"], ctx_py_ast)
            py_ast_pats = {p["id"]: p for p in ctx_py_ast["design_patterns"]}
            self.assertIn("persistent-ingest-circuit-breaker", py_ast_pats)
            self.assertIn(
                "python_persistent_ingest_breaker:src/feed_job.py",
                py_ast_pats["persistent-ingest-circuit-breaker"]["triggered_by"],
            )

            # Rust token trigger on generic filename combining HalfOpen + atomic rename/watermark
            _write(
                root / "rust_core/feed_job.rs",
                "pub enum State { Closed, Open, HalfOpen }\n"
                "pub fn persist(tmp: &str, dst: &str) { let _ = std::fs::rename(tmp, dst); }\n",
            )
            ctx_rs_tok = query_spec_context(root, ["rust_core/feed_job.rs"])
            self.assertTrue(ctx_rs_tok["ok"], ctx_rs_tok)
            rs_tok_pats = {p["id"]: p for p in ctx_rs_tok["design_patterns"]}
            self.assertIn("persistent-ingest-circuit-breaker", rs_tok_pats)
            self.assertIn(
                "rust_persistent_ingest_breaker:rust_core/feed_job.rs",
                rs_tok_pats["persistent-ingest-circuit-breaker"]["triggered_by"],
            )

            # Markdown rendering surfaces Python enum.StrEnum realization cleanly
            md = render_context_markdown(ctx_py_ast)
            self.assertIn("persistent-ingest-circuit-breaker", md)
            self.assertIn("enum.StrEnum", md)

    def test_negative_persistent_ingest_circuit_breaker_avoids_noisy_false_positives_136(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_spec_repo(root)

            # Unrelated pure math, async/sync utilities, metrics, and in-process RPC circuit breakers
            # MUST NOT trigger persistent-ingest-circuit-breaker.
            _write(root / "src/math_utils.py", "def add(a: int, b: int) -> int:\n    return a + b\n")
            _write(root / "src/async_helper.py", "async def ping() -> bool:\n    return True\n")
            _write(root / "src/sync_utils.py", "def normalize(items: list[str]) -> list[str]:\n    return sorted(items)\n")
            _write(
                root / "src/metrics_db.py",
                "import sqlite3\n"
                "def record_success(conn: sqlite3.Connection) -> None:\n"
                "    conn.execute('SELECT 1')\n",
            )
            _write(
                root / "src/rpc_circuit_breaker.py",
                "from enum import StrEnum\n"
                "import threading\n"
                "import time\n"
                "class BreakerState(StrEnum):\n"
                "    CLOSED = 'closed'\n"
                "    OPEN = 'open'\n"
                "    HALF_OPEN = 'half_open'\n"
                "def record_success() -> float:\n"
                "    return time.monotonic()\n"
                "def record_failure() -> threading.Lock:\n"
                "    return threading.Lock()\n",
            )
            _write(
                root / "rust_core/rpc_breaker.rs",
                "use std::time::Instant;\n"
                "pub enum BreakerState { Closed, Open { until: Instant }, HalfOpen { probes: u32 } }\n"
                "pub fn record_success() {}\n"
                "pub fn record_failure() {}\n",
            )
            _write(
                root / "rust_core/math_utils.rs",
                "// HalfOpen and std::fs::rename inside comments MUST NOT trigger\n"
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
            )

            non_trigger_paths = [
                "src/math_utils.py",
                "src/async_helper.py",
                "src/sync_utils.py",
                "src/metrics_db.py",
                "src/rpc_circuit_breaker.py",
                "rust_core/rpc_breaker.rs",
                "rust_core/math_utils.rs",
            ]
            for rel_path in non_trigger_paths:
                ctx = query_spec_context(root, [rel_path])
                self.assertTrue(ctx["ok"], (rel_path, ctx))
                pats = ctx.get("design_patterns") or ()
                pat_ids = {p["id"] for p in pats}
                self.assertNotIn(
                    "persistent-ingest-circuit-breaker",
                    pat_ids,
                    f"False positive persistent-ingest-circuit-breaker on {rel_path}: {pats}",
                )

            # Confirm in-process RPC breakers still trigger `circuit-breaker` cleanly
            rpc_py = query_spec_context(root, ["src/rpc_circuit_breaker.py"])
            self.assertIn("circuit-breaker", {p["id"] for p in (rpc_py.get("design_patterns") or ())})
            rpc_rs = query_spec_context(root, ["rust_core/rpc_breaker.rs"])
            self.assertIn("circuit-breaker", {p["id"] for p in (rpc_rs.get("design_patterns") or ())})


if __name__ == "__main__":
    unittest.main()
