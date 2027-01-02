"""Unit tests for Layer-3 anti-pattern LFT hotspots ranking, catalog enrichment, and CLI (#129)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_antipattern_hotspots import (
    build_antipattern_hotspots_report,
    compute_metric_excess_ratio,
    compute_python_module_fan_in,
    rank_and_enrich_antipattern_hotspots,
    render_antipattern_hotspots_markdown,
)
from sdid._spec_patterns import BUILTIN_PATTERN_CATALOG
from sdid._spec_yaml import SpecGuardError
from sdid.config import load_config
from sdid.spec import main as spec_main


def _write_file(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _init_hotspot_repo(root: Path, *, include_smells: bool = True) -> None:
    _write_file(
        root,
        ".agents/sdid.json",
        json.dumps(
            {
                "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                "spec": {"spec_dir": "spec"},
            },
            indent=2,
        ),
    )
    _write_file(
        root,
        "spec/architecture/system_graph.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core_engine",
                        "tier": "core",
                        "depends_on": [],
                        "module_globs": ["src/core/*.py"],
                    },
                    {
                        "id": "domain_svc",
                        "tier": "domain",
                        "depends_on": ["core_engine"],
                        "module_globs": ["src/domain/*.py"],
                    },
                    {
                        "id": "app_cli",
                        "tier": "adapter",
                        "depends_on": ["domain_svc", "core_engine"],
                        "module_globs": ["src/app/*.py"],
                    },
                ],
            },
            indent=2,
        ),
    )
    _write_file(root, "src/__init__.py", "")
    _write_file(root, "src/core/__init__.py", "")
    _write_file(root, "src/domain/__init__.py", "")
    _write_file(root, "src/app/__init__.py", "")

    if not include_smells:
        _write_file(root, "src/core/clean.py", "def add(a: int, b: int) -> int:\n    return a + b\n")
        return

    # 1. High-ROI hotspot: mixed-io-domain in core tier + high fan-in (imported by domain & app)
    _write_file(
        root,
        "src/core/engine.py",
        (
            "import subprocess\n\n"
            "def run_engine(cmd: list[str]) -> int:\n"
            "    return subprocess.run(cmd, check=False).returncode\n"
        ),
    )

    # 2. Flag-web in domain tier (6 boolean phase flags, well above threshold=4)
    _write_file(
        root,
        "src/domain/lifecycle.py",
        (
            "from src.core import engine\n\n"
            "class JobController:\n"
            "    def __init__(self) -> None:\n"
            "        self.is_ready = False\n"
            "        self.is_running = False\n"
            "        self.is_paused = False\n"
            "        self.is_closed = False\n"
            "        self.has_failed = False\n"
            "        self.is_cancelled = False\n\n"
            "    def start(self) -> int:\n"
            "        self.is_ready = True\n"
            "        self.is_running = True\n"
            "        return engine.run_engine(['true'])\n\n"
            "    def stop(self) -> None:\n"
            "        self.is_running = False\n"
            "        self.is_closed = True\n"
            "        self.is_paused = False\n\n"
            "    def abort(self) -> None:\n"
            "        self.has_failed = True\n"
            "        self.is_cancelled = True\n"
        ),
    )

    # 3. Raw-dict-soup (intra-module) + discriminant-switch in adapter tier (fan-in=0)
    _write_file(
        root,
        "src/app/runner.py",
        (
            "from ..core.engine import run_engine\n"
            "from src.domain.lifecycle import JobController\n\n"
            "def format_payload(payload: dict) -> str:\n"
            "    return f\"{payload['a']}-{payload['b']}-{payload['c']}-{payload['d']}-{payload['e']}\"\n\n"
            "def validate_payload(payload: dict) -> bool:\n"
            "    return bool(payload['a'] and payload['b'] and payload['c'] and payload['d'] and payload['e'])\n\n"
            "def encode_mode(kind: str) -> int:\n"
            "    if kind == 'alpha':\n"
            "        return 1\n"
            "    elif kind == 'beta':\n"
            "        return 2\n"
            "    elif kind == 'gamma':\n"
            "        return 3\n"
            "    return 0\n\n"
            "def describe_mode(kind: str) -> str:\n"
            "    if kind == 'alpha':\n"
            "        return 'A'\n"
            "    elif kind == 'beta':\n"
            "        return 'B'\n"
            "    elif kind == 'gamma':\n"
            "        return 'G'\n"
            "    return 'U'\n\n"
            "def launch() -> int:\n"
            "    ctrl = JobController()\n"
            "    return ctrl.start() + run_engine(['echo'])\n"
        ),
    )

    # 4. Temporal-coupling in domain tier (imported by nothing)
    _write_file(
        root,
        "src/domain/session.py",
        (
            "class SessionHandle:\n"
            "    def __init__(self) -> None:\n"
            "        self.conn = None\n"
            "        self.token = None\n\n"
            "    def connect(self, conn: object, token: str) -> None:\n"
            "        self.conn = conn\n"
            "        self.token = token\n\n"
            "    def send(self, msg: str) -> str:\n"
            "        assert self.conn is not None\n"
            "        if self.token is None:\n"
            "            raise RuntimeError('missing token')\n"
            "        return msg\n\n"
            "    def close(self) -> None:\n"
            "        if self.conn is None:\n"
            "            raise RuntimeError('not connected')\n"
            "        assert self.token is not None\n"
        ),
    )


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = spec_main(argv)
    return rc, buf.getvalue()


class TestLftAntipatternHotspots(unittest.TestCase):
    def test_ranked_hotspots_roi_fan_in_and_two_tier_catalog_enrichment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_hotspot_repo(root, include_smells=True)
            cfg = load_config(root)

            fan_in = compute_python_module_fan_in(root, cfg)
            self.assertEqual(
                fan_in["src/core/engine.py"],
                ["src/app/runner.py", "src/domain/lifecycle.py"],
            )
            self.assertEqual(fan_in["src/domain/lifecycle.py"], ["src/app/runner.py"])
            self.assertEqual(fan_in["src/app/runner.py"], [])

            report = build_antipattern_hotspots_report(root, cfg)
            self.assertTrue(report["ok"])
            self.assertEqual(report["schema_version"], "1.0")
            self.assertEqual(report["mode"], "looking_for_trouble_hotspots")
            self.assertEqual(report["parse_errors"], [])
            self.assertEqual(report["catalog_errors"], [])
            self.assertEqual(report["total_findings"], 5)
            self.assertEqual(report["returned_count"], 5)
            self.assertFalse(report["truncated"])
            self.assertEqual(report["omitted_count"], 0)

            hotspots = report["hotspots"]
            self.assertEqual([h["rank"] for h in hotspots], [1, 2, 3, 4, 5])
            scores = [h["roi_score"] for h in hotspots]
            self.assertEqual(scores, sorted(scores, reverse=True))

            # mixed-io-domain in core tier with fan_in=2 and 2 graph dependents must rank #1
            top1 = hotspots[0]
            self.assertEqual(top1["smell_id"], "mixed-io-domain")
            self.assertEqual(top1["file"], "src/core/engine.py")
            self.assertEqual(top1["severity"], "high")
            self.assertEqual(top1["priority_bucket"], "P1")
            self.assertEqual(top1["fan_in"], 2)
            self.assertEqual(top1["spec_node_id"], "core_engine")
            self.assertEqual(top1["spec_node_tier"], "core")
            self.assertEqual(top1["graph_dependent_nodes"], ["app_cli", "domain_svc"])

            # Verify every hotspot is enriched with full Tier A Intent + target-language Tier B realization
            for item in hotspots:
                tier_a = item["tier_a_intent"]
                self.assertEqual(tier_a["id"], item["recommended_pattern_id"])
                self.assertTrue(tier_a["title"])
                self.assertTrue(tier_a["problem_force"])
                self.assertTrue(tier_a["invariant_contract"])
                self.assertTrue(tier_a["when_not_to_use"])

                tier_b = item["tier_b_realization"]
                self.assertEqual(tier_b["language"], "python")
                self.assertIn(
                    tier_b["status"],
                    {"native_feature", "stdlib", "idiom", "pattern_needed", "anti_pattern"},
                )
                self.assertTrue(tier_b["stdlib_first_verdict"])
                self.assertTrue(tier_b["guidance"])
                self.assertIsInstance(tier_b["stdlib_primitives"], list)
                self.assertGreater(len(tier_b["stdlib_primitives"]), 0)
                self.assertIsInstance(tier_b["linter_rules"], list)
                self.assertGreater(len(tier_b["linter_rules"]), 0)

            # Verify ranking determinism under reversed finding input order
            raw_findings = [
                {
                    "smell_id": h["smell_id"],
                    "recommended_pattern_id": h["recommended_pattern_id"],
                    "file": h["file"],
                    "line": h["line"],
                    "end_line": h["end_line"],
                    "symbol": h["symbol"],
                    "metric": h["metric"],
                    "summary": h["summary"],
                    "message": h["message"],
                }
                for h in hotspots
            ]
            r1 = rank_and_enrich_antipattern_hotspots(
                raw_findings,
                catalog=BUILTIN_PATTERN_CATALOG,
                fan_in_by_file=fan_in,
            )
            r2 = rank_and_enrich_antipattern_hotspots(
                list(reversed(raw_findings)),
                catalog=BUILTIN_PATTERN_CATALOG,
                fan_in_by_file=fan_in,
            )
            self.assertEqual(r1, r2)

            # Verify repo-local pattern card override propagates into Tier-A/Tier-B enrichment
            _write_file(
                root,
                "spec/patterns/state-machine.md",
                (
                    "---\n"
                    "id: state-machine\n"
                    "title: \"Custom Repo FSM Card\"\n"
                    "category: behavioral\n"
                    "pattern: \"Use repo transition table.\"\n"
                    "anti_pattern: \"Ad-hoc booleans.\"\n"
                    "problem_force: \"Custom repo lifecycle drift force.\"\n"
                    "invariant_contract: \"Every transition validated via repo FSM.\"\n"
                    "when_not_to_use: \"Single toggle flag.\"\n"
                    "realizations:\n"
                    "  python:\n"
                    "    status: stdlib\n"
                    "    guidance: \"Use enum.StrEnum + MappingProxyType.\"\n"
                    "    stdlib_primitives: [enum.StrEnum, types.MappingProxyType]\n"
                    "    linter_rules: [PLR0912]\n"
                    "---\n\n"
                    "Repo override body.\n"
                ),
            )
            overridden = build_antipattern_hotspots_report(root, cfg)
            self.assertTrue(overridden["ok"])
            flag_web_item = next(h for h in overridden["hotspots"] if h["smell_id"] == "flag-web")
            self.assertEqual(flag_web_item["tier_a_intent"]["title"], "Custom Repo FSM Card")
            self.assertEqual(flag_web_item["tier_a_intent"]["problem_force"], "Custom repo lifecycle drift force.")
            self.assertEqual(flag_web_item["tier_b_realization"]["status"], "stdlib")
            self.assertIn("enum.StrEnum", flag_web_item["tier_b_realization"]["stdlib_primitives"])

    def test_markdown_rendering_determinism_top_truncation_and_empty_hotspots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_hotspot_repo(root, include_smells=True)
            cfg = load_config(root)

            full_report = build_antipattern_hotspots_report(root, cfg)
            top2_report = build_antipattern_hotspots_report(root, cfg, top=2)
            self.assertEqual(top2_report["total_findings"], full_report["total_findings"])
            self.assertEqual(top2_report["returned_count"], 2)
            self.assertTrue(top2_report["truncated"])
            self.assertEqual(top2_report["omitted_count"], full_report["total_findings"] - 2)
            self.assertEqual(top2_report["counts_by_smell"], full_report["counts_by_smell"])
            self.assertEqual(top2_report["counts_by_severity"], full_report["counts_by_severity"])
            self.assertEqual(top2_report["hotspots"], full_report["hotspots"][:2])

            md_full = render_antipattern_hotspots_markdown(full_report)
            md_top2 = render_antipattern_hotspots_markdown(top2_report)
            self.assertEqual(md_top2, render_antipattern_hotspots_markdown(top2_report))
            self.assertLess(len(md_top2), len(md_full))
            self.assertIn("## Layer-3 Anti-Pattern Hotspots (LFT Triage)", md_top2)
            self.assertIn("showing top `2` of `5` (`truncated=true`)", md_top2)
            self.assertIn("### #1 [P1/HIGH | ROI", md_top2)
            self.assertIn("*Force:*", md_top2)
            self.assertIn("*Contract:*", md_top2)
            self.assertIn("*When NOT to use:*", md_top2)
            self.assertIn("Tier B (`python` | status=", md_top2)
            self.assertIn("*Stdlib primitives:*", md_top2)
            self.assertIn("*Linter rules:*", md_top2)
            self.assertNotIn("### #3 ", md_top2)

        # Empty-hotspot behavior
        with tempfile.TemporaryDirectory() as tmp_clean:
            clean_root = Path(tmp_clean)
            _init_hotspot_repo(clean_root, include_smells=False)
            clean_cfg = load_config(clean_root)
            empty_report = build_antipattern_hotspots_report(clean_root, clean_cfg)
            self.assertTrue(empty_report["ok"])
            self.assertEqual(empty_report["total_findings"], 0)
            self.assertEqual(empty_report["returned_count"], 0)
            self.assertFalse(empty_report["truncated"])
            self.assertEqual(empty_report["hotspots"], [])
            empty_md = render_antipattern_hotspots_markdown(empty_report)
            self.assertIn("no Layer-3 structural anti-pattern hotspots detected", empty_md)
            self.assertNotIn("### #1", empty_md)

        # Polyglot language filtering (Rust .rs finding surfaces Rust Tier-B realization)
        rust_ranked = rank_and_enrich_antipattern_hotspots(
            [
                {
                    "smell_id": "flag-web",
                    "recommended_pattern_id": "state-machine",
                    "file": "crates/core/src/fsm.rs",
                    "line": 12,
                    "end_line": 40,
                    "symbol": "Controller",
                    "metric": {"flag_count": 5, "mutated_flag_count": 3, "threshold": 4},
                    "summary": "Rust struct with scattered phase booleans.",
                    "message": "[Antipattern:flag-web] crates/core/src/fsm.rs:12",
                }
            ],
            catalog=BUILTIN_PATTERN_CATALOG,
            fan_in_by_file={"crates/core/src/fsm.rs": ["crates/app/src/main.rs"]},
        )
        rust_item = rust_ranked["hotspots"][0]
        self.assertEqual(rust_item["language"], "rust")
        self.assertEqual(rust_item["tier_b_realization"]["language"], "rust")
        self.assertEqual(rust_item["tier_b_realization"]["status"], "native_feature")
        self.assertIn("enum", rust_item["tier_b_realization"]["stdlib_primitives"])
        self.assertGreater(compute_metric_excess_ratio(rust_item), 0.0)

    def test_cli_antipattern_hotspots_json_markdown_top_and_audit_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_hotspot_repo(root, include_smells=True)

            # 1. Default --antipattern-hotspots prints concise Markdown and exits 0
            rc_md, out_md = _run_cli(["--repo-root", str(root), "--antipattern-hotspots"])
            self.assertEqual(rc_md, 0)
            self.assertIn("## Layer-3 Anti-Pattern Hotspots (LFT Triage)", out_md)
            self.assertIn("### #1 [P1/HIGH", out_md)

            # 2. --antipattern-hotspots --format markdown --top 1
            rc_t1, out_t1 = _run_cli(
                ["--repo-root", str(root), "--antipattern-hotspots", "--format", "markdown", "--top", "1"]
            )
            self.assertEqual(rc_t1, 0)
            self.assertIn("### #1 ", out_t1)
            self.assertNotIn("### #2 ", out_t1)

            # 3. --antipattern-hotspots --format md --top 2
            rc_md2, out_md2 = _run_cli(
                ["--repo-root", str(root), "--antipattern-hotspots", "--format", "md", "--top", "2"]
            )
            self.assertEqual(rc_md2, 0)
            self.assertIn("### #2 ", out_md2)
            self.assertNotIn("### #3 ", out_md2)

            # 4. --antipattern-hotspots --format json --top 2 emits pure JSON directly
            rc_fj, out_fj = _run_cli(
                ["--repo-root", str(root), "--antipattern-hotspots", "--format", "json", "--top", "2"]
            )
            self.assertEqual(rc_fj, 0)
            payload_fj = json.loads(out_fj)
            self.assertTrue(payload_fj["ok"])
            self.assertEqual(payload_fj["mode"], "looking_for_trouble_hotspots")
            self.assertEqual(payload_fj["returned_count"], 2)
            self.assertTrue(payload_fj["truncated"])
            self.assertEqual(len(payload_fj["hotspots"]), 2)

            # 5. --antipattern-hotspots --json --top 2 wraps under standard --json envelope
            rc_j, out_j = _run_cli(
                ["--repo-root", str(root), "--antipattern-hotspots", "--json", "--top", "2"]
            )
            self.assertEqual(rc_j, 0)
            env_j = json.loads(out_j)
            self.assertTrue(env_j["ok"])
            self.assertIn("antipattern_hotspots", env_j)
            self.assertNotIn("antipatterns", env_j)
            self.assertEqual(env_j["antipattern_hotspots"]["returned_count"], 2)

            # 6. Plain --audit-antipatterns --json preserves #128 schema without extra keys
            rc_128, out_128 = _run_cli(["--repo-root", str(root), "--audit-antipatterns", "--json"])
            self.assertEqual(rc_128, 0)
            env_128 = json.loads(out_128)
            self.assertIn("antipatterns", env_128)
            self.assertNotIn("antipattern_hotspots", env_128)

            # 7. Write ratchet, then run --audit-antipatterns --format json --top 1 (checks ratchet + emits hotspots)
            rc_w, _ = _run_cli(
                ["--repo-root", str(root), "--audit-antipatterns", "--write-antipattern-ratchet"]
            )
            self.assertEqual(rc_w, 0)
            rc_aj, out_aj = _run_cli(
                ["--repo-root", str(root), "--audit-antipatterns", "--format", "json", "--top", "1"]
            )
            self.assertEqual(rc_aj, 0)
            payload_aj = json.loads(out_aj)
            self.assertTrue(payload_aj["ok"])
            self.assertTrue(payload_aj["ratchet_checked"])
            self.assertEqual(payload_aj["returned_count"], 1)

            # 8. Combined --audit-antipatterns --antipattern-hotspots --json emits both keys
            rc_both, out_both = _run_cli(
                ["--repo-root", str(root), "--audit-antipatterns", "--antipattern-hotspots", "--json", "--top", "2"]
            )
            self.assertEqual(rc_both, 0)
            env_both = json.loads(out_both)
            self.assertTrue(env_both["ok"])
            self.assertIn("antipatterns", env_both)
            self.assertIn("antipattern_hotspots", env_both)
            self.assertEqual(env_both["antipattern_hotspots"]["returned_count"], 2)

            # 9. Introducing a new smell causes --audit-antipatterns --format markdown to fail closed on ratchet
            _write_file(
                root,
                "src/core/engine.py",
                (
                    "import subprocess\n"
                    "import sqlite3\n\n"
                    "def run_engine(cmd: list[str]) -> int:\n"
                    "    sqlite3.connect(':memory:')\n"
                    "    return subprocess.run(cmd, check=False).returncode\n"
                ),
            )
            rc_reg, out_reg = _run_cli(
                ["--repo-root", str(root), "--audit-antipatterns", "--format", "markdown", "--top", "2"]
            )
            self.assertEqual(rc_reg, 1)
            self.assertIn("AntipatternRatchetRegression", out_reg)

    def test_negative_invalid_top_format_catalog_symlink_and_parse_errors_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_hotspot_repo(root, include_smells=True)
            cfg = load_config(root)

            # API top validation
            for bad_top in (0, -3, True, False):
                with self.assertRaises(ValueError):
                    build_antipattern_hotspots_report(root, cfg, top=bad_top)  # type: ignore[arg-type]

            # Unknown recommended_pattern_id in ranking fails closed
            with self.assertRaises(SpecGuardError):
                rank_and_enrich_antipattern_hotspots(
                    [
                        {
                            "smell_id": "flag-web",
                            "recommended_pattern_id": "nonexistent-card",
                            "file": "src/a.py",
                            "line": 1,
                            "end_line": 2,
                            "symbol": "Foo",
                            "metric": {},
                            "summary": "x",
                            "message": "x",
                        }
                    ],
                    catalog=BUILTIN_PATTERN_CATALOG,
                    fan_in_by_file={},
                )

            # CLI flag validation errors (all exit 2 via argparse, captured cleanly on stderr)
            bad_cli_cases = [
                (["--repo-root", str(root), "--antipattern-hotspots", "--top", "0"], "--top must be a positive integer"),
                (["--repo-root", str(root), "--antipattern-hotspots", "--top", "-2"], "--top must be a positive integer"),
                (["--repo-root", str(root), "--check", "--top", "3"], "--top requires"),
                (["--repo-root", str(root), "--antipattern-hotspots", "--format", "markdown", "--json"], "cannot be combined with --json"),
                (["--repo-root", str(root), "--antipattern-hotspots", "--format", "md", "--json"], "cannot be combined with --json"),
                (["--repo-root", str(root), "--check", "--format", "json"], "--format requires"),
                (["--repo-root", str(root), "--export-assurance-brief", "--format", "markdown"], "not 'markdown'"),
                (["--repo-root", str(root), "--export-assurance-brief", "--antipattern-hotspots", "--format", "markdown"], "not 'markdown'"),
                (["--repo-root", str(root), "--check", "--antipattern-hotspots", "--format", "json"], "cannot be combined with other CLI actions"),
                (["--repo-root", str(root), "--antipattern-hotspots", "--antipattern-ratchet", "r.json"], "--antipattern-ratchet requires"),
            ]
            for argv, expected_err in bad_cli_cases:
                out_buf = io.StringIO()
                err_buf = io.StringIO()
                with self.assertRaises(SystemExit) as ctx:
                    with redirect_stdout(out_buf), redirect_stderr(err_buf):
                        spec_main(argv)
                self.assertEqual(ctx.exception.code, 2, f"Expected exit 2 for argv={argv}")
                self.assertIn(expected_err, err_buf.getvalue(), f"Missing {expected_err!r} for argv={argv}")

            # Early mutually-exclusive ratchet error populates BOTH json keys when --antipattern-hotspots is also set
            rc_mut, out_mut = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--audit-antipatterns",
                    "--antipattern-hotspots",
                    "--write-antipattern-ratchet",
                    "--check-antipattern-ratchet",
                    "--json",
                ]
            )
            self.assertEqual(rc_mut, 1)
            mut_env = json.loads(out_mut)
            self.assertFalse(mut_env["ok"])
            self.assertFalse(mut_env["antipatterns"]["ok"])
            self.assertFalse(mut_env["antipattern_hotspots"]["ok"])

            # Invalid repo pattern card fails closed
            _write_file(
                root,
                "spec/patterns/broken.md",
                "---\nid: broken-card\ntitle: Broken\n---\nMissing required pattern/anti_pattern.\n",
            )
            rc_cat, out_cat = _run_cli(
                ["--repo-root", str(root), "--antipattern-hotspots", "--format", "json"]
            )
            self.assertEqual(rc_cat, 1)
            cat_payload = json.loads(out_cat)
            self.assertFalse(cat_payload["ok"])
            self.assertGreater(len(cat_payload["catalog_errors"]), 0)
            (root / "spec/patterns/broken.md").unlink()

            # SyntaxError source file fails closed
            _write_file(root, "src/core/broken_syntax.py", "def bad(:\n    pass\n")
            rc_syn, out_syn = _run_cli(
                ["--repo-root", str(root), "--antipattern-hotspots", "--format", "json"]
            )
            self.assertEqual(rc_syn, 1)
            syn_payload = json.loads(out_syn)
            self.assertFalse(syn_payload["ok"])
            self.assertGreater(len(syn_payload["parse_errors"]), 0)
            (root / "src/core/broken_syntax.py").unlink()

            # Symlinked system_graph.json fails closed
            graph_file = root / "spec/architecture/system_graph.json"
            real_target = root / "spec/architecture/real_graph.json"
            graph_file.rename(real_target)
            graph_file.symlink_to(real_target)
            rc_sym, out_sym = _run_cli(
                ["--repo-root", str(root), "--antipattern-hotspots", "--format", "json"]
            )
            self.assertEqual(rc_sym, 1)
            sym_payload = json.loads(out_sym)
            self.assertFalse(sym_payload["ok"])
            self.assertTrue(any("symlink" in e.lower() for e in sym_payload["errors"]))

    def test_cold_audit_hardening_fan_in_graph_schema_cli_and_edge_cases(self) -> None:
        # 1. Symlinked parent spec/architecture directory pointing outside repo fails closed
        with tempfile.TemporaryDirectory() as tmp_repo, tempfile.TemporaryDirectory() as tmp_ext:
            root = Path(tmp_repo)
            ext = Path(tmp_ext)
            _write_file(
                ext,
                "system_graph.json",
                json.dumps({"schema_version": "1.0", "nodes": [{"id": "ext_node", "tier": "core", "module_globs": ["src/*.py"]}]}),
            )
            _write_file(root, ".agents/sdid.json", json.dumps({"rule0": {"scan_dirs": ["src"]}, "spec": {"spec_dir": "spec"}}))
            _write_file(root, "src/a.py", "x = 1\n")
            (root / "spec").mkdir(parents=True, exist_ok=True)
            (root / "spec/architecture").symlink_to(ext)
            cfg = load_config(root)
            with self.assertRaises(SpecGuardError):
                build_antipattern_hotspots_report(root, cfg)

        # 2. Malformed system_graph.json node fields fail closed (no string-char explosion or raw TypeError)
        for bad_nodes in (
            ["not-an-object"],
            [{"id": "", "tier": "core"}],
            [{"id": "n1", "tier": 42}],
            [{"id": "n1", "module_globs": "src/*.py"}],
            [{"id": "n1", "depends_on": "other_node"}],
            [{"id": "n1", "depends_on": 123}],
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _write_file(root, ".agents/sdid.json", json.dumps({"rule0": {"scan_dirs": ["src"]}, "spec": {"spec_dir": "spec"}}))
                _write_file(root, "src/a.py", "x = 1\n")
                _write_file(root, "spec/architecture/system_graph.json", json.dumps({"schema_version": "1.0", "nodes": bad_nodes}))
                cfg = load_config(root)
                with self.assertRaises(SpecGuardError, msg=f"Expected SpecGuardError for nodes={bad_nodes!r}"):
                    build_antipattern_hotspots_report(root, cfg)

        # 3. PEP 517 src/ layout (no src/__init__.py, scan_dirs=['.']), relative imports, wildcard imports,
        #    unscanned submodule non-inflation of __init__.py, and beyond-top-level relative import rejection
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(root, ".agents/sdid.json", json.dumps({"rule0": {"scan_dirs": ["."], "strict_src_dirs": []}}))
            _write_file(root, "top_mod.py", "VALUE = 1\n")
            _write_file(root, "src/mypkg/__init__.py", "SHARED = 1\n")
            _write_file(root, "src/mypkg/core.py", "def f() -> int:\n    return 1\n")
            _write_file(root, "src/mypkg/helper.py", "from . import core\nfrom .core import *\n")
            _write_file(
                root,
                "src/mypkg/consumer.py",
                (
                    "from mypkg.core import f\n"
                    "from mypkg.test_only_helper import something\n"
                    "import mypkg._native_ext\n"
                    "from .. import top_mod\n"
                ),
            )
            cfg = load_config(root)
            fan_in = compute_python_module_fan_in(root, cfg)
            self.assertEqual(
                fan_in["src/mypkg/core.py"],
                ["src/mypkg/consumer.py", "src/mypkg/helper.py"],
            )
            # consumer importing unscanned test_only_helper / _native_ext must NOT falsely credit mypkg/__init__.py
            self.assertEqual(fan_in["src/mypkg/__init__.py"], [])
            # illegal beyond-top-level `from .. import top_mod` must NOT match top_mod.py
            self.assertEqual(fan_in["top_mod.py"], [])

        # 4. Cross-module raw-dict-soup excludes own nodes from graph_dependent_nodes,
        #    string/bool/NaN/Inf metric fields stay safe, and Markdown error header is honest
        res = rank_and_enrich_antipattern_hotspots(
            [
                {
                    "smell_id": "raw-dict-soup",
                    "recommended_pattern_id": "snapshot-dto",
                    "file": "src/a.py",
                    "line": True,  # bool coerced safely to 1
                    "end_line": -5,
                    "symbol": "parse_a",
                    "metric": {
                        "shared_key_count": float("nan"),
                        "function_count": float("inf"),
                        "cross_module": True,
                        "files": ["src/a.py", "src/b.py"],
                    },
                    "summary": "Cross-module dict soup.",
                    "message": "Cross-module dict soup.",
                },
                {
                    "smell_id": "raw-dict-soup",
                    "recommended_pattern_id": "snapshot-dto",
                    "file": "src/c.py",
                    "line": 10,
                    "end_line": 12,
                    "symbol": "parse_c",
                    "metric": {
                        "shared_key_count": 5,
                        "function_count": 2,
                        "cross_module": "false",  # truthy string must NOT trigger cross_module
                        "files": "src/c.py",  # bare string must NOT explode into characters
                    },
                    "summary": "Intra-module dict soup.",
                    "message": "Intra-module dict soup.",
                },
            ],
            catalog=BUILTIN_PATTERN_CATALOG,
            fan_in_by_file={"src/a.py": ["src/b.py", "src/ext.py"], "src/b.py": [], "src/c.py": []},
            graph_nodes=[
                {"id": "node_a", "tier": "core", "module_globs": ["src/a.py"]},
                {"id": "node_b", "tier": "domain", "module_globs": ["src/b.py"]},
                {"id": "node_ext", "tier": "adapter", "module_globs": ["src/ext.py"]},
            ],
            dependents_by_node={"node_a": ["node_b", "node_ext"], "node_b": ["node_ext"]},
        )
        cross_item = next(h for h in res["hotspots"] if h["file"] == "src/a.py")
        self.assertEqual(cross_item["line"], 1)
        self.assertEqual(cross_item["end_line"], 1)
        self.assertEqual(cross_item["importers"], ["src/ext.py"])
        # node_b is part of the cross-module cluster itself so must be excluded from external dependents
        self.assertEqual(cross_item["graph_dependent_nodes"], ["node_ext"])

        str_item = next(h for h in res["hotspots"] if h["file"] == "src/c.py")
        self.assertEqual(str_item["score_breakdown"]["base_severity"], 18.0)

        err_md = render_antipattern_hotspots_markdown(
            {"ok": False, "total_findings": 0, "returned_count": 0, "hotspots": [], "errors": ["[SpecError] boom"]}
        )
        self.assertIn("analysis incomplete due to error(s) below", err_md)
        self.assertNotIn("no Layer-3 structural anti-pattern hotspots detected", err_md)


if __name__ == "__main__":
    unittest.main()
