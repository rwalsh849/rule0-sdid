"""Tests for Layer-3 structural anti-pattern detectors and monotonic ratchet (#128)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from sdid._spec_antipatterns import (
    ANTIPATTERN_SMELL_IDS,
    DEFAULT_ANTIPATTERN_RATCHET_RELPATH,
    SMELL_RECOMMENDED_PATTERNS,
    AntipatternThresholds,
    audit_antipatterns,
    build_antipattern_report,
    check_antipattern_ratchet,
)
from sdid._spec_patterns import BUILTIN_PATTERN_CATALOG
from sdid.config import load_config
from sdid.spec import main as spec_main


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_json(path: Path, payload: object) -> None:
    _write(path, json.dumps(payload, indent=2) + "\n")


def _run_spec_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = spec_main(argv)
    return rc, buf.getvalue()


def _scaffold_repo(
    root: Path,
    *,
    nodes: list[dict] | None = None,
    canonical_bases: list[dict] | None = None,
) -> None:
    _write_json(
        root / ".agents/sdid.json",
        {
            "schema_version": "1.0",
            "repo_name": "demo_antipatterns",
            "rule0": {
                "scan_dirs": ["src"],
                "strict_src_dirs": ["src"],
            },
            "spec": {
                "spec_dir": "spec",
            },
        },
    )
    graph: dict = {
        "schema_version": "1.0",
        "nodes": nodes
        if nodes is not None
        else [
            {
                "id": "domain_core",
                "name": "Pure Domain Core",
                "tier": "core",
                "purpose": "Pure business rules with zero direct I/O.",
                "depends_on": [],
                "forbidden_deps": [],
                "capabilities": ["CAP-001"],
                "module_globs": ["src/core/**/*.py"],
            },
            {
                "id": "domain_logic",
                "name": "Domain Logic",
                "tier": "domain",
                "purpose": "Pure domain workflows.",
                "depends_on": ["domain_core"],
                "forbidden_deps": [],
                "capabilities": ["CAP-001"],
                "module_globs": ["src/domain/**/*.py"],
            },
            {
                "id": "io_boundary_domain",
                "name": "Domain With Declared IO Archetype",
                "tier": "domain",
                "purpose": "Domain node declaring multi-backend port boundary.",
                "depends_on": [],
                "forbidden_deps": [],
                "capabilities": ["CAP-001"],
                "module_globs": ["src/ports/**/*.py"],
                "pattern_archetypes": ["multi-backend"],
            },
            {
                "id": "infra_adapter",
                "name": "Infrastructure Adapter",
                "tier": "adapter",
                "purpose": "Concrete network and database adapters.",
                "depends_on": ["domain_core"],
                "forbidden_deps": [],
                "capabilities": ["CAP-001"],
                "module_globs": ["src/adapters/**/*.py"],
            },
        ],
    }
    if canonical_bases is not None:
        graph["canonical_bases"] = canonical_bases
    _write_json(root / "spec/architecture/system_graph.json", graph)
    _write_json(
        root / "spec/schemas/sample.schema.json",
        {"title": "Sample", "type": "object", "properties": {"id": {"type": "string"}}},
    )
    _write(
        root / "spec/capabilities/CAP-001.md",
        "---\n"
        "id: CAP-001\n"
        "title: Core Capability\n"
        "status: active\n"
        "owner_node: domain_core\n"
        "tier: core\n"
        "schemas: [spec/schemas/sample.schema.json]\n"
        "decisions: []\n"
        "contracts: []\n"
        "source_issues: [1]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nCore.\n\n"
        "## Fail-Closed Invariants\nFail closed.\n\n"
        "## Abstract Operator Affordances\nCLI.\n",
    )


class TestLayer3AntipatternDetectors(unittest.TestCase):
    def test_all_smells_map_to_canonical_builtin_catalog_intent_cards(self) -> None:
        self.assertEqual(
            set(ANTIPATTERN_SMELL_IDS),
            {
                "flag-web",
                "raw-dict-soup",
                "discriminant-switch",
                "mixed-io-domain",
                "temporal-coupling",
            },
        )
        for smell_id, pattern_id in SMELL_RECOMMENDED_PATTERNS.items():
            self.assertIn(pattern_id, BUILTIN_PATTERN_CATALOG, f"{smell_id} -> {pattern_id}")
            card = BUILTIN_PATTERN_CATALOG[pattern_id]
            self.assertEqual(card["id"], pattern_id)
            self.assertIn("realizations", card)

    def test_detector_flag_web_positive_and_clean_negatives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root)
            _write(
                root / "src/domain/worker.py",
                "from dataclasses import dataclass\n\n"
                "class LeakyWorker:\n"
                "    def __init__(self) -> None:\n"
                "        self.is_ready = False\n"
                "        self.was_started = False\n"
                "        self.retry_pending = False\n"
                "        self.has_failed = False\n\n"
                "    def start(self) -> None:\n"
                "        if not self.was_started:\n"
                "            self.was_started = True\n"
                "            self.is_ready = True\n\n"
                "    def fail(self) -> None:\n"
                "        self.has_failed = True\n"
                "        self.retry_pending = True\n\n"
                "@dataclass(frozen=True)\n"
                "class CleanFrozenFlags:\n"
                "    is_ready: bool = False\n"
                "    was_started: bool = False\n"
                "    retry_pending: bool = False\n"
                "    has_failed: bool = False\n\n"
                "class InitOnlyConfig:\n"
                "    def __init__(self, a: bool, b: bool, c: bool, d: bool) -> None:\n"
                "        self.is_ready = bool(a)\n"
                "        self.was_started = bool(b)\n"
                "        self.retry_pending = bool(c)\n"
                "        self.has_failed = bool(d)\n\n"
                "class SmallThreeFlags:\n"
                "    def __init__(self) -> None:\n"
                "        self.is_ready = False\n"
                "        self.was_started = False\n"
                "        self.has_failed = False\n\n"
                "    def run(self) -> None:\n"
                "        self.was_started = True\n"
                "        self.is_ready = True\n\n"
                "class ExemptWorker:  # rule0-ok: legacy state transition table migration pending\n"
                "    def __init__(self) -> None:\n"
                "        self._is_ready, self._was_started = False, False\n"
                "        self._retry_pending, self._has_failed = False, False\n\n"
                "    def step(self) -> None:\n"
                "        self._is_ready, self._was_started = True, True\n",
            )

            cfg = load_config(root)
            findings = audit_antipatterns(root, cfg)
            flag_hits = [f for f in findings if f["smell_id"] == "flag-web"]
            self.assertEqual(len(flag_hits), 1, flag_hits)
            hit = flag_hits[0]
            self.assertEqual(hit["recommended_pattern_id"], "state-machine")
            self.assertEqual(hit["symbol"], "LeakyWorker")
            self.assertEqual(hit["file"], "src/domain/worker.py")
            self.assertEqual(hit["metric"]["flag_count"], 4)
            self.assertEqual(hit["metric"]["mutated_flag_count"], 4)
            self.assertEqual(hit["metric"]["mutating_methods"], ["fail", "start"])

            # Lower threshold to 3 -> SmallThreeFlags is now also caught
            tight = AntipatternThresholds(flag_web_min_attrs=3)
            tight_hits = [f for f in audit_antipatterns(root, cfg, thresholds=tight) if f["smell_id"] == "flag-web"]
            self.assertEqual({h["symbol"] for h in tight_hits}, {"LeakyWorker", "SmallThreeFlags"})

    def test_detector_raw_dict_soup_intra_and_cross_module_and_negatives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root)
            # Positive intra-module raw-dict soup
            _write(
                root / "src/domain/orders.py",
                "from typing import Any, Mapping\n\n"
                "def normalize_order(payload: dict[str, Any]) -> dict[str, Any]:\n"
                "    return {\n"
                "        'order_id': payload['order_id'],\n"
                "        'customer_id': payload['customer_id'],\n"
                "        'sku': payload.get('sku', ''),\n"
                "        'qty': payload['qty'],\n"
                "        'currency': payload['currency'],\n"
                "    }\n\n"
                "def format_order(payload: Mapping[str, Any]) -> str:\n"
                "    if 'currency' not in payload:\n"
                "        return ''\n"
                "    return f\"{payload['order_id']}:{payload['customer_id']}:{payload['sku']}:{payload.get('qty')}\"\n",
            )
            # Positive cross-module boundary raw-dict soup (producer -> consumer)
            _write(
                root / "src/domain/producer.py",
                "from typing import Any\n\n"
                "def build_invoice() -> dict[str, Any]:\n"
                "    return {\n"
                "        'inv_id': '1',\n"
                "        'buyer': 'acme',\n"
                "        'subtotal': 10,\n"
                "        'tax': 1,\n"
                "        'total': 11,\n"
                "    }\n",
            )
            _write(
                root / "src/domain/consumer.py",
                "from typing import Any\n\n"
                "def render_invoice(inv: dict[str, Any]) -> str:\n"
                "    return f\"{inv['inv_id']}:{inv['buyer']}:{inv['subtotal']}:{inv['tax']}:{inv.get('total')}\"\n",
            )
            # Clean negatives: typed dataclass, small <5 keys, disjoint keys, single fn, exempted fn
            _write(
                root / "src/domain/clean_dto.py",
                "from dataclasses import dataclass\n"
                "from typing import Any, TypedDict\n\n"
                "@dataclass(frozen=True)\n"
                "class OrderDto:\n"
                "    order_id: str\n"
                "    qty: int\n\n"
                "class StrictRow(TypedDict):\n"
                "    a: str\n"
                "    b: str\n"
                "    c: str\n"
                "    d: str\n"
                "    e: str\n\n"
                "def read_typed(row: StrictRow) -> str:\n"
                "    return row['a'] + row['b'] + row['c'] + row['d'] + row['e']\n\n"
                "def small_a(d: dict[str, Any]) -> str:\n"
                "    return f\"{d['k1']}{d['k2']}{d['k3']}{d['k4']}\"\n\n"
                "def small_b(d: dict[str, Any]) -> str:\n"
                "    return f\"{d['k1']}{d['k2']}{d['k3']}{d['k4']}\"\n\n"
                "def disjoint_a(d: dict[str, Any]) -> str:\n"
                "    return f\"{d['p1']}{d['p2']}{d['p3']}{d['p4']}{d['p5']}\"\n\n"
                "def disjoint_b(d: dict[str, Any]) -> str:\n"
                "    return f\"{d['q1']}{d['q2']}{d['q3']}{d['q4']}{d['q5']}\"\n\n"
                "def exempt_a(d: dict[str, Any]) -> str:  # rule0-ok: wire compatibility bridge\n"
                "    return f\"{d['e1']}{d['e2']}{d['e3']}{d['e4']}{d['e5']}\"\n\n"
                "def exempt_b(d: dict[str, Any]) -> str:  # rule0-ok: wire compatibility bridge\n"
                "    return f\"{d['e1']}{d['e2']}{d['e3']}{d['e4']}{d['e5']}\"\n",
            )

            cfg = load_config(root)
            hits = [f for f in audit_antipatterns(root, cfg) if f["smell_id"] == "raw-dict-soup"]
            self.assertEqual(len(hits), 2, hits)
            intra = [h for h in hits if not h["metric"]["cross_module"]]
            cross = [h for h in hits if h["metric"]["cross_module"]]
            self.assertEqual(len(intra), 1)
            self.assertEqual(intra[0]["file"], "src/domain/orders.py")
            self.assertEqual(intra[0]["recommended_pattern_id"], "snapshot-dto")
            self.assertEqual(intra[0]["metric"]["shared_key_count"], 5)
            self.assertEqual(intra[0]["metric"]["function_count"], 2)

            self.assertEqual(len(cross), 1)
            self.assertEqual(cross[0]["recommended_pattern_id"], "snapshot-dto")
            self.assertEqual(cross[0]["metric"]["files"], ["src/domain/consumer.py", "src/domain/producer.py"])
            self.assertEqual(cross[0]["metric"]["shared_key_count"], 5)

    def test_detector_discriminant_switch_if_elif_match_and_negatives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root)
            _write(
                root / "src/domain/dispatch.py",
                "from enum import Enum\n\n"
                "class Codec(Enum):\n"
                "    JSON = 'json'\n"
                "    YAML = 'yaml'\n"
                "    TOML = 'toml'\n\n"
                "def encode_payload(codec: Codec, data: str) -> str:\n"
                "    if codec == Codec.JSON:\n"
                "        return data\n"
                "    elif codec == Codec.YAML:\n"
                "        return data\n"
                "    elif codec == Codec.TOML:\n"
                "        return data\n"
                "    raise ValueError(codec)\n\n"
                "def decode_payload(codec: Codec, raw: str) -> str:\n"
                "    match codec:\n"
                "        case Codec.JSON:\n"
                "            return raw\n"
                "        case Codec.YAML:\n"
                "            return raw\n"
                "        case Codec.TOML:\n"
                "            return raw\n"
                "        case _:\n"
                "            raise ValueError(codec)\n\n"
                "def single_factory(provider: str) -> str:\n"
                "    if provider == 'alpha':\n"
                "        return 'A'\n"
                "    elif provider == 'beta':\n"
                "        return 'B'\n"
                "    elif provider == 'gamma':\n"
                "        return 'G'\n"
                "    raise ValueError(provider)\n\n"
                "def two_arm_a(kind: str) -> int:\n"
                "    if kind == 'x':\n"
                "        return 1\n"
                "    elif kind == 'y':\n"
                "        return 2\n"
                "    return 0\n\n"
                "def two_arm_b(kind: str) -> int:\n"
                "    if kind == 'x':\n"
                "        return 10\n"
                "    elif kind == 'y':\n"
                "        return 20\n"
                "    return 0\n\n"
                "def unrelated_mode_a(mode: str) -> str:\n"
                "    if mode == 'iso':\n"
                "        return '1'\n"
                "    elif mode == 'rfc':\n"
                "        return '2'\n"
                "    elif mode == 'epoch':\n"
                "        return '3'\n"
                "    return ''\n\n"
                "def unrelated_mode_b(mode: str) -> str:\n"
                "    if mode == 'read':\n"
                "        return 'r'\n"
                "    elif mode == 'write':\n"
                "        return 'w'\n"
                "    elif mode == 'append':\n"
                "        return 'a'\n"
                "    return ''\n",
            )

            cfg = load_config(root)
            hits = [f for f in audit_antipatterns(root, cfg) if f["smell_id"] == "discriminant-switch"]
            self.assertEqual(len(hits), 1, hits)
            hit = hits[0]
            self.assertEqual(hit["recommended_pattern_id"], "multi-backend")
            self.assertEqual(hit["metric"]["discriminant"], "codec")
            self.assertEqual(hit["metric"]["functions"], ["decode_payload", "encode_payload"])
            self.assertEqual(hit["metric"]["min_arms"], 3)

    def test_detector_mixed_io_domain_respects_graph_tiers_archetypes_and_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(
                root,
                canonical_bases=[
                    {
                        "id": "proc_gateway",
                        "language": "python",
                        "archetype": "ast-guard",
                        "symbol": "run_safe",
                        "module": "src/core/gateway.py",
                    }
                ],
            )
            # Positive: pure core node calling aliased subprocess, sqlite3, requests, socket, urllib.request, http.client
            _write(
                root / "src/core/pricing.py",
                "from typing import TYPE_CHECKING\n"
                "import socket\n"
                "import sqlite3\n"
                "import urllib.parse\n"
                "import urllib.request as ureq\n"
                "import http.client as hc\n"
                "from subprocess import run as sp_run\n"
                "import requests as req\n\n"
                "if TYPE_CHECKING:\n"
                "    import subprocess\n\n"
                "def compute_quote(url: str) -> str:\n"
                "    parsed = urllib.parse.urlparse(url)\n"
                "    _ = socket.create_connection(('example.com', 80))\n"
                "    _ = sp_run(['echo', 'hi'], check=False, timeout=5)\n"
                "    _ = sqlite3.connect(':memory:')\n"
                "    _ = ureq.urlopen(url)\n"
                "    _ = hc.HTTPSConnection('example.com')\n"
                "    _ = req.get(url)\n"
                "    _ = req.post(url)  # rule0-ok: explicitly exempted probe\n"
                "    return parsed.netloc\n",
            )
            # Clean negative 1: registered canonical gateway module inside core
            _write(
                root / "src/core/gateway.py",
                "import subprocess\n\n"
                "def run_safe(cmd: list[str]) -> int:\n"
                "    return subprocess.run(cmd, check=False, timeout=5).returncode\n",
            )
            # Clean negative 2: domain node declaring multi-backend I/O archetype
            _write(
                root / "src/ports/client.py",
                "import requests\n\n"
                "def fetch(url: str) -> object:\n"
                "    return requests.get(url)\n",
            )
            # Clean negative 3: adapter tier node
            _write(
                root / "src/adapters/db.py",
                "import sqlite3\n\n"
                "def open_db(path: str) -> sqlite3.Connection:\n"
                "    return sqlite3.connect(path)\n",
            )

            cfg = load_config(root)
            hits = [f for f in audit_antipatterns(root, cfg) if f["smell_id"] == "mixed-io-domain"]
            self.assertEqual(len(hits), 6, hits)
            self.assertTrue(all(h["file"] == "src/core/pricing.py" for h in hits))
            self.assertTrue(all(h["recommended_pattern_id"] == "multi-backend" for h in hits))
            self.assertTrue(all(h["symbol"] == "compute_quote" for h in hits))
            calls = {h["metric"]["call"] for h in hits}
            self.assertEqual(
                calls,
                {
                    "socket.create_connection",
                    "subprocess.run",
                    "sqlite3.connect",
                    "urllib.request.urlopen",
                    "http.client.HTTPSConnection",
                    "requests.get",
                },
            )

    def test_detector_temporal_coupling_positive_and_clean_negatives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root)
            _write(
                root / "src/domain/session.py",
                "from typing import Optional\n\n"
                "class CoupledPipeline:\n"
                "    def __init__(self) -> None:\n"
                "        self._conn: Optional[object] = None\n"
                "        self._token: Optional[str] = None\n\n"
                "    def connect(self, conn: object, token: str) -> None:\n"
                "        self._conn = conn\n"
                "        self._token = token\n\n"
                "    def query(self, sql: str) -> str:\n"
                "        assert self._conn is not None\n"
                "        assert self._token is not None\n"
                "        return f'{self._token}:{sql}'\n\n"
                "    def flush(self) -> None:\n"
                "        if self._conn is None:\n"
                "            raise RuntimeError('not connected')\n"
                "        if self._token is None:\n"
                "            raise RuntimeError('missing token')\n\n"
                "class LazyCacheClean:\n"
                "    def __init__(self) -> None:\n"
                "        self._a: Optional[int] = None\n"
                "        self._b: Optional[int] = None\n\n"
                "    def get_a(self) -> int:\n"
                "        if self._a is None:\n"
                "            self._a = 1\n"
                "        return self._a\n\n"
                "    def get_b(self) -> int:\n"
                "        if self._b is None:\n"
                "            return 0\n"
                "        return self._b\n\n"
                "class SingleAttrGuardClean:\n"
                "    def __init__(self) -> None:\n"
                "        self._only: Optional[int] = None\n\n"
                "    def m1(self) -> int:\n"
                "        assert self._only is not None\n"
                "        return self._only\n\n"
                "    def m2(self) -> int:\n"
                "        if self._only is None:\n"
                "            raise RuntimeError('unset')\n"
                "        return self._only\n",
            )

            cfg = load_config(root)
            hits = [f for f in audit_antipatterns(root, cfg) if f["smell_id"] == "temporal-coupling"]
            self.assertEqual(len(hits), 1, hits)
            hit = hits[0]
            self.assertEqual(hit["recommended_pattern_id"], "state-machine")
            self.assertEqual(hit["symbol"], "CoupledPipeline")
            self.assertEqual(hit["metric"]["guarded_attrs"], ["_conn", "_token"])
            self.assertEqual(hit["metric"]["guarding_methods"], ["flush", "query"])
            self.assertEqual(hit["metric"]["guard_count"], 4)

    def test_cli_json_schema_and_monotonic_ratchet_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root)
            _write(
                root / "src/domain/smelly.py",
                "class BadFlags:\n"
                "    def __init__(self) -> None:\n"
                "        self.is_ready = False\n"
                "        self.was_started = False\n"
                "        self.retry_pending = False\n"
                "        self.has_failed = False\n\n"
                "    def start(self) -> None:\n"
                "        self.was_started = True\n"
                "        self.is_ready = True\n\n"
                "    def fail(self) -> None:\n"
                "        self.has_failed = True\n"
                "        self.retry_pending = True\n",
            )

            # 1. Read-only audit without ratchet succeeds and returns structured JSON schema
            rc, out = _run_spec_cli(["--repo-root", str(root), "--audit-antipatterns", "--json"])
            self.assertEqual(rc, 0, out)
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            ap = payload["antipatterns"]
            self.assertTrue(ap["ok"])
            self.assertFalse(ap["ratchet_checked"])
            self.assertEqual(ap["total_findings"], 1)
            finding = ap["findings"][0]
            for key in ("smell_id", "recommended_pattern_id", "file", "line", "end_line", "symbol", "metric", "summary"):
                self.assertIn(key, finding)
            self.assertEqual(finding["smell_id"], "flag-web")
            self.assertEqual(finding["recommended_pattern_id"], "state-machine")

            # 2. Write baseline ratchet manifest atomically
            rc, out = _run_spec_cli(
                ["--repo-root", str(root), "--audit-antipatterns", "--write-antipattern-ratchet", "--json"]
            )
            self.assertEqual(rc, 0, out)
            ratchet_file = root / DEFAULT_ANTIPATTERN_RATCHET_RELPATH
            self.assertTrue(ratchet_file.is_file())
            manifest = json.loads(ratchet_file.read_text(encoding="utf-8"))
            self.assertEqual(manifest["counts_by_file_smell"], {"src/domain/smelly.py": {"flag-web": 1}})

            # 3. Re-run --audit-antipatterns with ratchet present -> auto-enforces & passes
            rc, out = _run_spec_cli(["--repo-root", str(root), "--audit-antipatterns", "--json"])
            self.assertEqual(rc, 0, out)
            ap2 = json.loads(out)["antipatterns"]
            self.assertTrue(ap2["ratchet_checked"])
            self.assertEqual(ap2["errors"], [])

            # 4. Regression: adding a second flag-web class in same file fails closed
            _write(
                root / "src/domain/smelly.py",
                (root / "src/domain/smelly.py").read_text(encoding="utf-8")
                + "\nclass BadFlags2:\n"
                "    def __init__(self) -> None:\n"
                "        self.is_active = False\n"
                "        self.is_closed = False\n"
                "        self.has_started = False\n"
                "        self.is_failed = False\n"
                "    def go(self) -> None:\n"
                "        self.is_active = True\n"
                "        self.has_started = True\n",
            )
            rc, out = _run_spec_cli(["--repo-root", str(root), "--audit-antipatterns", "--json"])
            self.assertEqual(rc, 1, out)
            ap_reg = json.loads(out)["antipatterns"]
            self.assertFalse(ap_reg["ok"])
            self.assertTrue(any("[AntipatternRatchetRegression]" in e for e in ap_reg["errors"]))

            # 5. Regression: new smell in a new file also fails closed
            _write(
                root / "src/core/bad_io.py",
                "import requests\n\ndef fetch() -> object:\n    return requests.get('https://example.com')\n",
            )
            rc, out = _run_spec_cli(["--repo-root", str(root), "--audit-antipatterns", "--json"])
            self.assertEqual(rc, 1, out)
            ap_new = json.loads(out)["antipatterns"]
            self.assertTrue(any("src/core/bad_io.py" in e for e in ap_new["errors"]))

            # 6. Downward burn-down: remove smells -> passes with burn-down complete notice!
            (root / "src/core/bad_io.py").unlink()
            _write(root / "src/domain/smelly.py", "def clean() -> int:\n    return 42\n")
            rc, out = _run_spec_cli(["--repo-root", str(root), "--audit-antipatterns", "--json"])
            self.assertEqual(rc, 0, out)
            ap_drop = json.loads(out)["antipatterns"]
            self.assertTrue(ap_drop["ok"])
            self.assertEqual(ap_drop["total_findings"], 0)
            self.assertTrue(any("Burn-down complete" in n for n in ap_drop["notices"]))

            # 7. Custom --antipattern-ratchet path write & verify
            custom_rel = ".agents/custom_ap.json"
            rc, out = _run_spec_cli(
                [
                    "--repo-root",
                    str(root),
                    "--write-antipattern-ratchet",
                    "--antipattern-ratchet",
                    custom_rel,
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, out)
            self.assertTrue((root / custom_rel).is_file())
            rc, out = _run_spec_cli(
                ["--repo-root", str(root), "--audit-antipatterns", "--antipattern-ratchet", custom_rel, "--json"]
            )
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["antipatterns"]["ratchet_checked"])

    def test_negative_ratchet_missing_corrupt_symlink_escape_and_thresholds_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root)
            _write(root / "src/domain/ok.py", "def ok() -> int:\n    return 1\n")

            # 1. Explicit --antipattern-ratchet pointing to missing file fails closed
            rc, out = _run_spec_cli(
                [
                    "--repo-root",
                    str(root),
                    "--audit-antipatterns",
                    "--antipattern-ratchet",
                    ".agents/does_not_exist.json",
                    "--json",
                ]
            )
            self.assertEqual(rc, 1, out)
            self.assertTrue(any("[AntipatternRatchetMissing]" in e for e in json.loads(out)["antipatterns"]["errors"]))

            # 2. --check-antipattern-ratchet when default ratchet missing fails closed
            rc, out = _run_spec_cli(["--repo-root", str(root), "--check-antipattern-ratchet", "--json"])
            self.assertEqual(rc, 1, out)
            self.assertTrue(any("[AntipatternRatchetMissing]" in e for e in json.loads(out)["antipatterns"]["errors"]))

            # 3. Mutually exclusive --write-antipattern-ratchet and --check-antipattern-ratchet
            rc, out = _run_spec_cli(
                [
                    "--repo-root",
                    str(root),
                    "--write-antipattern-ratchet",
                    "--check-antipattern-ratchet",
                    "--json",
                ]
            )
            self.assertEqual(rc, 1, out)
            self.assertTrue(any("mutually exclusive" in e for e in json.loads(out)["antipatterns"]["errors"]))

            # 4. Path escape & empty string override fail closed
            for bad_path in ("../escape.json", ""):
                rc, out = _run_spec_cli(
                    [
                        "--repo-root",
                        str(root),
                        "--audit-antipatterns",
                        "--antipattern-ratchet",
                        bad_path,
                        "--json",
                    ]
                )
                self.assertEqual(rc, 1, out)
                self.assertTrue(
                    any("[AntipatternRatchetInvalid]" in e for e in json.loads(out)["antipatterns"]["errors"])
                )

            # 5. Symlinked ratchet file fails closed on both read and write
            target_file = root / ".agents/real_target.json"
            _write_json(target_file, {"schema_version": "1.0", "counts_by_file_smell": {}})
            symlink_ratchet = root / ".agents/link_ratchet.json"
            symlink_ratchet.symlink_to(target_file)
            for flag in ("--audit-antipatterns", "--write-antipattern-ratchet"):
                rc, out = _run_spec_cli(
                    [
                        "--repo-root",
                        str(root),
                        flag,
                        "--antipattern-ratchet",
                        ".agents/link_ratchet.json",
                        "--json",
                    ]
                )
                self.assertEqual(rc, 1, out)
                self.assertTrue(
                    any("[AntipatternRatchetInvalid]" in e for e in json.loads(out)["antipatterns"]["errors"])
                )

            # 6. Malformed manifests (unknown smell_id, bool cap, negative cap, wrong schema_version)
            cfg = load_config(root)
            report = build_antipattern_report(root, cfg)
            bad_payloads = [
                {"schema_version": "2.0", "counts_by_file_smell": {}},
                {"schema_version": "1.0", "counts_by_file_smell": {"src/domain/ok.py": {"unknown-smell": 1}}},
                {"schema_version": "1.0", "counts_by_file_smell": {"src/domain/ok.py": {"flag-web": True}}},
                {"schema_version": "1.0", "counts_by_file_smell": {"src/domain/ok.py": {"flag-web": -1}}},
                {"schema_version": "1.0", "counts_by_file_smell": {}, "total_findings": True},
            ]
            for idx, bad_manifest in enumerate(bad_payloads):
                mp = root / f".agents/bad_{idx}.json"
                _write_json(mp, bad_manifest)
                errs, _ = check_antipattern_ratchet(mp, report)
                self.assertTrue(errs, f"Expected fail-closed error for payload {idx}: {bad_manifest}")
                self.assertTrue(all("[AntipatternRatchetInvalid]" in e for e in errs))

            # 7. Invalid AntipatternThresholds reject bool and out-of-range values
            with self.assertRaises(ValueError):
                AntipatternThresholds(flag_web_min_attrs=True)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                AntipatternThresholds(raw_dict_min_keys=1)
            with self.assertRaises(ValueError):
                AntipatternThresholds(temporal_min_attrs=0)

    def test_cold_audit_hardening_edge_cases_and_fail_closed_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_repo(root)

            # P1 #1: unimported local/param names (including injected Ports) & scoped local imports
            _write(
                root / "src/core/pure_ports.py",
                "from typing import Any\n\n"
                "def prioritize(requests: list[int]) -> list[int]:\n"
                "    requests.sort()\n"
                "    return requests\n\n"
                "def fetch_via_port(requests: Any, url: str) -> Any:\n"
                "    return requests.get(url)\n\n"
                "def exempt_local_io() -> None:  # rule0-ok: intentional local bridge\n"
                "    import subprocess as sp\n"
                "    sp.run(['true'], check=False, timeout=5)\n\n"
                "def sibling_uses_param(sp: Any) -> Any:\n"
                "    return sp.run('not-subprocess')\n\n"
                "def real_local_io(url: str) -> Any:\n"
                "    import requests as local_req\n"
                "    return local_req.get(url)\n",
            )
            # P1 #4 & P2 #10: 4-branch if/elif exemption on top if + guard branch before 3-arm elif
            _write(
                root / "src/domain/chains.py",
                "def f_exempt(codec: str) -> int:\n"
                "    if codec == 'a':  # rule0-ok: intentional legacy switch\n"
                "        return 1\n"
                "    elif codec == 'b':\n"
                "        return 2\n"
                "    elif codec == 'c':\n"
                "        return 3\n"
                "    elif codec == 'd':\n"
                "        return 4\n"
                "    return 0\n\n"
                "def g_exempt(codec: str) -> int:\n"
                "    if codec == 'a':\n"
                "        return 10\n"
                "    elif codec == 'b':\n"
                "        return 20\n"
                "    elif codec == 'c':\n"
                "        return 30\n"
                "    elif codec == 'd':\n"
                "        return 40\n"
                "    return 0\n\n"
                "def h_guarded_a(fast: str, fmt: str) -> int:\n"
                "    if fast == 'skip':\n"
                "        return 0\n"
                "    elif fmt == 'json':\n"
                "        return 1\n"
                "    elif fmt == 'yaml':\n"
                "        return 2\n"
                "    elif fmt == 'toml':\n"
                "        return 3\n"
                "    return -1\n\n"
                "def h_guarded_b(fmt: str) -> int:\n"
                "    if fmt == 'json':\n"
                "        return 10\n"
                "    elif fmt == 'yaml':\n"
                "        return 20\n"
                "    elif fmt == 'toml':\n"
                "        return 30\n"
                "    return -1\n",
            )
            # P1 #5: frozen dataclass & unmutated regular dataclass DTOs with optional None defaults
            _write(
                root / "src/domain/dtos.py",
                "from dataclasses import dataclass\n"
                "from typing import Optional\n\n"
                "@dataclass(frozen=True)\n"
                "class AuthContext:\n"
                "    user_id: Optional[str] = None\n"
                "    token: Optional[str] = None\n\n"
                "    def require_user(self) -> str:\n"
                "        if self.user_id is None:\n"
                "            raise ValueError('missing user')\n"
                "        return self.user_id\n\n"
                "    def require_token(self) -> str:\n"
                "        if self.token is None:\n"
                "            raise ValueError('missing token')\n"
                "        return self.token\n\n"
                "@dataclass\n"
                "class PlainOptionalDto:\n"
                "    first: Optional[str] = None\n"
                "    second: Optional[str] = None\n\n"
                "    def get_first(self) -> str:\n"
                "        assert self.first is not None\n"
                "        return self.first\n\n"
                "    def get_second(self) -> str:\n"
                "        assert self.second is not None\n"
                "        return self.second\n",
            )
            # P2 #7 & P2 #8: non-bool flag mutation does not inflate mutating_methods;
            # 3-key param + 2-key return dict do not merge into 5 keys
            _write(
                root / "src/domain/precise.py",
                "from typing import Any\n\n"
                "class PreciseFlags:\n"
                "    def __init__(self) -> None:\n"
                "        self.is_ready = False\n"
                "        self.was_started = False\n"
                "        self.retry_pending = False\n"
                "        self.has_failed = False\n"
                "        self.has_items: list[int] = []\n\n"
                "    def start(self) -> None:\n"
                "        self.is_ready = True\n"
                "        self.was_started = True\n\n"
                "    def add_item(self) -> None:\n"
                "        self.has_items = [1]\n\n"
                "def split_a(req: dict[str, Any]) -> dict[str, Any]:\n"
                "    return {'r1': req['a'] + req['b'], 'r2': req['c']}\n\n"
                "def split_b(req: dict[str, Any]) -> dict[str, Any]:\n"
                "    return {'r1': req['a'] + req['b'], 'r2': req['c']}\n",
            )

            cfg = load_config(root)
            findings = audit_antipatterns(root, cfg)

            io_hits = [f for f in findings if f["smell_id"] == "mixed-io-domain"]
            self.assertEqual(len(io_hits), 1, io_hits)
            self.assertEqual(io_hits[0]["symbol"], "real_local_io")
            self.assertEqual(io_hits[0]["metric"]["call"], "requests.get")

            sw_hits = [f for f in findings if f["smell_id"] == "discriminant-switch"]
            self.assertEqual(len(sw_hits), 1, sw_hits)
            self.assertEqual(sw_hits[0]["metric"]["discriminant"], "fmt")
            self.assertEqual(sw_hits[0]["metric"]["functions"], ["h_guarded_a", "h_guarded_b"])

            tc_hits = [f for f in findings if f["smell_id"] == "temporal-coupling"]
            self.assertEqual(tc_hits, [], tc_hits)

            fw_hits = [f for f in findings if f["smell_id"] == "flag-web"]
            self.assertEqual(len(fw_hits), 1, fw_hits)
            self.assertEqual(fw_hits[0]["metric"]["mutating_methods"], ["start"])

            rd_hits = [f for f in findings if f["smell_id"] == "raw-dict-soup"]
            self.assertEqual(rd_hits, [], rd_hits)

            # P1 #3: directory targets ('.' and '.agents') fail closed without writing outside root
            for dir_target in (".", ".agents"):
                rc, out = _run_spec_cli(
                    [
                        "--repo-root",
                        str(root),
                        "--write-antipattern-ratchet",
                        "--antipattern-ratchet",
                        dir_target,
                        "--json",
                    ]
                )
                self.assertEqual(rc, 1, out)
                self.assertTrue(
                    any("[AntipatternRatchetInvalid]" in e for e in json.loads(out)["antipatterns"]["errors"])
                )

            # NIT: --antipattern-ratchet without an action flag triggers argparse error
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    spec_main(["--repo-root", str(root), "--antipattern-ratchet", ".agents/ap.json"])
            self.assertEqual(cm.exception.code, 2)

            # NIT: float and NaN caps in ratchet manifest fail closed
            report = build_antipattern_report(root, cfg)
            float_mp = root / ".agents/bad_float.json"
            _write_json(float_mp, {"schema_version": "1.0", "counts_by_file_smell": {"src/core/pure_ports.py": {"mixed-io-domain": 1.5}}})
            errs_f, _ = check_antipattern_ratchet(float_mp, report)
            self.assertTrue(any("[AntipatternRatchetInvalid]" in e for e in errs_f))

            nan_mp = root / ".agents/bad_nan.json"
            _write(nan_mp, '{"schema_version": "1.0", "counts_by_file_smell": {"src/core/pure_ports.py": {"mixed-io-domain": NaN}}}\n')
            errs_nan, _ = check_antipattern_ratchet(nan_mp, report)
            self.assertTrue(any("[AntipatternRatchetInvalid]" in e for e in errs_nan))

            # P2 #6: SyntaxError in a ratcheted source file fails closed (no false burn-down pass)
            rc, out = _run_spec_cli(
                ["--repo-root", str(root), "--audit-antipatterns", "--write-antipattern-ratchet", "--json"]
            )
            self.assertEqual(rc, 0, out)
            _write(root / "src/core/pure_ports.py", "def broken(:\n")
            rc, out = _run_spec_cli(["--repo-root", str(root), "--check-antipattern-ratchet", "--json"])
            self.assertEqual(rc, 1, out)
            self.assertTrue(any("[AntipatternParseError]" in e for e in json.loads(out)["antipatterns"]["errors"]))

            # P1 #2: corrupt system_graph.json and escaping --spec-dir fail closed
            _write(root / "src/core/pure_ports.py", "def clean() -> int:\n    return 1\n")
            _write(root / "spec/architecture/system_graph.json", "{corrupt json")
            rc, out = _run_spec_cli(["--repo-root", str(root), "--check-antipattern-ratchet", "--json"])
            self.assertEqual(rc, 1, out)
            self.assertTrue(any("[AntipatternSpecInvalid]" in e for e in json.loads(out)["antipatterns"]["errors"]))

            rc, out = _run_spec_cli(
                ["--repo-root", str(root), "--spec-dir", "../outside", "--audit-antipatterns", "--json"]
            )
            self.assertEqual(rc, 1, out)
            self.assertTrue(any("[AntipatternSpecInvalid]" in e for e in json.loads(out)["antipatterns"]["errors"]))


if __name__ == "__main__":
    unittest.main()
