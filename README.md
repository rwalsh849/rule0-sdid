# `sdid` — Twin-Loop Spec-Driven Iterative Development & Empirical Ledger

Pure Python (`>= 3.12`) standard-library toolkit (`dependencies = []`, `0s` startup) uniting **Design Development** (*using code to build and validate designs via governed evaluators, goal-gap tracking, hard-case slices, and experiment ledgers*) with **Verified Embodiment** (*mechanical 3-Way Parity between `spec/`, shipped code, and verification/negative tests*).

## Features

- **5-Layer Clean-Room Spec Validator & Deterministic Index Compiler (`sdid spec`):** Validates `system_graph.json`, JSON Schemas, `CAP-*`, `DEC-*`, `CONTRACT-*`, optional Layer 6 `HAZ-*` hazards, import boundaries, module coverage, 3-Way test parity, brownfield `spec_first` ratchets, pending fragments, and reproducible compliance snapshots.
- **Opt-In Twin-Loop Design Development (`standards/SDID.md` §1 & §11):**
  - **Mixed-Mode Per-Subsystem Opt-In:** Keep straightforward engineering subsystems on classic SDID (`development_track: "engineering"`) while ML/simulation/research subsystems opt in per directory (`spec.probe_dirs`), per node (`development_track: "research"`), and per decision (`DEC-*` + Layer 7 `spec/evals/EVAL-*.md`).
  - **Governed Evaluation Contracts (`spec/evals/EVAL-*.md`):** Declares `eval_suite`, `eval_kind`, `grounding`, disjoint `valid_for`/`invalid_for` domain scopes, `measures_metrics`, `watch_paths` (`env_world_sha256` drift binding), `hard_case_slices`, and evaluator `anti_specs` (*how not to measure*).
  - **4-Mode Decision Resolution & Goal-Gap Tracking:** `human_choice` | `needs_data` | `metric_then_human` | `auto_by_metric` with structured `project_goals`, `objective`, `best_so_far`, and `regime_graduation` (failing closed on weak release grounding or below-goal auto-acceptance).
  - **Mechanical Cascade, Maturity & Research → Engineering Graduation Gates:** `sdid spec --stale-decisions [--node <id>]`, `sdid spec --design-maturity [--node <id>] [--fail-on-unverified-assumptions]` (covering `assumption:`, `estimate:`, and `datasheet:` evidence), `[SpecProbeImportLeak]` (`strict_src_dirs` → `probe_dirs` AST import guard), `[SpecResearchGraduation]` (`research` → `engineering` node transition gate via `--check --base-ref`), and `[SpecDistillationGoalGap]` (probe-to-production goal-gap gate).
- **Clean-Room Polyglot Design Patterns Collection (`sdid spec --context-for`, `--check-pattern-provenance`):** Ships 28 built-in 100%-original (`Apache-2.0`, `original-clean-room`) Two-Tier Pattern Cards (Tier A Intent Card + Tier B 5-language Realization Map for Python, Rust, TypeScript, C++, and GDScript) surfaced deterministically before edits—including both in-process monotonic `circuit-breaker` (`enum.StrEnum`) and companion `persistent-ingest-circuit-breaker` (atomic per-source breaker state persisted alongside ingestion watermarks, post-parse success gating, single-probe `HALF_OPEN` recovery, and fail-closed auth separation for scheduled multi-source ingest/connector/harvester/sync pipelines).
- **Append-Only Experiment Ledger & Split-Leakage Guard (`sdid ledger`, `sdid split-audit`):** Hash-chained JSONL ledger, golden checkpoint vault verification, `env_provenance`, P/R/F1 consistency, and train/val/test group disjointness verification.
- **Seamless `rule0` Interoperability:** Zero hard dependency on `rule0`; automatically registers `[project.entry-points."rule0.plugins"]` (`sdid = "sdid.rule0_plugin:create_plugin"`) when both packages are installed, and supports zero-install Git submodule loading via `rule0.plugin_modules: [".sdid/sdid/rule0_plugin.py"]`.

## Why Mechanical Specs vs. a Static `DESIGN.md`?

Any fresh design doc helps agents find files faster — **until it rots or leaves contracts in prose**. In a [`64`-run (`32`-pair, `0`-leak) causal ablation](https://github.com/rwalsh849/rule0-poweruser/blob/main/benchmarks/reports/sdid_ablation_v1_report.md) (reproducible via [`benchmarks/sdid_ablation.py`](https://github.com/rwalsh849/rule0-poweruser/blob/main/benchmarks/sdid_ablation.py) in `rwalsh849/rule0-poweruser`), active `sdid` showed five concrete advantages over static prose alone:

- **Executable Contracts Beat Prose:** On schema-contracted API work verified via `spec/schemas/*.schema.json` + `--check-boundary-schemas`, holdout pass rate tripled (`25% → 75%`) while cutting BCU `-31.6%` and wall time `-37.5%`, whereas prose-only key descriptions still suffered naming divergence.
- **Anti-Rot Longevity:** Across `4` mature repositories, mechanically checked `spec/` (`--check-index-fresh`, `--check-graph-imports`, `--check-module-coverage`, `--check-api-drift`) lifted file-targeting Jaccard (`+14.5%`, `p = 0.0023`) and recall (`+12.6%`, `p = 0.0129`) on every task with **`0` holdout regressions**.
- **Surgical Graph Slicing (`--context-for`):** Deterministically injects only the owning node, `forbidden_deps`, `HAZ-*`, `anti_specs`, and linked schemas in `0s` — avoiding the context bloat that degrades lower-headroom models on monolithic docs.
- **Mechanical Verification Catch:** `sdid spec --check` actively flags unlinked `verification_tests` (`[SpecMissingVerificationTest]`), import-boundary violations, and API drift at commit time instead of silently accepting architectural drift.
- **Explicit Negative Memory (`anti_specs` & `HAZ-*`):** Encodes what previously broke in production and must not be rebuilt (e.g. host memory/cgroup safety invariants), not just what currently exists.

*(Note: the `64`-run study compared `no_sdid` vs. `with_sdid_active`; a follow-up 3-arm benchmark explicitly adding a static `prose_design_doc_only` arm is tracked in [`rwalsh849/rule0-poweruser#9`](https://github.com/rwalsh849/rule0-poweruser/issues/9).)*

## Quick Start

```bash
# Install standalone from PyPI (distribution name: rule0-sdid; CLI & Python package: sdid)
pip install rule0-sdid

# Or install paired with rule0 (starting in rule0 v1.0.1)
pip install "rule0[sdid]"

# Validate specs, verify clean-room pattern provenance, and compile deterministic indexes
sdid spec --repo-root . --check --check-index-fresh --check-pattern-provenance

# Inspect Design Development staleness, epistemic maturity & design-redo scorecard
sdid spec --repo-root . --stale-decisions
sdid spec --repo-root . --design-maturity --fail-on-unverified-assumptions
sdid spec --repo-root . --scorecard --window-days 30

# Verify experiment ledger & split disjointness
sdid ledger --ledger experiments/ledger.jsonl --verify
sdid split-audit --help
```

## Pairing with `rule0`

- **Pip / `uv` install:** Run `pip install "rule0[sdid]"` (or `pip install rule0 rule0-sdid`) — `rule0` discovers `sdid` automatically via the `rule0.plugins` entry point.
- **Git submodules (zero install):** Mount `.rule0` and `.sdid` and add `"plugin_modules": [".sdid/sdid/rule0_plugin.py"]` under `"rule0"` in `.agents/rule0.json`.
- **Config overlays:** `sdid` reads `.agents/sdid.json` first and falls back seamlessly to `.agents/rule0.json` (preferring `plugins.sdid` overrides, then top-level `spec`/`ledger` keys).
