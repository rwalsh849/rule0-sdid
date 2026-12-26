# `sdid` — Twin-Loop Spec-Driven Iterative Development & Empirical Ledger

Pure Python (`>= 3.12`) standard-library toolkit (`dependencies = []`, `0s` startup) uniting **Design Development** (*using code to build and validate designs via governed evaluators, goal-gap tracking, hard-case slices, and experiment ledgers*) with **Verified Embodiment** (*mechanical 3-Way Parity between `spec/`, shipped code, and verification/negative tests*).

## Features

- **5-Layer Clean-Room Spec Validator & Deterministic Index Compiler (`sdid spec`):** Validates `system_graph.json`, JSON Schemas, `CAP-*`, `DEC-*`, `CONTRACT-*`, optional Layer 6 `HAZ-*` hazards, import boundaries, module coverage, 3-Way test parity, brownfield `spec_first` ratchets, pending fragments, and reproducible compliance snapshots.
- **Opt-In Twin-Loop Design Development (`standards/SDID.md` §1 & §11):**
  - **Mixed-Mode Per-Subsystem Opt-In:** Keep straightforward engineering subsystems on classic SDID (`development_track: "engineering"`) while ML/simulation/research subsystems opt in per directory (`spec.probe_dirs`), per node (`development_track: "research"`), and per decision (`DEC-*` + Layer 7 `spec/evals/EVAL-*.md`).
  - **Governed Evaluation Contracts (`spec/evals/EVAL-*.md`):** Declares `eval_suite`, `eval_kind`, `grounding`, disjoint `valid_for`/`invalid_for` domain scopes, `measures_metrics`, `watch_paths` (`env_world_sha256` drift binding), `hard_case_slices`, and evaluator `anti_specs` (*how not to measure*).
  - **4-Mode Decision Resolution & Goal-Gap Tracking:** `human_choice` | `needs_data` | `metric_then_human` | `auto_by_metric` with structured `project_goals`, `objective`, `best_so_far`, and `regime_graduation` (failing closed on weak release grounding or below-goal auto-acceptance).
  - **Mechanical Cascade, Maturity & Research → Engineering Graduation Gates:** `sdid spec --stale-decisions [--node <id>]`, `sdid spec --design-maturity [--node <id>] [--fail-on-unverified-assumptions]` (covering `assumption:`, `estimate:`, and `datasheet:` evidence), `[SpecProbeImportLeak]` (`strict_src_dirs` → `probe_dirs` AST import guard), `[SpecResearchGraduation]` (`research` → `engineering` node transition gate via `--check --base-ref`), and `[SpecDistillationGoalGap]` (probe-to-production goal-gap gate).
- **Append-Only Experiment Ledger & Split-Leakage Guard (`sdid ledger`, `sdid split-audit`):** Hash-chained JSONL ledger, golden checkpoint vault verification, `env_provenance`, P/R/F1 consistency, and train/val/test group disjointness verification.
- **Seamless `rule0` Interoperability:** Zero hard dependency on `rule0`; automatically registers `[project.entry-points."rule0.plugins"]` (`sdid = "sdid.rule0_plugin:create_plugin"`) when both packages are installed, and supports zero-install Git submodule loading via `rule0.plugin_modules: [".sdid/sdid/rule0_plugin.py"]`.

## Quick Start

```bash
# Install standalone from PyPI (distribution name: rule0-sdid; CLI & Python package: sdid)
pip install rule0-sdid

# Or install paired with rule0 (starting in rule0 v1.0.1)
pip install "rule0[sdid]"

# Validate specs and compile deterministic indexes
sdid spec --repo-root . --check --check-index-fresh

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
