# Changelog

All notable changes to `sdid` are documented in this file.

## 0.1.0 (2026-12-23)

Initial standalone extraction of `sdid` from `rule0` with Twin-Loop Design Development primitives.

### Added
- Standalone pure-stdlib `sdid` package (`dependencies = []`, Python `>= 3.12`) exposing `sdid spec`, `sdid ledger`, `sdid split-audit`, and `sdid version`.
- Automatic `rule0.plugins` entry-point registration (`sdid = "sdid.rule0_plugin:create_plugin"`) plus zero-install submodule support via `rule0.plugin_modules`.
- Unified config loader (`sdid/config.py`) supporting `.agents/sdid.json` and backwards-compatible `.agents/rule0.json` + `plugins.sdid` overlays.
- Opt-in Twin-Loop Design Development primitives (`standards/SDID.md` §1 & §11):
  - Layer 7 governed evaluation contracts (`spec/evals/EVAL-*.md`, configurable via `spec.evals_dir`).
  - 4-mode `resolution_mode` (`human_choice`, `needs_data`, `metric_then_human`, `auto_by_metric`), structured `project_goals`, `objective`, `tie_breaker`, `min_margin`, `best_so_far`, and `regime_graduation`.
  - Apparatus vs. embodiment separation (`spec.probe_dirs`, mechanically disjoint from `strict_src_dirs`) and per-node `development_track` (`"engineering"` | `"research"`).
  - Mechanical `--stale-decisions [--node <id>]` cascade classifier and `--design-maturity [--node <id>] [--fail-on-unverified-assumptions]`.

### Upgrade Notes
- Existing `rule0` consumers can adopt standalone `sdid` without modifying `.agents/rule0.json`: `sdid` reads top-level `spec` and `ledger` sections automatically and honors any new Design Development keys placed under `plugins.sdid`.
- Repositories that do not opt into `spec/evals/`, `development_track`, or Design Development `DEC-*` fields produce 100% byte-identical `spec_graph.json` and `SPEC_INDEX.md` outputs.
