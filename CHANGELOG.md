# Changelog

All notable changes to `sdid` are documented in this file.

## 0.1.1 (2026-12-23)

PyPI packaging release (`rule0-sdid`) with automated release workflow, wheel smoke verification, and OIDC Trusted Publishing.

### Changed
- Renamed PyPI distribution metadata `[project].name` from `sdid` to `rule0-sdid` to avoid colliding with an existing unrelated `sdid` package on PyPI. Python imports (`import sdid`), CLI commands (`sdid spec`, `sdid ledger`, `sdid split-audit`), and the `rule0.plugins` entry point (`sdid = "sdid.rule0_plugin:create_plugin"`) remain 100% unchanged.
- Added automated `.github/workflows/release.yml` covering strict self-spec & unit test gates, PEP 508 PyPI-metadata validation, sdist/wheel + `SHA256SUMS.txt` build, isolated wheel smoke test, provenance attestation, GitHub Release publishing, and PyPI OIDC Trusted Publishing.

### Upgrade Notes
- **PyPI consumers:** Install via `pip install rule0-sdid` or `pip install "rule0[sdid]"` (starting in `rule0 v1.0.1`). Do not run `pip install sdid` (that is an unrelated package on PyPI).
- **Existing Git / submodule consumers:** No code, config, CLI, or import changes required (`sdid` module, `sdid` CLI, and `rule0.plugin_modules: [".sdid/sdid/rule0_plugin.py"]` are unchanged).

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
