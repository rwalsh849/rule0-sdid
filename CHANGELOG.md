# Changelog

All notable changes to `sdid` are documented in this file.

## 0.20.0 (2027-01-02)

Minor feature release adding the `persistent-ingest-circuit-breaker` clean-room resilience pattern card and aligning `circuit-breaker` with `enum.StrEnum` (`#136`, PR #137), verified via Pre-Release Tier-2 Zero-Context Cold Audit (`P0=0, P1=0`).

### Added & Refined
- **`persistent-ingest-circuit-breaker` Resilience Pattern Card & `StrEnum` Alignment (`sdid/_spec_pattern_catalog_extended.py`, `sdid/_spec_patterns.py`, `spec/capabilities/CAP-002.md`, `tests/test_cleanroom_pattern_catalog_126.py` — `#136`, PR #137):**
  - Expanded `BUILTIN_PATTERN_CATALOG` from 27 to 28 clean-room Intent Cards with `persistent-ingest-circuit-breaker` (cross-run SQLite/durable failure streak & cooldown tracking for scheduled ingestion/replay pipelines) across all 5 languages (`python`, `rust`, `typescript`, `cpp`, `gdscript`), deterministic AST/token triggers, and clean-room provenance verification.
  - Aligned `circuit-breaker` Python realization metadata with native `enum.StrEnum`.

### Upgrade Notes
- **Drop-in minor release (`0.19.0` → `0.20.0`):** Zero breaking CLI, schema, or compiled-index changes for existing SDID repositories.
- **Recommended companion trio:** `pip install -U "rule0==2.10.0" "rule0-sdid==0.20.0" "rule0-poweruser==0.5.0"`.

## 0.19.0 (2027-01-01)

Minor feature release completing the polyglot pattern catalog, clean-room provenance verification, stdlib-first idiom gates, and Layer-3 structural anti-pattern detectors + `looking-for-trouble` hotspot triage epic (`#124`–`#129`, PR #130–PR #134).

### Added
- **Two-Tier Polyglot Pattern Catalog Schema (`sdid/_spec_patterns.py`, `sdid/_spec_yaml.py`, `tests/test_patterns_and_duplication_ratchet.py` — `#125`, PR #130):**
  - Upgraded `BUILTIN_PATTERN_CATALOG` to a two-tier schema combining Tier A language-independent Intent Cards (`category`, `problem_force`, `invariant_contract`, `structural_smells`, `when_not_to_use`, `norvig_dissolution`, `provenance`) with Tier B 5-language Realization Maps (`python`, `rust`, `typescript`, `cpp`, `gdscript`) using the validated status enum (`native_feature | stdlib | idiom | pattern_needed | anti_pattern`) and `stdlib_primitives`.
  - Preserved 100% backwards compatibility with v0.18.0 pattern cards and updated `sdid spec --context-for` to surface concise Tier A intent metadata and language-filtered Tier B realizations.
- **27 Clean-Room Pattern Cards & Zero-Encumbrance Provenance Verifier (`sdid/_spec_pattern_catalog_extended.py`, `sdid/_spec_patterns.py`, `sdid/spec.py`, `tests/test_cleanroom_pattern_catalog_126.py` — `#126`, PR #131):**
  - Expanded `BUILTIN_PATTERN_CATALOG` from 8 to 27 100%-original clean-room Intent Cards across 6 categories (`creational`, `structural`, `behavioral`, `concurrency`, `resilience`, `safety-systems`).
  - Added deterministic `validate_pattern_provenance()` and `sdid spec --check-pattern-provenance` failing closed on third-party copyright/license/copied-source encumbrance markers.
- **Python & Rust Stdlib-Reinvention AST Checks & Stdlib-First Frontmatter Gate (`sdid/_spec_stdlib_idioms.py`, `sdid/_spec_pattern_ratchet.py`, `sdid/config.py`, `tests/test_stdlib_reinvention_gates_127.py` — `#127`, PR #132):**
  - Added 12 deterministic pure-stdlib detectors (8 Python AST idioms + 4 Rust stripped-token idioms) linked to Tier B `stdlib_primitives`, backed by a monotonic `stdlib_reinventions` ratchet (`--audit-stdlib-idioms`, `--write-stdlib-ratchet`, `--check-stdlib-ratchet`).
  - Added `DEC-*`/`CONTRACT-*` `language_feature_or_stdlib` frontmatter validation controlled by typed `spec.stdlib_first_policy` (`"off"` | `"advise"` default | `"warn"` | `"enforce"`).
- **Layer-3 Structural Anti-Pattern Detectors & Monotonic Ratchet (`sdid/_spec_antipatterns.py`, `sdid/spec.py`, `tests/test_layer3_antipatterns_128.py` — `#128`, PR #133):**
  - Added 5 deterministic pure-stdlib Python AST structural anti-pattern detectors (`flag-web`, `raw-dict-soup`, `discriminant-switch`, `mixed-io-domain`, `temporal-coupling`) linked to canonical Tier A Intent Cards, honoring `# rule0-ok:` exemptions and atomic one-way brownfield ratchets (`--audit-antipatterns`, `--write-antipattern-ratchet`, `--check-antipattern-ratchet`, `--antipattern-ratchet`).
- **Layer-3 Anti-Pattern Hotspots for `looking-for-trouble` Triage (`sdid/_spec_antipattern_hotspots.py`, `sdid/_spec_antipatterns.py`, `sdid/spec.py`, `tests/test_lft_antipattern_hotspots_129.py` — `#129`, PR #134):**
  - Added `sdid spec --antipattern-hotspots [--hotspot-top N] [--hotspot-format markdown|json]` exporting deterministically ranked structural hotspots with bounded evidence snippets, linked Intent Card guidance, and `stdlib_primitives` for cold-context architectural triage.

### Upgrade Notes
- **Drop-in minor release (`0.18.0` → `0.19.0`):** Zero breaking CLI, schema, or compiled-index changes for existing SDID repositories. All v0.18.0 custom `spec/patterns/*.md` cards remain 100% valid.
- **Opt-in defaults:** `spec.stdlib_first_policy` defaults to `"advise"` (existing `accepted`/`active` docs grandfathered); Layer-3 anti-pattern and stdlib-reinvention ratchets are strictly opt-in until initialized via `--write-antipattern-ratchet` / `--write-stdlib-ratchet`.
- **Recommended companion trio:** `pip install -U "rule0==2.9.0" "rule0-sdid==0.19.0" "rule0-poweruser==0.4.0"`.

## 0.18.0 (2026-12-31)

Minor feature release adding hybrid Python+Rust design pattern injection, scoped pre-edit pattern commitment validation, a `system_graph.json` `canonical_bases` registry with Python/Rust choke-point checks, and a two-layer brownfield duplication audit & one-way ratchet (`#117`–`#121`, PR #122), hardened via Pre-Release Tier-2 Zero-Context Cold Audit.

### Added & Hardened
- **Hybrid Python + Rust Design Pattern Catalog & `--context-for` Triggers (`sdid/_spec_patterns.py`, `sdid/_spec_analysis.py` — `#118`, PR #122):**
  - Bundled 8 dual-language pattern cards (`ast-guard`, `snapshot-dto`, `offline-sync`, `multi-backend`, `protocol-parser`, `bounded-queue`, `state-machine`, `boundary-validator`) with repo-local overrides in `spec/patterns/*.md`.
  - Deterministic triggering via `pattern_archetypes` tags on `system_graph.json` nodes / `CONTRACT-*` frontmatter, POSIX globs, Python `ast`, and Rust `sdid/_spec_rust.py` scanning, injecting language-filtered guidance inside `sdid spec --context-for`.
  - Fails closed on unknown `pattern_archetypes` or `canonical_bases.archetype` typos during `validate_spec`.
- **Scoped Pre-Edit Pattern Commitment (`sdid/_spec_patterns.py`, `sdid/config.py`, `sdid/spec.py`, `sdid/rule0_plugin.py` — `#119`, PR #122):**
  - Supports optional `design_pattern` and `rejected_antipattern` frontmatter on `DEC-*` and governed `CONTRACT-*` docs.
  - Added typed `spec.pattern_commitment_policy` (`"off"` | `"advise"` default | `"enforce"`) wired through `sdid spec --check [--base-ref <ref>]` (printing `SPEC WARNING:` / JSON `warnings` in `advise` mode) and `SdidPlugin.on_check_diff()`.
- **`canonical_bases` Registry & Python/Rust Choke-Point Checks (`sdid/_spec_pattern_ratchet.py`, `sdid/_spec_analysis.py` — `#120`, PR #122):**
  - Supports optional top-level `canonical_bases` in `system_graph.json` (compiled into `spec_graph.json` only when present, preserving 100% byte-identity for classic SDID repos) and surfaces matching bases in `--context-for`.
  - Detects Python (`ast`) and Rust (`strip_rust_comments_and_literals` + `strip_rust_cfg_test_blocks`, catching both `use std::fs::File; File::open(...)` and `::std::fs::File::open(...)`) bypasses (`[CanonicalBaseBypass]`, `[ChokePointBypass]`) while honoring `# rule0-ok:` / `// rule0-ok:`.
- **Two-Layer Brownfield Duplication Audit & One-Way Ratchet (`sdid/_spec_pattern_ratchet.py`, `sdid/spec.py`, `sdid/rule0_plugin.py` — `#121`, PR #122):**
  - Added `sdid spec --audit-pattern-duplication [--write-pattern-ratchet] [--check-pattern-ratchet] [--pattern-ratchet-path PATH]` covering Layer 1 bypasses and Layer 2 normalized Python AST + Rust stripped-token structural clones, backed by atomic `.agents/sdid_pattern_ratchet.json` one-way burn-down manifests and `SdidPlugin.on_check()`.

### Upgrade Notes
- **Drop-in minor release (`0.17.0` → `0.18.0`):** Zero breaking CLI, schema, or compiled-index changes for classic SDID repositories not declaring `pattern_archetypes`, `canonical_bases`, or `spec/patterns/`.
- **Opt-in defaults:** `spec.pattern_commitment_policy` defaults to `"advise"` (existing `accepted`/`active` docs grandfathered); `canonical_bases` default to `enforcement: "advise"`; `spec.pattern_ratchet_path` defaults to `null` (disabled).
- **Recommended companion trio:** `pip install -U "rule0==2.8.0" "rule0-sdid==0.18.0" "rule0-poweruser==0.3.0"`.

## 0.17.0 (2026-12-31)

Minor feature release extending declarative YAML state machines with SI-typed symbolic thresholds (`#112`) and cross-FSM product verification (`#111`), and adding pure-stdlib Rust (`*.rs`) polyglot behavior-token coverage and `use` import boundary guards (`#114`, PR #115).

### Added
- **SI `threshold_refs`, `--check-si-units`, and `--check-product` Verification (`sdid/machines.py`, `sdid/cli.py`, `tests/test_machines_thresholds_and_product.py` — `#111`, `#112`):**
  - Added SI-typed symbolic `threshold_refs:` / `ordered_boundaries:` validation (`--check-si-units`, `[SpecMachineSIUnit]`) and declarative cross-FSM product verification (`--check-product`, `[SpecMachineProductViolation]`, `[SpecMachineProductDeadlock]`).
- **Rust (`*.rs`) Polyglot Behavior-Token Coverage & Module Import Guards (`sdid/_spec_rust.py`, `sdid/_spec_contracts.py`, `sdid/_spec_analysis.py`, `spec/capabilities/CAP-002.md`, `tests/test_rust_polyglot_parity.py` — `#114`, PR #115):**
  - Added pure-stdlib `strip_rust_comments_and_literals()` (preserving lifetimes `'a`/`'static` while masking line/nested block comments, strings, raw strings `r#"..."#`, and char literals) and `strip_rust_cfg_test_blocks()`.
  - Added `extract_rust_public_symbols()` for top-level `pub const`, `pub static`, `pub enum` (type + variants), and `pub fn` tokens wired into `[BehaviorCoverageUndocumented]` auditing.
  - Added `audit_rust_graph_imports()` enforcing `system_graph.json` `forbidden_deps` and `depends_on` across Rust `use` trees (`crate::`, `self::`, `super::`, and workspace `Cargo.toml` crates) with `// rule0-ok:` support.

### Upgrade Notes
- **Drop-in minor release (`0.16.0` → `0.17.0`):** Zero breaking CLI, schema, or config changes for non-Rust repositories. Repositories with `*.rs` files mapped in `system_graph.json` `module_globs` now receive automatic behavior-token and `use` import boundary verification.
- **Recommended companion trio:** `pip install -U "rule0==2.7.0" "rule0-sdid==0.17.0" "rule0-poweruser==0.3.0"`.

## 0.16.0 (2026-12-30)

Minor feature & fail-closed default release driven by empirical findings from the 3-arm Rule 0 enforcement ablation study: enforcing compiled index freshness by default on `sdid spec --check` (`#107`), surfacing declared contract symbols, error-code constants, schema enums, and polyglot parity mirrors in `sdid spec --context-for` (`#108`), aligning `Rule0Plugin` pre-edit context enforcement with `rule0 v2.5.0`, and pre-release cold-audit hardening (PR #109, PR #110).

### Added & Hardened
- **Default Index Freshness Check on `sdid spec --check` (`sdid/spec.py`, `sdid/_spec_context_surfaces.py`, `tests/test_default_index_fresh_and_context_surfaces.py` — `#107`, PR #109, PR #110):**
  - `sdid spec --check` now automatically verifies `spec_graph.json` and `SPEC_INDEX.md` freshness whenever compiled index files exist on disk (skipping cleanly when `--compile-index` is passed, when `--no-check-index-fresh` is set, when `validate_spec` already failed, or on escaping `--spec-dir`).
  - Added `--no-check-index-fresh` opt-out flag (mutually exclusive with `--check-index-fresh`, exit code `2`).
- **Contract Surfaces & Polyglot Parity Mirrors in `sdid spec --context-for` (`sdid/_spec_context_surfaces.py`, `sdid/_spec_analysis.py` — `#108`, PR #109):**
  - Deterministically extracts bounded (`<= 16`) declared public symbols & `UPPER_SNAKE_CASE` error/constant tokens from matched contract docs, `enum`/`const` values from matched JSON schemas, and sibling language globs (`parity_mirrors`) whenever matched nodes span `>= 2` implementation languages (e.g., Python + Rust).
- **Aligned `Rule0Plugin` Pre-Edit Context Enforcement (`sdid/rule0_plugin.py` — PR #109, PR #110):**
  - `_is_pre_edit_context_enforced(config, repo_root=...)` now defaults ON when `spec.enforce_pre_edit_context is None` and a repo-confined `<spec_dir>/architecture/system_graph.json` exists (rejecting absolute paths, `..` traversal, and symlinks), matching `rule0 v2.5.0`.

### Upgrade Notes
- **New default-ON behaviors (`0.15.0` → `0.16.0`):**
  1. **`sdid spec --check`** now fails closed (`INDEX STALE:`) if `spec_graph.json` or `SPEC_INDEX.md` exists and is stale (and includes `"check_index_fresh"` in `--json` output). Pass `--no-check-index-fresh` to opt out, or run `sdid spec --compile-index` after editing `spec/`.
  2. **Runtime `PreToolUse` pre-edit context gate** now defaults ON when `<spec_dir>/architecture/system_graph.json` exists unless `"spec": {"enforce_pre_edit_context": false}` is set in `.agents/rule0.json`.
- **Recommended companion trio:** `pip install -U "rule0==2.5.0" "rule0-sdid==0.16.0" "rule0-poweruser==0.2.15"`.

## 0.15.0 (2026-12-29)

Minor feature & bugfix release adding pure-stdlib YAML-only declarative state machine specs (`#105`), Java `--check-graph-imports` & JUnit test/negative parity (`#97`), opt-in spec hygiene guards for bare `#NNNN` refs and missing `amendment_rationale` (`#100`), and import-only `probes/` refactor filtering for `[SpecDistillationGoalGap]` (`#99`) in PR #106.

### Added
- **Pure YAML-Only Declarative State Machines (`sdid/machines.py`, `sdid/spec.py`, `sdid/_spec_specialization.py`, `sdid/cli.py`, `tests/test_machines.py` — `#105`, PR #106):**
  - Pure-stdlib safe YAML loader (`parse_safe_yaml`) rejecting YAML tags (`!`/`!!`), anchors/aliases, tabs, duplicate keys, and non-finite floats.
  - Closed schema validator (`load_fsm_spec`, `validate_fsm_spec`) enforcing state/event integrity, deterministic `(from_state, event, priority)` tables, universal `"*"` preemption, terminal-state exit guards, and BFS reachability from `initial_state`.
  - Atomic 4-step `DeclarativeStateMachine` runtime with declarative `before_checks`, `after_checks`, global `invariants`, read-only `MappingProxyType` guard/invariant context, and automatic rollback on `AfterInvariantError`.
  - Exhaustive `verify_fsm_spec_conformance()` verifier exercising 100% of legal edges and automatically probing 100% of undeclared `(state, event)` pairs for zero mutation.
  - Integrated `spec/machines/*.fsm.yaml` validation, `sdid machines --check`, and cross-repo SHA-256 lock enforcement (`base_spec.lock.json` & specialization `machine_locks` -> `[SpecMachineLockMismatch]`), omitting `machines` from `spec_graph.json`/`SPEC_INDEX.md` when absent for byte-identical output on existing repos.
- **Java Polyglot Graph-Import & JUnit Parity (`sdid/_spec_analysis.py`, `sdid/_spec_parity.py`, `tests/test_java_polyglot_parity.py` — `#97`, PR #106):**
  - Added `.java` comment/string/char/text-block stripping, explicit/wildcard/FQCN/intra-package sibling import graph verification, `.java::method` & `.java::Class::method` parity, and JUnit/AssertJ/Mockito `negative_verification_tests` checks.
- **Opt-In Spec Hygiene Guards (`sdid/_spec_hygiene.py`, `sdid/config.py`, `sdid/spec.py`, `tests/test_bare_issue_refs_and_amendment_rationale.py` — `#100`, PR #106):**
  - Added `spec.bare_issue_ref_policy` / `--check-bare-issue-refs` (`[SpecBareIssueRef]`) and `spec.amendment_rationale_policy` / `--check-amendment-rationale` (`[SpecAmendmentRationaleMissing]`), defaulting `"off"` for backwards compatibility.

### Fixed
- **Import-Only `probes/` Refactor Filtering (`sdid/_spec_hygiene.py`, `sdid/_spec_evals.py`, `tests/test_design_development.py` — `#99`, PR #106):**
  - Ignores pure module-path import refactors in `probes/*.py` when computing `[SpecDistillationGoalGap]`, while still failing closed on alias symbol swaps, `from __future__` toggles, `*` imports, pure re-export files, and syntax errors.

### Upgrade Notes
- **Backwards-compatible minor release (`0.14.4` → `0.15.0`):** Pure Python >= 3.12 stdlib (`dependencies = []`), zero breaking CLI/API changes, 100% byte-identical `spec_graph.json` and `SPEC_INDEX.md` for existing repos without `spec/machines/`.
- **Recommended companion trio:** `pip install -U "rule0==2.4.0" "rule0-sdid==0.15.0" "rule0-poweruser==0.2.13"`.

## 0.14.4 (2026-12-29)

Drop-in patch release adding per-series `series_cache` memoization to `build_sdid_scorecard()` and `SdidPlugin.on_scorecard()` (`#103`, PR #104), eliminating repeated Git log, `git show`, and static spec scans across `rule0.scorecard.build_scorecard_series()` historical backfills.

### Performance
- **Per-Series Scorecard Cache (`sdid/_spec_scorecard.py`, `sdid/rule0_plugin.py`, `spec/capabilities/CAP-002.md`, `tests/test_scorecard.py` — PR #104, closes #103):**
  - Added optional `series_cache: Optional[Dict[str, Any]] = None` to `build_sdid_scorecard()` and forwarded `context.get("series_cache")` from `SdidPlugin.on_scorecard()`, isolating cached entries by `(repo_root, spec_rel)` so shared caches never leak across repositories.
  - Memoized immutable Git history scans (`_collect_all_prod_commits`, `_collect_path_history_commits`, `_git_show_text`, `_git_latest_commit_ts`) and current-disk static checks (`validate_spec`, `audit_tier_inversion`, `verify_external_locks`, `summarize_sim_coverage_from_disk`, `_collect_s0_negative_memory_corpus`, module coverage scan) while continuing to compute every `(win_start, now_ts)` metric freshly per `as_of_ts` with bit-for-bit parity.

### Upgrade Notes
- **Drop-in patch release (`0.14.3` → `0.14.4`):** Zero breaking CLI, config, schema, or compiled-index changes (`series_cache` defaults to `None`). Pair with `rule0==2.3.14` to activate single-pass plugin caching during `build_scorecard_series()` backfills.
- **Recommended companion trio:** `pip install -U "rule0==2.3.14" "rule0-sdid==0.14.4" "rule0-poweruser==0.2.13"`.

## 0.14.3 (2026-12-29)

Drop-in patch release adding fail-closed `s5_to_s0_graduation` tracking in `sdid spec --scorecard` (`sdid/_spec_scorecard.py`, PR #102, closes #101) and documenting the unified S0–S5 Fault-Slippage & S5→S0 Negative-Memory Closure principle in `standards/SDID.md` §19.

### Added
- **Fail-Closed `S5→S0` Negative-Memory Graduation & `SDID.md` §19 (`sdid/_spec_scorecard.py`, `standards/SDID.md`, `spec/capabilities/CAP-002.md`, `tests/test_scorecard.py` — PR #102, closes #101):**
  - Added `_compute_s5_to_s0_graduation()` measuring what share of recorded S5 prod/rollback incidents (`.agents/prod_incidents.jsonl` or configured `scorecard.incident_log_path`) graduated into `spec/hazards/HAZ-*.md` or `spec/decisions/DEC-*.md` negative memory, returning `observability: "unmeasured"` / `None` when absent and failing closed on symlinks/traversal.
  - Added Section 19 (*Multi-Stage Fault Slippage (S0–S5) & S5→S0 Negative-Memory Closure*) to `standards/SDID.md`.

### Upgrade Notes
- **Drop-in patch release (`0.14.2` → `0.14.3`):** Zero breaking CLI, config, schema, or compiled-index changes.
- **Recommended companion trio:** `pip install -U "rule0==2.3.13" "rule0-sdid==0.14.3" "rule0-poweruser==0.2.12"`.

## 0.14.2 (2026-12-29)

Drop-in patch release generalizing synthetic test package fixture names in `tests/test_spec.py` (PR #98).

### Changed
- **Test Fixture Neutrality (`tests/test_spec.py` — PR #98):**
  - Generalized synthetic package fixture naming in `tests/test_spec.py` (`shared_core`) to maintain strict domain-neutral repository hygiene.

### Upgrade Notes
- **Drop-in patch release (`0.14.1` → `0.14.2`):** Zero breaking CLI, config, schema, or compiled-index changes.
- **Recommended companion trio:** `pip install -U "rule0==2.3.12" "rule0-sdid==0.14.2" "rule0-poweruser==0.2.11"`.

## 0.14.1 (2026-12-28)

Drop-in patch release filtering exported hazards and decision anti-specs in `export_base_spec` (`build_base_spec_lock_payload`) by explicit `inheritance: final` declarations and adding `.local_env` to the skip-directory set in `--audit-base-leaks`.

### Fixed
- **Strict `inheritance: final` Filtering in Base Spec Export & `.local_env` Leak-Audit Skip (`sdid/_spec_specialization.py`):**
  - Updated `collect_abstract_declarations()` to record `inheritance: final` hazards in `final_invariants` and updated `build_base_spec_lock_payload()` so when explicit `inheritance: final` hazards or decisions are declared, only those `final` hazards and decision `anti_specs` are exported into `base_spec.lock.json` (preventing non-`final` sibling/internal hazards and anti-specs from leaking downstream).
  - Added `.local_env` to the skipped directory set in `audit_base_leaks()` (`--audit-base-leaks`) alongside `.venv` and `.git`.

### Upgrade Notes
- **Drop-in patch release (`0.14.0` → `0.14.1`):** Zero breaking CLI, config, schema, or compiled-index changes.
- **Recommended companion trio:** `pip install -U "rule0==2.3.11" "rule0-sdid==0.14.1" "rule0-poweruser==0.2.10"`.

## 0.14.0 (2026-12-28)

Opt-in cross-repo abstract base & concrete specialization SDID primitives (`CAP-007`, `DEC-005`), enabling OOP-style base-to-specialization inheritance, zero-leak abstraction purity, and software-engineering SemVer upgrade management across repositories while remaining 100% backward-compatible and byte-identical for standalone repositories.

### Added
- **Cross-Repo Abstract Base & Concrete Specialization Engine (`sdid/_spec_specialization.py`, `sdid/spec.py`, `sdid/_spec_analysis.py`, `sdid/_spec_snapshot.py`, `sdid/rule0_plugin.py`, `spec/capabilities/CAP-007.md`, `spec/decisions/DEC-005.md`, `standards/SDID.md` §18, `tests/test_specialization.py`):**
  - Opt-in `system_graph.json` inheritance metadata (`repo_role: "standalone" | "abstract" | "concrete"`, `component_id`, `base_repo`, `package_name`, `package_version`, `overridable_envelopes`, `deprecations`) and leaf `CAP-*/DEC-*/HAZ-*` `inheritance: final | abstract | overridable` & `abstract_slots` declarations.
  - Content-addressed `base_spec.lock.json` exporter (`--export-base-spec [--output <path>] [--allow-dirty]`) with multi-level transitive inheritance (`abstract -> abstract -> concrete`) preserving Liskov envelope narrowing and parent `final` invariants/hazards/anti-specs.
  - Automatic fail-closed concrete specialization verification (`--check-specialization [--verify-installed-base]`) checking 100% required `abstract_slots` binding with polyglot `handler_ref` + positive/negative verification tests (`[SpecAbstractUnimplemented]`), Liskov envelope narrowing (`[SpecOverrideOutOfEnvelope]`), immutable inherited `final` invariants/hazards (`[SpecFinalInvariantTamper]`), conformance suite coverage (`[SpecConformanceMissing]`), and installed package version parity (`[SpecBaseVersionSkew]`).
  - Zero-leak abstraction purity (`--check-abstract-purity`, wired into `SdidPlugin.on_verify` for abstract repos) that rejects committed concrete-term denylists inside `spec/` (`[SpecAbstractDenylistLeak]`), paired with private concrete-side leak auditing (`--audit-base-leaks --forbid-terms-file <private_path> [--target-base-dir <dir>]`) with SHA-256-redacted violation diagnostics.
  - Software-engineering change management gates: downstream upgrade classifier (`--diff-base-upgrade <base_id> --candidate <new_lock.json>` classifying `patch_safe | minor_compatible | major_breaking` with `[SpecUpgradeBreaking]`) and upstream SemVer release gate (`--check-base-release --base-ref <ref>` with `[SpecBaseSemverViolation]`).
  - Inherited base context projection into `--context-for` and compiled `spec_graph.json` / `SPEC_INDEX.md` (100% opt-in; zero byte change for standalone repositories).

### Upgrade Notes
- **Drop-in minor release (`0.13.4` → `0.14.0`):** Zero breaking CLI, config, schema, or compiled-index changes for standalone repositories.
- **Recommended companion trio:** `pip install -U "rule0==2.3.10" "rule0-sdid==0.14.0" "rule0-poweruser==0.2.10"`.

## 0.13.4 (2026-12-28)

Drop-in patch release scoping `[SpecPreEditContext]` session and CLI receipt invalidation per node instead of a single global `spec/` tree fingerprint (so editing `spec/` leaves for Node A keeps unchanged Node B warm) and upgrading `--context-for` to accept multiple targets in one batch invocation (`#93`, PR #94).

### Fixed & Added
- **Per-Node Receipt Digests & Batch `--context-for` Pre-Warming (`sdid/_spec_decision_meta.py`, `sdid/rule0_plugin.py`, `sdid/spec.py`, `sdid/_spec_gaps.py`, `spec/capabilities/CAP-002.md`, `tests/test_pre_edit_context_receipts.py` — PR #94, closes #93):**
  - Added `compute_node_spec_fingerprints()` and `compute_path_receipt_digest()` with backward-compatible schema v2 receipts (`rule0_context_receipts*.json`) hashing each node's `system_graph.json` slice, direct neighbor topology, and only its linked `CAP-*`, `DEC-*`, `HAZ-*` (including `sim_coverage:`), `CONTRACT-*` (plain and YAML-governed), and schema files; unparseable leaves, corrupt/duplicate/NaN graph entries, and symlinked `spec/architecture` fail closed across all nodes.
  - Upgraded `sdid spec --context-for` to `action="extend", nargs="+"` (preserving repeatable flag syntax), updated `_extract_context_for_targets_from_command()` so spec-gap telemetry tracks all batch targets, and added a concise 1-line multi-path pre-warming tip (`sdid spec --repo-root . --context-for <path1> <path2> ...`) to `[SpecPreEditContext]`.

### Upgrade Notes
- **Drop-in patch release (`0.13.3` → `0.13.4`):** Zero breaking CLI, config, schema, or compiled-index changes. Existing schema v1 receipt files remain readable and upgrade transparently to v2 on write.
- **Recommended companion trio:** `pip install -U "rule0==2.3.10" "rule0-sdid==0.13.4" "rule0-poweruser==0.2.10"`.

## 0.13.3 (2026-12-27)

Drop-in patch release passing `structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS` across all remaining `DEC-*/HAZ-*.md` frontmatter callers so repositories adopting `sim_coverage:` never crash with `ValueError: Nested YAML mappings are not supported` in amendments, `--context-for --include-bodies`, `--export-assurance-brief`, `--defrag`, `review-pack`, or `--scorecard` (`#90`, PR #91).

### Fixed
- **`sim_coverage` Frontmatter Support Across All 6 Spec Surfaces (`sdid/_spec_diff_audits.py`, `sdid/_spec_analysis.py`, `sdid/_spec_assurance.py`, `sdid/_spec_pending.py`, `sdid/_spec_review_pillars.py`, `sdid/_spec_scorecard.py`, `spec/capabilities/CAP-002.md`, `tests/test_sim_coverage.py` — PR #91, closes #90):**
  - Passed `structured_mapping_keys=SIM_COVERAGE_STRUCTURED_KEYS` to every `parse_yaml_subset_frontmatter()` call that parses `DEC-*.md` or `HAZ-*.md` files across all six modules, preserving `sim_coverage:` blocks verbatim during `--defrag` frontmatter rewrites.
  - Added end-to-end regression coverage across all six surfaces plus a mechanical AST guard test (`test_ast_guard_all_dec_frontmatter_callers_pass_structured_mapping_keys`) preventing future `DEC-*/HAZ-*` frontmatter callers from omitting `structured_mapping_keys`.

### Upgrade Notes
- **Drop-in patch release (`0.13.2` → `0.13.3`):** Zero breaking CLI, config, schema, or compiled-index changes. Strongly recommended for any repository using `sim_coverage:` on `DEC-*.md` or `HAZ-*.md` records.
- **Recommended companion trio:** `pip install -U "rule0==2.3.7" "rule0-sdid==0.13.3" "rule0-poweruser==0.2.7"`.

## 0.13.2 (2026-12-27)

Drop-in patch release supporting unborn-`HEAD` (0-commit) repository empty-tree base SHAs (SHA-1 and SHA-256) passed by `rule0>=2.3.7` across `spec_first` diff, PR backstop, and contract-diff gates while keeping non-git and corrupt-`HEAD` repositories strictly fail-closed (`#87`, PR #88).

### Fixed
- **Unborn-`HEAD` Empty-Tree Base Support (`sdid/_spec_pending.py`, `sdid/_spec_brownfield.py`, `sdid/_spec_pr_backstop.py`, `sdid/_spec_contracts.py`, `spec/capabilities/CAP-002.md`, `tests/test_unborn_head_spec_first.py` — PR #88, closes #87):**
  - Added `GIT_EMPTY_TREE_SHA`, `GIT_EMPTY_TREE_SHA256`, `GIT_EMPTY_TREE_SHAS`, `is_unborn_head_worktree()`, and `resolve_empty_tree_base_ref()` in `sdid/_spec_pending.py` and wired them into `resolve_merge_base()`, `_spec_pr_backstop._resolve_merge_base_sha()`, and `_spec_contracts._git_diff_entries()`.
  - Guarded `collect_first_parent_merges()`, `build_spec_first_diff_segments()`, `_resolve_pr_metadata_texts()`, and `audit_spec_first_pr_backstop()` against invalid `git log <tree>..HEAD` and `HEAD^{commit}` calls on empty-tree bases so greenfield Stage-1 `spec/` commits pass cleanly while bundled production code still fails closed with `[SpecFirstMissingSpec]` and non-git / corrupt-`HEAD` repos fail closed.

### Upgrade Notes
- **Drop-in patch release (`0.13.1` → `0.13.2`):** Zero breaking CLI, config, schema, or compiled-index changes.
- **Recommended companion trio:** `pip install -U "rule0==2.3.7" "rule0-sdid==0.13.2" "rule0-poweruser==0.2.7"`.

## 0.13.1 (2026-12-27)

Drop-in patch release adding non-blocking `read_file` SDID context auto-prewarm (stamping node-level session receipts so subsequent edits pass on the first try with zero `[SpecPreEditContext]` retry denies) and advisory-locked same-turn parallel edit deduplication (PR #85).

### Added & Fixed
- **Non-Blocking `read_file` SDID Context Auto-Prewarm (`sdid/rule0_plugin.py`, `spec/capabilities/CAP-002.md`, `tests/test_pre_edit_context_receipts.py` — PR #85):**
  - Added `evaluate_read_prewarm_context()` inside `SdidPlugin.on_read_tool_use()` and `on_pre_tool_use()` for concrete file-read tools (`read`, `read_file`, `view_file`, `view_file_outline`, `view_code_item`) whenever pre-edit context enforcement is active (regardless of `spec.spec_gap_telemetry`).
  - Automatically injects compact SDID context via `{"decision": "allow", "additionalContext": ...}` and atomically stamps the node-level `spec_fingerprint`-bound receipt; strictly fail-open on read errors, deduplicates parallel reads on the same node, preserves `cold_start_read` telemetry when `spec_gap_telemetry` is enabled, and never pre-warms unmapped `strict_src_dirs` targets.
- **Same-Turn Parallel Edit Deduplication (`sdid/_spec_decision_meta.py`, `sdid/rule0_plugin.py`, `tests/test_pre_edit_context_receipts.py` — PR #85):**
  - Added `lock_receipt_file_with_contention()`, `load_context_receipts_unlocked()`, and `save_context_receipts_unlocked()`, serializing uncached check → `validate_spec()` → context build → receipt save under the advisory receipt lock while preserving a fast lock-free pre-check for warm nodes.
  - When parallel `edit_file` calls target the same uncached node in the same turn, Call 1 surfaces full invariants and stamps the receipt while concurrent Calls 2..N skip redundant `validate_spec()` and return a concise 1-line deduplicated retry notice without permitting blind mutation.

### Upgrade Notes
- **Drop-in patch release (`0.13.0` → `0.13.1`):** Zero breaking CLI, config, schema, or compiled-index changes. Enable `rule0.pre_read_hook: true` in `.agents/rule0.json` (and re-run `rule0 sync`) to activate `read_file` SDID context auto-prewarm.
- **Recommended companion trio:** `pip install -U "rule0==2.3.7" "rule0-sdid==0.13.1" "rule0-poweruser==0.2.7"`.

## 0.13.0 (2026-12-27)

Opt-in minor feature release adding native `sim_coverage` frontmatter validation and compilation on `DEC-*.md` and `HAZ-*.md`, surfacing simulation/hardware coverage in `--context-for`, `--scorecard`, and new read-only `sdid spec --audit-gaps`, plus an opt-in fail-closed `forbid_uncalibrated_sim_for_accepted` promotion gate with optional `calibration_status` metadata in `sdid.ledger` (`#82`, PR #83).

### Added
- **Native `sim_coverage` Frontmatter Validation & Compilation (`sdid/_spec_yaml.py`, `sdid/_spec_validators.py`, `sdid/config.py`, `spec/schemas/sdid_config.schema.json`, `tests/test_sim_coverage.py` — PR #83, closes #82):**
  - Added opt-in 1-level structured YAML mapping support (`structured_mapping_keys=("sim_coverage",)`) and schema validation for `mode` (`sim_executable` | `sim_modeled_uncalibrated` | `hw_only_not_sim_modelable`), `sim_tests` (AST-verified via `validate_verification_test_refs`), typed/path-confined `hw_gate_refs`, and `calibration_flag` on both `DEC-*.md` and `HAZ-*.md`.
  - Compiled `sim_coverage` into `spec_graph.json` when declared and omitted cleanly when absent (100% byte-identical for classic SDID repos).
  - Added opt-in `spec.require_sim_coverage_on_hazards` and `spec.require_sim_coverage_on_decisions` (both default `false`, also supported under `plugins.sdid.spec`) failing closed with `[SpecSimCoverageMissing]`.
- **Opt-In Uncalibrated-Sim `accepted` Gate & Ledger `calibration_status` (`sdid/_spec_validators.py`, `sdid/ledger.py`, `sdid/_spec_snapshot.py` — PR #83, closes #82):**
  - Added opt-in `spec.forbid_uncalibrated_sim_for_accepted: bool = false` failing closed with `[SpecUncalibratedSimAccepted]` when any `status: accepted` decision has `sim_coverage.mode == "sim_modeled_uncalibrated"`, cites `modeled_uncalibrated` ledger runs without an empirical calibration record, or relies on `assumption:` evidence without an empirical `run:` / `test:` / `audit:` record.
  - Added fail-closed validation of optional `calibration_status` (`"empirical"` | `"modeled_uncalibrated"`) in `sdid.ledger` (`verify_ledger_file`, `upsert_experiment_run`, and `load_ledger_outcomes`).
- **Context, Scorecard & `--audit-gaps` Surfacing (`sdid/_spec_decision_meta.py`, `sdid/_spec_analysis.py`, `sdid/_spec_scorecard.py`, `sdid/_spec_gaps.py`, `sdid/spec.py` — PR #83, closes #82):**
  - Surfaced `sim_coverage` in `sdid spec --context-for` (full and `--compact`), `sdid spec --scorecard`, and new read-only `sdid spec --audit-gaps [--window-days N] [--json]`.

### Upgrade Notes
- **Drop-in minor release (`0.12.1` → `0.13.0`):** Zero breaking CLI, schema, or compiled-index changes. All three new config knobs (`require_sim_coverage_on_hazards`, `require_sim_coverage_on_decisions`, `forbid_uncalibrated_sim_for_accepted`) default to `false`, and classic repos omitting `sim_coverage` produce byte-identical `spec_graph.json` and `SPEC_INDEX.md`.
- **Recommended companion trio:** `pip install -U "rule0==2.3.6" "rule0-sdid==0.13.0" "rule0-poweruser==0.2.6"`.

## 0.12.1 (2026-12-27)

Drop-in patch release scoping `audit_probe_to_production_distillation()` strictly to probe-related diffs so pure intra-node `engineering`-track refactors are never blocked by unrelated `needs_data` / `unverified` decisions (`#78`, PR #80), eliminating all 22 unsafe `.lstrip('./')` path strips across `sdid/` (PR #79), hardening `resolve_prose_code_ref_hygiene_policy()` against foreign `SpecConfig` duck-types (PR #79), and cross-linking `rule0`'s Test-Until-Failure & Honest-Harness Principle in `standards/EVAL_AND_OUTPUT_AUDIT.md` (PR #77).

### Fixed & Added
- **Probe-Distillation Scoping for Intra-Node Refactors (`sdid/_spec_evals.py`, `tests/test_design_development.py` — PR #80, closes #78):**
  - Scoped `audit_probe_to_production_distillation()` to gate strictly when `probe_related` (`from_probe or diff_touches_probe`) is true, unblocking pure intra-node refactors inside `engineering`-track nodes while preserving fail-closed `[SpecDistillationGoalGap]` on probe-to-production moves/co-modifications and `[SpecResearchGraduation]` on `research -> engineering` transitions.
- **Dot-Directory-Safe Path Normalization & Foreign `SpecConfig` Interop (`sdid/config.py`, `sdid/_spec_analysis.py`, `sdid/_spec_brownfield.py`, `sdid/_spec_decision_meta.py`, `sdid/_spec_evals.py`, `sdid/_spec_pending.py`, `sdid/rule0_plugin.py`, `.agents/rule0.json`, `tests/test_spec_brownfield_ratchet.py` — PR #79):**
  - Replaced all 22 unsafe `.lstrip('./')` calls with `strip_leading_dot_slash()` (fixing a live bug where `.agents/rule0.json` was corrupted to `agents/rule0.json` inside `diff_touches_any_spec_prefix()`), enabled `rule0.check_unsafe_path_strip: true`, and guarded `resolve_prose_code_ref_hygiene_policy()` via `getattr(...)` for cross-package `SpecRefConfig` compatibility.
- **Test-Until-Failure & Honest-Harness Eval Standard (`standards/EVAL_AND_OUTPUT_AUDIT.md` — PR #77):**
  - Added §3 cross-linking `rwalsh849/rule0`'s `standards/RULE0.md` §7 and `standards/LOOKING_FOR_TROUBLE.md` §6 (boundary sweeps until failure, negative harness-calibration tests under `negative_verification_tests`, default `sdid ledger` persistence, and `DEC-*` `anti_specs` lock-in).

### Upgrade Notes
- **Drop-in patch release (`0.12.0` → `0.12.1`):** Zero breaking CLI, schema, or compiled-index changes.
- **Recommended companion trio:** `pip install -U "rule0==2.3.5" "rule0-sdid==0.12.1" "rule0-poweruser==0.2.6"`.

## 0.12.0 (2026-12-27)

Minor feature & reliability release introducing atomic locked node-level `[SpecPreEditContext]` receipts (`#68`), opt-in fail-closed prose code-reference & leaf-doc bloat policies (`#70`, `#72`), high-precision `cold_start_read` vs. `post_spec_fallback_read` telemetry with `--ack-gaps` watermarks and weekly scorecard self-sufficiency budgets (`#71`), retired-decision `[CrossLink]` support (Options A & B) with dead-link, co-amendment, and companion `-REF.md` coverage checks (`#73`), and diff-bound editorial hygiene amendment manifests with fence-aware H2 anti-spec tamper protection (`#74`).

### Added & Fixed
- **Atomic Locked Node-Level `[SpecPreEditContext]` Receipts (`sdid/_spec_decision_meta.py`, `sdid/rule0_plugin.py`, `tests/test_pre_edit_context_receipts.py` — PR #69, closes #68):**
  - Replaced unlocked per-file receipt writes with cross-platform advisory-locked (`fcntl.flock` / `msvcrt.locking`) atomic read-merge-write (`load_context_receipts()`, `merge_and_save_context_receipts()`), preventing concurrent parallel `edit_file` hooks from clobbering sibling receipts.
  - Added `spec_fingerprint`-bound owning-SDID-node receipt caching (backwards-compatible `schema_version: 1` JSON with `paths` + `nodes`) across session hooks and `sdid spec --context-for <path_or_node>` CLI pre-warming, while requiring all owning nodes on multi-owner files, refusing symlinks/junctions, and always checking `[SpecUnmappedTarget]` before consulting the cache.
- **Fail-Closed Prose Code-Ref Hygiene & Leaf-Doc Bloat Policies (`sdid/config.py`, `sdid/_spec_gaps.py`, `sdid/_spec_validators.py`, `sdid/spec.py`, `sdid/rule0_plugin.py` — PR #75, closes #70, #72):**
  - Added `prose_code_ref_hygiene_policy` (`"off" | "advise" | "enforce"`, backwards-compatible with legacy `prose_code_ref_hygiene: true` → `"advise"`), `max_prose_code_refs_per_doc` (default `2`), `--check-prose-code-ref-hygiene`, wildcard `strict_src_dirs` glob matching in prose (including emphasized globs), and explicit `## Anti-Specs (Do Not Rebuild)` scanning + guidance.
  - Added `leaf_doc_max_bytes_policy` (`"off" | "advise" | "enforce"`, default `"advise"`), `leaf_doc_max_bytes` (default `16384`), and `--check-leaf-doc-size`, wired into `sdid spec --check`, `SdidPlugin.on_verify()`, and `SdidPlugin.on_check_diff()` while excluding `spec/references/*-REF.md`.
- **Spec-Gap Signal Split, `--ack-gaps` Watermarks & Scorecard Budget (`sdid/_spec_gaps.py`, `sdid/_spec_scorecard.py`, `sdid/spec.py` — PR #75, closes #71):**
  - Split `cold_start_read` (no prior session lookup) from `post_spec_fallback_read` (post-lookup code fallback) while retaining backward-compatible aggregation of historical `code_fallback_read` JSONL rows.
  - Added `sdid spec --ack-gaps [--node NODE_ID ...] [--all]` appending metadata-only `kind="gap_backfilled"` watermarks honored monotonically by `summarize_spec_gaps()`, plus optional `min_self_sufficiency_pct` and `--scorecard --fail-on-budget-breach`.
- **Retired Decisions, Stale Links, Co-Amendments, Dead Links & Companion `-REF.md` Coverage (`sdid/_spec_validators.py`, `sdid/_spec_analysis.py`, `sdid/_spec_contracts.py`, `sdid/_spec_review_pillars.py` — PR #75, closes #73):**
  - Supported both Option A (`CAP.retired_decisions: [...]`) and Option B (one-way `DEC.capabilities` for `rejected`/`superseded` decisions) in `[CrossLink]`, keeping retired `anti_specs` indexed into `spec_graph.json` and `--context-for <path>` while failing closed if active decisions are placed in `retired_decisions`.
  - Added `stale_decision_link_policy` (`"off" | "warn" | "enforce"`, default `"warn"`), `review-pack` `co_amendment_prompts` when `DEC-*` changes without linked `CAP-*`/`*-REF.md`, `--check-spec-links` (`[SpecBrokenLink]`, rejecting `file://` and catching symlink cycles), and opt-in `behavior_coverage_include_companion_refs` with actionable hints on `BehaviorCoverageUndocumented`.
- **Diff-Bound Editorial Hygiene Amendment Manifest & Safe H2 Placement (`sdid/_spec_diff_audits.py`, `sdid/_spec_review_pillars.py`, `standards/SDID.md` — PR #75, closes #74):**
  - Added `--editorial-amendment-manifest <path>` bound to canonical `diff_sha256` + strict integer Mode B cold-audit attestation (`p0=0, p1=0`) while continuing to fail closed (`[SpecEditorialManifestViolation]`) on any `anti_specs` (frontmatter or CommonMark fence-aware H2 body), `reopen_triggers`, or `status` mutation or accepted-spec deletion.
  - Documented mandatory `## Editorial Hygiene Amendments` H2 placement in `standards/SDID.md` and added actionable H2-placement guidance in anti-spec tamper diagnostics.

### Upgrade Notes
- **Drop-in minor release (`0.11.1` → `0.12.0`):** Zero breaking CLI, schema, or compiled-index changes; classic SDID repositories not opting into `retired_decisions` or new policies produce byte-identical `spec_graph.json` and `SPEC_INDEX.md`.
- **All new fail-closed enforcement policies are opt-in:** Set `prose_code_ref_hygiene_policy: "enforce"`, `leaf_doc_max_bytes_policy: "enforce"`, `stale_decision_link_policy: "enforce"`, `check_spec_links: true`, `behavior_coverage_include_companion_refs: true`, or `min_self_sufficiency_pct` under `spec` in `.agents/sdid.json` (or `plugins.sdid.spec` in `.agents/rule0.json`) when ready.
- **Recommended companion trio:** `pip install -U "rule0==2.3.3" "rule0-sdid==0.12.0" "rule0-poweruser==0.2.5"`.

## 0.11.1 (2026-12-26)

Drop-in patch release adding `RULE0_DISABLE_TELEMETRY=1` suppression in spec-gap telemetry writers so hermetic test suites and automated programmatic `--context-for` callers never pollute `<common_gitdir>/rule0_spec_gaps.jsonl` (PR #66).

### Added
- **Explicit Telemetry Opt-Out (`sdid/_spec_gaps.py`, `tests/test_design_first_qa_spec_gaps.py` — PR #66):**
  - Added `is_spec_gap_telemetry_disabled()` (`os.environ.get("RULE0_DISABLE_TELEMETRY") == "1"`) and guarded `append_spec_gap_event()` so all spec-gap event types (`spec_lookup`, `search_miss`, `code_fallback_read`, `manual_gap`) short-circuit cleanly with zero disk writes when suppressed.

### Upgrade Notes
- **Drop-in patch release (`0.11.0` → `0.11.1`):** Zero breaking CLI, schema, or compiled-index changes.
- **Hermetic test isolation:** Set `os.environ.setdefault("RULE0_DISABLE_TELEMETRY", "1")` in your repository's pytest `conftest.py` to prevent test runs from writing synthetic events into `.git/rule0_spec_gaps.jsonl` and `.git/rule0_friction.jsonl`.
- **Recommended companion trio:** `pip install -U "rule0==2.3.1" "rule0-sdid==0.11.1" "rule0-poweruser==0.2.2"`.

## 0.11.0 (2026-12-26)

Minor feature release adding the **Design-First Q&A & Code-Fallback = Spec Gap** standard (`standards/SDID.md` §17), opt-in local metadata-only Spec-Gap telemetry (`--search` miss capture, `--record-gap`, strictly non-blocking `SdidPlugin.on_read_tool_use()` read-before-spec advisories, `[SdidBackfillGap]` in `on_advise()`, Spec Self-Sufficiency in `--scorecard`), opt-in prose code-reference hygiene (`#63`, paired with `rule0 v2.3.0`), and Pre-Release Zero-Context Cold Audit hardening.

### Added
- **Design-First Q&A Standard & Opt-In Spec-Gap Telemetry (`standards/SDID.md`, `sdid/_spec_gaps.py`, `sdid/config.py`, `sdid/spec.py`, `sdid/rule0_plugin.py`, `sdid/_spec_scorecard.py`, `spec/schemas/sdid_config.schema.json`, `tests/test_design_first_qa_spec_gaps.py` — PR #64, closes #63):**
  - Codified the 3-step Design-First Q&A protocol and Code-Fallback = Spec Gap backfill rule in `standards/SDID.md` §17 (keep `spec/` behavioral and architectural, not a code mirror).
  - Added three opt-in, default-off config keys with fail-closed validation: `spec.spec_gap_telemetry` (`bool`, default `false`), `spec.search_miss_score_threshold` (finite float `>= 0.0`, default `0.0`), and `spec.prose_code_ref_hygiene` (`bool`, default `false`).
  - Wired `sdid spec --search` lookup & miss logging (attributing `owner_nodes` across all spec kinds), `sdid spec --context-for` lookup receipts, and `sdid spec --record-gap --topic "<topic>" [--files ...]` CLI mapped to `system_graph.json` `NODE-*` IDs — writing strictly metadata-only, path/secret-scrubbed, symlink-safe (`O_NOFOLLOW`) JSONL records to `<common_gitdir>/rule0_spec_gaps.jsonl`.
  - Added strictly non-blocking `SdidPlugin.on_read_tool_use()` (and read-tool passthrough in `on_pre_tool_use()`), with file-locked per-session node cooldown/deduplication, exact per-session lookup propagation via `--session-id` / `RULE0_SESSION_ID` / `ANTIGRAVITY_CONVERSATION_ID` / `CLAUDE_SESSION_ID`, `PreToolUse` shell-command & `spec/`-read lookup stamping (zero global TTL files or cross-tab bleed), and fail-open config/path guards.
  - Added `[SdidBackfillGap]` (`sdid_backfill_gap`) and opt-in `sdid_prose_code_ref_hygiene` (BOM-safe, multi-backtick-fence-safe, custom `hazards_dir`-aware) to `SdidPlugin.on_advise()`, and added `spec_self_sufficiency` / `code_fallback_rate_pct` to `sdid spec --scorecard`.

### Upgrade Notes
- **Drop-in minor release (`0.10.0` → `0.11.0`):** Zero breaking CLI, schema, or compiled-index changes. All new telemetry and hygiene features default to `false` with zero runtime overhead.
- **Config placement with `rule0`:** In standalone `.agents/sdid.json`, set `spec_gap_telemetry`, `search_miss_score_threshold`, and `prose_code_ref_hygiene` under top-level `"spec": { ... }`. In shared `.agents/rule0.json`, place them under `"plugins": {"sdid": {"spec": { ... }}}` (or flat under `"plugins": {"sdid": { ... }}`) alongside `"rule0": {"pre_read_hook": true}`.
- **Recommended companion pair:** Pair `rule0-sdid==0.11.0` with `rule0==2.3.0` (`pip install -U "rule0==2.3.0" "rule0-sdid==0.11.0" && rule0 sync --repo-root . --show-upgrade-notes`, or `git -C .sdid fetch --tags && git -C .sdid checkout v0.11.0`).

## 0.10.0 (2026-12-26)

Minor feature release adding proactive `SdidPlugin.on_advise()` burn-down & unmapped-sibling signals (`#59`), ML hill-climbing unmined FP-gap & §7 gate advisories (`#60`), opt-in `EVAL-*.md` `requires_fp_error_audit` enforcement (`#60`), and Pre-Release Zero-Context Cold Audit hardening.

### Added
- **Actionable `numeric_audit_ratchet` Burn-Down & Unmapped Sibling Advisories (`sdid/_spec_advise.py`, `sdid/rule0_plugin.py`, `tests/test_advise_burndown_and_ml_gates.py` — PR #61, closes #59):**
  - Added `sdid_numeric_ratchet_burndown` (`medium`, Level 2) in `SdidPlugin.on_advise()` reporting exact remaining `bounds_allowlist` and `units_allowlist` counts (split schema vs. Markdown), file counts, and top files whenever active allowlists are non-empty (suppressed when empty or disabled).
  - Added `sdid_unmapped_sibling_modules` (`low`/`medium`, Level 2) surfacing unmapped sibling source files in partially-enumerated `system_graph.json` directories (`>= 2` explicit concrete files, honoring `spec.source_extensions`, `module_coverage_ignore_globs`, and per-extension wildcard-glob suppression for polyglot repos).
- **Proactive ML Unmined FP-Gap, §7 Gate Advisories & Opt-In `requires_fp_error_audit` (`sdid/_spec_advise.py`, `sdid/_spec_evals.py`, `sdid/spec.py`, `sdid/rule0_plugin.py`, `tests/test_advise_burndown_and_ml_gates.py` — PR #61, closes #60):**
  - Added `sdid_ml_unmined_fp_gap` (`medium`, Level 2) in both `SdidPlugin.on_advise()` and `sdid spec --hill-climb` when an `ml_dataset` `EVAL-*.md` track is `below_goal` on FP/precision metrics without a subsequent verified `mining_round`, respecting the §6 multi-round capacity-wall stop rule.
  - Added `sdid_eval_missing_warmstart_or_selection_gate` (`medium`, Level 2) in `SdidPlugin.on_advise()` when `ml_dataset` tracks with warm-start runs (`pretrain_weights`) or operational `project_goals` omit `reject_noop_warmstart_export: true`, `selection_metric_allowlist`, `hard_negative_metrics`, or `requires_hard_negative_audit: true` (including repos with custom `spec.evals_dir`).
  - Added opt-in `requires_fp_error_audit` boolean metadata field on `EVAL-*.md` (default `false`, omitted from `spec_graph.json` when absent) enforcing train/val-only `fp_audit_summary` / `fp_error_audit` on promoted runs and failing closed on missing artifacts, type-mismatched split metadata, or locked holdout/test leaks (`[EvalFPErrorAuditMissing]`, `[EvalFPErrorAuditInvalid]`, `[EvalFPErrorAuditHoldoutLeak]`) with repo-confined ledger path discovery.

### Upgrade Notes
- **Drop-in minor release (`0.9.2` → `0.10.0`):** Zero breaking CLI, schema, or compiled-index changes. Classic SDID repos and existing `EVAL-*.md` files remain byte-identical until opting into `requires_fp_error_audit: true`.
- **Recommended companion pair:** Pair `rule0-sdid==0.10.0` with `rule0==2.2.0` so all 4 new SDID advisories group cleanly under `rule0 guard --advise` (**Actionable Burn-Down / Hygiene Follow-Ups** vs. **Config Opt-Ins**).
- Upgrade via `pip install -U "rule0-sdid==0.10.0"` (or `pip install -U "rule0[sdid]==2.2.0" "rule0-sdid>=0.10.0"`, or `git -C .sdid fetch --tags && git -C .sdid checkout v0.10.0`).

## 0.9.2 (2026-12-26)

Drop-in documentation & guidance patch release adding schema-pinning, always-on `--context-for`, and public-contract verification guidance calibrated from the 64-run paired SDID causal ablation, plus a concise "Why Mechanical Specs vs. a Static `DESIGN.md`?" README summary.

### Documentation & Guidance
- **Quality-First SDID Guidance (`standards/SDID.md`, `skills/spec-distill-and-audit/SKILL.md` — PR #56):**
  - Added Layer 2 schema-pinning guidance (`spec/schemas/*.schema.json` + `plugins.sdid.runtime_schema_command` + `--check-boundary-schemas` over prose-only field descriptions), Section 5 public-contract `verification_tests` guidance, and Section 6 always-on `--context-for` pre-edit guidance.
- **Empirical Evidence README Update (`README.md` — PR #57):**
  - Added the **Why Mechanical Specs vs. a Static `DESIGN.md`?** section summarizing the 5 concrete advantages of mechanically enforced specs with links to the open-source ablation harness and anonymized 64-run report in `rwalsh849/rule0-poweruser`.

### Upgrade Notes
- **Drop-in patch release (`0.9.1` → `0.9.2`):** Zero breaking CLI, schema, or compiled-index changes.
- Upgrade via `pip install -U "rule0-sdid==0.9.2"` (or `pip install -U "rule0[sdid]==2.1.2" "rule0-sdid>=0.9.2"`, or `git -C .sdid fetch --tags && git -C .sdid checkout v0.9.2`).

## 0.9.1 (2026-12-26)

Drop-in patch release eliminating `enforce_si_units` Markdown false positives (hex digests, inline prose keywords, algebraic expressions), recognizing SI-suffixed parameter identifiers, extending `spec.numeric_audit_ratchet` to Markdown literals with PR-diff strictness, and expanding `VALID_SI_UNITS` (`#53`).

### Fixed
- **Markdown SI Unit False Positives, SI-Suffixed Parameters & Markdown Ratchet (`sdid/_spec_numeric.py`, `tests/test_numeric_bounds_si_units.py` — PR #54, closes #53):**
  - Tightened `_MD_ASSIGN_RE` and added post-match filtering to ignore hex literals (`0x...`) / `>= 6`-char hex/SHA-256 digests (`0c88362b...`), inline prose/control keywords (`if`, `else`, `and`, `or`, `to`, `for`, `in`, `per`, etc.), and algebraic expressions (`2ax`, `3*mu`, `4 * delta`).
  - Automatically recognized unambiguous SI/physical/computing parameter suffixes (`_m`, `_s`, `_ms`, `_hz`, `_mps`, `_mps2`, `_rad`, `_deg`, `_kg`, `_v`, `_a`, `_w`, `_dbm`, `_px`, `_pct`, `_count`, `_kib`, `_mib`, `_gib`, etc.) when no trailing unit is present while still failing closed on explicit unrecognized units.
  - Extended `spec.numeric_audit_ratchet` (`units_allowlist`) to support Markdown literal keys (`<rel>#<param>`, `<rel>:<line>#<param>`, `<rel>#*`) while stripping the brownfield ratchet on newly added or modified Markdown lines in PR diffs.
  - Expanded `VALID_SI_UNITS` with `dBm`, `W/m^2`, `J/m^2`, `1/m`, `m/px`, `KB`, `MB`, `GB`, `TB`, `KiB`, `MiB`, `GiB`, and `TiB`.

### Upgrade Notes
- **Drop-in patch release (`0.9.0` → `0.9.1`):** Zero breaking CLI, schema, or compiled-index changes; brownfield repos enabling `enforce_si_units: true` can now grandfather untouched historical Markdown literals in `spec.numeric_audit_ratchet` (`units_allowlist`).
- Upgrade via `pip install -U "rule0-sdid==0.9.1"` (or `pip install -U "rule0[sdid]==2.1.1" "rule0-sdid>=0.9.1"`, or `git -C .sdid fetch --tags && git -C .sdid checkout v0.9.1`).

## 0.9.0 (2026-12-26)

Pure-stdlib BM25F lexical search (`sdid spec --search`), compact `SPEC_INDEX.md` diet (`spec.index_mode`), hub-node `--context-for --compact`/`--budget-bytes`, `sdid_spec_index_bloat` advisory, and thinned `rule0` `v2.1.0` `QueueConfig` compatibility.

### Added
- **Pure-Stdlib Lexical `sdid spec --search` & Compact `SPEC_INDEX.md` Diet (`sdid/_spec_search.py`, `sdid/_spec_index.py`, `sdid/spec.py`, `sdid/config.py`, `sdid/rule0_plugin.py`, `tests/test_spec_search.py` — PR #51, closes #50):**
  - Added deterministic BM25F cold-start discovery (`sdid spec --search "<query>" [--top-k N] [--json]`) scoring titles, IDs, paths, tags, and body text across `CAP-*`, `DEC-*`, `CONTRACT-*`, `EVAL-*`, and `HAZ-*` without embeddings or third-party dependencies.
  - Added `spec.index_mode` (`"full"` | `"auto"` | `"compact"`, default `"full"`) so large repositories can keep compiled `SPEC_INDEX.md` concise (`< 24 KB`), plus `sdid_spec_index_bloat` advisory emitted via `SdidPlugin.on_advise()`.
  - Added `--compact` and `--budget-bytes <N>` to `sdid spec --context-for` so hub nodes stay compact while preserving mandatory invariants, hazards, and forbidden dependencies.

### Fixed
- **Thinned `rule0` `v2.1.0` `QueueConfig` Compatibility (`sdid/_spec_pr_backstop.py`):**
  - Resolved custom `queue.local_queue_relpath` across `cfg.queue.local_queue_relpath`, `cfg.queue.extra["local_queue_relpath"]`, and `cfg.plugins["poweruser"]["queue"]["local_queue_relpath"]` so `spec_first` local-queue backstops work seamlessly with both `rule0>=2.1.0` and `rule0-poweruser>=0.2.0`.

### Upgrade Notes
- **100% backwards-compatible minor release (`0.8.0` → `0.9.0`):** `spec.index_mode` defaults to `"full"`, so existing repositories produce byte-identical `SPEC_INDEX.md` and `spec_graph.json` unless opting into `"auto"` or `"compact"`.
- Upgrade via `pip install -U "rule0-sdid==0.9.0"` (or `pip install -U "rule0[sdid]==2.1.0" "rule0-sdid>=0.9.0"`, or `git -C .sdid fetch --tags && git -C .sdid checkout v0.9.0`).

## 0.8.0 (2026-12-25)

SDID Design Survival / Design Redos scorecard (`sdid spec --scorecard` + `SdidPlugin.on_scorecard()`), 4-quadrant Design-vs-Code Redo diagnosis, `owner_node`/`affected_nodes`-scoped Design-Redo Blast Radius, normalized architectural scatter, and optional `EVAL-*`/ledger hill-climbing yield (`#46`).

### Added
- **SDID Design Goodness Scorecard & `SdidPlugin.on_scorecard()` (`sdid/_spec_scorecard.py`, `sdid/spec.py`, `sdid/rule0_plugin.py`, `tests/test_scorecard.py` — PR #47, closes #46; PR #48):**
  - Added pure-stdlib, read-only `build_sdid_scorecard()` / `render_sdid_scorecard_markdown()`, standalone `sdid spec --scorecard [--window-days 30] [--json]`, and `SdidPlugin.on_scorecard()` enrichment for `rule0 scorecard` (strictly tagged `"human_diagnostic_only": true`).
  - Computes strictly right-censored `7d / 14d / 30d` accepted `DEC-*` Design Survival (mechanically separating normal lifecycle progressions & bulk spec-hygiene annotation chores, triggered Twin-Loop reopens citing `reopen_triggers`/`EVAL-*`/ledger, and unplanned design redos), `7d / 14d` `CONTRACT-*` & `spec/schemas/*.json` breaking-change survival, `14d / 30d` `system_graph.json` stability (additive growth vs. module re-homing & `forbidden_deps` relaxations), and `owner_node`/`affected_nodes`-scoped Design-Redo Blast Radius (highlighting Stage-0 zero-blast catches).
  - Computes 4-quadrant Design-vs-Code Redo diagnosis (`target_state`, `cheap_stage0_iteration`, `spec_theater`, `late_design_discovery`), Stage-0 (`S0`) pre-code catch breakdown, `T_design` (`provisional -> accepted` median hours), `>14d` provisional stall rate, architectural scatter (avg `system_graph` nodes + normalized `% of graph` per `feat` commit), `spec/` module coverage %, and optional `EVAL-*`/ledger promotion yield + wasted-run avoidance (`WARMSTART_NOOP_EPOCH0`, `ENV_DRIFT`, split leakage).
- **Pre-Release Zero-Context Cold-Audit Hardening (`sdid/_spec_scorecard.py`, `tests/test_scorecard.py`):**
  - Guarded ledger metric and `code_redos` numeric coercions against `OverflowError` (>308-digit integers) and non-finite `NaN`/`Infinity` values so `--scorecard --json` (`allow_nan=False`) never crashes (Probe 9).
  - Hardened pre-resolve symlink confinement, overlapping `scan_roots` deduplication, dot-directory prefix handling, and file-overlapping standalone redo denominators.

### Upgrade Notes
- **100% backwards-compatible minor release (`0.7.1` → `0.8.0`):** Zero breaking CLI, schema, or compiled-index changes; classic SDID repositories produce byte-identical `spec_graph.json` and `SPEC_INDEX.md`.
- Upgrade via `pip install -U "rule0-sdid==0.8.0"` (or `pip install -U "rule0[sdid]==1.6.0" "rule0-sdid>=0.8.0"`, or `git -C .sdid fetch --tags && git -C .sdid checkout v0.8.0`).
- Run standalone via `sdid spec --repo-root . --scorecard --window-days 30` or automatically paired with `rule0 scorecard --repo-root . --window-days 30` when `rule0>=1.6.0` is installed.

## 0.7.1 (2026-12-25)

- **Node 24-Native GitHub Actions Workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml` — PR #44):**
  - Upgraded CI and release workflows from deprecated Node.js 20 action majors to Node 24-native major releases (`actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `actions/attest-build-provenance@v4`, `softprops/action-gh-release@v3`), eliminating Node.js 20 runner deprecation warnings.

### Upgrade Notes
- **Drop-in patch release (`0.7.0` → `0.7.1`):** Zero breaking CLI, schema, or API changes.
- Upgrade via `pip install -U "rule0-sdid==0.7.1"` (or `pip install -U "rule0[sdid]==1.5.1" "rule0-sdid>=0.7.1"` / `git -C .sdid fetch --tags && git -C .sdid checkout v0.7.1`).

## 0.7.0 (2026-12-25)

Warm-start Epoch-0 no-op export & checkpoint selection-metric alignment guards (`#37`), generalizable external upstream protocol/vendor contract locks with 100% enum-exhaustiveness & fail-closed upgrade diffs (`#38`), and Logic-First / Presentation-as-Projection mechanical tier-inversion guards (`#39`).

### Added
- **Warm-Start Epoch-0 No-Op Export Guard (`WARMSTART_NOOP_EPOCH0`) & Selection-Metric Misalignment Advisory (`SELECTION_METRIC_MISALIGNMENT`) (`sdid/_ledger_hill_climb.py`, `sdid/ledger.py`, `sdid/_spec_evals.py`, `sdid/spec.py`, `standards/ML_HILL_CLIMBING.md` §7 — PR #40, closes #37):**
  - Standardized optional training-provenance & `checkpoint_selection` fields (`pretrain_weights`, `warmup_epochs`, `exported_epoch`, `epochs_completed`, `selection_metric` / `checkpoint_selection.metric`, `allow_noop_warmstart_export`) with fail-closed type/bounds validation (`[LedgerCheckpointSelectionInvalid]`).
  - Emits structured `WARMSTART_NOOP_EPOCH0` warnings in `sdid ledger --verify`, `sdid ledger --hill-climb`, and `sdid spec --hill-climb` when a warm-started non-`rejected_dead_end` run exports `exported_epoch <= math.ceil(warmup_epochs)` without `allow_noop_warmstart_export: true`, with opt-in fail-closed rejection via `--reject-noop-warmstart-export` (CLI) and `reject_noop_warmstart_export: true` (`EVAL-*.md`).
  - Added `check_selection_metric_alignment()`, optional `selection_metric_allowlist` & `primary_metric` on `EVAL-*.md`, and `--selection-metric-allowlist` on `sdid ledger --hill-climb` to flag generic selection metrics conflicting with operational goals (reminding operators to select checkpoints strictly on validation splits, never locked holdouts).
- **External Upstream Protocol & Vendor Contract Locks (`sdid/external_contracts.py`, `sdid/config.py`, `sdid/spec.py`, `sdid/rule0_plugin.py`, `sdid/_spec_review_pillars.py`, `standards/SDID.md` §15 — PR #41, closes #38):**
  - Added pure-stdlib `sdid.external_contracts` library API (`load_external_lock`, `verify_external_locks`, `verify_enum_exhaustiveness`, `diff_external_lock`, `extract_external_spec`, `register_external_extractor`, `render_external_diff_markdown`) for canonical `spec/external_contracts.lock.json` pinning `pinned_version`, `source_sha256`, `messages_or_schemas` (fields & `crc_extra`/checksums), `error_and_status_enums` (standard & bitmask), and 100% exhaustive `dispositions` (`handle` | `fail_closed` | `explicit_ignore` with mandatory rationale and polyglot Rust `.rs` + Python `.py` handler symbol verification).
  - Added built-in (`normalized_json`, `json_schema`, `xml_dialect` rejecting `<!DOCTYPE`/`<!ENTITY`, `tabular`) and pluggable extractors, CLI flags `--check-external-locks` and `--diff-external-lock <CONTRACT_ID> --candidate <PATH>`, plus automatic opt-in verification in `SdidPlugin.on_verify()` and `on_review_pack()` Pillar 1 whenever `spec/external_contracts.lock.json` is present.
- **Logic-First / Presentation-as-Projection Principle & Mechanical Tier-Inversion Guards (`sdid/_spec_validators.py`, `sdid/_spec_analysis.py`, `sdid/config.py`, `sdid/spec.py`, `sdid/rule0_plugin.py`, `standards/SDID.md` §16 — PR #42, closes #39):**
  - Codified the Logic-First / Presentation-as-Projection principle and added the "Authoritative Logic Owner vs. Presentation Projection" check to the `DEC-*.md` template in `standards/SDID.md`.
  - Added `validate_logic_first_decision_scope()` (`[SpecTierInversionDecision]`, advisory by default; fail-closed under `spec.enforce_logic_first_decisions: true` or `--check-tier-inversion`; opt-out via `advisory_only: true` on `DEC-*.md`) and opt-in `audit_interface_raw_ingest_imports()` (`[SpecTierInversionImport]` via `spec.raw_ingest_modules` / `spec.authoritative_domain_layers`, enforced in `--check-tier-inversion`, `--check-graph-imports`, `SdidPlugin.on_check()`, and `SdidPlugin.on_verify()`).

### Upgrade Notes
- **100% backwards-compatible minor release (`0.6.0` → `0.7.0`):**
  - All new config fields (`spec.external_contracts_lock`, `spec.enforce_logic_first_decisions`, `spec.raw_ingest_modules`, `spec.authoritative_domain_layers`) and `EVAL-*.md` fields (`reject_noop_warmstart_export`, `selection_metric_allowlist`, `primary_metric`) are strictly opt-in; classic SDID repositories produce byte-identical compiled `spec_graph.json` and `SPEC_INDEX.md`.
  - External contract lock verification auto-activates only when `spec/external_contracts.lock.json` exists or `spec.external_contracts_lock` is explicitly configured.
  - Upgrade via `pip install -U "rule0-sdid==0.7.0"` (or `pip install -U "rule0[sdid]==1.4.1" "rule0-sdid>=0.7.0"` / `git -C .sdid fetch --tags && git -C .sdid checkout v0.7.0`).

## 0.6.0 (2026-12-25)

Review-pack train-aware fix, gitignored `evidence_refs` rejection, local-vs-CI `[SpecApiDrift]` parity, brownfield `env_provenance` / dirty-tree ratchet, champion-aware suite/phase ledger resolution, mechanical `--hill-climb` analyzers, and hard-negative mining holdout-isolation & recall-collapse guards (PR #35, closes #32, #33, #34).

### Fixed
- **Missing Review-Pack Helpers in Train-Aware `spec_first` Audit (`sdid/_spec_review_pillars.py` — PR #35, closes #32):** Defined `collect_diff_name_status` and `is_under_any_dir_prefix` in `sdid/_spec_review_pillars.py`, fixing `NameError` crashes in `_audit_spec_first_train_aware()` on multi-commit / `--no-ff` merge-train PRs.
- **Ledger Suite/Champion Resolution in Twin-Loop Evaluators (`sdid/_spec_evals.py` — PR #35, closes #34):** Resolved ledger rows by `best_so_far.run_id`, `eval_suite`/`suite`, and `phase` fallback using `flatten_numeric_metrics()` for nested metrics, and prioritized `promoted` / non-`rejected_dead_end` rows so negative experiments never clobber active champions.
- **Stage-2 `Spec-Ref` Provisional-Spec Recognition in `audit_spec_api_drift` (`sdid/_spec_diff_audits.py` — PR #35, refs #33):** Honored `spec_first` Stage-2 commits citing an active node-linked `provisional` `DEC-*` or `draft` `CAP-*` via `Spec-Ref:` while keeping `accepted` specs and uncited diffs strictly fail-closed.

### Added
- **Gitignored `evidence_refs` Rejection & Local-vs-CI `[SpecApiDrift]` Parity (`sdid/_spec_decision_meta.py`, `sdid/rule0_plugin.py` — PR #35, closes #33):**
  - `validate_decision_evidence_refs()` fails closed when a `doc:`/`test:`/`audit:` reference points to a `.gitignore`d untracked file inside a Git repository, catching local-only references before they break clean CI checkouts.
  - `SdidPlugin.on_verify()` now runs `audit_spec_api_drift()` when `base_ref` is available (non-staged), closing the local `rule0 verify` vs CI `PR Review Pack` `[SpecApiDrift]` mismatch.
- **Brownfield `env_provenance` / Dirty-Tree Ratchet & Mechanical `--hill-climb` Analyzers (`sdid/config.py`, `sdid/ledger.py`, `sdid/_ledger_hill_climb.py`, `sdid/_spec_evals.py`, `sdid/_spec_snapshot.py`, `sdid/_spec_validators.py`, `sdid/spec.py`, `sdid/rule0_plugin.py` — PR #35, closes #34):**
  - Added opt-in `LedgerConfig` brownfield grandfathering & scoping fields (`env_provenance_legacy_run_ids`, `env_provenance_required_phases`, `env_provenance_exempt_phases`, `env_provenance_required_run_kinds`, `env_provenance_exempt_run_kinds`, `forbid_dirty_tree_legacy_run_ids`) and matching CLI flags on `sdid ledger --verify`, while always verifying any `env_provenance` block that *is* present fail-closed against tampering.
  - Verified non-`unverified` `best_so_far.run_id` entries against configured ledgers during `validate_spec(..., verify_ledger=True)` and rejected `best_so_far.status == "meets_goal"` citing `rejected_dead_end` runs.
  - Added `sdid spec --hill-climb [--node <id>] [--stagnation-threshold N] [--fail-on-goal-gap] [--json]` and standalone `sdid ledger --ledger <path> --hill-climb [--suite S] [--phase P] [--objective O] [--goal G]` to evaluate promotion candidates (`project_goals`, `objective`, `tie_breaker`, `min_margin`, `split_audit`, `hard_negative_audit`, `ENV_DRIFT`) and flag capacity-wall stagnation streaks (`ML_HILL_CLIMBING.md` §4), plus `SdidPlugin.on_advise()` hill-climbing advisories.
  - **Hard-Negative Mining Provenance & Recall-Collapse Guards (`sdid/split_audit.py`, `sdid/ledger.py`, `sdid/_spec_evals.py`, `standards/ML_HILL_CLIMBING.md` §6 — PR #35, closes #34):**
    - Added canonical SHA-256 `audit_hard_negative_mining()` / `verify_hard_negative_audit_block()` and `sdid split-audit --mined-manifest ... --eval-manifest ...` verifying train-only mining provenance (`source_split` not eval/holdout, `mined_from_groups ∩ eval_groups == ∅`, zero content/perceptual hash overlaps, `mining_round`, and `negative_ratio`); verified fail-closed whenever `hard_negative_audit` is present on ledger rows.
    - Added opt-in `EVAL-*.md` fields `hard_negative_metrics`, `positive_anchor_metrics`, `max_anchor_regression`, and `requires_hard_negative_audit` so `sdid spec --hill-climb` mechanically blocks candidates exhibiting `recall_collapse_on_hn_mining`, `positive_anchor_regression`, or missing/invalid `hard_negative_audit`.

### Upgrade Notes
- **Backwards-compatible minor release (`0.5.1` → `0.6.0`):** All new `LedgerConfig` scoping keys default to `()`, all new `EVAL-*` hard-negative fields are strictly opt-in, and classic SDID repositories produce byte-identical compiled `spec_graph.json` and `SPEC_INDEX.md`.
- Repositories with `.gitignore`d untracked files referenced by `DEC-*.md` `doc:`/`test:`/`audit:` `evidence_refs` will now fail closed locally before CI breaks; replace those refs with tracked files or `run:`/`issue:`/`pr:` references.
- `rule0 verify` (non-staged with a `base_ref`) now surfaces `[SpecApiDrift]` violations locally matching CI `PR Review Pack`.
- Upgrade via `pip install -U "rule0-sdid==0.6.0"` (or `pip install -U "rule0[sdid]==1.4.1" "rule0-sdid>=0.6.0"` / `git -C .sdid fetch --tags && git -C .sdid checkout v0.6.0`).

## 0.5.1 (2026-12-24)

Hygiene, self-dogfooding, and CI test-audit release covering CLI capability parity, timing budgets, `pytest` helper collection, `compute_watch_paths_sha256` cache exclusions, and `[SilentSwallower]` cleanup.

### Fixed
- **Pytest Collection of Imported AST Helper (`sdid/_spec_parity.py` — PR #28, closes #25):** Marked `test_node_has_negative_assertion.__test__ = False` so plain `python3 -m pytest` passes cleanly without `-k` exclusions.
- **Guard `[SilentSwallower]` Cleanup & Dogfood Config (`sdid/_spec_evals.py`, `sdid/_spec_numeric.py`, `sdid/config.py`, `sdid/rule0_plugin.py`, `.agents/rule0.json` — PR #22, closes #20):** Resolved 4 `[SilentSwallower]` hits and wired `.agents/rule0.json` with CI `rule0 guard --check --no-cache`.
- **Eval Watch-Path Hashing (`sdid/_spec_evals.py` — PR #21, closes #19):** Skipped `__pycache__` / `.pytest_cache` / bytecode files in `compute_watch_paths_sha256` so repeated runs do not churn hashes.

### Added
- **`cli_entrypoint` Capability Spec (`spec/capabilities/CAP-006.md`, `spec/architecture/system_graph.json`, `tests/test_cli.py` — PR #26, closes #23):** Brought `rule0-sdid` to 100% node-to-capability coverage (`0` `sdid_unspecd_graph_nodes` advisories).
- **CI Test Timing Budgets & Static Audit (`.agents/rule0.json`, `.github/workflows/ci.yml` — PR #27, closes #24):** Configured `test_audit` budgets (`max_total_seconds: 90.0`, `max_test_seconds: 6.0`, `check_sleep_calls: true`) and enforced `rule0 test-audit --run-unittest --check-static --fail-on-budget --fail-on-static` in CI (`0` `--advise` recommendations).

### Upgrade Notes
- **Drop-in patch release (`0.5.0` → `0.5.1`):** Zero breaking changes. Upgrade via `pip install -U "rule0-sdid==0.5.1"` (or `pip install -U "rule0[sdid]==1.2.1"` / `git -C .sdid fetch --tags && git -C .sdid checkout v0.5.1`).

## 0.5.0 (2026-12-24)

Governed cross-component & cross-team contracts (`CAP-005`, `DEC-004`, `rwalsh849/rule0-sdid#13`) and contract-driven external boundary JSON-Schema validation & bounds parity (`rwalsh849/rule0-sdid#7`).

### Added
- **Governed Cross-Component & Cross-Team Contracts (`sdid/_spec_contracts.py`, `sdid/spec.py`, `sdid/_spec_analysis.py`, `sdid/_spec_assurance.py`, `sdid/_spec_review_pillars.py`, `sdid/rule0_plugin.py`, `standards/SDID.md` §14 — closes #13):**
  - **Zero-Migration Baseline:** Plain-Markdown `CONTRACT-*.md` files without YAML frontmatter remain 100% valid while deriving implicit cross-node blast radius via `CAP-*.md` references in `--context-for`.
  - **Opt-In Structured `CONTRACT-*.md` Frontmatter & Contract Anti-Contracts:** Supports SemVer `version`, `producer_node`/`consumer_nodes`, optional `producer_team`/`consumer_teams`, AST-verified `producer_verification_tests` & `consumer_verification_tests`, `deprecations`, `consumer_acks`, and contract-level anti-contracts (`forbidden_consumers` enforced with `[SpecContractForbiddenConsumer]` + behavioral `anti_specs` surfaced to producer and consumer agents).
  - **Mechanical Breaking-Change Classifier & Option A Gate (`--check-contracts --base-ref <ref>`):** Classifies JSON Schema diffs (`additive` vs. `breaking` across properties, `exclusiveMinimum`/`exclusiveMaximum`, `$defs`/`definitions`, `allOf`/`anyOf`/`oneOf`, `patternProperties`, and units) and behavioral section edits. Enforces Option A on breaking changes (major SemVer bump + both producer & consumer tests updated + explicit `consumer_acks`), detects deleted/downgraded governed contracts and removed/renamed schemas, and auto-escalates breaking contract diffs to Tier 2 in `rule0 review-pack`.
  - **Phase 2 Cross-Repo IP-Safe Contract Lockfiles (`--export-contract-lock` / `--verify-contract-lock`):** Atomic, symlink-safe SHA-256 lockfile export and strictly repo-confined consumer verification (`[SpecContractLockDrift]`, `[SpecContractForbiddenConsumer]`, `[SpecContractBreakingChange]`).
- **Contract-Driven External Boundary JSON-Schema Validation & Parity (`sdid/_spec_numeric.py`, `sdid/config.py`, `sdid/spec.py` — closes #7):**
  - Added opt-in `spec.boundary_schemas`, `spec.runtime_schema_command`, and `--check-boundary-schemas` enforcing finite `[min, max]` bounds (`[SpecBoundaryNumericBounds]`), SI units (`[SpecBoundarySIUnit]`), brownfield `numeric_audit_ratchet` (`#` key separator), and Spec-to-Boundary Parity (`[SpecSchemaCodeBoundsDrift]`, including Pydantic v2 `Optional[T]` `anyOf` branches and `exclusiveMinimum`/`exclusiveMaximum`).

### Upgrade Notes
- **100% backwards-compatible minor release (`0.4.2` → `0.5.0`):** Existing plain-Markdown `CONTRACT-*.md` files without frontmatter and repos without `boundary_schemas`/`runtime_schema_command` experience zero breaking changes.
- Upgrade via `pip install -U "rule0-sdid==0.5.0"` (or `pip install -U "rule0[sdid]==1.2.0"` / `git -C .sdid fetch --tags && git -C .sdid checkout v0.5.0`).

## 0.4.2 (2026-12-24)

Fixed globbed `spec.ledger_paths` confinement (`PosixPath` passed to `resolve_inside_root`) and `--export-assurance-brief --ledger-path <path>` `list[str]` `TypeError` (`rwalsh849/rule0-sdid#12`).

### Fixed
- **Globbed `spec.ledger_paths` Support in Assurance Briefs (`sdid/_spec_assurance.py`):** Switched `_discover_confined_ledger_files()` to `glob.glob(..., recursive=True)` + `ensure_path_inside_root(resolved_fp, root, ...)` (matching `resolve_ledger_paths()` in `sdid/_spec_validators.py`), so globbed ledger patterns like `evals/*/experiment_ledger.jsonl` resolve cleanly while escaping symlinks still fail closed.
- **CLI `--ledger-path` Forwarding (`sdid/spec.py`):** Passed `ledger_paths=args.ledger_path` (a `list[str]` from `action="append"`) to `export_assurance_brief()` instead of `Path(args.ledger_path)`, fixing `TypeError` when combining `--export-assurance-brief` with `--ledger-path`.
- Added regression tests in `tests/test_assurance_brief.py` covering globbed `spec.ledger_paths`, `SdidPlugin.on_assurance_brief()`, CLI `--ledger-path`, and escaping symlink rejection.

### Upgrade Notes
- **Drop-in patch release (`0.4.1` → `0.4.2`):** Zero breaking changes. Repositories using globbed `spec.ledger_paths` or passing `--ledger-path` with `--export-assurance-brief` should upgrade via `pip install -U "rule0-sdid==0.4.2"` (or `pip install -U "rule0[sdid]"`).

## 0.4.1 (2026-12-23)

Fixed `[AssuranceLeakGuard]` failing closed on valid `spec/decisions/DEC-*.md` documents containing `DEC_FLAT_MAPPING_KEYS` (`operating_envelope:` or `best_so_far:`) during `sdid spec --export-assurance-brief` and composed `rule0 assurance-brief`.

### Fixed
- **Decision Flat-Mapping Frontmatter Parsing in Assurance Leak Screening (`sdid/_spec_assurance.py`):** Passed `flat_mapping_keys=DEC_FLAT_MAPPING_KEYS` when parsing `DEC-*.md` files in `_collect_sensitive_leak_corpus()`, matching `sdid/_spec_validators.py` and all other `DEC-*.md` frontmatter parsers.
- **Enhanced Leak Screening for Decision Metadata (`sdid/_spec_assurance.py`):** Added leak-corpus screening for `operating_envelope` keys/string values, `best_so_far` `run_id`/`note`/values, and `regime_graduation` slices/notes across all redaction tiers so `public`/`partner`/`auditor` briefs cannot leak proprietary decision metadata while remaining fail-closed on malformed frontmatter.
- Added positive and negative regression tests in `tests/test_assurance_brief.py` covering `best_so_far`, `operating_envelope`, and `regime_graduation` across `public`, `partner`, and `auditor` tiers.

### Upgrade Notes
- **Drop-in patch release (`0.4.0` → `0.4.1`):** Zero breaking changes. Consumer repositories using `best_so_far:` or `operating_envelope:` in `DEC-*.md` should upgrade via `pip install -U "rule0-sdid==0.4.1"` (or `pip install -U "rule0[sdid]"`).

## 0.4.0 (2026-12-23)

IP-Safe Requirements Assurance Briefs (`sdid spec --export-assurance-brief`), strict per-tier allowlist projection (`public` | `partner` | `auditor`), cryptographic `spec_tree_sha256` attestation, fail-closed `[AssuranceLeakGuard]`, and `SdidPlugin.on_assurance_brief()` composition seam (`CAP-004`, `DEC-003`, `rwalsh849/rule0-sdid#8`).

### Added
- **IP-Safe Requirements Assurance Brief (`sdid/_spec_assurance.py`, `sdid/spec.py`):**
  - Added `sdid spec --export-assurance-brief [--redaction-level public|partner|auditor] [--format md|json] [--output PATH] [--forbid-terms-file PATH] [--allow-dirty]` exporting executive Markdown or JSON metrics across architecture/boundary rigor, 3-Way Parity, FMEA hazard & numeric/SI bounds posture, empirical evaluation/ledger/split-audit maturity, and live gate verification receipts.
  - Binds every brief cryptographically to `spec_tree_sha256` (plus `spec_version`, and `git_commit_sha` at `partner`/`auditor` tiers) for verifiable 1-to-1 NDA audit escalation against a full `SDID_SNAPSHOT`.
  - Fails closed on dirty working trees (`[AssuranceDirtyTree]`) and unverifiable Git state unless `--allow-dirty` is explicitly passed (`certified: false`), verifies canonical `split_audit` `audit_sha256` hashes and ledger integrity, writes `--output` atomically while rejecting symlinks, and enforces post-render `[AssuranceLeakGuard]` over both JSON and Markdown without echoing caller secrets in error logs.
- **Opt-In `public_summary` Metadata (`sdid/_spec_validators.py`):** Added optional `public_summary` on `system_graph.json` nodes and `CAP-*` frontmatter (emitted only at `partner`/`auditor` tiers and omitted when absent so classic specs stay byte-identical).
- **`Rule0Plugin` Composition Hook (`sdid/rule0_plugin.py`):** Implemented `SdidPlugin.on_assurance_brief()` so `rule0 assurance-brief` (`rule0 v1.1.0+`) automatically composes requirements, safety, and evaluation assurance into a single unified brief when `rule0-sdid` is installed.
- Documented the full workflow and redaction model in `standards/SDID.md` §13 and added positive/negative leak-guard, forged-ledger, and symlink-safety tests in `tests/test_assurance_brief.py`.

### Upgrade Notes
- **100% backwards-compatible minor release (`0.3.1` → `0.4.0`):** Existing `spec/` repositories experience zero schema or compiled-output changes (`public_summary` is strictly opt-in).
- Upgrade via `pip install -U "rule0-sdid==0.4.0"` (or `pip install -U "rule0[sdid]"` / `git -C .sdid fetch --tags && git -C .sdid checkout v0.4.0`).

## 0.3.1 (2026-12-23)

Ratified `DEC-002` Option A (`development_track: "engineering" | "research"`) and surfaced node tracks + linked `EVAL-*` contracts in `SPEC_INDEX.md` and `sdid spec --context-for` (`rwalsh849/rule0-sdid#4`).

### Added
- **`SPEC_INDEX.md` `Track` Column (Opt-In):** Renders a `Track` column in `## System Nodes` whenever any node declares `development_track`, while remaining 100% byte-identical for classic SDID repositories that omit `development_track`.
- **`--context-for` Track Badges & Linked `EVAL-*` Surfacing:** `sdid spec --context-for <path_or_id>` now surfaces `` `track=<engineering|research>` `` on nodes declaring `development_track` and attaches linked `## Governed Evaluation Contracts (EVAL-*)` (`evals` in JSON) when matching decisions reference `EVAL-*`.
- Ratified `spec/decisions/DEC-002.md` (`status: accepted`, Option A selected) with positive and negative verification tests in `tests/test_design_development.py`.

### Upgrade Notes
- **Drop-in patch release (`0.3.0` → `0.3.1`):** Classic SDID repositories that do not set `development_track` produce 100% byte-identical `spec_graph.json`, `SPEC_INDEX.md`, and `--context-for` outputs. Repositories declaring `development_track` on `system_graph.json` nodes should re-run `sdid spec --repo-root . --compile-index` after upgrading (`pip install -U "rule0-sdid==0.3.1"` or `pip install -U "rule0[sdid]"`).

## 0.3.0 (2026-12-23)

Opt-in cross-layer numeric `[min, max]` bounds ratchet and SI unit enforcement for robotics, embedded, hardware-control, medical, industrial, and simulation repositories (`rwalsh849/rule0-sdid#3`).

### Added
- **Opt-In Config Toggles & CLI Flags (`sdid/config.py`, `sdid/spec.py`):** Added `spec.enforce_numeric_bounds` (default `false`), `spec.enforce_si_units` (default `false`), and `spec.numeric_audit_ratchet` (optional brownfield JSON baseline path), plus ad-hoc CLI flags `--check-numeric-bounds` and `--check-si-units`.
- **Layer-2 JSON Schema Enforcement (`sdid/_spec_numeric.py`):**
  - `[SpecNumericBounds]`: enforces finite `[min, max]` bounds (`minimum`/`exclusiveMinimum` + `maximum`/`exclusiveMaximum` with `lower <= upper`; rejects one-sided bounds, booleans, `NaN`, and `Inf`).
  - `[SpecSIUnit]`: enforces curated SI/dimensionless unit metadata (`x-si-unit` / `unit`) or legacy non-SI wire units paired with explicit `x-si-equivalent`.
  - `[SpecNumericRatchet]`: supports monotonic brownfield ratchets while immediately enforcing full compliance on any newly added or modified property.
- **Cross-Layer `--check-api-drift` Lockstep (`[SpecBoundsDrift]`):** Flags diffs changing schema numeric bounds or units unless tests under `test_audit.test_dirs` are updated with fail-closed negative boundary assertions (rejecting out-of-range / `NaN` / `Inf` / `bool`) and strips brownfield ratchet exemptions on modified properties.
- **Non-Configurable Markdown Literal Unit Audit (`[SpecLiteralSIUnit]`):** Audits explicit `param = <number>` threshold literals in `spec/` `CAP-*` / `DEC-*` / `CONTRACT-*` Markdown bodies (with inline `sdid-unit-ok` escape hatch) and documented the workflow in `standards/SDID.md` §12.

### Upgrade Notes
- **100% backwards-compatible minor release (`0.2.0` → `0.3.0`):** `enforce_numeric_bounds` and `enforce_si_units` both default to `false`, so existing repositories experience zero behavior changes unless opted in.
- Upgrade via `pip install -U "rule0-sdid==0.3.0"` (or `pip install -U "rule0[sdid]"` / `git -C .sdid fetch --tags && git -C .sdid checkout v0.3.0`).

## 0.2.0 (2026-12-23)

Research-to-Engineering graduation gates, probe-apparatus import isolation, probe-to-production distillation checks, and expanded non-empirical evidence coverage in `--design-maturity` (`rwalsh849/rule0-sdid#1`).

### Added
- **Research → Engineering Node Graduation Gate (`[SpecResearchGraduation]`):** Enforced across `--base-ref <ref>` in `sdid spec --check --base-ref <ref>` and `sdid spec --check-accepted-amendments --base-ref <ref>`. Whenever a `system_graph.json` node transitions from `development_track: "research"` to `"engineering"` (explicit or implicit default), `sdid spec` fails closed unless all owned active `DEC-*` are `status: accepted`, `resolved` (no `below_goal`, `stale`, `blocked_upstream`, `provisional`, or `pending_decision`), empirically backed (`run:`/`test:` when non-empirical refs exist), strongly grounded (no `synthetic` / `uncalibrated_sim` evaluators), and all owned `CAP-*`/`DEC-*` declare valid `verification_tests` (plus `negative_verification_tests` wherever `## Fail-Closed Invariants` or `anti_specs` exist). Surfaces `track_graduations` in `--check-accepted-amendments --json`.
- **Probe Apparatus Import Isolation (`[SpecProbeImportLeak]`):** Enforced in `sdid spec --check-graph-imports` and `SdidPlugin.on_check` whenever `spec.probe_dirs` is configured. Rejects Python AST imports from `rule0.strict_src_dirs` into `spec.probe_dirs` (respecting `# rule0-ok:`) across both single-package and monorepo layouts.
- **Probe-to-Production Distillation Gate (`[SpecDistillationGoalGap]`):** Enforced across `--base-ref <ref>` in `--check --base-ref`, `--check-accepted-amendments --base-ref`, and `--check-spec-first --base-ref`. Blocks promoting new modules into `strict_src_dirs` while linked Design Development `DEC-*` goals remain `below_goal` (without an accepted graduated regime), `stale`, `blocked_upstream`, `unverified`, or weakly grounded.
- **Expanded Non-Empirical Evidence Coverage in `--design-maturity`:** Tracks `estimate:` and `datasheet:` refs alongside `assumption:` (`estimate_refs`, `datasheet_refs`, `non_empirical_refs`, and per-node `non_empirical_only_count`, while preserving `assumption_only_count` backwards-compatibly) and fails closed under `--fail-on-unverified-assumptions` for `accepted` decisions lacking empirical `run:`/`test:` evidence.
- Documented the full Research → Engineering graduation workflow and CLI flags in `standards/SDID.md` §11.

### Upgrade Notes
- **Backwards-compatible minor release (`0.1.1` → `0.2.0`):** Classic SDID repositories without `spec.probe_dirs`, `development_track: "research"`, or Design Development `EVAL-*`/`DEC-*` fields experience zero behavior or compiled-output changes.
- **Twin-Loop Design Development repos:** Upgrade via `pip install -U "rule0-sdid==0.2.0"` (or `git -C .sdid fetch --tags && git -C .sdid checkout v0.2.0`). Any production module under `strict_src_dirs` importing from `spec.probe_dirs` will now fail closed with `[SpecProbeImportLeak]`, and `--design-maturity --fail-on-unverified-assumptions` now also flags `accepted` decisions backed solely by `estimate:` or `datasheet:` without `run:`/`test:` verification.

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
