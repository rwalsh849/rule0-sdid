---
name: spec-distill-and-audit
description: Distill empirical code spikes, UI prototypes, experiment ledger runs, and historical PRs/issues into a clean-room spec/ architecture, maintain anti_specs and reopen_triggers, and execute the Cold Clean-Room Rebuild Audit.
---

# SDID Spec Distillation & Clean-Room Audit (`spec-distill-and-audit`)

Execute the Spec-Driven Iterative Development (SDID) two-stroke methodology defined in `standards/SDID.md` using `rule0/spec.py`.

---

## Step 1 — Gather Empirical Evidence & Historical Provenance (Stroke 1)

1. Inspect the repository's experiment ledger (`rule0/ledger.py`) to collect exact `run_id`s for promoted baselines, Pareto trade-offs, and `rejected_dead_end` experiments.
2. When distilling existing features retroactively, pull closed/merged GitHub issues and PRs (`gh issue list --state all`, `gh pr list --state merged`) so every capability and decision records `source_issues` and `source_prs`.
3. Never invent thresholds, tolerances, or evidence references from memory; anchor every claim to real measured runs or verified commits.

---

## Step 2 — Distill into the 5-Layer Clean-Room `spec/` (Stroke 2)

1. **Architecture (`spec/architecture/system_graph.json`):** Register nodes (`id`, `name`, `tier`, `purpose`, `depends_on`, `forbidden_deps`, `capabilities`, and optional `module_globs`) as an acyclic dependency DAG. Enforce architectural boundaries both on the graph and on real Python AST imports (`--check-graph-imports` / `spec.enforce_graph_imports: true`), and prevent unmapped modules with `--check-module-coverage` (optionally `--disallow-ambiguous-ownership`) / `spec.enforce_module_coverage: true` and `spec.require_spec_touch_on_new_module: true`.
2. **Schemas (`spec/schemas/*.schema.json`):** Define strict JSON Schemas (`title`, `type`, `properties`, required keys, enum allowlists, and finite numeric bounds) for all cross-node wire payloads, CLI `--json` outputs, config blocks, and boundary dataclasses — and wire `plugins.sdid.runtime_schema_command` + `--check-boundary-schemas` where applicable instead of leaving field names only in prose.
3. **Capabilities (`spec/capabilities/CAP-*.md`):**
   - Separate physics, fail-closed invariants, and **Abstract Operator Affordances** from any concrete UI framework (React, DOM, CLI flags, Godot nodes).
   - Required frontmatter: `id`, `title`, `status`, `owner_node`, `tier`, `schemas`, `decisions`, `contracts`, `source_issues`, `source_prs`.
   - Required headings: `## Purpose & Behavior`, `## Fail-Closed Invariants`, `## Abstract Operator Affordances`.
4. **Decisions & Anti-Specs (`spec/decisions/DEC-*.md`):**
   - Set `status` to one of `accepted`, `provisional`, `pending_decision`, `superseded`, or `rejected`.
   - For unresolved `pending_decision` ADRs (and optional `open_questions` entries on any `DEC-*.md`), require `default_in_code`, `blocking_for` (`none` | `preprod` | `release`), and non-empty `options` (plus optional `tracking_issue` pointing to the `needs-decision` GitHub Issue). Query with `--pending-decisions`, elicit human alignment with the read-only 3-question card (`rule0/spec.py --elicit-decision <DEC-ID>`), and gate milestones with `--fail-on-blocking-decisions preprod|release`.
   - Populate non-empty `evidence_refs` using typed prefixes (`run:<run_id>` for ledger runs; `pr:<N>`, `issue:<N>`, `commit:<sha>`, `doc:<path>`, `test:<path>`, `audit:<path>` for non-ML architectural ADRs) and falsifiable `reopen_triggers`. An `accepted` decision cannot cite only `rejected_dead_end` ledger runs.
   - Maintain explicit `anti_specs` for every rejected dead end or superseded heuristic (both in frontmatter and under `## Anti-Specs (Do Not Rebuild)`) so future agents never re-attempt failed experiments. When updating specs via per-PR `spec/pending/` delta fragments for deterministic `--defrag`, you can prune superseded entries using `resolve_reopen_triggers`, `remove_anti_specs`, and `remove_evidence_refs` alongside structured appends.
   - Required headings: `## Context & Evidence`, `## Decision`, `## Anti-Specs (Do Not Rebuild)`.
5. **Contracts (`spec/contracts/CONTRACT-*.md`):** Document stack-independent wire, safety, timing, and CLI invariants referenced by `CAP-*.md`.

---

## Step 3 — Validate & Compile Deterministic Indexes

Run `rule0/spec.py` against the repository root:

```bash
python3 <rule0>/rule0/spec.py --repo-root . --check --verify-ledger
python3 <rule0>/rule0/spec.py --repo-root . --compile-index --verify-ledger
python3 <rule0>/rule0/spec.py --repo-root . --check --check-index-fresh --verify-ledger --check-graph-imports --check-module-coverage --pending-decisions
python3 <rule0>/rule0/spec.py --repo-root . --coverage-report --json
# Cold-start topic discovery (before you know which file or node owns a topic — never grep across spec/ or read full SPEC_INDEX.md):
sdid spec --repo-root . --search "<query>" [--search-kind DEC|CAP|HAZ|CONTRACT|ANTI|EVAL] [--top-k 8] [--json]
# Surgical pre-edit context slice (only owning node, CAP-*, DEC-*, anti_specs, open_questions & forbidden_deps):
sdid spec --repo-root . --context-for <path_or_id> [--compact] [--budget-bytes 16000] [--include-bodies] [--json]
```

*(Configure `spec.spec_dir`, `spec.ledger_paths` — exact paths or globs — `spec.enforce_graph_imports`, `spec.enforce_module_coverage`, `spec.enforce_unique_module_ownership`, `spec.module_coverage_ignore_globs`, and `spec.require_spec_touch_on_new_module` in `.agents/rule0.json`, or pass repeatable `--ledger-path` flags directly; omit `--verify-ledger` only if the repository has no experiment ledger yet and omit `--check-module-coverage` only if brownfield nodes have not yet finished `module_globs` registration.)* Fix all validation errors fail-closed before proceeding.

---

## Step 4 — Three-Way Parity & Mutation Sanity Audit (plus Scoped Cold Clean-Room Gate)

> **Token-Lean Scope Rule (`0` Subagents on Routine PRs):**
> - **Routine incremental feature/bugfix PRs and `upgrade-rule0` bumps MUST NOT spawn a Part A Cold Clean-Room Rebuild subagent.** Instead, pull surgical pre-edit context in-process via `rule0 spec --repo-root . --context-for <target>`, maintain **Part B** 3-way parity on touched specs/tests, and verify in-process via `rule0 verify --repo-root . [--with-tests]` (plus `rule0 review-pack` when generating a PR receipt) with **`0` spawned subagents**.
> - **Part A (Cold Clean-Room Rebuild Subagent)** is strictly reserved for **minor/major release gates**, **brand-new Level-2 `spec/` architecture bootstraps**, or **explicit human requests**.

When executing a release gate, brand-new Level-2 bootstrap, or explicit cold audit, run both **Part A** and **Part B** (`DEC-009`, `standards/SDID.md` §5); on routine PRs, execute **Part B** directly in-process:

### Part A — Cold Clean-Room Rebuild Audit *(Release Gates, New Level-2 Bootstraps, or Explicit Request Only)*

1. Spawn a fresh, read-only subagent with **strictly isolated context**:
   - **Allow reading ONLY `spec/`** (`spec/SPEC_INDEX.md`, `spec/architecture/`, `spec/schemas/`, `spec/capabilities/`, `spec/decisions/`, `spec/contracts/`, and optional `spec/hazards/`).
   - **Forbid reading `src/`, `backend/`, `frontend/`, `scripts/`, `sim/`, or PR/git history.**
2. Prompt the cold subagent to produce:
   - A clean-room module design and edge-case test plan derived exclusively from `spec/`.
   - A numbered list of **every ambiguity, missing threshold, unstated fail-closed error condition, missing schema field, or leaked UI/framework assumption** that would block an engineer from rebuilding the subsystem cleanly.
3. Patch every discovered gap directly in `spec/` (never as a verbal caveat).

### Part B — 3-Way Parity & Mutation Sanity Audit (`Design ↔ Code ↔ Tests`)

For every touched `CAP-*`, `DEC-*` (especially `anti_specs` and `reopen_triggers`), and `HAZ-*`, audit all three edges explicitly:

1. **(a) Design ↔ Code:**
   - Verify `system_graph.json` `module_globs`, `depends_on`, and `forbidden_deps` match actual imports (`--check-graph-imports --strict-undeclared-deps --check-module-coverage`).
   - Verify public APIs, defaults, enums, and allowlists match the spec (`--check-api-drift --base-ref <ref>`), and that no `anti_specs` pattern has crept back into code.
2. **(b) Design ↔ Tests:**
   - Attach concrete AST-verified node IDs (`path/to/test_file.py::TestClass::test_method` or `path/to/test_file.py::test_fn`) in `verification_tests` so deleting or renaming a test fails closed with `[SpecMissingVerificationTest]`. Target `verification_tests` and `negative_verification_tests` at **public entry points, wire/CLI contracts, schema validators, and observable fail-closed behaviors** rather than unpinned private helper names so clean-room rebuilds and future refactors remain portable.
   - Attach node-level `negative_verification_tests` for every **Fail-Closed Invariant**, **`anti_specs` entry**, and **`HAZ-*` (`status: mitigated`)** — verified via Python AST to contain real rejection assertions (`assertRaises`, `assertRaisesRegex`, `pytest.raises`, `assertFalse`, `assertNotEqual`, `assertNotIn`, non-zero exit/return code checks, or error/violation/deny/block assertions). Happy-path-only tests do NOT satisfy negative parity.
   - *(Note: declarative language-neutral `spec/conformance/` input→expected-output fixtures remain owned by `DEC-008` and are not duplicated here.)*
3. **(c) Mutation Sanity Check:**
   - For every critical invariant, fail-closed default, and `HAZ-*` mitigation, ask explicitly: ***"If this invariant were inverted or deleted in code, would a referenced test fail?"***
   - Reject tautological assertions (`assertIsNotNone`, `assertEqual(x, x)`, mocks that bypass the real validator) and add or tighten a failing-case test wherever an inverted invariant would still pass green.
   - Re-run `--compile-index`, and verify `--check --check-index-fresh` (plus `--base-ref <ref>` on promotions) exits `0`.
