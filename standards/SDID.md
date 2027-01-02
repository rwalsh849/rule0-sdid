# Twin-Loop Spec-Driven Iterative Development (SDID)

> Harness-agnostic clean-room specification & Design Development standard enforced mechanically via `sdid spec` (`python3 -m sdid.spec`) and audited via `skills/spec-distill-and-audit/SKILL.md`.

---

## 1. Core Philosophy: Twin-Loop SDID — Design Development & Verified Embodiment

Traditional Spec-Driven Development (SDD) assumes you can write a perfect specification up front before writing code (`write spec -> generate code`). In real-world software, empirical R&D, machine learning, robotics, hardware integration, remote sensing, and exploratory UI work, that assumption breaks down — physics, latency/power/memory budgets, failure modes, hard-case slices, and even the right evaluation metrics only emerge through trial and error against real data and real hardware. Conversely, leaving hard-won discoveries buried inside throwaway prototypes, glue scripts, or PR comments destroys institutional memory and invites agents to repeat failed experiments.

**Twin-Loop Spec-Driven Iterative Development (SDID)** resolves both failure modes through **evidence-driven continuous improvement** — uniting **Design Development** (*using code to build and validate the design*) and **Verified Embodiment** (*using the design to build and verify shipped code*) around one shared, stack-independent `spec/`:

```text
          [ Physics / Sim / Bench / Real Data / Prod Telemetry ]
                                    ▲
                                    │  Loop 1: Design Development (VALIDATION)
                                    │  "Is the design right, feasible, and meeting project goals?"
                                    │  (Probes, EVAL-*, Ledger, env_provenance, hard-case slices)
                                    ▼
                               [  spec/  ]  ◄── Single Source of Truth
                              ╱           ╲
            Loop 2:          ╱             ╲  Loop 2:
            Design ↔ Code   ╱               ╲ Design ↔ Tests
                           ▼                 ▼
                  [ Shipped Code ] ◄─────► [ Unit / Negative / Mutation Tests ]
                     Loop 2: Verified Embodiment (VERIFICATION — 3-Way Parity)
                     "Does shipped code faithfully implement the validated design?"
```

### Continuous Improvement Across Both Loops

1. **Loop 1 — Design Development (Validation — *Code as Scientific Apparatus*):**
   - Write code (simulators, sweeps, formal checks, bench harnesses, prototypes, ablation runners) inside `spec.probe_dirs` because **code is the sharpest instrument for falsifying assumptions, quantifying trade-offs, and exposing hard cases**.
   - Track **minimum project goals** (`project_goals`) separately from the **current best incumbent (`best_so_far`)**. When the best candidate still falls short of project goals (`below_goal`), do **not** treat that as a dead end or silently lower the bar — use the gap diagnostically to isolate hard-case slices (`hard_case_slices`), sharpen/decompose evaluators (`EVAL-*` with `supersedes` lineage), graduate per regime (`regime_graduation` with fail-closed fallbacks), or trip an upstream `reopen_trigger`.
   - Log every win, Pareto trade-off, and rejected dead end in the append-only experiment ledger (`sdid ledger`, `standards/EXPERIMENT_LEDGER.md`).
2. **Loop 2 — Verified Embodiment (Verification — *Design as Mechanical Law*):**
   - Distill verified physics, fail-closed invariants, UI-agnostic capabilities, typed schemas, stack-independent contracts, hazards (`HAZ-*`), and evidence-anchored architectural decisions (including explicit `anti_specs` and falsifiable `reopen_triggers`) into `spec/`.
   - Mechanically enforce **3-Way Parity (`Design ↔ Shipped Code ↔ Verification/Negative Tests`)** and audit major releases via a **Cold Clean-Room Rebuild Audit**.

Both loops operate **orthogonally** inside the same repository: straightforward engineering subsystems stay pure classic SDID (`development_track: "engineering"`), while empirical ML/research subsystems opt in per directory (`spec.probe_dirs`), per node (`development_track: "research"`), and per decision (`DEC-*` + Layer 7 `spec/evals/EVAL-*.md`).

---

## 2. Clean-Room `spec/` Layout (5 Core Layers + Optional Layers 6 & 7)

```text
spec/
├── architecture/
│   └── system_graph.json          # Layer 1: Acyclic component DAG & forbidden dependency boundaries
├── schemas/
│   └── *.schema.json              # Layer 2: Typed JSON Schema contracts (title, type, properties)
├── capabilities/
│   └── CAP-*.md                   # Layer 3: UI-agnostic behavioral capabilities & operator affordances
├── decisions/
│   └── DEC-*.md                   # Layer 4: Evidence-backed ADRs, reopen_triggers & anti_specs
├── contracts/
│   └── CONTRACT-*.md              # Layer 5: Stack-independent wire, CLI, safety, or protocol contracts
├── spec_graph.json                # Compiled deterministic machine index (rule0/spec.py --compile-index)
└── SPEC_INDEX.md                  # Compiled deterministic human index (rule0/spec.py --compile-index)
```

---

## 3. Layer Contracts & YAML-Subset Frontmatter

`rule0/spec.py` parses frontmatter using a strict, fail-closed pure-stdlib YAML-subset parser (flat `key: value` pairs, quoted/unquoted scalars, `[a, b]` inline lists, `- item` block lists, lists of flat mappings, and opt-in 1-level `flat_mapping_keys` such as `operating_envelope` on `DEC-*.md`; no arbitrary nested mappings, no tabs, no unclosed fences).

### Layer 1 — `spec/architecture/system_graph.json`
- JSON object containing a non-empty `nodes` list.
- Required fields per node:
  - `id` (unique non-empty string), `name` (non-empty string)
  - `tier` (allowlist: `core`, `domain`, `service`, `adapter`, `interface`, `runtime`, `infra`, `data`, `eval`, `tooling`)
  - `purpose` (non-empty string)
  - `depends_on` (list of node IDs), `forbidden_deps` (list of node IDs), `capabilities` (list of `CAP-*` IDs)
  - `module_globs` *(optional list of repo-relative path globs, e.g. `["backend/app/**"]`)* — bridges `system_graph.json` directly to real Python AST import checking via `rule0/spec.py --check-graph-imports` or `spec.enforce_graph_imports: true` in `.agents/rule0.json` so `forbidden_deps` are enforced automatically on code imports. Also powers module-coverage drift prevention via `--check-module-coverage` (and optional `--disallow-ambiguous-ownership`), controlled in `.agents/rule0.json` by `spec.source_extensions` (default `[".py"]`; supports polyglot repos such as `[".ts", ".tsx"]`, `[".go"]`, `[".rs"]`), `spec.enforce_module_coverage` (default `false`), `spec.enforce_unique_module_ownership` (default `false`), `spec.module_coverage_ignore_globs` (default `["**/__init__.py"]`), and `spec.require_spec_touch_on_new_module` (default `false`, enforced in `rule0/guard.py --check-diff` so newly added `strict_src_dirs` modules must update `system_graph.json` and at least one of `capabilities/`, `contracts/`, `decisions/`, `schemas/`, or `hazards/`).
- Invariants: no dangling node IDs, no self-edges, no cycles in `depends_on`, no direct or transitive `depends_on` edge reaching any node in `forbidden_deps`, and symmetric `capabilities` links with `CAP-*.md` (`owner_node`).

### Layer 2 — `spec/schemas/*.schema.json`
- Valid finite JSON object (`NaN`/`Infinity` forbidden) with required `title` (non-empty string), `type` (non-empty string), and `properties` (JSON object).
- **Pin machine-checkable shapes instead of prose-only contracts:** Whenever a capability or issue adds or modifies an API/wire payload, CLI `--json` output, config section, or cross-module dataclass contract, pin the exact field names, required keys, enum allowlists, and finite numeric bounds in `spec/schemas/*.schema.json` (and wire `plugins.sdid.runtime_schema_command` + `--check-boundary-schemas` where applicable) rather than describing the shape only in prose. Paired ablation testing showed schema-pinned API tasks tripled holdout pass rate (`25% → 75%`) while cutting wall time `-37.5%` and pre-edit exploration turns `-36.4%`, whereas prose-only key descriptions caused even high-reasoning models to invent valid but mutually incompatible key names.

### Layer 3 — `spec/capabilities/CAP-*.md`
- **Required frontmatter:** `id` (must match filename stem), `title`, `status`, `owner_node` (must exist in `system_graph.json`), `tier` (in tier allowlist), `schemas` (list of repo-relative schema paths), `decisions` (list of `DEC-*` IDs), `contracts` (list of repo-relative contract paths), `source_issues` (list of issue numbers/IDs), `source_prs` (list of PR numbers/IDs).
- **Optional frontmatter:** `verification_tests` (list of repo-relative existing test paths or Python AST node IDs `path/to/test_file.py::TestClass::test_method` / `path/to/test_file.py::test_fn`, validated for path confinement and on-disk/AST existence with `[SpecMissingVerificationTest]`; required non-empty when transitioning `status: provisional -> accepted` across `--base-ref`), and `negative_verification_tests` (optional list of node IDs verified via Python AST to contain at least one negative/rejection assertion).
- **Required body headings:**
  - `## Purpose & Behavior`
  - `## Fail-Closed Invariants`
  - `## Abstract Operator Affordances` *(describe operator intents and telemetry outputs without prescribing React/DOM/CLI widget frameworks)*
- All `schemas` and `contracts` paths MUST resolve strictly inside `--repo-root` (fail-closed path-traversal guard) and exist on disk.

### Layer 4 — `spec/decisions/DEC-*.md`
- **Required frontmatter:**
  - `id` (must match filename stem), `title`
  - `status` in `("accepted", "provisional", "pending_decision", "superseded", "rejected")`
  - `evidence_refs` (non-empty list of evidence references). Supports typed prefixes so ML/experimental and pure architecture/security ADRs coexist cleanly under `--verify-ledger` / `--ledger-path`:
    - `run:<run_id>` (or unprefixed `<run_id>`): verified against all configured/supplied JSONL ledgers (supports repeatable `--ledger-path` and glob patterns via `spec.ledger_paths` in `.agents/rule0.json`). An `accepted` decision cannot cite *only* `rejected_dead_end` ledger runs.
    - `pr:<N>`: positive integer or `owner/repo#N`.
    - `issue:<ref>`: positive integer, `owner/repo#N`, or alphanumeric ticket key (e.g., `ENG-142`, `LOCAL-1`, `bd-a1b2`).
    - `commit:<sha>`: 7–40 hex characters.
    - `doc:<rel_path>`, `test:<rel_path>`, `audit:<rel_path>`: must resolve strictly inside `--repo-root` and exist on disk.
    - `datasheet:<ref>`, `estimate:<ref>`, `assumption:<ref>`: non-empirical external specs, estimates, or assumptions (non-empty after `:`). `status: accepted` ADRs MUST carry at least one concrete traceability/verification ref (`run:`, `test:`, `doc:`, `audit:`, `pr:`, `issue:`, `commit:`, or legacy `run_id`) and cannot rely solely on non-empirical refs.
  - `reopen_triggers` (non-empty list of concrete, falsifiable conditions that invalidate the decision)
  - `anti_specs` (list of explicitly rejected approaches/parameters that must NOT be rebuilt)
  - `capabilities` (list of `CAP-*` IDs, symmetric with `CAP.decisions`)
  - `source_issues`, `source_prs` (lists of issue/PR numbers/IDs)
  - Optional tradeoff, envelope & lineage metadata (`DEC-019`): `alternatives_considered` (list of `{option, status, tradeoffs, rejected_reason?}`), `operating_envelope` (1-level flat mapping of constraint keys to finite numbers or non-empty strings), and `extends` / `supersedes` (acyclic `DEC-*` ID lists surfaced in `spec_graph.json`, `SPEC_INDEX.md`, and `--context-for`).
  - Optional `verification_tests` (list of repo-relative existing test paths or Python AST node IDs `file.py::...::test_fn`, validated for path confinement and on-disk/AST existence with `[SpecMissingVerificationTest]`; required non-empty when transitioning `status: provisional -> accepted` across `--base-ref`) and `negative_verification_tests` (node IDs verified via Python AST to contain negative/rejection assertions; required non-empty on `provisional -> accepted` transitions for `DEC-*` with non-empty `anti_specs`, while preserving backwards compatibility with already-`accepted` legacy ADRs).
- **Pending decisions & open questions (fail-closed anti-bloat fields):**
  - Use `status: pending_decision` for an entire unresolved ADR, or add optional `open_questions` (list of flat mapping entries) on any `DEC-*.md` (e.g., an `accepted` ADR carrying 1–2 unresolved `ASK_USER` choices).
  - Every `pending_decision` ADR and every `open_questions` entry MUST declare:
    - `default_in_code` (non-empty string): exact fail-closed default currently running, keeping clean-room rebuilds unambiguous while unresolved.
    - `blocking_for`: one of `"none"`, `"preprod"`, or `"release"`.
    - `options` (non-empty list of strings): candidate choices.
    - Optional `tracking_issue`: positive integer, `owner/repo#N`, alphanumeric ticket key (e.g., `ENG-142`, `bd-a1b2`), or `http(s)` URL linking to the corresponding `needs-decision` issue.
  - Each `open_questions` entry also requires `question` (non-empty string) and supports an optional unique `id` (defaults to `<DEC-ID>-OQ<N>`).
  - **Division of labor:** `spec/decisions/DEC-*.md` is the git-versioned source of truth for technical/architectural pending decisions, active fail-closed defaults, options, and resolution triggers. GitHub Issues (`needs-decision`) serve as the action queue / inbox / stakeholder discussion linking back to the `DEC-*` ID.
  - Compiled into the `## Pending Decisions & Open Questions` table in `spec/SPEC_INDEX.md` and `pending_decisions` array in `spec/spec_graph.json`. Query via `rule0/spec.py --pending-decisions`, render an opt-in 3-question human-alignment elicitation card (1. Trade-off & Options, 2. Active Fail-Closed Default `default_in_code` + `blocking_for`, 3. Falsifiable `reopen_triggers` & `anti_specs` to lock upon resolution) via `rule0/spec.py --elicit-decision <DEC-ID> [--json]`, and enforce milestone gates with `--fail-on-blocking-decisions preprod|release` (exact `blocking_for` match; exits `1` on blockers).
- **Required body headings:**
  - `## Context & Evidence`
  - `## Decision` *(for any decision touching authoritative state, safety limits, exclusions, or presentation layers, explicitly answer: **Authoritative Logic Owner vs. Presentation Projection** — which `tier != interface` node owns the authoritative state/enforcement, and how `tier: interface` projects it read-only?)*
  - `## Anti-Specs (Do Not Rebuild)`

### Layer 5 — `spec/contracts/` & Compiled Indexes
- Contracts (`CONTRACT-*.md` or structured contract specs referenced by `CAP-*.md`) define stack-independent protocol/safety/wire guarantees.
- `rule0/spec.py --compile-index` deterministically generates `spec/spec_graph.json` and `spec/SPEC_INDEX.md`.
- `rule0/spec.py --check-index-fresh` fails closed if either compiled index is missing or stale.

### Optional Layer 6 — `spec/hazards/HAZ-*.md` (Hazard / FMEA Registry)
- Opt-in via `spec.hazards_dir` in `.agents/rule0.json` (or `--hazards-dir`) — or auto-discovered whenever `spec/hazards/` exists. Absent default `spec/hazards/` leaves 5-layer compiled indexes completely unchanged.
- **Required frontmatter:** `id` (`HAZ-<DOMAIN>-<NN>`, matching filename stem, unique), `title`, `severity` (`critical` | `high` | `medium` | `low`), `status` (`mitigated` | `accepted_risk` | `open`), `affected_nodes` (non-empty list of node IDs in `system_graph.json`), `capabilities` (list of `CAP-*` IDs), `mitigated_by_decisions` (list of `DEC-*` IDs), `mitigating_contracts` (list of repo-relative existing contract paths), `verification_tests` (list of repo-relative existing test paths or AST node IDs), `reopen_triggers` (non-empty list of conditions). Optional `tracking_issues` (issue IDs, ticket keys, or URLs) and `negative_verification_tests` (node IDs with AST-verified negative/rejection assertions; required non-empty whenever `status: mitigated`).
- **Fail-closed validation (`--check`):** rejects broken node/CAP/DEC/contract/test references (including path-traversal escapes and missing AST class/method nodes with `[SpecMissingVerificationTest]`), empty bodies, `status: mitigated` missing `mitigated_by_decisions`, `verification_tests`, or `negative_verification_tests` (`[SpecNegativeVerificationTest]`), and `status: open` with `severity` in `critical`/`high` and empty `tracking_issues`.
- **Safety-case readout (`--hazards`):** emits a subsystem-grouped Markdown table (or `--json`) ordered by severity then ID, and compiles into `SPEC_INDEX.md` / `spec_graph.json` whenever hazards are present.
- **Automatic pre-edit injection (`--context-for`):** automatically includes all `HAZ-*` entries bound to matched nodes or capabilities under `## Hazards (FMEA — Do Not Reintroduce)`, and accepts direct `HAZ-*` IDs or `HAZ-*.md` paths.

---

## 4. Historical Provenance & Coverage Reconstruction

When distilling an existing codebase retroactively into `spec/`, every `CAP-*.md` and `DEC-*.md` records `source_issues` and `source_prs` (positive integers or strings such as `[14, 27]` or `["#14"]`; numeric `#N` and `N` normalize identically). Use `rule0/spec.py --coverage-report` to audit which historical issues and PRs have been captured in `spec/`.

---

## 5. Cold Clean-Room Rebuild & 3-Way Parity Audit Protocol

Before treating a `spec/` layer as locked:
1. Run `python3 <rule0>/rule0/spec.py --repo-root . --check --check-index-fresh --verify-ledger` (auto-discovering `spec_dir` and `ledger_paths` from `.agents/rule0.json`; add `--check-graph-imports` and `--check-module-coverage` when nodes declare `module_globs`).
2. Dispatch a **cold subagent** with read access **strictly limited to `spec/`** (never `src/`, `frontend/`, `scripts/`, or prior conversation context).
3. Ask the cold subagent to design a clean-room implementation and test plan from `spec/` alone, listing every ambiguity, missing invariant, implicit threshold, or UI framework assumption.
4. Execute the **3-Way Parity & Mutation Sanity Audit** (`skills/spec-distill-and-audit/SKILL.md` §Step 4, `DEC-009`):
   - **(a) Design ↔ Code:** import boundaries, module coverage, API/constant drift, and absence of `anti_specs`.
   - **(b) Design ↔ Tests:** AST-verified node-level `verification_tests` and mandatory `negative_verification_tests` for `Fail-Closed Invariants`, `anti_specs`, and `status: mitigated` `HAZ-*` entries. Anchor `verification_tests` and clean-room holdout checks on **public entry points, CLI/HTTP wire payloads, schema validators, and observable fail-closed behaviors** rather than unpinned private helper names or internal dataclass fields so clean-room rebuilds and future refactors retain full portability.
   - **(c) Mutation Sanity Check:** confirm that inverting or deleting each invariant in code would cause a referenced test to fail.
5. Resolve every gap inside `spec/` (never in chat-only prose) and re-compile the index.

---

## 6. Surgical Pre-Edit Context Retrieval (`--context-for`)

Before editing a module or resuming work after context compaction, agents can pull **only** the minimal relevant subgraph from `spec/` instead of loading the entire specification tree:

```bash
python3 <rule0>/rule0/spec.py --repo-root . --context-for <path_or_id> [--include-bodies] [--json]
python3 <rule0>/rule0/spec.py --repo-root . --reopen-triggers [--context-for <path_or_id>] [--json]
```

- Accepts file paths (matched against node `module_globs` even before a new file exists on disk, or exact `CAP-*` / `DEC-*` / `schema` / `contract` paths) as well as exact node, `CAP-*`, or `DEC-*` IDs (repeatable).
- Returns only the owning node(s), direct `depends_on` / `dependent_nodes`, `forbidden_deps` (with their `module_globs`) / `forbidden_by`, relevant `CAP-*`, `DEC-*`, `anti_specs`, `pending_decisions` / `open_questions`, and referenced schemas/contracts. `--reopen-triggers` exports active `DEC-*` and `HAZ-*` falsifiable `reopen_triggers` (repo-wide or scoped to `--context-for`). Fails closed on unknown targets, path escapes, or invalid spec state.
- **Always pre-surface `--context-for` by default (never skip on small tasks):** Across `32` matched pairs (`64` runs) of paired `no_sdid` vs. `with_sdid_active` ablation testing, active SDID context significantly improved file-targeting Jaccard (`0.668 → 0.765`, `p = 0.0023`) and recall (`0.722 → 0.813`, `p = 0.0129`), doubled `polyglot_arch` holdout pass rate (`12.5% → 25.0%`), and introduced zero holdout regressions. Always provide `--context-for` to coding agents for solution quality — especially before multi-module, polyglot, or schema-contracted changes — while reminding agents on pure implementation tasks not to author unsolicited new `DEC-*` / `CAP-*` files unless a spec update is part of the task (or else to complete `verification_tests` and `--compile-index`).

---

## 7. Per-PR `spec/pending/` Fragments, Merge-Order `--defrag` & Promotion-Gate Sync

In multi-worker rolling-train sessions targeting `integrate/train`, parallel PRs can avoid merge conflicts on compiled `SPEC_INDEX.md` / `spec_graph.json` and shared `DEC-*.md` / `CAP-*.md` files by dropping a per-PR fragment under `<pending_dir>/<slug>.md` (configured via `spec.pending_dir`, default `spec/pending`).

### Fragment Schema (`<pending_dir>/<slug>.md`)
Strict YAML-subset frontmatter (unknown keys fail closed):
- `kind`: `"delta"` | `"no_spec_change"` (required)
- `targets`: list of existing spec IDs (`CAP-*`, `DEC-*`, `CONTRACT-*`, `HAZ-*`, or `system_graph.json` node IDs); required non-empty for `delta`, optional/empty for `no_spec_change`
- `source_pr`: optional positive integer or ticket key (used for provenance and non-git fallback ordering)
- `diff_sha256`: required 64-char lowercase hex SHA-256 for `no_spec_change` (computed via `compute_spec_diff_sha256()` / `compute_pending_diff_sha256()` excluding `<spec_dir>` and `<pending_dir>`); verified when `--base-ref` is passed to `--check-pending-fragments` or `--defrag`
- `rationale`: required non-empty string for `no_spec_change`
- Optional structured append lists (`delta` only): `evidence_refs`, `anti_specs`, `reopen_triggers`, `source_issues`, `source_prs`
- Optional structured removal/resolution lists (`delta` only): `resolve_reopen_triggers` (removes matching entries from target `reopen_triggers` on `DEC-*` / `HAZ-*`), `remove_anti_specs` (removes matching entries from target `anti_specs` on `DEC-*`), `remove_evidence_refs` (removes matching entries from target `evidence_refs` on `DEC-*`)
- Optional Markdown body: prose delta notes for `CAP-*` / `CONTRACT-*` / `DEC-*`

### Mechanical Validation & Merge-Order `--defrag`
- `rule0/spec.py --repo-root . --check-pending-fragments [--base-ref <ref>]`: validates fragment schema, target ID existence, path confinement, eager merge-order removal invariants (failing closed if a removal entry is absent from the target doc after earlier fragments in Git first-parent merge order, or if removing entries would leave a required non-empty field like `reopen_triggers` or `evidence_refs` empty without a remaining or simultaneously appended entry), and (when `--base-ref` is set) `no_spec_change` diff-SHA-256 freshness.
- `rule0/spec.py --repo-root . --defrag [--base-ref <ref>] [--dry-run]`:
  1. Orders fragments by **Git first-parent merge/commit order** (`git log -m --first-parent --reverse --diff-filter=A --format= --name-only -- <pending_dir>`), falling back deterministically to `(source_pr, filename)` only for untracked/non-git files.
  2. Fails closed whenever any `kind: no_spec_change` fragment is present unless `--base-ref <ref>` is provided and every `no_spec_change` fragment's `diff_sha256` matches `compute_spec_diff_sha256()` (rejecting stale or placeholder digests without unlinking the fragment). On verified defrag (when not `--dry-run`), atomically writes `<spec_dir>/.sdid_ack.json` so subsequent `--check-promotion-gate --check-api-drift --base-ref <ref>` runs succeed cleanly.
  3. Deterministically applies structured removal/resolution lists (`resolve_reopen_triggers`, `remove_anti_specs`, `remove_evidence_refs`) and append lists (`evidence_refs`, `anti_specs`, `reopen_triggers`, `source_issues`, `source_prs`) sequentially in Git merge order into target `DEC-*.md` / `CAP-*.md` / `HAZ-*.md` frontmatter (preserving 0-indented/2-space-indented block lists and inline `[...]` lists), removes folded purely-structured and verified `no_spec_change` fragments, and atomically recompiles `spec_graph.json` + `SPEC_INDEX.md` (rolling back all writes if post-defrag validation or recompilation fails).
  4. Any fragment carrying a non-empty prose body is **never** silently deleted or overwritten — it is reported in `manual_review_required` (exiting non-zero unless `--dry-run`) and skips disk mutation (including any co-located removal/append verbs) so repeated `--check-pending-fragments` and `--defrag` runs remain cleanly idempotent until an operator or LLM defrag pass folds the prose and removes the fragment.
- `rule0/spec.py --repo-root . --fail-on-pending-fragments`: fails closed with `[SpecPendingFragments]` if any unmerged fragment remains in `<pending_dir>`.

### Promotion-Gate SDID Sync (`rule0/train.py`)
Opt in via `.agents/rule0.json` under `spec`:
- `pending_dir`: default `"spec/pending"`
- `enforce_declared_depends_on`: default `false` (automatically enables `--strict-undeclared-deps` in `--check-graph-imports`)
- `enforce_polyglot_roots`: default `false` (automatically enables `--check-polyglot-roots` in `--check` / `--check-module-coverage` and promotion gates)
- `enforce_promotion_sdid_gate`: default `false` (validates pending-fragment schemas during mid-sprint `rule0/train.py` sweeps without blocking on unmerged `<pending_dir>/*.md` — including mid-sprint `--merge-main` `origin/<default_branch> -> integrate/train` syncs — while reporting `promotion_sdid_gate_required: true` until `--check-promotion-gate` passes)

Before promoting `integrate/train -> main`, run `rule0/train.py --check-promotion-gate [--check-api-drift] [--base-ref <default_ref>]` (standalone or combined with the final `--prs` sweep; note `--merge-main` only syncs `origin/<default_branch>` into `integrate/train` mid-sprint and never runs promotion gating). When `--check-promotion-gate` is passed, `rule0/train.py` runs `spec.py --check --check-index-fresh --check-graph-imports --strict-undeclared-deps --check-module-coverage [--disallow-ambiguous-ownership] --check-polyglot-roots --check-pending-fragments --fail-on-pending-fragments` (plus `--check-api-drift --base-ref <default_ref>` when `--check-api-drift` is passed), refusing promotion (and rolling back any combined sweep) if any check fails.

---

## 8. Opt-In Task-Scale Doc-Ceremony Calibration (Trial / Off by Default)

Teams trialing lightweight specification ergonomics may calibrate **documentation ceremony** by task scale (`XS` vs `S` vs `M`/`L`) while keeping mechanical code and safety enforcement 100% uniform:

> **Non-Negotiable Blast-Radius Rule:** **Blast radius — never line count — governs safety gates.** A 1-line edit can take down a production service, widen an authorization boundary, or reintroduce a mitigated failure mode. **Rule 0 AST checks (`rule0/guard.py --check`), diff guards (`--check-diff`), unit-test & timing audits (`rule0/test_audit.py`), architectural import boundaries (`--check-graph-imports`), and Layer 6 `HAZ-*` hazard invariants are NEVER skipped or relaxed for small changes.**

| Scale | When Applicable (Blast-Radius Checked First) | Required Mechanical Safety Gates | Recommended Opt-In Spec Ceremony |
| :--- | :--- | :--- | :--- |
| **`XS`** | Internal refactor, bugfix, test addition, or doc polish with **zero** behavioral contract, threshold, wire-format, or invariant change | **Full** Rule 0 AST + `--check-diff` + unit tests + `--check-graph-imports` + `HAZ-*` checks (never skipped) | Diff-SHA-256-bound `kind: no_spec_change` fragment in `spec/pending/<slug>.md` (`diff_sha256` + `rationale`) when `--check-api-drift` / promotion SDID gates are active; escalate to `S` or `M`/`L` if even 1 line alters an external invariant |
| **`S`** | Scoped capability extension, constant/threshold update, or retiring a resolved trigger within an existing node boundary | **Full** Rule 0 AST + `--check-diff` + unit tests + `--check-graph-imports` + `HAZ-*` checks | `kind: delta` fragment in `spec/pending/<slug>.md` (structured appends or `resolve_reopen_triggers` / `remove_anti_specs` / `remove_evidence_refs` pruning folded via `rule0/spec.py --defrag`), or direct leaf `CAP-*` / `CONTRACT-*` update |
| **`M` / `L`** | New architectural node, cross-boundary dependency change, unresolved A/B trade-off, or safety-critical state-machine change | **Full** Rule 0 AST + `--check-diff` + unit tests + `--check-graph-imports` + `HAZ-*` checks | Update `system_graph.json` + `CAP-*` / `CONTRACT-*` / `DEC-*` ADR (use `status: pending_decision` or `open_questions` + `rule0/spec.py --elicit-decision <DEC-ID>` for human calls), review `HAZ-*`, and run a **Cold Clean-Room Rebuild Audit** (Section 5) |

---

## 9. Opt-In `spec_first` Mode, Tighter AST Drift, `verification_tests` Promotion & Accepted-Spec Amendments

Repositories default to two-stroke exploratory SDID (`spec.workflow_mode: "iterative"`), preserving zero breaking changes for existing projects. Regulated, safety-critical, or high-assurance repositories can opt into a stricter 3-phase **Spec-First → Implement → Reconcile** lifecycle in `.agents/rule0.json`:

### Workflow Modes (`spec.workflow_mode` & `spec.spec_first_tiers`)
- **`"iterative"` (default):** Exploratory two-stroke SDID (explore/measure first, distill and synchronize specs in the same PR or via `spec/pending/` + `--defrag` before promotion). `--check-spec-first` is a clean no-op unless explicitly forced.
- **`"spec_first"` (opt-in):** Production capabilities must land their design spec (`CAP-*`, `DEC-*`, `CONTRACT-*`, including `status: provisional`) on the base branch **before** implementation begins:
  - `spec.spec_first_tiers` *(optional list of `system_graph.json` tiers, e.g. `["core", "runtime"]`; default `[]` = all tiers)* scopes Spec-First enforcement to high-assurance tiers while leaving exploratory scripts outside `rule0.strict_src_dirs` and exempt tiers unblocked.
  - `spec.enforce_pre_edit_context` *(optional boolean or `null`; default `null` auto-enables in `spec_first` mode and disables in `iterative` mode)* enforces session-cached `PreToolUse` `--context-for` surfacing (and `[SpecUnmappedTarget]` blocking on unmapped `strict_src_dirs` modules) on file-editing tools and `queue create` / local `gh issue create`, while `rule0/queue.py create` injects `## SDID Context` for all issue types (`feat`, `bug`, `fix`, `ops`) when target files are declared (`DEC-020`).

### Tighter AST Drift Detection (`--check-api-drift --base-ref <ref>`)
In addition to newly added top-level public functions/classes and modified `UPPER_SNAKE_CASE` constants, `--check-api-drift` detects inside owned `module_globs`:
- **Function/method default-parameter changes (`default_param`):** Any addition, removal, or value change to default arguments (`defaults` / `kw_defaults`) on public top-level functions and public methods (including `__init__` / `__call__`) of public classes (e.g. flipping `=False` to `=True`, changing numeric/string/`None`/tuple defaults).
- **Enum & allowlist constant drift (`enum`, `const`, `allowlist`):** Additions, removals, or value renames in module-level `Enum` / `IntEnum` / `StrEnum` / `Flag` members, and additions/modifications/removals of module-level `UPPER_SNAKE_CASE` `Tuple` / `frozenset` / `set` allowlists.

### `verification_tests` Promotion Gate & Accepted-Spec Amendments (`--check-accepted-amendments`)
- **`verification_tests` promotion gate (`[SpecVerificationTests]`):** Enforced across `--base-ref <ref>` in both `--check --base-ref <ref>` and `--check-accepted-amendments --base-ref <ref>`. Any `CAP-*.md` or `DEC-*.md` transitioning `status: provisional -> accepted` (or any Layer-6 `HAZ-*.md` transitioning `status: open -> mitigated`) fails closed unless `verification_tests` is non-empty and every listed path resolves strictly inside `--repo-root` and exists on disk (plus non-empty `evidence_refs` on `DEC-*`).
- **Accepted-spec amendment surfacing (`amended_accepted_specs`):** `rule0/spec.py --repo-root . --check-accepted-amendments --base-ref <ref> [--fail-on-unacked-accepted-amendment] [--editorial-amendment-manifest PATH] [--json]` distinguishes conformance promotions (`conformance_promotions`) from mutations to already-`accepted` specs (`amended_accepted_specs`). For every already-`accepted` spec modified relative to `merge-base`, it checks the diff and any targeting `spec/pending/*.md` fragments for evidence-backed rationale (`run:<id>`, an existing repo-confined `test:<path>`, or a referenced `reopen_trigger`), surfacing `has_evidence_rationale` and `rationale_signals` in JSON output and failing closed with `[SpecAcceptedAmendment]` when `--fail-on-unacked-accepted-amendment` is passed without rationale.
- **Safe H2 placement for inline editorial notes (`#74`):** When appending an inline editorial amendment note at the end of an already-`accepted` `DEC-*.md`, it **MUST** sit under its own `## Editorial Hygiene Amendments` H2 heading — **never** appended directly after `## Anti-Specs (Do Not Rebuild)` without a preceding `## ` heading. The anti-spec tamper detector reads `## Anti-Specs (Do Not Rebuild)` until the next `## ` heading or EOF, so trailing notes without a new H2 heading mutate the extracted anti-specs section and trigger an `anti_spec_or_reopen_trigger_edit` alert.
- **Diff-bound editorial hygiene manifest (`--editorial-amendment-manifest PATH`, `#74`):** For repo-wide prose hygiene sweeps across many already-`accepted` specs without appending repetitive footers to every historical ADR, pass a JSON manifest with `manifest_type: "editorial_hygiene"`, `files` allowlist, `diff_sha256` (exact SHA-256 of the git diff of `files` against `merge-base`, computed via `compute_accepted_spec_diff_sha256()`), and a verified Mode B cold-audit attestation (`cold_audit: {"mode": "B", "p0": 0, "p1": 0, "auditor": "...", "summary": "..."}`). **Strict fail-closed invariant:** even with a valid manifest, `--check-accepted-amendments` STILL fails closed (`[SpecEditorialManifestViolation]`) if any listed accepted spec modified `anti_specs` (frontmatter or `## Anti-Specs (Do Not Rebuild)`), `reopen_triggers`, or `status`, or deleted an accepted spec.

---

## 10. Tamper-Evident Compliance Snapshots & Tag-Verified `spec_version` (`DEC-007`)

For regulated, safety-critical, or milestone-audited repositories, `rule0/spec.py` (implemented in `rule0/_spec_snapshot.py`) separates three orthogonal identifiers and exports reproducible point-in-time audit bundles:

- **`spec_tree_sha256`:** Canonical SHA-256 over sorted `<file_sha256>  <relpath>\n` lines covering all `spec/` files (excluding transient `SDID_SNAPSHOT.md`, `SDID_SNAPSHOT.json`, `SHA256SUMS.txt`, `SDID_SNAPSHOT*.tar.gz`, and `snapshots.jsonl`). Never hand-edited, independent of wall-clock timestamps, and invariant across code-only commits.
- **`spec_version` (optional SemVer in `spec/architecture/system_graph.json`):** Bound to a `spec-v<spec_version>` Git tag. `rule0/spec.py --repo-root . --verify-spec-version [--ref <sha|tag>]` fails closed with `[SpecVersionDrift]` if `spec_tree_sha256` differs from the matching `spec-v<spec_version>` (or latest `spec-v*`) tag without bumping `spec_version` strictly higher.
- **Provenance tuple:** Full 40-char `git_commit_sha`, exact `git_tag` (when pointing at the commit, with `tag_type`: `signed` | `annotated` | `lightweight`), `rule0_version`, and `schema_version`.
- **Export & offline audit bundle:** `rule0/spec.py --repo-root . --export-snapshot [--output-dir <dir>] [--ref <sha|tag>] [--allow-dirty] [--snapshot-archive [PATH]] [--snapshot-ledger [PATH]]`:
  - Refuses dirty working trees by default (`[SpecSnapshotDirtyTree]`); `--allow-dirty` marks `"certified": false` and `"dirty": true`.
  - Reads committed Git tree objects for `--ref <sha|tag>` via `git ls-tree`/`git cat-file --batch` and path-validated `git archive` so historical snapshots reproduce byte-identically across timestamps.
  - Embeds the full validation receipt (`--check`, `--check-index-fresh`, `--check-graph-imports`, `--check-module-coverage`, `--verify-ledger` when applicable, `--fail-on-pending-fragments`, and `spec_version_check`) into deterministic `SDID_SNAPSHOT.md` and `SDID_SNAPSHOT.json`.
  - `--snapshot-archive` produces a byte-deterministic `.tar.gz` (`mtime=0`, `uid/gid=0`, sorted paths) alongside `SHA256SUMS.txt`; `--snapshot-ledger` appends certified snapshot digests only to `spec/snapshots.jsonl` (failing closed on uncertified snapshots or corrupt JSONL).

---

## 11. Opt-In Design Development Primitives & Mixed-Mode Scoping

Repositories that combine straightforward engineering components with empirical ML/simulation/research subsystems opt into Design Development **orthogonally** (zero breaking change and byte-identical `spec_graph.json` / `SPEC_INDEX.md` when unused):

1. **Apparatus vs. Embodiment Separation (`spec.probe_dirs`):** Declare disposable probe, simulator, or offline eval directories in `spec.probe_dirs` (mechanically enforced disjoint from `strict_src_dirs`). Files in `probe_dirs` are exempt from `module_globs` coverage and `spec_first` embodiment friction while remaining governed by Rule 0 honesty, `env_provenance`, and experiment ledger logging.
2. **Per-Node Track Scoping (`development_track`):** Any node in `spec/architecture/system_graph.json` may declare `"development_track": "engineering" | "research"` (default `"engineering"`). Use `--node <id>` on `--stale-decisions` and `--design-maturity` to inspect or gate research subsystems without adding overhead to engineering nodes.
3. **Opt-In Layer 7 Governed Evaluation Contracts (`spec/evals/EVAL-*.md`):** Auto-discovered when `spec/evals/` exists (or configured via `spec.evals_dir`). Captures `eval_suite`, `eval_kind`, `grounding`, disjoint `valid_for`/`invalid_for` domain scopes, `measures_metrics`, `watch_paths` (`env_world_sha256` drift binding), `anti_specs` (*how not to measure*), and optional `hard_case_slices`, `calibration_evidence`, and `supersedes` lineage.
4. **4-Mode Decision Resolution & Goal-Gap Tracking on `DEC-*`:** Optional `resolution_mode` (`human_choice` | `needs_data` | `metric_then_human` | `auto_by_metric`), `eval_ref`, structured `project_goals` (`<metric> >=|<=|>|< <num>`), `objective`, `tie_breaker`, `min_margin`, `best_so_far`, and `regime_graduation`. Fails closed if `auto_by_metric` tries to accept a `below_goal` candidate without per-regime graduation or attempts to close release-blocking decisions on `synthetic`/`uncalibrated_sim` grounding.
5. **Mechanical Cascade Staleness & Epistemic Maturity:**
   - `sdid spec --stale-decisions [--node <id>] [--json]` classifies decisions into `below_goal`, `stale` (`watch_paths` hash drift or superseded `EVAL-*`/`DEC-*`), `blocked_upstream`, `ready_to_eval`, `provisional`, and `resolved`.
   - `sdid spec --design-maturity [--node <id>] [--fail-on-unverified-assumptions] [--json]` summarizes assumption-only (`assumption:`) and non-empirical-only (`assumption:`, `estimate:`, `datasheet:` without `run:`/`test:`) decisions, grounding tiers, hard-case slices, and node tracks — reporting `assumption_only_count` and `non_empirical_only_count` per node and failing closed under `--fail-on-unverified-assumptions` when any `accepted` decision relies solely on non-empirical refs or weak evaluator grounding.
6. **Research → Engineering Graduation & Probe Isolation Gates:**
   - **Probe Apparatus Isolation (`[SpecProbeImportLeak]`):** Enforced mechanically by `sdid spec --check-graph-imports` (and `SdidPlugin.on_check` whenever `spec.probe_dirs` is configured). Any Python AST import from `rule0.strict_src_dirs` into `spec.probe_dirs` fails closed unless annotated with `# rule0-ok:`.
   - **Node Track Graduation Gate (`[SpecResearchGraduation]`):** Enforced across `--base-ref <ref>` in both `sdid spec --check --base-ref <ref>` and `sdid spec --check-accepted-amendments --base-ref <ref>`. Whenever a `system_graph.json` node transitions from `development_track: "research"` to `"engineering"` (explicit or implicit default), `sdid spec` fails closed unless:
     1. Every owned active `DEC-*` is `status: accepted`, has zero `preprod`/`release` blocking open questions, has cascade state `resolved` (no `below_goal`, `stale`, `blocked_upstream`, `ready_to_eval`, or `provisional` items), has empirical verification (`run:`/`test:` whenever non-empirical `assumption:`/`estimate:`/`datasheet:` refs exist), and does not depend on weak `EVAL-*` grounding (`synthetic` or `uncalibrated_sim`).
     2. Every owned `CAP-*` and active `DEC-*` declares non-empty existing `verification_tests` (plus non-empty `negative_verification_tests` with negative assertions wherever `## Fail-Closed Invariants` or `anti_specs` exist).
   - **Probe-to-Production Distillation Gate (`[SpecDistillationGoalGap]`):** Enforced across `--base-ref <ref>` in `sdid spec --check --base-ref <ref>`, `sdid spec --check-accepted-amendments --base-ref <ref>`, and `sdid spec --check-spec-first --base-ref <ref>`. When a new module lands in `strict_src_dirs` (renamed/copied from `probe_dirs`, co-occurring with `probe_dirs` edits, or added to an `engineering` node with Design Development `DEC-*`), `sdid spec` fails closed if any linked Design Development `DEC-*` remains `below_goal` (without an accepted graduated regime), `stale`, `blocked_upstream`, `unverified`, or backed by weak evaluator grounding (`synthetic` / `uncalibrated_sim`).
   - **Recommended Graduation Workflow:**
     ```bash
     # 1. Confirm probe isolation and epistemic maturity before flipping track:
     sdid spec --repo-root . --check-graph-imports
     sdid spec --repo-root . --stale-decisions --node <research_node>
     sdid spec --repo-root . --design-maturity --node <research_node> --fail-on-unverified-assumptions

     # 2. Distill into strict_src_dirs, flip development_track -> "engineering", recompile index, and run transition gate:
     sdid spec --repo-root . --compile-index
     sdid spec --repo-root . --check --check-index-fresh --check-graph-imports --base-ref main
     ```

---

## 12. Opt-In Cross-Layer Numeric `[min, max]` Bounds Ratchet & SI Unit Enforcement

For robotics, embedded, hardware-control, medical, industrial, and simulation repositories, enable strict numeric bounds and SI unit verification under `spec` in `.agents/sdid.json` or `plugins.sdid` in `.agents/rule0.json` (all default `false`, zero impact on standard web/CRUD repos):

- **`spec.enforce_numeric_bounds`** *(default `false`, or CLI `--check-numeric-bounds`)*: Fails closed (`[SpecNumericBounds]`) unless every configurable `type: "number"` / `"integer"` property across `spec/schemas/*.schema.json` defines finite lower (`minimum` / `exclusiveMinimum`) and upper (`maximum` / `exclusiveMaximum`) bounds with `lower <= upper` (strict `<` for exclusive bounds; rejects one-sided bounds, booleans, `NaN`, and `Inf`).
- **`spec.enforce_si_units`** *(default `false`, or CLI `--check-si-units`)*:
  - Fails closed (`[SpecSIUnit]`) unless every numeric JSON Schema property carries `"x-si-unit"` or `"unit"` from the curated SI/dimensionless allowlist (`m`, `s`, `kg`, `m/s`, `m/s^2`, `rad`, `rad/s`, `K`, `degC`, `Hz`, `V`, `A`, `W`, `J`, `Pa`, `m^2`, `m^3`, `px`, `B`, `count`, `ratio`, `%`, etc.), or a legacy non-SI wire unit (`deg`, `ms`, `Wh`, `mm`, etc.) paired with an explicit `"x-si-equivalent"` SI unit.
  - Audits `spec/` Markdown threshold declarations (`param_name = <number> <unit>`) in `CAP-*`, `DEC-*`, and `CONTRACT-*` docs (`[SpecLiteralSIUnit]`; mark intentional unitless exceptions inline with `sdid-unit-ok`).
- **`spec.numeric_audit_ratchet`** *(optional repo-relative JSON baseline path, default `null`)*: Lists grandfathered `bounds_allowlist` and `units_allowlist` keys (`<schema_rel>#<pointer>`) for brownfield adoption so existing gaps can only shrink monotonically while every new or modified property must comply immediately.
- **Cross-layer `--check-api-drift --base-ref <ref>` integration (`[SpecBoundsDrift]`):** When either toggle is enabled, modifying any schema property's numeric bounds or unit in a diff fails closed unless tests under `test_audit.test_dirs` are updated in lockstep with fail-closed negative boundary assertions (rejecting `< min`, `> max`, `NaN`/`Inf`, or `bool` rather than silently clamping), and strips brownfield ratchet exemptions from modified properties.

---

## 13. IP-Safe Requirements Assurance Briefs (`--export-assurance-brief`, `CAP-004`, `DEC-003`)

While `--export-snapshot` produces a complete clean-room rebuild archive (`SDID_SNAPSHOT.*`) for internal audits or post-NDA certification, sharing a full snapshot externally exposes proprietary architecture, contracts, schemas, thresholds, and design trade-offs.

Use `sdid spec --export-assurance-brief` to generate a **strict allowlist-projected, IP-safe executive dossier** proving the breadth, depth, safety rigor, and empirical verification maturity of `spec/` without disclosing IP:

```bash
sdid spec --repo-root . --export-assurance-brief \
  [--redaction-level public|partner|auditor] \
  [--format md|json] \
  [--output ASSURANCE_BRIEF.md] \
  [--forbid-terms-file confidential_terms.txt] \
  [--allow-dirty]
```

- **Strict Allowlist-Only Redaction Tiers (Never Denylist-Only):**
  - `public` *(default — investor/customer/website safe)*: Pure aggregate counts, coverage percentages, severity/grounding distributions, live gate pass/fail badges, and cryptographic `spec_tree_sha256` commitment. Zero node IDs, zero file paths/`module_globs`, zero titles/prose, zero schemas/contracts, zero numeric thresholds, zero `anti_specs`.
  - `partner` *(BD / pre-NDA diligence)*: Adds `git_commit_sha` and strictly opt-in `public_summary` fields declared on `system_graph.json` nodes or `CAP-*` frontmatter (never falling back to internal titles or prose).
  - `auditor` *(pre-NDA compliance inventory)*: Adds opaque IDs (`CAP-*`, `DEC-*`, `HAZ-*`, `EVAL-*`), statuses, parity booleans, and severity/grounding labels — still stripping all bodies, titles, paths, globs, schemas, anti-specs, and thresholds.
- **Cryptographic Binding & Certification:** Binds every brief to `spec_tree_sha256` (matching `--export-snapshot`) so an NDA-bound auditor can later prove 1-to-1 correspondence against the full snapshot. Refuses dirty working trees (`[AssuranceDirtyTree]`) unless `--allow-dirty` is passed (marking `"certified": false`).
- **Fail-Closed Leak Guard (`[AssuranceLeakGuard]`):** Audits the rendered Markdown and JSON before returning or writing to disk, failing closed if any repo path, `module_globs`, `watch_paths`, spec body prose, `anti_specs`, internal title/property (at `public`), or caller `--forbid-terms-file` term appears in the output.
- **Unified `rule0` Composition:** When paired with `rule0`, `rule0 assurance-brief` invokes `SdidPlugin.on_assurance_brief()` automatically to merge code/test/air-gap posture with SDID requirements/safety/eval assurance in one IP-safe report.

---

## 14. Governed Cross-Component & Cross-Team Contracts (`CAP-005`, `DEC-004`)

Multi-component and multi-team projects coordinate schema and behavioral changes across subsystem and repository boundaries via `spec/contracts/CONTRACT-*.md`:

- **Zero-Migration Baseline:** Plain-Markdown `CONTRACT-*.md` files without YAML frontmatter remain 100% valid and automatically gain implicit cross-node blast-radius surfacing in `sdid spec --context-for` whenever multiple `CAP-*.md` nodes share a contract.
- **Opt-In Governed Contract Frontmatter:** Adding YAML frontmatter (`id`, `title`, `version` SemVer, `status`, `producer_node`, `consumer_nodes`, `schemas`, `compatibility`, plus optional `producer_team`, `consumer_teams`, `producer_verification_tests`, `consumer_verification_tests`, `deprecations`, `consumer_acks`, `forbidden_consumers`, and `anti_specs`) unlocks mechanical contract governance.
- **Contract-Level Anti-Contracts:**
  - `forbidden_consumers` (`[SpecContractForbiddenConsumer]`): blocks forbidden nodes, teams, or external consumers from appearing in `consumer_nodes`/`consumer_teams`, referencing the contract from a `CAP-*`, declaring `depends_on` producer in `system_graph.json`, or verifying a pinned cross-repo lockfile.
  - `anti_specs`: explicit non-guarantees / forbidden consumer assumptions surfaced automatically in `--context-for` and `PreToolUse` to both producer and consumer agents.
- **Mechanical Breaking-Change Gate (Option A):**
  ```bash
  sdid spec --repo-root . --check-contracts --base-ref origin/main
  ```
  Classifies JSON Schema diffs (`additive` vs. `breaking`) and behavioral section edits (`## Behavioral Invariants`, `## Ordering & Idempotency`, `## Error Semantics`). Breaking changes fail closed with `[SpecContractBreakingChange]` unless (1) major SemVer is bumped, (2) both `producer_verification_tests` and `consumer_verification_tests` are updated, and (3) declared consumers record explicit `consumer_acks` for the new version. `SdidPlugin.on_review_pack()` surfaces contract impact and auto-escalates breaking contract diffs to Tier 2.
- **Cross-Repo Contract Lockfiles (Phase 2):**
  ```bash
  # Producer repo exports IP-safe, SHA-256 content-addressed lockfile
  sdid spec --repo-root . --export-contract-lock --output contracts.lock.json

  # Consumer repo verifies pinned lockfile in CI
  sdid spec --repo-root . --verify-contract-lock contracts.lock.json --consumer-id <consumer_team_or_node>
  ```

---

## 15. External Upstream Protocol & Vendor Contract Locks (`sdid/external_contracts.py`, `#38`)

For external wire protocols, binary/XML dialects, agency/vendor schemas, and third-party runtime/CLI contracts that a repository consumes but does not author, pin a canonical `spec/external_contracts.lock.json` (or configure `spec.external_contracts_lock` in `.agents/sdid.json` / `.agents/rule0.json`; auto-activates when present, zero impact when absent):

- **Canonical Lock Entry:** Each contract records `contract_id`, `upstream_source`, immutable `pinned_version`, `source_sha256` (verified against optional vendored `source_artifact_path`), `messages_or_schemas` (fields & wire checksums such as `crc_extra`), `error_and_status_enums` (flat `{code: member}` or `{bitmask: true, members: {...}}`), and an exhaustive `dispositions` map.
- **100% Enum Exhaustiveness (`--check-external-locks`):** Every single member of every locked enum MUST map explicitly to `"handle"`, `"fail_closed"`, or `"explicit_ignore"` — zero implicit fallthrough. `"explicit_ignore"` requires a non-empty `rationale`; `"handle"`/`"fail_closed"` require a non-empty `handler_ref` (polyglot file + symbol verified for Rust `.rs`, Python `.py`, and generic sources) or `rationale`.
- **Fail-Closed Upgrade Diff (`--diff-external-lock`):**
  ```bash
  sdid spec --repo-root . --check-external-locks [--external-lock PATH] [--json]
  sdid spec --repo-root . --diff-external-lock <CONTRACT_ID> --candidate <NEW_SPEC_PATH> [--extractor xml_dialect|json_schema|tabular|normalized_json] [--json]
  ```
  Compares a candidate newer upstream artifact (via built-in or custom registered extractors in `sdid.external_contracts`) against the pinned lock entry, surfacing every added/removed/renamed enum member, changed numeric code, wire checksum (`crc_extra`) drift, and field mutation, and exiting non-zero until all breaking drift and new enum members carry explicit dispositions. Automatically integrated into `rule0 verify` (`SdidPlugin.on_verify`) and `rule0 review-pack` Pillar 1 when `spec/external_contracts.lock.json` is present.

---

## 16. Logic-First / Presentation-as-Projection & Mechanical Tier-Inversion Guards (`#39`)

To prevent **Presentation-Before-Logic Inversion** (where authoritative domain state, safety constraints, or external data parsing are wired directly into UI/overlay layers before or around logic layers, creating split-source-of-truth seams):

1. **Logic Layer First:** Whenever a capability or decision introduces authoritative domain state, safety constraints, hard exclusions, ceilings, or lifecycle transitions, the owning `tier != interface` (`core` / `domain` / `service` / `runtime` / `data`) contract, schema, and enforcement logic MUST be designed and wired **before** any `tier: interface` presentation work.
2. **Presentation as Pure Projection (Single Source of Truth):** Every `tier: interface` / UI / overlay node MUST render strictly as a read-only projection of authoritative logic-layer outputs/DTOs. Presentation layers MUST NOT bypass logic layers to re-parse raw external safety/data feeds or hold parallel shadow state.
3. **Explicit Advisory-Only Boundary:** Non-authoritative situational-awareness overlays (e.g., reference basemaps, non-enforced visual annotations) MUST be explicitly marked `advisory_only: true` in `DEC-*.md` frontmatter so they are never confused with enforced logic-layer constraints.

### Mechanical Enforcement (`sdid spec --check-tier-inversion` / `.agents/rule0.json`)
- **Decision / Capability Scope Audit (`[SpecTierInversionDecision]`):** Detects active `DEC-*.md` records whose `## Decision` or `anti_specs` declare hard enforcement/safety/exclusion language (`exclusion`, `no-fly`, `ceiling`, `geofence`, `veto`, `hard limit`, `hard stop`, `safety interlock`, `authoritative state`, etc.) while linking *only* to `tier: interface` capabilities (and not marked `advisory_only: true`). Surfaces as non-blocking advisories in `sdid spec --check` by default, and fails closed when `spec.enforce_logic_first_decisions: true` or `--check-tier-inversion` is enabled.
- **Opt-In Raw-Ingest Import Guard for `tier: interface` Nodes (`[SpecTierInversionImport]`):** Configure `spec.raw_ingest_modules` (file globs or dotted Python module prefixes) and optional `spec.authoritative_domain_layers` in `.agents/sdid.json` / `.agents/rule0.json`. Any `tier: interface` module directly importing a raw-ingest parser/loader fails closed during `--check-graph-imports`, `--check-tier-inversion`, `SdidPlugin.on_check()`, and `SdidPlugin.on_verify()` (unless annotated with `# rule0-ok:`).

---

## 17. Design-First Q&A & Code-Fallback = Spec Gap (`#63`)

A healthy `spec/` is not only an edit-time guardrail — it is the **primary answer surface** for architectural, behavioral, and design-rationale questions ("how does X work?", "why did we choose Y?", "what are the invariants, limits, or failure modes of Z?").

### 17.1 The 3-Step Design-First Q&A Protocol

1. **Query `spec/` First:** Before grepping or opening implementation source files to answer a design, architecture, or behavior question, query `spec/` via `sdid spec --search "<topic>"`, `sdid spec --context-for <node_or_path>`, or `spec/SPEC_INDEX.md`.
2. **Fall Back to Code Only When Necessary:** Open implementation source files when `spec/` does not answer the question, or when diagnosing a concrete implementation bug / line-level code defect.
3. **Code-Fallback = Spec Gap (Backfill, Don't Mirror Code):** Whenever answering a design/architecture/behavior question forces a fallback to implementation code because `spec/` is missing or ambiguous, treat that fallback as a **Spec Gap** and backfill the missing architectural/behavioral invariant, schema shape, or decision rationale into the owning `CAP-*.md`, `DEC-*.md`, `HAZ-*.md`, `CONTRACT-*.md`, or `*.schema.json`.
   - **Keep `spec/` Behavioral & Architectural:** Backfill *what*, *why*, *invariants*, *failure modes*, and *typed schemas* — never copy line-by-line implementation details or raw `strict_src_dirs` file inventories into prose (`system_graph.json` `module_globs` already owns code mapping).

### 17.2 Opt-In Local Spec-Gap Telemetry & Backfill Loop

All telemetry and read-tool hooks are **opt-in and default-off** (zero overhead unless explicitly enabled) and write **strictly metadata-only** local JSONL records to `<common_gitdir>/rule0_spec_gaps.jsonl` (zero file contents, zero code snippets, zero raw prompts, zero absolute paths, zero secrets).

> **Config placement note:** In standalone `.agents/sdid.json`, place these keys under top-level `"spec": { ... }`. In a shared `.agents/rule0.json` (used by `rule0 guard`), place `pre_read_hook` under `"rule0": { "pre_read_hook": true }` and place the three SDID telemetry/hygiene keys under `"plugins": { "sdid": { "spec": { ... } } }` (or flat under `"plugins": { "sdid": { ... } }`) because `rule0`'s strict top-level `spec` schema rejects plugin-only keys.

- **`spec.spec_gap_telemetry: true`** *(default `false`)*:
  - Records `spec_lookup` events and `search_miss` events (when `sdid spec --search` returns `0` hits or `top_score < spec.search_miss_score_threshold`, default `0.0`).
  - Enables explicit gap logging during Q&A or `ssc`:
    ```bash
    sdid spec --repo-root . --record-gap --topic "<short topic>" [--files path/a.py path/b.py] [--json]
    ```
  - Enables `SdidPlugin.on_advise()` (`rule0 --advise`) to aggregate recent spec-gap events by `NODE-*` and emit a non-blocking `[SdidBackfillGap]` recommendation (`sdid_backfill_gap`).
  - Surfaces **Spec Self-Sufficiency / Code-Fallback Rate** in `sdid spec --scorecard` (`human_diagnostic_only: true`, never a CI gate) and summarizes recent spec-gap events in `rule0 stats`.
- **`rule0.pre_read_hook: true`** *(paired with `spec.spec_gap_telemetry: true`, default `false`)*:
  - Activates a strictly **non-blocking** (`decision: "allow"`) `PreToolUse` read-tool advisory (`SdidPlugin.on_read_tool_use()`) that distinguishes `cold_start_read` (session had no prior `spec/` lookup; emits `[SdidDesignFirst]` once per node per cooldown) from `post_spec_fallback_read` (session already ran `sdid spec --search` / `--context-for` for node `X` and still fell back to reading source code in `X`; logged silently without re-nagging). Historical `code_fallback_read` JSONL lines remain supported seamlessly in `summarize_spec_gaps()`.
- **Backfill watermark (`sdid spec --ack-gaps [--node NODE_ID ...] [--all]`, `#71`):**
  - Appends a metadata-only `kind="gap_backfilled"` watermark event (`node_id` or `"*"`) to `<common_gitdir>/rule0_spec_gaps.jsonl` (refusing symlinks) so `summarize_spec_gaps()` and `[SdidBackfillGap]` ignore resolved gap events strictly prior to the latest matching watermark without deleting historical audit lines.
- **Weekly scorecard self-sufficiency budget (`spec.min_self_sufficiency_pct` + `--fail-on-budget-breach`, `#71`):**
  - Optional `spec.min_self_sufficiency_pct` (`0..100`, default `null`) surfaces `self_sufficiency_budget` status in `sdid spec --scorecard`, and `--fail-on-budget-breach` exits non-zero in weekly CI scorecards when `spec_self_sufficiency_pct < min_self_sufficiency_pct`.
- **Fail-closed prose code-ref hygiene (`spec.prose_code_ref_hygiene_policy` / `--check-prose-code-ref-hygiene`, `#70`):**
  - `spec.prose_code_ref_hygiene_policy`: `"off" | "advise" | "enforce"` (backwards-compatible with `prose_code_ref_hygiene: true` → `"advise"` when omitted) and `spec.max_prose_code_refs_per_doc` (default `2`).
  - Under `"enforce"` or `--check-prose-code-ref-hygiene`, `sdid spec --check`, `SdidPlugin.on_verify()`, and `SdidPlugin.on_check_diff()` fail closed (`[SpecProseCodeRefHygiene]`) on `CAP-*`/`DEC-*`/`HAZ-*` prose (including `## Anti-Specs (Do Not Rebuild)`, while skipping frontmatter and fenced code blocks) exceeding the threshold for mapped `strict_src_dirs` filenames or wildcard globs (`src/**/*.py`), guiding authors to reference node IDs / module symbols instead.
- **Fail-closed leaf-doc bloat guard (`spec.leaf_doc_max_bytes_policy` / `--check-leaf-doc-size`, `#72`):**
  - `spec.leaf_doc_max_bytes_policy`: `"off" | "advise" | "enforce"` (default `"advise"`) and `spec.leaf_doc_max_bytes` (default `16384`). Under `"enforce"` or `--check-leaf-doc-size`, `CAP-*.md`, `DEC-*.md`, and `CONTRACT-*.md` docs exceeding the threshold fail closed (`[SpecLeafDocBloat]`), while `spec/references/*-REF.md` companion sheets stay excluded.
- **Drift, retired decision links, dead links & companion `-REF.md` boundary (`#73`):**
  - **Retired decisions (`retired_decisions` & `spec.stale_decision_link_policy`):** Active `CAP-*.md` docs listing `rejected`/`superseded` `DEC-*` IDs in active `decisions:` trigger `[SpecStaleDecisionLink]` (default `"warn"`, configurable `"off" | "warn" | "enforce"`). Move retired IDs to optional `retired_decisions: [...]` (Option A) or omit them from `CAP.decisions` while retaining `DEC.capabilities` (Option B) — both pass `[CrossLink]` and keep rejected/superseded `anti_specs` wired into `--context-for`.
  - **Co-amendment prompts (`review-pack`):** Modifying a `DEC-*.md` without touching linked `CAP-*.md` or existing `spec/references/<ID>-REF.md` surfaces advisory `co_amendment_prompts` in `SdidPlugin.on_review_pack()`.
  - **Dead-link check (`--check-spec-links` / `spec.check_spec_links`):** Fails closed (`[SpecBrokenLink]`) on broken relative Markdown links and dead `spec/...`, `scripts/...`, or `probes/...` paths across `spec/**/*.md` (including `spec/references/*-REF.md`).
  - **Companion `CONTRACT-*-REF.md` behavior-coverage policy (`spec.behavior_coverage_include_companion_refs`):** Default `false` keeps AST-tracked public symbols in `CONTRACT-*.md` (emitting an actionable `[BehaviorCoverageUndocumented]` hint when a symbol was moved into `spec/references/CONTRACT-*-REF.md`); setting `true` includes directly linked `spec/references/CONTRACT-*-REF.md` companions.




---

## 18. Opt-In Cross-Repo Abstract Base & Concrete Specialization Inheritance (`CAP-007`, `DEC-005`)

For component families split into an **abstract base repository** (`repo_role: "abstract"`) and one or more **concrete specialization repositories** (`repo_role: "concrete"`), `sdid/_spec_specialization.py` enforces OOP-style behavioral subtyping and SemVer upgrade hygiene across repository boundaries (100% opt-in; zero byte change for standalone repos):

- **Abstract Base Declarations (`system_graph.json`, `CAP-*`, `DEC-*`, `HAZ-*`):**
  - Declare optional `"repo_role": "abstract"`, `"component_id"`, `"package_name"`, `"package_version"`, `"base_repo"`, `"overridable_envelopes"` (`narrow_only` `[min, max]` or `subset_only` `allowed_values`), and `"deprecations"` in `system_graph.json`.
  - Mark `CAP-*` / `DEC-*` frontmatter with `inheritance: "final" | "abstract" | "overridable"` (hazards `HAZ-*` are always `final`; attempting any other value fails closed with `[SpecFinalInvariantTamper]`), and declare `abstract_slots` (`slot_id`, `required_protocol` / `required_schema`, `conformance_suite`, `required`).
  - Export content-addressed `base_spec.lock.json` via `sdid spec --export-base-spec [--output base_spec.lock.json]` (supports multi-level `abstract -> abstract -> concrete` transitivity).
  - **Zero-Leak Purity (`--check-abstract-purity` & `--audit-base-leaks`):** Abstract repos MUST NEVER commit downstream concrete denylist keys (`forbidden_domain_terms`, etc. → `[SpecAbstractDenylistLeak]`). Instead, concrete repos run `sdid spec --audit-base-leaks --forbid-terms-file <private_path> [--target-base-dir <dir>]` from their own private environment to catch any accidental upstream leak (`[SpecAbstractConcreteLeak]`).
- **Concrete Specialization Binding (`spec/specializations/<base_id>.md` + `<base_id>.lock.json`):**
  - Auto-validated during `sdid spec --check` and `--check-specialization`: 100% exhaustiveness on required `abstract_slots` with polyglot `handler_ref` + positive/negative test verification (`[SpecAbstractUnimplemented]`), Liskov narrowing on `envelope_overrides` (`[SpecOverrideOutOfEnvelope]`), zero tampering with `final` invariants/hazards (`[SpecFinalInvariantTamper]`), conformance suite wiring (`[SpecConformanceMissing]`), and installed package version parity via `--verify-installed-base` (`[SpecBaseVersionSkew]`).
  - `sdid spec --context-for <path_or_id>` automatically projects inherited `final` invariants, `HAZ-*`, and `anti_specs` from pinned `spec/specializations/*.lock.json` without duplicating base prose.
- **Software-Engineering Change Management Gates:**
  - Upstream PRs: `sdid spec --check-base-release --base-ref <ref>` fails closed (`[SpecBaseSemverViolation]`) if breaking slot/envelope/final changes lack a MAJOR SemVer bump.
  - Downstream upgrades: `sdid spec --diff-base-upgrade <base_id> --candidate <new_base_spec.lock.json>` classifies changes into `patch_safe` | `minor_compatible` | `major_breaking`, exiting non-zero (`[SpecUpgradeBreaking]`) with a concrete migration checklist on breaking updates.

---

## 19. Multi-Stage Fault Slippage (S0–S5) & S5→S0 Negative-Memory Closure

SDID is **Stage 0 (`S0`)** of the repository's unified 6-stage Fault Slippage & Left-Shift model (`rule0 scorecard` + `sdid spec --scorecard`, strictly human-diagnostic per `DEC-023`):

| Stage | Owner | What It Catches |
| :--- | :--- | :--- |
| **S0 — Pre-Code Design & Research** | **`rule0-sdid`** | Spec friction blocks (`tool == "spec"`), tier inversions, broken contracts/schemas, `reopen_triggers`, external lock violations, `stage0_zero_blast_catches`, ML `wasted_run_avoidance`, and uncalibrated `sim_coverage` promotions |
| **S1 — Local Hooks & Tests** | `rule0` | Pre-commit / pre-push / `PreToolUse` / `Stop` AST & test gates (excluding `tool == "spec"` to guarantee zero S0/S1 double-counting) |
| **S2 — PR CI** | `rule0` | Pull-request CI failures (disaggregated into app CI vs. governance CI) |
| **S3 — Pre-`main` Review, Cold Audit & Train** | `rule0` + `rule0-poweruser` | `review-pack` / Cold-Context Diff Audit findings, PR `CHANGES_REQUESTED` reviews, and rolling `integrate/train` sweep rejections |
| **S4 — Post-`main` Escapes (`72h`)** | `rule0` | Production reverts or `fix` commits landing on `main` within `72h` of a prior change to the same file |
| **S5 — Production & Rollback Escapes** | `rule0` (`RELEASE_AND_DEPLOY.md` §9) | Live prod bugs, deployment rollbacks, canary aborts, and CX impacts recorded via `rule0 record-incident` (`.agents/prod_incidents.jsonl`), verified `escape:prod` labels, or fix-only hotfix tags (`unmeasured` fails closed to `null` — never a false `0` or `100%` pre-prod claim) |

### Closing the Loop: S5→S0 Negative-Memory Graduation
Fixing a production escape or deployment rollback with only a code patch + unit test (`S1`) leaves clean-room specs blind to the failure class. Whenever an `S5` incident is logged in `.agents/prod_incidents.jsonl` (referencing `issue`, `pr`, or release `ref`), close the loop all the way back to **S0**:
1. Encode the operational boundary or failure class in **`spec/hazards/HAZ-*.md`** (or `anti_specs` / `reopen_triggers` on the owning **`DEC-*.md`**) linking the incident's `issue` / `pr` / `ref`.
2. Upgrade `sim_coverage` (e.g., `sim_modeled_uncalibrated` → `sim_executable` with empirical calibration or `hw_gate_refs`) so future designs cannot silently assume unverified runtime behavior.
3. Track closure read-only via `s5_to_s0_graduation` in `sdid spec --scorecard` (`observability: "unmeasured"` when no incident log exists, never a false `100%`).

---

## 20. Clean-Room Polyglot Design Patterns Collection (`--context-for` & `--check-pattern-provenance`)

`sdid spec` ships a built-in **28-card Two-Tier Clean-Room Design Patterns Collection** (`sdid/_spec_patterns.py` + `sdid/_spec_pattern_catalog_extended.py`, extensible via repo-local `spec/patterns/*.md`) verified zero-encumbrance under `Apache-2.0` (`authorship: "original-clean-room"`) via `sdid spec --check-pattern-provenance`:

- **Tier A (Language-Independent Intent Card):** `category` (`creational`, `structural`, `behavioral`, `concurrency`, `resilience`, `safety-systems`), `pattern`/`intent`, `problem_force`, `invariant_contract`, `structural_smells`, `when_not_to_use`, `anti_pattern`, optional `norvig_dissolution` tags, and clean-room `provenance`.
- **Tier B (5-Language Realization Map):** Per-language `realizations` for `python`, `rust`, `typescript`, `cpp`, and `gdscript` (`status`: `native_feature | stdlib | idiom | pattern_needed | anti_pattern`, `guidance`, `stdlib_primitives`, and `linter_rules`), filtered automatically to the target file's language inside `sdid spec --context-for`.
- **Companion Resilience Breakers (`circuit-breaker` vs. `persistent-ingest-circuit-breaker`):**
  - `circuit-breaker`: In-process monotonic-clock RPC circuit breaker (`enum.StrEnum` + `time.monotonic()` + `threading.Lock` in Python; `std::time::Instant` + `Mutex` in Rust) for long-lived service clients.
  - `persistent-ingest-circuit-breaker`: Companion archetype for ephemeral scheduled multi-source ingestion, connector, harvester, watermark-store, and incremental sync modules—persisting per-`source_id` `CLOSED | OPEN | HALF_OPEN` state atomically alongside sync watermarks, gating `record_success()` strictly after full body read + WAF/challenge screening + payload parsing, enforcing single-probe `HALF_OPEN` recovery without cursor advancement on failure, and separating local auth/credential expiry from breaker cooldowns. Triggered automatically via targeted ingest/connector/harvester/watermark/sync path globs and deterministic Python AST / Rust token signals without noisy false positives on unrelated utility or in-process RPC breaker modules.
