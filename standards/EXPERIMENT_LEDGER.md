# Experiment Ledger & Golden Checkpoint Standard

> Harness-agnostic scientific reproducibility rules backed by `sdid ledger` (`sdid/ledger.py`). For iterative modeling methodology (grouped splits, synthetic grounding, ablation attribution, `Tier 0–3` retraining, capacity-wall stop rule, and regime-conditional routing), see [`ML_HILL_CLIMBING.md`](ML_HILL_CLIMBING.md).

---

## 1. Core Rules

1. **Consult Before Running:** Inspect the repository's JSONL experiment ledger and benchmark history notes before designing ablations so prior `baseline`, `pareto_tradeoff`, and `rejected_dead_end` findings are never repeated.
2. **Log Both Wins and Negative Results:** Record every meaningful ablation, baseline, Pareto trade-off, promoted run, and rejected dead end with honest metrics, git/artifact SHA-256 provenance, `hypothesis`, and `finding`.
3. **Strict Finite JSON (`allow_nan=False`):** Never write `NaN` or `Inf` into any ledger file; never hand-edit aggregate summaries outside the ledger pipeline.
4. **Zero Holdout Leakage:** Never tune thresholds, hyperparameters, or rules against designated zero-shot holdout benchmarks.
5. **Golden Checkpoint Vault Locking:** Before retraining or overwriting a promoted model artifact along an investigative track, create an immutable SHA-256 lock (`locked_checkpoints.json` + read-only vault copy via `rule0/ledger.py`) so known-good artifacts can always be verified and restored cleanly.

---

## 2. Canonical `status` Field & Mixed-Ledger `split_audit` Scoping

1. **Canonical `status` Field (Fail-Closed Against Schema Drift):** Every ledger row MUST record promotion state in the canonical `"status"` field (`"promoted"`, `"baseline"`, `"pareto_tradeoff"`, `"ablation"`, or `"rejected_dead_end"`). When `ledger.require_split_audit_for_promoted: true` is enabled (or via `rule0/ledger.py --verify` / `--check-split-audit`), rows carrying `"outcome": "promoted"` without canonical `"status": "promoted"` — or non-canonical status casing such as `"PROMOTED"` — fail closed with `[LedgerSchemaDrift]` rather than silently bypassing the gate.
2. **Scoped `split_audit` Gating for Mixed ML + Non-ML Ledgers:** Repositories that log both supervised ML train/eval runs and non-ML system benchmarks (e.g., physics simulations, fault matrices, latency sweeps) in a single append-only ledger can tag rows with optional `"phase"` and/or `"run_kind"` string metadata (e.g. `"run_kind": "ml_eval"` vs `"run_kind": "system_bench"`) and configure scoping filters under `ledger` in `.agents/rule0.json` (or matching repeatable flags on `rule0/ledger.py --check-split-audit`):
   - `split_audit_required_phases` / `--required-phase` — opt-in allowlist of `"phase"` values requiring verified `split_audit` on promoted rows.
   - `split_audit_exempt_phases` / `--exempt-phase` — opt-out denylist of non-ML `"phase"` values exempt from `split_audit`.
   - `split_audit_required_run_kinds` / `--required-run-kind` — opt-in allowlist of `"run_kind"` values requiring verified `split_audit` on promoted rows.
   - `split_audit_exempt_run_kinds` / `--exempt-run-kind` — opt-out denylist of non-ML `"run_kind"` values exempt from `split_audit`.
3. **Evaluation Semantics & Fail-Closed Disjointness:**
   - **Defaults (all four lists empty):** Every `status == "promoted"` row outside `split_audit_legacy_run_ids` MUST carry a verified `split_audit` block.
   - **Disjointness:** Any overlap between `split_audit_required_phases` and `split_audit_exempt_phases`, or between `split_audit_required_run_kinds` and `split_audit_exempt_run_kinds`, fails closed at config load (`ConfigError`) and audit time (`ValueError`).
   - **Precedence & Conjunction:** Explicit exemptions (`exempt_*`) skip matching promoted rows; every non-empty required filter (`required_*`) must match (conjunctive). Prefer `exempt_*` when untagged promoted rows should remain fail-closed; use `required_*` when only specific ML phases or run kinds involve dataset splits. Never fabricate dummy `split_audit` blocks for non-ML runs (Rule 0 violation).

```json
{
  "ledger": {
    "require_split_audit_for_promoted": true,
    "split_audit_required_phases": ["ml_train", "ml_eval"],
    "split_audit_exempt_run_kinds": ["system_bench", "physics_sim"]
  }
}
```

---

## 3. Optional 4-Layer `env_provenance` Block & `ENV_DRIFT` Comparator

When benchmarks run against complex evaluation environments (simulators, renderers, container runtimes, or multi-stage pipelines), coarse version strings and short commit SHAs cannot guarantee apples-to-apples comparisons. `rule0/ledger.py` supports an optional, self-integrity-checked 4-layer `env_provenance` block mirroring `split_audit`'s canonical SHA-256 pattern (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=True`, `allow_nan=False`):

1. **`env_world_sha256` (Apples-to-Apples Invariant):** 64-hex lowercase SHA-256 over configured `ledger.env_world_watch_paths` (files/directories relative to `repo_root`), `engine_version`, and canonical `scenario_manifest` (seeds, fixtures, environmental knobs).
2. **`capabilities_sha256` (+ optional `capabilities_snapshot`):** 64-hex lowercase SHA-256 over active feature flags, capability constraints, and optional `spec/spec_graph.json` SHA-256 so ablations can diff which capabilities changed.
3. **`artifacts_sha256`:** Mapping of trimmed non-empty artifact keys to exact 64-hex lowercase SHA-256 digests for loaded models, weights, or external packs.
4. **`runtime_code_sha256` + `git_head_sha` + `git_dirty`:** 64-hex runtime code digest, full 40-hex lowercase commit SHA, and strict boolean `git_dirty` flag.
5. **`provenance_sha256`:** Self-integrity 64-hex SHA-256 over canonical JSON of `env_provenance` excluding `provenance_sha256`.

### Fail-Closed Validation & Opt-In `.agents/rule0.json` Flags

- Whenever `env_provenance` is present on any ledger row, `verify_ledger_file()`, `upsert_experiment_run()`, `audit_ledger_env_provenance()`, and `rule0/guard.py --check` always validate all 64/40-hex digests, strict boolean `git_dirty`, trimmed artifact keys, `capabilities_snapshot` hash agreement, and `provenance_sha256` self-integrity — even when opt-in flags are `false`.
- All promotion gates default to `false` to preserve backwards compatibility on legacy ledger rows, with brownfield grandfathering & phase/run_kind scoping mirroring `split_audit_*`:
  - `ledger.require_env_provenance_for_promoted` (`bool = false`): reject in-scope `status == "promoted"` rows outside `env_provenance_legacy_run_ids` missing `env_provenance` with `[LedgerEnvProvenanceMissing]`.
  - `ledger.env_provenance_legacy_run_ids` (`list[str] = []`): grandfathered historical promoted `run_id`s exempt from missing-`env_provenance` failure (any `env_provenance` block *present* on a grandfathered row is still verified fail-closed against tampering).
  - `ledger.env_provenance_required_phases` / `env_provenance_exempt_phases` / `env_provenance_required_run_kinds` / `env_provenance_exempt_run_kinds`: disjoint scoping filters matching `split_audit_*`.
  - `ledger.forbid_dirty_tree_for_promoted` (`bool = false`): reject `status == "promoted"` rows outside `forbid_dirty_tree_legacy_run_ids` with `env_provenance.git_dirty=True` or `git_tree_dirty=True` with `[LedgerDirtyTreePromoted]`.
  - `ledger.forbid_dirty_tree_legacy_run_ids` (`list[str] = []`): grandfathered historical promoted `run_id`s exempt from `[LedgerDirtyTreePromoted]`.
  - `ledger.env_world_watch_paths` (`list[str] = []`): relative paths hashed by `compute_env_world_sha256()` / `build_env_provenance()`.

```json
{
  "ledger": {
    "require_env_provenance_for_promoted": true,
    "forbid_dirty_tree_for_promoted": true,
    "env_provenance_legacy_run_ids": ["legacy_promoted_run_001"],
    "forbid_dirty_tree_legacy_run_ids": ["legacy_promoted_run_001"],
    "env_world_watch_paths": ["env/world.json", "configs/scenarios"]
  }
}
```

### CLI Run Comparison (`--compare`) & Hill-Climbing Summary (`--hill-climb`)

Compare two runs across all 4 provenance layers and fail closed on drifted evaluation worlds:

```bash
sdid ledger --ledger experiments/ledger.jsonl --compare run_a run_b --strict-env-match --json
sdid ledger --ledger experiments/ledger.jsonl --hill-climb --objective "maximize:f1" --goal "fpr <= 0.05"
```

- Emits `status: "ENV_DRIFT"` (and exits non-zero under `--strict-env-match`) whenever `env_world_sha256` differs between `run_a` and `run_b`.
- Emits structured layer-by-layer diffs (`added`, `removed`, `changed`) across `capabilities_snapshot`, `artifacts_sha256`, and `runtime_code` so ablations remain transparent and reproducible.
- Fails closed with `status: "ENV_PROVENANCE_INVALID"` (always non-zero) if either run carries a malformed or tampered `env_provenance` block, and emits `status: "ENV_PROVENANCE_MISSING"` (non-zero under `--strict-env-match`) if either run lacks `env_provenance`.
