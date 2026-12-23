# Agent Operational Guide (`sdid`)

This repository provides **Twin-Loop Spec-Driven Iterative Development (SDID)** — combining **Design Development** (*using code to build and validate designs via governed evaluators, hard-case slices, and experiment ledgers*) with **Verified Embodiment** (*3-Way Parity between `spec/`, shipped code, and verification/negative tests*).

## Core Standards

- **Twin-Loop SDID (Design Development + Verified Embodiment):** [`standards/SDID.md`](standards/SDID.md) — validated via `sdid spec` (`python3 -m sdid.spec`).
- **Experiment Ledger & Golden Checkpoint Vault:** [`standards/EXPERIMENT_LEDGER.md`](standards/EXPERIMENT_LEDGER.md) — managed via `sdid ledger` (`python3 -m sdid.ledger`).
- **ML Hill-Climbing & Split-Audit Discipline:** [`standards/ML_HILL_CLIMBING.md`](standards/ML_HILL_CLIMBING.md) — enforced via `sdid split-audit` (`python3 -m sdid.split_audit`).
- **Side-by-Side Eval & Two-Pass Output Audit:** [`standards/EVAL_AND_OUTPUT_AUDIT.md`](standards/EVAL_AND_OUTPUT_AUDIT.md).
- **Distill & Audit Skill:** [`skills/spec-distill-and-audit/SKILL.md`](skills/spec-distill-and-audit/SKILL.md).

## Maintainer Invariants

1. **Pure Python >= 3.12 Standard Library (`dependencies = []`):** Zero third-party runtime dependencies and zero hard runtime dependency on `rule0`.
2. **Seamless `rule0` Interoperability:** Registers `sdid = "sdid.rule0_plugin:create_plugin"` under `[project.entry-points."rule0.plugins"]` and supports zero-install submodule loading via `rule0.plugin_modules`.
3. **Orthogonal Mixed-Mode Opt-In:** Design Development primitives (`spec/evals/EVAL-*.md`, 4-mode `resolution_mode`, `project_goals`/`best_so_far`, `probe_dirs`, node-level `development_track`) MUST remain opt-in per directory, per node, and per decision — preserving 100% byte-identical compiled `spec_graph.json` and `SPEC_INDEX.md` output for classic SDID repositories.
4. **Zero Consumer-Repo Hardcoding:** Never branch on specific consumer repository names inside `sdid/`, `standards/`, or `skills/`.
