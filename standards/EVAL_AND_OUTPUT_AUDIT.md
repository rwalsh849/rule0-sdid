# Side-by-Side Evaluation & Two-Pass Raw-Output Audit Standard

> Harness-agnostic, domain-neutral protocol for evaluating behavioral pivots and auditing live or generated outputs beyond exit codes and HTTP status checks. Pairs with [`ML_HILL_CLIMBING.md`](ML_HILL_CLIMBING.md) and [`LOOKING_FOR_TROUBLE.md`](LOOKING_FOR_TROUBLE.md).

---

## 1. Side-by-Side Human Evaluation Gate

Offline scalar metrics and small unit fixtures routinely hide ranking inversions, out-of-vocabulary collapse, misleading visual artifacts, and filter/adapter regressions.

1. **When Required:** Before merging, promoting, or cutting a release for any non-trivial change to ranking, retrieval, classification/perception, filtering, fusion, or user-facing output behavior where aggregate numbers alone cannot guarantee perceptual quality.
   - In a remote sandbox lacking required full datasets or services, complete unit/static gates and hand off via Draft PR with an explicit local side-by-side review plan ([`WORK_QUEUE_AND_TRAIN.md`](WORK_QUEUE_AND_TRAIN.md) §2).
2. **Mandatory Transparency Controls:** Every side-by-side evaluation harness MUST provide:
   - **Production-faithful baseline vs. candidate:** Left = current production-faithful behavior; Right = candidate under test.
   - **Per-item provenance / attribution:** Show which sub-scores, rules, filters, or channels produced each item so reviewers can diagnose *why* an item moved.
   - **Live ablation / toggle controls:** Let reviewers toggle candidate components on/off cleanly against identical inputs.
   - **Fail-closed preflight parity check:** Verify required assets/models/configs resolve cleanly and parity tolerances hold *before* inviting human review.
3. **Strict Isolation:** Place ephemeral one-off review scripts in a dedicated scratch directory (never cluttering tracked source trees), and isolate any temporary data stores or indices under dedicated non-production namespaces. Never mutate production or shared staging state.
4. **Close the Loop Immediately:** Triage every defect observed during review by exact layer/component, file properly labeled GitHub issues for confirmed bugs, and record qualitative reversals or trade-offs in the experiment ledger (`rule0/ledger.py`).

---

## 2. Two-Pass Raw-Output Audit Protocol

A clean exit code (`0`) or `HTTP 200` status **never** proves an output is semantically correct or safe. Whenever auditing APIs, agent tools, batch exports, or generated bundles, execute both passes:

### Pass 1 — Automated Fail-Closed Invariant Assertions
Run deterministic assertions directly against the real serialized outputs (including successful `HTTP 200` payloads):
1. **Schema & type validity:** Valid finite values (`NaN`/`Inf` rejected), required fields present, valid enums/units.
2. **Actionability & provenance completeness:** Every claim, edge, or recommendation carries required evidence/source links, quotes, or traceable IDs.
3. **Budget & hygiene checks:** Enforce payload/wire size budgets, URL/asset safety, absence of null/placeholder leaks, and zero unexpected duplicate entries.
4. **Core domain/safety invariants:** Verify fail-closed repository invariants defined in `docs/agents/DOMAIN_PROBES.md` or project specs.
5. **Split-leakage & checkpoint provenance (ML benchmarks):** Every cited ML benchmark artifact or table MUST carry `"zero_leakage_verified": true` (from `rule0/split_audit.py` / `rule0-split-audit`) and model SHA-256 digests verifiable against `locked_checkpoints.json` (`eval_groups ∩ locked_checkpoint.train_groups == ∅`).

### Pass 2 — Manual Raw-Output & Visual-Honesty Review
Do **not** stop after Pass 1 assertions or error-rate summaries:
1. **Inspect sampled passing (`HTTP 200` / exit `0`) payloads directly** for:
   - Semantic drift or irrelevant answers returned with no error,
   - Empty or degraded synthesis fields masked by a successful envelope,
   - Silent omissions (e.g., missing sources or dropped cohorts with no explicit notice/warning),
   - Partial-match entity pollution or backwards ranking order,
   - **Visual-contrast honesty:** Check that dynamic scaling/normalization never stretches a flat noise floor to appear like meaningful signal (enforce a minimum signal span or fixed reference scale).
2. **Separate Symptom Bugs vs. Missing Capabilities:** Explicitly distinguish immediate implementation bugs from missing underlying product/system capabilities, and file separate properly labeled GitHub issues for **both** ([`GITHUB_WORKFLOW.md`](GITHUB_WORKFLOW.md)).
3. **Freeze the Evidence:** Persist the run artifact/JSON, record findings in the experiment ledger (`rule0/ledger.py`) when evaluating model/ranking/tool quality, and verify integrity before closing the audit.
