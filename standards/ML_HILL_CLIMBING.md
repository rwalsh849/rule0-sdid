# ML Hill-Climbing & Model Lifecycle Standard

> Harness-agnostic, domain-neutral methodology for iterative machine learning, ranking, scoring, and empirical modeling. Pairs with [`EXPERIMENT_LEDGER.md`](EXPERIMENT_LEDGER.md) (`sdid ledger`), [`EVAL_AND_OUTPUT_AUDIT.md`](EVAL_AND_OUTPUT_AUDIT.md), and [`SDID.md`](SDID.md). Opt-in for repositories that train, tune, calibrate, or evaluate statistical/ML models.

---

## 1. Group-Aware Splits & Locked Zero-Shot Holdouts

1. **Match Split Boundaries to Real Correlation Structure:** Never evaluate correlated data with naive random row splits. Group cross-validation and train/val/test splits by the actual unit of correlation — entity, user, session, source document, group/cluster, time window, or physical block — so near-duplicates never leak across splits.
2. **Lock at Least One Untouched Zero-Shot Holdout:** Designate a representative real-world holdout set strictly off-limits for feature engineering, threshold tuning, hyperparameter sweeps, or prompt iteration. Report its score only as a final generalization check.
3. **Representative Cohorts Over Toy Fixtures:** Do not promote model, ranking, or preprocessing changes on single-item spot checks or minimal smoke fixtures. Validate against stratified real-corpus cohorts plus hard negatives (see also [`WORK_QUEUE_AND_TRAIN.md`](WORK_QUEUE_AND_TRAIN.md) §2 for sandbox-to-local handoffs).
4. **Enforce Mechanically (`sdid split-audit`):** Run `sdid split-audit` against `(train_records, eval_records)` to emit a canonical `split_audit` block (`zero_leakage_verified: true`, `train_groups`, `eval_groups`, `audit_sha256`), seal `train_groups` / `train_split_manifest_sha256` inside `sdid/ledger.py` `lock_checkpoint()`, and enable `ledger.require_split_audit_for_promoted: true` in `.agents/sdid.json` / `.agents/rule0.json` to ratchet promoted runs fail-closed.

---

## 2. Real-Data Grounding & Synthetic Disclosure

1. **Never Promote on Synthetic Data Alone:** Synthetic or simulated data is valuable for debugging, stress-testing edge cases, and data augmentation, but never accept, tune, or promote preprocessing transforms, features, or model checkpoints based solely on synthetic/simulated benchmarks. Anchor decisions to diverse, real holdout data.
2. **Disclose Synthetic Benchmarks Explicitly:** Tag synthetic or mocked evaluation sets explicitly (for example, `is_synthetic_benchmark: true` in run metadata and UI summaries) so they can never be conflated with real production or field measurements.

---

## 3. Mechanistic Ablation Attribution & No Synthetic Backfills

1. **Verify What Actually Caused the Gain:** Before attributing a metric jump to a new module, feature, loss term, or transform, run controlled ablations / negative controls and inspect learned weights, gates, or coefficients. If a new component collapses toward a no-op (e.g., near-zero learned weight), attribute the improvement to whatever else changed (such as augmentation, data cleaning, or regularization) rather than keeping dead complexity.
2. **Log Both Wins and Negative Results:** Record baselines, ablations, Pareto trade-offs, and `rejected_dead_end` experiments in the append-only experiment ledger (`sdid ledger`) with exact provenance so future sessions never repeat disproven ideas.
3. **Never Backfill Synthetic Proxy Signals onto Historical Logs:** When introducing a new signal that was not recorded in historical telemetry, strictly forbid fabricating, approximating, or backfilling proxy values onto past logs to make offline training/evaluation appear apples-to-apples. Either collect real observations for a cycle first, or document an explicit judgment call backed by side-by-side human evaluation ([`EVAL_AND_OUTPUT_AUDIT.md`](EVAL_AND_OUTPUT_AUDIT.md) §1) and a pre-agreed post-deploy validation plan ([`RELEASE_AND_DEPLOY.md`](RELEASE_AND_DEPLOY.md)).

---

## 4. Tiered Retraining (`Tier 0–3`), Capacity-Wall Stop Rule & Read-Only Drift Monitoring

Separate routine data freshness from model mutation so scheduled syncs never destabilize promoted quality:

| Tier | Action | When to Use |
| :--- | :--- | :--- |
| **Tier 0 — No Rebuild** | Rely on normal incremental data/index updates; mutate `0` model artifacts. | Routine small data changes below defined drift thresholds. |
| **Tier 1 — Lightweight Refresh** | Rebuild lookup tables, alias/lexicon indexes, or calibration metadata without retraining model weights. | Entity/alias coverage or minor metadata drift where underlying representations still generalize. |
| **Tier 2 — Targeted Continuation** | Lock the current champion in the checkpoint vault (`sdid/ledger.py`), refresh auxiliary artifacts, and run a focused continuation/fine-tune pass. | Localized slice failures, moderate distribution shift, or new task examples that fit within current model capacity. |
| **Tier 3 — Clean Full Retrain** | Retrain from scratch (or upgrade architecture/capacity) in one joint pass over all tasks, slices, and hard negatives. | Major schema/domain/volume shifts, backbone upgrades, or when Tier 2 hits a capacity wall. |

1. **Capacity-Wall ("Whack-a-Mole") Stop Rule:** When stacked `Tier 2` continuation patches begin exhibiting cross-slice boundary displacement — fixing one cohort regresses another previously passing cohort or hard-negative slice — **halt further sequential continuation patching immediately**. Escalate directly to a clean `Tier 3` joint retrain (and record the dead end in the ledger and SDID `anti_specs`). Use `sdid spec --repo-root . --hill-climb` (or `sdid ledger --ledger <path> --hill-climb --stagnation-threshold 5`) to mechanically detect consecutive non-improving / `rejected_dead_end` streaks and verify promotion candidates against `project_goals`, `objective`, `tie_breaker`, `min_margin`, `split_audit`, and `ENV_DRIFT`.
2. **Read-Only Drift Monitoring:** Scheduled drift checks run strictly read-only against data stores and emit structured alert/report payloads naming the triggered threshold and recommended tier. Never auto-retrain or overwrite promoted checkpoints unattended.

---

## 5. Hard Promotion Gates & Regime-Conditional Routing

1. **Fail-Closed Quantitative Promotion Gates:** Define explicit promotion gates covering global quality, worst-slice performance, hard-negative false-positive rate (FPR), calibration coverage, and sample-size minimums. Never promote a candidate that fails any mandatory gate, even if an aggregate score rises.
2. **Lock Outgoing Champion First:** Always create an immutable SHA-256 checkpoint lock (`sdid/ledger.py` vault) before overwriting or promoting over a known-good artifact.
3. **Regime-Conditional Routing Over Averaged Compromises:** When a model or pipeline wins on average but degrades catastrophically in a known operating regime (e.g., missing input modality, low-resource slice, cold-start entity, or uncalibrated sensor/input), do **not** ship the compromised average alone. Route explicitly by detected operating regime to a regime-safe model/fallback, and capture the trade-off and rejected single-model approach as an SDID `DEC-*` record with explicit `anti_specs` (`standards/SDID.md`).

---

## 6. Hard-Negative Mining & Holdout Isolation

Hard-negative mining is one of the highest-leverage hill-climbing loops for reducing real-world false positives, and also one of the easiest ways to silently leak holdouts or collapse recall:

1. **Strict Train-Only Mining Provenance (`sdid split-audit --mined-manifest ... --eval-manifest ...`):** Never mine hard negatives from validation, test, or locked zero-shot holdout splits. Generate a canonical SHA-256 `hard_negative_audit` block (`audit_hard_negative_mining()`) proving `source_split` is non-holdout and `mined_from_groups ∩ eval_groups == ∅` (plus zero content-hash and perceptual-hash overlaps), and attach it to the ledger row. Whenever present, `sdid ledger --verify`, `sdid spec --verify-ledger`, and `SdidPlugin.on_check()` validate `hard_negative_audit` fail-closed against tampering or holdout leakage.
2. **Recall-Floor Anchoring & Calibrated Negative Ratios:** Over-mining hard negatives or inflating `negative_ratio` routinely slashes false-positive rate by collapsing positive recall or displacing adjacent slices ("whack-a-mole"). Declare `hard_negative_metrics`, `positive_anchor_metrics`, optional `max_anchor_regression`, and optional `requires_hard_negative_audit: true` on `EVAL-*.md` so `sdid spec --hill-climb` mechanically blocks candidates exhibiting `recall_collapse_on_hn_mining`, `positive_anchor_regression`, or missing/invalid `hard_negative_audit`.
3. **Unbiased Evaluation Cohort Construction:** Never construct, filter, or sort evaluation cohorts using the candidate miner's own similarity or confidence scores (record this explicitly in `EVAL-*.md` `anti_specs`). Mined hard negatives belong in the training pool or a separately labeled hard-negative stress slice — never silently substituted for an unbiased holdout.
4. **Multi-Round Mining Stop Rule:** Record `mining_round`, `mined_from_run_id`, and `negative_ratio` on every mining round. When consecutive rounds fail to advance the recall/FPR Pareto frontier without regressing positive anchors (flagged by `capacity_wall_warning` or `recall_collapse_candidates` in `--hill-climb`), stop stacking mining rounds and escalate to a `Tier 3` clean retrain, label-quality audit, or representation upgrade.

---

## 7. Warm-Start Checkpoint Selection & No-Op Export Guards

When fine-tuning from an already-converged checkpoint (`pretrain_weights` set, `warmup_epochs >= 0`), the initial warmup epoch(s) still closely resemble the pretrained baseline and frequently score highest on a trainer's generic default validation metric (e.g., `val/ema_mAP_50_95` or `val/loss`) even while later post-warmup epochs substantially improve the true operational goal (e.g., `FROC nAUC` at an operational `FP/100` budget). Left unchecked, a default `BestModelCallback` silently restores and exports the untrained Epoch-0 weights as a "completed" fine-tune:

1. **Log Standardized Checkpoint-Selection Provenance:** Record optional fields under ledger `params` or `checkpoint_selection`: `pretrain_weights` (non-empty string when warm-starting), `warmup_epochs` (finite float `>= 0`), `exported_epoch` (int `>= 0`), `epochs_completed` (int `>= 1`), and `selection_metric` / `checkpoint_selection.metric` (string).
2. **Enforce the Warm-Start No-Op Guard (`WARMSTART_NOOP_EPOCH0`):** Both `sdid ledger --verify` and `sdid ledger --hill-climb` / `sdid spec --hill-climb` emit structured `WARMSTART_NOOP_EPOCH0` warnings whenever a warm-started non-`rejected_dead_end` run exports an epoch `<= math.ceil(warmup_epochs)` (unless explicitly acknowledged via `allow_noop_warmstart_export: true`). Enable opt-in fail-closed rejection via `reject_noop_warmstart_export: true` in `EVAL-*.md` frontmatter (enforced by `sdid spec --check` and blocking promotion in `sdid spec --hill-climb`) or `--reject-noop-warmstart-export` in `sdid ledger --verify`.
3. **Align Checkpoint Selection with Operational Goals — Strictly on Validation Splits (`SELECTION_METRIC_MISALIGNMENT`):** Declare optional `selection_metric_allowlist` (and/or `primary_metric`) on `EVAL-*.md`, or pass `--objective` / `--goal` / `--selection-metric-allowlist` to `sdid ledger --hill-climb`. When a run selects its exported checkpoint on a generic localization or loss metric whose family conflicts with the declared operational goal, `sdid` emits a non-blocking `SELECTION_METRIC_MISALIGNMENT` advisory reminding operators to inspect post-warmup epoch checkpoints **strictly on validation splits** — never peeking at or selecting checkpoints on locked zero-shot holdouts.
