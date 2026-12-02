# Code removed from HEAD

Code that the current system, the final analyses, the dataset reproduction and the thesis/paper no longer use was
removed in the codebase audit of 01/12/2026. Every file is still in git: **`git show <commit>:<path>`** prints it,
and `git checkout <commit> -- <path>` restores it, with the commit that each section names. Receipts that name a
removed file were produced by the version at or before that commit.

## Audit of 01/12/2026, last commit with the files: `119fe2a`

| Removed file | Receipts that name it |
|---|---|
| `scripts/analysis/adoption_verdict.py` | - |
| `scripts/analysis/alarm_tokens.py` | - |
| `scripts/analysis/app_overhead.py` | `results-20261029/app-overhead` |
| `scripts/analysis/arm_scenarios.py` | - |
| `scripts/analysis/attack_vs_benign.py` | `results-20261023`, `results-20261025`, `results-20261026` |
| `scripts/analysis/burden_blind_test.py` | `results-20261025`, `results-20261026` |
| `scripts/analysis/burden_levers.py` | `results-20261022` |
| `scripts/analysis/cadence_gaps.py` | `results-20261026` |
| `scripts/analysis/cbds_confirmation.py` | - |
| `scripts/analysis/cluster_threshold.py` | `results-20261113/ml-final-study` |
| `scripts/analysis/confirm_campaign.py` | `results-20261023`, `results-20261025`, `results-20261026` |
| `scripts/analysis/falco_baseline.py` | `results-20261025` |
| `scripts/analysis/ideas_burden.py` | - |
| `scripts/analysis/improvement_offline.py` | `results-20261119/improvement-round` |
| `scripts/analysis/lidds_chids.py` | - |
| `scripts/analysis/lidds_dl_baselines.py` | `results-20261031/dl-baseline-smoke` |
| `scripts/analysis/lidds_ml_token_pool.py` | `results-20261110/lidds-ml-v5` |
| `scripts/analysis/lidds_ml_v5.py` | `results-20261110/lidds-ml-v5` |
| `scripts/analysis/lidds_token_explain.py` | `results-20261112/token-explain` |
| `scripts/analysis/live_tripwire.py` | `results-20261026` |
| `scripts/analysis/multiple_comparisons.py` | - |
| `scripts/analysis/pulse_v5_select.py` | `results-20261110/lidds-ml-v5`, `results-20261111/pulse-live-v5-fit` |
| `scripts/analysis/rca_flow_coverage.py` | `results-20261023` |
| `scripts/analysis/rca_follow_up.py` | `results-20261112/pulse-live-v5-1110` |
| `scripts/analysis/rca_latency.py` | `results-20261023` |
| `scripts/analysis/rca_suspect_reasons.py` | - |
| `scripts/analysis/rich_token_cache.py` | - |
| `scripts/analysis/rule_comparison.py` | `results-20261025`, `results-20261026` |
| `scripts/analysis/rule_tier.py` | - |
| `scripts/analysis/session_channel.py` | - |
| `scripts/analysis/token_load.py` | `results-20261113/ml-final-study` |
| `scripts/analysis/token_probe_volume.py` | `results-20261107/token-probe-build` |
| `scripts/analysis/tripwire_verdict.py` | - |
| `scripts/audit_cluster_runtime.py` | - |
| `scripts/final_system_analysis.sh` | `results-20261026` |
| `scripts/improvement_rich_run.sh` | - |
| `scripts/lidds2019_after_live.sh` | - |
| `scripts/lidds_chids.sh` | - |
| `scripts/lidds_dl_baselines.sh` | - |
| `scripts/lidds_ml_alphabets_run.sh` | - |
| `scripts/lidds_ml_pool_run.sh` | - |
| `scripts/lidds_ml_tokens_run.sh` | - |
| `sentinel_pulse/detector/recalibrate_bundle.py` | `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/pipeline/derive_matched_coordinator_run.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/pipeline/scorer_equivalence.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/rca/evaluate_ranking.py` | `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final`, `results-20261026` |
| `sentinel_pulse/syscall_study/arm_bootstrap.py` | `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/syscall_study/baselines.py` | `results-20261031/dl-baseline-smoke` |
| `sentinel_pulse/syscall_study/loo_study.py` | - |

## Token-only live path, 01/12/2026, last commit with the files: `cc9f839`

The live worker kept only the token branch: the count model scored in shadow (tree + support), its preview policy
(k-of-n, CUSUM, peer discount), the count branch of lidds-ml-v3, tripwire A1, live recalibration, the score buffer,
retention and raw frames were removed with the code below; the campaign no longer evaluates intervals live (the
analyses do), and the run configuration no longer pins the count-model bundle or its policy.

| Removed file | Receipts that name it |
|---|---|
| `scripts/analysis/alarm_taxonomy.py` | - |
| `scripts/analysis/count_branch_fit.py` | - |
| `scripts/analysis/ideas_screen.py` | - |
| `scripts/analysis/live_recalibration_check.py` | `results-20261029/recal-smoke` |
| `scripts/analysis/novel_syscalls.py` | `results-20261025`, `results-20261026` |
| `scripts/analysis/session_triage.py` | `results-20261123/session-stream` |
| `sentinel_pulse/attack/confirmation_study.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/attack/preview_evaluation.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/attack/preview_read_tail.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/attack/rolling_recalibration.py` | `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/attack/window_table.py` | - |
| `sentinel_pulse/detector/candidate_policy.py` | `pulse/pulse-batch-canary-b1-evidence-20261014`, `pulse/pulse-batch-canary-b2-evidence-final-20261014`, `pulse/pulse-parallel-completion-20261014`, `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/detector/candidate_shadow.py` | `pulse/pulse-batch-canary-b1-evidence-20261014`, `pulse/pulse-batch-canary-b2-evidence-final-20261014`, `pulse/pulse-parallel-completion-20261014`, `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/detector/confirmation.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/detector/fast_forest.py` | `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/detector/idle_batch.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/detector/novelty.py` | - |
| `sentinel_pulse/detector/recalibration.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/detector/v3_policy.py` | - |
| `sentinel_pulse/pipeline/live_recalibration.py` | - |
| `sentinel_pulse/pipeline/peer_exchange.py` | - |
| `sentinel_pulse/pipeline/retention.py` | - |
| `sentinel_pulse/rules/__init__.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/rules/tripwire.py` | `results-20261026` |
| `sentinel_pulse/syscall_study/arm_attack_replay.py` | `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/syscall_study/arm_budget.py` | `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/syscall_study/feature_groups.py` | `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/syscall_study/matched_holdout.py` | `results-20261018`, `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |
| `sentinel_pulse/syscall_study/score_dump.py` | `results-20261019/equivalence`, `results-20261021/pulse-stable-candidate/final` |

## One-off run chains, 01/12/2026, last commit with the files: `64cb4b2`

The chains written for one fit or one run were replaced by two scripts with parameters and the same steps:
`scripts/fit_final_models.sh` (the models of the final system and B2, from the same captures and with the same
arguments) and `scripts/analyze_live_run.sh` (the analyses of a finished live run; adds RCA rank and, with an audit
log, B3). The burst-round metric and the attack scoring on run 1119, and the B2 50-block refit, were evaluations made
once; their results are in the receipts below.

| Removed file | Receipts that name it | Replaced by |
|---|---|---|
| `scripts/final_fit_chain_1126.sh` | `results-20261127/final-fit-3day` | `scripts/fit_final_models.sh` |
| `scripts/final_fit_rest_1127.sh` | `results-20261127/final-fit-3day` | `scripts/fit_final_models.sh` |
| `scripts/burst_fit_chain_1128.sh` | `results-20261128/burst-round` | `scripts/fit_final_models.sh` |
| `scripts/final_analysis_1130.sh` | `results-20261201/pulse-live-diurnal-final-1128` | `scripts/analyze_live_run.sh` |

## Count model and its dataset scripts, 02/12/2026, last commit with the files: `455fdd3`

The owner asked to remove the code of the old model (tree + support, 249 count features; the 09/11 decision to keep it is
withdrawn). Its models and the score matrices on NFS were not touched. `scripts/analysis/lidds_scoring.py` holds the
scoring functions that the token model still uses, taken unchanged from `lidds_ml_v2.py`, `lidds_ml_v4.py`,
`lidds_v3_combine.py` and `lidds_evaluate_v2.py`; `sentinel_pulse/collector/watched.py` and
`sentinel_pulse/lidds/recordings.py` hold what was used of `collector/features.py`, `collector/capture.py` and
`lidds/convert.py`. The alarms inventory (`results-20261101/lidds-v4/*-alarms.json.gz`) was made by `lidds_evaluate_v2.py`.

- `scripts/analysis/lidds_evaluate.py`
- `scripts/analysis/lidds_evaluate_v2.py`
- `scripts/analysis/lidds_ml_groups.py`
- `scripts/analysis/lidds_ml_scores.py`
- `scripts/analysis/lidds_ml_token_inventory.py`
- `scripts/analysis/lidds_ml_token_variants.py`
- `scripts/analysis/lidds_ml_v2.py`
- `scripts/analysis/lidds_ml_v4.py`
- `scripts/analysis/lidds_v3_combine.py`
- `scripts/cbds_alarms_run.sh`
- `scripts/figures/thesis_figures.py`
- `sentinel_pulse/collector/capture.py`
- `sentinel_pulse/collector/extended_capture.py`
- `sentinel_pulse/collector/features.py`
- `sentinel_pulse/collector/telemetry_recovery.py`
- `sentinel_pulse/detector/extended_reference_experiment.py`
- `sentinel_pulse/detector/idle_candidate.py`
- `sentinel_pulse/detector/model.py`
- `sentinel_pulse/detector/support_model.py`
- `sentinel_pulse/encoding.py`
- `sentinel_pulse/lidds/convert.py`
- `sentinel_pulse/syscall_study/__init__.py`
- `sentinel_pulse/syscall_study/matched_study.py`

### Receipts and figures removed from HEAD (restore with `git checkout 455fdd3 -- validation-evidence/<path>`)

Receipts of the old system and of selections that no thesis, paper, audit, script or test uses. Receipts of the token
model that a statement still rests on, and of the registered protocols of the token runs, stay.

- whole: `pulse/pulse-attack-dev-and-syscall-arms`, `pulse/pulse-batch-canary-b1-evidence-20261014`, `pulse/pulse-batch-canary-b2-evidence-final-20261014`, `pulse/pulse-improvement-20261008`, `pulse/pulse-parallel-completion-20261014`, `pulse/pulse-parallel-live-20261015`, `rca/examples-20261023`, `rca/pulse-rca-context-20261015`, `rca/rca-runtime-validation-20261015-c3`, `results-20261018/confirmation-study`, `results-20261018/pulse-soak-48h-k8s-worker1.local-TERMINAL.json`, `results-20261018/pulse-soak-48h-k8s-worker3.local-TERMINAL.json`, `results-20261018/pulse-soak-48h-k8s-worker4.local-TERMINAL.json`, `results-20261018/scorer-equivalence-0117901.json`, `results-20261018/syscall-arms-normal-holdout-TERMINAL.json`, `results-20261019/README.md`, `results-20261019/equivalence`, `results-20261019/pulse-calibration-refresh-study.json`, `results-20261019/pulse-live-recalibrated`, `results-20261019/pulse-stable-candidate-selection`, `results-20261019/rca`, `results-20261019/receipts`, `results-20261019/syscall`, `results-20261021/baselines`, `results-20261021/exec-probe-spec.json`, `results-20261021/overhead`, `results-20261021/pulse-stable-candidate`, `results-20261021/pulse-stable-refreshed`, `results-20261022/README.md`, `results-20261022/pulse`, `results-20261022/rca`, `results-20261022/syscall`, `results-20261023/README.md`, `results-20261023/alert-bridge`, `results-20261023/pulse-stable-confirm`, `results-20261025/README.md`, `results-20261025/alert-bridge`, `results-20261025/final-system-smoke`, `results-20261025/pulse-peer-discount-confirm`, `results-20261025/rule-integration`, `results-20261025/rule-integration-secondary`, `results-20261026/README.md`, `results-20261026/pulse-final-system-confirm`, `results-20261029/app-overhead`, `results-20261029/cbds`, `results-20261029/recal-smoke`, `results-20261030/pulse-live-recal-confirm`, `results-20261031/exec-intent`, `results-20261031/juice-shop-diagnosis`, `results-20261031/lidds-v2`, `results-20261031/lidds-v3-with-cbds.json`, `results-20261031/lidds-v3.json`, `results-20261101/syscall-loo-stage1`, `results-20261102/lidds-ml-v1`, `results-20261105/lidds-ml-v2`, `results-20261105/ml-live-no-gate`, `results-20261107/lidds-ml-v3`, `results-20261107/ml-block-threshold-live`, `results-20261107/syscall-loo-stage2`, `results-20261107/token-probe-build`, `results-20261108/ml-v4`, `results-20261109/benign-burden-research`, `results-20261110/token-probe-build`, `syscall/pulse-c6-completion-evidence-20261014`, `syscall/syscall-analysis-20261006`, `syscall/syscall-selection-20261007`
- in part: `results-20261101/lidds-v4`, `results-20261105/ml-exploration`
- `docs/figures/`, `scripts/figures/`, `requirements-figures.txt` (figures of the old system; the thesis and the paper use
  `docs/architecture/export/` only)

The two real cases of `rca/examples-20261023` that `tests/test_rca_view.py` reads are in `tests/fixtures/rca-cases/`. Unused test files
removed: `tests/fixtures/sentinel_pulse_v3_normal_alerts.json`, `tests/c/pulse_counter_full_ids.c`.

### Documents removed (restore with `git checkout 455fdd3 -- <path>`)

`reports/`, `research_notes/`, `notes/CODE_AUDIT.md`, `requirements.txt` and the draw.io backup in
`docs/architecture/`. Notes, protocols and the reference synthesis may still name them.
All of them, `TODO.md`, `RESEARCH_IDEAS.md` and the receipts of the dropped deep-learning baseline (`results-20261031/`,
`results-20261102/`) were restored on 02/12, reviewed item by item (`notes/PAPER_PLAN.md`) and removed with the owner's approval.

## Renamed files, 02/12/2026

Receipts, protocols and notes keep the old names; `git log --follow <new name>` shows the history.

| Old name | New name |
|---|---|
| `scripts/analysis/lidds_ml_token_alphabets.py` | `scripts/analysis/lidds_token_alphabets.py` |
| `scripts/analysis/lidds_ml_token_crossfit.py` | `scripts/analysis/lidds_token_crossfit.py` |
| `scripts/analysis/lidds_ml_tokens.py` | `scripts/analysis/lidds_token_lm.py` |
| `scripts/analysis/pulse_live_v4.py` | `scripts/analysis/live_results.py` |
| `scripts/lidds_ml_crossfit_run.sh` | `scripts/lidds_token_crossfit_run.sh` |
| `sentinel_pulse/attack/preview_campaign.py` | `sentinel_pulse/attack/campaign.py` |
| `sentinel_pulse/attack/preview_target.py` | `sentinel_pulse/attack/targets.py` |
| `sentinel_pulse/pipeline/matched_services.py` | `sentinel_pulse/pipeline/install_services.py` |
| `sentinel_pulse/pipeline/matched_traffic.py` | `sentinel_pulse/pipeline/traffic.py` |
| `sentinel_pulse/pipeline/matched_worker.py` | `sentinel_pulse/pipeline/live_worker.py` |
| `sentinel_pulse/pipeline/plan_matched_run.py` | `sentinel_pulse/pipeline/plan_run.py` |
