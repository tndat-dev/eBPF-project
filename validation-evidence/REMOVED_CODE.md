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
