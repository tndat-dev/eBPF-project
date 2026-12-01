# Code removed from HEAD

Code that the current system, the final analyses, the dataset reproduction and the thesis/paper no longer use was
removed in the codebase audit of 01/12/2026. Every file is still in git: **`git show 119fe2a:<path>`** prints it, and
`git checkout 119fe2a -- <path>` restores it. Receipts that name a removed file were produced by the version at or
before commit `119fe2a`.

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
