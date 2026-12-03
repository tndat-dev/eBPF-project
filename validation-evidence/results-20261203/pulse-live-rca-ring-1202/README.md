# RCA check at peak and burst: run pulse-live-rca-ring-1202 (02-03/12)

Protocol `sentinel_pulse/protocol/rca-ring-check-v1.json` and amendment 1. Snapshot `runtime-c400584-20261202`, sale profile,
105 planned trials at 12 per s, 22,000 s (104 evaluated). Analysis: `scripts/analyze_live_run.sh` (`chain.log`),
`rca-attribution-ring.json` by `scripts/analysis/rca_attribution.py`.

| Must | Limit | Result | Met |
|---|---|---|---|
| R_ring: attack cases at peak or burst without the attack binary | <= 10 % and lower than 54/145 | 53/69 (76.8 %); 45 of the 53 without any suspect | **no** |
| R_rank: rank 1 among cases that hold the attack binary | >= 65 % | 51/51 | yes |
| R_program: the same, rank 1 by the alarm's program | >= 95 % | 51/51 | yes |
| P_named: `token_alert_program` present | >= 95 % | 104/104 attack cases (native and session alarms were not told apart) | yes |
| W_alerts: recall, control, p95 | >= 95 %, <= 5 %, <= 3 s | 104/104, 0/104, 0.483 s | yes |
| W_path: workers, digests, bridge | all | 3 x completed_capture, 700/700 triggers with both digests, 700/700 delivered | yes |

By the protocol a missed must keeps the RCA numbers of pulse-live-diurnal-final-1128, and the ring fix counts as not confirmed.
All 53 missing cases are at peak or burst; steady 24/24 and recovery 11/11 hold the attack binary. The ring cap dropped only
network events (764,219), so it was not the cause that remained.

Reported beside the musts: overall rank 1 in 49 % of cases; every evaluated attack trial has its own case (104/104); truth
process in the tree 50/100, median process precision 6.1 % (whole tree). Burden 0.171 per replica-hour, under repeated flash
sales, not comparable with the diurnal burden.

> **Correction 04/12: the burden above is about 3 times too low.** 95.8 of the 145.9 replica-hours are rows of
> `pod-slice` cgroups (a pod's parent cgroup, kept by the resolver deployed until 04/12; never scored, no model). Containers
> only: 50.1 replica-hours, 25 episodes, **0.499 per replica-hour** (not 0.171). `pulse-live.json` and `burden-context.json`
> were not recomputed; `scripts/analysis/live_results.py` counts only containers from 04/12 (`is_replica_row`). The
> criteria of this run do not use the burden. The final run 1128 and B3 are not affected.

Cause and fix: `../rca-stream-throughput/README.md`.
