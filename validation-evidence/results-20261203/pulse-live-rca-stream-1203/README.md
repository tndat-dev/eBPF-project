# Short check run of the RCA streams: pulse-live-rca-stream-1203 (03/12, 11:29-13:54)

Protocol `sentinel_pulse/protocol/rca-stream-throughput-v1.json`, amendment 3. Snapshot `runtime-ee55230-20261203`, sale
profile, the first 45 of the 105 seeded trials at 12 per s, 8,700 s. Analysis: `scripts/analyze_live_run.sh` (`chain.log`).

44 attack trials are evaluated. Trial 42 (worker1, burst) did not run: the fixture could not be staged (non-zero exit of the
stage command). It is an infrastructure loss, not a miss.

| Must | Limit | Result | Met |
|---|---|---|---|
| L_ring: attack cases at peak or burst without the attack binary | <= 10 %, lower than 53/69 (Fisher one-sided p < 0.01), at least 25 cases | 0/32 (burst 0/20, peak 0/12), p = 1.1e-14 | yes |
| L_lag: p95 over cases of the lifecycle stream lag | <= 2 s | 0.12 s (n = 286, max 0.54 s) | yes |
| W_alerts: recall, idle control, p95 | >= 95 %, <= 5 %, <= 3 s | 44/44, 0/44, 0.485 s | yes |

Reported, not judged:

- **Latency covers 38 of the 44 trials.** Six trials have no kernel time, because Tetragon's record of the attack exec is
  missing; all six ran on worker3 at burst, the overloaded node of `../rca-policy-stream/`. `live_results.py` leaves such
  trials out, so the p95 of 0.485 s misses the slowest node at burst. From `injected_at`, which is earlier than the kernel
  time (median 0.32 s), to the end of the first alarm window, over all 44 trials: p95 0.979 s, max 1.065 s. This is an upper
  bound and stays below 3 s. The main run pulse-live-diurnal-final-1128 has 1 such trial of 935 (`kernel-time.txt`).
- One of the 44 cases lacks the attack binary: trial 29, recovery, aims-postgres-cnpg, worker3. Both streams were up to date
  (0.02 s and 0.003 s), so the cause is not the stream lag; it is not known.
- Rank 1: 43 of 43 cases that hold the attack binary. The selection span is 900 s, so the binary baseline of the novelty
  ranking holds less than in earlier runs. Rank numbers are not comparable.
- Two alert levels: 299 episodes, 225 of them critical, all 299 delivered by push (0 not delivered), 225 critical
  notifications. 15 of the 299 episodes lie in the normal span (burden below); the rest is in the span of the trials.
- Detection of the other step kinds: benign binary 44/44 (known limitation), admin 26/39, LOTL 41/44, event generator 31/32.
- Policy stream lag over cases by node and regime (`stream-lag-and-levels.json`): worker3 p95 10.6 s at burst (n = 56) and
  8.7 s at peak (n = 40); worker1 at most 1.3 s; worker4 at most 0.4 s. Cause and fix: `../rca-policy-stream/README.md`.
- Burden 0.159 per replica-hour (15 episodes, 94.6 replica-hours): a short sale-profile run, not comparable with diurnal.

> **Correction 04/12: the burden above is about 3 times too low.** 62.1 of the 94.6 replica-hours are rows of
> `pod-slice` cgroups (a pod's parent cgroup, kept by the resolver deployed until 04/12; never scored, no model). Containers
> only: 32.5 replica-hours, 15 episodes, **0.462 per replica-hour** (not 0.159). `pulse-live.json` and `burden-context.json`
> were not recomputed; `scripts/analysis/live_results.py` counts only containers from 04/12 (`is_replica_row`). The
> criteria of this run do not use the burden. The final run 1128 and B3 are not affected.

Files: `tools/stream_lag_and_levels.py` and `tools/kernel_time.py` are the scripts that read the case store and the campaign on .234.
