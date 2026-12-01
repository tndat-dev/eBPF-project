# The one final live run: pulse-live-diurnal-final-1128 (28-30/11)

## Setup

| Item | Value |
|---|---|
| Protocol | `sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json`, registered 28/11 17:14 (+07), before the run |
| Run | 28/11 17:23 to 30/11 19:23 (+07), 180,000 s |
| Snapshot | `runtime-da78519-20261128` |
| Alert path | S1a + A6. Models: `pulse-live-burst-fit-1128` (MODELS sha256 `d6d1aef4...`, `SESSION-S1a-A6.json` `bed55930...`) |
| Probe | `pulse-tokens-prog-bee57bf` |
| Traffic | load-diurnal-v1 profile for the whole run |
| Campaign | the options of pulse-live-final-v1: 945 pairs |

`CONFIG.json` is the run's frozen configuration. The analyses were run by `scripts/final_analysis_1130.sh` (unit `final-analysis-1130` on .234; log `chain.log`).

## Run health

**Workers.**
- Each worker ran 180,000 s and ended in `completed_capture`.
- Each worker recorded about 360,000 frames, which is the full 0.5 s cadence.
- `insert_fail` was 0 on all three workers, so the gram map never overflowed.
- 23.7 million token windows were scored live: p50 0.19 s and p95 0.32 s after the window closed.
- The only issues were `cadence_gap`: 324 on worker1, 714 on worker3, 26 on worker4. Those on worker3 cluster at the peak hours.

**Campaign.**
- 945/945 pairs; the campaign ended 30/11 06:35.
- Every trial pair ran to its end. None stopped midway, unlike the Kafka staging failure of 1119.
- The event generator gave 486 executed, 225 error, 219 skipped and 5 unknown outcomes. An action that cannot run skips only its own step.

**Traffic and records.**
- 37 diurnal phases were applied, none failed.
- 5,801 Kubernetes events were recorded.
- The offline rescoring of 155,845 trial windows matches the live scores; the largest difference is 0 (`live-attribution.json.gz`, gate).

## Registered hypotheses (all met)

The source is `pulse-live-final.json`, written by `scripts/analysis/pulse_live_v4.py` on the live alerts.

| Hypothesis | Rule | Result |
|---|---|---|
| H0 primary set (6, 12, 24 per s) | recall >= 95 %, control <= 5 %, precision >= 95 %, p95 <= 3 s | 311/311 [98.8, 100]; control 0/311; precision 100 %; p95 kernel -> end of alarm window 0.48 s (p50 0.24 s) |
| H3 PAD 300 | >= 95 % | 104/104 (p95 0.41 s) |
| H7 slow rates | >= 95 % each | 0.1 per s 105/105; 0.5 per s 103/103 |
| H8 on-off 10 s | >= 95 % | 103/103 (control 1/103; p95 0.49 s) |
| H9 recall per regime (regimes with >= 30 primary trials) | >= 95 % in each | night 100/100, peak 67/67, steady 60/60, recovery 43/43, toolmix 35/35. Burst holds 6 primary trials (6/6), below 30, so it is not tested |
| H10 burden per regime on the normal tail | no regime above 3 x pooled | S1a + A6 (the alert path, recomputed offline): pooled 0.350 episodes per replica-hour. Largest is burst, 0.72 (2.07 x); then peak 0.54 (1.55 x), recovery 0.28, steady 0.28, toolmix 0.23. The tail holds no night |

## Other results

**All rates, every trial.**

| Set | Detected |
|---|---|
| Attacks | 728/728 (0.1 to 24 per s; every one of the five fixture scenarios 100 %) |
| Idle control | 0/728 |
| Living off the land | 695/728 (95.5 %); primary 298/311 |
| Event generator | 546/550 |

Three event-generator actions fell below 100 %:
- `CreateHiddenFilesOrDirectories`, 39/40;
- `FindAwsCredentials`, 38/39;
- `RemoveBulkDataFromDisk`, 37/39.

**Harmless behaviour flagged.**
- Harmless binary: 728/728.
- Operator commands: 490/662 (74.0 %). On pulse-live-final-1119 it was 585/606.

Operator commands by command (`pulse_live_v4`, H0 pairs):

| Group | Command | Flagged |
|---|---|---|
| Routine, learnt in capture 1124 | sleep | 11/69 |
| | find | 38/60 |
| | stat | 42/74 |
| | grep | 42/62 |
| | wc | 46/77 |
| Held out | hostname | 44/53 |
| | head | 72/72 |
| | printenv | 72/72 |
| | whoami | 54/54 |
| | ls_tmp | 69/69 |

**Burden on the normal tail.**
- The tail runs from 30/11 06:35 to 19:23: 297 episodes over 850.2 replica-hours, 0.349 episodes per replica-hour [0.249, 0.473].
- 283 episodes are single-replica; 14 are multi-replica (`burden-context.json`).
- By stream: native 148, mixed 149 (`burden-labels.json`).
- 3 episodes fall near Kubernetes events, all `SuccessfulUpdate` on rabbitmq.

**Alert delivery** (`bridge-delivery.json`, `alert-delivery.json.gz`).
- The bridge delivered 5,615/5,615 episodes; decision to Alertmanager receipt took p95 0.084 s. There were no stalled spans.
- Kernel to Alertmanager push, attack trials: 934/935 alerted, p50 0.49 s, p95 0.75 s.
- On pulse-live-final-1119 this push took p95 3.04 s, before the bridge fix of 21/11.

**RCA** (`rca-coverage.json`).
- 846 attack cases.
- The stored rank puts the attack first in 65.0 % of cases and in the top 5 in 86.4 %.
- Preview to case: p95 2.75 s.

**Attribution** (`live-attribution.json.gz`). Of the primary trials, 308/311 are flagged on attack-specific windows; 2 only at the launch.

## Offline on the same windows

The source is `session-stream.json.gz`, from `scripts/analysis/session_stream.py`.

| System | Attacks (primary) | Lotl | Event generator | Control | Operator commands | Burden (tail) |
|---|---|---|---|---|---|---|
| S0, t3 whole window, same models | 310/311 | 697/728 | 545/550 | 1/728 | 428/662 | 0.472 (burst 3.44 x pooled: H10 would fail) |
| S1a without A6 (`session-stream-no-a6.json.gz`) | 311/311 | 695/728 | 546/550 | 0/728 | 490/662 | 0.362 |
| **S1a + A6 (alert path)** | 311/311 | 695/728 | 546/550 | 0/728 | 490/662 | **0.350** |
| B2, per-program models, 200-block minimum (registered) | 311/311 | 695/728 | 545/550 | 2/728 | 507/662 | 0.787 |
| B2, 50-block minimum (registered secondary; `session-stream-prog50.json.gz`) | 311/311 | 695/728 | 545/550 | 2/728 | 381/662 | 0.787 |

**Operator commands under B2 (exec-identity-v1).**

| Commands | S1a + A6 | B2, 200 blocks | B2, 50 blocks |
|---|---|---|---|
| Routine | 226/423 | 233/423 | 73/423 |
| Held-out | 410/421 | 420/421 | 420/421 |

- **With the 50-block minimum**, the routine commands get their own models: sleep falls to 1/86, and the other routine commands fall as well. Attacks are unchanged, and the held-out commands stay flagged as new programs.
- **The cost is burden.** Under both minimums the program models more than double the burden on the normal tail (0.350 → 0.787), and idle control rises to 2/728.
- **The extra episodes are concentrated in a few services:** inventory 82, order 80, catalog 55 episodes under B2, against 55, 35 and fewer under S1a + A6.
- **A likely cause, not yet attributed per program:** the program models are noisier than the pooled one; python's held-out exceedance in the fit is 1.16 %, against 0.26 % for the pooled session model.
- **B2 is reported as measured; it is not a candidate for the alert path.**

**Native stream** (`native-stream-h0pairs.json`, `scripts/analysis/native_stream.py --h0-pairs`, rerun at a 16 GB cap
after an out-of-memory at 8 GB). The native part alone, each window against the workload's t3 threshold, flags:

| Set | Flagged |
|---|---|
| Operator commands | 0/662 |
| Harmless binaries | 0/728 |
| Attacks | 0/728 |
| Living off the land | 0/728 |
| Event generator | 0/550 |
| Idle control | 1/728 (on-off) |

H1 of pulse-live-v6-v1 is met, as on pulse-live-final-1119. The attacks enter through `kubectl exec`, so they belong to the session stream.
