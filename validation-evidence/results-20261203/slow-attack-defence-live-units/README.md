# Burden of the window-unit statistics on the normal tail of the final live run (03–04/12)

Protocol `sentinel_pulse/protocol/slow-attack-defence-live-v2.json`, registered 03/12 22:14 (+07) before any value of a window-unit
statistic on a live capture. `scripts/analysis/slow_units_burden.py` at `da7db0f` on .234, unit `slow-units-burden-1203`, 03/12 22:14
to 04/12 01:38 (+07). `slow-units-burden.json` holds every number below; `slow-units-burden.log` is the unit's output. The live system
was not changed.

Data, models, thresholds and counting are those of `slow-attack-defence-live-v1`
(`validation-evidence/results-20261203/slow-attack-defence-live/README.md`): normal tail of `pulse-live-diurnal-final-1128`, native
stream, models of `pulse-live-burst-fit-1128`, threshold per workload from one half of the tail, alarms counted on the other half.

- **gram-K5** = A(30 s, 5): mean of the 5 highest surprisals among the distinct 4-grams of one container in the last 30 s.
- **window-K5, window-K10**: each distinct gram belongs to the 0.5 s window where it first appears in the last 30 s; a window counts
  with its highest surprisal; the mean of the K highest windows.

**Gates met:** the alert path gives 297 episodes on 850.16 replica-hours, and gram-K5 gives again 174 episodes, 47 A-only (the v1 receipt).

| On the normal tail of pulse-live-diurnal-final-1128 | All episodes | Per replica-hour | Only: no alert-path alarm in the same container within 15 s | Per replica-hour |
|---|---|---|---|---|
| Alert path (S1a + A6), as deployed | 297 | 0.349 [0.249, 0.473] | | |
| gram-K5 = A(30, 5) | 174 | 0.205 [0.145, 0.274] | 47 | 0.055 [0.028, 0.098] |
| window-K5 | 166 | 0.195 [0.123, 0.280] | **65** | **0.076 [0.034, 0.144]** |
| window-K10 | 82 | 0.096 [0.039, 0.175] | 41 | 0.048 [0.013, 0.108] |

**Registered criterion: window-K5 replaces A(30, 5) as the offline candidate if its only-episodes are at most 47 and at most 0.10
per replica-hour. Not met (65 > 47). A(30, 5) stays the offline candidate.** window-K10 is reported beside it with no decision.

- No workload was undecided for any statistic.
- One workload, `production/aims-waypoint:istio-proxy`, carries most of the only-episodes: 17/47 (gram-K5), 27/65 (window-K5),
  24/41 (window-K10). No other workload has more than 7.
- Offline on LID-DS 2021 development (`validation-evidence/results-20261203/slow-attack-defence-units/README.md`): window-K5 529
  detections with 9 false-alarm recordings, slow spread one operation every 2 s 92.5 %; window-K10 529 with 5, 76.3 %; gram-K5
  529 with 10, 84.4 %. window-K10 thus has the fewest false alarms in both places and the lowest recall on slow attacks.

## Limits

- Same tail of 12.8 h as v1 (30/11 06:35 to 19:23, +07), already used for A(30, 5). Two halves of one run are not two runs.
- window-K5 and window-K10 were named after 12 results on LID-DS development.
- Burden only. The recall of these statistics on the cluster is not measured.
- No change of the live system follows.
