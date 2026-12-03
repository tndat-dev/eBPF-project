# Burden of the accumulated statistic on the normal tail of the final live run (03/12)

Protocol `sentinel_pulse/protocol/slow-attack-defence-live-v1.json`, registered 03/12 17:59 (+07) before any value of A on a live
capture. `scripts/analysis/slow_defence_burden.py` at `3635389` on .234, unit `slow-burden-1203`, 17:59 to 20:53 (+07).
`slow-burden.json` holds every number below. The live system was not changed.

A(30 s, 5) = mean of the 5 highest surprisals among the distinct 4-grams of one container in the last 30 s, native stream only, with
the models of `pulse-live-burst-fit-1128`. Threshold per workload: moment Gumbel on the 60 s block maxima of one half of the tail
(trim 0.5 %, alpha' 0.0003), alarms counted on the other half, then the halves change places.

**Gate met:** the alert path's tail burden recomputed from the decisions equals the receipt (297 episodes, 850.16 replica-hours).

| On the normal tail of pulse-live-diurnal-final-1128 | Episodes | Per replica-hour |
|---|---|---|
| Alert path (S1a + A6), as deployed | 297 | 0.349 [0.249, 0.473] |
| A alone | 174 | 0.205 [0.145, 0.274] |
| **A only: no alert-path alarm in the same container within 15 s** | **47** | **0.055 [0.028, 0.098]** |

**Registered criterion: A-only episodes at most 0.10 per replica-hour and the gate. Met (0.055).**

- 6,088,177 windows of 68 containers scored. No workload was left out for a missing model and none was undecided.
- Added to the alert path, A would raise the burden from 0.349 to about 0.405 episodes per replica-hour (+16 %; sum of the two rows,
  not a separate measurement).
- 17 of the 47 A-only episodes are in one workload, `production/aims-waypoint:istio-proxy`. No other workload has more than 4.

## Limits

- One tail of 12.8 h (30/11 06:35 to 19:23, +07), not a full day, with little burst and no night. The protocol describes the tail as "one evening and
  night"; the run's receipts give the hours stated here.
- Each threshold comes from about 6 h per workload of the same run. Two halves of one run are not two runs.
- A6 load scaling is not applied to A.
- This is a burden measurement only. The recall of A on the cluster is not measured: a slow attack in a running process cannot be
  tested here. Its detection results are the offline simulation on LID-DS 2021 development
  (`validation-evidence/results-20261203/slow-attack-defence/README.md`), where false-alarm recordings went from 5 to 10.
- No change of the live system follows. The result is an input to the owner's decision.
