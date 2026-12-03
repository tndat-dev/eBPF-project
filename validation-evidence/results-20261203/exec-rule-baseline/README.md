# Exec rule without a model, on the final live run (03/12)

Protocol `sentinel_pulse/protocol/exec-rule-baseline-v1.json`, registered 03/12 17:23 (+07) before any number of the rule.
`scripts/analysis/exec_rule_baseline.py` at `62053c1` on .234, unit `exec-rule-1203`, 18:12 to 18:50 (+07). The unit was stopped
once at 17:46 (baselines paused by the owner) before any score and started again from the beginning when the owner reopened it.
`exec-rule.json` holds every number below; `exec-rule.log` is the output. No rule was added to the system.

Run: `pulse-live-diurnal-final-1128`, the trials, sets and scoring functions of `pulse-live-final.json`. The rule learnt the
program names of exec sessions from captures 1124 and sale-1127: 21 workloads, 15 programs.

- **E1**: a window fires when a session program is not in the learnt set of its workload.
- **E2**: the same with one learnt set for the cluster.
- **E0**: a window fires when it holds any session event (no learning).

**Gate met:** the alert path's tail burden recomputed from the decisions equals the receipt (297 episodes, 850.16 replica-hours).

## Results

Primary set (6, 12, 24 per s):

| | Alert path (S1a + A6) | E1 | E2 | E0 |
|---|---|---|---|---|
| Attacks | 311/311 (100 %) [98.8, 100] | 306/311 (98.4 %) [96.3, 99.3] | 306/311 (98.4 %) [96.3, 99.3] | 311/311 |
| Idle control | 0/311 | 0/311 | 0/311 | 191/311 |
| Harmless binary flagged | 311/311 | 310/311 | 310/311 | 311/311 |
| Operator commands flagged | 209/282 | 156/282 | 117/282 | 282/282 |
| Living off the land | 298/311 | 296/311 | 296/311 | 311/311 |
| Event generator | 235/237 | 234/237 | 234/237 | 236/237 |
| p95 kernel to end of the window | 0.48 s | 0.46 s | 0.46 s | 0.43 s |
| Burden, episodes per replica-hour | 0.349 [0.249, 0.473] | 0 | 0 | 1.44 [1.04, 1.76] |

All rates:

| | Alert path | E1 | E2 |
|---|---|---|---|
| Attacks | 728/728 | 722/728 (99.2 %) | 722/728 (99.2 %) |
| Operator commands flagged | 490/662 | 365/662 | 267/662 |
| Living off the land | 695/728 | 693/728 | 693/728 |
| Event generator | 546/550 | 545/550 | 545/550 |
| PAD 300 | 104/104 | 104/104 | 104/104 |
| On-off 10 s | 103/103 | 102/103 | 102/103 |

RCA database of the run: 443 (workload, binary) pairs, none first seen in the normal tail. The table was still being written: the
last new pair is from 30/11 06:34 (+07), at the end of the campaign, and execs are logged to the end of the run. An alert-once rule on new binaries of the
whole container would have raised nothing in the tail.

## Registered reading

`rule_equals_system` asks for attack recall within 1 point of the alert path on the primary set, control <= 5 % and a burden not above
the alert path's. Control and burden hold. **Recall does not: the gap is 5/311 = 1.6 points. The condition is not met**, so the
protocol's "otherwise" applies and each difference is reported as measured.

## What this does and does not show (not registered, written after the numbers)

- The gap is small. The intervals of the two recalls overlap, and over all rates the gap is 0.8 points. A rule with 15 learnt names
  comes close to the model on these trials, with no burden on the tail and fewer operator commands flagged.
- The live recall is therefore weak evidence that the model is needed. Every live attack enters through `kubectl exec`, where a new
  program name is enough in most trials.
- By construction the rule sees only exec sessions, by program name. An attack inside an existing process of the workload has no
  session event. The cluster has no such trial (the native stream flags 0/728 attacks on this run), so this run cannot show that the
  model does better there. The public datasets are where that is measured.
- 5 primary trials are missed by the rule and caught by the alert path. Their cause was not examined.
- The rule saw less learning data than the session model: captures 1121 and 1119 carry no program names.
- Zero burden is measured on one 12.8 h tail.
