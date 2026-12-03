# Slow attack inside a running process, offline (03/12)

Protocol `sentinel_pulse/protocol/slow-attack-v1.json`, amendments 1 and 2 (both corrected the cut that skips grams that cannot
fire; both written before any score). `scripts/analysis/lidds_slow_attack.py` on .234, LID-DS 2021 development, caches of
token-design-study, t3 settings, code `f35b9bf`. Official was not touched.

Gate: the unchanged recordings give 529/544 detected and 5 false alarms, as registered.

| Arm | Attack recordings detected of 544, mean of 5 draws (range) | Share | Control: normal recordings (3,403) |
|---|---|---|---|
| unchanged | 529 | 97.2 % | 5 recordings |
| T-1 | 29.8 (28-31) | 5.5 % | 0.00 % |
| T-2 | 189.8 (181-197) | 34.9 % | 0.02 % |
| T-3 | 260.4 (257-265) | 47.9 % | 0.04 % |
| I-random | 107.6 (106-109) | 19.8 % | 0.60 % |
| I-best | 0.0 (0-0) | 0.0 % | 0.00 % |

- T-m: the attack thread sleeps between operations. Each surprising 4-gram of the attack falls into a window of normal activity
  with m - 1 grams drawn from its own window. I-random: single operations at random places in a normal thread. I-best: the same
  by an attacker who knows the model and takes the quietest place.
- 484 of 544 recordings use a token that learning never saw, and all 544 hold an unseen gram; a single one of them in a window is
  mostly not enough, because the score is the mean of the top 3 and the threshold is set for that mean.
- No pooled control exceeds 5 %, so every arm is decidable by the protocol. One scenario exceeds it in one arm: I-random of
  CVE-2014-0160 has a control of 7.6 %, so its 36/36 is not decidable.

Reading: **t3 depends on several surprising operations inside one 0.5 s window.** One operation per window leaves
5.5 % of the detections, and an informed attacker who hides each operation in a normal thread is not detected (0/544).
This is the blind spot that the live trials did not test, because they all begin with an exec.

| Scenario | threshold | recordings | T-1 | T-2 | T-3 | I-random | I-best |
|---|---|---|---|---|---|---|---|
| Bruteforce_CWE-307 | 20.1 | 42 | 1.0 | 41.2 | 42.0 | 3.0 | 0.0 |
| CVE-2012-2122 | 20.5 | 36 | 4.0 | 36.0 | 36.0 | 36.0 | 0.0 |
| CVE-2014-0160 | 14.1 | 36 | 0.0 | 3.0 | 6.0 | 36.0 | 0.0 |
| CVE-2017-12635_6 | 36.3 | 36 | 5.0 | 8.4 | 19.0 | 11.0 | 0.0 |
| CVE-2017-7529 | 20.2 | 36 | 2.0 | 36.0 | 36.0 | 2.0 | 0.0 |
| CVE-2018-3760 | 35.8 | 37 | 0.0 | 0.4 | 1.4 | 0.0 | 0.0 |
| CVE-2019-5418 | 41.3 | 36 | 0.0 | 0.0 | 0.2 | 0.0 | 0.0 |
| CVE-2020-13942 | 38.2 | 35 | 0.0 | 0.0 | 0.0 | 1.6 | 0.0 |
| CVE-2020-23839 | 24.7 | 36 | 1.6 | 18.0 | 28.4 | 6.4 | 0.0 |
| CVE-2020-9484 | 35.2 | 36 | 0.0 | 1.2 | 10.6 | 1.0 | 0.0 |
| CWE-89-SQL-injection | 27.4 | 36 | 5.6 | 23.8 | 33.4 | 6.4 | 0.0 |
| EPS_CWE-434 | 30.8 | 36 | 10.4 | 9.0 | 20.4 | 1.0 | 0.0 |
| Juice-Shop | 44.0 | 36 | 0.0 | 0.0 | 0.4 | 1.0 | 0.0 |
| PHP_CWE-434 | 28.9 | 35 | 0.2 | 12.8 | 26.6 | 2.0 | 0.0 |
| ZipSlip | 35.7 | 35 | 0.0 | 0.0 | 0.0 | 0.2 | 0.0 |

Limits:
- A simulation on recorded traces. Whether an exploit still works when its operations are spread or interleaved is not checked, so
  the numbers are what the detector would see, not a rate of successful evasion.
- The companions of T-2 and T-3 are drawn by count from the gram's own window, which holds normal traffic too. An attacker who
  issues m operations in a row would put more surprising grams together than this, so T-2 and T-3 may be low.
- Busy windows are used as background. On an idle container a lone gram raises the mean and is easier to see.
- LID-DS labels only the exploit time; the events after it are attack and normal traffic. The control shows the part of the
  procedure.
- The offline token model only: S1a, A6 and the exec-based session branch of the live system are not in it. The live slow trials
  (run pulse-live-diurnal-final-1128: 0.1/s 105/105, 0.5/s 103/103) are a different case, because each starts with an exec.
- Development data that earlier design studies used. No model, threshold or live setting was changed.
