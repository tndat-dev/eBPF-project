# Other units for the accumulated statistic, offline (03/12)

Protocol `sentinel_pulse/protocol/slow-attack-defence-v2.json`, registered 03/12 22:03 (+07) before any score of the new statistics.
`scripts/analysis/lidds_slow_units.py` at `b4170d9` on .234, unit `slow-units-1203`, LID-DS 2021 development, H = 30 s, t3 models
unchanged. Official was not touched and the live system was not changed. `slow-units.json` holds every number.

A unit says what counts once: a distinct 4-gram (gram, A of v1), a last token (token), or the 0.5 s window where a gram first appears
(window). The value is the mean of the K highest units; scan fires when K3, K5 or K10 fires at alpha' / 3. D = t3 or the statistic.

**Gate met:** t3 529/544 and 5 false alarms; gram-K3, K5, K10 unchanged 529 with 9, 10, 6; T of gram-K5 84.4 % (G4) and 43.9 % (G20).

**Not accepted.** The rule selects `token-scan` (7 false alarms), score 38.3 against 45.5 of gram-K5: lower, not 5 points higher.
Leave-one-scenario-out selection: score 38.1, 8 false alarms. **A(30, 5) stays the offline candidate.**

Cells: detected share of 544 attack recordings in %, mean of 5 draws (control share of 3,403 normal recordings in %). T = time
spreading, I-best = the informed attacker (lower of I-sum and I-max); G1, G4, G20 = one operation per 0.5, 2, 10 s. Score = mean of T-G4,
T-G20, I-best-G4, I-best-G20.

| | unchanged: detected, false alarms | T G1 | T G4 | T G20 | I-random G20 | I-best G1 | I-best G4 | I-best G20 | score |
|---|---|---|---|---|---|---|---|---|---|
| gram-K3 | 529, 9 | 81.4 (0.16) | 75.9 (0.16) | 64.7 (0.07) | 94.2 (3.20) | 7.7 (0.00) | 4.2 (0.00) | 0.9 (0.00) | 36.4 |
| gram-K5 | 529, 10 | 89.0 (0.13) | 84.4 (0.12) | 43.9 (0.04) | 79.1 (3.06) | 59.0 (0.00) | 52.9 (0.00) | 0.9 (0.00) | 45.5 |
| gram-K10 | 529, 6 | 85.9 (0.01) | 76.7 (0.01) | 9.6 (0.01) | 60.0 (1.37) | 53.1 (0.00) | 43.5 (0.00) | 0.5 (0.00) | 32.6 |
| gram-scan | 529, 8 | 86.8 (0.09) | 80.1 (0.09) | 51.8 (0.04) | 84.2 (2.53) | 52.6 (0.00) | 30.0 (0.00) | 0.6 (0.00) | 40.6 |
| token-K3 | 529, 9 | 74.3 (0.16) | 69.1 (0.16) | 52.5 (0.07) | 93.3 (2.89) | 13.6 (0.00) | 10.1 (0.00) | 0.9 (0.00) | 33.2 |
| token-K5 | 529, 9 | 81.6 (0.10) | 78.3 (0.10) | 32.5 (0.01) | 74.4 (2.74) | 59.0 (0.00) | 53.1 (0.00) | 0.9 (0.00) | 41.2 |
| token-K10 | 529, 6 | 80.9 (0.03) | 68.1 (0.03) | 10.9 (0.01) | 62.6 (1.41) | 54.6 (0.00) | 45.6 (0.00) | 0.5 (0.00) | 31.3 |
| token-scan **(selected by the rule)** | 529, 7 | 79.2 (0.07) | 67.6 (0.07) | 48.1 (0.01) | 80.1 (2.34) | 52.6 (0.00) | 37.0 (0.00) | 0.5 (0.00) | 38.3 |
| window-K3 | 529, 9 | 84.6 (0.16) | 79.0 (0.16) | 65.8 (0.07) | 97.4 (4.53) | 13.6 (0.00) | 10.1 (0.00) | 1.1 (0.00) | 39.0 |
| window-K5 | 529, 9 | 96.3 (0.12) | 92.5 (0.12) | 47.0 (0.04) | 82.4 (2.77) | 59.0 (0.00) | 55.5 (0.00) | 1.1 (0.00) | 49.0 |
| window-K10 | 529, 5 | 91.5 (0.01) | 76.3 (0.01) | 9.5 (0.01) | 54.8 (0.59) | 56.4 (0.00) | 44.5 (0.00) | 0.6 (0.00) | 32.7 |
| window-scan | 529, 9 | 89.9 (0.12) | 82.9 (0.12) | 57.9 (0.04) | 90.0 (2.64) | 54.6 (0.00) | 37.8 (0.00) | 0.9 (0.00) | 44.9 |
| t3 | 529, 5 | 2.5 (0.01) | 2.5 (0.01) | 2.5 (0.01) | 16.8 (0.44) | 0.1 (0.00) | 0.1 (0.00) | 0.1 (0.00) | 1.3 |

## Correction of the I numbers of v1

With repeated grams counted once, A(30, 5) detects the informed attacker of v1 (I-sum) at G4 in 59.0 % instead of 66.7 %, at G1 in
61.2 % instead of 73.5 %, at G20 in 1.6 % (1.5 %). Against the attacker who minimises the highest surprisal (I-max) it
is 52.9 % at G4. **The number to use is 52.9 % (I-best, G4).** The I-random G1 and G4 cells keep a control near 9 % and stay
undecidable.

## Read after the numbers, not registered

- `window-K5` is not eligible (9 false alarms, limit 7), so the rule could not select it. In this table it is at least as good as
  gram-K5 in every column named here: false alarms 9 against 10, T G4 92.5 against 84.4, T G20 47.0 against 43.9, I-best G4
  55.5 against 52.9. Its score is 3.5 points higher, under the 5 points asked. Most of the T G4 gain is one scenario
  (CVE-2019-5418, 2 to 30 of 36).
- `window-K10` has no false alarm beyond those of t3 (5) and T G4 76.3 %, but loses T G20 (9.5 %).
- No unit helps against the informed attacker at one operation per 10 s (about 1 %).
- Both are choices made after seeing 12 results on recordings already used for v1. They need data that did not choose them.

| Scenario | recordings | gram-K5: T G4, T G20 | window-K5: T G4, T G20 | window-K10: T G4, T G20 |
|---|---|---|---|---|
| Bruteforce_CWE-307 | 42 | 42.0, 37.2 | 42.0, 33.4 | 42.0, 0.4 |
| CVE-2012-2122 | 36 | 36.0, 11.0 | 36.0, 21.0 | 36.0, 1.0 |
| CVE-2014-0160 | 36 | 36.0, 27.4 | 36.0, 19.2 | 10.8, 0.0 |
| CVE-2017-12635_6 | 36 | 36.0, 13.8 | 36.0, 15.6 | 36.0, 0.6 |
| CVE-2017-7529 | 36 | 36.0, 34.0 | 36.0, 34.0 | 36.0, 34.0 |
| CVE-2018-3760 | 37 | 37.0, 1.0 | 37.0, 5.2 | 37.0, 0.0 |
| CVE-2019-5418 | 36 | 2.0, 0.0 | 30.0, 0.0 | 0.0, 0.0 |
| CVE-2020-13942 | 35 | 29.0, 0.2 | 34.0, 1.0 | 34.0, 0.2 |
| CVE-2020-23839 | 36 | 36.0, 20.2 | 36.0, 22.2 | 36.0, 1.4 |
| CVE-2020-9484 | 36 | 36.0, 0.0 | 36.0, 0.2 | 36.0, 0.0 |
| CWE-89-SQL-injection | 36 | 36.0, 36.0 | 36.0, 36.0 | 36.0, 4.8 |
| EPS_CWE-434 | 36 | 36.0, 23.0 | 36.0, 33.0 | 36.0, 9.0 |
| Juice-Shop | 36 | 5.0, 0.0 | 8.0, 0.0 | 1.0, 0.0 |
| PHP_CWE-434 | 35 | 35.0, 35.0 | 35.0, 35.0 | 35.0, 0.4 |
| ZipSlip | 35 | 21.0, 0.0 | 29.0, 0.0 | 3.4, 0.0 |

Limits: those of v1 (simulation on recorded traces, recordings of about 44 s, development only), and the attacker does not optimise
against each statistic beyond I-sum and I-max.
