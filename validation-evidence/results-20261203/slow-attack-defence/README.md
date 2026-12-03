# Accumulated statistic against slow attacks, offline (03/12)

> **Error found 03/12 22:04 (+07): the I columns below are not valid.** A is defined on distinct grams, but the script added the four grams of
> every inserted operation without removing repeats, and operations with the same last token take the same context. The I-random and
> I-best cells of every A row can therefore be too high (the t3 row is not affected). The unchanged, T and control-of-T numbers use
> distinct grams and stand, and so do the selection and the live burden, which used only those. Corrected I numbers for H = 30 s:
> protocol `sentinel_pulse/protocol/slow-attack-defence-v2.json`; those of H5 and H15 are withdrawn.
> Result: `validation-evidence/results-20261203/slow-attack-defence-units/README.md` (H30-K5, I-best G4: 52.9 %, not 66.7 %).

Protocol `sentinel_pulse/protocol/slow-attack-defence-v1.json`, registered before any score. `scripts/analysis/lidds_slow_defence.py`
at `398d75e` on .234, LID-DS 2021 development, caches of token-design-study, t3 models unchanged. Official was not touched and the live
system was not changed. `slow-defence.json` holds every number below and the 15 scenarios.

A(H, K) = mean of the K highest surprisals among the distinct 4-grams of one container in the last H seconds. D = t3 or A fires.

**Gate met:** t3 alone 529/544 and 5 false alarms. **Selected (registered rule): H = 30 s, K = 5. Accepted by the registered criterion.**

Cells: detected share of 544 attack recordings in %, mean of 5 draws, (control share of 3,403 normal recordings in %). T = time
spreading, I = single operations inserted in normal threads; G = one operation per G windows (1, 4, 20 = 0.5, 2, 10 s).

| | unchanged: detected, false alarms | T G1 | T G4 | T G20 | I-random G1 | I-random G4 | I-random G20 | I-best G1 | I-best G4 | I-best G20 |
|---|---|---|---|---|---|---|---|---|---|---|
| H5-K3 | 529, 6 | 84.4 (0.20) | 74.3 (0.08) | 3.7 (0.06) | 99.9 (10.44) | 98.2 (6.71) | 17.9 (0.59) | 39.7 (0.00) | 15.7 (0.00) | 0.1 (0.00) |
| H5-K5 | 529, 5 | 85.8 (0.11) | 49.2 (0.03) | 3.2 (0.02) | 99.9 (11.84) | 85.2 (4.67) | 17.3 (0.56) | 67.8 (0.02) | 6.4 (0.04) | 0.0 (0.00) |
| H5-K10 | 529, 6 | 78.8 (0.08) | 21.3 (0.05) | 2.6 (0.04) | 99.6 (9.30) | 72.1 (2.88) | 16.8 (0.49) | 61.1 (0.03) | 1.8 (0.04) | 0.0 (0.03) |
| H15-K3 | 529, 8 | 82.0 (0.16) | 72.4 (0.16) | 32.5 (0.07) | 99.3 (6.28) | 98.7 (5.59) | 77.5 (2.12) | 20.4 (0.00) | 20.4 (0.00) | 0.8 (0.00) |
| H15-K5 | 529, 8 | 89.2 (0.09) | 77.8 (0.09) | 17.2 (0.04) | 99.9 (10.34) | 99.6 (9.56) | 63.1 (1.67) | 74.1 (0.01) | 62.3 (0.01) | 0.7 (0.00) |
| H15-K10 | 529, 5 | 87.3 (0.04) | 63.7 (0.01) | 8.5 (0.01) | 99.8 (7.99) | 98.6 (6.52) | 27.4 (0.64) | 72.6 (0.00) | 43.6 (0.00) | 0.4 (0.00) |
| H30-K3 | 529, 9 | 81.4 (0.16) | 75.9 (0.16) | 64.6 (0.07) | 98.8 (4.61) | 98.6 (4.47) | 94.2 (3.26) | 13.6 (0.00) | 13.6 (0.00) | 0.9 (0.00) |
| H30-K5 **(selected)** | 529, 10 | 89.0 (0.13) | 84.4 (0.14) | 43.8 (0.04) | 99.8 (9.31) | 99.8 (9.28) | 79.4 (3.09) | 73.5 (0.02) | 66.7 (0.01) | 1.5 (0.02) |
| H30-K10 | 529, 6 | 85.9 (0.01) | 76.9 (0.01) | 9.5 (0.01) | 99.7 (7.05) | 99.7 (6.95) | 60.2 (1.45) | 73.7 (0.00) | 63.6 (0.00) | 0.4 (0.00) |
| t3 | 529, 5 | 2.5 (0.01) | 2.5 (0.01) | 2.5 (0.01) | 16.7 (0.46) | 16.7 (0.46) | 16.7 (0.46) | 0.0 (0.00) | 0.0 (0.00) | 0.0 (0.00) |

| Scenario | recordings | unchanged detected, false alarms | T G4 detected | T G20 detected | I-best G4 detected |
|---|---|---|---|---|---|
| Bruteforce_CWE-307 | 42 | 42, 2 | 42.0 | 37.6 | 14.0 |
| CVE-2012-2122 | 36 | 36, 0 | 36.0 | 11.0 | 36.0 |
| CVE-2014-0160 | 36 | 36, 1 | 36.0 | 27.2 | 0.0 |
| CVE-2017-12635_6 | 36 | 36, 0 | 36.0 | 13.6 | 36.0 |
| CVE-2017-7529 | 36 | 36, 0 | 36.0 | 34.0 | 36.0 |
| CVE-2018-3760 | 37 | 37, 0 | 37.0 | 1.0 | 28.0 |
| CVE-2019-5418 | 36 | 36, 0 | 2.0 | 0.0 | 0.0 |
| CVE-2020-13942 | 35 | 34, 0 | 29.0 | 0.2 | 34.0 |
| CVE-2020-23839 | 36 | 36, 1 | 36.0 | 20.0 | 36.0 |
| CVE-2020-9484 | 36 | 36, 1 | 36.0 | 0.0 | 36.0 |
| CWE-89-SQL-injection | 36 | 36, 1 | 36.0 | 36.0 | 36.0 |
| EPS_CWE-434 | 36 | 36, 2 | 36.0 | 22.6 | 36.0 |
| Juice-Shop | 36 | 23, 1 | 5.0 | 0.0 | 0.0 |
| PHP_CWE-434 | 35 | 35, 0 | 35.0 | 35.0 | 35.0 |
| ZipSlip | 35 | 34, 1 | 21.0 | 0.0 | 0.0 |

Reading:
- One operation every 2 s: 2.5 % with t3 alone, 84.4 % with A; normal control 0.14 %. The informed interleaver (I-best) goes from 0 %
  to 66.7 % at 2 s.
- It raises the price of a slow attack and does not close the gap. At one operation every 10 s, 43.8 % (T) and 1.5 % (I-best) are
  left, and an attacker who waits longer than H = 30 s between operations is outside any accumulation.
- False-alarm recordings go from 5 to 10 of 3,403. That is the limit of the selection rule, and it was chosen on the same recordings.
  H30-K10 would give 6 false alarms and 76.9 % at T G4; it is named here for context and was not chosen.
- Weak at T G4: CVE-2019-5418 (2 of 36) and Juice-Shop (5 of 36), then ZipSlip (21 of 35).
- I-random at G1 and G4 has a pooled control above 5 % (about 9 %), so those two cells are not decidable by the rule of slow-attack-v1.

Why the t3 row differs from slow-attack-v1 (T-1 5.5 %, I-random 19.8 %): here each distinct operation is played once, there with its
repetitions. Rows of this table compare with each other, not with that study.

Limits: a simulation on recorded traces (whether a spread exploit still works is not checked); LID-DS recordings last tens of seconds,
so **false alarms per hour of a long-running container are not estimated**; development data only, nine candidates, the numbers of the
selected one are optimistic; the I-best attacker minimises the four surprisals of one insertion, not A itself.

Next (registered): a separate protocol for the burden on the live captures, then the owner's decision. Nothing in the live system changes.
