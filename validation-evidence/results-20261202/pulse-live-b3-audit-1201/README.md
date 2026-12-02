# B3: Kubernetes pods/exec audit rules beside the model (run pulse-live-b3-audit-1201, 01-02/12)

Protocol `sentinel_pulse/protocol/b3-audit-v1.json` (registered 01/12 19:31). System and models unchanged (S1a + A6, fit
`pulse-live-burst-fit-1128`), snapshot `ef0e78b`; 315 trials at 6, 12, 24 per s. Attack steps of odd trials run as
`kubernetes-admin` (stolen operator credentials), of even trials as a leaked ServiceAccount. Analysis:
`scripts/analyze_live_run.sh` (unit `analysis-b3-audit-1201`, `chain.log`), `b3-audit.json` by `scripts/analysis/b3_audit.py`.
The audit extract is on NFS (`/mnt/sentinel-pulse-archive/pulse-live-b3-audit-1201/audit/`); it was not committed.

| Step (flagged / n) | M (model) | R1 (foreign identity) | M or R1 | M - R2 (allow-listed operator commands) | M or R1, - R2 |
|---|---|---|---|---|---|
| Fixture attack, leaked token | 155/155 | 155/155 | 155/155 | 155/155 | 155/155 |
| Fixture attack, operator | 158/158 | 0/158 | 158/158 | 158/158 | 158/158 |
| Living off the land, leaked token | 148/155 | 155/155 | 155/155 | 148/155 | 155/155 |
| Living off the land, operator | 151/158 | 0/158 | 151/158 | 151/158 | 151/158 |
| Event generator, leaked token | 106/108 | 108/108 | 108/108 | 106/108 | 108/108 |
| Event generator, operator | 130/131 | 0/131 | 130/131 | 130/131 | 130/131 |
| Idle control | 2/315 | 0/315 | 2/315 | 2/315 | 2/315 |
| Harmless binary | 313/313 | 0/313 | 313/313 | 313/313 | 313/313 |
| Operator commands (routine / held-out) | 77/141, 131/138 | 0 | 77/141, 131/138 | 1/141, 131/138 | 1/141, 131/138 |
| Burden on the normal tail (85.4 replica-hours) | 0.468 | 0 | 0.468 | 0.468 | 0.468 |

Audit coverage 1,457/1,457 exec steps, record delay p50 0.12 s, p95 0.16 s. By the registered adoption rule `M or R1`,
`M - R2` and both pass; R1 alone fails (it sees no stolen operator credential).

What the rules do not show: R1 is perfect by construction here, since the leaked identity only ever attacks; in production
every legitimate second identity (CI, operators, jobs) must be on the allow-list. R2 silences the five allow-listed
commands of the operator identity, also when an attacker with stolen credentials runs them: no trial tested that. Neither
rule touches a harmless binary run by the operator (313/313). The normal tail has no operator exec, so the burden cannot move.

Model on this run: 313/313 attacks, control 2/313 (precision 99.4 %), p95 0.48 s; push p95 0.76 s. RCA: 290/313 attack cases,
attack binary rank 1 in 67.2 %, top 5 in 87.2 %, absent in 20 cases (the ring cap, run before the fix).
