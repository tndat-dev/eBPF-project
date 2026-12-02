# Pointing RCA at the program that made the alarm (02/12)

Protocol `rca-attribution-v1` (registered 13:49, before any value). Windows per program by `session_extract.py`, ranking and
focus by `rca_attribution.py` on the saved cases of .234. Development: `pulse-live-diurnal-final-1128` (candidate chosen
there); confirmation: `pulse-live-b3-audit-1201`, once. No live run used the new ranking yet.

Rank 1 of the step's own binary, among the cases that hold it (share over all cases in brackets):

| | C0 (deployed) | C1 program of the alarm | C2 started in the last 3 s | C3 both |
|---|---|---|---|---|
| 1128 attack | 550/780 70.5 % (65.0 %) | **780/780 100 % (92.2 %)** | 779/780 | 779/780 |
| B3 attack | 195/270 72.2 % (67.2 %) | **269/270 99.6 % (92.8 %)** | 270/270 | 270/270 |
| B3 harmless binary | 184/265 | 265/265 | 263/265 | 263/265 |
| B3 event generator | 194/229 | 210/229 | 213/229 | 213/229 |

The program is known for 839/846 attack alarms of 1128 and 289/290 of B3. Tree around the first suspect (F1, B3): keeps the
truth process in 269/272 trees that held it (98.9 %), median 3 processes and 7 nodes instead of 18 and 159.5, process precision
median 33.3 % against 6.7 %.

Adoption (registered): rank on B3 must gain at least 5 points over all cases (+25.5) with harmless binary and event
generator not lower; the focus must keep 95 % of the truth processes and double the median precision: **all met**.
C2 does as well, with no new field; C1 was chosen by the registered rule because it names the program instead of relying on
the start time, which the campaign favours (each step starts just before its alarm).

Adopted in code (`6001660`): `token_alert_program` in the decision (`detector/token_model.py`, `pipeline/live_worker.py`),
`rank_suspects(program=...)`, `rca/focus.py`, the case page (`ops/rca_view.py`), and a follow-up case when another program makes
an alarm of the same container within the cooldown (not measured offline; run rca-ring-check-v1 measures it).

Limits: the name is the 15-character command name, which a process can choose; native alarms have no program and keep C0;
cases without the attack binary (66 on 1128, 20 on B3: the ring cap) are not helped by a ranking.
