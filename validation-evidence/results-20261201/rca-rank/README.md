# Why the RCA rank fell on the final run (01/12)

`scripts/analysis/rca_rank_diff.py` was run on the RCA cases of `pulse-live-final-1119` and of
`pulse-live-diurnal-final-1128`. The cases are in `/var/lib/sentinel-pulse-rca/rca-<run>/cases` on .234. The outputs
are `rca-rank-*.json.gz`. `ring_drops.py` was run on the RCA health journals, with the output in `ring-drops.txt`.

## Headline

| Measure | 1119 (steady load) | 1128 (diurnal load) |
|---|---|---|
| Attack cases | 766 | 846 |
| Attack binary is rank 1 | 68.8 % | 65.0 % |
| Attack binary absent from the suspects | 22 | 66 |
| Cases with no suspect at all | 1 | 36 |
| Rank 1 among cases that hold the attack binary | 527/744 (70.8 %) | 550/780 (70.5 %) |
| Top 5 among cases that hold the attack binary | 96.0 % | 93.7 % |

**The ranking did not get worse.** The fall comes from cases that lack the attack's process evidence.

## Where the evidence is missing (1128, by the regime at the attack start)

| Regime | Attack cases | Attack binary absent | Cases with no suspect |
|---|---|---|---|
| Peak | 137 | 46 | 30 |
| Burst | 8 | 8 | 6 |
| Steady, night, recovery and toolmix together | 701 | 12 | 0 |

## Cause

The RCA keeps runtime events in a ring. The ring drops events older than 180 s, and it also has a cap of 120,000
events (`max_ring_events` in `scripts/launch_run.sh`).

When the cap is reached, the oldest events are dropped whatever their kind. Network events are 52 % of all events.

| Run | Regime | Times the cap was hit | Events dropped | Cap hits per hour |
|---|---|---|---|---|
| 1128 | Peak | 1,773 | 5.28 million | 154 |
| 1128 | Burst | 37 | | 46 |
| 1128 | Night and recovery | 0 | | 0 |
| 1119 (whole run, steady) | | 237 | 0.58 million | |

At peak load the ring holds less than the 30 s before the alert. The exec events of the attack are therefore dropped
before the case is built.

**Likely fix.** This has not been done and has not been tested live. Prune network events first when the cap is
reached, and keep process, credential and file events. Alternatively, raise the cap and size it from the measured peak
event rate.
