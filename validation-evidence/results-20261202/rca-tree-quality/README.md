# Quality of the RCA evidence tree, final run (02/12)

Protocol `sentinel_pulse/protocol/rca-tree-quality-v1.json` (registered 02/12 13:30, before any value).
`scripts/analysis/rca_tree_quality.py` on the 846 attack cases of `pulse-live-diurnal-final-1128`
(`/var/lib/sentinel-pulse-rca/rca-pulse-live-diurnal-final-1128/cases` on .234, matching rule of `rca_rank_diff.py`;
89 trials have no case). Ground truth: the process that the trial launched (binary path and host PID).

| Measure | Value |
|---|---|
| Truth process in the tree (recall) | 786/846 (92.9 %) |
| ... outside peak and burst | 695/701 |
| ... at peak / burst | 91/137 / 0/8 |
| Chain from that process up to the container runtime | 786/786 |
| `child_ptrace_handshake`: its child also shown | 159/159 |
| Attack share of the process entities (precision) | median 6.7 %, pooled 3.5 % (median 1 of 17) |
| Attack share of the events and connections | median 1.7 %, pooled 1.4 % |
| Matched events per process entity / per suspect binary | median 3.9 / 13.4 |
| Matched events per node of the tree | median 0.60: the tree holds more nodes than events |
| Matched events kept by the 1,000-event cap | 99.4 % |

Reading: recall and chain are complete when the process events reach the RCA ring; the losses at peak and burst are the
ring cap (`results-20261201/rca-rank/`). Precision is low because a case shows everything the container did in 30 s: the
tree is a full record, and the ranking of suspects (rank 1 in 65.0 %, top 5 in 86.4 % of the cases) is what narrows it.
The 60 cases without the truth process are the same cases in which the attack binary has no suspect rank; 6 more hold the
process but not the binary in their suspect list (trees of about 119 processes).
No threshold was set; the same script runs on the run of `rca-ring-check-v1`.
