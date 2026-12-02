# Gates on the session branch only (02/12)

Protocol `session-phase-v1` and amendment 1 (registered after the 1128 result, before anything on B3 was computed).
`session_phase.py` on the windows of `session_extract.py`; S1a reproduces `session_stream.py` exactly on both runs
(no difference in any interval, 297 and 40 episodes). The datasets hold no runtime exec, so nothing here can change them.

| pulse-live-diurnal-final-1128 | S1a | P-1 (age >= 1 s) | K-2 (second alarm window in 5 s) | I (intent calls) |
|---|---|---|---|---|
| Fixture attack, 6-24 per s | 311/311 | 310/311 | 310/311 | 187/311 |
| Living off the land | 695/728 | 691/728 | 691/728 | 0/728 |
| Event generator | 546/550 | 4/550 | 99/550 | 0/550 |
| Operator commands | 490/662 | 0/662 | 0/662 | 0/662 |
| Harmless binary | 728/728 | 623/728 | 621/728 | 0/728 |
| Burden per replica-hour | 0.350 | 0.256 | 0.240 | 0.240 |

No candidate keeps the event generator at 95 %, so by the base protocol nothing is adopted: the gates remove everything that
runs for less than a second, attack or not. Intent calls (ptrace, setns, unshare, mount, pivot_root, execveat, chmod) would
quiet the harmless binary but miss 40 % of the fixture attacks and all living off the land.

Amendment 1, two alarm levels (nothing dropped; 'critical' = native, or the second session alarm window within 5 s), B3 run
confirmation, container variant L-box: fixture 313/313, living off the land 298/313 (95.2 %), control 2/313, operator commands
46/279 (S1a 208/279), burden 0.328 (0.468), p95 to critical 1.23 s for the fixture (+0.50 s) and 1.75 s for living off the land
(+1.02 s). The registered limit was at most 1 s more: **missed by 0.02 s on living off the land**, met everywhere else. The
harmless binary stays critical (313/313) and the event generator is critical in 65/239 and info in 171 (3 have no alarm). The owner adopted the two levels on
02/12 knowing this miss (amendment 2, variant L-box, in `sentinel_pulse/ops/levels.py` and the alert bridge); not deployed live yet.
