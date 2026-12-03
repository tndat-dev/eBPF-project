# RCA event stream at burst: cause of R_ring and the new reader (03/12)

Protocol `sentinel_pulse/protocol/rca-stream-throughput-v1.json`, amendments 1-3. Burst: regime `burst` of
`testbed/traffic/set_aims_traffic_regime.sh`, about 5,900 raw Tetragon events/s (23 MB/s) over six streams.

| Reader | Exec arrival lag p95 at burst | Verdict |
|---|---|---|
| old (one 64 KB read per 50 ms) | 10.9 s after 30 s, 50.1 s after 211 s | cases are built after 2-2.5 s: empty |
| 1 MB pipes | 0.63 s, then 23.5 s after 211 s | not enough |
| + one parser process per stream | 2.47-2.71 s, stable (`burst-check-amendment-1.txt`) | B_lag missed |
| + event ring in memory | 0.07-0.57 s (`burst-check-amendment-2.txt`) | B_lag, B_ring met |

Amendment 2: B_lag met, B_ring met (0 of 1,652,748 dropped), B_lag_all **missed** (policy stream of worker1 p95 5.5 s in the
first interval, 8.8-12.3 s later; other nodes at most 0.47 s), B_memory met in a shorter burst (`burst-memory-125s.txt`,
1,211 MB). The worker1 lag is intermittent (0.20-0.48 s in that burst) and unexplained; event clients left by the earlier
checks were alive in both. Offline benchmark of the first change: 3.10, 3.01, 3.26 times, and 2.92 in a fourth pair.
`tools/` holds the scripts (they ran in /var/tmp on .234). The live confirmation is pulse-live-rca-stream-1203.
