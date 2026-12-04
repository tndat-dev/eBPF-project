# Cost of the complete Pulse worker against load (04/12)

Protocol `sentinel_pulse/protocol/load-cost-v1.json`, registered 04/12 01:56 (+07) before any measurement with Pulse at these
levels. Runner `scripts/load_cost_run.sh` (unit `load-cost-1204` on k8s-master .234, 04/12 01:59 to 06:16, +07) with
`scripts/app_overhead_ab.py --worker-unit`; analysis `scripts/analysis/load_cost.py` (units `load-cost-ab-1204b` and
`load-cost-frames-1204b`, 04/12 10:46 to 10:57). Files: `load-cost-ab.json` (A/B, every number of the tables below),
`blocks-r8.jsonl`, `blocks-r16.jsonl`, `blocks-r24.jsonl` (block records: times, node CPU, worker unit CPU, error share),
`load-cost-frames.json` (scoring delay against events on the final run), `requests-r8.jsonl.gz`, `requests-r16.jsonl.gz`,
`requests-r24.jsonl.gz` (every request: endpoint, scheduled and done time, status).

**Conditions.** Off: no Pulse loader or worker on the three workers. Pulse: the worker unit `pulse-matched-worker-pulse-cost-load-1204`
on the three workers, CONFIG copied from `pulse-live-diurnal-final-1128` (probe, loader, scoring worker, models of
`pulse-live-burst-fit-1128` with S1a + A6, decisions to local disk and NFS, tokens to NFS). Mix `/`, `/api/health/`,
`/api/products/`, `/api/products/?page=1`, open loop, 8 rounds of 300 s per condition and level, order alternating.
The unit, its config and its stream directory were removed from the workers afterwards (checked 04/12 10:46).

## Request latency, p95 (primary metric)

Paired ratio Pulse/off of the block p95, median over 8 rounds − 1, bootstrap 95 % CI over rounds; in brackets the median added ms.

| Level | `/` | `/api/health/` | `/api/products/` | `/api/products/?page=1` | All | Errors off / Pulse |
|---|---|---|---|---|---|---|
| 8 req/s | +8.1 % [+5.0, +11.1] (+0.8 ms) | −3.1 % [−22.5, +46.7] | +13.5 % [+3.1, +16.5] (+50 ms) | +7.7 % [−8.7, +19.0] (+30 ms) | +9.5 % [−4.4, +13.7] | 0.02 % / 0 % |
| 16 req/s | +2.6 % [−0.8, +8.7] | −2.1 % [−10.3, +14.7] | +4.3 % [−4.9, +11.0] (+19 ms) | +3.7 % [−3.0, +18.7] (+17 ms) | −1.4 % [−6.4, +6.9] | 0.003 % / 0.006 % |
| 24 req/s (saturated) | +1.3 % [−3.1, +18.5] | −0.3 % [−9.4, +14.4] | +7.9 % [−11.1, +51.1] | +10.2 % [−13.1, +64.8] | +8.2 % [−3.5, +19.5] | 2.4 % / 2.4 % |

p50 and p99 are in `load-cost-ab.json`. At 16 req/s the p99 of both products endpoints rises by about 25 % (+137 and +148 ms,
CI above 0); at 8 req/s the p99 of all requests rises by 14 % [+5.7, +25.2].

## CPU and scoring (median over the Pulse blocks)

| Level | Worker unit, cores per node (.237 / .238 / .239) | Busy cores added per node | Events scored per second per node | Scoring delay p50 / p95 |
|---|---|---|---|---|
| 8 req/s | 0.36 / 0.29 / 0.37 | 0.73 / 0.63 / 0.65 | 18,803 / 13,870 / 22,858 | 0.14 s / 0.25 s |
| 16 req/s | 0.36 / 0.30 / 0.37 | 0.67 / 0.61 / 0.64 | 21,270 / 14,490 / 27,643 | 0.14 s / 0.26 s |
| 24 req/s (saturated) | 0.38 / 0.32 / 0.39 | 0.84 / 0.61 / 1.03 | 23,107 / 14,956 / 31,343 | 0.15 s / 0.28 s |

The worker unit's cores include the loader and the probe's user-space part; busy cores added are the whole node (Pulse minus off,
24 cores per node), so they also hold the kernel time of the probe. Scoring delay is `preview_emitted_at − window_end`.

## Scoring delay against events, final run

`pulse-live-diurnal-final-1128`, 302 segments, 1,081,510 frames (node, window end); ten bins by events scored per frame.

| Events per frame | Delay p50 | Delay p95 |
|---|---|---|
| 2 – 4,306 | 0.17 s | 0.22 s |
| 6,668 – 7,566 | 0.21 s | 0.30 s |
| 9,339 – 10,611 | 0.23 s | 0.36 s |
| 12,219 – 14,690 | 0.26 s | 0.44 s |
| 14,690 – 37,010 | 0.29 s | 0.52 s |

Least-squares slope: 100 ms of delay per 10,000 events in a frame. Per node, median events per frame 8,720 (.237), 7,145 (.238),
11,017 (.239); delay p95 0.37 s, 0.30 s, 0.42 s. All ten bins are in `load-cost-frames.json`.

## Reading (registered rules)

- **"Below 5 %": no level.** Each level has at least one endpoint whose upper CI bound is above +5 %.
- **24 req/s is saturated**: 2.4 % of the off requests failed (> 1 %), almost all on the rate-limited products endpoints. It is left
  out of trend statements, so **no statement that latency or worker CPU grows with load can be made**; both rules compare 24 with 8.
- Descriptive: the clearest added latency is at 8 req/s (`/` +0.8 ms, `/api/products/` +50 ms at p95, both CI above 0). At 16 req/s
  every p95 CI contains 0. The worker unit uses about a third of a core per node at every level.
- On the final run the scoring delay grows with the events of a frame (p95 0.22 s to 0.52 s from the lowest to the highest tenth),
  well inside the 3 s budget.

## Limits

- One application, whose products endpoint is rate-limited: the highest usable level is 16 req/s of this mix.
- Levels ran one after the other (8, 16, 24), so time of day is confounded with level; no background traffic generators.
- The client runs on k8s-master; bridge, RCA and Alertmanager (on k8s-master) are not measured.
- The Falco comparison is paused (item 3).
