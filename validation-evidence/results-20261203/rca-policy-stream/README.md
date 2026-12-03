# Lag of the RCA policy stream at burst (03/12)

Protocol `sentinel_pulse/protocol/rca-policy-stream-v1.json` and amendment 1. Each check runs the RCA service of the current code
with the config of pulse-live-rca-stream-1203 under the burst profile (`tools/burst4.sh`, `tools/runner.py`); `tools/grade.py`
reads the logs, `grade.txt` is its output. The first 60 s of the service are left out.

| Check | Tetragon | Worker3 policy p95 per 30 s interval | Dropped by the sensor, worker3 | P_lag | P_drop | P_exec |
|---|---|---|---|---|---|---|
| base | no request, long-running pods | 4.5-8.7 s (8 of 8 intervals) | 7,570 (2.1 % of the events stored) | no | no | yes |
| request | requests.cpu = 2, new pods | 0.23-0.44 s (19 intervals) | 0 | **yes** | **yes** | **yes** |
| control | no request, new pods | 0.44-0.62 s (8 intervals) | 0 | yes | yes | yes |

Worker1 and worker4 stay below 2 s with no drops in all three checks (worst interval 1.6 s, worker4, control).

**What this shows.** With the request the stream keeps up at the registered limits, and no event is lost. **What it does not show:**
that the request is the cause. Patching the DaemonSet also restarts the pods, and the control (restart without the request) met the
limits too. The registered reading is "request or restart, not separated".

Load of the workers (`load.txt`, Prometheus means):

| Check | worker3 load1 / cpu pressure / busy cores | Highest of the other two |
|---|---|---|
| base | 43.6 / 0.67 / 11.3 | worker1 29.3 / 0.45 / 9.2 |
| request | 39.0 / 0.64 / 11.1 | worker1 27.9 / 0.42 / 8.9 |
| control | 20.8 / 0.56 / 11.4 | worker4 28.1 / 0.57 / 9.9 |

Base and request put nearly the same load on worker3. In the control no node reached that contention, so the control does not
reproduce the condition under which the base failed, and it says little about either explanation. It was not repeated until it did.

Indirect evidence for contention: the slow node was worker1 in the rehearsal and the burst check of the morning and worker3 in the
live run and the base, with no Tetragon restart in between; in the live run and the base it was the most loaded worker.

Decision: the request stays (`testbed/k8s/tetragon-cpu-request.yaml`; it is a reservation, not a limit). A later `helm upgrade`
drops it. Step 2 (leave out unread fields) was not needed.

Not measured: the effect of the request on the Pulse worker and on the latency of the applications at burst.

A first base run (14:51) is void: `burst4.sh` lacked `PYTHONPATH`, so the reader processes did not start.

Before this work, all earlier live runs used Tetragon without the request. On the busy node they lost Tetragon events at burst:
six attack trials of pulse-live-rca-stream-1203 have no kernel time, all on worker3 at burst; pulse-live-diurnal-final-1128 has 1 of 935.
