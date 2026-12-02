#!/bin/bash
# Analyse a finished live run: H0-H10 on the live alerts, the native stream, burden and its labels, alert delivery,
# attribution, the offline systems on the same windows (S0, S1a, S1a + A6, B2), RCA coverage, rank and tree quality, and, with an
# audit log, the B3 rules. Waits for the three workers' TERMINAL.json, lets the bridge and RCA drain 10 min, then stops
# the run's bridge, RCA, traffic and Kubernetes-event units. Run on .234 as root; every step is a systemd unit run as
# dat with a memory cap (at most about 32 GB at once). Outputs and logs in $OUT; failed steps in $OUT/failed.
#
#   RUN=pulse-live-... FIT=/mnt/.../<fit dir> PROTOCOL=sentinel_pulse/protocol/<run protocol>.json \
#   [PROG=/mnt/.../session-prog] [AUDIT="/var/tmp/b3-audit/<run>-*.jsonl"] [OUT=/var/tmp/analysis-$RUN] [DRAIN=600] \
#   bash scripts/analyze_live_run.sh
# Phân tích một lượt live đã xong (cùng các bước đã chạy cho lượt cuối, thêm RCA rank và B3).
set -u
RUN=${RUN:?run}; FIT=${FIT:?fit directory with token/, session-pooled/, a6-scale.json}; PROTOCOL=${PROTOCOL:?protocol}
A=/mnt/sentinel-pulse-archive; R=$A/$RUN; D=${OUT:-/var/tmp/analysis-$RUN}
B=/var/lib/sentinel-pulse-alert-bridge/$RUN; CASES=/var/lib/sentinel-pulse-rca/rca-$RUN/cases
PY=/home/dat/.venvs/sentinel-pulse/bin/python; CODE=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$D" && chown dat:dat "$D"
log() { echo "$(date '+%F %T %z') $*" >> "$D/chain.log"; }
run() {  # name memory args...   (as dat)
  local name=$1 mem=$2; shift 2
  log "start $name"
  systemd-run --wait --collect --quiet --unit "$name-$RUN" --uid dat --gid dat -p MemoryMax="$mem" -p OOMPolicy=continue \
    -p WorkingDirectory="$CODE" -p StandardOutput="file:$D/$name.log" -p StandardError="file:$D/$name.err" "$PY" "$@"
  local rc=$?; log "end $name rc=$rc"; [ $rc -eq 0 ] || echo "$name" >> "$D/failed"
}
log "waiting for the three workers (TERMINAL.json)"
deadline=$(( $(date +%s) + 10*3600 ))
while [ "$(ls $R/workers/*/TERMINAL.json 2>/dev/null | wc -l)" -lt 3 ]; do
  [ "$(date +%s)" -gt "$deadline" ] && { log "FAILED: timeout"; echo timeout > "$D/FAILED"; exit 1; }
  sleep 120
done
log "workers done; ${DRAIN:-600} s for the bridge and RCA to drain"
sleep "${DRAIN:-600}"
for u in pulse-alert-bridge-$RUN rca-$RUN pulse-matched-traffic-$RUN pulse-k8s-events-$RUN; do systemctl stop "$u"; done
log "bridge, RCA, traffic and K8s events stopped"
SINCE=$("$PY" -c "import json; print(json.load(open('$R/CONFIG.json'))['attack_not_before'])")
SS=(scripts/analysis/session_stream.py --run-root $R --models $FIT/token/MODELS.json --fit $FIT/token/FIT.json
    --session-pooled $FIT/session-pooled/MODELS.json --branch-alpha 0.0003 --jobs 4)
( run live 8G scripts/analysis/live_results.py --run-root $R --output $D/pulse-live.json --protocol "$PROTOCOL"
  run native 16G scripts/analysis/native_stream.py --run-root $R --models $FIT/token/MODELS.json --h0-pairs \
      --output $D/native-stream-h0pairs.json --jobs 4
  run burden 6G scripts/analysis/burden_context.py --run-root $R --output $D/burden-context.json
  run labels 4G scripts/analysis/burden_labels.py --run-root $R --output $D/burden-labels.json
  run bridge 2G scripts/analysis/bridge_delivery.py --bridge $B --output $D/bridge-delivery.json
  run alert 4G scripts/analysis/alert_delivery_latency.py --results $R/pulse-development-matrix/RESULTS.json \
      --bridge $B --since $SINCE --output $D/alert-delivery.json ) &
( run session 20G "${SS[@]}" --alpha-scale $FIT/a6-scale.json ${PROG:+--session-prog $PROG/MODELS.json} \
      --output $D/session-stream.json
  run session-no-a6 20G "${SS[@]}" --output $D/session-stream-no-a6.json ) &
wait
run attribution 12G scripts/analysis/live_attribution.py --run-root $R --models $FIT/token/MODELS.json \
    --output $D/live-attribution.json --jobs 4
[ -n "${AUDIT:-}" ] && run b3 4G scripts/analysis/b3_audit.py --run-root $R --audit $AUDIT --output $D/b3-audit.json
# RCA cases are root-owned
log "start rca"
( cd "$CODE" && "$PY" scripts/analysis/rca_coverage.py --cases $CASES --campaign $R/pulse-development-matrix \
    --output $D/rca-coverage.json > $D/rca.log 2> $D/rca.err \
  && "$PY" scripts/analysis/rca_rank_diff.py --cases $CASES --run-root $R --output $D/rca-rank.json >> $D/rca.log 2>> $D/rca.err \
  && "$PY" scripts/analysis/rca_tree_quality.py --cases $CASES --run-root $R --output $D/rca-tree-quality.json >> $D/rca.log 2>> $D/rca.err ) \
  || echo rca >> "$D/failed"
log "end rca"
chown -R dat:dat "$D"
if [ -e "$D/failed" ]; then log "FAILED steps: $(tr '\n' ' ' < "$D/failed")"; cp "$D/failed" "$D/FAILED"; else log "DONE"; date '+%F %T %z' > "$D/DONE"; fi
