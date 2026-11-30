#!/bin/bash
# Phân tích lượt live cuối pulse-live-diurnal-final-1128 (protocol pulse-live-diurnal-final-v1) sau khi 3 worker xong.
# Chạy bằng root trên .234; mỗi bước là systemd-run (user dat, MemoryMax, OOMPolicy=continue), tối đa khoảng 32 GB cùng lúc.
set -u
RUN=pulse-live-diurnal-final-1128
D=/var/tmp/final-analysis-1130; A=/mnt/sentinel-pulse-archive; R=$A/$RUN
F=$A/pulse-live-burst-fit-1128; P=$A/pulse-live-diurnal3-fit-1126/session-prog
B=/var/lib/sentinel-pulse-alert-bridge/$RUN; CASES=/var/lib/sentinel-pulse-rca/rca-$RUN/cases
PY=/home/dat/.venvs/sentinel-pulse/bin/python; CODE=/home/dat/eBPF-project
mkdir -p $D && chown dat:dat $D
log() { echo "$(date '+%F %T %z') $*" >> $D/chain.log; }
run() {  # name memory args...   (as dat)
  local name=$1 mem=$2; shift 2
  log "start $name"
  systemd-run --wait --collect --quiet --unit "$name" --uid dat --gid dat -p MemoryMax="$mem" -p OOMPolicy=continue \
    -p WorkingDirectory=$CODE -p StandardOutput=file:$D/$name.log -p StandardError=file:$D/$name.err "$PY" "$@"
  local rc=$?; log "end $name rc=$rc"; [ $rc -eq 0 ] || echo $name >> $D/failed
}
log "waiting for the three workers (TERMINAL.json)"
deadline=$(( $(date +%s) + 10*3600 ))
while [ "$(ls $R/workers/*/TERMINAL.json 2>/dev/null | wc -l)" -lt 3 ]; do
  [ "$(date +%s)" -gt "$deadline" ] && { log "FAILED: timeout"; echo timeout > $D/FAILED; exit 1; }
  sleep 120
done
log "workers done; 10 min for the bridge and RCA to drain"
sleep 600
for u in pulse-alert-bridge-$RUN rca-$RUN pulse-matched-traffic-$RUN pulse-k8s-events-$RUN; do systemctl stop $u; done
log "bridge, RCA, traffic and K8s events stopped"
SINCE=$("$PY" -c "import json; print(json.load(open('$R/CONFIG.json'))['attack_not_before'])")
SS=(scripts/analysis/session_stream.py --run-root $R --models $F/token/MODELS.json --fit $F/token/FIT.json
    --session-pooled $F/session-pooled/MODELS.json --branch-alpha 0.0003 --jobs 4)
( run fa-live 8G scripts/analysis/pulse_live_v4.py --run-root $R --output $D/pulse-live-final.json \
      --protocol sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json
  run fa-native 8G scripts/analysis/native_stream.py --run-root $R --models $F/token/MODELS.json --h0-pairs \
      --output $D/native-stream-h0pairs.json --jobs 4
  run fa-burden 6G scripts/analysis/burden_context.py --run-root $R --output $D/burden-context.json
  run fa-labels 4G scripts/analysis/burden_labels.py --run-root $R --output $D/burden-labels.json
  run fa-bridge 2G scripts/analysis/bridge_delivery.py --bridge $B --output $D/bridge-delivery.json
  run fa-alert 4G scripts/analysis/alert_delivery_latency.py --results $R/pulse-development-matrix/RESULTS.json \
      --bridge $B --since $SINCE --output $D/alert-delivery.json
  run fa-attrib 12G scripts/analysis/live_attribution.py --run-root $R --models $F/token/MODELS.json \
      --output $D/live-attribution.json --jobs 4 ) &
( run fa-session 20G "${SS[@]}" --alpha-scale $F/a6-scale.json --session-prog $P/MODELS.json --output $D/session-stream.json
  run fa-session-noa6 20G "${SS[@]}" --output $D/session-stream-no-a6.json ) &
wait
log "start fa-rca (root)"
( cd $CODE && "$PY" scripts/analysis/rca_coverage.py --cases $CASES --campaign $R/pulse-development-matrix \
    --output $D/rca-coverage.json > $D/fa-rca.log 2> $D/fa-rca.err ) || echo fa-rca >> $D/failed
log "end fa-rca"
# B2 secondary (registered): per-program models with a 50 learning-block minimum on capture 1124, then the same scoring
run fa-prog50 12G scripts/analysis/token_branch_fit.py --run-root $A/pulse-token-capture-diurnal2-1124 \
    --train 1795521400.1032605 1795659640.1032605 --validation 1795659640.1032605 1795694200.1032605 \
    --alpha 0.0003 --block 60 --folds 5 --fold-seconds 1800 --top 3 --trim 0.005 --gzip-work \
    --share 0.5 --part session --pool-key pool/session --by-prog --minimum-blocks 50 \
    --output $D/session-prog-50 --work $D/work-prog50
rm -rf $D/work-prog50
[ -e $D/session-prog-50/MODELS.json ] && run fa-session-prog50 20G "${SS[@]}" --alpha-scale $F/a6-scale.json \
    --session-prog $D/session-prog-50/MODELS.json --output $D/session-stream-prog50.json
chown -R dat:dat $D
if [ -e $D/failed ]; then log "FAILED steps: $(tr '\n' ' ' < $D/failed)"; cp $D/failed $D/FAILED; else log "DONE"; date '+%F %T %z' > $D/DONE; fi
