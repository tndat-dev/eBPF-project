#!/bin/bash
# Fit the models of the final system (pulse-live-burst-fit-1128, burst-round-v1) and the per-program session models of
# exec-identity-v1 (B2, offline) from the recorded captures, with the registered parameters:
#   token/            t3 per workload: 4-gram Witten-Bell, top 3, trim 0.005, alpha' 0.0003, 5-fold cross-fit over 30 min
#                     chunks, moment Gumbel on held-out 60 s block maxima; maxima/ for A6
#   session-pooled/   one session model of all workloads (share 0.5 of alpha', i.e. 0.00015)
#   a6.json, a6-scale.json   improvement-round-2 A6: per-workload alpha' x min(1, pooled / workload held-out exceedance)
#   SESSION-S1a-A6.json      the alert path's session configuration (TOKEN_SESSION of launch_run.sh)
#   session-prog/     per-program session models (capture 1124 only: the captures before it have no program identity)
# Learning data: capture pulse-token-capture-diurnal2-1124 (train / validation spans) plus capture
# pulse-token-capture-diurnal-1121, the normal tail of pulse-live-final-1119 and the sale-day capture
# pulse-token-capture-sale-1127. Run on .234 as root (each step a systemd unit with a memory cap); about 9 h.
#
#   OUT=/mnt/sentinel-pulse-archive/<fit dir> [WORK=/var/tmp/fit-work] [DRY=1] bash scripts/fit_final_models.sh
# Another capture (new-cluster-normal-capture-v1, same parameters): CAP=<run dir> TRAIN="<start> <end>"
#   VALIDATION="<start> <end>" EXTRA_RUNS=none (no extra captures) SERIAL=1 (token, then session, then per-program: one
#   unit at a time, for a master with 30 GB).
# Huấn luyện lại mô hình của hệ thống cuối (fit burst 1128) và mô hình session theo chương trình (B2) từ các capture.
set -u
A=/mnt/sentinel-pulse-archive
OUT=${OUT:?fit directory}; WORK=${WORK:-/var/tmp/fit-work}
PY=/home/dat/.venvs/sentinel-pulse/bin/python; CODE=$(cd "$(dirname "$0")/.." && pwd)
CAP=${CAP:-$A/pulse-token-capture-diurnal2-1124}
TRAIN=(${TRAIN:-1795521400.1032605 1795659640.1032605}); VALIDATION=(${VALIDATION:-1795659640.1032605 1795694200.1032605})
run() {  # name memory args...
  local name=$1 mem=$2; shift 2
  if [ "${DRY:-0}" = 1 ]; then echo "[$name $mem] $PY $*"; return 0; fi
  echo "$(date '+%F %T %z') start $name"
  systemd-run --wait --collect --quiet --unit "$name" --uid dat --gid dat -p MemoryMax="$mem" -p OOMPolicy=continue \
    -p WorkingDirectory="$CODE" -p StandardOutput="file:$WORK/$name.log" -p StandardError="file:$WORK/$name.err" "$PY" "$@"
  local rc=$?; echo "$(date '+%F %T %z') end $name rc=$rc"; return $rc
}
SPAN=(--run-root $CAP --train "${TRAIN[@]}" --validation "${VALIDATION[@]}"
      --alpha 0.0003 --block 60 --folds 5 --fold-seconds 1800 --top 3 --trim 0.005 --gzip-work)
EXTRA=(--extra-run $A/pulse-token-capture-diurnal-1121 --extra-span 1795265817.0669737 1795352217.0669737
       --extra-run $A/pulse-live-final-1119 --extra-span 1795184498.5691864 1795218639.152689
       --extra-run $A/pulse-token-capture-sale-1127 --extra-span 1795783458.1090028 1795812258.1090028)
[ "${EXTRA_RUNS:-}" = none ] && EXTRA=()
FIT=(scripts/analysis/token_branch_fit.py "${SPAN[@]}")
[ "${DRY:-0}" = 1 ] || { mkdir -p "$WORK" && chown dat:dat "$WORK" && install -d -o dat -g dat "$OUT"; }
# token and pooled session models in parallel (memory caps 18 + 12 GB), then the per-program models; SERIAL=1: one after another
token() { run fit-token 18G "${FIT[@]}" "${EXTRA[@]}" --share 1 --output $OUT/token --dump-maxima $OUT/maxima --work $WORK/token --jobs 3 \
    || echo token >> "$WORK/failed"; }
session() { run fit-session 12G "${FIT[@]}" "${EXTRA[@]}" --share 0.5 --part session --pool-key pool/session --output $OUT/session-pooled \
    --work $WORK/session && \
  run fit-session-prog 12G "${FIT[@]}" --share 0.5 --part session --pool-key pool/session --by-prog --minimum-blocks 200 \
    --output $OUT/session-prog --work $WORK/prog || echo session >> "$WORK/failed"; }
if [ "${SERIAL:-0}" = 1 ]; then token; session; else token & session & wait; fi
[ -e "$WORK/failed" ] && { echo "FAILED: $(tr '\n' ' ' < "$WORK/failed")"; exit 1; }
run fit-a6 4G scripts/analysis/improvement_round2.py a6 --fit-dir $OUT --capture $CAP --output $OUT/a6.json || exit 1
[ "${DRY:-0}" = 1 ] || sudo -u dat "$PY" -c "import json; json.dump(json.load(open('$OUT/a6.json'))['scale'], open('$OUT/a6-scale.json', 'w'), indent=1, sort_keys=True)" || exit 1
run fit-session-config 2G scripts/analysis/session_branch_config.py --fit $OUT/token/FIT.json \
  --pooled $OUT/session-pooled/MODELS.json --branch-alpha 0.0003 --alpha-scale $OUT/a6-scale.json \
  --output $OUT/SESSION-S1a-A6.json || exit 1
[ "${DRY:-0}" = 1 ] || rm -rf "$WORK/token" "$WORK/session" "$WORK/prog"
echo "DONE $OUT"
