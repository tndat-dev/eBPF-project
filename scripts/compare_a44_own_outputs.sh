#!/usr/bin/env bash
# Amendment 44: chấm đủ CB-DS theo cách giải mã đúng chữ của bài U-SCAD (decoder nhận đầu ra của chính nó), mô hình của amendment 40 và ba mô hình học lại.
# Usage: compare_a44_own_outputs.sh   Waits until compare-a44 (trainings) and compare-a43 are finished; one job at a time. Finished models are skipped.
set -u
W=/var/tmp/compare; SRC=$W/src-a44; N=/mnt/sentinel-pulse-archive/compare-1210; R=$N/a44; O=$R/own-outputs
PY=/home/dat/.venvs/compare/bin/python; ZIP=$W/cbds-proc/CB-DS.zip
SAVED="$N/a40/cbds/all/uscad@fasttext_dim=100,per_field=1,train_all=1,unit_vectors=1/CB-DS.json"
export PYTHONDONTWRITEBYTECODE=1 PYTHONWARNINGS=ignore OMP_NUM_THREADS=1
while systemctl is-active --quiet compare-a44; do sleep 30; done
mkdir -p $O; cd $SRC
gate() {   # every finished model, one way of decoding per file
  "$PY" scripts/analysis/uscad_a44_gate.py --out $R/gate-$1.json "${@:2}"
}
mapfile -t new < <(ls -d $R/cbds/all/*/ 2>/dev/null)
args=("seed0=$SAVED"); for d in "${new[@]}"; do [ -e "$d/CB-DS.json" ] && args+=("$(basename "$d" | tr '=' ':')=$d/CB-DS.json"); done
echo "gate, true previous events $(date -Is)"; gate true-events "${args[@]}"
while systemctl is-active --quiet compare-a43; do sleep 30; done
score() {   # name, model, shard with the saved scores
  [ -e "$O/$1/CB-DS.json" ] && return
  echo "start $1 $(date -Is)"
  /usr/bin/time -v $PY -u scripts/analysis/uscad_a44_decode.py --model "$2" --shard "$3" --archive $ZIP --out "$O/$1.json" --shard-out "$O/$1/CB-DS.json" \
    --attack 99 --normal 1410 --parallel 14 --threads 1 >> $R/logs/own-outputs-$1.log 2>&1 && echo "done $1 $(date -Is)" || echo "FAILED $1 $(date -Is)"
}
score seed0 $R/data/a40-CB-DS.pkl "$SAVED"
for d in "${new[@]}"; do n=$(basename "$d"); score "$(tr '=' ':' <<< "$n")" "$W/a44-models/$n/CB-DS.pkl" "$d/CB-DS.json"; done
args=(); for d in $O/*/; do [ -e "$d/CB-DS.json" ] && args+=("$(basename "$d")=$d/CB-DS.json"); done
echo "gate, own outputs $(date -Is)"; [ ${#args[@]} -gt 0 ] && gate own-outputs "${args[@]}"
echo "queue empty $(date -Is)"
