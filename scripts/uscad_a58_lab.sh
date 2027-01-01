#!/bin/bash
# Amendment 58 of baseline-comparison-v1: trains and scores the U-SCAD variants given as arguments, one after the other.
#   uscad_a58_lab.sh THREADS VARIANT [VARIANT ...]      VARIANT: points joined by '+', or ready:NAME=MODEL.pkl (scored only)
# Every step is skipped when its result is on NFS; a cut training goes on from its last epoch.
# Học và chấm các biến thể U-SCAD của amendment 58; bị cắt thì chạy tiếp từ vòng cuối.
set -euo pipefail
T=$1; shift
ROOT=/mnt/sentinel-pulse-archive/compare-1210
OUT=${OUT:-$ROOT/a58}; ZIP=${ZIP:-$ROOT/a44/data/CB-DS.zip}; PY=/home/dat/.venvs/compare/bin/python
ALARMS=${ALARMS:?file with the alarms of Pulse on CB-DS}
cd "${SRC:-/var/tmp/compare/src-a58}"
export PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1
export USCAD_WINDOWS_DIR=${USCAD_WINDOWS_DIR:-/var/tmp/compare/tmp}                 # the sample of training windows lies on disk: up to 6 GB
mkdir -p "$OUT/models" "$OUT/logs" "$OUT/scores" "$USCAD_WINDOWS_DIR"
for V in "$@"; do
  if [[ $V == ready:* ]]; then
    V=${V#ready:}; NAME=${V%%=*}; MODEL=${V#*=}
  else
    NAME=$V; MODEL=$OUT/models/$V.pkl
    until [[ $V != *reduced* || -s $OUT/words-100.npz ]]; do sleep 60; done
    if [[ ! -s $MODEL ]]; then
      OMP_NUM_THREADS=$T $PY -u scripts/analysis/uscad_a58.py train --variant "$V" --archive "$ZIP" --out "$OUT/models" --words "$OUT/words-100.npz" --threads "$T" ${EPOCHS:+--epochs $EPOCHS} >> "$OUT/logs/$NAME.log" 2>&1
    fi
  fi
  DECODE=${DECODES:-teacher}; [[ $NAME == *full* ]] && DECODE="teacher free"         # the decoder of the paper is fed its own outputs
  for D in $DECODE; do
    if [[ ! -s $OUT/scores/$NAME-$D/CB-DS.json ]]; then
      OMP_NUM_THREADS=1 $PY -u scripts/analysis/uscad_a58.py score --model "$MODEL" --archive "$ZIP" --alarms "$ALARMS" --out "$OUT/scores/$NAME-$D" --decode "$D" --parallel "$T" ${SAMPLE:+--sample $SAMPLE} >> "$OUT/logs/$NAME.log" 2>&1
    fi
  done
done
echo "done: $*"
