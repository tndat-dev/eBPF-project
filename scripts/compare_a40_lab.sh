#!/usr/bin/env bash
# U-SCAD với hai chỗ sửa của amendment 40 (vector từ chuẩn hóa, vector riêng cho từng trường), lượt ngắn trên CPU lab.
# Usage: compare_a40_lab.sh JOB...  JOB = SCENARIO:both|unit|field, run one after the other. A cut fit goes on from its last epoch.
set -u
W=/var/tmp/compare; SRC=$W/src-a40; N=/mnt/sentinel-pulse-archive/compare-1210; R=$N/a40
PY=/home/dat/.venvs/compare/bin/python; EV=$SRC/validation-evidence/results-20261101/lidds-v4
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1 USCAD_WINDOWS_DIR=$W/tmp
mkdir -p $R/logs $W/tmp $W/a40-models
for job in "$@"; do
  s=${job%%:*}; v=${job##*:}; SET="--set fasttext_dim=100"
  [ $v = field ] || SET="$SET --set unit_vectors=1"
  [ $v = unit ] || SET="$SET --set per_field=1"
  if [ $s = CB-DS ]; then
    ARGS="--archives /var/tmp/cb-ds/archives-proc --alarms $EV/lidds-evaluation-v2-cbds-alarms.json.gz --labels $W/a6/cbds-attack-events.npz --part all --out $R/cbds"
    SET="$SET --set train_all=1"
  else
    ARGS="--archives $N/lid-ds-2021 --alarms $EV/lidds-evaluation-v2-alarms.json.gz --part development --out $R/lidds2021"
    SET="$SET --set train_windows=21000"
  fi
  export USCAD_RESUME=$W/a40-models/$s-$v.state.pt
  echo "start $job $(date -Is)"
  if /usr/bin/time -v $PY -u $SRC/scripts/analysis/compare_detectors.py run --scenario $s $ARGS --arm uscad $SET --checkpoints $W/a40-models --threads 14 >> $R/logs/$s-$v.log 2>&1
  then rm -f $USCAD_RESUME; echo "done $job $(date -Is)"; else echo "FAILED $job $(date -Is)"; fi
done
echo "queue empty $(date -Is)"
