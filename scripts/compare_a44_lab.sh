#!/usr/bin/env bash
# Cổng tái lập chính thức của U-SCAD trên CB-DS (amendment 44): bản đã sửa của amendment 40, học lại; ngưỡng POT mặc định, không dùng nhãn.
# Usage: compare_a44_lab.sh JOB...  JOB = seed1|seed2|ft50, run one after the other. A cut fit goes on from its last epoch.
set -u
W=/var/tmp/compare; SRC=$W/src-a41; N=/mnt/sentinel-pulse-archive/compare-1210; R=$N/a44; D=$W/cbds-proc
PY=/home/dat/.venvs/compare/bin/python; EV=$SRC/validation-evidence/results-20261101/lidds-v4
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1 PYTHONWARNINGS=ignore USCAD_WINDOWS_DIR=$W/tmp
mkdir -p $R/logs $W/tmp $W/a44-models $D
for f in CB-DS.zip cbds-attack-events.npz; do [ -f $D/$f ] || { cp $R/data/$f $D/$f.part && mv $D/$f.part $D/$f; }; done
for job in "$@"; do
  case $job in
    seed*) SET="--set fasttext_dim=100 --set seed=${job#seed}" ;;
    ft50) SET="--set fasttext_dim=50" ;;
    *) echo "unknown job $job"; continue ;;
  esac
  SET="$SET --set unit_vectors=1 --set per_field=1 --set train_all=1"
  export USCAD_RESUME=$W/a44-models/$job.state.pt
  echo "start $job $(date -Is)"
  if /usr/bin/time -v $PY -u $SRC/scripts/analysis/compare_detectors.py run --scenario CB-DS --archives $D --alarms $EV/lidds-evaluation-v2-cbds-alarms.json.gz \
      --labels $D/cbds-attack-events.npz --part all --out $R/cbds --arm uscad $SET --checkpoints $W/a44-models --threads 14 >> $R/logs/$job.log 2>&1
  then rm -f $USCAD_RESUME; echo "done $job $(date -Is)"; else echo "FAILED $job $(date -Is)"; fi
done
echo "queue empty $(date -Is)"
