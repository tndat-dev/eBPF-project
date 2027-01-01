#!/bin/bash
# Amendment 58: scores the four trained models of the base once more on .237, keeping the error of every event; first with the true
# previous events, then with the decoder fed its own outputs (this replaces compare_a44_own_outputs.sh). Waits for compare-a44.
# Chấm lại bốn mô hình đã có của bản đã sửa, lấy thêm điểm từng sự kiện; đợi lượt học fastText 50 xong.
set -uo pipefail
N=/mnt/sentinel-pulse-archive/compare-1210; M=/var/tmp/compare/a44-models; PY=/home/dat/.venvs/compare/bin/python
SRC=/var/tmp/compare/src-a58; cd $SRC
export PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 PYTHONWARNINGS=ignore
export ALARMS=$SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz ZIP=/var/tmp/compare/cbds-proc/CB-DS.zip
while systemctl is-active --quiet compare-a44; do sleep 30; done
name() { case $1 in *seed=1,*) echo base-seed1 ;; *seed=2,*) echo base-seed2 ;; *fasttext_dim=50*) echo base-ft50 ;; *) echo "base-$(basename "$1")" ;; esac; }
gate=("seed0=$N/a40/cbds/all/uscad@fasttext_dim=100,per_field=1,train_all=1,unit_vectors=1/CB-DS.json"); ready=("ready:base-seed0=$N/a44/data/a40-CB-DS.pkl")
for d in "$M"/*/; do [ -s "$d/CB-DS.pkl" ] && ready+=("ready:$(name "$d")=${d}CB-DS.pkl"); done
for d in $N/a44/cbds/all/*/; do [ -e "$d/CB-DS.json" ] && gate+=("$(name "$d")=${d}CB-DS.json"); done
OMP_NUM_THREADS=1 $PY scripts/analysis/uscad_a44_gate.py --out $N/a44/gate-true-events.json "${gate[@]}"
for how in teacher free; do DECODES=$how bash scripts/uscad_a58_lab.sh 14 "${ready[@]}"; done
own=(); for d in $N/a58/scores/base-*-free/; do [ -e "$d/CB-DS.json" ] && own+=("$(basename "$d")=${d}CB-DS.json"); done
[ ${#own[@]} -gt 0 ] && OMP_NUM_THREADS=1 $PY scripts/analysis/uscad_a44_gate.py --out $N/a44/gate-own-outputs.json "${own[@]}"
echo "queue empty $(date -Is)"
