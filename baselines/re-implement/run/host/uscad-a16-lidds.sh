#!/usr/bin/env bash
# Amendment 16: U-SCAD version 3 (ft100, teacher, stride 128) on LID-DS 2021 development, screening run on
# Bruteforce_CWE-307 and CVE-2012-2122; after the DeSFAM amendment-15 run (one heavy job per machine)
set -u
while systemctl --user is-active -q desfam-a15; do sleep 60; done
ARC0=/home/tndat/Data/mnt/sentinel-pulse-archive/compare-1210/lid-ds-2021
until [ -f $ARC0/Bruteforce_CWE-307.zip ] && [ -f $ARC0/CVE-2012-2122.zip ] && ! ls $ARC0/.*.zip.* >/dev/null 2>&1; do sleep 60; done
SRC=/home/tndat/Downloads/eBPF-project
ARC=/home/tndat/Data/mnt/sentinel-pulse-archive/compare-1210/lid-ds-2021
OUT=/home/tndat/Data/compare-gpu/a16
ALARMS=$SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
mkdir -p $OUT/logs
for s in Bruteforce_CWE-307 CVE-2012-2122; do
  ~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py run \
    --archives $ARC --scenario $s --alarms $ALARMS --part development --arm uscad \
    --set device=cuda --set train_all=1 --set fasttext_dim=100 --set batch_score=256 \
    --variant decode=teacher,stride=128 --threads 8 --out $OUT/lidds2021 > $OUT/logs/$s.log 2>&1 || echo "FAILED $s"
  echo "done $s $(date +%FT%T)"
done
~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py pool --out $OUT/lidds2021 --part development \
  --spot-point 0.98,0.001 --threads 8 > $OUT/logs/pool.log 2>&1 || echo "FAILED pool"
echo "pooled $(date +%FT%T)"
