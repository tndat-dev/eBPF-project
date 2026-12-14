#!/usr/bin/env bash
# Amendment 17: DeSFAM a15_full at the DongTing D1 point on LID-DS 2021 development, screening run on
# Bruteforce_CWE-307 and CVE-2012-2122; after the U-SCAD amendment-16 run (one heavy job per machine)
set -u
while systemctl --user is-active -q uscad-a16-lidds; do sleep 60; done
SRC=/home/tndat/Downloads/eBPF-project
ARC=/home/tndat/Data/mnt/sentinel-pulse-archive/compare-1210/lid-ds-2021
OUT=/home/tndat/Data/compare-gpu/a17
ALARMS=$SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
mkdir -p $OUT/logs
for s in Bruteforce_CWE-307 CVE-2012-2122; do
  /usr/bin/time -v ~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/desfam_lidds_a17.py run \
    --archives $ARC --scenario $s --alarms $ALARMS --out $OUT/lidds2021 --threads 4 > $OUT/logs/$s.log 2>&1 || echo "FAILED $s"
  echo "done $s $(date +%FT%T)"
done
~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/desfam_lidds_a17.py pool --out $OUT/lidds2021 > $OUT/logs/pool-r1.log 2>&1 || echo "FAILED pool r1"
~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py pool --out $OUT/lidds2021 --part development > $OUT/logs/pool-r2.log 2>&1 || echo "FAILED pool r2"
echo "pooled $(date +%FT%T)"
