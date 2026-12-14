#!/usr/bin/env bash
# Amendment 17 full run: DeSFAM a15_full on LID-DS 2021 development, beside the U-SCAD version 2 job
set -u
SRC=/var/tmp/compare/src-a17
ARC=/mnt/sentinel-pulse-archive/compare-1210/lid-ds-2021
OUT=/mnt/sentinel-pulse-archive/compare-1210/a17
ALARMS=$SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
mkdir -p $OUT/logs
for s in CVE-2014-0160 CVE-2020-23839 PHP_CWE-434 CVE-2020-9484 Juice-Shop ZipSlip CVE-2020-13942; do
  /usr/bin/time -v /home/dat/.venvs/compare/bin/python -u $SRC/scripts/analysis/desfam_lidds_a17.py run \
    --archives $ARC --scenario $s --alarms $ALARMS --out $OUT/lidds2021 --threads 4 > $OUT/logs/$s.log 2>&1 || echo "FAILED $s"
  echo "done $s $(date -u +%FT%T)"
done
