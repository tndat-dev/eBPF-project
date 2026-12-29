#!/usr/bin/env bash
# U-SCAD đã sửa hai chỗ lệch (amendment 41): 12 kịch bản LID-DS 2021 development còn lại, trên CPU lab.
# Usage: compare_a41_lab.sh   One scenario at a time per machine, longest first; machines share the queue through claims on NFS.
# A cut fit goes on from its last epoch, a cut scoring from the saved model; each scenario is tried twice.
set -u
W=/var/tmp/compare; SRC=$W/src-a41; N=/mnt/sentinel-pulse-archive/compare-1210; R=$N/a41; ME=$(hostname)
PY=/home/dat/.venvs/compare/bin/python; ALARMS=$SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz
SET="--set fasttext_dim=100 --set unit_vectors=1 --set per_field=1 --set train_windows=21000"
ARM='uscad@fasttext_dim=100,per_field=1,train_windows=21000,unit_vectors=1'
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1 USCAD_WINDOWS_DIR=$W/tmp
mkdir -p $R/logs $R/models $R/claims $W/tmp
for s in CVE-2020-13942 CVE-2017-12635_6 EPS_CWE-434 CVE-2019-5418 Juice-Shop CVE-2020-9484 CVE-2018-3760 ZipSlip CWE-89-SQL-injection CVE-2020-23839 CVE-2012-2122 Bruteforce_CWE-307; do
  shard="$R/lidds2021/development/$ARM/$s.json"
  [ -e "$shard" ] && continue
  mkdir $R/claims/$s 2>/dev/null && echo $ME > $R/claims/$s/host
  [ "$(cat $R/claims/$s/host 2>/dev/null)" = $ME ] || continue
  export USCAD_RESUME=$R/models/$s.state.pt
  for try in 1 2; do
    echo "start $s try $try $(date -Is)"
    /usr/bin/time -v $PY -u $SRC/scripts/analysis/compare_detectors.py run --scenario $s --archives $N/lid-ds-2021 --alarms $ALARMS --part development \
      --out $R/lidds2021 --arm uscad $SET --checkpoints $R/models --threads 14 >> $R/logs/$s.log 2>&1
    [ -e "$shard" ] && break
  done
  if [ -e "$shard" ]; then rm -f $USCAD_RESUME; echo "done $s $(date -Is)"; else echo "FAILED $s $(date -Is)"; fi
done
echo "queue empty $(date -Is)"
