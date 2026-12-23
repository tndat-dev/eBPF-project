#!/usr/bin/env bash
# U-SCAD của amendment 27 trên GPU của laptop (amendment 29): kịch bản nhẹ trước, nhận việc qua cùng hàng đợi với lab.
# Amendment 27's U-SCAD on the host GPU (amendment 29). First CVE-2014-0160 as a check against the lab's CPU result (not
# published), then light scenarios, each claimed in the lab's queue just before it starts and copied there when done.
set -u
D=/home/tndat/Data/compare-gpu/a29; SRC=$D/src; ARCH=/home/tndat/Data/mnt/sentinel-pulse-archive/compare-1210/lid-ds-2021
LAB=10.1.16.234; N=/mnt/sentinel-pulse-archive/compare-1210; R=$N/a26
FIT='uscad@device=cuda,fasttext_dim=100,train_windows=21000'; ARM='uscad@fasttext_dim=100,train_windows=21000'
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1 USCAD_WINDOWS_DIR=$D/tmp
mkdir -p $D/tmp $D/logs $ARCH
until_ok() { until "$@"; do echo "retry in 60 s: $1 $(date -Is)"; sleep 60; done; }
fetch() { until_ok rsync -a --partial --timeout=60 $LAB:$N/lid-ds-2021/$1.zip $ARCH/; }
claim() {   # 0 = ours, 1 = taken by a lab machine
  local a; until a=$(ssh -o ConnectTimeout=15 $LAB "mkdir -p $R/claims/uscad; mkdir $R/claims/uscad/$1 2>/dev/null && echo laptop > $R/claims/uscad/$1/host; cat $R/claims/uscad/$1/host"); do sleep 60; done
  [ "$a" = laptop ]
}
for s in CVE-2014-0160 CVE-2012-2122 Bruteforce_CWE-307 CVE-2020-23839 CWE-89-SQL-injection PHP_CWE-434 CVE-2018-3760 ZipSlip; do
  out=$D/lidds2021/development/$FIT/$s
  [ $s = CVE-2014-0160 ] || claim $s || { echo "taken $s"; continue; }
  fetch $s
  echo "start $s $(date -Is)"
  [ -e "$out.json" ] || /home/tndat/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py run --archives $ARCH --scenario $s \
    --alarms $SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz --part development --arm uscad \
    --set device=cuda --set fasttext_dim=100 --set train_windows=21000 --out $D/lidds2021 --checkpoints $D/models --threads 8 >> $D/logs/$s.log 2>&1
  [ -e "$out.json" ] || { echo "FAILED $s $(date -Is)"; [ $s = CVE-2014-0160 ] || ssh $LAB "rm $R/claims/uscad/$s/host && rmdir $R/claims/uscad/$s"; continue; }
  if [ $s != CVE-2014-0160 ]; then
    until_ok rsync -a "$out.scores.npz" "$LAB:$R/lidds2021/development/$ARM/"
    until_ok rsync -a "$out.json" "$LAB:$R/lidds2021/development/$ARM/"
  fi
  echo "done $s $(date -Is)"
done
echo "queue empty $(date -Is)"
