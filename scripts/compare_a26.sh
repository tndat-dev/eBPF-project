#!/usr/bin/env bash
# Hàng đợi LID-DS 2021 development của DeSFAM (amendment 26) và U-SCAD (amendment 27): mỗi máy một job tại một thời điểm.
# Queue of amendments 26 (DeSFAM) and 27 (U-SCAD), one job per machine. $1 = the method this machine starts with; when its
# queue is empty the machine helps with the other one (desfam-only: it stops, amendment 32). mkdir on NFS claims a scenario; fitted models are kept on local disk.
set -u
W=/var/tmp/compare; SRC=$W/src-a26; N=/mnt/sentinel-pulse-archive/compare-1210; OUT=$N/a26
PY=/home/dat/.venvs/compare/bin/python
ALARMS=$SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz
USCAD='uscad@fasttext_dim=100,train_windows=21000'
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
mkdir -p $OUT/logs
desfam_order="CVE-2017-7529 CVE-2017-12635_6 Juice-Shop CVE-2019-5418 EPS_CWE-434 CVE-2020-9484 CVE-2018-3760 ZipSlip PHP_CWE-434 CWE-89-SQL-injection CVE-2020-23839 CVE-2012-2122 Bruteforce_CWE-307 CVE-2014-0160 CVE-2020-13942"
uscad_order="CVE-2014-0160 $(echo $desfam_order | sed 's/CVE-2014-0160 //')"

one() {   # method scenario
  local m=$1 s=$2 shard claim=$OUT/claims/$1/$2 log=$OUT/logs/$1-$2.log p
  mkdir -p $OUT/claims/$m
  mkdir $claim 2>/dev/null || [ "$(cat $claim/host 2>/dev/null)" = "$(hostname)" ] || return 0
  hostname > $claim/host
  [ $m = desfam ] && shard=$OUT/lidds2021/development/desfam-a26/$s.json || shard="$OUT/lidds2021/development/$USCAD/$s.json"
  for p in 3 2 1; do
    [ -e "$shard" ] && break
    echo "start $m $s try $p $(date -Is)"
    if [ $m = desfam ]; then
      /usr/bin/time -v $PY -u $SRC/scripts/analysis/desfam_lidds_a26.py run --archives $N/lid-ds-2021 --scenario $s --alarms $ALARMS \
        --out $OUT/lidds2021 --checkpoints $W/a26-models --threads 5 --workers 6 --parallel $p >> $log 2>&1
    else
      [ $p = 1 ] && break
      /usr/bin/time -v $PY -u $SRC/scripts/analysis/compare_detectors.py run --archives $N/lid-ds-2021 --scenario $s --alarms $ALARMS \
        --part development --arm uscad --set fasttext_dim=100 --set train_windows=21000 --out $OUT/lidds2021 \
        --checkpoints $W/a26-models --threads 12 >> $log 2>&1
    fi
  done
  [ -e "$shard" ] && echo "done $m $s $(date -Is)" || echo "FAILED $m $s $(date -Is)"
}
case $1 in desfam-only) order="desfam";; desfam) order="desfam uscad";; uscad) order="uscad desfam";; *) exit 2;; esac
for m in $order; do
  o=${m}_order
  for s in ${!o}; do one $m $s; done
done
echo "queue empty $(date -Is)"
