#!/usr/bin/env bash
# U-SCAD trên LID-DS theo ba bước (amendment 33 học lâu, amendment 34 học 20 vòng), phần lab: dựng cửa sổ, rồi đặt luật và chấm khi GPU học xong.
# Usage: compare_a33_lab.sh a33|a34 (a34 = 20 epochs, patience 3; its three finished scenarios are not run again). Lab side: one job per machine. Scoring goes first; otherwise prepare the next scenario, at most four waiting for the GPU.
# compare_a33_lab.sh a34 cpu (amendment 35): no laptop; each machine takes one scenario from preparation to scores, longest first,
# after its own unit compare-a26 has ended.
set -u
A=${1:-a33}; MODE=${2:-gpu}
W=/var/tmp/compare; SRC=$W/src-a33; N=/mnt/sentinel-pulse-archive/compare-1210; R=$N/$A; ME=$(hostname)
PY=/home/dat/.venvs/compare/bin/python; AN=$SRC/scripts/analysis
ALARMS=$SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz
SET="--set fasttext_dim=100 --set train_windows=21000"; ARM='uscad@fasttext_dim=100,train_windows=21000'
[ $A = a33 ] && { SET="$SET --set epochs=200 --set patience=10"; ARM='uscad@epochs=200,fasttext_dim=100,patience=10,train_windows=21000'; }
order_a33="CVE-2017-7529 CVE-2014-0160 CVE-2012-2122 Bruteforce_CWE-307 CVE-2020-23839 CWE-89-SQL-injection PHP_CWE-434 CVE-2018-3760 CVE-2020-9484 CVE-2019-5418 Juice-Shop ZipSlip EPS_CWE-434 CVE-2017-12635_6 CVE-2020-13942"
order_a34="CVE-2012-2122 Bruteforce_CWE-307 CVE-2020-23839 CWE-89-SQL-injection PHP_CWE-434 CVE-2018-3760 CVE-2020-9484 CVE-2019-5418 ZipSlip EPS_CWE-434 CVE-2017-12635_6 CVE-2020-13942"
o=order_$A; order=${!o}
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
mkdir -p $R/logs $R/fit $R/claims $R/failed $W/$A-models

mine() { mkdir $R/claims/$1 2>/dev/null && echo $ME > $R/claims/$1/host; [ "$(cat $R/claims/$1/host 2>/dev/null)" = $ME ]; }
shard() { echo "$R/lidds2021/development/$ARM/$1.json"; }
failed() { echo "FAILED $1 $2 $(date -Is)"; touch $R/failed/$2; }

score() {   # scenario: trained weights are on NFS
  echo "start score $1 $(date -Is)"
  { $PY -u $AN/uscad_stages.py finish --scenario $1 --dir $R/fit/$1 --checkpoints $W/$A-models --threads 12 $SET &&
    /usr/bin/time -v $PY -u $AN/compare_detectors.py run --archives $N/lid-ds-2021 --scenario $1 --alarms $ALARMS --part development \
      --arm uscad $SET --out $R/lidds2021 --checkpoints $W/$A-models --threads 12; } >> $R/logs/$1.log 2>&1
  if [ -e "$(shard $1)" ]; then rm -f $R/fit/$1/windows.npy; echo "done score $1 $(date -Is)"; else failed score $1; fi
}
prepare() {
  echo "start prep $1 $(date -Is)"
  /usr/bin/time -v $PY -u $AN/uscad_stages.py prep --archives $N/lid-ds-2021 --scenario $1 --dir $R/fit/$1 --threads 12 $SET >> $R/logs/$1.log 2>&1
  [ -e $R/fit/$1/meta.json ] && echo "done prep $1 $(date -Is)" || failed prep $1
}
if [ $MODE = cpu ]; then
  while systemctl is-active -q compare-a26; do sleep 60; done
  for s in CVE-2020-13942 CVE-2017-12635_6 CVE-2019-5418 EPS_CWE-434 CVE-2020-9484 CVE-2018-3760 PHP_CWE-434 ZipSlip CWE-89-SQL-injection CVE-2020-23839 Bruteforce_CWE-307; do
    [ -e "$(shard $s)" ] || [ -e $R/failed/$s ] && continue
    mine cpu-$s || continue
    [ -e $R/fit/$s/meta.json ] || prepare $s
    [ -e $R/fit/$s/meta.json ] || continue
    if [ ! -e $R/fit/$s/net.pt ]; then
      echo "start train $s $(date -Is)"
      $PY -u $AN/uscad_stages.py train --dir $R/fit/$s --device cpu --threads 12 >> $R/logs/$s.log 2>&1       # goes on from state.pt after a cut
      [ -e $R/fit/$s/net.pt ] || { failed train $s; continue; }
      rm -f $R/fit/$s/state.pt; echo "done train $s $(date -Is)"
    fi
    score $s
  done
  echo "queue empty $(date -Is)"; exit
fi
while :; do
  left=0 did=0
  for s in $order; do
    [ -e "$(shard $s)" ] || [ -e $R/failed/$s ] && continue
    left=1
    [ -e $R/fit/$s/net.pt ] && mine score-$s && { score $s; did=1; break; }
  done
  [ $left = 0 ] && break
  [ $did = 1 ] && continue
  waiting=0; for s in $order; do [ -e $R/fit/$s/meta.json ] && [ ! -e $R/fit/$s/net.pt ] && [ ! -e $R/failed/$s ] && waiting=$((waiting + 1)); done
  if [ $waiting -lt 4 ]; then
    for s in $order; do
      [ -e $R/fit/$s/meta.json ] || [ -e $R/failed/$s ] && continue
      mine prep-$s && { prepare $s; did=1; break; }
    done
  fi
  [ $did = 1 ] || sleep 60
done
echo "queue empty $(date -Is)"
