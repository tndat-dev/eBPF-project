#!/usr/bin/env bash
# U-SCAD theo ba bước (amendment 33, 34), phần laptop: một việc GPU tại một thời điểm.
# Usage: compare_a33_host.sh a33|a34. a33 first scores all of CB-DS with the model of unit uscad-a30; then both train the LID-DS networks the lab has prepared.
set -u
A=${1:-a33}; D=/home/tndat/Data/compare-gpu/$A; SRC=/home/tndat/Data/compare-gpu/a33/src; A30=/home/tndat/Data/compare-gpu/a30; PY=/home/tndat/.venvs/compare-gpu/bin/python
LAB=10.1.16.234; R=/mnt/sentinel-pulse-archive/compare-1210/$A
order=$(sed -n 's/^order_'$A'="\(.*\)"$/\1/p' $SRC/scripts/compare_a33_lab.sh)
export PYTHONDONTWRITEBYTECODE=1
mkdir -p $D/fit $D/logs
until_ok() { until "$@"; do echo "retry in 60 s: $1 $(date -Is)"; sleep 60; done; }

if [ $A = a33 ]; then
while systemctl --user is-active -q uscad-a30; do sleep 60; done
M="uscad@batch_score=256,device=cuda,epochs=200,fasttext_dim=100,patience=10,train_all=1"
if [ -e "$A30/models/$M/CB-DS.pkl" ]; then
  echo "start CB-DS $(date -Is)"
  PYTHONPATH=$A30/src-resume $PY -u $A30/src-resume/scripts/analysis/compare_detectors.py run --archives /home/tndat/Data/var/tmp/cb-ds/archives-proc \
    --scenario CB-DS --alarms $A30/src-resume/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz --part all --arm uscad \
    --set device=cuda --set train_all=1 --set fasttext_dim=100 --set batch_score=256 --set epochs=200 --set patience=10 \
    --variant decode=teacher,stride=128 --threads 4 --out $D/cbds --checkpoints $A30/models --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz >> $D/logs/CB-DS.log 2>&1
  echo "end CB-DS rc=$? $(date -Is)"
else echo "FAILED uscad-a30 left no model $(date -Is)"; fi
fi

export PYTHONPATH=$SRC
bad=" "
while :; do
  state=$(ssh -o ConnectTimeout=15 $LAB "cd $R/fit 2>/dev/null; for s in $order; do if [ -e $R/failed/\$s ] || [ -e \$s/net.pt ]; then echo \$s done; elif [ -e \$s/meta.json ]; then echo \$s ready; else echo \$s wait; fi; done") || { sleep 60; continue; }
  s=$(echo "$state" | awk -v bad="$bad" '$2=="ready" && !index(bad, " " $1 " ") {print $1; exit}')
  if [ -z "$s" ]; then
    echo "$state" | awk -v bad="$bad" '$2=="wait" {w=1} END {exit !w}' || break
    sleep 60; continue
  fi
  echo "start train $s $(date -Is)"
  until_ok rsync -az --partial --timeout=120 --include=windows.npy --include=stop.npy --include=meta.json --exclude='*' $LAB:$R/fit/$s/ $D/fit/$s/
  $PY -u $SRC/scripts/analysis/uscad_stages.py train --dir $D/fit/$s --threads 4 >> $D/logs/$s.log 2>&1
  if [ -e $D/fit/$s/net.pt ]; then
    until_ok rsync -a --timeout=120 $D/fit/$s/net.pt $LAB:$R/fit/$s/
    rm -f $D/fit/$s/windows.npy $D/fit/$s/state.pt
    echo "done train $s $(date -Is)"
  else echo "FAILED train $s $(date -Is)"; bad="$bad$s "; ssh $LAB "touch $R/failed/$s"; fi
done
echo "queue empty $(date -Is)"
