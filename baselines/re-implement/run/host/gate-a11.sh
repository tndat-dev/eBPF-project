#!/usr/bin/env bash
# Amendment 11: wait for the ft50 gate process (amendment 8 configuration 4) to finish, stop the old gate loop before its
# ft100 run gets anywhere, then fit fasttext_dim 100 and score decode teacher at stride 128 and 32 only.
set -u
SRC=/home/tndat/Downloads/eBPF-project
OUT=/home/tndat/Data/compare-gpu/v3
OLD=18401
while kill -0 $OLD 2>/dev/null; do sleep 10; done
echo "ft50 process $OLD ended $(date +%FT%T)"
systemctl --user stop uscad-gate.service
echo "old gate stopped $(date +%FT%T)"
ls "$OUT/cbds/all/" 
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py run \
  --archives /home/tndat/Data/var/tmp/cb-ds/archives-proc --scenario CB-DS \
  --alarms $SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz \
  --part all --arm uscad --set device=cuda --set train_all=1 --set fasttext_dim=100 --set batch_score=256 \
  --variant decode=teacher,stride=128 --variant decode=teacher,stride=32 \
  --threads 8 --out $OUT/cbds --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz \
  > $OUT/logs/gate-ft100-a11.log 2>&1 || echo "FAILED ft100"
echo "done ft100 teacher $(date +%FT%T)"
