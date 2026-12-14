#!/usr/bin/env bash
# Amendment 13: screening run. Wait for amendment 8 configuration 4 (pid 18401), stop the old gate loop, then fit
# ft100 and ft50 (train_all) and score decode teacher at stride 128 and 32 on the screening subset; pool with --cv.
set -u
SRC=/home/tndat/Downloads/eBPF-project
OUT=/home/tndat/Data/compare-gpu/a13
mkdir -p $OUT/logs
while kill -0 18401 2>/dev/null; do sleep 10; done
echo "configuration 4 ended $(date +%FT%T)"
systemctl --user stop uscad-gate.service
echo "old gate stopped $(date +%FT%T)"
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
PY=~/.venvs/compare-gpu/bin/python
for ft in 100 50; do
  $PY -u $SRC/scripts/analysis/compare_detectors.py run \
    --archives /home/tndat/Data/var/tmp/cb-ds/archives-proc --scenario CB-DS \
    --alarms $SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz \
    --part all --arm uscad --set device=cuda --set train_all=1 --set fasttext_dim=$ft --set batch_score=256 \
    --variant decode=teacher,stride=128 --variant decode=teacher,stride=32 \
    --subset CVE-2016-9962,CVE-2019-5736 --normal-sample 300 \
    --threads 8 --out $OUT/cbds --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz \
    > $OUT/logs/ft$ft-teacher.log 2>&1 || echo "FAILED ft$ft"
  echo "done ft$ft $(date +%FT%T)"
  $PY -u $SRC/scripts/analysis/compare_detectors.py pool --part all --out $OUT/cbds --cv --threads 6 \
    --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz > $OUT/logs/pool.log 2>&1 || echo "FAILED pool"
  echo "pooled $(date +%FT%T)"
done
