#!/usr/bin/env bash
# U-SCAD version 3 reproduction gate on CB-DS (amendment 8): two fits, four scoring variants each.
set -u
SRC=/home/tndat/Downloads/eBPF-project
OUT=/home/tndat/Data/compare-gpu/v3
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
for ft in 50 100; do
  ~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py run \
    --archives /home/tndat/Data/var/tmp/cb-ds/archives-proc --scenario CB-DS \
    --alarms $SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz \
    --part all --arm uscad --set device=cuda --set train_all=1 --set fasttext_dim=$ft --set batch_score=256 \
    --variant decode=teacher,stride=128 --variant decode=free,stride=128 \
    --variant decode=teacher,stride=32 --variant decode=free,stride=32 \
    --threads 8 --out $OUT/cbds --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz \
    > $OUT/logs/gate-ft$ft.log 2>&1 || echo "FAILED ft$ft"
  echo "done ft$ft $(date +%FT%T)"
done
