#!/usr/bin/env bash
# Amendment 12 (ii): after amendment 11's ft100 teacher run, re-run the ft50 fit (train_all, as amendment 8) and score
# decode teacher at stride 128 and 32 with saved window scores, in a separate directory.
set -u
SRC=/home/tndat/Downloads/eBPF-project
OUT=/home/tndat/Data/compare-gpu/a12
mkdir -p $OUT/logs
while systemctl --user is-active --quiet uscad-gate-a11.service; do sleep 30; done
echo "a11 ended $(date +%FT%T)"
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py run \
  --archives /home/tndat/Data/var/tmp/cb-ds/archives-proc --scenario CB-DS \
  --alarms $SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz \
  --part all --arm uscad --set device=cuda --set train_all=1 --set fasttext_dim=50 --set batch_score=256 \
  --variant decode=teacher,stride=128 --variant decode=teacher,stride=32 \
  --threads 8 --out $OUT/cbds --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz \
  > $OUT/logs/ft50-teacher.log 2>&1 || echo "FAILED ft50 rerun"
echo "done ft50 rerun $(date +%FT%T)"
