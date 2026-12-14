#!/usr/bin/env bash
# Amendment 13: ft100 screening reading U1 (recording) within 0.991 +- 0.03 (POT 0.985 / 1.000, SPOT 1.000 / 0.990),
# so ft100 runs in full: all 9 CB-DS scenarios and every normal recording; same settings as the screening run
set -u
SRC=/home/tndat/Downloads/eBPF-project
OUT=/home/tndat/Data/compare-gpu/a13
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py run \
  --archives /home/tndat/Data/var/tmp/cb-ds/archives-proc --scenario CB-DS \
  --alarms $SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz \
  --part all --arm uscad --set device=cuda --set train_all=1 --set fasttext_dim=100 --set batch_score=256 \
  --variant decode=teacher,stride=128 --variant decode=teacher,stride=32 \
  --threads 8 --out $OUT/cbds-full100 --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz \
  > $OUT/logs/full100.log 2>&1 || echo "FAILED full100"
echo "done full100 $(date +%FT%T)"
