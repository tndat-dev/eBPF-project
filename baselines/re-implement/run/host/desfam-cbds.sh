#!/usr/bin/env bash
# DeSFAM arms on CB-DS (amendments 8 and 9): own threshold = p99.5 of benign validation windows, alpha 0.7.
set -u
SRC=/home/tndat/Downloads/eBPF-project
OUT=/home/tndat/Data/compare-gpu/desfam
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
mkdir -p $OUT/logs
for arm in desfam desfam-risk desfam-profile; do
  ~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py run \
    --archives /home/tndat/Data/var/tmp/cb-ds/archives-proc --scenario CB-DS \
    --alarms $SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz \
    --part all --arm $arm --threads 4 --out $OUT/cbds --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz \
    > $OUT/logs/cbds-$arm.log 2>&1 || echo "FAILED $arm"
  echo "done $arm $(date +%FT%T)"
done
