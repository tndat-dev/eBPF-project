#!/usr/bin/env bash
# after uscad-a13-full100: pool with --cv (amendment 12 readings); SPOT refits dominate, so 14 processes
set -u
while systemctl --user is-active -q uscad-a13-full100; do sleep 60; done
SRC=/home/tndat/Downloads/eBPF-project
OUT=/home/tndat/Data/compare-gpu/a13
export PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
~/.venvs/compare-gpu/bin/python -u $SRC/scripts/analysis/compare_detectors.py pool --part all --out $OUT/cbds-full100 --cv --threads 14 \
  --labels /home/tndat/Data/var/tmp/compare/a6/cbds-attack-events.npz > $OUT/logs/pool-full100.log 2>&1 || echo "FAILED pool"
echo "pooled full100 $(date +%FT%T)"
