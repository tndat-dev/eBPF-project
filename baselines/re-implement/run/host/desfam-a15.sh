#!/usr/bin/env bash
# amendment 15: DeSFAM on DongTing with feedback + lengths 5/10/15; after the U-SCAD ft100 pool (one heavy job per machine)
set -u
while systemctl --user is-active -q uscad-a13-pool-full100; do sleep 60; done
OUT=/home/tndat/Data/compare-gpu/desfam
/usr/bin/time -v ~/.venvs/compare-gpu/bin/python -I -u /home/tndat/Downloads/eBPF-project/scripts/analysis/desfam_dongting_a15.py \
  --data /home/tndat/Data/dongting --out $OUT/dongting-a15 --device cpu --threads 4 > $OUT/logs/dongting-a15.log 2>&1 || echo "FAILED a15"
echo "done a15 $(date +%FT%T)"
