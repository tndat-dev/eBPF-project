#!/usr/bin/env bash
# Chạy một kế hoạch job của baseline-comparison-v1 trên worker: lấy archive cần dùng từ NFS về đĩa local, rồi compare_run.sh.
# Run on a worker as dat inside a memory-capped unit (only while the AIMS application tier is off and no live run is active):
#   systemd-run --unit=compare-work --uid=dat -p MemoryMax=7G -p OOMPolicy=continue env PLAN=plan.txt bash compare_worker.sh
# [SRC=/var/tmp/compare/src NFS=/mnt/sentinel-pulse-archive/compare-1210 OUT=$NFS/v2 THREADS=6 PART=development]
set -uo pipefail
export SRC=${SRC:-/var/tmp/compare/src}
NFS=${NFS:-/mnt/sentinel-pulse-archive/compare-1210}
export OUT=${OUT:-$NFS/v2} PY=/home/dat/.venvs/compare/bin/python JOBS=${JOBS:-1} THREADS=${THREADS:-6} PART=${PART:-development}
mkdir -p /var/tmp/lid-ds-2021 /var/tmp/cb-ds/archives
for scn in $(awk '$1=="lidds2021"{print $2}' "$PLAN" | sort -u); do
  [ -f /var/tmp/lid-ds-2021/$scn.zip ] || rsync -a "$NFS/lid-ds-2021/$scn.zip" /var/tmp/lid-ds-2021/
done
grep -q '^cbds' "$PLAN" && { [ -f /var/tmp/cb-ds/archives/CB-DS.zip ] || rsync -a "$NFS/cb-ds/" /var/tmp/cb-ds/archives/; }
exec bash "$SRC/scripts/compare_run.sh"
