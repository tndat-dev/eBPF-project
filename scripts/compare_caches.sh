#!/usr/bin/env bash
# Cache token 6-gram cho t3 (Pulse) của protocol baseline-comparison-v1, cho mọi archive LID-DS 2021 đã tải; bỏ qua cache đã có.
# Run on .234 as dat inside a memory-capped unit:
#   systemd-run --unit=compare-caches --uid=dat -p MemoryMax=12G -p OOMPolicy=continue env PART=development bash scripts/compare_caches.sh
# [SRC=/home/dat/eBPF-project ARCHIVES=/var/tmp/lid-ds-2021 OUT=/var/tmp/compare/caches JOBS=4 PART=development|official]
set -uo pipefail
SRC=${SRC:-/home/dat/eBPF-project}
ARCHIVES=${ARCHIVES:-/var/tmp/lid-ds-2021}
PART=${PART:-development}
OUT=${OUT:-/var/tmp/compare/caches}/$PART
JOBS=${JOBS:-4}
PY=${PY:-/home/dat/.venvs/compare/bin/python}
ALARMS=$SRC/validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz
export SRC ARCHIVES PART OUT PY ALARMS PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
mkdir -p "$OUT"
one() {
  [ -f "$OUT/$1.json" ] && return 0
  "$PY" -u "$SRC/scripts/analysis/lidds_token_cache.py" --archives "$ARCHIVES" --scenario "$1" --alarms "$ALARMS" --part "$PART" \
    --output "$OUT/$1.npz" > "$OUT/$1.log" 2>&1 || echo "FAILED $1"
  echo "cached $1 $(date -u +%FT%T)"
}
export -f one
ls -S -r "$ARCHIVES"/*.zip | xargs -n1 basename | sed 's/\.zip$//' | xargs -P "$JOBS" -I{} bash -c 'one {}'
echo "caches done $(date -u +%FT%T)"
