#!/usr/bin/env bash
# Chạy các job của protocol baseline-comparison-v1 theo một file kế hoạch; job đã có shard thì bỏ qua.
# Plan file: one job per line, "<dataset> <scenario> <arm> [key=value ...]"; dataset = lidds2021 | cbds;
# arm = t3 | uscad | uscad-onehot | uscad-nofilter | fedmon | fedmon-central | fedmon-local.
# Run on .234 as dat inside a memory-capped unit (never during a live run):
#   systemd-run --unit=compare-dev --uid=dat -p MemoryMax=24G -p OOMPolicy=continue env PLAN=plan.txt PART=development bash scripts/compare_run.sh
# [SRC=/home/dat/eBPF-project OUT=/var/tmp/compare/out JOBS=3 THREADS=4 CHOICES=development-summary.json
#  CBDS_ARCHIVES=/var/tmp/cb-ds/archives LABELS=cbds-attack-events.npz (amendment 6: CB-DS archive dir, attack-process labels)]
set -uo pipefail
SRC=${SRC:-/home/dat/eBPF-project}
PLAN=${PLAN:?plan file}
PART=${PART:-development}
OUT=${OUT:-/var/tmp/compare/out}
JOBS=${JOBS:-3}
THREADS=${THREADS:-4}
PY=${PY:-/home/dat/.venvs/compare/bin/python}
EV=$SRC/validation-evidence/results-20261101/lidds-v4
export SRC PART OUT THREADS PY EV CHOICES=${CHOICES:-} PYTHONPATH=$SRC PYTHONDONTWRITEBYTECODE=1
export CBDS_ARCHIVES=${CBDS_ARCHIVES:-/var/tmp/cb-ds/archives} LABELS=${LABELS:-}
job() {
  local ds=$1 scn=$2 arm=$3; shift 3
  local archives alarms caches part=$PART sets=()
  case $ds in
    lidds2021) archives=/var/tmp/lid-ds-2021; alarms=$EV/lidds-evaluation-v2-alarms.json.gz; caches=/var/tmp/compare/caches/$PART ;;
    cbds) archives=$CBDS_ARCHIVES; alarms=$EV/lidds-evaluation-v2-cbds-alarms.json.gz; caches=/var/tmp/compare/caches/cbds; part=all ;;
  esac
  for kv in "$@"; do sets+=(--set "$kv"); done
  local choice=(); [ -n "$CHOICES" ] && choice=(--choices "$CHOICES")
  [ "$ds" = cbds ] && [ -n "$LABELS" ] && choice+=(--labels "$LABELS")
  local log=$OUT/$ds/logs/$part-$scn-$arm${1:+@$(IFS=,; echo "$*")}.log
  mkdir -p "$(dirname "$log")"
  if [ "$arm" = t3 ]; then
    "$PY" -u "$SRC/scripts/analysis/compare_detectors.py" t3 --caches "$caches" --scenario "$scn" --alarms "$alarms" --part "$part" \
      --out "$OUT/$ds" "${choice[@]}" > "$log" 2>&1 || echo "FAILED $ds $scn $arm $*"
  else
    "$PY" -u "$SRC/scripts/analysis/compare_detectors.py" run --archives "$archives" --scenario "$scn" --alarms "$alarms" --part "$part" \
      --arm "$arm" "${sets[@]}" --threads "$THREADS" --out "$OUT/$ds" "${choice[@]}" > "$log" 2>&1 || echo "FAILED $ds $scn $arm $*"
  fi
  echo "done $ds $scn $arm $* $(date -u +%FT%T)"
}
export -f job
grep -v '^\s*#' "$PLAN" | grep -v '^\s*$' | xargs -P "$JOBS" -L 1 bash -c 'job "$@"' _
echo "plan done $(date -u +%FT%T)"
