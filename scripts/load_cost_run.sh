#!/usr/bin/env bash
# Cost of Pulse against load (protocol load-cost-v1). On k8s-master (.234) as dat, from the repo checkout:
#   LAB_SSH_PASSWORD=... bash scripts/load_cost_run.sh [config|install|levels|cleanup|all]
# Chi phí của Pulse theo mức tải: dựng CONFIG worker (chép từ lượt 1128, chỉ đổi run_id, output, stream_root, seconds),
# cài unit worker trên 3 node rồi dừng ngay; chạy A/B tắt/bật cả worker ở 8, 16, 24 req/s; gỡ unit khi xong.
set -euo pipefail
: "${LAB_SSH_PASSWORD:?}"
RUN=pulse-cost-load-1204
BASE=/mnt/sentinel-pulse-archive/pulse-live-diurnal-final-1128/CONFIG.json
ROOT=/mnt/sentinel-pulse-archive/$RUN
STREAM_ROOT=/var/lib/sentinel-pulse-live
OUT=/var/tmp/load-cost-1204
UNIT=pulse-matched-worker-$RUN.service
CREDENTIAL=/home/dat/.pulse-recovery-credential-20261005
REPO=$(cd "$(dirname "$0")/.." && pwd)
WORKERS=(10.1.16.237 10.1.16.238 10.1.16.239)
RATES=(8 16 24)
export SSHPASS=$LAB_SSH_PASSWORD
on() { sshpass -e ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/home/dat/.ssh/known_hosts "dat@$1" "$2" <<<"$LAB_SSH_PASSWORD"; }

config() {
  mkdir -p "$ROOT"
  [ -e "$ROOT/CONFIG.json" ] && { echo "CONFIG exists"; return; }
  python3 - "$BASE" "$ROOT" "$RUN" "$STREAM_ROOT" <<'PY'
import json, sys, time
base, root, run, stream = sys.argv[1:]
cfg = json.load(open(base))
cfg.update(run_id=run, seconds=86400, created_at=time.time())
for w in cfg['workers'].values():
    w['output'] = f"{root}/workers/{w['node_name']}"; w['stream_root'] = f'{stream}/{run}'
json.dump(cfg, open(f'{root}/CONFIG.json', 'x'), indent=2)
PY
  echo "wrote $ROOT/CONFIG.json"
}

install() {
  local snap module; snap=$(python3 -c "import json;print(json.load(open('$ROOT/CONFIG.json'))['source'])")
  module=install_services   # the 1128 snapshot predates the renaming (matched_services -> install_services)
  [ -e "$snap/sentinel_pulse/pipeline/install_services.py" ] || module=matched_services
  for host in "${WORKERS[@]}"; do
    on "$host" "sudo -S -p '' install -d -o root -g dat -m 2750 $STREAM_ROOT/$RUN"
    on "$host" "cd /tmp && sudo -S -p '' env PYTHONPATH=$snap /opt/sentinel-pulse/runtime-venv/bin/python \
      -m sentinel_pulse.pipeline.$module --config $ROOT/CONFIG.json --role worker"
  done
  for host in "${WORKERS[@]}"; do   # install starts the unit: stop it until the first pulse block
    on "$host" "sudo -S -p '' sh -c 'systemctl stop $UNIT; systemctl reset-failed $UNIT 2>/dev/null; systemctl is-active $UNIT || true'"
  done
}

levels() {
  for rate in "${RATES[@]}"; do
    [ -e "$OUT/r$rate/blocks.jsonl" ] && grep -q '"finished"' "$OUT/r$rate/blocks.jsonl" && continue
    python3 "$REPO/scripts/app_overhead_ab.py" --credential "$CREDENTIAL" --output "$OUT/r$rate" --rate "$rate" \
      --threads 256 --rounds 8 --worker-unit "$UNIT" --worker-status "$ROOT/workers/{node}/STATUS.json"
    grep -q '"finished"' "$OUT/r$rate/blocks.jsonl" || { echo "level $rate did not finish" >&2; return 1; }
    sleep 60
  done
}

cleanup() {
  for host in "${WORKERS[@]}"; do
    on "$host" "sudo -S -p '' sh -c 'systemctl stop $UNIT 2>/dev/null; systemctl disable $UNIT 2>/dev/null; \
      rm -f /etc/systemd/system/$UNIT /etc/sentinel-pulse/matched-worker-$RUN.json; systemctl daemon-reload; \
      systemctl reset-failed $UNIT 2>/dev/null; rm -rf $STREAM_ROOT/$RUN; true'"
  done
}

case "${1:-all}" in
  config) config ;; install) install ;; levels) levels ;; cleanup) cleanup ;;
  all) config; install; trap cleanup EXIT; levels ;;
esac
