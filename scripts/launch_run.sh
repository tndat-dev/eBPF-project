#!/usr/bin/env bash
# Launch a live run from k8s-master (.234) as user dat. Every pinned value comes from the environment:
#
#   LAB_SSH_PASSWORD=... RUN=pulse-live-... SNAP=/mnt/.../source TOKEN_BUILD=/home/dat/pulse-tokens-<build> \
#   [TOKEN_MODELS=.../MODELS.json [TOKEN_SESSION=.../SESSION-S1a-A6.json]]   (none: a normal capture to learn from)
#   [FIXTURE=testbed/attack/runtime_attack_with_benign_control.c] [SECONDS_TOTAL=86400] [ATTACK_RATES=6,12,24]
#   [ADMIN_COMMANDS=v6] [RANDOM_ORDER=1] [LOTL_ATTACK=1] [DILUTION_PADS=300 [DILUTION_RATE=12]] [ON_OFF=10 [ON_OFF_RATE=12]]
#   [EVENTGEN=/mnt/.../event-generator] [TRAFFIC_PROFILE=diurnal|sale] [ATTACKER_KUBECONFIG=path] [REHEARSAL=1]
#   [MAX_TRIALS=45] [SELECTION_SECONDS=5400] (short check run)
#   [K8S_EVENTS=1] [BASELINE_SEED=/mnt/.../rca-baseline-seed.json] [STREAM_ROOT=/var/lib/sentinel-pulse-live]
#   bash launch_run.sh [plan|workers|rca|bridge|master|traffic|all]
#
# =================================================================================================================
# launch_run.sh — KHỞI CHẠY MỘT LƯỢT LIVE (chạy trên .234, user dat, từ thư mục snapshot $SNAP). Các bước:
#   plan    : dựng CONFIG.json (pipeline/plan_run.py), biên dịch fixture tấn công.
#   workers : trên từng worker, tạo thư mục decision local rồi cài + bật unit worker (pipeline/install_services.py).
#   rca     : chờ 3 worker chạy, chép snapshot cho RCA, ghi config RCA, cài unit rca-<run> (rca/service.py).
#   bridge  : dựng alert bridge (scripts/alert_bridge.sh → ops/alert_bridge.py) đẩy cảnh báo tới Alertmanager.
#   master  : cài unit traffic (lịch tải) và campaign (attack/campaign.py).
#   traffic : chỉ bộ sinh tải — dùng cho lượt thu normal (không campaign).
#   all     : plan → workers → rca → bridge → master.
# =================================================================================================================
set -euo pipefail
: "${LAB_SSH_PASSWORD:?}" "${RUN:?}" "${SNAP:?}" "${TOKEN_BUILD:?}"
FIXTURE=${FIXTURE:-testbed/attack/runtime_attack_with_benign_control.c}
SECONDS_TOTAL=${SECONDS_TOTAL:-86400}
STREAM_ROOT=${STREAM_ROOT:-/var/lib/sentinel-pulse-live}
BRIDGE_OUT=/var/lib/sentinel-pulse-alert-bridge/$RUN
ROOT=/mnt/sentinel-pulse-archive/$RUN
CREDENTIAL=/home/dat/.pulse-recovery-credential-20261005
RCA_NAME=rca-$RUN
WORKERS=(10.1.16.237 10.1.16.238 10.1.16.239)
export SSHPASS=$LAB_SSH_PASSWORD

as_root() { printf '%s\n' "$LAB_SSH_PASSWORD" | sudo -S -p '' "$@"; }

# Bước plan: ghép cờ dòng lệnh từ biến môi trường rồi gọi plan_run (mọi giá trị ghim nằm trong CONFIG.json).
plan() {
  cd /tmp
  flags=(--token-build "$TOKEN_BUILD" --stream-root "$STREAM_ROOT")
  [ -n "${TOKEN_MODELS:-}" ] && flags+=(--token-models "$TOKEN_MODELS")
  [ -n "${TOKEN_SESSION:-}" ] && flags+=(--token-session "$TOKEN_SESSION")
  [ -n "${ATTACK_RATES:-}" ] && flags+=(--attack-rates "$ATTACK_RATES")
  [ -n "${ADMIN_COMMANDS:-}" ] && flags+=(--admin-commands "$ADMIN_COMMANDS")
  [ "${RANDOM_ORDER:-0}" = 1 ] && flags+=(--random-trial-order)
  [ "${LOTL_ATTACK:-0}" = 1 ] && flags+=(--lotl-attack)
  [ -n "${DILUTION_PADS:-}" ] && flags+=(--dilution-pads "$DILUTION_PADS" --dilution-rate "${DILUTION_RATE:-12}")
  [ -n "${ON_OFF:-}" ] && flags+=(--on-off "$ON_OFF" --on-off-rate "${ON_OFF_RATE:-12}")
  [ -n "${EVENTGEN:-}" ] && flags+=(--eventgen "$EVENTGEN")
  [ "${REHEARSAL:-0}" = 1 ] && flags+=(--rehearsal)
  [ -n "${MAX_TRIALS:-}" ] && flags+=(--max-trials "$MAX_TRIALS")
  [ -n "${SELECTION_SECONDS:-}" ] && flags+=(--selection-seconds "$SELECTION_SECONDS")
  [ -n "${TRAFFIC_PROFILE:-}" ] && flags+=(--traffic-profile "$TRAFFIC_PROFILE")
  [ -n "${ATTACKER_KUBECONFIG:-}" ] && flags+=(--attacker-kubeconfig "$ATTACKER_KUBECONFIG")
  PYTHONPATH=$SNAP /home/dat/ml-venv/bin/python -m sentinel_pulse.pipeline.plan_run \
    --source "$SNAP" --root "$ROOT" --run-id "$RUN" --fixture "$FIXTURE" --seconds "$SECONDS_TOTAL" "${flags[@]}"
}

# Bước workers: với mỗi worker, tạo $STREAM_ROOT/$RUN (decision local) và cài unit worker qua ssh + sudo.
workers() {
  for host in "${WORKERS[@]}"; do
    # local decision copy: root writes (UMask 0027), group dat reads (bridge and RCA followers run as dat)
    sshpass -e ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/home/dat/.ssh/known_hosts \
      "dat@$host" "sudo -S -p '' install -d -o root -g dat -m 2750 $STREAM_ROOT/$RUN" <<<"$LAB_SSH_PASSWORD"
    sshpass -e ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/home/dat/.ssh/known_hosts "dat@$host" \
      "cd /tmp && sudo -S -p '' env PYTHONPATH=$SNAP /opt/sentinel-pulse/runtime-venv/bin/python \
       -m sentinel_pulse.pipeline.install_services --config $ROOT/CONFIG.json --role worker" <<<"$LAB_SSH_PASSWORD"
  done
}

# Chờ tối đa 5 phút cho cả 3 worker báo current_segment (đã chạy loader).
wait_for_workers() {
  for _ in $(seq 60); do
    ready=0
    for node in k8s-worker1.local k8s-worker4.local k8s-worker3.local; do
      python3 -c "import json,sys;sys.exit(0 if json.load(open('$ROOT/workers/$node/STATUS.json')).get('current_segment') else 1)" \
        2>/dev/null && ready=$((ready+1))
    done
    [ "$ready" = 3 ] && return 0
    sleep 5
  done
  echo 'workers did not report a current segment' >&2; return 1
}

# Bước rca: config RCA (đọc decision trên worker qua ssh, mở case cho mỗi alert bridge giao — triggers.jsonl, recheck 2 s).
rca() {
  wait_for_workers
  as_root mkdir -p "/opt/sentinel-pulse-rca/$RCA_NAME"
  as_root test -d "/opt/sentinel-pulse-rca/$RCA_NAME/source/.git" ||
    as_root cp -r "$SNAP" "/opt/sentinel-pulse-rca/$RCA_NAME/source"
  RUN=$RUN BRIDGE_OUT=$BRIDGE_OUT python3 - "$ROOT/CONFIG.json" >"/tmp/$RCA_NAME.json" <<'PY'
import json, os, sys
run = json.load(open(sys.argv[1]))
print(json.dumps(dict(
    output='/var/lib/sentinel-pulse-rca/rca-' + os.environ['RUN'],
    registration_reason='live run ' + os.environ['RUN'] + ': runtime + fork + flow policies, follow-up cases on '
                        'novel execs (15-min exec log), 20000-case retention, binary baseline frozen before attacks',
    kubeconfig='/home/dat/.kube/config',
    model_sha256=(run['tokens'].get('models_document') or {}).get('sha256'),
    session_sha256=(run['tokens'].get('session_document') or {}).get('sha256'),
    runtime_events=True, connect_policy='sentinel-rca-runtime-v1',
    runtime_policies=['sentinel-rca-runtime-v1', 'sentinel-rca-fork-v1', 'sentinel-rca-flow-v1'],
    workers=[dict(node_name=w['node_name'], output=w['stream_root'], host=host) for host, w in run['workers'].items()],
    # read decisions on each worker over SSH: NFS write-back made them visible ~5 s late on .234
    decision_stream=dict(user='dat', credential='/home/dat/.pulse-recovery-credential-20261005', rotate_seconds=3600),
    before_seconds=30, after_seconds=0, case_ready_grace_seconds=2, ring_seconds=60,
    max_ring_events=400000, max_cases=20000, case_cooldown_seconds=300, stream_rotate_seconds=900,
    follow_up_on_new_exec=True, follow_up_min_seconds=10, follow_up_max_per_cooldown=5,
    follow_up_novelty_seconds=300, binary_baseline_frozen_at=run['attack_not_before'] - 120,
    # execs count up to the decision, one recheck 2 s later: the token model alerts before the launched binary's exec
    follow_up_recheck_seconds=2,
    # one line per follow-up decision with the exec log's latest entry and its arrival time (RCA 5.18)
    follow_up_audit=True,
    **({'binary_baseline_seed': os.environ['BASELINE_SEED']} if os.environ.get('BASELINE_SEED') else {}),
    # a case per alert that Alertmanager delivered (bridge triggers.jsonl)
    alert_trigger_file=os.environ['BRIDGE_OUT'] + '/triggers.jsonl'), indent=2))
PY
  as_root install -m 0640 -o root -g dat "/tmp/$RCA_NAME.json" "/etc/sentinel-pulse-rca/$RCA_NAME.json"
  rm -f "/tmp/$RCA_NAME.json"
  # Write via a temp file: as_root owns stdin for the password.
  cat >"/tmp/$RCA_NAME.service" <<UNIT
[Unit]
Description=Pulse RCA runtime-event subscriber ($RUN, read-only)
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/mnt/sentinel-pulse-archive

[Service]
Type=simple
User=root
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=/opt/sentinel-pulse-rca/$RCA_NAME/source
ExecStart=/usr/bin/python3 -u -m sentinel_pulse.rca.service --config /etc/sentinel-pulse-rca/$RCA_NAME.json
Restart=on-failure
RestartSec=30
MemoryMax=2G
Nice=10

[Install]
WantedBy=multi-user.target
UNIT
  as_root install -m 0644 -o root -g root "/tmp/$RCA_NAME.service" "/etc/systemd/system/$RCA_NAME.service"
  rm -f "/tmp/$RCA_NAME.service"
  as_root systemctl daemon-reload
  as_root systemctl enable --now "$RCA_NAME.service"
}

# Bước bridge: dựng alert bridge cho lượt này (đọc decision local, đẩy Alertmanager, ghi triggers.jsonl cho RCA).
bridge() {
  as_root bash "$SNAP/scripts/alert_bridge.sh" "$RUN"
}

# improvement-round-v1 D10: Kubernetes events for the whole run (operational labels of alert episodes after the run)
events() {
  if [ "${K8S_EVENTS:-0}" = 1 ]; then
    # a system unit run as dat: a --user unit stops when the launching ssh session closes (dat has no linger;
    # pulse-live-final-1119 lost its recorder this way at 02:49 UTC, restarted 03:59)
    as_root systemd-run --unit="pulse-k8s-events-$RUN" --uid=dat --gid=dat -p Environment=HOME=/home/dat \
      -p MemoryMax=300M -p OOMPolicy=continue --collect /usr/bin/python3 -u "$SNAP/scripts/k8s_events_record.py" \
      --output "$ROOT/k8s-events.jsonl" --seconds "${SECONDS_TOTAL:-86400}"
  fi
}

traffic() {
  cd /tmp
  as_root env PYTHONPATH="$SNAP" /home/dat/ml-venv/bin/python -m sentinel_pulse.pipeline.install_services \
    --config "$ROOT/CONFIG.json" --role traffic
  events    # a normal capture records Kubernetes events too (load-diurnal-v1)
}

# Bước master: bộ sinh tải + campaign (campaign tự chờ hết 90 phút đầu lượt rồi mới bắt đầu trial).
master() {
  cd /tmp
  as_root env PYTHONPATH="$SNAP" /home/dat/ml-venv/bin/python -m sentinel_pulse.pipeline.install_services \
    --config "$ROOT/CONFIG.json" --role traffic
  as_root env PYTHONPATH="$SNAP" /home/dat/ml-venv/bin/python -m sentinel_pulse.pipeline.install_services \
    --config "$ROOT/CONFIG.json" --role campaign --credential "$CREDENTIAL"
  events
}

case "${1:-all}" in
  plan) plan ;; workers) workers ;; rca) rca ;; bridge) bridge ;; master) master ;; traffic) traffic ;;
  all) plan; workers; rca; bridge; master ;;
  *) echo "unknown step $1" >&2; exit 2 ;;
esac
