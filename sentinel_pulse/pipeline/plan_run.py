"""Create the configuration of a live run (CONFIG.json); the file is immutable input to every part of the run.

Every value a run depends on is pinned here with its SHA-256: the source commit, the token probe build of every
worker, the token models and session configuration (absent for a normal capture), the attack fixture (compiled here),
the event-generator binary, the trial schedule and the traffic schedule.
"""
# ==============================================================================================================
# plan_run.py — DỰNG CONFIG.json CHO MỘT LƯỢT CHẠY (bước `plan` của scripts/launch_run.sh).
# CONFIG.json là "hợp đồng" bất biến của lượt chạy (chmod 444): worker trên 3 node, campaign, bộ sinh tải, RCA và
# bridge chỉ đọc file này. Nó ghi lại:
#   - mã nguồn (snapshot + commit), build probe token, mô hình token và cấu hình session, đều kèm SHA-256;
#   - binary tấn công được BIÊN DỊCH NGAY TẠI ĐÂY từ fixture C (gcc -static) và băm SHA-256;
#   - thời gian: bắt đầu sau 3 phút, 90 phút "selection" đầu lượt không có trial, tấn công từ selection_end + 120 s;
#   - LỊCH TRIAL (schedule): 21 workload × 5 kịch bản × các tốc độ (+ trial pha loãng, bật-tắt), xáo bằng seed cố định;
#   - LỊCH TẢI (traffic_schedule): theo giờ trong ngày, ngày sale, hoặc 5 pha đầu lượt rồi steady.
# ==============================================================================================================
import argparse
import json
from pathlib import Path
import random
import re
import subprocess
import time

from ..integrity import sha256_file
from .traffic_profile import diurnal_schedule, sale_schedule

# Ba worker của cụm: IP → tên node.
WORKERS = {'10.1.16.237': 'k8s-worker1.local', '10.1.16.238': 'k8s-worker4.local', '10.1.16.239': 'k8s-worker3.local'}
# The 21 AIMS workloads (namespace/controller:container) the models and the campaign cover.
WORKLOADS = ('production/aims-frontend:web', 'production/aims-kafka-dual-role:kafka',
             'production/aims-kafka-entity-operator:topic-operator', 'production/aims-kafka-entity-operator:user-operator',
             'production/aims-minio-pool-0:minio', 'production/aims-minio-pool-0:sidecar',
             'production/aims-postgres-cnpg:postgres', 'production/aims-rabbitmq-server:rabbitmq',
             'production/aims-redis-sentinel-sentinel:aims-redis-sentinel-sentinel', 'production/aims-redis:aims-redis',
             'production/aims-waypoint:istio-proxy', 'production/api-gateway:app', 'production/auth-service:app',
             'production/cart-service:app', 'production/catalog-service:app', 'production/inventory-service:app',
             'production/notification-service:app', 'production/order-service:app', 'production/payment-service:app',
             'production/search-recommendation-service:app', 'production/security-telemetry-service:app')
# 5 kịch bản tấn công của fixture (đều chỉ ảnh hưởng chính process hoặc chắc chắn thất bại):
# mprotect đổi quyền trang nhớ, ptrace(TRACEME) ở process con, setns(fd -1), seccomp thao tác sai, execveat file không có.
SCENARIOS = ('anonymous_mprotect_churn', 'child_ptrace_handshake', 'invalid_setns_burst', 'seccomp_api_probe',
             'execveat_resolution_probe')
# Pre-flight of a run: one trial of every kind, on the workloads with the unusual paths and images (musl frontend and
# Redis, the distroless waypoint, Postgres staging in /run, RabbitMQ in /operator), so every campaign step runs once.
REHEARSAL_TARGETS = ('aims-frontend', 'aims-redis', 'aims-waypoint', 'aims-postgres-cnpg', 'aims-rabbitmq-server', 'api-gateway')


def rehearsal_schedule(schedule):
    kinds = [lambda i: not i.get('pad') and not i.get('on_off') and i['rate_per_second'] == 6,
             lambda i: not i.get('pad') and not i.get('on_off') and i['rate_per_second'] < 1,
             lambda i: bool(i.get('pad')), lambda i: bool(i.get('on_off')),
             lambda i: not i.get('pad') and not i.get('on_off') and i['rate_per_second'] == 24,
             lambda i: not i.get('pad') and not i.get('on_off') and i['rate_per_second'] == 12]
    out = []
    for controller, kind in zip(REHEARSAL_TARGETS, kinds):
        hit = next((i for i in schedule if i['workload_controller'] == controller and kind(i)), None) or \
            next((i for i in schedule if kind(i) and i not in out), None)
        if hit is not None:
            out.append(hit)
    return out


def trial_schedule(rates, dilution_pads=(), dilution_rate=12, on_off=(), on_off_rate: float = 12):
    """Base trials (workload x scenario x rate), dilution trials (PAD pairs of common calls after each operation) and
    on-off trials (operations only in the first second of each period), shuffled by a fixed seed."""
    item = lambda key, scenario, rate, **extra: dict(workload_key=key, workload_controller=key.split('/', 1)[1].split(':')[0],
                                                     scenario=scenario, rate_per_second=rate, seed=61501, **extra)
    schedule = [item(k, s, r) for k in WORKLOADS for s in SCENARIOS for r in rates]
    schedule += [item(k, s, dilution_rate, pad=p) for k in WORKLOADS for s in SCENARIOS for p in dilution_pads]
    schedule += [item(k, s, on_off_rate, on_off=p) for k in WORKLOADS for s in SCENARIOS for p in on_off]
    random.Random(20261015).shuffle(schedule)
    return schedule


def traffic_schedule(profile, start, end, seed):
    """[{start, end, regime}]: the load-diurnal-v1 day plan, the burst-round-v1 sale day, or (default) two cycles of
    the five regimes in the selection span then steady; a last day of steady covers any overrun."""
    if profile == 'diurnal':
        return diurnal_schedule(start, end, seed) + [dict(start=end, end=end + 86400, regime='steady')]
    if profile == 'sale':
        return sale_schedule(start, end, seed) + [dict(start=end, end=end + 86400, regime='steady')]
    out, t = [], start
    for seconds in (756, 324):
        for regime in ('steady', 'toolmix', 'peak', 'burst', 'recovery'):
            out.append(dict(start=t, end=t + seconds, regime=regime)); t += seconds
    return out + [dict(start=t, end=t + 86400, regime='steady')]


def pinned(path):
    path = Path(path)
    return dict(path=str(path), sha256=sha256_file(path))


# Hàm chính. source = snapshot mã nguồn; root = thư mục lượt chạy trên NFS (phải CHƯA tồn tại).
def plan(source, root, run_id, *, fixture, seconds, token_build, stream_root, token_models=None, token_session=None,
         rates=(6, 12, 24), dilution_pads=(), dilution_rate=12, on_off=(), on_off_rate: float = 12, admin_commands=None,
         random_trial_order=False, lotl_attack=False, eventgen=None, attacker_kubeconfig=None, traffic_profile=None,
         rehearsal=False, smoke=False, max_trials=None, selection_seconds=5400):
    if not re.fullmatch('[a-z0-9-]{3,60}', run_id):
        raise ValueError('unsafe run id')
    if token_session and not token_models:
        raise ValueError('a session configuration needs the token models')
    tokens: dict = dict(mode='grams')
    if token_models:
        tokens['models'] = json.loads(Path(token_models).read_text())
        tokens['models_document'] = pinned(token_models)
        if set(tokens['models']) - set(WORKLOADS):
            raise ValueError('token models for unknown workloads')
    if token_session:                                    # session-stream-v1: native/session branches (TokenBranch)
        tokens['session'] = json.loads(Path(token_session).read_text())
        tokens['session_document'] = pinned(token_session)
    root.mkdir(parents=True, exist_ok=False)
    # Biên dịch fixture tấn công (testbed/attack/runtime_attack_with_benign_control.c) thành binary tĩnh, chỉ đọc.
    binary = root / 'runtime-attack-development'
    subprocess.run(['gcc', '-O2', '-Wall', '-Wextra', '-Werror', '-static', str(source / fixture), '-o', str(binary)],
                   check=True)
    binary.chmod(0o555)
    exec_policy = source / 'testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml'
    start = time.time() + 180
    selection = 120 if rehearsal else selection_seconds          # rehearsal: a two-minute selection span
    seconds = 90 if smoke else seconds
    build = Path(token_build)
    cfg = dict(run_id=run_id, source=str(source), created_at=time.time(),
               source_commit=subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip(),
               seconds=seconds, minimum_free_bytes=4 * 1024 ** 3, workload_keys=list(WORKLOADS), tokens=tokens,
               exec_provenance_policy=str(exec_policy), exec_provenance_policy_sha256=sha256_file(exec_policy),
               campaign_output=str(root / 'pulse-development-matrix'), traffic_output=str(root / 'traffic'),
               binary=str(binary), binary_hash=sha256_file(binary), fixture_source=fixture,
               selection_start=start, selection_seconds=selection, selection_end=start + selection,
               attack_not_before=start + selection + 120, rehearsal=bool(rehearsal),
               admin_control=bool(admin_commands), admin_commands=admin_commands,
               random_trial_order=bool(random_trial_order), lotl_attack=bool(lotl_attack))
    # Mỗi worker chạy build token của node mình (build/ từ make tokens, proof/ từ scripts/token_probe_proof.py) và giữ
    # bản decision local cho alert bridge và RCA.
    cfg['workers'] = {host: dict(node_name=node, output=str(root / 'workers' / node),
                                 loader=str(build / 'build' / 'pulse_counter_tokens_loader'),
                                 object=str(build / 'build' / 'pulse_counter_tokens.bpf.o'), proof=str(build / 'proof'),
                                 stream_root=str(Path(stream_root) / run_id)) for host, node in WORKERS.items()}
    if eventgen:                                         # improvement-round-v1 D18: pinned event-generator binary
        cfg['eventgen_binary'] = str(Path(eventgen).resolve()); cfg['eventgen_hash'] = sha256_file(Path(eventgen))
    if attacker_kubeconfig:                              # b3-audit-v1: leaked identity for the attack steps of even trials
        cfg['attacker_kubeconfig'] = str(attacker_kubeconfig)
    schedule = trial_schedule(rates, dilution_pads, dilution_rate, on_off, on_off_rate)
    cfg['schedule'] = rehearsal_schedule(schedule) if rehearsal else schedule[:max_trials]
    seed = int(start) % 100000
    if traffic_profile:
        cfg['traffic_profile'] = dict(name=traffic_profile, seed=seed, module='sentinel_pulse/pipeline/traffic_profile.py')
    cfg['traffic_schedule'] = traffic_schedule(traffic_profile, start, start + seconds, seed)
    config = root / 'CONFIG.json'
    config.write_text(json.dumps(cfg, indent=2) + '\n'); config.chmod(0o444)
    return config


def number(text):
    """6 for '6', 0.5 for '0.5': integer rates print as before."""
    value = float(text)
    return int(value) if value == int(value) else value


# Dòng lệnh: launch_run.sh truyền mọi giá trị (xem phần đầu scripts/launch_run.sh).
if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('source', 'root'):
        p.add_argument('--' + key, type=Path, required=True)
    p.add_argument('--run-id', required=True)
    p.add_argument('--fixture', required=True, help='attack fixture source, relative to --source')
    p.add_argument('--seconds', type=int, default=86400)
    p.add_argument('--token-build', required=True, help='token probe: directory with build/ and proof/ on every worker')
    p.add_argument('--token-models', type=Path, help='token models (MODELS.json of token_branch_fit.py); none = capture')
    p.add_argument('--token-session', type=Path, help='session-stream-v1: SESSION json of session_branch_config.py')
    p.add_argument('--stream-root', default='/var/lib/sentinel-pulse-live', help='local decision copy on each worker')
    p.add_argument('--attack-rates', default='6,12,24', help='fixture attack rates per second (0.05-100), comma-separated')
    p.add_argument('--admin-commands', choices=['v5', 'v6'], help='an operator command of this set in every trial')
    p.add_argument('--random-trial-order', action='store_true', help='shuffle the steps within each trial (seeded)')
    p.add_argument('--lotl-attack', action='store_true', help='add a living-off-the-land attack step made of image tools')
    p.add_argument('--dilution-pads', help='adaptive attacker: comma-separated PAD values (1-10000), extra trials at --dilution-rate')
    p.add_argument('--dilution-rate', type=int, default=12)
    p.add_argument('--eventgen', help='D18: path of the Falco event-generator binary (one event-generator step per trial)')
    p.add_argument('--on-off', help='on-off attacker: comma-separated periods in s (2-60), extra trials at --on-off-rate')
    p.add_argument('--on-off-rate', type=float, default=12)
    p.add_argument('--attacker-kubeconfig', help='b3-audit-v1: kubeconfig of the leaked identity for the attack steps of even trials')
    p.add_argument('--traffic-profile', choices=['diurnal', 'sale'],
                   help='diurnal: load-diurnal-v1 day plan; sale: burst-round-v1 flash sales; none: five regimes then steady')
    p.add_argument('--rehearsal', action='store_true', help='pre-flight: 2-minute selection, one trial of each kind')
    p.add_argument('--smoke', action='store_true')
    p.add_argument('--max-trials', type=int, help='only the first N trials of the shuffled schedule (short check run)')
    p.add_argument('--selection-seconds', type=int, default=5400, help='span before the first trial')
    a = p.parse_args()
    rates = tuple(number(x) for x in a.attack_rates.split(','))
    if not rates or not all(0.05 <= r <= 100 for r in rates):
        p.error('attack rates must be 0.05-100 per second')
    onoff = tuple(int(x) for x in a.on_off.split(',')) if a.on_off else ()
    if not all(2 <= x <= 60 for x in onoff) or not 0.05 <= a.on_off_rate <= 100:
        p.error('on-off periods must be 2-60 s')
    pads = tuple(int(x) for x in a.dilution_pads.split(',')) if a.dilution_pads else ()
    if not all(1 <= x <= 10000 for x in pads) or not 1 <= a.dilution_rate <= 100:
        p.error('dilution pads must be 1-10000, rate 1-100')
    print(plan(a.source, a.root, a.run_id, fixture=a.fixture, seconds=a.seconds, token_build=a.token_build,
               stream_root=a.stream_root, token_models=a.token_models, token_session=a.token_session, rates=rates,
               dilution_pads=pads, dilution_rate=a.dilution_rate, on_off=onoff, on_off_rate=number(a.on_off_rate),
               admin_commands=a.admin_commands, random_trial_order=a.random_trial_order, lotl_attack=a.lotl_attack,
               eventgen=a.eventgen, attacker_kubeconfig=a.attacker_kubeconfig, traffic_profile=a.traffic_profile,
               rehearsal=a.rehearsal, smoke=a.smoke, max_trials=a.max_trials, selection_seconds=a.selection_seconds))
