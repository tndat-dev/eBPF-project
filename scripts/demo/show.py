#!/usr/bin/env python3
"""In bằng chứng cho ảnh demo (docs/DEMO_SCREENSHOTS.md) dưới dạng bảng dễ đọc. Chỉ đọc, không ghi gì.

    python3 scripts/demo/show.py <mục>

Mục (ảnh trong PROJECT_DETAIL):
    proof       13.4  proof token của probe (chạy trên worker)
    lineage     13.5  proof dòng dõi exec (chạy trên worker)
    capture     13.6  kiểm lượt thu normal trên cụm mới
    thresholds  13.8  ngưỡng của 21 workload model trong hệ thống cuối (cần NFS)
    config      13.9  cấu hình đã khoá của lượt cuối
    trial       13.22 một trial từ sự kiện kernel tới cảnh báo (cần NFS; --trial 0001)
    h0          13.23 kết quả theo kỳ vọng đăng ký
    rates       13.24 recall theo tốc độ tấn công
    latency     13.25 độ trễ tới Alertmanager theo đường
    burden      13.26 gánh cảnh báo trên đuôi normal
    rca         13.27 thứ hạng binary tấn công trong case RCA
    alerts      13.13 các cửa sổ báo gần nhất của lượt đang chạy (chạy trên worker; --run <tên lượt>)
    workloads   12.2  workload của AIMS: pod sẵn sàng, phân bố trên worker, có được Pulse giám sát (chạy trên master)
"""
import argparse
import datetime
import glob
import gzip
import json
import os
import subprocess

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ARCHIVE = '/mnt/sentinel-pulse-archive'
FINAL_RUN = 'pulse-live-diurnal-final-1128'
FINAL_FIT = f'{ARCHIVE}/pulse-live-burst-fit-1128'
RECEIPT = f'{REPO}/validation-evidence/results-20261201/{FINAL_RUN}'
RCA_RANK = f'{REPO}/validation-evidence/results-20261201/rca-rank/rca-rank-{FINAL_RUN}.json.gz'
NEW_CAPTURE = f'{ARCHIVE}/pulse-token-capture-diurnal-newcluster-1206/CONFIG.json'
CAPTURE = f'{REPO}/validation-evidence/results-20261207/newcluster-capture-1206/capture-checks.json'
PROBE = '/home/dat/pulse-tokens-prog-efdf8c9'
LIVE = '/var/lib/sentinel-pulse-live'
TZ = datetime.timezone(datetime.timedelta(hours=7))


def load(path):
    opener = gzip.open if path.endswith('.gz') else open
    with opener(path, 'rt') as handle:
        return json.load(handle)


def num(x, digits=2):
    return f'{x:,.{digits}f}'.replace(',', ' ').replace('.', ',')


def when(unix, ms=True):
    t = datetime.datetime.fromtimestamp(round(unix, 3) if ms else unix, TZ)
    return t.strftime('%d/%m %H:%M:%S') + (f'.{round(t.microsecond / 1000):03d}' if ms else '') + ' (+07)'


def ok(flag):
    return 'đạt' if flag else 'KHÔNG ĐẠT'


def checks(title, path):
    r = load(path)
    print(f'{title}: {path}')
    print(f'  valid: {r["valid"]}')
    if 'token_events_total' in r:
        print(f'  sự kiện token: {r["token_events_total"]:,}'.replace(',', '.'))
    flat = {}
    for k, v in r['checks'].items():
        if isinstance(v, dict):
            flat.update({f'{k}: {kk}': vv for kk, vv in v.items()})
        else:
            flat[k] = v
    for k, v in flat.items():
        print(f'  {"✓" if v else "✗"} {k}')


def proof(a):
    print(f'Kernel: {os.uname().release}')
    checks('Proof token', f'{PROBE}/proof/RESULTS.json')


def lineage(a):
    checks('Proof dòng dõi exec', f'{PROBE}/lineage-proof/RESULTS.json')


def capture(a):
    r = load(CAPTURE)
    q1 = r['Q1_coverage']
    w = q1['workloads']
    print(f'Lượt thu {r["run"]}: {when(r["span"][0], False)} → {when(r["span"][1], False)}')
    print(f'Q1 độ phủ: {ok(q1["all_pass"])}, {len(w)} workload, thấp nhất {num(min(v["share"] for v in w.values()) * 100, 1)} % khối 60 s')
    print('Q2 worker:')
    for node, v in r['Q2_workers'].items():
        print(f'  {node}: {v["state"]}, {v["completed_seconds"]:.0f} s, {v["segments"]} segment, lỗi {len(v["issue_events"])}')
    print('Q3 chế độ tải (giờ thực / kế hoạch):')
    for regime, v in r['Q3_regimes']['hours'].items():
        print(f'  {regime:<9} {num(v["hours"]):>6} / {num(v["plan"], 1)}')
    q4 = r['Q4_routine']
    print(f'Q4 lệnh vận hành: {q4["succeeded"]}/{q4["attempted"]} thành công')


def thresholds(a):
    models = load(f'{FINAL_FIT}/token/MODELS.json')
    scale = load(f'{FINAL_FIT}/a6-scale.json')
    print(f'Hệ thống cuối, fit pulse-live-burst-fit-1128: {len(models)} workload model')
    print(f'  {"workload (namespace production)":<52} {"ngưỡng":>7}  top  hệ số workload ồn')
    for key, m in models.items():
        s = scale.get(key, 1.0)
        name = key.removeprefix('production/')
        print(f'  {name:<52} {num(m["threshold"]):>7}  {m["top"]:>3}  {num(s) if s < 1 else "-"}')


def config(a):
    c = load(f'{RECEIPT}/CONFIG.json')
    print(f'Lượt:             {c["run_id"]}')
    print(f'Bắt đầu pha chọn: {when(c["selection_start"], False)}')
    print(f'Thời lượng:       {c["seconds"]:,} s ({c["seconds"] / 3600:.0f} giờ)'.replace(',', '.'))
    print(f'Code:             {c["source_commit"]}')
    print(f'Mô hình:          sha256 {c["model_hash"]}')
    print(f'Tải:              {c["traffic_profile"]["name"]}')
    print(f'Trial:            {len(c["schedule"])} cặp tấn công')


def trial(a):
    root = f'{ARCHIVE}/{FINAL_RUN}/pulse-development-matrix/trials/{a.trial}'
    attack = load(f'{root}/EVALUATION_INPUT.json')['attack']
    kernel = load(f'{root}/KERNEL_EVENT.json')['kernel_event_at']
    print(f'Trial {a.trial}: {attack["scenario"]}, {num(attack["rate_per_second"], 0)} thao tác/s')
    print(f'  pod {attack["pod_name"]} trên {attack["node_name"]}')
    print(f'  binary {attack["binary_path"]}')
    print(f'Sự kiện kernel đầu tiên của tấn công:  {when(kernel)}')
    segments = sorted(glob.glob(f'{ARCHIVE}/{FINAL_RUN}/workers/{attack["node_name"]}/segments/s*/decisions.jsonl.gz'))
    pick = segments[0]
    for seg in segments:                       # đoạn cuối cùng bắt đầu trước sự kiện kernel
        with gzip.open(seg, 'rt') as handle:
            if json.loads(handle.readline())['window_end'] <= kernel:
                pick = seg
    rows = []
    with gzip.open(pick, 'rt') as handle:
        for line in handle:
            if attack['pod_uid'] not in line or '"candidate_alert_preview":true' not in line.replace(' ', ''):
                continue
            r = json.loads(line)
            if kernel < r['window_end'] < kernel + 3:
                rows.append(r)
    print(f'Cửa sổ 0,5 s vượt ngưỡng (workload model {attack["workload_key"]}, ngưỡng {num(rows[0]["token_threshold"])}):')
    for r in rows[:4]:
        print(f'  đóng lúc {when(r["window_end"])}   +{num(r["window_end"] - kernel)} s   điểm {num(r["token_score"])}')
    tid = f'{int(a.trial)}:attack'
    d = next(t for t in load(f'{RECEIPT}/alert-delivery.json.gz')['trials'] if t['trial_id'] == tid)
    print('Alertmanager nhận cảnh báo (tính từ sự kiện kernel):')
    print(f'  đường đẩy của Pulse          +{num(d["push_kernel_to_recipient_seconds"])} s')
    print(f'  đường kéo, Prometheus 5 s    +{num(d["pull-fast_kernel_to_recipient_seconds"])} s')
    print(f'  đường kéo, Prometheus 30 s   +{num(d["pull-default_kernel_to_recipient_seconds"])} s')


def h0(a):
    s = load(f'{RECEIPT}/pulse-live-final.json')['arms']['system']
    p, e = s['primary'], s['expectations']
    frac = lambda k: f'{p[k]["hits"]}/{p[k]["n"]}'
    print(f'Lượt cuối {FINAL_RUN}, H0: tốc độ 6, 12, 24 thao tác/s')
    print(f'  {"chỉ số":<24} {"kết quả":<16} {"kỳ vọng":<12} kết luận')
    print(f'  {"tấn công bị bắt":<24} {frac("attack"):<16} {"≥ 95 %":<12} {ok(e["recall"])}')
    print(f'  {"control bị báo":<24} {frac("control"):<16} {"≤ 5 %":<12} {ok(e["control"])}')
    print(f'  {"precision":<24} {frac("precision"):<16} {"≥ 95 %":<12} {ok(e["precision"])}')
    lat = f'{num(p["latency_p50"])} / {num(p["latency_p95"])} s'
    print(f'  {"độ trễ p50 / p95":<24} {lat:<16} {"p95 ≤ 3 s":<12} {ok(e["latency_p95"])}')


def rates(a):
    r = load(f'{RECEIPT}/pulse-live-final.json')['arms']['system']['recall_by_rate']
    print(f'Recall theo tốc độ tấn công, lượt {FINAL_RUN}')
    for rate in sorted(r, key=float):
        v = r[rate]
        print(f'  {num(float(rate), 1):>5} thao tác/s   {v["hits"]:>3}/{v["n"]:<3}  {num(v["rate"] * 100, 1)} %')


def latency(a):
    s = load(f'{RECEIPT}/alert-delivery.json.gz')['summary']
    print(f'Từ sự kiện kernel tới Alertmanager, {s["attack_trials"]} trial tấn công của lượt {FINAL_RUN}')
    print(f'  {"đường":<28} {"trial có cảnh báo":<18} {"p50":>8} {"p95":>8}')
    for key, name in (('push', 'đẩy của Pulse'), ('pull-fast', 'kéo, Prometheus 5 s'), ('pull-default', 'kéo, Prometheus 30 s')):
        v = s[key]
        print(f'  {name:<28} {v["trials_alerted"]:<18} {num(v["p50"]):>6} s {num(v["p95"]):>6} s')


def burden(a):
    b = load(f'{RECEIPT}/pulse-live-final.json')['arms']['system']['burden']
    print(f'Gánh cảnh báo trên đuôi normal của lượt {FINAL_RUN} (không có tấn công)')
    print(f'  {b["episodes"]} đợt cảnh báo / {num(b["replica_hours"], 1)} replica-giờ = {num(b["value"])} đợt mỗi replica-giờ')


def rca(a):
    r = load(RCA_RANK)
    first = r['rows'][0]
    print(f'Case RCA của trial tấn công, lượt {FINAL_RUN}')
    print(f'  case tấn công:                 {r["cases"]}')
    print(f'  binary tấn công đứng hạng 1:   {r["top1"]["top1"]} ({num(r["top1"]["share"] * 100, 1)} %)')
    print(f'  số nghi ngờ trung vị:          {r["suspects_median"]}')
    print(f'Ví dụ trial {first["trial"]} ({first["workload"]}, {first["scenario"]}):')
    print(f'  hạng của binary tấn công:      {first["rank"]} / {first["suspects"]} nghi ngờ')
    print(f'  nghi ngờ hạng 1:               {first["top_binary"]}')
    print(f'  lý do:                         {", ".join(first["top_reasons"])}')


def alerts(a):
    rows = []
    for seg in sorted(glob.glob(f'{LIVE}/{a.run}/segments/*/decisions.jsonl'))[-2:]:
        with open(seg) as handle:
            for line in handle:
                if '"candidate_alert_preview":true' in line.replace(' ', ''):
                    rows.append(json.loads(line))
    print(f'Cửa sổ báo gần nhất của lượt {a.run} trên {os.uname().nodename}:')
    for r in rows[-5:]:
        print(f'  {when(r["window_end"])}  {r["workload_key"]}  điểm {num(r["token_score"])} > ngưỡng {num(r["token_threshold"])}')
    if not rows:
        print('  (chưa có)')


def workloads(a):
    pods = json.loads(subprocess.check_output(['kubectl', '-n', 'production', 'get', 'pods', '-o', 'json']))['items']
    watched = set()
    if os.path.exists(NEW_CAPTURE):                # workload Pulse giám sát: các workload key của lượt thu trên cụm mới
        watched = {k.split('/', 1)[1].split(':')[0] for k in load(NEW_CAPTURE)['workload_keys']}
    nodes = sorted({p['spec'].get('nodeName', '-') for p in pods})
    table = {}
    for p in pods:
        owner = (p['metadata'].get('ownerReferences') or [{}])[0]
        name = owner.get('name', p['metadata']['name'])
        if owner.get('kind') == 'ReplicaSet':
            name = name.rsplit('-', 1)[0]
        ready = any(c['type'] == 'Ready' and c['status'] == 'True' for c in p['status'].get('conditions', []))
        row = table.setdefault(name, dict(ready=0, total=0, nodes={}))
        row['total'] += 1; row['ready'] += ready
        node = p['spec'].get('nodeName', '-'); row['nodes'][node] = row['nodes'].get(node, 0) + 1
    print(f'Workload trong namespace production, {datetime.datetime.now(TZ).strftime("%d/%m %H:%M")} (+07)')
    print(f'  {"workload":<34} {"sẵn sàng":>8}  ' + '  '.join(f'{n:>7}' for n in nodes) + '  Pulse')
    for name in sorted(table, key=lambda n: (n not in watched, n)):
        row = table[name]
        cells = '  '.join(f'{row["nodes"].get(n, 0):>7}' for n in nodes)
        print(f'  {name:<34} {row["ready"]:>3}/{row["total"]:<4}  {cells}  {"✓" if name in watched else ""}')
    total = sum(r['total'] for r in table.values()); ready = sum(r['ready'] for r in table.values())
    print(f'Tổng: {len(table)} workload, {ready}/{total} pod sẵn sàng; Pulse giám sát {len(watched & set(table))} workload'
          f' ({len([k for k in watched])} trong lượt thu trên cụm mới)')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('item', choices=['proof', 'lineage', 'capture', 'thresholds', 'config', 'trial', 'h0', 'rates',
                                     'latency', 'burden', 'rca', 'alerts', 'workloads'])
    ap.add_argument('--trial', default='0001')
    ap.add_argument('--run', default=os.environ.get('RUN'))
    a = ap.parse_args()
    globals()[a.item](a)


if __name__ == '__main__':
    main()
