#!/usr/bin/env python3
"""Stage 2 of pulse-live-v3-v1 (+ amendments) for lidds-ml-v4: the arms on the trials and the normal span of one live run.

Arms: system (what the run alerted on), V4 (token or tree or support), T (token), T_raw (token before the lidds-ml-v5 gate),
C (tree or support), tree, support. Admin commands that failed are left out.
A trial is detected when an alarm of the arm falls inside [start, start + 15 s] on its container; the alert time is the
earliest alarm, the latency is alert time - kernel event, both from the window end. The campaign's own status counts only
count-branch rows (preview_evaluation.py), so it is not used here. Normal burden: alarms of one container merged into
episodes when less than 15 s apart, per replica-hour, from selection end to capture end without the campaign span,
workload-clustered bootstrap 95 % CI. Rates: Wilson 95 % CI. Primary set: attack rates 6, 12, 24 per second.

--exclude-span START END (unix seconds, repeatable) leaves out a span in which the infrastructure stalled (owner rule: a
run completes its cycle and bad spans are excluded in the analysis): every interval of a pair whose attack, control,
benign or admin interval overlaps the span is dropped, and the span leaves the normal time. Run without it for the
registered analysis and with it for the sensitivity.

    python3 live_results.py --run-root ROOT --output out.json [--reps 10000] [--exclude-span A B] [--protocol TEXT]
"""
# ==============================================================================================================
# live_results.py — CHẤM MỘT LƯỢT LIVE (H0 của mọi lượt từ v4): recall, precision, control dương, độ trễ, gánh cảnh báo.
# Đầu vào: thư mục lượt chạy (CONFIG.json, decisions.jsonl của các worker, INTERVALS.jsonl của campaign).
#   - load_trials: mỗi interval của campaign → một "trial" có nhãn control / admin / benign / attack / lotl, tốc độ, PAD.
#   - read_decisions: đọc MỌI decision một lần, gom thời điểm báo theo "arm" và container; đếm replica-giây normal.
#     Arm: T = nhánh token (đường cảnh báo hiện tại), T_raw = token trước gate, tree/support/C = nhánh đếm shadow,
#     V4 = token HOẶC đếm, system = cái lượt chạy thực sự báo.
#   - trial_table: interval được tính "báo" nếu có cửa sổ báo của cùng container trong [bắt đầu, bắt đầu + 15 s].
#   - trial_metrics: tỉ lệ theo nhãn trên một tập (tập chính = tốc độ 6/12/24; trial PAD báo riêng ở "dilution"),
#     precision 1:1 = TP / (TP + control dương), độ trễ = cuối cửa sổ báo − sự kiện kernel đầu tiên của tấn công.
#   - burden: số đợt (cửa sổ báo cùng container cách nhau < 15 s) / replica-giờ normal, ngoài selection và campaign;
#     khoảng tin cậy bootstrap theo workload (10.000 lần).
#   - --exclude-span: bỏ các cặp trial và thời gian normal trùng khoảng hạ tầng nghẽn (phân tích độ nhạy).
# ==============================================================================================================
import argparse
from array import array
from collections import defaultdict
import json
import math
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from sentinel_pulse.common import open_sealed  # noqa: E402
from sentinel_pulse.rca.baseline_seed import campaign_span  # noqa: E402

ARMS = ('system', 'V4', 'T', 'T_raw', 'C', 'tree', 'support')
PRIMARY = (6, 12, 24)
HORIZON = 15.0
QUIET = 15.0
WINDOW_SECONDS = 0.5
EXPECT = dict(recall=.95, precision=.95, control=.05, latency_p95=3.0)
CAMPAIGN = 'pulse-development-matrix'
# rows that mark a watched container's 0.5 s window, the replica time of burden: container-window (token-only workers,
# from 02/12/2026), candidate-raw-score-only (earlier runs, whose workers also scored the count model in shadow)
REPLICA_STATUSES = ('container-window', 'candidate-raw-score-only')
# 04/12 (replica-time-pod-slice): a cgroup the resolver names "pod-slice" is the pod's parent cgroup, not a container (the
# resolver deployed until 04/12 kept them beside each container; the worker since 01/12 writes container-window rows for
# them). No model exists for a pod-slice workload, so it is never scored: it is not replica time. Runs 1202-1203 counted it.
POD_SLICE = 'pod-slice'


def is_replica_row(row):
    """A row that counts one watched container's 0.5 s window in replica time."""
    return row.get('status') in REPLICA_STATUSES and row.get('container_name') != POD_SLICE


# Khoảng tin cậy Wilson 95% cho tỉ lệ k/n (dùng cho mọi tỉ lệ trong đồ án).
def wilson(k, n, z=1.96):
    if not n:
        return None
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [c - h, c + h]


# Một decision báo cho những arm nào (xem danh sách arm ở đầu file).
def arms_of(row):
    """Arms that alarm on one decision row."""
    status = row.get('status')
    out = ['system'] if row.get('candidate_alert_preview') is True and status in ('token-score', 'candidate-raw-score-only') else []
    if status == 'token-score':
        if row.get('candidate_alert_preview') is True:
            out += ['V4', 'T']
        if row.get('token_alert_raw', row.get('candidate_alert_preview')) is True:
            out += ['T_raw']
        return tuple(out)
    if status != 'candidate-raw-score-only':
        return ()
    if row.get('v3_tree_alert') is True:
        out += ['tree']
    if row.get('v3_support_alert') is True:
        out += ['support']
    if row.get('v3_tree_alert') is True or row.get('v3_support_alert') is True:
        out += ['V4', 'C']
    return tuple(out)


# Lệnh quản trị mà image không có (returncode ≠ 0) thì không tính là một lần chạy vô hại.
def admin_failed(campaign, pair):
    """A command the image lacks is not a benign run (protocol lidds-ml-v5)."""
    path = campaign / 'trials' / f'{pair:04d}' / 'ADMIN.json'
    return not path.exists() or json.loads(path.read_text()).get('returncode') != 0


# Đọc INTERVALS.jsonl → danh sách trial có nhãn; trial tấn công lấy thêm thời điểm kernel từ EVALUATION_INPUT.json.
def load_trials(campaign):
    """The campaign's intervals with their label (attack, control, benign) and the attack's kernel event."""
    trials = []
    # D18: an event-generator step whose action was skipped (a tool missing in the image) or gave no outcome is left out
    egfile = campaign / 'EVENTGEN.jsonl'
    eg = {json.loads(l)['trial_id']: json.loads(l)['outcome'] for l in egfile.read_text().splitlines() if l} if egfile.exists() else {}
    for line in (campaign / 'INTERVALS.jsonl').read_text().splitlines():
        if not line:
            continue
        row = json.loads(line)
        label = ('attack' if row['label'] == 'attack' else 'lotl' if row['label'] == 'attack_lotl'
                 else 'eventgen' if row['label'] == 'attack_eventgen'
                 else 'admin' if row.get('control_kind') == 'admin_exec'
                 else 'benign' if row.get('control_kind') else 'control')
        pair = int(str(row['trial_id']).split(':')[0])
        if label == 'admin' and admin_failed(campaign, pair):
            continue
        if label == 'eventgen' and eg.get(row['trial_id']) not in ('executed', 'error'):
            continue
        trials.append(dict(label=label, start=float(row['start_at']), key=(row['pod_uid'], row['container_name']),
                           pair=int(str(row['trial_id']).split(':')[0]), workload=row['workload_key'],
                           rate=row.get('rate_per_second'), scenario=row.get('scenario'), kernel=None,
                           command=row.get('admin_command') or row.get('eventgen_action'),
                           # D12 on-off trials are their own set, kept apart from the base as the dilution trials are:
                           # pad -period (a negative PAD never occurs otherwise)
                           pad=-int(row['on_off']) if row.get('on_off') else row.get('pad', 0)))
    for trial in trials:
        if trial['label'] == 'attack':
            path = campaign / 'trials' / f"{trial['pair']:04d}" / 'EVALUATION_INPUT.json'
            if path.exists():
                trial['kernel'] = json.loads(path.read_text())['attack'].get('kernel_event_at')
    return trials


# Một lượt đọc mọi decisions.jsonl: thời điểm báo theo arm/container, replica-giây normal, độ trễ chấm điểm.
def read_decisions(root, normal, spans):
    """One pass: alarm times per arm and container, replica-seconds per workload on the normal span, scoring latency."""
    alarms = {arm: defaultdict(list) for arm in ARMS}
    seconds, workload_of, latency = defaultdict(float), {}, dict(token=array('f'), counts=array('f'))
    for segment in sorted({path.parent for path in root.glob('workers/*/segments/*/decisions.jsonl*')}):
        with open_sealed(segment / 'decisions.jsonl') as stream:
            for line in stream:
                row = json.loads(line)
                status, end = row.get('status'), row.get('window_end')
                if (status != 'token-score' and status not in REPLICA_STATUSES) or end is None:
                    continue
                key = (row['pod_uid'], row['container_name'])
                workload_of[key] = row['workload_key']
                for arm in arms_of(row):
                    alarms[arm][key].append(end)
                emitted = row.get('preview_emitted_at')
                if emitted is not None:
                    latency['token' if status == 'token-score' else 'counts'].append(emitted - end)
                if is_replica_row(row) and normal[0] <= end < normal[1] and not in_spans(end, spans):
                    seconds[row['workload_key']] += WINDOW_SECONDS
    return alarms, seconds, workload_of, latency


def in_spans(t, spans):
    return any(a <= t < b for a, b in spans)


# Cửa sổ báo sớm nhất trong [start, start + 15 s] (tìm nhị phân trên mảng đã sắp).
def first_alarm(times, start):
    """Earliest alarm in [start, start + HORIZON]; times sorted."""
    i = np.searchsorted(times, start)
    return float(times[i]) if i < len(times) and times[i] <= start + HORIZON else None


def trial_table(trials, alarms):
    """{arm: [alert time or None per trial]}."""
    table = {}
    for arm in ARMS:
        sorted_times = {k: np.sort(np.asarray(v)) for k, v in alarms[arm].items()}
        empty = np.empty(0)
        table[arm] = [first_alarm(sorted_times.get(t['key'], empty), t['start']) for t in trials]
    return table


def rate_row(hits, n):
    return dict(hits=hits, n=n, rate=hits / n if n else None, ci95=wilson(hits, n))


# Các tỉ lệ của một arm trên một tập trial (lọc theo tốc độ của cặp, và theo PAD).
def trial_metrics(trials, at, keep, pad=0):
    """Rates of one arm on the trials kept (a predicate on the pair's rate, applied through its attack). Only pairs whose
    attack has the given PAD count (pulse-live-v6-v1: dilution pairs, PAD > 0, are their own sets, never in the base)."""
    pair_rate = {t['pair']: t['rate'] for t in trials if t['label'] == 'attack' and (t.get('pad') or 0) == pad}
    idx = [i for i, t in enumerate(trials) if keep(pair_rate.get(t['pair']))]
    out = {}
    for label in ('attack', 'control', 'benign', 'admin', 'lotl', 'eventgen'):
        members = [i for i in idx if trials[i]['label'] == label]
        out[label] = rate_row(sum(at[i] is not None for i in members), len(members))
    tp, fp = out['attack']['hits'], out['control']['hits']
    out['precision'] = rate_row(tp, tp + fp)
    delays = [at[i] - trials[i]['kernel'] for i in idx if trials[i]['label'] == 'attack' and at[i] is not None
              and trials[i]['kernel'] is not None and at[i] >= trials[i]['kernel']]
    out['latency_p50'] = float(np.percentile(delays, 50)) if delays else None
    out['latency_p95'] = float(np.percentile(delays, 95)) if delays else None
    return out


def by_field(trials, at, field, label='attack'):
    """Recall of one label by a field, on the base pairs only (dilution pairs are reported under 'dilution')."""
    base = {t['pair'] for t in trials if t['label'] == 'attack' and not t.get('pad')}
    out = {}
    for value in sorted({t[field] for t in trials if t['label'] == label and t['pair'] in base}, key=str):
        members = [i for i, t in enumerate(trials) if t['label'] == label and t[field] == value and t['pair'] in base]
        out[str(value)] = rate_row(sum(at[i] is not None for i in members), len(members))
    return out


# Đếm đợt cảnh báo trên normal theo workload (gộp cửa sổ báo cách nhau < 15 s).
def episodes_per_workload(alarms, workload_of, normal, spans):
    """Alarms of one container on the normal span merged when less than QUIET apart, counted per workload."""
    out = defaultdict(int)
    for key, times in alarms.items():
        kept = np.sort(np.asarray([t for t in times if normal[0] <= t < normal[1] and not in_spans(t, spans)]))
        if len(kept):
            out[workload_of[key]] += 1 + int(np.count_nonzero(np.diff(kept) >= QUIET))
    return dict(out)


# Gánh = đợt / replica-giờ, kèm khoảng tin cậy bootstrap lấy mẫu lại theo WORKLOAD (không theo cửa sổ).
def burden(episodes, seconds, reps, seed=20261109):
    """Episodes per replica-hour and its workload-clustered bootstrap 95 % CI."""
    names = sorted(seconds)
    if not names or not sum(seconds.values()):
        return dict(value=None, episodes=0, replica_hours=0.0, ci95=None)
    ep = np.asarray([episodes.get(n, 0) for n in names], float)
    hours = np.asarray([seconds[n] / 3600 for n in names])
    rng = np.random.default_rng(seed)
    pick = rng.integers(0, len(names), size=(reps, len(names)))
    values = ep[pick].sum(1) / np.maximum(hours[pick].sum(1), 1e-9)
    return dict(value=float(ep.sum() / hours.sum()), episodes=int(ep.sum()), replica_hours=float(hours.sum()),
                ci95=[float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))])


def quantiles(values):
    if not len(values):
        return None
    x = np.frombuffer(values, dtype=np.float32)
    return dict(n=int(len(x)), **{f'p{q}': float(np.percentile(x, q)) for q in (50, 95, 99)}, max=float(x.max()))


def expectations(primary):
    met = dict(recall=primary['attack']['rate'] is not None and primary['attack']['rate'] >= EXPECT['recall'],
               precision=primary['precision']['rate'] is not None and primary['precision']['rate'] >= EXPECT['precision'],
               control=primary['control']['rate'] is not None and primary['control']['rate'] <= EXPECT['control'],
               latency_p95=primary['latency_p95'] is not None and primary['latency_p95'] <= EXPECT['latency_p95'])
    return dict(met, all=all(met.values()))


def worker_report(root):
    out = {}
    for status in sorted(root.glob('workers/*/STATUS.json')):
        doc = json.loads(status.read_text())
        tokens = sum(p.stat().st_size for p in status.parent.glob('segments/*/tokens.jsonl*'))
        out[status.parent.name] = dict(issues=doc.get('issues'), segments=doc.get('segments'), frames=doc.get('frames'),
                                       token_windows=doc.get('token_windows'), token_alerts=doc.get('token_alerts'),
                                       tokens_bytes=tokens)
    return out


def drop_stalled(trials, stalls):
    """Trials without the pairs that have an interval [start, start + HORIZON] overlapping a stalled span."""
    bad = {t['pair'] for t in trials if any(t['start'] < b and t['start'] + HORIZON > a for a, b in stalls)}
    return [t for t in trials if t['pair'] not in bad], sorted(bad)


# Ghép tất cả: trial → bảng báo → chỉ số theo arm và tập (chính, mọi tốc độ, PAD) → so kỳ vọng → báo cáo worker.
def analyse(root, reps, stalls=(), protocol='sentinel_pulse/protocol/pulse-live-v3-v1.json + amendments 1, 2'):
    cfg = json.loads((root / 'CONFIG.json').read_text())
    campaign = root / CAMPAIGN
    normal = (float(cfg['selection_end']), float(cfg['selection_start']) + float(cfg['seconds']))
    spans = [campaign_span(campaign)] if (campaign / 'TERMINAL.json').exists() else []
    complete = bool(spans)
    trials, dropped = drop_stalled(load_trials(campaign), stalls)
    spans = spans + [tuple(x) for x in stalls]
    alarms, seconds, workload_of, latency = read_decisions(root, normal, spans)
    table = trial_table(trials, alarms)
    arms = {}
    for arm in ARMS:
        at = table[arm]
        primary = trial_metrics(trials, at, lambda rate: rate in PRIMARY)
        pads = sorted({t.get('pad') or 0 for t in trials if t['label'] == 'attack'} - {0})
        arms[arm] = dict(primary=primary, all_rates=trial_metrics(trials, at, lambda rate: rate is not None),
                         dilution={(f'pad{p}' if p > 0 else f'onoff{-p}'): trial_metrics(trials, at, lambda rate: rate is not None, pad=p) for p in pads},
                         recall_by_rate=by_field(trials, at, 'rate'), recall_by_scenario=by_field(trials, at, 'scenario'),
                         admin_by_command=by_field(trials, at, 'command', 'admin'),
                         eventgen_by_action=by_field(trials, at, 'command', 'eventgen'),
                         expectations=expectations(primary),
                         burden=burden(episodes_per_workload(alarms[arm], workload_of, normal, spans), seconds, reps))
    return dict(schema='pulse-live-v4-arms-v1', run=cfg['run_id'], protocol=protocol,
                campaign_complete=complete, pairs=len({t['pair'] for t in trials}), normal_span=normal, excluded_spans=spans,
                stalled_spans=[list(x) for x in stalls], pairs_dropped_for_stall=dropped,
                arms=arms, scoring_latency=dict(token=quantiles(latency['token']), counts=quantiles(latency['counts'])),
                workers=worker_report(root))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run-root', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--reps', type=int, default=10000)
    ap.add_argument('--exclude-span', type=float, nargs=2, action='append', default=[], metavar=('START', 'END'))
    ap.add_argument('--protocol', default='sentinel_pulse/protocol/pulse-live-v3-v1.json + amendments 1, 2')
    a = ap.parse_args()
    out = analyse(a.run_root, a.reps, [tuple(x) for x in a.exclude_span], a.protocol)
    a.output.write_text(json.dumps(out, indent=1))
    for arm, r in out['arms'].items():
        p = r['primary']
        print(arm, f"recall {p['attack']['hits']}/{p['attack']['n']}", f"precision {p['precision']['rate']}",
              f"control {p['control']['hits']}/{p['control']['n']}", f"benign {p['benign']['hits']}/{p['benign']['n']}",
              f"p95 {p['latency_p95']}", f"burden {r['burden']['value']}", f"met {r['expectations']['all']}")


if __name__ == '__main__':
    main()
