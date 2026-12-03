#!/usr/bin/env python3
"""Falco with its stock rules against the alert path on the same trials of a live run (protocol falco-comparison-v1).

Falco alert lines come from the copied pod logs (LOGS/<node>/*, CRI format). A trial counts for an arm when a line of its
container lies in [start, start + 15 s]. Trials whose node log does not cover them are left out for both systems.

    falco_comparison.py --run-root RUN --logs DIR --output out.json [--jobs 6]
"""
# So Falco (luật có sẵn) với đường cảnh báo Pulse trên cùng trial và cùng phần normal cuối lượt, từ log Falco đã sao lưu.
import argparse
from collections import Counter, defaultdict
import datetime as dt
import gzip
import json
from multiprocessing import Pool
from pathlib import Path
import re
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_pulse.common import open_sealed  # noqa: E402
import live_attribution as la  # noqa: E402
import rule_intent as ri  # noqa: E402

live = la.live
PRIORITY = {p: i for i, p in enumerate(('Debug', 'Informational', 'Notice', 'Warning', 'Error', 'Critical', 'Alert', 'Emergency'))}
LINE = re.compile(r'^(\S+) std(?:out|err) \S+ (?:(\d\d):(\d\d):([\d.]+): )?(Debug|Informational|Notice|Warning|Error|Critical|Alert|Emergency) (.*)$')
API = 'Unexpected connection to K8s API Server from container'
ARMS = {'F-any': lambda a: True, 'F-warning': lambda a: PRIORITY[a['priority']] >= PRIORITY['Warning'],
        'F-no-api': lambda a: a['rule'] != API}


def unix(stamp):
    """CRI time (nanoseconds, UTC) as a float."""
    head, _, frac = stamp.rstrip('Z').partition('.')
    return dt.datetime.fromisoformat(head + '+00:00').timestamp() + float('0.' + (frac or '0'))


def alert(line):
    """One alert of a log line, or None. The rule is its message before the first ' | '."""
    m = LINE.match(line.rstrip('\n'))
    if not m:
        return None
    message, _, fields = m[6].partition(' | ')
    at = unix(m[1])
    # kernel time of the event (time of day, UTC) to the line's time, modulo one day
    delay = ((at - int(m[2]) * 3600 - int(m[3]) * 60 - float(m[4]) + 43200) % 86400) - 43200 if m[2] else None
    get = lambda k: (re.search(rf'(?:^| ){k}=(\S*)', fields) or [None, None])[1]
    return dict(at=at, delay=delay, priority=m[5], rule=message, container=get('container_id'), name=get('container_name'),
                pod=get('k8s_pod_name'), namespace=get('k8s_ns_name'))


def node_log(directory):
    """(alerts, (first, last) times per covered piece, drop messages) of one node."""
    alerts, spans, drops = [], [], []
    for f in sorted(directory.iterdir()):
        first = last = None
        with (gzip.open if f.suffix == '.gz' else open)(f, 'rt', errors='replace') as stream:
            for line in stream:
                if not line[:4].isdigit():
                    continue
                t = unix(line.split(' ', 1)[0])
                first, last = t if first is None else first, t
                if 'syscall event drop' in line.lower():
                    drops.append(t)
                a = alert(line)
                if a:
                    alerts.append(a)
        if first is not None:
            spans.append((first, last))
    return alerts, spans, drops


def covered(spans, start, horizon=live.HORIZON, gap=3600.0):
    """Is [start, start + horizon] inside the log? Pieces closer than `gap` join (a quiet log has no lines)."""
    joined = []
    for a, b in sorted(spans):
        if joined and a - joined[-1][1] <= gap:
            joined[-1][1] = max(b, joined[-1][1])
        else:
            joined.append([a, b])
    return any(a <= start and start + horizon <= b for a, b in joined)


def pods(path):
    """{(pod name, container): (pod uid, workload)} of one tokens segment."""
    out = {}
    with open_sealed(Path(path)) as stream:
        for line in stream:
            if '"pod_name"' in line:
                key = (la._field(line, 'pod_name'), la._field(line, 'container_name'))
                if key not in out:
                    out[key] = la._field(line, 'workload_key')
    return out


def arm_result(trials, at, pads):
    everything = lambda rate: rate is not None
    return dict(primary=live.trial_metrics(trials, at, lambda rate: rate in live.PRIMARY), all_rates=live.trial_metrics(trials, at, everything),
                dilution={(f'pad{p}' if p > 0 else f'onoff{-p}'): live.trial_metrics(trials, at, everything, pad=p) for p in pads},
                recall_by_rate=live.by_field(trials, at, 'rate'), recall_by_scenario=live.by_field(trials, at, 'scenario'),
                admin_by_command=live.by_field(trials, at, 'command', 'admin'), eventgen_by_action=live.by_field(trials, at, 'command', 'eventgen'))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run-root', type=Path, required=True)
    ap.add_argument('--logs', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--jobs', type=int, default=6)
    ap.add_argument('--reference', type=Path, help='stored live result; its tail burden is the gate')
    ap.add_argument('--reps', type=int, default=10000)
    a = ap.parse_args()
    campaign = a.run_root / live.CAMPAIGN
    cfg = json.loads((a.run_root / 'CONFIG.json').read_text())
    end = float(cfg['selection_start']) + float(cfg['seconds'])
    normal, span = (float(cfg['selection_end']), end), live.campaign_span(campaign)
    logs = {d.name: node_log(d) for d in sorted(a.logs.iterdir())}
    where = {}
    for line in (campaign / 'INTERVALS.jsonl').read_text().splitlines():
        if line:
            r = json.loads(line)
            where[(r['pod_uid'], r['container_name'], float(r['start_at']))] = (r['node_name'], r['container_id'].split('//')[-1][:12])
    trials, left_out = [], Counter()
    for t in live.load_trials(campaign):
        node, container = where[(*t['key'], t['start'])]
        if covered(logs[node][1], t['start']):
            trials.append(dict(t, node=node, container=container))
        else:
            left_out[f"{node}/{t['label']}"] += 1
    # a pair without its attack has no rate and no set (trial_metrics)
    complete = {t['pair'] for t in trials if t['label'] == 'attack'}
    left_out.update(f"{t['node']}/{t['label']} without its attack" for t in trials if t['pair'] not in complete)
    trials = [t for t in trials if t['pair'] in complete]
    files = lambda name: [str(p) for p in sorted(a.run_root.glob(f'workers/*/segments/*/{name}.jsonl*'))]
    workload_of_pod, pulse, seconds, workload_of, tail_pulse = {}, defaultdict(list), defaultdict(float), {}, defaultdict(list)
    with Pool(a.jobs) as pool:
        for d in pool.imap_unordered(pods, files('tokens')[::10], chunksize=1):
            workload_of_pod.update(d)
        for al, _, _ in pool.imap_unordered(ri.read_tail_decisions, [(f, span[0], span[1], []) for f in files('decisions')], chunksize=1):
            for k, v in al.items():
                pulse[k] += v
        for al, sec, wo in pool.imap_unordered(ri.read_tail_decisions, [(f, *normal, [span]) for f in files('decisions')], chunksize=1):
            for k, v in al.items():
                tail_pulse[k] += v
            for w, v in sec.items():
                seconds[w] += v
            workload_of.update(wo)
    by_container = defaultdict(list)
    for node, (alerts, _, _) in logs.items():
        for x in alerts:
            by_container[(node, x['container'])].append(x)
    pads = sorted({t.get('pad') or 0 for t in trials if t['label'] == 'attack'} - {0})
    out = dict(schema='falco-comparison-v1', protocol='sentinel_pulse/protocol/falco-comparison-v1.json', run=str(a.run_root),
               trials_kept=len(trials), trials_left_out=dict(left_out), arms={}, falco_drop_messages={n: sum(float(cfg['selection_start']) <= t < end for t in v[2]) for n, v in logs.items()},
               tail_covered={n: covered(v[1], normal[0], normal[1] - normal[0]) for n, v in logs.items()})
    times = {k: np.sort(np.asarray(v)) for k, v in pulse.items()}
    at = [live.first_alarm(times.get(t['key'], np.empty(0)), t['start']) for t in trials]
    out['arms']['pulse'] = dict(arm_result(trials, at, pads),
                                burden=live.burden(live.episodes_per_workload(tail_pulse, workload_of, normal, [span]), seconds, a.reps))
    if a.reference:
        ref, got = json.loads(a.reference.read_text())['arms']['system']['burden'], out['arms']['pulse']['burden']
        out['gate'] = dict(episodes=got['episodes'] == ref['episodes'], replica_hours=abs(got['replica_hours'] - ref['replica_hours']) < .01)
    tail = [(n, x) for n, (alerts, _, _) in logs.items() for x in alerts
            if normal[0] <= x['at'] < normal[1] and not live.in_spans(x['at'], [span]) and x['namespace'] == 'production']
    for arm, keep in ARMS.items():
        at = []
        for t in trials:
            hits = [x['at'] for x in by_container[(t['node'], t['container'])] if t['start'] <= x['at'] <= t['start'] + live.HORIZON and keep(x)]
            at.append(min(hits) if hits else None)
        alarms, owner = defaultdict(list), {}
        for _, x in tail:
            if keep(x):
                k = (x['pod'], x['name'])
                alarms[k].append(x['at'])
                owner[k] = workload_of_pod.get(k, 'unmapped')
        episodes = live.episodes_per_workload(alarms, owner, normal, [span])
        sec = dict(seconds) | {w: 0.0 for w in episodes if w not in seconds}
        out['arms'][arm] = dict(arm_result(trials, at, pads), burden=live.burden(episodes, sec, a.reps),
                                tail_rules=Counter(x['rule'] for _, x in tail if keep(x)).most_common(10))
        hit = [x for t in trials if t['label'] == 'attack' for x in by_container[(t['node'], t['container'])]
               if t['start'] <= x['at'] <= t['start'] + live.HORIZON and keep(x)]
        out['arms'][arm]['attack_rules'] = Counter(x['rule'] for x in hit).most_common(10)
        delays = [x['delay'] for x in hit if x['delay'] is not None]
        out['arms'][arm]['line_delay'] = dict(n=len(delays), **({f'p{q}': float(np.percentile(delays, q)) for q in (50, 95)} if delays else {}))
    a.output.write_text(json.dumps(out, indent=1))
    print('kept', len(trials), 'left out', sum(left_out.values()), 'drops', out['falco_drop_messages'], 'tail covered', out['tail_covered'], 'gate', out.get('gate'))
    for arm, v in out['arms'].items():
        p = v['all_rates']
        print(arm, {k: f"{p[k]['hits']}/{p[k]['n']}" for k in ('attack', 'control', 'benign', 'admin', 'lotl', 'eventgen')}, 'p95', p['latency_p95'], 'burden', v['burden']['value'])


if __name__ == '__main__':
    main()
