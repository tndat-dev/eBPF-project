#!/usr/bin/env python3
"""Rule without a model on the live run (protocol exec-rule-baseline-v1): session programs that were never learnt.

E1: a session program of the window is not in the workload's learnt set; E2: not in the cluster's learnt set; E0: any
session event. Trials, sets, horizon and burden are those of live_results.py; the alert path's own tail burden is
recomputed from the decisions as a gate.

    exec_rule_baseline.py --run-root RUN --learn CAPTURE START END [--learn ...] --output out.json [--jobs 6] \
        [--rca-db context.sqlite3] [--reference pulse-live-final.json]
"""
# Luật không ML trên lượt live: chương trình trong phiên exec mà workload (E1) hoặc cụm (E2) chưa từng học; E0 = mọi sự kiện phiên.
import argparse
from collections import defaultdict
import json
from multiprocessing import Pool
from pathlib import Path
import sqlite3
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_pulse.common import open_sealed  # noqa: E402
import live_attribution as la  # noqa: E402
import rule_intent as ri  # noqa: E402

live = la.live
RULES = ('E0', 'E1', 'E2')


def session_windows(path):
    """(window line fields, set of program hashes) of the windows that hold session events."""
    with open_sealed(Path(path)) as stream:
        for line in stream:
            if '"session_prog":[[' in line:
                w = json.loads(line)
                yield w, {int(g[5]) for g in w['session_prog']}


def learn(job):
    path, lo, hi = job
    out = defaultdict(set)
    for w, programs in session_windows(path):
        if lo <= w['window_end'] < hi:
            out[w['workload_key']] |= programs
    return dict(out)


def fired(workload, programs, per_workload, pooled):
    """Rules that fire on one window."""
    out = ['E0'] if programs else []
    if programs - per_workload.get(workload, set()):
        out.append('E1')
    if programs - pooled:
        out.append('E2')
    return out


def score(job):
    path, per_workload, pooled = job
    out = {r: defaultdict(list) for r in RULES}
    for w, programs in session_windows(path):
        for r in fired(w['workload_key'], programs, per_workload, pooled):
            out[r][(w['pod_uid'], w['container_name'])].append(w['window_end'])
    return {r: dict(v) for r, v in out.items()}


def results(trials, alarms, workload_of, seconds, normal, spans, reps):
    times = {k: np.sort(np.asarray(v)) for k, v in alarms.items()}
    at = [live.first_alarm(times.get(t['key'], np.empty(0)), t['start']) for t in trials]
    # a container without a tail decision has no replica-seconds and cannot add an episode to the burden
    tail = {k: v for k, v in alarms.items() if k in workload_of}
    pads = sorted({t.get('pad') or 0 for t in trials if t['label'] == 'attack'} - {0})
    everything = lambda rate: rate is not None
    return dict(primary=live.trial_metrics(trials, at, lambda rate: rate in live.PRIMARY), all_rates=live.trial_metrics(trials, at, everything),
                dilution={(f'pad{p}' if p > 0 else f'onoff{-p}'): live.trial_metrics(trials, at, everything, pad=p) for p in pads},
                recall_by_rate=live.by_field(trials, at, 'rate'), admin_by_command=live.by_field(trials, at, 'command', 'admin'),
                eventgen_by_action=live.by_field(trials, at, 'command', 'eventgen'),
                burden=live.burden(live.episodes_per_workload(tail, workload_of, normal, spans), seconds, reps))


def first_seen_in_tail(db, normal, spans):
    con = sqlite3.connect(f'file:{db}?mode=ro', uri=True)
    rows = con.execute('select workload, binary, first_seen from binaries').fetchall()
    con.close()
    new = [(w, b) for w, b, t in rows if normal[0] <= t < normal[1] and not live.in_spans(t, spans)]
    return dict(pairs_in_database=len(rows), first_seen_in_tail=len(new), workloads=len({w for w, _ in new}))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run-root', type=Path, required=True)
    ap.add_argument('--learn', nargs=3, action='append', required=True, metavar=('CAPTURE', 'START', 'END'))
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--jobs', type=int, default=6)
    ap.add_argument('--reps', type=int, default=10000)
    ap.add_argument('--rca-db', type=Path)
    ap.add_argument('--reference', type=Path)
    a = ap.parse_args()
    files = lambda root, name: [str(p) for p in sorted(Path(root).glob(f'workers/*/segments/*/{name}.jsonl*'))]
    cfg = json.loads((a.run_root / 'CONFIG.json').read_text())
    normal = (float(cfg['selection_end']), float(cfg['selection_start']) + float(cfg['seconds']))
    spans = [live.campaign_span(a.run_root / live.CAMPAIGN)]
    trials = live.load_trials(a.run_root / live.CAMPAIGN)
    per_workload, alarms = defaultdict(set), {r: defaultdict(list) for r in RULES}
    system, seconds, workload_of = defaultdict(list), defaultdict(float), {}
    with Pool(a.jobs) as pool:
        for d in pool.imap_unordered(learn, [(f, float(lo), float(hi)) for c, lo, hi in a.learn for f in files(c, 'tokens')], chunksize=1):
            for w, p in d.items():
                per_workload[w] |= p
        per_workload, pooled = dict(per_workload), set().union(*per_workload.values())
        print('learnt', len(per_workload), 'workloads', len(pooled), 'programs', flush=True)
        for d in pool.imap_unordered(score, [(f, per_workload, pooled) for f in files(a.run_root, 'tokens')], chunksize=1):
            for r in RULES:
                for k, v in d[r].items():
                    alarms[r][k] += v
        print('scored', flush=True)
        for al, sec, wo in pool.imap_unordered(ri.read_tail_decisions, [(f, *normal, spans) for f in files(a.run_root, 'decisions')], chunksize=1):
            for k, v in al.items():
                system[k] += v
            for w, v in sec.items():
                seconds[w] += v
            workload_of.update(wo)
    gate = live.burden(live.episodes_per_workload(system, workload_of, normal, spans), seconds, a.reps)
    out = dict(schema='exec-rule-baseline-v1', protocol='sentinel_pulse/protocol/exec-rule-baseline-v1.json', run=str(a.run_root),
               learn=a.learn, learnt=dict(workloads=len(per_workload), programs=len(pooled), per_workload={w: len(p) for w, p in per_workload.items()}),
               alert_path_tail=gate, rules={})
    for r in RULES:
        out['rules'][r] = results(trials, alarms[r], workload_of, seconds, normal, spans, a.reps)
    if a.rca_db:
        out['rca_binaries'] = first_seen_in_tail(a.rca_db, normal, spans)
    if a.reference:
        ref = json.loads(a.reference.read_text())['arms']['system']
        out['reference'] = {k: ref[k] for k in ('primary', 'all_rates', 'dilution', 'burden')}
        out['gate'] = dict(episodes=gate['episodes'] == ref['burden']['episodes'], replica_hours=abs(gate['replica_hours'] - ref['burden']['replica_hours']) < .01)
    a.output.write_text(json.dumps(out, indent=1))
    for r, v in out['rules'].items():
        p = v['primary']
        print(r, {k: f"{p[k]['hits']}/{p[k]['n']}" for k in ('attack', 'control', 'benign', 'admin', 'lotl', 'eventgen')}, 'p95', p['latency_p95'], 'burden', v['burden']['value'])
    print('gate', out.get('gate'), gate)


if __name__ == '__main__':
    main()
