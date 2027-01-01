#!/usr/bin/env python3
"""Amendment 57 of baseline-comparison-v1: U-SCAD on CB-DS counted in every way its paper supports, from saved scores.

    uscad_a57_readings.py read --labels cbds-attack-events.npz --out FILE [--parallel 4] NAME=PATH/CB-DS.json [...]
    uscad_a57_readings.py test                         synthetic scores only

Threshold: SPOT, level 0.98, q 1e-4, started on the benign validation windows, no labels. 'restart': started again for every
recording (amendment 46). 'running': one stream over all test recordings in the order of their time, as a detector meets them.
Units and labels (P, R, F1 as the mean of the nine scenarios, each with every normal recording):
  recording            counts, TP / (TP + FP)
  recording, by rate   TPR / (TPR + FPR): how the CB-DS paper gets the HIDS column that table 8 prints, and how CHIDS is gated here
  window, after        every analysed window of an attack recording that ends after the exploit time of the archive
  window, process      windows that hold an event of a process no normal training recording has
  window, interval     windows that overlap the time from the first to the last such event (KAS-DS labels spans of time)
"""
# Đọc lại điểm U-SCAD trên CB-DS theo mọi cách đếm mà bài báo cho phép; không học lại, không dùng nhãn để đặt ngưỡng.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import re
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
from baselines.pot import SPOT  # noqa: E402

PAPER, WITHIN, LEVEL, Q = dict(precision=.989, recall=.994, f1=.991), .03, .98, 1e-4
WINDOW_LABELS = ('after', 'process', 'interval')


def prf(tp, fp, fn):
    return dict(precision=tp / (tp + fp) if tp + fp else 0., recall=tp / (tp + fn) if tp + fn else 0., f1=2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.)


def window_labels(w, exploit, events):
    """w: rows [end, score, first event time] in time order."""
    if exploit is None:
        return {k: np.zeros(len(w), bool) for k in WINDOW_LABELS}
    return dict(after=w[:, 0] > exploit,
                process=np.searchsorted(events, w[:, 0], 'right') > np.searchsorted(events, w[:, 2], 'left'),
                interval=(w[:, 2] <= events[-1]) & (w[:, 0] >= events[0]) if len(events) else np.zeros(len(w), bool))


def measures(recs, flags):
    """recs: name -> (scenario or None, {label: bool per window}); flags: name -> bool per window."""
    groups, out = {}, {}
    for n, (g, _) in recs.items():
        groups.setdefault(g, []).append(n)
    normal = groups.pop(None)
    hit = {n: bool(f.any()) for n, f in flags.items()}
    fp, rows = sum(hit[n] for n in normal), {}
    for g, names in groups.items():
        tp = sum(hit[n] for n in names)
        tpr, fpr = tp / len(names), fp / len(normal)
        p = tpr / (tpr + fpr) if tpr + fpr else 0.
        rows[g] = {'recording': prf(tp, fp, len(names) - tp), 'recording, by rate': dict(precision=p, recall=tpr, f1=2 * p * tpr / (p + tpr) if p + tpr else 0.)}
        for k in WINDOW_LABELS:
            c = np.zeros(3, int)
            for n in names + normal:
                y, f = recs[n][1][k], flags[n]
                c += [(f & y).sum(), (f & ~y).sum(), (~f & y).sum()]
            rows[g][f'window, {k}'] = prf(*c.tolist())
    for unit in next(iter(rows.values())):
        m = {k: float(np.mean([r[unit][k] for r in rows.values()])) for k in PAPER}
        out[unit] = dict(m, within={k: abs(m[k] - v) <= WITHIN for k, v in PAPER.items()}, per_scenario={g: [round(r[unit][k], 4) for k in PAPER] for g, r in sorted(rows.items())})
        out[unit]['meets'] = all(out[unit]['within'].values())
    return dict(detected=sum(hit[n] for v in groups.values() for n in v), attack=sum(map(len, groups.values())), false_alarms=fp, normal=len(normal), units=out)


def read(shard, labels, pool):
    doc = json.loads(Path(shard).read_text())
    with np.load(Path(shard).with_name('CB-DS.scores.npz'), allow_pickle=False) as z:
        val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/')])
        tests = {n: z[f'test/{n}'] if f'test/{n}' in z.files else np.zeros((0, 3)) for n in doc['recordings']}
    recs = {n: (None if r['exploit'] is None else re.sub(r'_\d+$', '', n), window_labels(tests[n], r['exploit'], labels.get(n, np.zeros(0)))) for n, r in doc['recordings'].items()}
    spot = SPOT(val, Q, LEVEL)
    names = sorted(tests, key=lambda n: -len(tests[n]))
    restart = dict(zip(names, (f for f, _ in pool.imap(spot.stream, [tests[n][:, 1] for n in names]))))
    order = sorted(tests, key=lambda n: (tests[n][0, 2] if len(tests[n]) else 0., n))                 # the time the recording starts
    flags, z = spot.stream(np.concatenate([tests[n][:, 1] for n in order]))
    running = dict(zip(order, np.split(flags, np.cumsum([len(tests[n]) for n in order])[:-1])))
    return dict(settings={k: doc['settings'].get(k) for k in ('fasttext_dim', 'seed', 'per_field', 'unit_vectors', 'decode')}, windows=int(sum(map(len, tests.values()))), first_threshold=float(spot.initial()),
                last_threshold_running=float(z[-1]), attack_windows={k: int(sum(y[k].sum() for _, y in recs.values())) for k in WINDOW_LABELS},
                restart=measures(recs, restart), running=measures(recs, running))


def run(a):
    with np.load(a.labels, allow_pickle=False) as z:
        labels = {k: z[k] for k in z.files if not k.startswith('__')}
    with mp.get_context('fork').Pool(a.parallel) as pool:
        runs = {n: read(p, labels, pool) for n, p in (s.split('=', 1) for s in a.shards)}
    both = {f'{mode} | {u}': all(r[mode]['units'][u]['meets'] for r in runs.values()) for mode in ('restart', 'running') for u in next(iter(runs.values()))[mode]['units']}
    Path(a.out).write_text(json.dumps(dict(protocol='baseline-comparison-v1 amendment 57', paper=PAPER, within=WITHIN, rule=f'SPOT level {LEVEL}, q {Q}, no labels', meets_in_every_model=both, runs=runs), indent=1))
    for n, r in runs.items():
        for mode in ('restart', 'running'):
            m = r[mode]
            print(f"{n} {mode}: {m['detected']}/{m['attack']}, false alarms {m['false_alarms']}/{m['normal']}")
            for u, v in m['units'].items():
                print(f"   {u:20s} P {v['precision']:.3f} R {v['recall']:.3f} F1 {v['f1']:.3f} {'meets' if v['meets'] else ''}")
    print('meets in every model:', [k for k, v in both.items() if v])


def test():
    rng = np.random.default_rng(0)
    w = np.column_stack([np.arange(1., 11), rng.random(10), np.arange(10.)])                         # windows [i, i + 1]
    y = window_labels(w, 4.5, np.asarray([3.2, 3.4, 6.5]))
    assert y['after'].tolist() == [e > 4.5 for e in w[:, 0]] and np.flatnonzero(y['process']).tolist() == [3, 6] and np.flatnonzero(y['interval']).tolist() == [3, 4, 5, 6]
    assert not any(v.any() for v in window_labels(w, None, None).values())
    off, on = np.zeros(4, bool), np.asarray([False, True, True, False])
    lab = lambda v: {k: v for k in WINDOW_LABELS}
    recs = {'a_1': ('a', lab(on)), 'a_2': ('a', lab(on)), **{f'n{i}': (None, lab(off)) for i in range(10)}}
    m = measures(recs, {**{n: off for n in recs}, 'a_1': on, 'a_2': np.asarray([True, True, True, False]), 'n3': np.asarray([True, False, False, False])})
    u = m['units']
    assert (m['detected'], m['false_alarms']) == (2, 1) and abs(u['recording']['precision'] - 2 / 3) < 1e-12 and abs(u['recording, by rate']['precision'] - 1 / 1.1) < 1e-12
    assert abs(u['window, after']['precision'] - 4 / 6) < 1e-12 and u['window, after']['recall'] == 1 and not u['recording']['meets']
    import tempfile
    with tempfile.TemporaryDirectory() as d:                                                          # files as compare_detectors writes them
        t, arr, doc, lab = 0., {}, {}, {}
        for i in range(60):
            bad, n = i % 3 == 0, int(rng.integers(5, 40))
            s, e = rng.exponential(.01, n) + (0.5 if bad else 0) * (np.arange(n) > n // 2), t + np.arange(1, n + 1)
            name = f"{'X' if i % 2 else 'Y'}_{i}" if bad else f'normal_{i}'
            arr[f'test/{name}'] = np.column_stack([e, s, e - 2]); doc[name] = dict(exploit=t if bad else None)
            if bad:
                lab[name] = e[n // 2 + 1:] - .5
            t += 100
        arr['validation/00000'] = np.column_stack([np.arange(3000.), rng.exponential(.01, 3000), np.arange(3000.)])
        np.savez(Path(d) / 'CB-DS.scores.npz', **arr); np.savez(Path(d) / 'labels.npz', **lab)
        (Path(d) / 'CB-DS.json').write_text(json.dumps(dict(recordings=doc, settings={})))
        run(argparse.Namespace(labels=f'{d}/labels.npz', out=f'{d}/out.json', parallel=2, shards=[f'm={d}/CB-DS.json']))
        r = json.loads((Path(d) / 'out.json').read_text())['runs']['m']
        assert r['restart']['detected'] == 20 and r['restart']['units']['window, process']['recall'] > .95
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('read'); p.add_argument('--labels', required=True); p.add_argument('--out', required=True); p.add_argument('--parallel', type=int, default=4); p.add_argument('shards', nargs='+')
    sub.add_parser('test')
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a)


if __name__ == '__main__':
    main()
