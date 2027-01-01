#!/usr/bin/env python3
"""Amendment 58 of baseline-comparison-v1: readings of the U-SCAD variants on CB-DS from the scores uscad_a58.py keeps.

    uscad_a58_read.py read --labels cbds-attack-events.npz --out FILE [--parallel 14] NAME=DIR [NAME=DIR ...]
    uscad_a58_read.py test                             synthetic scores only

Two thresholded quantities, each with SPOT (level 0.98, q 1e-4, started on benign held-out windows, no labels):
  windows   the error of a window (as amendments 44 and 57)
  events    the error of every event; a window or recording is anomalous when one of its events is (section 3.4.3: 'if there are
            items in the sequence with an anomaly score greater than the POT threshold')
each started again for every recording ('restart') or running through all test recordings in time ('running').
Units and labels are those of amendment 57. The Pareto tail is fitted again when the number of peaks has grown by 1 %, not at every
single peak: with hundreds of thousands of events the fit no longer moves in between.
"""
# Đọc điểm các biến thể U-SCAD: ngưỡng SPOT trên lỗi của cửa sổ hoặc của từng sự kiện, không dùng nhãn.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import re
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
from baselines.pot import SPOT  # noqa: E402
import uscad_a57_readings as a57  # noqa: E402

GROW = .01


def stream(spot, x, grow=GROW):
    """SPOT.stream with the tail fitted again after every `grow` more peaks (0: after every one). Alarm flags only."""
    flags, x = np.zeros(len(x), bool), np.asarray(x, float)
    peaks, m, alarms = np.concatenate([spot.peaks, np.zeros(1024)]), len(spot.peaks), 0
    gamma, sigma, fitted = spot.gamma, spot.sigma, m
    for i in np.flatnonzero(x > min(spot.t, spot.fallback)):
        s = x[i]
        if s > spot._z(spot.n + int(i) - alarms, m, gamma, sigma):
            flags[i] = True; alarms += 1
        elif s > spot.t:
            if m == len(peaks):
                peaks = np.concatenate([peaks, np.zeros(m)])
            peaks[m] = s - spot.t; m += 1
            if m >= fitted * (1 + grow):
                gamma, sigma = spot._fit(peaks[:m]); fitted = m
    return flags


_d = {}


def _one(job):
    what, name = job
    return name, stream(_d[what], _d['x'][what][name])


def load(folder):
    folder = Path(folder)
    doc = json.loads((folder / 'CB-DS.json').read_text())
    with np.load(folder / 'CB-DS.scores.npz', allow_pickle=False) as z:
        w = {k: z[k] for k in z.files}
    with np.load(folder / 'CB-DS.items.npz', allow_pickle=False) as z:
        part = lambda p: {k[len(p) + 1:]: z[k] for k in z.files if k.startswith(p + ':')}
        item, index, rng = part('item'), part('index'), part('range')
    return doc, w, item, index, rng


def windows_with(flags, index, rng):
    """True for windows [a, e) that hold a flagged event."""
    at = np.sort(index[flags])
    return np.searchsorted(at, rng[:, 1]) > np.searchsorted(at, rng[:, 0])


def read(folder, labels, parallel):
    doc, w, item, index, rng = load(folder)
    tests = sorted(k[5:] for k in w if k.startswith('test/'))
    val = [k for k in w if k.startswith('validation/')]
    recs = {n: (None if doc['recordings'][n]['exploit'] is None else re.sub(r'_\d+$', '', n), a57.window_labels(w[f'test/{n}'], doc['recordings'][n]['exploit'], labels.get(n, np.zeros(0)))) for n in tests}
    x = dict(windows={n: w[f'test/{n}'][:, 1] for n in tests}, events={n: item[f'test/{n}'] for n in tests})
    spots = dict(windows=SPOT(np.concatenate([w[k][:, 1] for k in val]), a57.Q, a57.LEVEL), events=SPOT(np.concatenate([item[k] for k in val]).astype(float), a57.Q, a57.LEVEL))
    order = sorted(tests, key=lambda n: (w[f'test/{n}'][0, 2] if len(w[f'test/{n}']) else 0., n))
    for what in spots:
        x[what][None] = np.concatenate([x[what][n] for n in order])                                  # the running stream
    _d.update(spots, x=x)
    out = dict(settings={k: doc['settings'].get(k) for k in ('points', 'fasttext_dim', 'seed', 'decode')}, epochs=len(doc.get('history') or []), stats=doc.get('stats'), windows=int(sum(len(v) for n, v in x['windows'].items() if n)),
               events=int(sum(len(v) for n, v in x['events'].items() if n)), first_threshold={k: float(s.initial()) for k, s in spots.items()}, readings={})
    jobs = [(what, n) for what in spots for n in [None, *sorted(tests, key=lambda n: -len(x['events'][n]))]]
    with mp.get_context('fork').Pool(parallel) as pool:
        got = dict(zip(jobs, (f for _, f in pool.imap(_one, jobs, chunksize=1))))
    for what in spots:
        sizes = np.cumsum([len(x[what][n]) for n in order])[:-1]
        for mode, flags in (('restart', {n: got[what, n] for n in tests}), ('running', dict(zip(order, np.split(got[what, None], sizes))))):
            if what == 'events':
                flags = {n: windows_with(f, index[f'test/{n}'], rng[f'test/{n}']) for n, f in flags.items()}
            out['readings'][f'{what}, {mode}'] = a57.measures(recs, flags)
    top = lambda want: np.asarray([x['windows'][n].max() if len(x['windows'][n]) else 0. for n in tests if (recs[n][0] is None) == want])
    att, nor = top(False), top(True)
    out.update(auc=float(np.mean([(att > v).mean() + .5 * (att == v).mean() for v in nor])), highest_normal=float(nor.max()), lowest_attack=float(att.min()))
    return out


def run(a):
    began = time.time()
    with np.load(a.labels, allow_pickle=False) as z:
        labels = {k: z[k] for k in z.files if not k.startswith('__')}
    runs = {n: read(p, labels, a.parallel) for n, p in (s.split('=', 1) for s in a.shards)}
    Path(a.out).write_text(json.dumps(dict(protocol='baseline-comparison-v1 amendment 58', paper=a57.PAPER, within=a57.WITHIN, rule=f'SPOT level {a57.LEVEL}, q {a57.Q}, no labels', runs=runs), indent=1))
    for n, r in runs.items():
        print(f"{n}: epochs {r['epochs']}, AUC {r['auc']:.4f}, normal up to {r['highest_normal']:.4f}, attack from {r['lowest_attack']:.4f}")
        for k, m in r['readings'].items():
            u = m['units']
            print(f"   {k:17s} {m['detected']}/{m['attack']} {m['false_alarms']}/{m['normal']} | " + ' | '.join(f"{s} {u[t]['precision']:.3f} {u[t]['recall']:.3f} {u[t]['f1']:.3f}{'*' if u[t]['meets'] else ''}" for s, t in
                  (('count', 'recording'), ('rate', 'recording, by rate'), ('after', 'window, after'), ('process', 'window, process'), ('interval', 'window, interval'))))
    print('seconds', round(time.time() - began))


def test():
    rng = np.random.default_rng(0)
    spot = SPOT(rng.exponential(1., 4000), 1e-3, .98)
    for seed in range(2):
        x = np.random.default_rng(seed + 1).exponential(1. + .3 * seed, 1500)
        assert np.array_equal(stream(spot, x, 0), spot.stream(x)[0]), 'same alarms as SPOT.stream'
        assert abs(int(stream(spot, x).sum()) - int(spot.stream(x)[0].sum())) <= 1
    f = np.zeros(10, bool); f[[2, 7]] = True
    assert windows_with(f, np.arange(5, 15), np.asarray([[0, 7], [5, 8], [8, 12], [11, 13], [13, 20]])).tolist() == [False, True, False, True, False]
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        w, it, doc, lab, t = {}, {}, {}, {}, 0.
        for i in range(-20, 60):
            bad, n = i >= 0 and i % 3 == 0, int(rng.integers(4, 30))
            e = rng.exponential(.01, 16 * (n + 1)) + (np.arange(16 * (n + 1)) % 40 == 0) * (.6 if bad else 0) * (np.arange(16 * (n + 1)) > 8 * n)
            r = np.column_stack([np.arange(n) * 16, np.arange(n) * 16 + 32])
            key = f"{'validation' if i < 0 else 'test'}/{('X' if i % 2 else 'Y') + '_' + str(i) if bad else 'normal_' + str(i)}"
            w[key] = np.column_stack([t + r[:, 1] - 1, [np.sqrt((e[a:b] ** 2).mean()) for a, b in r], t + r[:, 0]])
            it.update({f'item:{key}': e.astype(np.float32), f'index:{key}': np.arange(len(e)), f'range:{key}': r})
            if i >= 0:
                doc[key[5:]] = dict(exploit=t if bad else None)
            if bad:
                lab[key[5:]] = t + np.flatnonzero(e > .5)
            t += 1000
        np.savez(f'{d}/CB-DS.scores.npz', **w); np.savez(f'{d}/CB-DS.items.npz', **it); np.savez(f'{d}/labels.npz', **lab)
        Path(f'{d}/CB-DS.json').write_text(json.dumps(dict(recordings=doc, settings={})))
        run(argparse.Namespace(labels=f'{d}/labels.npz', out=f'{d}/o.json', parallel=2, shards=[f'm={d}']))
        r = json.loads(Path(f'{d}/o.json').read_text())['runs']['m']['readings']
        assert r['events, restart']['detected'] == 20 and r['events, restart']['units']['window, process']['recall'] > .95
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('read'); p.add_argument('--labels', required=True); p.add_argument('--out', required=True); p.add_argument('--parallel', type=int, default=14); p.add_argument('shards', nargs='+')
    sub.add_parser('test')
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a)


if __name__ == '__main__':
    main()
