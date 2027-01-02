#!/usr/bin/env python3
"""Amendment 62 of baseline-comparison-v1: the second filter of U-SCAD as section 3.3.2 writes it, on the saved scores of CB-DS.

    uscad_a62_filter.py run --archive CB-DS.zip --model M.pkl --scores DIR --labels cbds-attack-events.npz --out FILE [--parallel 4]
    uscad_a62_filter.py test                           synthetic data only

The paper gives the model 'the filtered application system call sequence window' (3.4.1) and keeps 13 % of the calls, the windows
around an unfiltered call included (5.3). The implementation accepted one template of 194 as a rule, because condition 4 was read
on the error of single events; the paper writes '(4) Sequence anomaly scores ... are below the 60% percentile'.
Rules for single events (the sequence rules stay as they are, so every window kept here has a saved score):
  event      as before: median error of the template's events at most the 60th percentile of event errors
  sequence   frequent templates whose sequences (training windows that hold them) have a median score at most the 60th percentile of
             training window scores
  frequent   every frequent template (conditions 1 to 3 only)
Windows given to the model:
  around     every window of 256 that holds an unfiltered event, as before
  block      5.3: the block of 128 with an unfiltered event 'and the subsequent 128 events'
No label enters the rules or the threshold (SPOT 0.98 / 1e-4, started on the filtered validation windows, again for each recording).
Control: every window that passes the filter is an alarm, without any model.
"""
# U-SCAD: sửa tầng lọc thứ hai theo đúng điều kiện 4 của bài (điểm của chuỗi), đọc lại từ điểm đã lưu, không học lại.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import re
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import uscad_a57_readings as a57  # noqa: E402
import uscad_a58 as a58  # noqa: E402
from uscad_a58_read import stream  # noqa: E402
from baselines.pot import SPOT  # noqa: E402
from baselines.uscad.detector import gram_keys  # noqa: E402

RULES, SHAPES, BLOCK, STEP = ('event', 'sequence', 'frequent'), ('around', 'block'), 128, 512
_d = {}


def kept(free, ranges, shape):
    """Windows [a, e) the model gets; free: True for events no rule filters."""
    c = np.concatenate([[0], np.cumsum(free)])
    a, e = ranges[:, 0], ranges[:, 1]
    if shape == 'around':
        return c[e] > c[a]
    stop = np.minimum(a + BLOCK, e)
    if len(e):
        stop[-1] = e[-1]                                             # nothing follows the last window
    return c[stop] > c[a]


def clusters(det, rec):
    return np.fromiter((det.templates.cluster_of(t) for t in rec.text), np.int64, len(rec))


def _train(job):
    """Scores of training windows (one per STEP events, no filter) and the templates each holds."""
    import torch
    torch.set_num_threads(1)
    det, rec = _d['det'], a58.decode_blob(job[0], job[1], _d['nine'])
    det.s.threads, det.s.stride, det.s.filtering, det.s.decode = 1, STEP, False, 'teacher'
    w, rng, _, _ = a58.score_items(det, rec)
    k = clusters(det, rec)
    return w[:, 1], [np.unique(k[a:e]) for a, e in rng]


def _masks(job):
    key, name, blob = job
    det, rec = _d['det'], a58.decode_blob(name, blob, _d['nine'])
    ids = np.fromiter((det.type_index.get(x, 0) for x in rec.syscall), np.int64, len(rec))
    seq, k, rng = np.isin(gram_keys(ids, det.s.sequence), det.seq_rules), clusters(det, rec), _d['ranges'][key].astype(np.int64)
    out, share = {}, {}
    for r in RULES:
        free = ~(seq | np.isin(k, _d['rules'][r]))
        for s in SHAPES:
            m = kept(free, rng, s)
            cover = np.zeros(len(rec) + 1, int)
            np.add.at(cover, rng[m, 0], 1); np.add.at(cover, rng[m, 1], -1)
            out[f'{r}, {s}'], share[f'{r}, {s}'] = m, int((np.cumsum(cover)[:-1] > 0).sum())
    return key, out, share, len(rec)


def _flag(job):
    v, n = job
    return v, n, stream(_d['spot'][v], _d['x'][v][n])


def rules(det, scores, held):
    """Accepted templates per reading; scores: training window scores, held: templates in each window."""
    from collections import Counter
    count, recs, by = Counter(), Counter(), {}
    for t, (r, e) in det.text_counts.items():
        c = det.templates.cluster_of(t)
        count[c] += e; recs[c] = max(recs[c], r)
    frequent = {c for c in count if c and count[c] >= det.s.min_count and recs[c] >= det.s.min_recordings}
    for s, ks in zip(scores, held):
        for c in ks.tolist():
            by.setdefault(c, []).append(s)
    limit = float(np.percentile(scores, det.s.accept))
    return dict(event=sorted(det.point_rules), sequence=sorted(c for c in frequent if c in by and np.median(by[c]) <= limit), frequent=sorted(frequent)), limit


def by_rate(recs, flags):
    """Windows with the formula of the HIDS column of table 8: precision = TPR / (TPR + FPR), mean of the scenarios."""
    normal, out = [n for n, (g, _) in recs.items() if g is None], {}
    for l in a57.WINDOW_LABELS:
        rows = []
        for g in sorted({g for g, _ in recs.values()} - {None}):
            c = np.zeros(4, int)
            for n in normal + [n for n, (h, _) in recs.items() if h == g]:
                y, f = recs[n][1][l], flags[n]
                c += [(f & y).sum(), (~f & y).sum(), (f & ~y).sum(), (~f & ~y).sum()]
            t, q = c[0] / max(c[0] + c[1], 1), c[2] / max(c[2] + c[3], 1)
            p = t / (t + q) if t + q else 0.
            rows.append((p, t, 2 * p * t / (p + t) if p + t else 0., q))
        m = dict(zip(('precision', 'recall', 'f1', 'fpr'), map(float, np.mean(rows, 0))))
        out[f'window by rate, {l}'] = dict(m, meets=all(abs(m[k] - v) <= a57.WITHIN for k, v in a57.PAPER.items()))
    return out


def readings(doc, w, masks, labels, parallel):
    tests = sorted(k for k in w if k.startswith('test/'))
    val = [k for k in w if k.startswith('validation/')]
    names = next(iter(masks.values())).keys()
    _d['spot'], _d['x'] = {}, {}
    for v in names:
        _d['spot'][v] = SPOT(np.concatenate([w[k][masks[k][v], 1] for k in val]), a57.Q, a57.LEVEL)
        _d['x'][v] = {k: w[k][masks[k][v], 1] for k in tests}
    with mp.get_context('fork').Pool(parallel) as pool:
        flags = {(v, n): f for v, n, f in pool.imap_unordered(_flag, sorted(((v, k) for v in names for k in tests), key=lambda j: -len(_d['x'][j[0]][j[1]])), chunksize=8)}
    out = {}
    for v in names:
        recs = {}
        for k in tests:
            n, x = k[5:], w[k][masks[k][v]]
            t = doc['recordings'][n]['exploit']
            recs[n] = (None if t is None else re.sub(r'_\d+$', '', n), a57.window_labels(x, t, labels.get(n, np.zeros(0))))
        mine, every = {k[5:]: flags[v, k] for k in tests}, {k[5:]: np.ones(len(_d['x'][v][k]), bool) for k in tests}
        out[v] = dict(windows=int(sum(len(_d['x'][v][k]) for k in tests)), validation_windows=int(sum(masks[k][v].sum() for k in val)), first_threshold=float(_d['spot'][v].initial()),
                      attack_windows={l: int(sum(y[l].sum() for _, y in recs.values())) for l in a57.WINDOW_LABELS},
                      model=a57.measures(recs, mine), control=a57.measures(recs, every))
        out[v]['model']['units'].update(by_rate(recs, mine)); out[v]['control']['units'].update(by_rate(recs, every))
    return out


def show(out):
    for v, r in out['readings'].items():
        s = out['share'][v]
        print(f"{v:18s} rules {len(out['rules'][v.split(',')[0]])}, events to the model: normal {s['normal']:.3f} attack {s['attack']:.3f}, windows {r['windows']}, validation {r['validation_windows']}")
        for who in ('model', 'control'):
            m = r[who]; u = m['units']
            print(f"   {who:8s}{m['detected']}/{m['attack']} {m['false_alarms']}/{m['normal']} | " + ' | '.join(f"{t} {u[t]['precision']:.3f} {u[t]['recall']:.3f} {u[t]['f1']:.3f}{'*' if u[t]['meets'] else ''}" for t in u))


def run(a):
    import cloudpickle
    began, loaded = time.time(), cloudpickle.loads(Path(a.model).read_bytes())          # our own checkpoint
    det, info, folder = loaded[0], loaded[1] if isinstance(loaded[1], dict) else {}, Path(a.scores)
    if info.get('half'):
        raise SystemExit('the variant with half of the normal recordings needs its own training list')
    doc = json.loads((folder / 'CB-DS.json').read_text())
    with np.load(folder / 'CB-DS.scores.npz', allow_pickle=False) as z:
        w = {k: z[k] for k in z.files}
    with np.load(folder / 'CB-DS.items.npz', allow_pickle=False) as z:
        ranges = {k[6:]: z[k] for k in z.files if k.startswith('range:')}
    with np.load(a.labels, allow_pickle=False) as z:
        labels = {k: z[k] for k in z.files if not k.startswith('__')}
    _d.update(det=det, nine='nine' in getattr(det, 'points', ()), ranges=ranges)
    ctx = mp.get_context('fork')
    with ctx.Pool(a.parallel) as pool:
        got = list(pool.imap_unordered(_train, ((n, b) for _, n, b in a58.blobs(a.archive, ('training',))), chunksize=1))
    scores, held = np.concatenate([s for s, _ in got]), [k for _, ks in got for k in ks]
    _d['rules'], limit = rules(det, scores, held)
    print('training windows', len(scores), 'limit', round(limit, 5), {k: len(v) for k, v in _d['rules'].items()}, round(time.time() - began), 's', flush=True)
    masks, share = {}, {}
    with ctx.Pool(a.parallel) as pool:
        jobs = ((k, n, b) for s, n, b in a58.blobs(a.archive, ('validation', 'test-normal', 'test-normal_and_attack')) for k in [('validation/' if s == 'validation' else 'test/') + n] if k in w)
        for key, m, c, n in pool.imap_unordered(_masks, jobs, chunksize=1):
            assert m['event, around'].all(), 'the filter of the saved scores'
            masks[key] = m
            if key.startswith('test/'):
                g = share.setdefault('normal' if doc['recordings'][key[5:]]['exploit'] is None else 'attack', dict(all=0))
                g['all'] += n
                for v, x in c.items():
                    g[v] = g.get(v, 0) + x
    assert masks.keys() == w.keys()
    out = dict(protocol='baseline-comparison-v1 amendment 62', model=a.model, settings=doc['settings'], training_windows=len(scores), limit=limit, rules=_d['rules'],
               share={v: {g: s[v] / s['all'] for g, s in share.items()} for v in next(iter(masks.values()))}, readings=readings(doc, w, masks, labels, a.parallel), seconds=round(time.time() - began))
    Path(a.out).write_text(json.dumps(out, indent=1, default=float))
    show(out)
    print('seconds', round(time.time() - began))


def test():
    free = np.zeros(700, bool); free[300] = True
    r = np.asarray([[0, 256], [128, 384], [256, 512], [384, 640], [444, 700]])
    assert kept(free, r, 'around').tolist() == [False, True, True, False, False] and kept(free, r, 'block').tolist() == [False, False, True, False, False]
    free[:] = False; free[690] = True
    assert kept(free, r, 'block').tolist() == [False, False, False, False, True] and len(kept(free, r[:0], 'block')) == 0

    class T:
        s = type('S', (), dict(min_count=10, min_recordings=2, accept=60.))
        point_rules, text_counts = {1}, {'a': (5, 100), 'b': (5, 50), 'c': (1, 90), 'd': (4, 20), 'e': (3, 4)}
        templates = type('M', (), dict(cluster_of=staticmethod(lambda t: 'abcde'.index(t) + 1)))
    got, limit = rules(T, np.asarray([1., 2., 3., 4., 9.]), [np.asarray(x) for x in ([1, 2], [1, 2], [1, 3], [1], [4, 1])])
    assert got == dict(event=[1], sequence=[1, 2], frequent=[1, 2, 4]) and 3 <= limit <= 4
    rng = np.random.default_rng(0)
    w, masks, doc, lab = {}, {}, {}, {}
    for i in range(-30, 90):
        bad, n = i >= 0 and i % 3 == 0, 30
        key = ('validation/' if i < 0 else 'test/') + (f"{'X' if i % 2 else 'Y'}_{i}" if bad else f'normal_{i}')
        t = i * 1000.; x = rng.exponential(.01, n); hit = np.arange(n) >= 25
        if bad:
            x[hit] += .5; lab[key[5:]] = t + np.arange(25, 30)
        w[key] = np.column_stack([t + np.arange(n) + .5, x, t + np.arange(n) - .5])
        masks[key] = {'all': np.ones(n, bool), 'strict': hit | (np.arange(n) < 20)}
        if i >= 0:
            doc[key[5:]] = dict(exploit=t if bad else None)
    o = readings(dict(recordings=doc), w, masks, lab, 2)
    u = by_rate({'a': ('X', {k: np.asarray([True, True, False, False]) for k in a57.WINDOW_LABELS}), 'n': (None, {k: np.zeros(4, bool) for k in a57.WINDOW_LABELS})}, {'a': np.asarray([True, False, True, False]), 'n': np.asarray([True, False, False, False])})['window by rate, process']
    assert abs(u['recall'] - .5) < 1e-12 and abs(u['fpr'] - 2 / 6) < 1e-12 and abs(u['precision'] - .6) < 1e-12
    assert o['all']['model']['units']['window, process']['recall'] > .99 and o['strict']['windows'] == 90 * 25 and o['all']['control']['units']['window, process']['precision'] < .2
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('run'); p.add_argument('--parallel', type=int, default=4)
    for k in ('archive', 'model', 'scores', 'labels', 'out'):
        p.add_argument('--' + k, required=True)
    sub.add_parser('test')
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a)


if __name__ == '__main__':
    main()
