#!/usr/bin/env python3
"""Amendment 24 of baseline-comparison-v1: the best DeSFAM configuration that keeps the paper's EMA threshold, on DongTing.

    desfam_dongting_a24.py --data DIR --out DIR [--threads 4] [--parallel 2] [--rounds 3] [--lengths 5,10,15]

Data, cut, split and feedback loop as amendment 15; components min-max scaled (baselines/desfam/minmax.py). Four arms:
windows of 15 or of 5/10/15 under one threshold (Algorithm 2), first model or model after the feedback loop. Per arm:
alpha, T0 source (V: scaled VAE error, A: fused score; 99.5th percentile over the scored windows of S), EMA update
(unflagged: Algorithm 2; every: equation 3) and k. Bypassed windows are neither flagged nor used in the EMA. The choice
uses balanced accuracy on the DTDS-validation attacks + S; DTDS-test is computed for the chosen configurations only.
"""
# Amendment 24: tìm cấu hình DeSFAM tốt nhất có giữ ngưỡng EMA của bài, trên DongTing; chọn bằng validation.
import argparse
import json
import multiprocessing as mp
import multiprocessing.connection
import os
from pathlib import Path
import sys
import time

import cloudpickle
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a15 as a15  # noqa: E402
from desfam_dongting import CUT, KS, load  # noqa: E402
from desfam_dongting_a23 import stream_order  # noqa: E402
from reproduction_check_a19 import at_share  # noqa: E402
from baselines.desfam.minmax import MinMaxDeSFAM  # noqa: E402
from compare_detectors import overrides  # noqa: E402

ALPHAS = (0.25, 0.5, 0.7, 0.85)          # both models take part; 0 and 1 would drop one of them
SOURCES, UPDATES = ('V', 'A'), ('unflagged', 'every')
CFG = [(al, s, u) for al in ALPHAS for s in SOURCES for u in UPDATES]
BETA, TMIN = 0.9, 0.5


def ema(A, start, t0, every):
    """Flags of many configurations at once. A: (windows, configurations), NaN = bypassed; T restarts at each `start`;
    every: per configuration, update after flagged windows too."""
    out, first = np.zeros(A.shape, bool), np.zeros(len(A), bool)
    first[start] = True
    T = t0.copy()
    for i, a in enumerate(A):
        if first[i]:
            T = t0.copy()
        if a[0] != a[0]:
            continue
        out[i] = hit = a > T
        T = np.where(hit & ~every, T, np.maximum(TMIN, BETA * T + (1 - BETA) * a))
    return out


def fit_one(L, train, sel, feedback, rounds, kw, path):
    models = []

    class Recorder(MinMaxDeSFAM):
        def fit_sequences(self, *a):
            super().fit_sequences(*a)
            models.append(self)
            return self
    a15.DeSFAM = Recorder
    _, _, log = a15.fit_with_feedback(L, train, sel, feedback, rounds, kw)
    part = path.with_suffix('.part')
    part.write_bytes(cloudpickle.dumps((models[0], models[-1], log)))
    os.replace(part, path)


def fit_all(lengths, train, sel, feedback, rounds, kw, directory, parallel):
    paths = {L: directory / f'length-{L}.pkl' for L in lengths}
    todo, running = [L for L in lengths if not paths[L].exists()], {}
    ctx = mp.get_context('fork')
    while todo or running:
        while todo and len(running) < parallel:
            L = todo.pop()                       # longest windows first
            running[L] = ctx.Process(target=fit_one, args=(L, train, sel, feedback, rounds, kw, paths[L]))
            running[L].start()
        mp.connection.wait([p.sentinel for p in running.values()])
        for L in [L for L, p in running.items() if p.exitcode is not None]:
            if running.pop(L).exitcode:
                raise SystemExit(f'length {L} failed')
    return {L: cloudpickle.loads(paths[L].read_bytes()) for L in lengths}        # written by fit_one only


def scores(det, seqs):
    """Per sequence, (windows, 2) scaled components with NaN where the window is bypassed."""
    parts = [det.windows(det.encode(n), None) for n in seqs]
    v, f, scored = det.scaled_components(*(np.concatenate([p[i] for p in parts]) for i in range(3)))
    x = np.column_stack([v, f])
    x[~scored] = np.nan
    return np.split(x, np.cumsum([len(p[0]) for p in parts])[:-1])


def t0s_of(sel_scores):
    """T0 of every configuration from the windows of S, all lengths pooled."""
    x = np.concatenate([w for per in sel_scores for w in per])
    x = x[~np.isnan(x[:, 0])]
    return np.asarray([np.percentile(x[:, 0] if s == 'V' else al * x[:, 0] + (1 - al) * x[:, 1], 99.5) for al, s, _ in CFG])


def shares(per_length, names, lengths, t0):
    """(sequences, configurations): share of flagged windows, all lengths merged in stream order."""
    merged = [np.concatenate(ws)[stream_order(n, lengths, 3)] for n, *ws in zip(names, *per_length)]
    n = np.asarray([len(m) for m in merged])
    x = np.concatenate(merged)
    A = np.column_stack([al * x[:, 0] + (1 - al) * x[:, 1] for al, _, _ in CFG])
    start = np.r_[0, np.cumsum(n)[:-1]]
    fl = ema(A, start, t0, np.asarray([u == 'every' for _, _, u in CFG]))
    return np.add.reduceat(fl.astype(float), start, 0) / n[:, None]


def result(share, y, k):
    p = share > 0 if k == 0 else share >= k
    tpr, fpr = float(p[y].mean()), float(p[~y].mean())
    return dict(at_paper_share=at_share(tpr, fpr), **{k: v for k, v in at_share(tpr, fpr, float(y.mean())).items() if k in ('f1', 'precision', 'accuracy')},
                recall=tpr, fpr=fpr, balanced_accuracy=(tpr + 1 - fpr) / 2, tp=int(p[y].sum()), fp=int(p[~y].sum()),
                attack=int(y.sum()), benign=int((~y).sum()))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--data', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--threads', type=int, default=4); ap.add_argument('--parallel', type=int, default=2)
    ap.add_argument('--rounds', type=int, default=3); ap.add_argument('--lengths', default='5,10,15')
    ap.add_argument('--set', action='append')
    a = ap.parse_args()
    data, out, began = Path(a.data), Path(a.out), time.time()
    out.mkdir(parents=True, exist_ok=True)
    lengths = [int(x) for x in a.lengths.split(',')]
    part = {}
    for sid, (cls, label, names) in sorted(load(data, data / 'inner')[0].items()):
        part.setdefault(cls, []).append((sid, label == 'Attach', names))
    print(json.dumps(dict(loaded=round(time.time() - began))), flush=True)
    train = [(n, None) for _, att, n in part['DTDS-train'] if not att]
    vb = {sid: n for sid, att, n in part['DTDS-validation'] if not att}
    fb, sl = a15.split_benign(vb)
    sel, keep = [vb[i] for i in sl], set(sl)
    sets = {'selection': [(att, n) for sid, att, n in part['DTDS-validation'] if att or sid in keep],
            'test': [(att, n) for _, att, n in part['DTDS-test']]}
    names = {c: [n for _, n in s] for c, s in sets.items()}
    ys = {c: np.asarray([att for att, _ in s]) for c, s in sets.items()}
    models = fit_all(lengths, train, [(n, None) for n in sel], [(vb[i], None) for i in fb], a.rounds,
                     dict(threads=a.threads, **overrides(a.set)), out, a.parallel)
    print(json.dumps(dict(fitted=round(time.time() - began))), flush=True)
    arms, ready = {}, {}
    for stage, which in (('first', 0), ('feedback', 1)):
        comp = {c: {L: scores(models[L][which], names[c]) for L in lengths} for c in names}
        sels = {L: scores(models[L][which], sel) for L in lengths}
        for ls in ([lengths[-1]], lengths):
            arm = f"{stage}-{'+'.join(map(str, ls))}"
            t0 = t0s_of([sels[L] for L in ls])
            sh = shares([comp['selection'][L] for L in ls], names['selection'], ls, t0)
            grid = [dict(alpha=al, t0_from=s, update=u, k=k, t0=float(t0[c]), column=c, selection=result(sh[:, c], ys['selection'], k))
                    for c, (al, s, u) in enumerate(CFG) for k in KS]
            best = max(grid, key=lambda g: (round(g['selection']['balanced_accuracy'], 6), -abs(g['alpha'] - .7),
                                            g['t0_from'] == 'V', g['update'] == 'unflagged', -g['k']))
            arms[arm] = dict(chosen=best, grid=grid)
            ready[arm] = ([comp['test'][L] for L in ls], ls, t0)
            print(json.dumps({arm: best}), flush=True)
    for arm, (c, ls, t0) in ready.items():                        # after every choice is fixed
        b = arms[arm]['chosen']
        arms[arm]['test'] = result(shares(c, names['test'], ls, t0)[:, b['column']], ys['test'], b['k'])
        print(json.dumps({arm: arms[arm]['test']}), flush=True)
    overall = max(arms, key=lambda m: round(arms[m]['chosen']['selection']['balanced_accuracy'], 6))
    doc = dict(protocol='baseline-comparison-v1 amendment 24', cut=CUT, overall=overall, arms=arms,
               feedback_log={str(L): m[2] for L, m in models.items()}, seconds=round(time.time() - began),
               f1_gate=bool(abs(arms[overall]['test']['f1'] - .92) <= .03))
    (out / 'dongting-a24-summary.json').write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps(dict(overall=overall, chosen=arms[overall]['chosen'], test=arms[overall]['test'], f1_gate=doc['f1_gate'])), flush=True)


if __name__ == '__main__':
    main()
