#!/usr/bin/env python3
"""Amendment 30 of baseline-comparison-v1: is the DeSFAM configuration of amendment 25 a real reproduction on DongTing?

    reproduction_check_a30.py --data DONGTING --models DIR --out DIR [--parallel 3]

DIR (models) holds length-5/10/15.pkl of amendment 24. Two defects are measured: the threshold starts at T0 far below the
floor T_min, so the first scored window of a sequence is always flagged; and min-max scaling by the largest training error
leaves almost nothing of the VAE. Controls without any model are scored beside it. Then the corrected grid: threshold
starting at max(T0, T_min), scale M (min-max) or P (training minimum to 99.5th percentile, not clipped), chosen on
validation; DTDS-test only for the choice and the paper's literal point.
"""
# Kiểm lại DeSFAM trên DongTing: phần nào của F1 0,926 là do cách khởi đầu ngưỡng, và cấu hình đã sửa đạt bao nhiêu.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys
import time

import cloudpickle
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a15 as a15  # noqa: E402
import desfam_dongting_a24 as a24  # noqa: E402
from desfam_dongting import KS, load  # noqa: E402
from desfam_dongting_a23 import stream_order  # noqa: E402

LENGTHS, TMIN = (5, 10, 15), 0.5
CFG = [(al, s, u) for al in a24.ALPHAS for s in ('V', 'A') for u in ('unflagged', 'every')]
_sets = {}


def raw_one(job):
    """Raw components of one window length for every set: {set: [(windows, 2) per sequence]}, NaN = bypassed; its scales."""
    L, path = job
    import torch
    torch.set_num_threads(4)
    det = cloudpickle.loads(Path(path).read_bytes())[1]                          # after the feedback loop; own file
    out = {}
    for name, seqs in _sets.items():
        parts = [det.windows(det.encode(n), None) for n in seqs]
        v, f, scored = det.raw_components(*(np.concatenate([p[i] for p in parts]) for i in range(3)))
        x = np.column_stack([v, f]); x[~scored] = np.nan
        out[name] = np.split(x, np.cumsum([len(p[0]) for p in parts])[:-1])
    return L, out, dict(lo=np.asarray(det.lo), hi=np.asarray(det.hi), p995=np.asarray([det.c_vae, det.c_if]))


def scaled(x, sc, scale):
    if scale == 'M':
        return np.clip((x - sc['lo']) / (sc['hi'] - sc['lo']), 0, 1)
    return (x - sc['lo']) / (sc['p995'] - sc['lo'])


def merge(raw, scales, scale, lengths, names):
    """All windows of the set in stream order (windows, 2), first window of each sequence, windows per sequence."""
    m = [np.concatenate([scaled(raw[L][i], scales[L], scale) for L in lengths])[stream_order(n, lengths, 3)] for i, n in enumerate(names)]
    n = np.asarray([len(x) for x in m])
    return np.concatenate(m), np.r_[0, np.cumsum(n)[:-1]], n


def flag_shares(x, start, n, t0, cfg=CFG):
    A = np.column_stack([al * x[:, 0] + (1 - al) * x[:, 1] for al, _, _ in cfg])
    fl = a24.ema(A, start, t0, np.asarray([u == 'every' for _, _, u in cfg]))
    return np.add.reduceat(fl.astype(float), start, 0) / n[:, None]


def t0s(x, cfg=CFG):
    x = x[~np.isnan(x[:, 0])]
    return np.asarray([np.percentile(x[:, 0] if s == 'V' else al * x[:, 0] + (1 - al) * x[:, 1], 99.5) for al, s, _ in cfg])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--data', required=True); ap.add_argument('--models', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--parallel', type=int, default=3)
    a = ap.parse_args()
    began, data, out = time.time(), Path(a.data), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    part = {}
    for sid, (cls, label, names) in sorted(load(data, data / 'inner')[0].items()):
        if cls != 'DTDS-train':
            part.setdefault(cls, []).append((sid, label == 'Attach', names))
    vb = [sid for sid, att, _ in part['DTDS-validation'] if not att]
    keep = set(a15.split_benign(vb)[1])
    sel = [(att, n) for sid, att, n in part['DTDS-validation'] if att or sid in keep]
    _sets.update(validation=[n for _, n in sel], test=[n for _, _, n in part['DTDS-test']])
    y = dict(validation=np.asarray([x for x, _ in sel]), test=np.asarray([x for _, x, _ in part['DTDS-test']]))
    print(json.dumps(dict(loaded=round(time.time() - began))), flush=True)
    with mp.get_context('fork').Pool(a.parallel) as pool:
        got = {L: (r, s) for L, r, s in pool.map(raw_one, [(L, Path(a.models) / f'length-{L}.pkl') for L in LENGTHS], chunksize=1)}
    raw = {c: {L: got[L][0][c] for L in LENGTHS} for c in _sets}
    scales = {L: got[L][1] for L in LENGTHS}
    print(json.dumps(dict(components=round(time.time() - began))), flush=True)
    benign = np.flatnonzero(~y['validation'])                                   # the sequences of S
    grid, ready = [], {}
    for scale in ('M', 'P'):
        for ls in ((15,), LENGTHS):
            x, start, n = merge(raw['validation'], scales, scale, ls, _sets['validation'])
            t0 = t0s(np.concatenate([x[start[i]:start[i] + n[i]] for i in benign]))
            ready[scale, ls] = t0
            for begin, first in (('T0', t0), ('floor', np.maximum(t0, TMIN))):
                sh = flag_shares(x, start, n, first)
                grid += [dict(scale=scale, windows=list(ls), start=begin, alpha=al, t0_from=s, update=u, k=k, column=c, t0=float(t0[c]),
                              validation=a24.result(sh[:, c], y['validation'], k)) for c, (al, s, u) in enumerate(CFG) for k in KS]
            print(json.dumps(dict(scale=scale, windows=ls, seconds=round(time.time() - began))), flush=True)
    value = lambda g: (round(g['validation']['balanced_accuracy'], 6), -abs(g['alpha'] - .7), g['t0_from'] == 'V', len(g['windows']), -g['k'])
    ok = [g for g in grid if g['start'] == 'floor']
    paper = [g for g in ok if g['alpha'] == .7 and g['t0_from'] == 'V' and len(g['windows']) == 3]
    old = next(g for g in grid if g['start'] == 'T0' and g['scale'] == 'M' and len(g['windows']) == 3 and g['alpha'] == .25
               and g['t0_from'] == 'V' and g['update'] == 'every' and g['k'] == .02)
    chosen = dict(amendment_25=old, amendment_25_from_floor=dict(old, start='floor'), corrected=max(ok, key=value), corrected_paper_point=max(paper, key=value))
    test = {}
    for name, g in chosen.items():
        ls, c = tuple(g['windows']), g['column']
        x, start, n = merge(raw['test'], scales, g['scale'], ls, _sets['test'])
        t = ready[g['scale'], ls][[c]]
        test[name] = a24.result(flag_shares(x, start, n, t if g['start'] == 'T0' else np.maximum(t, TMIN), [CFG[c]])[:, 0], y['test'], g['k'])
    x, start, n = merge(raw['test'], scales, 'M', LENGTHS, _sets['test'])
    scored = np.add.reduceat(~np.isnan(x[:, 0]), start) > 0
    controls = {'any window not in the benign database': a24.result(scored.astype(float), y['test'], .5),
                'that, and at most 50 windows': a24.result((scored & (n <= 50)).astype(float), y['test'], .5),
                'every sequence reported': a24.result(np.ones(len(n)), y['test'], .5)}
    v = x[~np.isnan(x[:, 0]), 0]
    doc = dict(protocol='baseline-comparison-v1 amendment 30', chosen=chosen, test=test, controls=controls,
               scaled_vae_percentiles={str(q): float(np.percentile(v, q)) for q in (50, 99, 99.5, 99.9)},
               scales={str(L): {k: w.tolist() for k, w in s.items()} for L, s in scales.items()}, grid=grid, seconds=round(time.time() - began))
    (out / 'dongting-a30.json').write_text(json.dumps(doc, indent=1, default=float))
    for name, g in chosen.items():
        print(name, {k: g[k] for k in ('scale', 'windows', 'start', 'alpha', 't0_from', 'update', 'k', 't0')},
              'validation', round(g['validation']['balanced_accuracy'], 3) if name != 'amendment_25_from_floor' else None)
    for name, r in {**test, **controls}.items():
        print(f"{name:42s} TP {r['tp']} FP {r['fp']} F1 {r['f1']:.3f} bal {r['balanced_accuracy']:.3f} at 26.5%: F1 {r['at_paper_share']['f1']:.3f} acc {r['at_paper_share']['accuracy']:.3f}")


if __name__ == '__main__':
    main()
