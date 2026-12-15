#!/usr/bin/env python3
"""Diagnostic readings of amendment 19 of baseline-comparison-v1: why the DeSFAM and U-SCAD reproductions differ.

    reproduction_check_a19.py desfam --data DONGTING --out DIR [--threads 4]
    reproduction_check_a19.py uscad --shard CB-DS.json --labels EVENTS.npz --out DIR

desfam: one fit as amendment 8, then the score scales S0-S3, T0 readings V and A, fixed and EMA rules, sequence and
window units, the ceiling of any threshold, and the positive control (trigram model) on the same sequences.
uscad: tail of the validation window scores, POT on the score and on its square, best F1 of any single threshold.
"""
# Kiểm tra chẩn đoán theo amendment 19: vì sao bản cài lại khác bài; không đổi kết luận của các cổng trước.
import argparse
import json
from pathlib import Path
import re
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from desfam_dongting import ALPHAS, KS, load  # noqa: E402
from baselines.desfam.detector import DeSFAM, Settings  # noqa: E402
from baselines.pot import pot_threshold  # noqa: E402

SHARE = 0.265                                     # attack share read from Figure 15
PAPER = dict(precision=.94, recall=.90, f1=.92, accuracy=.96, auc_from_predictions=.94, fpr=.02)


def auc(pos, neg):
    from scipy.stats import rankdata
    r = rankdata(np.concatenate([pos, neg]))
    return float((r[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def at_share(tpr, fpr, p=SHARE):
    prec = p * tpr / (p * tpr + (1 - p) * fpr) if tpr + fpr else 0.0
    return dict(recall=tpr, fpr=fpr, balanced_accuracy=(tpr + 1 - fpr) / 2, precision=prec,
                f1=2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0, accuracy=p * tpr + (1 - p) * (1 - fpr))


def ceiling(score, y):
    """Largest balanced accuracy of 'score >= c' over every c."""
    y = np.asarray(y, bool)
    o = np.argsort(-score, kind='stable')
    s, t = score[o], y[o]
    tpr, fpr = np.cumsum(t) / t.sum(), np.cumsum(~t) / (~t).sum()
    last = np.r_[s[1:] != s[:-1], True]
    b = (tpr + 1 - fpr) / 2
    i = np.flatnonzero(last)[np.argmax(b[last])]
    return dict(at_share(float(tpr[i]), float(fpr[i])), auc=auc(score[y], score[~y]))


def raw(det, seqs):
    """Raw (MSRE, -score_samples) of every window, NaN where the benign pattern database bypasses scoring; lengths."""
    parts = [det.windows(det.encode(n), None) for n in seqs]
    U = np.concatenate([p[0] for p in parts]); L = np.concatenate([p[1] for p in parts]); G = np.concatenate([p[2] for p in parts])
    scored = np.asarray([bytes(r) not in det.bypass for r in U.astype(np.int32)], bool)
    v, f = np.full(len(U), np.nan), np.full(len(U), np.nan)
    Z = (det.raw_features(U[scored], L[scored], G[scored]) - det.mu) / det.sd
    v[scored], f[scored] = det.components(Z)
    return v, f, np.asarray([len(p[0]) for p in parts])


def ema(A, start, t0, beta=.9, tmin=.5):
    """Equation 3 for many configurations at once. A: (windows, configs), NaN = bypassed; start: first window of each
    sequence (T returns to T0). Returns the flags."""
    out = np.zeros(A.shape, bool)
    first = np.zeros(len(A), bool); first[start] = True
    T = t0.copy()
    for i in range(len(A)):
        if first[i]:
            T = t0.copy()
        a = A[i]
        if a[0] != a[0]:
            continue
        hit = a > T
        out[i] = hit
        T = np.where(hit, T, np.maximum(tmin, beta * T + (1 - beta) * a))
    return out


def desfam(a):
    data, t0 = Path(a.data), time.time()
    seqs, _ = load(data, data / 'inner')
    part = {}
    for sid, (cls, label, names) in sorted(seqs.items()):
        part.setdefault(cls, []).append((label == 'Attach', names))
    train = [n for att, n in part['DTDS-train'] if not att]
    val, test = part['DTDS-validation'], part['DTDS-test']
    y = {'val': np.asarray([x for x, _ in val]), 'test': np.asarray([x for x, _ in test])}
    sets = {'val': [n for _, n in val], 'test': [n for _, n in test]}
    print(json.dumps(dict(loaded=len(seqs), seconds=round(time.time() - t0))), flush=True)
    out = dict(paper=PAPER, share=SHARE, control=control(train, sets, y))
    print(json.dumps(out['control']), flush=True)
    det = DeSFAM(Settings(mode='syscallad', threads=a.threads))
    det.fit_sequences([(n, None) for n in train], [(n, None) for t, n in val if not t])
    print(json.dumps(dict(fitted=round(time.time() - t0), stats=det.stats)), flush=True)
    tr = raw(det, train)
    R = {k: raw(det, s) for k, s in sets.items()}
    ok = ~np.isnan(tr[0])
    off = float(det.forest.offset_)                # decision_function = score_samples - offset_
    lo, hi = (np.nanmin(tr[0]), np.nanmin(tr[1])), (np.nanmax(tr[0]), np.nanmax(tr[1]))
    scale = {'S0': lambda v, f: (v / det.c_vae, f / det.c_if), 'S1': lambda v, f: (v, f), 'S2': lambda v, f: (v, f + off),
             'S3': lambda v, f: (np.clip((v - lo[0]) / (hi[0] - lo[0]), 0, 1), np.clip((f - lo[1]) / (hi[1] - lo[1]), 0, 1))}
    q = [1, 50, 98, 99.5, 100]
    out['raw_components'] = {n: {k: np.percentile(x[~np.isnan(x)], q).tolist() for k, x in (('msre', v), ('iforest', f))}
                             for n, (v, f) in dict(train=tr[:2], test_benign=pick(R['test'], ~y['test']), test_attack=pick(R['test'], y['test'])).items()}
    out['percentiles'], out['forest_offset'] = q, off
    out['bypassed_share'] = {'train': float(1 - ok.mean()), **{k: float(np.isnan(R[k][0]).mean()) for k in R}}
    cfg, cols, T0 = [], {'val': [], 'test': []}, []
    for s, fn in scale.items():
        comp = {k: fn(*R[k][:2]) for k in R}
        benign = np.repeat(~y['val'], R['val'][2])
        for al in ALPHAS:
            A = {k: al * comp[k][0] + (1 - al) * comp[k][1] for k in R}
            for src, ref in (('V', comp['val'][0]), ('A', A['val'])):
                cfg.append((s, al, src)); T0.append(float(np.nanpercentile(ref[benign], 99.5)))
                for k in R:
                    cols[k].append(A[k])
    T0 = np.asarray(T0)
    M = {k: np.column_stack(v) for k, v in cols.items()}
    starts = {k: np.r_[0, np.cumsum(R[k][2])[:-1]] for k in R}
    grid = []
    flags = {}
    for k in R:
        flags[k, 'ema'] = ema(M[k], starts[k], T0)
        with np.errstate(invalid='ignore'):
            flags[k, 'fixed'] = M[k] > T0
        print(json.dumps(dict(flagged=k, seconds=round(time.time() - t0))), flush=True)
    for rule in ('fixed', 'ema'):
        sh = {k: np.add.reduceat(flags[k, rule].astype(float), starts[k], 0) / R[k][2][:, None] for k in R}
        for c, (s, al, src) in enumerate(cfg):
            for unit in (*KS, 'window'):
                g = dict(scale=s, alpha=al, t0_from=src, t0=float(T0[c]), rule=rule, unit=unit)
                for k in R:
                    if unit == 'window':
                        yw = np.repeat(y[k], R[k][2]); p = flags[k, rule][:, c]
                        g[k] = at_share(float(p[yw].mean()), float(p[~yw].mean()))
                    else:
                        p = sh[k][:, c] > 0 if unit == 0 else sh[k][:, c] >= unit
                        g[k] = at_share(float(p[y[k]].mean()), float(p[~y[k]].mean()))
                grid.append(g)
    out['literal'] = [g for g in grid if g['alpha'] == .7 and g['t0_from'] == 'V' and g['rule'] == 'ema' and g['unit'] in (0, 'window')]
    out['chosen'] = {}
    for s in scale:
        for unit, cand in (('sequence', [g for g in grid if g['scale'] == s and g['unit'] != 'window']),
                           ('window', [g for g in grid if g['scale'] == s and g['unit'] == 'window'])):
            out['chosen'][f'{s}/{unit}'] = max(cand, key=lambda g: g['val']['balanced_accuracy'])
    top = []
    for s, fn in scale.items():
        v, f = fn(*R['test'][:2])
        for al in ALPHAS:
            A = al * v + (1 - al) * f
            A = np.where(np.isnan(A), np.nanmin(A), A)
            pieces = np.split(A, starts['test'][1:])
            for agg, g in (('largest', np.max), ('mean', np.mean), ('p95', lambda x: np.percentile(x, 95))):
                top.append(dict(scale=s, alpha=al, aggregate=agg, **ceiling(np.asarray([g(x) for x in pieces]), y['test'])))
    out['ceiling'] = sorted(top, key=lambda t: -t['balanced_accuracy'])
    out['grid'] = grid
    out['seconds'] = round(time.time() - t0)
    save(a.out, 'a19-desfam.json', out)
    for key in ('raw_components', 'forest_offset', 'bypassed_share', 'literal', 'chosen'):
        print(key, json.dumps(out[key], indent=1, default=float))
    print('ceiling', json.dumps(out['ceiling'][:6], indent=1))


def pick(r, mask):
    m = np.repeat(mask, r[2])
    return r[0][m], r[1][m]


def control(train, sets, y):
    """Interpolated trigram model of the benign training sequences; AUC of the length alone."""
    ids = {}
    enc = lambda names: np.asarray([ids.setdefault(n, len(ids) + 1) for n in names], np.int64)
    tr = [enc(n) for n in train]
    V = 4096                                      # more than the syscall names seen; 0 = before the first call
    grams = lambda x: (lambda p: (p[2:], p[1:-1] * V + p[2:], (p[:-2] * V + p[1:-1]) * V + p[2:]))(np.r_[0, 0, x])
    cnt = [np.unique(np.concatenate([grams(x)[k] for x in tr]), return_counts=True) for k in range(3)]
    ctx = [np.unique(np.concatenate([np.r_[0, 0, x][1:-1] for x in tr]), return_counts=True),
           np.unique(np.concatenate([(lambda p: p[:-2] * V + p[1:-1])(np.r_[0, 0, x]) for x in tr]), return_counts=True)]
    total = int(cnt[0][1].sum())

    def look(table, key):
        i = np.minimum(np.searchsorted(table[0], key), len(table[0]) - 1)
        return np.where(table[0][i] == key, table[1][i], 0)

    def score(names):
        x = enc(names)
        if not len(x):
            return 0.0
        g1, g2, g3 = grams(x)
        p1 = (look(cnt[0], g1) + 1) / (total + V)
        p2 = look(cnt[1], g2) / np.maximum(look(ctx[0], g2 // V), 1)
        p3 = look(cnt[2], g3) / np.maximum(look(ctx[1], g3 // V), 1)
        return float(-np.log(.6 * p3 + .3 * p2 + .1 * p1).mean())
    sc = {k: np.asarray([score(n) for n in s]) for k, s in sets.items()}
    thr = float(np.percentile(sc['val'][~y['val']], 98))
    t = y['test']
    length = np.asarray([len(n) for n in sets['test']], float)
    new = np.asarray([len(set(n)) for n in sets['test']], float)
    return dict(trigram_auc=auc(sc['test'][t], sc['test'][~t]), threshold=thr,
                trigram_at_threshold=at_share(float((sc['test'][t] > thr).mean()), float((sc['test'][~t] > thr).mean())),
                trigram_ceiling=ceiling(sc['test'], t), length_auc=auc(length[t], length[~t]),
                distinct_syscalls_auc=auc(new[t], new[~t]),
                median_length=dict(attack=float(np.median(length[t])), benign=float(np.median(length[~t]))))


def uscad(a):
    doc = json.loads(Path(a.shard).read_text())
    z = np.load(Path(a.shard).with_name(Path(a.shard).stem + '.scores.npz'), allow_pickle=False)
    lab = np.load(a.labels, allow_pickle=False)
    val = [z[k][:, 1] for k in z.files if k.startswith('validation/') and len(z[k])]
    x = np.concatenate(val)
    from scipy.stats import genpareto

    def pot(v):
        t = np.quantile(v, .98); pk = v[v > t] - t
        g, _, s = genpareto.fit(pk, floc=0)
        return dict(level=float(t), peaks=len(pk), gamma=float(g), sigma=float(s), threshold=float(pot_threshold(v)))
    per = np.sort([v.max() for v in val])[::-1]
    out = dict(settings=doc.get('settings'), windows=len(x), recordings=len(val),
               percentiles={str(p): float(np.percentile(x, p)) for p in (50, 90, 98, 99, 99.9, 100)},
               largest_recordings=per[:8].tolist(), pot_score=pot(x), pot_square=pot(x ** 2))
    out['pot_square']['as_score'] = float(np.sqrt(max(out['pot_square']['threshold'], 0)))
    groups = {}
    for n, r in doc['recordings'].items():
        w = z['test/' + n] if 'test/' + n in z.files else np.zeros((0, 3))
        ex = r['exploit']
        att = w[:, 0] > ex if ex is not None else np.zeros(len(w), bool)
        ts = lab[n] if ex is not None and n in lab.files else None
        pa = np.searchsorted(ts, w[:, 0], 'right') > np.searchsorted(ts, w[:, 2], 'left') if ts is not None else np.zeros(len(w), bool)
        groups.setdefault(re.sub(r'_\d+$', '', n) if ex is not None else 'normal', []).append((w[:, 1], att, pa))
    nor = groups.pop('normal')
    every = np.concatenate([s for v in groups.values() for s, _, _ in v] + [s for s, _, _ in nor])
    tops = [s.max() for v in (*groups.values(), nor) for s, _, _ in v if len(s)]          # every recording's maximum: the
    cand = np.unique(np.r_[np.quantile(every, np.linspace(0, 1, 4001)), tops, np.asarray(tops) - 1e-9])   # tail decides
    above = lambda s: len(s) - np.searchsorted(np.sort(s), cand, 'right')
    nmax = np.asarray([s.max() if len(s) else -np.inf for s, _, _ in nor])
    fp0, fr = above(np.concatenate([s for s, _, _ in nor])), above(nmax)
    f1 = {'time_label': [], 'process_label': [], 'recording': []}
    for v in groups.values():
        s = np.concatenate([x for x, _, _ in v])
        for key, j in (('time_label', 1), ('process_label', 2)):
            m = np.concatenate([x[j] for x in v])
            tp, fp = above(s[m]), above(s[~m]) + fp0
            f1[key].append(2 * tp / np.maximum(tp + fp + m.sum(), 1))
        tp = above(np.asarray([x.max() if len(x) else -np.inf for x, _, _ in v]))
        f1['recording'].append(2 * tp / np.maximum(tp + fr + len(v), 1))
    out['ceiling'] = {}
    for key, v in f1.items():
        m = np.mean(v, 0); i = int(np.argmax(m))
        out['ceiling'][key] = dict(mean_f1=float(m[i]), threshold=float(cand[i]), false_alarm_recordings=int(fr[i]),
                                   each_scenario_own_threshold=float(np.mean([x.max() for x in v])))
    out['normal_test_recordings'] = len(nor)
    save(a.out, f"a19-uscad-stride{(doc.get('settings') or {}).get('stride')}.json", out)
    print(json.dumps(out, indent=1, default=float))


def save(folder, name, doc):
    Path(folder).mkdir(parents=True, exist_ok=True)
    (Path(folder) / name).write_text(json.dumps(doc, indent=1, default=float))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('desfam', 'uscad'))
    ap.add_argument('--data'); ap.add_argument('--shard'); ap.add_argument('--labels'); ap.add_argument('--out', required=True)
    ap.add_argument('--threads', type=int, default=4)
    a = ap.parse_args()
    dict(desfam=desfam, uscad=uscad)[a.cmd](a)


if __name__ == '__main__':
    main()
