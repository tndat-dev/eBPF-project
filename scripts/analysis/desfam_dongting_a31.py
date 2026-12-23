#!/usr/bin/env python3
"""Amendment 31 of baseline-comparison-v1: last attempt to reproduce DeSFAM on DongTing, with the data as the paper describes it.

    desfam_dongting_a31.py run --data sequences.npz --out DIR --split 0 [--parallel 3] [--threads 2]
    desfam_dongting_a31.py pool --out DIR

Every sequence is cut to the first CUT syscalls, where CUT gives the paper's 2.6 million syscalls in total. Random split per
class (80/10/10); attack sequences of validation and test are sampled to the paper's share, 26.5 %. Arm A: VAE and
Isolation Forest learn benign windows, after the feedback loop. Arm B: the same VAE, the forest fitted on equally many
benign and attack windows, half of the attack sequences with high-risk syscalls inserted. The threshold never starts below
the floor. The ceiling (best threshold with the test labels) decides whether the attempt goes on.
"""
# Lượt thử cuối tái lập DeSFAM trên DongTing: chia ngẫu nhiên, cắt còn 2,6 triệu syscall, 26,5 % tấn công trong test.
import argparse
import copy
import json
import multiprocessing as mp
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a24 as a24  # noqa: E402
import reproduction_check_a30 as a30  # noqa: E402
from desfam_dongting import KS  # noqa: E402
from reproduction_check_a19 import SHARE, ceiling, control  # noqa: E402
from baselines.desfam.detector import Settings, window_bounds  # noqa: E402
from baselines.desfam.groups import SEVERITY  # noqa: E402
from baselines.desfam.lean import LeanDeSFAM  # noqa: E402

TOTAL, LENGTHS, TMIN, ROUNDS = 2_600_000, (5, 10, 15), .5, 3
PAPER = dict(f1=.92, balanced_accuracy=.94, accuracy=.96)
_d = {}


def cut_for(length, total=TOTAL):
    """Smallest cut whose total number of syscalls reaches `total`; no cut when the data are smaller."""
    if length.sum() < total:
        return int(length.max())
    c = np.arange(1, int(length.max()) + 1)
    s = np.sort(length); cum = np.r_[0, np.cumsum(s)]
    i = np.searchsorted(s, c)
    return int(c[np.argmax(cum[i] + c * (len(s) - i) >= total)])


def split(attack, seed, share=SHARE):
    """Index arrays: benign train / feedback half / selection half / test, attack train / validation / test."""
    rng = np.random.default_rng(1212 + seed)
    b, t = rng.permutation(np.flatnonzero(~attack)), rng.permutation(np.flatnonzero(attack))
    n = len(b) // 10
    m_test, m_val = (round(x * share / (1 - share)) for x in (n, n - n // 2))
    return dict(test=b[:n], feedback=b[n:n + n // 2], selection=b[n + n // 2:2 * n], train=b[2 * n:],
                attack_test=t[:m_test], attack_validation=t[m_test:m_test + m_val], attack_train=t[m_test + m_val:])


def arrays(det, seqs):
    p = [det.windows(det.encode(n), None) for n in seqs]
    return [np.concatenate([q[i] for q in p]) for i in range(3)], np.asarray([len(q[0]) for q in p])


def rescale(det, seqs):
    """Range of both components over the scored benign training windows (all of them when every one is bypassed)."""
    U, _ = arrays(det, seqs)
    ok = np.asarray([r.tobytes() not in det.bypass for r in U[0].astype(np.int32)], bool)
    if not ok.any():
        ok[:] = True
    v, f = det.components((det.raw_features(*(x[ok] for x in U)) - det.mu) / det.sd)
    det.scale = dict(lo=np.asarray([v.min(), f.min()]), hi=np.asarray([v.max(), f.max()]),
                     p995=np.asarray([np.percentile(v, 99.5), np.percentile(f, 99.5)]))
    return det


def raw(det, seqs):
    """Raw components (windows, 2) per sequence, NaN where the benign database bypasses scoring."""
    U, n = arrays(det, seqs)
    ok = np.asarray([r.tobytes() not in det.bypass for r in U[0].astype(np.int32)], bool)
    x = np.full((len(ok), 2), np.nan)
    if ok.any():
        x[ok] = np.column_stack(det.components((det.raw_features(*(u[ok] for u in U)) - det.mu) / det.sd))
    return np.split(x, np.cumsum(n)[:-1])


def augment(names, rng, risky):
    """Paper IV.D.3: high-risk syscalls inserted, one per 15 syscalls on average."""
    out = []
    for n in names:
        if rng.random() < 1 / 15:
            out.append(risky[rng.integers(len(risky))])
        out.append(n)
    return out


def mixed_forest(det, train, attack, seed):
    from sklearn.ensemble import IsolationForest
    rng = np.random.default_rng(seed)
    risky = sorted(k for k, s in SEVERITY.items() if s == max(SEVERITY.values()))
    pick = [attack[i] for i in rng.permutation(len(attack))[:len(train)]]
    pick = [augment(n, rng, risky) if i % 2 else n for i, n in enumerate(pick)]
    Z = [(det.raw_features(*arrays(det, s)[0]) - det.mu) / det.sd for s in (train, pick)]
    n = min(map(len, Z))
    X = np.concatenate([z[rng.permutation(len(z))[:n]] for z in Z])
    out = copy.copy(det)
    out.forest = IsolationForest(n_estimators=det.s.trees, contamination=det.s.contamination, random_state=det.s.seed, n_jobs=det.s.threads).fit(X)
    return out


def start_t0(x, cfg):
    """T0 per configuration, never below the floor; the floor itself when the benign database bypasses every window."""
    return np.maximum(a30.t0s(x, cfg), TMIN) if (~np.isnan(x[:, 0])).any() else np.full(len(cfg), TMIN)


def fit_length(job):
    """Feedback loop, both arms and their raw components of one window length."""
    L, threads, seed = job
    import torch
    torch.set_num_threads(threads)
    began, added, log = time.time(), [], []
    train, sel, fb = _d['train'], _d['selection'], _d['feedback']
    cfg = [(.7, 'V', 'unflagged')]
    for r in range(ROUNDS + 1):
        det = LeanDeSFAM(Settings(mode='syscallad', window=L, threads=threads)).fit_sequences([(n, None) for n in train + added], [(n, None) for n in sel])
        rescale(det, train + added)
        if r == ROUNDS:
            break
        t0 = start_t0(a30.scaled(np.concatenate(raw(det, sel)), det.scale, 'P'), cfg)
        new = []
        for names, x in zip(fb, raw(det, fb)):
            x = a30.scaled(x, det.scale, 'P')
            fl = a24.ema((.7 * x[:, 0] + .3 * x[:, 1])[:, None], np.asarray([0]), t0, np.asarray([False]))[:, 0]
            new += [list(names[a:e]) for (a, e), hit in zip(window_bounds(len(names), L, 3), fl) if hit]
        log.append(dict(round=r, t0=float(t0[0]), appended=len(new)))
        if not new:
            break
        added += new
    arms = {'A': det, 'B': rescale(mixed_forest(det, train + added, _d['attack_train'], seed), train + added)}
    return L, {a: ({c: raw(m, _d[c]) for c in ('validation', 'test')}, m.scale) for a, m in arms.items()}, dict(
        log=log, stats=det.stats, epochs=len(det.history), seconds=round(time.time() - began))


def ceilings(R, scales, names, y):
    """Best balanced accuracy with the labels, over scale, windows, alpha and the way windows become one sequence score."""
    out = {}
    for scale in ('M', 'P'):
        for ls in ((15,), LENGTHS):
            x, start, _ = a30.merge(R, scales, scale, ls, names)
            for al in a24.ALPHAS:
                A = al * x[:, 0] + (1 - al) * x[:, 1]
                A = np.where(np.isnan(A), np.nanmin(A), A)
                parts = np.split(A, start[1:])
                for agg, g in (('largest', np.max), ('mean', np.mean), ('p95', lambda v: np.percentile(v, 95))):
                    out[f"{scale}|{'+'.join(map(str, ls))}|{al}|{agg}"] = ceiling(np.asarray([g(p) for p in parts]), y)
    return out


def evaluate(got, arm, y):
    R = {c: {L: got[L][arm][0][c] for L in got} for c in ('validation', 'test')}
    scales = {L: got[L][arm][1] for L in got}
    benign, grid, first = np.flatnonzero(~y['validation']), [], {}
    for scale in ('M', 'P'):
        for ls in ((15,), LENGTHS):
            x, start, n = a30.merge(R['validation'], scales, scale, ls, _d['validation'])
            t0 = start_t0(np.concatenate([x[start[i]:start[i] + n[i]] for i in benign]), a30.CFG)
            first[scale, len(ls)] = t0
            sh = a30.flag_shares(x, start, n, t0)
            grid += [dict(scale=scale, windows=list(ls), alpha=al, t0_from=s, update=u, k=k, column=c, t0=float(t0[c]),
                          validation=a24.result(sh[:, c], y['validation'], k)) for c, (al, s, u) in enumerate(a30.CFG) for k in KS]
    value = lambda g: (round(g['validation']['balanced_accuracy'], 6), -abs(g['alpha'] - .7), g['t0_from'] == 'V', len(g['windows']), -g['k'])
    paper = [g for g in grid if g['alpha'] == .7 and g['t0_from'] == 'V' and len(g['windows']) == 3]
    out = dict(ceiling=ceilings(R['test'], scales, _d['test'], y['test']))
    for name, g in (('chosen', max(grid, key=value)), ('paper_point', max(paper, key=value))):
        x, start, n = a30.merge(R['test'], scales, g['scale'], tuple(g['windows']), _d['test'])
        c = g['column']
        sh = a30.flag_shares(x, start, n, first[g['scale'], len(g['windows'])][[c]], [a30.CFG[c]])[:, 0]
        out[name] = dict(config=g, test=a24.result(sh, y['test'], g['k']))
    x, start, n = a30.merge(R['test'], scales, 'M', LENGTHS, _d['test'])
    seen = np.add.reduceat(~np.isnan(x[:, 0]), start)
    out['no_model'] = dict(any_window=a24.result((seen > 0).astype(float), y['test'], .5), share_of_windows=ceiling(seen / n, y['test']))
    return out


def run(a):
    began = time.time()
    z = np.load(a.data, allow_pickle=False)
    vocab, end = [sys.intern(str(v)) for v in z['vocab']], np.cumsum(z['length'])
    ok = z['length'] > 0
    cut = cut_for(z['length'])
    ix = split(z['attack'][ok], a.split)
    seq, length, at = z['seq'], z['length'], np.flatnonzero(ok)
    names = lambda idx: [[vocab[j] for j in seq[end[i] - length[i]:][:min(cut, length[i])]] for i in at[idx]]
    part = {k: names(v) for k, v in ix.items() if k != 'attack_train'}
    part['attack_train'] = names(ix['attack_train'][:len(ix['train'])])
    _d.update({k: part[k] for k in ('train', 'selection', 'feedback', 'attack_train')}, validation=part['selection'] + part['attack_validation'],
              test=part['test'] + part['attack_test'])
    y = {c: np.r_[np.zeros(len(part[b]), bool), np.ones(len(part[t]), bool)] for c, b, t in (('validation', 'selection', 'attack_validation'), ('test', 'test', 'attack_test'))}
    known = {tuple(n) for n in _d['train']}
    doc = dict(protocol='baseline-comparison-v1 amendment 31', split=a.split, cut=cut, sizes={k: len(v) for k, v in ix.items()},
               benign_test_also_in_training=float(np.mean([tuple(n) in known for n in part['test']])),
               attack_test_also_in_training=float(np.mean([tuple(n) in known for n in part['attack_test']])),
               trigram=control(_d['train'], {'val': _d['validation'], 'test': _d['test']}, {'val': y['validation'], 'test': y['test']}))
    print(json.dumps(dict(ready=round(time.time() - began), cut=cut, sizes=doc['sizes'])), flush=True)
    with mp.get_context('fork').Pool(a.parallel) as pool:
        res = pool.map(fit_length, [(L, a.threads, a.split) for L in LENGTHS[::-1]], chunksize=1)
    got = {L: arms for L, arms, _ in res}
    doc['fits'] = {str(L): i for L, _, i in res}
    doc['arms'] = {arm: evaluate(got, arm, y) for arm in 'AB'}
    doc['seconds'] = round(time.time() - began)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    (out / f'split-{a.split}.json').write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps(dict(done=a.split, seconds=doc['seconds'])), flush=True)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob('split-*.json'))]
    out = dict(protocol='baseline-comparison-v1 amendment 31', splits=len(docs), cut=docs[0]['cut'], arms={})
    ms = lambda v: dict(mean=float(np.mean(v)), low=float(min(v)), high=float(max(v)))
    for arm in 'AB':
        c = {k: ms([d['arms'][arm]['ceiling'][k]['balanced_accuracy'] for d in docs]) for k in docs[0]['arms'][arm]['ceiling']}
        best = max(c, key=lambda k: c[k]['mean'])
        r = dict(ceiling=dict(config=best, **c[best]), goes_on=c[best]['mean'] >= .91)
        for name in ('chosen', 'paper_point'):
            r[name] = {m: ms([d['arms'][arm][name]['test'][m] for d in docs]) for m in ('f1', 'precision', 'recall', 'fpr', 'balanced_accuracy', 'accuracy')}
            r[name]['configs'] = [{k: d['arms'][arm][name]['config'][k] for k in ('scale', 'windows', 'alpha', 't0_from', 'update', 'k')} for d in docs]
            r[name]['reproduced'] = all(abs(r[name][m]['mean'] - v) <= .03 for m, v in PAPER.items())
        r['no_model'] = dict(any_window_balanced_accuracy=ms([d['arms'][arm]['no_model']['any_window']['balanced_accuracy'] for d in docs]),
                             share_ceiling=ms([d['arms'][arm]['no_model']['share_of_windows']['balanced_accuracy'] for d in docs]))
        out['arms'][arm] = r
    out['trigram'] = dict(auc=ms([d['trigram']['trigram_auc'] for d in docs]), ceiling=ms([d['trigram']['trigram_ceiling']['balanced_accuracy'] for d in docs]))
    out['duplicates'] = {k: ms([d[k] for d in docs]) for k in ('benign_test_also_in_training', 'attack_test_also_in_training')}
    (Path(a.out) / 'dongting-a31.json').write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool')); ap.add_argument('--data'); ap.add_argument('--out', required=True)
    ap.add_argument('--split', type=int, default=0); ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--threads', type=int, default=2)
    a = ap.parse_args()
    run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
