#!/usr/bin/env python3
"""Amendment 49 of baseline-comparison-v1: DeSFAM with the benign pattern database mined on the whole benign subset.

    desfam_dongting_a49.py run --data sequences.npz --out DIR [--cut 315|0] [--seed 0] [--parallel 2] [--threads 1]
    desfam_dongting_a49.py pool --out DIR [--seed 0]
    desfam_dongting_a49.py test                        synthetic sequences only

Paper, IV.D.2: PrefixSpan runs 'on the benign subset of the DongTing dataset'; windows that match a known-good pattern are
benign at once and bypass the scoring. Every earlier amendment mined the training part only. Here a pattern is a window of 15
syscalls that occurs at least k times in all benign sequences, the ones tested included. The other windows get the paper's
score and threshold: A = 0.7 VAE + 0.3 forest, T0 = 99.5th percentile of the VAE errors on benign validation windows, floor
0.5, beta 0.9, equation 3 or Algorithm 2. Open in the paper, both ways kept: whether a bypassed window updates T (with score
0) or not, and whether T0 is taken before or after the bypass. 'database_alone' flags every window that is not in the
database: what the bypass does without any model. The database holds the benign test windows: a leak, to be stated.
"""
# DeSFAM trên DongTing: kho mẫu bình thường lấy từ toàn bộ phần bình thường, đúng câu chữ mục IV.D.2 của bài.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a43 as a43  # noqa: E402
import desfam_dongting_a47 as a47  # noqa: E402
import desfam_dongting_a48 as a48  # noqa: E402
from baselines.desfam.detector import Settings  # noqa: E402
from baselines.desfam.lean import distinct  # noqa: E402

LEAST, TMIN, BETA, TEST, MOST_ATTACK = (1, 2, 3, 5, 10), .5, .9, 20_000, 3000
RULES = [(b, z, e) for b in ('before', 'after') for z in ('skip', 'zero') for e in ('equation 3', 'algorithm 2')]   # T0 taken, bypassed window, update
_d = a48._d


def sets_of(U, own, attack, seed):
    rng = np.random.default_rng(4900 + seed)
    bad = attack[own]
    b, t = rng.permutation(np.flatnonzero(~bad)), rng.permutation(np.flatnonzero(bad))
    n = len(b) // 10
    test = b[:n][:TEST]
    m = round(len(test) * a47.SHARE / (1 - a47.SHARE))
    return dict(test=U[test], validation=U[b[n:2 * n]][:a48.TEST], train=U[b[2 * n:]][:a48.TRAIN], attack=U[t[:m]]), U[b]


def ema(A, t0, zero, every):
    """Flags; A: (windows, columns) with NaN for bypassed windows; per column T0, the update by a bypassed window and by a flagged one."""
    T, out = t0.copy(), np.zeros(A.shape, bool)
    for i, a in enumerate(A):
        gone = np.isnan(a)
        out[i] = hit = np.where(gone, False, a > T)
        T = np.where(gone & ~zero | hit & ~every, T, np.maximum(TMIN, BETA * T + (1 - BETA) * np.where(gone, 0., a)))
    return out


def judge(x, scale):
    """x: kind -> (raw components, occurrences in the benign subset). Columns: scale x alpha x k x rule."""
    y = np.r_[np.zeros(len(x['test'][1]), bool), np.ones(len(x['attack'][1]), bool)]
    order = np.random.default_rng(1212).permutation(len(y))
    cols, A, t0 = [], [], []
    for sc in a47.SCALES:
        s = scale if sc == 'M' else None
        f = lambda k, al: a47.fuse(*x[k], s, al, 0)
        ev, seen_v = f('validation', 1.), x['validation'][1]
        for al in a47.ALPHAS:
            a, seen = np.r_[f('test', al), f('attack', al)], np.r_[x['test'][1], x['attack'][1]]
            for k in LEAST:
                first = dict(before=np.percentile(ev, 99.5), after=np.percentile(np.where(seen_v >= k, 0., ev), 99.5))
                for r in RULES:
                    cols.append((sc, al, k, r)); A.append(np.where(seen >= k, np.nan, a)[order]); t0.append(first[r[0]])
    F = ema(np.stack(A, 1), np.asarray(t0), np.asarray([c[3][1] == 'zero' for c in cols]), np.asarray([c[3][2] == 'equation 3' for c in cols]))
    yo = y[order]
    return {f"{sc}|{al}|k {k}|{'|'.join(r)}": dict(t0=float(t), **a47.at(float(F[yo, i].mean()), float(F[~yo, i].mean()))) for i, ((sc, al, k, r), t) in enumerate(zip(cols, t0))}


def fit(job):
    combo, threads = job
    import torch
    torch.set_num_threads(threads)
    began, (table, feature) = time.time(), combo.split()
    W, C, N = _d['sets'], _d['coverage'], _d['seen']
    det = a48.WindowDeSFAM(Settings(mode='syscallad', window=a48.L, threads=threads), table, feature == 'count', _d['vocabulary'])
    a = np.column_stack(det.fit_windows(W['train'], C['train'], W['validation'], C['validation']))
    r = judge({k: (det.of(W[k], C[k]), N[k]) for k in ('validation', 'test', 'attack')}, (a.min(0), a.max(0)))
    out = dict(cut=_d['cut'], seed=_d['seed'], combo=combo, epochs=len(det.history), readings=r, seconds=round(time.time() - began))
    (Path(_d['out']) / f"{_d['cut'] or 'whole'}-{_d['seed']}-{combo.replace(' ', '-')}.json").write_text(json.dumps(out, indent=1))
    top = max((k for k in r if k.startswith('R|0.7|')), key=lambda k: r[k]['f1'])
    print(json.dumps(dict(combo=combo, paper_formula_best=top, **{k: round(r[top][k], 3) for k in ('t0', 'f1', 'recall', 'fpr', 'balanced_accuracy', 'accuracy')}, seconds=out['seconds'])), flush=True)


def prepare(U, own, attack, vocab, seed, pool):
    W, benign = sets_of(U, own, attack, seed)
    patterns = a48.mine(W['train'], Settings())
    u, _, n = distinct(benign)
    count = dict(zip(map(bytes, u), n.tolist()))
    N = {k: np.asarray([count.get(r.tobytes(), 0) for r in w]) for k, w in W.items() if k != 'train'}
    _d.update(vocabulary=vocab, sets=W, coverage=a48.coverage(W, patterns, pool), seen=N, seed=seed)
    alone = {str(k): a47.at(float((N['attack'] < k).mean()), float((N['test'] < k).mean())) for k in LEAST}
    return dict(sizes={k: len(w) for k, w in W.items()}, benign_windows=len(benign), distinct_benign_windows=len(u), database_alone=alone)


def run(a):
    began, ctx = time.time(), mp.get_context('fork')
    Path(a.out).mkdir(parents=True, exist_ok=True)
    z = np.load(a.data, allow_pickle=False)
    vocab = a47.with_risky([str(v) for v in z['vocab']])
    to, length, attack, end = np.asarray([vocab.index(str(v)) for v in z['vocab']], np.int16), z['length'], z['attack'], np.cumsum(z['length'])
    use = np.arange(len(length))
    if not a.cut:                                                   # whole attack sequences are long: 3,000 of them give enough windows
        use = np.sort(np.r_[np.flatnonzero(~attack), np.random.default_rng(49).permutation(np.flatnonzero(attack))[:MOST_ATTACK]])
    seq = to[z['seq']]
    U, own = a48.cut_windows(np.concatenate([seq[end[i] - length[i]:end[i]] for i in use]), length[use], a.cut or int(length.max()))
    _d.update(out=a.out, cut=a.cut)
    with ctx.Pool(a.parallel) as pool:
        info = prepare(U, own, attack[use], vocab, a.seed, pool)
    (Path(a.out) / f"{a.cut or 'whole'}-{a.seed}-database.json").write_text(json.dumps(info, indent=1))
    print(json.dumps(dict(prepared=round(time.time() - began), **{k: v for k, v in info.items() if k != 'database_alone'},
                          database_alone={k: [round(v[m], 4) for m in ('recall', 'fpr', 'f1')] for k, v in info['database_alone'].items()})), flush=True)
    with ctx.Pool(a.parallel, maxtasksperchild=1) as pool:
        pool.map(fit, [(c, a.threads) for c in a43.COMBOS], chunksize=1)
    print('seconds', round(time.time() - began), flush=True)


def pool(a):
    out = dict(protocol='baseline-comparison-v1 amendment 49', seed=a.seed, cuts={})
    for cut in ('315', 'whole'):
        docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob(f'{cut}-{a.seed}-*-*.json'))]
        if not docs:
            continue
        base = json.loads((Path(a.out) / f'{cut}-{a.seed}-database.json').read_text())
        k = min(LEAST, key=lambda k: abs(base['database_alone'][str(k)]['fpr'] - a47.FPR))
        rows = [dict(combo=d['combo'], reading=n, **r) for d in docs for n, r in d['readings'].items()]
        own = [r for r in rows if r['reading'].startswith('R|0.7|')]
        good = [r for r in rows if a47.near(r)]
        out['cuts'][cut] = dict(database=base, k_from_benign_windows=k, fits=len(docs), paper_formula=sorted(own, key=lambda r: -r['f1'])[:12], paper_formula_at_that_k=sorted((r for r in own if f'|k {k}|' in r['reading']), key=lambda r: -r['f1']),
                                near_the_paper=[r for r in good], best=max(rows, key=lambda r: r['f1']),
                                f1_by_alpha={f'{c} | {"|".join(rule)}': {al: next(r['f1'] for r in rows if r['combo'] == c and r['reading'] == f"R|{al}|k {k}|{'|'.join(rule)}") for al in a47.ALPHAS} for c in {r['combo'] for r in rows} for rule in RULES})
    (Path(a.out) / f'dongting-a49-{a.seed}.json').write_text(json.dumps(out, indent=1))
    f = lambda r: ' '.join(f'{m} {r[m]:.3f}' for m in ('f1', 'recall', 'fpr', 'precision', 'balanced_accuracy', 'accuracy'))
    for cut, g in out['cuts'].items():
        print(f"== cut {cut}: k from benign windows {g['k_from_benign_windows']}")
        for n, r in g['database']['database_alone'].items():
            print('  database alone, k', n, f(r))
        for r in g['paper_formula'][:4] + g['paper_formula_at_that_k'][:6]:
            print('  paper formula', r['combo'], r['reading'], f"t0 {r['t0']:.3f}", f(r))
        print('  best of all', g['best']['combo'], g['best']['reading'], f(g['best']), '| near the paper:', len(g['near_the_paper']), 'of which the paper formula', sum(r['reading'].startswith('R|0.7|') for r in g['near_the_paper']))
        for n, c in sorted(g['f1_by_alpha'].items(), key=lambda v: -v[1][.7])[:4]:
            print('  F1 by alpha', n, [round(v, 3) for v in c.values()])


def test():
    """No DongTing data."""
    import tempfile
    from desfam_dongting_a24 import ema as old
    rng = np.random.default_rng(0)
    A = rng.gamma(2., .4, (400, 3)); A[rng.random(400) < .3] = np.nan
    for every in (True, False):
        got = ema(A, np.full(3, .9), np.zeros(3, bool), np.full(3, every))
        assert (got == old(A, np.asarray([0]), np.full(3, .9), np.full(3, every))).all(), 'same as the earlier threshold when bypassed windows are skipped'
    one = np.asarray([[np.nan], [np.nan], [.7]])                    # T: 1.0 -> 0.9 -> 0.81 with zero updates
    assert not ema(one, np.ones(1), np.ones(1, bool), np.ones(1, bool)).any() and ema(np.vstack([one[:1]] * 5 + [one[2:]]), np.ones(1), np.ones(1, bool), np.ones(1, bool))[-1, 0]
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(3, 10))]).astype(np.int16) for i in range(240)]
    attack, length = np.arange(240) % 2 == 1, np.asarray([len(s) for s in seqs])
    U, own = a48.cut_windows(np.concatenate(seqs), length, 40)
    with tempfile.TemporaryDirectory() as d, mp.get_context('fork').Pool(2) as p:
        _d.update(out=d, cut=315)
        info = prepare(U, own, attack, vocab, 0, p)
        assert info['database_alone']['1']['fpr'] == 0, 'every benign window is in a database of all benign windows'
        r = [info['database_alone'][str(k)]['recall'] for k in LEAST]
        assert r == sorted(r)
        (Path(d) / '315-0-database.json').write_text(json.dumps(info))
        fit(('G10 z', 1)); fit(('NAME count', 1))
        pool(argparse.Namespace(out=d, seed=0))
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out'); ap.add_argument('--cut', type=int, default=315)
    ap.add_argument('--seed', type=int, default=0); ap.add_argument('--parallel', type=int, default=2); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
