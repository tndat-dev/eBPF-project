#!/usr/bin/env python3
"""Amendment 47 of baseline-comparison-v1: DeSFAM on DongTing with the window as the unit, windows divided at random.

    desfam_dongting_a47.py run --data sequences.npz --out DIR [--parallel 2] [--threads 2]
    desfam_dongting_a47.py pool --out DIR
    desfam_dongting_a47.py test                        synthetic sequences only

Figure 15 of the paper is a vector drawing. Its coordinates give FPR 0.020874, recall 0.893548 and 26.4762 % attacks, and no
test set with fewer than 12,313 benign units fits them (9,678 at twice the rounding error); DongTing has 6,850 benign
sequences. The paper therefore counted windows, not sequences. Here windows of 15 syscalls (stride 3) are cut first and then
divided at random 80/10/10; attack windows are drawn to the paper's share. 'sequence' divides the sequences first, as every
earlier amendment did, and shows how much of a result comes from neighbouring windows on both sides of the split.
The threshold never uses attack labels, except in 'ceiling' and 'supervised', which are bounds and not results.
"""
# DeSFAM trên DongTing, đơn vị là cửa sổ, chia ngẫu nhiên theo cửa sổ (Hình 15 cho biết bài chấm theo cửa sổ).
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a31 as a31  # noqa: E402
import desfam_dongting_a43 as a43  # noqa: E402
from desfam_dongting_a24 import ema  # noqa: E402
from baselines.desfam.detector import Settings, window_bounds  # noqa: E402
from baselines.desfam.groups import SEVERITY  # noqa: E402
from baselines.desfam.lean import _kept, distinct  # noqa: E402

SHARE, FPR, RECALL = 47.1714 / 178.1651, 3.719 / 178.1651, 159.199 / 178.1651          # read from the drawing of Figure 15
PAPER, NEAR, TMIN, L = dict(f1=.92, balanced_accuracy=.94, accuracy=.96), .03, .5, 15   # Table 11
ALPHAS, SEEN, SCALES = (0., .25, .5, .7, .85, 1.), (0, 5, 1), ('R', 'M')                # SEEN: benign when in training so often; 0: no bypass
PLAN = [(315, 'window', 0), (315, 'window', 1), (315, 'sequence', 0), (0, 'window', 0)]  # (cut, split, seed); cut 0: whole sequences
MOST = 300_000                                                                          # benign windows kept from whole sequences
_d = {}


def risky():
    return sorted(k for k, s in SEVERITY.items() if s == max(SEVERITY.values()))


def with_risky(vocab):
    """The inserted syscalls need a place in the table with one category per name, even if DongTing never holds them."""
    return sorted(set(vocab) | set(risky()))


def at(tpr, fpr, p=SHARE):
    q = p * tpr / (p * tpr + (1 - p) * fpr) if tpr + fpr else 0.
    return dict(recall=tpr, fpr=fpr, precision=q, f1=2 * q * tpr / (q + tpr) if q + tpr else 0., balanced_accuracy=(tpr + 1 - fpr) / 2,
                accuracy=p * tpr + (1 - p) * (1 - fpr))


def near(r):
    return all(abs(r[k] - v) <= NEAR for k, v in PAPER.items())


def draw(seqs, rng, n):
    """At most n windows (tuples of names) of the sequences, drawn at random without replacement."""
    where = [(i, a, e) for i, s in enumerate(seqs) for a, e in window_bounds(len(s), L, 3)]
    pick = rng.permutation(len(where))[:n]
    return [tuple(seqs[i][a:e]) for i, a, e in (where[j] for j in pick)]


def parts(benign, attack, how, seed, most=MOST):
    """Windows: benign train / validation / test, attack train / validation / test and the test attacks with inserted syscalls."""
    rng = np.random.default_rng(4700 + seed)
    b, t = [benign[i] for i in rng.permutation(len(benign))], [attack[i] for i in rng.permutation(len(attack))]
    if how == 'window':
        w = draw(b, rng, most)
        n = len(w) // 10
        out = dict(test=w[:n], validation=w[n:2 * n], train=w[2 * n:])
        m = round(n * SHARE / (1 - SHARE))
        half = len(t) // 2                                       # the changed attacks come from other sequences than the plain ones
        a = draw(t[:half], rng, 2 * m + 60_000)
        out.update(attack_test=a[:m], attack_validation=a[m:2 * m], attack_train=a[2 * m:])
        rest = t[half:]
    else:
        n = len(b) // 10
        out = {k: draw(s, rng, most) for k, s in (('test', b[:n]), ('validation', b[n:2 * n]), ('train', b[2 * n:]))}
        size = {k: round(len(out[k]) * SHARE / (1 - SHARE)) for k in ('test', 'validation')}
        f = len(t) // 5
        out.update(attack_test=draw(t[:f], rng, size['test']), attack_validation=draw(t[f:2 * f], rng, size['validation']), attack_train=draw(t[2 * f:4 * f], rng, 60_000))
        rest = t[4 * f:]
    out['attack_changed'] = draw([a31.augment(s, rng, risky()) for s in rest], rng, len(out['attack_test']))
    return out


def scores(det, windows):
    """Raw components of every window (no bypass) and how often the same window occurs among the benign training windows."""
    U, _ = a31.arrays(det, windows)
    x = np.column_stack(det.components((det.raw_features(*U) - det.mu) / det.sd))
    return x, np.asarray([_d['counts'].get(r.tobytes(), 0) for r in U[0].astype(np.int32)]), U


def fuse(x, seen, scale, alpha, least):
    if scale is not None:
        x = (x - scale[0]) / np.maximum(scale[1] - scale[0], 1e-12)
    a = alpha * x[:, 0] + (1 - alpha) * x[:, 1]
    return np.where(seen >= least, -np.inf, a) if least else a


def quantile(a, q):
    a = np.sort(a)
    return a[min(len(a) - 1, int(np.ceil(q * len(a))) - 1)]


def best(b, t):
    """Largest balanced accuracy of 'score > c' over every c."""
    c = np.unique(np.r_[b, t, -np.inf])
    tpr, fpr = (1 - np.searchsorted(np.sort(v), c, 'right') / len(v) for v in (t, b))
    i = np.argmax(tpr - fpr)
    return at(float(tpr[i]), float(fpr[i]))


def word_for_word(vb, sb, st, t0, rng):
    """Equation 3 (update after every window) and Algorithm 2 (after unflagged ones) over the test windows in random order."""
    A, y = np.r_[sb, st], np.r_[np.zeros(len(sb), bool), np.ones(len(st), bool)]
    o = rng.permutation(len(A))
    a = np.where(np.isinf(A[o]), np.nan, A[o])
    F = ema(np.repeat(a[:, None], 2, 1), np.asarray([0]), np.asarray([t0, t0]), np.asarray([True, False]))
    return {n: at(float(F[y[o], i].mean()), float(F[~y[o], i].mean())) for i, n in enumerate(('equation 3', 'algorithm 2'))}


def judge(x, attack, scale_of):
    out = {}
    for sc in SCALES:
        s = scale_of if sc == 'M' else None
        for least in SEEN:
            t0 = float(np.percentile(fuse(*x['validation'], s, 1., 0), 99.5))                 # 99.5th percentile of the VAE errors, benign validation
            for al in ALPHAS:
                v, b, t = (fuse(*x[k], s, al, least) for k in ('validation', 'test', attack))
                rate = lambda c: at(float((t > c).mean()), float((b > c).mean()))
                out[f'{sc}|seen {least}|{al}'] = dict(
                    t0=t0, **word_for_word(v, b, t, t0, np.random.default_rng(1212)), at_paper_fpr=rate(quantile(v, 1 - FPR)),
                    p995=rate(quantile(v, .995)), ceiling=best(b, t))
    return out


def fit(job):
    (cut, how, seed), combo, threads = job
    import torch
    from sklearn.ensemble import RandomForestClassifier
    torch.set_num_threads(threads)
    began, (table, feature) = time.time(), combo.split()
    p = parts(*_d[cut], how, seed)
    _kept.clear()
    det = a43.TableDeSFAM(Settings(mode='syscallad', window=L, threads=threads), table, feature == 'count', _d['vocabulary'])
    det.fit_sequences([(list(w), None) for w in p['train']], [(list(w), None) for w in p['validation']])
    u, _, n = distinct(_kept['arrays'][0])
    _d['counts'] = dict(zip(map(bytes, u.astype(np.int32)), n.tolist()))
    x, U = {}, {}
    for k in p:
        a, c, U[k] = scores(det, p[k])
        x[k] = a, c
    scale = x['train'][0].min(0), x['train'][0].max(0)
    rng, F = np.random.default_rng(1212), {k: det.raw_features(*U[k]) for k in U}
    some = lambda k: F[k][rng.permutation(len(F[k]))[:60_000]]
    X = [some('train'), some('attack_train')]
    m = RandomForestClassifier(200, min_samples_leaf=2, class_weight='balanced', random_state=0, n_jobs=threads).fit(np.concatenate(X), np.repeat([0, 1], [len(X[0]), len(X[1])]))
    prob = {k: m.predict_proba(F[k])[:, 1] for k in ('validation', 'test', 'attack_test')}
    c = quantile(prob['validation'], 1 - FPR)
    out = dict(cut=cut, split=how, seed=seed, combo=combo, sizes={k: len(v) for k, v in p.items()}, features=det.stats['features'], epochs=len(det.history),
               patterns=det.stats['patterns'], distinct_training_windows=len(u),
               never_in_training={k: float((x[k][1] == 0).mean()) for k in ('validation', 'test', 'attack_test', 'attack_changed')},
               plain=judge(x, 'attack_test', scale), changed=judge(x, 'attack_changed', scale),
               supervised=dict(at_paper_fpr=at(float((prob['attack_test'] > c).mean()), float((prob['test'] > c).mean())), ceiling=best(prob['test'], prob['attack_test'])),
               seconds=round(time.time() - began))
    name = f"{cut or 'whole'}-{how}-{seed}-{combo.replace(' ', '-')}.json"
    (Path(_d['out']) / name).write_text(json.dumps(out, indent=1))
    r = out['plain']['R|seen 0|0.7']
    print(json.dumps(dict(file=name, recall_at_paper_fpr=round(r['at_paper_fpr']['recall'], 3), equation_3=[round(r['equation 3'][k], 3) for k in ('f1', 'recall', 'fpr')],
                          ceiling=round(r['ceiling']['balanced_accuracy'], 3), unseen=[round(v, 3) for v in out['never_in_training'].values()], seconds=out['seconds'])), flush=True)


def load(path, limit=0):
    z = np.load(path, allow_pickle=False)
    vocab, length, attack, seq = [sys.intern(str(v)) for v in z['vocab']], z['length'], z['attack'], z['seq']
    end = np.cumsum(length)
    for cut in sorted({c for c, _, _ in PLAN}):
        get = lambda ix: [[vocab[j] for j in seq[end[i] - length[i]:end[i]][:cut or None]] for i in ix if length[i]]
        ix = [np.flatnonzero(~attack), np.random.default_rng(47).permutation(np.flatnonzero(attack))]
        if not cut:
            ix[1] = ix[1][:3000]                                    # whole attack sequences are long: 3,000 of them give enough windows
        _d[cut] = [get(i[:limit or None]) for i in ix]
    _d['vocabulary'] = with_risky(vocab)


def run(a):
    began = time.time()
    Path(a.out).mkdir(parents=True, exist_ok=True)
    load(a.data)
    _d['out'] = a.out
    print(json.dumps(dict(loaded=round(time.time() - began), sequences={str(c): [len(s) for s in _d[c]] for c in (315, 0)})), flush=True)
    jobs = [(p, c, a.threads) for p in PLAN for c in a43.COMBOS]
    with mp.get_context('fork').Pool(a.parallel, maxtasksperchild=1) as pool:
        pool.map(fit, jobs, chunksize=1)
    print('seconds', round(time.time() - began), flush=True)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob('*-[0-9]-*.json'))]
    mean = lambda rs: {k: float(np.mean([r[k] for r in rs])) for k in rs[0]}
    out = dict(protocol='baseline-comparison-v1 amendment 47', paper_figure_15=dict(fpr=FPR, recall=RECALL, share=SHARE), fits=len(docs), arms={})
    for arm in ('plain', 'changed'):
        for cut, how in ((315, 'window'), (315, 'sequence'), (0, 'window')):
            rows = []
            for combo in a43.COMBOS:
                ds = [d for d in docs if (d['cut'], d['split'], d['combo']) == (cut, how, combo)]
                for key in ds[0][arm] if ds else ():
                    r = {k: mean([d[arm][key][k] for d in ds]) for k in ('equation 3', 'algorithm 2', 'at_paper_fpr', 'p995', 'ceiling')}
                    rows.append(dict(combo=combo, reading=key, **r, reproduced=near(r['equation 3']) or near(r['algorithm 2'])))
            if not rows:
                continue
            own = [r for r in rows if r['reading'].startswith('R|') and r['reading'].endswith('|0.7')]
            top = lambda rs, k, m: max(rs, key=lambda r: r[k][m])
            g = out['arms'][f"{arm} | cut {cut or 'none'} | {how}"] = dict(
                paper_word_for_word=max(own, key=lambda r: max(r['equation 3']['f1'], r['algorithm 2']['f1'])),
                paper_formula_recall_at_paper_fpr=top(own, 'at_paper_fpr', 'recall'), any_recall_at_paper_fpr=top(rows, 'at_paper_fpr', 'recall'),
                any_ceiling=top(rows, 'ceiling', 'balanced_accuracy'), reproduced=[f"{r['combo']} | {r['reading']}" for r in rows if r['reproduced']])
            g['goes_on'] = g['any_recall_at_paper_fpr']['at_paper_fpr']['recall'] >= RECALL - NEAR
    out['no_model_and_supervised'] = [dict(cut=d['cut'], split=d['split'], seed=d['seed'], combo=d['combo'], never_in_training=d['never_in_training'],
                                           supervised_recall_at_paper_fpr=d['supervised']['at_paper_fpr']['recall'], supervised_ceiling=d['supervised']['ceiling']['balanced_accuracy']) for d in docs]
    (Path(a.out) / 'dongting-a47.json').write_text(json.dumps(out, indent=1))
    print(json.dumps(out['arms'], indent=1))


def test():
    """No DongTing data: random sequences, benign ones from a small set of motifs, attacks from another."""
    import tempfile
    rng = np.random.default_rng(0)
    names = ['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk']
    motif = lambda ix, k: [[names[j] for j in rng.choice(ix, 6)] for _ in range(k)]
    B, T = motif(range(6), 12), motif(range(4, 12), 12)
    make = lambda M, k: [[x for i in rng.integers(len(M), size=rng.integers(1, 12)) for x in M[i]] for _ in range(k)]
    b, t = make(B, 120), make(T, 160)
    b.append(['read', 'write'])                                     # shorter than a window
    for how in ('window', 'sequence'):
        p = parts(b, t, how, 0)
        n = sum(len(window_bounds(len(s), L, 3)) for s in b)
        assert sum(len(p[k]) for k in ('train', 'validation', 'test')) == n, 'every benign window is in exactly one part'
        assert abs(len(p['attack_test']) / (len(p['attack_test']) + len(p['test'])) - SHARE) < .01
    q = rng.normal(size=1000)
    assert abs((q > quantile(q, 1 - FPR)).mean() - FPR) <= 1e-3 and quantile(np.full(9, -np.inf), .98) == -np.inf
    r = at(RECALL, FPR)
    assert abs(r['precision'] - 167.3124 / 178.1651) < 2e-5 and abs(r['accuracy'] - .9565) < 1e-3 and near(r), r
    s = np.r_[0., 1, 2, 3]
    assert best(s, s + 10)['balanced_accuracy'] == 1. and abs(best(s, s)['balanced_accuracy'] - .5) < 1e-12
    v = np.asarray([.2, .9, .1, -np.inf]); w = word_for_word(None, v, v + .5, .6, np.random.default_rng(0))
    assert w['equation 3']['fpr'] <= .5
    with tempfile.TemporaryDirectory() as d:
        _d.update(vocabulary=with_risky(names), out=d); _d[315] = b, t
        with mp.get_context('fork').Pool(2) as p2:
            p2.map(fit, [((315, 'window', 0), 'G10 z', 1), ((315, 'window', 0), 'NAME count', 1)], chunksize=1)
        pool(argparse.Namespace(out=d))
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out')
    ap.add_argument('--parallel', type=int, default=2); ap.add_argument('--threads', type=int, default=2)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
