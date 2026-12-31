#!/usr/bin/env python3
"""Amendment 48 of baseline-comparison-v1: which label did DeSFAM give a window?

    desfam_dongting_a48.py run --data sequences.npz --out DIR [--seed 0] [--parallel 2] [--threads 1]
    desfam_dongting_a48.py pool --out DIR
    desfam_dongting_a48.py test                        synthetic sequences only

DongTing labels sequences; amendment 47 shows that the paper counted windows, so its authors had to label windows. The paper
names clone and setuid as its examples of high-risk syscalls. Windows of 15 syscalls (stride 3) of the sequences cut at 315
syscalls, divided at random 80/10/10. Arms (attacks | normal windows of the test set | normal windows trained on):
  A  windows of attack sequences with clone or setuid | every other window             | every other window
  B  as A                                             | every other window             | windows of benign sequences
  C  as A                                             | windows of benign sequences    | windows of benign sequences
  D  any window with clone or setuid                  | windows without them           | windows without them
  E  windows of attack sequences, one syscall replaced by clone or setuid | windows of benign sequences | same
Same models, scores and thresholds as amendment 47. In A, B and D the label depends on the content of the window that the
detector sees; a good result there says how the paper may have measured, not that attacks are detected.
"""
# DeSFAM trên DongTing: thử cách gán nhãn cho từng cửa sổ theo syscall rủi ro cao mà bài nêu (clone, setuid).
import argparse
import json
import math
import multiprocessing as mp
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a43 as a43  # noqa: E402
import desfam_dongting_a47 as a47  # noqa: E402
from baselines.desfam.detector import PAD, Settings, pattern_coverage, window_bounds  # noqa: E402
from baselines.desfam.lean import distinct  # noqa: E402

L, CUT, RISKY, TRAIN, TEST = 15, 315, ('clone', 'setuid'), 160_000, 30_000
ARMS = dict(A=('risky_attack', 'rest', 'rest'), B=('risky_attack', 'rest', 'benign'), C=('risky_attack', 'benign', 'benign'),
            D=('risky', 'without', 'without'), E=('replaced', 'benign', 'benign'))
_d = {}


def cut_windows(seq, length, cut=CUT):
    """(windows, index of the sequence) with PAD after short sequences; the same windows as window_bounds gives."""
    U, own, end = [], [], np.cumsum(length)
    for i, n in enumerate(length):
        s = seq[end[i] - n:end[i]][:cut]
        b = window_bounds(len(s), L, 3)
        w = np.full((len(b), L), PAD, np.int16)
        for k, (a, e) in enumerate(b):
            w[k, :e - a] = s[a:e]
        U.append(w); own.append(np.full(len(b), i))
    return np.concatenate(U), np.concatenate(own)


class WindowDeSFAM(a43.TableDeSFAM):
    """The same detector fitted on windows whose pattern coverage is already known (mining does not depend on the table)."""

    def __init__(self, s, table, counts, vocabulary):
        super().__init__(s, table, counts, vocabulary)
        self.encode(vocabulary)                                     # window ids are positions in the vocabulary

    def features(self, U, cov):
        n, grp = len(self.categories), np.asarray(self.group, np.int64)
        X = np.zeros((len(U), n + 4), np.float32)
        for k in range(0, len(U), 100_000):
            u = U[k:k + 100_000]
            r, c = np.nonzero(u != PAD)
            X[k:k + len(u), :n] = np.bincount(r * n + grp[u[r, c]], minlength=len(u) * n).reshape(len(u), n)
            if not self.counts:
                X[k:k + len(u), :n] /= np.maximum((u != PAD).sum(1), 1)[:, None]
        X[:, n + 3] = cov
        return X

    def fit_windows(self, U, cov, V, vcov):
        from sklearn.ensemble import IsolationForest
        s, Z = self.s, self.features(U, cov)
        self.mu, self.sd = Z.mean(0), Z.std(0)
        self.sd[self.sd == 0] = 1
        Z -= self.mu; Z /= self.sd
        self.train_vae(Z, (self.features(V, vcov) - self.mu) / self.sd)
        self.forest = IsolationForest(n_estimators=s.trees, contamination=s.contamination, random_state=s.seed, n_jobs=s.threads).fit(Z)
        return self.components(Z)

    def of(self, U, cov):
        return np.column_stack(self.components((self.features(U, cov) - self.mu) / self.sd))


def mine(U, s):
    from prefixspan import PrefixSpan
    pick = np.random.default_rng(s.seed).choice(len(U), min(len(U), s.mine_windows), replace=False)
    db = [[int(x) for x in U[i] if x != PAD] for i in pick]
    ps = PrefixSpan(db)
    ps.minlen, ps.maxlen = s.minlen, s.maxlen
    return [tuple(p) for _, p in ps.frequent(max(1, math.ceil(s.minsup * len(db))))]


def _cover(job):
    u, patterns = job
    return pattern_coverage(u, (u != PAD).sum(1), patterns)


def coverage(sets, patterns, pool):
    """Coverage of every window of every set; each distinct window is matched once."""
    sizes = np.cumsum([len(u) for u in sets.values()])[:-1]
    u, inv, _ = distinct(np.concatenate(list(sets.values())))
    c = np.concatenate(pool.map(_cover, [(p, patterns) for p in np.array_split(u, 12) if len(p)], chunksize=1))[inv]
    return dict(zip(sets, np.split(c, sizes)))


def build(U, own, attack, vocab, seed):
    """Per kind of training window: the sets of windows of the arms that use it."""
    rng = np.random.default_rng(4800 + seed)
    risky = np.isin(U, [vocab.index(v) for v in RISKY]).any(1)
    bad = attack[own]
    part = rng.permutation(np.arange(len(U)) % 10)                  # 0 test, 1 validation, 2-9 train
    kinds = dict(benign=~bad, rest=~(bad & risky), without=~risky, risky_attack=bad & risky, risky=risky, attack=bad)
    some = lambda name, p, n: U[rng.permutation(np.flatnonzero(kinds[name] & (part >= 2 if p == 'train' else part == ('test', 'validation').index(p))))[:n]]
    out = {}
    for kind in ('benign', 'rest', 'without'):
        g = dict(train=some(kind, 'train', TRAIN), validation=some(kind, 'validation', TEST))
        for arm, (positive, normal, fitted) in ARMS.items():
            if fitted != kind:
                continue
            b = some(normal, 'test', TEST)
            m = round(len(b) * a47.SHARE / (1 - a47.SHARE))
            t = some('attack' if positive == 'replaced' else positive, 'test', m)
            if positive == 'replaced':
                t, n = t.copy(), np.maximum((t != PAD).sum(1), 1)
                t[np.arange(len(t)), (rng.random(len(t)) * n).astype(int)] = rng.choice([vocab.index(v) for v in RISKY], len(t))
            g[f'{arm} test'], g[f'{arm} attack'] = b, t
        out[kind] = g
    share = {k: float(kinds[k].mean()) for k in kinds}
    return out, share


def fit(job):
    kind, combo, threads = job
    import torch
    torch.set_num_threads(threads)
    began, (table, feature) = time.time(), combo.split()
    W, C, N = _d['sets'][kind], _d['coverage'][kind], _d['seen'][kind]
    det = WindowDeSFAM(Settings(mode='syscallad', window=L, threads=threads), table, feature == 'count', _d['vocabulary'])
    a = np.column_stack(det.fit_windows(W['train'], C['train'], W['validation'], C['validation']))
    scale = a.min(0), a.max(0)
    x = {k: (det.of(W[k], C[k]), N[k]) for k in W if k != 'train'}
    out = dict(trained_on=kind, combo=combo, epochs=len(det.history), arms={})
    for arm in (k for k, v in ARMS.items() if v[2] == kind):
        y = dict(validation=x['validation'], test=x[f'{arm} test'], attack=x[f'{arm} attack'])
        out['arms'][arm] = dict(sizes={k: len(v[1]) for k, v in y.items()}, never_in_training={k: float((v[1] == 0).mean()) for k, v in y.items()},
                                readings=a47.judge(y, 'attack', scale))
    out['seconds'] = round(time.time() - began)
    (Path(_d['out']) / f"{_d['seed']}-{kind}-{combo.replace(' ', '-')}.json").write_text(json.dumps(out, indent=1))
    for arm, r in out['arms'].items():
        w = r['readings']['R|seen 0|0.7']
        print(json.dumps(dict(arm=arm, combo=combo, recall_at_paper_fpr=round(w['at_paper_fpr']['recall'], 3), equation_3=[round(w['equation 3'][k], 3) for k in ('f1', 'recall', 'fpr')],
                              ceiling=round(w['ceiling']['balanced_accuracy'], 3), epochs=out['epochs'], seconds=out['seconds'])), flush=True)
    return out


def prepare(U, own, attack, vocab, seed, pool):
    s = Settings()
    sets, share = build(U, own, attack, vocab, seed)
    _d.update(vocabulary=vocab, sets=sets, coverage={}, seen={}, seed=seed)
    for kind, W in sets.items():
        patterns = mine(W['train'], s)
        _d['coverage'][kind] = coverage(W, patterns, pool)
        u, _, n = distinct(W['train'])
        seen = dict(zip(map(bytes, u), n.tolist()))
        _d['seen'][kind] = {k: np.asarray([seen.get(r.tobytes(), 0) for r in w]) for k, w in W.items() if k != 'train'}
        print(json.dumps(dict(trained_on=kind, patterns=len(patterns), sizes={k: len(w) for k, w in W.items()})), flush=True)
    return share


def run(a):
    began, ctx = time.time(), mp.get_context('fork')
    Path(a.out).mkdir(parents=True, exist_ok=True)
    z = np.load(a.data, allow_pickle=False)
    vocab = a47.with_risky([str(v) for v in z['vocab']])
    to = np.asarray([vocab.index(str(v)) for v in z['vocab']], np.int16)
    keep = z['length'] > 0
    assert keep.all()
    U, own = cut_windows(to[z['seq']], z['length'])
    _d['out'] = a.out
    with ctx.Pool(a.parallel) as pool:
        share = prepare(U, own, z['attack'], vocab, a.seed, pool)
    print(json.dumps(dict(windows=len(U), share_of_all_windows=share, prepared=round(time.time() - began))), flush=True)
    (Path(a.out) / f'{a.seed}-shares.json').write_text(json.dumps(dict(windows=len(U), share_of_all_windows=share), indent=1))
    with ctx.Pool(a.parallel, maxtasksperchild=1) as pool:
        pool.map(fit, [(k, c, a.threads) for c in a43.COMBOS for k in ('benign', 'rest', 'without')], chunksize=1)
    print('seconds', round(time.time() - began), flush=True)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob(f'{a.seed}-*-*-*.json'))]
    out = dict(protocol='baseline-comparison-v1 amendment 48', seed=a.seed, fits=len(docs), arms={})
    for arm, (positive, normal, fitted) in ARMS.items():
        rows = [dict(combo=d['combo'], reading=k, **r) for d in docs if arm in d['arms'] for k, r in d['arms'][arm]['readings'].items()]
        if not rows:
            continue
        own = [r for r in rows if r['reading'].startswith('R|') and r['reading'].endswith('|0.7')]
        g = dict(attacks=positive, normal=normal, trained_on=fitted,
                 paper_word_for_word=max(own, key=lambda r: max(r['equation 3']['f1'], r['algorithm 2']['f1'])),
                 paper_formula_recall_at_paper_fpr=max(own, key=lambda r: r['at_paper_fpr']['recall']), any_recall_at_paper_fpr=max([r for r in rows if r['at_paper_fpr']['fpr'] <= .03] or rows, key=lambda r: r['at_paper_fpr']['recall']),
                 any_ceiling=max(rows, key=lambda r: r['ceiling']['balanced_accuracy']),
                 reproduced=[f"{r['combo']} | {r['reading']}" for r in rows if a47.near(r['equation 3']) or a47.near(r['algorithm 2'])],
                 f1_by_alpha={f'{c} | {sc} | seen {n}': {al: round(next(r for r in rows if r['combo'] == c and r['reading'] == f'{sc}|seen {n}|{al}')['at_paper_fpr']['f1'], 3) for al in a47.ALPHAS}
                              for c in {r['combo'] for r in rows} for sc in a47.SCALES for n in a47.SEEN})
        best = g['any_recall_at_paper_fpr']['at_paper_fpr']
        g['goes_on'] = best['recall'] >= a47.RECALL - a47.NEAR and best['fpr'] <= .03
        out['arms'][arm] = g
    (Path(a.out) / f'dongting-a48-{a.seed}.json').write_text(json.dumps(out, indent=1))
    f = lambda r: {k: round(r[k], 3) for k in ('f1', 'recall', 'fpr', 'balanced_accuracy')}
    for arm, g in out['arms'].items():
        print(arm, json.dumps(dict(word_for_word=[g['paper_word_for_word']['combo'], g['paper_word_for_word']['reading'], f(g['paper_word_for_word']['equation 3']), f(g['paper_word_for_word']['algorithm 2'])],
              any=[g['any_recall_at_paper_fpr']['combo'], g['any_recall_at_paper_fpr']['reading'], f(g['any_recall_at_paper_fpr']['at_paper_fpr'])],
              ceiling=[g['any_ceiling']['combo'], g['any_ceiling']['reading'], f(g['any_ceiling']['ceiling'])], goes_on=g['goes_on'], reproduced=g['reproduced'][:6])))


def test():
    """No DongTing data. The detector fitted on windows equals the one fitted on sequences of one window each."""
    import tempfile
    from baselines.desfam.lean import _kept
    import desfam_dongting_a31 as a31
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    ordinary, other = [i for i, v in enumerate(vocab) if v not in RISKY][:6], list(range(len(vocab)))
    M = [rng.choice(ordinary, 6) for _ in range(12)], [rng.choice(other, 6) for _ in range(12)]
    make = lambda m: np.concatenate([m[i] for i in rng.integers(len(m), size=rng.integers(2, 12))])
    seqs = [make(M[i % 2]) for i in range(300)] + [np.asarray([0, 1])]
    attack, length = np.r_[np.arange(300) % 2 == 1, False], np.asarray([len(s) for s in seqs])
    U, own = cut_windows(np.concatenate(seqs).astype(np.int16), length, 40)
    assert len(U) == sum(len(window_bounds(min(n, 40), L, 3)) for n in length) and (U[-1] == [0, 1] + [PAD] * 13).all()
    sets, share = build(U, own, attack, vocab, 0)
    has = lambda w: np.isin(w, [vocab.index(v) for v in RISKY]).any(1)
    assert has(sets['rest']['A attack']).all() and has(sets['without']['D attack']).all() and not has(sets['without']['D test']).any() and has(sets['benign']['E attack']).all()
    assert abs(share['risky_attack'] - (attack[own] & has(U)).mean()) < 1e-12
    W, V = sets['benign']['train'][:900], sets['benign']['validation'][:80]
    s = Settings(mode='syscallad', window=L, threads=1)
    names = lambda X: [([vocab[i] for i in r if i != PAD], None) for r in X]
    for table, counts in (('G10', False), ('NAME', True)):
        _kept.clear()
        old = a43.TableDeSFAM(s, table, counts, vocab); old.fit_sequences(names(W), names(V))
        new = WindowDeSFAM(s, table, counts, vocab)
        p = mine(W, s); c = lambda X: _cover((X, p))
        new.fit_windows(W, c(W), V, c(V))
        T = sets['benign']['C attack']
        x = a31.arrays(old, [n for n, _ in names(T)])[0]
        o = np.column_stack(old.components((old.raw_features(*x) - old.mu) / old.sd)); n = new.of(T, c(T))
        assert np.allclose(o, n, rtol=1e-4, atol=1e-6), (table, abs(o - n).max())
        print('same scores as the sequence version:', table, 'largest difference', float(abs(o - n).max()))
    with tempfile.TemporaryDirectory() as d, mp.get_context('fork').Pool(2) as p2:
        _d['out'] = d
        prepare(U, own, attack, vocab, 0, p2)
        fit(('rest', 'G10 z', 1)); fit(('benign', 'G10 z', 1))
        pool(argparse.Namespace(out=d, seed=0))
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out'); ap.add_argument('--seed', type=int, default=0)
    ap.add_argument('--parallel', type=int, default=2); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
