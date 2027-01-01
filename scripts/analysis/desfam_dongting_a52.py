#!/usr/bin/env python3
"""Amendment 52 of baseline-comparison-v1: does the fit of amendment 51 hold on divisions it was not chosen on?

    desfam_dongting_a52.py run --data sequences.npz --out DIR [--parallel 3] [--threads 1]
    desfam_dongting_a52.py pool --out DIR
    desfam_dongting_a52.py test                        synthetic sequences only

Amendment 51 tried 70 combinations of pair, table and training attacks on one division. The configurations in FIXED are run as
they are, nothing chosen here. Divisions:
  window    windows cut first and divided at random, as amendment 51 (seeds 2 to 5: the criterion)
  sequence  sequences divided first: no window of a test sequence has neighbours among the training windows
  distinct  the same, and identical sequences stay on one side (DongTing repeats many)
The last two are no criterion; they show how much of the fit comes from near copies on both sides.
"""
# DeSFAM trên DongTing: cấu hình có nhãn của amendment 51 có giữ được số trên cách chia mới, và khi chia theo chuỗi không.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a47 as a47  # noqa: E402
import desfam_dongting_a48 as a48  # noqa: E402
import desfam_dongting_a51 as a51  # noqa: E402
from baselines.desfam.detector import Settings  # noqa: E402
from baselines.desfam.lean import distinct  # noqa: E402

FIXED = [('G28 z', 'augmented')]                                      # (table, training attacks); set by the amendment
DIVISIONS = [('window', k) for k in (2, 3, 4, 5)] + [(h, k) for k in (2, 3) for h in ('sequence', 'distinct')]
TEST = 20_000
_d = a48._d


class Here:
    """Stands for a process pool inside one process."""
    @staticmethod
    def map(f, xs, chunksize=1):
        return [f(x) for x in xs]


def contents(seq, length, cut=a48.CUT):
    """One number per different sequence (after the cut)."""
    end, ids = np.cumsum(length), {}
    return np.asarray([ids.setdefault(seq[e - n:e][:cut].tobytes(), len(ids)) for n, e in zip(length, end)])


def by_sequence(U, own, attack, group, vocab, seed):
    """The sets of amendment 51, every part from its own groups of sequences."""
    rng, risky = np.random.default_rng(5200 + seed), [vocab.index(v) for v in a48.RISKY]
    at, where = {}, {}
    for bad in (False, True):
        units = rng.permutation(np.unique(group[attack == bad]))
        n = len(units) // 10
        for name, part in dict(test=units[:n], validation=units[n:2 * n], train=units[2 * n:]).items():
            at[bad, name] = rng.permutation(np.flatnonzero((attack[own] == bad) & np.isin(group[own], part)))
            where[bad, name] = part
    W = dict(test=U[at[False, 'test'][:TEST]], validation=U[at[False, 'validation'][:a48.TEST]], train=U[at[False, 'train'][:a48.TRAIN]])
    m = round(len(W['test']) * a47.SHARE / (1 - a47.SHARE))
    held = at[True, 'test']
    W['plain'] = U[held[:m]]
    W['replaced'] = a51.replaced(W['plain'], rng, risky)
    W['risky'] = U[held[np.isin(U[held], risky).any(1)][:m]]
    for name, part in (('attack_validation', at[True, 'validation'][:len(W['validation'])]), ('attack_train', at[True, 'train'][:a51.BALANCED])):
        W[f'{name} plain'] = U[part]
        half = U[part].copy()
        half[::2] = a51.replaced(half[::2], rng, risky)
        W[f'{name} augmented'] = half
    known = set(map(bytes, distinct(U[at[False, 'train']])[0]))
    learnt = set(map(bytes, distinct(W['attack_train plain'])[0]))
    seen = dict(none={k: np.zeros(len(w), bool) for k, w in W.items()}, training={k: np.asarray([r.tobytes() in known for r in w]) for k, w in W.items() if 'train' not in k})
    _d.update(vocabulary=vocab, sets=W, coverage=a48.coverage(W, a48.mine(W['train'], Settings()), Here), seen=seen,
              attack_seen={k: np.asarray([r.tobytes() in learnt for r in W[k]]) for k in ('test', *a51.ATTACKS)})
    return dict(sizes={k: len(w) for k, w in W.items()}, known_good={k: float(v.mean()) for k, v in seen['training'].items()},
                in_attack_training={k: float(v.mean()) for k, v in _d['attack_seen'].items()}), where


def one(job):
    (how, seed), threads = job
    began, (U, own, attack, group) = time.time(), _d['all']
    if how == 'window':
        info = a51.prepare(U, own, attack, _d['names'], seed, Here)
    else:
        info, _ = by_sequence(U, own, attack, group if how == 'distinct' else np.arange(len(attack)), _d['names'], seed)
    _d['seed'] = f'{how}{seed}'
    (Path(_d['out']) / f'{how}{seed}-sets.json').write_text(json.dumps(info, indent=1))
    print(json.dumps(dict(division=f'{how}{seed}', prepared=round(time.time() - began), **info)), flush=True)
    for table, kind in FIXED:
        a51.fit((table, kind, threads))


def run(a):
    began = time.time()
    Path(a.out).mkdir(parents=True, exist_ok=True)
    z = np.load(a.data, allow_pickle=False)
    vocab = a47.with_risky([str(v) for v in z['vocab']])
    to = np.asarray([vocab.index(str(v)) for v in z['vocab']], np.int16)
    seq = to[z['seq']]
    U, own = a48.cut_windows(seq, z['length'])
    group = contents(seq, z['length'])
    _d.update(all=(U, own, z['attack'], group), names=vocab, out=a.out)
    print(json.dumps(dict(windows=len(U), sequences=len(group), different=len(np.unique(group)))), flush=True)
    with mp.get_context('fork').Pool(a.parallel, maxtasksperchild=1) as pool:
        pool.map(one, [(d, a.threads) for d in DIVISIONS], chunksize=1)
    print('seconds', round(time.time() - began), flush=True)


def pool(a):
    f = lambda r: {k: round(r[k], 3) for k in ('f1', 'recall', 'fpr', 'balanced_accuracy', 'accuracy', 'recall_of_new_windows') if k in r}
    out = dict(protocol='baseline-comparison-v1 amendment 52', fixed=FIXED, divisions={})
    for p in sorted(Path(a.out).glob('*-*-*-*.json')):
        d = json.loads(p.read_text())
        g = out['divisions'].setdefault(f"{d['table']} | {d['training_attacks']} | {d['seed']}", {})
        for pair, R in d['pairs'].items():
            for attack in a51.ATTACKS:
                r = R[f'{attack}|R|0.7|training']
                g[f'{pair} | {attack}'] = dict(formula=f(r['algorithm 2']), equation_3=f(r['equation 3']), at_paper_fpr=f(r['at_paper_fpr']), calibrated=f(r['calibrated']), near=a47.near(r['algorithm 2']))
    (Path(a.out) / 'dongting-a52.json').write_text(json.dumps(out, indent=1))
    for name, g in out['divisions'].items():
        for k in (f'{p} | {t}' for p in ('margin+benign', 'margin+labels') for t in a51.ATTACKS):
            print(name, '|', k, json.dumps(g[k]))


def test():
    """No DongTing data. Every part comes from its own sequences; 'distinct' keeps equal sequences together."""
    import tempfile
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(3, 10))]).astype(np.int16) for i in range(200)]
    seqs += seqs[:60]                                                # repeated sequences, both classes
    attack, length, seq = np.arange(260) % 2 == 1, np.asarray([len(q) for q in seqs]), np.concatenate(seqs)
    group = contents(seq, length)
    assert len(np.unique(group)) <= 200 and all(group[200 + i] == group[i] for i in range(60))
    U, own = a48.cut_windows(seq, length)
    for g, same in ((np.arange(260), False), (group, True)):
        info, where = by_sequence(U, own, attack, g, vocab, 2)
        for bad in (False, True):
            parts = [set(where[bad, k].tolist()) for k in ('test', 'validation', 'train')]
            assert not (parts[0] & parts[1] or parts[0] & parts[2] or parts[1] & parts[2]) and set.union(*parts) == set(g[attack == bad].tolist())
        W = _d['sets']
        assert np.isin(W['risky'], [vocab.index(v) for v in a48.RISKY]).any(1).all() and len(W['plain']) == len(W['replaced'])
        if same:
            whole = lambda part, bad: {seq[e - n:e].tobytes() for n, e, i in zip(length, np.cumsum(length), g) if i in where[bad, part]}
            assert not whole('test', True) & whole('train', True), 'no attack sequence on both sides'
    with tempfile.TemporaryDirectory() as d:
        _d.update(all=(U, own, attack, group), names=vocab, out=d)
        global DIVISIONS
        DIVISIONS = [('window', 2), ('distinct', 2)]
        with mp.get_context('fork').Pool(2, maxtasksperchild=1) as p:
            p.map(one, [(x, 1) for x in DIVISIONS], chunksize=1)
        pool(argparse.Namespace(out=d))
        assert len(list(Path(d).glob('*-*-*-*.json'))) == 2
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out')
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
