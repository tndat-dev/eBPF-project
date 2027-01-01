#!/usr/bin/env python3
"""Amendment 54 of baseline-comparison-v1: the isolation forest on the latent vectors of the VAE, and a VAE that trains longer.

    desfam_dongting_a54.py run --data sequences.npz --out DIR [--divisions 0,2,3,4,5] [--parallel 3] [--threads 1]
    desfam_dongting_a54.py pool --out DIR
    desfam_dongting_a54.py test                        synthetic sequences only

Two points the paper leaves open, each both ways, everything else as the fixed configuration of amendment 52:
  forest   on the features of the window (as before) | on the 8 latent means of the same network. IV.D.4 writes that the VAE is there
           'for learning compact latent representations' and never says what the forest is given
  length   at most 50 epochs, patience 5 (as before) | at most 200 epochs, patience 20 (the 'long' of amendment 50)
Networks: 'benign' learns benign windows only and uses no label, as the paper writes; 'margin' is the one with labels.
Test attacks: plain; half of them with one syscall replaced, the mixture the network is trained on; all of them.
Divisions of the windows 0, 2, 3, 4, 5 have all been seen, so this is a screening: a mean over five divisions instead of the
best of one. What goes on has to hold on divisions that were never used.
"""
# DeSFAM trên DongTing: rừng cô lập học trên biểu diễn ẩn của VAE, và VAE học lâu hơn; chấm trung bình trên năm cách chia đã dùng.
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
import desfam_dongting_a52 as a52  # noqa: E402
from baselines.desfam.detector import Settings  # noqa: E402

LENGTHS = dict(short={}, long=dict(epochs=200, patience=20))
ATTACKS, BUILT, TABLE, KIND = ('plain', 'half', 'replaced'), a51.ATTACKS, 'G28 z', 'augmented'
_d = a48._d


def add_half():
    """Every second attack window of the test with one syscall replaced, as in the training attacks."""
    def mix(D):
        m = D['plain'].copy()
        m[::2] = D['replaced'][::2]
        D['half'] = m
    for D in (_d['sets'], _d['coverage'], _d['attack_seen'], *_d['seen'].values()):
        mix(D)


def latent(errors):
    """The encoder inside the network of amendment 51, taken from its closure so that the training stays the same bit for bit."""
    import torch
    enc = dict(zip(errors.__code__.co_freevars, errors.__closure__))['enc'].cell_contents

    def means(M):
        with torch.no_grad():
            return np.concatenate([enc(x).chunk(2, -1)[0].numpy() for x in torch.tensor(M).split(65536)])
    return means


def fit(threads):
    import torch
    from sklearn.ensemble import IsolationForest
    torch.set_num_threads(threads)
    began, (table, feature), W, C = time.time(), TABLE.split(), _d['sets'], _d['coverage']
    s = Settings(mode='syscallad', window=a48.L, threads=threads)
    det = a48.WindowDeSFAM(s, table, feature == 'count', _d['vocabulary'])
    Z = {k.replace(' ' + KIND, ''): det.features(W[k], C[k]) for k in W if ' ' not in k or k.endswith(KIND)}
    mu, sd = Z['train'].mean(0), Z['train'].std(0)
    sd[sd == 0] = 1
    for z in Z.values():
        z -= mu; z /= sd
    n, nv = len(Z['attack_train']), len(Z['attack_validation'])
    M, V = np.concatenate([Z['train'][:n], Z['attack_train']]), np.concatenate([Z['validation'][:nv], Z['attack_validation']])
    y, yv = np.repeat([False, True], [len(M) - n, n]), np.repeat([False, True], [len(V) - nv, nv])
    kinds = ('train', 'validation', 'test', 'attack_validation', *ATTACKS)
    forest = lambda X: IsolationForest(n_estimators=s.trees, contamination=s.contamination, random_state=s.seed, n_jobs=threads).fit(X)
    f = forest(Z['train'])
    features = {k: -f.score_samples(Z[k]) for k in kinds}
    seen = {db: {k: v[k if k in v else f'{k} {KIND}'] for k in kinds if k != 'train'} for db, v in _d['seen'].items()}
    out = dict(seed=_d['seed'], table=TABLE, training_attacks=KIND, epochs={}, pairs={})
    for length, more in LENGTHS.items():
        t = Settings(mode='syscallad', window=a48.L, threads=threads, **more)
        for net, args in dict(benign=(Z['train'], Z['validation'], t), margin=(M, V, t, y, yv)).items():
            e, out['epochs'][f'{net} {length}'] = a51.network(*args)
            h = latent(e)
            L = {k: h(Z[k]) for k in kinds}
            f = forest(L['train'])
            for name, b in dict(features=features, latent={k: -f.score_samples(L[k]) for k in kinds}).items():
                x = {k: np.column_stack([e(Z[k]), b[k]]) for k in kinds}
                out['pairs'][f'{net} {length}+{name}'] = a51.judge(x, seen, (x['train'].min(0), x['train'].max(0)))
    out['seconds'] = round(time.time() - began)
    (Path(_d['out']) / f"{_d['seed']}-fit.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(dict(division=_d['seed'], epochs=out['epochs'], f1_formula_plain={p: round(q['plain|R|0.7|training']['algorithm 2']['f1'], 3) for p, q in out['pairs'].items()}, seconds=out['seconds'])), flush=True)


def one(job):
    (how, seed), threads = job
    began, (U, own, attack, group) = time.time(), _d['all']
    a51.ATTACKS = BUILT                                              # the sets amendment 51 builds; 'half' is put together from them
    if how == 'window':
        info = a51.prepare(U, own, attack, _d['names'], seed, a52.Here)
    else:
        info, _ = a52.by_sequence(U, own, attack, group if how == 'distinct' else np.arange(len(attack)), _d['names'], seed)
    add_half()
    a51.ATTACKS = ATTACKS
    _d['seed'] = f'{how}{seed}'
    (Path(_d['out']) / f'{how}{seed}-sets.json').write_text(json.dumps(info, indent=1))
    print(json.dumps(dict(division=f'{how}{seed}', prepared=round(time.time() - began))), flush=True)
    fit(threads)


def run(a):
    began = time.time()
    Path(a.out).mkdir(parents=True, exist_ok=True)
    z = np.load(a.data, allow_pickle=False)
    vocab = a47.with_risky([str(v) for v in z['vocab']])
    to = np.asarray([vocab.index(str(v)) for v in z['vocab']], np.int16)
    seq = to[z['seq']]
    U, own = a48.cut_windows(seq, z['length'])
    _d.update(all=(U, own, z['attack'], a52.contents(seq, z['length'])), names=vocab, out=a.out)
    jobs = [('window', int(k)) if k.isdigit() else (k.rstrip('0123456789'), int(k.lstrip('abcdefghijklmnopqrstuvwxyz'))) for k in a.divisions.split(',')]
    with mp.get_context('fork').Pool(a.parallel, maxtasksperchild=1) as pool:
        pool.map(one, [(j, a.threads) for j in jobs], chunksize=1)
    print('seconds', round(time.time() - began), flush=True)


METRICS = ('f1', 'precision', 'recall', 'fpr', 'balanced_accuracy', 'accuracy')


def summary(docs):
    """Per pair, test attacks, scale and bypass: mean and every division of the paper's formula; figure 6 at the paper's FPR."""
    out, mean = [], lambda rs: {m: round(float(np.mean([r[m] for r in rs])), 4) for m in METRICS}
    for pair in docs[0]['pairs']:
        for attack in ATTACKS:
            for scale in a47.SCALES:
                for db in a51.DATABASES:
                    q = [d['pairs'][pair][f'{attack}|{scale}|0.7|{db}'] for d in docs]
                    curve = {al: round(float(np.mean([d['pairs'][pair][f'{attack}|{scale}|{al}|{db}']['at_paper_fpr']['f1'] for d in docs])), 3) for al in a51.FIGURE_6}
                    far = max(abs(curve[al] - v) for al, v in a51.FIGURE_6.items())
                    for rule in ('algorithm 2', 'equation 3'):
                        rs = [x[rule] for x in q]
                        m = mean(rs)
                        out.append(dict(pair=pair, attacks=attack, scale=scale, database=db, rule=rule, mean=m, within=a47.near(m), divisions_within=sum(a47.near(r) for r in rs), f1={d['seed']: round(r['f1'], 4) for d, r in zip(docs, rs)},
                                        at_paper_fpr=mean([x['at_paper_fpr'] for x in q]), figure_6=curve, figure_6_far=round(far, 3), meets_figure_6=far <= a47.NEAR))
    return out


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob('*-fit.json'))]
    out = dict(protocol='baseline-comparison-v1 amendment 54', paper=dict(table_11=a47.PAPER, figure_6=a51.FIGURE_6), groups={})
    for how in ('window', 'sequence', 'distinct'):
        g = [d for d in docs if d['seed'].startswith(how)]
        if not g:
            continue
        rows = summary(g)
        out['groups'][how] = dict(divisions=[d['seed'] for d in g], epochs={d['seed']: d['epochs'] for d in g}, both=[r for r in rows if r['within'] and r['meets_figure_6']], rows=rows)
        print('==', how, [d['seed'] for d in g], '| readings', len(rows), '| mean within table 11', sum(r['within'] for r in rows), '| meet figure 6', sum(r['meets_figure_6'] for r in rows), '| both', len(out['groups'][how]['both']))
        for r in rows:
            if r['scale'] == 'R' and r['database'] == 'training' and r['rule'] == 'algorithm 2':
                print(f"{r['pair']:22} {r['attacks']:8}", ' '.join(f"{r['mean'][m]:.3f}" for m in METRICS), '*' if r['within'] else ' ', r['divisions_within'], '/', len(g), '| figure 6', *r['figure_6'].values(), '| far', r['figure_6_far'])
    (Path(a.out) / 'dongting-a54.json').write_text(json.dumps(out, indent=1))


def test():
    """No DongTing data. 'margin short+features' is the configuration of amendment 52 bit for bit; the latent vector has 8 numbers."""
    import tempfile
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(3, 10))]).astype(np.int16) for i in range(200)]
    attack, length, seq = np.arange(200) % 2 == 1, np.asarray([len(q) for q in seqs]), np.concatenate(seqs)
    U, own = a48.cut_windows(seq, length)
    with tempfile.TemporaryDirectory() as d:
        _d.update(all=(U, own, attack, a52.contents(seq, length)), names=vocab, out=d)
        for job in (('window', 2), ('distinct', 2)):
            one((job, 1))
        W = _d['sets']
        assert np.array_equal(W['half'][::2], W['replaced'][::2]) and np.array_equal(W['half'][1::2], W['plain'][1::2])
        docs = {p.name: json.loads(p.read_text()) for p in Path(d).glob('*-fit.json')}
        a51.ATTACKS = BUILT
        a52.one((('distinct', 2), 1))
        ref = json.loads((Path(d) / 'distinct2-G28-z-augmented.json').read_text())['pairs']['margin+benign']
        mine = docs['distinct2-fit.json']['pairs']['margin short+features']
        same = [k for k in ref if k.split('|')[0] in ('plain', 'replaced')]
        assert len(same) == 48 and all(ref[k] == mine[k] for k in same), 'the configuration of amendment 52'
        a51.ATTACKS = ATTACKS
        import torch
        e, _ = a51.network(rng.normal(size=(600, 5)).astype(np.float32), rng.normal(size=(100, 5)).astype(np.float32), Settings(mode='syscallad', window=15, threads=1, epochs=2))
        x = rng.normal(size=(7, 5)).astype(np.float32)
        h = latent(e)(x)
        assert h.shape == (7, 8)
        dec = dict(zip(e.__code__.co_freevars, e.__closure__))['dec'].cell_contents
        with torch.no_grad():
            assert np.allclose(((dec(torch.tensor(h)).numpy() - x) ** 2).mean(1), e(x), atol=1e-5), 'the latent vector the error comes from'
        pool(argparse.Namespace(out=d))
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out'); ap.add_argument('--divisions', default='0,2,3,4,5')
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
