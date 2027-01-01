#!/usr/bin/env python3
"""Amendment 59 of baseline-comparison-v1: the parts of DeSFAM that were never built for windows.

    desfam_dongting_a59.py run --data sequences.npz --out DIR [--divisions 0,2,3] [--parallel 3] [--threads 1]
    desfam_dongting_a59.py pool --out DIR
    desfam_dongting_a59.py test                        synthetic sequences only

  sizes     windows of 5, 10 and 15 syscalls in one pool (Algorithm 2: 'for each window size w in {5, 10, 15}') | 15 only, as before
  training  every benign window that is not held out | before: 160,000 of them
  feedback  IV.D.6: detections are annotated, 'validated false positives appended to the benign training set', the ensemble 'periodically
            retrains'. Three rounds, each over 30,000 benign windows that are neither in the training nor in the test. Control: the same
            number of windows added without looking at the alarms
  T0        p99.5 of the errors on the benign training windows (IV.D.4) | on benign validation windows, as before
  forest    on the features | on the error of every feature, which amendment 55 found as strong as the forest of the paper
  network   benign: learns benign windows only, as the paper writes | margin: with attack labels, at most 50 or 200 epochs
Test attacks: plain; half or all with one syscall replaced; two, three or four replaced in all of them.
Divisions 0, 2 and 3 have been seen: a screening. What goes on has to hold on divisions that were never used (10 and up).
"""
# DeSFAM trên DongTing, mức cửa sổ: cửa sổ 5/10/15 gộp, học trên toàn bộ phần bình thường, vòng phản hồi, T0 lấy từ phần học.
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
import desfam_dongting_a49 as a49  # noqa: E402
import desfam_dongting_a51 as a51  # noqa: E402
import desfam_dongting_a53 as a53  # noqa: E402
import desfam_dongting_a54 as a54  # noqa: E402
import desfam_dongting_a55 as a55  # noqa: E402
from baselines.desfam.detector import PAD, Settings  # noqa: E402
from baselines.desfam.lean import distinct  # noqa: E402

SIZES = {'15': (15,), '5+10+15': (5, 10, 15)}
MORE, ROUNDS, DEPLOYED = (2, 3, 4), 3, 30_000
ATTACKS = (*a54.ATTACKS, *(f'number {k}' for k in MORE))
ALL = 10 ** 9
_d = a48._d


def cut(seq, length, sizes):
    """Windows of every size in one array, padded to 15, and the sequence each comes from."""
    U, own, keep = [], [], a48.L
    for l in sizes:
        a48.L = l
        u, o = a48.cut_windows(seq, length)
        U.append(np.pad(u, ((0, 0), (0, keep - l)), constant_values=PAD)); own.append(o)
    a48.L = keep
    return np.concatenate(U), np.concatenate(own)


def prepare(U, own, attack, vocab, seed):
    """The sets of amendment 51 with every benign training window; the last ones are set aside as deployment."""
    built, most = a51.ATTACKS, a48.TRAIN
    a51.ATTACKS, a48.TRAIN = a54.BUILT, ALL
    info = a51.prepare(U, own, attack, vocab, seed, a54.a52.Here)
    a54.add_half()
    a51.ATTACKS, a48.TRAIN = built, most
    W, C = _d['sets'], _d['coverage']
    w, rng = W['plain'], np.random.default_rng(5900 + seed)
    r = rng.random(w.shape)
    r[w == PAD] = 2
    order, put = np.argsort(r, 1), rng.choice([vocab.index(v) for v in a48.RISKY], w.shape)
    new = {f'number {k}': a53.changed(w, order, put, k) for k in MORE}
    C.update(a48.coverage(new, a48.mine(W['train'], Settings()), a54.a52.Here)); W.update(new)
    learnt = set(map(bytes, distinct(W['attack_train plain'])[0]))
    _d['attack_seen'].update({k: np.asarray([x.tobytes() in learnt for x in v]) for k, v in new.items()})
    n = min(DEPLOYED * ROUNDS, len(W['train']) // 3)
    W['deployed'], C['deployed'] = W['train'][-n:], C['train'][-n:]
    W['train'], C['train'] = W['train'][:-n], C['train'][:-n]
    return dict(info, train=len(W['train']), deployed=n)


def flags(x, t0, known, alpha=.7):
    """Alarms of Algorithm 2 on a stream of benign windows."""
    a = a47.fuse(x, None, None, alpha, 0)
    return a49.ema(np.where(known, np.nan, a)[:, None], np.asarray([t0]), np.asarray([False]), np.asarray([False]))[:, 0]


def fit(threads):
    import torch
    from sklearn.ensemble import IsolationForest
    torch.set_num_threads(threads)
    began, (table, feature), W, C = time.time(), a54.TABLE.split(), _d['sets'], _d['coverage']
    s = Settings(mode='syscallad', window=a48.L, threads=threads)
    det = a48.WindowDeSFAM(s, table, feature == 'count', _d['vocabulary'])
    X = {k.replace(' ' + a54.KIND, ''): det.features(W[k], C[k]) for k in W if ' ' not in k or k.endswith(a54.KIND) or k.startswith('number')}
    U = {k.replace(' ' + a54.KIND, ''): W[k] for k in W if ' ' not in k or k.endswith(a54.KIND) or k.startswith('number')}
    kinds = ('validation', 'test', 'attack_validation', *ATTACKS)
    forest = lambda Z: IsolationForest(n_estimators=s.trees, contamination=s.contamination, random_state=s.seed, n_jobs=threads).fit(Z)
    out = dict(seed=_d['seed'], sizes=_d['sizes'], table=a54.TABLE, training_attacks=a54.KIND, epochs={}, added={}, training={}, pairs={})
    parts = np.array_split(np.arange(len(X['deployed'])), ROUNDS)

    def model(name, net, extra, more):
        """Fits one ensemble on the benign training windows plus `extra` deployed ones and judges it; returns the flags of `more`."""
        train, tr = np.concatenate([X['train'], X['deployed'][extra]]), np.concatenate([U['train'], U['deployed'][extra]])
        mu, sd = train.mean(0), train.std(0)
        sd[sd == 0] = 1
        z = lambda v: ((v - mu) / sd).astype(np.float32)
        Z = {k: z(X[k]) for k in kinds}
        T = z(train)
        if net == 'benign':
            e, epochs = a51.network(T, Z['validation'], s)
        else:
            A, AV = z(X['attack_train']), Z['attack_validation']
            pick = np.random.default_rng(5950).permutation(len(T))[:max(len(A) - len(extra), 0)]
            M = np.concatenate([T[len(X['train']):], T[pick], A])                          # as many benign as attack windows, the added ones among them
            V = np.concatenate([Z['validation'][:len(AV)], AV])
            e, epochs = a51.network(M, V, Settings(mode='syscallad', window=a48.L, threads=threads, **a54.LENGTHS[net.split()[1]]),
                                    np.repeat([False, True], [len(M) - len(A), len(A)]), np.repeat([False, True], [len(V) - len(AV), len(AV)]))
        out['epochs'][name], out['added'][name], out['training'][name] = epochs, len(extra), len(train)
        known = set(map(bytes, distinct(tr)[0]))
        seen = dict(none={k: np.zeros(len(U[k]), bool) for k in kinds}, training={k: np.asarray([w.tobytes() in known for w in U[k]]) for k in kinds})
        err, views = {k: e(v) for k, v in Z.items()}, inside(e)
        some = np.random.default_rng(5951).permutation(len(T))[:30_000]
        flagged = None
        for source in ('features', 'errors'):
            of = (lambda v: v) if source == 'features' else (lambda v: views(v)['errors'])
            f = forest(of(T))
            x = {k: np.column_stack([err[k], -f.score_samples(of(Z[k]))]) for k in kinds}
            low = np.column_stack([e(T[some]), -f.score_samples(of(T[some]))])
            q = a51.judge(x, seen, (low.min(0), low.max(0)))
            for key, v in a51.judge(dict(x, validation=low), {db: dict(v, validation=np.zeros(len(low), bool)) for db, v in seen.items()}, (low.min(0), low.max(0))).items():
                q[key]['t0 from training'] = {r: v[r] for r in ('algorithm 2', 'equation 3')} | dict(t0=v['t0'])
            out['pairs'][f'{name}+{source}'] = q
            if source == 'features' and len(more):
                D = z(X['deployed'][more])
                y = np.column_stack([e(D), -f.score_samples(D)])
                flagged = flags(y, float(np.percentile(err['validation'], 99.5)), np.asarray([w.tobytes() in known for w in U['deployed'][more]]))
        print(json.dumps(dict(division=_d['seed'], sizes=_d['sizes'], model=name, epochs=epochs, added=len(extra), training=len(train), f1_plain={a: round(out['pairs'][f'{name}+{a}']['plain|R|0.7|training']['algorithm 2']['f1'], 3) for a in ('features', 'errors')}, seconds=round(time.time() - began))), flush=True)
        return flagged
    for net in ('benign', 'margin short', 'margin long'):
        extra = np.zeros(0, int)
        for r in range(ROUNDS + 1 if net != 'margin short' else 1):
            more = parts[r] if r < ROUNDS and net != 'margin short' else np.zeros(0, int)
            hit = model(f'{net} round {r}', net, extra, more)
            if len(more):
                extra = np.r_[extra, more[hit]]
        if net != 'margin short':
            model(f'{net} control', net, np.random.default_rng(5952).permutation(len(X['deployed']))[:len(extra)], np.zeros(0, int))
    out['seconds'] = round(time.time() - began)
    (Path(_d['out']) / f"{_d['seed']}-{_d['sizes'].replace('+', '-')}-fit.json").write_text(json.dumps(out, indent=1))


def inside(e):
    return a55.inside(e)


def one(job):
    sizes, seed, threads = job
    began, (seq, length, attack) = time.time(), _d['raw']
    U, own = cut(seq, length, SIZES[sizes])
    _d.update(seed=f'window{seed}', sizes=sizes)
    info = prepare(U, own, attack, _d['names'], seed)
    _d.update(seed=f'window{seed}')
    a51.ATTACKS = ATTACKS
    (Path(_d['out']) / f"window{seed}-{sizes.replace('+', '-')}-sets.json").write_text(json.dumps(info, indent=1))
    print(json.dumps(dict(division=seed, sizes=sizes, prepared=round(time.time() - began), train=info['train'])), flush=True)
    fit(threads)


def run(a):
    began = time.time()
    Path(a.out).mkdir(parents=True, exist_ok=True)
    z = np.load(a.data, allow_pickle=False)
    vocab = a47.with_risky([str(v) for v in z['vocab']])
    to = np.asarray([vocab.index(str(v)) for v in z['vocab']], np.int16)
    _d.update(raw=(to[z['seq']], z['length'], z['attack']), names=vocab, out=a.out)
    jobs = [(s, int(k), a.threads) for s in ('5+10+15', '15') for k in a.divisions.split(',')]
    with mp.get_context('fork').Pool(a.parallel, maxtasksperchild=1) as pool_:
        pool_.map(one, jobs, chunksize=1)
    print('seconds', round(time.time() - began), flush=True)
    pool(a)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob('*-fit.json'))]
    a54.ATTACKS = ATTACKS
    rows = []
    for sizes in SIZES:
        g = [d for d in docs if d['sizes'] == sizes]
        if not g:
            continue
        for r in a54.summary(g):
            key = f"{r['attacks']}|{r['scale']}|0.7|{r['database']}"
            r['sizes'], r['auc'] = sizes, {al: round(float(np.mean([d['pairs'][r['pair']][f"{r['attacks']}|{r['scale']}|{al}|{r['database']}"]['at_paper_fpr']['balanced_accuracy'] for d in g])), 3) for al in a55.AUC_6}
            r['auc_far'] = round(max(abs(r['auc'][al] - v) for al, v in a55.AUC_6.items()), 3)
            r['t0_from_training'] = {m: round(float(np.mean([d['pairs'][r['pair']][key]['t0 from training'][r['rule']][m] for d in g])), 4) for m in a54.METRICS}
            rows.append(r)
    both = [r for r in rows if r['within'] and r['meets_figure_6']]
    out = dict(protocol='baseline-comparison-v1 amendment 59', paper=dict(table_11=a47.PAPER, figure_6=dict(f1=a51.FIGURE_6, auc=a55.AUC_6)), divisions=sorted({d['seed'] for d in docs}), epochs={f"{d['seed']} {d['sizes']}": d['epochs'] for d in docs},
               added={f"{d['seed']} {d['sizes']}": d['added'] for d in docs}, training={f"{d['seed']} {d['sizes']}": d['training'] for d in docs}, both=both, rows=rows)
    (Path(a.out) / 'dongting-a59.json').write_text(json.dumps(out, indent=1))
    print('divisions', out['divisions'], '| readings', len(rows), '| table 11', sum(r['within'] for r in rows), '| figure 6', sum(r['meets_figure_6'] for r in rows), '| both', len(both))
    print('largest change of F1 by T0 from training:', max(abs(r['mean']['f1'] - r['t0_from_training']['f1']) for r in rows))
    for r in rows:
        if r['database'] == 'training' and r['rule'] == 'algorithm 2' and r['scale'] == 'R':
            print(f"{r['sizes']:8}{r['pair']:31}{r['attacks']:9}", ' '.join(f"{r['mean'][m]:.3f}" for m in a54.METRICS), '*' if r['within'] else ' ', r['divisions_within'], '| F1', *(f'{v:.3f}' for v in r['figure_6'].values()), f"far {r['figure_6_far']:.3f} AUC far {r['auc_far']:.3f}")


def checked(sizes):
    one((sizes, 0, 1))
    W = _d['sets']
    assert all(((W[f'number {k}'] != W['plain']).sum(1) <= k).all() for k in MORE) and len(W['deployed']) >= ROUNDS


def test():
    """No DongTing data. Windows of 15 and the plain attacks are those of amendment 54; held-out parts share no window index; rounds add alarms only."""
    import tempfile
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(3, 10))]).astype(np.int16) for i in range(200)]
    attack, length, seq = np.arange(200) % 2 == 1, np.asarray([len(q) for q in seqs]), np.concatenate(seqs)
    U, own = cut(seq, length, (15,))
    V, _ = a48.cut_windows(seq, length)
    assert np.array_equal(U, V) and a48.L == 15
    P, po = cut(seq, length, (5, 10, 15))
    assert P.shape[1] == 15 and (P[:len(P) - len(U)][:, 10:] == PAD).all() and np.array_equal(P[-len(U):], U) and len(po) == len(P)
    a54.LENGTHS = dict(short=dict(epochs=3), long=dict(epochs=4))
    with tempfile.TemporaryDirectory() as d:
        _d.update(raw=(seq, length, attack), names=vocab, out=d)
        with mp.get_context('fork').Pool(2, maxtasksperchild=1) as both:
            both.map(checked, SIZES, chunksize=1)
        pool(argparse.Namespace(out=d))
        for p in Path(d).glob('*-fit.json'):
            q = json.loads(p.read_text())
            assert q['added']['benign round 0'] == 0 and q['added']['benign control'] == q['added']['benign round 3'] and q['training']['benign round 1'] == q['training']['benign round 0'] + q['added']['benign round 1']
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out'); ap.add_argument('--divisions', default='0,2,3')
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
