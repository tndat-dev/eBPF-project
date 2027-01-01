#!/usr/bin/env python3
"""Amendment 53 of baseline-comparison-v1: how many high-risk syscalls did DeSFAM put into its malicious sequences?

    desfam_dongting_a53.py run --data sequences.npz --out DIR [--seed 0] [--parallel 3] [--threads 1]
    desfam_dongting_a53.py pool --out DIR [--seed 0]
    desfam_dongting_a53.py test                        synthetic sequences only

Paper, IV.D.3: 'Malicious sequences are synthetically modified (e.g., insertion or permutation of high-risk syscalls like clone,
setuid) to simulate zero-day scenarios'. It never says how many. Earlier amendments put in one per window. Here the dose is the
only thing that moves: the same number in every window of 15 ('number'), or every syscall of the sequence with the same chance
('share', so the number differs between windows). Both models learn benign windows only and no label is used, as the paper writes.
Because one number is free, the F1 of table 11 alone proves nothing: the same dose has to give the six F1 of figure 6 too.
Models, scores and thresholds are those of amendment 50, division 0. Doses are nested: a larger one keeps the changes of a smaller.
"""
# DeSFAM trên DongTing: học đúng chữ bài (không nhãn), quét số syscall rủi ro bị chèn vào mỗi cửa sổ tấn công của tập test.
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
import desfam_dongting_a50 as a50  # noqa: E402
from baselines.desfam.detector import PAD, Settings  # noqa: E402
from baselines.desfam.lean import distinct  # noqa: E402

NUMBERS, SHARES = (1, 2, 3, 4, 6, 8), (.1, .2, .3, .4, .5, .7)
KINDS = ('plain', *(f'number {k}' for k in NUMBERS), *(f'share {q}' for q in SHARES))
VAES = ('mse', 'kl1')                                                 # as the paper writes; with the KL term of every VAE
FIGURE_6 = {0.: .87, .25: .89, .5: .91, .7: .93, .85: .91, 1.: .86}
a50.ATTACKS, a50.DATABASES = KINDS, ('none', 'training')
_d = a48._d


def changed(w, order, put, k):
    """The first k places of 'order' of every window hold clone or setuid; a shorter window is changed as far as it goes."""
    w, n = w.copy(), (w != PAD).sum(1)
    row, j = np.nonzero(np.arange(k) < n[:, None])
    w[row, order[row, j]] = put[row, j]
    return w


def prepare(U, own, attack, vocab, seed, pool):
    W, benign = a49.sets_of(U, own, attack, seed)
    W['plain'] = w = W.pop('attack')
    rng = np.random.default_rng(5300 + seed)
    r = rng.random(w.shape)
    r[w == PAD] = 2                                                  # padding comes last, so it is never changed
    order, put = np.argsort(r, 1), rng.choice([vocab.index(v) for v in a48.RISKY], w.shape)
    for k in NUMBERS:
        W[f'number {k}'] = changed(w, order, put, k)
    u = rng.random(w.shape)
    for q in SHARES:
        W[f'share {q}'] = np.where((u < q) & (w != PAD), put, w).astype(w.dtype)
    known = set(map(bytes, distinct(benign[2 * (len(benign) // 10):])[0]))
    seen = dict(none={k: np.zeros(len(v), bool) for k, v in W.items()}, training={k: np.asarray([x.tobytes() in known for x in v]) for k, v in W.items() if k != 'train'})
    _d.update(vocabulary=vocab, sets=W, coverage=a48.coverage(W, a48.mine(W['train'], Settings()), pool), seen=seen, seed=seed)
    return dict(sizes={k: len(v) for k, v in W.items()}, known_good={k: float(v.mean()) for k, v in seen['training'].items()})


def fit(job):
    table_, vae, threads = job
    import torch
    from sklearn.ensemble import IsolationForest
    torch.set_num_threads(threads)
    began, (table, feature), W, C = time.time(), table_.split(), _d['sets'], _d['coverage']
    how = dict(a50.VAES[vae])
    det = a50.TunedDeSFAM(Settings(mode='syscallad', window=a48.L, threads=threads, **{k: v for k, v in how.items() if k != 'kl'}), table, feature == 'count', _d['vocabulary'])
    det.kl = how['kl']
    Z = {k: det.features(W[k], C[k]) for k in W}
    mu, sd = Z['train'].mean(0), Z['train'].std(0)
    sd[sd == 0] = 1
    Z = {k: ((v - mu) / sd).astype(np.float32) for k, v in Z.items()}
    det.train_vae(Z['train'], Z['validation'])
    m = IsolationForest(n_estimators=100, max_samples=256, contamination=.02, random_state=0, n_jobs=threads).fit(Z['train'])
    x = {k: np.column_stack([a50.errors(det, z), -m.score_samples(z)]) for k, z in Z.items()}
    out = dict(seed=_d['seed'], table=table_, vae=vae, epochs=len(det.history), readings=a50.judge(x, _d['seen'], (x['train'].min(0), x['train'].max(0))), seconds=round(time.time() - began))
    (Path(_d['out']) / f"{_d['seed']}-{table_.replace(' ', '-')}-{vae}.json").write_text(json.dumps(out, indent=1))
    r = out['readings']
    print(json.dumps(dict(table=table_, vae=vae, epochs=out['epochs'], f1_by_dose={k: round(r[f'{k}|R|0.7|training']['algorithm 2']['f1'], 3) for k in KINDS}, seconds=out['seconds'])), flush=True)


def run(a):
    began, ctx = time.time(), mp.get_context('fork')
    Path(a.out).mkdir(parents=True, exist_ok=True)
    z = np.load(a.data, allow_pickle=False)
    vocab = a47.with_risky([str(v) for v in z['vocab']])
    to = np.asarray([vocab.index(str(v)) for v in z['vocab']], np.int16)
    U, own = a48.cut_windows(to[z['seq']], z['length'])
    _d['out'] = a.out
    with ctx.Pool(a.parallel) as pool:
        info = prepare(U, own, z['attack'], vocab, a.seed, pool)
    (Path(a.out) / f'{a.seed}-sets.json').write_text(json.dumps(info, indent=1))
    print(json.dumps(dict(prepared=round(time.time() - began), **info)), flush=True)
    with ctx.Pool(a.parallel, maxtasksperchild=1) as pool:
        pool.map(fit, [(t, v, a.threads) for v in VAES for t in a50.TABLES], chunksize=1)
    print('seconds', round(time.time() - began), flush=True)


def figure_6(r, kind, scale, db):
    """F1 for every alpha with the threshold that leaves the paper's FPR on benign validation windows, and the largest distance."""
    f = {al: r[f'{kind}|{scale}|{al}|{db}']['at_paper_fpr']['f1'] for al in FIGURE_6}
    return f, max(abs(f[al] - v) for al, v in FIGURE_6.items())


def pool(a):
    rows, r3 = [], lambda r: {k: round(r[k], 3) for k in ('f1', 'recall', 'fpr', 'balanced_accuracy', 'accuracy')}
    for p in sorted(Path(a.out).glob(f'{a.seed}-*-*-*.json')):
        d = json.loads(p.read_text())
        for kind in KINDS:
            for db in ('none', 'training'):
                for scale in a47.SCALES:
                    q = d['readings'][f'{kind}|{scale}|0.7|{db}']
                    f, far = figure_6(d['readings'], kind, scale, db)
                    for rule in ('algorithm 2', 'equation 3'):
                        rows.append(dict(table=d['table'], vae=d['vae'], attacks=kind, scale=scale, database=db, rule=rule, table_11=r3(q[rule]), meets_table_11=a47.near(q[rule]), distance_table_11=round(max(abs(q[rule][k] - v) for k, v in a47.PAPER.items()), 3),
                                         at_paper_fpr=r3(q['at_paper_fpr']), figure_6={str(k): round(v, 3) for k, v in f.items()}, distance_figure_6=round(far, 3), meets_figure_6=far <= a47.NEAR))
    both = [r for r in rows if r['meets_table_11'] and r['meets_figure_6']]           # scale R: the formula of the paper; M (min-max): beside
    rows.sort(key=lambda r: max(r['distance_table_11'], r['distance_figure_6']))
    out = dict(protocol='baseline-comparison-v1 amendment 53', seed=a.seed, readings=len(rows), meet_table_11=sum(r['meets_table_11'] for r in rows), meet_figure_6=sum(r['meets_figure_6'] for r in rows), meet_both=both, nearest=rows[:40],
               by_dose={k: dict(best_table_11=min((r for r in rows if r['attacks'] == k and r['scale'] == 'R'), key=lambda r: r['distance_table_11']), best_figure_6=min((r for r in rows if r['attacks'] == k), key=lambda r: r['distance_figure_6'])) for k in KINDS})
    (Path(a.out) / f'dongting-a53-{a.seed}.json').write_text(json.dumps(out, indent=1))
    print('readings', len(rows), '| meet table 11', out['meet_table_11'], '| meet figure 6', out['meet_figure_6'], '| meet both', len(both))
    show = lambda r: f"{r['table']} {r['vae']} {r['attacks']} {r['scale']} {r['database']} {r['rule']} | table 11 {r['table_11']} | figure 6 {list(r['figure_6'].values())} | far {r['distance_table_11']} {r['distance_figure_6']}"
    for r in rows[:6]:
        print('nearest', show(r))
    for k, g in out['by_dose'].items():
        print(k, '\n   table 11:', show(g['best_table_11']), '\n   figure 6:', show(g['best_figure_6']))


def test():
    """No DongTing data. Doses are nested, never touch padding, and number 1 is the kind of window amendment 50 calls 'replaced'."""
    import tempfile
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(1, 10))]).astype(np.int16) for i in range(300)]
    attack, length = np.arange(300) % 2 == 1, np.asarray([len(q) for q in seqs])
    U, own = a48.cut_windows(np.concatenate(seqs), length)
    a50.TABLES, risky = ('G10 z', 'NAME z'), [vocab.index(v) for v in a48.RISKY]
    with tempfile.TemporaryDirectory() as d, mp.get_context('fork').Pool(2) as p:
        _d['out'] = d
        prepare(U, own, attack, vocab, 0, p)
        W, before = _d['sets'], _d['sets']['plain']
        for k in NUMBERS:
            w = W[f'number {k}']
            n = (w != PAD).sum(1)
            assert ((w == PAD) == (before == PAD)).all() and (np.isin(w, risky).sum(1) >= np.minimum(k, n)).all()
            assert ((w != W['plain']).sum(1) <= k).all() and np.isin(w[w != before], risky).all()
            before = w
        before, full = W['plain'], W['plain'] != PAD
        for q in SHARES:
            w = W[f'share {q}']
            assert ((w != PAD) == full).all() and np.isin(w[w != before], risky).all()
            assert abs(np.isin(w, risky)[full].mean() - q - (1 - q) * np.isin(W['plain'], risky)[full].mean()) < .06
            before = w
        ref, _ = a49.sets_of(U, own, attack, 0)
        assert np.array_equal(ref['attack'], W['plain']) and np.array_equal(ref['train'], W['train']), 'the division of amendment 50'
        for t in a50.TABLES:
            for v in VAES:
                fit((t, v, 1))
        pool(argparse.Namespace(out=d, seed=0))
        r = json.loads((Path(d) / '0-G10-z-mse.json').read_text())['readings']
        assert r['number 8|R|0.7|none']['at_paper_fpr']['recall'] >= r['plain|R|0.7|none']['at_paper_fpr']['recall']
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out'); ap.add_argument('--seed', type=int, default=0)
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
