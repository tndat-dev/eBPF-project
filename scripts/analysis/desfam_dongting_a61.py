#!/usr/bin/env python3
"""Amendment 61 of baseline-comparison-v1: DeSFAM whose models see the order of the syscalls, and attack windows that differ from benign ones.

    desfam_dongting_a61.py run --data sequences.npz --out DIR [--divisions 0,2,3] [--parallel 3] [--threads 1]
    desfam_dongting_a61.py pool --out DIR
    desfam_dongting_a61.py test                        synthetic sequences only

Every earlier amendment gave both models the frequencies of IV.D.3, which do not see the order. IV.D.4 writes that the VAE
'learns to reconstruct benign syscall windows' and 'models nonlinear sequence structures', and IV.D.3 changes attacks by
'permutation' too. Input of both models:
  table         28 frequencies, pattern coverage (as amendment 54)
  order         for each of the 15 places which of the 28 groups it holds (padding: none)
  order+table   both
  number        the 15 x86-64 syscall numbers
  number+table  both
All standardised on the benign training windows. Networks: 'benign' (no label, as written; short and long) and 'margin' (labels, long).
Test attacks: plain; half with one syscall replaced; all replaced; 'permuted': half in random order; 'new': plain ones whose
window does not occur among the benign training windows.
"""
# DeSFAM trên DongTing: mô hình thấy thứ tự syscall trong cửa sổ; và chỉ chấm cửa sổ tấn công khác cửa sổ bình thường đã học.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import re
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a47 as a47  # noqa: E402
import desfam_dongting_a48 as a48  # noqa: E402
import desfam_dongting_a51 as a51  # noqa: E402
import desfam_dongting_a52 as a52  # noqa: E402
import desfam_dongting_a54 as a54  # noqa: E402
import desfam_dongting_a55 as a55  # noqa: E402
from baselines.desfam.detector import PAD, Settings  # noqa: E402

INPUTS = ('table', 'order', 'order+table', 'number', 'number+table')
NETS = (('benign', 'short'), ('benign', 'long'), ('margin', 'long'))
ATTACKS = (*a54.ATTACKS, 'permuted', 'new')
HEADER = '/usr/include/x86_64-linux-gnu/asm/unistd_64.h'
_d = a48._d


def numbers(vocab):
    """x86-64 number of every name; names without one follow after the largest."""
    have = {k: int(v) for k, v in re.findall(r'#define __NR_(\w+)\s+(\d+)', Path(HEADER).read_text())}
    out, last, missing = [], max(have.values()), []
    for v in vocab:
        if v not in have:
            missing.append(v); last += 1
        out.append(have.get(v, last))
    return np.asarray(out, np.float32), missing


def view(name, U, cov, det, number):
    """The input of both models before standardising."""
    parts = []
    if 'order' in name:
        n, g = len(det.categories), np.asarray(det.group, np.int64)
        X = np.zeros((len(U), U.shape[1], n), np.float32)
        r, c = np.nonzero(U != PAD)
        X[r, c, g[U[r, c]]] = 1
        parts.append(X.reshape(len(U), -1))
    if 'number' in name:
        parts.append(np.where(U == PAD, -1, number[np.where(U == PAD, 0, U)]).astype(np.float32))
    if 'table' in name:
        parts.append(det.features(U, cov))
    return np.concatenate(parts, 1) if len(parts) > 1 else parts[0]


def add_kinds(seed):
    """'permuted' and 'new' beside the sets of amendment 54."""
    W, rng = _d['sets'], np.random.default_rng(6100 + seed)
    p = W['plain'].copy()
    r = rng.random(p[::2].shape)
    r[p[::2] == PAD] = 2                                             # padding stays at the end
    p[::2] = np.take_along_axis(p[::2], np.argsort(r, 1), 1)
    W['permuted'] = p
    _d['coverage'].update(a48.coverage({'permuted': p}, a48.mine(W['train'], Settings()), a52.Here))
    new = ~_d['seen']['training']['plain']
    for D in (W, _d['coverage'], _d['attack_seen'], *_d['seen'].values()):
        D['new'] = D['plain'][new]
    train = {w.tobytes() for w in np.unique(_d['benign_training'], axis=0)}
    learnt = {w.tobytes() for w in np.unique(W['attack_train plain'], axis=0)}
    _d['seen']['none']['permuted'] = np.zeros(len(p), bool)
    _d['seen']['training']['permuted'] = np.asarray([w.tobytes() in train for w in p])
    _d['attack_seen']['permuted'] = np.asarray([w.tobytes() in learnt for w in p])
    return float(new.mean())


def fit(threads):
    import torch
    from sklearn.ensemble import IsolationForest
    torch.set_num_threads(threads)
    began, (table, feature), W, C, KIND = time.time(), a54.TABLE.split(), _d['sets'], _d['coverage'], a54.KIND
    base = dict(mode='syscallad', window=a48.L, threads=threads)
    s = Settings(**base)
    det = a48.WindowDeSFAM(s, table, feature == 'count', _d['vocabulary'])
    number, missing = numbers(_d['vocabulary'])
    kinds = ('train', 'validation', 'test', 'attack_validation', *ATTACKS)
    seen = {db: {k: v[k if k in v else f'{k} {KIND}'] for k in kinds if k != 'train'} for db, v in _d['seen'].items()}
    out = dict(seed=_d['seed'], names_without_number=missing, epochs={}, columns={}, pairs={})
    for name in INPUTS:
        Z = {k.replace(' ' + KIND, ''): view(name, W[k], C[k], det, number) for k in W if k != 'risky' and (' ' not in k or k.endswith(KIND))}
        mu, sd = Z['train'].mean(0), Z['train'].std(0)
        sd[sd == 0] = 1
        for z in Z.values():
            z -= mu; z /= sd
        out['columns'][name] = len(mu)
        n, nv = len(Z['attack_train']), len(Z['attack_validation'])
        M, V = np.concatenate([Z['train'][:n], Z['attack_train']]), np.concatenate([Z['validation'][:nv], Z['attack_validation']])
        y, yv = np.repeat([False, True], [len(M) - n, n]), np.repeat([False, True], [len(V) - nv, nv])
        f = IsolationForest(n_estimators=s.trees, contamination=s.contamination, random_state=s.seed, n_jobs=threads).fit(Z['train'])
        b = {k: -f.score_samples(Z[k]) for k in kinds}
        for net, length in NETS:
            t = Settings(**base, **a54.LENGTHS[length])
            e, epochs = a51.network(*((Z['train'], Z['validation'], t) if net == 'benign' else (M, V, t, y, yv)))
            pair = f'{name}: {net} {length}'
            x = {k: np.column_stack([e(Z[k]), b[k]]) for k in kinds}
            out['epochs'][pair], out['pairs'][pair] = epochs, a51.judge(x, seen, (x['train'].min(0), x['train'].max(0)))
            print(json.dumps(dict(division=_d['seed'], model=pair, epochs=epochs, f1={a: round(out['pairs'][pair][f'{a}|R|0.7|training']['algorithm 2']['f1'], 3) for a in ATTACKS}, seconds=round(time.time() - began))), flush=True)
    (Path(_d['out']) / f"{_d['seed']}-fit.json").write_text(json.dumps(out, indent=1))


def one(job):
    seed, threads = job
    began, (U, own, attack) = time.time(), _d['all']
    a51.ATTACKS = a54.BUILT
    info = a51.prepare(U, own, attack, _d['names'], seed, a52.Here)
    a54.add_half()
    _, benign = a48_benign(U, own, attack, seed)
    _d['benign_training'] = benign
    info['attack_windows_not_among_benign_training'] = add_kinds(seed)
    a51.ATTACKS, _d['seed'] = ATTACKS, f'window{seed}'
    (Path(_d['out']) / f'window{seed}-sets.json').write_text(json.dumps(info, indent=1))
    print(json.dumps(dict(division=seed, prepared=round(time.time() - began), new=info['attack_windows_not_among_benign_training'])), flush=True)
    fit(threads)


def a48_benign(U, own, attack, seed):
    """All benign training windows of the division, as amendment 51 takes them for 'known'."""
    import desfam_dongting_a49 as a49
    W, benign = a49.sets_of(U, own, attack, seed)
    return W, benign[2 * (len(benign) // 10):]


def run(a):
    began = time.time()
    Path(a.out).mkdir(parents=True, exist_ok=True)
    z = np.load(a.data, allow_pickle=False)
    vocab = a47.with_risky([str(v) for v in z['vocab']])
    to = np.asarray([vocab.index(str(v)) for v in z['vocab']], np.int16)
    U, own = a48.cut_windows(to[z['seq']], z['length'])
    _d.update(all=(U, own, z['attack']), names=vocab, out=a.out)
    with mp.get_context('fork').Pool(a.parallel, maxtasksperchild=1) as p:
        p.map(one, [(int(k), a.threads) for k in a.divisions.split(',')], chunksize=1)
    print('seconds', round(time.time() - began), flush=True)
    pool(a)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob('*-fit.json'))]
    a54.ATTACKS = ATTACKS
    rows = a54.summary(docs)
    for r in rows:
        r['auc'] = {al: round(float(np.mean([d['pairs'][r['pair']][f"{r['attacks']}|{r['scale']}|{al}|{r['database']}"]['at_paper_fpr']['balanced_accuracy'] for d in docs])), 3) for al in a55.AUC_6}
    both = [r for r in rows if r['within'] and r['meets_figure_6']]
    (Path(a.out) / 'dongting-a61.json').write_text(json.dumps(dict(protocol='baseline-comparison-v1 amendment 61', divisions=[d['seed'] for d in docs], epochs={d['seed']: d['epochs'] for d in docs}, columns=docs[0]['columns'],
        names_without_number=docs[0]['names_without_number'], both=both, rows=rows), indent=1))
    print('divisions', [d['seed'] for d in docs], '| readings', len(rows), '| table 11', sum(r['within'] for r in rows), '| figure 6', sum(r['meets_figure_6'] for r in rows), '| both', len(both))
    for r in rows:
        if r['scale'] == 'R' and r['rule'] == 'algorithm 2' and r['database'] == 'training':
            print(f"{r['pair']:28}{r['attacks']:9}", ' '.join(f"{r['mean'][m]:.3f}" for m in a54.METRICS), '*' if r['within'] else ' ', r['divisions_within'], '| F1', *(f'{v:.3f}' for v in r['figure_6'].values()), f"far {r['figure_6_far']:.3f}")


def test():
    """No DongTing data. 'table' is amendment 54 bit for bit; the order view changes when a window is permuted, the table does not."""
    import tempfile
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(2, 10))]).astype(np.int16) for i in range(200)]
    attack, length, seq = np.arange(200) % 2 == 1, np.asarray([len(q) for q in seqs]), np.concatenate(seqs)
    U, own = a48.cut_windows(seq, length)
    a54.LENGTHS = dict(short=dict(epochs=3), long=dict(epochs=4))
    num, missing = numbers(vocab)
    assert not missing and num[vocab.index('read')] == 0 and num[vocab.index('clone')] == 56
    with tempfile.TemporaryDirectory() as d:
        _d.update(all=(U, own, attack), names=vocab, out=d)
        one((2, 1))
        W, C, S = _d['sets'], _d['coverage'], _d['seen']['training']
        assert (np.sort(W['permuted'], 1) == np.sort(W['plain'], 1)).all() and (W['permuted'][1::2] == W['plain'][1::2]).all() and (W['permuted'] != W['plain']).any()
        assert not S['new'].any() and len(W['new']) == (~S['plain']).sum() == len(C['new'])
        known = {w.tobytes() for w in _d['benign_training']}
        assert [w.tobytes() in known for w in W['plain']] == S['plain'].tolist(), 'the benign training windows are those of amendment 51'
        det = a48.WindowDeSFAM(Settings(mode='syscallad', window=15), 'G28', False, vocab)
        v = {k: view('order', W[k], C[k], det, num) for k in ('plain', 'permuted')}
        t = {k: view('table', W[k], C[k] * 0, det, num) for k in v}
        assert np.allclose(t['plain'], t['permuted']) and (v['plain'] != v['permuted']).any() and (v['plain'].sum(1) == (W['plain'] != PAD).sum(1)).all()
        mine = json.loads((Path(d) / 'window2-fit.json').read_text())
        _d.update(all=(U, own, attack, a52.contents(seq, length)))
        keep, a54.ATTACKS = a54.ATTACKS, ('plain', 'half', 'replaced')
        a54.one((('window', 2), 1))
        ref = json.loads((Path(d) / 'window2-fit.json').read_text())
        for net, l in NETS:
            r = ref['pairs'][f'{net} {l}+features']
            assert all(r[k] == mine['pairs'][f'table: {net} {l}'][k] for k in r), 'table = amendment 54'
        (Path(d) / 'window2-fit.json').write_text(json.dumps(mine))
        pool(argparse.Namespace(out=d))
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out'); ap.add_argument('--divisions', default='0,2,3')
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
