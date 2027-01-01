#!/usr/bin/env python3
"""Amendment 55 of baseline-comparison-v1: what the isolation forest looks at, judged on all twelve values of Figure 6.

    desfam_dongting_a55.py run --data sequences.npz --out DIR [--divisions 0,2,3,4,5] [--parallel 3] [--threads 1]
    desfam_dongting_a55.py pool --out DIR
    desfam_dongting_a55.py test                        synthetic sequences only

The network is the one amendment 54 selected (labels, at most 200 epochs). Figure 6 gives the forest alone F1 0.87 and AUC 0.90,
about as good as the network alone; on the features of the window it reaches 0.38. The paper never names the input of the forest:
  features  the features of the window (amendment 54 bit for bit)
  errors    the squared error of the network for every feature
  hidden    the 32 outputs of the hidden layer of the encoder
  joint     the 8 latent means and the error of the network
  pair      one forest on benign and one on attack windows, features, score = benign minus attack
Divisions, test attacks, thresholds and the formula of the paper as amendment 54. The scores are kept, so a later reading needs no training.
"""
# DeSFAM trên DongTing: đổi đầu vào của rừng cô lập, chấm theo đủ 12 giá trị của hình 6 (F1 và AUC theo alpha).
import argparse
import json
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a47 as a47  # noqa: E402
import desfam_dongting_a48 as a48  # noqa: E402
import desfam_dongting_a51 as a51  # noqa: E402
import desfam_dongting_a54 as a54  # noqa: E402
from baselines.desfam.detector import Settings  # noqa: E402

AUC_6 = dict(zip(a51.FIGURE_6, (.90, .91, .92, .94, .93, .89)))      # desfam_figure6.py
INPUTS, NET = ('features', 'errors', 'hidden', 'joint', 'pair'), 'margin long'
_d = a48._d


def inside(errors):
    """Window -> (squared error per feature, hidden layer, latent means + error), from the network amendment 51 returns."""
    import torch
    parts = dict(zip(errors.__code__.co_freevars, errors.__closure__))
    enc, dec = parts['enc'].cell_contents, parts['dec'].cell_contents

    def views(M):
        out = []
        with torch.no_grad():
            for x in torch.tensor(M).split(65536):
                mu = enc(x).chunk(2, -1)[0]
                e = (dec(mu) - x) ** 2
                out.append((e.numpy(), enc[:2](x).numpy(), torch.cat([mu, e.mean(1, keepdim=True)], 1).numpy()))
        return dict(zip(('errors', 'hidden', 'joint'), map(np.concatenate, zip(*out))))
    return views


def fit(threads):
    import torch
    from sklearn.ensemble import IsolationForest
    torch.set_num_threads(threads)
    began, (table, feature), W, C = time.time(), a54.TABLE.split(), _d['sets'], _d['coverage']
    s = Settings(mode='syscallad', window=a48.L, threads=threads)
    det = a48.WindowDeSFAM(s, table, feature == 'count', _d['vocabulary'])
    Z = {k.replace(' ' + a54.KIND, ''): det.features(W[k], C[k]) for k in W if ' ' not in k or k.endswith(a54.KIND)}
    mu, sd = Z['train'].mean(0), Z['train'].std(0)
    sd[sd == 0] = 1
    for z in Z.values():
        z -= mu; z /= sd
    n, nv = len(Z['attack_train']), len(Z['attack_validation'])
    M, V = np.concatenate([Z['train'][:n], Z['attack_train']]), np.concatenate([Z['validation'][:nv], Z['attack_validation']])
    y, yv = np.repeat([False, True], [len(M) - n, n]), np.repeat([False, True], [len(V) - nv, nv])
    kinds = ('train', 'validation', 'test', 'attack_validation', *a54.ATTACKS)
    forest = lambda X: IsolationForest(n_estimators=s.trees, contamination=s.contamination, random_state=s.seed, n_jobs=threads).fit(X)
    score = lambda f, of: {k: -f.score_samples(of[k]) for k in kinds}
    e, epochs = a51.network(M, V, Settings(mode='syscallad', window=a48.L, threads=threads, **a54.LENGTHS['long']), y, yv)
    views = inside(e)
    seen_by = {k: views(Z[k]) for k in kinds}
    F = dict(features=score(forest(Z['train']), Z))
    for name in ('errors', 'hidden', 'joint'):
        of = {k: v[name] for k, v in seen_by.items()}
        F[name] = score(forest(of['train']), of)
    other = score(forest(Z['attack_train']), Z)
    F['pair'] = {k: F['features'][k] - other[k] for k in kinds}
    net = {k: e(Z[k]) for k in kinds}
    seen = {db: {k: v[k if k in v else f'{k} {a54.KIND}'] for k in kinds if k != 'train'} for db, v in _d['seen'].items()}
    out = dict(seed=_d['seed'], table=a54.TABLE, training_attacks=a54.KIND, epochs={NET: epochs}, pairs={})
    for name in INPUTS:
        x = {k: np.column_stack([net[k], F[name][k]]) for k in kinds}
        out['pairs'][f'{NET}+{name}'] = a51.judge(x, seen, (x['train'].min(0), x['train'].max(0)))
    keep = {f'network|{k}': v for k, v in net.items()} | {f'{name}|{k}': v for name, f in F.items() for k, v in f.items()}
    np.savez_compressed(Path(_d['out']) / f"{_d['seed']}-scores.npz", **{k: v.astype(np.float32) for k, v in keep.items()}, **{f'known|{k}': v for k, v in seen['training'].items()})
    out['seconds'] = round(time.time() - began)
    (Path(_d['out']) / f"{_d['seed']}-fit.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(dict(division=_d['seed'], epochs=epochs, forest_alone_f1_plain={p.split('+')[1]: round(q['plain|R|0.0|training']['at_paper_fpr']['f1'], 3) for p, q in out['pairs'].items()}, seconds=out['seconds'])), flush=True)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob('*-fit.json'))]
    rows = a54.summary(docs)
    for r in rows:
        r['auc'] = {al: round(float(np.mean([d['pairs'][r['pair']][f"{r['attacks']}|{r['scale']}|{al}|{r['database']}"]['at_paper_fpr']['balanced_accuracy'] for d in docs])), 3) for al in AUC_6}
        r['auc_far'] = round(max(abs(r['auc'][al] - v) for al, v in AUC_6.items()), 3)
        r['meets_auc'] = r['auc_far'] <= a47.NEAR
    both = [r for r in rows if r['within'] and r['meets_figure_6']]
    out = dict(protocol='baseline-comparison-v1 amendment 55', paper=dict(table_11=a47.PAPER, figure_6=dict(f1=a51.FIGURE_6, auc=AUC_6)), divisions=[d['seed'] for d in docs], epochs={d['seed']: d['epochs'] for d in docs}, both=both, rows=rows)
    (Path(a.out) / 'dongting-a55.json').write_text(json.dumps(out, indent=1))
    print('divisions', out['divisions'], '| readings', len(rows), '| table 11', sum(r['within'] for r in rows), '| figure 6, F1', sum(r['meets_figure_6'] for r in rows), '| and AUC', sum(r['meets_figure_6'] and r['meets_auc'] for r in rows), '| table 11 and figure 6', len(both))
    for r in rows:
        if r['database'] == 'training' and r['rule'] == 'algorithm 2':
            print(f"{r['pair'].split('+')[1]:9}{r['attacks']:9}{r['scale']}", ' '.join(f"{r['mean'][m]:.3f}" for m in a54.METRICS), '*' if r['within'] else ' ', r['divisions_within'], '| F1', *(f'{v:.3f}' for v in r['figure_6'].values()), f"far {r['figure_6_far']:.3f}", '| AUC', *(f'{v:.3f}' for v in r['auc'].values()), f"far {r['auc_far']:.3f}")


def test():
    """No DongTing data. 'features' equals amendment 54 on every reading; the views are those of the network; saved scores give the same F1."""
    import tempfile
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(3, 10))]).astype(np.int16) for i in range(200)]
    attack, length, seq = np.arange(200) % 2 == 1, np.asarray([len(q) for q in seqs]), np.concatenate(seqs)
    U, own = a48.cut_windows(seq, length)
    old = a54.fit
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as d2:
        _d.update(all=(U, own, attack, a54.a52.contents(seq, length)), names=vocab, out=d)
        a54.fit = old; a54.one((('window', 2), 1))
        ref = json.loads((Path(d) / 'window2-fit.json').read_text())
        _d['out'] = d2
        a54.fit = fit; a54.one((('window', 2), 1))
        mine = json.loads((Path(d2) / 'window2-fit.json').read_text())
        assert mine['pairs'][f'{NET}+features'] == ref['pairs'][f'{NET}+features'] and mine['epochs'][NET] == ref['epochs'][NET], 'the network and forest of amendment 54'
        z = np.load(Path(d2) / 'window2-scores.npz')
        assert {f'{i}|{k}' for i in ('network', *INPUTS) for k in ('train', 'validation', 'test', 'attack_validation', *a54.ATTACKS)} <= set(z.files)
        for name in INPUTS:
            v, b, t = (np.where(z[f'known|{k}'], -np.inf, z[f'{name}|{k}'].astype(float)) for k in ('validation', 'test', 'plain'))
            c = a47.quantile(v, 1 - a47.FPR)
            assert abs(a47.at(float((t > c).mean()), float((b > c).mean()))['f1'] - mine['pairs'][f'{NET}+{name}']['plain|R|0.0|training']['at_paper_fpr']['f1']) < .02, name
        import torch
        e, _ = a51.network(rng.normal(size=(600, 5)).astype(np.float32), rng.normal(size=(100, 5)).astype(np.float32), Settings(mode='syscallad', window=15, threads=1, epochs=2))
        x = rng.normal(size=(7, 5)).astype(np.float32)
        v = inside(e)(x)
        assert v['errors'].shape == (7, 5) and v['hidden'].shape == (7, 32) and v['joint'].shape == (7, 9)
        assert np.allclose(v['errors'].mean(1), e(x), atol=1e-5) and np.allclose(v['joint'][:, 8], e(x), atol=1e-5) and np.allclose(v['joint'][:, :8], a54.latent(e)(x), atol=1e-6)
        pool(argparse.Namespace(out=d2))
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool', 'test')); ap.add_argument('--data'); ap.add_argument('--out'); ap.add_argument('--divisions', default='0,2,3,4,5')
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    if a.cmd == 'run':
        a54.fit = fit
        a54.run(a)
    else:
        test() if a.cmd == 'test' else pool(a)


if __name__ == '__main__':
    main()
