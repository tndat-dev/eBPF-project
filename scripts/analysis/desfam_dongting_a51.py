#!/usr/bin/env python3
"""Amendment 51 of baseline-comparison-v1: DeSFAM with attack windows in the training set, with the window as the unit.

    desfam_dongting_a51.py run --data sequences.npz --out DIR [--seed 0] [--parallel 2] [--threads 1]
    desfam_dongting_a51.py pool --out DIR [--seed 0]
    desfam_dongting_a51.py test                        synthetic sequences only

The paper trains and calibrates 'leveraging its 18,966 labeled sequences', speaks of 'a balanced and high-quality training set'
(benign and malicious) and of synthetically modified malicious sequences; IV.D.4 says that the VAE learns benign windows. It never
says how the malicious part enters the training. Pairs of a network and a forest, from the closest to the text to the farthest:
  mixed+mixed    both models of the paper fitted on as many attack as benign windows, no label used
  benign+mixed   the VAE on benign windows, the forest on the mixture
  margin+benign  the VAE lowers the error of benign windows and raises that of attack windows up to 1 (twice the floor of T)
  margin+mixed   the same network with the forest on the mixture
  pair+pair      one network and one forest per class; score = benign model minus attack model
  benign+labels  a random forest that learns the labels takes the place of the isolation forest: no longer the paper's model
  margin+labels  the same with the margin network
Training attacks: plain, or half of them with one syscall replaced by clone or setuid. Windows, division and test attacks as
amendment 50. Thresholds: benign validation windows, or 'calibrated': largest F1 on validation windows of both classes.
"""
# DeSFAM trên DongTing: cho cửa sổ tấn công tham gia lúc học (bài nói "tập huấn luyện cân bằng" nhưng không nói dùng thế nào).
import argparse
import json
import math
import multiprocessing as mp
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a47 as a47  # noqa: E402
import desfam_dongting_a48 as a48  # noqa: E402
import desfam_dongting_a49 as a49  # noqa: E402
from baselines.desfam.detector import PAD, Settings  # noqa: E402
from baselines.desfam.lean import distinct  # noqa: E402

PAIRS = (('mixed', 'mixed'), ('benign', 'mixed'), ('margin', 'benign'), ('margin', 'mixed'), ('pair', 'pair'), ('benign', 'labels'), ('margin', 'labels'))
TABLES, KINDS = ('G10 z', 'G28 z', 'NAME z', 'G10 count', 'G28 count'), ('plain', 'augmented')
ATTACKS, DATABASES = ('plain', 'replaced', 'risky'), ('none', 'training')
FIGURE_6 = dict(zip(map(str, a47.ALPHAS), (.87, .89, .91, .93, .91, .86)))              # F1 by alpha, read from Figure 6
MARGIN, BALANCED, LABELLED = 1., 80_000, 60_000
_d = a48._d


def network(Z, V, s, y=None, yv=None):
    """The VAE of amendment 50 ('mse': error only). With labels (True: attack) an attack window costs what its error lacks to MARGIN."""
    import torch
    nn = torch.nn
    torch.manual_seed(s.seed)
    torch.set_num_threads(s.threads)
    d = Z.shape[1]
    enc = nn.Sequential(nn.Linear(d, s.hidden), nn.SELU(), nn.Dropout(s.dropout), nn.Linear(s.hidden, 2 * s.latent))
    dec = nn.Sequential(nn.Linear(s.latent, s.hidden), nn.SELU(), nn.Dropout(s.dropout), nn.Linear(s.hidden, d))
    net = nn.ModuleList([enc, dec])
    opt = torch.optim.Adam(net.parameters(), lr=s.lr, weight_decay=s.weight_decay)
    X, Vt = torch.tensor(Z), torch.tensor(V)
    y, yv = (None if t is None else torch.tensor(t) for t in (y, yv))

    def loss_of(x, t, sample):
        mu, logvar = enc(x).chunk(2, -1)
        r = dec(mu + torch.randn_like(mu) * (0.5 * logvar).exp() if sample else mu)
        e = ((r - x) ** 2).sum(1)
        return (e if t is None else torch.where(t, (MARGIN * d - e).clamp(min=0), e)).mean()
    best, bad, state, epochs = math.inf, 0, None, 0
    while epochs < s.epochs and bad < s.patience:
        net.train()
        for ix in torch.randperm(len(X)).split(s.batch):
            opt.zero_grad()
            loss_of(X[ix], None if y is None else y[ix], True).backward()
            opt.step()
        net.eval()
        with torch.no_grad():
            v = float(sum(loss_of(Vt[i:i + 8192], None if yv is None else yv[i:i + 8192], False) * len(Vt[i:i + 8192]) for i in range(0, len(Vt), 8192)) / max(len(Vt), 1))
        epochs += 1
        if v < best * (1 - 1e-4):
            best, bad, state = v, 0, {k: t.detach().clone() for k, t in net.state_dict().items()}
        else:
            bad += 1
    if state:
        net.load_state_dict(state)
    net.eval()

    def errors(M):
        with torch.no_grad():
            return np.concatenate([((dec(enc(x).chunk(2, -1)[0]) - x) ** 2).mean(1).numpy() for x in torch.tensor(M).split(65536)])
    return errors, epochs


def calibrated(b, t):
    """Threshold with the largest F1 at the paper's share of attacks."""
    c = np.unique(np.r_[b, t, -np.inf])
    tpr, fpr = (1 - np.searchsorted(np.sort(v), c, 'right') / len(v) for v in (t, b))
    p = a47.SHARE
    return c[np.argmax(2 * p * tpr / np.maximum(p * tpr + (1 - p) * fpr + p, 1e-12))]


def judge(x, seen, scale):
    """x: kind -> (network, forest) scores; seen: database -> kind -> known-good or not. Test labels only in 'ceiling'."""
    out = {}
    for attack in ATTACKS:
        y = np.r_[np.zeros(len(x['test']), bool), np.ones(len(x[attack]), bool)]
        order, cols, A, t0 = np.random.default_rng(1212).permutation(len(y)), [], [], []
        new = ~_d['attack_seen'][attack]
        for sc in a47.SCALES:
            f = lambda k, al: a47.fuse(x[k], None, scale if sc == 'M' else None, al, 0)
            t = float(np.percentile(f('validation', 1.), 99.5))
            for al in a47.ALPHAS:
                raw = {k: f(k, al) for k in ('validation', 'test', attack, 'attack_validation')}
                for db in DATABASES:
                    v, b, a, va = (np.where(seen[db][k], -np.inf, raw[k]) for k in ('validation', 'test', attack, 'attack_validation'))
                    rate = lambda c: a47.at(float((a > c).mean()), float((b > c).mean()))
                    c = a47.quantile(v, 1 - a47.FPR)
                    key = f'{attack}|{sc}|{al}|{db}'
                    out[key] = dict(t0=t, at_paper_fpr=dict(rate(c), recall_of_new_windows=float((a[new] > c).mean())), calibrated=rate(calibrated(v, va)), ceiling=a47.best(b, a))
                    j = np.r_[b, a][order]
                    cols += [(key, 'equation 3'), (key, 'algorithm 2')]; A += [np.where(np.isinf(j), np.nan, j)] * 2; t0 += [t, t]
        F, yo = a49.ema(np.stack(A, 1), np.asarray(t0), np.zeros(len(cols), bool), np.asarray([c[1] == 'equation 3' for c in cols])), y[order]
        for i, (key, rule) in enumerate(cols):
            out[key][rule] = a47.at(float(F[yo, i].mean()), float(F[~yo, i].mean()))
    return out


def replaced(w, rng, risky):
    w = w.copy()
    w[np.arange(len(w)), (rng.random(len(w)) * (w != PAD).sum(1)).astype(int)] = rng.choice(risky, len(w))
    return w


def prepare(U, own, attack, vocab, seed, pool):
    """Division, benign windows and plain and replaced attacks of amendment 50; attack windows for training and validation are others."""
    rng, risky = np.random.default_rng(4900 + seed), [vocab.index(v) for v in a48.RISKY]
    W, benign = a49.sets_of(U, own, attack, seed)
    bad = attack[own]
    rng.permutation(np.flatnonzero(~bad))
    t = rng.permutation(np.flatnonzero(bad))
    m = len(W['attack'])
    assert np.array_equal(U[t[:m]], W['attack'])
    n = min(BALANCED, (len(t) - m) // 2)
    nv = min(len(W['validation']), (len(t) - m) // 5)
    W['plain'] = W.pop('attack')
    W['replaced'] = replaced(W['plain'], np.random.default_rng(5000 + seed), risky)
    held = np.r_[t[:m], t[m + nv + n:]]                              # neither trained on nor used for validation
    rng = np.random.default_rng(5100 + seed)
    W['risky'] = U[rng.permutation(held[np.isin(U[held], risky).any(1)])[:m]]
    for name, part in (('attack_validation', t[m:m + nv]), ('attack_train', t[m + nv:m + nv + n])):
        W[f'{name} plain'] = U[part]
        half = U[part].copy()
        half[::2] = replaced(half[::2], rng, risky)
        W[f'{name} augmented'] = half
    known = set(map(bytes, distinct(benign[2 * (len(benign) // 10):])[0]))
    learnt = set(map(bytes, distinct(W['attack_train plain'])[0]))
    seen = dict(none={k: np.zeros(len(w), bool) for k, w in W.items()}, training={k: np.asarray([r.tobytes() in known for r in w]) for k, w in W.items() if 'train' not in k})
    _d.update(vocabulary=vocab, sets=W, coverage=a48.coverage(W, a48.mine(W['train'], Settings()), pool), seen=seen, seed=seed,
              attack_seen={k: np.asarray([r.tobytes() in learnt for r in W[k]]) for k in ('test', *ATTACKS)})
    return dict(sizes={k: len(w) for k, w in W.items()}, known_good={k: float(v.mean()) for k, v in seen['training'].items()},
                in_attack_training={k: float(v.mean()) for k, v in _d['attack_seen'].items()}, holds_clone_or_setuid={k: float(np.isin(W[k], risky).any(1).mean()) for k in ('test', *ATTACKS)})


def fit(job):
    table_, kind, threads = job
    import torch
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    torch.set_num_threads(threads)
    began, (table, feature), W, C = time.time(), table_.split(), _d['sets'], _d['coverage']
    s = Settings(mode='syscallad', window=a48.L, threads=threads)
    det = a48.WindowDeSFAM(s, table, feature == 'count', _d['vocabulary'])
    Z = {k.replace(' ' + kind, ''): det.features(W[k], C[k]) for k in W if ' ' not in k or k.endswith(kind)}
    mu, sd = Z['train'].mean(0), Z['train'].std(0)
    sd[sd == 0] = 1
    for z in Z.values():
        z -= mu; z /= sd
    n, nv = len(Z['attack_train']), len(Z['attack_validation'])
    M, V = np.concatenate([Z['train'][:n], Z['attack_train']]), np.concatenate([Z['validation'][:nv], Z['attack_validation']])
    y, yv = np.repeat([False, True], [len(M) - n, n]), np.repeat([False, True], [len(V) - nv, nv])
    kinds = ('train', 'validation', 'test', 'attack_validation', *ATTACKS)
    nets, epochs = {}, {}
    for name, args in dict(benign=(Z['train'], Z['validation'], s), mixed=(M, V, s), attack=(Z['attack_train'], Z['attack_validation'], s), margin=(M, V, s, y, yv)).items():
        e, epochs[name] = network(*args)
        nets[name] = {k: e(Z[k]) for k in kinds}
    nets['pair'] = {k: nets['benign'][k] - nets['attack'][k] for k in kinds}
    forests = {}
    for name, X in dict(benign=Z['train'], mixed=M, attack=Z['attack_train']).items():
        f = IsolationForest(n_estimators=s.trees, contamination=s.contamination, random_state=s.seed, n_jobs=threads).fit(X)
        forests[name] = {k: -f.score_samples(Z[k]) for k in kinds}
    forests['pair'] = {k: forests['benign'][k] - forests['attack'][k] for k in kinds}
    some = np.r_[np.arange(min(n, LABELLED)), len(M) - n + np.arange(min(n, LABELLED))]
    f = RandomForestClassifier(200, min_samples_leaf=2, class_weight='balanced', random_state=0, n_jobs=threads).fit(M[some], y[some])
    forests['labels'] = {k: f.predict_proba(Z[k])[:, 1] for k in kinds}
    seen = {db: {k: v[k if k in v else f'{k} {kind}'] for k in kinds if k != 'train'} for db, v in _d['seen'].items()}
    out = dict(seed=_d['seed'], table=table_, training_attacks=kind, epochs=epochs, mean_error={a: {k: float(v[k].mean()) for k in ('validation', *ATTACKS)} for a, v in nets.items()}, pairs={})
    for a, b in PAIRS:
        x = {k: np.column_stack([nets[a][k], forests[b][k]]) for k in kinds}
        out['pairs'][f'{a}+{b}'] = judge(x, seen, (x['train'].min(0), x['train'].max(0)))
    out['seconds'] = round(time.time() - began)
    (Path(_d['out']) / f"{_d['seed']}-{table_.replace(' ', '-')}-{kind}.json").write_text(json.dumps(out, indent=1))
    short = {p: [round(max((r['at_paper_fpr']['recall'] for k, r in q.items() if k.startswith('plain') and r['at_paper_fpr']['fpr'] <= .03), default=0), 3),
                 round(max(max(q[f'plain|R|0.7|{db}'][r]['f1'] for r in ('equation 3', 'algorithm 2')) for db in DATABASES), 3)] for p, q in out['pairs'].items()}
    print(json.dumps(dict(table=table_, training_attacks=kind, epochs=epochs, recall_and_paper_formula_f1_on_plain=short, seconds=out['seconds'])), flush=True)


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
        pool.map(fit, [(t, k, a.threads) for t in TABLES for k in KINDS], chunksize=1)
    print('seconds', round(time.time() - began), flush=True)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob(f'{a.seed}-*-*-*.json'))]
    rows = [dict(table=d['table'], kind=d['training_attacks'], pair=p, reading=k, **r) for d in docs for p, q in d['pairs'].items() for k, r in q.items()]
    f = lambda r: {k: round(r[k], 3) for k in ('f1', 'recall', 'fpr', 'balanced_accuracy', 'accuracy', 'recall_of_new_windows') if k in r}
    name = lambda r: f"{r['table']} | trained on {r['kind']} | {r['reading']}"
    out = dict(protocol='baseline-comparison-v1 amendment 51', seed=a.seed, fits=len(docs), figure_6=FIGURE_6, sets=json.loads((Path(a.out) / f'{a.seed}-sets.json').read_text()), groups={})
    for attack in ATTACKS:
        for p in ('+'.join(q) for q in PAIRS):
            g = [r for r in rows if r['pair'] == p and r['reading'].startswith(attack)]
            own, low = [r for r in g if '|R|0.7|' in r['reading']], [r for r in g if r['at_paper_fpr']['fpr'] <= .03]
            top = max(low, key=lambda r: r['at_paper_fpr']['recall'])
            word = max(own, key=lambda r: max(r['equation 3']['f1'], r['algorithm 2']['f1']))
            cal = max(own, key=lambda r: r['calibrated']['f1'])
            by = {}
            for r in g:
                q = r['reading'].split('|')
                for how in ('at_paper_fpr', 'calibrated', 'equation 3', 'algorithm 2'):
                    by.setdefault((r['table'], r['kind'], q[1], q[3], how), {})[q[2]] = round(r[how]['f1'], 3)
            shape = min(by.items(), key=lambda e: max(abs(e[1][al] - v) for al, v in FIGURE_6.items()))
            out['groups'][f'{attack} | {p}'] = dict(best=dict(name=name(top), **f(top['at_paper_fpr'])), goes_on=top['at_paper_fpr']['recall'] >= a47.RECALL - a47.NEAR,
                word_for_word=dict(name=name(word), equation_3=f(word['equation 3']), algorithm_2=f(word['algorithm 2'])), calibrated=dict(name=name(cal), **f(cal['calibrated'])),
                reproduced=[f'{name(r)} | {how}' for r in own for how in ('equation 3', 'algorithm 2') if a47.near(r[how])], calibrated_near=[name(r) for r in own if a47.near(r['calibrated'])],
                nearest_to_figure_6=dict(name=' | '.join(shape[0]), f1=shape[1], largest_difference=round(max(abs(shape[1][al] - v) for al, v in FIGURE_6.items()), 3)))
    (Path(a.out) / f'dongting-a51-{a.seed}.json').write_text(json.dumps(out, indent=1))
    for k, g in out['groups'].items():
        print(k, json.dumps({**g, 'reproduced': g['reproduced'][:4] + [len(g['reproduced'])], 'calibrated_near': len(g['calibrated_near'])}))


def test():
    """No DongTing data. Without labels the network is that of amendment 50, bit for bit; with labels the errors of attacks rise."""
    import tempfile
    import desfam_dongting_a50 as a50
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(3, 10))]).astype(np.int16) for i in range(160)]
    attack, length = np.arange(160) % 2 == 1, np.asarray([len(q) for q in seqs])
    U, own = a48.cut_windows(np.concatenate(seqs), length, 40)
    b, t = rng.normal(0, 1, 4000), rng.normal(3, 1, 4000)
    r = lambda c: a47.at(float((t > c).mean()), float((b > c).mean()))['f1']
    assert r(calibrated(b, t)) >= max(r(c) for c in np.linspace(-2, 5, 200)) - 1e-9
    with tempfile.TemporaryDirectory() as d, mp.get_context('fork').Pool(2) as p:
        _d['out'] = d
        info = prepare(U, own, attack, vocab, 0, p)
        W, risky = _d['sets'], [vocab.index(v) for v in a48.RISKY]
        plain, half = W['attack_train plain'], W['attack_train augmented']
        assert np.array_equal(plain[1::2], half[1::2]) and np.isin(half[::2], risky).any(1).all() and np.isin(W['risky'], risky).any(1).all() and info['holds_clone_or_setuid']['replaced'] == 1.
        s = Settings(mode='syscallad', window=a48.L, threads=1)
        old = a50.TunedDeSFAM(s, 'G10', False, vocab); old.kl = 0.
        old.fit_windows(W['train'], _d['coverage']['train'], W['validation'], _d['coverage']['validation'])
        Z = {k: ((old.features(W[k], _d['coverage'][k]) - old.mu) / old.sd).astype(np.float32) for k in ('train', 'validation', 'plain', 'attack_train plain')}
        e, epochs = network(Z['train'], Z['validation'], s)
        assert epochs == len(old.history) and np.array_equal(e(Z['plain']), a50.errors(old, Z['plain'])), 'without labels: the network of amendment 50'
        y = np.repeat([False, True], [len(Z['train']), len(Z['attack_train plain'])])
        X = np.concatenate([Z['train'], Z['attack_train plain']])
        m, _ = network(X, X, s, y, y)
        assert m(X)[y].mean() > e(X)[y].mean() and m(X)[y].mean() > 3 * m(X)[~y].mean(), (m(X)[y].mean(), m(X)[~y].mean(), e(X)[y].mean())
        global TABLES
        TABLES = ('G10 z',)
        (Path(d) / '0-sets.json').write_text(json.dumps(info))
        for k in KINDS:
            fit(('G10 z', k, 1))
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
