#!/usr/bin/env python3
"""Amendment 50 of baseline-comparison-v1: the training of DeSFAM's two models, with the window as the unit.

    desfam_dongting_a50.py run --data sequences.npz --out DIR [--seed 0] [--parallel 2] [--threads 1]
    desfam_dongting_a50.py pool --out DIR [--seed 0]
    desfam_dongting_a50.py test                        synthetic sequences only

Paper, IV.D.4: the VAE 'learns to reconstruct benign syscall windows by minimizing Mean Squared Reconstruction Error'. It names
no KL term. Every earlier amendment added one with weight 1 to the summed error, which can empty the latent space: the network
then answers with the mean, and the error measures the distance from the mean, not novelty. Variants of the VAE: 'kl1' (as
before), 'kl0.01', 'mse' (error only, as written), 'mse long' (error only, up to 200 epochs, patience 20), 'mse slow' (learning
rate 1e-4, up to 200 epochs). Forest: 100 trees of 256 windows (as before), 300 trees of 4,096. Dropout, L2, sizes unchanged.
Windows, division and test attacks as amendments 47 to 49: benign windows held out; attack windows plain, with one
syscall replaced by clone or setuid, or only those that hold clone or setuid by themselves ('risky', arm C of amendment 48). Known-good windows: none, those of the training part, those of the whole benign subset (a leak).
"""
# DeSFAM trên DongTing: thử cách học VAE đúng chữ của bài (chỉ lỗi tái tạo, không có KL) và rừng cô lập lớn hơn.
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

VAES = {'kl1': dict(kl=1.), 'kl0.01': dict(kl=.01), 'mse': dict(kl=0.), 'mse long': dict(kl=0., epochs=200, patience=20), 'mse slow': dict(kl=0., lr=1e-4, epochs=200, patience=20)}
FORESTS = {'100x256': (100, 256), '300x4096': (300, 4096)}
TABLES, DATABASES = ('G10 z', 'G28 z', 'NAME z', 'G10 count', 'G28 count'), ('none', 'training', 'whole')
ATTACKS = ('plain', 'replaced', 'risky')
_d = a48._d


class TunedDeSFAM(a48.WindowDeSFAM):
    """The VAE of detector.py with a weight on the KL term; with weight 1 the training is the same step for step."""
    kl = 1.

    def train_vae(self, Z, V):
        import torch
        torch.manual_seed(self.s.seed)
        torch.set_num_threads(self.s.threads)
        s, nn, kl_weight = self.s, torch.nn, self.kl
        d = Z.shape[1]

        class VAE(nn.Module):
            def __init__(self):
                super().__init__()
                self.enc = nn.Sequential(nn.Linear(d, s.hidden), nn.SELU(), nn.Dropout(s.dropout), nn.Linear(s.hidden, 2 * s.latent))
                self.dec = nn.Sequential(nn.Linear(s.latent, s.hidden), nn.SELU(), nn.Dropout(s.dropout), nn.Linear(s.hidden, d))

            def forward(self, x, sample=True):
                mu, logvar = self.enc(x).chunk(2, -1)
                z = mu + torch.randn_like(mu) * (0.5 * logvar).exp() if sample else mu
                return self.dec(z), mu, logvar

        self.vae = VAE()
        opt = torch.optim.Adam(self.vae.parameters(), lr=s.lr, weight_decay=s.weight_decay)
        X, Vt = torch.tensor(Z), torch.tensor(V)
        best, bad, state, self.history = math.inf, 0, None, []

        def loss_of(x, sample=True):
            r, mu, logvar = self.vae(x, sample)
            kl = -0.5 * (1 + logvar - mu ** 2 - logvar.exp()).sum(1)
            return (((r - x) ** 2).sum(1) + kl_weight * kl).mean() if kl_weight else ((r - x) ** 2).sum(1).mean()
        for _ in range(s.epochs):
            self.vae.train()
            for idx in torch.randperm(len(X)).split(s.batch):
                opt.zero_grad()
                loss_of(X[idx]).backward()
                opt.step()
            self.vae.eval()
            with torch.no_grad():
                v = float(sum(loss_of(b, False) * len(b) for b in Vt.split(8192)) / max(len(Vt), 1))
            self.history.append(v)
            if v < best * (1 - 1e-4):
                best, bad, state = v, 0, {k: t.detach().clone() for k, t in self.vae.state_dict().items()}
            else:
                bad += 1
                if bad >= s.patience:
                    break
        if state:
            self.vae.load_state_dict(state)
        self.vae.eval()


def errors(det, Z):
    import torch
    with torch.no_grad():
        return np.concatenate([((det.vae(x, False)[0] - x) ** 2).mean(1).numpy() for x in torch.tensor(Z).split(65536)])


def judge(x, seen, scale):
    """x: kind -> raw components; seen: database -> kind -> known-good or not. No attack label except in 'ceiling'."""
    out = {}
    for attack in ATTACKS:
        y = np.r_[np.zeros(len(x['test']), bool), np.ones(len(x[attack]), bool)]
        order, cols, A, t0 = np.random.default_rng(1212).permutation(len(y)), [], [], []
        for sc in a47.SCALES:
            s = scale if sc == 'M' else None
            zero = np.zeros(1)
            f = lambda k, al: a47.fuse(x[k], zero, s, al, 0)
            t = float(np.percentile(f('validation', 1.), 99.5))
            for al in a47.ALPHAS:
                raw = {k: f(k, al) for k in ('validation', 'test', attack)}
                for db in DATABASES:
                    v, b, a = (np.where(seen[db][k], -np.inf, raw[k]) for k in ('validation', 'test', attack))
                    c = a47.quantile(v, 1 - a47.FPR)
                    key = f'{attack}|{sc}|{al}|{db}'
                    out[key] = dict(t0=t, at_paper_fpr=a47.at(float((a > c).mean()), float((b > c).mean())), ceiling=a47.best(b, a))
                    j = np.r_[b, a][order]
                    cols += [(key, 'equation 3'), (key, 'algorithm 2')]; A += [np.where(np.isinf(j), np.nan, j)] * 2; t0 += [t, t]
        F, yo = a49.ema(np.stack(A, 1), np.asarray(t0), np.zeros(len(cols), bool), np.asarray([c[1] == 'equation 3' for c in cols])), y[order]
        for i, (key, rule) in enumerate(cols):
            out[key][rule] = a47.at(float(F[yo, i].mean()), float(F[~yo, i].mean()))
    return out


def fit(job):
    table_, vae, threads = job
    import torch
    from sklearn.ensemble import IsolationForest
    torch.set_num_threads(threads)
    began, (table, feature), W, C = time.time(), table_.split(), _d['sets'], _d['coverage']
    how = dict(VAES[vae])
    det = TunedDeSFAM(Settings(mode='syscallad', window=a48.L, threads=threads, **{k: v for k, v in how.items() if k != 'kl'}), table, feature == 'count', _d['vocabulary'])
    det.kl = how['kl']
    X = {k: det.features(W[k], C[k]) for k in W}
    det.mu, det.sd = X['train'].mean(0), X['train'].std(0)
    det.sd[det.sd == 0] = 1
    Z = {k: ((v - det.mu) / det.sd).astype(np.float32) for k, v in X.items()}
    det.train_vae(Z['train'], Z['validation'])
    v = {k: errors(det, z) for k, z in Z.items()}
    spread = float(((Z['validation'] - Z['validation'].mean(0)) ** 2).mean())          # error of a network that always answers the mean
    out = dict(seed=_d['seed'], table=table_, vae=vae, epochs=len(det.history), validation_error=float(v['validation'].mean()), error_of_the_mean=spread, forests={})
    for name, (trees, sample) in FORESTS.items():
        m = IsolationForest(n_estimators=trees, max_samples=min(sample, len(Z['train'])), contamination=.02, random_state=0, n_jobs=threads).fit(Z['train'])
        x = {k: np.column_stack([v[k], -m.score_samples(z)]) for k, z in Z.items()}
        out['forests'][name] = judge(x, _d['seen'], (x['train'].min(0), x['train'].max(0)))
    out['seconds'] = round(time.time() - began)
    (Path(_d['out']) / f"{_d['seed']}-{table_.replace(' ', '-')}-{vae.replace(' ', '-')}.json").write_text(json.dumps(out, indent=1))
    r = [(f, k, g) for f, q in out['forests'].items() for k, g in q.items() if k.startswith('plain') and not k.endswith('whole')]
    top = max(r, key=lambda e: e[2]['at_paper_fpr']['recall'] if e[2]['at_paper_fpr']['fpr'] <= .03 else 0)
    w = out['forests']['100x256']['plain|R|0.7|none']
    print(json.dumps(dict(table=table_, vae=vae, epochs=out['epochs'], error=round(out['validation_error'], 3), of_the_mean=round(spread, 3), best=[top[0], top[1], round(top[2]['at_paper_fpr']['recall'], 3)],
                          top_ceiling=round(max(e[2]['ceiling']['balanced_accuracy'] for e in r), 3), paper_formula=dict(recall_at_paper_fpr=round(w['at_paper_fpr']['recall'], 3), algorithm_2=[round(w['algorithm 2'][m], 3) for m in ('f1', 'recall', 'fpr')]), seconds=out['seconds'])), flush=True)


def prepare(U, own, attack, vocab, seed, pool):
    W, benign = a49.sets_of(U, own, attack, seed)
    rng = np.random.default_rng(5000 + seed)
    W['plain'] = W.pop('attack')
    t = W['plain'].copy()
    t[np.arange(len(t)), (rng.random(len(t)) * (t != PAD).sum(1)).astype(int)] = rng.choice([vocab.index(v) for v in a48.RISKY], len(t))
    W['replaced'] = t
    risky = rng.permutation(np.flatnonzero(attack[own] & np.isin(U, [vocab.index(v) for v in a48.RISKY]).any(1)))
    W['risky'] = U[risky[:len(t)]]
    kinds = [k for k in W if k != 'train']
    seen = dict(none={k: np.zeros(len(W[k]), bool) for k in kinds})
    n = len(benign) // 10
    for name, base in (('training', benign[2 * n:]), ('whole', benign)):
        known = set(map(bytes, distinct(base)[0]))
        seen[name] = {k: np.asarray([r.tobytes() in known for r in W[k]]) for k in kinds}
    _d.update(vocabulary=vocab, sets=W, coverage=a48.coverage(W, a48.mine(W['train'], Settings()), pool), seen=seen, seed=seed)
    return dict(sizes={k: len(w) for k, w in W.items()}, known_good={d: {k: float(v.mean()) for k, v in s.items()} for d, s in seen.items()})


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
        pool.map(fit, [(t, v, a.threads) for t in TABLES for v in VAES], chunksize=1)
    print('seconds', round(time.time() - began), flush=True)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob(f'{a.seed}-*-*-*.json'))]
    rows = [dict(table=d['table'], vae=d['vae'], forest=f, reading=k, **r) for d in docs for f, q in d['forests'].items() for k, r in q.items()]
    out = dict(protocol='baseline-comparison-v1 amendment 50', seed=a.seed, fits=len(docs), networks=[{k: d[k] for k in ('table', 'vae', 'epochs', 'validation_error', 'error_of_the_mean')} for d in docs], groups={})
    f = lambda r: {k: round(r[k], 3) for k in ('f1', 'recall', 'fpr', 'balanced_accuracy', 'accuracy')}
    name = lambda r: f"{r['table']} | {r['vae']} | {r['forest']} | {r['reading']}"
    for attack in ATTACKS:
        for db in DATABASES:
            g = [r for r in rows if r['reading'].startswith(attack) and r['reading'].endswith('|' + db)]
            own = [r for r in g if '|R|0.7|' in r['reading']]
            low = [r for r in g if r['at_paper_fpr']['fpr'] <= .03]
            top = max(low, key=lambda r: r['at_paper_fpr']['recall'])
            word = max(own, key=lambda r: max(r['equation 3']['f1'], r['algorithm 2']['f1']))
            c = max(g, key=lambda r: r['ceiling']['balanced_accuracy'])
            near = [name(r) for r in own if a47.near(r['equation 3']) or a47.near(r['algorithm 2'])]
            by = {}
            for r in low:
                p = r['reading'].split('|')
                by.setdefault((r['table'], r['vae'], r['forest'], p[1]), {})[p[2]] = round(r['at_paper_fpr']['f1'], 3)
            shape = max(by.items(), key=lambda e: max(e[1].values()))
            out['groups'][f'{attack} | {db}'] = dict(best=dict(name=name(top), **f(top['at_paper_fpr'])), goes_on=top['at_paper_fpr']['recall'] >= a47.RECALL - a47.NEAR and db != 'whole',
                word_for_word=dict(name=name(word), equation_3=f(word['equation 3']), algorithm_2=f(word['algorithm 2'])), ceiling=dict(name=name(c), **f(c['ceiling'])), reproduced=near, f1_by_alpha=dict(name=' | '.join(shape[0]), f1=shape[1]))
    (Path(a.out) / f'dongting-a50-{a.seed}.json').write_text(json.dumps(out, indent=1))
    for d in out['networks']:
        print('  network', d['table'], '|', d['vae'], '| epochs', d['epochs'], '| error %.3f of %.3f' % (d['validation_error'], d['error_of_the_mean']))
    for k, g in out['groups'].items():
        print(k, json.dumps(g))


def test():
    """No DongTing data. With KL weight 1 the scores are those of the version used so far."""
    import tempfile
    rng = np.random.default_rng(0)
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(3, 10))]).astype(np.int16) for i in range(160)]
    attack, length = np.arange(160) % 2 == 1, np.asarray([len(s) for s in seqs])
    U, own = a48.cut_windows(np.concatenate(seqs), length, 40)
    with tempfile.TemporaryDirectory() as d, mp.get_context('fork').Pool(2) as p:
        _d['out'] = d
        info = prepare(U, own, attack, vocab, 0, p)
        assert info['known_good']['whole']['test'] == 1. and info['known_good']['none']['test'] == 0.
        W, C = _d['sets'], _d['coverage']
        assert np.isin(W['replaced'], [vocab.index(v) for v in a48.RISKY]).any(1).all() and ((W['replaced'] != W['plain']).sum(1) <= 1).all() and np.isin(W['risky'], [vocab.index(v) for v in a48.RISKY]).any(1).all()
        s = Settings(mode='syscallad', window=a48.L, threads=1)
        old, new = (k(s, 'G10', False, vocab) for k in (a48.WindowDeSFAM, TunedDeSFAM))
        for m in (old, new):
            m.fit_windows(W['train'], C['train'], W['validation'], C['validation'])
        assert np.array_equal(old.of(W['plain'], C['plain']), new.of(W['plain'], C['plain'])), 'KL weight 1 is the old training'
        global VAES
        VAES = {k: VAES[k] for k in ('kl1', 'mse')}
        fit(('G10 z', 'kl1', 1)); fit(('G10 z', 'mse', 1))
        a, b = (json.loads((Path(d) / f'0-G10-z-{v}.json').read_text()) for v in ('kl1', 'mse'))
        assert b['validation_error'] < a['validation_error'], 'without the KL term the windows are reconstructed better'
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
