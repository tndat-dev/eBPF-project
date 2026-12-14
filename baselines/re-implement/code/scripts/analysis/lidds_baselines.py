#!/usr/bin/env python3
"""Baselines next to t3 on the 6-gram caches of LID-DS 2021 (protocol token-baseline-v2 + amendment 1).

    lidds_baselines.py --caches DIR --lidds-alarms a.json.gz --part development --output out.json [--jobs 4]
    official also needs --choices development.json (the dev thresholds frozen by amendment 1)
"""
# BASELINE (token-baseline-v2): STIDE, BoSC + Isolation Forest, autoencoder, LSTM trên cùng bản ghi, cùng luật ngưỡng với t3;
# t3-names và STIDE-tokens tách phần đóng góp của token khỏi phần của mô hình.
import argparse
import json
from multiprocessing import Pool
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lidds_poisoning as lp  # noqa: E402

scoring, st = lp.scoring, lp.st
LEVELS = tuple(float(x) for x in np.logspace(-8, np.log10(0.5), 400))
BUDGETS = (3, 5, 12, 34)
N, FOLDS, TOP = 6, lp.FOLDS, lp.TOP
GATE = dict(development=lp.T3_DEVELOPMENT, official=dict(detected=1236, attack_recordings=1271, false_alarm_recordings=15, normal_recordings=7938))
DRAWN, EPOCHS_LM, EPOCHS_AE = 200_000, 3, 20
ARMS = ('t3', 't3-names', 'STIDE', 'STIDE-tokens', 'BoSC-IF', 'AE', 'LSTM-names', 'LSTM-tokens',
        'STIDE-3', 'STIDE-4', 'STIDE-5', 'AE-conv', 'LSTM-names-conv', 'LSTM-tokens-conv')
ALPHAS, TRIMS = (0.01, 0.003, 0.001, 0.0005, 0.0003, 0.00018, 0.0001, 0.00005), (0, 0.005, 0.01, 0.02, 0.05)
CHECK, PATIENCE, MAX_STEPS, GAIN = 500, 4, 20_000, 0.001          # early stopping of amendment 1


class Data:
    """Recordings of one scenario: name-id grams, token grams, window histograms."""

    def __init__(self, cache):
        self.z = np.load(cache)
        self.meta = json.loads(Path(cache).with_suffix('.json').read_text())
        if self.meta['n'] < N:
            raise ValueError(f"the cache holds {self.meta['n']}-grams")
        vocab = [tuple(f) for f in self.meta['vocab']]
        names = dict(err=[], open=[], size=[])
        self.maps = dict(tokens=st.token_map(vocab, st.base_spec()), names=st.token_map(vocab, st.base_spec(**names)))
        self.split = {n: r['split'] for n, r in self.meta['recordings'].items()}
        self.learning = sorted(n for n, s in self.split.items() if s in ('training', 'validation'))
        self.n_names = len({f[0] for f in vocab})

    def rec(self, name):
        key = f'fit/{name}' if self.split[name] in ('training', 'validation') else name
        return self.z[f'{key}/w'], self.z[f'{key}/g'], self.z[f'{key}/c']

    def grams(self, name, alphabet):
        w, g, c = self.rec(name)
        return w, self.maps[alphabet][g[:, g.shape[1] - N:]], c

    def histograms(self, name):
        """(window ends, windows x syscall names)."""
        w, t, c = self.grams(name, 'names')
        ends, inv = np.unique(w, return_inverse=True)
        out = np.zeros((len(ends), self.n_names), np.float64)
        np.add.at(out, (inv, (t[:, -1] >> 23).astype(np.int64)), c)
        return ends, out


def window_sums(w, x):
    ends, inv = np.unique(w, return_inverse=True)
    return np.column_stack([ends, np.bincount(inv, weights=x, minlength=len(ends))])


def window_top(w, s, c):
    if not len(w):
        return np.zeros((0, 2))
    ends, (scores,), _, _ = st.window_table(w, s, c, (TOP,))
    return np.column_stack([ends, scores])


# --------------------------------------------------------------- arms: fit(data, names) -> score(name) -> [window end, score]

def fit_stide(alphabet, n_gram=N):
    def fit(data, names):
        parts = []
        for n in names:
            _, t, _ = data.grams(n, alphabet)
            if len(t):
                parts.append(np.unique(st.void(t[:, N - n_gram:])))
        known = np.unique(np.concatenate(parts))

        def score(name):
            w, t, c = data.grams(name, alphabet)
            return window_sums(w, c * ~np.isin(st.void(t[:, N - n_gram:]), known)) if len(w) else np.zeros((0, 2))
        return score
    return fit


def fit_forest(data, names):
    from sklearn.ensemble import IsolationForest
    model = IsolationForest(n_estimators=200, random_state=0).fit(np.concatenate([data.histograms(n)[1] for n in names]))

    def score(name):
        ends, h = data.histograms(name)
        return np.column_stack([ends, -model.score_samples(h)]) if len(ends) else np.zeros((0, 2))
    return score


def kept_for_stopping(names):
    """(learning, early stopping) recordings: one in ten is kept."""
    kept = [n for n in names if st.fold_of(n, 10) == 0]
    return [n for n in names if st.fold_of(n, 10) != 0], kept or names[:1]


def train(modules, batch_loss, check_loss, torch):
    """Adam until the loss of the kept recordings stops improving; the best state is loaded back."""
    params = [p for m in modules for p in m.parameters()]
    opt, best, state, bad = torch.optim.Adam(params, lr=1e-3), float('inf'), None, 0
    for step in range(1, MAX_STEPS + 1):
        opt.zero_grad()
        batch_loss().backward()
        opt.step()
        if step % CHECK == 0:
            with torch.no_grad():
                loss = float(check_loss())
            if loss < best * (1 - GAIN):
                best, bad, state = loss, 0, [p.detach().clone() for p in params]
            else:
                bad += 1
                if bad == PATIENCE:
                    break
    if state is not None:
        with torch.no_grad():
            for p, q in zip(params, state):
                p.copy_(q)


def fit_autoencoder(data, names, converge=False):
    import torch
    torch.set_num_threads(1)
    torch.manual_seed(0)
    stop = None
    if converge:
        names, kept = kept_for_stopping(names)
        stop = torch.tensor(np.log1p(np.concatenate([data.histograms(n)[1] for n in kept])), dtype=torch.float32)
    x = torch.tensor(np.log1p(np.concatenate([data.histograms(n)[1] for n in names])), dtype=torch.float32)
    d = x.shape[1]
    net = torch.nn.Sequential(torch.nn.Linear(d, 64), torch.nn.ReLU(), torch.nn.Linear(64, 16), torch.nn.ReLU(),
                              torch.nn.Linear(16, 64), torch.nn.ReLU(), torch.nn.Linear(64, d))
    if converge:
        def batch():
            y = x[torch.randint(len(x), (256,))]
            return ((net(y) - y) ** 2).mean()
        train([net], batch, lambda: ((net(stop) - stop) ** 2).mean(), torch)
    opt = torch.optim.Adam(net.parameters(), lr=1e-3)
    for _ in range(0 if converge else EPOCHS_AE):
        for idx in torch.randperm(len(x)).split(256):
            opt.zero_grad()
            ((net(x[idx]) - x[idx]) ** 2).mean().backward()
            opt.step()

    def score(name):
        ends, h = data.histograms(name)
        if not len(ends):
            return np.zeros((0, 2))
        with torch.no_grad():
            y = torch.tensor(np.log1p(h), dtype=torch.float32)
            return np.column_stack([ends, ((net(y) - y) ** 2).sum(1).numpy()])
    return score


def gram_counts(data, names, alphabet):
    parts, counts = [], []
    for n in names:
        _, t, c = data.grams(n, alphabet)
        if len(t):
            u, inv = np.unique(st.void(t), return_inverse=True)
            parts.append(u)
            counts.append(np.bincount(inv, weights=c))
    u, inv = np.unique(np.concatenate(parts), return_inverse=True)
    return u, np.bincount(inv, weights=np.concatenate(counts))


def fit_lstm(alphabet, converge=False):
    def fit(data, names):
        import torch
        torch.set_num_threads(1)
        torch.manual_seed(0)
        if converge:
            names, kept = kept_for_stopping(names)
        u, weight = gram_counts(data, names, alphabet)
        rng = np.random.default_rng(0)
        if len(u) > DRAWN and not converge:
            pick = rng.choice(len(u), DRAWN, replace=False, p=weight / weight.sum())
            u = u[pick]
        grams = np.ascontiguousarray(u).view(np.uint32).reshape(-1, N)
        tokens = np.unique(grams)                                        # learnt tokens and the empty slot
        unknown = len(tokens)

        def ids(g):
            i = np.searchsorted(tokens, g)
            i[i == unknown] = 0
            return np.where(tokens[i] == g, i, unknown)
        emb, cell, head = torch.nn.Embedding(unknown + 1, 32), torch.nn.LSTM(32, 64, batch_first=True), torch.nn.Linear(64, unknown + 1)
        opt = torch.optim.Adam([p for m in (emb, cell, head) for p in m.parameters()], lr=1e-3)
        x = torch.tensor(ids(grams), dtype=torch.long)
        logits = lambda b: head(cell(emb(b[:, :-1]))[0][:, -1])
        if converge:
            cum = torch.tensor(np.cumsum(weight) / weight.sum())
            v, vw = gram_counts(data, kept, alphabet)
            y = torch.tensor(ids(np.ascontiguousarray(v).view(np.uint32).reshape(-1, N)), dtype=torch.long)
            vw = torch.tensor(vw / vw.sum(), dtype=torch.float32)

            def batch():
                b = x[torch.searchsorted(cum, torch.rand(512, dtype=cum.dtype)).clamp(max=len(x) - 1)]
                return torch.nn.functional.cross_entropy(logits(b), b[:, -1])

            def check():
                return sum((torch.nn.functional.cross_entropy(logits(b), b[:, -1], reduction='none') * q).sum()
                           for b, q in zip(y.split(65536), vw.split(65536)))
            train([emb, cell, head], batch, check, torch)
        for _ in range(0 if converge else EPOCHS_LM):
            for idx in torch.randperm(len(x)).split(512):
                opt.zero_grad()
                torch.nn.functional.cross_entropy(logits(x[idx]), x[idx][:, -1]).backward()
                opt.step()
        memo = {}

        def score(name):
            w, t, c = data.grams(name, alphabet)
            if not len(w):
                return np.zeros((0, 2))
            u, inv = np.unique(st.void(t), return_inverse=True)
            keys = u.tolist()
            new = [i for i, k in enumerate(keys) if k not in memo]
            if new:
                g = torch.tensor(ids(np.ascontiguousarray(u[new]).view(np.uint32).reshape(-1, N)), dtype=torch.long)
                with torch.no_grad():
                    for start in range(0, len(g), 65536):
                        b = g[start:start + 65536]
                        s = -torch.log_softmax(logits(b), 1).gather(1, b[:, -1:])[:, 0]
                        memo.update(zip((keys[i] for i in new[start:start + 65536]), s.tolist()))
            return window_top(w, np.asarray([memo[k] for k in keys])[inv], c)
        return score
    return fit


def fit_t3(alphabet):
    def fit(data, names):
        from collections import Counter
        counts = Counter()
        for n in names:
            _, t, c = data.grams(n, alphabet)
            if len(t):
                u, inv = np.unique(st.void(t[:, N - lp.N:]), return_inverse=True)
                for k, v in zip(u.tolist(), np.bincount(inv, weights=c).astype(np.int64).tolist()):
                    counts[k] += v
        get = st.surprisal_of(st.build([counts], lp.N), lp.N)

        def score(name):
            w, t, c = data.grams(name, alphabet)
            if not len(w):
                return np.zeros((0, 2))
            u, inv = np.unique(st.void(t[:, N - lp.N:]), return_inverse=True)
            return window_top(w, np.asarray([get(k)[0] for k in u.tolist()])[inv], c)
        return score
    return fit


FIT = {'t3': fit_t3('tokens'), 't3-names': fit_t3('names'), 'STIDE': fit_stide('names'), 'STIDE-tokens': fit_stide('tokens'),
       'BoSC-IF': fit_forest, 'AE': fit_autoencoder, 'LSTM-names': fit_lstm('names'), 'LSTM-tokens': fit_lstm('tokens'),
       **{f'STIDE-{n}': fit_stide('names', n) for n in (3, 4, 5)}, 'AE-conv': lambda data, names: fit_autoencoder(data, names, True),
       'LSTM-names-conv': fit_lstm('names', True), 'LSTM-tokens-conv': fit_lstm('tokens', True)}
HELD_OUT = ('AE', 'LSTM-names', 'LSTM-tokens', 'AE-conv', 'LSTM-names-conv', 'LSTM-tokens-conv')             # learn the training recordings, held-out = validation recordings


def run_arm(data, arm, tests):
    """(held-out maxima, {test recording: [window end, score]})."""
    fit, maxima = FIT[arm], []
    top = lambda a: maxima.append(float(a[:, 1].max())) if len(a) else None
    if arm in HELD_OUT:
        score = fit(data, [n for n in data.learning if data.split[n] == 'training'])
        for n in data.learning:
            if data.split[n] == 'validation':
                top(score(n))
    else:
        for k in range(FOLDS):
            members = [n for n in data.learning if st.fold_of(n, FOLDS) == k]
            if members:
                score = fit(data, [n for n in data.learning if st.fold_of(n, FOLDS) != k])
                for n in members:
                    top(score(n))
        score = fit(data, data.learning)
    return maxima, {n: score(n) for n in tests}


def rows(scores, alarms, threshold):
    """lidds_scoring rows of the recordings of one scenario (same rule as lidds_poisoning.evaluate)."""
    out = []
    for name, a in scores.items():
        r, ex = alarms[name], alarms[name]['exploit']
        fire = sorted(a[a[:, 1] > threshold, 0].tolist())
        after = [t for t in fire if ex is not None and t > ex]
        out.append((r['split'], bool(after), after[0] - ex if after else None, bool(fire) if ex is None else any(t <= ex for t in fire), r['subset']))
    return out


def extremes(scores, alarms):
    """(normal maxima, attack maxima after the exploit) for the level sweep."""
    nor, att = [], []
    for name, a in scores.items():
        ex = alarms[name]['exploit']
        x = a[:, 1] if ex is None else a[a[:, 0] > ex, 1]
        (nor if ex is None else att).append(float(x.max()) if len(x) else -np.inf)
    return nor, att


def scenario(job):
    cache, arm, alarms, part, choice = job
    t0 = time.time()
    data = Data(cache)
    name = data.meta['scenario']
    wanted = scoring.part_filter(name, alarms, part)
    tests = sorted(n for n, r in alarms.items() if n in data.split and wanted(n, r))
    maxima, scores = run_arm(data, arm, tests)
    fit = scoring.trimmed_gumbel(maxima, lp.TRIM)
    nor, att = extremes(scores, alarms)
    thresholds = dict(gumbel=scoring.threshold(fit, lp.ALPHA), max=max(maxima))
    if choice:
        thresholds['dev'] = dev_threshold(maxima, choice)
    return dict(scenario=name, arm=arm, seconds=time.time() - t0, fit=fit, maxima=maxima, nor=nor, att=att, thresholds=thresholds,
                rows={k: rows(scores, alarms, t) for k, t in thresholds.items()})


def dev_threshold(maxima, choice):
    return scoring.threshold(st.fit_gumbel(maxima, choice['trim']), choice['alpha'])


def choose(runs, most):
    """alpha' and trim with the most detections at `most` false alarms or fewer (amendment 1), None when none qualifies."""
    points = []
    for alpha in ALPHAS:
        for trim in TRIMS:
            det = fa = 0
            for r in runs:
                t = dev_threshold(r['maxima'], dict(alpha=alpha, trim=trim))
                det += sum(x > t for x in r['att'])
                fa += sum(x > t for x in r['nor'])
            if fa <= most:
                points.append(((det, -fa, -alpha, -trim), dict(alpha=alpha, trim=trim, detected=det, false_alarm_recordings=fa)))
    return max(points, key=lambda p: p[0])[1] if points else None


def at_budgets(runs, budgets):
    """Best (detected, false-alarm recordings) of the Gumbel level sweep with at most b false alarms, per b."""
    points = []
    for level in LEVELS:
        det = fa = 0
        for r in runs:
            t = scoring.threshold(r['fit'], level)
            det += sum(x > t for x in r['att'])
            fa += sum(x > t for x in r['nor'])
        points.append((det, fa))
    return {str(b): max((p for p in points if p[1] <= b), key=lambda p: (p[0], -p[1]), default=None) for b in budgets}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--caches', type=Path, required=True)
    ap.add_argument('--lidds-alarms', required=True)
    ap.add_argument('--part', choices=('development', 'official'), required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--choices', type=Path)
    ap.add_argument('--jobs', type=int, default=4)
    a = ap.parse_args()
    if (a.part == 'official') != bool(a.choices):
        ap.error('--choices goes with --part official')
    choices = {k: v['choice'] for k, v in json.loads(a.choices.read_text())['arms'].items()} if a.choices else {}
    if a.part == 'official' and a.output.exists():
        raise SystemExit(f'{a.output} exists')
    docs = scoring.load(a.lidds_alarms)['scenarios']
    caches = sorted((p for p in a.caches.glob('*.npz') if p.stem in docs), key=lambda p: -p.stat().st_size)
    for p in caches:
        if json.loads(p.with_suffix('.json').read_text()).get('part', 'development') != a.part:        # the first caches have no field
            raise SystemExit(f'{p} is not a cache of the {a.part} part')
    runs = {arm: [] for arm in ARMS}
    with Pool(a.jobs) as pool:
        for r in pool.imap_unordered(scenario, [(str(p), arm, docs[p.stem]['alarms'], a.part, choices.get(arm)) for p in caches for arm in ARMS], chunksize=1):
            runs[r['arm']].append(r)
            print(f"{r['arm']} {r['scenario']} {r['seconds']:.0f} s", flush=True)
    keep = ('detected', 'attack_recordings', 'recall', 'recall_ci95', 'false_alarm_recordings', 'normal_recordings', 'false_alarm_rate', 'false_alarm_ci95', 'latency_p50', 'latency_p95')
    out = dict(schema='token-baseline-v2', protocol='sentinel_pulse/protocol/token-baseline-v2.json', part=a.part, scenarios=len(caches), arms={})
    for arm, rs in runs.items():
        pooled = {t: scoring.metrics([x for r in rs for x in r['rows'][t]]) for t in rs[0]['rows']}
        out['arms'][arm] = dict({t: {k: m[k] for k in keep} for t, m in pooled.items()}, seconds=sum(r['seconds'] for r in rs),
                                per_scenario={r['scenario']: dict(held_out=len(r['maxima']), thresholds=r['thresholds'],
                                                                  **{t: [(m := scoring.metrics(r['rows'][t]))['detected'], m['attack_recordings'],
                                                                         m['false_alarm_recordings'], m['normal_recordings']] for t in r['rows']})
                                              for r in sorted(rs, key=lambda r: r['scenario'])})
    t3 = out['arms']['t3']['gumbel']
    for arm, rs in runs.items():
        out['arms'][arm]['choice'] = choices.get(arm) if choices else choose(rs, lp.T3_DEVELOPMENT['false_alarm_recordings'])
    for arm, rs in runs.items():
        out['arms'][arm]['budget'] = at_budgets(rs, sorted({*BUDGETS, t3['false_alarm_recordings']}))
    out['gate'] = all(t3[k] == v for k, v in GATE[a.part].items())
    a.output.write_text(json.dumps(out, indent=1, default=float))
    print('gate', out.get('gate'))
    for arm, v in out['arms'].items():
        print(arm, {t: (v[t]['detected'], v[t]['false_alarm_recordings'], v[t]['latency_p95']) for t in v if t in ('gumbel', 'max', 'dev')}, v['choice'], v['budget'], round(v['seconds']))


if __name__ == '__main__':
    main()
