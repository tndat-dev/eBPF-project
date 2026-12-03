#!/usr/bin/env python3
"""Attack operations spread over time or inserted one by one into normal threads (protocol slow-attack-v1 + amendments 1, 2).

t3 model and threshold as in lidds_poisoning.py at k = 0, LID-DS 2021 development. The events after the exploit time are
moved: T-m puts m of their 4-grams into one normal window, I-random and I-best insert single operations into the 6-gram
contexts of normal threads. Normal recordings with a pseudo exploit time are the control of the procedure.

    lidds_slow_attack.py --caches DIR --lidds-alarms a.json.gz --output out.json [--jobs 4]
"""
# Tấn công chậm offline: giãn thao tác sau exploit ra từng cửa sổ, hoặc chèn lẻ vào luồng bình thường, đo t3 còn bắt bao nhiêu.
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
TOP, N = lp.TOP, lp.N
MS, DRAWS, SEED, COPIES, CHUNK = (1, 2, 3), 5, 20261203, 200, 200_000
CONTEXT_RECORDINGS, FREQUENT, NEAR = 100, 5000, 2000
ARMS = [f'T-{m}' for m in MS] + ['I-random', 'I-best']


def table(tokens, get):
    """(-ln p, own gram unseen, token unseen, novel) per row of a uint32 gram array."""
    u, inv = np.unique(st.void(tokens), return_inverse=True)
    return np.asarray([get(k) for k in u.tolist()], float).reshape(-1, 4)[inv]


def tops(w, s, c):
    """Per window: its three highest surprisals (-1 pads) and its number of events."""
    order = np.lexsort((-s, w))
    w, s, c = w[order], s[order], c[order].astype(np.int64)
    idx = np.flatnonzero(np.r_[True, w[1:] != w[:-1]])
    total = np.add.reduceat(c, idx)
    window = np.repeat(np.arange(len(idx)), np.diff(np.r_[idx, len(c)]))
    k = np.minimum(c, TOP)
    window, s = np.repeat(window, k), np.repeat(s, k)
    first = np.flatnonzero(np.r_[True, window[1:] != window[:-1]])
    rank = np.arange(len(window)) - np.repeat(first, np.diff(np.r_[first, len(window)]))
    out = np.full((len(idx), TOP), -1.0)
    keep = rank < TOP
    out[window[keep], rank[keep]] = s[keep]
    return w[idx], out, total


def union_score(added, top, total):
    """Window score of rows: the grams `added` (rows x m) together with the background windows (`top`, `total`)."""
    both = -np.sort(-np.concatenate([added, top], 1), 1)[:, :TOP]
    k = np.minimum(TOP, total + added.shape[1])
    return np.where(np.arange(TOP) < k[:, None], both, 0).sum(1) / k


def needed(m, top, total, threshold):
    """Lowest surprisal of the highest of m grams that can fire in at least one of the background windows."""
    k = np.minimum(TOP, total + m)
    cuts = []
    for j in range(1, m + 1):                              # j of the drawn grams are among the top k of the union
        rest = np.where(np.arange(TOP) < (k - j)[:, None], top, 0).sum(1)
        cuts.append(np.where(j <= k, (k * threshold - rest) / j, np.inf).min())
    return min(cuts)


class Scenario:
    def __init__(self, cache, alarms):
        self.recs = lp.Recordings(cache)
        meta = self.recs.meta
        self.name, self.alarms = meta['scenario'], alarms
        self.learning = sorted(n for n, r in meta['recordings'].items() if r['split'] in ('training', 'validation'))
        self.get = lp.model(self.recs, self.learning)
        self.rows, _, self.threshold = lp.evaluate(self.recs, alarms, self.learning, set())
        wanted = scoring.part_filter(self.name, alarms, 'development')
        names = [n for n, r in alarms.items() if n in meta['recordings'] and wanted(n, r)]
        self.attacks = sorted(n for n in names if alarms[n]['exploit'] is not None)
        self.normals = sorted(n for n in names if alarms[n]['exploit'] is None)
        self.options, self.fallback = {}, None
        self.contexts()

    def scored(self, name):
        w, g, c = self.recs.rec(name)
        if not len(c):
            return None
        tokens = self.recs.tokmap[g[:, g.shape[1] - N:]]
        return w, tokens, c, table(tokens, self.get)

    def contexts(self):
        """Distinct full 6-grams of CONTEXT_RECORDINGS learning recordings under the alphabet, with their counts."""
        rng = np.random.default_rng([SEED, sum(self.name.encode())])
        parts = []
        for name in rng.permutation(self.learning)[:CONTEXT_RECORDINGS].tolist():
            _, g, c = self.recs.rec(name)
            full = (g >= 0).all(1)
            if full.any():
                u, inv = np.unique(st.void(self.recs.tokmap[g[full]]), return_inverse=True)
                parts.append((u, np.bincount(inv, weights=c[full])))
        u, inv = np.unique(np.concatenate([p[0] for p in parts]), return_inverse=True)
        count = np.bincount(inv, weights=np.concatenate([p[1] for p in parts]))
        order = np.argsort(-count, kind='stable')
        self.context = np.ascontiguousarray(u[order]).view(np.uint32).reshape(len(u), 6)
        self.weight = count[order] / count.sum()

    def inserted(self, token, context):
        """Surprisals (rows x 4) of the 4-grams that hold `token` put between the 3rd and 4th call of every context."""
        seq = np.concatenate([context[:, :3], np.broadcast_to(np.asarray(token, np.uint32).reshape(-1, 1), (len(context), 1)), context[:, 3:]], 1)
        grams = np.concatenate([seq[:, i:i + N] for i in range(N)])
        return table(np.ascontiguousarray(grams), self.get)[:, 0].reshape(N, len(context)).T

    def best_options(self, token):
        """Highest three inserted surprisals of every context an informed attacker considers for `token`."""
        if token not in self.options:
            near = np.flatnonzero((self.context[:, 2] == token) | (self.context[:, 3] == token))[:NEAR]
            pick = np.union1d(np.arange(min(FREQUENT, len(self.context))), near)
            self.options[token] = self.inserted(token, self.context[pick])
        return self.options[token]

    def quiet(self, w, s, c):
        """(top, total) of the windows that do not fire."""
        if not len(w):
            return np.zeros((0, TOP)), np.zeros(0, np.int64)
        _, top, total = tops(w, s, c)
        k = np.minimum(TOP, total)
        keep = np.where(np.arange(TOP) < k[:, None], top, 0).sum(1) / k <= self.threshold
        return top[keep], total[keep]

    def background(self, w, s, c, start):
        before = w <= start
        top, total = self.quiet(w[before], s[before], c[before])
        if len(top):
            return top, total, False
        if self.fallback is None:
            for name in self.learning:
                r = self.scored(f'{name}')
                if r is not None and len(self.quiet(r[0], r[3][:, 0], r[2])[0]):
                    self.fallback = self.quiet(r[0], r[3][:, 0], r[2])
                    break
        return (*self.fallback, True)

    def simulate(self, name, start):
        """{arm: detected share of the draws} plus facts of one recording whose events after `start` are moved."""
        out = {arm: [False] * DRAWS for arm in ARMS} | dict(never_seen=False, operations=0, fallback=False)
        r = self.scored(name)
        if r is None:
            return out
        w, tokens, c, tab = r
        s, post = tab[:, 0], w > start
        top, total, out['fallback'] = self.background(w, s, c, start)
        novel = post & (tab[:, 3] > 0)
        out['never_seen'] = bool((tab[post, 2] > 0).any())
        ops = np.unique(tokens[novel])
        ops = ops[ops != st.TOK_NONE]
        out['operations'] = len(ops)
        pw, ps, pc = w[post], s[post], c[post]
        order = np.argsort(pw, kind='stable')
        pw, ps, pc = pw[order], ps[order], pc[order].astype(float)
        cum = np.r_[0, np.cumsum(pc)]
        lo, hi = cum[np.searchsorted(pw, pw, 'left')], cum[np.searchsorted(pw, pw, 'right')]
        copies = {m: (ps > needed(m, top, total, self.threshold)) * np.minimum(pc, COPIES).astype(np.int64) for m in MS}
        last = tokens[novel][:, -1]
        times = [int(min(COPIES, max(1, c[novel][last == t].sum()))) for t in ops]
        for d in range(DRAWS):
            rng = np.random.default_rng([SEED, d, sum(name.encode()), sum(self.name.encode())])
            for m in MS:
                drawn = np.repeat(np.arange(len(ps)), copies[m])
                for anchor in np.array_split(drawn, len(drawn) // CHUNK + 1):
                    if not len(anchor) or out[f'T-{m}'][d]:
                        break
                    mates = np.searchsorted(cum, rng.uniform(lo[anchor][:, None], hi[anchor][:, None], (len(anchor), m - 1)), 'right') - 1
                    grams = np.concatenate([ps[anchor][:, None], ps[np.clip(mates, 0, len(ps) - 1)]], 1)
                    b = rng.integers(len(top), size=len(anchor))
                    out[f'T-{m}'][d] = bool((union_score(grams, top[b], total[b]) > self.threshold).any())
            if len(ops):
                where = rng.choice(len(self.context), size=sum(times), p=self.weight)
                b = rng.integers(len(top), size=len(where))
                out['I-random'][d] = bool((union_score(self.inserted(np.repeat(ops, times), self.context[where]), top[b], total[b]) > self.threshold).any())
        if len(ops):
            k = np.minimum(TOP, total)
            middle = np.argsort(np.where(np.arange(TOP) < k[:, None], top, 0).sum(1) / k, kind='stable')[len(top) // 2]
            fired = any((union_score(o, np.broadcast_to(top[middle], (len(o), TOP)), np.full(len(o), total[middle])) > self.threshold).all()
                        for o in (self.best_options(int(t)) for t in ops))
            out['I-best'] = [fired] * DRAWS
        return out


def run(job):
    cache, alarms = job
    t0 = time.time()
    sc = Scenario(cache, alarms)
    offset = float(np.median([alarms[n]['exploit'] - sc.recs.rec(n)[0].min() for n in sc.attacks if len(sc.recs.rec(n)[0])]))
    attack = {n: sc.simulate(n, alarms[n]['exploit']) for n in sc.attacks}
    control = {n: sc.simulate(n, sc.recs.rec(n)[0].min() + offset) for n in sc.normals if len(sc.recs.rec(n)[0])}
    return dict(scenario=sc.name, threshold=sc.threshold, offset=offset, rows=sc.rows, attack=attack, control=control,
                seconds=time.time() - t0)


def share(records, arm):
    """Mean, lowest and highest number of detected recordings over the draws."""
    n = [sum(r[arm][d] for r in records) for d in range(DRAWS)]
    return dict(mean=float(np.mean(n)), min=min(n), max=max(n), of=len(records), share=float(np.mean(n)) / len(records) if records else None)


def summary(runs):
    group = lambda part: [r for x in runs for r in x[part].values()]
    return {arm: dict(attack=share(group('attack'), arm), control=share(group('control'), arm)) for arm in ARMS}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--caches', type=Path, required=True)
    ap.add_argument('--lidds-alarms', required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--jobs', type=int, default=4)
    a = ap.parse_args()
    docs = scoring.load(a.lidds_alarms)['scenarios']
    caches = sorted((p for p in a.caches.glob('*.npz') if p.stem in docs), key=lambda p: -p.stat().st_size)
    runs = []
    with Pool(min(a.jobs, len(caches))) as pool:
        for r in pool.imap_unordered(run, [(str(p), docs[p.stem]['alarms']) for p in caches], chunksize=1):
            runs.append(r)
            print(f"{r['scenario']} {r['seconds']:.0f} s", flush=True)
    base = scoring.metrics([r for x in runs for r in x['rows']])
    got = {k: base[k] for k in lp.T3_DEVELOPMENT}
    doc = dict(schema='slow-attack-v1', protocol='sentinel_pulse/protocol/slow-attack-v1.json + amendments 1, 2',
               t3_reproduced=got == lp.T3_DEVELOPMENT, got=got, t3_registered=lp.T3_DEVELOPMENT)
    if doc['t3_reproduced']:                               # the gate: no other number without it
        attacks = [r for x in runs for r in x['attack'].values()]
        doc.update(pooled=summary(runs), scenarios={x['scenario']: dict(threshold=x['threshold'], offset=x['offset'], **summary([x])) for x in runs},
                   recordings_with_never_seen_token=sum(r['never_seen'] for r in attacks),
                   recordings_with_operations=sum(r['operations'] > 0 for r in attacks),
                   attack_recordings_on_fallback_background=sum(r['fallback'] for r in attacks))
    a.output.write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps({k: v for k, v in doc.items() if k != 'scenarios'}))


if __name__ == '__main__':
    main()
