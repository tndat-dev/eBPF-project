#!/usr/bin/env python3
"""Other ways to accumulate the surprising 4-grams of 30 s against slow attacks (protocol slow-attack-defence-v2).

A unit (gram, last token, window) says what counts once; the value is the mean of the K highest units. t3 model, recordings
and attack arms as in lidds_slow_defence.py, but repeated grams of the inserted operations are counted once.

    lidds_slow_units.py --caches DIR --lidds-alarms a.json.gz --output out.json [--jobs 4]
"""
# CẢI THIỆN A (offline): đếm theo gram / theo token cuối / theo cửa sổ 0,5 s, K = 3, 5, 10 hoặc quét cả ba; arm chèn lẻ đã bỏ gram trùng.
import argparse
import json
from multiprocessing import Pool
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lidds_slow_defence as sd  # noqa: E402

sa, lp, scoring, st = sd.sa, sd.lp, sd.scoring, sd.st
H, STEP, KS, TOPK = 30.0, 0.5, (3, 5, 10), 10
SLOTS, GAPS = int(H / STEP), (1, 4, 20)
UNITS = ('gram', 'token', 'window')
CONFIGS = [f'{u}-{k}' for u in UNITS for k in ('K3', 'K5', 'K10', 'scan')]
SPREADS = ('T', 'I-random', 'I-sum', 'I-max')
ARMS = [f'{a}-G{g}' for a in SPREADS for g in GAPS]
V1 = {'gram-K3': 9, 'gram-K5': 10, 'gram-K10': 6}          # false alarms of v1, the gate
V1_T = {'T-G4': .844, 'T-G20': .438}


def gram_ids(tokens):
    """One int64 per row of a uint32 gram array."""
    h = np.zeros(len(tokens), np.uint64)
    for col in np.asarray(tokens, np.uint64).T:
        h = (h ^ col) * np.uint64(0x9E3779B97F4A7C15)
        h ^= h >> np.uint64(29)
    return h.view(np.int64)


def top(x):
    """Rows of x sorted from high to low, TOPK columns (zeros when fewer)."""
    x = -np.sort(-x, axis=-1)[..., :TOPK]
    return x if x.shape[-1] == TOPK else np.concatenate([x, np.zeros(x.shape[:-1] + (TOPK - x.shape[-1],))], -1)


def best_per_key(s, key):
    """1-d: indices of the highest s of every key."""
    order = np.lexsort((-s, key))
    return order[np.r_[True, key[order][1:] != key[order][:-1]]] if len(s) else order


def horizon(w, ids, last, s, t):
    """Items of (t - H, t] by unit, w ascending: {unit: (surprisal, gram id, last token)}; window items sit at their slot."""
    lo, hi = np.searchsorted(w, t - H, 'right'), np.searchsorted(w, t, 'right')
    first = lo + np.unique(ids[lo:hi], return_index=True)[1]                    # each gram where it first appears
    out = {}
    for unit in UNITS:
        pick = first
        if unit == 'token':
            pick = first[best_per_key(s[first], last[first])]
        if unit == 'window':
            slot = np.clip(SLOTS - 1 - np.round((t - w[first]) / STEP).astype(int), 0, SLOTS - 1)
            keep = best_per_key(s[first], slot)
            pick, cols, size = first[keep], slot[keep], SLOTS
        else:
            pick = pick[np.argsort(-s[pick], kind='stable')][:TOPK]
            cols, size = np.arange(len(pick)), TOPK
        row = np.zeros(size), np.zeros(size, np.int64), np.full(size, -1, np.int64)
        for a, v in zip(row, (s, ids, last)):
            a[cols] = v[pick]
        out[unit] = row
    return out


def horizons(w, ids, last, s, ends):
    """{unit: (surprisals, gram ids, last tokens)}, one row per window end."""
    rows = [horizon(w, ids, last, s, t) for t in ends]
    return {u: tuple(np.stack([r[u][i] for r in rows]) for i in range(3)) for u in UNITS}


def values(tops):
    """{K: mean of the K highest}."""
    return {k: tops[:, :k].sum(1) / k for k in KS}


def fires(tops, cut, unit):
    """{config: bool per row}."""
    v = values(tops)
    out = {f'{unit}-K{k}': v[k] > cut[unit, k][0] for k in KS}
    out[f'{unit}-scan'] = np.any([v[k] > cut[unit, k][1] for k in KS], axis=0)
    return out


def joined(unit, background, ops, ids, last, gap):
    """Top surprisals per operation i: the horizon that ends with it, with the operations before it, one per `gap` windows.
    ops, ids, last are (operations x grams); background is (surprisals, gram ids, last tokens), one row per operation."""
    bs, bi, bl = background
    n, q = ops.shape
    m = -(-SLOTS // gap)
    lag = np.arange(n)[:, None] - np.arange(m - 1, -1, -1)                      # oldest first, so a repeat keeps its first place
    take = lambda a, pad: np.where((lag >= 0)[:, :, None], a[np.clip(lag, 0, None)], pad).reshape(n, m * q)
    s, i, k = np.concatenate([bs, take(ops, 0.)], 1), np.concatenate([bi, take(ids, 0)], 1), np.concatenate([bl, take(last, -1)], 1)
    order = np.argsort(i, 1, kind='stable')
    si = np.take_along_axis(i, order, 1)
    repeat = np.zeros(s.shape, bool)
    np.put_along_axis(repeat, order, np.c_[np.zeros(n, bool), si[:, 1:] == si[:, :-1]], 1)
    s = np.where(repeat, 0, s)
    if unit == 'window':
        out = s[:, :SLOTS].copy()
        new = s[:, SLOTS:].reshape(n, m, q).max(2)
        slots = SLOTS - 1 - gap * np.arange(m - 1, -1, -1)
        out[:, slots] = np.maximum(out[:, slots], new)
        return top(out)
    if unit == 'token':
        order = np.argsort(-s, 1, kind='stable')
        s, k = np.take_along_axis(s, order, 1), np.take_along_axis(k, order, 1)
        order = np.argsort(k, 1, kind='stable')
        s, k = np.take_along_axis(s, order, 1), np.take_along_axis(k, order, 1)
        s = np.where(np.c_[np.zeros(n, bool), k[:, 1:] == k[:, :-1]], 0, s)
    return top(s)


class Scenario(sa.Scenario):
    """The t3 scenario plus the thresholds of every unit and K."""

    def __init__(self, cache, alarms):
        super().__init__(cache, alarms)
        maxima = {(u, k): [] for u in UNITS for k in KS}
        for f in range(lp.FOLDS):
            members = [n for n in self.learning if st.fold_of(n, lp.FOLDS) == f]
            if not members:
                continue
            get = lp.model(self.recs, [n for n in self.learning if st.fold_of(n, lp.FOLDS) != f])
            for n in members:
                r = self.grams(n, get)
                if r is not None:
                    for u, h in horizons(r['w'], r['ids'], r['last'], r['s'], np.unique(r['w'])).items():
                        for k, v in values(top(h[0])).items():
                            maxima[u, k].append(float(v.max()))
        fit = {c: scoring.trimmed_gumbel(m, lp.TRIM) for c, m in maxima.items()}
        self.cut = {c: (scoring.threshold(g, lp.ALPHA), scoring.threshold(g, lp.ALPHA / len(KS))) for c, g in fit.items()}
        self.options2 = {}

    def grams(self, name, get=None):
        """Columns of a recording's 4-gram rows, windows ascending."""
        w, g, c = self.recs.rec(name)
        if not len(c):
            return None
        order = np.argsort(w, kind='stable')
        w, g, c = w[order], g[order], c[order]
        tokens = np.ascontiguousarray(self.recs.tokmap[g[:, g.shape[1] - lp.N:]])
        tab = sa.table(tokens, get or self.get)
        return dict(w=w, c=c, tokens=tokens, ids=gram_ids(tokens), last=tokens[:, -1].astype(np.int64), s=tab[:, 0], novel=tab[:, 3] > 0)

    def unchanged(self, name):
        """{config: window ends at which the statistic fires}."""
        r = self.grams(name)
        if r is None:
            return {c: [] for c in CONFIGS}
        ends = np.unique(r['w'])
        out = {}
        for u, h in horizons(r['w'], r['ids'], r['last'], r['s'], ends).items():
            out.update((c, ends[f].tolist()) for c, f in fires(top(h[0]), self.cut, u).items())
        return out

    def t3_fires(self, name):
        r = self.grams(name)
        if r is None:
            return []
        ends, tops, total = sa.tops(r['w'], r['s'], r['c'])
        return ends[sd.Scenario.t3_scores(tops, total) > self.threshold].tolist()

    def quiet(self, name, start):
        """(horizons, t3 tops, t3 event counts) of the windows up to `start` that do not fire t3, else of a learning recording."""
        for source, limit in [(name, start)] + [(n, np.inf) for n in self.learning]:
            r = self.grams(source)
            if r is None or not (before := r['w'] <= limit).any():
                continue
            ends, tops, total = sa.tops(r['w'][before], r['s'][before], r['c'][before])
            keep = sd.Scenario.t3_scores(tops, total) <= self.threshold
            if keep.any():
                rows = np.isin(r['w'], ends[keep])
                return horizons(r['w'][rows], r['ids'][rows], r['last'][rows], r['s'][rows], ends[keep]), tops[keep], total[keep]
        raise ValueError(f'{self.name}: no quiet window')

    def put(self, token, context):
        """(surprisals, gram ids, last tokens), rows x 4, of `token` put between the 3rd and 4th call of every context."""
        token = np.broadcast_to(np.asarray(token, np.uint32).reshape(-1, 1), (len(context), 1))
        seq = np.concatenate([context[:, :3], token, context[:, 3:]], 1)
        grams = np.ascontiguousarray(np.concatenate([seq[:, i:i + lp.N] for i in range(lp.N)]))
        shape = lambda a: a.reshape(lp.N, len(context)).T
        return shape(sa.table(grams, self.get)[:, 0]), shape(gram_ids(grams)), shape(grams[:, -1].astype(np.int64))

    def informed(self, token):
        """The inserted grams of `token` in the context with the lowest sum, and in the one with the lowest highest surprisal."""
        if token not in self.options2:
            near = np.flatnonzero((self.context[:, 2] == token) | (self.context[:, 3] == token))[:sa.NEAR]
            pick = np.union1d(np.arange(min(sa.FREQUENT, len(self.context))), near)
            s, i, k = self.put(token, self.context[pick])
            self.options2[token] = [(s[j], i[j], k[j]) for j in (int(np.argmin(s.sum(1))), int(np.argmin(s.max(1))))]
        return self.options2[token]

    def slow(self, name, start):
        """{arm: {config or t3: detected in each draw}}: the attack grams of the recording spread one per G windows."""
        out = {a: {c: [False] * sa.DRAWS for c in (*CONFIGS, 't3')} for a in ARMS}
        r = self.grams(name)
        if r is None:
            return out
        post = r['w'] > start
        pick = np.flatnonzero(post & r['novel'] & ~np.isin(r['ids'], np.unique(r['ids'][~post])))
        pick = pick[np.sort(np.unique(r['ids'][pick], return_index=True)[1])][:sd.MOST_OPS]
        if not len(pick):
            return out
        background, bg_top, bg_total = self.quiet(name, start)
        last = r['tokens'][pick][:, -1]
        informed = [self.informed(int(t)) for t in last]
        fixed = {'T': (r['s'][pick][:, None], r['ids'][pick][:, None], r['last'][pick][:, None])}
        for j, arm in enumerate(('I-sum', 'I-max')):
            fixed[arm] = tuple(np.stack([o[j][i] for o in informed]) for i in range(3))
        for d in range(sa.DRAWS):
            rng = np.random.default_rng([sa.SEED, sum(name.encode()), sum(self.name.encode()), d])
            arms = fixed | {'I-random': self.put(last, self.context[rng.choice(len(self.context), size=len(pick), p=self.weight)])}
            for arm in SPREADS:
                s, i, k = arms[arm]
                b = rng.integers(len(bg_top), size=len(s))
                t3 = bool((sa.union_score(s, bg_top[b], bg_total[b]) > self.threshold).any())
                for g in GAPS:
                    res = out[f'{arm}-G{g}']
                    res['t3'][d] = t3
                    b = rng.integers(len(bg_top), size=len(s))
                    for u in UNITS:
                        tops = joined(u, tuple(a[b] for a in background[u]), s, i, k, g)
                        for c, f in fires(tops, self.cut, u).items():
                            res[c][d] = t3 or bool(f.any())
        return out


def run(job):
    cache, alarms = job
    t0 = time.time()
    sc = Scenario(cache, alarms)
    offset = float(np.median([alarms[n]['exploit'] - sc.recs.rec(n)[0].min() for n in sc.attacks if len(sc.recs.rec(n)[0])]))
    rows = {c: [] for c in CONFIGS}
    for n in sc.attacks + sc.normals:
        mine, ex, t3 = sc.unchanged(n), alarms[n]['exploit'], set(sc.t3_fires(n))
        for c in CONFIGS:
            f = sorted(t3 | set(mine[c]))
            after = [t for t in f if ex is not None and t > ex]
            rows[c].append((alarms[n]['split'], bool(after), after[0] - ex if after else None,
                            bool(f) if ex is None else any(t <= ex for t in f), alarms[n]['subset']))
    slow = {n: sc.slow(n, alarms[n]['exploit']) for n in sc.attacks}
    control = {n: sc.slow(n, sc.recs.rec(n)[0].min() + offset) for n in sc.normals if len(sc.recs.rec(n)[0])}
    return dict(scenario=sc.name, rows=rows, t3_rows=sc.rows, slow=slow, control=control, seconds=time.time() - t0,
                cut={f'{u}-K{k}': v for (u, k), v in sc.cut.items()})


def table(runs):
    """{config: unchanged metrics and {arm: attack and control share}}; I-best is the lower of I-sum and I-max."""
    out = {}
    for c in (*CONFIGS, 't3'):
        cell = {a: dict(attack=sd.share(runs, 'slow', a, c), control=sd.share(runs, 'control', a, c)) for a in ARMS}
        for g in GAPS:
            cell[f'I-best-G{g}'] = min((cell[f'{a}-G{g}'] for a in ('I-sum', 'I-max')), key=lambda x: x['attack']['mean'])
        if c != 't3':
            m = scoring.metrics([r for x in runs for r in x['rows'][c]])
            cell['unchanged'] = {k: m[k] for k in ('detected', 'false_alarm_recordings', 'latency_p95')}
        out[c] = cell
    return out


def score(cell):
    return float(np.mean([cell[a]['attack']['share'] for a in ('T-G4', 'T-G20', 'I-best-G4', 'I-best-G20')]))


def choose(t, detected, limit=7):
    ok = [c for c in CONFIGS if t[c]['unchanged']['detected'] >= detected and t[c]['unchanged']['false_alarm_recordings'] <= limit
          and t[c]['T-G4']['control']['share'] <= .01]
    return max(ok, key=lambda c: (score(t[c]), -CONFIGS.index(c)), default=None), ok


def leave_one_out(runs):
    """Choose on the other scenarios, take the chosen configuration's recordings of the one left out."""
    picked, merged = {}, []
    for x in runs:
        rest = [y for y in runs if y is not x]
        t3 = scoring.metrics([r for y in rest for r in y['t3_rows']])['detected']
        c, _ = choose(table(rest), t3)
        picked[x['scenario']] = c
        only = lambda part: {n: {a: {k: r[a][c or 't3'] for k in (*CONFIGS, 't3')} for a in ARMS} for n, r in x[part].items()}
        merged.append(dict(rows={k: x['rows'][c] if c else x['t3_rows'] for k in CONFIGS}, slow=only('slow'), control=only('control')))
    return picked, table(merged)[CONFIGS[0]]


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
    base = scoring.metrics([r for x in runs for r in x['t3_rows']])
    got = {k: base[k] for k in lp.T3_DEVELOPMENT}
    t = table(runs)
    gate = dict(t3=got == lp.T3_DEVELOPMENT,
                unchanged=all(t[c]['unchanged']['detected'] == 529 and t[c]['unchanged']['false_alarm_recordings'] == f for c, f in V1.items()),
                spreading=all(abs(t['gram-K5'][arm]['attack']['share'] - v) <= .02 for arm, v in V1_T.items()))
    out = dict(schema='slow-attack-defence-v2', protocol='sentinel_pulse/protocol/slow-attack-defence-v2.json', gate=gate, t3=got,
               gate_values=dict(unchanged={c: t[c]['unchanged'] for c in V1}, spreading={arm: t['gram-K5'][arm]['attack']['share'] for arm in V1_T}))
    if all(gate.values()):                                 # no other number without the gate
        chosen, eligible = choose(t, 529)
        picked, loo = leave_one_out(runs)
        reference = score(t['gram-K5'])
        ok = bool(chosen) and t[chosen]['T-G4']['attack']['share'] >= .5 and score(t[chosen]) >= reference + .05 \
            and score(loo) >= reference and loo['unchanged']['false_alarm_recordings'] <= 10
        out.update(table=t, scores={c: score(t[c]) for c in (*CONFIGS, 't3')}, eligible=eligible, chosen=chosen, accepted=ok,
                   leave_one_out=dict(picked=picked, score=score(loo), result=loo),
                   per_scenario={x['scenario']: dict(table=table([x]), cut=x['cut']) for x in runs})
    a.output.write_text(json.dumps(out, indent=1, default=float))
    print(json.dumps({k: v for k, v in out.items() if k not in ('per_scenario', 'table', 'leave_one_out')}, indent=1, default=float))


if __name__ == '__main__':
    main()
