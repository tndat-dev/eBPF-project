#!/usr/bin/env python3
"""A statistic that accumulates surprising 4-grams of a container over seconds, against slow attacks (protocol
slow-attack-defence-v1). t3 model, threshold and recordings as in lidds_slow_attack.py, LID-DS 2021 development.

    lidds_slow_defence.py --caches DIR --lidds-alarms a.json.gz --output out.json [--jobs 4]
"""
# PHÒNG THỦ TẤN CÔNG CHẬM (offline): A(H, K) = trung bình K surprisal cao nhất của các 4-gram KHÁC NHAU trong H giây; hệ D = t3 hoặc A.
import argparse
import json
from multiprocessing import Pool
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lidds_slow_attack as sa  # noqa: E402

lp, scoring, st = sa.lp, sa.scoring, sa.st
HORIZONS, KS, GAPS = (5, 15, 30), (3, 5, 10), (1, 4, 20)
TOPK, STEP, MOST_OPS = max(KS), 0.5, 200
CONFIGS = [(h, k) for h in HORIZONS for k in KS]
ARMS = [f'{a}-G{g}' for a in ('T', 'I-random', 'I-best') for g in GAPS]


def horizon_tops(w, ids, s, ends, h):
    """Per window end: the TOPK highest surprisals of the distinct grams of (end - h, end] (zeros when fewer)."""
    out = np.zeros((len(ends), TOPK))
    order = np.argsort(w, kind='stable')
    w, ids, s = w[order], ids[order], s[order]
    for i, t in enumerate(ends):
        lo, hi = np.searchsorted(w, t - h, 'right'), np.searchsorted(w, t, 'right')
        _, first = np.unique(ids[lo:hi], return_index=True)
        x = -np.sort(-s[lo:hi][first])[:TOPK]
        out[i, :len(x)] = x
    return out


def means(tops, k):
    return tops[:, :k].sum(1) / k


class Scenario(sa.Scenario):
    """The t3 scenario plus the thresholds of A(H, K)."""

    def __init__(self, cache, alarms):
        super().__init__(cache, alarms)
        maxima = {c: [] for c in CONFIGS}
        for f in range(lp.FOLDS):
            members = [n for n in self.learning if st.fold_of(n, lp.FOLDS) == f]
            if not members:
                continue
            get = lp.model(self.recs, [n for n in self.learning if st.fold_of(n, lp.FOLDS) != f])
            for n in members:
                r = self.grams(n, get)
                if r is not None:
                    for h in HORIZONS:
                        tops = horizon_tops(*r[:3], r[3], h)
                        for k in KS:
                            maxima[(h, k)].append(float(means(tops, k).max()))
        self.cut = {c: scoring.threshold(scoring.trimmed_gumbel(m, lp.TRIM), lp.ALPHA) for c, m in maxima.items()}

    def grams(self, name, get=None):
        """(window ends, gram ids, surprisals, distinct window ends) of a recording's 4-gram rows."""
        w, g, c = self.recs.rec(name)
        if not len(c):
            return None
        tokens = self.recs.tokmap[g[:, g.shape[1] - lp.N:]]
        u, inv = np.unique(st.void(tokens), return_inverse=True)
        tab = np.asarray([(get or self.get)(k) for k in u.tolist()], float).reshape(-1, 4)
        return w, inv, tab[inv][:, 0], np.unique(w), tab[inv][:, 3], tokens

    def unchanged(self, name):
        """{config: window ends at which A fires}; t3 has its own rows."""
        r = self.grams(name)
        if r is None:
            return {c: [] for c in CONFIGS}
        out = {}
        for h in HORIZONS:
            tops = horizon_tops(*r[:3], r[3], h)
            for k in KS:
                out[(h, k)] = r[3][means(tops, k) > self.cut[(h, k)]].tolist()
        return out

    def t3_fires(self, name):
        r = self.scored(name)
        if r is None:
            return []
        w, _, c, tab = r
        ends, top, total = sa.tops(w, tab[:, 0], c)
        return ends[self.t3_scores(top, total) > self.threshold].tolist()

    @staticmethod
    def t3_scores(top, total):
        k = np.minimum(sa.TOP, total)
        return np.where(np.arange(sa.TOP) < k[:, None], top, 0).sum(1) / k

    def quiet_horizons(self, name, start):
        """({H: tops of every quiet window's horizon}, t3 tops, t3 event counts) of the windows that end at or before
        `start` and do not fire t3; of a learning recording when the recording has none."""
        for source, limit in [(name, start)] + [(n, np.inf) for n in self.learning]:
            r = self.grams(source)
            if r is None:
                continue
            w, ids, s, c = r[0], r[1], r[2], self.recs.rec(source)[2]
            before = w <= limit
            if not before.any():
                continue
            ends, top, total = sa.tops(w[before], s[before], c[before])
            quiet = self.t3_scores(top, total) <= self.threshold
            if quiet.any():
                rows = np.isin(w, ends[quiet])
                return {h: horizon_tops(w[rows], ids[rows], s[rows], ends[quiet], h) for h in HORIZONS}, top[quiet], total[quiet]
        raise ValueError(f'{self.name}: no quiet window')

    def slow(self, name, start):
        """{arm: {config: share of draws in which D fires}}; the recording's attack grams are spread one per G windows."""
        out = {a: {c: [False] * sa.DRAWS for c in CONFIGS} | dict(t3=[False] * sa.DRAWS) for a in ARMS}
        out['operations'] = 0
        r = self.grams(name)
        if r is None:
            return out
        w, ids, s, _, novel, tokens = r
        post = w > start
        seen_before = np.isin(ids, np.unique(ids[~post]))
        pick = np.flatnonzero(post & (novel > 0) & ~seen_before)
        pick = pick[np.argsort(w[pick], kind='stable')]
        _, first = np.unique(ids[pick], return_index=True)
        pick = pick[np.sort(first)][:MOST_OPS]
        out['operations'] = len(pick)
        if not len(pick):
            return out
        tops, bg_top, bg_total = self.quiet_horizons(name, start)
        seed = [sa.SEED, sum(name.encode()), sum(self.name.encode())]
        last = tokens[pick][:, -1]
        for d in range(sa.DRAWS):
            rng = np.random.default_rng([*seed, d])
            grams = {'T': s[pick][:, None]}
            grams['I-random'] = self.inserted(last, self.context[rng.choice(len(self.context), size=len(pick), p=self.weight)])
            grams['I-best'] = np.stack([o[np.argmin(o.sum(1))] for o in (self.best_options(int(t)) for t in last)])
            for arm, x in grams.items():
                # t3 on each operation beside a random quiet window
                b = rng.integers(len(bg_top), size=len(x))
                t3 = bool((sa.union_score(x, bg_top[b], bg_total[b]) > self.threshold).any())
                for g in GAPS:
                    key = f'{arm}-G{g}'
                    out[key]['t3'][d] = t3
                    for h in HORIZONS:
                        bound = int(round(h / STEP))
                        m = max(1, -(-bound // g))                       # operations of one horizon, the newest at its end
                        padded = np.concatenate([np.zeros((m - 1, x.shape[1])), x])
                        roll = np.concatenate([padded[m - 1 - j:len(padded) - j] for j in range(m)], 1)
                        bg = tops[h][rng.integers(len(tops[h]), size=len(x))]
                        both = -np.sort(-np.concatenate([roll, bg], 1), 1)[:, :TOPK]
                        for k in KS:
                            out[key][(h, k)][d] = t3 or bool((means(both, k) > self.cut[(h, k)]).any())
        return out


def run(job):
    cache, alarms = job
    t0 = time.time()
    sc = Scenario(cache, alarms)
    offset = float(np.median([alarms[n]['exploit'] - sc.recs.rec(n)[0].min() for n in sc.attacks if len(sc.recs.rec(n)[0])]))
    rows = {}
    for n in sc.attacks + sc.normals:
        fires = sc.unchanged(n)
        ex, t3 = alarms[n]['exploit'], set(sc.t3_fires(n))
        for c in CONFIGS:
            f = sorted(t3 | set(fires[c]))
            after = [t for t in f if ex is not None and t > ex]
            rows.setdefault(c, []).append((alarms[n]['split'], bool(after), after[0] - ex if after else None,
                                           bool(f) if ex is None else any(t <= ex for t in f), alarms[n]['subset']))
    slow = {n: sc.slow(n, alarms[n]['exploit']) for n in sc.attacks}
    control = {n: sc.slow(n, sc.recs.rec(n)[0].min() + offset) for n in sc.normals if len(sc.recs.rec(n)[0])}
    return dict(scenario=sc.name, rows=rows, t3_rows=sc.rows, cut=sc.cut, slow=slow, control=control, seconds=time.time() - t0)


def share(runs, part, arm, config):
    n = [r for x in runs for r in x[part].values()]
    counts = [sum(r[arm][config][d] for r in n) for d in range(sa.DRAWS)]
    return dict(mean=float(np.mean(counts)), of=len(n), share=float(np.mean(counts)) / len(n))


def table(runs):
    out = {}
    for c in CONFIGS:
        m = scoring.metrics([r for x in runs for r in x['rows'][c]])
        out['H{}-K{}'.format(*c)] = dict(unchanged={k: m[k] for k in ('detected', 'false_alarm_recordings', 'latency_p95')},
                                       **{a: dict(attack=share(runs, 'slow', a, c), control=share(runs, 'control', a, c)) for a in ARMS})
    out['t3'] = {a: dict(attack=share(runs, 'slow', a, 't3'), control=share(runs, 'control', a, 't3')) for a in ARMS}
    return out


def choose(t):
    """The registered selection: name of the configuration or None, and the names that meet the conditions."""
    ok = [c for c in CONFIGS if (x := t['H{}-K{}'.format(*c)])['unchanged']['detected'] >= lp.T3_DEVELOPMENT['detected']
          and x['unchanged']['false_alarm_recordings'] <= 10 and x['T-G4']['control']['share'] <= .01]
    names = ['H{}-K{}'.format(*c) for c in ok]
    best = max(ok, key=lambda c: (t['H{}-K{}'.format(*c)]['T-G4']['attack']['share'], -c[0], -c[1]), default=None)
    return 'H{}-K{}'.format(*best) if best else None, names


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
    out = dict(schema='slow-attack-defence-v1', protocol='sentinel_pulse/protocol/slow-attack-defence-v1.json',
               t3_reproduced=got == lp.T3_DEVELOPMENT, got=got)
    if out['t3_reproduced']:                               # the gate: no other number without it
        t = table(runs)
        chosen, eligible = choose(t)
        out.update(table=t, eligible=eligible, chosen=chosen, accepted=bool(chosen and t[chosen]['T-G4']['attack']['share'] >= .5),
                   per_scenario={x['scenario']: dict(table=table([x]), cut={'H{}-K{}'.format(*c): v for c, v in x['cut'].items()}) for x in runs})
    a.output.write_text(json.dumps(out, indent=1, default=float))
    print(json.dumps({k: v for k, v in out.items() if k != 'per_scenario'}, indent=1))


if __name__ == '__main__':
    main()
