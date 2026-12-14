#!/usr/bin/env python3
"""Attack recordings inside the learning data of the t3 model (protocol learning-poisoning-v1), LID-DS 2021 development.

For k = 0, 1, 3, 10 whole development attack recordings of the scenario are added to the learning recordings (three seeded
draws per k > 0) and left out of the scored attacks; the model is cross-fitted, its threshold set and the recordings scored
as t3 (4-gram, top 3, trim 0.005, alpha' 0.0003, 5 folds). "plain" is that; "D" first removes the learning recordings whose
held-out maximum exceeds the threshold fitted without the top 5 % of the maxima, then fits once more.
k = 0 plain must reproduce the registered t3 development result (529/544, 5 false alarms).

    lidds_poisoning.py --caches DIR --lidds-alarms a.json.gz --output out.json [--jobs 8] [--support]
--support runs amendment 1 instead: S-m, a 4-gram is learnt only when at least m learning recordings hold it (m = 2, 3, 5).
"""
# Đầu độc dữ liệu học: thêm k bản ghi tấn công vào phần học của t3, đo recall còn lại, và thử bước lọc D.
import argparse
from collections import Counter
import json
from multiprocessing import Pool
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lidds_scoring as scoring  # noqa: E402
import lidds_token_study as st  # noqa: E402

TOP, TRIM, ALPHA, FOLDS, N = 3, 0.005, 0.0003, 5, 4
KS, DRAWS, SEED, CLEAN_TRIM = (1, 3, 10), 3, 20261202, 0.05
SUPPORT = (2, 3, 5)
T3_DEVELOPMENT = dict(detected=529, false_alarm_recordings=5)


class Recordings:
    """Grams of a scenario's recordings under the select1f alphabet, read from the cache when first used."""

    def __init__(self, cache):
        self.z = np.load(cache)
        self.meta = json.loads(Path(cache).with_suffix('.json').read_text())
        self.spec = st.base_spec(tops=[TOP], n=N, folds=FOLDS)
        self.tokmap = st.token_map([tuple(f) for f in self.meta['vocab']], self.spec)
        self.counts = {}

    def rec(self, name):
        key = f'fit/{name}' if self.meta['recordings'][name]['split'] in ('training', 'validation') else name
        return self.z[f'{key}/w'], self.z[f'{key}/g'], self.z[f'{key}/c']

    def counter(self, name):
        if name not in self.counts:
            _, g, c = self.rec(name)
            if len(c):
                u, inv = np.unique(st.void(self.tokmap[g[:, g.shape[1] - N:]]), return_inverse=True)
                self.counts[name] = list(zip(u.tolist(), np.bincount(inv, weights=c).astype(np.int64).tolist()))
            else:
                self.counts[name] = []
        return self.counts[name]


def model(recs, names, support=1):
    """Surprisal table of the recordings; grams of fewer than `support` distinct recordings are left out (amendment 1)."""
    c, held = Counter(), Counter()
    for name in names:
        for key, k in recs.counter(name):
            c[key] += k
            held[key] += 1
    if support > 1:
        c = Counter({key: k for key, k in c.items() if held[key] >= support})
    return st.surprisal_of(st.build([c], N), N)


def maximum(recs, name, get):
    a = st.score_recording(*recs.rec(name), recs.tokmap, get, recs.spec)
    return a[:, 1].max() if len(a) else None


def cross_fit(recs, learning, support=1):
    """{recording: held-out maximum} of the learning recordings."""
    out = {}
    for k in range(FOLDS):
        members = [n for n in learning if st.fold_of(n, FOLDS) == k]
        if members:
            get = model(recs, [n for n in learning if st.fold_of(n, FOLDS) != k], support)
            out.update((n, maximum(recs, n, get)) for n in members)
    return {n: m for n, m in out.items() if m is not None}


def clean(maxima, alpha=ALPHA):
    """Learning recordings that D removes: held-out maximum above the threshold fitted without the top 5 % of the maxima."""
    threshold = scoring.threshold(scoring.trimmed_gumbel(list(maxima.values()), CLEAN_TRIM), alpha)
    return sorted(n for n, m in maxima.items() if m > threshold)


def evaluate(recs, alarms, learning, left_out, part='development', support=1):
    """(counts of the scored recordings, held-out maxima) for one set of learning recordings."""
    maxima = cross_fit(recs, learning, support)
    threshold = scoring.threshold(scoring.trimmed_gumbel(list(maxima.values()), TRIM), ALPHA)
    get, rows = model(recs, learning, support), []
    wanted = scoring.part_filter(recs.meta['scenario'], alarms, part)
    for name, r in alarms.items():
        if name in left_out or name not in recs.meta['recordings'] or not wanted(name, r):
            continue
        a = st.score_recording(*recs.rec(name), recs.tokmap, get, recs.spec)
        fire = sorted(a[a[:, 1] > threshold, 0].tolist())
        ex = r['exploit']
        after = [t for t in fire if ex is not None and t > ex]
        rows.append((r['split'], bool(after), after[0] - ex if after else None,
                     bool(fire) if ex is None else any(t <= ex for t in fire), r['subset']))
    return rows, maxima, threshold


def scenario(job):
    cache, alarms, supported = job
    t0 = time.time()
    recs = Recordings(cache)
    name = recs.meta['scenario']
    wanted = scoring.part_filter(name, alarms, 'development')
    normal = sorted(n for n, r in recs.meta['recordings'].items() if r['split'] in ('training', 'validation'))
    attacks = sorted(n for n, r in alarms.items() if r['exploit'] is not None and n in recs.meta['recordings'] and wanted(n, r))
    out = []
    for k in (0, *KS):
        for draw in range(DRAWS if k else 1):
            rng = np.random.default_rng([SEED, k, draw, sum(name.encode())])
            poison = sorted(rng.permutation(attacks)[:k].tolist())
            learning = normal + poison
            if supported:
                out.append(dict(scenario=name, k=k, draw=draw, poison=len(poison),
                                **{f'S-{m}': evaluate(recs, alarms, learning, set(poison), support=m)[0] for m in SUPPORT}))
                continue
            rows, maxima, threshold = evaluate(recs, alarms, learning, set(poison))
            removed = clean(maxima)
            kept = [n for n in learning if n not in removed]
            drows, _, dthr = evaluate(recs, alarms, kept, set(poison))
            out.append(dict(scenario=name, k=k, draw=draw, poison=len(poison), plain=rows, D=drows, threshold=threshold, threshold_D=dthr,
                            removed_poison=len(set(poison) & set(removed)), removed_normal=len(set(removed) - set(poison))))
    return out, time.time() - t0


def pooled(runs, k, draw, arm):
    rows = [r for x in runs if x['k'] == k and x['draw'] == draw for r in x[arm]]
    m = scoring.metrics(rows)
    return {x: m[x] for x in ('detected', 'attack_recordings', 'recall', 'false_alarm_recordings', 'normal_recordings', 'latency_p95')}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--caches', type=Path, required=True)
    ap.add_argument('--lidds-alarms', required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--jobs', type=int, default=8)
    ap.add_argument('--support', action='store_true')
    a = ap.parse_args()
    docs = scoring.load(a.lidds_alarms)['scenarios']
    caches = sorted((p for p in a.caches.glob('*.npz') if p.stem in docs), key=lambda p: -p.stat().st_size)
    runs = []
    with Pool(min(a.jobs, len(caches))) as pool:
        for found, seconds in pool.imap_unordered(scenario, [(str(p), docs[p.stem]['alarms'], a.support) for p in caches], chunksize=1):
            runs += found
            print(f"{found[0]['scenario']} {seconds:.0f} s", flush=True)
    arms = [f'S-{m}' for m in SUPPORT] if a.support else ['plain', 'D']
    table = {}
    for k in (0, *KS):
        for arm in arms:
            draws = [pooled(runs, k, d, arm) for d in range(DRAWS if k else 1)]
            table[f'k{k}-{arm}'] = draws
    if a.support:
        a.output.write_text(json.dumps(dict(schema='learning-poisoning-v1-amendment-1', table=table), indent=1, default=float))
        print(json.dumps({k: [(d['detected'], d['attack_recordings'], d['false_alarm_recordings']) for d in v] for k, v in table.items()}))
        return
    gate = {x: table['k0-plain'][0][x] for x in T3_DEVELOPMENT}
    doc = dict(schema='learning-poisoning-v1', protocol='sentinel_pulse/protocol/learning-poisoning-v1.json', t3_reproduced=gate == T3_DEVELOPMENT,
               t3_registered=T3_DEVELOPMENT, got=gate, table=table,
               removed={str(k): dict(poison=sum(x['removed_poison'] for x in runs if x['k'] == k), of=sum(x['poison'] for x in runs if x['k'] == k),
                                     normal=sum(x['removed_normal'] for x in runs if x['k'] == k)) for k in (0, *KS)},
               scenarios={x['scenario']: {f"k{k}-{arm}": [dict(zip(('detected', 'false_alarm_recordings'), (lambda m: (m['detected'], m['false_alarm_recordings']))(
                   scoring.metrics(y[arm])))) for y in runs if y['scenario'] == x['scenario'] and y['k'] == k] for k in (0, *KS) for arm in ('plain', 'D')}
                   for x in runs})
    a.output.write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps(dict(t3_reproduced=doc['t3_reproduced'], got=gate, removed=doc['removed'],
                          table={k: [(d['detected'], d['attack_recordings'], d['false_alarm_recordings']) for d in v] for k, v in table.items()})))


if __name__ == '__main__':
    main()
