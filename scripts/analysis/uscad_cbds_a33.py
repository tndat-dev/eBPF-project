#!/usr/bin/env python3
"""Amendment 33 of baseline-comparison-v1, CB-DS: SPOT at level 0.98, q 1e-3 per recording for the 20-epoch and the long U-SCAD fit.

    uscad_cbds_a33.py --shard NAME=DIR ... --out FILE [--threads 14] [--level 0.98] [--q 0.001]

DIR holds CB-DS.json and CB-DS.scores.npz. The point is fixed (amendment 45 reads it at q 1e-4). f1_folds is amendment 12's held-out mean at that point.
"""
# So bản U-SCAD học 20 vòng và bản học lâu trên CB-DS, cùng một ngưỡng SPOT đã chốt.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import re
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import compare_detectors as cd  # noqa: E402
from baselines.pot import SPOT  # noqa: E402

LEVEL, Q = 0.98, 1e-3


def first_alarm(job):
    """(alarm before index `start`, alarm from `start` on) of one recording: SPOT.stream, stopped once the answer is known."""
    spot, x, start = job
    n, peaks, early = spot.n, list(spot.peaks), False
    gamma, sigma = spot.gamma, spot.sigma
    for i, s in enumerate(x):
        if s > spot._z(n, len(peaks), gamma, sigma):
            if i >= start:
                return early, True
            early = True
            continue
        n += 1
        if s > spot.t:
            peaks.append(s - spot.t)
            gamma, sigma = spot._fit(np.asarray(peaks))
    return early, False


def one(folder, threads, level=LEVEL, q=Q):
    d = json.loads((folder / 'CB-DS.json').read_text())
    with np.load(folder / 'CB-DS.scores.npz') as z:
        val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/')])
        tests = {k[5:]: z[k] for k in z.files if k.startswith('test/')}
    spot, names = SPOT(val, q, level), sorted(d['recordings'])
    start, top, group = {}, {}, {}
    for n in names:
        w, ex = tests.get(n, np.zeros((0, 3))), d['recordings'][n]['exploit']
        start[n] = 0 if ex is None else int(np.searchsorted(w[:, 0], ex, 'right'))      # windows are in time order
        assert (np.diff(w[:, 0]) >= 0).all(), n
        x = w[start[n]:, 1]
        top[n] = float(x.max()) if len(x) else -1e30
        group.setdefault(re.sub(r'_\d+$', '', n), []).append(n)
    order = sorted(names, key=lambda n: -len(tests.get(n, ())))
    with mp.get_context('fork').Pool(threads) as pool:
        got = dict(zip(order, pool.map(first_alarm, [(spot, tests.get(n, np.zeros((0, 3)))[:, 1], start[n]) for n in order], chunksize=1)))
    point = {n: (got[n][1], None, None) for n in names}
    normal = group.pop('normal')
    fold = cd.cv_folds(names)
    tp, fp = sum(point[n][0] for g in group.values() for n in g), sum(point[n][0] for n in normal)
    pos, neg = [top[n] for g in group.values() for n in g], [top[n] for n in normal]
    early = sum(got[n][0] for g in group.values() for n in g)
    return dict(detected=tp, attack=len(pos), false_alarms=fp, normal=len(neg), alarmed_before_exploit=early,
                precision=tp / (tp + fp) if tp + fp else None, recall=tp / len(pos),
                f1_scenario_mean=cd.cv_metric(point, names, 'U1_recording'),
                f1_folds=float(np.mean([cd.cv_metric(point, [n for n in names if fold[n] == f], 'U1_recording') for f in range(cd.CV_FOLDS)])),
                auc_recording=cd.auc(np.asarray(pos), np.asarray(neg)),
                initial_threshold=spot.initial(), normal_max=max(neg), attack_top_quantiles=np.quantile(pos, [0, .05, .25, .5]).tolist(),
                per_scenario={k: [sum(point[n][0] for n in g), len(g)] for k, g in sorted(group.items())})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--shard', action='append', required=True); ap.add_argument('--out', required=True); ap.add_argument('--threads', type=int, default=14)
    ap.add_argument('--level', type=float, default=LEVEL); ap.add_argument('--q', type=float, default=Q)
    a = ap.parse_args()
    out = {k: one(Path(v), a.threads, a.level, a.q) for k, v in (s.split('=', 1) for s in a.shard)}
    Path(a.out).write_text(json.dumps(dict(level=a.level, q=a.q, models=out), indent=1))
    print(json.dumps(out, indent=1))


if __name__ == '__main__':
    main()
