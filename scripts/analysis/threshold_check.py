#!/usr/bin/env python3
"""Is the threshold what limits the two baselines on LID-DS 2021? Diagnosis on saved scores (amendment 36 of
baseline-comparison-v1); uses attack labels, chooses nothing.

    threshold_check.py --a26 DIR/a26/lidds2021 --a34 DIR/a34/lidds2021 --out F.json [--threads 4]

DeSFAM: per recording the share of flagged windows under fixed thresholds and two EMA updates started at the floor, over the
whole recording and as the largest share in any block of BLOCK windows (about one DongTing sequence of 4,495 syscalls).
U-SCAD: largest window score per recording against the calibrated SPOT threshold and the best single threshold.
"""
# Chẩn đoán ngưỡng của DeSFAM và U-SCAD trên LID-DS 2021 từ điểm đã lưu, không đổi cấu hình.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_detectors as cd  # noqa: E402
import compare_with_pulse as cp  # noqa: E402
import desfam_lidds_a26 as a26  # noqa: E402

FIXED, BLOCK = (0.3, 0.4, 0.5, 0.6, 0.7), 4490
BUDGETS = (5, 28, 34)                                       # false alarms: Pulse's, DeSFAM's own, 1 % of normal recordings


def ema_unflagged(A, t0):
    """Algorithm 2: T moves only on windows that are not flagged."""
    out, T = np.zeros(len(A), bool), t0
    for i, a in enumerate(A.tolist()):
        if a == a:
            if a > T:
                out[i] = True
            else:
                T = max(a26.TMIN, a26.BETA * T + (1 - a26.BETA) * a)
    return out


def shares(fl, after):
    """(share of the recording, largest share in a block); 0 for an attack recording with no flag after the exploit.
    A recording shorter than BLOCK is one block."""
    if not len(fl) or (after is not None and not (fl & after).any()):
        return 0.0, 0.0
    c = np.concatenate([[0], np.cumsum(fl)])
    block = float((c[BLOCK:] - c[:-BLOCK]).max()) / BLOCK if len(fl) > BLOCK else float(fl.mean())
    return float(fl.mean()), block


def desfam(path):
    d, recs, sample = json.loads(path.read_text()), {}, dict(normal=[], before=[], after=[])
    rng = np.random.default_rng(0)
    with np.load(cd.scores_path(path)) as z:
        for n, x in d['recordings'].items():
            w, ex = z[f'test/{n}'], x['exploit']
            A = np.where(w[:, 1] == 0, np.nan, w[:, 1])
            after = None if ex is None else w[:, 0] > ex
            flags = {f'fixed-{c}': A > c for c in FIXED}
            flags['ema-eq3'], flags['ema-alg2'] = a26.ema_every(A, max(d['t0'], a26.TMIN)), ema_unflagged(A, max(d['t0'], a26.TMIN))
            recs[n] = dict(attack=ex is not None, windows=len(A), after=0 if after is None else int(after.sum()),
                           flagged_after=0 if after is None else int((flags['ema-eq3'] & after).sum()),
                           share={k: shares(f, after) for k, f in flags.items()})
            for kind, mask in ((('normal', slice(None)),) if after is None else (('before', ~after), ('after', after))):
                v = A[mask]; v = v[np.isfinite(v)]
                if len(v):
                    sample[kind].append(rng.choice(v, min(len(v), 2000), replace=False))
    q = {k: np.quantile(np.concatenate(v), [.05, .5, .95, .995]).round(4).tolist() if v else None for k, v in sample.items()}
    return d['scenario'], recs, q


def readings(pos, neg):
    """AUC, detections within each false-alarm budget, and the largest balanced accuracy over all cut-offs."""
    pos, neg = np.asarray(pos, float), np.asarray(neg, float)
    cuts = np.unique(np.concatenate([pos, neg])); cuts = cuts[cuts > 0] if (cuts > 0).any() else cuts
    P, N = np.sort(pos), np.sort(neg)
    tp, fp = len(P) - np.searchsorted(P, cuts, 'left'), len(N) - np.searchsorted(N, cuts, 'left')
    bal = (tp / len(P) + 1 - fp / len(N)) / 2
    i = int(bal.argmax())
    return dict(auc=cd.auc(pos, neg), at_budget={b: int(tp[fp <= b].max()) if (fp <= b).any() else 0 for b in BUDGETS},
                best=dict(cut=float(cuts[i]), detected=int(tp[i]), false_alarms=int(fp[i]), balanced_accuracy=float(bal[i])))


def uscad(path):
    from baselines.pot import SPOT
    d = json.loads(path.read_text())
    with np.load(cd.scores_path(path)) as z:
        val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/') and len(z[k])])
    recs = d['recordings']
    pos, neg = ([max(cp.score_of(r), 0.0) for r in recs.values() if (r['exploit'] is not None) == att] for att in (True, False))
    spot = SPOT(val, cp.SPOT_POINT[1], cp.SPOT_POINT[0])
    t = spot.initial()
    return d['scenario'], dict(readings(pos, neg), attack=len(pos), normal=len(neg), spot_start=t, validation_max=float(val.max()),
                               above_start=[sum(x > t for x in pos), sum(x > t for x in neg)],
                               normal_quantiles=np.quantile(neg, [.05, .5, .95]).tolist(), attack_quantiles=np.quantile(pos, [.05, .5, .95]).tolist())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ('a26', 'a34', 'out'):
        ap.add_argument(f'--{k}', required=True)
    ap.add_argument('--threads', type=int, default=4)
    a = ap.parse_args()
    find = lambda root, name: sorted((Path(root) / 'development' / cp.ARMS[name]).glob('*.json'), key=lambda p: -cd.scores_path(p).stat().st_size)
    with mp.get_context('fork').Pool(a.threads) as pool:
        u = dict(sorted(pool.map(uscad, find(a.a34, 'uscad'), chunksize=1)))
        d = sorted(pool.map(desfam, find(a.a26, 'desfam'), chunksize=1))
    rules = list(next(iter(d[0][1].values()))['share'])
    pick = lambda recs, rule, unit, att: [r['share'][rule][unit] for r in recs if r['attack'] == att]
    pooled = [r for _, recs, _ in d for r in recs.values()]
    at = lambda recs, rule, unit, k: [sum(x >= k for x in pick(recs, rule, unit, att)) for att in (True, False)]
    out = dict(protocol='baseline-comparison-v1 amendment 36', uscad=u, desfam=dict(
        pooled={rule: {unit: dict(readings(pick(pooled, rule, i, True), pick(pooled, rule, i, False)), at_2_percent=at(pooled, rule, i, a26.K))
                       for i, unit in enumerate(('recording', 'block'))} for rule in rules},
        per_scenario={s: dict(windows_median=float(np.median([r['windows'] for r in recs.values()])), score_quantiles=q,
                              attack_after_median=float(np.median([r['after'] for r in recs.values() if r['attack']])),
                              flagged_after_median=float(np.median([r['flagged_after'] for r in recs.values() if r['attack']])),
                              rules={rule: {unit: dict(readings(pick(recs.values(), rule, i, True), pick(recs.values(), rule, i, False)),
                                                       at_2_percent=at(recs.values(), rule, i, a26.K))
                                            for i, unit in enumerate(('recording', 'block'))} for rule in rules}) for s, recs, q in d}))
    Path(a.out).write_text(json.dumps(out, indent=1))


if __name__ == '__main__':
    main()
