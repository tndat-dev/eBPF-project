#!/usr/bin/env python3
"""DeSFAM on DongTing with the feedback loop and the multi-length windows of the paper (amendment 15 of
baseline-comparison-v1).

    desfam_dongting_a15.py --data DIR --out DIR [--threads 4] [--rounds 3] [--lengths 5,10,15] [--set key=value ...]

Same data, cut and test as desfam_dongting.py. The benign DTDS-validation sequences are split into a feedback half F
and a selection half S (seed 1212). Per window length: fit on the benign training sequences plus the windows appended
so far; T0 = 99.5th percentile of A (alpha 0.7) on the windows of S; the EMA rule of Algorithm 2 runs over F; every
flagged window of F is appended as a benign training sequence; at most `rounds` retraining rounds. Then the
amendment-12 readings (D1, D2) per arm, chosen on the DTDS-validation attacks + S and scored once on DTDS-test:
a15_full uses every length, a15_feedback only length 15.
"""
# DeSFAM trên DongTing theo amendment 15: vòng phản hồi (cửa sổ báo nhầm thêm vào dữ liệu học) và cửa sổ 5/10/15.
import argparse
import json
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from desfam_dongting import (ALPHAS, CONFIGS, CUT, GATE, KS, SHARES, components, load, reweighted,  # noqa: E402
                             share_metrics)
from baselines.desfam.detector import DeSFAM, Settings, window_bounds  # noqa: E402
from compare_detectors import overrides  # noqa: E402

SEED = 1212
PAPER_ALPHA = 0.7


def split_benign(ids, seed=SEED):
    """(feedback half, selection half) of the benign validation sequence ids."""
    ids = sorted(ids)
    perm = np.random.default_rng(seed).permutation(len(ids))
    half = len(ids) // 2
    return [ids[i] for i in perm[:half]], [ids[i] for i in perm[half:]]


def a_of(comps, alpha):
    return [alpha * v + (1 - alpha) * f for v, f in comps]


def fit_with_feedback(length, train, sel, feedback, rounds, kw):
    """Model of one window length after at most `rounds` feedback rounds, the final training set and the round log."""
    added, log = [], []
    for r in range(rounds + 1):
        det = DeSFAM(Settings(mode='syscallad', window=length, **kw)).fit_sequences(train + added, sel)
        if r == rounds:
            break
        t0 = float(np.percentile(np.concatenate(a_of(components(det, [n for n, _ in sel])[0], PAPER_ALPHA)), det.s.pct))
        new, seqs = [], 0
        for (names, _), A in zip(feedback, a_of(components(det, [n for n, _ in feedback])[0], PAPER_ALPHA)):
            fl = det.ema_flags(A, t0)
            if fl.any():
                seqs += 1
                b = window_bounds(len(names), det.s.window, det.s.stride)
                new += [(list(names[a:e]), None) for (a, e), x in zip(b, fl) if x]
        log.append(dict(round=r, t0=t0, flagged_feedback_sequences=seqs, feedback_sequences=len(feedback),
                        appended_windows=len(new), training_windows=det.stats['training_windows']))
        print(json.dumps(dict(length=length, **log[-1])), flush=True)
        if not new:
            break
        added += new
    log.append(dict(final_round=r, appended_windows_total=len(added), stats=det.stats))
    return det, train + added, log


def shares_of(dets, comps, sources, alpha, rule):
    """Per sequence: flagged share over the windows of every length, and the largest A / T0 (lengths = keys of dets)."""
    flagged = windows = mx = None
    t0s = {}
    for L, det in dets.items():
        t0 = t0s[L] = float(np.percentile(np.concatenate(a_of(sources[L], alpha)), det.s.pct))
        A = a_of(comps[L], alpha)
        fl = [det.ema_flags(a, t0) if rule == 'ema' else a > t0 for a in A]
        f = np.asarray([x.sum() for x in fl], float); w = np.asarray([len(x) for x in fl], float)
        m = np.asarray([a.max() / t0 if len(a) and t0 > 0 else 0.0 for a in A])
        flagged = f if flagged is None else flagged + f
        windows = w if windows is None else windows + w
        mx = m if mx is None else np.maximum(mx, m)
    return flagged / np.maximum(windows, 1), mx, t0s


def readings(dets, comps, ys, sources):
    """Amendment-12 readings D1 and D2 for the lengths in dets; comps[cls][L], sources[src][L]."""
    grid = {}
    for name in CONFIGS:
        src, rule = name.split('+')
        for alpha in ALPHAS:
            sh = {cls: shares_of(dets, comps[cls], sources[src], alpha, rule) for cls in ('selection', 'DTDS-test')}
            for k in KS:
                g = dict(config=name, alpha=alpha, k=k, t0=sh['DTDS-test'][2])
                for cls, (share, mx, _) in sh.items():
                    m = share_metrics(ys[cls], share, mx, k)
                    g[cls] = dict(m, **{f'p{q}': reweighted(m, q) for q in SHARES})
                grid[f'{name}|{alpha}|{k}'] = g
    out = {}
    for reading, key in (('D1_sequence_rule', lambda m: m['f1']), ('D2_paper_share', lambda m: m[f'p{SHARES[0]}']['f1'])):
        best = max(grid.values(), key=lambda g: (round(key(g['selection']), 6), -CONFIGS.index(g['config']), -g['k'],
                                                 -abs(g['alpha'] - PAPER_ALPHA)))
        test = best['DTDS-test'] if reading.startswith('D1') else dict(best['DTDS-test'][f'p{SHARES[0]}'],
                                                                         auc=best['DTDS-test']['auc'], ap=best['DTDS-test']['ap'])
        out[reading] = dict(chosen={k: best[k] for k in ('config', 'alpha', 'k', 't0')}, selection=best['selection'],
                            test=test, test_full=best['DTDS-test'],
                            gate=dict(GATE, passed=abs(test['f1'] - GATE['f1']) <= GATE['tolerance']))
    out['grid'] = grid
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--data', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--device', default='cpu'); ap.add_argument('--threads', type=int, default=4)
    ap.add_argument('--rounds', type=int, default=3); ap.add_argument('--lengths', default='5,10,15')
    ap.add_argument('--set', action='append', help='Settings override key=value')
    a = ap.parse_args()
    data, out = Path(a.data), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    lengths = [int(x) for x in a.lengths.split(',')]
    t0 = time.time()
    seqs, stats = load(data, data / 'inner')
    print(json.dumps(dict(loaded=len(seqs), seconds=round(time.time() - t0))), flush=True)
    part = {}
    for sid, (cls, label, names) in sorted(seqs.items()):
        part.setdefault(cls, []).append((sid, label == 'Attach', names))
    train = [(n, None) for _, att, n in part['DTDS-train'] if not att]
    vb = {sid: n for sid, att, n in part['DTDS-validation'] if not att}
    fb_ids, sel_ids = split_benign(vb)
    feedback, sel = [(vb[i], None) for i in fb_ids], [(vb[i], None) for i in sel_ids]
    keep = set(sel_ids)
    selection = [(sid, att, n) for sid, att, n in part['DTDS-validation'] if att or sid in keep]
    kw = dict(device=a.device, threads=a.threads, **overrides(a.set))
    dets, logs, finals, secs = {}, {}, {}, {}
    for L in lengths:
        t1 = time.time()
        dets[L], finals[L], logs[L] = fit_with_feedback(L, train, sel, feedback, a.rounds, kw)
        secs[f'fit_{L}'] = round(time.time() - t1)
    t2 = time.time()
    comps = {'selection': {}, 'DTDS-test': {}}
    sources = {'validation': {}, 'training': {}}
    for L, det in dets.items():
        comps['selection'][L] = components(det, [n for _, _, n in selection])[0]
        comps['DTDS-test'][L] = components(det, [n for _, _, n in part['DTDS-test']])[0]
        sources['validation'][L] = components(det, [n for n, _ in sel])[0]
        sources['training'][L] = components(det, [n for n, _ in finals[L]])[0]
    secs['score'] = round(time.time() - t2)
    ys = {'selection': [att for _, att, _ in selection], 'DTDS-test': [att for _, att, _ in part['DTDS-test']]}
    arms = {'a15_full': lengths}
    if 15 in lengths:
        arms['a15_feedback'] = [15]
    res = {}
    for arm, ls in arms.items():
        res[arm] = readings({L: dets[L] for L in ls}, {c: {L: comps[c][L] for L in ls} for c in comps},
                            ys, {s: {L: sources[s][L] for L in ls} for s in sources})
    doc = dict(protocol='baseline-comparison-v1 amendment 15', dataset='DongTing (Zenodo 6627050)', cut=CUT,
               lengths=lengths, rounds=a.rounds, settings={str(L): vars(d.s) for L, d in dets.items()},
               split=dict(feedback=len(feedback), selection_benign=len(sel), selection_attack=sum(ys['selection']),
                          test=len(ys['DTDS-test']), test_attack=sum(ys['DTDS-test'])),
               feedback_log={str(L): v for L, v in logs.items()}, seconds=secs,
               primary='a15_full', arms=res,
               gate=dict(GATE, arm='a15_full', reading='D1_sequence_rule', passed=res['a15_full']['D1_sequence_rule']['gate']['passed']))
    (out / 'dongting-a15-summary.json').write_text(json.dumps(doc, indent=1, default=float))
    for arm, r in res.items():
        print(json.dumps({arm: {k: dict(chosen=v['chosen'], test={m: v['test'].get(m) for m in ('f1', 'precision', 'recall', 'accuracy', 'auc', 'ap')},
                                         gate=v['gate']['passed']) for k, v in r.items() if k != 'grid'}}, default=float), flush=True)


if __name__ == '__main__':
    main()
