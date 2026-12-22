#!/usr/bin/env python3
"""Amendment 23 of baseline-comparison-v1: two literal readings of the DeSFAM paper on DongTing, on top of a15_full.

    desfam_dongting_a23.py --data DIR --out DIR [--threads 4] [--rounds 3] [--lengths 5,10,15] [--set key=value ...]

Every arm keeps amendment 15's data, cut, split (seed 1212), feedback loop (at most 3 rounds), window lengths 5/10/15
with stride 3, alpha grid, configurations, k grid and readings D1 / D2, chosen on the DTDS-validation attacks + the
selection half S and scored once on DTDS-test.
 - a15_full: unchanged and refit (a check: it must give amendment 15's numbers);
 - a23_shared: a15_full's models; Algorithm 2's single threshold T for every window length: T0 = 99.5th percentile of A
   pooled over the windows of all lengths; the fixed rule compares every window with that T0; the EMA rule runs once per
   sequence over the windows of all lengths in stream order (window end, then length 5, 10, 15) and starts at T0 for
   each sequence (amendment 9);
 - a23_pattern: the paper's bypass, read as 'a window fully covered by the benign PrefixSpan patterns' (coverage
   feature = 1) scores 0, in place of 'a window seen at least 5 times among the benign training windows'; refit with
   the feedback loop; per-length thresholds as a15_full.
"""
# Amendment 23: hai cách đọc sát chữ của bài DeSFAM trên DongTing (ngưỡng chung cho 5/10/15; bỏ qua chấm theo mẫu PrefixSpan).
import argparse
import json
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a15 as a15  # noqa: E402
from desfam_dongting import ALPHAS, CONFIGS, CUT, GATE, KS, SHARES, components, load, reweighted, share_metrics  # noqa: E402
from baselines.desfam.detector import DeSFAM, window_bounds  # noqa: E402
from compare_detectors import overrides  # noqa: E402

PAPER_SHARE = 0.265            # attack share read from the paper's Figure 15 (amendment 19)
PAPER = dict(f1=0.92, balanced_accuracy=0.94, accuracy=0.96, fpr=0.02)
A15_F1 = 0.9037078029883785     # amendment 15, a15_full D1 test F1 (348 of 678 benign test sequences flagged)


class PatternBypass(DeSFAM):
    """DeSFAM whose bypass is the benign pattern database: a window whose syscalls are all covered by benign PrefixSpan
    patterns is benign without model scoring (score 0)."""

    def scaled_components(self, U, lengths, gaps):
        v, f = np.zeros(len(U)), np.zeros(len(U))
        if not len(U):
            return v, f, np.zeros(0, bool)
        X = self.raw_features(U, lengths, gaps)
        scored = X[:, -1] < 1 - 1e-6
        if scored.any():
            a_vae, a_if = self.components((X[scored] - self.mu) / self.sd)
            v[scored], f[scored] = a_vae / self.c_vae, a_if / self.c_if
        return v, f, scored


def fit_arm(cls, lengths, train, sel, feedback, rounds, kw):
    """a15's feedback fit with detector class `cls`, per length: (models, final training sets, logs, seconds)."""
    keep, a15.DeSFAM = a15.DeSFAM, cls
    try:
        dets, finals, logs, secs = {}, {}, {}, {}
        for L in lengths:
            t = time.time()
            dets[L], finals[L], logs[L] = a15.fit_with_feedback(L, train, sel, feedback, rounds, kw)
            secs[f'fit_{L}'] = round(time.time() - t)
        return dets, finals, logs, secs
    finally:
        a15.DeSFAM = keep


def stream_order(names, lengths, stride):
    """Order of a sequence's windows of every length (concatenated in `lengths` order) by window end, then length."""
    ends, rank = [], []
    for r, L in enumerate(lengths):
        b = window_bounds(len(names), L, stride)
        ends += [e for _, e in b]
        rank += [r] * len(b)
    return np.lexsort((np.asarray(rank), np.asarray(ends)))


def shared_shares(det, comps, orders, source, alpha, rule):
    """a23_shared: per sequence, the flagged share over the windows of every length under one threshold, and the
    largest A / T0."""
    lengths = list(comps)
    t0 = float(np.percentile(np.concatenate([np.concatenate(a15.a_of(source[L], alpha)) for L in lengths]), det.s.pct))
    share, mx = [], []
    for i, order in enumerate(orders):
        A = np.concatenate([alpha * comps[L][i][0] + (1 - alpha) * comps[L][i][1] for L in lengths])
        assert len(A) == len(order)
        A = A[order]
        fl = det.ema_flags(A, t0) if rule == 'ema' else A > t0
        share.append(fl.mean() if len(fl) else 0.0)
        mx.append(A.max() / t0 if len(A) and t0 > 0 else 0.0)
    return np.asarray(share), np.asarray(mx), t0


def readings(shares, ys):
    """D1 / D2 as amendment 15; shares(cls, src, alpha, rule) -> (share, largest A / T0, t0)."""
    grid = {}
    for name in CONFIGS:
        src, rule = name.split('+')
        for alpha in ALPHAS:
            sh = {cls: shares(cls, src, alpha, rule) for cls in ('selection', 'DTDS-test')}
            for k in KS:
                g = dict(config=name, alpha=alpha, k=k, t0=sh['DTDS-test'][2])
                for cls, (share, mx, _) in sh.items():
                    m = share_metrics(ys[cls], share, mx, k)
                    g[cls] = dict(m, **{f'p{q}': reweighted(m, q) for q in SHARES})
                grid[f'{name}|{alpha}|{k}'] = g
    out = {}
    for reading, key in (('D1_sequence_rule', lambda m: m['f1']), ('D2_paper_share', lambda m: m[f'p{SHARES[0]}']['f1'])):
        best = max(grid.values(), key=lambda g: (round(key(g['selection']), 6), -CONFIGS.index(g['config']), -g['k'],
                                                 -abs(g['alpha'] - a15.PAPER_ALPHA)))
        full = best['DTDS-test']
        test = full if reading.startswith('D1') else dict(full[f'p{SHARES[0]}'], auc=full['auc'], ap=full['ap'])
        at = reweighted(full, PAPER_SHARE)
        paper = dict(at, balanced_accuracy=(at['recall'] + 1 - at['fpr']) / 2, benign_false_alarms=full['fp'],
                     benign=full['fp'] + full['tn'])
        out[reading] = dict(chosen={k: best[k] for k in ('config', 'alpha', 'k', 't0')}, selection=best['selection'],
                            test=test, test_full=full, test_at_paper_share=paper,
                            gate=dict(GATE, passed=abs(test['f1'] - GATE['f1']) <= GATE['tolerance']))
    out['grid'] = grid
    return out


def reproduced(r):
    """Amendment 23's reproduction rule: D1 test F1, balanced accuracy and accuracy at the paper's attack share each
    within 0.03 of the paper."""
    t, p = r['test_full'], r['test_at_paper_share']
    return bool(abs(t['f1'] - PAPER['f1']) <= .03 and abs(p['balanced_accuracy'] - PAPER['balanced_accuracy']) <= .03
                and abs(p['accuracy'] - PAPER['accuracy']) <= .03)


def bypassed(comps, ys):
    """Share of windows scored 0 by the bypass (A_iForest is never 0 on a scored window), benign and attack sequences."""
    out = {}
    for L, c in comps.items():
        f = [x for _, x in c]
        for lab, name in ((False, 'benign'), (True, 'attack')):
            sel = [x for x, y in zip(f, ys) if bool(y) == lab]
            n = sum(len(x) for x in sel)
            out[f'{L}_{name}'] = float(sum(int((x == 0).sum()) for x in sel) / n) if n else 0.0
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
    seqs, _ = load(data, data / 'inner')
    print(json.dumps(dict(loaded=len(seqs), seconds=round(time.time() - t0))), flush=True)
    part = {}
    for sid, (cls, label, names) in sorted(seqs.items()):
        part.setdefault(cls, []).append((sid, label == 'Attach', names))
    train = [(n, None) for _, att, n in part['DTDS-train'] if not att]
    vb = {sid: n for sid, att, n in part['DTDS-validation'] if not att}
    fb_ids, sel_ids = a15.split_benign(vb)
    feedback, sel = [(vb[i], None) for i in fb_ids], [(vb[i], None) for i in sel_ids]
    keep = set(sel_ids)
    selection = [(sid, att, n) for sid, att, n in part['DTDS-validation'] if att or sid in keep]
    names = {'selection': [n for _, _, n in selection], 'DTDS-test': [n for _, _, n in part['DTDS-test']]}
    ys = {'selection': [att for _, att, _ in selection], 'DTDS-test': [att for _, att, _ in part['DTDS-test']]}
    kw = dict(device=a.device, threads=a.threads, **overrides(a.set))
    doc = dict(protocol='baseline-comparison-v1 amendment 23', dataset='DongTing (Zenodo 6627050)', cut=CUT,
               lengths=lengths, rounds=a.rounds, paper=PAPER, paper_share=PAPER_SHARE,
               split=dict(feedback=len(feedback), selection_benign=len(sel), selection_attack=sum(ys['selection']),
                          test=len(ys['DTDS-test']), test_attack=sum(ys['DTDS-test'])),
               arms={}, feedback_log={}, seconds={}, bypassed={})
    for fit_name, cls in (('a15_full', DeSFAM), ('a23_pattern', PatternBypass)):
        dets, finals, logs, secs = fit_arm(cls, lengths, train, sel, feedback, a.rounds, kw)
        t2 = time.time()
        comps = {c: {L: components(d, names[c])[0] for L, d in dets.items()} for c in names}
        sources = {'validation': {L: components(d, [n for n, _ in sel])[0] for L, d in dets.items()},
                   'training': {L: components(d, [n for n, _ in finals[L]])[0] for L, d in dets.items()}}
        secs['score'] = round(time.time() - t2)
        doc['feedback_log'][fit_name] = {str(L): v for L, v in logs.items()}
        doc['seconds'][fit_name] = secs
        doc['bypassed'][fit_name] = {c: bypassed(comps[c], ys[c]) for c in comps}
        arms = {fit_name: lambda c, s, al, rule: a15.shares_of(dets, comps[c], sources[s], al, rule)}
        if fit_name == 'a15_full':
            orders = {c: [stream_order(n, lengths, dets[lengths[0]].s.stride) for n in names[c]] for c in names}
            arms['a23_shared'] = lambda c, s, al, rule: shared_shares(dets[lengths[0]], comps[c], orders[c], sources[s], al, rule)
        for arm, fn in arms.items():
            doc['arms'][arm] = readings(fn, ys)
            r = doc['arms'][arm]['D1_sequence_rule']
            print(json.dumps({arm: dict(chosen=r['chosen'], test={m: r['test_full'][m] for m in ('f1', 'precision', 'recall', 'accuracy', 'auc', 'fp', 'tn')},
                                        at_paper_share=r['test_at_paper_share'], gate=r['gate']['passed'])}, default=float), flush=True)
        del dets, finals, comps, sources
    base = doc['arms']['a15_full']['D1_sequence_rule']
    decision = {}
    for arm in ('a23_shared', 'a23_pattern'):
        r = doc['arms'][arm]['D1_sequence_rule']
        decision[arm] = dict(
            f1_gate=r['gate']['passed'], reproduced=reproduced(r),
            replaces_baseline=bool(r['gate']['passed'] and r['test_at_paper_share']['fpr'] < base['test_at_paper_share']['fpr']
                                   and r['test_at_paper_share']['balanced_accuracy'] > base['test_at_paper_share']['balanced_accuracy']))
    doc['decision'] = decision
    doc['a15_check'] = dict(chosen=base['chosen'], f1=base['test_full']['f1'], fp=base['test_full']['fp'],
                            matches_amendment_15=bool(abs(base['test_full']['f1'] - A15_F1) < 1e-6 and base['test_full']['fp'] == 348))
    (out / 'dongting-a23-summary.json').write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps(dict(decision=decision, a15_check=doc['a15_check']), default=float), flush=True)


if __name__ == '__main__':
    main()
