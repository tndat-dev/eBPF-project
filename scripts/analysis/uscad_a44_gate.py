#!/usr/bin/env python3
"""Amendment 44 of baseline-comparison-v1: the reproduction gate of U-SCAD on CB-DS, read from saved scores.

    uscad_a44_gate.py --out FILE [--parallel 14] NAME=PATH/CB-DS.json [NAME=PATH/CB-DS.json ...]

Threshold (amendment 46): dynamic, as the paper words it ("dynamically select the threshold", Siffer et al. 2017): SPOT with
the library defaults (level 0.98, q 1e-4), started on the benign validation windows, moving along every test recording and
started again for the next. No label takes part in it. Three units, F1 as the mean of the nine attack scenarios, each with every normal recording:
recording (primary: CB-DS labels recordings, not moments), window with every attack recording as one segment (what the public
code of TranAD and DGHL computes), window counted one by one (the gate of amendments 5 and 6, reported again).
"""
# Đọc cổng tái lập U-SCAD trên CB-DS từ điểm đã lưu: ngưỡng động SPOT mặc định, không dùng nhãn, ba đơn vị chấm.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
from baselines.pot import SPOT  # noqa: E402
from fidelity_check import ceiling, f1_of, groups_of, mean_scores  # noqa: E402

PAPER, WITHIN, LEVEL, Q = .991, .03, .98, 1e-4


def by_recording(groups, flags_of):
    hit = {g: [bool((flags_of(s)[seg] if g != 'normal' else flags_of(s)).any()) for s, seg in v] for g, v in groups.items()}
    fp, rows = sum(hit['normal']), {}
    for g, h in hit.items():
        if g != 'normal':
            tp = sum(h)
            rows[g] = dict(detected=tp, attack=len(h), precision=tp / max(tp + fp, 1), recall=tp / len(h), f1=f1_of(tp, fp, len(h) - tp))
    return dict(detected=sum(r['detected'] for r in rows.values()), attack=sum(r['attack'] for r in rows.values()), false_alarms=fp, normal=len(hit['normal']),
                **{k: float(np.mean([r[k] for r in rows.values()])) for k in ('precision', 'recall', 'f1')}, scenarios=rows)


def best_by_recording(top):
    """Best mean F1 per recording over one cut-off for all scenarios, chosen with labels (controls only)."""
    normal, f1 = np.sort(top['normal']), []
    cand = np.unique(np.concatenate([np.asarray(v, float) for v in top.values()])) - 1e-12
    fp = len(normal) - np.searchsorted(normal, cand, 'right')
    for g, v in top.items():
        if g != 'normal':
            tp = len(v) - np.searchsorted(np.sort(v), cand, 'right')
            f1.append(2 * tp / (tp + fp + len(v)))
    return float(np.mean(f1, 0).max())


def read(shard, parallel):
    doc, (val, groups) = json.loads(Path(shard).read_text()), groups_of(shard)
    spot, recs = SPOT(val, Q, LEVEL), sorted((s for v in groups.values() for s, _ in v), key=len, reverse=True)
    with mp.get_context('fork').Pool(parallel) as pool:                              # every new peak costs a refit
        memo = {id(s): f for s, (f, _) in zip(recs, pool.imap(spot.stream, recs))}
    flags_of = lambda s: memo[id(s)]
    top = lambda g: [float((s if g == 'normal' else s[seg]).max()) if len(s) else 0. for s, seg in groups[g]]
    normal, attack = top('normal'), [x for g in groups if g != 'normal' for x in top(g)]
    length = {g: [len(s) for s, _ in v] for g, v in groups.items()}
    rng = np.random.default_rng(1212)
    noise = {k: [(rng.random(len(s)), seg) for s, seg in v] for k, v in groups.items()}
    r = by_recording(groups, flags_of)
    return dict(settings={k: doc['settings'][k] for k in ('fasttext_dim', 'seed', 'epochs', 'unit_vectors', 'per_field') if k in doc['settings']}, epochs_run=len(doc.get('history') or []),
                validation_windows=len(val), first_threshold=float(spot.initial()), recording=r, segment=mean_scores(groups, flags_of, True), window=mean_scores(groups, flags_of, False),
                passes=abs(r['f1'] - PAPER) <= WITHIN or r['f1'] > PAPER, highest_normal=max(normal), lowest_attack=min(attack),
                auc=float(np.mean([(np.asarray(attack) > n).mean() + .5 * (np.asarray(attack) == n).mean() for n in normal])),
                control_random_scores_label_chosen=dict(recording=best_by_recording({g: [float(s.max()) if len(s) else 0. for s, _ in v] for g, v in noise.items()}),
                                                        segment=ceiling(noise, True)['f1'], window=ceiling(noise, False)['f1']),
                control_number_of_windows_label_chosen=best_by_recording(length))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', required=True); ap.add_argument('--parallel', type=int, default=14); ap.add_argument('shards', nargs='+')
    a = ap.parse_args()
    out = dict(protocol='baseline-comparison-v1 amendments 44 and 46', paper_f1=PAPER, within=WITHIN, rule=f'dynamic threshold: SPOT level {LEVEL}, q {Q}, started on validation, restarted for every recording, no labels',
               runs={n: read(p, a.parallel) for n, p in (s.split('=', 1) for s in a.shards)})
    Path(a.out).write_text(json.dumps(out, indent=1))
    for n, r in out['runs'].items():
        x = r['recording']
        print(f"{n}: recording {x['detected']}/{x['attack']}, false alarms {x['false_alarms']}/{x['normal']}, P {x['precision']:.3f} R {x['recall']:.3f} F1 {x['f1']:.4f} {'passes' if r['passes'] else 'fails'}; "
              f"segment F1 {r['segment']['f1']:.4f}; window F1 {r['window']['f1']:.4f}; AUC {r['auc']:.4f}; first threshold {r['first_threshold']:.4f}, normal up to {r['highest_normal']:.4f}, attack from {r['lowest_attack']:.4f}")


if __name__ == '__main__':
    main()
