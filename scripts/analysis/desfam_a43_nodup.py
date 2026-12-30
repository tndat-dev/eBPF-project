#!/usr/bin/env python3
"""Check beside amendment 43 part B (not registered): is the supervised bound on DongTing high only because of duplicates?

    desfam_a43_nodup.py --data sequences.npz --split 0|1

57-60 % of the attack sequences in the test part are identical to a labelled training sequence. A random forest on the frequency
of every syscall name per window (15, step 3; mean, largest and smallest value per sequence) is trained with attack labels and read
at the fixed cut-off 0.5, on all test sequences and on those without an identical twin in training. A bound, not a DeSFAM result.
"""
# Kiểm thêm: mô hình học có nhãn trên DongTing đạt cao có phải chỉ vì chuỗi trùng giữa tập học và tập test không?
import argparse
import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a31 as a31  # noqa: E402
from baselines.desfam.detector import window_bounds  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--data', required=True); ap.add_argument('--split', type=int, default=0)
    a = ap.parse_args()
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import roc_auc_score
    z = np.load(a.data, allow_pickle=False)
    length, attack, seq, names = z['length'], z['attack'], z['seq'], len(z['vocab'])
    end, cut, ix = np.cumsum(length), a31.cut_for(length), a31.split(attack, a.split)
    ix['attack_train'] = np.random.default_rng(1212).permutation(ix['attack_train'])[:len(ix['train'])]
    get = lambda i: seq[end[i] - length[i]:end[i]][:cut]

    def features(i):
        q = get(i)
        c = np.zeros((len(q) + 1, names), np.float32)
        c[np.arange(1, len(q) + 1), q] = 1
        c, b = c.cumsum(0), np.asarray(window_bounds(len(q), 15, 3))
        w = (c[b[:, 1]] - c[b[:, 0]]) / np.maximum(b[:, 1] - b[:, 0], 1)[:, None]
        return np.r_[w.mean(0), w.max(0), w.min(0)]

    F = {k: np.stack([features(i) for i in ix[k]]) for k in ('train', 'attack_train', 'test', 'attack_test')}
    y = np.r_[np.zeros(len(F['train']), bool), np.ones(len(F['attack_train']), bool)]
    m = RandomForestClassifier(300, min_samples_leaf=2, class_weight='balanced', random_state=0, n_jobs=2).fit(np.r_[F['train'], F['attack_train']], y)
    benign, att = (m.predict_proba(F[k])[:, 1] for k in ('test', 'attack_test'))
    known = {get(i).tobytes() for k in ('train', 'attack_train') for i in ix[k]}
    new_b, new_a = (np.asarray([get(i).tobytes() not in known for i in ix[k]]) for k in ('test', 'attack_test'))
    out = dict(split=a.split, attack_test_identical_to_training=float(1 - new_a.mean()), benign_test_identical_to_training=float(1 - new_b.mean()))
    for name, b, t in (('all', benign, att), ('no_identical_twin', benign[new_b], att[new_a])):
        r, f = float((t >= .5).mean()), float((b >= .5).mean())
        out[name] = dict(benign=len(b), attack=len(t), recall=r, fpr=f, balanced_accuracy=(r + 1 - f) / 2,
                         auc=float(roc_auc_score(np.r_[np.zeros(len(b)), np.ones(len(t))], np.r_[b, t])))
    print(json.dumps(out))


if __name__ == '__main__':
    main()
