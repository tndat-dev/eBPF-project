#!/usr/bin/env python3
"""Amendment 56 of baseline-comparison-v1: does the configuration of amendment 54 hold on divisions that were never used?

    desfam_dongting_a56.py run --data sequences.npz --out DIR [--parallel 3] [--threads 1]
    desfam_dongting_a56.py judge --out DIR
    desfam_dongting_a56.py test                        synthetic sequences only

Fixed: the network with labels (at most 200 epochs), the forest on the features, half of the test attacks with one syscall replaced,
raw sum with alpha 0.7, T0 from benign validation windows, floor 0.5, Algorithm 2, windows known from the benign training bypassed.
Criterion: divisions 6, 7, 8 and 9 of the windows, each one. Beside: one division by sequences and one that also keeps identical
sequences on one side. The code of the fit is that of amendment 55, whose 'features' is amendment 54 bit for bit.
"""
# DeSFAM trên DongTing: xác nhận cấu hình của amendment 54 trên bốn cách chia chưa dùng và hai cách chia theo chuỗi.
import argparse
import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a47 as a47  # noqa: E402
import desfam_dongting_a48 as a48  # noqa: E402
import desfam_dongting_a51 as a51  # noqa: E402
import desfam_dongting_a54 as a54  # noqa: E402
import desfam_dongting_a55 as a55  # noqa: E402

CRITERION, BESIDE = ('window6', 'window7', 'window8', 'window9'), ('sequence4', 'distinct4')
PAPER = dict(attack_precision=.94, attack_recall=.90, attack_f1=.92, normal_precision=.97, normal_recall=.98, normal_f1=.97, accuracy=.96,
             balanced_accuracy=.94, average_precision=.87, fpr=.021)               # Table 11 and Figure 15


def numbers(r, p=a47.SHARE):
    """Every number of Table 11 and Figure 15 from one recall and one FPR."""
    t, f = r['recall'], r['fpr']
    flagged, passed = p * t + (1 - p) * f, (1 - p) * (1 - f) + p * (1 - t)
    a, n = p * t / max(flagged, 1e-12), (1 - p) * (1 - f) / max(passed, 1e-12)
    return dict(attack_precision=a, attack_recall=t, attack_f1=2 * p * t / (flagged + p), normal_precision=n, normal_recall=1 - f, normal_f1=2 * (1 - p) * (1 - f) / (passed + 1 - p),
                accuracy=p * t + (1 - p) * (1 - f), balanced_accuracy=(t + 1 - f) / 2, average_precision=a * t + (1 - t) * p, fpr=f)


def reading(docs, source='features', attacks='half', rule='algorithm 2'):
    q = {k: d['pairs'][f'{a55.NET}+{source}'] for k, d in docs.items()}
    rows = {k: v[f'{attacks}|R|0.7|training'][rule] for k, v in q.items()}
    mean = lambda ks, of: {m: round(float(np.mean([of(rows[k])[m] for k in ks])), 4) for m in PAPER}
    curve = lambda m: {al: round(float(np.mean([q[k][f'{attacks}|R|{al}|training']['at_paper_fpr'][m] for k in CRITERION])), 3) for al in a51.FIGURE_6}
    return dict(within={k: a47.near(r) for k, r in rows.items()}, all_four_within=all(a47.near(rows[k]) for k in CRITERION), mean_of_criterion=mean(CRITERION, numbers),
                by_division={k: {m: round(v, 4) for m, v in numbers(r).items()} for k, r in rows.items()}, figure_6=dict(f1=curve('f1'), auc=curve('balanced_accuracy')))


def judge(a):
    docs = {d['seed']: d for d in (json.loads(p.read_text()) for p in sorted(Path(a.out).glob('*-fit.json')))}
    assert set(docs) == {*CRITERION, *BESIDE}, sorted(docs)
    fixed = reading(docs)
    f1 = {k: v['attack_f1'] for k, v in fixed['by_division'].items()}
    out = dict(protocol='baseline-comparison-v1 amendment 56', confirmed=fixed['all_four_within'], paper=PAPER, epochs={k: d['epochs'][a55.NET] for k, d in docs.items()}, fixed=fixed,
               near_copies={k: round(fixed['mean_of_criterion']['attack_f1'] - f1[k], 4) for k in BESIDE},
               beside={f'{s} | {t} | {r}': reading(docs, s, t, r) for s in a55.INPUTS for t in a54.ATTACKS for r in ('algorithm 2', 'equation 3') if (s, t, r) != ('features', 'half', 'algorithm 2')})
    (Path(a.out) / 'dongting-a56.json').write_text(json.dumps(out, indent=1))
    show = lambda n, r: print(f'{n:34}', f"{sum(r['within'][k] for k in CRITERION)}/4", '| mean', *(f"{r['mean_of_criterion'][m]:.3f}" for m in ('attack_f1', 'attack_precision', 'attack_recall', 'fpr', 'balanced_accuracy', 'accuracy')),
                              '| F1', *(f"{r['by_division'][k]['attack_f1']:.3f}" for k in (*CRITERION, *BESIDE)), '| figure 6', *r['figure_6']['f1'].values())
    print('CONFIRMED' if out['confirmed'] else 'NOT CONFIRMED')
    show('FIXED', fixed)
    for k, v in fixed['by_division'].items():
        print('  ', k, 'epochs', out['epochs'][k], 'within' if fixed['within'][k] else 'outside', *(f'{m} {x:.3f}' for m, x in v.items()))
    print('   near copies', out['near_copies'])
    for n, r in out['beside'].items():
        if n.endswith('algorithm 2') or n.startswith('features'):
            show(n, r)
    return out


def run(a):
    a54.fit = a55.fit
    a.divisions = ','.join(k.removeprefix('window') for k in (*CRITERION, *BESIDE))
    a54.run(a)
    judge(a)


def test():
    """No DongTing data. Both divisions by sequences run to the end; the verdict needs all four divisions; ten numbers against counts."""
    import tempfile
    n, rng = 20000, np.random.default_rng(0)
    b, t = rng.random(n) < .0209, rng.random(round(n * a47.SHARE / (1 - a47.SHARE))) < .8935
    tp, fp, fn, tn = t.sum(), b.sum(), (~t).sum(), (~b).sum()
    got = numbers(dict(recall=t.mean(), fpr=b.mean()), len(t) / (len(t) + len(b)))
    want = dict(attack_precision=tp / (tp + fp), attack_f1=2 * tp / (2 * tp + fp + fn), normal_precision=tn / (tn + fn), normal_recall=tn / (tn + fp), normal_f1=2 * tn / (2 * tn + fp + fn), accuracy=(tp + tn) / (len(t) + len(b)))
    assert all(abs(got[k] - v) < 1e-9 for k, v in want.items())
    vocab = sorted(['read', 'write', 'openat', 'close', 'mmap', 'futex', 'setuid', 'clone', 'ptrace', 'socket', 'connect', 'brk'])
    M = [rng.integers(0, 7, 6) for _ in range(10)], [rng.integers(4, 12, 6) for _ in range(10)]
    seqs = [np.concatenate([M[i % 2][j] for j in rng.integers(10, size=rng.integers(3, 10))]).astype(np.int16) for i in range(200)]
    attack, length, seq = np.arange(200) % 2 == 1, np.asarray([len(q) for q in seqs]), np.concatenate(seqs)
    U, own = a48.cut_windows(seq, length)
    with tempfile.TemporaryDirectory() as d:
        a48._d.update(all=(U, own, attack, a54.a52.contents(seq, length)), names=vocab, out=d)
        a54.fit = a55.fit
        for how in ('sequence', 'distinct'):
            a54.one(((how, 4), 1))
        doc = json.loads((Path(d) / 'sequence4-fit.json').read_text())
        for name in a55.INPUTS:
            for t in a54.ATTACKS:
                doc['pairs'][f'{a55.NET}+{name}'][f'{t}|R|0.7|training']['algorithm 2'] = a47.at(.90, .021)
        for k in CRITERION:
            (Path(d) / f'{k}-fit.json').write_text(json.dumps(dict(doc, seed=k)))
        assert judge(argparse.Namespace(out=d))['confirmed']
        doc['pairs'][f'{a55.NET}+features']['half|R|0.7|training']['algorithm 2'] = a47.at(.82, .03)
        (Path(d) / 'window8-fit.json').write_text(json.dumps(dict(doc, seed='window8')))
        r = judge(argparse.Namespace(out=d))
        assert not r['confirmed'] and sum(r['fixed']['within'][k] for k in CRITERION) == 3
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'judge', 'test')); ap.add_argument('--data'); ap.add_argument('--out')
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--threads', type=int, default=1)
    a = ap.parse_args()
    test() if a.cmd == 'test' else run(a) if a.cmd == 'run' else judge(a)


if __name__ == '__main__':
    main()
