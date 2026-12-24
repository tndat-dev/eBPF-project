#!/usr/bin/env python3
"""DeSFAM in the configuration kept as baseline, on DongTing and LID-DS 2021.

    run_desfam.py dongting --data DIR --out DIR [--threads 4] [--parallel 3]
    run_desfam.py lidds    --archive ZIP --scenario S --out DIR [--threads 4] [--parallel 3]
    run_desfam.py pool     --out DIR

One model per window length learns the benign training sequences; half of the benign validation sequences drives the feedback
loop, the other half stops the VAE and sets T0 (seed 1212). A sequence is an attack when at least 2 % of its windows are flagged; on LID-DS an
attack recording counts as detected when, besides, a flagged window ends after the exploit. Every result is written twice:
`start_t0`, the baseline, and `start_floor`, where the threshold starts at max(T0, 0.5). Fitted models stay in <out> and
are used again.
"""
# Chạy DeSFAM đúng cấu hình baseline trên DongTing và LID-DS 2021; luôn ghi kèm kết quả khi ngưỡng xuất phát từ sàn 0,5.
import argparse
from itertools import batched
import json
import multiprocessing as mp
import os
from pathlib import Path

import cloudpickle
import numpy as np

from baselines.desfam import detector as d

STARTS = {'start_t0': False, 'start_floor': True}
PAPER_SHARE = 0.265                                        # attack share read from Figure 15 of the paper


def _fit(length, train, sel, feedback, threads, path):
    part = path.with_suffix('.part')
    part.write_bytes(cloudpickle.dumps(d.fit_with_feedback(length, train, sel, feedback, threads=threads)))
    os.replace(part, path)


def fit(train, validation, directory, threads, parallel):
    """({length: model}, names of the half that sets T0); every length is fitted in its own process."""
    fb, sl = d.split_benign(list(validation))
    directory.mkdir(parents=True, exist_ok=True)
    paths = {n: directory / f'length-{n}.pkl' for n in d.LENGTHS}
    todo = [n for n in d.LENGTHS if not paths[n].exists()]
    ctx = mp.get_context('fork')
    for k in range(0, len(todo), parallel):
        ps = [ctx.Process(target=_fit, args=(n, train, [validation[i] for i in sl], [validation[i] for i in fb], threads, paths[n]))
              for n in todo[k:k + parallel]]
        for p in ps:
            p.start()
        for p in ps:
            p.join()
        if any(p.exitcode for p in ps):
            raise SystemExit('a window length failed; finished ones are kept in ' + str(directory))
    return {n: cloudpickle.loads(paths[n].read_bytes())[0] for n in d.LENGTHS}, sl      # files written by _fit only


_dets = {}                                                  # models by length, inherited by the scoring processes


def _single_thread():
    import torch
    torch.set_num_threads(1)
    for m in _dets.values():
        m.forest.n_jobs = 1


def _score(seqs):
    return d.streams(_dets, seqs)


def streams(dets, seqs, workers, together):
    """detector.streams of `seqs`, in order: `together` sequences per batch, two batches per worker held at a time."""
    _dets.clear(); _dets.update(dets)
    with mp.get_context('fork').Pool(workers, _single_thread) as pool:
        for part in batched(batched(seqs, together), 2 * workers):
            for got in pool.map(_score, part, chunksize=1):
                yield from got


def ratios(tp, attack, fp, benign):
    r, f = tp / attack, fp / benign
    at_share = lambda p: dict(f1=2 * p * r / (p * (1 + r) + (1 - p) * f), accuracy=p * r + (1 - p) * (1 - f))
    return dict(detected=tp, attack=attack, false_alarms=fp, benign=benign, precision=tp / (tp + fp) if tp + fp else None, recall=r,
                false_alarm_rate=f, balanced_accuracy=(r + 1 - f) / 2, **at_share(attack / (attack + benign)), at_paper_share=at_share(PAPER_SHARE))


def dongting(a):
    from data.dongting import load
    parts, out = load(Path(a.data)), Path(a.out)
    val = {i: (n, None) for i, att, n in parts['DTDS-validation'] if not att}
    dets, sl = fit([(n, None) for _, att, n in parts['DTDS-train'] if not att], val, out, a.threads, a.parallel)
    workers = a.threads * a.parallel
    t0 = d.first_threshold(list(streams(dets, [val[i] for i in sl], workers, 20)))
    y = np.asarray([att for _, att, _ in parts['DTDS-test']])
    A = [x[0] for x in streams(dets, [(n, None) for _, _, n in parts['DTDS-test']], workers, 20)]
    res = dict(t0=t0)
    for key, floor in STARTS.items():
        hit = np.asarray([len(x) > 0 and d.judge(x, t0, floor).mean() >= d.K for x in A])
        res[key] = ratios(int(hit[y].sum()), int(y.sum()), int(hit[~y].sum()), int((~y).sum()))
    (out / 'dongting.json').write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


def lidds(a):
    from data import recordings
    out, tests = Path(a.out), recordings.test_recordings(a.scenario)
    seqs = lambda split: {r.name: d.DeSFAM.sequence(r) for r in recordings.read(a.archive, (split,))}
    dets, sl = fit(list(seqs('training').values()), val := seqs('validation'), out / a.scenario, a.threads, a.parallel)
    workers = a.threads * a.parallel
    t0 = d.first_threshold(list(streams(dets, [val[n] for n in sl], workers, 1)))
    recs, order = {}, []

    def test_sequences():
        for r in recordings.read_tests(a.archive, tests):
            names, ts = d.DeSFAM.sequence(r)
            order.append((r.name, ts))
            yield names, ts
    for A, _, ends, _ in streams(dets, test_sequences(), workers, 1):
        name, ts = order.pop(0)
        end_s, ex = ts[ends - 1] / 1e9, tests[name]
        recs[name] = dict(exploit=ex)
        for key, floor in STARTS.items():
            fl = d.judge(A, t0, floor)
            alarm = len(fl) > 0 and fl.mean() >= d.K
            recs[name][key] = bool(alarm and (ex is None or (fl & (end_s > ex)).any()))
    (out / f'{a.scenario}.json').write_text(json.dumps(dict(scenario=a.scenario, t0=t0, recordings=recs)))
    print(a.scenario, count(recs))


def count(recs):
    att, nor = ([r for r in recs.values() if (r['exploit'] is not None) == x] for x in (True, False))
    return {k: dict(detected=sum(r[k] for r in att), attack_recordings=len(att), false_alarms=sum(r[k] for r in nor), normal_recordings=len(nor))
            for k in STARTS}


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.out).glob('*.json'))]
    docs = [x for x in docs if 'recordings' in x]
    print(json.dumps(dict({x['scenario']: count(x['recordings']) for x in docs},
                          total=count({f"{x['scenario']}/{n}": r for x in docs for n, r in x['recordings'].items()})), indent=1))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('dongting', 'lidds', 'pool')); ap.add_argument('--out', required=True)
    ap.add_argument('--data'); ap.add_argument('--archive'); ap.add_argument('--scenario')
    ap.add_argument('--threads', type=int, default=4); ap.add_argument('--parallel', type=int, default=3)
    args = ap.parse_args()
    globals()[args.cmd](args)
