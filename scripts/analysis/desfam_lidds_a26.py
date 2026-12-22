#!/usr/bin/env python3
"""DeSFAM with the EMA threshold, the configuration chosen on DongTing, on LID-DS 2021 (amendment 26 of
baseline-comparison-v1).

    desfam_lidds_a26.py run  --archives DIR --scenario S --alarms A.json.gz --out DIR --checkpoints DIR [--parallel 3]
    desfam_lidds_a26.py pool --out DIR

Min-max scaled components (baselines/desfam/minmax.py), windows of 5/10/15 syscalls in stream order under one threshold,
A = 0.25 A_VAE + 0.75 A_iForest, T0 = 99.5th percentile of the scaled A_VAE over the scored windows of S (all lengths),
T updated after every scored window (equation 3) with beta 0.9 and floor 0.5, restarted at each recording. Feedback loop,
split and seeds as amendment 17; each length fitted in its own process (amendment 22). R1: a recording is reported when at
least 2 % of its windows are flagged. R2: window score A under the protocol's thresholds, own threshold max(T0, 0.5).
"""
# DeSFAM có EMA (cấu hình chọn ở amendment 24-25) trên LID-DS 2021, theo amendment 26.
import argparse
import json
import math
import multiprocessing as mp
from pathlib import Path
import sys
import threading
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_lidds_a17 as a17  # noqa: E402
import desfam_lidds_a22 as a22  # noqa: E402
from baselines.desfam.minmax import MinMaxDeSFAM  # noqa: E402

ARM = 'desfam-a26'
ALPHA, K, PCT, BETA, TMIN = 0.25, 0.02, 99.5, 0.9, 0.5
_dets = {}                                              # models by length, inherited by the scoring processes


def components(names, ts):
    """(v, f, end s, start s) of the windows of every length in stream order (window end, then length); v and f are NaN
    where the window is bypassed or the model of that length diverged."""
    cols = []
    for rank, det in enumerate(_dets.values()):
        U, lengths, gaps, starts, ends = det.windows(det.encode(names), ts)
        if len(U):
            v, f, scored = det.scaled_components(U, lengths, gaps)
            bad = ~scored | ~np.isfinite(v) | ~np.isfinite(f)
            v[bad] = f[bad] = np.nan
            cols.append((v, f, starts, ends, np.full(len(v), rank)))
    if not cols:
        return (np.zeros(0),) * 4
    v, f, starts, ends, rank = (np.concatenate(c) for c in zip(*cols))
    o = np.lexsort((rank, ends))
    return v[o], f[o], ts[ends[o] - 1] / 1e9, ts[starts[o]] / 1e9


def ema_every(A, t0):
    """Flags under equation 3: T follows every scored window; NaN windows are neither flagged nor used."""
    out, T = np.zeros(len(A), bool), t0
    for i, a in enumerate(A.tolist()):
        if a == a:
            out[i] = a > T
            T = max(TMIN, BETA * T + (1 - BETA) * a)
    return out


def judge(comp, t0, exploit):
    """(rows [end s, A, start s], R1 result) of one recording."""
    v, f, end_t, start_t = comp
    A = ALPHA * v + (1 - ALPHA) * f
    fl = ema_every(A, t0)
    share = float(fl.mean()) if len(fl) else 0.0
    alarm = share >= K
    after = end_t[fl & (end_t > exploit)] if exploit is not None else np.zeros(0)
    hit = bool(alarm and len(after))
    return np.column_stack([end_t, np.nan_to_num(A, nan=0.0), start_t]), dict(
        share=share, flagged=int(fl.sum()), windows=len(fl), scored=int(np.isfinite(A).sum()), exploit=exploit,
        detected=hit, latency=float(after.min()) - exploit if hit else None, false_alarm=bool(exploit is None and alarm))


def _init(threads):
    import torch
    torch.set_num_threads(threads)


def _task(job):
    return job[0], components(*job[1])


def in_order(pool, jobs, ahead):
    """Results of `jobs` ((name, sequence) pairs) in order, with at most `ahead` recordings read and not yet returned."""
    if pool is None:
        yield from map(_task, jobs); return
    room = threading.Semaphore(ahead)

    def feed():
        for j in jobs:
            room.acquire()
            yield j
    for r in pool.imap(_task, feed()):
        room.release()
        yield r


def run(a):
    import compare_detectors as cd
    path = cd.shard_path(a.out, a.part, ARM, a.scenario)
    if path.exists():
        print('have', path); return
    alarms = cd.scoring.load(a.alarms)['scenarios'][a.scenario]['alarms']
    wanted = cd.scoring.part_filter(a.scenario, alarms, a.part)
    archive, models, began = Path(a.archives) / f'{a.scenario}.zip', Path(a.checkpoints) / a.scenario, time.time()
    a17.DeSFAM = MinMaxDeSFAM
    val = {n: MinMaxDeSFAM.sequence(r) for _, n, r in cd.read(archive, ['validation'])}
    fitted = all((models / f'length-{L}.pkl').exists() for L in a17.LENGTHS)
    train = [] if fitted else [MinMaxDeSFAM.sequence(r) for _, _, r in cd.read(archive, ['training'])]
    print(json.dumps(dict(scenario=a.scenario, training=len(train), validation=len(val), seconds=round(time.time() - began))), flush=True)
    dets, logs, fb, sl = a22.fit_lengths(train, val, a.rounds, dict(device='cpu', threads=a.threads), models, a.parallel)
    fit_s = time.time() - began
    del train
    _dets.clear(); _dets.update(dets)
    diverged = [L for L, d in dets.items() if not (np.isfinite(d.lo).all() and np.isfinite(d.hi).all())]
    pool = mp.get_context('fork').Pool(a.workers, _init, (max(1, a.threads // 2),)) if a.workers > 1 else None
    t1 = time.time()
    held = [c for _, c in in_order(pool, ((n, val[n]) for n in sl), 2 * a.workers)]
    v = np.concatenate([c[0] for c in held])
    v = v[np.isfinite(v)]
    t0 = float(np.percentile(v, PCT)) if len(v) else TMIN              # no scored window in S: the paper's floor
    print(json.dumps(dict(t0=t0, diverged=diverged, fit_s=round(fit_s), scale={str(L): [d.lo.tolist(), d.hi.tolist()] for L, d in dets.items()})), flush=True)
    held_rows, held_r1 = zip(*(judge(c, t0, None) for c in held))
    maxima = [float(h[:, 1].max()) for h in held_rows if len(h)]
    tests, r1 = {}, {}
    jobs = ((name, MinMaxDeSFAM.sequence(rec)) for _, name, rec in cd.read(
        archive, ['test-normal', 'test-normal_and_attack'], lambda n, s: n in alarms and wanted(n, alarms[n])))
    for name, c in in_order(pool, jobs, 2 * a.workers):
        tests[name], r1[name] = judge(c, t0, alarms[name]['exploit'])
        if len(tests) % 50 == 0:
            print(f'scored {len(tests)} test recordings, {time.time() - t1:.0f} s', flush=True)
    if pool:
        pool.close(); pool.join()
    extra = dict(seconds=dict(fit=fit_s, score=time.time() - t1), r1=r1, t0=t0, alpha=ALPHA, k=K, diverged_lengths=diverged,
                 selection_reported=sum(x['false_alarm'] or x['share'] >= K for x in held_r1), selection_recordings=len(sl),
                 feedback_log={str(L): x for L, x in logs.items()}, split=dict(feedback=fb, selection=sl),
                 scale={str(L): dict(lo=d.lo.tolist(), hi=d.hi.tolist()) for L, d in dets.items()},
                 settings={str(L): vars(d.s) for L, d in dets.items()})
    cd.save_scores(path, held_rows, tests)
    doc = cd.finish(path, a.scenario, ARM, a.part, maxima, max(t0, TMIN), tests, alarms, extra)
    print(json.dumps(dict(scenario=a.scenario, tests=len(tests), thresholds=doc['thresholds'], r1=summarise(r1),
                          score_s=round(time.time() - t1))), flush=True)


def summarise(r1):
    """Recording counts of the share rule with the usual ratios, and the AUC of the share itself."""
    from compare_detectors import auc
    s = a17.summarise(r1)
    tp, fp, P, N = s['detected'], s['false_alarm_recordings'], s['attack_recordings'], s['normal_recordings']
    shares = [[x['share'] for x in r1.values() if (x['exploit'] is not None) == att] for att in (True, False)]
    return dict(s, recall=tp / P if P else None, false_alarm_rate=fp / N if N else None, precision=tp / (tp + fp) if tp + fp else None,
                f1=2 * tp / (P + tp + fp) if P + fp else None, accuracy=(tp + N - fp) / (P + N) if P + N else None,
                balanced_accuracy=(tp / P + 1 - fp / N) / 2 if P and N else None, auc_share=auc(*shares) if P and N else None)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted((Path(a.out) / a.part / ARM).glob('*.json'))]
    total = lambda ds: summarise({f"{d['scenario']}/{n}": x for d in ds for n, x in d['r1'].items()})
    ok = [d for d in docs if not d['diverged_lengths']]
    out = dict(protocol='baseline-comparison-v1 amendment 26', reading='R1_share_rule', alpha=ALPHA, k=K, scenarios=len(docs),
               per_scenario={d['scenario']: dict(summarise(d['r1']), t0=d['t0'], diverged_lengths=d['diverged_lengths'],
                                                 seconds=d['seconds']) for d in docs},
               total=total(docs), diverged=[d['scenario'] for d in docs if d['diverged_lengths']],
               total_without_diverged=total(ok) if ok else None)
    (Path(a.out) / f'{a.part}-a26-r1.json').write_text(json.dumps(out, indent=1))
    print(json.dumps(dict(total=out['total'], diverged=out['diverged'])))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool'))
    for k in ('archives', 'scenario', 'alarms', 'checkpoints'):
        ap.add_argument(f'--{k}')
    ap.add_argument('--out', required=True); ap.add_argument('--part', default='development')
    ap.add_argument('--threads', type=int, default=4); ap.add_argument('--rounds', type=int, default=3)
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--workers', type=int, default=6)
    a = ap.parse_args()
    {'run': run, 'pool': pool}[a.cmd](a)


if __name__ == '__main__':
    main()
