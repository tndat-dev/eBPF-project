#!/usr/bin/env python3
"""DeSFAM a15_full (lengths 5/10/15 + feedback loop) on LID-DS 2021, at the DongTing D1 point (amendment 17 of
baseline-comparison-v1).

    desfam_lidds_a17.py run  --archives DIR --scenario S --alarms A.json.gz --out DIR [--part development] [--threads 4]
    desfam_lidds_a17.py pool --out DIR [--part development]

run: training recordings learn one model per window length; the validation recordings (normal) are split into a feedback
half F and a selection half S (seed 1212); feedback rounds as amendment 15. Then alpha 0.25 and T0_L = p99.5 of A on the
windows of S; every development test recording is scored. Writes a compare_detectors shard <out>/<part>/desfam-a17/<S>.json
(window score A_L / T0_L of all lengths, own threshold 1, held-out maxima from S: reading R2) holding the R1 share-rule
result of each recording under 'r1'. pool: R1 counts over the shards -> <out>/<part>-a17-r1.json (R2: compare_detectors.py pool).
"""
# DeSFAM bản đạt cổng DongTing (cửa sổ 5/10/15 + vòng phản hồi) trên LID-DS 2021, theo amendment 17.
import argparse
import json
import math
from pathlib import Path
import sys
import time

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(Path(__file__).resolve().parent))
from baselines.desfam.detector import DeSFAM, Settings, window_bounds  # noqa: E402
from desfam_dongting_a15 import PAPER_ALPHA, split_benign  # noqa: E402

ARM = 'desfam-a17'
LENGTHS = (5, 10, 15)
ALPHA = 0.25                     # DongTing D1 point (amendment 15)
K = 0.02


def comps(det, seqs):
    """Per sequence (scaled A_VAE, scaled A_iForest, window starts, window ends), all windows scored in one batch."""
    parts = [det.windows(det.encode(n), t) for n, t in seqs]
    if not parts or not sum(len(p[0]) for p in parts):
        return [(np.zeros(0), np.zeros(0), p[3], p[4]) for p in parts]
    v, f, _ = det.scaled_components(np.concatenate([p[0] for p in parts]), np.concatenate([p[1] for p in parts]),
                                    np.concatenate([p[2] for p in parts]))
    cut = np.cumsum([len(p[0]) for p in parts])[:-1]
    return [(a, b, p[3], p[4]) for a, b, p in zip(np.split(v, cut), np.split(f, cut), parts)]


def t0_of(det, sel, alpha):
    A = np.concatenate([alpha * v + (1 - alpha) * f for v, f, _, _ in comps(det, sel)] or [np.zeros(0)])
    return float(np.percentile(A, det.s.pct)) if len(A) else math.inf


def fit_with_feedback(length, train, sel, feedback, rounds, kw):
    """Amendment 15's loop with times kept: flagged windows of F are appended as benign sequences with their times."""
    added, log = [], []
    for r in range(rounds + 1):
        det = DeSFAM(Settings(mode='syscallad', window=length, **kw)).fit_sequences(train + added, sel)
        if r == rounds:
            break
        t0 = t0_of(det, sel, PAPER_ALPHA)
        new, seqs = [], 0
        for (names, ts), (v, f, _, _) in zip(feedback, comps(det, feedback)):
            fl = det.ema_flags(PAPER_ALPHA * v + (1 - PAPER_ALPHA) * f, t0)
            if fl.any():
                seqs += 1
                b = window_bounds(len(names), det.s.window, det.s.stride)
                new += [(list(names[a:e]), None if ts is None else ts[a:e]) for (a, e), x in zip(b, fl) if x]
        log.append(dict(round=r, t0=t0, flagged_feedback_sequences=seqs, feedback_sequences=len(feedback),
                        appended_windows=len(new), training_windows=det.stats['training_windows']))
        print(json.dumps(dict(length=length, **log[-1])), flush=True)
        if not new:
            break
        added += new
    log.append(dict(final_round=r, appended_windows_total=len(added), stats=det.stats))
    return det, log


def score_sequence(dets, t0s, names, ts, exploit):
    """(rows [end s, A_L / T0_L, start s] of every length sorted by end, R1 result) of one recording."""
    rows, flagged, windows, first = [], 0, 0, math.inf
    for L, det in dets.items():
        (v, f, starts, ends), = comps(det, [(names, ts)])
        if not len(v):
            continue
        A = ALPHA * v + (1 - ALPHA) * f
        fl = det.ema_flags(A, t0s[L])
        end_t, start_t = ts[ends - 1] / 1e9, ts[starts] / 1e9
        rows.append(np.column_stack([end_t, A / t0s[L], start_t]))
        flagged += int(fl.sum()); windows += len(fl)
        after = fl & (end_t > exploit) if exploit is not None else np.zeros(len(fl), bool)
        if after.any():
            first = min(first, float(end_t[after].min()))
    out = np.concatenate(rows) if rows else np.zeros((0, 3))
    out = out[np.argsort(out[:, 0], kind='stable')]
    share = flagged / windows if windows else 0.0
    alarm = share >= K
    r1 = dict(share=share, flagged=flagged, windows=windows, exploit=exploit,
              detected=bool(exploit is not None and alarm and first < math.inf),
              latency=(first - exploit) if exploit is not None and alarm and first < math.inf else None,
              false_alarm=bool(exploit is None and alarm))
    return out, r1


def fit_scenario(train, val, rounds, kw, lengths=LENGTHS):
    """Models per length after feedback, T0_L at ALPHA on S, and the split; val: {name: (names, ts)}."""
    fb, sl = split_benign(list(val))
    feedback, sel = [val[n] for n in fb], [val[n] for n in sl]
    dets, logs = {}, {}
    for L in lengths:
        dets[L], logs[L] = fit_with_feedback(L, train, sel, feedback, rounds, kw)
    t0s = {L: t0_of(d, sel, ALPHA) for L, d in dets.items()}
    return dets, t0s, logs, fb, sl


def run(a):
    import compare_detectors as cd
    import torch
    torch.set_num_threads(a.threads)
    path = cd.shard_path(a.out, a.part, ARM, a.scenario)
    if path.exists():
        print('have', path); return
    alarms = cd.scoring.load(a.alarms)['scenarios'][a.scenario]['alarms']
    wanted = cd.scoring.part_filter(a.scenario, alarms, a.part)
    archive = Path(a.archives) / f'{a.scenario}.zip'
    t0 = time.time()
    train = [DeSFAM.sequence(r) for _, _, r in cd.read(archive, ['training'])]
    val = {n: DeSFAM.sequence(r) for _, n, r in cd.read(archive, ['validation'])}
    print(json.dumps(dict(scenario=a.scenario, training=len(train), validation=len(val), seconds=round(time.time() - t0))), flush=True)
    kw = dict(device='cpu', threads=a.threads)
    dets, t0s, logs, fb, sl = fit_scenario(train, val, a.rounds, kw)
    fit_s = time.time() - t0
    del train
    held = [score_sequence(dets, t0s, *val[n], None)[0] for n in sl]
    maxima = [float(h[:, 1].max()) for h in held if len(h)]
    t1 = time.time()
    tests, r1 = {}, {}
    for _, name, rec in cd.read(archive, ['test-normal', 'test-normal_and_attack'],
                                lambda n, s: n in alarms and wanted(n, alarms[n])):
        tests[name], r1[name] = score_sequence(dets, t0s, *DeSFAM.sequence(rec), alarms[name]['exploit'])
        if len(tests) % 50 == 0:
            print(f'scored {len(tests)} test recordings, {time.time() - t1:.0f} s', flush=True)
    extra = dict(seconds=dict(fit=fit_s, score=time.time() - t1), r1=r1, t0=t0s, alpha=ALPHA, k=K,
                 feedback_log={str(L): v for L, v in logs.items()}, split=dict(feedback=fb, selection=sl),
                 settings={str(L): vars(d.s) for L, d in dets.items()})
    cd.save_scores(path, held, tests)
    doc = cd.finish(path, a.scenario, ARM, a.part, maxima, 1.0, tests, alarms, extra)
    print(json.dumps(dict(scenario=a.scenario, tests=len(tests), thresholds=doc['thresholds'],
                          r1=summarise(r1), fit_s=round(fit_s))), flush=True)


def summarise(r1):
    att = [x for x in r1.values() if x['exploit'] is not None]
    nor = [x for x in r1.values() if x['exploit'] is None]
    lat = [x['latency'] for x in att if x['latency'] is not None]
    return dict(detected=sum(x['detected'] for x in att), attack_recordings=len(att),
                false_alarm_recordings=sum(x['false_alarm'] for x in nor), normal_recordings=len(nor),
                latency_p50=float(np.percentile(lat, 50)) if lat else None,
                latency_p95=float(np.percentile(lat, 95)) if lat else None)


def pool(a):
    docs = [json.loads(p.read_text()) for p in sorted((Path(a.out) / a.part / ARM).glob('*.json'))]
    out = dict(protocol='baseline-comparison-v1 amendment 17', reading='R1_share_rule', alpha=ALPHA, k=K,
               per_scenario={d['scenario']: summarise(d['r1']) for d in docs},
               total=summarise({f"{d['scenario']}/{n}": x for d in docs for n, x in d['r1'].items()}))
    (Path(a.out) / f'{a.part}-a17-r1.json').write_text(json.dumps(out, indent=1))
    print(json.dumps(out))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool'))
    ap.add_argument('--archives'); ap.add_argument('--scenario'); ap.add_argument('--alarms')
    ap.add_argument('--out', required=True); ap.add_argument('--part', default='development')
    ap.add_argument('--threads', type=int, default=4); ap.add_argument('--rounds', type=int, default=3)
    a = ap.parse_args()
    {'run': run, 'pool': pool}[a.cmd](a)


if __name__ == '__main__':
    main()
