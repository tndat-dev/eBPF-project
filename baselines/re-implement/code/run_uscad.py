#!/usr/bin/env python3
"""U-SCAD in the accepted baseline configuration, on CB-DS and LID-DS 2021.

    run_uscad.py run      --archive CB-DS.zip --scenario CB-DS --out DIR [--device cuda] [--threads 8]
    run_uscad.py evaluate --out DIR [--threads 8]
    run_uscad.py choose   --out DIR [--threads 8]

run: learn the training recordings, score the validation and test recordings, write <out>/<scenario>.json and
<scenario>.scores.npz (rows [window end s, score, first event s]). The fitted model stays in <out>/<scenario>.model.pkl and
is used again by a later run. LID-DS scenarios learn from at most 21,000 windows.
evaluate: SPOT (level 0.98, q 1e-3) calibrated on the validation windows, restarted for every test recording. An attack
recording is detected by an alarm after the exploit, a normal recording with any alarm is a false alarm.
choose: how level and q were chosen, 4-fold cross-validation on the labels of the CB-DS test recordings. The paper gives
neither value nor this procedure.
"""
# Chạy U-SCAD đúng cấu hình baseline: học, chấm từng bản ghi bằng SPOT; `choose` là bước chọn level và q bằng nhãn.
import argparse
import json
import multiprocessing as mp
import os
from pathlib import Path
import re
import time

import cloudpickle
import numpy as np

from baselines.pot import SPOT
from baselines.uscad.detector import USCAD, Settings
from data import recordings

LIDDS_WINDOWS = 21000
LEVELS, QS, FOLDS, SEED = (0.98, 0.99), (1e-1, 3e-2, 1e-2, 3e-3, 1e-3, 3e-4, 1e-4), 4, 1212


def save_model(det, path):
    """The network is written from the CPU, so that a model learned on a GPU opens on any machine."""
    part = path.with_suffix('.part')
    det.net.to('cpu')
    part.write_bytes(cloudpickle.dumps(det))
    os.replace(part, path)
    det.net.to(det.s.device)


def load_model(path, device='cpu', threads=8):
    """A fitted USCAD, ready to score. Open only files written by save_model: unpickling runs code."""
    det = cloudpickle.loads(Path(path).read_bytes())
    det.s.device, det.s.threads = device, threads
    det.net.to(device)
    return det


def run(a):
    out = Path(a.out) / f'{a.scenario}.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    tests, size = recordings.test_recordings(a.scenario), {}
    if a.scenario != 'CB-DS':
        size = dict(train_all=False, train_windows=LIDDS_WINDOWS)
    began = time.time()
    model = out.with_suffix('.model.pkl')
    if model.exists():
        det = load_model(model, a.device, a.threads)
    else:
        det = USCAD(Settings(device=a.device, threads=a.threads, **size))
        det.fit(lambda: recordings.read(a.archive, ('training',), lambda n: not recordings.for_stopping(n)),
                recordings.read(a.archive, ('training',), recordings.for_stopping))
        save_model(det, model)
    print(dict(fit_s=round(time.time() - began), epochs=len(det.history), **det.stats), flush=True)
    rows = {f'validation/{i:05d}': det.score(r)[0] for i, r in enumerate(recordings.read(a.archive, ('validation',)))}
    rows.update({f'test/{r.name}': det.score(r)[0] for r in recordings.read_tests(a.archive, tests)})
    np.savez_compressed(out.with_suffix('.scores.npz'), **rows)
    out.write_text(json.dumps(dict(scenario=a.scenario, settings=vars(det.s), stats=det.stats, history=det.history,
                                   seconds=time.time() - began, recordings={n[5:]: dict(exploit=tests[n[5:]]) for n in rows if n.startswith('test/')})))


def load(path):
    """(validation scores, {test recording: (window scores, index of the first window after the exploit, is attack)})."""
    exploit = {n: r['exploit'] for n, r in json.loads(path.read_text())['recordings'].items()}
    with np.load(path.with_suffix('.scores.npz')) as z:
        val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/')])
        tests = {}
        for n, ex in sorted(exploit.items()):
            w = z[f'test/{n}']
            tests[n] = (w[:, 1], 0 if ex is None else int(np.searchsorted(w[:, 0], ex, 'right')), ex is not None)
    return val, tests


def _alarm(job):
    return job[0].first_alarm(*job[1:]) is not None


def alarms(points, tests, threads, anywhere=False):
    """One {recording: alarm} per calibrated SPOT of `points`."""
    order = sorted(tests, key=lambda n: -len(tests[n][0]))
    jobs = [(s, tests[n][0], 0 if anywhere else tests[n][1]) for s in points for n in order]
    with mp.Pool(threads) as pool:
        hit = pool.map(_alarm, jobs, chunksize=1)
    return [dict(zip(order, hit[i * len(order):])) for i in range(len(points))]


def scenario_mean_f1(hit, names):
    """Mean F1 over the attack scenarios of CB-DS; each scenario is charged with every normal recording's false alarm."""
    groups = {}
    for n in names:
        groups.setdefault(re.sub(r'_\d+$', '', n), []).append(hit[n])
    fp = sum(groups.pop('normal', []))
    return float(np.mean([2 * sum(g) / (sum(g) + fp + len(g)) for g in groups.values()]))


def folds(names):
    """Fold of every recording: each scenario shuffled on its own and dealt round-robin."""
    groups, fold = {}, {}
    for n in sorted(names):
        groups.setdefault(re.sub(r'_\d+$', '', n), []).append(n)
    for ns in groups.values():
        for i, j in enumerate(np.random.default_rng(SEED).permutation(len(ns))):
            fold[ns[j]] = i % FOLDS
    return fold


def auc(pos, neg):
    from scipy.stats import rankdata
    r = rankdata(np.concatenate([pos, neg]))
    return float((r[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def evaluate(a):
    s, out, total = Settings(), {}, np.zeros(4, int)
    for path in sorted(p for p in Path(a.out).glob('*.json') if p.with_suffix('.scores.npz').exists()):
        val, tests = load(path)
        spot = SPOT(val, s.q, s.level)
        hit, = alarms([spot], tests, a.threads)
        top = {n: float(x[i:].max()) if len(x) > i else -1e30 for n, (x, i, _) in tests.items()}
        att, nor = [n for n in tests if tests[n][2]], [n for n in tests if not tests[n][2]]
        counts = [sum(hit[n] for n in att), len(att), sum(hit[n] for n in nor), len(nor)]
        out[path.stem] = dict(zip(('detected', 'attack_recordings', 'false_alarms', 'normal_recordings'), counts),
                              auc=auc([top[n] for n in att], [top[n] for n in nor]), initial_threshold=spot.initial())
        if path.stem == 'CB-DS':
            out[path.stem]['f1_scenario_mean'] = scenario_mean_f1(hit, tests)
        else:
            total += counts
    if total.any():
        out['LID-DS total'] = dict(zip(('detected', 'attack_recordings', 'false_alarms', 'normal_recordings'), total.tolist()))
    print(json.dumps(out, indent=1))


def choose(a):
    val, tests = load(Path(a.out) / 'CB-DS.json')
    grid = [(lv, q) for lv in LEVELS for q in QS]
    hit = dict(zip(grid, alarms([SPOT(val, q, lv) for lv, q in grid], tests, a.threads, anywhere=True)))
    fold = folds(tests)

    def best(names):                                                       # ties: larger level, then smaller q
        return max(grid, key=lambda p: (round(scenario_mean_f1(hit[p], names), 6), p[0], -p[1]))
    held = []
    for f in range(FOLDS):
        p = best([n for n in tests if fold[n] != f])
        held.append(dict(fold=f, level=p[0], q=p[1], f1_held_out=scenario_mean_f1(hit[p], [n for n in tests if fold[n] == f])))
    print(json.dumps(dict(chosen=dict(zip(('level', 'q'), best(tests))), folds=held, f1_held_out_mean=float(np.mean([h['f1_held_out'] for h in held])),
                          grid={f'level {lv}, q {q}': scenario_mean_f1(hit[lv, q], tests) for lv, q in grid}), indent=1))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'evaluate', 'choose')); ap.add_argument('--out', required=True)
    ap.add_argument('--archive'); ap.add_argument('--scenario'); ap.add_argument('--device', default='cpu')
    ap.add_argument('--threads', type=int, default=8)
    args = ap.parse_args()
    globals()[args.cmd](args)
