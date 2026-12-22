#!/usr/bin/env python3
"""Amendment 17's DeSFAM run on LID-DS 2021 with less memory (amendment 22): same feedback loop, scoring and shard format
(all taken from desfam_lidds_a17.py), LeanDeSFAM for storage, each window length in its own process and checkpointed.

    desfam_lidds_a22.py run --archives DIR --scenario S --alarms A.json.gz --out DIR --checkpoints DIR [--parallel 3]
    desfam_lidds_a22.py same A.json B.json      exit 0 when two shards and their window scores are identical
"""
# Chạy lại DeSFAM (amendment 17) với ít RAM hơn: mỗi độ dài cửa sổ một tiến trình, có lưu mô hình để chạy tiếp.
import argparse
import gc
import json
import multiprocessing as mp
import multiprocessing.connection
import os
from pathlib import Path
import resource
import sys
import time

import cloudpickle
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_lidds_a17 as a17  # noqa: E402
from baselines.desfam.lean import LeanDeSFAM  # noqa: E402


def same(a, b):
    """Differences between two shards (timings aside) and their saved window scores."""
    x, y = (json.loads(Path(p).read_text()) for p in (a, b))
    bad = [k for k in sorted(x.keys() | y.keys()) if k != 'seconds' and json.dumps(x.get(k), sort_keys=True) != json.dumps(y.get(k), sort_keys=True)]
    with np.load(Path(a).with_suffix('.scores.npz')) as u, np.load(Path(b).with_suffix('.scores.npz')) as v:
        if set(u.files) != set(v.files):
            bad.append('score names')
        bad += [f'scores {k}' for k in sorted(set(u.files) & set(v.files)) if not np.array_equal(u[k], v[k], equal_nan=True)]
        n = len(u.files)
    return bad, n


def fit_one(L, train, sel, feedback, rounds, kw, path):
    t = time.time()
    det, log = a17.fit_with_feedback(L, train, sel, feedback, rounds, kw)
    part = path.with_suffix('.part')
    part.write_bytes(cloudpickle.dumps((det, log)))
    os.replace(part, path)
    print(json.dumps(dict(length=L, fitted=True, seconds=round(time.time() - t),
                          max_rss_gb=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1048576, 1))), flush=True)


def fit_lengths(train, val, rounds, kw, directory, parallel, lengths=a17.LENGTHS):
    """Model and feedback log of every length, and the split; the caller's process runs no model."""
    fb, sl = a17.split_benign(list(val))
    feedback, sel = [val[n] for n in fb], [val[n] for n in sl]
    directory.mkdir(parents=True, exist_ok=True)
    paths = {L: directory / f'length-{L}.pkl' for L in lengths}
    todo = [L for L in lengths if not paths[L].exists()]
    gc.collect(); gc.freeze()                       # children share the recordings read by the parent
    ctx, running = mp.get_context('fork'), {}
    while todo or running:
        while todo and len(running) < parallel:
            L = todo.pop(0)
            running[L] = ctx.Process(target=fit_one, args=(L, train, sel, feedback, rounds, kw, paths[L]))
            running[L].start()
        mp.connection.wait([p.sentinel for p in running.values()])
        for L in [L for L, p in running.items() if p.exitcode is not None]:
            if running.pop(L).exitcode:
                for p in running.values():          # let the other lengths finish and leave their checkpoints
                    p.join()
                raise SystemExit(f'length {L} failed; finished lengths are kept in {directory}')
    loaded = {L: cloudpickle.loads(paths[L].read_bytes()) for L in lengths}      # files written by fit_one only
    dets, logs = {L: x[0] for L, x in loaded.items()}, {L: x[1] for L, x in loaded.items()}
    return dets, logs, fb, sl


def fit_scenario(train, val, rounds, kw, directory, parallel, lengths=a17.LENGTHS):
    dets, logs, fb, sl = fit_lengths(train, val, rounds, kw, directory, parallel, lengths)
    sel = [val[n] for n in sl]
    return dets, {L: a17.t0_of(d, sel, a17.ALPHA) for L, d in dets.items()}, logs, fb, sl


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('run')
    for k in ('archives', 'scenario', 'alarms', 'out', 'checkpoints'):
        r.add_argument(f'--{k}', required=True)
    r.add_argument('--part', default='development'); r.add_argument('--threads', type=int, default=4)
    r.add_argument('--rounds', type=int, default=3); r.add_argument('--parallel', type=int, default=3)
    c = sub.add_parser('same'); c.add_argument('a'); c.add_argument('b')
    a = ap.parse_args()
    if a.cmd == 'same':
        bad, n = same(a.a, a.b)
        print(json.dumps(dict(identical=not bad, score_arrays=n, differences=bad[:20])))
        raise SystemExit(bool(bad))
    a17.DeSFAM = LeanDeSFAM
    a17.fit_scenario = lambda train, val, rounds, kw: fit_scenario(train, val, rounds, kw, Path(a.checkpoints) / a.scenario, a.parallel)
    a17.run(a)


if __name__ == '__main__':
    main()
