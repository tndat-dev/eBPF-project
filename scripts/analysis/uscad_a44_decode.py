#!/usr/bin/env python3
"""Amendment 44 of baseline-comparison-v1, part A: U-SCAD scored with the decoder fed its own outputs, as section 3.4.3 words it.

    uscad_a44_decode.py --model CB-DS.pkl --shard CB-DS.json --archive CB-DS.zip --out FILE [--attack 10] [--normal 90]
                        [--validation 0] [--check 12] [--parallel 7] [--threads 2] [--shard-out DIR/CB-DS.json]

"The Decoder combines the compressed vector with the previously generated target sequence. This process iterates": the accepted and
the corrected version score with the true previous events instead. One saved model, no training. A fixed random sample of the test
recordings and every validation recording are scored with the decoder's own outputs; the other way's scores are the saved ones, and
--check recordings are scored that way again first, to show that model and saved scores belong together. With --attack 99
--normal 1410 this is all of CB-DS; --shard-out then keeps the score of every window, in the layout uscad_a44_gate.py reads.
The summary counts alarms with the dynamic threshold of amendment 46 (SPOT, level 0.98, q 1e-4, no labels).
"""
# Chẩn đoán: chấm U-SCAD với decoder dùng chính đầu ra của nó, đúng chữ của bài, trên một mẫu bản ghi CB-DS.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import re
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_detectors as cd  # noqa: E402
from sentinel_pulse.lidds import recordings  # noqa: E402
from baselines.events import parse  # noqa: E402
from baselines.pot import SPOT  # noqa: E402
from uscad_cbds_a33 import first_alarm  # noqa: E402

_d = {}


def score(job):
    key, way, threads = job
    import torch
    torch.set_num_threads(threads)
    det, (n, blob) = _d['det'], _d['blobs'][key]
    det.s.threads, det.s.decode, began = threads, way, time.time()
    return key, way, det.score(parse(n, recordings.recording(blob)[1]))[0], time.time() - began


def save_shard(path, doc, scores, decode):
    """The scores of one way of decoding as a shard for uscad_a44_gate.py: same recordings and settings, other scores."""
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    names = {k[5:] for k in scores if k.startswith('test/')}
    np.savez_compressed(cd.scores_path(path), **{k: np.asarray(v, np.float64) for k, v in scores.items()})
    path.write_text(json.dumps(dict(schema='uscad-a44-decode-shard', scenario=doc['scenario'], arm=doc['arm'], part=doc['part'], settings={**doc['settings'], 'decode': decode},
                                    history=doc.get('history'), recordings={n: dict(split=r['split'], exploit=r['exploit']) for n, r in doc['recordings'].items() if n in names})))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ('model', 'shard', 'archive', 'out'):
        ap.add_argument(f'--{k}', required=True)
    ap.add_argument('--attack', type=int, default=10); ap.add_argument('--normal', type=int, default=90)
    ap.add_argument('--validation', type=int, default=0, help='0: all'); ap.add_argument('--check', type=int, default=12)
    ap.add_argument('--parallel', type=int, default=7); ap.add_argument('--threads', type=int, default=2); ap.add_argument('--shard-out')
    a = ap.parse_args()
    began, d = time.time(), json.loads(Path(a.shard).read_text())
    with np.load(cd.scores_path(Path(a.shard)), allow_pickle=False) as z:
        saved = {k: z[k] for k in z.files}
    rng, groups, keep = np.random.default_rng(1212), {}, set()
    for n in sorted(d['recordings']):
        groups.setdefault('normal' if d['recordings'][n]['exploit'] is None else re.sub(r'_\d+$', '', n), []).append(n)
    for g, names in sorted(groups.items()):
        keep |= {names[i] for i in rng.permutation(len(names))[:a.normal if g == 'normal' else a.attack]}
    blobs, i = {}, 0
    for split, n, b in cd.scoring.split_recordings(Path(a.archive), {'validation', 'test-normal', 'test-normal_and_attack'}):
        if split == 'validation':
            if not a.validation or i < a.validation:
                blobs[f'validation/{i:05d}'] = n, b
            i += 1
        elif n in keep:
            blobs[f'test/{n}'] = n, b
    assert len(blobs) == len(keep) + (a.validation or i)
    import cloudpickle
    _d.update(det=cloudpickle.loads(Path(a.model).read_bytes())[0], blobs=blobs)         # our own checkpoint
    print('ready', round(time.time() - began), 's;', len(blobs), 'recordings,', sum(len(saved[k]) for k in blobs), 'windows', flush=True)
    order = sorted(blobs, key=lambda k: -len(saved[k]))
    again = [order[j] for j in np.linspace(len(order) // 2, len(order) - 1, min(a.check, len(order) // 2)).astype(int)]    # the shorter half
    out, seconds = {}, dict(teacher=0., free=0.)
    with mp.get_context('fork').Pool(a.parallel) as pool:
        for j, (key, way, s, t) in enumerate(pool.imap_unordered(score, [(k, 'teacher', a.threads) for k in again] + [(k, 'free', a.threads) for k in order])):
            seconds[way] += t
            if way == 'free':
                out[key] = s
            else:
                assert np.allclose(s, saved[key], rtol=1e-3, atol=1e-5), f'{key}: the saved scores do not come out again'
            if j % 25 == 24:
                print(j + 1, 'of', len(order) + len(again), round(time.time() - began), 's', flush=True)
    if a.shard_out:
        save_shard(a.shard_out, d, out, 'free')
    res = dict(protocol='baseline-comparison-v1 amendment 44', recordings={g: sum(n in keep for n in v) for g, v in groups.items()}, scored_again_true_events=len(again),
               windows=int(sum(len(v) for v in out.values())), cpu_worker_seconds=seconds)
    for way, w in dict(teacher={k: saved[k] for k in order}, free=out).items():
        spot = SPOT(np.concatenate([np.asarray(w[k])[:, 1] for k in sorted(w) if k.startswith('validation/')]), 1e-4, .98)
        tests = sorted((k for k in w if k.startswith('test/')), key=lambda k: -len(w[k]))
        with mp.get_context('fork').Pool(a.parallel) as pool:
            alarm = {k[5:]: x[1] for k, x in zip(tests, pool.imap(first_alarm, [(spot, np.asarray(w[k])[:, 1] if len(w[k]) else np.zeros(0), 0) for k in tests]))}
        top = {k[5:]: float(v[:, 1].max()) if len(v) else 0. for k, v in w.items() if k.startswith('test/')}
        att, nor = (np.asarray([s for n, s in top.items() if (d['recordings'][n]['exploit'] is not None) == x]) for x in (True, False))
        hit = {x: sum(alarm[n] for n in top if (d['recordings'][n]['exploit'] is not None) == x) for x in (True, False)}
        res[way] = dict(first_threshold=float(spot.initial()), detected=hit[True], attack=len(att), false_alarms=hit[False], normal=len(nor),
                        auc=float(np.mean([(att > x).mean() + .5 * (att == x).mean() for x in nor])),
                        attack_scores=dict(min=float(att.min()), median=float(np.median(att))), normal_scores=dict(median=float(np.median(nor)), max=float(nor.max())))
    res['seconds'] = round(time.time() - began)
    Path(a.out).write_text(json.dumps(res, indent=1))
    print('done', res['seconds'], 's', flush=True)


if __name__ == '__main__':
    main()
