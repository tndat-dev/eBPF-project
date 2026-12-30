#!/usr/bin/env python3
"""Amendment 42 of baseline-comparison-v1: score saved U-SCAD models again with the nearest template for texts that no template matches.

    uscad_a42.py --scenario S --model S.pkl --shard DIR/S.json --archives DIR --out FILE [--threads 14]

A recording whose every parameter matches a template keeps its saved scores (its input does not change); the others are scored again.
First check: with the option off, the saved scores of one changed recording come out again.
"""
# Chấm lại mô hình U-SCAD đã lưu: tham số không khớp template nào thì lấy template gần nhất, như bài mô tả.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_detectors as cd  # noqa: E402
import compare_with_pulse as cp  # noqa: E402
from sentinel_pulse.lidds import recordings  # noqa: E402
from baselines.events import parse  # noqa: E402
from baselines.pot import SPOT  # noqa: E402
from baselines.uscad.templates import words  # noqa: E402

POINTS = dict(new=(.99, 1e-4), old=(.98, 1e-3))
DET = None


def unmatched(job):
    """(key, share of the recording's events with a parameter that no template matches)."""
    key, name, blob = job
    rec, bad = parse(name, recordings.recording(blob)[1]), {}
    for f in set(rec.fields):
        bad[f] = any(v and t.miner.match(words(v)) is None for t, v in zip(DET.fields, f))
    return key, float(np.mean([bad[f] for f in rec.fields])) if len(rec) else 0.0


def result(d, val, tests, top):
    out = {}
    for k, (level, q) in POINTS.items():
        spot = SPOT(np.concatenate([v[:, 1] for v in val.values() if len(v)]), q, level)
        rs = [dict(cp.uscad_recording((spot, tests[n], r['exploit'])), score=top[n], attack=r['exploit'] is not None) for n, r in d['recordings'].items()]
        m = cp.metrics(rs)
        out[k] = {x: m[x] for x in ('detected', 'attack', 'false_alarms', 'normal', 'f1', 'auc')}
    return out


def top_of(w, exploit):
    x = w[:, 1] if exploit is None else w[w[:, 0] > exploit, 1]
    return float(x.max()) if len(x) else -1e30


def main():
    global DET
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ('scenario', 'model', 'shard', 'archives', 'out'):
        ap.add_argument(f'--{k}', required=True)
    ap.add_argument('--threads', type=int, default=14)
    a = ap.parse_args()
    import cloudpickle
    DET = cloudpickle.loads(Path(a.model).read_bytes())[0]
    DET.s.threads = a.threads
    if any(c == 0 for t in DET.fields for v, (c, _) in t.memo.items() if v):
        print('note: some training texts match no template', flush=True)
    d = json.loads(Path(a.shard).read_text())
    with np.load(cd.scores_path(Path(a.shard))) as z:
        saved = {k: z[k] for k in z.files}
    blobs, i = [], 0
    for split, n, b in cd.scoring.split_recordings(Path(a.archives) / f'{a.scenario}.zip', {'validation', 'test-normal', 'test-normal_and_attack'}):
        if split == 'validation':                                  # saved under their place in reading order
            blobs.append((f'validation/{i:05d}', n, b)); i += 1
        elif f'test/{n}' in saved:
            blobs.append((f'test/{n}', n, b))
    assert len(blobs) == len(saved), (len(blobs), len(saved))
    with mp.get_context('fork').Pool(min(6, a.threads)) as pool:
        share = dict(pool.imap_unordered(unmatched, blobs, chunksize=1))
    changed = [b for b in blobs if share[b[0]] > 0]
    kind = lambda k: 'validation' if k.startswith('validation/') else 'attack' if d['recordings'][k[5:]]['exploit'] is not None else 'normal'
    print(a.scenario, 'recordings with an unmatched parameter', {k: [sum(kind(b[0]) == k for b in changed), sum(kind(b[0]) == k for b in blobs)] for k in ('validation', 'normal', 'attack')}, flush=True)
    new = dict(saved)
    for i, (key, n, blob) in enumerate(sorted(changed, key=lambda b: len(b[2]))):
        rec = parse(n, recordings.recording(blob)[1])
        if not i:
            w = DET.score(rec)[0]
            assert np.allclose(w, saved[key], rtol=1e-3, atol=1e-5), 'the saved scores do not come out again'
            print('saved scores come out again:', n, float(np.abs(w - saved[key]).max()), flush=True)
            for t in DET.fields:
                t.nearest, t.memo = True, {v: h for v, h in t.memo.items() if h[0]}
            DET.fields_memo = {}
        new[key] = DET.score(rec)[0]
        if i % 10 == 9:
            print(i + 1, 'of', len(changed), 'scored again', flush=True)
    res = dict(scenario=a.scenario, recordings=len(blobs), scored_again={k: sum(kind(b[0]) == k for b in changed) for k in ('validation', 'normal', 'attack')})
    for name, src in (('zero_template', saved), ('nearest_template', new)):
        tests = {k[5:]: v for k, v in src.items() if k.startswith('test/')}
        top = {n: top_of(tests[n], r['exploit']) for n, r in d['recordings'].items()}
        res[name] = result(d, {k: v for k, v in sorted(src.items()) if k.startswith('validation/')}, tests, top)
        att, nor = ([top[n] for n, r in d['recordings'].items() if (r['exploit'] is not None) == x] for x in (True, False))
        res[name]['scores'] = dict(attack_min=min(att), attack_median=float(np.median(att)), normal_max=max(nor), normal_median=float(np.median(nor)))
    Path(a.out).write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


if __name__ == '__main__':
    main()
