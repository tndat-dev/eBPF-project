#!/usr/bin/env python3
"""Pulse (t3) next to the LID-DS 2021 baselines of amendments 32 (DeSFAM) and 34/35 (U-SCAD), each on the scenarios that baseline finished:
recall, false-alarm rate, precision, F1, accuracy, balanced accuracy, AUC, latency (amendment 28) and McNemar.

    compare_with_pulse.py [--a26 DIR/a26/lidds2021] [--a34 DIR/a34/lidds2021] --t3 DIR/v2/lidds2021 --out F.json [--threads 4]

DeSFAM: share rule (R1); its EMA flags are rebuilt from the saved window scores and must give the shard's own flag counts.
desfam_floor: the same rule with the threshold started at max(T0, 0.5), the floor of the paper (amendment 32).
U-SCAD: SPOT at level 0.98, q 1e-3, the accepted arm; --uscad-arm and --spot-point take another arm and point (amendment 41), each
with its own --out. Per-recording results are cached beside --out, so a later call only reads new shards.
"""
# So Pulse với DeSFAM và U-SCAD trên LID-DS 2021, mỗi baseline trên các kịch bản nó đã chạy xong.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_detectors as cd  # noqa: E402
import desfam_lidds_a26 as a26  # noqa: E402

ARMS = {'desfam': a26.ARM, 'desfam_floor': a26.ARM, 'uscad': 'uscad@fasttext_dim=100,train_windows=21000'}
SPOT_POINT = (0.98, 0.001)


def usable_latency(flags, end_t, exploit, k=a26.K):
    """(seconds from the exploit to the first window end at which a window was flagged after the exploit and the running
    share of flagged windows is at least k, whether the share had reached k before the exploit)."""
    running, after = np.cumsum(flags) / np.arange(1, len(flags) + 1), end_t > exploit
    ok = np.flatnonzero(after & (np.cumsum(flags & after) > 0) & (running >= k))
    before = running[~after]
    return (float(end_t[ok[0]] - exploit) if len(ok) else None), bool(len(before) and before[-1] >= k)


def desfam_recording(w, r1, t0):
    A = np.where(w[:, 1] == 0, np.nan, w[:, 1])                       # saved as 0: bypassed or no score
    fl = a26.ema_every(A, t0)
    if int(fl.sum()) != r1['flagged']:
        raise SystemExit(f"flags rebuilt {int(fl.sum())}, shard {r1['flagged']}")
    out = dict(alarm=r1['detected'] or r1['false_alarm'], score=r1['share'], first_flag=r1['latency'], latency=None, early=False)
    if r1['detected']:
        out['latency'], out['early'] = usable_latency(fl, w[:, 0], r1['exploit'])
    return out


def desfam_floor_recording(w, r1, t0):
    """The recording under the share rule with the threshold started at the floor or above."""
    A = np.where(w[:, 1] == 0, np.nan, w[:, 1])
    fl, exploit = a26.ema_every(A, max(t0, a26.TMIN)), r1['exploit']
    share = float(fl.mean()) if len(fl) else 0.0
    after = w[fl & (w[:, 0] > exploit), 0] if exploit is not None else np.zeros(0)
    hit = share >= a26.K and (exploit is None or len(after) > 0)
    out = dict(alarm=bool(hit), score=share, first_flag=None, latency=None, early=False)
    if hit and exploit is not None:
        out['first_flag'] = float(after.min() - exploit)
        out['latency'], out['early'] = usable_latency(fl, w[:, 0], exploit)
    return out


def uscad_recording(job):
    spot, w, exploit = job
    fl = np.asarray(spot.stream(w[:, 1])[0], bool) if len(w) else np.zeros(0, bool)
    hit = w[fl, 0] if exploit is None else w[fl & (w[:, 0] > exploit), 0]
    return dict(alarm=bool(len(hit)), latency=float(hit.min() - exploit) if exploit is not None and len(hit) else None)


def score_of(r):
    """Recording score of the protocol: largest window score after the exploit, or of the whole normal recording."""
    x = r['before'] if r['exploit'] is None else (r['ladder'][-1][1] if r['ladder'] else -1e30)
    return max(float(x), -1e30)


def desfam_recordings(path):
    """{arm: {recording: result}} of one shard, reading one recording at a time."""
    d, out = json.loads(path.read_text()), {'desfam': {}, 'desfam_floor': {}}
    with np.load(cd.scores_path(path)) as z:
        for n, x in d['recordings'].items():
            w = z[f'test/{n}']
            for name, f in (('desfam', desfam_recording), ('desfam_floor', desfam_floor_recording)):
                out[name][n] = dict(f(w, d['r1'][n], d['t0']), attack=x['exploit'] is not None)
    return out


def uscad_recordings(path, threads, point=SPOT_POINT):
    from baselines.pot import SPOT
    d = json.loads(path.read_text())
    with np.load(cd.scores_path(path)) as z:
        tests = {k[5:]: z[k] for k in z.files if k.startswith('test/')}
        val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/') and len(z[k])] or [np.zeros(0)])
    recs, spot = d['recordings'], SPOT(val, point[1], point[0])
    with mp.get_context('fork').Pool(threads) as pool:
        res = pool.map(uscad_recording, [(spot, tests[n], recs[n]['exploit']) for n in recs], chunksize=1)
    return {n: dict(x, score=score_of(recs[n]), attack=recs[n]['exploit'] is not None) for n, x in zip(recs, res)}


def pulse(path):
    d = json.loads(path.read_text())
    rows = cd.rows_at(d, d['thresholds']['gumbel'])
    return {n: dict(attack=d['recordings'][n]['exploit'] is not None, alarm=x[1] if x[0] == 'test-normal_and_attack' else x[3],
                    latency=x[2], score=score_of(d['recordings'][n])) for n, x in rows.items()}


def metrics(rs):
    att, nor = [r for r in rs if r['attack']], [r for r in rs if not r['attack']]
    P, N, tp, fp = len(att), len(nor), sum(r['alarm'] for r in att), sum(r['alarm'] for r in nor)
    lat = [r['latency'] for r in att if r['alarm'] and r['latency'] is not None]
    out = dict(detected=tp, attack=P, false_alarms=fp, normal=N, recall=tp / P, false_alarm_rate=fp / N,
               precision=tp / (tp + fp) if tp + fp else None, f1=2 * tp / (P + tp + fp), accuracy=(tp + N - fp) / (P + N),
               balanced_accuracy=(tp / P + 1 - fp / N) / 2, auc=cd.auc([r['score'] for r in att], [r['score'] for r in nor]),
               latency_p50=float(np.percentile(lat, 50)) if lat else None, latency_p95=float(np.percentile(lat, 95)) if lat else None,
               within_3s=sum(x <= 3 for x in lat))
    if any('first_flag' in r for r in rs):
        ff = [r['first_flag'] for r in att if r.get('first_flag') is not None]
        out.update(share_reached_before_exploit=sum(r['early'] for r in att),
                   first_flag_p50=float(np.percentile(ff, 50)) if ff else None, first_flag_p95=float(np.percentile(ff, 95)) if ff else None)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--a26'); ap.add_argument('--a34'); ap.add_argument('--t3', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--threads', type=int, default=4); ap.add_argument('--uscad-arm', default=ARMS['uscad'])
    ap.add_argument('--spot-point', type=lambda v: tuple(float(x) for x in v.split(',')), default=SPOT_POINT, help='LEVEL,Q')
    a = ap.parse_args()
    arms = dict(ARMS, uscad=a.uscad_arm)
    out, cache = {}, Path(a.out).with_suffix('.cache')
    cache.mkdir(parents=True, exist_ok=True)
    made, want = cache / 'uscad-made-with.json', [a.uscad_arm, *a.spot_point]
    if made.exists() and json.loads(made.read_text()) != want:
        raise SystemExit(f'{cache} holds another U-SCAD arm or SPOT point: use another --out')
    made.write_text(json.dumps(want))
    shards = {n: sorted((Path(root) / 'development' / arms[n]).glob('*.json')) if root else []
              for n, root in (('desfam', a.a26), ('desfam_floor', a.a26), ('uscad', a.a34))}
    kept = lambda name, path: cache / f'{name}-{path.stem}.json'
    todo = [p for p in shards['desfam'] if not all(kept(n, p).exists() for n in ('desfam', 'desfam_floor'))]
    todo.sort(key=lambda p: -cd.scores_path(p).stat().st_size)
    with mp.get_context('fork').Pool(a.threads) as pool:
        for path, res in zip(todo, pool.imap(desfam_recordings, todo)):
            for name, x in res.items():
                kept(name, path).write_text(json.dumps(x))
    for path in shards['uscad']:
        if not kept('uscad', path).exists():
            kept('uscad', path).write_text(json.dumps(uscad_recordings(path, a.threads, a.spot_point)))
    for name in ARMS:
        base, ref, per = {}, {}, {}
        for path in shards[name]:
            x, y = json.loads(kept(name, path).read_text()), pulse(Path(a.t3) / 'development/t3' / path.name)
            if x.keys() != y.keys():
                raise SystemExit(f'{path.stem}: recordings differ')
            per[path.stem] = {name: metrics(list(x.values())), 'pulse': metrics(list(y.values()))}
            base.update({(path.stem, n): r for n, r in x.items()}); ref.update({(path.stem, n): r for n, r in y.items()})
        if not base:
            continue
        test, ps = {}, []
        for kind, attack in (('detections', True), ('false_alarms', False)):
            keys = [k for k in base if base[k]['attack'] == attack]
            only_ref, only_arm, p = cd.mcnemar({k: ref[k]['alarm'] for k in keys}, {k: base[k]['alarm'] for k in keys})
            test[kind] = dict(only_pulse=only_ref, only_baseline=only_arm, p=p); ps.append(p)
        for kind, p in zip(test, cd.holm(ps)):
            test[kind]['p_holm'] = p
        out[name] = dict(scenarios=sorted(per), baseline=metrics(list(base.values())), pulse=metrics(list(ref.values())),
                         mcnemar=test, per_scenario=per)
    Path(a.out).write_text(json.dumps(out, indent=1, default=float))
    for name, r in out.items():
        print(name, len(r['scenarios']), 'scenarios')
        for who in ('baseline', 'pulse'):
            print(' ', who, {k: round(v, 4) if isinstance(v, float) else v for k, v in r[who].items()})
        print('  mcnemar', r['mcnemar'])


if __name__ == '__main__':
    main()
