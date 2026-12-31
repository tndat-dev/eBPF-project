#!/usr/bin/env python3
"""Secondary reading of the LID-DS 2021 baselines: the recording rule calibrated per scenario on benign held-out recordings,
as Pulse's threshold is (amendment 37 of baseline-comparison-v1). No label is used and no model is fitted.

    calibrated_reading.py --a26 DIR/a26/lidds2021 [--a34 DIR/a34/lidds2021] --t3 DIR/v2/lidds2021 --out F.json [--threads 4] [--uscad-arm ARM]

One statistic per recording: DeSFAM the share of flagged windows (window rule unchanged), U-SCAD the largest window score.
Cut-off per scenario from the held-out recordings: 'gumbel' (Pulse's rule: trimmed Gumbel, trim 0.005, alpha' 0.0003) and
'max' (their largest value). A recording is reported when its statistic is above the cut-off; an attack recording counts when
a window that supports the alarm ends after the exploit.
"""
# Cách đọc phụ: chỉnh mức báo của DeSFAM và U-SCAD theo từng kịch bản, chỉ bằng dữ liệu bình thường.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_detectors as cd  # noqa: E402
import compare_with_pulse as cp  # noqa: E402
import desfam_lidds_a26 as a26  # noqa: E402

RULES = ('gumbel', 'max')


def cutoffs(held):
    fit = cd.scoring.trimmed_gumbel(held, cd.lp.TRIM)
    return dict(gumbel=float(cd.scoring.threshold(fit, cd.lp.ALPHA)), max=float(max(held)))


def flags(w, t0):
    return a26.ema_every(np.where(w[:, 1] == 0, np.nan, w[:, 1]), t0)


def share_result(fl, end_t, exploit, k):
    """(alarm, latency) of the share rule at cut-off k; an attack needs a flag after the exploit as well."""
    if not len(fl) or not fl.mean() > k:
        return False, None
    if exploit is None:
        return True, None
    if not (fl & (end_t > exploit)).any():
        return False, None
    return True, cp.usable_latency(fl, end_t, exploit, k)[0]


def desfam(path):
    d = json.loads(path.read_text()); recs = d['recordings']
    cuts, out = {}, {}
    with np.load(cd.scores_path(path)) as z:
        held = [z[k] for k in sorted(z.files) if k.startswith('validation/')]
        starts = {'desfam': d['t0'], 'desfam_floor': max(d['t0'], a26.TMIN)}
        for name, t0 in starts.items():
            cuts[name] = cutoffs([float(flags(w, t0).mean()) if len(w) else 0.0 for w in held])
            out.update({f'{name}_{rule}': {} for rule in RULES})
        for n, x in recs.items():
            w = z[f'test/{n}']
            for name, t0 in starts.items():
                fl = flags(w, t0)
                if name == 'desfam' and int(fl.sum()) != d['r1'][n]['flagged']:
                    raise SystemExit(f'{path.stem} {n}: flags differ from the shard')
                for rule, k in cuts[name].items():
                    alarm, lat = share_result(fl, w[:, 0], x['exploit'], k)
                    out[f'{name}_{rule}'][n] = dict(attack=x['exploit'] is not None, alarm=alarm, latency=lat, score=float(fl.mean()) if len(fl) else 0.0)
    return path.stem, dict(held_out=len(held), cutoffs=cuts), out


def uscad(path):
    d = json.loads(path.read_text())
    out = {f'uscad_{rule}': {n: dict(attack=d['recordings'][n]['exploit'] is not None, alarm=x[1] if d['recordings'][n]['exploit'] is not None else x[3],
                                     latency=x[2], score=cp.score_of(d['recordings'][n])) for n, x in cd.rows_at(d, d['thresholds'][rule]).items()}
           for rule in RULES}
    return path.stem, dict(held_out=len(d['maxima']), cutoffs=dict(uscad={r: d['thresholds'][r] for r in RULES})), out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--a26', required=True); ap.add_argument('--a34'); ap.add_argument('--t3', required=True)
    ap.add_argument('--out', required=True); ap.add_argument('--threads', type=int, default=4)
    ap.add_argument('--uscad-arm', default=cp.ARMS['uscad'])
    a = ap.parse_args()
    cp.ARMS['uscad'] = a.uscad_arm
    find = lambda root, name: sorted((Path(root) / 'development' / cp.ARMS[name]).glob('*.json'), key=lambda p: -cd.scores_path(p).stat().st_size)
    with mp.get_context('fork').Pool(a.threads) as pool:
        done = pool.map(desfam, find(a.a26, 'desfam'), chunksize=1) + (pool.map(uscad, find(a.a34, 'uscad'), chunksize=1) if a.a34 else [])
    arms = {}
    for s, info, out in done:
        for arm, rows in out.items():
            arms.setdefault(arm, {})[s] = (info, rows)
    result = dict(protocol='baseline-comparison-v1 amendment 37', trim=cd.lp.TRIM, alpha=cd.lp.ALPHA, arms={})
    for arm, per in arms.items():
        base, ref, table = {}, {}, {}
        method, rule = arm.rsplit('_', 1)
        for s, (info, rows) in sorted(per.items()):
            y = cp.pulse(Path(a.t3) / 'development/t3' / f'{s}.json')
            if y.keys() != rows.keys():
                raise SystemExit(f'{s}: recordings differ')
            table[s] = dict(cp.metrics(list(rows.values())), cutoff=info['cutoffs'][method][rule], held_out=info['held_out'])
            base.update({(s, n): r for n, r in rows.items()}); ref.update({(s, n): r for n, r in y.items()})
        tests = {}
        for kind, attack in (('detections', True), ('false_alarms', False)):
            keys = [k for k in base if base[k]['attack'] == attack]
            p, b, v = cd.mcnemar({k: ref[k]['alarm'] for k in keys}, {k: base[k]['alarm'] for k in keys})
            tests[kind] = dict(only_pulse=p, only_baseline=b, p=v)
        for kind, v in zip(tests, cd.holm([x['p'] for x in tests.values()])):
            tests[kind]['p_holm'] = v
        result['arms'][arm] = dict(scenarios=len(table), baseline=cp.metrics(list(base.values())), pulse=cp.metrics(list(ref.values())), mcnemar=tests, per_scenario=table)
    Path(a.out).write_text(json.dumps(result, indent=1, default=float))
    for arm, r in result['arms'].items():
        print(arm, r['scenarios'], {k: round(v, 4) if isinstance(v, float) else v for k, v in r['baseline'].items()}, r['mcnemar'])
        print('   ', {s: (x['detected'], x['false_alarms'], round(x['cutoff'], 5)) for s, x in r['per_scenario'].items()})


if __name__ == '__main__':
    main()
