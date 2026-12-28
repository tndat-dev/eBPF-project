#!/usr/bin/env python3
"""Amendment 40 of baseline-comparison-v1: U-SCAD with the fastText vectors of the paper (word vectors divided by their norm, one
template and one variable vector per structural field) next to the accepted run, at the same threshold (SPOT 0.98, q 1e-3).

    uscad_a40.py --new DIR --old-lidds DIR --old-cbds DIR --out FILE [--threads 14]

--new: DIR/{cbds,lidds2021}/PART/ARM/S.json as written by compare_detectors.py run. --old-lidds: folder of the accepted LID-DS shards;
--old-cbds: folder with the accepted CB-DS.json and CB-DS.scores.npz. Only finished shards are read.
"""
# So bản U-SCAD đã sửa hai chỗ lệch với bản được chấp nhận, cùng ngưỡng và cùng bản ghi.
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_with_pulse as cp  # noqa: E402
import uscad_cbds_a33 as cb  # noqa: E402

LIMITS = dict(cbds_f1=.02, cbds_auc=.01, lidds_auc=.10)              # registered: a change of this size or more is noticeable


def lidds(path, threads):
    d = json.loads(path.read_text())
    return dict(cp.metrics(list(cp.uscad_recordings(path, threads).values())), epochs=len(d['history']), stop_loss=min(d['history']),
                unfiltered=d['test_counts']['unfiltered'] / d['test_counts']['events'], seconds=d['seconds'])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ('new', 'old-lidds', 'old-cbds', 'out'):
        ap.add_argument(f'--{k}', required=True)
    ap.add_argument('--threads', type=int, default=14)
    a = ap.parse_args()
    out, both = {}, []
    for p in sorted(Path(a.new).glob('*/*/*/*.json')):
        arm, s = p.parent.name, p.stem
        if s not in out:
            out[s] = dict(accepted=cb.one(Path(a.old_cbds), a.threads) if s == 'CB-DS' else lidds(Path(a.old_lidds) / f'{s}.json', a.threads))
        new, old = cb.one(p.parent, a.threads) if s == 'CB-DS' else lidds(p, a.threads), out[s]['accepted']
        out[s][arm] = new
        if 'per_field=1' in arm and 'unit_vectors=1' in arm:
            both.append(s)
            d = {'cbds_f1': new['f1_scenario_mean'] - old['f1_scenario_mean'], 'cbds_auc': new['auc_recording'] - old['auc_recording']} if s == 'CB-DS' \
                else {'lidds_auc': new['auc'] - old['auc']}
            out[s]['change'] = dict(d, noticeable=any(abs(v) >= LIMITS[k] for k, v in d.items()))
    res = dict(limits=LIMITS, both_changes=both, noticeable=[s for s in both if out[s]['change']['noticeable']], scenarios=out)
    Path(a.out).write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


if __name__ == '__main__':
    main()
