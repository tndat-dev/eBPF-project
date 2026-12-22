#!/usr/bin/env python3
"""Amendment 25: choose among amendment 24's EMA configurations by closeness to the paper's construction, then its numbers.

    desfam_dongting_a25.py --data DIR --run DIR      (DIR of dongting-a24-summary.json and its length-*.pkl)

Points: alpha 0.7; T0 from the VAE error; windows 5/10/15 (Algorithm 2); feedback loop. 'balanced': most points among the
configurations within 0.02 of the best validation balanced accuracy. 'faithful': all four points, k and update by
validation. Both are scored on DTDS-test with amendment 24's code and saved models.
"""
# Amendment 25: chọn cấu hình EMA sát cách dựng của bài nhất trong nhóm có số validation gần tốt nhất.
import argparse
import json
from pathlib import Path
import sys

import cloudpickle
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a24 as a24  # noqa: E402

TOLERANCE = 0.02


def points(g):
    return (g['alpha'] == .7) + (g['t0_from'] == 'V') + ('+' in g['arm']) + g['arm'].startswith('feedback')


def choose(doc):
    rows = [dict(g, arm=arm) for arm, v in doc['arms'].items() for g in v['grid']]
    val = lambda g: g['selection']['balanced_accuracy']
    top = max(map(val, rows))
    order = lambda g: (round(val(g), 6), g['update'] == 'unflagged', -g['k'])
    near = [g for g in rows if val(g) >= top - TOLERANCE]
    return dict(balanced=max(near, key=lambda g: (points(g), *order(g))), faithful=max((g for g in rows if points(g) == 4), key=order))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--data', required=True); ap.add_argument('--run', required=True)
    a = ap.parse_args()
    run, data = Path(a.run), Path(a.data)
    picks = choose(json.loads((run / 'dongting-a24-summary.json').read_text()))
    test = [(label == 'Attach', n) for _, (cls, label, n) in sorted(a24.load(data, data / 'inner')[0].items()) if cls == 'DTDS-test']
    y, names, cache = np.asarray([t for t, _ in test]), [n for _, n in test], {}
    for g in picks.values():
        ls = [int(x) for x in g['arm'].split('-')[1].split('+')]
        which = int(g['arm'].startswith('feedback'))
        for L in ls:
            if (L, which) not in cache:
                cache[L, which] = a24.scores(cloudpickle.loads((run / f'length-{L}.pkl').read_bytes())[which], names)   # written by a24
        t0 = np.asarray([g['t0'] if c == g['column'] else np.inf for c in range(len(a24.CFG))])
        share = a24.shares([cache[L, which] for L in ls], names, ls, t0)[:, g['column']]
        g.update(points=int(points(g)), test=a24.result(share, y, g['k']))
    (run / 'dongting-a25-summary.json').write_text(json.dumps(picks, indent=1, default=float))
    print(json.dumps(picks, indent=1, default=float))


if __name__ == '__main__':
    main()
