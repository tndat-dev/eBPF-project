"""slow-attack-defence-v1: the accumulated statistic and an end-to-end run on one archive."""
import json
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
import lidds_fixture as base  # noqa: E402
import lidds_slow_defence as sd  # noqa: E402
import lidds_token_cache as tc  # noqa: E402


def test_horizon_counts_each_gram_once_and_forgets_old_windows():
    w = np.array([0.5, 0.5, 1.0, 1.0, 6.0]); ids = np.array([1, 2, 1, 3, 4]); s = np.array([5.0, 2.0, 5.0, 1.0, 9.0])
    tops = sd.horizon_tops(w, ids, s, np.array([0.5, 1.0, 6.0]), 5)
    assert tops[0, :3].tolist() == [5.0, 2.0, 0.0]
    assert tops[1, :4].tolist() == [5.0, 2.0, 1.0, 0.0]                    # gram 1 once
    assert tops[2, :3].tolist() == [9.0, 0.0, 0.0]                         # (1.0, 6.0] holds neither 0.5 nor 1.0
    assert sd.means(tops, 3)[1] == (5 + 2 + 1) / 3


def test_selection_follows_the_registered_conditions():
    cell = lambda a, c: dict(attack=dict(share=a), control=dict(share=c))
    make = lambda det, fa, a, c: {'unchanged': dict(detected=det, false_alarm_recordings=fa), 'T-G4': cell(a, c)}
    t = {'H{}-K{}'.format(*c): make(500, 0, .9, 0) for c in sd.CONFIGS}
    assert sd.choose(t) == (None, [])
    t['H15-K5'], t['H30-K3'], t['H5-K3'] = make(530, 6, .7, 0), make(530, 11, .9, 0), make(529, 10, .7, .01)
    assert sd.choose(t) == ('H5-K3', ['H5-K3', 'H15-K5'])                   # the tie goes to the smaller horizon


def test_one_scenario(tmp_path):
    archive = base._archive(tmp_path)
    vocab, meta, events = tc.build(archive, tmp_path / 'SCN.npz', lambda name, split: True)
    (tmp_path / 'SCN.json').write_text(json.dumps(dict(scenario='SCN', n=tc.N, vocab=vocab, recordings=meta, events=events)))
    alarms = {n: dict(split=r['split'], exploit=r['exploit'], subset='development') for n, r in meta.items() if r['split'].startswith('test')}
    r = sd.run((str(tmp_path / 'SCN.npz'), alarms))
    t = sd.table([r])
    by_rows = sd.scoring.metrics(r['t3_rows'])['detected']
    for c in sd.CONFIGS:
        name = 'H{}-K{}'.format(*c)
        assert t[name]['unchanged']['detected'] >= by_rows                   # D is t3 or A
        for arm in sd.ARMS:
            assert t[name][arm]['attack']['mean'] >= t['t3'][arm]['attack']['mean']
        # more operations per horizon never make A lower: the denser spreading is detected at least as often
        assert t[name]['T-G1']['attack']['mean'] >= t[name]['T-G20']['attack']['mean'] - 2
    assert sd.run((str(tmp_path / 'SCN.npz'), alarms))['slow'] == r['slow']
