"""slow-attack-defence-v2: units of the accumulated statistic, repeats counted once, and an end-to-end run on one archive."""
import json
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
import lidds_fixture as base  # noqa: E402
import lidds_slow_units as su  # noqa: E402
import lidds_token_cache as tc  # noqa: E402


def test_units_of_one_horizon():
    w = np.array([0.5, 0.5, 1.0, 1.0]); ids = np.array([1, 2, 1, 3]); last = np.array([7, 7, 7, 8]); s = np.array([5., 2., 5., 1.])
    h = su.horizon(w, ids, last, s, 1.0)
    assert su.top(h['gram'][0])[:4].tolist() == [5, 2, 1, 0]                # gram 1 once
    assert su.top(h['token'][0])[:3].tolist() == [5, 1, 0]                  # tokens 7 and 8
    assert h['window'][0][-2:].tolist() == [5, 1]                           # gram 1 stays in its first window
    assert su.horizon(w, ids, last, s, 30.5)['gram'][0][:3].tolist() == [5, 1, 0]   # (0.5, 30.5]


def test_repeated_operations_count_once():
    zero = lambda n, size: (np.zeros((n, size)), np.zeros((n, size), np.int64), np.full((n, size), -1, np.int64))
    s, ids, last = np.full((4, 1), 9.), np.full((4, 1), 5), np.full((4, 1), 1)
    for unit, size in (('gram', 10), ('token', 10), ('window', su.SLOTS)):
        tops = su.joined(unit, zero(4, size), s, ids, last, 4)
        assert tops.sum(1).tolist() == [9, 9, 9, 9], unit                   # the same gram four times
    other = np.arange(1, 5).reshape(-1, 1)
    assert su.joined('gram', zero(4, 10), s, other, last, 4).sum(1).tolist() == [9, 18, 27, 36]
    assert su.joined('token', zero(4, 10), s, other, last, 4).sum(1).tolist() == [9, 9, 9, 9]
    assert su.joined('window', zero(4, su.SLOTS), s, other, last, 4).sum(1).tolist() == [9, 18, 27, 36]
    assert su.joined('gram', zero(4, 10), s, other, last, 20).sum(1).tolist() == [9, 18, 27, 27]   # three per 30 s
    known = (np.full((4, 10), 9.), np.arange(1, 11) + np.zeros((4, 1), np.int64), np.full((4, 10), -1))
    assert su.joined('gram', known, s, other, last, 4).sum(1).tolist() == [90] * 4               # all in the background already


def test_a_horizon_equals_the_operations_played_on_an_empty_background():
    rng = np.random.default_rng(1)
    n, gap = 12, 4
    s, ids, last = rng.uniform(1, 9, n), rng.integers(1, 6, n), rng.integers(1, 4, n)
    s = np.array([s[np.flatnonzero(ids == i)[0]] for i in ids])              # one surprisal per gram
    last = np.array([last[np.flatnonzero(ids == i)[0]] for i in ids])
    w = su.STEP * gap * np.arange(1, n + 1)
    for unit, size in (('gram', 10), ('token', 10), ('window', su.SLOTS)):
        zero = np.zeros((n, size)), np.zeros((n, size), np.int64), np.full((n, size), -1, np.int64)
        direct = su.top(su.horizons(w, ids, last, s, w)[unit][0])
        assert np.allclose(su.joined(unit, zero, s[:, None], ids[:, None], last[:, None], gap), direct), unit


def test_selection_and_leave_one_out_limits():
    cell = lambda a, c=0: dict(attack=dict(share=a), control=dict(share=c))
    make = lambda fa, a, c=0: {'unchanged': dict(detected=529, false_alarm_recordings=fa), 'T-G4': cell(a, c), 'T-G20': cell(a),
                               'I-best-G4': cell(a), 'I-best-G20': cell(a)}
    t = {c: make(8, .9) for c in su.CONFIGS}
    assert su.choose(t, 529) == (None, [])
    t['gram-K10'], t['window-K5'], t['token-K3'] = make(6, .5), make(7, .5), make(5, .9, .02)
    assert su.choose(t, 529) == ('gram-K10', ['gram-K10', 'window-K5'])


def test_one_scenario(tmp_path):
    archive = base._archive(tmp_path)
    vocab, meta, events = tc.build(archive, tmp_path / 'SCN.npz', lambda name, split: True)
    (tmp_path / 'SCN.json').write_text(json.dumps(dict(scenario='SCN', n=tc.N, vocab=vocab, recordings=meta, events=events)))
    alarms = {n: dict(split=r['split'], exploit=r['exploit'], subset='development') for n, r in meta.items() if r['split'].startswith('test')}
    job = (str(tmp_path / 'SCN.npz'), alarms)
    r = su.run(job)
    old = su.sd.run(job)
    for k in su.KS:                                                          # the gram unit is A(30, K) of v1
        assert r['rows'][f'gram-K{k}'] == old['rows'][(30, k)]
        assert np.isclose(r['cut'][f'gram-K{k}'][0], old['cut'][(30, k)])
    t = su.table([r])
    for c in su.CONFIGS:
        for arm in su.ARMS:
            assert t[c][arm]['attack']['mean'] >= t['t3'][arm]['attack']['mean']
    assert su.run(job)['slow'] == r['slow']
    picked, loo = su.leave_one_out([r, dict(r, scenario='SCN2')])
    assert set(picked) == {'SCN', 'SCN2'} and 0 <= su.score(loo) <= 1
