"""learning-poisoning-v1: the cleaning step and a small end-to-end run on one archive."""
import json
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
import lidds_fixture as base  # noqa: E402
import lidds_poisoning as lp  # noqa: E402
import lidds_token_cache as tc  # noqa: E402


def test_clean_removes_recordings_far_above_the_others():
    rng = np.random.default_rng(1)
    maxima = {f'n{i}': 5 + rng.gumbel(0, .3) for i in range(200)}
    assert len(lp.clean(maxima)) <= 4
    maxima.update(p1=60.0, p2=55.0)
    assert {'p1', 'p2'} <= set(lp.clean(maxima))


def test_one_scenario_runs_with_and_without_poison(tmp_path, monkeypatch):
    archive = base._archive(tmp_path)
    vocab, meta, events = tc.build(archive, tmp_path / 'SCN.npz', lambda name, split: True)
    (tmp_path / 'SCN.json').write_text(json.dumps(dict(scenario='SCN', n=tc.N, vocab=vocab, recordings=meta, events=events)))
    alarms = {n: dict(split=r['split'], exploit=r['exploit'], subset='development') for n, r in meta.items() if r['split'].startswith('test')}
    monkeypatch.setattr(lp, 'KS', (1,)); monkeypatch.setattr(lp, 'DRAWS', 1)
    runs, _ = lp.scenario((str(tmp_path / 'SCN.npz'), alarms, False))
    attacks = sum(r['exploit'] is not None for r in alarms.values())
    plain = {x['k']: sum(r[0] == 'test-normal_and_attack' for r in x['plain']) for x in runs}
    assert plain == {0: attacks, 1: attacks - 1} and {x['k']: x['poison'] for x in runs} == {0: 0, 1: 1}
    assert lp.scoring.metrics(runs[0]['plain'])['detected'] > 0


def test_support_drops_grams_held_by_few_recordings():
    class Recs:
        def counter(self, name):
            g = lambda *x: np.asarray(x, np.uint32).tobytes()
            return [(g(1 << 23, 1 << 23, 1 << 23, 1 << 23), 5)] + ([(g(1 << 23, 1 << 23, 1 << 23, 2 << 23), 9)] if name == 'a' else [])
    key = np.asarray((1 << 23, 1 << 23, 1 << 23, 2 << 23), np.uint32).tobytes()
    assert lp.model(Recs(), ['a', 'b', 'c'], 2)(key)[0] > lp.model(Recs(), ['a', 'b', 'c'], 1)(key)[0]
