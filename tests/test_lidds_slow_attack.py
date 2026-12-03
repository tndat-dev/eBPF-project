"""slow-attack-v1: window arithmetic of the simulation and an end-to-end run on one archive."""
import itertools
import json
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
import lidds_fixture as base  # noqa: E402
import lidds_slow_attack as sa  # noqa: E402
import lidds_token_cache as tc  # noqa: E402


def test_tops_and_union_equal_the_sorted_window():
    rng = np.random.default_rng(3)
    w = np.repeat(np.arange(30.0), rng.integers(1, 5, 30)); s = rng.exponential(3, len(w)); c = rng.integers(1, 4, len(w))
    ends, top, total = sa.tops(w, s, c)
    added = rng.exponential(3, (len(ends), 2))
    got = sa.union_score(added, top, total)
    for i, e in enumerate(ends):
        full = sorted([x for x, k in zip(s[w == e], c[w == e]) for _ in range(k)], reverse=True)
        assert total[i] == len(full)
        both = sorted(full + added[i].tolist(), reverse=True)[:3]
        assert abs(got[i] - sum(both) / len(both)) < 1e-9


def test_needed_is_the_exact_cut():
    rng = np.random.default_rng(5)
    top = -np.sort(-rng.exponential(2, (40, 3)), 1); total = rng.integers(1, 6, 40)
    top[np.arange(3) >= total[:, None]] = -1
    for m, thr in itertools.product((1, 2, 3), (3.0, 5.0)):
        cut = sa.needed(m, top, total, thr)
        fires = lambda s: (sa.union_score(np.full((40, m), s), top, total) > thr).any()
        assert fires(cut + 1e-6)
        quiet = np.where(np.arange(3) < np.minimum(3, total)[:, None], top, 0).sum(1) / np.minimum(3, total) <= thr
        cut = sa.needed(m, top[quiet], total[quiet], thr)
        assert not (sa.union_score(np.full((quiet.sum(), m), cut - 1e-6), top[quiet], total[quiet]) > thr).any()


def test_one_scenario_detects_attacks_and_gives_controls(tmp_path, monkeypatch):
    archive = base._archive(tmp_path)
    vocab, meta, events = tc.build(archive, tmp_path / 'SCN.npz', lambda name, split: True)
    (tmp_path / 'SCN.json').write_text(json.dumps(dict(scenario='SCN', n=tc.N, vocab=vocab, recordings=meta, events=events)))
    alarms = {n: dict(split=r['split'], exploit=r['exploit'], subset='development') for n, r in meta.items() if r['split'].startswith('test')}
    r = sa.run((str(tmp_path / 'SCN.npz'), alarms))
    attacks = sum(x['exploit'] is not None for x in alarms.values())
    assert len(r['attack']) == attacks and len(r['control']) > 0
    t = sa.summary([r])
    assert t['T-3']['attack']['mean'] >= t['T-3']['control']['mean']
    assert t['T-3']['attack']['mean'] > 0
    assert t['I-best']['attack']['mean'] <= t['I-random']['attack']['mean'] + attacks  # both defined
    again = sa.run((str(tmp_path / 'SCN.npz'), alarms))
    assert again['attack'] == r['attack']
