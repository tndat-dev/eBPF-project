"""slow-attack-defence-live-v2: the running window-unit accumulator equals the offline definition on random streams."""
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import slow_units_burden as ub  # noqa: E402


def direct(history, end, s):
    """Every gram of (end - 30, end] belongs to its first window; the windows' highest surprisals, high to low."""
    first = {}
    for t, grams in history:
        if end - ub.H < t <= end:
            for g in grams:
                first.setdefault(g, t)
    best = {}
    for g, t in first.items():
        best[t] = max(best.get(t, 0), s[g])
    top = sorted(best.values(), reverse=True)[:10]
    return sum(top[:5]) / 5, sum(top) / 10


def test_running_accumulator_equals_the_definition():
    rng = np.random.default_rng(3)
    s = {g: float(v) for g, v in enumerate(rng.uniform(1, 20, 60))}
    acc, history, t = ub.Windows(), [], 0.0
    for _ in range(1500):
        t += 0.5 * int(rng.choice([1, 1, 1, 2, 5, 80], p=[.5, .2, .1, .1, .09, .01]))
        grams = set(rng.integers(0, 60, int(rng.integers(0, 6))).tolist())
        history = [h for h in history if h[0] > t - 40] + [(t, grams)]
        assert np.allclose(acc.add(t, grams, s.get), direct(history, t, s))
    assert len(acc.order) <= 60 and set(acc.grams) == set(acc.order) == set(acc.best)


def test_a_burst_counts_once():
    s = {g: 9.0 for g in range(20)}
    acc = ub.Windows()
    assert acc.add(0.5, range(10), s.get) == (9 / 5, 9 / 10)
    assert acc.add(1.0, range(5, 12), s.get) == (18 / 5, 18 / 10)            # grams 10 and 11 are new
