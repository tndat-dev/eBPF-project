"""slow-attack-defence-live-v1: the accumulator, the two-half threshold and the episodes the alert path did not have."""
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import slow_defence_burden as sb  # noqa: E402


def test_accumulator_counts_distinct_grams_and_forgets():
    s = {('a',): 5.0, ('b',): 3.0, ('c',): 8.0}
    acc = sb.Accumulator()
    assert acc.add(0.5, s, s.get) == (5 + 3 + 8) / 5
    assert acc.add(1.0, [('a',)], s.get) == (5 + 3 + 8) / 5                 # the same gram is counted once
    assert acc.add(30.5, [('b',)], s.get) == (5 + 3) / 5                    # the window of 0.5 has left (0.5, 30.5]
    assert acc.add(100.0, [('b',)], s.get) == 3 / 5                         # a gap of more than 30 s clears


def test_each_half_is_judged_by_the_other():
    rng = np.random.default_rng(2)
    series = [(float(t), float(v)) for t, v in zip(np.arange(0, 24000, 0.5), rng.gumbel(5, 1, 48000))]
    series[-10] = (series[-10][0], 100.0)                                   # an outlier in the second half
    alarms, undecided, cut = sb.alarms_of({('p', 'c'): ('w', series)}, 12000.0)
    assert not undecided and len(cut) == 2
    assert series[-10][0] in alarms[('p', 'c')]
    assert cut[('w', 1)] < 100 and cut[('w', 1)] != cut[('w', 0)]
    assert sb.alarms_of({('p', 'c'): ('w', series[:200])}, 50.0)[1] == {'w'}     # too few blocks


def test_only_keeps_whole_episodes_without_a_system_alarm():
    got = sb.only({('p', 'c'): [10.0, 12.0, 100.0]}, {('p', 'c'): [20.0]})
    assert got[('p', 'c')] == [100.0]                                       # 12.0 is within 15 s of 20.0: the episode goes
