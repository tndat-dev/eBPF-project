from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/analysis'))
import fidelity_check as fc  # noqa: E402


def test_adjust_fills_the_segment_only_when_hit():
    seg = np.array([0, 0, 1, 1, 1], bool)
    assert fc.adjust(np.array([1, 0, 0, 1, 0], bool), seg).tolist() == [True, False, True, True, True]
    assert fc.adjust(np.array([1, 0, 0, 0, 0], bool), seg).tolist() == [True, False, False, False, False]


def test_scores_and_ceiling():
    seg = np.array([0, 1, 1, 1, 1], bool)
    g = dict(normal=[(np.array([.1, .2, .3]), np.zeros(3, bool))], a=[(np.array([.1, .9, .1, .1, .1]), seg)])
    plain, adj = (fc.mean_scores(g, lambda s: s > .5, x) for x in (False, True))
    assert plain['recall'] == .25 and plain['precision'] == 1 and adj == dict(precision=1, recall=1, f1=1)
    assert fc.ceiling(g, True)['f1'] == 1
    assert abs(fc.ceiling(g, False)['f1'] - 2 / 3) < 1e-9            # flagging every window beats the cut-off .5 (F1 .4)
