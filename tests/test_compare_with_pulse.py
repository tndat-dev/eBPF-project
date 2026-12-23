"""compare_with_pulse.py: latency of the DeSFAM share rule and the pooled ratios."""
from pathlib import Path
import sys

import numpy as np
import pytest

pytest.importorskip('torch')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/analysis'))
import compare_with_pulse as cp  # noqa: E402


def test_usable_latency_needs_a_flag_after_the_exploit_and_the_share():
    t, f = np.arange(1., 11), np.zeros(10, bool)
    f[6] = True                                               # flagged at t = 7; running share 1/7, 1/8 ...
    assert cp.usable_latency(f, t, 4.5, k=.1) == (2.5, False)
    assert cp.usable_latency(f, t, 4.5, k=.2) == (None, False)
    f[0] = True                                               # share 1/4 before the exploit, still waits for t = 7
    assert cp.usable_latency(f, t, 4.5, k=.1) == (2.5, True)


def test_metrics():
    r = lambda attack, alarm, score, latency=None: dict(attack=attack, alarm=alarm, score=score, latency=latency)
    m = cp.metrics([r(True, True, 3, 1.), r(True, True, 2, 5.), r(True, False, 0), r(False, True, 1), r(False, False, 0)])
    assert (m['detected'], m['false_alarms'], m['within_3s']) == (2, 1, 1)
    assert m['f1'] == pytest.approx(2 / 3) and m['accuracy'] == .6 and m['balanced_accuracy'] == pytest.approx((2 / 3 + .5) / 2)
    assert m['auc'] == pytest.approx(4.5 / 6)
