"""threshold_check.py: shares, budgets and the Algorithm 2 update."""
from pathlib import Path
import sys

import numpy as np
import pytest

pytest.importorskip('torch')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/analysis'))
import threshold_check as tc  # noqa: E402


def test_shares_and_block(monkeypatch):
    monkeypatch.setattr(tc, 'BLOCK', 4)
    f = np.zeros(20, bool); f[10:12] = True
    assert tc.shares(f, None) == (.1, .5)
    assert tc.shares(f, np.arange(20) > 11) == (0., 0.)       # no flag after the exploit
    assert tc.shares(f[9:12], None) == (pytest.approx(2 / 3),) * 2


def test_algorithm_2_keeps_the_threshold_on_flagged_windows():
    A = np.array([.9, .9, np.nan, .4, .55])
    assert tc.ema_unflagged(A, .5).tolist() == [True, True, False, False, True]
    assert tc.a26.ema_every(A, .5).tolist() == [True, True, False, False, False]   # .55 is under the raised threshold


def test_readings():
    r = tc.readings([.5, .3, 0.], [.4, .1, 0., 0.])
    assert r['at_budget'][5] == 2 and r['best'] == dict(cut=.3, detected=2, false_alarms=1, balanced_accuracy=pytest.approx((2 / 3 + .75) / 2))
