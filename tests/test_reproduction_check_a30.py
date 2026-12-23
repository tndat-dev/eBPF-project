"""Amendment 30: starting the EMA below its floor flags the first scored window whatever its score."""
from pathlib import Path
import sys

import numpy as np
import pytest

pytest.importorskip('torch'); pytest.importorskip('prefixspan')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/analysis'))
import reproduction_check_a30 as c  # noqa: E402


def test_start_below_the_floor_flags_the_first_window():
    x = np.full((20, 2), .1); x[0] = np.nan
    cfg = [(.25, 'V', 'every')]
    start, n = np.asarray([0, 10]), np.asarray([10, 10])
    assert c.flag_shares(x, start, n, np.asarray([.01]), cfg)[:, 0].tolist() == [.1, .1]
    assert not c.flag_shares(x, start, n, np.asarray([.5]), cfg).any()


def test_scales():
    sc = dict(lo=np.asarray([1., 0.]), hi=np.asarray([101., 1.]), p995=np.asarray([2., .5]))
    x = np.asarray([[2., .5], [201., 2.]])
    assert c.scaled(x, sc, 'M').tolist() == [[.01, .5], [1, 1]] and c.scaled(x, sc, 'P').tolist() == [[1, 1], [200, 4]]
