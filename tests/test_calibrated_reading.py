"""calibrated_reading.py: benign cut-offs and the share rule."""
from pathlib import Path
import sys

import numpy as np
import pytest

pytest.importorskip('torch')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/analysis'))
import calibrated_reading as cr  # noqa: E402


def test_cutoffs_use_pulse_rule():
    held = [.01, .02, .03, .04]
    c = cr.cutoffs(held)
    beta = np.std(held[:3]) * 6 ** .5 / np.pi                 # the largest is trimmed
    assert c['max'] == .04 and c['gumbel'] == pytest.approx(np.mean(held[:3]) - .5772 * beta - beta * np.log(-np.log(1 - .0003)))


def test_share_rule():
    t, f = np.arange(1., 11), np.zeros(10, bool); f[1] = True
    assert cr.share_result(f, t, None, .05) == (True, None) and cr.share_result(f, t, None, .1) == (False, None)
    assert cr.share_result(f, t, 4., .05) == (False, None)    # flagged only before the exploit
    f[6] = True
    assert cr.share_result(f, t, 4., .1) == (True, 3.)
    assert cr.share_result(np.zeros(0, bool), np.zeros(0), None, 0.) == (False, None)
