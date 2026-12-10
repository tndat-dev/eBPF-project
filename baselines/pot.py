"""Peaks-over-threshold threshold (Siffer et al., KDD 2017), the thresholding rule of U-SCAD.

The excesses of the calibration scores over their ``level`` quantile t are fitted with a generalised Pareto distribution
(maximum likelihood, location 0); the threshold is the score exceeded with probability q:
z_q = t + sigma/gamma * ((q n / N_t)^(-gamma) - 1)   (gamma != 0),   t - sigma * log(q n / N_t)   (gamma = 0).
"""
# Ngưỡng POT (lý thuyết giá trị cực trị) như U-SCAD dùng: khớp phân phối Pareto tổng quát lên phần vượt ngưỡng ban đầu.
from __future__ import annotations

import math

import numpy as np


def pot_threshold(scores, q=1e-4, level=0.98):
    x = np.asarray([s for s in scores if np.isfinite(s)], float)
    if len(x) < 10:
        return float(x.max()) if len(x) else math.inf
    t = float(np.quantile(x, level))
    peaks = x[x > t] - t
    if len(peaks) < 3 or float(peaks.std()) == 0.0:
        return float(x.max())
    from scipy.stats import genpareto
    gamma, _, sigma = genpareto.fit(peaks, floc=0)
    r = q * len(x) / len(peaks)
    if abs(gamma) < 1e-9:
        return t - sigma * math.log(r)
    return t + sigma / gamma * (r ** (-gamma) - 1)
