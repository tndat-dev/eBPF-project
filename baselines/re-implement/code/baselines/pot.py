"""SPOT, streaming peaks-over-threshold (Siffer et al., KDD 2017), the dynamic threshold U-SCAD cites.

The excesses of the calibration scores over their ``level`` quantile t are fitted with a generalised Pareto distribution
(maximum likelihood, location 0); the threshold is the score exceeded with probability q:
z_q = t + sigma/gamma * ((q n / N_t)^(-gamma) - 1)   (gamma != 0),   t - sigma * log(q n / N_t)   (gamma = 0).
"""
# Ngưỡng SPOT (lý thuyết giá trị cực trị, ngưỡng động U-SCAD trích): khớp Pareto tổng quát lên phần vượt ngưỡng ban đầu,
# rồi cập nhật theo dòng điểm.
from __future__ import annotations

import math

import numpy as np


class SPOT:
    """Streaming POT (Siffer et al. 2017, Algorithm 1). Calibrated once; `stream` runs one sequence from the calibrated
    state: a score above z is an alarm and is not added; a score above t is a new peak (refit, update z); otherwise only
    the count n grows. Every test recording restarts from the calibrated state."""

    def __init__(self, calibration, q=1e-3, level=0.98):
        x = np.asarray([s for s in calibration if np.isfinite(s)], float)
        self.q, self.n = q, len(x)
        self.t = float(np.quantile(x, level)) if len(x) else math.inf
        self.peaks = x[x > self.t] - self.t if len(x) else np.zeros(0)
        self.fallback = float(x.max()) if len(x) else math.inf
        self.gamma, self.sigma = self._fit(self.peaks)

    @staticmethod
    def _fit(peaks):
        if len(peaks) < 3 or float(np.std(peaks)) == 0.0:
            return None, None
        from scipy.stats import genpareto
        gamma, _, sigma = genpareto.fit(peaks, floc=0)
        return float(gamma), float(sigma)

    def _z(self, n, npeaks, gamma, sigma):
        if gamma is None:
            return self.fallback
        r = self.q * n / npeaks
        return self.t - sigma * math.log(r) if abs(gamma) < 1e-9 else self.t + sigma / gamma * (r ** (-gamma) - 1)

    def initial(self):
        return self._z(self.n, len(self.peaks), self.gamma, self.sigma)

    def stream(self, scores):
        """(alarm flags, threshold in force at each score) of one sequence."""
        n, peaks, gamma, sigma = self.n, list(self.peaks), self.gamma, self.sigma
        flags, zs = np.zeros(len(scores), bool), np.zeros(len(scores))
        for i, s in enumerate(scores):
            z = self._z(n, len(peaks), gamma, sigma)
            zs[i] = z
            if s > z:
                flags[i] = True
                continue
            n += 1
            if s > self.t:
                peaks.append(s - self.t)
                gamma, sigma = self._fit(np.asarray(peaks))
        return flags, zs

    def first_alarm(self, scores, start=0):
        """Index of the first alarm from `start` on, or None: stream() stopped there, since every new peak costs a refit."""
        n, peaks, gamma, sigma = self.n, list(self.peaks), self.gamma, self.sigma
        for i, s in enumerate(scores):
            if s > self._z(n, len(peaks), gamma, sigma):
                if i >= start:
                    return i
                continue
            n += 1
            if s > self.t:
                peaks.append(s - self.t)
                gamma, sigma = self._fit(np.asarray(peaks))
        return None
