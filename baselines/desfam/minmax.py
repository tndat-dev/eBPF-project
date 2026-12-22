"""LeanDeSFAM with both components on [0, 1] (amendment 24 of baseline-comparison-v1; scale S3 of amendment 19): each
component is min-max scaled on the scored training windows and clipped, so equation 2 adds like with like and the floor
T_min = 0.5 of equation 3 lies inside the range of A."""
# DeSFAM thang min–max: hai điểm thành phần cùng nằm trong [0, 1] trước khi gộp.
import numpy as np

from baselines.desfam import lean

CHUNK = 1_000_000


class MinMaxDeSFAM(lean.LeanDeSFAM):
    def raw_components(self, U, lengths, gaps):
        """Raw (MSRE, -score_samples) and which windows are scored; bypassed windows hold 0."""
        scored = np.asarray([bytes(r) not in self.bypass for r in U.astype(np.int32)], bool)
        v, f = np.zeros(len(U)), np.zeros(len(U))
        if scored.any():
            Z = (self.raw_features(U[scored], lengths[scored], gaps[scored]) - self.mu) / self.sd
            v[scored], f[scored] = self.components(Z)
        return v, f, scored

    def fit_sequences(self, train, validation=()):
        super().fit_sequences(train, validation)
        lows, highs, arrays = [], [], lean._kept['arrays']          # the training windows of this fit
        for k in range(0, len(arrays[0]), CHUNK):
            v, f, scored = self.raw_components(*(x[k:k + CHUNK] for x in arrays))
            if scored.any():
                lows.append((v[scored].min(), f[scored].min())); highs.append((v[scored].max(), f[scored].max()))
        if not lows:                    # every training window is bypassed: range over the bypassed windows (amendment 26)
            for k in range(0, len(arrays[0]), CHUNK):
                x = self.components((self.raw_features(*(x[k:k + CHUNK] for x in arrays)) - self.mu) / self.sd)
                lows.append([c.min() for c in x]); highs.append([c.max() for c in x])
        self.lo, self.hi = np.min(lows, 0), np.max(highs, 0)
        return self

    def scaled_components(self, U, lengths, gaps):
        v, f, scored = self.raw_components(U, lengths, gaps)
        v, f = (np.where(scored, np.clip((x - lo) / np.maximum(hi - lo, 1e-12), 0, 1), 0.0) for x, lo, hi in zip((v, f), self.lo, self.hi))
        return v, f, scored
