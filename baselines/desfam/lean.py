"""DeSFAM with a smaller memory footprint and the same numbers (amendment 22 of baseline-comparison-v1).

Same algorithm, seeds and order of operations as detector.DeSFAM; only the storage differs: window ids are int16 instead
of int64, features are filled in chunks into one float32 array, distinct windows are found once, and the windows of the
training sequences are kept between feedback rounds (the rounds only append sequences), and equal syscall names share one
string. tests/test_desfam_lean.py and the
re-run of scored scenarios check that the results are identical.
"""
# DeSFAM bản tiết kiệm RAM: cùng thuật toán, seed và thứ tự phép tính với detector.py, chỉ đổi cách lưu dữ liệu.
import math
import sys

import numpy as np

from baselines.desfam.detector import PAD, DeSFAM, pattern_coverage, window_bounds
from baselines.desfam.groups import GROUPS

CHUNK = 1_000_000
_kept = {}          # training windows of the last fit of this process: {'key', 'names', 'ids', 'group', 'arrays'}


def distinct(U):
    """(distinct rows, row -> distinct index, counts), built from chunks so that no full-size sort copy is needed."""
    W = U.shape[1]
    void = np.dtype((np.void, U.dtype.itemsize * W))
    uniqs, invs = [], []
    for k in range(0, len(U), CHUNK):
        u, i = np.unique(np.ascontiguousarray(U[k:k + CHUNK]).view(void).ravel(), return_inverse=True)
        uniqs.append(u); invs.append(i.ravel().astype(np.int32))
    allu, back = np.unique(np.concatenate(uniqs), return_inverse=True)
    back, at = back.ravel(), 0
    inv = np.empty(len(U), np.int32)
    for k, (u, i) in enumerate(zip(uniqs, invs)):
        inv[k * CHUNK:k * CHUNK + len(i)] = back[at:at + len(u)][i]
        at += len(u)
    return allu.view(U.dtype).reshape(-1, W), inv, np.bincount(inv, minlength=len(allu))


class LeanDeSFAM(DeSFAM):
    @staticmethod
    def sequence(rec):
        names, ts = DeSFAM.sequence(rec)            # the parser makes a new string per event: keep one per name
        return [sys.intern(n) for n in names], ts

    def windows(self, ids, ts):
        b = window_bounds(len(ids), self.s.window, self.s.stride)
        M, W = len(b), self.s.window
        if len(self.ids) > np.iinfo(np.int16).max:
            raise ValueError('more syscall names than int16 holds')
        U = np.full((M, W), PAD, np.int16)
        lengths = np.empty(M, np.int64)
        gaps = np.zeros((M, 3))
        for k, (a, e) in enumerate(b):
            U[k, :e - a] = ids[a:e]
            lengths[k] = e - a
            if ts is not None and e - a > 1:
                d = np.diff(ts[a:e]) / 1e9
                gaps[k] = d.mean(), d.std(), d.max()
        starts = np.fromiter((a for a, _ in b), np.int64, M)
        ends = np.fromiter((e for _, e in b), np.int64, M)
        return U, lengths, gaps, starts, ends

    def raw_features(self, U, lengths, gaps, known=None):
        grp = np.asarray(self.group + [len(GROUPS) - 1], np.int64)
        uniq, inv = (known or distinct(U))[:2]
        cov = pattern_coverage(uniq, (uniq != PAD).sum(1), self.patterns)
        n = len(GROUPS)
        X = np.empty((len(U), n + 4), np.float32)
        for k in range(0, len(U), CHUNK):
            s = slice(k, k + CHUNK)
            u = U[s]
            valid = u != PAD
            G = grp[np.where(valid, u, len(self.group))]
            div = np.maximum(lengths[s], 1)
            for g in range(n):
                X[s, g] = ((G == g) & valid).sum(1) / div
            X[s, n:n + 3] = gaps[s]
            X[s, n + 3] = cov[inv[s]]
        return X

    def _training_windows(self, train):
        """(U, lengths, gaps) of all training sequences; the longest already windowed prefix is copied, not redone."""
        key = (self.s.window, self.s.stride)
        base = _kept if _kept.get('key') == key and len(_kept['names']) <= len(train) and \
            all(a is n and b is t for (a, b), (n, t) in zip(_kept['names'], train)) else None
        done, parts = 0, []
        if base:
            self.ids, self.group, done = dict(base['ids']), list(base['group']), len(base['names'])
            parts = [base['arrays']]
        for names, t in train[done:]:
            U, lengths, gaps, _, _ = self.windows(self.encode(names), t)
            parts.append((U, lengths.astype(np.int16), gaps))
        arrays = []
        _kept.clear()
        base = None
        for i in range(3):
            arrays.append(np.concatenate([p[i] for p in parts]))
            parts = [tuple(None if j == i else x for j, x in enumerate(p)) for p in parts]      # free as we go
        _kept.update(key=key, names=list(train), ids=dict(self.ids), group=list(self.group), arrays=tuple(arrays))
        return arrays

    def fit_sequences(self, train, validation=()):
        s = self.s
        if s.mode != 'syscallad' or not validation:
            return super().fit_sequences(train, validation)
        rng = np.random.default_rng(s.seed)
        U, lengths, gaps = self._training_windows(train)
        known = distinct(U)
        uniq, _, counts = known
        self.allowed = set(np.unique(uniq).tolist()) - {PAD}
        self.bypass = set(map(bytes, uniq[counts >= s.bypass_min].astype(np.int32)))
        n_bypass = len(self.bypass)
        from prefixspan import PrefixSpan
        pick = rng.choice(len(U), min(len(U), s.mine_windows), replace=False)
        db = [[int(x) for x in U[i, :lengths[i]]] for i in pick]
        ps = PrefixSpan(db)
        ps.minlen, ps.maxlen = s.minlen, s.maxlen
        self.patterns = [tuple(p) for _, p in ps.frequent(max(1, math.ceil(s.minsup * len(db))))]
        Z = self.raw_features(U, lengths, gaps, known)
        n_windows = len(U)
        del U, lengths, gaps, known, uniq, counts
        self.mu, self.sd = Z.mean(0), Z.std(0)
        self.sd[self.sd == 0] = 1
        Z -= self.mu
        Z /= self.sd
        vparts = [self.windows(self.encode(n), t) for n, t in validation]
        V = (self.raw_features(*(np.concatenate([p[i] for p in vparts]) for i in range(3))) - self.mu) / self.sd
        self.train_vae(Z, V)
        from sklearn.ensemble import IsolationForest
        self.forest = IsolationForest(n_estimators=s.trees, contamination=s.contamination, random_state=s.seed,
                                      n_jobs=s.threads).fit(Z)
        a_vae, a_if = self.components(Z)
        self.c_vae = float(np.percentile(a_vae, s.pct)) or 1.0
        self.c_if = float(np.percentile(a_if, s.pct)) or 1.0
        self.stats = dict(training_windows=n_windows, bypass_rows=n_bypass, patterns=len(self.patterns),
                          syscalls=len(self.allowed), features=int(Z.shape[1]))
        return self
