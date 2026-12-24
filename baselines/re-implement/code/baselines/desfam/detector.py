"""DeSFAM's detector SyscallAD re-implemented (Zehra et al., IEEE Access 13, 2025, doi:10.1109/ACCESS.2025.3592192, section IV.D),
in the configuration kept as baseline. Choices for what the paper leaves open: baselines/desfam/CHOICES.md.

One model per window length (5, 10, 15 syscalls, stride 3):
 - features per window: share of each of 10 functional groups (groups.py), mean / std / max of the gaps between consecutive
   syscalls (0 without timestamps, as on DongTing), share of the window covered by PrefixSpan patterns mined on benign
   training windows; standardised with the benign training mean and deviation;
 - a window seen at least `bypass_min` times among the benign training windows is benign without scoring;
 - VAE 32-8-32 (SELU, dropout 0.2, L2) and Isolation Forest (contamination 0.02) trained on benign training windows;
 - each component is min-max scaled on the scored training windows and clipped to [0, 1].
The windows of the three lengths are then judged together, in stream order, under one threshold (`judge`):
 - A = 0.25 A_VAE + 0.75 A_iForest; T0 = 99.5th percentile of the scaled VAE error on benign validation windows;
 - after every scored window T = max(0.5, 0.9 T + 0.1 A) (equation 3), restarted at T0 for every recording;
 - a recording is an attack when at least 2 % of its windows are flagged.
T0 lies below the floor 0.5, so the first scored windows are judged by a very low threshold. On DongTing most of the result
comes from this start; `judge(..., floor_start=True)` starts at the floor instead and must be reported beside it.
"""
# DeSFAM cài lại, đúng cấu hình đang giữ làm baseline: VAE + iForest, cửa sổ 5/10/15 chung một ngưỡng EMA, α 0,25, k 2 %.
from __future__ import annotations

from dataclasses import dataclass
import math
import sys

import numpy as np

from baselines.desfam.groups import GROUPS, group_index

PAD = -1
CHUNK = 1_000_000
LENGTHS = (5, 10, 15)
ALPHA, K, PCT, BETA, TMIN = 0.25, 0.02, 99.5, 0.9, 0.5
FEEDBACK_ALPHA = 0.7             # the feedback loop flags windows with the paper's weight and Algorithm 2's update
_kept = {}                       # training windows of the last fit of this process: {'key', 'names', 'ids', 'group', 'arrays'}


@dataclass
class Settings:
    window: int = 15
    stride: int = 3
    minsup: float = .01          # PrefixSpan support, share of the mined windows
    minlen: int = 2
    maxlen: int = 5
    mine_windows: int = 50000
    bypass_min: int = 5
    hidden: int = 32
    latent: int = 8
    dropout: float = .2
    weight_decay: float = 1e-4
    lr: float = 1e-3
    batch: int = 256
    epochs: int = 50
    patience: int = 5
    trees: int = 100
    contamination: float = .02
    threads: int = 4
    seed: int = 0


def window_bounds(n, w, s):
    """(start, end) of the windows of a sequence of n syscalls; the last window ends at n."""
    if n == 0:
        return []
    if n <= w:
        return [(0, n)]
    starts = list(range(0, n - w + 1, s))
    if starts[-1] != n - w:
        starts.append(n - w)
    return [(a, a + w) for a in starts]


def pattern_coverage(U, lengths, patterns):
    """Share of each window's syscalls covered by the patterns it contains as subsequences (leftmost match).
    U: (M, W) int ids, PAD after the window's length."""
    M, W = U.shape
    cov = np.zeros((M, W), bool)
    for p in patterns:
        L = len(p)
        parr = np.asarray(tuple(p) + (-2,), U.dtype)
        state = np.zeros(M, np.int64)
        mark = np.zeros((M, W), bool)
        for j in range(W):
            hit = U[:, j] == parr[state]
            mark[:, j] = hit
            state += hit
        done = state == L
        cov[done] |= mark[done]
    return cov.sum(1) / np.maximum(lengths, 1)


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


class DeSFAM:
    """The model of one window length."""

    def __init__(self, s: Settings | None = None):
        self.s = s or Settings()
        self.ids: dict[str, int] = {}
        self.group: list[int] = []

    # ------------------------------------------------------------------------------------------------ sequences
    def encode(self, names):
        out = np.empty(len(names), np.int64)
        for i, n in enumerate(names):
            k = self.ids.get(n)
            if k is None:
                k = self.ids[n] = len(self.ids)
                self.group.append(group_index(n))
            out[i] = k
        return out

    @staticmethod
    def sequence(rec):
        """Syscalls of a recording in time order, one per call (enter events), with their times in ns."""
        idx = np.flatnonzero(rec.direction == 1)
        return [sys.intern(rec.syscall[i]) for i in idx], rec.ts[idx]

    def windows(self, ids, ts):
        """(U, lengths, gaps (M, 3), start index, end index) of a sequence's windows."""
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
        grp = np.asarray(self.group + [len(GROUPS) - 1], np.int64)       # PAD maps to the last slot, masked below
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

    # ------------------------------------------------------------------------------------------------ fit
    def _training_windows(self, train):
        """(U, lengths, gaps) of all training sequences; the longest already windowed prefix is copied, not redone (the
        feedback rounds only append sequences)."""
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

    def fit(self, train, validation):
        """train / validation: lists of (syscall names, times in ns or None) of benign sequences; validation stops the VAE."""
        s = self.s
        rng = np.random.default_rng(s.seed)
        U, lengths, gaps = self._training_windows(train)
        known = distinct(U)
        uniq, _, counts = known
        self.bypass = set(map(bytes, uniq[counts >= s.bypass_min].astype(np.int32)))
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
        self.stats = dict(training_windows=n_windows, bypass_rows=len(self.bypass), patterns=len(self.patterns), features=int(Z.shape[1]))
        del Z, V
        self.set_scale()
        return self

    def train_vae(self, Z, V):
        import torch
        torch.manual_seed(self.s.seed)
        torch.set_num_threads(self.s.threads)
        s = self.s
        self.vae = self.build(Z.shape[1])
        opt = torch.optim.Adam(self.vae.parameters(), lr=s.lr, weight_decay=s.weight_decay)
        X, Vt = torch.tensor(Z), torch.tensor(V)
        best, bad, state, self.history = math.inf, 0, None, []

        def loss_of(x, sample=True):
            r, mu, logvar = self.vae(x, sample)
            kl = -0.5 * (1 + logvar - mu ** 2 - logvar.exp()).sum(1)
            return (((r - x) ** 2).sum(1) + kl).mean()
        for _ in range(s.epochs):
            self.vae.train()
            for idx in torch.randperm(len(X)).split(s.batch):
                opt.zero_grad()
                loss_of(X[idx]).backward()
                opt.step()
            self.vae.eval()
            with torch.no_grad():
                v = float(sum(loss_of(b, False) * len(b) for b in Vt.split(8192)) / max(len(Vt), 1))
            self.history.append(v)
            if v < best * (1 - 1e-4):
                best, bad, state = v, 0, {k: t.detach().clone() for k, t in self.vae.state_dict().items()}
            else:
                bad += 1
                if bad >= s.patience:
                    break
        if state:
            self.vae.load_state_dict(state)
        self.vae.eval()

    def build(self, d):
        import torch
        s, nn = self.s, torch.nn

        class VAE(nn.Module):
            def __init__(self):
                super().__init__()
                self.enc = nn.Sequential(nn.Linear(d, s.hidden), nn.SELU(), nn.Dropout(s.dropout), nn.Linear(s.hidden, 2 * s.latent))
                self.dec = nn.Sequential(nn.Linear(s.latent, s.hidden), nn.SELU(), nn.Dropout(s.dropout), nn.Linear(s.hidden, d))

            def forward(self, x, sample=True):
                mu, logvar = self.enc(x).chunk(2, -1)
                z = mu + torch.randn_like(mu) * (0.5 * logvar).exp() if sample else mu
                return self.dec(z), mu, logvar
        return VAE()

    def set_scale(self):
        """Range of each raw component over the scored training windows (over all of them when every window is bypassed)."""
        lows, highs, arrays = [], [], _kept['arrays']
        for everything in (False, True):
            for k in range(0, len(arrays[0]), CHUNK):
                x = self.raw_components(*(a[k:k + CHUNK] for a in arrays), everything=everything)
                if x[2].any():
                    lows.append([c[x[2]].min() for c in x[:2]]); highs.append([c[x[2]].max() for c in x[:2]])
            if lows:
                break
        self.lo, self.hi = np.min(lows, 0), np.max(highs, 0)

    # ------------------------------------------------------------------------------------------------ score
    def raw_components(self, U, lengths, gaps, everything=False):
        """(VAE mean squared error with the latent mean, -score_samples, scored) per window; bypassed windows hold 0."""
        import torch
        scored = np.asarray([everything or bytes(r) not in self.bypass for r in U.astype(np.int32)], bool)
        v, f = np.zeros(len(U)), np.zeros(len(U))
        if scored.any():
            Z = (self.raw_features(U[scored], lengths[scored], gaps[scored]) - self.mu) / self.sd
            out = []
            with torch.no_grad():
                for k in range(0, len(Z), 65536):
                    x = torch.tensor(Z[k:k + 65536])
                    out.append(((self.vae(x, False)[0] - x) ** 2).mean(1).numpy())
            v[scored], f[scored] = np.concatenate(out), -self.forest.score_samples(Z)
        return v, f, scored

    def components(self, U, lengths, gaps):
        """(A_VAE, A_iForest, scored) on [0, 1]; bypassed windows hold 0."""
        v, f, scored = self.raw_components(U, lengths, gaps)
        v, f = (np.where(scored, np.clip((x - lo) / np.maximum(hi - lo, 1e-12), 0, 1), 0.0) for x, lo, hi in zip((v, f), self.lo, self.hi))
        return v, f, scored


# ------------------------------------------------------------------------------------------------ feedback loop

def split_benign(names, seed=1212):
    """(feedback half, threshold half) of the benign validation recordings."""
    names = sorted(names)
    perm = np.random.default_rng(seed).permutation(len(names))
    half = len(names) // 2
    return [names[i] for i in perm[:half]], [names[i] for i in perm[half:]]


def _scores(det, seqs):
    """Per sequence, A with the paper's weight; bypassed windows hold 0."""
    parts = [det.windows(det.encode(n), t) for n, t in seqs]
    if not parts or not sum(len(p[0]) for p in parts):
        return [np.zeros(0) for _ in parts]
    v, f, _ = det.components(*(np.concatenate([p[i] for p in parts]) for i in range(3)))
    return np.split(FEEDBACK_ALPHA * v + (1 - FEEDBACK_ALPHA) * f, np.cumsum([len(p[0]) for p in parts])[:-1])


def algorithm_2(A, t0):
    """Flags of one length in the feedback loop: the threshold follows the unflagged windows only."""
    t, out = t0, np.zeros(len(A), bool)
    for i, a in enumerate(A):
        if a > t:
            out[i] = True
        else:
            t = max(TMIN, BETA * t + (1 - BETA) * a)
    return out


def fit_with_feedback(length, train, sel, feedback, rounds=3, **settings):
    """Model of one window length: fit, append every flagged window of the feedback half as a benign sequence, fit again;
    at most `rounds` times. Returns (model, log)."""
    added, log = [], []
    for r in range(rounds + 1):
        det = DeSFAM(Settings(window=length, **settings)).fit(train + added, sel)
        if r == rounds:
            break
        A = np.concatenate(_scores(det, sel) or [np.zeros(0)])
        t0 = float(np.percentile(A, PCT)) if len(A) else math.inf
        new, seqs = [], 0
        for (names, ts), a in zip(feedback, _scores(det, feedback)):
            fl = algorithm_2(a, t0)
            if fl.any():
                seqs += 1
                b = window_bounds(len(names), det.s.window, det.s.stride)
                new += [(list(names[i:j]), None if ts is None else ts[i:j]) for (i, j), x in zip(b, fl) if x]
        log.append(dict(round=r, t0=t0, flagged_feedback_sequences=seqs, feedback_sequences=len(feedback), appended_windows=len(new)))
        print(dict(length=length, **log[-1]), flush=True)
        if not new:
            break
        added += new
    return det, log


# ------------------------------------------------------------------------------------------------ recordings

def streams(dets, seqs):
    """Per (syscall names, times) of `seqs`, (A, A_VAE, end index, start index) of the windows of every length in stream order
    (window end, then length); A and A_VAE are NaN where the window is bypassed or the model of that length diverged. The
    windows of all sequences are scored in one batch."""
    per = [[] for _ in seqs]
    for rank, det in enumerate(dets.values()):
        parts = [det.windows(det.encode(names), ts) for names, ts in seqs]
        if not sum(len(p[0]) for p in parts):
            continue
        v, f, scored = det.components(*(np.concatenate([p[i] for p in parts]) for i in range(3)))
        bad = ~scored | ~np.isfinite(v) | ~np.isfinite(f)
        v[bad] = f[bad] = np.nan
        cut = np.cumsum([len(p[0]) for p in parts])[:-1]
        for cols, p, a, b in zip(per, parts, np.split(ALPHA * v + (1 - ALPHA) * f, cut), np.split(v, cut)):
            cols.append((a, b, p[4], p[3], np.full(len(a), rank)))
    out = []
    for cols in per:
        if not cols:
            out.append((np.zeros(0), np.zeros(0), np.zeros(0, int), np.zeros(0, int)))
            continue
        A, v, ends, starts, rank = (np.concatenate(c) for c in zip(*cols))
        o = np.lexsort((rank, ends))
        out.append((A[o], v[o], ends[o], starts[o]))
    return out


def first_threshold(streams):
    """T0 from the streams of the benign threshold half, all lengths pooled; the floor when no window was scored."""
    v = np.concatenate([s[1] for s in streams])
    v = v[np.isfinite(v)]
    return float(np.percentile(v, PCT)) if len(v) else TMIN


def judge(A, t0, floor_start=False):
    """Flags of one recording's windows; the recording is an attack when their mean is at least K."""
    out, T = np.zeros(len(A), bool), max(t0, TMIN) if floor_start else t0
    for i, a in enumerate(A.tolist()):
        if a == a:                                                    # bypassed windows are neither flagged nor used
            out[i] = a > T
            T = max(TMIN, BETA * T + (1 - BETA) * a)
    return out
