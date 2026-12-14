"""DeSFAM re-implemented (Zehra et al., IEEE Access 13, 2025, doi:10.1109/ACCESS.2025.3592192): the SyscallAD detector of
phase 2, the MITRE risk score of phase 3 and a syscall allow-list learnt from normal data. No code was published; every
choice where the paper is open is registered in amendment 8 of baseline-comparison-v1 and its later amendments (protocol/).

SyscallAD (section IV.D):
 - windows of 15 syscalls, stride 3; a sequence shorter than 15 is one window;
 - features per window: share of each of 10 functional groups (groups.py), mean / std / max of the gaps between
   consecutive syscalls (0 without timestamps, as on DongTing), share of the window covered by PrefixSpan patterns mined
   on benign training windows; standardised with the benign training mean and deviation;
 - a window seen at least `bypass_min` times among the benign training windows is benign without scoring (score 0);
 - VAE 32-8-32 (SELU, dropout 0.2, L2) and Isolation Forest (contamination 0.02) trained on benign training windows;
 - A = alpha * A_VAE + (1 - alpha) * A_iForest, each component divided by its 99.5th percentile on the training windows;
 - own threshold: 99.5th percentile of A on benign validation windows (EMA variant in ema_flags()).
Modes: 'syscallad'; 'risk' (sum of Table 2 severities per window, block at 8); 'profile' (window holds a syscall never seen
in training).
"""
# DeSFAM cài lại: SyscallAD (VAE + iForest trên đặc trưng cửa sổ 15 syscall), điểm rủi ro MITRE, danh sách syscall cho phép.
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import math

import numpy as np

from baselines.desfam.groups import GROUPS, SEVERITY, group_index

PAD = -1


@dataclass
class Settings:
    mode: str = 'syscallad'      # syscallad | risk | profile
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
    alpha: float = .7
    pct: float = 99.5
    beta: float = .9             # EMA update (equation 3)
    t_min: float = .5
    block: float = 8.            # risk mode: block level of equation 8
    device: str = 'cpu'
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


class DeSFAM:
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
        return [rec.syscall[i] for i in idx], rec.ts[idx]

    def windows(self, ids, ts):
        """(U, lengths, gaps (M, 3), start index, end index) of a sequence's windows."""
        b = window_bounds(len(ids), self.s.window, self.s.stride)
        M, W = len(b), self.s.window
        U = np.full((M, W), PAD, np.int64)
        lengths = np.empty(M, np.int64)
        gaps = np.zeros((M, 3))
        for k, (a, e) in enumerate(b):
            U[k, :e - a] = ids[a:e]
            lengths[k] = e - a
            if ts is not None and e - a > 1:
                d = np.diff(ts[a:e]) / 1e9
                gaps[k] = d.mean(), d.std(), d.max()
        starts = np.asarray([a for a, _ in b], np.int64)
        ends = np.asarray([e for _, e in b], np.int64)
        return U, lengths, gaps, starts, ends

    def raw_features(self, U, lengths, gaps):
        grp = np.asarray(self.group + [len(GROUPS) - 1], np.int64)       # PAD maps to the last slot, masked below
        G = grp[np.where(U == PAD, len(self.group), U)]
        valid = U != PAD
        share = np.stack([((G == g) & valid).sum(1) for g in range(len(GROUPS))], 1) / np.maximum(lengths, 1)[:, None]
        uniq, inv = np.unique(U, axis=0, return_inverse=True)
        ulen = (uniq != PAD).sum(1)
        cov = pattern_coverage(uniq, ulen, self.patterns)[inv.ravel()]
        return np.column_stack([share, gaps, cov]).astype(np.float32)

    # ------------------------------------------------------------------------------------------------ fit
    def fit(self, training, stopping=()):
        """Compare-detectors interface: training() yields events.Recording of normal data."""
        return self.fit_sequences([self.sequence(r) for r in training()])

    def fit_sequences(self, train, validation=()):
        """train / validation: lists of (syscall names, times in ns or None) of benign sequences."""
        s = self.s
        rng = np.random.default_rng(s.seed)
        enc = [(self.encode(n), t) for n, t in train]
        self.allowed = {k for ids, _ in enc for k in set(ids.tolist())}
        if s.mode != 'syscallad':
            self.stats = dict(syscalls=len(self.allowed))
            return self
        parts = [self.windows(ids, t) for ids, t in enc]
        U = np.concatenate([p[0] for p in parts])
        lengths = np.concatenate([p[1] for p in parts])
        gaps = np.concatenate([p[2] for p in parts])
        rows = Counter(map(bytes, U.astype(np.int32)))
        self.bypass = {r for r, c in rows.items() if c >= s.bypass_min}
        from prefixspan import PrefixSpan
        pick = rng.choice(len(U), min(len(U), s.mine_windows), replace=False)
        db = [[int(x) for x in U[i, :lengths[i]]] for i in pick]
        ps = PrefixSpan(db)
        ps.minlen, ps.maxlen = s.minlen, s.maxlen
        self.patterns = [tuple(p) for _, p in ps.frequent(max(1, math.ceil(s.minsup * len(db))))]
        X = self.raw_features(U, lengths, gaps)
        self.mu, self.sd = X.mean(0), X.std(0)
        self.sd[self.sd == 0] = 1
        Z = (X - self.mu) / self.sd
        if validation:
            vparts = [self.windows(self.encode(n), t) for n, t in validation]
            V = (self.raw_features(np.concatenate([p[0] for p in vparts]), np.concatenate([p[1] for p in vparts]),
                                   np.concatenate([p[2] for p in vparts])) - self.mu) / self.sd
        else:
            hold = rng.random(len(Z)) < .1
            V, Z = Z[hold], Z[~hold]
        self.train_vae(Z, V)
        from sklearn.ensemble import IsolationForest
        self.forest = IsolationForest(n_estimators=s.trees, contamination=s.contamination, random_state=s.seed,
                                      n_jobs=s.threads).fit(Z)
        a_vae, a_if = self.components(Z)
        self.c_vae = float(np.percentile(a_vae, s.pct)) or 1.0
        self.c_if = float(np.percentile(a_if, s.pct)) or 1.0
        self.stats = dict(training_windows=int(len(U)), bypass_rows=len(self.bypass), patterns=len(self.patterns),
                          syscalls=len(self.allowed), features=int(X.shape[1]))
        return self

    def train_vae(self, Z, V):
        import torch
        torch.manual_seed(self.s.seed)
        torch.set_num_threads(self.s.threads)
        s, nn = self.s, torch.nn
        d = Z.shape[1]

        class VAE(nn.Module):
            def __init__(self):
                super().__init__()
                self.enc = nn.Sequential(nn.Linear(d, s.hidden), nn.SELU(), nn.Dropout(s.dropout), nn.Linear(s.hidden, 2 * s.latent))
                self.dec = nn.Sequential(nn.Linear(s.latent, s.hidden), nn.SELU(), nn.Dropout(s.dropout), nn.Linear(s.hidden, d))

            def forward(self, x, sample=True):
                mu, logvar = self.enc(x).chunk(2, -1)
                z = mu + torch.randn_like(mu) * (0.5 * logvar).exp() if sample else mu
                return self.dec(z), mu, logvar

        dev = torch.device(s.device)
        self.vae = VAE().to(dev)
        opt = torch.optim.Adam(self.vae.parameters(), lr=s.lr, weight_decay=s.weight_decay)
        X, Vt = torch.tensor(Z).to(dev), torch.tensor(V).to(dev)
        best, bad, state, self.history = math.inf, 0, None, []

        def loss_of(x, sample=True):
            r, mu, logvar = self.vae(x, sample)
            kl = -0.5 * (1 + logvar - mu ** 2 - logvar.exp()).sum(1)
            return (((r - x) ** 2).sum(1) + kl).mean()
        for _ in range(s.epochs):
            self.vae.train()
            for idx in torch.randperm(len(X), device=dev).split(s.batch):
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

    def components(self, Z):
        """(A_VAE, A_iForest) of standardised windows: reconstruction MSE with the latent mean; -score_samples."""
        import torch
        dev = torch.device(self.s.device)
        out = []
        with torch.no_grad():
            for k in range(0, len(Z), 65536):
                x = torch.tensor(Z[k:k + 65536]).to(dev)
                out.append(((self.vae(x, False)[0] - x) ** 2).mean(1).cpu().numpy())
        a_vae = np.concatenate(out) if out else np.zeros(0)
        a_if = -self.forest.score_samples(Z) if len(Z) else np.zeros(0)
        return a_vae, a_if

    # ------------------------------------------------------------------------------------------------ score
    def window_scores(self, names, ts=None):
        """(A, starts, ends, scored) of a sequence's windows; `scored` is False for bypassed windows."""
        ids = self.encode(names)
        U, lengths, gaps, starts, ends = self.windows(ids, ts)
        if len(U) == 0:
            return np.zeros(0), starts, ends, np.zeros(0, bool)
        s = self.s
        if s.mode == 'risk':
            sev = np.asarray([SEVERITY.get(n, 0) for n in sorted(self.ids, key=lambda n: self.ids[n])] + [0], float)
            return sev[np.where(U == PAD, len(self.ids), U)].sum(1), starts, ends, np.ones(len(U), bool)
        if s.mode == 'profile':
            ok = np.zeros(len(self.ids) + 1, bool)
            ok[list(self.allowed)] = True
            ok[-1] = True                                    # PAD
            return (~ok[np.where(U == PAD, len(self.ids), U)]).any(1).astype(float), starts, ends, np.ones(len(U), bool)
        v, f, scored = self.scaled_components(U, lengths, gaps)
        return s.alpha * v + (1 - s.alpha) * f, starts, ends, scored

    def scaled_components(self, U, lengths, gaps):
        """(A_VAE / c_VAE, A_iForest / c_iForest, scored) per window; both are 0 on bypassed windows."""
        scored = np.asarray([bytes(r) not in self.bypass for r in U.astype(np.int32)], bool)
        v, f = np.zeros(len(U)), np.zeros(len(U))
        if scored.any():
            Z = (self.raw_features(U[scored], lengths[scored], gaps[scored]) - self.mu) / self.sd
            a_vae, a_if = self.components(Z)
            v[scored], f[scored] = a_vae / self.c_vae, a_if / self.c_if
        return v, f, scored

    def score(self, rec):
        """Compare-detectors interface: [[end time s, score, start time s]] of the recording's windows, and counts."""
        names, ts = self.sequence(rec)
        A, starts, ends, scored = self.window_scores(names, ts)
        if len(A) == 0:
            return np.zeros((0, 3)), dict(events=len(rec), windows=0, unfiltered=0)
        out = np.column_stack([ts[ends - 1] / 1e9, A, ts[starts] / 1e9])
        return out, dict(events=len(rec), windows=int(len(A)), unfiltered=int(scored.sum()))

    def own_threshold(self, validation_scores):
        if self.s.mode == 'risk':
            return self.s.block - 1e-9                      # block at 8 or more; the scoring rule is 'score > threshold'
        if self.s.mode == 'profile':
            return .5
        a = np.concatenate([v[:, 1] for v in validation_scores if len(v)] or [np.zeros(0)])
        return float(np.percentile(a, self.s.pct)) if len(a) else math.inf

    def ema_flags(self, A, t0):
        """Equation 3: the threshold follows an EMA of the scores of unflagged windows, never below t_min."""
        t, out = t0, np.zeros(len(A), bool)
        for i, a in enumerate(A):
            if a > t:
                out[i] = True
            else:
                t = max(self.s.t_min, self.s.beta * t + (1 - self.s.beta) * a)
        return out
