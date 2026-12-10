"""FedMon re-implemented (Zehra et al., arXiv:2510.10126, 2025): per-window features of a container's syscalls, a
variational autoencoder trained by federated averaging across clients, a local Isolation Forest on the VAE embedding,
and a combined score. The paper defines none of the features, the window, the architecture, the score combination or
the threshold; the choices are in baselines/fedmon/CHOICES.md.

Window features (0.5 s, the decision cadence of Pulse): syscall-name frequencies, log event count, mean and standard
deviation of the log inter-event gaps, and syscall-type 3-grams hashed into 256 buckets (frequencies).
Score of a window: mean of the VAE reconstruction error and the Isolation Forest score of its client, each scaled by its
50th and 99th percentile on that client's training windows.
"""
# FedMon cài lại: đặc trưng theo cửa sổ 0,5 s, VAE học liên kết (FedAvg), Isolation Forest cục bộ, điểm gộp.
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import zlib

import numpy as np

BUCKETS = 256


@dataclass
class Settings:
    window_s: float = .5            # window length (the paper gives none; Pulse decides every 0.5 s)
    clients: int = 3
    mode: str = 'federated'          # federated | centralized | local
    latent: int = 16
    hidden: int = 128
    rounds: int = 20
    local_epochs: int = 1
    batch: int = 64
    lr: float = 1e-3
    trees: int = 200
    percentile: float = 99.0         # own threshold: this percentile of the validation window scores
    threads: int = 2
    seed: int = 0


def client_of(name: str, clients: int) -> int:
    return zlib.crc32(name.encode()) % clients


class FedMon:
    def __init__(self, settings: Settings | None = None):
        self.s = settings or Settings()

    def windows(self, rec):
        """(window end times s, feature matrix) of a recording."""
        if not len(rec):
            return np.zeros(0), np.zeros((0, self.dim))
        width = int(self.s.window_s * 1e9)
        w = rec.ts // width
        ends, inv = np.unique(w, return_inverse=True)
        names = np.fromiter((self.names.get(x, 0) for x in rec.syscall), np.int64, len(rec))
        hist = np.zeros((len(ends), len(self.names) + 1))
        np.add.at(hist, (inv, names), 1)
        count = hist.sum(1, keepdims=True)
        gaps = np.log1p(np.diff(rec.ts, prepend=rec.ts[0]).astype(np.float64))
        g1 = np.bincount(inv, gaps, len(ends)) / count[:, 0]
        g2 = np.sqrt(np.maximum(np.bincount(inv, gaps ** 2, len(ends)) / count[:, 0] - g1 ** 2, 0))
        tri = np.zeros((len(ends), BUCKETS))
        if len(names) >= 3:
            h = (names[:-2] * 1000003 + names[1:-1] * 10007 + names[2:]) % BUCKETS
            np.add.at(tri, (inv[2:], h), 1)
        tri /= np.maximum(tri.sum(1, keepdims=True), 1)
        x = np.column_stack([hist / count, np.log1p(count), g1 / 20, g2 / 20, tri])
        return (ends + 1) * width / 1e9, x.astype(np.float32)

    # ------------------------------------------------------------------------------------------------ fit
    def fit(self, training):
        """training: callable returning a fresh iterable of events.Recording (two passes); each recording goes to a
        client by a hash of its name."""
        import torch
        torch.manual_seed(self.s.seed)
        torch.set_num_threads(self.s.threads)
        names = Counter()
        for r in training():
            names.update(r.syscall)
        self.names = {k: i + 1 for i, (k, _) in enumerate(names.most_common())}
        self.dim = len(self.names) + 1 + 3 + BUCKETS
        data = [[] for _ in range(self.s.clients)]
        for r in training():
            data[client_of(r.name, self.s.clients)].append(self.windows(r)[1])
        data = [np.concatenate(d) if d else np.zeros((0, self.dim), np.float32) for d in data]
        if self.s.mode == 'centralized':
            nets = [self.train_central(np.concatenate(data), torch)] * self.s.clients
        elif self.s.mode == 'federated':
            nets = [self.train_federated(data, torch)] * self.s.clients
        else:
            nets = [self.train_central(d, torch) if len(d) else None for d in data]
            nets = [n or next(m for m in nets if m) for n in nets]
        from sklearn.ensemble import IsolationForest
        self.nets, self.forests, self.scales = nets, [], []
        everything = np.concatenate(data)
        for k, d in enumerate(data):
            d = d if len(d) >= 50 else everything
            z = self.embed(nets[k], d, torch)
            forest = IsolationForest(n_estimators=self.s.trees, random_state=self.s.seed).fit(z)
            rec, iso = self.recon(nets[k], d, torch), -forest.score_samples(z)
            self.forests.append(forest)
            self.scales.append([np.percentile(rec, [50, 99]), np.percentile(iso, [50, 99])])
        self.stats = dict(windows=[len(d) for d in data], dim=self.dim, mode=self.s.mode)
        return self

    def net(self, torch):
        nn, d, h, z = torch.nn, self.dim, self.s.hidden, self.s.latent

        class VAE(nn.Module):
            def __init__(self):
                super().__init__()
                self.enc = nn.Sequential(nn.Linear(d, h), nn.ReLU(), nn.Linear(h, h // 2), nn.ReLU())
                self.mu, self.logvar = nn.Linear(h // 2, z), nn.Linear(h // 2, z)
                self.dec = nn.Sequential(nn.Linear(z, h // 2), nn.ReLU(), nn.Linear(h // 2, h), nn.ReLU(), nn.Linear(h, d))

            def forward(self, x):
                e = self.enc(x)
                mu, lv = self.mu(e), self.logvar(e)
                y = mu + torch.randn_like(mu) * torch.exp(.5 * lv) if self.training else mu
                return self.dec(y), mu, lv
        return VAE()

    def epoch(self, net, x, torch, opt):
        net.train()
        for idx in torch.randperm(len(x)).split(self.s.batch):
            b = x[idx]
            y, mu, lv = net(b)
            loss = ((y - b) ** 2).sum(1).mean() + (-.5 * (1 + lv - mu ** 2 - lv.exp()).sum(1)).mean()
            opt.zero_grad(); loss.backward(); opt.step()
        net.eval()

    def train_central(self, d, torch):
        net = self.net(torch)
        opt = torch.optim.Adam(net.parameters(), lr=self.s.lr)
        x = torch.tensor(d)
        for _ in range(self.s.rounds * self.s.local_epochs):
            self.epoch(net, x, torch, opt)
        return net

    def train_federated(self, data, torch):
        """FedAvg: every round each client trains the global weights for local_epochs, the server averages them weighted
        by the clients' window counts (Flower's FedAvg rule)."""
        glob = self.net(torch)
        xs = [torch.tensor(d) for d in data]
        weights = np.asarray([len(d) for d in data], float)
        for _ in range(self.s.rounds):
            states = []
            for x in xs:
                if not len(x):
                    states.append(None); continue
                local = self.net(torch)
                local.load_state_dict(glob.state_dict())
                opt = torch.optim.Adam(local.parameters(), lr=self.s.lr)
                for _ in range(self.s.local_epochs):
                    self.epoch(local, x, torch, opt)
                states.append(local.state_dict())
            keep = [(s, w) for s, w in zip(states, weights) if s is not None]
            total = sum(w for _, w in keep)
            glob.load_state_dict({k: sum(s[k] * (w / total) for s, w in keep) for k in keep[0][0]})
        glob.eval()
        return glob

    def embed(self, net, x, torch):
        with torch.no_grad():
            return net(torch.tensor(x))[1].numpy()

    def recon(self, net, x, torch):
        with torch.no_grad():
            return ((net(torch.tensor(x))[0] - torch.tensor(x)) ** 2).sum(1).numpy()

    # ------------------------------------------------------------------------------------------------ detect
    def score(self, rec):
        import torch
        torch.set_num_threads(self.s.threads)
        ends, x = self.windows(rec)
        if not len(ends):
            return np.zeros((0, 2)), dict(events=0, windows=0)
        k = client_of(rec.name, self.s.clients)
        net, forest, (rs, is_) = self.nets[k], self.forests[k], self.scales[k]
        rec_err, iso = self.recon(net, x, torch), -forest.score_samples(self.embed(net, x, torch))
        s = ((rec_err - rs[0]) / max(rs[1] - rs[0], 1e-9) + (iso - is_[0]) / max(is_[1] - is_[0], 1e-9)) / 2
        return np.column_stack([ends, s]), dict(events=len(rec), windows=len(ends))

    def own_threshold(self, validation_scores):
        x = np.concatenate([a[:, 1] for a in validation_scores if len(a)] or [np.zeros(1)])
        return float(np.percentile(x, self.s.percentile))
