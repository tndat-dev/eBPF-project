"""U-SCAD re-implemented (Ye et al., Future Internet 17(5):218, 2025): two filters mined without labels, Syscall2vec,
a reconstruction model, a POT threshold. Choices for what the paper leaves open: baselines/uscad/CHOICES.md.

Fit (normal recordings of one application):
 1. pass over the training recordings: distinct parameter texts, vocabularies, numeric ranges, counts of 16-event
    syscall-type sequences per container, and a reservoir of 256-event training windows;
 2. templates (Drain3) + fastText; Syscall2vec of the reservoir windows; the reconstruction model is trained on them
    with random masking of the syscall type;
 3. rule decision: a sequence rule is a 16-type sequence among the most frequent ones (together 90 % of all sequences)
    whose positions' reconstruction loss is below the 60th percentile; a single-point rule is a template seen at least
    `min_count` times in at least `min_recordings` recordings whose events' loss is below the same percentile.
Detection: an event is filtered when its 16-type sequence is a sequence rule, else when its template is a single-point
rule. A 256-event window ending at every 128th event (and at the last event) is analysed when it holds an unfiltered
event (the paper's filter window of 128 with the events before and after); its score is the largest per-event
reconstruction error, its time the time of its last event.
"""
# U-SCAD cài lại: lọc theo chuỗi 16 loại syscall và theo template tham số, Syscall2vec, Transformer tái tạo có che, ngưỡng POT.
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
import math
import os
import tempfile

import numpy as np

from baselines.pot import pot_threshold
from baselines.uscad.templates import Templates

NUMERIC = 5


@dataclass
class Settings:
    window: int = 256            # Table 6 max_window_size
    stride: int = 128            # section 5.3 filter window
    sequence: int = 16           # section 3.3.2
    coverage: float = .9         # "within the 90th percentile" of sequence frequency
    accept: float = 60.          # loss percentile of the rule decision (sections 3.3.2, 3.4.1)
    min_count: int = 10
    min_recordings: int = 2
    fasttext_dim: int = 50       # Table 6 (section 3.4.2 says 100)
    d_model: int = 512           # Table 6 input dimension
    layers: int = 3
    heads: int = 8
    ff: int = 512
    mask: float = .15
    train_windows: int = 3000
    batch: int = 16
    epochs: int = 20
    lr: float = 1e-4
    patience: int = 3
    score: str = 'window'        # window: ||O - I|| of the window (paper); event: largest per-event error
    decode: str = 'teacher'      # scoring: teacher = decoder sees the true previous events; free = it sees its own outputs (section 3.4.3 "iterates")
    params: bool = True          # False: one-hot syscall type only (the paper's ablation, Table 9)
    filtering: bool = True       # False: every window is analysed
    q: float = 1e-4              # POT risk (SPOT default)
    level: float = .98
    threads: int = 4
    seed: int = 0
    device: str = 'cpu'          # 'cuda': version 3 on the host GPU; same method, other hardware
    train_all: bool = False      # True: every epoch, one window per `stride` block of every training recording at a random
                                 # offset (the paper trains on all sequences); False: the fixed reservoir of `train_windows`
    batch_score: int = 32        # windows per model call when scoring
    unit_vectors: bool = False   # True: word vectors divided by their norm before the mean, as the fastText library does (amendment 40)
    per_field: bool = False      # True: a template and a variable vector per structural field (Figure 5), not one pair for the joined text


class Vocab:
    def __init__(self, counts: Counter, cap=None):
        keys = [k for k, _ in counts.most_common(cap)]
        self.index = {k: i + 1 for i, k in enumerate(keys)}       # 0 = unknown / absent
        self.size = len(keys) + 1

    def ids(self, values):
        g = self.index.get
        return np.fromiter((g(v, 0) for v in values), np.int64, len(values))


def gram_keys(type_ids: np.ndarray, n: int) -> np.ndarray:
    """Key of the n-type sequence ending at each event (first n-1 events: -1); types are bytes, as the paper's 0-255."""
    out = np.full(len(type_ids), -1, np.int64)
    if len(type_ids) >= n:
        b = np.minimum(type_ids, 255).astype(np.uint64)
        h = np.zeros(len(type_ids) - n + 1, np.uint64)
        for k in range(n):                                       # polynomial hash of the window (Rabin-Karp form)
            h = h * np.uint64(1099511628211) + b[k:len(b) - n + 1 + k]
        out[n - 1:] = (h >> np.uint64(1)).astype(np.int64)
    return out


class USCAD:
    def __init__(self, settings: Settings | None = None):
        self.s = settings or Settings()

    # ------------------------------------------------------------------------------------------------ features
    def type_ids(self, rec):
        return self.types.ids(rec.syscall)

    def features(self, rec, idx: np.ndarray) -> np.ndarray:
        """Syscall2vec of the events ``idx`` of a recording: one-hot type, direction, fd type, mode; signed normalised
        numbers; template + variable fastText vectors (section 3.4.2, Table 1)."""
        n = len(idx)
        t = self.types.ids([rec.syscall[i] for i in idx])
        parts = [np.eye(self.types.size, dtype=np.float32)[t]]
        if self.s.params:
            parts.append(np.eye(2, dtype=np.float32)[rec.direction[idx]])
            parts.append(np.eye(self.fdtypes.size, dtype=np.float32)[self.fdtypes.ids([rec.fd_type[i] for i in idx])])
            parts.append(np.eye(self.modes.size, dtype=np.float32)[self.modes.ids([rec.mode[i] for i in idx])])
            x = rec.numeric[idx]
            ok = np.isfinite(x)
            sign = np.where(ok, (x < 0).astype(np.float32), 0)
            mag = np.where(ok, np.minimum(np.abs(np.nan_to_num(x)) / self.scale, 1.0), 0)
            parts.append(np.column_stack([sign, mag]).astype(np.float32))
            if self.s.per_field:
                parts.append(np.stack([self.fields_vector(rec.fields[i]) for i in idx]) if n else np.zeros((0, 2 * self.s.fasttext_dim * len(self.fields)), np.float32))
            else:
                parts.append(np.stack([self.templates.vector(rec.text[i]) for i in idx]) if n else np.zeros((0, 2 * self.s.fasttext_dim), np.float32))
        return np.concatenate(parts, 1)

    def fields_vector(self, values):
        """Template and variable vector of every structural field, one pair after the other."""
        hit = self.fields_memo.get(values)
        if hit is None:
            hit = self.fields_memo[values] = np.concatenate([t.vector(v) for t, v in zip(self.fields, values, strict=True)])
        return hit

    # ------------------------------------------------------------------------------------------------ fit
    def fit(self, training, stopping=()):
        """training: callable returning an iterable of events.Recording (one pass); stopping: recordings kept for the
        early stopping of the model."""
        import torch
        reservoir, x, stop, seq, seen, rng = self.prepare(training, stopping)
        store = self.training_store(training) if self.s.train_all else None
        self.train_model(x, stop, torch, store, rng)
        return self.finish_fit(reservoir, x, seq, seen, torch, store, rng)

    def prepare(self, training, stopping=()):
        """First part of fit(), without the network: vocabularies, templates and the training and stopping windows."""
        import torch
        torch.manual_seed(self.s.seed)
        torch.set_num_threads(self.s.threads)
        rng = np.random.default_rng(self.s.seed)
        types, fdt, modes, texts, text_recs, text_events, seq = Counter(), Counter(), Counter(), {}, Counter(), Counter(), Counter()
        absmax = np.zeros(NUMERIC)
        reservoir, seen = [], 0
        type_index, values = {}, []                               # values: distinct texts of each structural field, first-seen order
        for r in training():
            types.update(r.syscall); fdt.update(r.fd_type); modes.update(r.mode)
            here = Counter(r.text)
            text_events.update(here)
            for t in here:
                texts.setdefault(t, len(texts))
                text_recs[t] += 1
            if self.s.per_field:
                for f in dict.fromkeys(r.fields):
                    values = values or [{} for _ in f]
                    for d, v in zip(values, f, strict=True):
                        if v:
                            d.setdefault(v)
            absmax = np.fmax(absmax, np.fmax.reduce(np.abs(r.numeric), axis=0)) if len(r) else absmax
            ids = np.fromiter((type_index.setdefault(x, len(type_index) + 1) for x in r.syscall), np.int64, len(r))
            u, c = np.unique(gram_keys(ids, self.s.sequence), return_counts=True)
            seq.update(dict(zip(u.tolist(), c.tolist())))
            for end in self.window_ends(len(r)):
                seen += 1
                w = (r, max(0, end - self.s.window), end)
                if len(reservoir) < self.s.train_windows:
                    reservoir.append(self.compact(w))
                else:
                    j = rng.integers(seen)
                    if j < self.s.train_windows:
                        reservoir[j] = self.compact(w)
        seq.pop(-1, None)
        self.type_index = type_index
        self.types, self.fdtypes, self.modes = Vocab(types), Vocab(fdt, 30), Vocab(modes, 30)
        self.scale = np.where(np.isfinite(absmax) & (absmax > 0), absmax, 1.0)
        self.templates = Templates(dim=self.s.fasttext_dim, seed=self.s.seed, unit=self.s.unit_vectors)
        self.templates.learn(sorted(texts, key=texts.get))          # also the templates of the single-event rules
        self.fields, self.fields_memo = [self.templates.of_field(d) for d in values], {}
        self.text_counts = {t: (text_recs[t], text_events[t]) for t in texts}
        x = np.zeros((0, self.s.window, 0), np.float32)
        for i, w in enumerate(reservoir):                         # one array, no second copy of the training windows
            f = self.window_matrix(w)
            if not i:
                shape, folder = (len(reservoir), *f.shape), os.environ.get('USCAD_WINDOWS_DIR')      # on disk where RAM is short
                x = np.memmap(tempfile.TemporaryFile(dir=folder), np.float32, 'w+', shape=shape) if folder else np.empty(shape, np.float32)
            x[i] = f
        from itertools import islice                               # first 500 windows, built lazily
        stop = list(islice((self.window_matrix(self.compact((r, max(0, e - self.s.window), e))) for r in stopping
                            for e in self.window_ends(len(r))), 500))
        return reservoir, x, stop, seq, seen, rng

    def finish_fit(self, reservoir, x, seq, seen, torch, store=None, rng=None):
        """Last part of fit(), after train_model: the filtering rules and the counts."""
        self.decide_rules(reservoir, x, seq, torch)
        self.stats = dict(training_windows=len(x) if store is None else len(self.epoch_windows(store, rng)), windows_seen=seen, types=self.types.size, templates=len(self.templates.clusters),
                          sequence_rules=len(self.seq_rules), point_rules=len(self.point_rules), dim=int(x.shape[2]))
        return self

    def window_ends(self, n):
        if n == 0:
            return []
        ends = list(range(self.s.window, n + 1, self.s.stride)) or [n]
        if ends[-1] != n:
            ends.append(n)
        return ends

    def training_store(self, training):
        """Syscall2vec of every event of every training recording (float16, one array per recording), for train_all."""
        store = []
        for r in training():
            if len(r):
                store.append(np.concatenate([self.features(r, np.arange(a, min(a + 65536, len(r)))).astype(np.float16)
                                             for a in range(0, len(r), 65536)]))
        return store

    def epoch_windows(self, store, rng):
        """(recording, start, end) of one window per `stride` block of every stored recording, at a random offset."""
        out, W, s = [], self.s.window, self.s.stride
        for i, f in enumerate(store):
            n = len(f)
            if n <= W:
                out.append((i, 0, n))
                continue
            off = int(rng.integers(s))
            out.extend((i, e - W, e) for e in range(W + off, n + 1, s))
        return out

    def pad(self, f):
        """Front-pad a window's features to the window length by repeating its first event (replication padding)."""
        if len(f) < self.s.window:
            f = np.concatenate([np.repeat(f[:1], self.s.window - len(f), 0), f])
        return f

    @staticmethod
    def compact(w):
        """A training window kept as a small recording slice (the vocabularies are not known yet). The arrays are
        copied: a numpy view would keep the whole recording alive while the window sits in the reservoir."""
        r, a, b = w
        from baselines.events import Recording
        c = lambda v: v[a:b].copy() if isinstance(v, np.ndarray) else v[a:b]
        return Recording(r.name, c(r.ts), c(r.tid), c(r.syscall), c(r.direction), c(r.fd_type), c(r.mode),
                         c(r.numeric), c(r.text), None if r.fields is None else c(r.fields))

    def window_matrix(self, r):
        """Features of a window, front-padded to the window length by repeating the first event (replication padding)."""
        return self.pad(self.features(r, np.arange(len(r))))

    def build(self, dim, torch):
        """Encoder-decoder of section 3.4.3 and Figure 5 with the sizes of Table 6: the encoder blocks compress the window
        into one vector; the decoder blocks combine it with the target sequence generated so far (the window shifted by
        one event, causal attention) and reconstruct each event. The compressed vector is the bottleneck, so the model
        cannot copy its input."""
        s = self.s
        nn = torch.nn

        class Net(nn.Module):
            def __init__(self):
                super().__init__()
                self.inp_enc, self.inp_dec = nn.Linear(dim, s.d_model), nn.Linear(dim, s.d_model)
                self.pos = nn.Parameter(torch.zeros(1, s.window, s.d_model))
                self.enc = nn.TransformerEncoder(nn.TransformerEncoderLayer(s.d_model, s.heads, s.ff, dropout=0.1, batch_first=True),
                                                 s.layers, enable_nested_tensor=False)
                self.dec = nn.TransformerDecoder(nn.TransformerDecoderLayer(s.d_model, s.heads, s.ff, dropout=0.1, batch_first=True),
                                                 s.layers)
                self.out = nn.Linear(s.d_model, dim)
                self.register_buffer('mask', nn.Transformer.generate_square_subsequent_mask(s.window), persistent=False)

            def forward(self, x, target=None):
                n = x.shape[1]
                z = self.enc(self.inp_enc(x) + self.pos[:, :n]).mean(1, keepdim=True)          # compressed vector
                t = x if target is None else target
                prev = torch.cat([torch.zeros_like(t[:, :1]), t[:, :-1]], 1)                   # target sequence so far
                h = self.dec(self.inp_dec(prev) + self.pos[:, :n], z, tgt_mask=self.mask[:n, :n], tgt_is_causal=True)
                return self.out(h)

            def generate(self, x):
                """Reconstruction where the decoder is fed its own previous outputs, one event after the other (section
                3.4.3: "combines the compressed vector with the previously generated target sequence. This process
                iterates"). Same weights as forward(); self-attention keys and values are cached, and the cross-attention
                to the single compressed vector is a constant per window (softmax over one key is 1). Eval mode only."""
                F = torch.nn.functional
                b, n, _ = x.shape
                d = s.d_model
                z = self.enc(self.inp_enc(x) + self.pos[:, :n]).mean(1, keepdim=True)
                layers = list(self.dec.layers)
                heads = layers[0].self_attn.num_heads
                dh = d // heads
                const = [L.multihead_attn.out_proj(F.linear(z, L.multihead_attn.in_proj_weight[2 * d:],
                                                            L.multihead_attn.in_proj_bias[2 * d:])) for L in layers]
                keys = [x.new_empty(b, heads, n, dh) for _ in layers]
                vals = [x.new_empty(b, heads, n, dh) for _ in layers]
                prev, outs = torch.zeros_like(x[:, :1]), []
                for k in range(n):
                    h = self.inp_dec(prev) + self.pos[:, k:k + 1]
                    for i, L in enumerate(layers):
                        q, kk, vv = (t.view(b, 1, heads, dh).transpose(1, 2)
                                     for t in F.linear(h, L.self_attn.in_proj_weight, L.self_attn.in_proj_bias).chunk(3, -1))
                        keys[i][:, :, k:k + 1], vals[i][:, :, k:k + 1] = kk, vv
                        a = F.scaled_dot_product_attention(q, keys[i][:, :, :k + 1], vals[i][:, :, :k + 1])
                        h = L.norm1(h + L.self_attn.out_proj(a.transpose(1, 2).reshape(b, 1, d)))
                        h = L.norm2(h + const[i])
                        h = L.norm3(h + L.linear2(L.activation(L.linear1(h))))
                    prev = self.out(h)
                    outs.append(prev)
                return torch.cat(outs, 1)
        return Net()

    def train_model(self, x, stop, torch, store=None, rng=None):
        """x: reservoir windows (used when store is None); store: every training recording's features (train_all)."""
        dev = torch.device(self.s.device)
        X = torch.from_numpy(x)
        S = (torch.tensor(np.stack(stop)) if stop else X[:min(len(X), 64)]).to(dev)
        self.net = self.build(X.shape[2], torch).to(dev)
        opt = torch.optim.Adam(self.net.parameters(), lr=self.s.lr)
        nt = self.types.size
        best, bad, state = math.inf, 0, None
        self.history = []
        keep = os.environ.get('USCAD_RESUME')              # file with the state after every epoch: a cut fit goes on from it
        if keep and os.path.exists(keep):
            c = torch.load(keep, map_location=dev, weights_only=True)
            self.net.load_state_dict(c['net']); opt.load_state_dict(c['opt'])
            best, bad, state, self.history = c['best'], c['bad'], c['state'], c['history']
            torch.set_rng_state(c['cpu'].cpu())
            if c['cuda'] is not None:
                torch.cuda.set_rng_state(c['cuda'].cpu())
            if rng is not None:
                rng.bit_generator.state = json.loads(c['rng'])

        def batches():
            if store is None:
                for idx in torch.randperm(len(X)).split(self.s.batch):
                    yield X[idx]
                return
            wins = self.epoch_windows(store, rng)
            order = rng.permutation(len(wins))
            for k in range(0, len(order), self.s.batch):
                yield torch.tensor(np.stack([self.pad(store[i][a:b].astype(np.float32))
                                             for i, a, b in (wins[j] for j in order[k:k + self.s.batch])]))
        while len(self.history) < self.s.epochs and bad < self.s.patience:
            self.net.train()
            for xb in batches():
                xb = xb.to(dev)
                inp = xb.clone()
                m = torch.rand(inp.shape[:2], device=dev) < self.s.mask      # random masking of the syscall type
                inp[..., :nt][m] = 0
                opt.zero_grad()
                ((self.net(inp, inp) - xb) ** 2).mean().backward()
                opt.step()
            self.net.eval()
            with torch.no_grad():
                loss = float(sum(((self.net(b) - b) ** 2).mean() * len(b) for b in S.split(64)) / len(S))
            self.history.append(loss)
            print(f'epoch {len(self.history)} stop-loss {loss:.6f}', flush=True)
            if loss < best * (1 - 1e-3):
                best, bad, state = loss, 0, {k: v.detach().clone() for k, v in self.net.state_dict().items()}
            else:
                bad += 1
            if keep:
                torch.save(dict(net=self.net.state_dict(), opt=opt.state_dict(), best=best, bad=bad, state=state, history=self.history,
                                cpu=torch.get_rng_state(), cuda=torch.cuda.get_rng_state() if dev.type == 'cuda' else None,
                                rng=json.dumps(rng.bit_generator.state) if rng is not None else 'null'), keep + '.part')
                os.replace(keep + '.part', keep)
        if state:
            self.net.load_state_dict(state)
        self.net.eval()

    def errors(self, mats, torch):
        """Per-event reconstruction error of each window (mean squared error over the features); decoding as `decode`."""
        out, B = [], self.s.batch_score
        dev = torch.device(self.s.device)
        run = self.net.generate if self.s.decode == 'free' else self.net
        with torch.no_grad():
            for k in range(0, len(mats), B):
                b = torch.tensor(np.stack(mats[k:k + B])).to(dev)
                out.append(((run(b) - b) ** 2).mean(2).cpu().numpy())
        return np.concatenate(out) if out else np.zeros((0, self.s.window))

    def decide_rules(self, reservoir, x, seq, torch):
        """Rules from the model's per-event losses on the training windows: median loss at most the 60th percentile."""
        err = self.errors(x, torch)
        limit = float(np.percentile(err, self.s.accept)) if err.size else math.inf
        seq_loss, text_loss = {}, {}
        for r, e in zip(reservoir, err):
            e = e[self.s.window - len(r):]                                  # drop the padding
            keys = gram_keys(np.fromiter((self.type_index.get(x, 0) for x in r.syscall), np.int64, len(r)), self.s.sequence)
            for k, v in zip(keys.tolist(), e.tolist()):
                if k != -1:
                    seq_loss.setdefault(k, []).append(v)
            for t, v in zip(r.text, e.tolist()):
                text_loss.setdefault(self.templates.cluster_of(t), []).append(v)
        total, acc, cand = sum(seq.values()), 0, []
        for k, c in seq.most_common():
            if acc >= self.s.coverage * total:
                break
            cand.append(k); acc += c
        self.seq_rules = np.asarray(sorted(k for k in cand if k in seq_loss and np.median(seq_loss[k]) <= limit), np.int64)
        cluster_count, cluster_recs = Counter(), Counter()
        for t, (recs, events) in self.text_counts.items():
            cid = self.templates.cluster_of(t)
            cluster_recs[cid] = max(cluster_recs[cid], recs)          # lower bound of the recordings holding the template
            cluster_count[cid] += events
        self.point_rules = {cid for cid in cluster_count if cid and cluster_count[cid] >= self.s.min_count
                            and cluster_recs[cid] >= self.s.min_recordings and cid in text_loss and np.median(text_loss[cid]) <= limit}
        self.limit = limit

    # ------------------------------------------------------------------------------------------------ detect
    def unfiltered(self, rec) -> np.ndarray:
        if not self.s.filtering:
            return np.ones(len(rec), bool)
        ids = np.fromiter((self.type_index.get(x, 0) for x in rec.syscall), np.int64, len(rec))
        by_seq = np.isin(gram_keys(ids, self.s.sequence), self.seq_rules)
        keep = ~by_seq
        for i in np.flatnonzero(keep):
            if self.templates.cluster_of(rec.text[i]) in self.point_rules:
                keep[i] = False
        return keep

    def score(self, rec):
        """[[time s, score, first event time s]] of the analysed windows, and counts (events, unfiltered events, windows)."""
        import torch
        torch.set_num_threads(self.s.threads)
        keep = self.unfiltered(rec)
        csum = np.concatenate([[0], np.cumsum(keep)])
        sel = [(max(0, e - self.s.window), e) for e in self.window_ends(len(rec))]
        sel = [(a, e) for a, e in sel if csum[e] - csum[a] > 0]
        times = [rec.ts[e - 1] / 1e9 for _, e in sel]
        starts = [rec.ts[a] / 1e9 for a, _ in sel]
        ends = [e - a for a, e in sel]
        err, B = [np.zeros((0, self.s.window))], self.s.batch_score
        for k in range(0, len(sel), B):                                 # features once per span of B windows
            part = sel[k:k + B]
            a0, e1 = part[0][0], part[-1][1]
            f = self.features(rec, np.arange(a0, e1))
            err.append(self.errors([self.pad(f[a - a0:e - a0]) for a, e in part], torch))
        err = np.concatenate(err)
        real = [min(self.s.window, e) for e in ends]
        if self.s.score == 'window':          # L = ||O - I|| of the window (section 3.4.3), over its real events
            sc = [float(np.sqrt(r[-n:].mean())) for r, n in zip(err, real)]
        else:                                 # largest per-event error
            sc = [float(r[-n:].max()) for r, n in zip(err, real)]
        out = np.column_stack([times, sc, starts]) if len(times) else np.zeros((0, 3))
        return out, dict(events=len(rec), unfiltered=int(keep.sum()), windows=len(times))

    def own_threshold(self, validation_scores):
        return pot_threshold(np.concatenate([a[:, 1] for a in validation_scores if len(a)] or [np.zeros(0)]), self.s.q, self.s.level)
