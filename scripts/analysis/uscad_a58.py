#!/usr/bin/env python3
"""Amendment 58 of baseline-comparison-v1: U-SCAD on CB-DS built closer to its paper, one open point at a time and all together.

    uscad_a58.py words --archive CB-DS.zip --bin cc.en.300.bin --out words-100.npz [--dim 100]
    uscad_a58.py train --variant V --archive CB-DS.zip --out DIR [--words F] [--threads 7] [--seed 0] [--epochs 20]
    uscad_a58.py score --model DIR/V.pkl --archive CB-DS.zip --alarms A.json.gz --out DIR [--decode teacher|free] [--parallel 14]
    uscad_a58.py test                                  synthetic recordings only

The corrected version of amendment 40 is 'base'. Points (V = base, or points joined by '+'):
  nine     the nine structural fields of table 1, each with its own pair of vectors (base: six, the four arguments in one, and the
           name behind a descriptor, which table 1 does not list)
  full     decoder blocks attend to the encoder output of every event, as an encoder-decoder Transformer (figure 5); base: to the mean
  reduced  public fastText vectors (cc.en.300) reduced to 100 dimensions as the library's reduce_model does (3.4.2: 'a reduced
           100-dimensional feature vector'); base: vectors trained on the training texts
  miner    the template algorithm of section 3.3.2 (BM25 candidates, LCS alignment, Jaro similarity, tree of templates); base: Drain3
  half     the first half of the normal recordings in time trains, the second half is the test (5.2: 50 % and 50 %); base: 210 of 1,700
Scoring keeps, besides the error of every window, the error of every event: section 3.4.3 calls a sequence anomalous 'if there are
items in the sequence with an anomaly score greater than the POT threshold'.
"""
# U-SCAD dựng sát chữ bài hơn bản của amendment 40: từng chỗ một và tất cả cùng lúc; chấm giữ lại điểm của từng sự kiện.
import argparse
from collections import Counter
import json
import math
import multiprocessing as mp
import os
from pathlib import Path
import re
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
from baselines import events  # noqa: E402
from baselines.uscad.detector import USCAD, Settings  # noqa: E402
from baselines.uscad.templates import MASKS, Templates, words  # noqa: E402

COMPILED = [(re.compile(p), f'<{m}>') for p, m in MASKS]
POINTS = ('nine', 'full', 'reduced', 'miner', 'half')
WINDOWS_PER_EPOCH = 21_000
HEX = re.compile(r'[0-9A-Fa-f]+')
_d = {}


# ---------------------------------------------------------------------------------------------------- recordings
def nine_fields(lines):
    """proc.sname, pname, name, exe, args and evt.arg.name, addr, tuple, path of every event events.parse keeps."""
    out, same = [], {}
    for line in lines:
        p = line.split(' ', 7)
        if len(p) < 7 or p[6] not in ('<', '>'):
            continue
        try:
            int(p[0]); int(p[4])
        except ValueError:
            continue
        a = dict(events.ARG.findall(p[7])) if len(p) > 7 else {}
        sname, pname, exe, pargs = (events.unquote(a.get(k, '')) for k in events.PROC)
        short = lambda v: m.group(1) if (m := events.REL.match(v)) else v          # 'x(/abs/x)': the resolved path
        addr = a.get('addr', '')
        addr = addr.zfill(16) if HEX.fullmatch(addr) else short(addr)               # sysdig drops leading zeros; 8 digits make the mask see it
        f = (sname, pname, p[3], exe, pargs[:events.PARGS_MAX], short(a.get('name', '')), addr, short(a.get('tuple', '')), short(a.get('path', '')))
        out.append(same.setdefault(f, f))
    return out


def parse(name, lines, nine):
    r = events.parse(name, lines)
    if nine:
        r.fields = nine_fields(lines)
        assert len(r.fields) == len(r)
    return r


def blobs(archive, splits):
    import compare_detectors as cd
    return cd.scoring.split_recordings(Path(archive), set(splits))


def decode_blob(name, blob, nine):
    from sentinel_pulse.lidds import recordings
    return parse(name, recordings.recording(blob)[1], nine)


# ---------------------------------------------------------------------------------------------------- templates
def jaro(a, b):
    """Formula 3 of the paper."""
    if a == b:
        return 1.
    if not a or not b:
        return 0.
    reach, used, hit = max(max(len(a), len(b)) // 2 - 1, 0), [False] * len(b), []
    for i, c in enumerate(a):
        for j in range(max(0, i - reach), min(len(b), i + reach + 1)):
            if not used[j] and b[j] == c:
                used[j] = True; hit.append(c)
                break
    m = len(hit)
    if not m:
        return 0.
    t = sum(x != y for x, y in zip(hit, (b[j] for j in range(len(b)) if used[j]))) / 2
    return (m / len(a) + m / len(b) + (m - t) / m) / 3


def align(t, q):
    """Word-level alignment of a template and an input by their longest common subsequence: list of (words of t, words of q, equal)."""
    n = [[0] * (len(q) + 1) for _ in range(len(t) + 1)]
    for i in range(len(t) - 1, -1, -1):
        for j in range(len(q) - 1, -1, -1):
            n[i][j] = n[i + 1][j + 1] + 1 if t[i] == q[j] and t[i] != '<*>' else max(n[i + 1][j], n[i][j + 1])
    out, i, j, a, b = [], 0, 0, [], []
    while i < len(t) or j < len(q):
        if i < len(t) and j < len(q) and t[i] == q[j] and t[i] != '<*>':
            if a or b:
                out.append((a, b, False)); a, b = [], []
            out.append(([t[i]], [q[j]], True)); i += 1; j += 1
        elif j == len(q) or (i < len(t) and n[i + 1][j] >= n[i][j + 1]):
            a.append(t[i]); i += 1
        else:
            b.append(q[j]); j += 1
    if a or b:
        out.append((a, b, False))
    return out


class Node:
    def __init__(self, pattern):
        self.pattern, self.children, self.size = pattern, [], 1


class TreeTemplates(Templates):
    """Section 3.3.2. Open in the paper and set here: BM25 k1 1.5, b 0.75 and a candidate scores at least half of what the input scores
    against itself; lengths differ by at most 1 (up to 3 words) or a half; a merge needs similarity 0.5; at most 4 levels, 8 children."""
    SIM, DEPTH, WIDTH, K1, B = .5, 4, 8, 1.5, .75

    def __init__(self, dim=50, seed=0, unit=False):
        self.masks = COMPILED
        self.dim, self.seed, self.unit, self.memo, self.roots, self.df = dim, seed, unit, {}, [], Counter()

    def masked(self, text):
        """(words with the masked content replaced, the content the masks stand for)."""
        w, kept = words(text), []
        for p, m in self.masks:
            w = p.sub(lambda x: (kept.append(x.group(0)), m)[1], w)
        return w.split(), ' '.join(kept).split()

    def candidates(self, q, nearest=False):
        if len(q) <= 3:
            return [r for r in self.roots if abs(len(r.pattern) - len(q)) <= 1]
        N, avg = len(self.roots), np.mean([len(r.pattern) for r in self.roots]) if self.roots else 1.
        idf = {w: math.log((N - self.df[w] + .5) / (self.df[w] + .5) + 1) for w in set(q)}

        def score(d):
            c = Counter(d)
            return sum(idf[w] * c[w] * (self.K1 + 1) / (c[w] + self.K1 * (1 - self.B + self.B * len(d) / avg)) for w in q if c[w])
        rows = [(score(r.pattern), r) for r in self.roots]
        need = .5 * score(q)
        out = [r for s, r in rows if s >= need and abs(len(r.pattern) - len(q)) <= max(1, len(q) / 2)]
        return out or ([max(rows, key=lambda x: x[0])[1]] if nearest and rows else [])

    def similarity(self, pattern, q):
        """(formula 4, alignment, whether the pattern matches the input entirely)."""
        al = align(pattern, q)
        same = sum(e for *_, e in al)
        entire = all(e or ('<*>' in a and all(x == '<*>' for x in a)) for a, _, e in al)
        return (same + sum(jaro(' '.join(a), ' '.join(b)) for a, b, e in al if not e and a and b and '<*>' not in a)) / max(len(q), 1), al, entire

    def best(self, roots, q):
        """The node with the highest similarity; an entire match wins over every other, the more specific first."""
        top, stack = None, [(r, None, 1) for r in roots]
        while stack:
            node, parent, depth = stack.pop()
            s, al, entire = self.similarity(node.pattern, q)
            key = (entire, sum(x != '<*>' for x in node.pattern) if entire else s)
            if top is None or key > top[0]:
                top = key, s, node, depth, al, entire
            stack += [(c, node, depth + 1) for c in node.children]
        return top

    def add(self, q):
        top = self.best(self.candidates(q), q)
        if top is None or (not top[5] and top[1] < self.SIM):
            self.roots.append(Node(q)); self.df.update(set(q))
            return
        _, _, node, depth, al, entire = top
        if entire:
            node.size += 1
            return
        merged = []
        for a, _, e in al:
            if e:
                merged += a
            elif not merged or merged[-1] != '<*>':
                merged.append('<*>')
        if depth < self.DEPTH and len(node.children) < self.WIDTH:                  # the old pattern stays below the wider one
            old = Node(node.pattern); old.children, old.size = node.children, node.size
            node.children = [old, Node(q)]
        self.df.subtract(set(node.pattern) if node in self.roots else ())
        node.pattern, node.size = merged, node.size + 1
        self.df.update(set(merged) if node in self.roots else ())

    def mine(self, texts):
        corpus, seen = [], set()
        for t in texts:
            q, _ = self.masked(t)
            corpus.append(words(t).split())
            if tuple(q) not in seen:
                seen.add(tuple(q)); self.add(q)
        self.clusters = {i + 1: r for i, r in enumerate(self.roots)}
        for i, r in self.clusters.items():
            r.number = i
        return corpus

    def of_field(self, values):
        t = TreeTemplates(self.dim, self.seed, self.unit)
        t.mine(values)
        t.ft = self.ft
        return t

    def lookup(self, text):
        hit = self.memo.get(text)
        if hit is None:
            q, kept = self.masked(text)
            roots = self.candidates(q, nearest=True) or self.roots
            top = self.best(roots, q) if roots else None
            if top is None:
                cid, template, variables = 0, [], words(text).split()
            else:
                _, _, node, _, al, entire = top
                root = next(r for r in roots if node is r or self.below(r, node))
                cid = root.number if entire else 0
                template, variables = node.pattern, [x for _, b, e in al if not e for x in b if not x.startswith('<')] + kept
            tv = self.mean([x for x in template if not x.startswith('<')])
            hit = self.memo[text] = (cid, np.concatenate([tv, self.mean(variables)]).astype(np.float32))
        return hit

    @classmethod
    def below(cls, root, node):
        return any(c is node or cls.below(c, node) for c in root.children)


def tokens_of(text):
    """Every token a template or its variables can ask a vector for: the words, the words after masking, and what the masks stand for."""
    w, out = words(text), set()
    out.update(w.split())
    for p, m in COMPILED:
        w = p.sub(lambda x: (out.update(x.group(0).split()), m)[1], w)
        out.update(w.split())
    return out


class Words(dict):
    """Word vectors from a file, where Templates.mean asks `self.ft.wv[word]`. A word the file lacks gets a zero vector and is counted."""
    def __init__(self, *a):
        super().__init__(*a)
        self.dim, self.missing = len(next(iter(self.values()))) if self else 0, Counter()

    def __missing__(self, word):
        self.missing[word] += 1
        return np.zeros(self.dim, np.float32)

    @property
    def wv(self):
        return self


def word_vectors(path):
    with np.load(path, allow_pickle=False) as z:
        return Words(zip(map(str, z['words']), z['vectors']))


# ---------------------------------------------------------------------------------------------------- detector
class Variant(USCAD):
    def __init__(self, settings, points=(), vectors=None):
        super().__init__(settings)
        assert set(points) <= set(POINTS), points
        self.points, self.vectors = tuple(points), vectors

    def make_templates(self):
        cls = TreeTemplates if 'miner' in self.points else Templates
        t = cls(dim=self.s.fasttext_dim, seed=self.s.seed, unit=self.s.unit_vectors)
        if 'reduced' in self.points:
            t.learn = lambda texts: (t.mine(texts), setattr(t, 'ft', self.vectors))[0]
        return t

    def prepare(self, training, stopping=()):
        import baselines.uscad.detector as module
        own, module.Templates = module.Templates, lambda **_: self.make_templates()
        try:
            out = super().prepare(training, stopping)
        finally:
            module.Templates = own
        self.templates.__dict__.pop('learn', None)
        if 'reduced' in self.points:
            print('words without a vector after preparing:', sum(self.vectors.missing.values()), self.vectors.missing.most_common(5), flush=True)
        return out

    def training_store(self, training):
        """The recordings themselves; their features are built window by window (float16 as in USCAD, so the numbers are the same)."""
        return [self.compact((r, 0, len(r))) for r in training() if len(r)]

    def epoch_windows(self, store, rng):
        out = super().epoch_windows(store, rng)
        most = int(os.environ.get('USCAD_A58_WINDOWS', 0)) or (WINDOWS_PER_EPOCH if 'half' in self.points else len(out))      # the variable: trial runs only
        if len(out) > most:                                                         # half: as many steps per epoch as with 210 recordings
            out = [out[i] for i in np.sort(rng.permutation(len(out))[:most])]
        return out

    def train_model(self, x, stop, torch, store=None, rng=None):
        if store is not None:
            det = self

            class Window:
                def __init__(self, r):
                    self.r = r

                def __len__(self):
                    return len(self.r)

                def __getitem__(self, s):
                    return det.features(self.r, np.arange(s.start, s.stop)).astype(np.float16)
            store = [Window(r) for r in store]
        super().train_model(x, stop, torch, store, rng)

    def build(self, dim, torch):
        if 'full' not in self.points:
            return super().build(dim, torch)
        s, nn, F = self.s, torch.nn, torch.nn.functional

        class Net(nn.Module):
            def __init__(self):
                super().__init__()
                self.inp_enc, self.inp_dec = nn.Linear(dim, s.d_model), nn.Linear(dim, s.d_model)
                self.pos = nn.Parameter(torch.zeros(1, s.window, s.d_model))
                self.enc = nn.TransformerEncoder(nn.TransformerEncoderLayer(s.d_model, s.heads, s.ff, dropout=0.1, batch_first=True), s.layers, enable_nested_tensor=False)
                self.dec = nn.TransformerDecoder(nn.TransformerDecoderLayer(s.d_model, s.heads, s.ff, dropout=0.1, batch_first=True), s.layers)
                self.out = nn.Linear(s.d_model, dim)
                self.register_buffer('mask', nn.Transformer.generate_square_subsequent_mask(s.window), persistent=False)

            def forward(self, x, target=None):
                n = x.shape[1]
                z = self.enc(self.inp_enc(x) + self.pos[:, :n])                                # one vector per event
                t = x if target is None else target
                prev = torch.cat([torch.zeros_like(t[:, :1]), t[:, :-1]], 1)
                return self.out(self.dec(self.inp_dec(prev) + self.pos[:, :n], z, tgt_mask=self.mask[:n, :n], tgt_is_causal=True))

            def generate(self, x):
                """The decoder is fed its own outputs, one event after the other; keys and values are kept. Eval mode only."""
                b, n, _ = x.shape
                d, h, dh = s.d_model, s.heads, s.d_model // s.heads
                split = lambda v: v.view(b, -1, h, dh).transpose(1, 2)
                z = self.enc(self.inp_enc(x) + self.pos[:, :n])
                layers, cross = list(self.dec.layers), []
                for L in layers:
                    w, c = L.multihead_attn.in_proj_weight, L.multihead_attn.in_proj_bias
                    cross.append((split(F.linear(z, w[d:2 * d], c[d:2 * d])), split(F.linear(z, w[2 * d:], c[2 * d:]))))
                keys, vals = ([x.new_empty(b, h, n, dh) for _ in layers] for _ in range(2))
                prev, outs = torch.zeros_like(x[:, :1]), []
                for k in range(n):
                    y = self.inp_dec(prev) + self.pos[:, k:k + 1]
                    for i, L in enumerate(layers):
                        q, kk, vv = (split(t) for t in F.linear(y, L.self_attn.in_proj_weight, L.self_attn.in_proj_bias).chunk(3, -1))
                        keys[i][:, :, k:k + 1], vals[i][:, :, k:k + 1] = kk, vv
                        a = F.scaled_dot_product_attention(q, keys[i][:, :, :k + 1], vals[i][:, :, :k + 1])
                        y = L.norm1(y + L.self_attn.out_proj(a.transpose(1, 2).reshape(b, 1, d)))
                        q = split(F.linear(y, L.multihead_attn.in_proj_weight[:d], L.multihead_attn.in_proj_bias[:d]))
                        a = F.scaled_dot_product_attention(q, *cross[i])
                        y = L.norm2(y + L.multihead_attn.out_proj(a.transpose(1, 2).reshape(b, 1, d)))
                        y = L.norm3(y + L.linear2(L.activation(L.linear1(y))))
                    prev = self.out(y)
                    outs.append(prev)
                return torch.cat(outs, 1)
        return Net()


def score_items(det, rec):
    """Windows as USCAD.score gives them ([end s, error of the window, first event s]), the event range of every window and, once per
    analysed event, its own error: the root of the mean squared error over the features, in the first window that holds the event."""
    import torch
    keep = np.concatenate([[0], np.cumsum(det.unfiltered(rec))])
    sel = [(max(0, e - det.s.window), e) for e in det.window_ends(len(rec))]
    sel = [(a, e) for a, e in sel if keep[e] > keep[a]]
    rows, index, item, done, B = [], [], [], 0, det.s.batch_score
    for k in range(0, len(sel), B):
        part = sel[k:k + B]
        a0 = part[0][0]
        f = det.features(rec, np.arange(a0, part[-1][1]))
        err = det.errors([det.pad(f[a - a0:e - a0]) for a, e in part], torch)
        for (a, e), r in zip(part, err):
            r = r[det.s.window - (e - a):].astype(float)                        # as USCAD.score adds them up
            rows.append((rec.ts[e - 1] / 1e9, float(np.sqrt(r.mean())), rec.ts[a] / 1e9))
            new = max(a, done)
            index.append(np.arange(new, e)); item.append(np.sqrt(r[new - a:])); done = e
    cat = lambda v, t: np.concatenate(v).astype(t) if v else np.zeros(0, t)
    return np.asarray(rows, float).reshape(-1, 3), np.asarray(sel, np.int64).reshape(-1, 2), cat(index, np.int32), cat(item, np.float32)


# ---------------------------------------------------------------------------------------------------- commands
def normal_halves(archive):
    """Names of the normal recordings of CB-DS in the order of their first event: (first half, second half)."""
    import compare_detectors as cd
    from sentinel_pulse.lidds import recordings
    first = []
    for _, n, b in cd.scoring.split_recordings(Path(archive), {'training', 'validation', 'test-normal'}):
        line = next((x for x in recordings.recording(b)[1] if x[:1].isdigit()), None)
        if line:
            first.append((int(line.split(' ', 1)[0]), n))
    names = [n for _, n in sorted(first)]
    return names[:len(names) // 2], names[len(names) // 2:]


def train(a):
    import cloudpickle
    began, points = time.time(), () if a.variant == 'base' else tuple(a.variant.split('+'))
    nine, out = 'nine' in points, Path(a.out); out.mkdir(parents=True, exist_ok=True)
    name = a.variant + (f'-seed{a.seed}' if a.seed else '')
    vectors = word_vectors(a.words) if 'reduced' in points else None
    dim = next(iter(vectors.values())).shape[0] if vectors else 100
    det = Variant(Settings(fasttext_dim=dim, unit_vectors=True, per_field=True, train_all=True, seed=a.seed, threads=a.threads, epochs=a.epochs), points, vectors)
    import compare_detectors as cd
    half = set(normal_halves(a.archive)[0]) if 'half' in points else None
    splits = ('training',) if half is None else ('training', 'validation', 'test-normal')
    held = lambda n: cd.st.fold_of(n, 10) == 0
    stop = []

    def read(want):
        for _, n, b in blobs(a.archive, splits):
            if (half is None or n in half) and held(n) == want:
                yield decode_blob(n, b, nine)

    def stopping():
        for r in read(True):
            stop.append(r.name)
            yield r
    os.environ['USCAD_RESUME'] = str(out / f'{name}.state.pt')
    det.fit(lambda: read(False), stopping())
    det.vectors = None if vectors is None else vectors
    info = dict(words_without_vector=None if vectors is None else dict(vectors.missing.most_common(20)), variant=a.variant, seed=a.seed, seconds=round(time.time() - began), stats=det.stats, history=det.history, stopping=len(stop), half=sorted(half) if half else None)
    part = out / f'{name}.part'
    part.write_bytes(cloudpickle.dumps((det, info, stop))); part.rename(out / f'{name}.pkl')
    (out / f'{name}.state.pt').unlink(missing_ok=True)
    print(json.dumps({k: v for k, v in info.items() if k != 'half'}), flush=True)


def _score(job):
    key, name, blob, nine, decode = job
    import torch
    torch.set_num_threads(1)
    det = _d['det']
    det.s.decode, det.s.threads = decode, 1
    lack = getattr(det.templates.ft, 'missing', None)
    if lack is not None:
        lack.clear()
    return key, score_items(det, decode_blob(name, blob, nine)), sum(lack.values()) if lack else 0


def score(a):
    import cloudpickle
    import compare_detectors as cd
    began, loaded = time.time(), cloudpickle.loads(Path(a.model).read_bytes())          # our own checkpoint
    det, info = loaded[0], loaded[1] if isinstance(loaded[1], dict) else dict(variant='base')
    points, out = getattr(det, 'points', ()), Path(a.out)
    nine, first = 'nine' in points, set(info['half']) if info.get('half') else None
    alarms = cd.scoring.load(a.alarms)['scenarios']['CB-DS']['alarms']
    _d['det'] = det
    out.mkdir(parents=True, exist_ok=True)

    def jobs():
        for split, n, b in blobs(a.archive, ('training', 'validation', 'test-normal', 'test-normal_and_attack')):
            attack = split == 'test-normal_and_attack'
            if first is None:
                kind = None if split == 'training' else 'validation' if split == 'validation' else 'test' if n in alarms else None
            else:                                                                   # held-out tenth of the first half starts the threshold
                kind = 'test' if attack and n in alarms or not attack and n not in first else 'validation' if n in first and cd.st.fold_of(n, 10) == 0 else None
            if kind and (a.sample == 1 or kind == 'validation' or cd.st.fold_of(n, a.sample) == 0):
                yield (kind + '/' + n, n, b, nine, a.decode)
    arrays, docs, lacked = {}, {}, 0
    with mp.get_context('fork').Pool(a.parallel) as pool:
        for j, (key, (w, rng_, idx, item), lacking) in enumerate(pool.imap_unordered(_score, jobs(), chunksize=1)):
            lacked += lacking
            arrays[key] = w
            arrays.update({f'range:{key}': rng_.astype(np.int32), f'index:{key}': idx, f'item:{key}': item})
            if key.startswith('test/'):
                n = key[5:]
                docs[n] = dict(exploit=alarms[n]['exploit'] if n in alarms else None)
            if j % 200 == 199:
                print(j + 1, 'recordings', round(time.time() - began), 's', flush=True)
    windows = {k: v for k, v in arrays.items() if k.split('/')[0] in ('validation', 'test')}
    np.savez_compressed(out / 'CB-DS.scores.npz', **windows)
    np.savez_compressed(out / 'CB-DS.items.npz', **{k: v for k, v in arrays.items() if k not in windows})
    (out / 'CB-DS.json').write_text(json.dumps(dict(schema='uscad-a58-shard', scenario='CB-DS', recordings=docs, settings={**vars(det.s), 'points': list(points)}, history=getattr(det, 'history', None),
                                                    stats=getattr(det, 'stats', None), seconds=round(time.time() - began), decode=a.decode, words_without_vector=lacked), default=float))
    print('done', len(docs), 'test recordings', round(time.time() - began), 's, words without a vector', lacked, flush=True)


def words_of(job):
    name, blob = job
    r, out = decode_blob(name, blob, True), set()
    for t in set(r.text) | {v for f in set(r.fields) for v in f}:
        out |= tokens_of(t)
    r = decode_blob(name, blob, False)
    for v in {v for f in set(r.fields) for v in f}:
        out |= tokens_of(v)
    return out


def reduced(matrix, rows=100_000, dim=100):
    """Projection of fasttext.util.reduce_model: principal axes of the first 100,000 rows of the input matrix."""
    X = np.asarray(matrix[:rows], np.float32)
    X = X - X.mean(0, dtype=np.float32)
    value, axes = np.linalg.eigh((X.T @ X).astype(np.float64) / (len(X) - 1))
    return axes[:, np.argsort(-value)[:dim]].astype(np.float32)


def make_words(a):
    began = time.time()
    with mp.get_context('fork').Pool(a.parallel) as pool:
        every = set().union(*pool.imap_unordered(words_of, ((n, b) for _, n, b in blobs(a.archive, ('training', 'validation', 'test-normal', 'test-normal_and_attack'))), chunksize=4))
    print(len(every), 'distinct words', round(time.time() - began), 's', flush=True)
    from gensim.models.fasttext import load_facebook_vectors
    kv = load_facebook_vectors(a.bin)
    # the input matrix of the library: words first, then n-gram buckets
    P = reduced(np.concatenate([kv.vectors_vocab[:100_000]]), dim=a.dim)
    names = sorted(every)
    V = np.stack([kv[w] for w in names]).astype(np.float32) @ P
    np.savez_compressed(a.out, words=np.asarray(names), vectors=V)
    print('written', V.shape, 'typical value', float(np.abs(V).mean()), round(time.time() - began), 's', flush=True)


def test(_=None):
    """Synthetic recordings: base equals baselines.uscad bit for bit, every point trains and scores, cached decoding equals the plain loop."""
    import cloudpickle
    import torch
    assert abs(jaro('MARTHA', 'MARHTA') - .9444) < 1e-4 and abs(jaro('DIXON', 'DICKSONX') - .7667) < 1e-4 and jaro('a', 'b') == 0
    rng = np.random.default_rng(0)

    def lines(n, seed, odd=False):
        g, t, out = np.random.default_rng(seed), 10 ** 9 * (1 + seed), []
        proc = '_sname=init _pname=sh _exe=/usr/sbin/httpd _buflen= _pargs=httpd%20-D'
        for i in range(n):
            t += int(g.integers(1, 10 ** 6)); k = int(g.integers(4)); f = g.integers(5)
            arg = (f'fd=3(<f>/var/www/html/p{f}.html) size=80', f'name=/var/www/html/p{f}.html mode=0', f'path=/tmp/s{g.integers(99)}', f'tuple=10.0.0.{f}:80->10.0.0.9:{g.integers(1000, 9999)}')[k]
            if odd and i > n // 2 and i % 3 == 0:
                out.append(f'{t} 0 1 sh 7 setns > {proc} name=/etc/shadow/{g.integers(9)}')
            else:
                out.append(f"{t} 0 1 httpd 7 {('read', 'openat', 'stat', 'accept')[k]} {'<>'[i % 2]} {proc} {arg}")
        return out
    make = lambda nine: [parse(f'n{i}', lines(700 + 40 * i, i), nine) for i in range(4)]
    six, nine = make(False), make(True)
    assert len(nine[0].fields[0]) == 9 and {f[5] for f in nine[0].fields} > {'', '/var/www/html/p1.html'} and all(a.text == b.text for a, b in zip(six, nine))
    t = TreeTemplates(dim=8)
    t.mine([f'/var/www/html/p{i}.html' for i in range(6)] + ['/etc/passwd', '10.0.0.1:80->10.0.0.9:4000', '10.0.0.2:80->10.0.0.9:4001', 'x', 'y z'])
    pat = [' '.join(r.pattern) for r in t.roots]
    assert '/ var / www / html / <*> . html' in pat and sum('<IP>' in p for p in pat) == 1 and len(pat) <= 5, pat
    s = dict(window=32, stride=16, fasttext_dim=8, d_model=32, layers=2, heads=4, ff=32, epochs=2, batch=8, train_windows=40, unit_vectors=True, per_field=True, train_all=True, threads=1, min_recordings=1, filtering=False)
    ref = USCAD(Settings(**s)).fit(lambda: iter(six[:3]), iter(six[3:]))
    base = Variant(Settings(**s)).fit(lambda: iter(six[:3]), iter(six[3:]))
    assert ref.history == base.history and all(torch.equal(x, y) for x, y in zip(ref.net.state_dict().values(), base.net.state_dict().values()))
    bad = lambda n: parse('bad', lines(600, 50, True), n)
    w, rg, idx, item = score_items(base, bad(False))
    assert np.array_equal(w, ref.score(bad(False))[0]) and np.array_equal(idx, np.arange(600)) and len(item) == 600 and (rg[:, 1] - rg[:, 0] == 32).all()
    assert {'cart-5', 'cart<NUM>', '-5', '<IP>', '10'} <= tokens_of('/cart-5/10.0.0.1')
    every = {x for r in six + nine + [bad(True), bad(False)] for v in [*r.text, *(q for f in r.fields for q in f)] for x in tokens_of(v)}
    vec = Words({x: rng.normal(size=8).astype(np.float32) for x in every})
    for v in ('nine', 'full', 'reduced', 'miner', 'nine+full+reduced+miner'):
        p = tuple(v.split('+')); r = nine if 'nine' in p else six
        d = Variant(Settings(**s), p, vec if 'reduced' in p else None).fit(lambda: iter(r[:3]), iter(r[3:]))
        w, _, _, item = score_items(d, bad('nine' in p))
        assert 'reduced' not in p or not vec.missing, vec.missing
        again = score_items(cloudpickle.loads(cloudpickle.dumps(d)), bad('nine' in p))
        assert np.array_equal(w, again[0]) and np.array_equal(item, again[3]), 'a saved model gives the same scores'
        a, b = item[:300], item[301::3]
        print(v, 'features', d.stats['dim'], 'templates', d.stats['templates'], 'stop loss', [round(x, 4) for x in d.history], 'normal and odd events', round(float(np.median(a)), 3), round(float(np.median(b)), 3))
        if 'full' in p:                                                            # cached decoding against the plain loop
            x = torch.tensor(np.stack([d.window_matrix(d.compact((bad('nine' in p), 0, 32)))]))
            with torch.no_grad():
                y = torch.zeros_like(x)
                for k in range(32):
                    y[:, k] = d.net(x, y)[:, k]
                assert torch.allclose(y, d.net.generate(x), atol=1e-4)
    M = rng.normal(size=(500, 20)) @ np.diag(np.linspace(3, .1, 20))
    P = reduced(M, dim=5)
    assert P.shape == (20, 5) and np.allclose(P.T @ P, np.eye(5), atol=1e-5) and (M @ P).var(0).sum() > M.var(0)[:5].sum() * .95
    print('ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('words')
    for k in ('archive', 'bin', 'out'):
        p.add_argument(f'--{k}', required=True)
    p.add_argument('--dim', type=int, default=100); p.add_argument('--parallel', type=int, default=6)
    p = sub.add_parser('train')
    for k in ('variant', 'archive', 'out'):
        p.add_argument(f'--{k}', required=True)
    p.add_argument('--words'); p.add_argument('--threads', type=int, default=7); p.add_argument('--seed', type=int, default=0); p.add_argument('--epochs', type=int, default=20)
    p = sub.add_parser('score')
    for k in ('model', 'archive', 'alarms', 'out'):
        p.add_argument(f'--{k}', required=True)
    p.add_argument('--decode', choices=('teacher', 'free'), default='teacher'); p.add_argument('--parallel', type=int, default=14); p.add_argument('--sample', type=int, default=1, help='keep one test recording in N')
    sub.add_parser('test')
    a = ap.parse_args()
    dict(words=make_words, train=train, score=score, test=test)[a.cmd](a)


if __name__ == '__main__':
    import uscad_a58                                   # classes under their module name, so saved models load elsewhere
    uscad_a58.main()
