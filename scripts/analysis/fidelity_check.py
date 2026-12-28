#!/usr/bin/env python3
"""How far the U-SCAD and DeSFAM baselines are from their papers, from saved scores and models (amendment 39 of
baseline-comparison-v1). A diagnosis: no configuration is changed or chosen here.

    fidelity_check.py adjust --shard CB-DS.json --out FILE                 window-level F1 with and without point adjustment
    fidelity_check.py blocks --model S.pkl --archive S.zip --src DIR --out FILE    what the U-SCAD network reconstructs
    fidelity_check.py vae    --shards DIR --out FILE                       weight of the VAE in the DeSFAM score

adjust: sections 3.4.2-3.4.3 of the U-SCAD paper follow the text of TranAD (Tuli et al., VLDB 2022), whose public code counts
every window of an attack segment as detected once one of them is (adjust_predicts, src/pot.py).
"""
# Chẩn đoán độ lệch của hai baseline so với bài: chấm kiểu TranAD, phần mạng U-SCAD thực sự tái tạo, trọng số thật của VAE.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import re
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[2]


def adjust(flags, segment):
    """TranAD's adjust_predicts for one recording, whose attack windows form one segment."""
    out = flags.copy()
    if (flags & segment).any():
        out |= segment
    return out


def f1_of(tp, fp, fn):
    return 2 * tp / max(2 * tp + fp + fn, 1)


def groups_of(shard):
    doc = json.loads(Path(shard).read_text())
    z = np.load(Path(shard).with_name('CB-DS.scores.npz'), allow_pickle=False)
    val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/')])
    out = {}
    for n, r in sorted(doc['recordings'].items()):
        w = z[f'test/{n}'] if f'test/{n}' in z.files else np.zeros((0, 3))
        seg = w[:, 0] > r['exploit'] if r['exploit'] is not None else np.zeros(len(w), bool)
        out.setdefault(re.sub(r'_\d+$', '', n) if r['exploit'] is not None else 'normal', []).append((w[:, 1], seg))
    return val, out


def mean_scores(groups, flags_of, adjusted):
    """Mean P, R, F1 over the attack scenarios; each is scored with every normal recording, in windows."""
    def count(recs):
        c = np.zeros(3, int)
        for s, seg in recs:
            f = flags_of(s)
            f = adjust(f, seg) if adjusted else f
            c += [(f & seg).sum(), (f & ~seg).sum(), (~f & seg).sum()]
        return c
    normal = count(groups['normal'])
    rows = []
    for g, recs in groups.items():
        if g != 'normal':
            tp, fp, fn = count(recs) + normal
            rows.append((tp / max(tp + fp, 1), tp / max(tp + fn, 1), f1_of(tp, fp, fn)))
    return dict(zip(('precision', 'recall', 'f1'), np.mean(rows, 0).tolist()))


def ceiling(groups, adjusted, points=400):
    """Best mean F1 over one cut-off for all scenarios, chosen with labels."""
    every = np.concatenate([s for v in groups.values() for s, _ in v])
    tops = np.asarray([s[seg].max() for k, v in groups.items() if k != 'normal' for s, seg in v if seg.any()])
    cand = np.unique(np.r_[every.min() - 1, np.quantile(every, np.linspace(0, 1, points)), np.quantile(tops, np.linspace(0, 1, 100)) - 1e-9])
    above = lambda x: len(x) - np.searchsorted(np.sort(x), cand, 'right')
    fp0, f1 = above(np.concatenate([s for s, _ in groups['normal']])), []
    for k, v in groups.items():
        if k == 'normal':
            continue
        pos = sum(int(seg.sum()) for _, seg in v)
        fp = fp0 + above(np.concatenate([s[~seg] for s, seg in v]))
        if adjusted:
            tp = sum((s[seg].max() > cand) * int(seg.sum()) for s, seg in v if seg.any())
        else:
            tp = above(np.concatenate([s[seg] for s, seg in v]))
        f1.append(2 * tp / np.maximum(tp + fp + pos, 1))
    m = np.mean(f1, 0)
    return dict(f1=float(m.max()), threshold=float(cand[int(m.argmax())]))


def run_adjust(a):
    sys.path.insert(0, str(ROOT / 'baselines/re-implement/code'))
    from baselines.pot import SPOT
    val, groups = groups_of(a.shard)
    out = dict(validation_windows=len(val), windows={k: (sum(len(s) for s, _ in v), int(sum(g.sum() for _, g in v))) for k, v in groups.items()})
    rules = {f'static level {lv} q {q}': SPOT(val, q, lv).initial() for lv in (.98, .99) for q in (1e-3, 1e-4, 1e-5)}
    rules['validation maximum'] = float(val.max())
    for name, t in rules.items():
        out[name] = dict(threshold=t, **{k: mean_scores(groups, lambda s, t=t: s > t, adj) for k, adj in (('plain', False), ('adjusted', True))})
    out['label-chosen cut-off'] = dict(plain=ceiling(groups, False), adjusted=ceiling(groups, True))
    rng = np.random.default_rng(1212)
    noise = [{k: [(rng.random(len(s)), seg) for s, seg in v] for k, v in groups.items()} for _ in range(5)]
    out['control: random scores, label-chosen cut-off'] = {k: [ceiling(g, adj)['f1'] for g in noise] for k, adj in (('plain', False), ('adjusted', True))}
    Path(a.out).write_text(json.dumps(out, indent=1, default=float))         # the streaming threshold below takes minutes
    spot, recs = SPOT(val, 1e-3, .98), sorted((s for v in groups.values() for s, _ in v), key=len, reverse=True)
    with mp.Pool() as pool:                                                 # every new peak costs a refit
        memo = {id(s): f for s, (f, _) in zip(recs, pool.map(spot.stream, recs, chunksize=1))}
    stream = lambda s: memo[id(s)]
    out['accepted SPOT level 0.98 q 0.001'] = {k: mean_scores(groups, stream, adj) for k, adj in (('plain', False), ('adjusted', True))}
    return out


def run_blocks(a):
    """Benign validation recordings only: share of the squared error per feature block, and the error when the compressed vector
    of the encoder is taken from another window or removed."""
    sys.path[:0] = [a.src, str(ROOT / 'baselines/re-implement/code')]          # `baselines` as it was when the model was saved
    import cloudpickle
    import torch
    det = cloudpickle.loads(Path(a.model).read_bytes())                     # our own checkpoint
    from data import recordings
    torch.set_num_threads(8)
    det = det[0] if isinstance(det, tuple) else det                          # saved as (model, notes)
    det.net.to('cpu').eval()
    rng, mats, W = np.random.default_rng(1212), [], det.s.window
    for i, r in enumerate(recordings.read(a.archive, ('validation',))):
        if i == 20:
            break
        if len(r) >= W:
            for e in rng.integers(W, len(r) + 1, 12):
                mats.append(det.features(r, np.arange(e - W, e)))
    x = torch.tensor(np.stack(mats).astype(np.float32))
    ft = det.s.fasttext_dim
    sizes = [('syscall type', det.types.size), ('direction', 2), ('fd type', det.fdtypes.size), ('mode', det.modes.size),
             ('numbers', 10)]
    fields = len(det.fields) if getattr(det.s, 'per_field', False) else 1                  # amendment 40: one pair of vectors per field
    sizes += [(f'{k} vector' + (f' {i}' if fields > 1 else ''), ft) for i in range(fields) for k in ('template', 'variable')]
    assert sum(n for _, n in sizes) == x.shape[2]
    n, net = x.shape[1], det.net

    def forward(change):
        out = []
        with torch.no_grad():
            z = torch.cat([net.enc(net.inp_enc(b) + net.pos[:, :n]).mean(1, keepdim=True) for b in x.split(32)])
            z = change(z)
            for b, zb in zip(x.split(32), z.split(32)):
                prev = torch.cat([torch.zeros_like(b[:, :1]), b[:, :-1]], 1)
                out.append(net.out(net.dec(net.inp_dec(prev) + net.pos[:, :n], zb, tgt_mask=net.mask[:n, :n], tgt_is_causal=True)))
        return ((torch.cat(out) - x) ** 2).numpy()
    err = forward(lambda z: z)
    assert np.allclose(err.mean(2)[:32], det.errors(list(x[:32].numpy()), torch), atol=1e-4)
    perm = torch.tensor(np.roll(rng.permutation(len(x)), 1))
    var, at, blocks = ((x - x.mean((0, 1))) ** 2).numpy(), 0, {}
    for name, k in sizes:
        s = slice(at, at + k); at += k
        blocks[name] = dict(dims=k, share_of_error=float(err[..., s].sum() / err.sum()), error_over_variance=float(err[..., s].sum() / max(var[..., s].sum(), 1e-12)))
    return dict(model=a.model, windows=len(x), mse=float(err.mean()), variance=float(var.mean()), blocks=blocks,
                mse_vector_of_another_window=float(forward(lambda z: z[perm]).mean()), mse_mean_vector=float(forward(lambda z: z.mean(0, keepdim=True).expand_as(z)).mean()))


def run_vae(a):
    """T0 is the 99.5th percentile of the scaled VAE error on benign validation windows, so alpha * T0 bounds what the VAE adds
    to the score of 99.5 % of them."""
    out = {}
    for p in sorted(Path(a.shards).glob('*.json')):
        d = json.loads(p.read_text())
        out[d['scenario']] = dict(t0=d['t0'], vae_adds_at_most=d['alpha'] * d['t0'], floor=.5, vae_training_maximum={k: v['hi'][0] for k, v in d['scale'].items()})
    return out


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('adjust', 'blocks', 'vae')); ap.add_argument('--out', required=True)
    for k in ('shard', 'model', 'archive', 'src', 'shards'):
        ap.add_argument(f'--{k}')
    a = ap.parse_args()
    res = globals()[f'run_{a.cmd}'](a)
    Path(a.out).write_text(json.dumps(res, indent=1, default=float))
    print(json.dumps(res, indent=1, default=float))
