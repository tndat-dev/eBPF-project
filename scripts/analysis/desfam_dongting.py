#!/usr/bin/env python3
"""DeSFAM (SyscallAD) on DongTing, the fidelity gate of amendment 8 of baseline-comparison-v1.

    desfam_dongting.py --data DIR --out DIR [--device cuda] [--threads 8] [--set key=value ...]

DIR holds Zenodo record 6627050: Normal_data.zip, Abnormal_data.zip and split/kernel_convert_baseline.csv (the sheet of
Baseline.xlsx as CSV). Both zips hold zips of '|'-separated syscall logs named sy_<kcb_bug_name>[.log]. Every sequence is
cut to its first 4,495 syscalls. The model learns the benign DTDS-train sequences, stops early on the benign
DTDS-validation windows, chooses alpha by attack-class F1 on DTDS-validation with T0 = 99.5th percentile of the benign
validation windows, and is scored once on DTDS-test: a sequence is an attack when a window's A is above T0; its score is
the largest A (AUC, AP). The EMA threshold of the paper (Equation 3) is reported alongside. Gate: test attack F1 within
0.03 of 0.92 (paper Table 11).
"""
# Chạy DeSFAM trên DongTing theo amendment 8: học chuỗi bình thường, chọn alpha trên validation, chấm test một lần.
import argparse
import csv
import json
import os
from pathlib import Path
import shutil
import sys
import time
import zipfile

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from baselines.desfam.detector import DeSFAM, Settings  # noqa: E402
from compare_detectors import overrides  # noqa: E402

CUT = 4495
ALPHAS = (0.0, 0.25, 0.5, 0.7, 0.85, 1.0)
GATE = dict(f1=0.92, auc=0.94, ap=0.87, accuracy=0.96, tolerance=0.03)


def inner_zips(outer, cache):
    """Paths of the inner zips of `outer`, extracted once under `cache` with index names (member names are not trusted)."""
    cache.mkdir(parents=True, exist_ok=True)
    done = cache / 'done'
    if not done.exists():
        with zipfile.ZipFile(outer) as z:
            k = 0
            for info in z.infolist():
                if info.filename.endswith('.zip'):
                    with z.open(info) as src, open(cache / f'{k:04d}.zip', 'wb') as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                    k += 1
        done.write_text('ok')
    return sorted(cache.glob('*.zip'))


def logs(outer, cache):
    """(base name, bytes) of every log in the zips of `outer`."""
    for p in inner_zips(outer, cache):
        with zipfile.ZipFile(p) as z:
            for info in z.infolist():
                if not info.is_dir():
                    yield os.path.basename(info.filename), z.read(info)


def keys(base):
    b = base[3:] if base.startswith('sy_') else base
    return [b, b[:-4]] if b.endswith('.log') else [b]


def load(data, cache):
    """{seq_id: (class, label, syscalls cut to CUT)} and per-file stats; one unmatched file per label is paired."""
    rows = list(csv.DictReader(open(data / 'split' / 'kernel_convert_baseline.csv', newline='')))
    by_name = {}
    for r in rows:
        by_name.setdefault((r['kcb_seq_lables'], r['kcb_bug_name']), []).append(r)
    seqs, stats = {}, dict(raw={}, cut={}, files={}, unmatched={})
    for label, zname in (('Normal', 'Normal_data.zip'), ('Attach', 'Abnormal_data.zip')):
        left, n = [], 0
        for base, blob in logs(data / zname, cache / label):
            n += 1
            names = parse(blob)
            row = next((by_name[(label, k)].pop() for k in keys(base) if by_name.get((label, k))), None)
            if row is None:
                left.append((base, names)); continue
            seqs[row['kcb_seq_id']] = (row['kcb_seq_class'], label, slim(row['kcb_seq_class'], label, names))
        rest = [r for (lab, _), v in by_name.items() if lab == label for r in v]
        if len(left) == 1 and len(rest) == 1:                     # e.g. a GBK file name read as cp437
            r = rest[0]
            seqs[r['kcb_seq_id']] = (r['kcb_seq_class'], label, slim(r['kcb_seq_class'], label, left[0][1]))
            left, rest = [], []
        stats['files'][label] = n
        stats['unmatched'][label] = dict(files=[b for b, _ in left][:20], rows=[r['kcb_bug_name'] for r in rest][:20],
                                         n_files=len(left), n_rows=len(rest))
    for sid, (cls, label, (n, names)) in seqs.items():
        k = f'{cls}/{label}'
        stats['raw'][k] = stats['raw'].get(k, 0) + n
        stats['cut'][k] = stats['cut'].get(k, 0) + min(n, CUT)
        seqs[sid] = (cls, label, names)
    return seqs, stats


def parse(blob):
    """(raw syscall count, first CUT syscall names) of a '|'-separated log; only the head is split."""
    blob = blob.strip().strip(b'|')
    if not blob:
        return 0, []
    head = blob.split(b'|', CUT)[:CUT]
    return blob.count(b'|') + 1, [sys.intern(t.decode('ascii', 'replace').strip()) for t in head if t.strip()]


def slim(cls, label, parsed):
    """(raw length, names cut to CUT); attack training sequences are counted only (the model learns benign data)."""
    n, names = parsed
    return n, (None if cls == 'DTDS-train' and label == 'Attach' else names)


def components(det, seqs):
    """Per sequence (scaled A_VAE, scaled A_iForest) of its windows, all windows scored in one batch."""
    parts = [det.windows(det.encode(names), None) for names in seqs]
    U = np.concatenate([p[0] for p in parts]); L = np.concatenate([p[1] for p in parts])
    G = np.concatenate([p[2] for p in parts])
    v, f, scored = det.scaled_components(U, L, G)
    cut = np.cumsum([len(p[0]) for p in parts])[:-1]
    return list(zip(np.split(v, cut), np.split(f, cut))), int(scored.sum()), int(len(U))


def metrics(y, score, pred):
    from sklearn.metrics import average_precision_score, roc_auc_score
    y, pred = np.asarray(y, bool), np.asarray(pred, bool)
    tp, fp, fn = int((y & pred).sum()), int((~y & pred).sum()), int((y & ~pred).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return dict(f1=2 * p * r / (p + r) if p + r else 0.0, precision=p, recall=r, accuracy=float((y == pred).mean()),
                auc=float(roc_auc_score(y, score)), ap=float(average_precision_score(y, score)),
                tp=tp, fp=fp, fn=fn, tn=int((~y & ~pred).sum()))


def evaluate(det, comps, y, alpha, t0):
    A = [alpha * v + (1 - alpha) * f for v, f in comps]
    score = np.asarray([a.max() if len(a) else 0.0 for a in A])
    fixed = metrics(y, score, score > t0)
    ema = metrics(y, score, [det.ema_flags(a, t0).any() for a in A])
    return fixed, ema


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--data', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--device', default='cpu'); ap.add_argument('--threads', type=int, default=4)
    ap.add_argument('--set', action='append', help='Settings override key=value')
    a = ap.parse_args()
    data, out = Path(a.data), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    seqs, stats = load(data, data / 'inner')
    print(json.dumps(dict(loaded=len(seqs), seconds=round(time.time() - t0), stats={k: stats[k] for k in ('raw', 'cut', 'files')})), flush=True)
    part = {}
    for sid, (cls, label, names) in sorted(seqs.items()):
        part.setdefault(cls, []).append((sid, label == 'Attach', names))
    train = [(n, None) for _, att, n in part['DTDS-train'] if not att]
    val_benign = [(n, None) for _, att, n in part['DTDS-validation'] if not att]
    det = DeSFAM(Settings(mode='syscallad', device=a.device, threads=a.threads, **overrides(a.set)))
    t1 = time.time()
    det.fit_sequences(train, val_benign)
    fit_s = time.time() - t1
    print(json.dumps(dict(fitted=round(fit_s), stats=det.stats)), flush=True)

    t2 = time.time()
    res = {}
    for cls in ('DTDS-validation', 'DTDS-test'):
        comps, scored, windows = components(det, [n for _, _, n in part[cls]])
        res[cls] = dict(comps=comps, y=[att for _, att, _ in part[cls]], scored=scored, windows=windows)
    score_s = time.time() - t2
    vb = [c for c, y in zip(res['DTDS-validation']['comps'], res['DTDS-validation']['y']) if not y]
    grid = {}
    for alpha in ALPHAS:
        benign_windows = np.concatenate([alpha * v + (1 - alpha) * f for v, f in vb])
        thr = float(np.percentile(benign_windows, det.s.pct))
        val, val_ema = evaluate(det, res['DTDS-validation']['comps'], res['DTDS-validation']['y'], alpha, thr)
        test, test_ema = evaluate(det, res['DTDS-test']['comps'], res['DTDS-test']['y'], alpha, thr)
        grid[str(alpha)] = dict(t0=thr, validation=val, validation_ema=val_ema, test=test, test_ema=test_ema)
    # choice on validation F1; ties go to the alpha nearest the paper's 0.7
    chosen = max(ALPHAS, key=lambda x: (round(grid[str(x)]['validation']['f1'], 6), -abs(x - 0.7)))
    t = grid[str(chosen)]['test']
    doc = dict(protocol='baseline-comparison-v1 amendment 8', dataset='DongTing (Zenodo 6627050)', cut=CUT,
               sequences={c: dict(total=len(v), attack=sum(x[1] for x in v)) for c, v in part.items()},
               data_stats=stats, settings=vars(det.s), model_stats=det.stats, history=getattr(det, 'history', None),
               seconds=dict(load=round(t1 - t0), fit=round(fit_s), score=round(score_s)),
               windows={c: dict(windows=r['windows'], scored=r['scored']) for c, r in res.items()},
               alpha_grid=grid, alpha=chosen, test=t, test_ema=grid[str(chosen)]['test_ema'],
               gate=dict(GATE, passed=abs(t['f1'] - GATE['f1']) <= GATE['tolerance']))
    (out / 'dongting-summary.json').write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps(dict(alpha=chosen, test=t, gate=doc['gate']['passed'])), flush=True)


if __name__ == '__main__':
    main()
