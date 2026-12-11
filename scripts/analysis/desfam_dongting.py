#!/usr/bin/env python3
"""DeSFAM (SyscallAD) on DongTing, the fidelity gate of amendment 8 of baseline-comparison-v1.

    desfam_dongting.py --data DIR --out DIR [--device cuda] [--threads 8] [--set key=value ...]

DIR holds Zenodo record 6627050: Normal_data.zip, Abnormal_data.zip and split/kernel_convert_baseline.csv (the sheet of
Baseline.xlsx as CSV). Both zips hold zips of '|'-separated syscall logs named sy_<kcb_bug_name>[.log]. Every sequence is
cut to its first 4,495 syscalls. The model learns the benign DTDS-train sequences, stops early on the benign
DTDS-validation windows, chooses alpha by attack-class F1 on DTDS-validation with T0 = 99.5th percentile of the benign
validation windows, and is scored once on DTDS-test: a sequence is an attack when a window's A is above T0; its score is
the largest A (AUC, AP). Amendment 9 adds T0 from the benign training windows and the EMA rule of Algorithm 2 (four
configurations, the one with the best validation F1 is chosen) and a label-tuned threshold reported only. Gate: test
attack F1 of the chosen configuration within 0.03 of 0.92 (paper Table 11).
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
SHARES = (0.254, 0.5)                    # amendment 10: attack share implied by the paper, and balanced
CONFIGS = ('validation+fixed', 'validation+ema', 'training+fixed', 'training+ema')   # amendment 9, in tie order
GATE = dict(f1=0.92, auc=0.94, ap=0.87, accuracy=0.96, tolerance=0.03)
KS = (0.0, 0.01, 0.02, 0.05, 0.1, 0.2, 0.3, 0.5)  # amendment 12: share of flagged windows that makes a sequence an attack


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


def sequence_scores(comps, alpha):
    return np.asarray([(alpha * v + (1 - alpha) * f).max() if len(v) else 0.0 for v, f in comps])


def evaluate(det, comps, y, alpha, t0, windows=False):
    """Sequence metrics of the fixed and EMA rules; with windows=True also window metrics (amendment 10: every window
    carries its sequence's label)."""
    A = [alpha * v + (1 - alpha) * f for v, f in comps]
    score = sequence_scores(comps, alpha)
    ema_w = [det.ema_flags(a, t0) for a in A]
    fixed = metrics(y, score, score > t0)
    ema = metrics(y, score, [e.any() for e in ema_w])
    if not windows:
        return fixed, ema
    yw = np.concatenate([np.full(len(a), bool(t)) for a, t in zip(A, y)])
    sw = np.concatenate(A)
    return fixed, ema, metrics(yw, sw, sw > t0), metrics(yw, sw, np.concatenate(ema_w))


def flag_shares(det, comps, alpha, t0, rule):
    """Amendment 12: per sequence, the share of its windows flagged by the amendment-9 rule (fixed or EMA from T0), and
    the largest A (tie-break and the reference AUC)."""
    A = [alpha * v + (1 - alpha) * f for v, f in comps]
    flags = [det.ema_flags(a, t0) if rule == 'ema' else a > t0 for a in A]
    share = np.asarray([fl.mean() if len(fl) else 0.0 for fl in flags])
    mx = np.asarray([a.max() if len(a) else 0.0 for a in A])
    return share, mx


def share_metrics(y, share, mx, k):
    """Sequence metrics of 'share >= k' (k = 0: any flagged window); AUC and AP of the share, ties broken by the largest A."""
    from sklearn.metrics import average_precision_score, roc_auc_score
    from scipy.stats import rankdata
    score = share + rankdata(mx) / (len(mx) + 1) * 1e-7
    pred = share > 0 if k == 0 else share >= k
    m = metrics(y, score, pred)
    m.update(auc_largest_a=float(roc_auc_score(y, mx)), ap_largest_a=float(average_precision_score(y, mx)))
    return m


def amendment_12(det, res, source):
    """Readings D1 (choice by validation F1) and D2 (choice by validation F1 re-weighted to 0.254) of amendment 12."""
    grid = {}
    for name in CONFIGS:
        src, rule = name.split('+')
        for alpha in ALPHAS:
            t0 = float(np.percentile(np.concatenate([alpha * v + (1 - alpha) * f for v, f in source[src]]), det.s.pct))
            sh = {cls: flag_shares(det, res[cls]['comps'], alpha, t0, rule) for cls in ('DTDS-validation', 'DTDS-test')}
            for k in KS:
                g = dict(config=name, alpha=alpha, k=k, t0=t0)
                for cls in sh:
                    m = share_metrics(res[cls]['y'], *sh[cls], k)
                    g[cls] = dict(m, **{f'p{q}': reweighted(m, q) for q in SHARES})
                grid[f'{name}|{alpha}|{k}'] = g
    out = {}
    for reading, key in (('D1_sequence_rule', lambda m: m['f1']), ('D2_paper_share', lambda m: m[f'p{SHARES[0]}']['f1'])):
        best = max(grid.values(), key=lambda g: (round(key(g['DTDS-validation']), 6), -CONFIGS.index(g['config']), -g['k'],
                                                 -abs(g['alpha'] - 0.7)))
        test = best['DTDS-test'] if reading.startswith('D1') else dict(best['DTDS-test'][f'p{SHARES[0]}'],
                                                                         auc=best['DTDS-test']['auc'], ap=best['DTDS-test']['ap'])
        out[reading] = dict(chosen={k: best[k] for k in ('config', 'alpha', 'k', 't0')}, validation=best['DTDS-validation'],
                            test=test, test_full=best['DTDS-test'],
                            gate=dict(GATE, passed=abs(test['f1'] - GATE['f1']) <= GATE['tolerance']))
    out['grid'] = grid
    return out


def reweighted(m, p):
    """Amendment 10: sequence TPR and FPR re-weighted to an attack share p."""
    tpr = m['recall']
    fpr = m['fp'] / (m['fp'] + m['tn']) if m['fp'] + m['tn'] else 0.0
    prec = tpr * p / (tpr * p + fpr * (1 - p)) if tpr * p + fpr * (1 - p) else 0.0
    return dict(p=p, precision=prec, recall=tpr, fpr=fpr, f1=2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0,
                accuracy=p * tpr + (1 - p) * (1 - fpr), auc=m['auc'], ap_at_this_share='not re-weighted')


def pick(grid, key):
    """alpha with the best validation F1 under `key`; ties to the alpha nearest 0.7."""
    return max(ALPHAS, key=lambda x: (round(grid[str(x)]['DTDS-validation'][key]['f1'], 6), -abs(x - 0.7)))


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
    train_comps = components(det, [n for n, _ in train])[0]
    vb = [c for c, y in zip(res['DTDS-validation']['comps'], res['DTDS-validation']['y']) if not y]
    source = dict(validation=vb, training=train_comps)

    def combined(comps, alpha):
        return np.concatenate([alpha * v + (1 - alpha) * f for v, f in comps])

    configs, readings = {}, {c: {} for c in CONFIGS}
    for name in CONFIGS:                                      # amendment 9: T0 source x fixed / EMA
        src, rule = name.split('+')
        grid = {}
        for alpha in ALPHAS:
            thr = float(np.percentile(combined(source[src], alpha), det.s.pct))
            g = dict(t0=thr)
            for cls in ('DTDS-validation', 'DTDS-test'):
                fixed, ema, fixed_w, ema_w = evaluate(det, res[cls]['comps'], res[cls]['y'], alpha, thr, windows=True)
                g[cls] = fixed if rule == 'fixed' else ema
                readings[name].setdefault(str(alpha), dict(t0=thr))[cls] = {
                    'window': fixed_w if rule == 'fixed' else ema_w,
                    **{f'p{q}': reweighted(g[cls], q) for q in SHARES}}
            grid[str(alpha)] = g
        alpha = max(ALPHAS, key=lambda x: (round(grid[str(x)]['DTDS-validation']['f1'], 6), -abs(x - 0.7)))
        configs[name] = dict(alpha=alpha, t0=grid[str(alpha)]['t0'], validation=grid[str(alpha)]['DTDS-validation'],
                             test=grid[str(alpha)]['DTDS-test'], alpha_grid=grid)
    chosen = max(CONFIGS, key=lambda c: (round(configs[c]['validation']['f1'], 6), -CONFIGS.index(c)))
    t = configs[chosen]['test']
    a10 = {}                                                  # amendment 10: window and re-weighted readings
    for key in ('window', f'p{SHARES[0]}'):
        per = {}
        for name in CONFIGS:
            al = pick(readings[name], key)
            per[name] = dict(alpha=al, t0=readings[name][str(al)]['t0'],
                             validation=readings[name][str(al)]['DTDS-validation'][key],
                             test=readings[name][str(al)]['DTDS-test'][key],
                             test_other_shares={k: v for k, v in readings[name][str(al)]['DTDS-test'].items() if k.startswith('p')})
        ch = max(CONFIGS, key=lambda c: (round(per[c]['validation']['f1'], 6), -CONFIGS.index(c)))
        a10[key] = dict(configurations=per, chosen=ch, test=per[ch]['test'],
                        gate=dict(GATE, passed=abs(per[ch]['test']['f1'] - GATE['f1']) <= GATE['tolerance']))
    reference = {}                                            # reported only: threshold tuned with labels
    for alpha in ALPHAS:
        sv = sequence_scores(res['DTDS-validation']['comps'], alpha)
        st = sequence_scores(res['DTDS-test']['comps'], alpha)
        yv = np.asarray(res['DTDS-validation']['y'], bool)
        cand = np.unique(sv)
        best = max(cand, key=lambda c: metrics(yv, sv, sv >= c)['f1'])
        reference[str(alpha)] = dict(threshold=float(best), validation=metrics(yv, sv, sv >= best),
                                     test=metrics(res['DTDS-test']['y'], st, st >= best))
    a12 = amendment_12(det, res, source)
    all_attack = {c: dict(f1=2 * np.mean(r['y']) / (1 + np.mean(r['y'])), accuracy=float(np.mean(r['y'])))
                  for c, r in res.items()}
    doc = dict(protocol='baseline-comparison-v1 amendments 8, 9, 10 and 12', dataset='DongTing (Zenodo 6627050)', cut=CUT,
               sequences={c: dict(total=len(v), attack=sum(x[1] for x in v)) for c, v in part.items()},
               data_stats=stats, settings=vars(det.s), model_stats=det.stats, history=getattr(det, 'history', None),
               seconds=dict(load=round(t1 - t0), fit=round(fit_s), score=round(score_s)),
               windows={c: dict(windows=r['windows'], scored=r['scored']) for c, r in res.items()},
               configurations=configs, chosen=chosen, alpha=configs[chosen]['alpha'], test=t,
               label_tuned_reference=reference, all_attack=all_attack, amendment_10=a10, amendment_12=a12,
               gate=dict(GATE, passed=abs(t['f1'] - GATE['f1']) <= GATE['tolerance']))
    (out / 'dongting-summary.json').write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps({k: dict(chosen=v['chosen'], f1=v['test']['f1'], gate=v['gate']['passed']) for k, v in a10.items()}), flush=True)
    print(json.dumps({k: dict(chosen=v['chosen'], test={m: v['test'].get(m) for m in ('f1', 'precision', 'recall', 'accuracy', 'auc', 'ap')},
                              gate=v['gate']['passed']) for k, v in a12.items() if k != 'grid'}), flush=True)
    print(json.dumps(dict(chosen=chosen, alpha=doc['alpha'], test=t, gate=doc['gate']['passed'],
                          configs={c: dict(alpha=v['alpha'], val_f1=v['validation']['f1'], test_f1=v['test']['f1'])
                                   for c, v in configs.items()})), flush=True)


if __name__ == '__main__':
    main()
