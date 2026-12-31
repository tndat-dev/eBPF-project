#!/usr/bin/env python3
"""What DeSFAM's test set was, read from the drawing of Figure 15 (page 19 of the paper, IEEE Access 13, 2025).

    desfam_figure15.py baselines/source/DeSFAM.pdf [--out FILE]

The figure is vector graphics: both curves come from 0/1 predictions, so each has one inner corner, and its coordinates are
written with three decimals. They give FPR, recall, attack share and precision; only whole numbers of attacks, benign units,
detections and false alarms can produce them. The smallest test set that does tells whether sequences or windows were counted.
"""
# Suy ngược số mẫu test của DeSFAM từ toạ độ của Hình 15 để biết bài chấm theo chuỗi hay theo cửa sổ.
import argparse
import json
import math

UNIT, SEQUENCES = 178.1651, 6850        # axis length 0..1 in points (tick positions, four decimals); benign sequences of DongTing


def corners(path):
    import pikepdf
    with pikepdf.open(path) as pdf:
        x = next(x for x in pdf.pages[18]['/Resources']['/XObject'].values() if x.get('/Subtype') == '/Form' and b'0.122 0.467 0.706 RG' in x.read_bytes())
        text = x.read_bytes().decode('latin1').split('\n')
    lines = [[float(v) for v in l.split()[:-1]] for l in text if l.endswith(' l') and len(l.split()) == 3]
    base = [[float(v) for v in l.split()[:-1]] for l in text if l.startswith('1 0 0 1 196.2821 60') and l.strip().endswith('cm')]
    pr = next([lines[i + k] for k in range(4)] for i, l in enumerate(lines) if l == [-18.966, 0.])
    roc = next([lines[i + k] for k in range(2)] for i, l in enumerate(lines) if l == [3.719, 159.199])
    return pr, roc, base[0]


def search(m, tol, most):
    """Every (total, attacks, benign, detections, false alarms) that meets all four readings within tol points."""
    r, out = tol / UNIT, []
    whole = lambda n, v: range(math.ceil(n * (v - r)), math.floor(n * (v + r)) + 1)
    for n in range(20, most + 1):
        for p in whole(n, m['share']):
            b = n - p
            false = whole(b, m['fpr'])
            if len(false):
                out += [(n, p, b, p - miss, f) for miss in whole(p, 1 - m['recall']) for f in false
                        if p > miss and abs((p - miss) / (p - miss + f) - m['precision']) <= r]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('pdf'); ap.add_argument('--out'); ap.add_argument('--most', type=int, default=17000)
    a = ap.parse_args()
    pr, roc, base = corners(a.pdf)
    m = dict(fpr=roc[0][0] / UNIT, recall=roc[0][1] / UNIT, share=(base[5] - 13.7317) / UNIT, precision=(base[5] - 13.7317 + pr[1][1]) / UNIT)
    p, q, t = m['share'], m['fpr'], m['recall']
    check = dict(precision_from_the_other_three=p * t / (p * t + (1 - p) * q), f1=2 * m['precision'] * t / (m['precision'] + t), accuracy=p * t + (1 - p) * (1 - q),
                 balanced_accuracy=(t + 1 - q) / 2, average_precision=t * m['precision'] + (1 - t) * p)
    out = dict(figure=dict(m), check=check, benign_sequences_in_dongting=SEQUENCES, searches=[])
    for tol in (.0006, .001):
        s = search(m, tol, a.most)
        out['searches'].append(dict(tolerance_points=tol, up_to=a.most, solutions=len(s), smallest=s[0] if s else None,
                                    with_at_most_all_benign_sequences=next((x for x in s if x[2] <= SEQUENCES), None)))
    text = json.dumps(out, indent=1)
    print(text)
    if a.out:
        open(a.out, 'w').write(text + '\n')


if __name__ == '__main__':
    main()
