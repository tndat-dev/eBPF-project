#!/usr/bin/env python3
"""The twelve values of Figure 6 of DeSFAM (page 10 of the paper, IEEE Access 13, 2025) and what they say together.

    desfam_figure6.py baselines/source/DeSFAM.pdf [--out FILE]

The figure is vector graphics: F1 and AUC for six weights alpha. Figure 15 computes its AUC from 0/1 predictions, so that AUC is
(recall + 1 - FPR) / 2. If Figure 6 does the same, F1 and AUC of one alpha give its recall and its FPR at the attack share of Figure 15.
"""
# Đọc 12 giá trị của Hình 6 (F1 và AUC theo alpha) từ toạ độ vector, suy ra mức bắt và mức báo nhầm của từng alpha.
import argparse
import itertools
import json
import re

ALPHAS, SHARE, LOW, HIGH = (0, .25, .5, .7, .85, 1), .264762, .85, 1.   # share of attacks: desfam_figure15.py; ends of the y axis
COLOURS = dict(f1='1 0.686 0 RG', auc='0.957 0.412 0.125 RG')


def curves(path):
    """Values of both curves; the clip rectangle of the axes runs from 0.85 to 1.00, the x axis is checked against the six weights."""
    import pikepdf
    with pikepdf.open(path) as pdf:
        lines = [l.strip() for l in pdf.pages[9]['/Resources']['/XObject']['/Fm1'].read_bytes().decode('latin1').split('\n')]
    num, out = r'(-?\d*\.?\d+)', {}
    for name, colour in COLOURS.items():
        i = lines.index(colour)                                     # the first use is the curve, the next one its sign in the legend
        box = [float(v) for v in lines[i - 2].split()[:4]]
        at = next(re.fullmatch(f'1 0 0 1 {num} {num} cm', l) for l in lines[i:] if l.endswith(' cm'))
        pts = [re.fullmatch(f'{num} {num} [ml]', l) for l in lines[i:i + 12]]
        pts = [(float(m[1]), float(m[2])) for m in pts if m]
        assert len(pts) == 6 and all(abs(x / pts[-1][0] - al) < 1e-4 for (x, _), al in zip(pts, ALPHAS))
        out[name] = [LOW + (HIGH - LOW) * (float(at[2]) + y - box[1]) / box[3] for _, y in pts]
    return out


def solve(f, auc, p=SHARE):
    """(recall, FPR) of 0/1 predictions with this F1 and this AUC at p attacks per window."""
    d = 2 * auc - 1
    t = f * ((1 - p) * d - p) / (f - 2 * p)
    return t, t - d


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('pdf'); ap.add_argument('--out')
    a = ap.parse_args()
    c = curves(a.pdf)
    out = dict(attack_share=SHARE, values={k: dict(zip(map(str, ALPHAS), (round(x, 5) for x in v))) for k, v in c.items()}, operating_points={})
    for al, f, auc in zip(ALPHAS, c['f1'], c['auc']):
        t, q = solve(f, auc)
        near = [solve(f + i, auc + j) for i, j in itertools.product((-.005, 0, .005), repeat=2)]     # both are rounded to 0.01
        out['operating_points'][str(al)] = dict(recall=round(t, 3), fpr=round(q, 4), recall_range=[round(min(x[0] for x in near), 3), round(max(x[0] for x in near), 3)],
                                                fpr_range=[round(max(0, min(x[1] for x in near)), 4), round(max(x[1] for x in near), 4)])
    text = json.dumps(out, indent=1)
    print(text)
    if a.out:
        open(a.out, 'w').write(text + '\n')


if __name__ == '__main__':
    main()
