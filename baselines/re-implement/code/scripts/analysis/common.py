"""Shared scoring rules of protocol baseline-comparison-v1, copied unchanged from the repository's evaluation code so this
package runs without the Pulse system.

Sources in the project repository, not in this package (same function bodies):
- split_recordings, load, part_filter (+ normal_dev), metrics (+ wilson), gumbel, threshold, trimmed_gumbel:
  scripts/analysis/lidds_scoring.py
- recording: sentinel_pulse/lidds/recordings.py
- fold_of: scripts/analysis/lidds_token_study.py
- dev_threshold, choose, at_budgets, BUDGETS, ALPHAS, TRIMS, LEVELS: scripts/analysis/lidds_baselines.py
- TRIM, ALPHA (level and trim of the 'gumbel' threshold): scripts/analysis/lidds_poisoning.py
- CHOICE_BUDGET: false-alarm budget of the 'choice' field of the pooled summary (5, the development false alarms of the
  reference system in lidds_poisoning.T3_DEVELOPMENT); it only fills that field, no threshold of a shard depends on it.

An archive is one scenario in the LID-DS 2021 layout (data/cbds.py builds CB-DS.zip): <scenario>/training,
<scenario>/validation, <scenario>/test/normal, <scenario>/test/normal_and_attack, each recording an inner zip holding the
syscall trace (.sc) and its metadata (.json). The alarms inventory (*-alarms.json.gz) gives each test recording's split,
subset and exploit time.
"""
import gzip
import hashlib
import io
import json
import math
import zipfile
import zlib

import numpy as np

NORMAL_SEED, DEV_SHARE = 20261031, 0.3
TOP_DROP = .01
TRIM, ALPHA = 0.005, 0.0003
CHOICE_BUDGET = 5
LEVELS = tuple(float(x) for x in np.logspace(-8, np.log10(0.5), 400))
BUDGETS = (3, 5, 12, 34)
ALPHAS, TRIMS = (0.01, 0.003, 0.001, 0.0005, 0.0003, 0.00018, 0.0001, 0.00005), (0, 0.005, 0.01, 0.02, 0.05)


# ------------------------------------------------------------------ reading (lidds_scoring.py, recordings.py)

def split_recordings(archive, wanted):
    """(split, name, inner zip bytes) of the recordings of the ``wanted`` splits only (others are not read)."""
    outer = zipfile.ZipFile(archive)
    for member in sorted(outer.namelist()):
        if not member.endswith('.zip') or member.startswith('__MACOSX'):
            continue
        parts = member.split('/')
        split = '/'.join(parts[1:-1]).replace('/', '-')
        if split in wanted:
            yield split, parts[-1][:-4], outer.read(member)


def recording(inner: bytes):
    """(metadata, syscall lines) of one inner recording zip."""
    z = zipfile.ZipFile(io.BytesIO(inner))
    names = z.namelist()
    meta = json.loads(z.read(next(n for n in names if n.endswith('.json'))))
    sc = z.read(next(n for n in names if n.endswith('.sc'))).decode(errors='replace').splitlines()
    return meta, sc


def load(path):
    return json.load(gzip.open(path, 'rt'))


def fold_of(name, folds):
    return int(hashlib.sha256(name.encode()).hexdigest(), 16) % folds


# ------------------------------------------------------------------ metrics and thresholds (lidds_scoring.py)

def wilson(k, n, z=1.96):
    if not n:
        return None
    p = k / n; den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [c - h, c + h]


def normal_dev(scenario, names):
    names = sorted(names)
    order = np.random.default_rng(NORMAL_SEED + zlib.crc32(scenario.encode())).permutation(len(names))
    return {names[i] for i in order[:round(DEV_SHARE * len(names))]}


def metrics(rows):
    att = [r for r in rows if r[0] == 'test-normal_and_attack']; nor = [r for r in rows if r[0] == 'test-normal']
    det = sum(r[1] for r in att); fa = sum(r[3] for r in nor)
    lat = [r[2] for r in att if r[2] is not None]
    out = dict(attack_recordings=len(att), detected=det, recall=det / len(att) if att else None,
               recall_ci95=wilson(det, len(att)), normal_recordings=len(nor), false_alarm_recordings=fa,
               false_alarm_rate=fa / len(nor) if nor else None, false_alarm_ci95=wilson(fa, len(nor)),
               latency_p50=float(np.percentile(lat, 50)) if lat else None,
               latency_p95=float(np.percentile(lat, 95)) if lat else None)
    rr, fr = out['recall'], out['false_alarm_rate']
    out['precision_1to1'] = rr / (rr + fr) if rr is not None and fr is not None and rr + fr else None
    out['precision_base_rate'] = det / (det + fa) if det + fa else None
    return out


def gumbel(maxima):
    beta = max(float(np.std(maxima)) * math.sqrt(6) / math.pi, 1e-6)
    return float(np.mean(maxima)) - 0.5772 * beta, beta


def threshold(fit, alpha):
    return fit[0] - fit[1] * math.log(-math.log(1 - alpha))


def trimmed_gumbel(maxima, drop=TOP_DROP):
    """Moment Gumbel without the top share of the maxima (at least one): rule R4 of the protocol."""
    x = np.sort(np.asarray(maxima, float))
    return gumbel(x[:max(2, len(x) - max(1, int(round(len(x) * drop))))])


def part_filter(scenario, recs, part):
    """development / official / all part of the test recordings (CB-DS is scored with part 'all')."""
    dev_normals = normal_dev(scenario, [n for n, r in recs.items() if r['split'] == 'test-normal'])

    def wanted(name, r):
        if part == 'all':
            return True
        if r['split'] == 'test-normal':
            return (name in dev_normals) == (part == 'development')
        return r['subset'] == part
    return wanted


# ------------------------------------------------------------------ threshold sweeps (lidds_baselines.py)

def fit_gumbel(maxima, trim):
    return trimmed_gumbel(maxima, trim) if trim else gumbel(maxima)


def dev_threshold(maxima, choice):
    return threshold(fit_gumbel(maxima, choice['trim']), choice['alpha'])


def choose(runs, most):
    """alpha' and trim with the most detections at `most` false alarms or fewer, None when none qualifies."""
    points = []
    for alpha in ALPHAS:
        for trim in TRIMS:
            det = fa = 0
            for r in runs:
                t = dev_threshold(r['maxima'], dict(alpha=alpha, trim=trim))
                det += sum(x > t for x in r['att'])
                fa += sum(x > t for x in r['nor'])
            if fa <= most:
                points.append(((det, -fa, -alpha, -trim), dict(alpha=alpha, trim=trim, detected=det, false_alarm_recordings=fa)))
    return max(points, key=lambda p: p[0])[1] if points else None


def at_budgets(runs, budgets):
    """Best (detected, false-alarm recordings) of the Gumbel level sweep with at most b false alarms, per b."""
    points = []
    for level in LEVELS:
        det = fa = 0
        for r in runs:
            t = threshold(r['fit'], level)
            det += sum(x > t for x in r['att'])
            fa += sum(x > t for x in r['nor'])
        points.append((det, fa))
    return {str(b): max((p for p in points if p[1] <= b), key=lambda p: (p[0], -p[1]), default=None) for b in budgets}
