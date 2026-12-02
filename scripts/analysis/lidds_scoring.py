"""How the token model is scored on LID-DS 2021, LID-DS 2019 and CB-DS: reading the archives, the development / official
split, the moment-Gumbel threshold on held-out maxima and the recording metrics (lidds-ml-v2 to v5, one implementation).

A scenario object offers ``firings(branches, alpha, name)`` = the window ends above its threshold. An attack recording is
detected when a window ending after the exploit fires (latency = its end minus the exploit time); a normal recording with
any firing is a false alarm. The recordings' split, subset and exploit time come from the alarms inventory
(validation-evidence/results-20261101/lidds-v4/*-alarms.json.gz).
"""
# HÀM CHẤM DATASET DÙNG CHUNG cho mô hình token: đọc archive, chia development/official, ngưỡng Gumbel, chỉ số theo bản ghi.
import gzip
import json
import math
from pathlib import Path
import zipfile
import zlib

import numpy as np

NORMAL_SEED, DEV_SHARE = 20261031, 0.3
ALPHA = 0.0002                       # lidds-ml-v4: level of the whole decision
TOKEN_SHARE = .9                     # share of ALPHA that the token model has (0.00018)
TOP_DROP = .01                       # the top 1 % of the held-out maxima is left out of the fit (rule R4)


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


def rows(scn, recs, branches, alpha, wanted):
    """{name: (split, detected, latency, false_alarm, subset)} for the recordings ``wanted`` selects."""
    out = {}
    for name, r in recs.items():
        if not wanted(name, r):
            continue
        fire, ex = scn.firings(branches, alpha, name), r['exploit']
        after = [t for t in fire if ex is not None and t > ex]
        out[name] = (r['split'], bool(after), after[0] - ex if after else None, bool(fire) if ex is None else any(t <= ex for t in fire), r['subset'])
    return out


def part_filter(scenario, recs, part):
    """Same parts as lidds-evaluation-v3; official recordings are not even scored when only development is wanted."""
    dev_normals = normal_dev(scenario, [n for n, r in recs.items() if r['split'] == 'test-normal'])

    def wanted(name, r):
        if part == 'all':
            return True
        if r['split'] == 'test-normal':
            return (name in dev_normals) == (part == 'development')
        return r['subset'] == part
    return wanted


def score(scenarios, docs, branches, alpha, part):
    pooled, per = [], {}
    for s, scn in scenarios.items():
        recs = docs['scenarios'][s]['alarms']
        r = list(rows(scn, recs, branches, alpha, part_filter(s, recs, part)).values())
        per[s] = metrics(r)
        pooled.extend(r)
    m = metrics(pooled)
    m['detected_within_3s'] = sum(1 for x in pooled if x[0] == 'test-normal_and_attack' and x[2] is not None and x[2] <= 3.0)
    return m, per


def write_once(path, doc):
    if Path(path).exists():
        raise FileExistsError(f'{path} exists: the official split is scored once')
    Path(path).write_text(json.dumps(doc, indent=1, default=float))


def load(path):
    return json.load(gzip.open(path, 'rt'))
