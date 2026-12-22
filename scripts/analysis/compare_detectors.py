#!/usr/bin/env python3
"""Pulse (t3), U-SCAD and FedMon on the same LID-DS / CB-DS recordings (protocol baseline-comparison-v1).

    compare_detectors.py run  --archives DIR --scenario S --alarms A.json.gz --part development|official|all --arm ARM --out DIR
    compare_detectors.py t3   --caches DIR --scenario S --alarms A.json.gz --part development|official|all --out DIR
    compare_detectors.py pool --out DIR --part P [--choices development-summary.json] [--reference-arm t3]

ARM: uscad, uscad-onehot (no parameters, Table 9 of the paper), uscad-nofilter, fedmon (federated, 3 clients),
fedmon-central, fedmon-local, desfam (SyscallAD: VAE + Isolation Forest), desfam-risk (severity score >= 8),
desfam-profile (allowed-syscall profile). A job writes one shard <out>/<part>/<arm>/<scenario>.json and is skipped when it exists.

Same rules as scripts/analysis/lidds_baselines.py for every arm: the model learns the training recordings (one in ten
kept for early stopping), the held-out maxima are the validation recordings' largest window scores, an attack recording
is detected when a window ending after the exploit is above the threshold, a test normal recording with any window above
it is a false-alarm recording. Thresholds: 'gumbel' (trimmed Gumbel of the held-out maxima at t3's trim and alpha'),
'own' (the method's own rule: POT for U-SCAD, a percentile for FedMon, t3's Gumbel for t3), 'max' (largest held-out
maximum), 'dev' (official only: alpha' and trim chosen on development, as amendment 1 of token-baseline-v2).
A shard keeps, per test recording, the largest score before the exploit (whole recording when normal) and the ladder of
new maxima after it, so the pooled step can score any threshold with its first detection time.
"""
# So Pulse (t3), U-SCAD và FedMon trên cùng bản ghi dataset, cùng luật ngưỡng và cách tính bản ghi phát hiện/báo nhầm.
import argparse
import json
import math
from pathlib import Path
import re
import sys
import time

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lidds_baselines as lb  # noqa: E402
from sentinel_pulse.lidds import recordings, signals  # noqa: E402

lp, scoring, st = lb.lp, lb.scoring, lb.st
ARMS = ('uscad', 'uscad-onehot', 'uscad-nofilter', 'fedmon', 'fedmon-central', 'fedmon-local',
        'desfam', 'desfam-risk', 'desfam-profile')


def overrides(pairs):
    """--set key=value pairs as typed values (int, float, else str)."""
    out = {}
    for p in pairs or ():
        k, v = p.split('=', 1)
        for cast in (int, float):
            try:
                v = cast(v); break
            except ValueError:
                pass
        out[k] = v
    return out


def label(arm, pairs):
    """Directory name of an arm with its overrides, e.g. uscad@fasttext_dim=100,window=128."""
    return arm + ('@' + ','.join(sorted(pairs)) if pairs else '')


def make(arm, threads, pairs=()):
    extra = overrides(pairs)
    if arm.startswith('uscad'):
        from baselines.uscad.detector import USCAD, Settings
        if 'window' in extra and 'stride' not in extra:
            extra['stride'] = extra['window'] // 2
        return USCAD(Settings(params=arm != 'uscad-onehot', filtering=arm != 'uscad-nofilter', threads=threads, **extra))
    if arm.startswith('desfam'):
        from baselines.desfam.detector import DeSFAM, Settings
        mode = {'desfam': 'syscallad', 'desfam-risk': 'risk', 'desfam-profile': 'profile'}[arm]
        return DeSFAM(Settings(mode=mode, threads=threads, **extra))
    from baselines.fedmon.detector import FedMon, Settings
    mode = {'fedmon': 'federated', 'fedmon-central': 'centralized', 'fedmon-local': 'local'}[arm]
    return FedMon(Settings(mode=mode, threads=threads, **extra))


def read(archive, splits, keep=lambda name, split: True):
    from baselines.events import parse
    for split, name, blob in scoring.split_recordings(archive, set(splits)):
        if keep(name, split):
            yield split, name, parse(name, recordings.recording(blob)[1])


def summary(a, exploit):
    """(largest score before the exploit or of the whole normal recording, ladder of new maxima after the exploit)."""
    if not len(a):
        return -math.inf, []
    before = a[:, 1] if exploit is None else a[a[:, 0] <= exploit, 1]
    ladder, top = [], -math.inf
    if exploit is not None:
        for t, s in a[a[:, 0] > exploit][:, :2]:
            if s > top:
                ladder.append((float(t), float(s))); top = s
    return (float(before.max()) if len(before) else -math.inf), ladder


def window_counts(a, exploit, thresholds):
    """Per threshold: (windows, windows above it) for attack-labelled and normal-labelled windows (paper-style F1)."""
    out = {}
    for k, t in thresholds.items():
        att = a[a[:, 0] > exploit] if exploit is not None else a[:0]
        nor = a[a[:, 0] <= exploit] if exploit is not None else a
        out[k] = [len(att), int((att[:, 1] > t).sum()), len(nor), int((nor[:, 1] > t).sum())]
    return out


def scenario_mean_f1(ds, rule, key='windows'):
    """Table 8 of the U-SCAD paper (CB-DS): window P, R, F1 per attack scenario, each scored on its own attack
    recordings plus every normal recording, then the mean over scenarios. None when the shards hold no CB-DS."""
    if not any(d['scenario'] == 'CB-DS' for d in ds):
        return None
    groups = {}
    for d in ds:
        for n, r in d['recordings'].items():
            groups.setdefault(re.sub(r'_\d+$', '', n), []).append(r[key][rule])
    normal = np.sum(groups.pop('normal', [np.zeros(4)]), 0)
    per = {}
    for s, ws in sorted(groups.items()):
        w = np.sum(ws, 0)
        tp, fn, fp = w[1], w[0] - w[1], w[3] + normal[3]
        per[s] = [float(tp / (tp + fp)) if tp + fp else 0.0, float(tp / (tp + fn)) if tp + fn else 0.0,
                  float(2 * tp / (2 * tp + fp + fn)) if 2 * tp + fp + fn else 0.0]
    mean = np.mean(list(per.values()), 0) if per else [None] * 3
    return dict(precision=float(mean[0]), recall=float(mean[1]), f1=float(mean[2]), scenarios=len(per), per_scenario=per)


def scenario_mean_recording(ds, rule):
    """Amendment 10, CHIDS reading of Table 8: per CB-DS attack scenario, recording P, R, F1 (an attack recording counts
    when any window anywhere is above the threshold; FP = test normal recordings with any window above it, shared by
    every scenario) and the balanced precision TPR / (TPR + FPR); then the mean over scenarios."""
    if not any(d['scenario'] == 'CB-DS' for d in ds):
        return None
    groups = {}
    for d in ds:
        thr = d['thresholds'][rule]
        for n, r in d['recordings'].items():
            hit = r['before'] > thr or any(s > thr for _, s in r['ladder'])
            groups.setdefault(re.sub(r'_\d+$', '', n), []).append(hit)
    normal = groups.pop('normal', [])
    fp, nn = sum(normal), len(normal)
    fpr = fp / nn if nn else 0.0
    per = {}
    for s, hits in sorted(groups.items()):
        tp = sum(hits); fn = len(hits) - tp; tpr = tp / len(hits) if hits else 0.0
        p = tp / (tp + fp) if tp + fp else 0.0
        pb = tpr / (tpr + fpr) if tpr + fpr else 0.0
        per[s] = dict(precision=p, recall=tpr, f1=2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0,
                      balanced_precision=pb, balanced_f1=2 * pb * tpr / (pb + tpr) if pb + tpr else 0.0, tp=tp, attack=len(hits))
    keys = ('precision', 'recall', 'f1', 'balanced_precision', 'balanced_f1')
    mean = {k: float(np.mean([v[k] for v in per.values()])) for k in keys} if per else {}
    return dict(mean, false_alarm_recordings=fp, normal_recordings=nn, scenarios=len(per), per_scenario=per)


def _spot_flags(job):
    spot, x = job
    return spot.stream(x)[0] if len(x) else np.zeros(0, bool)


def _spot_streams(spot, series, processes):
    """Alarm flags of every series. Each series starts from the calibrated state (SPOT.stream copies it), so the series
    are independent and a process pool gives the same flags in the same order as the serial loop."""
    if processes <= 1 or len(series) < 2:
        return [_spot_flags((spot, x)) for x in series]
    import multiprocessing as mp
    with mp.get_context('spawn').Pool(processes) as pool:
        return pool.map(_spot_flags, [(spot, x) for x in series], chunksize=1)


def spot_reading(a, arm, ds, labels):
    """Amendment 10, SPOT reading: needs <shard>.scores.npz for every shard and U-SCAD's q and level. Returns the same
    numbers as a threshold rule ('spot'): recordings, window counts under both labels and the scenario means."""
    from baselines.pot import SPOT
    out_docs = []
    if not ds:
        return None
    for d in ds:
        sc = scores_path(shard_path(a.out, a.part, arm, d['scenario']))
        st_ = d.get('settings') or {}
        if not sc.exists() or 'q' not in st_:
            return None
        with np.load(sc) as z:
            val = [z[k] for k in sorted(z.files) if k.startswith('validation/')]
            tests = {k[5:]: z[k] for k in z.files if k.startswith('test/')}
        level, q = getattr(a, 'spot_point', None) or (st_['level'], st_['q'])     # amendment 16: point chosen on CB-DS
        spot = SPOT(np.concatenate([v[:, 1] for v in val if len(v)] or [np.zeros(0)]), q, level)
        recs = {}
        names = list(d['recordings'])
        streamed = _spot_streams(spot, [tests.get(n, np.zeros((0, 3)))[:, 1] for n in names], getattr(a, 'threads', 1) or 1)
        for name, flags in zip(names, streamed):
            r = d['recordings'][name]
            w = tests.get(name, np.zeros((0, 3)))
            ex = r['exploit']
            att = w[:, 0] > ex if ex is not None else np.zeros(len(w), bool)
            win = [int(att.sum()), int((flags & att).sum()), int((~att).sum()), int((flags & ~att).sum())]
            rec = dict(split=r['split'], exploit=ex, detected=bool((flags & att).any()), alarmed_before=bool((flags & ~att).any()),
                       windows={'spot': win})
            if labels is not None and w.shape[1] > 2:
                lab = labels.get(name) if ex is not None else None
                pa = (np.searchsorted(lab, w[:, 0], 'right') > np.searchsorted(lab, w[:, 2], 'left')) if lab is not None else np.zeros(len(w), bool)
                rec['windows_proc'] = {'spot': [int(pa.sum()), int((flags & pa).sum()), int((~pa).sum()), int((flags & ~pa).sum())]}
            recs[name] = rec
        out_docs.append(dict(scenario=d['scenario'], recordings=recs, initial=spot.initial()))
    att = [r for d in out_docs for r in d['recordings'].values() if r['exploit'] is not None]
    nor = [r for d in out_docs for r in d['recordings'].values() if r['exploit'] is None]
    res = dict(level=level, q=q, initial_threshold=[d['initial'] for d in out_docs], detected=sum(r['detected'] for r in att), attack_recordings=len(att),
               false_alarm_recordings=sum(r['alarmed_before'] for r in nor), normal_recordings=len(nor),
               window_scenario_mean=scenario_mean_f1(out_docs, 'spot'))
    if all('windows_proc' in r for d in out_docs for r in d['recordings'].values()):
        res['proc_scenario_mean'] = scenario_mean_f1(out_docs, 'spot', 'windows_proc')
    return res


# ------------------------------------------------------------------------------------------------ amendment 12

CV_LEVELS, CV_QS, SPOT_LEVELS, CV_FOLDS, CV_SEED = (0.90, 0.95, 0.98, 0.99), (1e-1, 3e-2, 1e-2, 3e-3, 1e-3, 3e-4, 1e-4), (0.98, 0.99), 4, 1212
_CV = {}                                                          # per-worker data, filled by _cv_init


def _cv_init(specs, labels_path):
    labels = load_labels(labels_path)
    _CV['shards'] = []
    for sc, recs in specs:
        with np.load(sc) as z:
            val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/') and len(z[k])] or [np.zeros(0)])
            tests = {k[5:]: z[k] for k in z.files if k.startswith('test/')}
        _CV['shards'].append((val, tests, {n: (ex, (labels or {}).get(n) if ex is not None else None) for n, ex in recs.items()}))


def _cv_point(job):
    """Per recording of every shard: (hit anywhere, time-label window counts, process-label window counts) at one POT point.
    A job (kind, level, q, part, parts) covers the recordings whose position in the shard is part modulo parts; every
    recording is computed on its own (SPOT restarts from the calibrated state), so the parts of a point join exactly."""
    from baselines.pot import SPOT, pot_threshold
    kind, level, q, part, parts = job
    out = []
    for val, tests, recs in _CV['shards']:
        if kind == 'pot':
            z = pot_threshold(val, q, level)
            spot = None
        else:
            spot = SPOT(val, q, level)
        res = {}
        for i, (name, (ex, lab)) in enumerate(recs.items()):
            if i % parts != part:
                continue
            w = tests.get(name, np.zeros((0, 3)))
            flags = (w[:, 1] > z) if spot is None else (spot.stream(w[:, 1])[0] if len(w) else np.zeros(0, bool))
            att = w[:, 0] > ex if ex is not None else np.zeros(len(w), bool)
            tw = [int(att.sum()), int((flags & att).sum()), int((~att).sum()), int((flags & ~att).sum())]
            pw = None
            if lab is not None or (ex is None and w.shape[1] > 2):
                pa = (np.searchsorted(lab, w[:, 0], 'right') > np.searchsorted(lab, w[:, 2], 'left')) if lab is not None else np.zeros(len(w), bool)
                pw = [int(pa.sum()), int((flags & pa).sum()), int((~pa).sum()), int((flags & ~pa).sum())]
            res[name] = (bool(flags.any()), tw, pw)
        out.append(res)
    return job, out


def cv_cache_dir(specs, labels_path):
    """Directory next to the first shard's scores for finished CV jobs; its name hashes the score files (path, size,
    mtime) and the label file, so changed inputs never reuse old results."""
    import hashlib
    key = [[sc, Path(sc).stat().st_size, Path(sc).stat().st_mtime_ns] for sc, _ in specs] + [str(labels_path or '')]
    return Path(specs[0][0]).parent / ('.cv-cache-' + hashlib.sha256(json.dumps(key).encode()).hexdigest()[:16])


def cv_folds(names, k=CV_FOLDS, seed=CV_SEED):
    """Amendment 12: within each scenario group (name without the trailing number; 'normal' is its own group) the names in
    order, shuffled with a fresh generator seeded `seed`, dealt round-robin into k folds."""
    groups, fold = {}, {}
    for n in sorted(names):
        groups.setdefault(re.sub(r'_\d+$', '', n), []).append(n)
    for g, ns in sorted(groups.items()):
        for i, j in enumerate(np.random.default_rng(seed).permutation(len(ns))):
            fold[ns[j]] = i % k
    return fold


def cv_metric(point, names, reading):
    """Mean over CB-DS attack scenarios of the reading's F1 on the recordings `names` (normal ones shared by every scenario)."""
    groups = {}
    for n in names:
        groups.setdefault(re.sub(r'_\d+$', '', n), []).append(point[n])
    normal = groups.pop('normal', [])
    if reading == 'U1_recording':
        fp = sum(h for h, _, _ in normal)
        f1 = []
        for rs in groups.values():
            tp = sum(h for h, _, _ in rs); fn = len(rs) - tp
            f1.append(2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0)
        return float(np.mean(f1)) if f1 else None
    i = 1 if reading == 'U2_window_time' else 2
    if any(r[i] is None for rs in [normal, *groups.values()] for r in rs):
        return None
    nfp = sum(r[i][3] for r in normal)
    f1 = []
    for rs in groups.values():
        w = np.sum([r[i] for r in rs], 0)
        tp, fn, fp = w[1], w[0] - w[1], w[3] + nfp
        f1.append(float(2 * tp / (2 * tp + fp + fn)) if 2 * tp + fp + fn else 0.0)
    return float(np.mean(f1)) if f1 else None


def cv_reading(a, arm, ds, labels_path, threads=4):
    """Amendment 12, U-SCAD fidelity readings: POT level and q (fixed POT and SPOT) chosen by 4-fold cross-validation on
    the CB-DS test recordings, per reading; returns the held-out means, the chosen points and the whole grid."""
    if not ds or any(d['scenario'] != 'CB-DS' for d in ds):
        return None
    specs = []
    for d in ds:
        sc = scores_path(shard_path(a.out, a.part, arm, d['scenario']))
        if not sc.exists() or 'q' not in (d.get('settings') or {}):
            return None
        specs.append((str(sc), {n: r['exploit'] for n, r in d['recordings'].items()}))
    jobs = [('pot', lv, q) for lv in CV_LEVELS for q in CV_QS] + [('spot', lv, q) for lv in SPOT_LEVELS for q in CV_QS]
    parts = max(1, 4 * threads // len(SPOT_LEVELS) // len(CV_QS))   # SPOT points are slow: split them over recordings
    work = [(*j, 0, 1) for j in jobs if j[0] == 'pot'] + [(*j, p, parts) for j in jobs if j[0] == 'spot' for p in range(parts)]
    cache = cv_cache_dir(specs, labels_path)                      # each finished job is kept, so a stopped pool resumes
    cache.mkdir(exist_ok=True)
    name = lambda w: '_'.join(map(str, w)) + '.json'
    done = [(w, json.loads((cache / name(w)).read_text())) for w in work if (cache / name(w)).exists()]
    todo = sorted((w for w in work if not (cache / name(w)).exists()), key=lambda w: w[0] != 'spot')
    if todo:
        import multiprocessing as mp
        with mp.get_context('spawn').Pool(threads, initializer=_cv_init, initargs=(specs, labels_path)) as pool:
            for w, out in pool.imap_unordered(_cv_point, todo, chunksize=1):
                tmp = cache / (name(w) + '.tmp')
                tmp.write_text(json.dumps(out))
                tmp.replace(cache / name(w))
                done.append((w, json.loads(json.dumps(out))))
                print(f'cv {arm} {len(done)}/{len(work)} {w}', flush=True)
    points = {job: {} for job in jobs}
    for w, out in done:
        for res in out:
            points[tuple(w[:3])].update(res)
    names = sorted(points[jobs[0]])
    fold = cv_folds(names)
    order = lambda job: (-job[1], job[2])                        # ties: larger level, then smaller q
    out = {}
    for kind in ('pot', 'spot'):
        kj = [j for j in jobs if j[0] == kind]
        for reading in ('U1_recording', 'U2_window_time', 'U3_window_process'):
            if cv_metric(points[kj[0]], names, reading) is None:
                continue
            folds = []
            for f in range(CV_FOLDS):
                train = [n for n in names if fold[n] != f]; held = [n for n in names if fold[n] == f]
                best = min(kj, key=lambda j: (-round(cv_metric(points[j], train, reading), 6), *order(j)))
                folds.append(dict(fold=f, level=best[1], q=best[2], train=cv_metric(points[best], train, reading),
                                  held_out=cv_metric(points[best], held, reading)))
            whole = min(kj, key=lambda j: (-round(cv_metric(points[j], names, reading), 6), *order(j)))
            mean = float(np.mean([x['held_out'] for x in folds]))
            out[f'{kind}/{reading}'] = dict(held_out_mean=mean, folds=folds, all_folds_choice=dict(level=whole[1], q=whole[2]),
                                            passed=abs(mean - 0.991) <= 0.03,
                                            grid={f'{j[1]}|{j[2]}': cv_metric(points[j], names, reading) for j in kj})
    out['detected_at_choice'] = {k: (lambda j: dict(detected=sum(points[j][n][0] for n in names if not n.startswith('normal')),
                                                    false_alarm_recordings=sum(points[j][n][0] for n in names if n.startswith('normal'))))(
                                     (k.split('/')[0], v['all_folds_choice']['level'], v['all_folds_choice']['q']))
                                 for k, v in out.items() if '/' in k}
    return out


def load_labels(path):
    """CB-DS attack-process events (amendment 6): {attack recording: sorted event times s} (scripts/analysis/cbds_attack_events.py)."""
    if not path:
        return None
    with np.load(path) as z:
        return {k: z[k] for k in z.files if not k.startswith('__')}


def window_counts_proc(a, attack_ts, thresholds, width):
    """Per threshold: (windows, above) of windows holding an attack-process event and of the others. A row of a holds
    [end, score, first event time] (U-SCAD: the window spans its first to its last event) or [end, score] (a time window
    [end - width, end), t3 and FedMon). attack_ts is None for a normal recording: every window is normal."""
    if attack_ts is None or not len(a):
        att = np.zeros(len(a), bool)
    elif a.shape[1] > 2:
        att = np.searchsorted(attack_ts, a[:, 0], 'right') > np.searchsorted(attack_ts, a[:, 2], 'left')
    else:
        att = np.searchsorted(attack_ts, a[:, 0], 'left') > np.searchsorted(attack_ts, a[:, 0] - width, 'left')
    return {k: [int(att.sum()), int((a[att, 1] > t).sum()), int((~att).sum()), int((a[~att, 1] > t).sum())]
            for k, t in thresholds.items()}


def scores_path(shard):
    return shard.with_name(shard.stem + '.scores.npz')


def save_scores(shard, validation, tests):
    """Every window row of the validation recordings (in reading order) and of each test recording (amendment 10:
    SPOT needs the whole stream). Written before the shard, so a shard always has its scores when they were saved."""
    shard.parent.mkdir(parents=True, exist_ok=True)
    arrays = {f'validation/{i:05d}': np.asarray(v, np.float64) for i, v in enumerate(validation)}
    arrays.update({f'test/{n}': np.asarray(v, np.float64) for n, v in tests.items()})
    tmp = shard.with_name(shard.stem + '.scores.part.npz')
    np.savez_compressed(tmp, **arrays)
    tmp.rename(scores_path(shard))


def shard_path(out, part, arm, scenario):
    return Path(out) / part / arm / f'{scenario}.json'


def finish(path, scenario, arm, part, maxima, own, tests, alarms, extra, choice=None, labels=None, width=None):
    fit = scoring.trimmed_gumbel(maxima, lp.TRIM)
    thresholds = dict(gumbel=scoring.threshold(fit, lp.ALPHA), own=own, max=max(maxima) if maxima else math.inf)
    if choice:
        thresholds['dev'] = lb.dev_threshold(maxima, choice)
    recs = {}
    for name, a in tests.items():
        r = alarms[name]
        before, ladder = summary(a, r['exploit'])
        recs[name] = dict(split=r['split'], subset=r['subset'], exploit=r['exploit'], before=before, ladder=ladder,
                          windows=window_counts(a, r['exploit'], thresholds))
        if labels is not None and (a.shape[1] > 2 or width):
            if r['exploit'] is not None and name not in labels:
                raise SystemExit(f'{name}: attack recording without attack-process labels')
            recs[name]['windows_proc'] = window_counts_proc(a, labels.get(name) if r['exploit'] is not None else None,
                                                            thresholds, width)
    doc = dict(schema='baseline-comparison-shard-v1', scenario=scenario, arm=arm, part=part, fit=fit, maxima=maxima,
               thresholds=thresholds, recordings=recs, **extra)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.part')
    tmp.write_text(json.dumps(doc, default=float))
    tmp.rename(path)
    return doc


def choice_of(choices, arm):
    if not choices:
        return None
    return json.loads(Path(choices).read_text())['arms'][arm]['choice']


def run(a):
    variants = [v.split(',') for v in a.variant] if a.variant else [[]]
    todo = [v for v in variants if not shard_path(a.out, a.part, label(a.arm, (a.set or []) + v), a.scenario).exists()]
    if not todo:
        print('have every variant of', label(a.arm, a.set)); return
    alarms = scoring.load(a.alarms)['scenarios'][a.scenario]['alarms']
    wanted = scoring.part_filter(a.scenario, alarms, a.part)
    if getattr(a, 'subset', None):                                # amendment 13: short screening run
        keep = screening_subset(alarms, a.subset.split(','), a.normal_sample)
        full = wanted
        wanted = lambda n, r: n in keep and full(n, r)
    archive = Path(a.archives) / f'{a.scenario}.zip'
    stop_names = set()
    model = Path(a.checkpoints) / label(a.arm, a.set) / f'{a.scenario}.pkl' if getattr(a, 'checkpoints', None) else None
    det = make(a.arm, a.threads, a.set)
    t0 = time.time()

    def training():
        for _, _, rec in read(archive, ['training'], lambda n, s: st.fold_of(n, 10) != 0):
            yield rec
    if model and model.exists():                      # a model this script saved before the scoring was cut
        import cloudpickle
        det, fit_s, stop_names = cloudpickle.loads(model.read_bytes())
    elif a.arm.startswith('uscad'):
        def stopping():                                           # read lazily: fit takes only its first windows
            for _, _, rec in read(archive, ['training'], lambda n, s: st.fold_of(n, 10) == 0):
                stop_names.add(rec.name)
                yield rec
        det.fit(training, stopping())
    else:
        det.fit(training)
    if not (model and model.exists()):
        fit_s = time.time() - t0
        if model:
            import cloudpickle
            model.parent.mkdir(parents=True, exist_ok=True)
            part = model.with_suffix('.part')
            part.write_bytes(cloudpickle.dumps((det, fit_s, stop_names)))
            part.rename(model)
    print(json.dumps(dict(fitted=label(a.arm, a.set), scenario=a.scenario, seconds=round(fit_s),
                          stats=getattr(det, 'stats', {}))), flush=True)
    for v in todo:                                    # scoring settings changed after the fit (decode, stride)
        for k, val in overrides(v).items():
            setattr(det.s, k, val)
        score_variant(a, det, label(a.arm, (a.set or []) + v), alarms, wanted, archive, fit_s, stop_names)


def screening_subset(alarms, scenarios, normal_sample, seed=CV_SEED):
    """Amendment 13: every test recording of the named CB-DS attack scenarios plus `normal_sample` test normal recordings
    (names in order, shuffled with a generator seeded `seed`, the first ones kept)."""
    groups = {}
    for n in sorted(alarms):
        groups.setdefault(re.sub(r'_\d+$', '', n), []).append(n)
    missing = [x for x in scenarios if x not in groups]
    if missing:
        raise SystemExit(f'unknown scenarios {missing}')
    keep = {n for x in scenarios for n in groups[x]}
    normal = groups.get('normal', [])
    keep |= {normal[i] for i in np.random.default_rng(seed).permutation(len(normal))[:normal_sample]}
    return keep


def score_variant(a, det, name, alarms, wanted, archive, fit_s, stop_names):
    path = shard_path(a.out, a.part, name, a.scenario)
    t1 = time.time()
    maxima, validation, counts = [], [], dict(events=0, windows=0, unfiltered=0)
    for _, _, rec in read(archive, ['validation']):
        s, c = det.score(rec)
        validation.append(s)
        for k in counts:
            counts[k] += c.get(k, 0)
        if len(s):
            maxima.append(float(s[:, 1].max()))
    own = det.own_threshold(validation)
    tests, test_counts = {}, dict(events=0, windows=0, unfiltered=0)
    for _, test, rec in read(archive, ['test-normal', 'test-normal_and_attack'], lambda n, s: n in alarms and wanted(n, alarms[n])):
        s, c = det.score(rec)
        tests[test] = s
        if len(tests) % 50 == 0:
            print(f'scored {len(tests)} test recordings, {test_counts["events"]} events, {time.time() - t1:.0f} s', flush=True)
        for k in test_counts:
            test_counts[k] += c.get(k, 0)
    score_s = time.time() - t1
    extra = dict(seconds=dict(fit=fit_s, score=score_s), stats=getattr(det, 'stats', {}), validation_counts=counts,
                 test_counts=test_counts, stopping=len(stop_names), history=getattr(det, 'history', None),
                 settings=vars(det.s))
    save_scores(path, validation, tests)
    doc = finish(path, a.scenario, name, a.part, maxima, own, tests, alarms, extra, choice_of(a.choices, name),
                 load_labels(a.labels), getattr(det.s, 'window_s', None))
    print(json.dumps(dict(scenario=a.scenario, arm=name, fit_s=round(fit_s), score_s=round(score_s), tests=len(tests),
                          thresholds=doc['thresholds'], test_counts=test_counts)))


def run_t3(a):
    """Pulse's t3 on the token cache of the scenario, through lidds_baselines (cross-fitted maxima, as registered)."""
    path = shard_path(a.out, a.part, 't3', a.scenario)
    if path.exists():
        print('have', path); return
    alarms = scoring.load(a.alarms)['scenarios'][a.scenario]['alarms']
    data = lb.Data(Path(a.caches) / f'{a.scenario}.npz')
    wanted = scoring.part_filter(a.scenario, alarms, a.part)
    tests = sorted(n for n, r in alarms.items() if n in data.split and wanted(n, r))
    t0 = time.time()
    maxima, scores = lb.run_arm(data, 't3', tests)
    fit = scoring.trimmed_gumbel(maxima, lp.TRIM)
    own = scoring.threshold(fit, lp.ALPHA)
    finish(path, a.scenario, 't3', a.part, maxima, own, scores, alarms, dict(seconds=dict(total=time.time() - t0)),
           choice_of(a.choices, 't3'), load_labels(a.labels), signals.WINDOW_NS / 1e9)
    print('t3', a.scenario, round(time.time() - t0), 's')


# ------------------------------------------------------------------------------------------------ pooling

def rows_at(doc, t):
    out = {}
    for name, r in doc['recordings'].items():
        after = [x for x, s in r['ladder'] if s > t]
        det = bool(after)
        lat = after[0] - r['exploit'] if det else None
        out[name] = (r['split'], det, lat, r['before'] > t, r['subset'])
    return out


def auc(pos, neg):
    """Area under the ROC curve of recording scores (attack: largest score after the exploit; normal: largest)."""
    pos, neg = np.asarray(pos, float), np.asarray(neg, float)
    if not len(pos) or not len(neg):
        return None
    allv = np.concatenate([pos, neg])
    order = allv.argsort(kind='mergesort')
    ranks = np.empty(len(allv)); ranks[order] = np.arange(1, len(allv) + 1)
    for v in np.unique(allv):                                     # average ranks of ties
        m = allv == v
        ranks[m] = ranks[m].mean()
    return float((ranks[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def mcnemar(a, b):
    """Exact two-sided McNemar test of paired binary outcomes: (only a, only b, p)."""
    from math import comb
    only_a = sum(1 for k in a if a[k] and not b[k]); only_b = sum(1 for k in a if b[k] and not a[k])
    n = only_a + only_b
    if not n:
        return only_a, only_b, 1.0
    p = sum(comb(n, i) for i in range(0, min(only_a, only_b) + 1)) / 2 ** n * 2
    return only_a, only_b, min(1.0, p)


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    out, run_max = [None] * len(ps), 0.0
    for rank, i in enumerate(order):
        run_max = max(run_max, min(1.0, ps[i] * (len(ps) - rank)))
        out[i] = run_max
    return out


def paired_tests(outcome, ref):
    """McNemar of every arm and rule against the reference, detections (attack recordings) and false alarms (normal
    recordings) apart (amendment 20); Holm over all tests. outcome[arm][rule] = {recording: (is_attack, flagged)}."""
    tests, ps = [], []
    for arm in outcome:
        if arm == ref:
            continue
        for rule in ('gumbel', 'own', 'dev'):
            if rule in outcome[arm] and rule in outcome[ref]:
                x, y = outcome[ref]['gumbel' if rule != 'dev' else 'dev'], outcome[arm][rule]
                shared = x.keys() & y.keys()
                test = dict(arm=arm, rule=rule, reference=ref)
                for kind, attack in (('detections', True), ('false_alarms', False)):
                    keys = [k for k in shared if x[k][0] == attack]
                    only_ref, only_arm, p = mcnemar({k: x[k][1] for k in keys}, {k: y[k][1] for k in keys})
                    test[kind] = dict(recordings=len(keys), only_reference=only_ref, only_arm=only_arm, p=p)
                    ps.append(p)
                tests.append(test)
    adjusted = iter(holm(ps))
    for t in tests:
        for kind in ('detections', 'false_alarms'):
            t[kind]['p_holm'] = next(adjusted)
    return tests


def pool(a):
    base = Path(a.out) / a.part
    arms = sorted(p.name for p in base.iterdir() if p.is_dir())
    docs = {arm: [json.loads(p.read_text()) for p in sorted((base / arm).glob('*.json'))] for arm in arms}
    keep = ('detected', 'attack_recordings', 'recall', 'recall_ci95', 'false_alarm_recordings', 'normal_recordings',
            'false_alarm_rate', 'false_alarm_ci95', 'latency_p50', 'latency_p95', 'precision_base_rate')
    out = dict(schema='baseline-comparison-v1', protocol='sentinel_pulse/protocol/baseline-comparison-v1.json', part=a.part,
               arms={}, computed_at_unix=time.time())
    outcome = {}
    for arm, ds in docs.items():
        res = {}
        for rule in sorted({k for d in ds for k in d['thresholds']}):
            rows = [x for d in ds for x in rows_at(d, d['thresholds'][rule]).values()]
            m = scoring.metrics(rows)
            m['detected_within_3s'] = sum(1 for x in rows if x[0] == 'test-normal_and_attack' and x[2] is not None and x[2] <= 3.0)
            w = np.sum([r['windows'][rule] for d in ds for r in d['recordings'].values()], 0) if ds else np.zeros(4)
            tp, fp, fn = w[1], w[3], w[0] - w[1]
            m['window_f1'] = float(2 * tp / (2 * tp + fp + fn)) if 2 * tp + fp + fn else None
            m['window_fpr'] = float(fp / w[2]) if w[2] else None
            res[rule] = {k: m[k] for k in (*keep, 'detected_within_3s', 'window_f1', 'window_fpr')}
            if (sm := scenario_mean_f1(ds, rule)) is not None:
                res[rule]['window_scenario_mean'] = sm
            if (rm := scenario_mean_recording(ds, rule)) is not None:          # amendment 10
                res[rule]['recording_scenario_mean'] = rm
            if ds and all('windows_proc' in r for d in ds for r in d['recordings'].values()):     # amendment 6
                wp = np.sum([r['windows_proc'][rule] for d in ds for r in d['recordings'].values()], 0)
                tp, fp, fn = wp[1], wp[3], wp[0] - wp[1]
                res[rule]['proc_label'] = dict(
                    window_f1=float(2 * tp / (2 * tp + fp + fn)) if 2 * tp + fp + fn else None,
                    window_precision=float(tp / (tp + fp)) if tp + fp else None, window_recall=float(tp / (tp + fn)) if tp + fn else None,
                    scenario_mean=scenario_mean_f1(ds, rule, 'windows_proc'),
                    attack_recordings_alarmed_on_attack_process=sum(1 for d in ds for r in d['recordings'].values()
                                                                    if r['exploit'] is not None and r['windows_proc'][rule][1] > 0),
                    attack_recordings_alarmed_only_elsewhere=sum(1 for d in ds for r in d['recordings'].values()
                                                                 if r['exploit'] is not None and r['windows_proc'][rule][1] == 0
                                                                 and r['windows_proc'][rule][3] > 0))
            outcome.setdefault(arm, {})[rule] = {f"{d['scenario']}/{n}": ((True, x[1]) if x[0] == 'test-normal_and_attack' else (False, x[3]))
                                                 for d in ds for n, x in rows_at(d, d['thresholds'][rule]).items()}
        runs = [dict(maxima=d['maxima'], fit=d['fit'],
                     nor=[r['before'] for r in d['recordings'].values() if r['exploit'] is None],
                     att=[(r['ladder'][-1][1] if r['ladder'] else -math.inf) for r in d['recordings'].values() if r['exploit'] is not None])
                for d in ds]
        pos = [x for r in runs for x in r['att']]; neg = [x for r in runs for x in r['nor']]
        if (sp := spot_reading(a, arm, ds, load_labels(getattr(a, 'labels', None)))) is not None:   # amendment 10
            res['spot'] = sp
        if getattr(a, 'cv', False) and (cv := cv_reading(a, arm, ds, getattr(a, 'labels', None), a.threads)) is not None:
            res['cv'] = cv                                                                                  # amendment 12
        res['auc_recording'] = auc(np.nan_to_num(pos, neginf=-1e30), np.nan_to_num(neg, neginf=-1e30))
        res['choice'] = choice_of(a.choices, arm) if a.choices else lb.choose(runs, lp.T3_DEVELOPMENT['false_alarm_recordings'])
        res['budget'] = lb.at_budgets(runs, sorted({*lb.BUDGETS, 5, 15}))
        res['scenarios'] = len(ds)
        res['seconds'] = sum(sum(d.get('seconds', {}).values()) for d in ds)
        res['test_counts'] = {k: sum(d.get('test_counts', {}).get(k, 0) for d in ds) for k in ('events', 'unfiltered', 'windows')}
        res['per_scenario'] = {d['scenario']: {rule: [(m := scoring.metrics(list(rows_at(d, t).values())))['detected'], m['attack_recordings'],
                                                      m['false_alarm_recordings'], m['normal_recordings']]
                                               for rule, t in d['thresholds'].items()} for d in ds}
        out['arms'][arm] = res
    ref = a.reference_arm
    if ref in outcome:
        out['mcnemar'] = paired_tests(outcome, ref)
    path = Path(a.out) / f'{a.part}-summary.json'
    if a.part == 'official' and path.exists():
        raise SystemExit(f'{path} exists: official is pooled once')
    path.write_text(json.dumps(out, indent=1, default=float))
    for arm, r in out['arms'].items():
        print(arm, {rule: (r[rule]['detected'], r[rule]['attack_recordings'], r[rule]['false_alarm_recordings'], r[rule]['normal_recordings'],
                           r[rule]['window_f1']) for rule in ('gumbel', 'own', 'max', 'dev') if rule in r}, 'auc', r['auc_recording'],
              'budget', r['budget'])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 't3', 'pool'))
    ap.add_argument('--archives'); ap.add_argument('--caches'); ap.add_argument('--scenario'); ap.add_argument('--alarms')
    ap.add_argument('--part', choices=('development', 'official', 'all'), required=True)
    ap.add_argument('--arm', choices=ARMS); ap.add_argument('--out', required=True); ap.add_argument('--choices')
    ap.add_argument('--set', action='append', help='setting override key=value (repeatable)')
    ap.add_argument('--variant', action='append', help='scoring-only overrides applied after one fit, e.g. '
                    '"decode=free,stride=32" (repeatable; each gives its own shard, named with the fit and variant settings)')
    ap.add_argument('--checkpoints', help='run: keep the fitted model here and go on from it (amendment 27)')
    ap.add_argument('--threads', type=int, default=4); ap.add_argument('--subset', help='run: comma-separated CB-DS attack scenarios (amendment 13 screening run)'); ap.add_argument('--normal-sample', type=int, default=300); ap.add_argument('--cv', action='store_true', help='pool: amendment 12 cross-validated POT readings'); ap.add_argument('--reference-arm', default='t3')
    ap.add_argument('--labels', help='CB-DS attack-process event times (.npz, amendment 6): adds windows_proc to the shard')
    ap.add_argument('--spot-point', type=lambda v: tuple(float(x) for x in v.split(',')),
                    help='pool: LEVEL,Q of the SPOT reading instead of each shard\'s own (amendment 16: 0.98,0.001)')
    a = ap.parse_args()
    if a.part == 'official' and a.cmd != 'pool' and not a.choices:
        ap.error('official needs --choices (the development summary)')
    {'run': run, 't3': run_t3, 'pool': pool}[a.cmd](a)


if __name__ == '__main__':
    main()
