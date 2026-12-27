#!/usr/bin/env python3
"""CHIDS (El Khairi et al., CCSW 2022) with the authors' code on LID-DS 2021 (amendment 38 of baseline-comparison-v1).

    chids_lidds.py vectors --chids SRC --archives DIR --t3 DIR --scenario S --work DIR [--processes 6]     (CHIDS environment)
    chids_lidds.py fit     --chids SRC --scenario S --work DIR                                           (CHIDS environment)
    chids_lidds.py shard   --scenario S --work DIR --out DIR --alarms A.json.gz                          (project environment)
    chids_lidds.py pool    --out DIR --t3 DIR                                                            (project environment)

SRC is github.com/Asbatel/ContainerHIDS at commit 84f5b86, unchanged. The repository keeps every training trace in memory at
once, which LID-DS does not allow, so the driver goes recording by recording and calls the repository's own functions on each:
SeenSyscalls._syscalls_per_scap, SeenArgs._get_args, Trace._chunk_scap (1 s sequences), AnomalyVector.construct_anomaly_vector,
Training.train_model, Testing._get_reconstruction_loss. Unions and the maximum over recordings equal what Baseline computes.
A .sc line holds the fields of a 'sysdig -r' line; `frame` applies the repository's line filter and argument split to it.
"""
# CHIDS bằng code của tác giả trên LID-DS 2021: rút vector từng bản ghi, học autoencoder, chấm theo cùng luật với các baseline khác.
import argparse
import json
import multiprocessing as mp
import os
from pathlib import Path
import re
import sys
import time
import zipfile

import numpy as np

GAMMA_INDEX, SEEDS = 6, (1212, 1, 2, 3, 4)              # theta 1.4 of the paper; the first seed is the result, the others its spread
NOISE = re.compile(b'container|json|expecting|falcosecurity-libs')   # NOISY_SCAP_METADATA
MONITORED = {'open', 'stat', 'clone', 'execve'}         # SYSCALLS_ARGS; other arguments are blanked by the repository anyway
_g = {}


def sysdig_line(line, number=1):
    """The 'sysdig -r' text of a .sc line: number, time of day, cpu, process, (thread), direction, type, arguments."""
    p = line.split(' ', 7)
    t = int(p[0]); s = t // 10**9 % 86400
    return f"{number} {s // 3600:02d}:{s // 60 % 60:02d}:{s % 60:02d}.{t % 10**9:09d} 0 {p[3]} ({p[4]}) {p[6]} {p[5]} {p[7] if len(p) > 7 else ''}"


def frame(raw):
    """The data frame of Sysdig.process_scap for one .sc text (times as datetimes cut to microseconds, as the repository)."""
    import pandas as pd
    ts, names, args = [], [], []
    for line in raw.splitlines():
        if NOISE.search(line):
            continue
        p = line.split(b' ', 7)
        if len(p) < 7 or p[6] not in (b'<', b'>'):
            continue
        name = sys.intern(p[5].decode())
        ts.append(int(p[0])); names.append(name)
        args.append(p[7].decode(errors='replace').split() if len(p) > 7 and name in MONITORED else [] if name in MONITORED else '')
    return pd.DataFrame(dict(timestamp=(np.asarray(ts, np.int64) // 1000 * 1000).astype('datetime64[ns]'), syscall=names, args=args))


def text(member):
    z = _g.setdefault('zip', {})
    outer = z.get(_g['archive']) or z.setdefault(_g['archive'], zipfile.ZipFile(_g['archive']))
    import io
    inner = zipfile.ZipFile(io.BytesIO(outer.read(member)))
    return inner.read(next(n for n in inner.namelist() if n.endswith('.sc')))


def learn(member):
    from chids.utils.seen_args import SeenArgs
    from chids.utils.seen_syscalls import SeenSyscalls
    from chids.utils.trace import Trace
    df = frame(text(member))
    if df.empty:
        return set(), set(), 0
    trace = Trace([df])._chunk_scap(df)                 # before _get_args, which blanks a copy
    return SeenSyscalls([df])._syscalls_per_scap(df), SeenArgs([df])._get_args(df), max(map(len, trace))


def vectors_of(df, seen_syscalls, seen_args, max_freq):
    """[start s, end s, FI, USI, UAI] of every non-empty 1 s sequence; the last one ends with the recording."""
    from chids.utils.anomaly_vector import AnomalyVector
    from chids.utils.trace import Trace
    if df.empty:
        return np.zeros((0, 5))
    trace = Trace([df])._chunk_scap(df)
    av = AnomalyVector([trace], seen_syscalls, seen_args, max_freq).construct_anomaly_vector(trace)
    t = df['timestamp'].values.astype(np.int64) / 1e9
    return np.array([[t[0] + i, min(t[0] + i + 1, t[-1]) if i < len(av) - 1 else t[-1], *v] for i, v in enumerate(av) if v], float).reshape(-1, 5)


def vectors(member):
    return member, vectors_of(frame(text(member)), *_g['learnt'])


def members(archive):
    """{split: [(name, member)]} in archive name order, as lidds_scoring.split_recordings."""
    out = {}
    for m in sorted(zipfile.ZipFile(archive).namelist()):
        if m.endswith('.zip') and not m.startswith('__MACOSX'):
            parts = m.split('/')
            out.setdefault('-'.join(parts[1:-1]), []).append((parts[-1][:-4], m))
    return out


def run_vectors(a):
    done = Path(a.work) / f'{a.scenario}.vectors.npz'
    if done.exists():
        print('have', done); return
    done.parent.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, a.chids)
    _g['archive'], began = str(Path(a.archives) / f'{a.scenario}.zip'), time.time()
    wanted = json.loads((Path(a.t3) / 'development/t3' / f'{a.scenario}.json').read_text())['recordings']
    split = members(_g['archive'])
    train, val = split['training'], split['validation']
    test = [(n, m) for s in ('test-normal', 'test-normal_and_attack') for n, m in split[s] if n in wanted]
    assert len(test) == len(wanted), (len(test), len(wanted))
    ctx = mp.get_context('fork')
    with ctx.Pool(a.processes) as pool:
        got = pool.map(learn, [m for _, m in train], chunksize=1)
    syscalls, args = sorted(set().union(*(x[0] for x in got))), sorted(set().union(*(x[1] for x in got)), key=str)
    _g['learnt'] = (syscalls, args, max(x[2] for x in got))
    print(json.dumps(dict(scenario=a.scenario, training=len(train), validation=len(val), test=len(test), seen_syscalls=len(syscalls),
                          seen_args=len(args), max_freq=_g['learnt'][2], seconds=round(time.time() - began))), flush=True)
    jobs = [(f'{kind}/{n}', m) for kind, xs in (('training', train), ('validation', val), ('test', test)) for n, m in xs]
    name, arrays = {m: k for k, m in jobs}, {}
    with ctx.Pool(a.processes) as pool:                 # forked after `learnt` is set
        for i, (m, v) in enumerate(pool.imap_unordered(vectors, [m for _, m in jobs], chunksize=1)):
            arrays[name[m]] = v
            if (i + 1) % 100 == 0:
                print(f'{i + 1}/{len(jobs)} recordings, {time.time() - began:.0f} s', flush=True)
    tmp = done.with_name(f'{a.scenario}.vectors.part.npz')
    np.savez_compressed(tmp, **{k: arrays[k] for k, _ in jobs}); tmp.rename(done)
    (Path(a.work) / f'{a.scenario}.learnt.json').write_text(json.dumps(dict(seen_syscalls=syscalls, seen_args=len(args), max_freq=_g['learnt'][2],
                                                                            seconds=time.time() - began)))


def run_fit(a):
    done = Path(a.work) / f'{a.scenario}.losses.npz'
    if done.exists():
        print('have', done); return
    sys.path.insert(0, a.chids)
    os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '2')
    import chids.ML.train_model as tm
    import chids.ML.test_model as te
    import tensorflow as tf
    tm.VERBOSE = 0                                      # progress bars only
    with np.load(Path(a.work) / f'{a.scenario}.vectors.npz') as z:
        v = {k: z[k] for k in z.files}
    train = [x[:, 2:].tolist() for k, x in v.items() if k.startswith('training/')]
    names = [k for k in v if not k.startswith('training/') and len(v[k])]
    flat, out, info = np.concatenate([v[k][:, 2:] for k in names]).tolist(), {}, {}
    for seed in SEEDS:
        t = time.time()
        tf.keras.utils.set_random_seed(seed)
        thresholds, model = tm.Training(train).train_model()
        path = str(Path(a.work) / f'{a.scenario}.model-{seed}.h5')
        model.save(path)
        out[str(seed)] = te.Testing(path, thresholds)._get_reconstruction_loss(flat)
        info[str(seed)] = dict(thresholds=[float(x) for x in thresholds], seconds=time.time() - t)
        print(json.dumps(dict(scenario=a.scenario, seed=seed, threshold=info[str(seed)]['thresholds'][GAMMA_INDEX], seconds=round(time.time() - t))), flush=True)
    (Path(a.work) / f'{a.scenario}.fit.json').write_text(json.dumps(dict(seeds=info, names=names, sequences=[len(v[k]) for k in names],
                                                                         training_sequences=sum(map(len, train)))))
    tmp = Path(a.work) / f'{a.scenario}.losses.part.npz'
    np.savez_compressed(tmp, **out); tmp.rename(done)


def project():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))
    import compare_detectors as cd
    import compare_with_pulse as cp
    return cd, cp


def run_shard(a):
    """One shard per seed in the comparison's own format: windows are the 1 s sequences, rows [end s, loss, start s]."""
    cd, _ = project()
    alarms = cd.scoring.load(a.alarms)['scenarios'][a.scenario]['alarms']
    fit = json.loads((Path(a.work) / f'{a.scenario}.fit.json').read_text())
    with np.load(Path(a.work) / f'{a.scenario}.vectors.npz') as z:
        v = {k: z[k] for k in z.files if not k.startswith('training/')}
    with np.load(Path(a.work) / f'{a.scenario}.losses.npz') as z:
        losses = {s: z[s] for s in z.files}
    ends = np.cumsum(fit['sequences'])
    for seed, x in losses.items():
        part = dict(zip(fit['names'], np.split(x, ends[:-1])))
        rows = {k: np.column_stack([v[k][:, 1], part[k], v[k][:, 0]]) if len(v[k]) else np.zeros((0, 3)) for k in v}
        held = [rows[k] for k in rows if k.startswith('validation/')]
        tests = {k[5:]: r for k, r in rows.items() if k.startswith('test/')}
        path = cd.shard_path(a.out, 'development', 'chids' if seed == str(SEEDS[0]) else f'chids@seed={seed}', a.scenario)
        cd.save_scores(path, held, tests)
        cd.finish(path, a.scenario, path.parent.name, 'development', [float(h[:, 1].max()) for h in held if len(h)],
                  fit['seeds'][seed]['thresholds'][GAMMA_INDEX], tests, alarms, dict(training_sequences=fit['training_sequences'],
                                                                                empty=sum(not len(r) for r in tests.values())))


def run_pool(a):
    cd, cp = project()
    out = {}
    for d in sorted((Path(a.out) / 'development').glob('chids*')):
        docs = [json.loads(p.read_text()) for p in sorted(d.glob('*.json'))]
        for rule in ('own', 'gumbel', 'max') if d.name == 'chids' else ('own',):
            base, ref, per = {}, {}, {}
            for x in docs:
                s, y = x['scenario'], cp.pulse(Path(a.t3) / 'development/t3' / f"{x['scenario']}.json")
                rows = {n: dict(attack=x['recordings'][n]['exploit'] is not None, alarm=r[1] if x['recordings'][n]['exploit'] is not None else r[3],
                                latency=r[2], score=cp.score_of(x['recordings'][n])) for n, r in cd.rows_at(x, x['thresholds'][rule]).items()}
                if rows.keys() != y.keys():
                    raise SystemExit(f'{s}: recordings differ')
                per[s] = dict(cp.metrics(list(rows.values())), threshold=x['thresholds'][rule],
                              whole_trace=sum(r[1] or r[3] for n, r in cd.rows_at(x, x['thresholds'][rule]).items() if x['recordings'][n]['exploit'] is not None))
                base.update({(s, n): r for n, r in rows.items()}); ref.update({(s, n): r for n, r in y.items()})
            tests = {}
            for kind, attack in (('detections', True), ('false_alarms', False)):
                keys = [k for k in base if base[k]['attack'] == attack]
                p, b, v = cd.mcnemar({k: ref[k]['alarm'] for k in keys}, {k: base[k]['alarm'] for k in keys})
                tests[kind] = dict(only_pulse=p, only_baseline=b, p=v)
            for kind, v in zip(tests, cd.holm([t['p'] for t in tests.values()])):
                tests[kind]['p_holm'] = v
            out[f'{d.name}/{rule}'] = dict(scenarios=len(per), baseline=cp.metrics(list(base.values())), pulse=cp.metrics(list(ref.values())),
                                           whole_trace_detected=sum(x['whole_trace'] for x in per.values()),
                                           mean_scenario_auc=float(np.mean([x['auc'] for x in per.values()])), mcnemar=tests, per_scenario=per)
    (Path(a.out) / 'development-chids.json').write_text(json.dumps(out, indent=1, default=float))
    for k, r in out.items():
        print(k, r['scenarios'], {m: round(v, 4) if isinstance(v, float) else v for m, v in r['baseline'].items()}, 'whole trace', r['whole_trace_detected'],
              'mean AUC', round(r['mean_scenario_auc'], 3), r['mcnemar'])
        if k.startswith('chids/'):
            print('   ', {s: (x['detected'], x['false_alarms'], round(x['auc'], 3)) for s, x in r['per_scenario'].items()})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('vectors', 'fit', 'shard', 'pool'))
    for k in ('chids', 'archives', 't3', 'scenario', 'work', 'out', 'alarms'):
        ap.add_argument(f'--{k}')
    ap.add_argument('--processes', type=int, default=6)
    a = ap.parse_args()
    dict(vectors=run_vectors, fit=run_fit, shard=run_shard, pool=run_pool)[a.cmd](a)


if __name__ == '__main__':
    main()
