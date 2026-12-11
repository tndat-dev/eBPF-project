#!/usr/bin/env python3
"""CHIDS (El Khairi et al., CCSW 2022) on CB-DS with the authors' code: reproduction gate of amendment 14 of
baseline-comparison-v1.

    chids_cbds.py --chids SRC --data CB-DS --out DIR --scenarios CVE-2016-9962,CVE-2019-5736 [--folds 0,1,2,3] [--processes 4]

SRC is github.com/Asbatel/ContainerHIDS at commit 84f5b86. DATA is the extracted CB-DS release (NORMAL/ and one directory
per attack scenario, *.scap). CHIDS reads a scap by running 'sysdig -r <scap>'; put a 'sysdig' on PATH (the stored output
of the pinned sysdig image, see amendment 14).

Protocol of the paper (sections 2.2, 5.2): 4-fold cross-validation, 25:75 train:test split of the normal traces (normal
scaps in name order, permuted with numpy default_rng(1212), dealt into 4 quarters; fold k trains on quarter k), the 99
traces of an attack scenario as test data, a trace is malicious when any of its 1 s sequences is above the threshold,
threshold = max training reconstruction error x theta with theta = gamma = 1.4.

Training is the repository's Baseline.get_training_elements() unchanged. A test trace goes through the repository's own
Sysdig.process_scap, Trace._chunk_scap, AnomalyVector.construct_anomaly_vector and Testing._get_reconstruction_loss one
scap at a time (the repository's batch helpers drop empty traces, which would lose the link between a result and its
scap); the decision 'any sequence loss > threshold' is Testing._classify's.
"""
# CHIDS trên CB-DS bằng code của tác giả: kiểm định chéo 4 phần, 25 % normal để học, ngưỡng gamma 1,4 như bài.
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time

import numpy as np

SEED = 1212
GAMMA_INDEX = 6                                   # THETA_VALUES[6] == 1.4 (config.py), thresh_list[6] = max error x 1.4
PUBLISHED_F1 = {'CVE-2016-9962': 0.9968, 'CVE-2019-5736': 0.9943, 'CVE-2022-0492': 0.9943, 'M-MKNOD': 0.9955,
                'M-NET': 0.9943, 'M_SOCKET': 0.9955, 'M-SYS_ADMIN': 0.9968, 'M-SYS_MOD': 0.9981, 'M_UHELPER': 0.9981}


def scaps(d):
    return sorted((p for p in Path(d).iterdir() if p.suffix == '.scap'), key=lambda p: (len(p.stem), p.stem))


def quarters(normal, seed=SEED):
    order = np.random.default_rng(seed).permutation(len(normal))
    return [[normal[i] for i in order[k::4]] for k in range(4)]


_W = {}


def _init(model_path, seen_syscalls, seen_args, max_freq):
    from chids.ML.test_model import Testing
    _W.update(testing=Testing(model_path, None), ss=seen_syscalls, sa=seen_args, mf=max_freq)


def _score(path):
    """Largest sequence loss of one test trace and its counts; None when the trace has no non-empty sequence."""
    from chids.helpers.sysdig import Sysdig
    from chids.utils.trace import Trace
    from chids.utils.anomaly_vector import AnomalyVector
    from chids.shared.exceptions import NoSyscallsFound, CorruptedFile
    try:
        df = Sysdig().process_scap(str(path))
    except (NoSyscallsFound, CorruptedFile) as e:
        return str(path), None, dict(error=str(e))
    trace = Trace([df])._chunk_scap(df)
    avs = AnomalyVector([trace], _W['ss'], _W['sa'], _W['mf']).construct_anomaly_vector(trace)
    nonempty = [x for x in avs if x]
    if not nonempty:
        return str(path), None, dict(sequences=len(avs), empty=len(avs))
    loss = _W['testing']._get_reconstruction_loss(avs)
    return str(path), float(np.max(loss)), dict(sequences=len(avs), empty=len(avs) - len(nonempty), events=len(df))


def one_shot_pools(size):
    """Environment only, before CHIDS is imported: the repository calls Pool() with no size five times and never closes
    one, so idle workers holding copies of the training data pile up (OOM on a shared worker, then a hung map). Each
    Pool() it creates now has `size` workers and is closed and joined after its map; what map computes is unchanged."""
    import multiprocessing
    import multiprocessing.pool

    class OneShotPool(multiprocessing.pool.Pool):
        def map(self, *args, **kw):
            try:
                return super().map(*args, **kw)
            finally:
                self.close()
                self.join()

    class InProcessPool:
        # size 0: the map runs in this process, in order; no worker copies of the data, and an OOM ends the run
        # instead of leaving map waiting for a killed worker's task
        def map(self, func, iterable, chunksize=None):
            return list(map(func, iterable))

        def close(self):
            pass

        def join(self):
            pass

    if size == 0:
        multiprocessing.Pool = lambda *args, **kw: InProcessPool()
    else:
        multiprocessing.Pool = lambda processes=None, *args, **kw: OneShotPool(processes or size, *args, **kw)


def rates_metrics(tp, fn, fp, tn):
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    p_count = tp / (tp + fp) if tp + fp else 0.0
    p_rate = tpr / (tpr + fpr) if tpr + fpr else 0.0
    f = lambda p: 2 * p * tpr / (p + tpr) if p + tpr else 0.0
    return dict(tp=tp, fn=fn, fp=fp, tn=tn, recall=tpr, fpr=fpr, precision_rate=p_rate, f1_rate=f(p_rate),
                accuracy_balanced=(tpr + 1 - fpr) / 2, precision_count=p_count, f1_count=f(p_count),
                accuracy_count=(tp + tn) / (tp + fn + fp + tn) if tp + fn + fp + tn else 0.0)


def auc(pos, neg):
    from sklearn.metrics import roc_auc_score
    pos = [x if x is not None else -1.0 for x in pos]; neg = [x if x is not None else -1.0 for x in neg]
    return float(roc_auc_score([1] * len(pos) + [0] * len(neg), pos + neg)) if pos and neg else None


def run_fold(k, normal_q, attacks, out, processes):
    from chids.tools.baseline import Baseline
    fold_dir = out / f'fold{k}'
    done = fold_dir / 'scores.json'
    if done.exists():
        return extend_fold(json.loads(done.read_text()), fold_dir, normal_q, attacks, processes)
    fold_dir.mkdir(parents=True, exist_ok=True)
    train = [str(p) for p in normal_q[k]]
    t0 = time.time()
    seen_syscalls, seen_args, max_freq, model, thresh_list = Baseline(train).get_training_elements()
    model_path = str(fold_dir / 'model.h5')
    model.save(model_path)
    fit_s = time.time() - t0
    print(json.dumps(dict(fold=k, trained=len(train), seconds=round(fit_s), seen_syscalls=len(seen_syscalls),
                          seen_args=len(seen_args), max_freq=max_freq, thresholds=thresh_list)), flush=True)
    tests = [p for q in range(4) if q != k for p in normal_q[q]] + [p for v in attacks.values() for p in v]
    t1 = time.time()
    res = score_traces(k, tests, model_path, seen_syscalls, seen_args, max_freq, processes)
    doc = dict(fold=k, train=train, thresholds=[float(x) for x in thresh_list], seen_syscalls=sorted(seen_syscalls),
               seen_args=sorted(seen_args, key=str), seen_args_count=len(seen_args), max_freq=max_freq,
               seconds=dict(fit=fit_s, score=time.time() - t1), traces=res)
    done.write_text(json.dumps(doc))
    return doc


def score_traces(k, tests, model_path, seen_syscalls, seen_args, max_freq, processes):
    from multiprocessing import get_context
    t1, res = time.time(), {}
    with get_context('spawn').Pool(processes, initializer=_init, initargs=(model_path, seen_syscalls, seen_args, max_freq)) as pool:
        for i, (path, loss, info) in enumerate(pool.imap_unordered(_score, [str(p) for p in tests], chunksize=4)):
            res[path] = dict(loss=loss, **info)
            if (i + 1) % 100 == 0:
                print(f'fold {k}: scored {i + 1}/{len(tests)} traces, {time.time() - t1:.0f} s', flush=True)
    return res


def extend_fold(doc, fold_dir, normal_q, attacks, processes):
    """A finished fold meets new attack scenarios: score only the traces it has not scored, with the model that fold
    saved, so every scenario of a fold is judged by one trained model as in the paper. The seen-argument set is not in
    older scores.json files; it is rebuilt with the repository's own SeenArgs over the fold's training scaps (a set, so
    the same set) and checked against the stored count."""
    k = doc['fold']
    tests = [p for q in range(4) if q != k for p in normal_q[q]] + [p for v in attacks.values() for p in v]
    missing = [p for p in tests if str(p) not in doc['traces']]
    if not missing:
        return doc
    if 'seen_args' not in doc:
        from chids.helpers.sysdig import Sysdig
        from chids.utils.seen_args import SeenArgs
        from multiprocessing import Pool
        dfs = Pool().map(Sysdig().process_scap, doc['train'])
        seen_args = SeenArgs(dfs).seen_args()
        assert len(seen_args) == doc['seen_args_count'], (len(seen_args), doc['seen_args_count'])
        doc['seen_args'] = sorted(seen_args, key=str)
    print(json.dumps(dict(fold=k, extend=len(missing), seen_args=len(doc['seen_args']))), flush=True)
    t1 = time.time()
    doc['traces'].update(score_traces(k, missing, str(fold_dir / 'model.h5'), doc['seen_syscalls'], doc['seen_args'],
                                      doc['max_freq'], processes))
    doc['seconds'][f'extend_{len(doc["traces"])}'] = time.time() - t1
    (fold_dir / 'scores.json').write_text(json.dumps(doc))
    return doc


def summarise(folds, normal_q, attacks):
    out = {}
    for s, paths in attacks.items():
        per = []
        for d in folds:
            k, thr = d['fold'], d['thresholds'][GAMMA_INDEX]
            nl = [d['traces'][str(p)]['loss'] for q in range(4) if q != k for p in normal_q[q]]
            al = [d['traces'][str(p)]['loss'] for p in paths]
            flag = lambda x: x is not None and x > thr
            m = rates_metrics(sum(map(flag, al)), sum(not flag(x) for x in al), sum(map(flag, nl)), sum(not flag(x) for x in nl))
            m.update(fold=k, threshold=thr, auc=auc(al, nl))
            per.append(m)
        keys = ('recall', 'fpr', 'precision_rate', 'f1_rate', 'accuracy_balanced', 'precision_count', 'f1_count', 'accuracy_count', 'auc')
        mean = {key: float(np.mean([m[key] for m in per if m[key] is not None])) for key in keys}
        pub = PUBLISHED_F1.get(s)
        out[s] = dict(mean=mean, folds=per, published_f1=pub,
                      passed=None if pub is None else abs(mean['f1_rate'] - pub) <= 0.03)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--chids', required=True); ap.add_argument('--data', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--scenarios', required=True); ap.add_argument('--folds', default='0,1,2,3')
    ap.add_argument('--processes', type=int, default=4)
    ap.add_argument('--pool-size', type=int, default=0, help="workers of each Pool() the repository creates; 0 runs its maps in this process (see one_shot_pools)")
    a = ap.parse_args()
    one_shot_pools(a.pool_size)
    sys.path.insert(0, a.chids)
    os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '2')
    data, out = Path(a.data), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    normal = scaps(data / 'NORMAL')
    normal_q = quarters(normal)
    attacks = {s: scaps(data / s) for s in a.scenarios.split(',')}
    print(json.dumps(dict(normal=len(normal), quarters=[len(q) for q in normal_q], attacks={s: len(v) for s, v in attacks.items()})), flush=True)
    folds = [run_fold(int(k), normal_q, attacks, out, a.processes) for k in a.folds.split(',')]
    summary = dict(protocol='baseline-comparison-v1 amendment 14', chids_commit='84f5b865da49405717f63a436562c10a29675baa',
                   gamma_index=GAMMA_INDEX, folds=[d['fold'] for d in folds], scenarios=summarise(folds, normal_q, attacks),
                   no_sequence_traces={d['fold']: sum(1 for v in d['traces'].values() if v['loss'] is None) for d in folds})
    (out / 'summary.json').write_text(json.dumps(summary, indent=1))
    print(json.dumps({s: dict(f1_rate=v['mean']['f1_rate'], f1_count=v['mean']['f1_count'], recall=v['mean']['recall'],
                              fpr=v['mean']['fpr'], auc=v['mean']['auc'], published=v['published_f1'], passed=v['passed'])
                      for s, v in summary['scenarios'].items()}), flush=True)


if __name__ == '__main__':
    main()
