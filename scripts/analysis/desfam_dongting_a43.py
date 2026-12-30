#!/usr/bin/env python3
"""Amendment 43 of baseline-comparison-v1, part B: can another table of syscall categories, or features without scaling, bring
DeSFAM to its paper's numbers?

    desfam_dongting_a43.py run --data sequences.npz --out DIR --split 0|1|official [--parallel 4] [--threads 3]
    desfam_dongting_a43.py pool --out DIR

The paper names three functional categories ("e.g., file I/O, memory, network") and gives no table; every earlier amendment
used ten. Three tables are compared, everything else equal: G10 (ten groups), G28 (28 groups, which with the three time
features and the pattern match make the 32 inputs of a 32-8-32 network) and NAME (one category per syscall name, the finest
possible: any other table is a sum of its columns). The paper does not mention scaling of the features either, and its
threshold floor of 0.5 is an absolute number: 'z' standardises them (all earlier amendments), 'count' feeds the numbers of
syscalls per category as they are. Reported per combination: the ceiling (best balanced accuracy any threshold reaches with
the test labels, over ways of turning windows into a sequence score), a supervised bound (a random forest that learns from
labelled attack sequences on the same window features), and the paper's own rule word for word (alpha 0.7, T0 from the VAE
errors, floor 0.5, EMA). The first two use labels: bounds, never results.
"""
# Thử bảng nhóm syscall chi tiết hơn cho DeSFAM trên DongTing: trần của điểm số và trần khi được học có nhãn.
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desfam_dongting_a31 as a31  # noqa: E402
import reproduction_check_a30 as a30  # noqa: E402
from reproduction_check_a19 import SHARE, at_share, ceiling  # noqa: E402
from desfam_dongting import KS  # noqa: E402
from desfam_dongting_a24 import ema  # noqa: E402
from baselines.desfam.detector import PAD, Settings, pattern_coverage, window_bounds  # noqa: E402
from baselines.desfam.groups import GROUP_OF  # noqa: E402
from baselines.desfam.lean import LeanDeSFAM, _kept, distinct  # noqa: E402

LENGTHS, ALPHAS, GOAL, TMIN = (5, 10, 15), (0., .25, .5, .7, .85, 1.), .91, .5
TABLES, SCALES = ('G10', 'G28', 'NAME'), ('z', 'count')
COMBOS = [f'{t} {f}' for t in TABLES for f in SCALES]
TEN = ('file', 'memory', 'network', 'process', 'ipc_sync', 'signal', 'time', 'identity', 'system', 'other')
_FINE = {
    'file_open': 'open openat openat2 creat close close_range', 'file_read': 'read pread64 readv preadv preadv2 readahead',
    'file_write': 'write pwrite64 writev pwritev pwritev2',
    'file_stat': 'stat fstat lstat newfstatat statx statfs fstatfs access faccessat faccessat2',
    'file_dir': 'lseek llseek getdents getdents64 getcwd chdir fchdir',
    'file_name': 'rename renameat renameat2 mkdir mkdirat rmdir unlink unlinkat link linkat symlink symlinkat readlink readlinkat mknod mknodat',
    'file_sync': 'fsync fdatasync sync syncfs sync_file_range truncate ftruncate fallocate fadvise64',
    'file_descriptor': 'dup dup2 dup3 fcntl ioctl flock', 'file_copy': 'sendfile splice tee vmsplice copy_file_range',
    'file_watch': 'inotify_init inotify_init1 inotify_add_watch inotify_rm_watch fanotify_init fanotify_mark',
    'file_aio': 'io_setup io_destroy io_submit io_cancel io_getevents io_pgetevents io_uring_setup io_uring_enter io_uring_register',
    'memory_map': 'mmap munmap mremap brk', 'memory_protect': 'mprotect pkey_mprotect pkey_alloc pkey_free',
    'memory_lock': 'madvise process_madvise mlock mlock2 munlock mlockall munlockall mincore msync mbind get_mempolicy set_mempolicy migrate_pages move_pages membarrier',
    'network_data': 'sendto recvfrom sendmsg recvmsg sendmmsg recvmmsg', 'process_create': 'fork vfork clone clone3 execve execveat exit exit_group wait4 waitid',
    'process_control': 'kill tkill tgkill ptrace prctl arch_prctl seccomp set_tid_address set_robust_list get_robust_list rseq pidfd_open pidfd_send_signal pidfd_getfd kcmp',
    'ipc_poll': 'poll ppoll select pselect6 epoll_create epoll_create1 epoll_ctl epoll_wait epoll_pwait epoll_pwait2',
    'ipc_sysv': 'msgget msgsnd msgrcv msgctl semget semop semtimedop semctl shmget shmat shmdt shmctl mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr'}
FINE = {n: g for g, names in _FINE.items() for n in names.split()}      # the rest: file_meta, memory_other, network_setup, process_info,
REST = {'file': 'file_meta', 'memory': 'memory_other', 'network': 'network_setup', 'process': 'process_info', 'ipc_sync': 'ipc_other', 'other': 'system'}
_d = {}


def category(table, name):
    if table == 'NAME':
        return name
    ten = GROUP_OF.get(name, 'other')
    return ten if table == 'G10' else FINE.get(name, REST.get(ten, ten))


class TableDeSFAM(LeanDeSFAM):
    """DeSFAM with another table of functional categories; `categories` is fixed before the first window is built."""

    def __init__(self, s, table, counts, vocabulary):
        self.counts = counts                                                # True: numbers of syscalls, no scaling of the features
        super().__init__(s)
        self.table = table
        self.categories = list(TEN) if table == 'G10' else sorted({category(table, n) for n in vocabulary})
        self.place = {c: i for i, c in enumerate(self.categories)}

    def __setattr__(self, name, value):
        if self.__dict__.get('counts') and name in ('mu', 'sd'):
            value = np.zeros_like(value) if name == 'mu' else np.ones_like(value)
        super().__setattr__(name, value)

    def encode(self, names):
        out = np.empty(len(names), np.int64)
        for i, n in enumerate(names):
            k = self.ids.get(n)
            if k is None:
                k = self.ids[n] = len(self.ids)
                self.group.append(self.place[category(self.table, n)])
            out[i] = k
        return out

    def raw_features(self, U, lengths, gaps, known=None):
        n, grp = len(self.categories), np.asarray(self.group, np.int64)
        assert len(grp) == len(self.ids) and grp.max(initial=0) < n
        uniq, inv = (known or distinct(U))[:2]
        cov = pattern_coverage(uniq, (uniq != PAD).sum(1), self.patterns)
        X = np.empty((len(U), n + 4), np.float32)
        for k in range(0, len(U), 100_000):
            u = U[k:k + 100_000]
            r, c = np.nonzero(u != PAD)
            X[k:k + len(u), :n] = np.bincount(r * n + grp[u[r, c]], minlength=len(u) * n).reshape(len(u), n)
            if not self.counts:
                X[k:k + len(u), :n] /= np.maximum(lengths[k:k + len(u)], 1)[:, None]
        X[:, n:n + 3], X[:, n + 3] = gaps, cov[inv]
        return X


def batches(seqs, L, most=150_000):
    """The sequences in order, cut into lists of at most about `most` windows (memory)."""
    part, n = [], 0
    for q in seqs:
        part.append(q); n += len(window_bounds(len(q), L, 3))
        if n >= most:
            yield part
            part, n = [], 0
    if part:
        yield part


def sequence_features(det, seqs):
    """Mean, largest and smallest value of every window feature per sequence, all windows (the bypassed ones too)."""
    out = []
    for part in batches(seqs, det.s.window):
        U, n = a31.arrays(det, part)
        X, s = det.raw_features(*U), np.r_[0, np.cumsum(n)[:-1]]
        out.append(np.column_stack([np.add.reduceat(X, s, 0) / n[:, None], np.maximum.reduceat(X, s, 0), np.minimum.reduceat(X, s, 0)]))
    return np.concatenate(out)


def fit(job):
    """One combination, one window length: raw components of selection and test sequences, their scales, per-sequence features."""
    combo, L, threads = job
    import torch
    torch.set_num_threads(threads)
    began, (table, feature) = time.time(), combo.split()
    _kept.clear()                       # windows kept from another table carry that table's categories
    det = TableDeSFAM(Settings(mode='syscallad', window=L, threads=threads), table, feature == 'count', _d['vocabulary'])
    det.fit_sequences([(n, None) for n in _d['train']], [(n, None) for n in _d['selection']])
    a31.rescale(det, _d['train'])
    out = dict(scale=det.scale, features=det.stats['features'], epochs=len(det.history),
               **{k: [x for part in batches(_d[k], L) for x in a31.raw(det, part)] for k in ('selection', 'test')})
    if L == 15:
        out['sequences'] = {k: sequence_features(det, _d[k]) for k in ('train', 'attack_train', 'test')}
    print(json.dumps(dict(combo=combo, window=L, features=out['features'], epochs=out['epochs'], seconds=round(time.time() - began))), flush=True)
    return combo, L, out


AGGREGATES = {'largest': np.max, 'mean': np.mean, **{f'p{q}': (lambda x, q=q: np.percentile(x, q)) for q in (98, 95, 90, 80, 50)}}
PLAIN = dict(lo=np.zeros(2), hi=np.ones(2), p995=np.ones(2))                 # raw sum of both components, as the paper writes it


def merged(got, which, scale, ls):
    sc = {L: PLAIN if scale == 'R' else g['scale'] for L, g in got.items()}
    return a30.merge({L: g[which] for L, g in got.items()}, sc, 'M' if scale == 'M' else 'P', ls, _d[which])


def ceilings(got, y):
    out = {}
    for ls in ((15,), LENGTHS) if len(got) > 1 else ((15,),):
        for scale in ('R', 'M', 'P'):
            x, start, n = merged(got, 'test', scale, ls)
            for al in ALPHAS:
                A = al * x[:, 0] + (1 - al) * x[:, 1]
                A = np.where(np.isnan(A), np.nanmin(A), A)
                parts = np.split(A, start[1:])
                key = f"{scale}|{'+'.join(map(str, ls))}|{al}"
                out[key + '|every window'] = ceiling(A, np.repeat(y, n))     # windows as the unit, each with its sequence's label
                for agg, g in AGGREGATES.items():
                    out[f'{key}|{agg}'] = ceiling(np.asarray([g(p) for p in parts]), y)
    return out


def literal(got, y):
    """Algorithm 2 as written: raw sum, alpha 0.7, one threshold for every length, T0 = p99.5 of the VAE errors on benign validation."""
    out = {}
    for ls in ((15,), LENGTHS) if len(got) > 1 else ((15,),):
        x, start, n = merged(got, 'test', 'R', ls)
        t0 = float(np.nanpercentile(merged(got, 'selection', 'R', ls)[0][:, 0], 99.5))
        cfg = [(first, every) for first in (t0, max(t0, TMIN)) for every in (False, True)]
        F = ema(np.repeat((.7 * x[:, 0] + .3 * x[:, 1])[:, None], len(cfg), 1), start, np.asarray([c[0] for c in cfg]), np.asarray([c[1] for c in cfg]))
        share = np.add.reduceat(F, start, 0) / n[:, None]
        for i, (first, every) in enumerate(cfg):
            for k in KS:
                p = share[:, i] > 0 if k == 0 else share[:, i] >= k
                out[f"{'+'.join(map(str, ls))}|{'T0' if i < 2 else 'floor'}|{'every' if every else 'unflagged'}|k {k}"] = dict(
                    t0=t0, windows_flagged_benign=float(F[~np.repeat(y, n), i].mean()), **at_share(float(p[y].mean()), float(p[~y].mean())))
    return out


def supervised(F, y, threads):
    from sklearn.ensemble import RandomForestClassifier
    X, t = np.concatenate([F['train'], F['attack_train']]), np.r_[np.zeros(len(F['train']), bool), np.ones(len(F['attack_train']), bool)]
    m = RandomForestClassifier(300, min_samples_leaf=2, class_weight='balanced', random_state=0, n_jobs=threads).fit(X, t)
    return ceiling(m.predict_proba(F['test'])[:, 1], y)


def judge(job):
    combo, threads = job
    got, y = _d['fits'][combo], _d['y']
    c, lit = ceilings(got, y), literal(got, y)
    top = lambda d: (lambda k: dict(config=k, **d[k]))(max(d, key=lambda k: d[k]['balanced_accuracy']))
    out = dict(features=got[15]['features'], epochs={str(L): g['epochs'] for L, g in got.items()}, ceiling=top(c), supervised=supervised(got[15]['sequences'], y, threads),
               literal_best_k=top(lit), all_ceilings=c, literal=lit)
    print(json.dumps(dict(combo=combo, **{k: {a: (round(b, 3) if isinstance(b, float) else b) for a, b in out[k].items()} for k in ('ceiling', 'supervised', 'literal_best_k')})), flush=True)
    return combo, out


def run(a):
    began = time.time()
    z = np.load(a.data, allow_pickle=False)
    vocab, length, attack, seq = [sys.intern(str(v)) for v in z['vocab']], z['length'], z['attack'], z['seq']
    end = np.cumsum(length)
    if a.split == 'official':
        cut, cls = int(length.max()), z['cls']
        t = np.flatnonzero(cls == 'DTDS-test')
        ix = dict(train=np.flatnonzero((cls == 'DTDS-train') & ~attack), selection=np.flatnonzero((cls == 'DTDS-validation') & ~attack),
                  attack_train=np.flatnonzero((cls == 'DTDS-train') & attack), test=t[~attack[t]], attack_test=t[attack[t]])
    else:
        cut, ix = a31.cut_for(length), a31.split(attack, int(a.split))
    ix['attack_train'] = np.random.default_rng(1212).permutation(ix['attack_train'])[:len(ix['train'])]
    part = {k: [[vocab[j] for j in seq[end[i] - length[i]:end[i]][:cut]] for i in (ix[k][:a.limit] if a.limit else ix[k])]
            for k in ('train', 'selection', 'attack_train', 'test', 'attack_test')}
    y = np.r_[np.zeros(len(part['test']), bool), np.ones(len(part['attack_test']), bool)]
    _d.update({k: part[k] for k in ('train', 'selection', 'attack_train')}, vocabulary=vocab, test=part['test'] + part['attack_test'], y=y)
    lengths = LENGTHS if a.split != 'official' else (15,)
    print(json.dumps(dict(split=a.split, cut=cut, sizes={k: len(v) for k, v in part.items()})), flush=True)
    with mp.get_context('fork').Pool(a.parallel) as pool:
        res = pool.map(fit, [(c, L, a.threads) for L in lengths[::-1] for c in COMBOS[::-1]], chunksize=1)
    _d['fits'] = {c: {L: g for k, L, g in res if k == c} for c in COMBOS}
    with mp.get_context('fork').Pool(a.parallel) as pool:
        combos = dict(pool.map(judge, [(c, a.threads) for c in COMBOS], chunksize=1))
    doc = dict(protocol='baseline-comparison-v1 amendment 43 part B', split=a.split, cut=cut, attack_share_reported=SHARE, sizes={k: len(v) for k, v in part.items()},
               windows=list(lengths), combinations=combos, seconds=round(time.time() - began))
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    (out / f'split-{a.split}.json').write_text(json.dumps(doc, indent=1, default=float))
    print('seconds', doc['seconds'], flush=True)


def pool(a):
    docs = {p.stem[6:]: json.loads(p.read_text())['combinations'] for p in sorted(Path(a.out).glob('split-*.json'))}
    rnd = [d for s, d in docs.items() if s != 'official']
    out = dict(protocol='baseline-comparison-v1 amendment 43 part B', goal=GOAL, splits=list(docs), combinations={})
    for t in COMBOS:
        mean = lambda kind: {k: float(np.mean([d[t][kind][k]['balanced_accuracy'] for d in rnd])) for k in rnd[0][t][kind]}
        c, lit = mean('all_ceilings'), mean('literal')
        best, bl = max(c, key=c.get), max(lit, key=lit.get)
        r = dict(features=rnd[0][t]['features'], ceiling=c[best], config=best, goes_on=c[best] >= GOAL, supervised=float(np.mean([d[t]['supervised']['balanced_accuracy'] for d in rnd])),
                 literal_any_window=lit[f"{'+'.join(map(str, LENGTHS))}|T0|unflagged|k {KS[0]}"], literal_best_k=lit[bl], literal_best_config=bl)
        if 'official' in docs:
            o = docs['official'][t]
            r['official_split'] = dict(ceiling=o['ceiling']['balanced_accuracy'], config=o['ceiling']['config'], auc=o['ceiling']['auc'], supervised=o['supervised']['balanced_accuracy'],
                                       literal_best_k=o['literal_best_k']['balanced_accuracy'], literal_config=o['literal_best_k']['config'])
        out['combinations'][t] = r
    (Path(a.out) / 'dongting-a43.json').write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=('run', 'pool')); ap.add_argument('--data'); ap.add_argument('--out', required=True)
    ap.add_argument('--split', default='0'); ap.add_argument('--parallel', type=int, default=4); ap.add_argument('--threads', type=int, default=3)
    ap.add_argument('--limit', type=int, default=0, help='test of the code only: at most this many sequences of each kind')
    a = ap.parse_args()
    run(a) if a.cmd == 'run' else pool(a)


if __name__ == '__main__':
    main()
