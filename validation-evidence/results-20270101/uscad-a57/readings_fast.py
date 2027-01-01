# amendment 57 with the tail fitted again after 1 % more peaks (uscad_a58_read.stream) instead of after every one
import sys, json, re, time
sys.path[:0] = ['.', 'scripts/analysis']
import multiprocessing as mp
from pathlib import Path
import numpy as np
import uscad_a57_readings as a, uscad_a58_read as b
from baselines.pot import SPOT
N = '/mnt/sentinel-pulse-archive/compare-1210/'
with np.load(N + 'a44/data/cbds-attack-events.npz', allow_pickle=False) as z:
    labels = {k: z[k] for k in z.files if not k.startswith('__')}
D = {}
def one(j):
    m, n = j
    return j, b.stream(D[m][0], D[m][1][n])
runs = {'seed0': 'a40/cbds/all/uscad@fasttext_dim=100,per_field=1,train_all=1,unit_vectors=1/', **{f'seed{k}': f'a44/cbds/all/uscad@fasttext_dim=100,per_field=1,seed={k},train_all=1,unit_vectors=1/' for k in (1, 2)}}
info = {}
for m, p in runs.items():
    doc = json.loads(Path(N + p + 'CB-DS.json').read_text())
    with np.load(N + p + 'CB-DS.scores.npz', allow_pickle=False) as z:
        val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/')])
        T = {n: z[f'test/{n}'] if f'test/{n}' in z.files else np.zeros((0, 3)) for n in doc['recordings']}
    recs = {n: (None if r['exploit'] is None else re.sub(r'_\d+$', '', n), a.window_labels(T[n], r['exploit'], labels.get(n, np.zeros(0)))) for n, r in doc['recordings'].items()}
    order = sorted(T, key=lambda n: (T[n][0, 2] if len(T[n]) else 0., n))
    x = {n: T[n][:, 1] for n in T}; x[None] = np.concatenate([x[n] for n in order])
    D[m] = SPOT(val, a.Q, a.LEVEL), x; info[m] = recs, order, T
jobs = [(m, None) for m in D] + [(m, n) for m in D for n in sorted(info[m][2], key=lambda n: -len(info[m][2][n]))]
t = time.time()
with mp.get_context('fork').Pool(14) as pool:
    got = dict(pool.imap(one, jobs, chunksize=1))
out = {}
for m, (recs, order, T) in info.items():
    cut = np.cumsum([len(T[n]) for n in order])[:-1]
    out[m] = dict(restart=a.measures(recs, {n: got[m, n] for n in T}), running=a.measures(recs, dict(zip(order, np.split(got[m, None], cut)))))
    for k, r in out[m].items():
        u = r['units']; print(m, k, f"{r['detected']}/{r['attack']} {r['false_alarms']}/{r['normal']}", '|', ' | '.join(f"{n} {v['precision']:.3f} {v['recall']:.3f} {v['f1']:.3f}{'*' if v['meets'] else ''}" for n, v in u.items()))
Path(N + 'a57/readings-fast.json').write_text(json.dumps(out, indent=1)); print(round(time.time() - t), 's')
