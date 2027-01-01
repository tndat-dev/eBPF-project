# alarms with a refit after every peak against a refit after 1 % more peaks, on a random sample of test recordings, per-recording start
import sys, time
sys.path[:0] = ['.', 'scripts/analysis']
import numpy as np, multiprocessing as mp
import uscad_a57_readings as a, uscad_a58_read as b
from baselines.pot import SPOT
N = '/mnt/sentinel-pulse-archive/compare-1210/'
z = np.load(N + 'a40/cbds/all/uscad@fasttext_dim=100,per_field=1,train_all=1,unit_vectors=1/CB-DS.scores.npz', allow_pickle=False)
spot = SPOT(np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/')]), a.Q, a.LEVEL)
ks = sorted(k for k in z.files if k.startswith('test/')); ks = [ks[i] for i in np.random.default_rng(0).permutation(len(ks))[:160]]
X = {k: z[k][:, 1] for k in ks}
def one(k): return spot.stream(X[k])[0], b.stream(spot, X[k])
t = time.time(); n = d = w = r = 0
with mp.get_context('fork').Pool(3) as p:
    for e, f in p.imap_unordered(one, ks):
        n += len(e); d += int((e != f).sum()); w += int(e.sum()); r += e.any() != f.any()
        if time.time() - t > 80: print('stopped early'); break
print('windows', n, 'alarms', w, 'windows that differ', d, 'recordings that differ', r, round(time.time() - t), 's')
