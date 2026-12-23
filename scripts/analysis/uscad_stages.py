#!/usr/bin/env python3
"""One U-SCAD fit in three stages on two machines (amendment 33 of baseline-comparison-v1): the lab reads the recordings,
the laptop GPU only trains, the lab sets the rules and scores. Same steps and seeds as USCAD.fit.

    uscad_stages.py prep   --archives DIR --scenario S --dir DIR --set k=v ...     lab: windows.npy, stop.npy, meta.json, prep.pkl
    uscad_stages.py train  --dir DIR [--device cuda]                               laptop: net.pt (state saved after every epoch)
    uscad_stages.py finish --scenario S --dir DIR --checkpoints DIR --set k=v ...  lab: the model file compare_detectors.py run goes on from
"""
# Tách một lần học U-SCAD: lab dựng cửa sổ, GPU chỉ học mạng, lab đặt luật lọc và chấm.
import argparse
import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2])); sys.path.insert(0, str(Path(__file__).resolve().parent))


def put(path, write):
    """Write through a temporary name, so that a file that exists is complete."""
    part = path.with_name(path.name + '.part')
    with open(part, 'wb') as f:
        write(f)
    os.replace(part, path)


def prep(a):
    import cloudpickle
    import compare_detectors as cd
    d, t0 = Path(a.dir), time.time()
    d.mkdir(parents=True, exist_ok=True)
    det, archive, names = cd.make('uscad', a.threads, a.set), Path(a.archives) / f'{a.scenario}.zip', set()
    if det.s.train_all:
        raise SystemExit('train_all needs every training recording on the GPU machine')

    def stopping():
        for _, _, rec in cd.read(archive, ['training'], lambda n, s: cd.st.fold_of(n, 10) == 0):
            names.add(rec.name)
            yield rec
    reservoir, x, stop, seq, seen, _ = det.prepare(
        lambda: (r for _, _, r in cd.read(archive, ['training'], lambda n, s: cd.st.fold_of(n, 10) != 0)), stopping())
    put(d / 'windows.npy', lambda f: np.save(f, x))
    put(d / 'stop.npy', lambda f: np.save(f, np.stack(stop) if stop else np.zeros((0, *x.shape[1:]), np.float32)))
    put(d / 'prep.pkl', lambda f: f.write(cloudpickle.dumps((det, reservoir, seq, seen, names, time.time() - t0))))
    meta = dict(settings=vars(det.s), types=det.types.size, shape=x.shape, seconds=time.time() - t0)
    put(d / 'meta.json', lambda f: f.write(json.dumps(meta).encode()))                       # last: the scenario is ready
    print(json.dumps(meta), flush=True)


def train(a):
    import torch
    from baselines.uscad.detector import USCAD, Settings
    d, t0 = Path(a.dir), time.time()
    meta = json.loads((d / 'meta.json').read_text())
    det = USCAD(Settings(**dict(meta['settings'], device=a.device, threads=a.threads)))
    det.types = SimpleNamespace(size=meta['types'])
    x, stop = np.load(d / 'windows.npy', mmap_mode='c', allow_pickle=False), np.load(d / 'stop.npy', allow_pickle=False)
    os.environ['USCAD_RESUME'] = str(d / 'state.pt')
    torch.manual_seed(det.s.seed); torch.set_num_threads(det.s.threads)                      # as at the start of fit()
    det.train_model(x, list(stop), torch)
    out = dict(net={k: v.cpu() for k, v in det.net.state_dict().items()}, history=det.history, device=a.device, seconds=time.time() - t0)
    put(d / 'net.pt', lambda f: torch.save(out, f))
    print(json.dumps(dict(epochs=len(det.history), best=min(det.history), seconds=round(out['seconds']))), flush=True)


def finish(a):
    import cloudpickle
    import torch
    import compare_detectors as cd
    d, model = Path(a.dir), Path(a.checkpoints) / cd.label('uscad', a.set) / f'{a.scenario}.pkl'
    if model.exists():
        print('have', model); return
    det, reservoir, seq, seen, names, prep_s = cloudpickle.loads((d / 'prep.pkl').read_bytes())       # written by prep()
    got = torch.load(d / 'net.pt', map_location='cpu', weights_only=True)
    x = np.load(d / 'windows.npy', mmap_mode='c', allow_pickle=False)
    det.s.threads = a.threads
    torch.set_num_threads(a.threads)
    det.net = det.build(x.shape[2], torch)
    det.net.load_state_dict(got['net']); det.net.eval()
    det.history, det.trained_on = got['history'], got['device']
    det.finish_fit(reservoir, x, seq, seen, torch)
    model.parent.mkdir(parents=True, exist_ok=True)
    put(model, lambda f: f.write(cloudpickle.dumps((det, prep_s + got['seconds'], names))))
    print(json.dumps(dict(scenario=a.scenario, epochs=len(det.history), stats=det.stats)), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('stage', choices=('prep', 'train', 'finish'))
    for k in ('archives', 'scenario', 'checkpoints'):
        ap.add_argument(f'--{k}')
    ap.add_argument('--dir', required=True); ap.add_argument('--set', action='append'); ap.add_argument('--device', default='cuda')
    ap.add_argument('--threads', type=int, default=4)
    a = ap.parse_args()
    {'prep': prep, 'train': train, 'finish': finish}[a.stage](a)


if __name__ == '__main__':
    main()
