"""Amendment 26: one recording scores as in the DongTing search (amendment 24); run, checkpoint, process pool and pooling."""
import argparse
import json
import multiprocessing as mp
from pathlib import Path
import sys
from types import SimpleNamespace

import numpy as np
import pytest

pytest.importorskip('torch'); pytest.importorskip('prefixspan')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests')); sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import compare_detectors as cd  # noqa: E402
import desfam_dongting_a24 as a24  # noqa: E402
import desfam_lidds_a22 as a22  # noqa: E402
import desfam_lidds_a26 as a26  # noqa: E402
from baselines.desfam.detector import Settings  # noqa: E402
from baselines.desfam.minmax import MinMaxDeSFAM  # noqa: E402
from test_desfam import benign  # noqa: E402

KW = dict(threads=1, epochs=2, mine_windows=300, trees=10)
BAD = ['setuid', 'mount', 'ptrace', 'unshare', 'setns', 'bpf', 'init_module'] * 20


def test_share_and_t0_equal_the_dongting_search(monkeypatch):
    train = [(benign(200, i) + BAD[:i], None) for i in range(8)]
    sel, tests = [benign(150, 40 + i) + BAD[:2 * i] for i in range(4)], [benign(90, 7) + BAD, benign(200, 8)]
    dets = {L: MinMaxDeSFAM(Settings(window=L, **KW)).fit_sequences(train, [(n, None) for n in sel]) for L in (5, 10, 15)}
    column = a24.CFG.index((a26.ALPHA, 'V', 'every'))
    t0s = a24.t0s_of([a24.scores(d, sel) for d in dets.values()])
    want = a24.shares([a24.scores(d, tests) for d in dets.values()], tests, (5, 10, 15), t0s)[:, column]
    monkeypatch.setattr(a26, '_dets', dets)
    monkeypatch.setattr(MinMaxDeSFAM, 'windows', lambda self, ids, ts, f=MinMaxDeSFAM.windows: f(self, ids, None))   # DongTing has no times
    comp = lambda n: a26.components(n, np.arange(len(n), dtype=np.int64) * 10**6)
    v = np.concatenate([comp(n)[0] for n in sel])
    t0 = np.percentile(v[np.isfinite(v)], a26.PCT)
    assert t0 == pytest.approx(t0s[column])
    got = [a26.judge(comp(n), t0, None)[1]['share'] for n in tests]
    assert got == pytest.approx(want) and got[0] > got[1]


def test_ema_and_missing_scores():
    A = np.asarray([.4, np.nan, .9, .52, .1])
    assert a26.ema_every(A, .3).tolist() == [True, False, True, False, False]        # T: .3 .5 .5 .54 .538
    rows, r1 = a26.judge((A, A, np.arange(5.), np.arange(5.) - 1), .3, 1.5)
    assert r1['detected'] and r1['latency'] == .5 and r1['scored'] == 4 and rows[1, 1] == 0
    nothing = a26.judge((np.full(3, np.nan),) * 2 + (np.arange(3.),) * 2, .5, None)[1]
    assert nothing['share'] == 0 and not nothing['false_alarm']


def test_scale_when_every_training_window_is_bypassed():
    names = benign(120, 1)
    det = MinMaxDeSFAM(Settings(bypass_min=1, **KW)).fit_sequences([(names, None)] * 6, [(names, None)])
    assert np.isfinite(det.lo).all() and (det.hi >= det.lo).all()
    v, f, scored = det.scaled_components(*det.windows(det.encode(BAD), None)[:3])
    assert scored.all() and np.isfinite(v).all() and np.isfinite(f).all() and v.max() <= 1


def test_run_checkpoint_and_pool(tmp_path):
    """In a fresh process: PyTorch cannot train in forked children once the parent has trained (other tests did)."""
    p = mp.get_context('spawn').Process(target=run_checkpoint_and_pool, args=(tmp_path,))
    p.start(); p.join(150)
    assert p.exitcode == 0


def run_checkpoint_and_pool(tmp_path):
    monkeypatch = pytest.MonkeyPatch()

    def rec(names):
        n = len(names)
        return SimpleNamespace(syscall=np.repeat(np.asarray(names, object), 2), direction=np.tile([1, 0], n),
                               ts=10**18 + np.repeat(np.arange(n, dtype=np.int64) * 1_000_000, 2))
    data = {'training': [(f't{i}', rec(benign(300, i) + BAD[:i])) for i in range(8)],
            'validation': [(f'v{i}', rec(benign(200, 40 + i))) for i in range(6)],
            'test-normal': [(f'n{i}', rec(benign(300, 90 + i))) for i in range(5)],
            'test-normal_and_attack': [('x1', rec(benign(150, 91) + BAD))]}
    alarms = {n: dict(split=s, subset='development', exploit=10**9 + .149 if n == 'x1' else None)
              for s in ('test-normal', 'test-normal_and_attack') for n, _ in data[s]}
    monkeypatch.setattr(cd, 'read', lambda archive, splits, keep=lambda n, s: True:
                        ((s, n, r) for s in splits for n, r in data[s] if keep(n, s)))
    monkeypatch.setattr(cd.scoring, 'load', lambda p: {'scenarios': {'S': {'alarms': alarms}}})
    monkeypatch.setattr(cd.scoring, 'part_filter', lambda s, al, part: lambda n, r: True)
    fit = a22.fit_lengths
    monkeypatch.setattr(a22, 'fit_lengths', lambda tr, va, rounds, kw, d, p: fit(tr, va, rounds, KW, d, p))
    a = argparse.Namespace(out=str(tmp_path), part='development', scenario='S', alarms='x', archives='x', rounds=1,
                           checkpoints=str(tmp_path / 'm'), threads=1, parallel=3, workers=2)
    a26.run(a)
    path = cd.shard_path(tmp_path, 'development', a26.ARM, 'S')
    first = json.loads(path.read_text()); path.unlink()
    a.workers = 1
    data['training'] = None                             # the second run must use the saved models
    a26.run(a)
    again = json.loads(path.read_text())
    assert first['r1'] == again['r1'] and first['recordings'] == again['recordings'] and list(first['r1']) == list(alarms)
    assert first['r1']['x1']['share'] > first['r1']['n1']['share'] and first['thresholds']['own'] >= .5
    a26.pool(a)
    out = json.loads((tmp_path / 'development-a26-r1.json').read_text())
    assert out['total']['attack_recordings'] == 1 and out['total']['normal_recordings'] == 5 and not out['diverged']
