"""Amendment 24: min-max components equal amendment 19's S3 scale; EMA updates; the DongTing search end to end."""
import json
from pathlib import Path
import subprocess
import sys

import numpy as np
import pytest

pytest.importorskip('torch'); pytest.importorskip('prefixspan')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests')); sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import desfam_dongting_a24 as a24  # noqa: E402
import reproduction_check_a19 as a19  # noqa: E402
from baselines.desfam import minmax  # noqa: E402
from baselines.desfam.detector import DeSFAM, Settings  # noqa: E402
from test_desfam import benign, fake_dongting  # noqa: E402

BAD = ['setuid', 'mount', 'ptrace', 'unshare', 'setns', 'bpf', 'init_module'] * 20


def test_minmax_matches_amendment_19_scale(monkeypatch):
    monkeypatch.setattr(minmax, 'CHUNK', 100)
    kw = dict(threads=1, epochs=2, mine_windows=300, trees=10)
    train, val = [(benign(200, i) + BAD[:i], None) for i in range(8)], [(benign(150, 40), None)]
    det = minmax.MinMaxDeSFAM(Settings(**kw)).fit_sequences(train, val)
    ref = DeSFAM(Settings(**kw)).fit_sequences(train, val)
    seqs = [benign(90, 7) + BAD]
    tr, te = a19.raw(ref, [n for n, _ in train]), a19.raw(ref, seqs)
    got = a24.scores(det, seqs)[0]
    assert np.isnan(got).any() and not np.isnan(got).all()
    for i in range(2):
        lo, hi = np.nanmin(tr[i]), np.nanmax(tr[i])
        assert np.allclose(got[:, i], np.clip((te[i] - lo) / (hi - lo), 0, 1), atol=1e-5, equal_nan=True)


def test_ema_updates():
    rng = np.random.default_rng(0)
    A, t0 = rng.random((60, 1)).repeat(2, 1), np.asarray([.6, .6])
    A[[5, 31]] = np.nan
    start = [0, 30]
    got = a24.ema(A, start, t0, np.asarray([False, True]))
    assert np.array_equal(got[:, :1], a19.ema(A[:, :1], start, t0[:1]))
    T, want = .6, []
    for i, x in enumerate(A[:, 1]):
        T = .6 if i in start else T
        want.append(bool(x > T))
        T = T if np.isnan(x) else max(.5, .9 * T + .1 * x)
    assert got[:, 1].tolist() == want and not np.array_equal(got[:, 0], got[:, 1])


def test_search_end_to_end(tmp_path):
    fake_dongting(tmp_path)
    out = tmp_path / 'out'
    subprocess.run([sys.executable, str(ROOT / 'scripts/analysis/desfam_dongting_a24.py'), '--data', str(tmp_path), '--out', str(out),
                    '--threads', '1', '--rounds', '1', '--lengths', '5,15', '--set', 'epochs=2', '--set', 'mine_windows=300'], check=True, timeout=150)
    doc = json.loads((out / 'dongting-a24-summary.json').read_text())
    assert set(doc['arms']) == {'first-15', 'first-5+15', 'feedback-15', 'feedback-5+15'} and doc['overall'] in doc['arms']
    for arm in doc['arms'].values():
        assert len(arm['grid']) == 4 * 2 * 2 * 8 and arm['test']['attack'] == 10 and 'test' not in arm['grid'][0]
        assert arm['chosen']['selection']['balanced_accuracy'] == max(g['selection']['balanced_accuracy'] for g in arm['grid'])


def test_a25_choice_prefers_the_paper_within_the_tolerance():
    from desfam_dongting_a25 import choose

    def g(alpha, src, val, k=.1):
        return dict(alpha=alpha, t0_from=src, update='every', k=k, selection=dict(balanced_accuracy=val))
    doc = dict(arms={'first-15': dict(grid=[g(.25, 'A', .80), g(.7, 'A', .79)]),
                     'feedback-5+10+15': dict(grid=[g(.5, 'V', .785), g(.7, 'V', .70), g(.7, 'V', .72, .2)])})
    got = choose(doc)
    assert (got['balanced']['arm'], got['balanced']['alpha']) == ('feedback-5+10+15', .5)
    assert got['faithful']['alpha'] == .7 and got['faithful']['k'] == .2
