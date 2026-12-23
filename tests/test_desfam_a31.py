"""Amendment 31: cut, random split and a full small run with both arms."""
import json
from pathlib import Path
import subprocess
import sys

import numpy as np
import pytest

pytest.importorskip('torch'); pytest.importorskip('prefixspan')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/analysis'))
import desfam_dongting_a31 as m  # noqa: E402


def test_cut_and_split():
    n = np.asarray([3, 10, 50])
    c = m.cut_for(n, 25)
    assert np.minimum(n, c).sum() >= 25 > np.minimum(n, c - 1).sum()
    att = np.r_[np.zeros(1000, bool), np.ones(2000, bool)]
    s = m.split(att, 0)
    allx = np.concatenate(list(s.values()))
    assert len(allx) == len(set(allx.tolist())) == 3000
    assert abs(len(s['attack_test']) / (len(s['attack_test']) + len(s['test'])) - .265) < .01
    assert not att[s['train']].any() and att[s['attack_test']].all()


def test_run_and_pool(tmp_path):
    rng = np.random.default_rng(0)
    vocab = ['read', 'write', 'open', 'close', 'mmap', 'futex', 'socket', 'clone', 'setuid', 'ptrace']
    seqs = [rng.choice(10, 40, p=[.16] * 6 + [.01] * 4) for _ in range(300)] + [rng.choice(10, 40, p=[.05] * 6 + [.175] * 4) for _ in range(300)]
    np.savez(tmp_path / 's.npz', seq=np.concatenate(seqs).astype(np.int16), length=np.asarray([len(s) for s in seqs]),
             attack=np.arange(600) >= 300, vocab=np.asarray(vocab))
    code = str(ROOT / 'scripts/analysis/desfam_dongting_a31.py')
    env = dict(PYTHONPATH=str(ROOT), PATH='/usr/bin')
    for args in (['run', '--data', str(tmp_path / 's.npz'), '--split', '0'], ['pool']):
        subprocess.run([sys.executable, code, *args, '--out', str(tmp_path / 'o')], check=True, env=env, timeout=200)
    d = json.loads((tmp_path / 'o' / 'dongting-a31.json').read_text())
    assert d['arms']['A']['ceiling']['mean'] > .9 and set(d['arms']) == {'A', 'B'}
