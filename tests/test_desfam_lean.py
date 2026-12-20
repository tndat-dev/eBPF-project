"""LeanDeSFAM must give exactly the numbers of DeSFAM, feedback loop and checkpointed per-length processes included."""
import sys
from pathlib import Path

import numpy as np
import pytest

pytest.importorskip('torch'); pytest.importorskip('prefixspan')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import desfam_lidds_a17 as a17  # noqa: E402
import desfam_lidds_a22 as a22  # noqa: E402
from baselines.desfam import lean  # noqa: E402
from baselines.desfam.detector import DeSFAM  # noqa: E402

CALLS = ['read', 'write', 'openat', 'close', 'mmap', 'futex', 'epoll_wait', 'sendto', 'recvfrom', 'fstat', 'clone', 'execve']


def sequences(rng, n, size=240):
    out = []
    for i in range(n):
        p = np.ones(len(CALLS)); p[i % 5] = 8; p[-2:] = .05
        m = 7 if i == 0 else size                       # one sequence shorter than the longest windows
        out.append(([CALLS[k] for k in rng.choice(len(CALLS), m, p=p / p.sum())], np.cumsum(rng.integers(1e3, 1e8, m))))
    return out


def test_lean_is_identical(tmp_path, monkeypatch):
    monkeypatch.setattr(lean, 'CHUNK', 700)             # several chunks on this small sample
    rng = np.random.default_rng(3)
    train, val = sequences(rng, 12), {f'v{i}': s for i, s in enumerate(sequences(rng, 10))}
    tests = sequences(rng, 4)
    kw = dict(device='cpu', threads=2, epochs=3, trees=20)
    # The processes are forked before torch runs here, as in a real run: OpenMP threads do not survive a fork.
    with monkeypatch.context() as m:
        m.setattr(a17, 'DeSFAM', lean.LeanDeSFAM)
        first = a22.fit_scenario(train, val, 2, kw, tmp_path, 2)
    ref = a17.fit_scenario(train, val, 2, kw)
    for new in (first, a22.fit_scenario(train, val, 2, kw, tmp_path, 2)):       # the second only loads the checkpoints
        assert new[1:] == ref[1:]                       # T0, feedback logs, split
        assert any(x.get('appended_windows') for log in ref[2].values() for x in log)
        for names, ts in tests:
            for exploit in (None, float(ts[len(ts) // 2]) / 1e9):
                (a, ra), (b, rb) = (a17.score_sequence(d, t, names, ts, exploit) for d, t in (ref[:2], new[:2]))
                assert np.array_equal(a, b, equal_nan=True) and ra == rb
        for L in a17.LENGTHS:
            assert type(ref[0][L]) is DeSFAM and type(new[0][L]) is lean.LeanDeSFAM
            assert ref[0][L].bypass == new[0][L].bypass and ref[0][L].patterns == new[0][L].patterns
            assert ref[0][L].allowed == new[0][L].allowed


def test_sequence_shares_names():
    from baselines.events import parse
    rec = parse('r', [f'{1000 + i} 0 7 nginx 7 {c} {d} fd=3' for i, (c, d) in enumerate(zip(CALLS * 3, '><>' * 12))])
    (a, ta), (b, tb) = DeSFAM.sequence(rec), lean.LeanDeSFAM.sequence(rec)
    assert a == b and np.array_equal(ta, tb) and len({id(n) for n in b}) == len(set(b)) < len(b)
