"""U-SCAD, SPOT and run_uscad.py on small synthetic recordings."""
# Kiểm U-SCAD, SPOT và phần chấm theo bản ghi trên dữ liệu tổng hợp nhỏ.
from argparse import Namespace
import io
import json
import math
from pathlib import Path
import sys
import zipfile

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_uscad  # noqa: E402
from baselines.events import parse  # noqa: E402
from baselines.pot import SPOT  # noqa: E402
from baselines.uscad.detector import USCAD, Settings  # noqa: E402
from data import recordings  # noqa: E402

SMALL = dict(window=32, stride=16, sequence=4, d_model=32, heads=4, ff=32, layers=1, train_windows=200, epochs=15, lr=1e-3, min_count=2, threads=1,
             fasttext_dim=16)


def lines(n, t0=1_600_000_000_000_000_000, odd=False, seed=0):
    rng = np.random.default_rng(seed)
    out, t = [], t0
    for i in range(n):
        t += int(rng.integers(1_000, 3_000_000))
        k = i % 4
        if odd and i > n // 2 and i % 7 == 0:
            out.append(f'{t} 0 10 sh 11 execve < res=0 exe=/tmp/x{i} filename=/tmp/x{i}')
        elif k == 0:
            out.append(f'{t} 33 10 apache2 11 open < fd=13(<f>/var/www/html/p{i % 5}.php) name=/var/www/html/p{i % 5}.php flags=1(O_RDONLY) mode=0')
        elif k == 1:
            out.append(f'{t} 33 10 apache2 11 read > fd=13(<f>/var/www/html/p{i % 5}.php) size=4096')
        elif k == 2:
            out.append(f'{t} 33 10 apache2 11 read < res={100 + i % 50} data=abc')
        else:
            out.append(f'{t} 33 10 apache2 11 close < res=0')
    return out


def test_defaults_are_the_accepted_configuration():
    s = Settings()
    assert (s.fasttext_dim, s.window, s.stride, s.epochs, s.patience, s.level, s.q, s.train_all) == (100, 256, 128, 20, 3, .98, 1e-3, True)


def test_parse_fields():
    r = parse('r', ['1 0 5 apache2 6 accept < fd=12(<4t>1.2.3.4:5->6.7.8.9:443) tuple=1.2.3.4:5->6.7.8.9:443',
                    '2 0 5 apache2 6 open < fd=3(<f>/etc/passwd) name=/etc/passwd flags=1(O_RDONLY) mode=0644',
                    '3 0 5 apache2 6 mmap < res=7FB7ACAB3000 vm_size=1', 'garbage'])
    assert len(r) == 3 and r.fd_type[:2] == ['4t', 'f'] and r.mode[1] == '0644'
    assert r.text[0] == 'apache2 accept 1.2.3.4:5->6.7.8.9:443' and r.text[1] == 'apache2 open /etc/passwd'
    assert r.numeric[1, 1] == 3 and r.numeric[2, 2] == float(0x7FB7ACAB3000) and r.numeric[1, 0] == 1


def test_parse_reads_cbds_process_fields():
    r = parse('r', ['1 0 5 stats 6 execve < _sname=bash _pname=apache2 _exe=/bin/bash _buflen=4096 _pargs=-c%20id%25x res=0 '
                    'exe=/bin/bash', '2 0 5 apache2 6 read < _sname= _pname=apache2 _exe= _buflen= _pargs= fd=3(<f>/x) res=1'])
    assert r.text[0] == 'bash apache2 stats /bin/bash execve /bin/bash -c id%x'
    assert r.text[1] == 'apache2 apache2 read /x' and r.numeric[0, 4] == 4096 and math.isnan(r.numeric[1, 4])


def test_spot_starts_at_the_gpd_quantile_and_restarts():
    from scipy.stats import genpareto
    rng = np.random.default_rng(0)
    cal = rng.exponential(1.0, 5000)
    sp = SPOT(cal)
    t = np.quantile(cal, 0.98); peaks = cal[cal > t] - t
    g, _, sig = genpareto.fit(peaks, floc=0)                  # Siffer et al. 2017, equation (1)
    assert sp.initial() == pytest.approx(t + sig / g * ((1e-3 * len(cal) / len(peaks)) ** (-g) - 1))
    flags, zs = sp.stream(np.r_[rng.exponential(1.0, 300), [50.0]])
    assert flags[-1] and zs[0] == pytest.approx(sp.initial())
    assert sp.stream(np.array([50.0]))[0][0] and sp.n == 5000


def test_first_alarm_equals_the_whole_stream():
    rng = np.random.default_rng(3)
    sp = SPOT(rng.exponential(1.0, 2000), q=1e-2, level=0.95)
    for i in range(6):
        x = rng.exponential(1.0, 300) * (1 + i % 3)
        at = np.flatnonzero(sp.stream(x)[0])
        for start in (0, 150):
            assert sp.first_alarm(x, start) == next(iter(at[at >= start]), None)


def test_new_behaviour_scores_higher():
    train = [parse(f'n{i}', lines(400, seed=i)) for i in range(6)]
    det = USCAD(Settings(**SMALL)).fit(lambda: iter(train), [parse('s', lines(200, seed=99))])
    assert det.stats['sequence_rules'] > 0 and det.stats['point_rules'] > 0
    assert det.stats['training_windows'] >= 6 * (400 - 32 - 16) // 16           # one window per block of every recording
    normal, c_n = det.score(parse('t', lines(400, seed=50)))
    attack, c_a = det.score(parse('a', lines(400, seed=51, odd=True)))
    assert c_a['unfiltered'] > c_n['unfiltered']
    assert len(attack) and attack[:, 1].max() > (normal[:, 1].max() if len(normal) else -math.inf)
    assert attack.shape[1] == 3 and (attack[:, 2] <= attack[:, 0]).all()        # [end, score, first event time]


def test_folds_and_scenario_mean():
    names = [f'A_{i}' for i in range(10)] + [f'M_X_{i}' for i in range(4)] + [f'normal_{i}' for i in range(9)]
    f = run_uscad.folds(names)
    assert f == run_uscad.folds(names[::-1])
    for g in ('A', 'M_X', 'normal'):
        c = np.bincount([f[x] for x in names if x.startswith(g + '_')], minlength=4)
        assert c.max() - c.min() <= 1
    hit = {n: n in ('normal_0', 'M_X_0', 'M_X_1') or n.startswith('A_') for n in names}
    assert run_uscad.scenario_mean_f1(hit, names) == pytest.approx((20 / 21 + 4 / 7) / 2)
    assert run_uscad.auc([3, 4], [1, 2]) == 1.0 and run_uscad.auc([1], [1]) == .5


def test_run_evaluate_choose(tmp_path, monkeypatch, capsys):
    tests, archive = {}, tmp_path / 'CB-DS.zip'
    with zipfile.ZipFile(archive, 'w') as z:
        def add(split, name, rec):
            b = io.BytesIO()
            with zipfile.ZipFile(b, 'w') as inner:
                inner.writestr(f'{name}.sc', '\n'.join(rec)); inner.writestr(f'{name}.json', '{}')
            z.writestr(f'CB-DS/{split}/{name}.zip', b.getvalue())
        for i in range(12):
            add('training', f'normal_{i}', lines(300, seed=i))
        for i in range(12, 16):
            add('validation', f'normal_{i}', lines(300, seed=i))
        for i in range(20, 28):
            add('test/normal', f'normal_{i}', lines(300, seed=i)); tests[f'normal_{i}'] = None
            add('test/normal_and_attack', f'A_{i}', lines(300, seed=50 + i, odd=True)); tests[f'A_{i}'] = 1_600_000_000.0
    monkeypatch.setattr(recordings, 'test_recordings', lambda s: tests)
    monkeypatch.setattr(run_uscad, 'Settings', lambda **k: Settings(**{**SMALL, **k}))
    a = Namespace(archive=archive, scenario='CB-DS', out=tmp_path / 'out', device='cpu', threads=2)
    run_uscad.run(a)
    first = dict(np.load(a.out / 'CB-DS.scores.npz'))
    with monkeypatch.context() as m:                                            # a second run opens the saved model
        m.setattr(USCAD, 'fit', None)
        run_uscad.run(a)
    again = dict(np.load(a.out / 'CB-DS.scores.npz'))
    assert first.keys() == again.keys() and all(np.array_equal(first[k], again[k]) for k in first)
    capsys.readouterr()
    run_uscad.evaluate(a)
    r = json.loads(capsys.readouterr().out)['CB-DS']
    assert (r['attack_recordings'], r['normal_recordings']) == (8, 8) and r['auc'] > .9
    run_uscad.choose(a)
    c = json.loads(capsys.readouterr().out)
    assert len(c['grid']) == 14 and len(c['folds']) == 4


def test_scored_test_recordings():
    cb = recordings.test_recordings('CB-DS')
    assert sum(x is not None for x in cb.values()) == 891 and sum(x is None for x in cb.values()) == 1410
