"""Re-implemented U-SCAD and FedMon (baselines/), and the pooled scoring of scripts/analysis/compare_detectors.py."""
# Kiểm hai baseline cài lại và phần chấm chung trên dữ liệu tổng hợp nhỏ.
import math
from pathlib import Path
import sys

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))

from baselines.events import parse  # noqa: E402
from baselines.pot import pot_threshold  # noqa: E402


def lines(n, t0=1_600_000_000_000_000_000, odd=False, seed=0):
    rng = np.random.default_rng(seed)
    out, t = [], t0
    for i in range(n):
        t += int(rng.integers(1_000, 3_000_000))
        k = i % 4
        if odd and i > n // 2 and i % 7 == 0:
            out.append(f'{t} 0 10 sh 11 execve < res=0 exe=/tmp/x{i} filename=/tmp/x{i}')
            continue
        if k == 0:
            out.append(f'{t} 33 10 apache2 11 open < fd=13(<f>/var/www/html/p{i % 5}.php) name=/var/www/html/p{i % 5}.php flags=1(O_RDONLY) mode=0')
        elif k == 1:
            out.append(f'{t} 33 10 apache2 11 read > fd=13(<f>/var/www/html/p{i % 5}.php) size=4096')
        elif k == 2:
            out.append(f'{t} 33 10 apache2 11 read < res={100 + i % 50} data=abc')
        else:
            out.append(f'{t} 33 10 apache2 11 close < res=0')
    return out


def test_parse_fields():
    r = parse('r', ['1 0 5 apache2 6 accept < fd=12(<4t>1.2.3.4:5->6.7.8.9:443) tuple=1.2.3.4:5->6.7.8.9:443',
                    '2 0 5 apache2 6 open < fd=3(<f>/etc/passwd) name=/etc/passwd flags=1(O_RDONLY) mode=0644',
                    '3 0 5 apache2 6 mmap < res=7FB7ACAB3000 vm_size=1', 'garbage'])
    assert len(r) == 3 and r.fd_type[:2] == ['4t', 'f'] and r.mode[1] == '0644'
    assert r.text[0] == 'apache2 accept 1.2.3.4:5->6.7.8.9:443' and r.text[1] == 'apache2 open /etc/passwd'
    assert r.numeric[1, 1] == 3 and r.numeric[2, 2] == float(0x7FB7ACAB3000) and r.numeric[1, 0] == 1


def test_pot_threshold_above_bulk():
    x = np.random.default_rng(0).exponential(1.0, 20000)
    t = pot_threshold(x, q=1e-4)
    assert np.quantile(x, .999) < t < 20                  # exponential tail: about ln(1e4) = 9.2


def small_uscad(**kw):
    from baselines.uscad.detector import USCAD, Settings
    kw = dict(dict(window=32, stride=16, sequence=4, d_model=32, heads=4, ff=32, layers=1, train_windows=200,
                   epochs=3, min_count=2, threads=1), **kw)
    return USCAD(Settings(**kw))


def test_uscad_scores_new_behaviour_higher():
    pytest.importorskip('torch'); pytest.importorskip('drain3'); pytest.importorskip('gensim')
    train = [parse(f'n{i}', lines(400, seed=i)) for i in range(6)]
    det = small_uscad().fit(lambda: iter(train), [parse('s', lines(200, seed=99))])
    assert det.stats['sequence_rules'] > 0 and det.stats['point_rules'] > 0
    normal, c_n = det.score(parse('t', lines(400, seed=50)))
    attack, c_a = det.score(parse('a', lines(400, seed=51, odd=True)))
    assert c_a['unfiltered'] > c_n['unfiltered']           # the new calls survive both filters
    assert len(attack) and attack[:, 1].max() > (normal[:, 1].max() if len(normal) else -math.inf)
    assert math.isfinite(det.own_threshold([attack]))
    assert attack.shape[1] == 3 and (attack[:, 2] <= attack[:, 0]).all()      # [end, score, first event time]


def test_uscad_free_decoding_matches_naive_loop():
    """generate() (cached, own outputs fed back) equals re-running the decoder on the generated prefix at each step."""
    torch = pytest.importorskip('torch')
    det = small_uscad()
    det.s.layers = 2
    torch.manual_seed(0)
    net = det.build(12, torch).eval()
    x = torch.randn(3, 32, 12)
    with torch.no_grad():
        fast = net.generate(x)
        z = net.enc(net.inp_enc(x) + net.pos[:, :32]).mean(1, keepdim=True)
        prev = torch.zeros_like(x[:, :1])
        for k in range(32):
            h = net.dec(net.inp_dec(prev) + net.pos[:, :k + 1], z, tgt_mask=net.mask[:k + 1, :k + 1], tgt_is_causal=True)
            prev = torch.cat([prev, net.out(h[:, -1:])], 1)
        assert torch.allclose(fast, prev[:, 1:], atol=1e-5)
        assert not torch.allclose(fast, net(x), atol=1e-3)    # teacher forcing differs


def test_uscad_span_scoring_equals_per_window_features():
    """score() computes features once per span of windows; the window matrices equal the per-window ones of version 2."""
    torch = pytest.importorskip('torch'); pytest.importorskip('drain3'); pytest.importorskip('gensim')
    train = [parse(f'n{i}', lines(300, seed=i)) for i in range(4)]
    det = small_uscad(filtering=False, batch_score=5).fit(lambda: iter(train))
    rec = parse('a', lines(300, seed=51, odd=True))
    got, _ = det.score(rec)
    ends = det.window_ends(len(rec))
    mats = [det.window_matrix(det.compact((rec, max(0, e - det.s.window), e))) for e in ends]
    err = det.errors(mats, torch)
    want = [float(np.sqrt(r[-min(det.s.window, e - max(0, e - det.s.window)):].mean())) for r, e in zip(err, ends)]
    assert np.allclose(got[:, 1], want, atol=1e-6) and len(got) == len(ends)


def test_uscad_train_all_uses_every_block():
    pytest.importorskip('torch'); pytest.importorskip('drain3'); pytest.importorskip('gensim')
    train = [parse(f'n{i}', lines(300, seed=i)) for i in range(4)]
    det = small_uscad(train_all=True, train_windows=5).fit(lambda: iter(train))
    assert det.stats['training_windows'] >= 4 * (300 - 32) // 16      # one window per 16-event block, not 5
    out, _ = det.score(parse('t', lines(200, seed=50)))
    assert len(out) and np.isfinite(out[:, 1]).all()


def test_uscad_cuda_matches_cpu():
    torch = pytest.importorskip('torch'); pytest.importorskip('drain3'); pytest.importorskip('gensim')
    if not torch.cuda.is_available():
        pytest.skip('no GPU')
    train = [parse(f'n{i}', lines(300, seed=i)) for i in range(4)]
    det = small_uscad(filtering=False).fit(lambda: iter(train))
    rec = parse('a', lines(300, seed=51, odd=True))
    cpu, _ = det.score(rec)
    det.s.device = 'cuda'; det.net.to('cuda')
    gpu, _ = det.score(rec)
    assert np.allclose(cpu[:, 1], gpu[:, 1], rtol=1e-3, atol=1e-5)


def test_fedmon_modes():
    pytest.importorskip('torch'); pytest.importorskip('sklearn')
    from baselines.fedmon.detector import FedMon, Settings
    train = [parse(f'n{i}', lines(600, seed=i)) for i in range(9)]
    scores = {}
    for mode in ('federated', 'centralized', 'local'):
        det = FedMon(Settings(mode=mode, rounds=3, threads=1, trees=50)).fit(lambda: iter(train))
        s, c = det.score(parse('a', lines(600, seed=51, odd=True)))
        assert c['windows'] == len(s) > 0
        scores[mode] = s
    assert scores['federated'].shape == scores['centralized'].shape


def test_pool_helpers():
    import compare_detectors as cd
    assert cd.auc([3, 4], [1, 2]) == 1.0 and cd.auc([1], [1]) == .5
    a = {i: i < 5 for i in range(10)}; b = {i: i < 2 for i in range(10)}
    assert cd.mcnemar(a, b)[:2] == (3, 0)
    assert cd.holm([.01, .04, .03]) == [.03, .06, .06]
    # amendment 20: a false alarm of one arm is not a detection in its favour
    ref = {f'a{i}': (True, i < 8) for i in range(10)} | {f'n{i}': (False, i < 1) for i in range(20)}
    arm = {f'a{i}': (True, i < 2) for i in range(10)} | {f'n{i}': (False, 0 < i < 7) for i in range(20)}
    (r,) = cd.paired_tests(dict(t3=dict(gumbel=ref, own=ref), b=dict(own=arm)), 't3')
    assert (r['detections']['only_reference'], r['detections']['only_arm'], r['detections']['recordings']) == (6, 0, 10)
    assert (r['false_alarms']['only_reference'], r['false_alarms']['only_arm'], r['false_alarms']['recordings']) == (1, 6, 20)
    assert r['detections']['p'] == 2 / 2 ** 6 and r['detections']['p_holm'] == 2 * r['detections']['p']
    before, ladder = cd.summary(np.array([[1., 5.], [2., 1.], [3., 2.], [4., 3.], [5., 2.5]]), 1.5)
    assert before == 5 and ladder == [(2.0, 1.0), (3.0, 2.0), (4.0, 3.0)]
    doc = dict(recordings=dict(x=dict(split='test-normal_and_attack', subset='development', exploit=1.5, before=5., ladder=ladder)))
    assert cd.rows_at(doc, 2.5)['x'][:4] == ('test-normal_and_attack', True, 2.5, True)


def test_scenario_mean_f1_counts_every_normal_recording_in_each_scenario():
    import compare_detectors as cd
    rec = lambda w: dict(windows=dict(own=w))
    doc = dict(scenario='CB-DS', recordings={'A_1': rec([10, 9, 2, 0]), 'A_2': rec([10, 10, 0, 1]), 'M_X_1': rec([4, 2, 0, 0]),
                                             'normal_1': rec([0, 0, 50, 1]), 'normal_2': rec([0, 0, 50, 0])})
    sm = cd.scenario_mean_f1([doc], 'own')
    # A: tp 19, fn 1, fp 1 + 1 (normal); M_X: tp 2, fn 2, fp 0 + 1
    assert sm['per_scenario']['A'] == pytest.approx([19 / 21, 19 / 20, 38 / 41])
    assert sm['per_scenario']['M_X'] == pytest.approx([2 / 3, 2 / 4, 4 / 7])
    assert sm['f1'] == pytest.approx((38 / 41 + 4 / 7) / 2) and sm['scenarios'] == 2
    assert cd.scenario_mean_f1([dict(doc, scenario='CVE-2014-0160')], 'own') is None


def test_parse_reads_cbds_process_fields():
    r = parse('r', ['1 0 5 stats 6 execve < _sname=bash _pname=apache2 _exe=/bin/bash _buflen=4096 _pargs=-c%20id%25x res=0 '
                    'exe=/bin/bash', '2 0 5 apache2 6 read < _sname= _pname=apache2 _exe= _buflen= _pargs= fd=3(<f>/x) res=1'])
    assert r.text[0] == 'bash apache2 stats /bin/bash execve /bin/bash -c id%x'
    assert r.text[1] == 'apache2 apache2 read /x' and r.numeric[0, 4] == 4096 and math.isnan(r.numeric[1, 4])


def test_window_counts_proc_spans():
    import compare_detectors as cd
    attack = np.array([10.2, 10.3])
    events = np.array([[10.2, 5., 9.0], [12.0, 5., 10.25], [14.0, 1., 12.5]])      # U-SCAD: [end, score, first event]
    assert cd.window_counts_proc(events, attack, {'own': 2.}, None) == {'own': [2, 2, 1, 0]}
    timed = np.array([[10.0, 5.], [10.5, 1.], [11.0, 5.]])                         # 0.5 s windows [end - 0.5, end)
    assert cd.window_counts_proc(timed, attack, {'own': 2.}, 0.5) == {'own': [1, 0, 2, 2]}
    assert cd.window_counts_proc(timed, None, {'own': 2.}, 0.5) == {'own': [0, 0, 3, 2]}


def test_spot_matches_pot_at_start_and_adapts():
    from baselines.pot import SPOT
    rng = np.random.default_rng(0)
    cal = rng.exponential(1.0, 5000)
    sp = SPOT(cal, q=1e-3, level=0.98)
    assert sp.initial() == pytest.approx(pot_threshold(cal, 1e-3, 0.98))
    flags, zs = sp.stream(np.r_[rng.exponential(1.0, 300), [50.0]])
    assert flags[-1] and zs[0] == pytest.approx(sp.initial())
    flags2, _ = sp.stream(np.array([50.0]))                   # every stream restarts from the calibrated state
    assert flags2[0] and sp.n == 5000


def test_scenario_mean_recording_counts_alarms_anywhere():
    import compare_detectors as cd
    r = lambda before, ladder=(): dict(before=before, ladder=list(ladder))
    doc = dict(scenario='CB-DS', thresholds=dict(own=1.0),
               recordings={'A_1': r(2.0), 'A_2': r(0.5, [(9.0, 1.5)]), 'A_3': r(0.5), 'normal_1': r(1.2), 'normal_2': r(0.1),
                           'normal_3': r(0.2), 'normal_4': r(0.3)})
    rm = cd.scenario_mean_recording([doc], 'own')
    a = rm['per_scenario']['A']                                # tp 2 (alarm before the exploit counts), fn 1, fp 1
    assert (a['tp'], a['attack']) == (2, 3) and a['precision'] == pytest.approx(2 / 3) and a['recall'] == pytest.approx(2 / 3)
    assert a['balanced_precision'] == pytest.approx((2 / 3) / (2 / 3 + 1 / 4)) and rm['false_alarm_recordings'] == 1


def test_pool_reads_saved_scores_for_spot(tmp_path):
    import argparse, json
    import compare_detectors as cd
    rng = np.random.default_rng(1)
    val = [np.column_stack([np.arange(200.), rng.exponential(1., 200), np.arange(200.) - 1]) for _ in range(5)]
    tests = {'A_1': np.column_stack([np.arange(100.), np.r_[rng.exponential(1., 90), [40.] * 10], np.arange(100.) - 1]),
             'normal_1': np.column_stack([np.arange(100.), rng.exponential(1., 100), np.arange(100.) - 1])}
    alarms = {'A_1': dict(split='test-normal_and_attack', subset='development', exploit=89.5),
              'normal_1': dict(split='test-normal', subset='development', exploit=None)}
    path = cd.shard_path(tmp_path, 'all', 'uscad', 'CB-DS')
    cd.save_scores(path, val, tests)
    cd.finish(path, 'CB-DS', 'uscad', 'all', [float(v[:, 1].max()) for v in val], 5.0, tests, alarms,
              dict(settings=dict(q=1e-3, level=0.98)))
    cd.pool(argparse.Namespace(out=str(tmp_path), part='all', choices=None, reference_arm='t3', labels=None))
    s = json.loads((tmp_path / 'all-summary.json').read_text())['arms']['uscad']
    assert s['spot']['detected'] == 1 and s['spot']['window_scenario_mean']['recall'] == pytest.approx(1.0)
    assert s['own']['recording_scenario_mean']['recall'] == pytest.approx(1.0)


def test_pool_spot_point_overrides_the_shard_q_and_level(tmp_path):
    """Amendment 16: SPOT at the point chosen by CB-DS cross-validation, not at the shard's own q and level."""
    import argparse, json
    import compare_detectors as cd
    from baselines.pot import SPOT
    rng = np.random.default_rng(2)
    val = [np.column_stack([np.arange(300.), rng.exponential(1., 300), np.arange(300.) - 1]) for _ in range(4)]
    tests = {'A_1': np.column_stack([np.arange(100.), rng.exponential(1., 100), np.arange(100.) - 1])}
    alarms = {'A_1': dict(split='test-normal_and_attack', subset='development', exploit=49.5)}
    path = cd.shard_path(tmp_path, 'development', 'uscad', 'S')
    cd.save_scores(path, val, tests)
    cd.finish(path, 'S', 'uscad', 'development', [float(v[:, 1].max()) for v in val], 5.0, tests, alarms,
              dict(settings=dict(q=1e-4, level=0.98)))
    allv = np.concatenate([v[:, 1] for v in val])
    for point, q, level in ((None, 1e-4, 0.98), ((0.95, 1e-2), 1e-2, 0.95)):
        cd.pool(argparse.Namespace(out=str(tmp_path), part='development', choices=None, reference_arm='t3', labels=None,
                                   spot_point=point))
        s = json.loads((tmp_path / 'development-summary.json').read_text())['arms']['uscad']['spot']
        assert s['initial_threshold'] == [pytest.approx(SPOT(allv, q, level).initial())]
        assert (s['level'], s['q']) == (level, q)


def test_cv_folds_balanced_per_scenario():
    import compare_detectors as cd
    names = [f'A_{i}' for i in range(10)] + [f'B_{i}' for i in range(4)] + [f'normal_{i}' for i in range(9)]
    f = cd.cv_folds(names)
    assert f == cd.cv_folds(list(reversed(names)))                    # order of the input does not matter
    for g, n in (('A', 10), ('B', 4), ('normal', 9)):
        counts = np.bincount([f[x] for x in names if x.startswith(g + '_')], minlength=4)
        assert counts.sum() == n and counts.max() - counts.min() <= 1


def test_pool_cv_reading_chooses_a_low_q_that_detects(tmp_path):
    """Amendment 12: attack windows score 40, normal windows are exponential; every POT point keeps normal recordings
    clean only above their largest score, and the cross-validated choice must detect every attack recording."""
    import argparse, json
    import compare_detectors as cd
    rng = np.random.default_rng(2)
    val = [np.column_stack([np.arange(400.), rng.exponential(1., 400), np.arange(400.) - 1]) for _ in range(5)]
    tests, alarms = {}, {}
    for s in ('A', 'B'):
        for i in range(8):
            tests[f'{s}_{i}'] = np.column_stack([np.arange(100.), np.r_[rng.exponential(1., 90), [40.] * 10], np.arange(100.) - 1])
            alarms[f'{s}_{i}'] = dict(split='test-normal_and_attack', subset='development', exploit=89.5)
    for i in range(8):
        tests[f'normal_{i}'] = np.column_stack([np.arange(100.), rng.exponential(1., 100), np.arange(100.) - 1])
        alarms[f'normal_{i}'] = dict(split='test-normal', subset='development', exploit=None)
    path = cd.shard_path(tmp_path, 'all', 'uscad', 'CB-DS')
    cd.save_scores(path, val, tests)
    from baselines.pot import pot_threshold
    own = pot_threshold(np.concatenate([v[:, 1] for v in val]), 1e-4, 0.98)
    cd.finish(path, 'CB-DS', 'uscad', 'all', [float(v[:, 1].max()) for v in val], own, tests, alarms,
              dict(settings=dict(q=1e-4, level=0.98)))
    cd.pool(argparse.Namespace(out=str(tmp_path), part='all', choices=None, reference_arm='t3', labels=None, cv=True, threads=2))
    s = json.loads((tmp_path / 'all-summary.json').read_text())['arms']['uscad']
    cv = s['cv']
    assert set(cv['pot/U1_recording']['grid']) == {f'{lv}|{q}' for lv in cd.CV_LEVELS for q in cd.CV_QS}
    assert len(cv['spot/U1_recording']['grid']) == len(cd.SPOT_LEVELS) * len(cd.CV_QS)
    # the default point equals the shard's own threshold reading
    assert cv['pot/U1_recording']['grid']['0.98|0.0001'] == pytest.approx(s['own']['recording_scenario_mean']['f1'])
    assert len(cv['pot/U1_recording']['folds']) == 4 and 'pot/U3_window_process' not in cv
    assert cv['detected_at_choice']['pot/U1_recording']['detected'] == 16
    # a stopped pool resumes from the finished jobs it kept and gives the same reading
    cache = list(path.parent.glob('.cv-cache-*'))
    assert len(cache) == 1
    kept = sorted(cache[0].glob('*.json'))
    assert len(kept) == len(cd.CV_LEVELS) * len(cd.CV_QS) + len(cd.SPOT_LEVELS) * len(cd.CV_QS) * max(1, 4 * 2 // 14)
    for f in kept[::2]:
        f.unlink()
    cd.pool(argparse.Namespace(out=str(tmp_path), part='all', choices=None, reference_arm='t3', labels=None, cv=True, threads=2))
    assert json.loads((tmp_path / 'all-summary.json').read_text())['arms']['uscad']['cv'] == cv


def test_screening_subset_keeps_named_scenarios_and_a_fixed_normal_sample():
    import compare_detectors as cd
    alarms = {f'{s}_{i}': {} for s in ('CVE-A', 'CVE-B', 'M-C') for i in range(5)} | {f'normal_{i}': {} for i in range(20)}
    keep = cd.screening_subset(alarms, ['CVE-A', 'M-C'], 6)
    assert {n for n in keep if not n.startswith('normal')} == {f'{s}_{i}' for s in ('CVE-A', 'M-C') for i in range(5)}
    assert sum(n.startswith('normal') for n in keep) == 6 and keep == cd.screening_subset(dict(reversed(alarms.items())), ['CVE-A', 'M-C'], 6)
    with pytest.raises(SystemExit):
        cd.screening_subset(alarms, ['CVE-X'], 6)


def test_spot_streams_in_parallel_match_the_serial_loop():
    import numpy as np
    from baselines.pot import SPOT
    from scripts.analysis.compare_detectors import _spot_streams
    rng = np.random.default_rng(3)
    spot = SPOT(rng.exponential(1.0, 2000), q=1e-2, level=0.95)
    series = [rng.exponential(1.0, n) * (1 + 3 * (i % 2)) for i, n in enumerate((300, 0, 250, 400, 50))]
    serial = [spot.stream(x)[0] if len(x) else np.zeros(0, bool) for x in series]
    parallel = _spot_streams(spot, series, 3)
    assert len(parallel) == len(serial) and all(np.array_equal(p, q) for p, q in zip(parallel, serial))
    assert any(p.any() for p in parallel)


def test_run_goes_on_from_a_saved_model(tmp_path, monkeypatch):
    pytest.importorskip('torch'); pytest.importorskip('gensim'); pytest.importorskip('drain3')
    import argparse
    import json
    import compare_detectors as cd
    from baselines.uscad.detector import USCAD
    data = {'training': [parse(f't{i}', lines(400, seed=i)) for i in range(12)], 'validation': [parse('v', lines(300, seed=50))],
            'test-normal': [parse('n', lines(300, seed=60))], 'test-normal_and_attack': []}
    alarms = {'n': dict(split='test-normal', subset='development', exploit=None)}
    monkeypatch.setattr(cd, 'read', lambda archive, splits, keep=lambda n, s: True:
                        ((s, r.name, r) for s in splits for r in data[s] if keep(r.name, s)))
    monkeypatch.setattr(cd.scoring, 'load', lambda p: {'scenarios': {'S': {'alarms': alarms}}})
    monkeypatch.setattr(cd.scoring, 'part_filter', lambda s, al, part: lambda n, r: True)
    small = ['window=32', 'stride=16', 'd_model=16', 'heads=2', 'ff=16', 'layers=1', 'epochs=1', 'fasttext_dim=8', 'train_windows=40']
    a = argparse.Namespace(arm='uscad', set=small, variant=None, out=str(tmp_path), part='development', scenario='S', alarms='x',
                           archives='x', threads=1, checkpoints=str(tmp_path / 'm'), choices=None, labels=None)
    cd.run(a)
    path = cd.shard_path(tmp_path, 'development', cd.label('uscad', small), 'S')
    first = json.loads(path.read_text()); path.unlink()
    monkeypatch.setattr(USCAD, 'fit', None)
    cd.run(a)
    again = json.loads(path.read_text())
    for d in (first, again):
        d['seconds'].pop('score')
    assert first == again


def test_uscad_training_windows_on_disk_give_the_same_model(tmp_path, monkeypatch):
    pytest.importorskip('torch'); pytest.importorskip('gensim'); pytest.importorskip('drain3')
    train = [parse(f't{i}', lines(300, seed=i)) for i in range(6)]
    a = small_uscad().fit(lambda: iter(train)).score(parse('x', lines(200, odd=True)))[0]
    monkeypatch.setenv('USCAD_WINDOWS_DIR', str(tmp_path))
    b = small_uscad().fit(lambda: iter(train)).score(parse('x', lines(200, odd=True)))[0]
    assert np.array_equal(a, b) and not list(tmp_path.iterdir())
