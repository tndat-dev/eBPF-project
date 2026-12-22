"""Re-implemented DeSFAM (baselines/desfam/, amendment 8 of baseline-comparison-v1) on small synthetic sequences."""
# Kiểm DeSFAM cài lại trên chuỗi syscall tổng hợp nhỏ.
from pathlib import Path
import sys

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from baselines.desfam.detector import DeSFAM, Settings, pattern_coverage, window_bounds  # noqa: E402
from baselines.desfam.groups import GROUPS, group_index  # noqa: E402

BENIGN = ['openat', 'read', 'read', 'close', 'futex', 'epoll_wait', 'write', 'mmap', 'munmap', 'futex']


def benign(n, seed):
    rng = np.random.default_rng(seed)
    out = []
    while len(out) < n:
        k = int(rng.integers(len(BENIGN)))
        out += BENIGN[k:] + BENIGN[:k]
    return out[:n]


def test_window_bounds():
    assert window_bounds(0, 15, 3) == []
    assert window_bounds(10, 15, 3) == [(0, 10)]
    b = window_bounds(40, 15, 3)
    assert b[0] == (0, 15) and b[-1] == (25, 40) and all(e - a == 15 for a, e in b)


def test_groups():
    assert GROUPS[group_index('read')] == 'file' and GROUPS[group_index('setuid')] == 'identity'
    assert GROUPS[group_index('no_such_call')] == 'other'


def test_pattern_coverage_leftmost_subsequence():
    U = np.array([[1, 2, 3, 4, -1], [3, 2, 1, -1, -1]])
    cov = pattern_coverage(U, np.array([4, 3]), [(1, 3), (2, 4)])
    assert np.allclose(cov, [1.0, 0.0])                   # row 0: 1..3 and 2..4 cover all 4; row 1: no pattern in order


def test_syscallad_scores_unusual_window_higher():
    pytest.importorskip('torch'); pytest.importorskip('sklearn'); pytest.importorskip('prefixspan')
    train = [(benign(300, i), None) for i in range(20)]
    det = DeSFAM(Settings(epochs=5, mine_windows=2000, threads=1)).fit_sequences(train)
    assert det.stats['patterns'] > 0 and det.stats['bypass_rows'] > 0
    normal, *_ = det.window_scores(benign(300, 99))
    attack_seq = benign(150, 98) + ['setuid', 'mount', 'ptrace', 'unshare', 'setns', 'bpf', 'init_module'] * 3 + benign(150, 97)
    attack, *_ = det.window_scores(attack_seq)
    assert attack.max() > np.percentile(normal, 99)
    flags = det.ema_flags(attack, det.own_threshold([np.column_stack([normal, normal])]))
    assert flags.any()


def test_risk_and_profile_modes():
    train = [(benign(100, i), None) for i in range(3)]
    risk = DeSFAM(Settings(mode='risk')).fit_sequences(train)
    A, *_ = risk.window_scores(benign(30, 5) + ['execve'] + benign(30, 6))
    assert A.max() >= 8 and A.min() == 0 and risk.own_threshold([]) < 8
    prof = DeSFAM(Settings(mode='profile')).fit_sequences(train)
    A, *_ = prof.window_scores(benign(30, 5) + ['ptrace'] + benign(30, 6))
    assert A.max() == 1 and A.min() == 0


def fake_dongting(tmp_path):
    """A tiny DongTing release: 60 benign logs, attack logs for every non-training benign one and half the others."""
    import csv, io, zipfile
    rng = np.random.default_rng(0)
    rows, logs = [], {'Normal': [], 'Attach': []}
    for i in range(60):
        cls = ['DTDS-train'] * 4 + ['DTDS-validation', 'DTDS-test']
        c = cls[i % 6]
        name = f'case{i}.log'
        rows.append(dict(kcb_bug_name=name, kcb_seq_class=c, kcb_seq_id=f'N{i}', kcb_seq_lables='Normal'))
        logs['Normal'].append((f'sy_{name}', benign(int(rng.integers(40, 200)), i)))
        if c != 'DTDS-train' or i % 2:
            bug = f'bug{i}_POC1'
            rows.append(dict(kcb_bug_name=bug, kcb_seq_class=c, kcb_seq_id=f'A{i}', kcb_seq_lables='Attach'))
            logs['Attach'].append((f'sy_{bug}', benign(60, 1000 + i) + ['setuid', 'mount', 'bpf', 'ptrace'] * 4))
    (tmp_path / 'split').mkdir()
    with open(tmp_path / 'split' / 'kernel_convert_baseline.csv', 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    for label, zname in (('Normal', 'Normal_data.zip'), ('Attach', 'Abnormal_data.zip')):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as inner:
            for base, names in logs[label]:
                inner.writestr(f'dir/{base}', '|'.join(names))
        with zipfile.ZipFile(tmp_path / zname, 'w') as outer:
            outer.writestr('x/part.zip', buf.getvalue())


def test_dongting_runner_end_to_end(tmp_path):
    pytest.importorskip('torch'); pytest.importorskip('sklearn'); pytest.importorskip('prefixspan')
    import json, subprocess
    fake_dongting(tmp_path)
    out = tmp_path / 'out'
    subprocess.run([sys.executable, str(ROOT / 'scripts/analysis/desfam_dongting.py'), '--data', str(tmp_path),
                    '--out', str(out), '--threads', '1', '--set', 'epochs=3', '--set', 'mine_windows=500'], check=True)
    doc = json.loads((out / 'dongting-summary.json').read_text())
    assert doc['sequences']['DTDS-test']['attack'] == 10 and doc['data_stats']['unmatched']['Attach']['n_files'] == 0
    assert doc['alpha'] in (0.0, 0.25, 0.5, 0.7, 0.85, 1.0) and doc['test']['recall'] > 0.5
    assert set(doc['configurations']) == {'validation+fixed', 'validation+ema', 'training+fixed', 'training+ema'}
    assert doc['chosen'] in doc['configurations'] and len(doc['label_tuned_reference']) == 6
    a10 = doc['amendment_10']
    assert set(a10) == {'window', 'p0.254'} and a10['p0.254']['test']['p'] == 0.254
    assert 0 <= a10['window']['test']['f1'] <= 1 and 'p0.5' in a10['p0.254']['configurations']['validation+ema']['test_other_shares']
    a12 = doc['amendment_12']
    assert set(a12) == {'D1_sequence_rule', 'D2_paper_share', 'grid'} and len(a12['grid']) == 4 * 6 * 8
    for k in ('validation+fixed', 'validation+ema'):            # k = 0 is amendment 9's 'any flagged window' rule
        for al in (0.0, 0.7):
            g9 = doc['configurations'][k]['alpha_grid'][str(al)]
            g12 = a12['grid'][f'{k}|{al}|0.0']
            assert g12['DTDS-test']['tp'] == g9['DTDS-test']['tp'] and g12['DTDS-test']['fp'] == g9['DTDS-test']['fp']
    assert a12['D2_paper_share']['test']['p'] == 0.254


def test_dongting_a15_feedback_and_lengths(tmp_path):
    """Amendment 15: feedback rounds append flagged benign windows; both arms get D1 and D2 readings."""
    pytest.importorskip('torch'); pytest.importorskip('sklearn'); pytest.importorskip('prefixspan')
    import json, subprocess
    fake_dongting(tmp_path)
    out = tmp_path / 'out'
    subprocess.run([sys.executable, str(ROOT / 'scripts/analysis/desfam_dongting_a15.py'), '--data', str(tmp_path),
                    '--out', str(out), '--threads', '1', '--rounds', '1', '--lengths', '5,15',
                    '--set', 'epochs=3', '--set', 'mine_windows=500'], check=True)
    doc = json.loads((out / 'dongting-a15-summary.json').read_text())
    assert doc['split']['feedback'] + doc['split']['selection_benign'] == 10 and doc['split']['test_attack'] == 10
    assert set(doc['arms']) == {'a15_full', 'a15_feedback'} and doc['primary'] == 'a15_full'
    for arm in doc['arms'].values():
        assert set(arm) == {'D1_sequence_rule', 'D2_paper_share', 'grid'} and len(arm['grid']) == 4 * 6 * 8
        assert 0 <= arm['D1_sequence_rule']['test']['f1'] <= 1
    for L in ('5', '15'):
        log = doc['feedback_log'][L]
        assert log[0]['round'] == 0 and 'final_round' in log[-1]
        if log[0]['appended_windows']:                  # the retrained model saw the appended windows
            assert log[-1]['stats']['training_windows'] > log[0]['training_windows']
    assert doc['settings']['5']['window'] == 5 and doc['settings']['15']['window'] == 15


def test_split_benign_is_fixed_and_disjoint():
    sys.path.insert(0, str(ROOT / 'scripts/analysis'))
    from desfam_dongting_a15 import split_benign
    ids = [f'N{i}' for i in range(11)]
    f, s = split_benign(ids)
    assert (f, s) == split_benign(list(reversed(ids))) and not set(f) & set(s) and len(f) + len(s) == 11


def test_lidds_a17_fit_and_share_rule():
    """Amendment 17: lengths + feedback with times kept, alpha 0.25 rows sorted by end, R1 share rule after the exploit."""
    pytest.importorskip('torch'); pytest.importorskip('sklearn'); pytest.importorskip('prefixspan')
    sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
    import desfam_lidds_a17 as a17

    def timed(names, t0=0):
        return names, np.arange(len(names), dtype=np.int64) * 1_000_000 + t0
    train = [timed(benign(300, i)) for i in range(12)]
    val = {f'v{i}': timed(benign(200, 50 + i)) for i in range(8)}
    kw = dict(epochs=5, mine_windows=2000, threads=1)
    dets, t0s, logs, fb, sl = a17.fit_scenario(train, val, 1, kw, lengths=(5, 15))
    assert set(dets) == {5, 15} and set(fb).isdisjoint(sl) and sorted(fb + sl) == sorted(val)
    assert all(t0s[L] > 0 for L in t0s) and len(logs[5]) >= 2
    bad = ['setuid', 'mount', 'ptrace', 'unshare', 'setns', 'bpf', 'init_module'] * 6
    names, ts = timed(benign(150, 98) + bad + benign(150, 97))
    exploit = ts[149] / 1e9
    rows, r1 = a17.score_sequence(dets, t0s, names, ts, exploit)
    assert rows.shape[1] == 3 and np.all(np.diff(rows[:, 0]) >= 0) and r1['windows'] > 0
    assert r1['share'] >= a17.K and r1['detected'] and 0 < r1['latency'] < 1
    late, r1_late = a17.score_sequence(dets, t0s, names, ts, ts[-1] / 1e9 + 1)
    assert not r1_late['detected'] and r1_late['latency'] is None
    _, r1n = a17.score_sequence(dets, t0s, *timed(benign(300, 77)), None)
    assert r1n['share'] < r1['share'] and r1n['detected'] is False


def test_lidds_a17_run_writes_a_shard_and_r1(tmp_path, monkeypatch):
    pytest.importorskip('torch'); pytest.importorskip('sklearn'); pytest.importorskip('prefixspan')
    import argparse, json
    from types import SimpleNamespace
    sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
    import compare_detectors as cd
    import desfam_lidds_a17 as a17

    def rec(names, t0=10**18):
        n = len(names)
        return SimpleNamespace(syscall=np.repeat(np.asarray(names, object), 2), direction=np.tile([1, 0], n),
                               ts=t0 + np.repeat(np.arange(n, dtype=np.int64) * 1_000_000, 2))
    bad = ['setuid', 'mount', 'ptrace', 'unshare', 'setns', 'bpf', 'init_module'] * 6
    data = {'training': [(f'tr{i}', rec(benign(300, i))) for i in range(10)],
            'validation': [(f'va{i}', rec(benign(200, 40 + i))) for i in range(6)],
            'test-normal': [('n1', rec(benign(300, 90)))],
            'test-normal_and_attack': [('x1', rec(benign(150, 91) + bad + benign(150, 92)))]}
    alarms = {'n1': dict(split='test-normal', subset='development', exploit=None),
              'x1': dict(split='test-normal_and_attack', subset='development', exploit=10**9 + 0.149)}
    monkeypatch.setattr(cd, 'read', lambda archive, splits, keep=lambda n, s: True:
                        ((s, n, r) for s in splits for n, r in data.get(s, []) if keep(n, s)))
    monkeypatch.setattr(cd.scoring, 'load', lambda p: {'scenarios': {'S': {'alarms': alarms}}})
    monkeypatch.setattr(cd.scoring, 'part_filter', lambda s, al, part: lambda n, r: True)
    monkeypatch.setattr(a17, 'LENGTHS', (5, 15))
    monkeypatch.setattr(a17, 'fit_scenario', lambda tr, va, rounds, kw, lengths=(5, 15), f=a17.fit_scenario:
                        f(tr, va, rounds, dict(kw, epochs=5, mine_windows=2000), lengths))
    a = argparse.Namespace(out=str(tmp_path), part='development', scenario='S', alarms='x', archives=str(tmp_path),
                           threads=1, rounds=1)
    a17.run(a)
    doc = json.loads(cd.shard_path(tmp_path, 'development', a17.ARM, 'S').read_text())
    assert doc['thresholds']['own'] == 1.0 and set(doc['r1']) == {'n1', 'x1'} and doc['r1']['x1']['detected']
    a17.pool(a)
    r1 = json.loads((tmp_path / 'development-a17-r1.json').read_text())
    assert r1['total']['attack_recordings'] == 1 and r1['total']['normal_recordings'] == 1


def test_a19_ema_and_ceiling_match_direct_computation():
    import numpy as np
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
    from reproduction_check_a19 import auc, ceiling, ema
    from baselines.desfam.detector import DeSFAM
    r, det = np.random.default_rng(0), DeSFAM()
    A, t0 = r.gamma(2, .4, (300, 3)), np.array([1.5, 2., .7])
    cuts = ((0, 100), (100, 180), (180, 300))
    want = np.column_stack([np.concatenate([det.ema_flags(A[a:b, c], t0[c]) for a, b in cuts]) for c in range(3)])
    assert (ema(A, np.array([a for a, _ in cuts]), t0) == want).all()
    y = r.random(400) < .4
    s = np.round(y + r.normal(size=400), 1)                      # with ties
    best = max(((s >= c)[y].mean() + 1 - (s >= c)[~y].mean()) / 2 for c in s)
    got = ceiling(s, y)
    assert abs(got['balanced_accuracy'] - best) < 1e-12
    pairs = [(a > b) + .5 * (a == b) for a in s[y] for b in s[~y]]
    assert abs(got['auc'] - np.mean(pairs)) < 1e-12 and abs(auc(s[y], s[~y]) - got['auc']) < 1e-12


def test_a23_pattern_bypass_is_full_coverage():
    """Amendment 23: the pattern bypass scores 0 exactly the windows whose coverage feature is 1."""
    pytest.importorskip('torch'); pytest.importorskip('sklearn'); pytest.importorskip('prefixspan')
    sys.path.insert(0, str(ROOT / 'scripts/analysis'))
    from desfam_dongting_a23 import PatternBypass
    det = PatternBypass(Settings(epochs=2, mine_windows=400, threads=1)).fit_sequences(
        [(benign(300, i), None) for i in range(6)], [(benign(200, 50), None)])
    seq = benign(90, 7) + ['setuid', 'mount', 'bpf', 'ptrace'] * 5
    U, L, G, _, _ = det.windows(det.encode(seq), None)
    v, f, scored = det.scaled_components(U, L, G)
    cov = det.raw_features(U, L, G)[:, -1]
    assert ((cov >= 1 - 1e-6) == ~scored).all() and scored.any() and (~scored).any()
    assert (f[~scored] == 0).all() and (v[~scored] == 0).all() and (f[scored] > 0).all()


def test_a23_stream_order_and_shared_threshold():
    """Amendment 23: windows of every length merge by end then length; the fixed rule uses one pooled T0."""
    sys.path.insert(0, str(ROOT / 'scripts/analysis'))
    from desfam_dongting_a23 import shared_shares, stream_order
    names = list(range(20))
    order = stream_order(names, [5, 10], 3)
    ends = [e for _, e in window_bounds(20, 5, 3)] + [e for _, e in window_bounds(20, 10, 3)]
    lens = [5] * len(window_bounds(20, 5, 3)) + [10] * len(window_bounds(20, 10, 3))
    merged = [(ends[i], lens[i]) for i in order]
    assert merged == sorted(merged)
    rng = np.random.default_rng(0)
    n5, n10 = len(window_bounds(20, 5, 3)), len(window_bounds(20, 10, 3))
    comps = {5: [(rng.random(n5), rng.random(n5))], 10: [(rng.random(n10) * 3, rng.random(n10) * 3)]}
    source = {5: [(rng.random(50), rng.random(50))], 10: [(rng.random(50) * 3, rng.random(50) * 3)]}
    det = DeSFAM(Settings())
    share, mx, t0 = shared_shares(det, comps, [order], source, .5, 'fixed')
    pooled = np.concatenate([.5 * source[L][0][0] + .5 * source[L][0][1] for L in (5, 10)])
    assert t0 == pytest.approx(np.percentile(pooled, 99.5))
    A = np.concatenate([.5 * comps[L][0][0] + .5 * comps[L][0][1] for L in (5, 10)])
    assert share[0] == pytest.approx((A > t0).mean()) and mx[0] == pytest.approx(A.max() / t0)
    s_ema, _, _ = shared_shares(det, comps, [order], source, .5, 'ema')
    assert s_ema[0] == pytest.approx(det.ema_flags(A[order], t0).mean())


def test_dongting_a23_arms(tmp_path):
    """Amendment 23 end to end on the fake release: three arms with D1 / D2, decisions and bypass shares."""
    pytest.importorskip('torch'); pytest.importorskip('sklearn'); pytest.importorskip('prefixspan')
    import json, subprocess
    fake_dongting(tmp_path)
    out = tmp_path / 'out'
    subprocess.run([sys.executable, str(ROOT / 'scripts/analysis/desfam_dongting_a23.py'), '--data', str(tmp_path),
                    '--out', str(out), '--threads', '1', '--rounds', '1', '--lengths', '5,15',
                    '--set', 'epochs=3', '--set', 'mine_windows=500'], check=True)
    doc = json.loads((out / 'dongting-a23-summary.json').read_text())
    assert set(doc['arms']) == {'a15_full', 'a23_shared', 'a23_pattern'}
    for arm in doc['arms'].values():
        assert set(arm) == {'D1_sequence_rule', 'D2_paper_share', 'grid'} and len(arm['grid']) == 4 * 6 * 8
        p = arm['D1_sequence_rule']['test_at_paper_share']
        assert p['p'] == 0.265 and 0 <= p['balanced_accuracy'] <= 1 and p['benign'] == 10
    assert set(doc['decision']) == {'a23_shared', 'a23_pattern'} and 'matches_amendment_15' in doc['a15_check']
    assert set(doc['bypassed']['a23_pattern']['DTDS-test']) == {'5_benign', '5_attack', '15_benign', '15_attack'}
