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
