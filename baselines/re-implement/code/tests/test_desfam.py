"""DeSFAM and run_desfam.py on small synthetic sequences."""
# Kiểm DeSFAM và phần chạy DongTing trên chuỗi tổng hợp nhỏ.
from argparse import Namespace
import csv
from functools import partial
import io
import json
from pathlib import Path
import sys
import zipfile

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_desfam  # noqa: E402
from baselines.desfam import detector as d  # noqa: E402
from baselines.desfam.groups import GROUPS, group_index  # noqa: E402
from data import recordings  # noqa: E402

BENIGN = ['openat', 'read', 'read', 'close', 'futex', 'epoll_wait', 'write', 'mmap', 'munmap', 'futex']
ATTACK = ['setuid', 'mount', 'ptrace', 'unshare', 'setns', 'bpf', 'init_module']


def benign(n, seed):
    rng = np.random.default_rng(seed)
    out = []
    while len(out) < n:
        k = int(rng.integers(len(BENIGN)))
        out += BENIGN[k:] + BENIGN[:k]
    return out[:n]


def test_window_bounds():
    assert d.window_bounds(0, 15, 3) == [] and d.window_bounds(10, 15, 3) == [(0, 10)]
    b = d.window_bounds(40, 15, 3)
    assert b[0] == (0, 15) and b[-1] == (25, 40) and all(e - a == 15 for a, e in b)


def test_groups():
    assert GROUPS[group_index('read')] == 'file' and GROUPS[group_index('setuid')] == 'identity'
    assert GROUPS[group_index('no_such_call')] == 'other'


def test_pattern_coverage_leftmost_subsequence():
    U = np.array([[1, 2, 3, 4, -1], [3, 2, 1, -1, -1]])
    assert np.allclose(d.pattern_coverage(U, np.array([4, 3]), [(1, 3), (2, 4)]), [1.0, 0.0])


def test_judge_updates_after_every_scored_window():
    A = np.array([.02, .4, np.nan, .9, .55, .45])
    # T: .01 -> .5 after the first window; .5; NaN skipped; .5 -> .54; .55 > .54 -> .541; .45 not above
    assert d.judge(A, .01).tolist() == [True, False, False, True, True, False]
    assert d.judge(A, .01, floor_start=True).tolist() == [False, False, False, True, True, False]


def test_unusual_windows_score_higher():
    train = [(benign(300, i), None) for i in range(20)]
    dets = {n: d.fit_with_feedback(n, train, [(benign(300, 60 + i), None) for i in range(4)],
                                   [(benign(300, 70 + i), None) for i in range(4)], rounds=1, epochs=5, mine_windows=2000, threads=1)[0]
            for n in (5, 15)}
    normal, attack = (x[0] for x in d.streams(dets, [(benign(300, 99), None), (benign(150, 98) + ATTACK * 3 + benign(150, 97), None)]))
    assert np.nanmax(attack) > .5 and (np.isnan(normal).all() or np.nanmax(attack) > np.nanmax(normal))


def test_dongting_end_to_end(tmp_path, monkeypatch):
    rng = np.random.default_rng(0)
    rows, logs = [], {'Normal': [], 'Attach': []}
    for i in range(60):
        c = (['DTDS-train'] * 4 + ['DTDS-validation', 'DTDS-test'])[i % 6]
        rows.append(dict(kcb_bug_name=f'case{i}.log', kcb_seq_class=c, kcb_seq_id=f'N{i}', kcb_seq_lables='Normal'))
        logs['Normal'].append((f'sy_case{i}.log', benign(int(rng.integers(40, 200)), i)))
        if c != 'DTDS-train':
            rows.append(dict(kcb_bug_name=f'bug{i}_POC1', kcb_seq_class=c, kcb_seq_id=f'A{i}', kcb_seq_lables='Attach'))
            logs['Attach'].append((f'sy_bug{i}_POC1', benign(60, 1000 + i) + ATTACK * 4))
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
    monkeypatch.setattr(d, 'Settings', partial(d.Settings, epochs=5, mine_windows=500))
    run_desfam.dongting(Namespace(data=tmp_path, out=tmp_path / 'out', threads=1, parallel=3))
    r = json.loads((tmp_path / 'out' / 'dongting.json').read_text())
    assert (r['start_t0']['attack'], r['start_t0']['benign']) == (10, 10) and r['start_t0']['detected'] >= 8
    assert r['start_floor']['detected'] <= r['start_t0']['detected']


def test_dongting_sheet_and_csv_give_the_same_rows(tmp_path):
    import openpyxl
    from data.dongting import table
    head, body = ['kcb_bug_name', 'kcb_seq_class', 'kcb_seq_id', 'kcb_seq_lables'], [['a.log', 'DTDS-train', 'N1', 'Normal'], ['b', 'DTDS-test', 'A1', 'Attach']]
    book = openpyxl.Workbook(); book.active.title = 'kernel_convert_baseline'
    for r in [head, *body]:
        book.active.append(r)
    book.save(tmp_path / 'Baseline.xlsx')
    sheet = list(table(tmp_path))
    (tmp_path / 'split').mkdir()
    with open(tmp_path / 'split' / 'kernel_convert_baseline.csv', 'w', newline='') as f:
        csv.writer(f).writerows([head, *body])
    assert sheet == list(table(tmp_path)) and len(sheet) == 2


def test_lidds_end_to_end(tmp_path, monkeypatch, capsys):
    tests, archive = {}, tmp_path / 'S.zip'
    with zipfile.ZipFile(archive, 'w') as z:
        def add(split, name, calls):
            b = io.BytesIO()
            with zipfile.ZipFile(b, 'w') as inner:
                inner.writestr(f'{name}.sc', '\n'.join(f'{10**18 + i * 10**6} 0 1 app 1 {c} > ' for i, c in enumerate(calls)))
            z.writestr(f'S/{split}/{name}.zip', b.getvalue())
        for i in range(12):
            add('training', f't{i}', benign(200, i))
        for i in range(6):
            add('validation', f'v{i}', benign(200, 50 + i))
        for i in range(4):
            add('test/normal', f'n{i}', benign(200, 70 + i)); tests[f'n{i}'] = None
            add('test/normal_and_attack', f'a{i}', benign(100, 80 + i) + ATTACK * 6); tests[f'a{i}'] = 10**9 + .1
        add('test/normal_and_attack', 'late', benign(100, 90) + ATTACK * 6); tests['late'] = 10**9 + 9.   # nothing ends after the exploit
    monkeypatch.setattr(recordings, 'test_recordings', lambda s: tests)
    monkeypatch.setattr(d, 'Settings', partial(d.Settings, epochs=3, mine_windows=300))
    a = Namespace(archive=archive, scenario='S', out=tmp_path / 'out', threads=1, parallel=3)
    run_desfam.lidds(a); capsys.readouterr()
    run_desfam.pool(a)
    r = json.loads(capsys.readouterr().out)['total']
    assert (r['start_t0']['attack_recordings'], r['start_t0']['normal_recordings']) == (5, 4) and r['start_t0']['detected'] == 4
    assert json.loads((tmp_path / 'out' / 'S.json').read_text())['recordings']['late']['start_t0'] is False


def test_ratios():
    r = run_desfam.ratios(1529, 1633, 140, 678)
    assert round(r['f1'], 3) == .926 and round(r['balanced_accuracy'], 3) == .865 and round(r['at_paper_share']['f1'], 3) == .746
