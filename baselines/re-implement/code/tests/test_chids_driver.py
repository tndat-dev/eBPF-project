"""Driver of the CHIDS reproduction (amendment 14): folds and metrics; CHIDS itself is not imported."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import chids_cbds as cc  # noqa: E402


def test_quarters_are_a_25_75_split_of_every_normal_trace():
    normal = [f'n{i}' for i in range(1700)]
    q = cc.quarters(normal)
    assert [len(x) for x in q] == [425] * 4 and sorted(sum(q, [])) == sorted(normal)
    assert q == cc.quarters(normal)


def test_scaps_in_numeric_order(tmp_path):
    for n in ('10', '2', '1'):
        (tmp_path / f'{n}.scap').write_bytes(b'x')
    (tmp_path / 'notes.txt').write_text('x')
    assert [p.stem for p in cc.scaps(tmp_path)] == ['1', '2', '10']


def test_rate_precision_ignores_class_sizes():
    m = cc.rates_metrics(tp=98, fn=1, fp=13, tn=1262)          # 1 % false alarms on 1,275 normal traces
    assert m['recall'] == pytest.approx(98 / 99) and m['fpr'] == pytest.approx(13 / 1275)
    assert m['precision_rate'] == pytest.approx(m['recall'] / (m['recall'] + m['fpr']))
    assert m['precision_count'] == pytest.approx(98 / 111) and m['f1_rate'] > m['f1_count']


def test_summarise_uses_theta_1_4_and_counts_traces_without_sequences_as_normal():
    normal_q = [[f'n{q}{i}' for i in range(4)] for q in range(4)]
    attacks = {'CVE-2016-9962': ['a0', 'a1']}
    thr = [0.1 * i for i in range(10)]                          # index 6 -> 0.6
    traces = {p: dict(loss=0.5) for q in normal_q for p in q} | {'a0': dict(loss=0.7), 'a1': dict(loss=None)}
    traces['n10'] = dict(loss=0.65)
    s = cc.summarise([dict(fold=0, thresholds=thr, traces=traces)], normal_q, attacks)['CVE-2016-9962']
    f = s['folds'][0]
    assert (f['tp'], f['fn'], f['fp'], f['tn']) == (1, 1, 1, 11) and f['threshold'] == pytest.approx(0.6)
    assert s['published_f1'] == 0.9968 and s['passed'] is False


def test_one_shot_pool_returns_map_results_and_closes():
    import multiprocessing
    original = multiprocessing.Pool
    try:
        cc.one_shot_pools(2)
        from multiprocessing import Pool
        p = Pool()
        assert p._processes == 2 and p.map(abs, [-1, -2, 3]) == [1, 2, 3]
        assert p._state != 'RUN'                                   # closed after its map
    finally:
        multiprocessing.Pool = original


def test_in_process_pool_maps_in_order():
    import multiprocessing
    original = multiprocessing.Pool
    try:
        cc.one_shot_pools(0)
        from multiprocessing import Pool
        assert Pool().map(abs, [-3, 1, -2], chunksize=5) == [3, 1, 2]
    finally:
        multiprocessing.Pool = original


def test_extend_fold_scores_only_new_traces_with_the_saved_model(tmp_path, monkeypatch):
    calls = []

    def fake_score(k, tests, model_path, ss, sa, mf, processes):
        calls.append((k, [str(p) for p in tests], model_path, ss, sa, mf))
        return {str(p): dict(loss=0.5) for p in tests}

    monkeypatch.setattr(cc, 'score_traces', fake_score)
    normal_q = [['n0'], ['n1'], ['n2'], ['n3']]
    doc = dict(fold=1, train=['n1'], thresholds=[0.1] * 10, seen_syscalls=['read'], seen_args=['/a'], seen_args_count=1,
               max_freq=7, seconds={}, traces={p: dict(loss=0.0) for p in ['n0', 'n2', 'n3', 'a1']})
    out = cc.extend_fold(doc, tmp_path, normal_q, {'A': ['a1'], 'B': ['b1', 'b2']}, 2)
    assert calls == [(1, ['b1', 'b2'], str(tmp_path / 'model.h5'), ['read'], ['/a'], 7)]
    assert out['traces']['a1']['loss'] == 0.0 and out['traces']['b2']['loss'] == 0.5
    assert (tmp_path / 'scores.json').exists()
    calls.clear()
    cc.extend_fold(out, tmp_path, normal_q, {'A': ['a1'], 'B': ['b1', 'b2']}, 2)
    assert calls == []                                             # nothing new, nothing scored
