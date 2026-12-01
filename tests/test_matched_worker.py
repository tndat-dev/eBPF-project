"""The token-only live worker: count snapshot checks, container-window rows and token-score decisions."""
import pytest

from sentinel_pulse.collector.features import TRACKED_SYSCALLS
from sentinel_pulse.pipeline import matched_worker as mw

META = {'7': dict(namespace='production', node_name='n1', pod_uid='u1', container_name='app', workload_revision='r1',
                  workload_name='api-gateway', role='api-gateway'),
        '8': dict(namespace='kube-system', node_name='n1', pod_uid='u2', container_name='x', workload_revision='r2'),
        '9': dict(namespace='production', node_name='n1', pod_uid='u3', container_name='app', workload_revision='unknown')}


def snapshot(cg, counts):
    """A loader count snapshot whose full histogram, tracked counts and hash bins agree."""
    bins = [0] * 64
    for k, v in counts.items():
        bins[((k * 2654435761) & 0xffffffff) >> 26] += v
    return dict(type='cgroup_snapshot_extended', telemetry_contract=mw.SNAPSHOT_CONTRACT, cgroup_id=cg,
                full_counts={str(k): v for k, v in counts.items()}, total=sum(counts.values()),
                counts={str(k): counts.get(k, 0) for k in TRACKED_SYSCALLS}, syscall_bins=bins)


def test_full_delta_checks_the_snapshot_and_resets_on_a_decrease():
    current, delta = mw.full_delta(snapshot(7, {0: 5, 202: 3}), None)
    assert current == {0: 5, 202: 3} and delta is None
    _, delta = mw.full_delta(snapshot(7, {0: 9, 202: 3, 59: 1}), current)
    assert delta == {0: 4, 59: 1}
    assert mw.full_delta(snapshot(7, {0: 1}), current)[1] is None                  # counters went down: loader restart
    bad = snapshot(7, {0: 5}); bad['total'] = 6
    with pytest.raises(ValueError, match='sum'):
        mw.full_delta(bad, None)
    bad = snapshot(7, {0: 5}); bad['telemetry_contract'] = 'old'
    with pytest.raises(ValueError, match='contract'):
        mw.full_delta(bad, None)


def test_container_windows_mark_each_watched_container_once_its_counters_advance():
    previous = {}
    first = mw.container_windows([snapshot(7, {0: 5}), snapshot(8, {0: 5}), snapshot(9, {0: 5})], previous, META, 100.5, None)
    assert first == []                                                    # no earlier snapshot, no window yet
    rows = mw.container_windows([snapshot(7, {0: 9}), snapshot(8, {0: 9}), snapshot(9, {0: 9})], previous, META, 101.0, 100.5)
    assert rows == [dict(status='container-window', cgroup_id='7', window_start=100.5, window_end=101.0, exact_total=4,
                         node_name='n1', pod_uid='u1', container_name='app', workload_revision='r1',
                         workload_key='production/api-gateway:app')]
    # an idle container still marks its window (exact_total 0): replica time includes idle replicas
    assert mw.container_windows([snapshot(7, {0: 9})], previous, META, 101.5, 101.0)[0]['exact_total'] == 0


def test_token_decision_carries_the_scores_and_the_model_binding():
    window = dict(node_name='n1', window_end=10.0, workload_key='w', pod_uid='u', container_name='c', workload_revision='r',
                  cgroup_id='7', run_id='run', capture_segment='s00001', token_score=12.0, token_threshold=15.0, events=40,
                  token_alert_stream=None, token_scored_at=10.2, unrelated='x')
    row = mw.token_decision(window, dict(token_alert=False), dict(model_sha256='m', session_sha256='s'))
    assert row['status'] == 'token-score' and row['branch'] == 'token' and row['candidate_alert_preview'] is False
    assert row['model_sha256'] == 'm' and row['session_sha256'] == 's' and row['window_start'] == 9.5
    assert row['preview_emitted_at'] == 10.2 and 'unrelated' not in row and row['token_alert_stream'] is None
