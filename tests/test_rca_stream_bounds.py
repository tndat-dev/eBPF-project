import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import types

from sentinel_pulse.rca import event_reader, service


class FakeChild:
    stdout = None


def test_event_stream_is_bounded_inside_the_sensor_container(monkeypatch):
    seen = []
    monkeypatch.setattr(service.subprocess, 'Popen', lambda args, **_: seen.append(args) or FakeChild())
    svc = service.Service.__new__(service.Service)
    svc.cfg = dict(kubeconfig='/dev/null', runtime_events=True, connect_policy='p', stream_rotate_seconds=600)
    svc.streams = {}
    svc.issue = lambda *a, **k: None
    svc.start_stream('n1', 'tetragon-x', 'policy')
    svc.start_stream('n1', 'tetragon-x', 'lifecycle')
    for args in (a for a in seen if a[0] == 'kubectl'):
        tail = args[args.index('--')+1:]
        assert tail[:5] == ['timeout', '-k', '5', '600', 'tetra']


def test_campaign_provenance_capture_has_an_in_container_timeout():
    text = (Path(__file__).resolve().parents[1]/'sentinel_pulse/attack/campaign.py').read_text()
    assert "'--','timeout','24','tetra','getevents'" in text


def _service(**cfg):
    svc = service.Service.__new__(service.Service)
    svc.cfg = dict(model_sha256='m', session_sha256='p', case_cooldown_seconds=300, **cfg)
    svc.db = service.database(':memory:')
    svc.counts = {}
    svc.started_at = -1e9   # exec log long since warm
    return svc


def _row(window_end):
    return dict(model_sha256='m', session_sha256='p', status='token-score', branch='token',
                policy_evaluated=True, node_name='n1', pod_uid='u1', container_name='app',
                workload_key='production/app:app', window_end=window_end, candidate_alert_preview=True)


def _exec_event(svc, at, binary='/tmp/x', received=None):
    svc.db.execute('insert into events(hash,at,node,pod,container,document,category) values(?,?,?,?,?,?,?)',
                   (f'h{at}', at, 'n1', 'u1', 'app', '{"operation":"exec","source":{"binary":"%s"}}' % binary, 'process'))
    svc.db.execute('insert into exec_log values(?,?,?,?,?,?)', ('n1', 'u1', 'app', binary, at, at if received is None else received))


def test_new_exec_inside_cooldown_opens_a_bounded_follow_up_case():
    svc = _service(follow_up_on_new_exec=True, follow_up_max_per_cooldown=1)
    svc.observe_trigger(_row(100.0), now=101.0)
    svc.observe_trigger(_row(105.0), now=106.0)          # no new exec -> grouped
    _exec_event(svc, 110.0)
    svc.observe_trigger(_row(112.0), now=113.0)          # new exec, 12 s later -> follow-up
    _exec_event(svc, 130.0)
    svc.observe_trigger(_row(131.0), now=132.0)          # cap of 1 follow-up reached -> grouped
    cases = svc.db.execute('select trigger from cases order by created').fetchall()
    assert len(cases) == 2 and 'follow_up_of' in cases[1][0]
    assert svc.counts['follow_up_cases_on_new_exec'] == 1
    assert svc.counts['positive_decisions_grouped_by_cooldown'] == 2


def test_an_alarm_of_another_program_opens_a_follow_up_without_a_new_exec():
    svc = _service(follow_up_on_new_exec=True, follow_up_max_per_cooldown=5)
    row = lambda end, program: dict(_row(end), token_alert_program=program)
    svc.observe_trigger(row(100.0, 'sentinel-benign'), now=101.0)
    svc.observe_trigger(row(112.0, 'sentinel-benign'), now=113.0)      # same program, no exec: grouped
    svc.observe_trigger(row(114.0, None), now=115.0)                   # native alarm: judged by exec as before
    svc.observe_trigger(row(116.0, 'sentinel-runtim'), now=117.0)
    cases = [json.loads(t) for (t,) in svc.db.execute('select trigger from cases order by created')]
    assert [c.get('token_alert_program') for c in cases] == ['sentinel-benign', 'sentinel-runtim']
    assert 'follow_up_of' in cases[1] and svc.counts['follow_up_allowed_by_program'] == 1


def test_follow_up_is_off_unless_registered():
    svc = _service()
    svc.observe_trigger(_row(100.0), now=101.0)
    _exec_event(svc, 110.0)
    svc.observe_trigger(_row(112.0), now=113.0)
    assert svc.db.execute('select count(*) from cases').fetchone()[0] == 1


def test_periodic_probe_binaries_do_not_open_follow_ups():
    svc = _service(follow_up_on_new_exec=True, before_seconds=30)
    _exec_event(svc, 40.0, '/bin/sh')                     # probe seen before the first case window
    _exec_event(svc, 95.0, '/tmp/benign')                 # launched inside the first case window
    svc.observe_trigger(_row(100.0), now=101.0)
    _exec_event(svc, 110.0, '/bin/sh')                    # probe again -> not new
    svc.observe_trigger(_row(112.0), now=113.0)
    _exec_event(svc, 120.0, '/tmp/benign')                # same path as the benign launch -> still new
    svc.observe_trigger(_row(124.0), now=125.0)
    assert svc.db.execute('select count(*) from cases').fetchone()[0] == 2
    assert svc.counts['follow_up_refused_binary_not_new'] == 1


def test_probe_older_than_the_ring_still_counts_as_seen():
    svc = _service(follow_up_on_new_exec=True, before_seconds=30)
    _exec_event(svc, 0.0, '/usr/local/bin/python')       # health probe, long before; only in exec_log
    svc.db.execute('delete from events')                  # ring expired, exec log kept
    svc.observe_trigger(_row(250.0), now=251.0)
    _exec_event(svc, 400.0, '/usr/local/bin/python')     # probe again 150 s after the first case
    svc.observe_trigger(_row(402.0), now=403.0)
    assert svc.db.execute('select count(*) from cases').fetchone()[0] == 1
    assert svc.counts['follow_up_refused_binary_not_new'] == 1


def test_no_follow_up_while_exec_log_is_warming_up():
    svc = _service(follow_up_on_new_exec=True)
    svc.started_at = 0.0
    svc.observe_trigger(_row(100.0), now=101.0)
    _exec_event(svc, 110.0)
    svc.observe_trigger(_row(112.0), now=113.0)
    assert svc.db.execute('select count(*) from cases').fetchone()[0] == 1


def test_decision_follower_streams_only_new_lines_across_segments(tmp_path):
    import subprocess, sys, time
    seg1 = tmp_path/'segments'/'s00001'; seg1.mkdir(parents=True)
    (seg1/'decisions.jsonl').write_text('{"old": 1}\n')
    child = subprocess.Popen([sys.executable, '-u', '-c', service.DECISION_FOLLOWER, str(tmp_path)],
                             stdout=subprocess.PIPE)
    try:
        time.sleep(0.8)
        with (seg1/'decisions.jsonl').open('a') as f:
            f.write('{"n": 1}\n{"n": 2}\n')
        time.sleep(0.5)
        seg2 = tmp_path/'segments'/'s00002'; seg2.mkdir()
        with (seg1/'decisions.jsonl').open('a') as f:
            f.write('{"n": 3}\n')          # last line of the old segment written before switching
        (seg2/'decisions.jsonl').write_text('{"n": 4}\n')
        time.sleep(1.0)
    finally:
        child.terminate()
    out = child.stdout.read().decode().split()
    assert out == ['{"n":', '1}', '{"n":', '2}', '{"n":', '3}', '{"n":', '4}']


def test_streamed_decision_lines_feed_the_trigger_path():
    svc = _service()
    svc.ingest_decision_line(json.dumps(_row(100.0)).encode(), 'n1', 101.0)
    assert svc.db.execute('select count(*) from cases').fetchone()[0] == 1
    assert svc.counts['decision_rows_read'] == 1
    import pytest
    with pytest.raises(ValueError):
        svc.ingest_decision_line(json.dumps(_row(102.0)).encode(), 'other-node', 103.0)


def test_follow_up_audit_records_each_decision_with_the_latest_exec(tmp_path):
    svc = _service(follow_up_on_new_exec=True, follow_up_audit=True)
    svc.root = tmp_path
    svc.observe_trigger(_row(100.0), now=101.0)
    svc.observe_trigger(_row(105.0), now=106.0)                  # too soon
    svc.observe_trigger(_row(112.0), now=113.0)                  # the attack exec has not arrived yet
    _exec_event(svc, 111.0, '/tmp/attack', received=114.0)       # event time before the trigger, arrival after
    svc.observe_trigger(_row(124.0), now=125.0)                  # now it is in the log -> follow-up
    lines = [json.loads(l) for l in (tmp_path / 'follow_up_audit.jsonl').read_text().splitlines()]
    assert [l['verdict'] for l in lines] == ['too_soon', 'no_exec', 'allowed']
    assert lines[1]['latest_exec'] is None and lines[2]['latest_exec'] == dict(binary='/tmp/attack', at=111.0, received=114.0)
    assert lines[1]['window_end'] == 112.0 and lines[1]['previous_window_end'] == 100.0


def test_an_older_exec_log_gets_the_arrival_column(tmp_path):
    import sqlite3
    path = tmp_path / 'context.sqlite3'
    db = sqlite3.connect(path)
    db.execute('create table exec_log(node text, pod text, container text, binary text, at real)'); db.commit(); db.close()
    db = service.database(str(path))
    assert [c[1] for c in db.execute('pragma table_info(exec_log)')][-1] == 'received'


def test_an_exec_after_the_alert_window_is_counted_at_the_decision_or_at_the_recheck():
    """The token model alerts on the launch burst, before the launched binary's exec (pulse-live-v5-1110)."""
    old = _service(follow_up_on_new_exec=True)
    old.observe_trigger(_row(100.0), now=100.5)
    _exec_event(old, 120.3)                                # the binary execs 0.1 s after the alert window ends
    old.observe_trigger(_row(120.2), now=120.6)
    assert old.counts['follow_up_refused_no_exec'] == 1 and len(old.db.execute('select 1 from cases').fetchall()) == 1

    svc = _service(follow_up_on_new_exec=True, follow_up_recheck_seconds=2)
    svc.observe_trigger(_row(100.0), now=100.5)
    _exec_event(svc, 120.3)
    svc.observe_trigger(_row(120.2), now=120.6)            # known at the decision: allowed at once
    assert len(svc.db.execute('select 1 from cases').fetchall()) == 2 and not getattr(svc, 'rechecks', [])

    late = _service(follow_up_on_new_exec=True, follow_up_recheck_seconds=2)
    late.observe_trigger(_row(100.0), now=100.5)
    late.observe_trigger(_row(120.2), now=120.6)           # the exec event has not arrived: refused, queued
    assert late.counts['follow_up_refused_no_exec'] == 1 and len(late.rechecks) == 1
    late.recheck_follow_ups(121.0)                         # not due yet
    assert len(late.rechecks) == 1
    _exec_event(late, 120.3, received=121.5)
    late.recheck_follow_ups(122.7)
    cases = late.db.execute('select trigger from cases order by created').fetchall()
    assert len(cases) == 2 and 'follow_up_of' in cases[1][0] and late.rechecks == []
    assert late.counts['follow_up_cases_after_recheck'] == 1 and late.counts['positive_decisions_grouped_by_cooldown'] == 0
    assert late.counts['positive_decisions_observed'] == 2


def test_a_recheck_is_tried_once_and_probes_stay_grouped():
    svc = _service(follow_up_on_new_exec=True, follow_up_recheck_seconds=2, before_seconds=30)
    _exec_event(svc, 40.0, '/usr/bin/pg_isready')          # a periodic probe, also before the previous case
    svc.observe_trigger(_row(100.0), now=100.5)
    _exec_event(svc, 119.0, '/usr/bin/pg_isready')
    svc.observe_trigger(_row(120.2), now=120.6)
    assert svc.counts['follow_up_refused_binary_not_new'] == 1 and len(svc.rechecks) == 1
    svc.recheck_follow_ups(123.0)
    assert svc.rechecks == [] and svc.counts['follow_up_refused_binary_not_new'] == 2
    assert len(svc.db.execute('select 1 from cases').fetchall()) == 1 and svc.counts['positive_decisions_grouped_by_cooldown'] == 1


def test_ring_count_cap_drops_network_events_first_and_keeps_process_events(tmp_path):
    from sentinel_pulse.rca.service import database, prune_ring
    db = database(str(tmp_path / 'ring.sqlite3'))
    rows = [(f'h{i}', float(i), 'n', 'p', 'c', '{}', 'process' if i % 4 == 0 else 'network') for i in range(20)]
    db.executemany('insert into events(hash,at,node,pod,container,document,category) values(?,?,?,?,?,?,?)', rows)
    assert prune_ring(db, 10) == {'network': 10}
    left = db.execute('select category, count(*) from events group by category').fetchall()
    assert dict(left) == {'process': 5, 'network': 5}
    assert prune_ring(db, 7) == {'network': 5, 'process': 2}          # no network left: oldest of the rest
    assert db.execute('select min(at) from events').fetchone()[0] == 8.0


def test_the_ring_lives_in_memory_and_cases_and_exec_log_on_disk(tmp_path):
    """Burst check 03/12: scans, deletes and the fsync of a durable ring blocked the reading loop 2.6 s every cycle."""
    svc = _service(); path = str(tmp_path/'context.sqlite3'); svc.db = service.database(path)
    _exec_event(svc, 99.0)
    svc.observe_trigger(_row(100.0), now=101.0)
    svc.db.commit(); svc.db.close()
    db = service.database(path)
    count = lambda table: db.execute(f'select count(*) from {table}').fetchone()[0]
    assert (count('events'), count('exec_log'), count('cases')) == (0, 1, 1)
    assert db.execute("select count(*) from main.sqlite_master where name='events'").fetchone()[0] == 0


def _row_line(i, pad=''):
    return event_reader.encode(dict(hash=f'h{i}', at=1.0, pod='u1', container='app', category='process', operation='exit',
                                    binary=None, workload='w'), json.dumps(dict(i=i, pad=pad)))


def _pipe_stream(svc, lines):
    """A stream whose pipe (1 MB, as start_stream asks for) already holds the given lines."""
    r, w = os.pipe()
    fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, service.STREAM_PIPE_BYTES)
    data = b''.join(lines)
    assert os.write(w, data) == len(data)
    svc.streams = {'n1': dict(reader=types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0)), buffer=b'',
                              started_at=0, last_event_at=None, normalized_events=0, node_name='n1', channel='policy')}
    return w


def test_one_drain_empties_a_full_pipe():
    """pulse-live-rca-ring-1202: one 64 KB read per 50 ms iteration left the subscriber minutes behind at peak."""
    svc = _service()
    last = _row_line(300)
    w = _pipe_stream(svc, [_row_line(i, 'x'*3000) for i in range(300)] + [last[:40]])
    svc.drain_streams()
    assert svc.db.execute('select count(*) from events').fetchone()[0] == 300
    os.write(w, last[40:])                                 # the rest of a split line
    svc.drain_streams()
    assert svc.counts['runtime_events'] == svc.db.execute('select count(*) from events').fetchone()[0] == 301
    assert svc.streams['n1']['lag_seconds'] > 0            # arrival minus event time


def test_a_stream_is_kubectl_and_its_own_parser_with_large_pipes(monkeypatch):
    seen = []
    monkeypatch.setattr(service.subprocess, 'Popen', lambda args, **kw: seen.append((args, kw)) or FakeChild())
    svc = service.Service.__new__(service.Service)
    svc.cfg = dict(kubeconfig='/dev/null', runtime_events=True, connect_policy='p'); svc.streams = {}
    svc.issue = lambda *a, **k: None
    svc.start_stream('n1', 'tetragon-x', 'policy')
    (kubectl, kw), (reader, reader_kw) = seen
    assert kw['pipesize'] == reader_kw['pipesize'] == service.STREAM_PIPE_BYTES == 1024**2
    assert kubectl[kubectl.index('--namespace')+1] == 'production'
    assert reader[1:4] == ['-u', '-m', 'sentinel_pulse.rca.event_reader'] and reader[4] == 'n1'


def _event_types(args):
    return [args[i+1] for i, a in enumerate(args) if a == '--event-types']


def test_event_types_are_one_flag_each_because_tetra_rejects_a_comma_list(monkeypatch):
    # tetra v1.8.0: --event-types PROCESS_EXEC,PROCESS_EXIT is an invalid argument, the stream exits at once (07/12)
    seen = []
    monkeypatch.setattr(service.subprocess, 'Popen', lambda args, **kw: seen.append(args) or FakeChild())
    svc = service.Service.__new__(service.Service)
    svc.cfg = dict(kubeconfig='/dev/null', runtime_events=True, connect_policy='p', runtime_policies=['a', 'b'])
    svc.streams = {}; svc.issue = lambda *a, **k: None
    svc.start_stream('n1', 'tetragon-x', 'policy'); svc.start_stream('n1', 'tetragon-x', 'lifecycle')
    policy, lifecycle = seen[0], seen[2]
    assert _event_types(policy) == ['PROCESS_KPROBE', 'PROCESS_TRACEPOINT']
    assert policy[policy.index('--policy-names')+1] == 'a,b'
    assert _event_types(lifecycle) == ['PROCESS_EXEC', 'PROCESS_EXIT']
    assert not any(',' in t for t in _event_types(policy) + _event_types(lifecycle))


def test_the_parser_process_gives_the_service_the_rows_of_ingest_event():
    from test_rca_runtime_events import process, record
    from sentinel_pulse.rca.runtime_events import POLICY
    other = record('sys_setuid'); other['process_kprobe']['process'] = dict(process(), pod=dict(process()['pod'], namespace='x'))
    nameless = record('sys_setgid'); nameless['process_kprobe']['process'] = dict(process(), pod=dict(namespace='production'))
    raw = [record('sys_openat', at=99.), record('sys_connect', ret=-115, at=99.5), other, nameless,
           dict(node_name='worker1', time=98., process_exec=dict(process=process())),
           dict(record('sys_mount'), node_name='elsewhere'), dict(node_name='worker1', time=97., rate_limit_info={})]
    direct, parsed = _service(runtime_events=True, connect_policy=POLICY), _service(runtime_events=True, connect_policy=POLICY)
    issues = []
    for svc in (direct, parsed):
        svc.issue = lambda reason, **k: issues.append(reason)
    for r in raw:
        try: direct.ingest_event(r, 'worker1')
        except ValueError: direct.count('invalid_or_unjoinable_events')
    direct.count('invalid_or_unjoinable_events')           # the broken line below
    child = subprocess.run([sys.executable, '-u', '-m', 'sentinel_pulse.rca.event_reader', 'worker1',
                            json.dumps(service.reader_config(parsed.cfg))],
                           input=b''.join(json.dumps(r).encode()+b'\n' for r in raw)+b'{broken\n', stdout=subprocess.PIPE,
                           check=True, cwd=Path(__file__).resolve().parents[1])
    for line in child.stdout.splitlines():
        parsed.store_line(line, 'worker1')
    tables = lambda svc: [svc.db.execute(q).fetchall() for q in (
        'select * from events order by hash', 'select * from binaries', 'select node,pod,container,binary,at from exec_log')]
    assert tables(parsed) == tables(direct) and len(tables(direct)[0]) == 3
    assert parsed.counts == direct.counts and direct.counts['runtime_missing_identity'] == 1
    assert issues == ['tetragon_rate_limit_or_throttle']*2


def test_a_destination_gets_its_kubernetes_name_when_the_case_is_built():
    svc = _service(); svc.index = {'10.0.0.1': dict(kind='Pod', name='db')}
    event = dict(destination=dict(address='10.0.0.1', port=5432, kubernetes=None))
    assert svc.resolve(event)['destination']['kubernetes']['name'] == 'db'
    assert svc.resolve(dict(destination=dict(address='10.9.9.9', kubernetes=None)))['destination']['kubernetes'] is None
    assert svc.resolve(dict(operation='exec')) == dict(operation='exec')
