import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location('rca_case_graph', Path(__file__).parents[1]/'scripts/analysis/rca_case_graph.py')
graph = importlib.util.module_from_spec(spec); spec.loader.exec_module(graph)


def test_case_is_drawn_with_suspects_lineage_and_collapsed_evidence():
    case = dict(trigger_kind='candidate_alert_preview', triage=dict(probe_only=False, probe_execs=0, execs=1),
                suspects=[dict(process='p2', rank=1, reasons=['novel_binary'])],
                nodes=[dict(id='s', kind='signal', trigger=dict(window_end=10.0, joint_p=1e-5)),
                       dict(id='c', kind='container', workload_key='production/api:app', node_name='w1'),
                       dict(id='p1', kind='process_parent', binary='/usr/bin/runc', pid=1),
                       dict(id='p2', kind='process', binary='/tmp/x', pid=2),
                       dict(id='e1', kind='runtime_event', operation='ptrace'),
                       dict(id='e2', kind='runtime_event', operation='ptrace'),
                       dict(id='k', kind='connect_attempt'),
                       dict(id='d', kind='destination', address='10.1.16.238', kubernetes=dict(kind='Node', name='w4'))],
                edges=[dict(relation='signal_on_container', source='s', target='c'),
                       dict(relation='parent_of', source='p1', target='p2'),
                       dict(relation='performed_ptrace', source='p2', target='e1'),
                       dict(relation='performed_ptrace', source='p2', target='e2'),
                       dict(relation='called_connect', source='p2', target='k'),
                       dict(relation='attempted_destination', source='k', target='d')])
    dot = graph.to_dot(case, 'vi')
    assert 'nghi phạm hạng 1: binary mới trong workload' in dot and '"p1" -> "p2" [label="cha của"]' in dot
    assert 'ptrace ×2' in dot and 'connect ×1 → Node w4 (IP dùng chung, peer thật không rõ)' in dot
    assert '0/1 exec là probe của pod spec' in dot
    en = graph.to_dot(case)
    assert 'suspect #1: new binary in this workload' in en and '[label="parent of"]' in en
    assert 'connect ×1 → Node w4 (shared IP, real peer unknown)' in en and 'joint p 1e-05' in en
    assert '1970-01-01 07:00:10 (+07)' in en and 'cha của' not in en


def test_unresolved_processes_are_not_drawn_and_start_is_relative_to_the_alert():
    case = dict(trigger_kind='candidate_alert_preview', suspects=[dict(process='p', rank=1, reasons=['spawned_children'])],
                nodes=[dict(id='s', kind='signal', trigger=dict(window_end=1796137120.5, joint_p=None)),
                       dict(id='u', kind='process', binary=None, pid=None),
                       dict(id='p', kind='process', binary='/bin/sh', pid=7, start_time='2026-12-01T14:58:37.500000123Z')],
                edges=[dict(relation='parent_of', source='u', target='p')])
    dot = graph.to_dot(case)
    assert 'None' not in dot and '"u"' not in dot and 'joint p' not in dot
    assert 'started 3.0 s before the alert' in dot
    assert graph.iso_seconds('2026-12-01T14:58:37.5Z') == 1796137117.5
