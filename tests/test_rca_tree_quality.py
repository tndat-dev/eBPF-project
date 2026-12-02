"""rca-tree-quality-v1: entity truth, chain to the runtime, attack share of processes and events."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import rca_tree_quality as q  # noqa: E402


def tree():
    proc = lambda i, binary, pid: dict(id=i, kind='process', binary=binary, pid=pid)
    return dict(
        nodes=[proc('shim', '/usr/bin/containerd-shim-runc-v2', 1), proc('app', '/usr/bin/app', 2), proc('atk', '/tmp/x', 9),
               proc('kid', '/tmp/x', 10), proc('old', '/tmp/x', 5), dict(id='e1', kind='runtime_event'),
               dict(id='e2', kind='runtime_event'), dict(id='e3', kind='runtime_event'), dict(id='f', kind='fork_child'),
               dict(id='c', kind='active_flow')],
        edges=[dict(source='shim', target='atk', relation='parent_of'), dict(source='shim', target='old', relation='parent_of'),
               dict(source='atk', target='kid', relation='parent_of'), dict(source='atk', target='e1', relation='performed_fork'),
               dict(source='e1', target='f', relation='target_object'), dict(source='kid', target='e2', relation='performed_ptrace'),
               dict(source='app', target='e3', relation='performed_exec'), dict(source='app', target='c', relation='sent_on_socket')],
        suspects=[dict(binary='/tmp/x'), dict(binary='/tmp/x'), dict(binary='/usr/bin/app')],
        matched_runtime_events=40, retained_runtime_events=20)


def test_the_launched_process_and_its_children_are_the_attack_entities():
    m = q.measure(tree(), '/tmp/x', 9)                        # pid 5 ran the same binary earlier: not the truth
    assert m['root'] and m['chain'] and m['child']
    assert (m['attack_processes'], m['processes']) == (2, 5) and (m['attack_activity'], m['activity']) == (2, 4)
    assert m['suspect_binaries'] == 2


def test_a_missing_truth_process_is_a_recall_miss_and_leaves_the_precision():
    m = q.measure(tree(), '/tmp/x', 77)
    assert not m['root'] and 'attack_processes' not in m
    rows = [dict(q.measure(tree(), '/tmp/x', p), scenario='child_ptrace_handshake') for p in (9, 77)]
    s = q.summarise(rows)
    assert s['recall_root'] == dict(k=1, n=2, share=.5) and s['precision_process']['pooled'] == .4
    assert s['events_per_process']['pooled'] == 8 and s['events_kept']['pooled'] == .5 and s['child_recall']['k'] == 1
