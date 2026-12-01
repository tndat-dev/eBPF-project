"""b3-audit-v1: audit parsing and the rule systems beside the model."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
sys.path.insert(0, str(ROOT))

import b3_audit as b3  # noqa: E402


def record(user, pod, command, ts='2026-12-01T12:00:00.000000Z', aid='a'):
    q = '&'.join(f'command={c}' for c in command) + '&container=app&stderr=true&stdout=true'
    return json.dumps(dict(auditID=aid, stage='ResponseComplete', requestURI=f'/api/v1/namespaces/production/pods/{pod}/exec?{q}',
                           requestReceivedTimestamp=ts, user=dict(username=user),
                           objectRef=dict(resource='pods', namespace='production', name=pod, subresource='exec')))


def test_parse_keeps_production_exec_and_the_command_argv():
    ts, user, pod, container, command = b3.parse_audit(record('kubernetes-admin', 'p1', ['wc', '-l', '/etc/hostname']))
    assert (user, pod, container, command) == ('kubernetes-admin', 'p1', 'app', ('wc', '-l', '/etc/hostname'))
    assert b3.parse_audit(record('x', 'p1', ['true']).replace('production', 'kube-system')) is None
    assert ('wc', '-l', '/etc/hostname') in b3.allow_list() and ('head', '-n', '1', '/etc/passwd') not in b3.allow_list()


def test_rules_flag_foreign_identity_and_suppress_allow_listed_operator_commands():
    audit = [(100.0, 'system:serviceaccount:production:b3-leaked', 'p1', 'app', ('sh', '-c', 'x')),
             (200.0, 'kubernetes-admin', 'p1', 'app', ('wc', '-l', '/etc/hostname')),
             (300.0, 'kubernetes-admin', 'p1', 'app', ('head', '-n', '1', '/etc/passwd'))]
    r1, r2 = b3.rule_events(audit, {'p1': 'u1'}, {'kubernetes-admin'}, b3.allow_list())
    key = ('u1', 'app')
    assert r1[key] == [100.0] and r2[key] == [200.0]
    alarms = {key: [(201.0, 'session'), (301.0, 'session'), (205.0, 'native')]}
    trials = [dict(label='attack', key=key, start=99.5, identity='leaked-token', command=None),
              dict(label='admin', key=key, start=199.8, identity='operator', command='wc'),
              dict(label='admin', key=key, start=299.8, identity='operator', command='head')]
    out = b3.evaluate(trials, alarms, r1, r2)
    assert out['attack-leaked-token']['R1'] == [1, 1] and out['attack-leaked-token']['M'] == [0, 1]
    assert out['attack-leaked-token']['M_or_R1'] == [1, 1]
    assert out['admin-routine']['M'] == [1, 1] and out['admin-routine']['M_minus_R2'] == [1, 1]   # native alarm stays
    assert out['admin-held-out']['M_minus_R2'] == [1, 1]
    only_session = {key: [(201.0, 'session')]}
    assert b3.evaluate(trials[1:2], only_session, r1, r2)['admin-routine']['M_minus_R2'] == [0, 1]


def test_load_audit_dedups_by_audit_id(tmp_path):
    f1, f2 = tmp_path / 'a.jsonl', tmp_path / 'b.jsonl'
    f1.write_text(record('kubernetes-admin', 'p1', ['true'], aid='x') + '\n')
    f2.write_text(record('kubernetes-admin', 'p1', ['true'], aid='x') + '\n' + record('u', 'p2', ['true'], aid='y') + '\n')
    assert len(b3.load_audit([f1, f2])) == 2
