"""session-phase-v1 gates and rca-attribution-v1 orders on small examples."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import rca_attribution as ra  # noqa: E402
import session_phase as sp  # noqa: E402


def row(end, pooled=True, native=False, call=1, age=0.0, prog=7):
    return dict(end=end, native=native, pooled=pooled, top=[[9.0, prog, call]] if pooled else [], prog={str(prog): [5, age]}, t=False)


def test_gates_never_drop_a_native_alarm():
    c = sp.candidates()
    for name, accept in c.items():
        assert sp.alarming([row(1.0, pooled=False, native=True)], accept) == [1.0], name


def test_age_repeat_and_intent():
    c = sp.candidates()
    rows = [row(1.0, age=0.0), row(1.5, age=0.5), row(2.0, age=1.0), row(9.0, age=0.0)]
    assert sp.alarming(rows, c['S1a']) == [1.0, 1.5, 2.0, 9.0]
    assert sp.alarming(rows, c['P-1']) == [2.0]
    assert sp.alarming(rows, c['K-3']) == [2.0]
    assert sp.alarming(rows, c['K-2']) == [1.5, 2.0]
    assert sp.alarming([row(1.0, call=101)], c['I']) == [1.0] and sp.alarming([row(1.0, call=0)], c['I']) == []
    assert sp.alarming([row(1.0, call=10, age=0.5)], c['I']) == [] and sp.alarming([row(1.0, call=10, age=1.5)], c['I']) == [1.0]


def tree():
    p = lambda i, b, at: dict(id=i, kind='process', binary=b, pid=ord(i[0]), start_time=at)
    return dict(nodes=[dict(id='sig', kind='signal'), dict(id='box', kind='container'), p('sh', '/usr/bin/sh', '1970-01-01T00:00:10Z'),
                       p('atk', '/tmp/sentinel-runtime-attack-blind', '1970-01-01T00:00:19Z'), p('old', '/usr/bin/cat', '1970-01-01T00:00:11Z'),
                       dict(id='e', kind='runtime_event', operation='open', category='file'), dict(id='o', kind='file_object'),
                       dict(id='e2', kind='runtime_event', operation='open', category='file')],
                edges=[dict(source='atk', target='e', relation='performed_open'), dict(source='e', target='o', relation='target_object'),
                       dict(source='old', target='e2', relation='performed_open')],
                suspects=[dict(process='sh', binary='/usr/bin/sh', rank=1), dict(process='old', binary='/usr/bin/cat', rank=2),
                          dict(process='atk', binary='/tmp/sentinel-runtime-attack-blind', rank=3)])


def test_the_program_of_the_alarm_comes_first():
    assert ra.command('/tmp/sentinel-runtime-attack-blind') == 'sentinel-runtim'
    o = ra.orders(tree(), 20.0, 'sentinel-runtim')
    rank = lambda c: ra.rank_of(o[c], '/tmp/sentinel-runtime-attack-blind')
    assert [rank(c) for c in ra.CANDIDATES] == [3, 1, 1, 1]
    assert ra.rank_of(ra.orders(tree(), 20.0, None)['C1-program'], '/tmp/sentinel-runtime-attack-blind') == 3


def test_focus_keeps_the_first_suspect_with_its_objects_only():
    t = ra.focus(tree(), ra.orders(tree(), 20.0, 'sentinel-runtim')['C1-program'], 1)
    assert {n['id'] for n in t['nodes']} == {'sig', 'box', 'atk', 'e', 'o'}


def test_levels_keep_every_alarm_and_mark_the_second_as_critical():
    rows = {('p', 'c'): [row(1.0, prog=7), row(3.0, prog=8), row(4.0, prog=7), row(20.0, prog=7), row(30.0, pooled=False, native=True)]}
    out = sp.levels(rows)
    assert out['L-prog'][('p', 'c')] == [(1.0, False), (3.0, False), (4.0, True), (20.0, False), (30.0, True)]
    assert out['L-box'][('p', 'c')] == [(1.0, False), (3.0, True), (4.0, True), (20.0, False), (30.0, True)]


def test_the_worker_and_the_rca_use_the_same_program():
    from sentinel_pulse.detector.token_model import alarm_program
    from sentinel_pulse.rca.ranking import rank_suspects

    class LM:
        def prob(self, gram):
            return {1: .5, 2: .01}[gram[-1] >> 23]
    g = lambda call, count, prog: [0, 0, 0, call << 23, count, prog]
    assert alarm_program([g(1, 50, 5), g(2, 1, 7), g(2, 1, 6)], LM()) == 6 and alarm_program([], LM()) is None
    t = tree()
    ranked = rank_suspects(t, program='sentinel-runtim')
    assert ranked[0]['binary'].endswith('attack-blind') and 'alarm_program' in ranked[0]['reasons'] and ranked[0]['rank'] == 1
    assert 'alarm_program' not in rank_suspects(t)[0]['reasons']
