from pathlib import Path
import subprocess
import sys

import pytest

from sentinel_pulse.pipeline.live_worker import NullSink
from sentinel_pulse.pipeline.plan_run import WORKLOADS, plan, traffic_schedule

ROOT = Path(__file__).resolve().parents[1]


def test_a_session_configuration_needs_the_token_models_and_models_must_be_aims_workloads(tmp_path):
    with pytest.raises(ValueError, match='needs the token models'):
        plan(ROOT, tmp_path / 'run', 'abc', fixture='x.c', seconds=60, token_build='/b', stream_root='/s',
             token_session=tmp_path / 's.json')
    models = tmp_path / 'MODELS.json'
    models.write_text('{"production/other:app": {}}')
    with pytest.raises(ValueError, match='unknown workloads'):
        plan(ROOT, tmp_path / 'run', 'abc', fixture='x.c', seconds=60, token_build='/b', stream_root='/s',
             token_models=models)
    assert len(WORKLOADS) == 21 and list(WORKLOADS) == sorted(WORKLOADS)


def test_campaign_fixtures_and_policies_are_in_the_repository():
    for fixture in ('testbed/attack/runtime_attack_with_benign_control.c', 'testbed/attack/runtime_attack_blind_b1.c'):
        assert (ROOT / fixture).is_file()
    assert 'benign_exec_control' in (ROOT / 'testbed/attack/runtime_attack_with_benign_control.c').read_text()


def test_null_sink_accepts_worker_calls():
    with NullSink() as sink:
        sink.write('{"type":"stat"}\n')
        sink.flush()


def test_attack_rates_option_validates_and_defaults():
    r = subprocess.run([sys.executable, '-m', 'sentinel_pulse.pipeline.plan_run', '--source', '/x', '--root', '/y',
                        '--run-id', 'abc', '--fixture', 'f.c', '--token-build', '/b', '--attack-rates', '0,3'],
                       capture_output=True, text=True)
    assert r.returncode == 2 and 'attack rates' in r.stderr
    import inspect
    assert inspect.signature(plan).parameters['rates'].default == (6, 12, 24)


def test_default_traffic_is_five_regimes_then_steady_and_profiles_cover_the_run():
    default = traffic_schedule(None, 0.0, 7200.0, 1)
    assert [p['regime'] for p in default[:5]] == ['steady', 'toolmix', 'peak', 'burst', 'recovery']
    assert default[-1]['regime'] == 'steady' and default[-1]['end'] - default[-1]['start'] == 86400
    for name in ('diurnal', 'sale'):
        sched = traffic_schedule(name, 1795000000.0, 1795000000.0 + 8 * 3600, 5)
        assert sched[0]['start'] == 1795000000.0 and all(a['end'] == b['start'] for a, b in zip(sched, sched[1:]))


def test_a_short_check_run_takes_a_prefix_of_the_same_schedule(tmp_path, monkeypatch):
    import json
    from sentinel_pulse.pipeline import plan_run
    real = subprocess.run
    monkeypatch.setattr(plan_run.subprocess, 'run', lambda args, *a, **kw: Path(args[-1]).write_bytes(b'x')
                        if args[0] == 'gcc' else real(args, *a, **kw))
    make = lambda name, **kw: json.loads(plan(ROOT, tmp_path / name, name, fixture='f.c', seconds=9000, token_build='/b',
                                              stream_root='/s', rates=(12,), traffic_profile='sale', **kw).read_text())
    full, short = make('full'), make('short', max_trials=45, selection_seconds=900)
    assert len(full['schedule']) == 105 and short['schedule'] == full['schedule'][:45]
    assert full['selection_seconds'] == 5400 and short['attack_not_before'] - short['selection_start'] == 900 + 120
