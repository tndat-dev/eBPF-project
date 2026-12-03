"""exec-rule-baseline-v1: what each rule fires on."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import exec_rule_baseline as er  # noqa: E402


def window(end, workload, programs, pod='p'):
    return json.dumps(dict(type='token_window', workload_key=workload, pod_uid=pod, container_name='c', window_end=end,
                           session_prog=[[1, 2, 3, 4, 5, p] for p in programs]), separators=(',', ':'))


def test_rules_learn_per_workload_and_for_the_cluster(tmp_path):
    f = tmp_path / 'tokens.jsonl'
    f.write_text('\n'.join([window(10, 'a', [1]), window(11, 'b', [2]), window(99, 'a', [3]), window(12, 'a', [])]) + '\n')
    learnt = er.learn((str(f), 0, 50))
    assert learnt == {'a': {1}, 'b': {2}}                                   # 3 lies outside the learning span
    pooled = {1, 2}
    assert er.fired('a', {1}, learnt, pooled) == ['E0']
    assert er.fired('a', {2}, learnt, pooled) == ['E0', 'E1']               # known to the cluster, new to the workload
    assert er.fired('a', {1, 3}, learnt, pooled) == ['E0', 'E1', 'E2']
    assert er.fired('new', {1}, learnt, pooled) == ['E0', 'E1']
    out = er.score((str(f), learnt, pooled))
    assert out['E0'] == {('p', 'c'): [10, 11, 99]} and out['E2'] == {('p', 'c'): [99]}
