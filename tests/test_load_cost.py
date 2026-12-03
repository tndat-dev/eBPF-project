import gzip
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location('load_cost', Path(__file__).parents[1] / 'scripts/analysis/load_cost.py')
lc = importlib.util.module_from_spec(spec); spec.loader.exec_module(lc)


def test_quantile_interpolates():
    assert lc.quantile([1, 2, 3, 4], .5) == 2.5
    assert lc.quantile([], .5) is None


def test_paired_ratio_and_added_ms():
    rounds = [(dict(p95=100.), dict(p95=110.)), (dict(p95=200.), dict(p95=220.)), (dict(p95=100.), dict(p95=105.))]
    r = lc.paired(rounds, 'p95')
    assert abs(r['overhead'] - .10) < 1e-9 and r['added_ms'] == 10. and r['rounds'] == 3
    assert r['ci95'][0] <= r['overhead'] <= r['ci95'][1]


def test_frames_of_segment_sums_events_and_keeps_last_delay(tmp_path):
    rows = [dict(status='token-score', node_name='n', window_end=10., events=5, preview_emitted_at=10.2),
            dict(status='token-score', node_name='n', window_end=10., events=7, preview_emitted_at=10.3),
            dict(status='container-window', node_name='n', window_end=10.),
            dict(status='token-score', node_name='n', window_end=10.5, events=1, preview_emitted_at=10.6)]
    p = tmp_path / 'decisions.jsonl.gz'
    with gzip.open(p, 'wt') as f:
        f.write(''.join(json.dumps(r) + '\n' for r in rows))
    out = lc.frames_of_segment(p)
    assert out[('n', 10.)][0] == 12 and abs(out[('n', 10.)][1] - .3) < 1e-9 and out[('n', 10.)][2] == 2
    assert out[('n', 10.5)][0] == 1


def test_bin_frames_slope():
    frames = [(e, .1 + e * 1e-5, 1) for e in range(0, 10000, 100)]
    rows, slope = lc.bin_frames(frames, bins=4)
    assert len(rows) == 4 and abs(slope - 100.) < 1e-6   # 1e-5 s per event = 100 ms per 10,000 events


def test_analyse_level(tmp_path):
    blocks: list[dict] = [dict(event='start', rate=8.0)]
    req = []
    for cond, t0, lat in [('off', 0., .1), ('probe', 100., .12)]:
        blocks.append(dict(event='block', round=1, condition=cond, start=t0, end=t0 + 100,
                           probe_cpu_ns={'h': 5e9} if cond == 'probe' else None,
                           nodes={'h': dict(busy=10 if cond == 'off' else 20, total=240)}))
        for k in range(40, 90):
            req.append(dict(endpoint='/', scheduled=t0 + k, done=t0 + k + lat, status=200))
    (tmp_path / 'blocks.jsonl').write_text(''.join(json.dumps(b) + '\n' for b in blocks))
    (tmp_path / 'requests.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in req))
    decisions = [('n', 150., 100, .2), ('n', 150.5, 300, .25), ('n', 50., 999, 9.)]   # the last one is in the off block
    r = lc.analyse_level(tmp_path, decisions)
    assert r['rate'] == 8.0 and r['rounds'] == 1 and not r['saturated']
    assert abs(r['latency']['/']['p95']['overhead'] - .2) < 1e-9
    assert r['node_cores_added'] == {'h': 1.0} and r['worker_cores'] == {'h': .05}
    assert abs(r['events_per_second']['n'] - 400 / 70) < 1e-9 and r['scoring_delay']['windows'] == 2
