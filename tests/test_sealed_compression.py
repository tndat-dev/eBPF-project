import hashlib
import importlib.util
import json
from pathlib import Path

from sentinel_pulse.common import open_sealed, sealed_sha256

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('compressor', ROOT/'scripts/compress_raw_frames.py')
compressor = importlib.util.module_from_spec(spec); spec.loader.exec_module(compressor)


def _segment(tmp_path):
    seg = tmp_path/'workers'/'w1'/'segments'/'s00001'
    seg.mkdir(parents=True)
    features = [json.dumps(dict(window_start=10.0 + i, window_end=10.5 + i, workload_key='w')) for i in range(50)]
    decisions = [json.dumps(dict(status='container-window', window_start=10.0 + i, window_end=10.5 + i, workload_key='w',
                                 node_name='w1', pod_uid='u', container_name='c', workload_revision='r', cgroup_id='1',
                                 exact_total=3)) for i in range(50)]
    (seg/'features.jsonl').write_text('\n'.join(features) + '\n')
    (seg/'decisions.jsonl').write_text('\n'.join(decisions) + '\n')
    seals = {n: hashlib.sha256((seg/n).read_bytes()).hexdigest() for n in ('features.jsonl', 'decisions.jsonl')}
    (seg/'TERMINAL.json').write_text(json.dumps(dict(seals=seals)))
    return seg, seals


def test_compressed_segment_reads_back_identically(tmp_path):
    seg, seals = _segment(tmp_path)
    plain = {n: (seg/n).read_text() for n in ('features.jsonl', 'decisions.jsonl')}
    results = compressor.compress(seg, ['features.jsonl', 'decisions.jsonl'])
    assert [r['status'] for r in results] == ['compressed', 'compressed']
    assert not (seg/'features.jsonl').exists() and (seg/'features.jsonl.gz').exists()
    assert sealed_sha256(seg/'features.jsonl') == seals['features.jsonl']
    for name, text in plain.items():
        with open_sealed(seg/name) as stream:
            assert stream.read() == text


def test_seal_mismatch_keeps_the_original(tmp_path):
    seg, _ = _segment(tmp_path)
    (seg/'TERMINAL.json').write_text(json.dumps(dict(seals={'features.jsonl': '0'*64})))
    results = compressor.compress(seg, ['features.jsonl'])
    assert results[0]['status'] == 'seal_mismatch_kept_original'
    assert (seg/'features.jsonl').exists() and not (seg/'features.jsonl.gz').exists()
