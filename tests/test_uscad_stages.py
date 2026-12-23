"""A U-SCAD fit in three stages (lab, GPU machine, lab) gives the model and the scores of USCAD.fit (amendment 33)."""
import argparse
import json
from pathlib import Path
import sys

import pytest

pytest.importorskip('torch'); pytest.importorskip('gensim'); pytest.importorskip('drain3')
sys.path.insert(0, str(Path(__file__).resolve().parent)); sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/analysis'))
from test_baselines import lines, parse  # noqa: E402
import compare_detectors as cd  # noqa: E402
import uscad_stages as us  # noqa: E402
from baselines.uscad.detector import USCAD  # noqa: E402


def test_three_stages_equal_one_fit(tmp_path, monkeypatch):
    data = {'training': [parse(f't{i}', lines(400, seed=i)) for i in range(12)], 'validation': [parse('v', lines(300, seed=50))],
            'test-normal': [parse('n', lines(300, seed=60))], 'test-normal_and_attack': []}
    alarms = {'n': dict(split='test-normal', subset='development', exploit=None)}
    monkeypatch.setattr(cd, 'read', lambda archive, splits, keep=lambda n, s: True:
                        ((s, r.name, r) for s in splits for r in data[s] if keep(r.name, s)))
    monkeypatch.setattr(cd.scoring, 'load', lambda p: {'scenarios': {'S': {'alarms': alarms}}})
    monkeypatch.setattr(cd.scoring, 'part_filter', lambda s, al, part: lambda n, r: True)
    small = ['window=32', 'stride=16', 'd_model=16', 'heads=2', 'ff=16', 'layers=1', 'epochs=3', 'fasttext_dim=8', 'train_windows=40']
    a = argparse.Namespace(arm='uscad', set=small, variant=None, out=str(tmp_path / 'one'), part='development', scenario='S', alarms='x',
                           archives='x', threads=1, checkpoints=None, choices=None, labels=None, dir=str(tmp_path / 'd'), device='cpu')
    shard = lambda out: json.loads(cd.shard_path(out, 'development', cd.label('uscad', small), 'S').read_text())
    cd.run(a)
    monkeypatch.setenv('USCAD_RESUME', '')                       # restored after the test: train() sets it
    us.prep(a); us.train(a)
    a.checkpoints, a.out = str(tmp_path / 'm'), str(tmp_path / 'three')
    us.finish(a)
    monkeypatch.setattr(USCAD, 'fit', None)
    cd.run(a)
    one, three = shard(tmp_path / 'one'), shard(tmp_path / 'three')
    for d in (one, three):
        d.pop('seconds')
    assert len(one['history']) == 3 and one == three
