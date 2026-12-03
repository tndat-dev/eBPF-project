"""token-baseline-v2: every arm flags a recording with an operation that the learning recordings never had."""
import io
import json
from pathlib import Path
import sys
import zipfile

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import lidds_baselines as lb  # noqa: E402

VOCAB = [['read', 's', '3'], ['write', 's', '3'], ['openat', 'o', 'r:/etc'], ['ptrace', '', ''], ['read', 'e', '11']]


def recording(rng, strange=()):
    """Rows (window, 6-gram, count) of one thread: read / write / openat in order, `strange` facts at the end."""
    seq = [int(x) for x in np.tile([0, 1, 0, 2], 20)] + list(strange)
    rows = []
    for i in range(len(seq)):
        g = seq[max(0, i - 5):i + 1]
        rows.append((0.5 * (1 + i // 20), [-1] * (6 - len(g)) + g, int(rng.integers(1, 3))))
    return (np.asarray([r[0] for r in rows]), np.asarray([r[1] for r in rows], np.int32), np.asarray([r[2] for r in rows], np.int32))


@pytest.fixture
def data(tmp_path):
    rng, meta = np.random.default_rng(1), {}
    cache = tmp_path / 'S.npz'
    with zipfile.ZipFile(cache, 'w') as z:
        def add(name, split, rec):
            key = f'fit/{name}' if split in ('training', 'validation') else name
            for part, a in zip('wgc', rec):
                buf = io.BytesIO()
                np.save(buf, a)
                z.writestr(f'{key}/{part}.npy', buf.getvalue())
            meta[name] = dict(split=split)
        for i in range(20):
            add(f't{i}', 'training' if i < 12 else 'validation', recording(rng))
        add('normal', 'test-normal', recording(rng))
        add('attack', 'test-normal_and_attack', recording(rng, [3] * 12))
    cache.with_suffix('.json').write_text(json.dumps(dict(scenario='S', n=6, vocab=VOCAB, part='development', recordings=meta)))
    return lb.Data(cache)


@pytest.mark.parametrize('arm', lb.ARMS)
def test_arm_ranks_the_attack_above_the_normal(data, arm, monkeypatch):
    monkeypatch.setattr(lb, 'EPOCHS_AE', 1000)               # one batch per epoch here; the registered 20 are for the dataset
    if arm in lb.HELD_OUT:
        pytest.importorskip('torch')
    if arm == 'BoSC-IF':
        pytest.importorskip('sklearn')
    maxima, scores = lb.run_arm(data, arm, ['normal', 'attack'])
    assert len(maxima) == (8 if arm in lb.HELD_OUT else 20)
    assert scores['attack'][:, 1].max() > scores['normal'][:, 1].max()


def test_names_alphabet_drops_the_return_value(data):
    assert data.maps['names'][0] == data.maps['names'][4] and data.maps['tokens'][0] != data.maps['tokens'][4]


def test_stide_counts_unseen_grams_with_their_multiplicity(data):
    score = lb.fit_stide('names')(data, data.learning)
    w, t, c = data.grams('attack', 'names')
    assert score('attack')[:, 1].sum() == c[-12:].sum() and score('normal')[:, 1].sum() == 0


def test_rows_use_the_rule_of_the_recording_metric():
    alarms = dict(a=dict(split='test-normal_and_attack', exploit=1.0, subset='x'), n=dict(split='test-normal', exploit=None, subset='x'))
    got = lb.rows(dict(a=np.array([[0.5, 9.0], [1.5, 9.0]]), n=np.array([[0.5, 1.0]])), alarms, 5.0)
    assert got[0][1:4] == (True, 0.5, True) and got[1][1:4] == (False, None, False)
