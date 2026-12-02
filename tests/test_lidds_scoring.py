"""Scoring of the dataset recordings: thresholds, the development / official split and the metrics."""
from pathlib import Path
import sys

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import lidds_scoring as sc  # noqa: E402


def test_moment_gumbel_threshold_rises_as_alpha_falls():
    m = np.array([1.0, 2.0, 3.0, 4.0])
    assert sc.threshold(sc.gumbel(m), 0.001) > sc.threshold(sc.gumbel(m), 0.01) > m.mean()


def test_trimmed_gumbel_drops_the_top_one_percent_and_at_least_one():
    for n, kept in ((100, 99), (270, 267)):
        x = np.arange(float(n))
        assert sc.trimmed_gumbel(x) == sc.gumbel(x[:kept])
    x = np.array([1.0, 2.0, 3.0, 50.0])
    assert sc.trimmed_gumbel(x) == sc.gumbel(x[:3])
    x = np.linspace(1, 5, 270); y = x.copy(); y[-1] = 500.0
    assert sc.trimmed_gumbel(x) == sc.trimmed_gumbel(y)              # an outlier does not move the fit


class Fires:
    def __init__(self, ends):
        self.ends = ends

    def firings(self, branches, alpha, name):
        return self.ends.get(name, [])


def test_parts_are_disjoint_and_a_firing_counts_only_after_the_exploit():
    recs = {f'a{i}': dict(split='test-normal_and_attack', subset='development' if i < 12 else 'official', exploit=10.0) for i in range(40)}
    recs.update({f'n{i}': dict(split='test-normal', subset='official', exploit=None) for i in range(100)})
    scn = Fires({**{f'a{i}': [10.5] for i in range(39)}, 'a39': [9.0], 'n0': [1.0]})
    doc = dict(scenarios=dict(SCN=dict(alarms=recs)))
    dev, _ = sc.score(dict(SCN=scn), doc, ('T',), None, 'development')
    off, _ = sc.score(dict(SCN=scn), doc, ('T',), None, 'official')
    assert dev['attack_recordings'] == 12 and off['attack_recordings'] == 28 and dev['normal_recordings'] == 30
    assert dev['normal_recordings'] + off['normal_recordings'] == 100
    assert off['detected'] == 27 and off['latency_p50'] == 0.5        # a39 fired before the exploit only
    assert dev['false_alarm_recordings'] + off['false_alarm_recordings'] == 1
    assert sc.normal_dev('SCN', ['x', 'y', 'z'] * 30) == sc.normal_dev('SCN', ['x', 'y', 'z'] * 30)


def test_official_is_scored_once(tmp_path):
    target = tmp_path / 'r.json'
    sc.write_once(target, dict(a=1))
    with pytest.raises(FileExistsError):
        sc.write_once(target, dict(a=2))
