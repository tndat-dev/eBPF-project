"""The probe-side token model equals the offline lidds-ml-v3 TokenLM, and token windows are checked."""
from collections import Counter
import math
from pathlib import Path
import random
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
sys.path.insert(0, str(ROOT))

from sentinel_pulse.collector.token_capture import token_window  # noqa: E402
from sentinel_pulse.detector.token_model import TOK_NONE, CountTokenLM, strip  # noqa: E402

lt = pytest.importorskip('lidds_ml_tokens')


def tok(nr, kind=0, detail=0):
    return (nr << 23) | (kind << 21) | detail


def thread_grams(rng, length, alphabet):
    hist, out = [], []
    for _ in range(length):
        hist = (hist + [rng.choice(alphabet)])[-4:]
        out.append(tuple(hist))
    return out


def as_names(gram):
    """the offline model's string tokens for the same events: call name = 'c<nr>', detail after '#'"""
    return tuple(f'c{t >> 23}' if t & 0x7FFFFF == 0 else f'c{t >> 23}#{t & 0x7FFFFF}' for t in gram)


def probe_rows(grams):
    """what the probe sends for one window: distinct (padded) grams with counts"""
    c = Counter((TOK_NONE,) * (4 - len(g)) + g for g in grams)
    return [[*g, n] for g, n in c.items()]


def test_count_model_equals_offline_model():
    rng = random.Random(3)
    alphabet = [tok(0, 2, 12), tok(0, 2, 9), tok(1, 2, 4), tok(3), tok(202), tok(202, 1, 110), tok(257, 3, 77), tok(9)]
    train = [thread_grams(rng, 400, alphabet[:6]) for _ in range(5)]
    ours, offline = CountTokenLM(), lt.TokenLM()
    for grams in train:
        ours.learn_window(probe_rows(grams))
        offline.learn([as_names(g) for g in grams])
    ours.finalize()
    offline.finalize()
    test = thread_grams(rng, 300, alphabet)        # includes calls and tokens never seen in training
    for g in set(test):
        assert math.isclose(ours.prob(g), offline.prob(as_names(g)), rel_tol=1e-12)
    for start in range(0, 300, 50):
        window = test[start:start + 50]
        expected = lt.window_scores({1.0: [as_names(g) for g in window]}, offline)[0][1]
        assert math.isclose(ours.window_score(probe_rows(window)), expected, rel_tol=1e-12)


def test_round_trip(tmp_path):
    rng = random.Random(5)
    lm = CountTokenLM()
    lm.learn_window(probe_rows(thread_grams(rng, 200, [tok(0, 2, 3), tok(3), tok(202)])))
    lm.finalize()
    lm.save(tmp_path / 'lm.json.gz')
    back = CountTokenLM.load(tmp_path / 'lm.json.gz')
    for g in [(tok(3),), (tok(0, 2, 3), tok(3)), (tok(202), tok(202), tok(3), tok(9))]:
        assert back.prob(g) == lm.prob(g)


def test_strip_and_bad_grams():
    assert strip((TOK_NONE, TOK_NONE, 5, 6)) == (5, 6)
    with pytest.raises(ValueError):
        strip((5, TOK_NONE, 6, 7))


META = {'42': dict(namespace='production', workload_name='api', container_name='app', node_name='w1',
                   pod_uid='u1', pod_name='api-1', workload_revision='r1'),
        '43': dict(namespace='kube-system', workload_name='dns', container_name='c', node_name='w1',
                   pod_uid='u2', workload_revision='r1')}


def row(cg=42, grams=None, events=None):
    grams = grams if grams is not None else [[TOK_NONE, TOK_NONE, TOK_NONE, tok(3), 2], [1, 2, 3, tok(0, 2, 4), 5]]
    return dict(type='token_grams', contract='pulse-token-select1f-v1', cgroup_id=cg, window=100, window_end=1.5,
                events=sum(g[-1] for g in grams) if events is None else events, grams=grams)


def test_token_window_identity_and_checks():
    out = token_window(row(), META)
    assert out is not None
    assert out['workload_key'] == 'production/api:app' and out['events'] == 7 and out['pod_uid'] == 'u1'
    assert token_window(row(43), META) is None          # not production
    assert token_window(row(44), META) is None          # unknown cgroup
    with pytest.raises(ValueError):
        token_window(row(events=8), META)               # counts differ from events
    with pytest.raises(ValueError):
        token_window(row(grams=[[1, TOK_NONE, 2, 3, 1]]), META)   # empty slot inside
    with pytest.raises(ValueError):
        token_window(row(grams=[[1, 2, 3, TOK_NONE, 1]]), META)   # no token emitted
    with pytest.raises(ValueError):
        token_window(dict(row(), contract='other'), META)


def test_token_branch_scores_and_checks_models(tmp_path):
    from sentinel_pulse.detector.token_model import TokenBranch
    from sentinel_pulse.integrity import sha256_file
    rng = random.Random(9)
    normal = [tok(0, 2, 12), tok(3), tok(202)]
    lm = CountTokenLM()
    for _ in range(20):
        lm.learn_window(probe_rows(thread_grams(rng, 100, normal)))
    lm.finalize()
    path = tmp_path / 'api.json.gz'
    lm.save(path)
    spec = {'production/api:app': dict(lm=str(path), lm_sha256=sha256_file(path), threshold=6.0)}
    branch = TokenBranch(spec, sha256_file)
    usual = dict(workload_key='production/api:app', grams=probe_rows(thread_grams(rng, 50, normal)))
    odd = dict(workload_key='production/api:app', grams=probe_rows(thread_grams(rng, 50, normal + [tok(59, 1, 13)])))
    assert branch.score(usual)['token_alert'] is False
    assert branch.score(odd)['token_alert'] is True
    assert branch.score(dict(workload_key='production/other:c', grams=[])) is None
    with pytest.raises(ValueError):
        TokenBranch({**spec, 'production/api:app': dict(spec['production/api:app'], lm_sha256='0' * 64)}, sha256_file)







def window(end, grams):
    return dict(workload_key='w', pod_uid='p', container_name='c', window_end=end, grams=grams)












def test_token_window_carries_the_session_lineage_share():
    """ml-final-study-v1 amendment 2: "grams" is the whole window, "session" the part counted on session threads."""
    assert 'session' not in token_window(row(), META)                       # a build without the lineage tag
    tagged = dict(row(), session_events=3, session=[[1, 2, 3, tok(0, 2, 4), 3]])
    out = token_window(tagged, META)
    assert out['events'] == 7 and out['session_events'] == 3 and out['session'] == [[1, 2, 3, tok(0, 2, 4), 3]]
    with pytest.raises(ValueError):
        token_window(dict(row(), session_events=6, session=[[1, 2, 3, tok(0, 2, 4), 6]]), META)   # more than the window holds
    with pytest.raises(ValueError):
        token_window(dict(row(), session_events=2, session=[[1, 2, 3, tok(0, 2, 4), 3]]), META)   # sum differs
    with pytest.raises(ValueError):
        token_window(dict(row(), session_events=1, session=[[9, 9, 9, 9, 1]]), META)              # not a gram of the window


def test_branch_uses_the_top_k_of_its_fit(tmp_path):
    """MODELS.json "top" (lidds-ml-v5-t3) sets the window score; absent keeps TOP = 10."""
    from sentinel_pulse.detector.token_model import TokenBranch
    lm = CountTokenLM()
    lm.learn_window([[TOK_NONE, TOK_NONE, tok(1), tok(2), 50]])
    lm.finalize()
    path = tmp_path / 'lm.json.gz'
    lm.save(path)
    grams = [[TOK_NONE, TOK_NONE, tok(7), tok(8), 3], [TOK_NONE, TOK_NONE, tok(1), tok(2), 40]]
    ten = TokenBranch({'w': dict(lm=str(path), lm_sha256=str(path), threshold=2.0)}, str).score(window(1.0, grams))
    three = TokenBranch({'w': dict(lm=str(path), lm_sha256=str(path), threshold=2.0, top=3)}, str).score(window(1.0, grams))
    loaded = CountTokenLM.load(path)
    assert abs(ten['token_score'] - loaded.window_score(grams, 10)) < 1e-12
    assert abs(three['token_score'] - loaded.window_score(grams, 3)) < 1e-12
    assert three['token_score'] > ten['token_score']          # the three surprising events are not diluted by seen ones


def test_session_branch_scores_native_and_session_parts_apart(tmp_path):
    # session-stream-v1: an exec probe's sequence learnt by the session model stays quiet even though the workload
    # model never saw it; a novel session sequence and a novel native one both alert, on their own stream
    from sentinel_pulse.detector.token_model import TokenBranch, native_part
    from sentinel_pulse.integrity import sha256_file
    rng = random.Random(3)
    normal, probe, attack = [tok(0, 2, 12), tok(3), tok(202)], [tok(1, 2, 5), tok(59), tok(231)], [tok(101, 1, 1), tok(308)]
    def model(alphabet, name):
        lm = CountTokenLM()
        for _ in range(20):
            lm.learn_window(probe_rows(thread_grams(rng, 100, alphabet)))
        lm.finalize()
        path = tmp_path / f'{name}.json.gz'
        lm.save(path)
        return dict(lm=str(path), lm_sha256=sha256_file(path), threshold=6.0)
    key = 'production/api:app'
    branch = TokenBranch({key: model(normal, 'api')}, sha256_file,
                         session=dict(native_thresholds={key: 6.0}, pooled=model(probe, 'pool')))
    native = probe_rows(thread_grams(rng, 50, normal))
    probe_part = probe_rows(thread_grams(rng, 30, probe))
    w = lambda grams, session: dict(workload_key=key, grams=grams, session=session)
    quiet = branch.score(w(native + probe_part, probe_part))
    assert quiet['token_alert'] is False and quiet['token_alert_whole'] is True
    bad = probe_rows(thread_grams(rng, 30, attack))
    hit = branch.score(w(native + bad, bad))
    assert hit['token_alert'] is True and hit['token_alert_stream'] == 'session'
    nat = branch.score(w(bad, []))
    assert nat['token_alert'] is True and nat['token_alert_stream'] == 'native'
    assert native_part([[1, 2, 3, 4, 5]], [[1, 2, 3, 4, 2]]) == [[1, 2, 3, 4, 3]]
    with pytest.raises(ValueError):
        branch.score(dict(workload_key=key, grams=native))


def test_token_branch_persistence_needs_two_consecutive_surprising_windows(tmp_path):
    from sentinel_pulse.detector.token_model import TokenBranch
    from sentinel_pulse.integrity import sha256_file
    rng = random.Random(4)
    normal = [tok(0, 2, 12), tok(3), tok(202)]
    lm = CountTokenLM()
    for _ in range(20):
        lm.learn_window(probe_rows(thread_grams(rng, 100, normal)))
    lm.finalize()
    path = tmp_path / 'm.json.gz'
    lm.save(path)
    key = 'production/api:app'
    branch = TokenBranch({key: dict(lm=str(path), lm_sha256=sha256_file(path), threshold=6.0, persist=True,
                                    mask=[202], distinct=True)}, sha256_file)
    odd = probe_rows(thread_grams(rng, 50, normal + [tok(59, 1, 13)]))
    w = lambda end, grams: dict(workload_key=key, pod_uid='p', container_name='c', window_end=end, grams=grams)
    assert branch.score(w(10.0, odd))['token_alert'] is False          # first odd window alone: no alarm
    assert branch.score(w(10.5, odd))['token_alert'] is True           # the second consecutive one alarms
    assert branch.score(w(12.0, odd))['token_alert'] is False          # a gap resets the persistence
    assert branch.models[key].default_mask == frozenset({202}) and branch.models[key].default_distinct
