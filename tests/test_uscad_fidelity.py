"""Amendment 40: word vectors divided by their norm, and a template and variable vector per structural field."""
from pathlib import Path
import sys

import numpy as np
import pytest

pytest.importorskip('torch'); pytest.importorskip('gensim'); pytest.importorskip('drain3')
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_baselines import lines, parse, small_uscad  # noqa: E402
from baselines.uscad.templates import Templates, words  # noqa: E402

TEXTS = ['apache2 open /var/www/a.php', 'apache2 open /var/www/b.php', 'sh execve /bin/ls', 'apache2 accept 1.2.3.4:5']


def test_unit_mean_is_fasttext_sentence_vector():
    raw, unit = Templates(dim=8), Templates(dim=8, unit=True)
    raw.learn(TEXTS); unit.learn(TEXTS)
    v = [raw.ft.wv[t] for t in ('apache2', 'open')]
    assert np.allclose(raw.mean(['apache2', 'open']), np.mean(v, 0))
    assert np.allclose(unit.mean(['apache2', 'open']), np.mean([x / np.linalg.norm(x) for x in v], 0), atol=1e-6)
    assert np.linalg.norm(unit.mean(['open'])) == pytest.approx(1, abs=1e-5)
    assert [raw.cluster_of(t) for t in TEXTS] == [unit.cluster_of(t) for t in TEXTS]
    unit.ft = type('F', (), {'wv': {'z': np.zeros(8), 'a': np.eye(8)[0] * 5}})
    assert np.allclose(unit.mean(['z', 'a']), np.eye(8)[0]) and not unit.mean(['z']).any()      # zero vectors are not counted


def test_fields_hold_the_parts_of_text():
    r = parse('r', ['1 0 5 apache2 6 open < fd=3(<f>/etc/passwd) name=/etc/passwd', '2 0 5 apache2 6 close < res=0'])
    assert r.fields == [('apache2', '/etc/passwd'), ('apache2', '')]
    c = parse('c', ['1 0 5 sh 6 open < name=/etc/x _pname=bash _sname=sh _exe=/bin/sh _pargs=-c'])
    assert len(c.fields[0]) == 6 and c.fields[0][2] == 'sh' and c.fields[0][4] == '/etc/x'
    for rec in (r, c):
        for t, f, s in zip(rec.text, rec.fields, rec.syscall):
            assert sorted(words(t).split()) == sorted(words(' '.join(f)).split() + [s])


def test_per_field_layout_and_scores():
    train = [parse(f'n{i}', lines(400, seed=i)) for i in range(6)]
    fit = lambda **k: small_uscad(fasttext_dim=8, epochs=1, **k).fit(lambda: iter(train), [parse('s', lines(200, seed=99))])
    old, new = fit(), fit(per_field=True, unit_vectors=True)
    assert new.stats['dim'] == old.stats['dim'] + 16                             # two fields instead of one text, 2 x 8 each
    rec = parse('t', lines(100, seed=7))
    a, b = (d.features(rec, np.arange(len(rec))) for d in (old, new))
    assert np.array_equal(a[:, :-16], b[:, :-32])                                 # everything before the vectors is as before
    i = next(k for k, f in enumerate(rec.fields) if not f[1])                     # no argument: a zero pair for that field
    assert not b[i, -16:].any() and b[i, -32:-16].any()
    assert np.abs(b[:, -32:]).max() <= 1 + 1e-6
    x, y = (d.score(parse('a', lines(400, seed=51, odd=True)))[0] for d in (old, new))
    assert np.isfinite(y).all() and len(y)
    assert [old.templates.cluster_of(t) for t in rec.text] == [new.templates.cluster_of(t) for t in rec.text]     # rule templates unchanged


def test_old_models_keep_the_old_reading():
    t = Templates(dim=8); t.learn(TEXTS)
    del t.__dict__['unit']                                                       # a model saved before amendment 40
    assert np.allclose(t.mean(['open']), t.ft.wv['open'])


def test_nearest_template_only_changes_unmatched_texts():
    t = Templates(dim=8, unit=True); t.learn(['/etc/passwd', '/etc/shadow', '/etc/group', '/var/log/app.log', 'pid 17 done'])
    zero = {x: t.vector(x) for x in ('/etc/hosts', '/etc/ld.so.cache', 'wget', 'pid 23 failed')}
    old = {x: t.cluster_of(x) for x in zero}
    t.nearest, t.memo = True, {}
    for x, v in zero.items():
        w = t.vector(x)
        assert t.cluster_of(x) == old[x]                                          # rules still see "no template"
        if old[x]:
            assert np.array_equal(v, w)
        else:
            assert not v[:8].any() and w[:8].any()                                 # a template vector instead of zeros
    tpl, var = t.closest('pid 23 failed')
    assert tpl.split()[0] == 'pid' and sorted(var) == ['23', 'failed']
    assert t.closest('/etc/ld.so.cache')[1] != []
