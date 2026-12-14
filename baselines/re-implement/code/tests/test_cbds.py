from pathlib import Path
import zipfile

import pytest

import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'data')); sys.path.insert(0, str(ROOT / 'scripts' / 'analysis'))
import cbds  # noqa: E402
import common as recordings  # noqa: E402

NAMES = ['read', 'write', 'close', 'epoll_wait', 'futex', 'openat']


def _sysdig_lines(seed, start_ns, attack=False):
    """sysdig -r output in cbds.FORMAT: the victim container 'c0ffee', plus host and sibling events for attacks."""
    lines = []
    for i in range(400):
        ts = start_ns + i * 75_000_000
        name = NAMES[(seed + i) % len(NAMES)]
        lines.append(f'{ts} 33 9236 apache2 {9236 + i % 3} {name} > c0ffee ')
        lines.append(f'{ts + 1000} 33 9236 apache2 {9236 + i % 3} {name} < c0ffee res=12')
    if attack:
        lines += [f'{start_ns + 5} 0 77 dockerd 77 connect > host ', f'{start_ns + 6} 0 88 sh 88 execve > beef00 ']
    lines.sort(key=lambda l: int(l.split(' ', 1)[0]))
    return lines + (['<NA> <NA> <NA> <NA> <NA> switch > host '] if attack else [])


def _decoder(directory, files):
    out = {}
    for f in files:
        tag = (directory / 'in' / f).read_text()
        group, number = tag.split(':')
        out[f] = _sysdig_lines(int(number), 1_000_000_000_000 + int(number) * 60_000_000_000, group != 'NORMAL')
    return out


@pytest.fixture
def release(tmp_path, monkeypatch):
    monkeypatch.setattr(cbds, 'TRAINING', 6)
    monkeypatch.setattr(cbds, 'VALIDATION', 3)
    path = tmp_path / 'CB-DS.zip'
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr('CB-DS/', '')
        z.writestr('CB-DS/NORMAL/', '')
        for n in range(1, 13):
            z.writestr(f'CB-DS/NORMAL/{n}.scap', f'NORMAL:{n}')
        for n in range(1, 4):
            z.writestr(f'CB-DS/M-MKNOD/{n}.scap', f'M-MKNOD:{n}')
    return path


def test_split_is_seeded_and_sized():
    a = cbds.normal_split(range(1, 1701))
    assert a == cbds.normal_split(list(reversed(range(1, 1701))))
    c = {s: sum(v == s for v in a.values()) for s in ('training', 'validation', 'test/normal')}
    assert c == {'training': 210, 'validation': 60, 'test/normal': 1430}


def test_release_entries_outside_the_known_layout_are_refused():
    assert cbds.release_recordings(['CB-DS/', 'CB-DS/M_SOCKET/7.scap']) == {('M_SOCKET', 7): 'CB-DS/M_SOCKET/7.scap'}
    for bad in ('CB-DS/../x.scap', 'CB-DS/NORMAL/a.scap', 'CB-DS/OTHER/1.scap', 'evil/NORMAL/1.scap'):
        with pytest.raises(ValueError):
            cbds.release_recordings([bad])


def test_only_the_main_container_is_kept_in_the_lidds_line_format():
    kept, per, main = cbds.main_container(_sysdig_lines(0, 5_000_000_000, attack=True))
    assert main == 'c0ffee' and per['host'] == 1 and per['beef00'] == 1 and per['<malformed>'] == 1   # '<NA>' line
    assert len(kept) == 800 and kept[0].split(' ') == ['5000000000', '33', '9236', 'apache2', '9236', 'read', '>', '']
    assert kept[1].endswith('< res=12')


def test_archive_has_the_lidds_layout_and_converts(tmp_path, release):
    out = tmp_path / 'archives' / 'CB-DS.zip'
    s = cbds.build_archive(release, out, decoder=_decoder, batch=4, workers=2, log=lambda *_: None)
    assert s['counts'] == {'training:recordings': 6, 'validation:recordings': 3, 'test/normal:recordings': 3,
                           'test/normal_and_attack:recordings': 3}
    assert s['recordings_with_other_events'] == 3 and s['empty_recordings'] == []
    z = zipfile.ZipFile(out)
    meta, sc = recordings.recording(z.read('CB-DS/test/normal_and_attack/M-MKNOD_2.zip'))
    assert meta['exploit'] is True and meta['cbds'] == {'attack': 'M-MKNOD'}
    assert [e['absolute'] for e in meta['time']['exploit']] == [int(sc[0].split(' ')[0]) / 1e9]          # exploit = first kept event
    assert all(' dockerd ' not in l and ' sh ' not in l for l in sc)


def test_proc_mode_moves_process_fields_into_the_arguments():
    sep = cbds.SEP
    line = f'5 0 9 stats 9 execve < c0ffee {sep}bash{sep}apache2{sep}/bin/bash{sep}<NA>{sep}-c id{sep} res=0 exe=/bin/bash'
    kept, per, main = cbds.main_container([line, f'6 0 9 x 9 read < c0ffee no-separators'], proc=True)
    assert main == 'c0ffee' and per['<malformed>'] == 1
    assert kept == ['5 0 9 stats 9 execve < _sname=bash _pname=apache2 _exe=/bin/bash _buflen= _pargs=-c%20id res=0 exe=/bin/bash']
    assert cbds.FORMAT_PROC.count(sep) == 6 and cbds.FORMAT_PROC.startswith('*') and '%proc.cmdline' in cbds.FORMAT_PROC


def test_attack_events_are_processes_absent_from_normal_training(tmp_path):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
    import cbds_attack_events as ae
    path = tmp_path / 'CB-DS.zip'
    normal = ['1000000000 0 1 apache2 1 read > ', '2000000000 0 1 bash 1 read > ']
    attack = ['3000000000 0 1 apache2 1 read > ', '4000000000 0 2 docker 2 clone > ', '5000000000 0 1 bash 1 read > ',
              '6000000000 0 3 mknod 3 mknod > ']
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr('CB-DS/training/normal_1.zip', cbds.inner_zip('normal_1', normal, None))
        z.writestr('CB-DS/test/normal/normal_2.zip', cbds.inner_zip('normal_2', ['1 0 1 zzz 1 read > '], None))
        z.writestr('CB-DS/test/normal_and_attack/M-MKNOD_1.zip', cbds.inner_zip('M-MKNOD_1', attack, 'M-MKNOD'))
    names, out, counts = ae.label(path)
    assert names == ['apache2', 'bash'] and list(out) == ['M-MKNOD_1']
    assert out['M-MKNOD_1'].tolist() == [4.0, 6.0] and counts['M-MKNOD_1'] == dict(events=4, attack_events=2)
