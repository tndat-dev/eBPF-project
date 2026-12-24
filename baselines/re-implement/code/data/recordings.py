"""Recordings of one scenario archive in the LID-DS 2021 layout (CB-DS.zip is built by data/cbds.py):
<scenario>/training, validation, test/normal, test/normal_and_attack, one inner zip (.sc trace, .json metadata) each.

data/test-recordings.json.gz lists the test recordings that are scored, {scenario: {recording: exploit time s, null for a
normal recording}}: every test recording of CB-DS, and the development part of the 15 LID-DS 2021 scenarios."""
# Đọc bản ghi trong archive, và danh sách bản ghi test được chấm.
import gzip
import hashlib
import io
import json
from pathlib import Path
import zipfile

from baselines.events import parse

TEST = Path(__file__).with_name('test-recordings.json.gz')


def test_recordings(scenario):
    return json.loads(gzip.decompress(TEST.read_bytes()))[scenario]


def read(archive, splits, keep=lambda name: True):
    """events.Recording of the recordings of `splits` ('training', 'validation', 'test-normal', 'test-normal_and_attack')."""
    outer = zipfile.ZipFile(archive)
    for member in sorted(outer.namelist()):
        if not member.endswith('.zip') or member.startswith('__MACOSX'):
            continue
        parts = member.split('/')
        name = parts[-1][:-4]
        if '-'.join(parts[1:-1]) in splits and keep(name):
            inner = zipfile.ZipFile(io.BytesIO(outer.read(member)))
            trace = next(n for n in inner.namelist() if n.endswith('.sc'))
            yield parse(name, inner.read(trace).decode(errors='replace').splitlines())


def read_tests(archive, tests):
    return read(archive, ('test-normal', 'test-normal_and_attack'), tests.__contains__)


def for_stopping(name):
    """One training recording in ten is kept out of training for the early stopping."""
    return int(hashlib.sha256(name.encode()).hexdigest(), 16) % 10 == 0
