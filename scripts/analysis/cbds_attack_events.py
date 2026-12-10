"""CB-DS attack-process labels (amendment 6 of baseline-comparison-v1).

CB-DS has no exploit time and no per-event label: an attack recording holds the E-shop's normal work (apache2) and the
breakout. An event of an attack recording is labelled attack when its process name occurs in no NORMAL training
recording of the archive (on CB-DS: apache2, bash, cat, ls, rm, runc:[2:INIT]). This is a lower bound of the attack's
events: an attack's own bash or cat is not labelled. scripts/analysis/compare_detectors.py --labels counts, for every
arm, the windows that hold at least one labelled event (windows_proc).

    python scripts/analysis/cbds_attack_events.py --archive /var/tmp/cb-ds/archives/CB-DS.zip --out cbds-attack-events.npz
"""
# Nhãn sự kiện tấn công cho CB-DS: sự kiện của process không có tên trong mọi bản ghi normal training.
from __future__ import annotations

import argparse
from collections import Counter
import io
import json
from pathlib import Path
import re
import zipfile

import numpy as np

SPLIT = re.compile(r'^CB-DS/(training|validation|test/normal|test/normal_and_attack)/(.+)\.zip$')


def lines_of(blob):
    inner = zipfile.ZipFile(io.BytesIO(blob))
    sc = next(n for n in inner.namelist() if n.endswith('.sc'))
    return inner.read(sc).decode(errors='replace').splitlines()


def events(lines):
    """(timestamps ns, process names) of the parseable lines (LID-DS 2021 format)."""
    ts, names = [], []
    for line in lines:
        p = line.split(' ', 4)
        if len(p) >= 4 and p[0].isdigit():
            ts.append(int(p[0])); names.append(p[3])
    return np.asarray(ts, np.int64), names


def label(archive: Path):
    """(normal process names, {attack recording: sorted attack-event times s}, per-recording counts)."""
    z = zipfile.ZipFile(archive)
    entries = [(m.group(1), m.group(2), n) for n in z.namelist() if (m := SPLIT.match(n))]
    normal = Counter()
    for split, _, n in entries:
        if split == 'training':
            normal.update(set(events(lines_of(z.read(n)))[1]))
    keep = set(normal)
    out, counts = {}, {}
    for split, name, n in entries:
        if split != 'test/normal_and_attack':
            continue
        ts, names = events(lines_of(z.read(n)))
        mask = np.fromiter((x not in keep for x in names), bool, len(names))
        out[name] = np.sort(ts[mask]) / 1e9
        counts[name] = dict(events=len(ts), attack_events=int(mask.sum()))
    return sorted(keep), out, counts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    a = ap.parse_args()
    names, out, counts = label(a.archive)
    np.savez_compressed(a.out, **out)
    total = sum(c['events'] for c in counts.values()); att = sum(c['attack_events'] for c in counts.values())
    summary = dict(archive=str(a.archive), normal_process_names=names, attack_recordings=len(out),
                   recordings_without_attack_events=sorted(k for k, c in counts.items() if not c['attack_events']),
                   events=total, attack_events=att, recordings=counts)
    Path(f'{a.out}.json').write_text(json.dumps(summary, indent=1))
    print(json.dumps({k: v for k, v in summary.items() if k != 'recordings'}))


if __name__ == '__main__':
    main()
