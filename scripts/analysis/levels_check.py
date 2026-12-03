"""Check of session-phase-v1 amendment 2: the levels the alert bridge gives to a run's live decisions must equal L-box of
session_phase.py on the same run.

The live side replays the alarm rows of every worker's decisions.jsonl through the bridge's Levels.observe_row; the
offline side is levels() on the windows of session_extract.py. Windows are compared by (pod, container, window end).
"""
# Kiểm hai mức cảnh báo: mức bridge tính từ decision live phải trùng session_phase.py trên cùng lượt.
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

sys.path[:0] = [str(Path(__file__).resolve().parents[2]), str(Path(__file__).resolve().parent)]
import session_phase as sp  # noqa: E402
from sentinel_pulse.ops.levels import Levels  # noqa: E402


def live_levels(paths):
    """{(pod, container, end): critical} of the alarm rows, in the order of their window ends."""
    rows = []
    for path in paths:
        with open(path, 'rb') as f:
            for line in f:
                if b'candidate_alert_preview' in line:
                    r = json.loads(line)
                    if r.get('candidate_alert_preview') and r.get('status') == 'token-score':
                        rows.append(r)
    levels, out = Levels(), {}
    for r in sorted(rows, key=lambda r: float(r['window_end'])):
        key = (r['pod_uid'], r['container_name'])
        out[(*key, round(float(r['window_end']), 3))] = levels.observe_row(key, r)
    return out


def compare(live, offline):
    both = live.keys() & offline.keys()
    differ = [k for k in both if live[k] != offline[k]]
    return dict(live=len(live), offline=len(offline), both=len(both), only_live=len(live.keys() - offline.keys()),
                only_offline=len(offline.keys() - live.keys()), levels=dict(Counter('critical' if live[k] else 'info' for k in both)),
                different_level=len(differ), examples=[list(k) + [live[k], offline[k]] for k in sorted(differ)[:10]])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run-root', type=Path, required=True)
    ap.add_argument('--windows', type=Path, required=True, help='session_extract.py output')
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    rows, _ = sp.load(a.windows)
    offline = {(*key, round(end, 3)): bool(c) for key, v in sp.levels(rows)['L-box'].items() for end, c in v}
    result = compare(live_levels(sorted(a.run_root.glob('workers/*/segments/*/decisions.jsonl'))), offline)
    a.output.write_text(json.dumps(result, indent=1) + '\n')
    print(json.dumps(result))


if __name__ == '__main__': main()
