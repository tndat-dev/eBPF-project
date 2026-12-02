#!/usr/bin/env python3
"""Gates on the session branch only (protocol session-phase-v1), on the windows of session_extract.py.

S1a is the deployed path (native alarm, or session part above the pooled threshold). Every candidate keeps the native
alarms and gates the session alarms by the age of the program that made the most surprising event, by its repetition, or
by the call of the surprising events. The S1a row must equal session_stream.py on the same run (--reference).

    session_phase.py --run-root RUN --windows RUN.jsonl.gz --output out.json [--reference session-stream.json[.gz]]
"""
# Gate chỉ trên nhánh session (không chạm dataset): tuổi chương trình, lặp lại, hoặc syscall ý đồ; so với S1a.
import argparse
from collections import defaultdict
import gzip
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import burden_context as bc  # noqa: E402
import live_attribution as la  # noqa: E402

live = la.live
INTENT = {101, 308, 272, 165, 155, 322, 90}       # ptrace, setns, unshare, mount, pivot_root, execveat, chmod
MPROTECT, REPEAT = 10, 5.0
LABELS = ('attack', 'lotl', 'eventgen', 'admin', 'benign', 'control')


def age_of(row, program):
    return row['prog'].get(str(program), [0, 0.0])[1]


def alarming(rows, accept):
    """Ends of the alarm windows of one container: native alarms and the session alarms that accept(row, history) keeps.
    history: {program: [ends of its session alarms so far]} with the current one already added."""
    out, history = [], defaultdict(list)
    for r in sorted(rows, key=lambda r: r['end']):
        ok = r['native']
        if r['pooled'] and r['top']:
            history[r['top'][0][1]].append(r['end'])
            ok = ok or accept(r, history)
        elif r['pooled']:
            ok = True
        if ok:
            out.append(r['end'])
    return out


def candidates():
    out = {'S1a': lambda r, h: True}
    age = lambda d: lambda r, h: age_of(r, r['top'][0][1]) >= d
    def repeat(n):
        return lambda r, h: sum(r['end'] - REPEAT <= e for e in h[r['top'][0][1]]) >= n
    for d in (0.5, 1, 2, 3):
        out[f'P-{d:g}'] = age(d)
    for n in (2, 3, 5):
        out[f'K-{n}'] = repeat(n)
    for d in (1, 2):
        for n in (2, 3):
            out[f'P-{d}+K-{n}'] = lambda r, h, a=age(d), k=repeat(n): a(r, h) and k(r, h)
    out['I'] = lambda r, h: any(c in INTENT or (c == MPROTECT and age_of(r, p) > 1.0) for _, p, c in r['top'])
    return out


def load(path):
    rows, extra = defaultdict(list), {}
    with gzip.open(path, 'rt') as f:
        for line in f:
            r = json.loads(line)
            if 'key' in r:
                rows[tuple(r['key'])].append(r)
            else:
                extra.update(r)
    return rows, extra


def evaluate(rows, extra, trials):
    pair = {t['pair']: t for t in trials if t['label'] == 'attack'}
    hours = extra['replica_seconds'] / 3600
    out = {}
    for name, accept in candidates().items():
        fired = {k: alarming(v, accept) for k, v in rows.items()}
        counts = defaultdict(lambda: [0, 0])
        for t in trials:
            if t['label'] not in LABELS or t['pair'] not in pair:
                continue
            hit = any(t['start'] <= e <= t['start'] + la.HORIZON for e in fired.get(t['key'], ()))
            attack, pad = pair[t['pair']], pair[t['pair']].get('pad') or 0
            names = [f"{t['label']}-pad{pad}"] if pad else [t['label']] + ([f"{t['label']}-primary"] if attack['rate'] in la.PRIMARY else [])
            for n in names:
                counts[n][0] += hit; counts[n][1] += 1
        tail = {k: alarming([r for r in v if r['t']], accept) for k, v in rows.items()}
        episodes = sum(len(bc.episodes(v)) for v in tail.values() if v)
        out[name] = dict(counts={k: list(v) for k, v in sorted(counts.items())}, episodes=episodes, burden=episodes / hours if hours else None)
    return out


def rate(counts, name):
    k, n = counts.get(name, (0, 0))
    return k / n if n else None


def select(result):
    """session-phase-v1: attacks, lotl and event generator >= 95 %; then the lowest harmless-binary rate."""
    keeps = {n: min(rate(r['counts'], 'attack-primary'), rate(r['counts'], 'lotl'), rate(r['counts'], 'eventgen')) for n, r in result.items() if n != 'S1a'}
    ok = [n for n, v in keeps.items() if v >= .95]
    if ok:
        return min(ok, key=lambda n: rate(result[n]['counts'], 'benign')), True
    return max(keeps, key=keeps.get), False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run-root', type=Path, required=True)
    ap.add_argument('--windows', type=Path, required=True)
    ap.add_argument('--reference', type=Path, help='session_stream.py output of the same run: its S1 row must be reproduced')
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    rows, extra = load(a.windows)
    trials = live.load_trials(a.run_root / la.CAMPAIGN)
    result = evaluate(rows, extra, trials)
    doc = dict(schema='session-phase-v1', protocol='sentinel_pulse/protocol/session-phase-v1.json', run=str(a.run_root),
               replica_hours=extra['replica_seconds'] / 3600, candidates=result)
    if a.reference:
        ref = json.load(gzip.open(a.reference, 'rt') if a.reference.suffix == '.gz' else a.reference.open())
        s1 = result['S1a']
        doc['reference_differences'] = {k: (v['S1']['k'], s1['counts'].get(k)) for k, v in ref['intervals'].items()
                                        if s1['counts'].get(k) != [v['S1']['k'], v['S1']['n']]}
        doc['reference_episodes'] = (ref['burden']['systems']['S1']['episodes'], s1['episodes'])
    doc['selected'], doc['keeps_attacks'] = select(result)
    a.output.write_text(json.dumps(doc, indent=1, default=float))
    for n, r in result.items():
        c = r['counts']
        print(f"{n:8s} " + ' '.join(f"{k}={c[k][0]}/{c[k][1]}" for k in ('attack-primary', 'lotl', 'eventgen', 'benign', 'admin', 'control') if k in c) + f" burden={r['burden']:.3f}")
    print(json.dumps({k: doc.get(k) for k in ('selected', 'keeps_attacks', 'reference_differences', 'reference_episodes')}))


if __name__ == '__main__':
    main()
