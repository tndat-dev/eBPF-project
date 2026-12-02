#!/usr/bin/env python3
"""Pointing RCA at the program that made the alarm (protocol rca-attribution-v1), offline on saved cases.

C0 is the stored ranking. C1 puts the processes whose command name is the program of the most surprising session event of
the trigger window first (windows and program names of session_extract.py); C2 the processes started in the 3 s before the
window end; C3 C1 then C2. Focus F1 / F3 keeps the first 1 / 3 suspect binaries of a ranking with their ancestors,
descendants, events and objects. Truth: the step of the trial that ran when the trigger window ended.

    rca_attribution.py --cases DIR --run-root RUN --windows RUN.jsonl.gz --output out.json [--focus C1-program]
"""
# Nối cảnh báo với chương trình gây ra nó (tên chương trình của cửa sổ kích hoạt) rồi xếp lại nghi phạm và lọc cây RCA.
import argparse
from collections import defaultdict
import glob
import json
import os
from pathlib import Path
import re
import statistics
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_pulse.rca.ranking import started  # noqa: E402
import rca_tree_quality as quality  # noqa: E402
import session_phase as phase  # noqa: E402

STARTED_WITHIN, MATCH = 3.0, 20.0
CANDIDATES = ('C0', 'C1-program', 'C2-window', 'C3-program-window')


def command(binary):
    """The kernel's 15-character command name of an executed path, as the loader prints program names."""
    return re.sub(r'[^A-Za-z0-9._+:@-]', '_', os.path.basename(binary or '')[:15])


def orders(tree, window_end, program):
    """{candidate: suspect rows in the new order}. program: command name of the alarm's program or None."""
    nodes = {n['id']: n for n in tree['nodes']}
    base = sorted(tree.get('suspects', []), key=lambda s: s.get('rank') or 999)
    same = lambda s: program is not None and command(s.get('binary')) == program
    def recent(s):
        t = started(nodes.get(s.get('process'), {}))
        return window_end - STARTED_WITHIN <= t <= window_end
    return {'C0': base, 'C1-program': sorted(base, key=lambda s: not same(s)), 'C2-window': sorted(base, key=lambda s: not recent(s)),
            'C3-program-window': sorted(base, key=lambda s: (not same(s), not recent(s)))}


def rank_of(rows, binary):
    return next((i for i, s in enumerate(rows, 1) if s.get('binary') == binary), None)


def focus(tree, rows, k):
    """The part of the tree around the best-ranked process of the first k suspect binaries."""
    chosen, seen = [], set()
    for s in rows:
        if s.get('binary') not in seen:
            seen.add(s.get('binary')); chosen.append(s.get('process'))
        if len(seen) == k:
            break
    parents, children, out, objects = defaultdict(set), defaultdict(set), defaultdict(set), defaultdict(set)
    for e in tree['edges']:
        if e['relation'] == 'parent_of':
            parents[e['target']].add(e['source']); children[e['source']].add(e['target'])
        elif e['relation'].startswith(('performed_', 'called_', 'sent_')):
            out[e['source']].add(e['target'])
        elif e['relation'] in ('target_object', 'flow_destination', 'attempted_destination'):
            objects[e['source']].add(e['target'])
    def reach(start, step):
        found, stack = set(), [start]
        while stack:
            x = stack.pop()
            if x not in found:
                found.add(x); stack += step[x]
        return found
    procs = set()
    for p in chosen:
        procs |= reach(p, parents) | reach(p, children)
    keep = set(procs)
    for p in procs:
        for act in out[p]:
            keep |= {act} | objects[act]
    keep |= {n['id'] for n in tree['nodes'] if n['kind'] in ('signal', 'container')}
    return dict(tree, nodes=[n for n in tree['nodes'] if n['id'] in keep],
                edges=[e for e in tree['edges'] if e['source'] in keep and e['target'] in keep])


def steps_of(run_root):
    """{(pod, container): [(start, label, trial, binary)]} of every step with an interval."""
    out = defaultdict(list)
    with open(os.path.join(run_root, 'pulse-development-matrix', 'INTERVALS.jsonl')) as f:
        for line in f:
            r = json.loads(line)
            trial, _, label = r['trial_id'].partition(':')
            out[(r['pod_uid'], r['container_name'])].append((float(r['start_at']), label, trial, r.get('binary_path')))
    return {k: sorted(v) for k, v in out.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ('cases', 'run-root', 'windows', 'output'):
        ap.add_argument('--' + k, required=True)
    ap.add_argument('--focus', default='C1-program', choices=CANDIDATES, help='ranking that the focused trees use')
    a = ap.parse_args()
    windows, extra = phase.load(a.windows)
    names = extra['names']
    at = {(k, round(r['end'], 3)): r for k, v in windows.items() for r in v}
    steps = steps_of(a.run_root)
    found = {}
    for path in glob.glob(os.path.join(a.cases, '*.json')):
        tree = json.load(open(path))
        trig = next(n['trigger'] for n in tree['nodes'] if n['kind'] == 'signal')
        key, end = (trig['pod_uid'], trig['container_name']), float(trig['window_end'])
        live_steps = [s for s in steps.get(key, ()) if s[0] <= end <= s[0] + MATCH]
        if not live_steps:
            continue
        start, label, trial, binary = live_steps[-1]
        if (trial, label) in found and found[(trial, label)][0] <= end:
            continue
        found[(trial, label)] = (end, path, key, binary, trig.get('token_alert_stream'))
    result = {c: defaultdict(list) for c in CANDIDATES}
    info, quality_rows = defaultdict(lambda: [0, 0, 0]), {f'{n}-{k}': [] for n in ('whole', 'F1', 'F3') for k in ('case',)}
    for (trial, label), (end, path, key, binary, stream) in found.items():
        if label not in ('attack', 'benign', 'eventgen') or not binary:
            continue
        tree = json.load(open(path))
        row = at.get((key, round(end, 3)))
        program = names.get(str(row['top'][0][1])) if row and row['top'] else None
        info[label][0] += 1; info[label][1] += row is not None; info[label][2] += bool(program)
        ordered = orders(tree, end, program)
        for c, rows in ordered.items():
            result[c][label].append(rank_of(rows, binary))
        kernel = os.path.join(a.run_root, 'pulse-development-matrix', 'trials', f'{int(trial):04d}', 'KERNEL_EVENT.json')
        if label == 'attack' and os.path.exists(kernel):
            pid = json.load(open(kernel))['pid']
            for name, t in (('whole', tree), ('F1', focus(tree, ordered[a.focus], 1)), ('F3', focus(tree, ordered[a.focus], 3))):
                quality_rows[f'{name}-case'].append(dict(quality.measure(t, binary, pid), scenario='x'))
    def table(ranks):
        held = [r for r in ranks if r is not None]
        return dict(cases=len(ranks), absent=len(ranks) - len(held), top1=sum(r == 1 for r in held), top5=sum(r <= 5 for r in held),
                    top1_of_held=sum(r == 1 for r in held) / len(held) if held else None)
    whole = quality_rows['whole-case']
    trees = {}
    for name in ('whole', 'F1', 'F3'):
        rows = quality_rows[f'{name}-case']
        kept = [(w, r) for w, r in zip(whole, rows) if w['root']]
        held = [r for _, r in kept if r['root']]
        trees[name] = dict(cases=len(rows), root_in_whole=len(kept), root_kept=len(held), kept_share=len(held) / len(kept) if kept else None,
                           median_processes=statistics.median(r['processes'] for _, r in kept) if kept else None,
                           median_nodes=statistics.median(r['nodes'] for _, r in kept) if kept else None,
                           precision_process=quality.ratio(held, 'attack_processes', 'processes'),
                           precision_event=quality.ratio(held, 'attack_activity', 'activity'))
    doc = dict(schema='rca-attribution-v1', protocol='sentinel_pulse/protocol/rca-attribution-v1.json', run=a.run_root, focus_ranking=a.focus,
               coverage={k: dict(cases=v[0], window_found=v[1], program_known=v[2]) for k, v in info.items()},
               ranks={c: {l: table(r) for l, r in v.items()} for c, v in result.items()}, trees=trees)
    json.dump(doc, open(a.output, 'w'), indent=1)
    print(json.dumps(doc, indent=1)[:7000])


if __name__ == '__main__':
    main()
