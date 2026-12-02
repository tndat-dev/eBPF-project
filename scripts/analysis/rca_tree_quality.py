#!/usr/bin/env python3
"""Quality of the RCA evidence tree (protocol rca-tree-quality-v1): entity recall and precision against the process the
trial launched, the process chain to the container runtime, and how far the tree condenses the events it matched.

    rca_tree_quality.py --cases CASES_DIR --run-root RUN --output OUT.json
"""
# Chất lượng cây bằng chứng RCA: tìm thấy process tấn công không, trong cây bao nhiêu là thực thể tấn công, thu gọn bao nhiêu.
import argparse
from collections import defaultdict
import glob
import json
import os
import statistics

RUNTIME = ('containerd-shim', 'runc')
ACTIVITY = ('runtime_event', 'connect_attempt', 'active_flow')


def truth_node(tree, binary, pid):
    """The process entity of the launched binary: same path and host PID (Tetragon numbers a new exec_id after exec)."""
    return next((n for n in tree['nodes'] if n['kind'] == 'process' and n.get('binary') == binary and n.get('pid') == pid), None)


def measure(tree, binary, pid):
    nodes = {n['id']: n for n in tree['nodes']}
    parents, children, forks, doers = defaultdict(set), defaultdict(set), defaultdict(set), defaultdict(set)
    targets = defaultdict(set)
    for e in tree['edges']:
        if e['relation'] == 'parent_of':
            parents[e['target']].add(e['source']); children[e['source']].add(e['target'])
        elif e['relation'] == 'target_object':
            targets[e['source']].add(e['target'])
        elif e['relation'].startswith(('performed_', 'called_', 'sent_')):
            doers[e['target']].add(e['source'])
    for act, sources in doers.items():
        for t in targets[act]:
            if nodes.get(t, {}).get('kind') == 'fork_child':
                for s in sources:
                    forks[s].add(t)
    processes = {i for i, n in nodes.items() if n['kind'] == 'process'}
    activity = {i for i, n in nodes.items() if n['kind'] in ACTIVITY}
    root = truth_node(tree, binary, pid)
    out = dict(root=root is not None, processes=len(processes), activity=len(activity), nodes=len(nodes),
               matched=tree.get('matched_runtime_events'), retained=tree.get('retained_runtime_events'),
               suspect_binaries=len({s.get('binary') for s in tree.get('suspects', [])}))
    if root is None:
        return out
    attack, stack = set(), [root['id']]
    while stack:
        x = stack.pop()
        if x not in attack:
            attack.add(x); stack += children[x]
    up, stack = set(), [root['id']]
    while stack:
        x = stack.pop()
        if x not in up:
            up.add(x); stack += parents[x]
    attack &= processes
    out.update(chain=any(str(nodes.get(x, {}).get('binary') or '').rsplit('/', 1)[-1].startswith(RUNTIME) for x in up),
               child=bool(children[root['id']] & processes or forks[root['id']]),
               attack_processes=len(attack), attack_activity=len({a for a in activity if doers[a] & attack}))
    return out


def share(rows, key):
    return dict(k=sum(bool(r.get(key)) for r in rows), n=len(rows), share=sum(bool(r.get(key)) for r in rows) / len(rows)) if rows else None


def ratio(rows, num, den):
    """Per-case ratio (median, mean) and the ratio of sums; cases with a zero denominator are left out."""
    v = [(r[num], r[den]) for r in rows if r.get(num) is not None and r.get(den)]
    if not v:
        return None
    each = [a / b for a, b in v]
    return dict(n=len(v), median=statistics.median(each), mean=statistics.mean(each), pooled=sum(a for a, _ in v) / sum(b for _, b in v))


def summarise(rows):
    held = [r for r in rows if r['root']]
    ptrace = [r for r in held if r['scenario'] == 'child_ptrace_handshake']
    return dict(cases=len(rows), recall_root=share(rows, 'root'), chain=share(held, 'chain'), child_recall=share(ptrace, 'child'),
                precision_process=ratio(held, 'attack_processes', 'processes'),
                precision_event=ratio(held, 'attack_activity', 'activity'),
                events_per_process=ratio(held, 'matched', 'processes'), events_per_suspect=ratio(held, 'matched', 'suspect_binaries'),
                events_per_node=ratio(held, 'matched', 'nodes'), events_kept=ratio(held, 'retained', 'matched'))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--cases', required=True)
    ap.add_argument('--run-root', required=True)
    ap.add_argument('--output', required=True)
    a = ap.parse_args()
    cfg = json.load(open(os.path.join(a.run_root, 'CONFIG.json')))
    sched = cfg['traffic_schedule'] if cfg.get('traffic_profile') else []
    regime = lambda t: next((p['regime'] for p in sched if p['start'] <= t < p['end']), 'steady-profile')
    index = defaultdict(list)
    for path in glob.glob(os.path.join(a.cases, '*.json')):
        tree = json.load(open(path))
        trig = next(n['trigger'] for n in tree['nodes'] if n['kind'] == 'signal')
        index[(trig['node_name'], trig['pod_uid'], trig['container_name'])].append((float(trig['window_end']), path))
    rows, no_case, no_truth = [], 0, 0
    for d in sorted(glob.glob(os.path.join(a.run_root, 'pulse-development-matrix', 'trials', '*'))):
        if not os.path.exists(os.path.join(d, 'EVALUATION_INPUT.json')):
            continue
        at = json.load(open(os.path.join(d, 'EVALUATION_INPUT.json')))['attack']
        start = float(at['start_at'])
        hits = index.get((at['node_name'], at['pod_uid'], at['container_name']), ())
        found = next((p for w, p in sorted(hits) if start <= w <= start + 20), None)
        if found is None:
            no_case += 1; continue
        if not os.path.exists(os.path.join(d, 'KERNEL_EVENT.json')):
            no_truth += 1; continue
        kernel = json.load(open(os.path.join(d, 'KERNEL_EVENT.json')))
        rows.append(dict(measure(json.load(open(found)), at['binary_path'], kernel['pid']), trial=os.path.basename(d),
                         scenario=at['scenario'], rate=at['rate_per_second'], regime=regime(start)))
    group = lambda key: {v: summarise([r for r in rows if r[key] == v]) for v in sorted({r[key] for r in rows})}
    doc = dict(schema='rca-tree-quality-v1', run=a.run_root, attack_cases=len(rows), trials_without_case=no_case,
               cases_without_kernel_event=no_truth, all=summarise(rows), by_regime=group('regime'), by_scenario=group('scenario'), rows=rows)
    json.dump(doc, open(a.output, 'w'), indent=1)
    print(json.dumps({k: doc[k] for k in ('attack_cases', 'trials_without_case', 'cases_without_kernel_event', 'all')}, indent=1))


if __name__ == '__main__':
    main()
