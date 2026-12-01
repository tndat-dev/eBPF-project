#!/usr/bin/env python3
"""Why the attack binary is or is not rank 1 in its RCA case: per attack case of one live run, the rank of the fixture
binary, what ranks first when it does not (the trial's own harmless binary, its event-generator binary, a shell of
the living-off-the-land or operator step, another process of the container), the workload, the regime of the traffic
profile at the attack start, the steps of the trial that ran before the attack, and the number of suspects.
Matching of a trial to its case as rca_coverage.py (same container, trigger window ending in [start, start + 20 s]).

    rca_rank_diff.py --cases CASES_DIR --run-root RUN --output OUT.json
"""
# Vì sao binary tấn công có/không đứng hạng 1 trong case RCA: cái gì đứng trên nó, theo workload, chế độ tải, bước trước.
import argparse
from collections import Counter, defaultdict
import glob
import json
import os


def category(binary, trial):
    """Kind of the rank-1 binary relative to the trial's steps."""
    if not binary:
        return 'none'
    if binary == trial.get('attack_binary'):
        return 'attack'
    if 'sentinel-benign' in binary:
        return 'harmless_binary'
    if 'sentinel-eventgen' in binary:
        return 'event_generator'
    if binary.endswith('/sh') or binary.endswith('/bash') or binary.endswith('/dash') or binary.endswith('/ash'):
        return 'shell'
    if os.path.basename(binary) in ('head', 'wc', 'hostname', 'whoami', 'stat', 'find', 'grep', 'printenv', 'sleep', 'ls',
                                    'cat', 'rm'):
        return 'operator_or_lotl_tool'
    return 'other_process'


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--cases', required=True)
    ap.add_argument('--run-root', required=True)
    ap.add_argument('--output', required=True)
    a = ap.parse_args()
    cfg = json.load(open(os.path.join(a.run_root, 'CONFIG.json')))
    sched = cfg.get('traffic_schedule') if cfg.get('traffic_profile') else None
    regime = (lambda t: next((p['regime'] for p in sched if p['start'] <= t < p['end']), None)) if sched else (lambda t: 'steady-profile')
    cases = defaultdict(list)
    for path in glob.glob(os.path.join(a.cases, '*.json')):
        t = json.load(open(path))
        trig = next(n['trigger'] for n in t['nodes'] if n['kind'] == 'signal')
        cases[(trig['node_name'], trig['pod_uid'], trig['container_name'])].append((float(trig['window_end']), t, trig))
    campaign = os.path.join(a.run_root, 'pulse-development-matrix')
    rows = []
    for path in sorted(glob.glob(os.path.join(campaign, 'trials', '*', 'EVALUATION_INPUT.json'))):
        d = json.load(open(path))
        at = d['attack']
        start = float(at['start_at'])
        ident = (at['node_name'], at['pod_uid'], at['container_name'])
        match = next(((w, t, trig) for w, t, trig in sorted(cases.get(ident, ()), key=lambda c: c[0]) if start <= w <= start + 20), None)
        if not match:
            continue
        _, t, trig = match
        suspects = sorted(t.get('suspects', []), key=lambda s: s.get('rank') or 99)
        rank = next((s['rank'] for s in suspects if s.get('binary') == at['binary_path']), None)
        top = suspects[0] if suspects else {}
        order_path = os.path.join(os.path.dirname(path), 'ORDER.json')
        order = json.load(open(order_path)).get('order', []) if os.path.exists(order_path) else []
        before = order[:order.index('attack')] if 'attack' in order else []
        trial = dict(attack_binary=at['binary_path'])
        rows.append(dict(trial=os.path.basename(os.path.dirname(path)), workload=at.get('workload_key') or at.get('workload_controller'),
                         scenario=at.get('scenario'), rate=at.get('rate_per_second'), regime=regime(start), rank=rank,
                         top_binary=top.get('binary'), top_category=category(top.get('binary'), trial),
                         top_reasons=top.get('reasons'), attack_reasons=next((s.get('reasons') for s in suspects if s.get('binary') == at['binary_path']), None),
                         suspects=len(suspects), steps_before=before, follow_up=bool(trig.get('follow_up_of'))))
    n = len(rows)
    share = lambda sel: dict(cases=len(sel), top1=sum(r['rank'] == 1 for r in sel),
                             share=sum(r['rank'] == 1 for r in sel) / len(sel) if sel else None)
    group = lambda key: {k: share([r for r in rows if str(r[key]) == k]) for k in sorted({str(r[key]) for r in rows})}
    not_top = [r for r in rows if r['rank'] != 1]
    doc = dict(schema='rca-rank-diff-v1', run=a.run_root, cases=n, top1=share(rows),
               missing_attack_suspect=sum(r['rank'] is None for r in rows),
               above_attack=dict(Counter(r['top_category'] for r in not_top).most_common()),
               above_attack_binaries=dict(Counter(r['top_binary'] for r in not_top).most_common(15)),
               above_attack_reasons=dict(Counter(','.join(r['top_reasons'] or []) for r in not_top).most_common(10)),
               attack_reasons_when_not_top=dict(Counter(','.join(r['attack_reasons'] or []) for r in not_top).most_common(10)),
               by_workload=group('workload'), by_regime=group('regime'), by_rate=group('rate'), by_scenario=group('scenario'),
               by_follow_up=group('follow_up'),
               by_step_before={s: share([r for r in rows if s in r['steps_before']]) for s in ('admin', 'benign', 'lotl', 'eventgen')},
               suspects_median=sorted(r['suspects'] for r in rows)[n // 2] if n else None, rows=rows)
    json.dump(doc, open(a.output, 'w'), indent=1)
    print(json.dumps({k: v for k, v in doc.items() if k != 'rows'}, indent=1)[:6000])


if __name__ == '__main__':
    main()
