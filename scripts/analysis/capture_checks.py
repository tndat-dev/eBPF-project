#!/usr/bin/env python3
"""Checks Q1-Q4 of a normal capture (protocol new-cluster-normal-capture-v1), read-only on the run directory.

  Q1 coverage   every workload key has container windows in >= 95 % of the 60 s blocks of the span; blocks without
                windows that have a Kubernetes event of a pod of that workload (start, kill, back-off, probe) are
                counted separately as restart blocks
  Q2 workers    per worker: start, end, completed seconds, frames against 2 per second, largest gap between window
                ends, issue events other than resolver metadata (unit restarts are read with systemctl on the node)
  Q3 regimes    hours per regime from traffic/PHASES.jsonl clipped to the span, against the day plan
  Q4 routine    routine commands attempted and succeeded, per command

Span: [selection_start, selection_start + seconds] of CONFIG.json (as the fit spans of capture 1124); Q1 uses the
complete 60 s blocks before the earliest worker end.

  python3 scripts/analysis/capture_checks.py --run-root /mnt/sentinel-pulse-archive/<run> --output <file.json>
Kiểm Q1-Q4 của một lượt thu normal (chỉ đọc).
"""
import argparse
import collections
import datetime
import glob
import json
import os

PLAN_HOURS = {'night': 5.9, 'steady': 6.5, 'peak': 5.4, 'toolmix': 2.9, 'recovery': 2.7, 'burst': 0.6}
POD_REASONS = {'Started', 'Killing', 'BackOff', 'Unhealthy', 'Created', 'Pulled', 'Scheduled', 'SandboxChanged'}


def lines(path):
    with open(path, 'rb') as handle:
        for raw in handle:
            if raw.strip():
                yield json.loads(raw)


def ts(iso):
    return datetime.datetime.fromisoformat(iso.replace('Z', '+00:00')).timestamp()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run-root', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--block', type=float, default=60.0)
    a = ap.parse_args()
    root = a.run_root.rstrip('/')
    cfg = json.load(open(f'{root}/CONFIG.json'))
    start = float(cfg['selection_start']); end = start + float(cfg['seconds'])
    keys = sorted(cfg['workload_keys'])

    workers, cover = {}, collections.defaultdict(set)
    for wdir in sorted(glob.glob(f'{root}/workers/*')):
        node = os.path.basename(wdir)
        status = json.load(open(f'{wdir}/STATUS.json'))
        ends, issues = set(), collections.Counter()
        for seg in sorted(glob.glob(f'{wdir}/segments/s*')):
            for row in lines(f'{seg}/decisions.jsonl'):
                if row.get('status') != 'container-window':
                    continue
                we = float(row['window_end']); ends.add(round(we, 3))
                if start <= we < end:
                    cover[row['workload_key']].add(int((we - start) // a.block))
            for row in lines(f'{seg}/issues.jsonl'):
                issues[row.get('event', 'unknown')] += 1
        ordered = sorted(ends)
        gaps = [b - p for p, b in zip(ordered, ordered[1:])]
        workers[node] = dict(state=status.get('state'), started_at=status['started_at_unix'],
                             data_end=status['started_at_unix'] + status['completed_seconds'],
                             completed_seconds=status['completed_seconds'], frames=status.get('frames'),
                             frames_expected=round(status['completed_seconds'] * 2), segments=status.get('segments'),
                             status_issues=status.get('issues'), first_window_end=ordered[0], last_window_end=ordered[-1],
                             largest_gap_seconds=round(max(gaps), 3), gaps_over_2s=sum(g > 2 for g in gaps),
                             issue_events={k: v for k, v in issues.items() if k != 'resolver_metadata'},
                             resolver_metadata_events=issues.get('resolver_metadata', 0))

    q1_end = min(min(w['data_end'] for w in workers.values()), end)
    nblocks = int((q1_end - start) // a.block)
    events = [e for e in lines(f'{root}/k8s-events.jsonl') if e.get('kind') == 'Pod' and e.get('reason') in POD_REASONS]
    q1 = {}
    for key in keys:
        ns, rest = key.split('/', 1); owner = rest.split(':', 1)[0]
        have = {b for b in cover.get(key, ()) if b < nblocks}
        missing = sorted(set(range(nblocks)) - have)
        restart = set()
        for e in events:
            if e.get('namespace') != ns or not e.get('name', '').startswith(owner + '-'):
                continue
            t0, t1 = ts(e['first']), ts(e['last'])
            for b in missing:
                bs = start + b * a.block
                if t0 <= bs + a.block and t1 >= bs - a.block:
                    restart.add(b)
        q1[key] = dict(blocks=nblocks, covered=len(have), share=round(len(have) / nblocks, 5),
                       missing=len(missing), missing_with_pod_event=len(restart),
                       share_excluding_restart_blocks=round(len(have) / max(1, nblocks - len(restart)), 5),
                       passes=len(have) / nblocks >= 0.95)

    hours = collections.Counter(); phases = []
    for p in lines(f'{root}/traffic/PHASES.jsonl'):
        s, e = max(float(p['start']), start), min(float(p['end']), end)
        if e > s:
            hours[p['regime']] += (e - s) / 3600
        phases.append(dict(index=p['index'], regime=p['regime'], returncode=p.get('returncode'), state=p.get('state')))
    q3 = {r: dict(hours=round(hours.get(r, 0), 2), plan=PLAN_HOURS.get(r)) for r in sorted(set(hours) | set(PLAN_HOURS))}

    tries, ok, errors = collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter)
    for r in lines(f'{root}/ROUTINE.jsonl'):
        if not start <= float(r['at']) < end:
            continue
        tries[r['command']] += 1
        if r.get('returncode') == 0:
            ok[r['command']] += 1
        else:
            errors[r['command']][f"{r.get('container')}: {(r.get('stderr') or '').strip()[:70]}"] += 1
    q4 = {c: dict(attempted=tries[c], succeeded=ok[c], failures=dict(errors[c])) for c in sorted(tries)}

    out = dict(run=os.path.basename(root), span=[start, end], q1_span=[start, start + nblocks * a.block],
               Q1_coverage=dict(all_pass=all(v['passes'] for v in q1.values()), workloads=q1),
               Q2_workers=workers,
               Q3_regimes=dict(hours=q3, phases=len(phases),
                               phases_not_applied=[p for p in phases if p['returncode'] != 0 or p['state'] != 'applied']),
               Q4_routine=dict(attempted=sum(tries.values()), succeeded=sum(ok.values()), per_command=q4),
               fit_spans=dict(train=[start, start + 0.8 * (end - start)], validation=[start + 0.8 * (end - start), end]))
    with open(a.output, 'w') as handle:
        json.dump(out, handle, indent=1, sort_keys=True)
    print(json.dumps(dict(Q1_all_pass=out['Q1_coverage']['all_pass'],
                          Q1_min=min((v['share'], k) for k, v in q1.items()),
                          Q2={n: (w['state'], w['completed_seconds'], w['frames'], w['largest_gap_seconds'], w['issue_events'])
                              for n, w in workers.items()},
                          Q3={r: v['hours'] for r, v in q3.items()},
                          Q4=(out['Q4_routine']['attempted'], out['Q4_routine']['succeeded']),
                          fit_spans=out['fit_spans']), indent=1))


if __name__ == '__main__':
    main()
