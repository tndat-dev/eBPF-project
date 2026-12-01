#!/usr/bin/env python3
"""b3-audit-v1 (sentinel_pulse/protocol/b3-audit-v1.json): Kubernetes API audit rules beside the model.

Systems on the trial intervals of one B3 run (an alarm counts when it falls in [start, start + 15 s] of the step):
  M                 the model alone: live alarms of the alert path (arm T of pulse_live_v4)
  R1                any exec into a production pod by an identity outside the operator allow-list
  M_or_R1           M or R1
  M_minus_R2        M with session-stream alarms dropped within 15 s after an operator exec whose command is exactly one
                    of the routine commands of the v6 set (find, grep, sleep, stat, wc as the campaign runs them)
  M_or_R1_minus_R2  both
Per system: recall of the attack steps per attacker identity (operator = stolen operator credentials, leaked-token),
idle control, harmless binary, operator commands (routine and held-out); burden on the normal tail after the campaign
(R1 adds non-operator execs of the tail, R2 drops allow-listed operator execs of the tail); audit coverage and delay.

    b3_audit.py --run-root RUN --audit A1.jsonl [A2.jsonl ...] --output OUT.json
"""
# B3: luật dựa trên audit pods/exec của Kubernetes (ai exec, lệnh gì) đặt cạnh mô hình; so có và không có luật.
import argparse
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
import sys
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_pulse.attack.preview_campaign import ADMIN_SETS  # noqa: E402
from sentinel_pulse.common import open_sealed  # noqa: E402
import burden_context as bc  # noqa: E402
import pulse_live_v4 as live  # noqa: E402

HORIZON = live.HORIZON
SUPPRESS = 15.0
ROUTINE = ('find', 'grep', 'sleep', 'stat', 'wc')
SYSTEMS = ('M', 'R1', 'M_or_R1', 'M_minus_R2', 'M_or_R1_minus_R2')


def parse_audit(line):
    """(time, user, pod, container, command tuple) of one pods/exec audit record in production, else None."""
    row = json.loads(line)
    ref = row.get('objectRef') or {}
    if ref.get('subresource') != 'exec' or ref.get('namespace') != 'production' or row.get('stage') != 'ResponseComplete':
        return None
    query = parse_qsl(urlsplit(row['requestURI']).query)
    ts = datetime.fromisoformat(row['requestReceivedTimestamp'].replace('Z', '+00:00')).timestamp()
    return (ts, row['user']['username'], ref['name'], dict(query).get('container'),
            tuple(v for k, v in query if k == 'command'))


def load_audit(paths):
    """Unique exec records (several API servers may log the same request once each; auditID dedups)."""
    seen, out = set(), []
    for p in paths:
        for line in Path(p).read_text().splitlines():
            if not line.strip():
                continue
            aid = json.loads(line).get('auditID')
            rec = parse_audit(line)
            if rec and aid not in seen:
                seen.add(aid)
                out.append(rec)
    return sorted(out)


def allow_list(names=ROUTINE):
    return {tuple(cmd) for name, cmd in ADMIN_SETS['v6'] if name in names}


def rule_events(audit, pod_uid, operators, allowed):
    """{container key: [times]} of R1 (non-operator execs) and R2 (operator execs of an allow-listed command)."""
    r1, r2 = defaultdict(list), defaultdict(list)
    for ts, user, pod, container, command in audit:
        uid = pod_uid.get(pod)
        if uid is None:
            continue
        key = (uid, container)
        if user not in operators:
            r1[key].append(ts)
        elif command in allowed:
            r2[key].append(ts)
    return r1, r2


def suppressed(alarms, r2):
    """M alarms minus session-stream alarms within SUPPRESS s after an allow-listed operator exec of that container.
    alarms: {key: [(end, stream)]}."""
    out = {}
    for key, rows in alarms.items():
        marks = r2.get(key, ())
        out[key] = [(end, s) for end, s in rows
                    if not (s in ('session', 'mixed') and any(0 <= end - m <= SUPPRESS for m in marks))]
    return out


def hit(times, start):
    return any(start <= t <= start + HORIZON for t in times)


def evaluate(trials, alarms, r1, r2):
    """Per system and label set: [hits, n]; trials carry label, key, start, identity, command."""
    m = {k: [e for e, _ in v] for k, v in alarms.items()}
    m2 = {k: [e for e, _ in v] for k, v in suppressed(alarms, r2).items()}
    systems = dict(M=lambda t: hit(m.get(t['key'], ()), t['start']),
                   R1=lambda t: hit(r1.get(t['key'], ()), t['start']),
                   M_minus_R2=lambda t: hit(m2.get(t['key'], ()), t['start']))
    systems['M_or_R1'] = lambda t: systems['M'](t) or systems['R1'](t)
    systems['M_or_R1_minus_R2'] = lambda t: systems['M_minus_R2'](t) or systems['R1'](t)
    out = defaultdict(lambda: {s: [0, 0] for s in SYSTEMS})
    for t in trials:
        names = [t['label']]
        if t['label'] in ('attack', 'lotl', 'eventgen'):
            names.append(f"{t['label']}-{t['identity']}")
        if t['label'] == 'admin':
            names.append('admin-routine' if t['command'] in ROUTINE else 'admin-held-out')
        for name in names:
            for s in SYSTEMS:
                out[name][s][0] += bool(systems[s](t))
                out[name][s][1] += 1
    return {k: dict(v) for k, v in sorted(out.items())}


def tail_burden(alarms, r1, r2, tail, seconds):
    """Episodes per replica-hour on the normal tail for every system (an R1 exec is one alarm at its time)."""
    hours = sum(seconds.values()) / 3600
    m = {k: [e for e, _ in v if tail[0] <= e < tail[1]] for k, v in alarms.items()}
    m2 = {k: [e for e, _ in v if tail[0] <= e < tail[1]] for k, v in suppressed(alarms, r2).items()}
    rr = {k: [e for e in v if tail[0] <= e < tail[1]] for k, v in r1.items()}
    union = lambda a, b: {k: sorted(a.get(k, []) + b.get(k, [])) for k in set(a) | set(b)}
    per = dict(M=m, R1=rr, M_or_R1=union(m, rr), M_minus_R2=m2, M_or_R1_minus_R2=union(m2, rr))
    out = {}
    for s, times in per.items():
        n = sum(len(bc.episodes(sorted(v))) for v in times.values() if v)
        out[s] = dict(episodes=n, per_replica_hour=n / hours if hours else None)
    return dict(replica_hours=hours, systems=out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run-root', type=Path, required=True)
    ap.add_argument('--audit', type=Path, nargs='+', required=True)
    ap.add_argument('--operators', default='kubernetes-admin')
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    campaign = a.run_root / live.CAMPAIGN
    cfg = json.loads((a.run_root / 'CONFIG.json').read_text())
    rows = [json.loads(l) for l in (campaign / 'INTERVALS.jsonl').read_text().splitlines() if l]
    pod_uid = {r['pod_name']: r['pod_uid'] for r in rows if r.get('pod_name')}
    ident = {r['trial_id']: r.get('exec_identity', 'operator') for r in rows}
    trials = live.load_trials(campaign)
    label_of = {'attack': 'attack', 'lotl': 'lotl', 'eventgen': 'eventgen', 'admin': 'admin', 'benign': 'benign',
                'control': 'control'}
    step = {'attack': 'attack', 'lotl': 'lotl', 'eventgen': 'eventgen', 'admin': 'admin', 'benign': 'benign',
            'control': 'control'}
    for t in trials:
        t['label'] = label_of[t['label']]
        t['identity'] = ident.get(f"{t['pair']}:{step[t['label']]}", 'operator')
    audit = load_audit(a.audit)
    r1, r2 = rule_events(audit, pod_uid, set(a.operators.split(',')), allow_list())
    # live alarms of the alert path (arm T) with their stream
    alarms, seconds = defaultdict(list), defaultdict(float)
    excluded = [live.campaign_span(campaign)]
    tail = (max(float(cfg['selection_end']), excluded[0][1]),
            float(cfg['selection_start']) + float(cfg['seconds']))
    for seg in sorted({p.parent for p in a.run_root.glob('workers/*/segments/*/decisions.jsonl*')}):
        with open_sealed(seg / 'decisions.jsonl') as stream:
            for line in stream:
                line = line.decode() if isinstance(line, bytes) else line
                if '"token-score"' not in line and not any(f'"{s}"' in line for s in live.REPLICA_STATUSES):
                    continue
                row = json.loads(line)
                end = row.get('window_end')
                if end is None:
                    continue
                key = (row['pod_uid'], row['container_name'])
                if 'T' in live.arms_of(row):
                    alarms[key].append((end, row.get('token_alert_stream')))
                if row.get('status') in live.REPLICA_STATUSES and tail[0] <= end < tail[1]:
                    seconds[row['workload_key']] += live.WINDOW_SECONDS
    # audit coverage of the campaign's exec steps (every step but the idle control runs kubectl exec)
    by_key = defaultdict(list)
    for ts, _user, pod, container, _command in audit:
        if pod in pod_uid:
            by_key[(pod_uid[pod], container)].append(ts)
    delays, missing = [], 0
    for t in trials:
        if t['label'] == 'control':
            continue
        d = [ts - t['start'] for ts in by_key.get(t['key'], ()) if -1 <= ts - t['start'] <= 10]
        if d:
            delays.append(min(d))
        else:
            missing += 1
    delays.sort()
    q = lambda p: delays[min(len(delays) - 1, int(p * len(delays)))] if delays else None
    doc = dict(schema='b3-audit-v1', run=str(a.run_root), operators=a.operators.split(','),
               allow_list=[list(c) for c in sorted(allow_list())], audit_records=len(audit),
               audit_users=sorted({u for _, u, *_ in audit}),
               coverage=dict(steps=len(delays) + missing, with_record=len(delays), p50_delay=q(.5), p95_delay=q(.95)),
               intervals=evaluate(trials, dict(alarms), r1, r2),
               burden=tail_burden(alarms, r1, r2, tail, seconds), tail=tail)
    a.output.write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps({k: {s: v[s] for s in SYSTEMS} for k, v in doc['intervals'].items()}))
    print(json.dumps(dict(coverage=doc['coverage'], burden={s: v['per_replica_hour'] for s, v in doc['burden']['systems'].items()})))


if __name__ == '__main__':
    main()
