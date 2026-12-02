#!/usr/bin/env python3
"""Session windows of a finished run, per program, for rca-attribution-v1 and session-phase-v1.

Every window of a trial step's interval [start, start + 20 s], and every alarming window of the normal tail, as one JSON
line: container key, window end, native alarm (S1a + A6), pooled session score and alarm, the three most surprising
session events ([-log p, program hash, call]) and, per program of the window, its event count and its age (seconds since
the program's first event in the container, a gap of more than 2 s starts a new one; state starts anew at a segment).
The last lines hold the program names ({"names": ...}) and the replica-seconds of the tail.

    session_extract.py --run-root RUN --models T3/MODELS.json --fit T3/FIT.json --session-pooled POOL/MODELS.json \
        --alpha-scale a6-scale.json --output out.jsonl.gz [--jobs 6]
"""
# Trích cửa sổ session theo chương trình (điểm, tuổi chương trình, sự kiện bất ngờ nhất) để thử RCA và gate offline.
import argparse
from collections import defaultdict
import gzip
import json
import math
from multiprocessing import Pool
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_pulse.common import open_sealed  # noqa: E402
from sentinel_pulse.detector.token_model import strip  # noqa: E402
import live_attribution as la  # noqa: E402
from native_stream import native_of  # noqa: E402
import rule_intent as ri  # noqa: E402
import session_stream as ss  # noqa: E402

live = la.live
HORIZON, GAP, TOP = 20.0, 2.0, 3


def top_events(session_prog, lm, top=TOP):
    """[[-log p, program, call], ...] of the top most surprising session events, with multiplicity."""
    rows = sorted(((-math.log(lm.prob(strip(g[:4]))), int(g[5]), int(g[3]) >> ss.NR_SHIFT, int(g[4])) for g in session_prog),
                  key=lambda r: (-r[0], -r[3], r[1], r[2]))
    out = []
    for nll, prog, call, count in rows:
        out += [[round(nll, 4), prog, call]] * min(count, top - len(out))
        if len(out) == top:
            break
    return out


def ages(state, key, session_prog, end):
    """{program: [events, age]} and the state update: first event of the current run of each program."""
    events = defaultdict(int)
    for g in session_prog:
        events[int(g[5])] += int(g[4])
    out = {}
    for prog, n in events.items():
        first, last = state.get((key, prog), (end, end))
        first = end if end - last > GAP else first
        state[(key, prog)] = (first, end)
        out[prog] = [n, round(end - first, 3)]
    return out


def read_segment(job):
    path, spans, tail, excluded = job
    pods, rows, names, state = {k[0] for k in spans}, [], {}, {}
    lo, hi = tail
    with open_sealed(Path(path)) as stream:
        for line in stream:
            if line.startswith('{"type":"prog_names"'):
                names.update(json.loads(line)['names'])
                continue
            pod = la._field(line, 'pod_uid')
            end = float(la._field(line, 'window_end'))
            in_tail = lo <= end < hi and not live.in_spans(end, excluded)
            key = (pod, la._field(line, 'container_name'))
            in_interval = pod in pods and any(a <= end <= b for a, b in spans.get(key, ()))
            has_session = '"session_prog":[[' in line
            if not (in_tail or in_interval or has_session):       # the age of a program needs every session window
                continue
            w = json.loads(line)
            if w['workload_key'] not in ss.M['t3']:
                continue
            prog = w.get('session_prog') or []
            age = ages(state, key, prog, end)
            if not (in_tail or in_interval):
                continue
            native = native_of(w['grams'], w.get('session') or [])
            nat = bool(native) and ss.M['lm'][w['workload_key']].window_score(native) > ss.M['native_thr'][w['workload_key']]
            score = ss.M['pooled_lm'].window_score(w['session']) if w.get('session') else 0.0
            pooled = score > ss.M['pooled'][1]
            if in_interval or nat or pooled:
                rows.append(dict(key=list(key), w=w['workload_key'], end=end, i=in_interval, t=in_tail, native=nat, pooled=pooled, score=round(score, 4),
                                 top=top_events(prog, ss.M['pooled_lm']) if prog and (pooled or in_interval) else [],
                                 prog={str(p): v for p, v in age.items()}))
    return rows, names


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ('run-root', 'models', 'fit', 'session-pooled', 'alpha-scale', 'output'):
        ap.add_argument('--' + k, type=Path, required=True)
    ap.add_argument('--branch-alpha', type=float, default=0.0003)
    ap.add_argument('--jobs', type=int, default=6)
    a = ap.parse_args()
    trials = live.load_trials(a.run_root / la.CAMPAIGN)
    spans = defaultdict(list)
    for t in trials:
        spans[t['key']].append((t['start'], t['start'] + HORIZON))
    cfg = json.loads((a.run_root / 'CONFIG.json').read_text())
    excluded = [live.campaign_span(a.run_root / live.CAMPAIGN)]
    tail = (max(float(cfg['selection_end']), excluded[0][1]), float(cfg['selection_start']) + float(cfg['seconds']))
    files = [str(p) for p in sorted(a.run_root.glob('workers/*/segments/*/tokens.jsonl*'))]
    names, n = {}, 0
    args = (a.models, a.fit, a.session_pooled, None, a.branch_alpha, None, a.alpha_scale)
    with gzip.open(a.output, 'wt') as out, Pool(a.jobs, initializer=ss.init, initargs=(args,)) as pool:
        for rows, found in pool.imap_unordered(read_segment, [(f, dict(spans), tail, excluded) for f in files], chunksize=1):
            names.update(found); n += len(rows)
            for r in rows:
                out.write(json.dumps(r, separators=(',', ':')) + '\n')
        out.write(json.dumps(dict(names=names)) + '\n')
        seconds = defaultdict(float)
        decisions = [str(p) for p in sorted(a.run_root.glob('workers/*/segments/*/decisions.jsonl*'))]
        for _, sec, _ in pool.imap_unordered(ri.read_tail_decisions, [(f, tail[0], tail[1], excluded) for f in decisions], chunksize=1):
            for w, v in sec.items():
                seconds[w] += v
        out.write(json.dumps(dict(replica_seconds=sum(seconds.values()), tail=tail)) + '\n')
    print(json.dumps(dict(rows=n, names=len(names), segments=len(files), replica_hours=sum(seconds.values()) / 3600)))


if __name__ == '__main__':
    main()
