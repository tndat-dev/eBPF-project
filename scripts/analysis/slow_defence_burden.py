#!/usr/bin/env python3
"""Burden of the accumulated statistic A(30 s, 5) on the normal tail of a live run (protocol slow-attack-defence-live-v1).

    slow_defence_burden.py --run-root RUN --models FIT/token/MODELS.json --reference pulse-live-final.json --output out.json [--jobs 3]
"""
# GÁNH CẢNH BÁO của A(30 s, 5) trên đuôi normal của lượt live: chấm luồng native, ngưỡng fit nửa này đo nửa kia, đếm đợt chưa có cảnh báo hệ thống.
import argparse
from collections import defaultdict, deque
import json
import math
from multiprocessing import Pool
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_pulse.common import open_sealed  # noqa: E402
from sentinel_pulse.detector.token_model import strip  # noqa: E402
import lidds_poisoning as lp  # noqa: E402
import live_attribution as la  # noqa: E402
from native_stream import native_of  # noqa: E402
import rule_intent as ri  # noqa: E402

live, scoring = la.live, lp.scoring
H, K, BLOCK, MIN_BLOCKS = 30.0, 5, 60.0, 100


class Accumulator:
    """A(H, K) of one container: mean of the K highest surprisals of the distinct grams of the last H seconds."""

    def __init__(self):
        self.windows = deque()                             # (window end, [(surprisal, gram)]: K highest distinct grams)

    def add(self, end, grams, surprisal):
        if self.windows and end - self.windows[-1][0] > H:
            self.windows.clear()
        best = sorted(((surprisal(g), g) for g in grams), reverse=True)[:K]
        self.windows.append((end, best))
        while self.windows[0][0] <= end - H:
            self.windows.popleft()
        distinct = {g: s for _, rows in self.windows for s, g in rows}
        return sum(sorted(distinct.values(), reverse=True)[:K]) / K


def segments(worker, lo, hi):
    """tokens files of one worker that may reach into [lo, hi), in order (a file's first window bounds the one before it)."""
    files = sorted(worker.glob('segments/*/tokens.jsonl*'))
    firsts = []
    for f in files:
        with open_sealed(f) as stream:
            firsts.append(next((float(v) for line in stream if (v := la._field(line, 'window_end')) is not None), math.inf))
    return [str(f) for i, f in enumerate(files) if firsts[i] < hi and (i + 1 == len(files) or firsts[i + 1] > lo - H)]


def score_worker(job):
    """{(pod, container): (workload, [(window end, A)])} of one worker's tail."""
    worker, models, lo, hi, spans = job
    lms, memo, state, out, skipped = {}, {}, {}, {}, defaultdict(int)
    for path in segments(Path(worker), lo, hi):
        with open_sealed(Path(path)) as stream:
            for line in stream:
                end = la._field(line, 'window_end')
                if end is None or not lo - H <= float(end) < hi:
                    continue
                row = json.loads(line)
                workload, end = row['workload_key'], float(end)
                if workload not in models:
                    skipped[workload] += 1
                    continue
                if workload not in lms:
                    lms[workload], memo[workload] = la.load_lm(models[workload][0]), {}
                lm, seen = lms[workload], memo[workload]

                def surprisal(g):
                    v = seen.get(g)
                    if v is None:
                        v = seen[g] = -math.log(lm.prob(g))
                    return v
                key = (row['pod_uid'], row['container_name'])
                value = state.setdefault(key, Accumulator()).add(end, {strip(g[:4]) for g in native_of(row['grams'], row['session'])}, surprisal)
                if end >= lo and not live.in_spans(end, spans):
                    out.setdefault(key, (workload, []))[1].append((end, value))
    return out, dict(skipped)


def block_maxima(series):
    best = {}
    for t, v in series:
        b = math.floor(t / BLOCK)
        best[b] = max(best.get(b, 0.0), v)
    return list(best.values())


def alarms_of(scored, middle):
    """Alarms of A on both halves, each half under the threshold fitted on the other; workloads that cannot be decided."""
    halves = {}
    for (pod, name), (workload, series) in scored.items():
        for part in (0, 1):
            halves.setdefault((workload, part), []).append([x for x in series if (x[0] >= middle) == bool(part)])
    cut, undecided = {}, set()
    for workload in {w for w, _ in halves}:
        for part in (0, 1):
            maxima = [m for s in halves.get((workload, 1 - part), []) for m in block_maxima(s)]
            if len(maxima) < MIN_BLOCKS:
                undecided.add(workload)
            else:
                cut[(workload, part)] = scoring.threshold(scoring.trimmed_gumbel(maxima, lp.TRIM), lp.ALPHA)
    out = {}
    for key, (workload, series) in scored.items():
        if workload not in undecided:
            out[key] = [t for t, v in series if v > cut[(workload, int(t >= middle))]]
    return out, undecided, cut


def only(alarms, system, quiet=live.QUIET):
    """Episodes of A (their alarms) without an alarm of the alert path of the same container within `quiet` s."""
    out = {}
    for key, times in alarms.items():
        episodes = []
        for t in sorted(times):
            if episodes and t - episodes[-1][-1] < quiet:
                episodes[-1].append(t)
            else:
                episodes.append([t])
        theirs = np.sort(np.asarray(system.get(key, [])))
        near = lambda t: len(theirs) and np.abs(theirs - t).min() <= quiet
        out[key] = [t for e in episodes if not any(near(t) for t in e) for t in e]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run-root', type=Path, required=True)
    ap.add_argument('--models', type=Path, required=True)
    ap.add_argument('--reference', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--jobs', type=int, default=3)
    ap.add_argument('--reps', type=int, default=10000)
    a = ap.parse_args()
    cfg = json.loads((a.run_root / 'CONFIG.json').read_text())
    normal = (float(cfg['selection_end']), float(cfg['selection_start']) + float(cfg['seconds']))
    spans = [live.campaign_span(a.run_root / live.CAMPAIGN)]
    models = la.load_models(a.models)
    system, seconds, workload_of = defaultdict(list), defaultdict(float), {}
    with Pool(a.jobs) as pool:
        for al, sec, wo in pool.imap_unordered(ri.read_tail_decisions,
                                               [(str(f), *normal, spans) for f in sorted(a.run_root.glob('workers/*/segments/*/decisions.jsonl*'))], chunksize=1):
            for k, v in al.items():
                system[k] += v
            for w, v in sec.items():
                seconds[w] += v
            workload_of.update(wo)
        gate = live.burden(live.episodes_per_workload(system, workload_of, normal, spans), seconds, a.reps)
        ref = json.loads(a.reference.read_text())['arms']['system']['burden']
        ok = gate['episodes'] == ref['episodes'] and abs(gate['replica_hours'] - ref['replica_hours']) < .01
        print('gate', ok, gate, flush=True)
        scored, skipped = {}, defaultdict(int)
        for out, skip in pool.imap_unordered(score_worker, [(str(w), models, *normal, spans) for w in sorted(a.run_root.glob('workers/*'))], chunksize=1):
            scored.update(out)
            for w, n in skip.items():
                skipped[w] += n
    middle = (max(normal[0], spans[0][1]) + normal[1]) / 2       # the tail starts when the campaign ends
    alarms, undecided, cut = alarms_of(scored, middle)
    decided = {w: s for w, s in seconds.items() if any(x[0] == w for x in scored.values()) and w not in undecided}
    owner = {k: v[0] for k, v in scored.items()}
    episodes = lambda al: live.episodes_per_workload(al, owner, normal, spans)
    everything, alone = live.burden(episodes(alarms), decided, a.reps), live.burden(episodes(only(alarms, system)), decided, a.reps)
    doc = dict(schema='slow-attack-defence-live-v1', protocol='sentinel_pulse/protocol/slow-attack-defence-live-v1.json', run=str(a.run_root),
               models=str(a.models), gate=dict(ok=ok, got=gate, stored={k: ref[k] for k in ('episodes', 'replica_hours', 'value')}),
               horizon=H, top=K, windows_scored=sum(len(v[1]) for v in scored.values()), containers=len(scored),
               workloads_without_model={w: n for w, n in skipped.items()}, undecided=sorted(undecided),
               A=everything, A_only=alone, acceptable=bool(ok and alone['value'] is not None and alone['value'] <= .10),
               per_workload={w: dict(replica_hours=decided[w] / 3600, episodes=episodes(alarms).get(w, 0), only=episodes(only(alarms, system)).get(w, 0),
                                     cut=[cut[(w, p)] for p in (0, 1)]) for w in sorted(decided)})
    a.output.write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps({k: doc[k] for k in ('gate', 'A', 'A_only', 'acceptable', 'undecided', 'windows_scored')}, default=float))


if __name__ == '__main__':
    main()
