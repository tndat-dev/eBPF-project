#!/usr/bin/env python3
"""Burden of the window-unit statistics beside A(30 s, 5) on the normal tail of a live run (protocol slow-attack-defence-live-v2).

    slow_units_burden.py --run-root RUN --models FIT/token/MODELS.json --reference pulse-live-final.json --output out.json [--jobs 3]
"""
# GÁNH của A theo cửa sổ (mỗi cửa sổ 0,5 s tính một lần) so với A(30, 5), cùng đuôi normal, cùng mô hình và ngưỡng hai nửa.
import argparse
from collections import defaultdict, deque
import heapq
import json
import math
from multiprocessing import Pool
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import slow_defence_burden as sb  # noqa: E402

la, live, ri = sb.la, sb.live, sb.ri
H = sb.H
CONFIGS = ('gram-K5', 'window-K5', 'window-K10')
V1 = dict(all=174, only=47)


class Windows:
    """Highest surprisal of every window of the last H seconds among the grams that first appear in it."""

    def __init__(self):
        self.order = deque()                               # window ends in the horizon
        self.grams = {}                                    # window end -> grams it owns
        self.best = {}                                     # window end -> highest surprisal of those
        self.where = {}                                    # gram -> window ends that hold it, ascending

    def own(self, end, gram, s):
        self.grams[end].append(gram)
        self.best[end] = max(self.best[end], s)

    def add(self, end, grams, surprisal):
        if self.order and end - self.order[-1] > H:
            self.__init__()
        if not self.order or self.order[-1] != end:
            self.order.append(end)
            self.grams[end], self.best[end] = [], 0.0
        for g in grams:
            seen = self.where.setdefault(g, deque())
            if not seen:
                self.own(end, g, surprisal(g))
            if not seen or seen[-1] != end:
                seen.append(end)
        while self.order[0] <= end - H:                    # the grams of the window that leaves go to the next one that holds them
            old = self.order.popleft()
            for g in self.grams.pop(old):
                seen = self.where[g]
                seen.popleft()
                if seen:
                    self.own(seen[0], g, surprisal(g))
                else:
                    del self.where[g]
            del self.best[old]
        top = heapq.nlargest(10, self.best.values())
        return sum(top[:5]) / 5, sum(top) / 10


def score_worker(job):
    """{(pod, container): (workload, [(window end, value of every config)])} of one worker's tail."""
    worker, models, lo, hi, spans = job
    lms, memo, state, out = {}, {}, {}, {}
    for path in sb.segments(Path(worker), lo, hi):
        with sb.open_sealed(Path(path)) as stream:
            for line in stream:
                end = la._field(line, 'window_end')
                if end is None or not lo - H <= float(end) < hi:
                    continue
                row = json.loads(line)
                workload, end = row['workload_key'], float(end)
                if workload not in models:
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
                by_gram, by_window = state.setdefault(key, (sb.Accumulator(), Windows()))
                grams = {sb.strip(g[:4]) for g in sb.native_of(row['grams'], row['session'])}
                value = (by_gram.add(end, grams, surprisal), *by_window.add(end, grams, surprisal))
                if end >= lo and not live.in_spans(end, spans):
                    out.setdefault(key, (workload, []))[1].append((end, value))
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
    system, seconds, workload_of, scored = defaultdict(list), defaultdict(float), {}, {}
    with Pool(a.jobs) as pool:
        for al, sec, wo in pool.imap_unordered(ri.read_tail_decisions,
                                               [(str(f), *normal, spans) for f in sorted(a.run_root.glob('workers/*/segments/*/decisions.jsonl*'))], chunksize=1):
            for k, v in al.items():
                system[k] += v
            for w, v in sec.items():
                seconds[w] += v
            workload_of.update(wo)
        got = live.burden(live.episodes_per_workload(system, workload_of, normal, spans), seconds, a.reps)
        ref = json.loads(a.reference.read_text())['arms']['system']['burden']
        path_ok = got['episodes'] == ref['episodes'] and abs(got['replica_hours'] - ref['replica_hours']) < .01
        print('gate, alert path', path_ok, got, flush=True)
        for out in pool.imap_unordered(score_worker, [(str(w), models, *normal, spans) for w in sorted(a.run_root.glob('workers/*'))], chunksize=1):
            scored.update(out)
    middle = (max(normal[0], spans[0][1]) + normal[1]) / 2
    owner = {k: v[0] for k, v in scored.items()}
    episodes = lambda al: live.episodes_per_workload(al, owner, normal, spans)
    result = {}
    for i, name in enumerate(CONFIGS):
        alarms, undecided, _ = sb.alarms_of({k: (w, [(t, v[i]) for t, v in s]) for k, (w, s) in scored.items()}, middle)
        decided = {w: s for w, s in seconds.items() if w in set(owner.values()) and w not in undecided}
        everything, alone = episodes(alarms), episodes(sb.only(alarms, system))
        result[name] = dict(all=live.burden(everything, decided, a.reps), only=live.burden(alone, decided, a.reps), undecided=sorted(undecided),
                            per_workload={w: dict(all=everything.get(w, 0), only=alone.get(w, 0)) for w in sorted(decided)})
    v1 = {k: result['gram-K5'][k]['episodes'] for k in V1}
    doc = dict(schema='slow-attack-defence-live-v2', protocol='sentinel_pulse/protocol/slow-attack-defence-live-v2.json', run=str(a.run_root),
               gate=dict(alert_path=path_ok, got=got, gram_K5=v1 == V1, gram_K5_got=v1))
    if path_ok and v1 == V1:                               # no other number without the gate
        new = result['window-K5']['only']
        doc.update(result=result, window_K5_is_the_candidate=bool(new['episodes'] <= V1['only'] and new['value'] <= .10))
    a.output.write_text(json.dumps(doc, indent=1, default=float))
    print(json.dumps({k: ({c: {x: v[c][x] for x in V1} for c in v} if k == 'result' else v) for k, v in doc.items()}, default=float))


if __name__ == '__main__':
    main()
