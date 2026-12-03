#!/usr/bin/env python3
"""Cost of Pulse against load (protocol load-cost-v1).

  ab      one A/B directory per load level (scripts/app_overhead_ab.py --worker-unit): request latency off vs Pulse
          per endpoint, node CPU, worker CPU, events scored and scoring delay of the Pulse blocks
  frames  the final live run's decisions: per frame (node, window end) the events scored and the delay from the window
          end to the last window scored, binned by events per frame

  python3 load_cost.py ab --level 8=/var/tmp/load-cost/r8 ... --decisions-root /mnt/.../pulse-cost-load-1204/workers \
      --output load-cost.json
  python3 load_cost.py frames --workers-root /mnt/.../pulse-live-diurnal-final-1128/workers --output frames.json
"""
# Chi phí của Pulse theo mức tải: (ab) độ trễ request khi tắt/bật cả worker của Pulse ở từng mức req/s, CPU node,
# CPU của unit worker, số sự kiện được chấm; (frames) trên lượt 1128, thời gian từ lúc cửa sổ đóng tới lúc chấm xong
# theo số sự kiện của frame.
import argparse
from collections import defaultdict
import gzip
import json
import multiprocessing
from pathlib import Path
import random
import statistics

SETTLE = 30.0          # requests scheduled in the first 30 s of a block are discarded (as app-overhead-v1)
TIMEOUT = 5.0          # client timeout: requests scheduled in the last 5 s may not have finished at the block end
CORES = 24             # per worker node
DRAWS = 10_000
SATURATED_ERROR_SHARE = 0.01


def quantile(values, q):
    v = sorted(values)
    if not v:
        return None
    pos = q * (len(v) - 1); lo = int(pos); hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (pos - lo)


def read_jsonl(path):
    opener = gzip.open if str(path).endswith('.gz') else open
    with opener(path, 'rt') as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def blocks_of(level_dir):
    return [b for b in read_jsonl(Path(level_dir) / 'blocks.jsonl') if b.get('event') == 'block']


def block_requests(requests, block):
    lo, hi = block['start'] + SETTLE, block['end'] - TIMEOUT
    return [r for r in requests if lo <= r['scheduled'] < hi]


def latency_stats(rows):
    ok = [(r['done'] - r['scheduled']) * 1000 for r in rows if r['status'] == 200]
    return dict(n=len(rows), errors=sum(r['status'] != 200 for r in rows),
                p50=quantile(ok, .5), p95=quantile(ok, .95), p99=quantile(ok, .99))


def paired(rounds, key, seed=0):
    """rounds: [(off_stats, pulse_stats)]; median over rounds of pulse/off - 1, percentile bootstrap CI over rounds."""
    ratios = [p[key] / o[key] - 1 for o, p in rounds if o[key] and p[key]]
    added = [p[key] - o[key] for o, p in rounds if o[key] is not None and p[key] is not None]
    if not ratios:
        return None
    rng = random.Random(seed)
    boots = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(DRAWS))
    return dict(overhead=statistics.median(ratios), ci95=[boots[int(.025 * DRAWS)], boots[int(.975 * DRAWS) - 1]],
                added_ms=statistics.median(added), off_ms=statistics.median(o[key] for o, _ in rounds),
                pulse_ms=statistics.median(p[key] for _, p in rounds), rounds=len(ratios))


def node_cores(block):
    """Busy cores per node over the block (from /proc/stat deltas)."""
    return {h: CORES * n['busy'] / n['total'] for h, n in block['nodes'].items() if n['total']}


def decision_rows(root):
    """token-score rows (node, window_end, events, delay) of every segment under a workers root."""
    for path in sorted(Path(root).glob('*/segments/*/decisions.jsonl*')):
        for d in read_jsonl(path):
            if d.get('status') == 'token-score':
                yield d['node_name'], d['window_end'], d['events'], d['preview_emitted_at'] - d['window_end']


def analyse_level(level_dir, decisions, seed=0):
    blocks = blocks_of(level_dir)
    requests = list(read_jsonl(Path(level_dir) / 'requests.jsonl'))
    by_round = defaultdict(dict)
    for b in blocks:
        by_round[b['round']][b['condition']] = b
    pairs = [(r['off'], r['probe']) for _, r in sorted(by_round.items()) if {'off', 'probe'} <= r.keys()]
    endpoints = sorted({r['endpoint'] for r in requests})
    stats = {}
    for name, pick in [('all', None)] + [(e, e) for e in endpoints]:
        rounds = [tuple(latency_stats([r for r in block_requests(requests, b) if pick is None or r['endpoint'] == pick])
                        for b in pair) for pair in pairs]
        stats[name] = {q: paired(rounds, q, seed) for q in ('p50', 'p95', 'p99')}
    off_rows = [r for o, _ in pairs for r in block_requests(requests, o)]
    pulse_rows = [r for _, p in pairs for r in block_requests(requests, p)]
    err = lambda rows: sum(r['status'] != 200 for r in rows) / len(rows) if rows else None
    cpu_added = defaultdict(list); worker = defaultdict(list); events = defaultdict(list); delays = []
    for o, p in pairs:
        co, cp = node_cores(o), node_cores(p)
        for h in cp:
            cpu_added[h].append(cp[h] - co[h])
        for h, ns in (p.get('probe_cpu_ns') or {}).items():
            if ns is not None:
                worker[h].append(ns / 1e9 / (p['end'] - p['start']))
        lo, hi = p['start'] + SETTLE, p['end']
        inside = [(n, ev, dl) for n, t, ev, dl in decisions if lo <= t < hi]
        per_node = defaultdict(int)
        for n, ev, dl in inside:
            per_node[n] += ev; delays.append(dl)
        for n, ev in per_node.items():
            events[n].append(ev / (hi - lo))
    med = lambda d: {k: statistics.median(v) for k, v in sorted(d.items())}
    off_err = err(off_rows)
    return dict(rate=blocks and next((b['rate'] for b in read_jsonl(Path(level_dir) / 'blocks.jsonl')
                                      if b.get('event') == 'start'), None),
                rounds=len(pairs), latency=stats,
                requests=dict(off=len(off_rows), pulse=len(pulse_rows), off_error_share=off_err,
                              pulse_error_share=err(pulse_rows)),
                saturated=off_err is not None and off_err > SATURATED_ERROR_SHARE,
                node_cores_added=med(cpu_added), worker_cores=med(worker), events_per_second=med(events),
                scoring_delay=dict(windows=len(delays), p50=quantile(delays, .5), p95=quantile(delays, .95)))


def frames_of_segment(path):
    """{(node, window_end): [events, last delay]} of one decisions file."""
    out = {}
    for d in read_jsonl(path):
        if d.get('status') != 'token-score':
            continue
        key = (d['node_name'], d['window_end']); dl = d['preview_emitted_at'] - d['window_end']
        f = out.get(key)
        if f is None:
            out[key] = [d['events'], dl, 1]
        else:
            f[0] += d['events']; f[1] = max(f[1], dl); f[2] += 1
    return out


def bin_frames(frames, bins=10):
    """frames: [(events, delay, windows)] -> rows per events-quantile bin and a least-squares slope (ms per 10,000 events)."""
    frames = sorted(frames)
    n = len(frames); rows = []
    for i in range(bins):
        part = frames[i * n // bins:(i + 1) * n // bins]
        if not part:
            continue
        rows.append(dict(events_min=part[0][0], events_max=part[-1][0], frames=len(part),
                         windows_median=statistics.median(f[2] for f in part),
                         delay_p50=quantile([f[1] for f in part], .5), delay_p95=quantile([f[1] for f in part], .95)))
    mx = statistics.fmean(f[0] for f in frames); my = statistics.fmean(f[1] for f in frames)
    sxx = sum((f[0] - mx) ** 2 for f in frames)
    slope = sum((f[0] - mx) * (f[1] - my) for f in frames) / sxx if sxx else None
    return rows, None if slope is None else slope * 10_000 * 1000


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    a1 = sub.add_parser('ab'); a1.add_argument('--level', action='append', required=True, help='RATE=DIR')
    a1.add_argument('--decisions-root', type=Path, required=True); a1.add_argument('--output', type=Path, required=True)
    a2 = sub.add_parser('frames'); a2.add_argument('--workers-root', type=Path, required=True)
    a2.add_argument('--output', type=Path, required=True); a2.add_argument('--processes', type=int, default=3)
    a = ap.parse_args()
    if a.cmd == 'ab':
        decisions = list(decision_rows(a.decisions_root))
        levels = {}
        for item in a.level:
            rate, path = item.split('=', 1)
            levels[rate] = analyse_level(path, decisions)
        doc = dict(schema='load-cost-v1-ab', protocol='sentinel_pulse/protocol/load-cost-v1.json', levels=levels)
    else:
        paths = sorted(a.workers_root.glob('*/segments/*/decisions.jsonl*'))
        frames = {}
        with multiprocessing.Pool(a.processes) as pool:
            for part in pool.imap_unordered(frames_of_segment, paths):
                for k, v in part.items():      # a frame never spans two segments of one node
                    frames[k] = v
        per_node = defaultdict(list)
        for (node, _), (ev, dl, w) in frames.items():
            per_node[node].append((ev, dl, w))
        rows, slope = bin_frames([f for v in per_node.values() for f in v])
        doc = dict(schema='load-cost-v1-frames', protocol='sentinel_pulse/protocol/load-cost-v1.json',
                   run=str(a.workers_root.parent), segments=len(paths), frames=len(frames), bins=rows,
                   slope_ms_per_10k_events=slope,
                   per_node={n: dict(frames=len(v), events_p50=quantile([f[0] for f in v], .5),
                                     events_p99=quantile([f[0] for f in v], .99),
                                     delay_p50=quantile([f[1] for f in v], .5), delay_p95=quantile([f[1] for f in v], .95))
                             for n, v in sorted(per_node.items())})
    a.output.write_text(json.dumps(doc, indent=1) + '\n')
    print(json.dumps(doc, indent=1)[:4000])


if __name__ == '__main__':
    main()
