"""Can a detector keep up with the syscall stream of a node? (baseline-comparison-v1, question C3 / hypothesis H6)

Three read-only measurements, each on files that already exist:

  rate    syscalls per second of one node and of each container, from the Pulse token windows of a live run
          (field `events` of every `token_window` line of tokens.jsonl.gz: the syscalls the probe saw in that 0.5 s window)
  delay   Pulse scoring delay, from the decisions of a live run: preview_emitted_at - window_end of every scored window
          (time from the window's close to its score); one line per file, so files from the start, middle and end of a
          run show whether the delay grows with run time (a backlog) or not
  uscad   offline scoring throughput of the U-SCAD re-implementation, from its comparison shards
          (test_counts.events / seconds.score, filtering + embedding + model, one job of --threads threads); with
          --node-rate it also prints how many times slower than the node's syscall rate U-SCAD is at --cores cores,
          assuming throughput scales linearly with cores (an estimate, not a measurement)

    python scripts/analysis/realtime_feasibility.py rate  RUN/workers/NODE/segments/s00053/tokens.jsonl.gz
    python scripts/analysis/realtime_feasibility.py delay RUN/workers/NODE/segments/s000{01,50}/decisions.jsonl.gz
    python scripts/analysis/realtime_feasibility.py uscad --node-rate 23390 --threads 6 --cores 3 SHARD.json ...
"""
# Đo xem một bộ phát hiện có theo kịp luồng syscall của một node không: tốc độ syscall thật (rate), độ trễ chấm của
# Pulse theo thời gian chạy (delay), thông lượng chấm của U-SCAD cài lại (uscad). Chỉ đọc file có sẵn.
from __future__ import annotations

import argparse
from collections import Counter
import gzip
import json


def pct(sorted_values, p):
    return sorted_values[min(len(sorted_values) - 1, int(len(sorted_values) * p))]


# Tốc độ syscall: cộng trường events của mọi token_window, theo container và theo cửa sổ 0,5 s của cả node.
def rate(paths):
    for path in paths:
        by_container, by_workload, by_window = Counter(), Counter(), Counter()
        first = last = None
        with gzip.open(path, 'rt') as f:
            for line in f:
                if '"token_window"' not in line:
                    continue
                r = json.loads(line)
                e, end = r['events'], r['window_end']
                by_container[r['cgroup_id']] += e
                by_workload[r['workload_key']] += e
                by_window[round(end * 2)] += e
                first = end if first is None else min(first, end)
                last = end if last is None else max(last, end)
        if first is None:
            print(f'{path}: no token windows')
            continue
        span = last - first + 0.5
        total = sum(by_container.values())
        node = sorted(v * 2 for v in by_window.values())
        rates = sorted(v / span for v in by_container.values())
        print(f'{path}')
        print(f'  span {span:.0f} s, {len(by_container)} containers, node mean {total / span:.0f} syscalls/s')
        print(f'  node per 0.5 s window (as syscalls/s): p50 {pct(node, .5):.0f}  p95 {pct(node, .95):.0f}  max {node[-1]:.0f}')
        print(f'  per container (syscalls/s): min {rates[0]:.1f}  median {pct(rates, .5):.0f}  max {rates[-1]:.0f}')
        for key, v in by_workload.most_common(5):
            print(f'    {key:<60} {v / span:8.0f}/s')


# Độ trễ chấm của Pulse: preview_emitted_at − window_end của mọi cửa sổ đã chấm, mỗi file một dòng.
def delay(paths):
    for path in paths:
        d = []
        with gzip.open(path, 'rt') as f:
            for line in f:
                if '"preview_emitted_at"' not in line:
                    continue
                r = json.loads(line)
                if r.get('window_end') and r.get('preview_emitted_at'):
                    d.append(r['preview_emitted_at'] - r['window_end'])
        if not d:
            print(f'{path}: no scored windows')
            continue
        d.sort()
        print(f'{path}: n={len(d)} p50={pct(d, .5):.3f} p95={pct(d, .95):.3f} p99={pct(d, .99):.3f} max={d[-1]:.3f} s')


# Thông lượng chấm của U-SCAD: sự kiện kiểm thử / giây chấm của mỗi shard; so với tốc độ của node nếu có --node-rate.
def uscad(paths, node_rate, threads, cores):
    events = seconds = 0.0
    for path in paths:
        with open(path) as f:
            r = json.load(f)
        ev, sec, win = r['test_counts']['events'], r['seconds']['score'], r['test_counts']['windows']
        events += ev
        seconds += sec
        print(f'{path}: {ev} events, {win} windows, score {sec:.0f} s -> {ev / sec:.0f} events/s, {1000 * sec / win:.1f} ms/window')
    if seconds:
        through = events / seconds
        print(f'all shards: {through:.0f} events/s at {threads} threads')
        if node_rate:
            at = through * cores / threads
            print(f'at {cores} cores (linear estimate): {at:.0f} events/s; node rate {node_rate:.0f}/s is {node_rate / at:.1f} times that')
            if node_rate > at:
                print(f'backlog: after T s of run a new event waits about {node_rate / at - 1:.1f} x T s')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('rate').add_argument('paths', nargs='+')
    sub.add_parser('delay').add_argument('paths', nargs='+')
    u = sub.add_parser('uscad')
    u.add_argument('paths', nargs='+')
    u.add_argument('--node-rate', type=float, default=0.0)
    u.add_argument('--threads', type=float, default=6.0)
    u.add_argument('--cores', type=float, default=3.0)
    a = ap.parse_args()
    if a.cmd == 'rate':
        rate(a.paths)
    elif a.cmd == 'delay':
        delay(a.paths)
    else:
        uscad(a.paths, a.node_rate, a.threads, a.cores)


if __name__ == '__main__':
    main()
