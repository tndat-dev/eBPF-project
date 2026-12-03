"""Parse one Tetragon event stream (stdin, one JSON record per line) into rows for the RCA service (stdout).

One process per stream: at burst the six streams of the three workers carry about 5,900 records/s (23 MB/s, 03/12), more
than the service can parse and store in one process (rca-stream-throughput-v1). Each output line is a JSON header, a tab
and the normalised event; a line without a tab is a notice for the service's counters and issues.
"""
# Tiến trình phân tích một luồng sự kiện Tetragon: đọc JSON thô từ kubectl, chuẩn hoá, ghi dòng gọn cho service.py lưu.
from __future__ import annotations

import json
import os
import sys

from .connect import normalize_connect_event
from .ranking import workload_of
from .runtime_events import normalize_runtime_event
from .tree import event_time


def parse(raw, node, cfg):
    """(header, document) of one production event, {'count' or 'issue': name}, or None; ValueError on a foreign node.
    Kubernetes names of destinations are left to Service.resolve."""
    if raw.get('node_name') != node:
        raise ValueError('sensor node identity mismatch')
    if raw.get('rate_limit_info') is not None or raw.get('process_throttle') is not None:
        return dict(issue='tetragon_rate_limit_or_throttle')
    if cfg['runtime_events']:
        edge = normalize_runtime_event(raw, None, policy_names=cfg['policies'])
    else:
        edge = normalize_connect_event(raw, None, policy_name=cfg['policies'][0])
    if edge is None or edge['source']['namespace'] != 'production':
        return None
    source = edge['source']
    if not source['pod_uid'] or not source['container_name']:
        return dict(count='runtime_missing_identity')
    return dict(hash=edge['raw_event_sha256'], at=event_time(edge['observed_at']), pod=source['pod_uid'],
                container=source['container_name'], category=edge.get('category', 'network'),
                operation=edge.get('operation', 'connect'), binary=source.get('binary'),
                workload=workload_of(source['namespace'], source.get('pod_name'), source['container_name']),
                ), json.dumps(edge, separators=(',', ':'))


def encode(header, document=None):
    # json.dumps escapes tabs and newlines, so the first tab ends the header
    return (json.dumps(header)+('' if document is None else '\t'+document)+'\n').encode()


def convert(line, node, cfg):
    try:
        row = parse(json.loads(line), node, cfg)
    except (ValueError, TypeError, KeyError):
        row = dict(count='invalid_or_unjoinable_events')
    return b'' if row is None else encode(*row) if isinstance(row, tuple) else encode(row)


def main():
    node, cfg = sys.argv[1], json.loads(sys.argv[2])
    buffer = b''
    while chunk := os.read(0, 1024**2):
        *lines, buffer = (buffer+chunk).split(b'\n')
        if len(buffer) > 2*1024**2:
            sys.exit('oversized Tetragon record')           # the service restarts the stream
        out = b''.join(convert(line, node, cfg) for line in lines)
        while out:
            out = out[os.write(1, out):]


if __name__ == '__main__': main()
