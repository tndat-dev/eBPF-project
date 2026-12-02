"""The part of an evidence tree around the first suspects, and the command name that joins a process to its alert
(rca-attribution-v1: run 1128 for the choice, the B3 run for the confirmation)."""
# Cây rút gọn quanh nghi phạm đầu (giữ tổ tiên, con cháu, sự kiện, đối tượng) và tên lệnh 15 ký tự để nối với cảnh báo.
from __future__ import annotations

from collections import defaultdict
import os
import re


def command(binary):
    """The kernel's 15-character command name of an executed path, as the loader prints program names."""
    return re.sub(r'[^A-Za-z0-9._+:@-]', '_', os.path.basename(binary or '')[:15])


def focus(tree, rows, k=1):
    """The tree around the best-ranked process of the first k suspect binaries: signal and container, these processes with
    their ancestors and descendants, and the events, connects, flows and objects of all of them."""
    chosen, seen = [], set()
    for s in rows:
        if s.get('binary') not in seen:
            seen.add(s.get('binary')); chosen.append(s.get('process'))
        if len(seen) == k:
            break
    parents, children, out, objects = defaultdict(set), defaultdict(set), defaultdict(set), defaultdict(set)
    for e in tree['edges']:
        if e['relation'] == 'parent_of':
            parents[e['target']].add(e['source']); children[e['source']].add(e['target'])
        elif e['relation'].startswith(('performed_', 'called_', 'sent_')):
            out[e['source']].add(e['target'])
        elif e['relation'] in ('target_object', 'flow_destination', 'attempted_destination'):
            objects[e['source']].add(e['target'])

    def reach(start, step):
        found, stack = set(), [start]
        while stack:
            x = stack.pop()
            if x not in found:
                found.add(x); stack += step[x]
        return found
    processes = set()
    for p in chosen:
        processes |= reach(p, parents) | reach(p, children)
    keep = set(processes)
    for p in processes:
        for act in out[p]:
            keep |= {act} | objects[act]
    keep |= {n['id'] for n in tree['nodes'] if n['kind'] in ('signal', 'container')}
    return dict(tree, nodes=[n for n in tree['nodes'] if n['id'] in keep],
                edges=[e for e in tree['edges'] if e['source'] in keep and e['target'] in keep])
