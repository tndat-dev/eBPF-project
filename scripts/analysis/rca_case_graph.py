#!/usr/bin/env python3
"""Draw one RCA case (sentinel_pulse/rca case JSON) as a readable graph: Graphviz DOT, and SVG when ``dot`` exists.

Kept: the trigger, the container, every process and its parents (suspect rank and reasons on the process), and the
process lineage. Collapsed, with counts, per process: runtime operations (exec / fork / ptrace / exit ...) and network
evidence (connect attempts and sampled flows) grouped by what the destination resolved to. The drawing adds nothing
to the case: no inference, same identities; it is a view for reading, the JSON stays the evidence.
"""
# Vẽ một case RCA thành đồ thị (Graphviz DOT/SVG).
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import shutil
import subprocess


from datetime import datetime, timedelta, timezone

LOCAL = timezone(timedelta(hours=7))                  # the lab's wall clock (UTC+7)
TEXT = {
    'en': dict(on_container='on container', parent_of='parent of', ops='operations', net='network', parent='(parent process)',
               suspect='suspect #{rank}', unix='Unix socket (local)', probe='kubelet health probe (Istio ambient)',
               node='Node {name} (shared IP, real peer unknown)', loopback='loopback', unmapped='unmapped {addr}',
               more='... {n} more groups', window='alert window ends {t}', triage_probe='every exec was a pod-spec probe',
               triage_mixed='{p} of {n} execs were pod-spec probes', started='started {s} before the alert',
               started_after='started {s} after the alert window'),
    'vi': dict(on_container='trên container', parent_of='cha của', ops='thao tác', net='mạng', parent='(tiến trình cha)',
               suspect='nghi phạm hạng {rank}', unix='socket Unix (cục bộ)', probe='health probe của kubelet (Istio ambient)',
               node='Node {name} (IP dùng chung, peer thật không rõ)', loopback='loopback', unmapped='chưa ánh xạ {addr}',
               more='... {n} nhóm khác', window='cửa sổ báo kết thúc {t}', triage_probe='mọi exec là probe của pod spec',
               triage_mixed='{p}/{n} exec là probe của pod spec', started='chạy {s} trước cảnh báo',
               started_after='chạy {s} sau cửa sổ báo'),
}
REASONS = {
    'en': dict(novel_binary='new binary in this workload', unknown_binary='binary not in the image baseline',
               started_in_window='started in the alert window', spawned_children='spawned child processes',
               failed_syscall='failed system calls', security_operation='credential / namespace / mount / ptrace operation',
               privilege_drop_at_start='dropped privileges at start', alarm_program='made the alert (program of its window)'),
    'vi': dict(novel_binary='binary mới trong workload', unknown_binary='binary ngoài baseline của image',
               started_in_window='bắt đầu trong cửa sổ báo', spawned_children='sinh tiến trình con',
               failed_syscall='syscall thất bại', security_operation='thao tác credential / namespace / mount / ptrace',
               privilege_drop_at_start='hạ quyền khi bắt đầu', alarm_program='chương trình gây ra cảnh báo'),
}


def reason_text(reasons, lang='en'):
    return ', '.join(REASONS[lang].get(r, r.replace('_', ' ')) for r in reasons or [])


def clock(t):
    """Unix seconds as the lab's wall-clock time, or '-'."""
    try:
        return datetime.fromtimestamp(float(t), LOCAL).strftime('%Y-%m-%d %H:%M:%S (+07)')
    except (TypeError, ValueError):
        return '-'


def seconds_text(d):
    return f'{d:.1f} s' if d < 120 else f'{d / 60:.0f} min' if d < 7200 else f'{d / 3600:.1f} h'


def iso_seconds(text):
    """Unix seconds of an ISO time with any number of fraction digits and Z or an offset; None when unparsable."""
    m = re.match(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?$', str(text or ''))
    if not m:
        return None
    base = datetime.fromisoformat(m[1] + ('+00:00' if m[3] in (None, 'Z') else m[3]))
    return base.timestamp() + (float('0.' + m[2]) if m[2] else 0.0)


def relative_text(start, window_end, lang='en'):
    """'started 3.2 s before the alert' from a start time and the alert window end (Unix seconds), or None."""
    if start is None or window_end is None:
        return None
    d = float(window_end) - start
    return TEXT[lang]['started' if d >= 0 else 'started_after'].format(s=seconds_text(abs(d)))


def started_relative(node, window_end, lang='en'):
    return relative_text(iso_seconds(node.get('start_time')), window_end, lang)


def unresolved(node):
    """A process the case could not resolve (no binary and no pid): drawn as nothing, not as 'None'."""
    return node.get('kind') in ('process', 'process_parent') and node.get('binary') in (None, 'None') and node.get('pid') in (None, 'None')


def q(text):
    return '"' + str(text).replace('\\', '\\\\').replace('"', '\\"') + '"'


def destination_group(node, lang='en'):
    t = TEXT[lang]
    k = node.get('kubernetes') or {}
    addr = str(node.get('address'))
    if node.get('family') == 'AF_UNIX':
        return t['unix']
    if k.get('kind') == 'KubeletProbe':
        return t['probe']
    if k.get('kind') == 'Node':
        return t['node'].format(name=k.get('name'))
    if k:
        return f"{k.get('kind')} {k.get('namespace')}/{k.get('name')}"
    if addr.startswith('127.') or addr == '::1':
        return t['loopback']
    return t['unmapped'].format(addr=addr)


def to_dot(case, lang='en'):
    """Graphviz DOT of one case. lang 'en' for the operator pages of the alert bridge, 'vi' for the thesis figures."""
    t = TEXT[lang]
    nodes = {n['id']: n for n in case['nodes']}
    hidden = {n['id'] for n in case['nodes'] if unresolved(n)}
    suspects = {s['process']: s for s in case.get('suspects', [])}
    out = ['digraph rca {', 'rankdir=LR; node [shape=box, fontname="Arial", fontsize=10]; edge [fontsize=9, fontname="Arial"];']
    trigger = next((n.get('trigger', {}) for n in case['nodes'] if n['kind'] == 'signal'), {})
    window_end = trigger.get('window_end')
    label = f"Pulse alert ({case.get('trigger_kind', '')})\n{t['window'].format(t=clock(window_end))}"
    if trigger.get('joint_p') is not None:
        label += f"\njoint p {trigger.get('joint_p')}"
    tr = case.get('triage') or {}
    if tr.get('execs'):
        label += '\n' + (t['triage_probe'] if tr.get('probe_only') else t['triage_mixed'].format(p=tr.get('probe_execs', 0), n=tr.get('execs')))
    out.append(f"signal [shape=octagon, style=filled, fillcolor=\"#fde2e2\", label={q(label)}];")
    ops, net = defaultdict(Counter), defaultdict(Counter)
    for e in case['edges']:
        tgt = nodes.get(e['target'], {})
        if e['source'] in hidden:
            continue
        if e['relation'].startswith('performed_'):
            ops[e['source']][tgt.get('operation') or e['relation'][10:]] += 1
        elif e['relation'] in ('attempted_destination', 'flow_destination'):
            owner = next((x['source'] for x in case['edges'] if x['target'] == e['source']), None)
            if owner not in hidden:
                net[owner][(('connect' if e['relation'] == 'attempted_destination' else 'flow'), destination_group(tgt, lang))] += 1
    for n in case['nodes']:
        if n['id'] in hidden:
            continue
        if n['kind'] == 'container':
            out.append(f"{q(n['id'])} [shape=folder, label={q(n.get('workload_key', '') + chr(10) + 'node ' + n.get('node_name', ''))}];")
            out.append(f"signal -> {q(n['id'])} [label={q(t['on_container'])}];")
        elif n['kind'] in ('process', 'process_parent'):
            s = suspects.get(n['id'])
            label = f"{n.get('binary')}\npid {n.get('pid')}" + ('' if n['kind'] == 'process' else '\n' + t['parent'])
            when = started_relative(n, window_end, lang)
            if when:
                label += '\n' + when
            style = ', style=filled, fillcolor="#f8d7da", penwidth=2' if s and s['rank'] == 1 else (', style=filled, fillcolor="#fff3cd"' if s else '')
            if s:
                label += '\n' + t['suspect'].format(rank=s['rank']) + ': ' + reason_text(s['reasons'], lang)
            out.append(f"{q(n['id'])} [label={q(label)}{style}];")
    for e in case['edges']:
        if e['source'] in hidden or e['target'] in hidden:
            continue
        if e['relation'] == 'parent_of':
            out.append(f"{q(e['source'])} -> {q(e['target'])} [label={q(t['parent_of'])}];")
        elif e['relation'] == 'observed_process_in_container':
            out.append(f"{q(e['source'])} -> {q(e['target'])} [style=dotted, arrowhead=none];")
    for i, (proc, counts) in enumerate(ops.items()):
        out.append(f"ops{i} [shape=note, label={q(', '.join(f'{k} ×{v}' for k, v in counts.most_common()))}];")
        out.append(f"{q(proc)} -> ops{i} [label={q(t['ops'])}];")
    for i, (proc, counts) in enumerate(net.items()):
        lines = [f'{kind} ×{v} → {dest}' for (kind, dest), v in sorted(counts.items(), key=lambda x: -x[1])]
        shown = lines[:12] + ([t['more'].format(n=len(lines) - 12)] if len(lines) > 12 else [])
        out.append(f"net{i} [shape=component, label={q(chr(10).join(shown))}];")
        out.append(f"{q(proc)} -> net{i} [label={q(t['net'])}];")
    out.append('}')
    return '\n'.join(out) + '\n'


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('case', type=Path)
    p.add_argument('--output', type=Path, required=True, help='DOT path; an .svg is written next to it when dot exists')
    p.add_argument('--lang', choices=('en', 'vi'), default='en', help='labels: en (operator pages) or vi (thesis figures)')
    a = p.parse_args()
    dot = to_dot(json.loads(a.case.read_text()), a.lang)
    a.output.write_text(dot)
    if shutil.which('dot'):
        subprocess.run(['dot', '-Tsvg', str(a.output), '-o', str(a.output.with_suffix('.svg'))], check=True)


if __name__ == '__main__':
    main()
