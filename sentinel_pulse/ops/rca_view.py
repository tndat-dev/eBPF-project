"""RCA cases as operator-facing views for the alert bridge (RCA integration, 30/10).

The RCA service writes ``<case_id>.json`` (evidence tree) and ``<case_id>.md`` into its ``cases/`` directory; the
case id of the first trigger of an alert episode equals the bridge's episode id. This module only reads those files:

- ``summarize``: the facts an operator needs first (top suspect, its reasons and binary, security operations,
  network destinations, probe-only label) and a triage class used for alert routing:

  ``security_operation``  a suspect performed a credential / namespace / mount / ptrace operation  -> notify now
  ``probe_only``          every exec in the window was a Kubernetes probe of the pod spec          -> dashboard
  ``new_binary``          the top suspect is a new or unknown binary, no security operation        -> dashboard
  ``other``               anything else                                                            -> dashboard

  The class is a delivery decision only: the case, the detector's decision and every evaluation metric stay as
  they are (a probe-only alert is still counted as an alert).
- ``CaseIndex``: incremental scan of the cases directory (parse each file once), newest first.
- ``render_html`` / ``case_svg``: a static English page per case and the tree drawing of
  ``scripts/analysis/rca_case_graph.py`` (Graphviz ``dot``, when installed).
"""
# Đọc case RCA (JSON/Markdown) để bridge gắn chú thích vào alert và hiển thị trang /cases (HTML, JSON cho Grafana, SVG).
from __future__ import annotations

import html
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading

from ..rca.focus import focus

CASE_ID = re.compile(r'^[0-9a-f]{24}$')
NOTIFY = {'security_operation': 'immediate', 'probe_only': 'dashboard',
          'new_binary': 'dashboard', 'other': 'dashboard'}
NEW_BINARY = {'novel_binary', 'unknown_binary'}
GRAPH = Path(__file__).resolve().parents[2]/'scripts'/'analysis'/'rca_case_graph.py'


def signal(case):
    return next((n.get('trigger') or {} for n in case.get('nodes', []) if n.get('kind') == 'signal'), {})


def classify(case):
    suspects = case.get('suspects') or []
    if any('security_operation' in (s.get('reasons') or []) for s in suspects):
        return 'security_operation'
    if (case.get('triage') or {}).get('probe_only'):
        return 'probe_only'
    if suspects and NEW_BINARY & set(suspects[0].get('reasons') or []):
        return 'new_binary'
    return 'other'


def summarize(case, base_url=''):
    trig = signal(case)
    suspects = case.get('suspects') or []
    top = suspects[0] if suspects else {}
    cls = classify(case)
    cid = case.get('case_id')
    target, _, workload = str(trig.get('workload_key', '')).partition('/')
    return dict(case_id=cid, created_at=case.get('created_at'), trigger=case.get('trigger_kind'),
                node=trig.get('node_name'), pod_uid=trig.get('pod_uid'), container=trig.get('container_name'),
                target_namespace=target, workload=workload, window_end=trig.get('window_end'),
                rca_class=cls, notify=NOTIFY[cls],
                top_binary=top.get('binary'), top_reasons=list(top.get('reasons') or []), top_score=top.get('score'),
                suspects=len(suspects),
                security_operation_suspects=sum('security_operation' in (s.get('reasons') or []) for s in suspects),
                connections=len(case.get('network_destinations') or []),
                connect_events=case.get('matched_connect_events', 0), flow_events=case.get('matched_flow_events', 0),
                probe_only=bool((case.get('triage') or {}).get('probe_only')),
                follow_up_of=trig.get('follow_up_of'),
                runtime_events=case.get('matched_runtime_events'), evidence=evidence_status(case),
                top_reasons_text=_graph_module().reason_text(top.get('reasons')),
                url=f'{base_url}/cases/{cid}', svg_url=f'{base_url}/cases/{cid}.svg')


def evidence_status(case):
    """'complete', or what the case lacks: an operator must not read an empty case as 'nothing happened'."""
    if not case.get('suspects'):
        return 'no suspects (runtime events missing)'
    if not case.get('matched_runtime_events'):
        return 'no runtime events'
    if (case.get('coverage') or {}).get('query_event_cap_reached'):
        return 'event query cap reached'
    return 'complete'


def alert_annotations(summary):
    """Alertmanager annotations of an alert whose RCA case is ready (all values are strings)."""
    top = summary['top_binary'] or 'none'
    return dict(rca_class=summary['rca_class'], rca_notify=summary['notify'], rca_top_suspect=str(top),
                rca_top_reasons=', '.join(summary['top_reasons']) or 'none', rca_top_score=str(summary['top_score']),
                rca_security_operation_suspects=str(summary['security_operation_suspects']),
                rca_connections=str(summary['connections']), rca_probe_only=str(summary['probe_only']).lower(),
                rca_url=summary['url'], rca_tree_svg=summary['svg_url'],
                rca_summary=f"top suspect {top} ({', '.join(summary['top_reasons']) or 'no reason'}); "
                            f"{summary['connections']} network destinations; class {summary['rca_class']}")


class CaseIndex:
    """Summaries of the case files in ``directory``; each file is parsed once (by name and mtime)."""

    def __init__(self, directory, base_url='', limit=2000):
        self.dir, self.base_url, self.limit = Path(directory), base_url, limit
        self.seen, self.lock = {}, threading.Lock()
        # Every case file ever parsed, by name -> mtime, unbounded (a few bytes each). Only the summaries are bounded:
        # before this, a summary evicted by the limit made its file look new again, so each 1 s scan re-parsed every
        # file beyond the limit and blocked the bridge's main loop (pulse-live-final-1119: decision-stream lag p95
        # 0.07 s below 2,000 cases, 3.5 s at 3,000-5,000).
        self.parsed = {}

    def refresh(self):
        if not self.dir.is_dir():
            return []
        new = []
        with os.scandir(self.dir) as entries:
            for e in entries:
                if not e.name.endswith('.json') or not CASE_ID.match(e.name[:-5]):
                    continue
                mtime = e.stat().st_mtime
                previous = self.parsed.get(e.name[:-5])
                if previous == mtime:
                    continue
                try:
                    s = summarize(json.loads(Path(e.path).read_text()), self.base_url)
                except (ValueError, OSError):
                    continue                                     # partially written or removed: next scan
                self.parsed[e.name[:-5]] = mtime
                with self.lock:
                    self.seen[e.name[:-5]] = (mtime, s)
                if previous is None:
                    new.append(s)
        with self.lock:                                          # bounded: drop the oldest summaries
            if len(self.seen) > self.limit:
                for cid, _ in sorted(self.seen.items(), key=lambda kv: kv[1][1]['created_at'] or 0)[:len(self.seen) - self.limit]:
                    del self.seen[cid]
        return new

    def get(self, cid):
        with self.lock:
            hit = self.seen.get(cid)
        return hit[1] if hit else None

    def recent(self, since=None, limit=500):
        with self.lock:
            rows = [s for _, s in self.seen.values() if since is None or (s['created_at'] or 0) >= since]
        return sorted(rows, key=lambda s: s['created_at'] or 0, reverse=True)[:limit]

    def path(self, cid, suffix):
        if not CASE_ID.match(cid or ''):
            return None
        p = self.dir/(cid + suffix)
        return p if p.is_file() else None


_GRAPH = []


def _graph_module():
    if not _GRAPH:
        spec = importlib.util.spec_from_file_location('rca_case_graph', GRAPH)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        _GRAPH.append(module)
    return _GRAPH[0]


LIMITS = {
    'aggregate_anomaly_does_not_prove_process_causality': 'The alert is a window-level anomaly; it does not prove which process caused it.',
    'file_open_write_detail_is_sampled_per_process_1s': 'File open and write details are sampled once per second per process.',
    'kprobes_may_not_observe_syscalls_rejected_before_entry_by_seccomp': 'System calls rejected by seccomp before entry may not be seen.',
    'return_receipt_required_for_success_or_failure': 'Success or failure of an operation is known only when its return was recorded.',
    'namespace_fd_and_ptrace_pid_are_not_fully_resolved_kernel_objects': 'Namespace file descriptors and ptrace targets are not fully resolved.',
    'no_file_content_argv_or_network_payload': 'No file content, command-line arguments or network payload are recorded.',
}


def _svg_fit(svg):
    """The drawing scaled to the page width (Graphviz writes a fixed width/height in pt; the viewBox stays)."""
    text = svg.decode() if isinstance(svg, bytes) else svg
    return re.sub(r'<svg([^>]*?)\swidth="[^"]*"\s+height="[^"]*"', r'<svg\1 style="width:100%;height:auto"', text, count=1)


def suspect_rows(case):
    """Suspects grouped by binary: best rank, pids, highest score, reasons, earliest start relative to the alert."""
    g = _graph_module()
    nodes = {n['id']: n for n in case.get('nodes', [])}
    window_end = signal(case).get('window_end')
    rows = {}
    for s in case.get('suspects') or []:
        if s.get('binary') in (None, 'None') and s.get('pid') in (None, 'None'):
            continue                                     # an unresolved process: nothing an operator can act on
        r = rows.setdefault(s.get('binary'), dict(binary=s.get('binary'), rank=s.get('rank'), pids=[], score=s.get('score'),
                                                  reasons=list(s.get('reasons') or []), start=None))
        r['rank'] = min(r['rank'], s.get('rank')) if r['rank'] is not None and s.get('rank') is not None else r['rank']
        r['pids'].append(s.get('pid'))
        r['score'] = max(r['score'] or 0, s.get('score') or 0)
        r['reasons'] += [x for x in s.get('reasons') or [] if x not in r['reasons']]
        start = g.iso_seconds((nodes.get(s.get('process')) or {}).get('start_time'))
        if start is not None and (r['start'] is None or start < r['start']):
            r['start'] = start
    out = sorted(rows.values(), key=lambda r: r['rank'] if r['rank'] is not None else 99)
    for r in out:
        r['when'] = g.relative_text(r['start'], window_end)
        r['reasons_text'] = g.reason_text(r['reasons'])
    return out


def case_svg(case_path: Path, cache_dir: Path, focused: bool = False):
    """SVG drawing of one case, cached next to the bridge's output; None when Graphviz is not installed. focused: only the
    part around the first suspect (rca/focus.py), the whole tree when the case has no suspect."""
    if shutil.which('dot') is None:
        return None
    cache_dir.mkdir(parents=True, exist_ok=True)
    out = cache_dir/(case_path.stem + ('.focus.svg' if focused else '.svg'))
    if not out.exists() or out.stat().st_mtime < case_path.stat().st_mtime:
        case = json.loads(case_path.read_text())
        if focused and case.get('suspects'):
            case = focus(case, case['suspects'])
        dot = _graph_module().to_dot(case)
        tmp = out.with_suffix('.svg.tmp')
        subprocess.run(['dot', '-Tsvg', '-o', str(tmp)], input=dot.encode(), check=True, timeout=30)
        os.replace(tmp, out)
    return out.read_bytes()


STYLE = """body{font-family:Arial,sans-serif;margin:24px;color:#111;max-width:1400px}
table{border-collapse:collapse;margin:8px 0}td,th{border:1px solid #bbb;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f2f2f2}.svg{border:1px solid #ddd;overflow:auto}.warn{background:#fff3cd;border:1px solid #e0b100;padding:8px 12px}
.top td{background:#fdecee}.incomplete td{background:#fff3cd}form input,form select{margin-right:8px}code{font-size:90%}"""


def render_html(summary, case, svg=None):
    e = html.escape
    g = _graph_module()
    trig = signal(case)
    created, window_end = summary.get('created_at'), trig.get('window_end')
    after = f" ({created - float(window_end):.1f} s after the alert window)" if created and window_end else ''
    groups = suspect_rows(case)
    rows = ''.join(f"<tr class=\"{'top' if i == 0 else ''}\"><td>{r['rank']}</td><td><code>{e(str(r['binary']))}</code></td>"
                   f"<td>{len(r['pids'])}: {e(', '.join(str(p) for p in r['pids'][:5]))}{' …' if len(r['pids']) > 5 else ''}</td>"
                   f"<td>{e(r['when'] or '-')}</td><td>{r['score']}</td><td>{e(r['reasons_text'])}</td></tr>"
                   for i, r in enumerate(groups[:12]))
    facts = ''.join(f'<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>' for k, v in (
        ('Workload', f"{summary['target_namespace']}/{summary['workload']}"),
        ('Node / container', f"{summary['node']} / {summary['container']}"),
        ('Alert window ended', g.clock(window_end)), ('Case built', g.clock(created) + after),
        ('Triage class', f"{summary['rca_class']} (notify: {summary['notify']})"),
        ('Evidence', summary.get('evidence') or evidence_status(case)),
        ('Network destinations', summary['connections']),
        ('Events', ', '.join(f'{k} {v}' for k, v in sorted((case.get('event_categories') or {}).items())) or 'none'),
        ('Follow-up of', summary['follow_up_of'] or '-'), ('Case id', summary['case_id'])))
    status = summary.get('evidence') or evidence_status(case)
    warning = ('' if status == 'complete' else
               f'<p class="warn"><b>Incomplete evidence: {e(status)}.</b> The RCA did not keep the process events of this '
               'alert (for example when its event ring was full at high load). An empty or short suspect list here does not '
               'mean that nothing ran; check the RCA health panels of the dashboard.</p>')
    drawing = (_svg_fit(svg) if svg else
               '<p>Tree drawing unavailable (Graphviz <code>dot</code> is not installed on the bridge host).</p>')
    limits = ''.join(f'<li>{e(LIMITS.get(x, x.replace("_", " ")))}</li>' for x in case.get('limitations') or [])
    cid = e(summary['case_id'])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>RCA case {cid}</title>
<style>{STYLE}</style></head><body>
<h1>RCA case: {e(summary['workload'] or '')} on {e(summary['node'] or '')}</h1>
<p>Evidence for one alert: association by identity and time, not proven causality; no automatic response was taken.
Raw files: <a href="{cid}.json">JSON (evidence)</a> · <a href="{cid}.md">Markdown</a> · <a href="{cid}.svg">whole tree</a> · <a href="{cid}.focus.svg">focused tree</a> ·
<a href="../cases">recent cases</a></p>{warning}
<table>{facts}</table><h2>Suspects (triage order, not probability)</h2>
<table><tr><th>Rank</th><th>Binary</th><th>Processes (PIDs)</th><th>Started</th><th>Score</th><th>Reasons</th></tr>{rows}</table>
<h2>Evidence tree around the first suspect</h2><p>Its ancestors, descendants, events and objects only. The
<a href="{cid}.svg">whole tree</a> holds everything the container did in the 30 s before the alert.</p>
<div class="svg">{drawing}</div><h2>Limitations recorded in the case</h2><ul>{limits}</ul></body></html>"""


def filter_rows(rows, query):
    """Rows matching the query's workload, node and class (substring, case-insensitive); query is a dict."""
    keep = []
    for r in rows:
        if all((query.get(k) or '').lower() in str(r.get(f) or '').lower()
               for k, f in (('workload', 'workload'), ('node', 'node'), ('class', 'rca_class'))):
            keep.append(r)
    return keep


def render_index(rows, query=None):
    e = html.escape
    g = _graph_module()
    query = query or {}
    shown = filter_rows(rows, query)
    body = ''.join(f"<tr class=\"{'' if r.get('evidence', 'complete') == 'complete' else 'incomplete'}\">"
                   f"<td>{e(g.clock(r['created_at']))}</td><td><a href=\"cases/{r['case_id']}\">open</a></td>"
                   f"<td>{e(r['workload'] or '')}</td><td>{e(r['node'] or '')}</td><td>{e(r['rca_class'])}</td>"
                   f"<td>{e(r['notify'])}</td><td><code>{e(str(r['top_binary'] or '-'))}</code></td>"
                   f"<td>{e(r.get('top_reasons_text') or '')}</td><td>{r.get('suspects', '')}</td>"
                   f"<td>{e(r.get('evidence') or '')}</td></tr>" for r in shown)
    value = lambda k: e(query.get(k) or '')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="30">
<title>Sentinel Pulse RCA cases</title><style>{STYLE}</style></head><body><h1>Recent RCA cases</h1>
<form method="get"><label>Workload <input name="workload" value="{value('workload')}"></label>
<label>Node <input name="node" value="{value('node')}"></label><label>Class <input name="class" value="{value('class')}"></label>
<button type="submit">Filter</button> <a href="?">clear</a> · {len(shown)} of {len(rows)} cases · refreshes every 30 s</form>
<table><tr><th>Created (+07)</th><th>Case</th><th>Workload</th><th>Node</th><th>Class</th><th>Notify</th><th>Top suspect</th>
<th>Reasons</th><th>Suspects</th><th>Evidence</th></tr>{body}</table></body></html>"""
