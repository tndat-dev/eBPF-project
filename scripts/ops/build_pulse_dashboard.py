#!/usr/bin/env python3
"""Write the Grafana dashboard of the Pulse operational alert path (English; uid sentinel-pulse-alerts).

Panels read the alert bridge's Prometheus metrics (``sentinel_pulse_*``, scraped every 5 s, ``pull_profile="fast"``)
and, for the RCA table, the bridge's ``/cases.json`` through the Infinity datasource (free Grafana plugin
``yesoreyeram-infinity-datasource``, uid ``sentinel-pulse-infinity``, provisioned by
``testbed/k8s/monitoring/sentinel-pulse-infinity-datasource.yaml``). Every case row links to the bridge's case page
and SVG tree.

    python3 scripts/ops/build_pulse_dashboard.py [--bridge http://10.1.16.234:9478] > testbed/k8s/monitoring/sentinel-pulse-dashboard.json
"""
# Sinh dashboard Grafana cho đường cảnh báo (đọc metric của alert bridge).
import argparse
import json

PROM = {'type': 'prometheus', 'uid': '${datasource}'}
INFINITY = {'type': 'yesoreyeram-infinity-datasource', 'uid': 'sentinel-pulse-infinity'}
F = 'pull_profile="fast"'
CLASSES = ('security_operation', 'new_binary', 'probe_only', 'other')


def panel(pid, kind, title, x, y, w, h, targets, description='', unit='short', thresholds=None, **extra):
    """thresholds: [(value or None, color), ...] from the base up; colours the stat background."""
    defaults = dict(unit=unit)
    if kind == 'stat' and unit == 'short':
        defaults['decimals'] = 0
    if thresholds:
        defaults['thresholds'] = dict(mode='absolute', steps=[dict(value=v, color=c) for v, c in thresholds])
        defaults['color'] = dict(mode='thresholds')
        extra.setdefault('options', dict(colorMode='background', graphMode='none'))
    return dict(id=pid, type=kind, title=title, description=description, datasource=extra.pop('datasource', PROM),
                gridPos=dict(x=x, y=y, w=w, h=h), fieldConfig=dict(defaults=defaults, overrides=[]),
                targets=targets, **extra)


def prom(expr, legend='', ref='A', instant=False):
    return dict(refId=ref, expr=expr, legendFormat=legend, instant=instant)


def build(bridge):
    p = []
    p.append(panel(1, 'text', 'How to read this dashboard', 0, 0, 24, 4, [], options=dict(mode='markdown', content=(
        'Sentinel Pulse runs in **shadow mode**: an alert is a preview of the frozen model and policy, never an automatic '
        'response. *Containers alerting* counts open alert episodes. An *episode* on this dashboard is consecutive alerting '
        'windows of one container, ended by a gap of more than 3 s (the bridge\'s delivery unit); the thesis burden merges '
        'alarms less than 15 s apart and counts normal time only, per replica-hour, so the two counts differ. *Immediate* '
        'alerts are RCA cases with a credential, namespace, mount or ptrace operation; the others stay here. '
        '**Info / critical:** every alert is delivered at *info*; it is also *critical* when it is not a session alarm, or when the '
        'container had another session alarm within 5 s. Critical means that it keeps going, not that it is malicious; one-shot '
        'commands and one-shot attacks stay at info. Counts include attack-campaign trials and Kubernetes exec probes. **RCA evidence health** shows when the RCA could '
        'not keep the process events of an alert (its event ring full at high load): such a case is marked *incomplete* '
        'and its short suspect list does not mean that nothing ran. Click a case to open its evidence (association by '
        'identity and time, not proven causality).'))))
    p.append(panel(2, 'stat', 'Alerting now', 0, 4, 4, 4,
                   [prom(f'count(sentinel_pulse_preview_active{{{F},workload=~"$workload",node=~"$node"}}) or vector(0)')]))
    p.append(panel(3, 'stat', 'Episodes', 4, 4, 4, 4,
                   [prom(f'sum(increase(sentinel_pulse_bridge_events_total{{{F},event="episodes_started"}}[$__range]))')]))
    p.append(panel(4, 'stat', 'Immediate', 8, 4, 4, 4,
                   [prom(f'sum(increase(sentinel_pulse_bridge_events_total{{{F},event=~"notifications_.*"}}[$__range])) or vector(0)')],
                   description='Triage alerts routed to the immediate receiver (security operation).',
                   thresholds=[(None, 'green'), (1, 'red')]))
    p.append(panel(5, 'stat', 'p95 push', 12, 4, 4, 4,
                   [prom(f'histogram_quantile(0.95, sum by (le) (increase(sentinel_pulse_alert_delivery_seconds_bucket{{{F},path="push"}}[$__range])))')],
                   unit='s', thresholds=[(None, 'green'), (2, 'orange'), (3, 'red')],
                   description='Target: below 2 s, at most 3 s.'))
    p.append(panel(6, 'stat', 'Streams up', 16, 4, 4, 4,
                   [prom(f'sum(sentinel_pulse_decision_stream_up{{{F}}}) or vector(0)')], description='One per worker node; 3 expected.',
                   thresholds=[(None, 'red'), (3, 'green')]))
    p.append(panel(7, 'stat', 'RCA cases', 20, 4, 4, 4,
                   [prom(f'sum(increase(sentinel_pulse_bridge_events_total{{{F},event=~"rca_cases_.*"}}[$__range])) or vector(0)')]))
    # RCA evidence health (01/12: at peak load the RCA ring dropped the process events of 46 of 137 attack cases)
    p.append(panel(15, 'stat', 'RCA incomplete cases', 0, 8, 6, 4,
                   [prom(f'sum(increase(sentinel_pulse_bridge_events_total{{{F},event="rca_incomplete_evidence"}}[$__range])) or vector(0)')],
                   description='Cases without suspects or without runtime events: their suspect list cannot be trusted.',
                   thresholds=[(None, 'green'), (1, 'orange'), (10, 'red')]))
    p.append(panel(16, 'stat', 'RCA events dropped', 6, 8, 6, 4,
                   [prom(f'sum(increase(sentinel_pulse_rca_count{{{F},name="ring_events_dropped_by_cap"}}[$__range])) or vector(0)')],
                   description='Events the RCA ring dropped because it reached its count cap; network events go first, '
                               'process, credential and file events only when no network event is left.',
                   thresholds=[(None, 'green'), (1, 'orange')]))
    p.append(panel(17, 'stat', 'RCA process drops', 12, 8, 6, 4,
                   [prom(f'sum(increase(sentinel_pulse_rca_count{{{F},name=~"ring_events_dropped_by_cap_(process|credential|file|ptrace)"}}[$__range])) or vector(0)')],
                   description='Process, credential, file or ptrace events dropped: cases in this period may miss their suspects.',
                   thresholds=[(None, 'green'), (1, 'red')]))
    p.append(panel(18, 'stat', 'RCA status age', 18, 8, 6, 4,
                   [prom(f'max(sentinel_pulse_rca_status_age_seconds{{{F}}})')], unit='s',
                   description='Seconds since the RCA service last wrote its status (about every 10 s when healthy).',
                   thresholds=[(None, 'green'), (60, 'orange'), (300, 'red')]))
    # An RCA panel without data means the bridge exports no RCA status. A drop counter exists only after the first
    # drop, so the drop panels read 0 while the RCA status is exported and empty only when it is not (08/12).
    status = f'(0 * max(sentinel_pulse_rca_status_age_seconds{{{F}}}))'
    for x in p:
        if x['id'] in (16, 17, 18):
            x['fieldConfig']['defaults']['mappings'] = [dict(type='special', options=dict(
                match='null', result=dict(text='no RCA status', color='red', index=0)))]
            x['targets'][0]['expr'] = x['targets'][0]['expr'].replace(
                ' or vector(0)', f' or {status}' if x['id'] in (16, 17) else '')
    p.append(panel(19, 'timeseries', 'RCA ring: events dropped per minute, by category', 0, 12, 12, 8,
                   [prom(f'sum by (name) (increase(sentinel_pulse_rca_count{{{F},name=~"ring_events_dropped_by_cap_.*"}}[1m]))',
                         '{{name}}')]))
    p.append(panel(20, 'timeseries', 'RCA ring size (events held)', 12, 12, 12, 8,
                   [prom(f'max(sentinel_pulse_rca_ring_events{{{F}}})', 'events in ring')]))
    p.append(panel(8, 'timeseries', 'Containers alerting, top 10 workloads', 0, 20, 24, 8,
                   [prom(f'topk(10, count by (workload) (sentinel_pulse_preview_active{{{F},workload=~"$workload",node=~"$node"}}))', '{{workload}}')],
                   options=dict(legend=dict(displayMode='table', placement='right', calcs=['max', 'mean']))))
    p[-1]['fieldConfig']['defaults']['custom'] = dict(drawStyle='bars', stacking=dict(mode='normal'), fillOpacity=80)
    lat = []
    for i, (q, path) in enumerate((('0.5', 'push'), ('0.95', 'push'), ('0.5', 'pull-fast'), ('0.95', 'pull-fast'),
                                   ('0.5', 'pull-default'), ('0.95', 'pull-default'))):
        lat.append(prom(f'histogram_quantile({q}, sum by (le) (increase(sentinel_pulse_alert_delivery_seconds_bucket{{{F},path="{path}"}}[30m])))',
                        f'p{int(float(q) * 100)} {path}', chr(65 + i)))
    p.append(panel(9, 'timeseries', 'Preview → webhook latency by path (p50 / p95, trailing 30 min)', 0, 28, 12, 8, lat, unit='s',
                   description='From the decision preview to the webhook receipt; not kernel → recipient.'))
    p.append(panel(10, 'timeseries', 'RCA cases per hour, by triage class', 12, 28, 12, 8,
                   [prom(f'sum(increase(sentinel_pulse_bridge_events_total{{{F},event="rca_cases_{c}"}}[1h]))', c, chr(65 + i))
                    for i, c in enumerate(CLASSES)]))
    p.append(panel(11, 'timeseries', 'Alert episodes per hour (whole cluster)', 0, 36, 12, 8,
                   [prom(f'sum(increase(sentinel_pulse_bridge_events_total{{{F},event="episodes_started"}}[1h]))', 'all episodes (info)'),
                    prom(f'sum(increase(sentinel_pulse_bridge_events_total{{{F},event="episodes_critical"}}[1h]))', 'of which critical', 'B')],
                   description='Every alarm is delivered at info; an episode is critical when its alarm is native, or session alarms of the container came within 5 s (it keeps going).'))
    p.append(panel(12, 'timeseries', 'Immediate notifications per hour, by class', 12, 36, 12, 8,
                   [prom(f'sum(increase(sentinel_pulse_bridge_events_total{{{F},event="notifications_{c}"}}[1h]))', c, chr(65 + i))
                    for i, c in enumerate(('security_operation',))]))
    columns = [('created_at', 'Created', 'timestamp_epoch_s'), ('case_id', 'Case', 'string'), ('rca_class', 'Class', 'string'),
               ('notify', 'Notify', 'string'), ('evidence', 'Evidence', 'string'), ('workload', 'Workload', 'string'),
               ('node', 'Node', 'string'), ('top_binary', 'Top suspect', 'string'), ('top_reasons_text', 'Reasons', 'string'),
               ('suspects', 'Suspects', 'number'), ('connections', 'Network destinations', 'number'), ('svg_url', 'Tree', 'string')]
    table = panel(13, 'table', 'Recent RCA cases (last 6 h; filtered by the workload and node variables)', 0, 44, 24, 12, [dict(
        refId='A', datasource=INFINITY, type='json', source='url', format='table', parser='backend',
        url=f'{bridge}/cases.json?hours=6&workload=${{workload}}&node=${{node}}', url_options=dict(method='GET'),
        columns=[dict(selector=s, text=t, type=k) for s, t, k in columns])], datasource=INFINITY,
        options=dict(showHeader=True, sortBy=[dict(displayName='Created', desc=True)]),
        description='From the alert bridge (/cases.json). Case opens the case page; Tree opens the drawing at full size. '
                    'Evidence other than "complete" means the RCA lost events of this alert.')
    table['transformations'] = [dict(id='organize', options=dict(indexByName={t: i for i, (_, t, _) in enumerate(columns)}))]
    table['fieldConfig']['overrides'] = [
        dict(matcher=dict(id='byName', options='Case'), properties=[dict(id='links', value=[
            dict(title='Open RCA case', url=f'{bridge}/cases/${{__value.raw}}', targetBlank=True)]),
            dict(id='mappings', value=[dict(type='regex', options=dict(pattern='.*', result=dict(text='open case')))])]),
        dict(matcher=dict(id='byName', options='Tree'), properties=[
            dict(id='links', value=[dict(title='Open evidence tree (SVG)', url='${__value.raw}', targetBlank=True)]),
            dict(id='mappings', value=[dict(type='regex', options=dict(pattern='.*', result=dict(text='open tree')))])]),
        dict(matcher=dict(id='byName', options='Notify'), properties=[
            dict(id='custom.cellOptions', value=dict(type='color-background')),
            dict(id='mappings', value=[dict(type='value', options={'immediate': dict(color='red', index=0),
                                                                   'dashboard': dict(color='transparent', index=1)})])]),
        dict(matcher=dict(id='byName', options='Evidence'), properties=[
            dict(id='custom.cellOptions', value=dict(type='color-background')),
            dict(id='color', value=dict(mode='fixed', fixedColor='transparent')),
            dict(id='mappings', value=[dict(type='value', options={'complete': dict(color='transparent', index=0)}),
                                       dict(type='regex', options=dict(pattern='.+', result=dict(color='orange', index=1)))])])]
    p.append(table)
    p.append(panel(14, 'table', 'Pulse alerts firing in Prometheus (pull path)', 0, 56, 24, 8,
                   [prom('ALERTS{alertname="SentinelPulseAnomalyPull",alertstate="firing",path="pull-fast"}', instant=True)],
                   options=dict(showHeader=True)))
    variable = lambda name, label: dict(name=name, label=label, type='query', datasource=PROM, includeAll=True, multi=False,
                                        allValue='.*', current=dict(text='All', value='$__all'), refresh=2, sort=1,
                                        query=dict(query=f'label_values(sentinel_pulse_preview_active, {name})', refId='v'),
                                        definition=f'label_values(sentinel_pulse_preview_active, {name})')
    return dict(uid='sentinel-pulse-alerts', title='Sentinel Pulse – operational alerts and RCA', tags=['sentinel-pulse'],
                timezone='browser', schemaVersion=39, version=3, refresh='10s', time=dict(**{'from': 'now-6h', 'to': 'now'}),
                templating=dict(list=[dict(name='datasource', type='datasource', query='prometheus', label='Prometheus'),
                                      variable('workload', 'Workload'), variable('node', 'Node')]),
                panels=sorted(p, key=lambda x: (x['gridPos']['y'], x['gridPos']['x'])))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--bridge', default='http://10.1.16.234:9478')
    print(json.dumps(build(ap.parse_args().bridge), indent=1, ensure_ascii=False))
