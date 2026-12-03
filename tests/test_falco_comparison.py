"""falco-comparison-v1: reading of the alert lines and of the log coverage."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import falco_comparison as fc  # noqa: E402

LINE = ('2026-11-12T13:52:31.699894519Z stdout F 13:52:31.698834897: Notice Unexpected connection to K8s API Server from container | '
        'connection=10.0.2.16:43394->10.96.0.1:443 command=x --a container_id=543935baa8e8 container_name=app k8s_pod_name=pod-0 k8s_ns_name=production')


def test_alert_line_fields():
    a = fc.alert(LINE)
    assert (a['rule'], a['priority'], a['container'], a['pod'], a['namespace']) == (fc.API, 'Notice', '543935baa8e8', 'pod-0', 'production')
    assert abs(a['at'] - 1794491551.699894519) < 1e-3
    assert abs(a['delay'] - 0.001060) < 1e-4
    assert fc.alert('2026-11-12T13:52:31.6Z stdout F Thu Nov 12 13:52:31 2026: Falco initialized') is None
    assert not fc.ARMS['F-no-api'](a) and fc.ARMS['F-any'](a) and not fc.ARMS['F-warning'](a)


def test_coverage_joins_pieces_and_rejects_the_rest():
    spans = [(0, 100), (200, 5000), (90000, 99000)]
    assert fc.covered(spans, 150) and fc.covered(spans, 4900)
    assert not fc.covered(spans, 4990) and not fc.covered(spans, 50000)
