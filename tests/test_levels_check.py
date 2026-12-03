import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'/'analysis'))
import levels_check as lc  # noqa: E402


def _row(end, stream='session', score=2.0, **kw):
    return dict(status='token-score', candidate_alert_preview=True, pod_uid='u', container_name='c', window_end=end,
                token_session_score=score, token_session_threshold=1.0, token_alert_stream=stream, **kw)


def test_live_rows_are_levelled_in_window_order_and_compared(tmp_path):
    rows = [_row(13.0), _row(10.0), _row(30.0), _row(40.0, 'native', 0.5), dict(_row(41.0), candidate_alert_preview=False)]
    path = tmp_path/'decisions.jsonl'; path.write_text(''.join(json.dumps(r)+'\n' for r in rows))
    live = lc.live_levels([path])
    assert live == {('u', 'c', 10.0): False, ('u', 'c', 13.0): True, ('u', 'c', 30.0): False, ('u', 'c', 40.0): True}
    result = lc.compare(live, {**live, ('u', 'c', 30.0): True, ('u', 'c', 99.0): False})
    assert result['different_level'] == 1 and result['only_offline'] == 1 and result['only_live'] == 0
