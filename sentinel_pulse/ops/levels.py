"""Alert level of an alarm window (session-phase-v1 amendments 1 and 2, variant L-box).

Every alarm is delivered as 'info'; it is 'critical' when it is not a session alarm (the workload's own process tree, or a
full gram map), or when a session alarm window of the same container ended in the RECENT seconds before it: a one-shot
command or a one-shot attack stays at info, something that keeps going is critical. A level for the operator, never a
suppression.
"""
# Mức cảnh báo: mọi cảnh báo là info; critical khi không phải cảnh báo phiên, hoặc container vừa có cửa sổ báo phiên trong 5 s.
from __future__ import annotations

RECENT = 5.0


class Levels:
    """Session alarm window ends per container; observe() in the order of the window ends."""

    def __init__(self, recent: float = RECENT):
        self.recent, self.ends = recent, {}

    def observe(self, key, end: float, session: bool, other: bool) -> bool:
        """True when the alarm window is critical. session: its session part is above the threshold; other: it alarms for
        another reason (native part, gram-map overflow)."""
        kept = [e for e in self.ends.get(key, ()) if end - self.recent <= e <= end]
        critical = other or (session and bool(kept))
        if session:
            kept.append(end)
        if kept:
            self.ends[key] = kept
        else:
            self.ends.pop(key, None)
        return critical

    def observe_row(self, key, row) -> bool:
        """The same from a token-score decision."""
        score, threshold = row.get('token_session_score'), row.get('token_session_threshold')
        session = score is not None and threshold is not None and score > threshold
        return self.observe(key, float(row['window_end']), session, row.get('token_alert_stream') != 'session')
