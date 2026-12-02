"""session_extract: program ages, the surprising events and their programs."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts' / 'analysis'))
import session_extract as sx  # noqa: E402


class LM:
    def prob(self, gram):
        return {1: .5, 2: .01, 3: .1}[gram[-1] >> sx.ss.NR_SHIFT]


g = lambda call, count, prog: [0, 0, 0, call << sx.ss.NR_SHIFT, count, prog]


def test_top_events_count_multiplicity_and_name_the_program():
    top = sx.top_events([g(1, 9, 5), g(2, 1, 7), g(3, 4, 5)], LM())
    assert [(p, c) for _, p, c in top] == [(7, 2), (5, 3), (5, 3)]
    assert sx.top_events([g(2, 1, 7)], LM()) == [[4.6052, 7, 2]]


def test_program_age_restarts_after_a_gap():
    state = {}
    assert sx.ages(state, 'k', [g(1, 3, 5)], 10.0) == {5: [3, 0.0]}
    assert sx.ages(state, 'k', [g(1, 1, 5), g(1, 2, 6)], 11.5) == {5: [1, 1.5], 6: [2, 0.0]}
    assert sx.ages(state, 'k', [g(1, 1, 5)], 14.0) == {5: [1, 0.0]}
