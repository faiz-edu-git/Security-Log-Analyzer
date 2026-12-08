from datetime import datetime, timedelta

from loganalyzer.windows import find_bursts, seconds_between

START = datetime(2026, 11, 15, 9, 0, 0)


def make_events(offsets):
    """One login_failed event for sara at START plus each offset in seconds."""
    return [
        {
            "raw_line_no": number,
            "timestamp": START + timedelta(seconds=offset),
            "event_type": "login_failed",
            "username": "sara",
        }
        for number, offset in enumerate(offsets, start=2)
    ]


def test_seconds_between():
    events = make_events([0, 90])
    assert seconds_between(events[0], events[1]) == 90.0


def test_no_events_gives_no_bursts():
    assert find_bursts([], 5, 120) == []


def test_one_below_threshold_gives_no_burst():
    assert find_bursts(make_events([0, 15, 30, 45]), 5, 120) == []


def test_at_threshold_gives_one_burst():
    bursts = find_bursts(make_events([0, 15, 30, 45, 60]), 5, 120)
    assert len(bursts) == 1
    assert len(bursts[0]) == 5


def test_above_threshold_stays_in_one_burst():
    bursts = find_bursts(make_events([0, 15, 30, 45, 60, 75]), 5, 120)
    assert len(bursts) == 1
    assert len(bursts[0]) == 6


def test_window_edge_exactly_120_seconds_counts():
    bursts = find_bursts(make_events([0, 30, 60, 90, 120]), 5, 120)
    assert len(bursts) == 1


def test_window_edge_121_seconds_does_not_count():
    assert find_bursts(make_events([0, 30, 60, 90, 121]), 5, 120) == []


def test_events_spread_over_ten_minutes_give_no_burst():
    assert find_bursts(make_events([0, 150, 300, 450, 600]), 5, 120) == []


def test_two_separate_bursts_are_both_found():
    offsets = [0, 15, 30, 45, 60, 1000, 1015, 1030, 1045, 1060]
    bursts = find_bursts(make_events(offsets), 5, 120)
    assert len(bursts) == 2


def test_unsorted_events_are_sorted_first():
    bursts = find_bursts(make_events([60, 0, 45, 15, 30]), 5, 120)
    assert len(bursts) == 1
    assert [e["raw_line_no"] for e in bursts[0]] == [3, 5, 6, 4, 2]


def test_burst_does_not_grow_past_the_window_of_its_first_event():
    offsets = [0, 7, 14, 21, 28, 35, 42, 49, 64]
    bursts = find_bursts(make_events(offsets), 8, 60)
    assert len(bursts) == 1
    assert len(bursts[0]) == 8