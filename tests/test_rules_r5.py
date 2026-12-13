from datetime import datetime, timedelta

from loganalyzer.rules import r5_access_denied

START = datetime(2026, 11, 15, 9, 30, 0)
SETTINGS = {"threshold": 3, "window_seconds": 120}


def make_event(number, offset, event_type="access_denied", username="guest"):
    return {
        "raw_line_no": number,
        "timestamp": START + timedelta(seconds=offset),
        "source": "file-server",
        "event_type": event_type,
        "username": username,
        "source_ip": "10.0.3.7",
        "message": "Access denied",
    }


def make_denials(offsets, username="guest"):
    return [
        make_event(number, offset, username=username)
        for number, offset in enumerate(offsets, start=2)
    ]


def run_r5(events):
    return r5_access_denied.run(events, SETTINGS)


def test_r5_01_two_denials_give_no_alert():
    assert run_r5(make_denials([0, 60])) == []


def test_r5_02_three_denials_give_one_medium_alert():
    alerts = run_r5(make_denials([0, 20, 40]))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R5"
    assert alerts[0].severity == "Medium"
    assert alerts[0].username == "guest"
    assert alerts[0].event_count == 3


def test_r5_03_four_denials_stay_in_one_alert():
    alerts = run_r5(make_denials([0, 20, 40, 60]))
    assert len(alerts) == 1
    assert alerts[0].event_count == 4


def test_r5_04_window_edge_exactly_120_seconds_alerts():
    assert len(run_r5(make_denials([0, 60, 120]))) == 1


def test_r5_05_window_edge_121_seconds_gives_no_alert():
    assert run_r5(make_denials([0, 60, 121])) == []


def test_r5_06_denials_spread_over_ten_minutes_give_no_alert():
    assert run_r5(make_denials([0, 300, 600])) == []


def test_r5_07_denials_of_different_users_are_not_added_together():
    events = make_denials([0, 20], username="guest")
    events.append(make_event(10, 40, username="intern"))
    assert run_r5(events) == []


def test_r5_08_other_event_types_are_not_counted():
    events = make_denials([0, 20])
    events.append(make_event(10, 40, event_type="login_failed"))
    assert run_r5(events) == []


def test_r5_alert_matches_the_labelled_guest_case():
    alert = run_r5(make_denials([0, 10, 20, 30, 40]))[0]
    assert alert.timestamp == START + timedelta(seconds=40)
    assert alert.source_ip == "10.0.3.7"
    assert alert.event_count == 5
    assert alert.reason == (
        "5 access_denied events for guest within 40 seconds "
        "(threshold: 3 within 120 seconds)"
    )
    assert [e["raw_line_no"] for e in alert.evidence] == [2, 3, 4, 5, 6]


def test_r5_three_denials_over_130_seconds_give_no_alert():
    assert run_r5(make_denials([0, 65, 130], username="intern")) == []
