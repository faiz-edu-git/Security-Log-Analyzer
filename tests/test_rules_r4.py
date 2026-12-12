from datetime import datetime, timedelta

from loganalyzer.rules import r4_request_burst

START = datetime(2026, 11, 15, 9, 25, 0)
SETTINGS = {"threshold": 8, "window_seconds": 60}


def make_event(number, offset, event_type="data_request", username="tariq"):
    return {
        "raw_line_no": number,
        "timestamp": START + timedelta(seconds=offset),
        "source": "api-gateway",
        "event_type": event_type,
        "username": username,
        "source_ip": "172.16.0.88",
        "message": "Request received",
    }


def make_requests(offsets, username="tariq"):
    return [
        make_event(number, offset, username=username)
        for number, offset in enumerate(offsets, start=2)
    ]


def run_r4(events):
    return r4_request_burst.run(events, SETTINGS)


def test_r4_01_seven_requests_give_no_alert():
    assert run_r4(make_requests([0, 8, 16, 24, 32, 40, 48])) == []


def test_r4_02_eight_requests_give_one_medium_alert():
    alerts = run_r4(make_requests([0, 7, 14, 21, 28, 35, 42, 49]))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R4"
    assert alerts[0].severity == "Medium"
    assert alerts[0].username == "tariq"
    assert alerts[0].event_count == 8


def test_r4_03_nine_requests_stay_in_one_alert():
    alerts = run_r4(make_requests([0, 7, 14, 21, 28, 35, 42, 49, 56]))
    assert len(alerts) == 1
    assert alerts[0].event_count == 9


def test_r4_04_window_edge_exactly_60_seconds_alerts():
    assert len(run_r4(make_requests([0, 10, 20, 30, 40, 50, 55, 60]))) == 1


def test_r4_05_window_edge_61_seconds_gives_no_alert():
    assert run_r4(make_requests([0, 10, 20, 30, 40, 50, 55, 61])) == []


def test_r4_06_requests_spread_over_ten_minutes_give_no_alert():
    assert run_r4(make_requests([0, 90, 180, 270, 360, 450, 540, 600])) == []


def test_r4_07_requests_of_different_users_are_not_added_together():
    events = make_requests([0, 10, 20, 30, 40], username="tariq")
    events += [make_event(20 + i, 5 + i * 10, username="bilal") for i in range(5)]
    assert run_r4(events) == []


def test_r4_08_other_event_types_are_not_counted():
    events = make_requests([0, 8, 16, 24, 32, 40, 48])
    events.append(make_event(30, 52, event_type="login_failed"))
    assert run_r4(events) == []


def test_r4_alert_matches_the_labelled_tariq_case():
    alert = run_r4(make_requests([0, 7, 14, 21, 28, 35, 42, 49]))[0]
    assert alert.timestamp == START + timedelta(seconds=49)
    assert alert.source_ip == "172.16.0.88"
    assert alert.reason == (
        "8 data_request events for tariq within 49 seconds "
        "(threshold: 8 within 60 seconds)"
    )
    assert [e["raw_line_no"] for e in alert.evidence] == [2, 3, 4, 5, 6, 7, 8, 9]
