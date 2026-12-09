from datetime import datetime, timedelta

from loganalyzer.rules import r1_failed_logins

START = datetime(2026, 11, 15, 9, 0, 0)
SETTINGS = {"threshold": 5, "window_seconds": 120}


def make_event(number, offset, event_type="login_failed", username="sara"):
    return {
        "raw_line_no": number,
        "timestamp": START + timedelta(seconds=offset),
        "source": "auth-server",
        "event_type": event_type,
        "username": username,
        "source_ip": "10.0.0.45",
        "message": None,
    }


def make_failures(offsets, username="sara"):
    return [
        make_event(number, offset, username=username)
        for number, offset in enumerate(offsets, start=2)
    ]


def run_r1(events):
    return r1_failed_logins.run(events, SETTINGS)


def test_r1_01_four_failures_give_no_alert():
    assert run_r1(make_failures([0, 30, 60, 90])) == []


def test_r1_02_five_failures_give_one_medium_alert():
    alerts = run_r1(make_failures([0, 15, 30, 45, 60]))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R1"
    assert alerts[0].severity == "Medium"
    assert alerts[0].username == "sara"
    assert alerts[0].event_count == 5


def test_r1_03_six_failures_stay_in_one_alert():
    alerts = run_r1(make_failures([0, 15, 30, 45, 60, 75]))
    assert len(alerts) == 1
    assert alerts[0].event_count == 6


def test_r1_04_window_edge_exactly_120_seconds_alerts():
    assert len(run_r1(make_failures([0, 30, 60, 90, 120]))) == 1


def test_r1_05_window_edge_121_seconds_gives_no_alert():
    assert run_r1(make_failures([0, 30, 60, 90, 121])) == []


def test_r1_06_failures_spread_over_ten_minutes_give_no_alert():
    assert run_r1(make_failures([0, 150, 300, 450, 600])) == []


def test_r1_07_failures_of_different_users_are_not_added_together():
    events = make_failures([0, 20, 40], username="sara")
    events += [
        make_event(10, 60, username="ali"),
        make_event(11, 80, username="ali"),
    ]
    assert run_r1(events) == []


def test_r1_08_login_success_is_not_counted():
    events = make_failures([0, 20, 40, 60])
    events.append(make_event(9, 80, event_type="login_success"))
    assert run_r1(events) == []


def test_r1_alert_has_correct_time_ip_reason_and_evidence():
    alert = run_r1(make_failures([0, 15, 30, 45, 60]))[0]
    assert alert.timestamp == START + timedelta(seconds=60)
    assert alert.source_ip == "10.0.0.45"
    assert alert.reason == (
        "5 login_failed events for sara within 60 seconds "
        "(threshold: 5 within 120 seconds)"
    )
    assert [e["raw_line_no"] for e in alert.evidence] == [2, 3, 4, 5, 6]


def test_r1_two_users_each_get_their_own_alert():
    events = make_failures([0, 10, 20, 30, 40], username="sara")
    events += [
        make_event(20 + i, 5 + i * 10, username="ali") for i in range(5)
    ]
    alerts = run_r1(events)
    assert sorted(alert.username for alert in alerts) == ["ali", "sara"]


def test_r1_alert_can_be_turned_into_a_dictionary():
    alert = run_r1(make_failures([0, 15, 30, 45, 60]))[0]
    result = alert.to_dict()
    assert result["timestamp"] == "2026-11-15 09:01:00"
    assert result["evidence"][0]["event_type"] == "login_failed"
