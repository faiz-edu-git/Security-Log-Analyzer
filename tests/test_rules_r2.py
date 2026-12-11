from datetime import datetime, timedelta

from loganalyzer.rules import r2_success_after_failures

START = datetime(2026, 11, 15, 9, 0, 0)
SETTINGS = {"failed_threshold": 5, "window_seconds": 120, "success_within_seconds": 120}


def make_event(number, offset, event_type, username="sara", source_ip="10.0.0.45"):
    return {
        "raw_line_no": number,
        "timestamp": START + timedelta(seconds=offset),
        "source": "auth-server",
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "message": None,
    }


def make_failures(offsets, username="sara"):
    return [
        make_event(number, offset, "login_failed", username)
        for number, offset in enumerate(offsets, start=2)
    ]


def failures_then_success(failure_offsets, success_offset, username="sara"):
    events = make_failures(failure_offsets, username)
    events.append(
        make_event(50, success_offset, "login_success", username, source_ip="10.0.0.99")
    )
    return events


def run_r2(events):
    return r2_success_after_failures.run(events, SETTINGS)


def test_r2_01_five_failures_then_success_gives_one_high_alert():
    alerts = run_r2(failures_then_success([0, 15, 30, 45, 60], 90))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R2"
    assert alerts[0].severity == "High"
    assert alerts[0].username == "sara"
    assert alerts[0].event_count == 6


def test_r2_02_four_failures_then_success_gives_no_alert():
    assert run_r2(failures_then_success([0, 15, 30, 45], 75)) == []


def test_r2_03_success_exactly_120_seconds_after_last_failure_alerts():
    assert len(run_r2(failures_then_success([0, 15, 30, 45, 60], 180))) == 1


def test_r2_04_success_121_seconds_after_last_failure_gives_no_alert():
    assert run_r2(failures_then_success([0, 15, 30, 45, 60], 181)) == []


def test_r2_05_failures_without_success_give_no_alert():
    assert run_r2(make_failures([0, 15, 30, 45, 60])) == []


def test_r2_06_success_without_failures_gives_no_alert():
    assert run_r2([make_event(2, 0, "login_success")]) == []


def test_r2_07_success_before_the_failures_gives_no_alert():
    events = [make_event(2, 0, "login_success")]
    events += make_failures([10, 20, 30, 40, 50])
    assert run_r2(events) == []


def test_r2_08_failures_and_success_of_different_users_give_no_alert():
    events = make_failures([0, 15, 30, 45, 60], username="sara")
    events.append(make_event(50, 90, "login_success", username="ali"))
    assert run_r2(events) == []


def test_r2_09_failures_spread_over_ten_minutes_give_no_alert():
    assert run_r2(failures_then_success([0, 150, 300, 450, 600], 630)) == []


def test_r2_a_success_in_between_breaks_the_run_of_failures():
    events = [
        make_event(2, 0, "login_failed"),
        make_event(3, 10, "login_failed"),
        make_event(4, 20, "login_failed"),
        make_event(5, 25, "login_success"),
        make_event(6, 30, "login_failed"),
        make_event(7, 40, "login_failed"),
        make_event(8, 50, "login_success"),
    ]
    assert run_r2(events) == []


def test_r2_alert_has_correct_time_ip_reason_and_evidence():
    alert = run_r2(failures_then_success([0, 15, 30, 45, 60], 90))[0]
    assert alert.timestamp == START + timedelta(seconds=90)
    assert alert.source_ip == "10.0.0.99"
    assert alert.reason == (
        "5 login_failed events for sara within 60 seconds, then a login_success "
        "30 seconds after the last failure (limit: 120 seconds)"
    )
    assert [e["raw_line_no"] for e in alert.evidence] == [2, 3, 4, 5, 6, 50]
    assert alert.evidence[-1]["event_type"] == "login_success"
