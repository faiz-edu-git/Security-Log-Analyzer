from datetime import datetime, timedelta

from loganalyzer.rules import r3_privilege_change

START = datetime(2026, 11, 15, 9, 18, 0)
SETTINGS = {"enabled": True}


def make_event(number, offset, event_type="privilege_change", username="admin",
               message="Added user hamza to Administrators group"):
    return {
        "raw_line_no": number,
        "timestamp": START + timedelta(seconds=offset),
        "source": "iam-service",
        "event_type": event_type,
        "username": username,
        "source_ip": "192.168.1.5",
        "message": message,
    }


def run_r3(events, settings=SETTINGS):
    return r3_privilege_change.run(events, settings)


def test_r3_01_one_privilege_change_gives_one_high_alert():
    alerts = run_r3([make_event(21, 0)])
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R3"
    assert alerts[0].severity == "High"


def test_r3_02_only_login_events_give_no_alert():
    events = [
        make_event(2, 0, event_type="login_success"),
        make_event(3, 10, event_type="login_failed"),
    ]
    assert run_r3(events) == []


def test_r3_03_two_changes_by_different_users_give_two_alerts():
    events = [make_event(21, 0, username="admin"), make_event(22, 30, username="root")]
    alerts = run_r3(events)
    assert len(alerts) == 2
    assert [alert.username for alert in alerts] == ["admin", "root"]


def test_r3_04_two_changes_by_the_same_user_5_seconds_apart_give_two_alerts():
    events = [make_event(21, 0), make_event(22, 5)]
    assert len(run_r3(events)) == 2


def test_r3_05_empty_message_still_gives_an_alert():
    assert len(run_r3([make_event(21, 0, message=None)])) == 1


def test_r3_06_login_success_by_admin_gives_no_alert():
    events = [make_event(21, 0, event_type="login_success", username="admin")]
    assert run_r3(events) == []


def test_r3_07_switched_off_in_the_config_gives_no_alert():
    assert run_r3([make_event(21, 0)], settings={"enabled": False}) == []


def test_r3_alert_has_correct_time_ip_reason_and_evidence():
    alert = run_r3([make_event(21, 0)])[0]
    assert alert.timestamp == START
    assert alert.username == "admin"
    assert alert.source_ip == "192.168.1.5"
    assert alert.event_count == 1
    assert alert.reason == "privilege_change recorded for admin"
    assert [e["raw_line_no"] for e in alert.evidence] == [21]
