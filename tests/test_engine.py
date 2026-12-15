import csv
from datetime import datetime, timedelta
from pathlib import Path

from loganalyzer.config import load_config
from loganalyzer.engine import run_all_rules
from loganalyzer.parser import parse_csv

ROOT = Path(__file__).resolve().parent.parent
START = datetime(2026, 11, 15, 9, 0, 0)

CONFIG = {
    "r1_failed_logins": {"threshold": 5, "window_seconds": 120},
    "r2_success_after_failures": {
        "failed_threshold": 5,
        "window_seconds": 120,
        "success_within_seconds": 120,
    },
    "r3_privilege_change": {"enabled": True},
    "r4_request_burst": {"threshold": 8, "window_seconds": 60},
    "r5_access_denied": {"threshold": 3, "window_seconds": 120},
}


def make_event(number, offset, event_type, username="sara"):
    return {
        "raw_line_no": number,
        "timestamp": START + timedelta(seconds=offset),
        "source": "auth-server",
        "event_type": event_type,
        "username": username,
        "source_ip": "10.0.0.45",
        "message": None,
    }


def sara_failures(last_offset=60):
    """Five failed logins for sara, the last one at last_offset seconds."""
    step = last_offset / 4
    return [make_event(2 + i, i * step, "login_failed") for i in range(5)]


def test_eng_01_alerts_are_sorted_by_time_and_numbered():
    events = [make_event(30, 300, "privilege_change", username="admin")]
    events += sara_failures(60)
    alerts = run_all_rules(events, CONFIG)
    assert [alert.rule_id for alert in alerts] == ["R1", "R3"]
    assert [alert.alert_id for alert in alerts] == ["A-0001", "A-0002"]


def test_eng_01b_equal_timestamps_are_ordered_by_rule_id():
    events = [make_event(30, 60, "privilege_change", username="admin")]
    events += sara_failures(60)
    alerts = run_all_rules(events, CONFIG)
    assert [alert.rule_id for alert in alerts] == ["R1", "R3"]


def test_eng_02_same_input_twice_gives_identical_alerts_and_ids():
    events = sara_failures(60) + [make_event(30, 300, "privilege_change", username="admin")]
    first = [alert.to_dict() for alert in run_all_rules(events, CONFIG)]
    second = [alert.to_dict() for alert in run_all_rules(events, CONFIG)]
    assert first == second


def test_eng_03_no_events_give_no_alerts():
    assert run_all_rules([], CONFIG) == []


def test_eng_04_a_rule_switched_off_in_the_config_raises_no_alerts():
    config = dict(CONFIG, r3_privilege_change={"enabled": False})
    events = [make_event(30, 0, "privilege_change", username="admin")]
    assert run_all_rules(events, config) == []


def test_eng_05_all_rules_run_and_ids_have_no_gaps():
    events = sara_failures(60)
    events.append(make_event(20, 90, "login_success"))
    events.append(make_event(30, 300, "privilege_change", username="admin"))
    alerts = run_all_rules(events, CONFIG)
    assert sorted(alert.rule_id for alert in alerts) == ["R1", "R2", "R3"]
    assert [alert.alert_id for alert in alerts] == ["A-0001", "A-0002", "A-0003"]


def test_eng_data_alerts_match_the_labels_on_the_synthetic_data():
    events, errors, stats = parse_csv(str(ROOT / "data" / "synthetic_logs.csv"))
    config = load_config(str(ROOT / "config.json"))
    alerts = run_all_rules(events, config)

    got = {
        (a.rule_id, a.username, tuple(sorted(e["raw_line_no"] for e in a.evidence)))
        for a in alerts
    }
    with open(ROOT / "data" / "labels.csv", newline="") as file:
        want = {
            (
                row["rule_id"],
                row["username"],
                tuple(sorted(int(n) for n in row["evidence_lines"].split(";"))),
            )
            for row in csv.DictReader(file)
            if row["kind"] == "alert"
        }
    assert len(alerts) == len(want) == 28
    assert got == want
    assert alerts[0].alert_id == "A-0001"
    assert alerts[-1].alert_id == "A-0028"
