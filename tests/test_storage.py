import csv
import json
from datetime import datetime
from pathlib import Path

import pytest

from loganalyzer.alerts import Alert
from loganalyzer.parser import parse_csv
from loganalyzer.storage import (
    StorageError,
    export_alerts_csv,
    init_db,
    load_alerts,
    load_events,
    save_alerts,
    save_events,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_CSV = ROOT / "docs" / "sample_logs.csv"


def make_event(line_no=2, username="sara", message="msg"):
    return {
        "raw_line_no": line_no,
        "timestamp": datetime(2026, 11, 15, 9, 0, 1),
        "source": "auth-server",
        "event_type": "login_failed",
        "username": username,
        "source_ip": "10.0.0.45",
        "message": message,
    }


def make_alert(alert_id="A-0001"):
    return {
        "alert_id": alert_id,
        "rule_id": "R1",
        "rule_name": "Repeated failed logins",
        "severity": "Medium",
        "timestamp": "2026-11-15 09:16:00",
        "username": "sara",
        "source_ip": "10.0.0.45",
        "event_count": 5,
        "reason": "5 login_failed events for sara within 60 seconds",
        "evidence": [
            {"raw_line_no": 15, "timestamp": "2026-11-15 09:15:00", "event_type": "login_failed", "source_ip": "10.0.0.45"},
            {"raw_line_no": 19, "timestamp": "2026-11-15 09:16:00", "event_type": "login_failed", "source_ip": "10.0.0.45"},
        ],
    }


# ---- database ----

def test_init_db_creates_both_tables():
    conn = init_db(":memory:")
    names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"events", "alerts"} <= names


def test_init_db_starts_clean_each_run(tmp_path):
    path = str(tmp_path / "run.db")
    conn = init_db(path)
    save_events(conn, [make_event()])
    save_alerts(conn, [make_alert()])
    conn.close()
    conn = init_db(path)
    assert load_events(conn) == []
    assert load_alerts(conn) == []


def test_init_db_bad_path_raises_storage_error(tmp_path):
    with pytest.raises(StorageError) as info:
        init_db(str(tmp_path / "missing_folder" / "x.db"))
    assert "Cannot open database" in str(info.value)


# ---- events ----

def test_events_round_trip_keeps_datetime_and_none():
    conn = init_db(":memory:")
    events = [make_event(2, message="hello"), make_event(3, message=None)]
    assert save_events(conn, events) == 2
    assert load_events(conn) == events


def test_events_are_stored_as_text_timestamps():
    conn = init_db(":memory:")
    save_events(conn, [make_event()])
    stored = conn.execute("SELECT timestamp FROM events").fetchone()[0]
    assert stored == "2026-11-15 09:00:01"


def test_save_no_events_saves_zero():
    conn = init_db(":memory:")
    assert save_events(conn, []) == 0


def test_hostile_username_is_stored_as_plain_text():
    conn = init_db(":memory:")
    evil = "x'); DROP TABLE events;--"
    save_events(conn, [make_event(username=evil)])
    assert load_events(conn)[0]["username"] == evil


def test_sample_logs_events_saved_and_loaded_in_time_order():
    events, _, _ = parse_csv(str(SAMPLE_CSV))
    conn = init_db(":memory:")
    assert save_events(conn, events) == 57
    assert load_events(conn) == events


# ---- alerts ----

def test_alerts_round_trip_evidence_is_a_list_again():
    conn = init_db(":memory:")
    alerts = [make_alert("A-0001"), make_alert("A-0002")]
    assert save_alerts(conn, alerts) == 2
    loaded = load_alerts(conn)
    assert loaded == alerts
    assert isinstance(loaded[0]["evidence"], list)


def test_evidence_is_saved_as_json_text_in_one_column():
    conn = init_db(":memory:")
    save_alerts(conn, [make_alert()])
    text = conn.execute("SELECT evidence FROM alerts").fetchone()[0]
    assert json.loads(text)[0]["raw_line_no"] == 15


def test_duplicate_alert_id_raises_and_saves_nothing_new():
    conn = init_db(":memory:")
    save_alerts(conn, [make_alert("A-0001")])
    with pytest.raises(StorageError):
        save_alerts(conn, [make_alert("A-0002"), make_alert("A-0001")])
    assert [a["alert_id"] for a in load_alerts(conn)] == ["A-0001"]


def test_alert_from_alert_class_can_be_saved():
    alert = Alert(
        rule_id="R3",
        rule_name="Privileged account change",
        severity="High",
        timestamp=datetime(2026, 11, 15, 9, 18, 0),
        username="admin",
        source_ip="192.168.1.5",
        event_count=1,
        reason="privilege_change recorded for admin",
        evidence=[{"raw_line_no": 21, "timestamp": datetime(2026, 11, 15, 9, 18, 0), "event_type": "privilege_change", "source_ip": "192.168.1.5"}],
        alert_id="A-0001",
    )
    conn = init_db(":memory:")
    save_alerts(conn, [alert.to_dict()])
    loaded = load_alerts(conn)[0]
    assert loaded["timestamp"] == "2026-11-15 09:18:00"
    assert loaded["evidence"][0]["raw_line_no"] == 21


# ---- CSV export ----

def test_export_csv_has_header_and_one_row_per_alert(tmp_path):
    conn = init_db(":memory:")
    save_alerts(conn, [make_alert("A-0001"), make_alert("A-0002")])
    path = tmp_path / "alerts.csv"
    assert export_alerts_csv(conn, str(path)) == 2
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2
    assert list(rows[0].keys())[0] == "alert_id"
    assert rows[0]["severity"] == "Medium"
    assert json.loads(rows[0]["evidence"])[1]["raw_line_no"] == 19


def test_export_csv_with_no_alerts_writes_only_the_header(tmp_path):
    conn = init_db(":memory:")
    path = tmp_path / "alerts.csv"
    assert export_alerts_csv(conn, str(path)) == 0
    assert len(path.read_text(encoding="utf-8").splitlines()) == 1


def test_export_csv_bad_path_raises_storage_error(tmp_path):
    conn = init_db(":memory:")
    with pytest.raises(StorageError) as info:
        export_alerts_csv(conn, str(tmp_path / "missing_folder" / "a.csv"))
    assert "Cannot write" in str(info.value)