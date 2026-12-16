"""Tests for the two changes made after Faizullah's review of the storage pull request."""

from datetime import datetime

import pytest

from loganalyzer.alerts import Alert
from loganalyzer.main import main
from loganalyzer.storage import StorageError, init_db, save_alerts


def make_alert_dict(alert_id):
    alert = Alert(
        rule_id="R3",
        rule_name="Privilege change",
        severity="High",
        timestamp=datetime(2026, 11, 15, 9, 18, 0),
        username="admin",
        source_ip="10.0.0.9",
        event_count=1,
        reason="privilege_change event for admin",
        evidence=[],
        alert_id=alert_id,
    )
    return alert.to_dict()


def test_save_alerts_rejects_an_empty_alert_id():
    conn = init_db(":memory:")
    with pytest.raises(StorageError) as info:
        save_alerts(conn, [make_alert_dict("")])
    assert "no alert_id" in str(info.value)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
    conn.close()


def test_save_alerts_rejects_two_empty_alert_ids_with_a_clear_message():
    conn = init_db(":memory:")
    with pytest.raises(StorageError) as info:
        save_alerts(conn, [make_alert_dict(""), make_alert_dict("")])
    assert "no alert_id" in str(info.value)
    conn.close()


def test_save_alerts_still_saves_numbered_alerts():
    conn = init_db(":memory:")
    assert save_alerts(conn, [make_alert_dict("A-0001"), make_alert_dict("A-0002")]) == 2
    conn.close()


def test_main_warns_when_the_database_file_already_exists(tmp_path, capsys):
    args = ["--input", "docs/sample_logs.csv", "--config", "config.json",
            "--db", str(tmp_path / "result.db")]
    assert main(args) == 0
    assert "already exists" not in capsys.readouterr().err

    assert main(args) == 0
    assert "already exists and will be replaced" in capsys.readouterr().err