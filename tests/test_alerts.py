from datetime import datetime

import pytest

from loganalyzer.alerts import Alert, make_alert_id, format_timestamp


def make_test_alert():
    evidence = [
        {
            "raw_line_no": 15,
            "timestamp": datetime(2026, 11, 15, 9, 15, 0),
            "event_type": "login_failed",
            "source_ip": "10.0.0.45",
            "username": "sara",
            "message": "Invalid password attempt",
        }
    ]
    return Alert(
        rule_id="R1",
        rule_name="Repeated failed logins",
        severity="Medium",
        timestamp=datetime(2026, 11, 15, 9, 16, 0),
        username="sara",
        source_ip="10.0.0.45",
        event_count=5,
        reason="5 login_failed events for sara within 60 seconds (threshold: 5 within 120 seconds)",
        evidence=evidence,
        alert_id="A-0001",
    )


def test_make_alert_id_pads_to_four_digits():
    assert make_alert_id(1) == "A-0001"
    assert make_alert_id(12) == "A-0012"


def test_format_timestamp_gives_text():
    assert format_timestamp(datetime(2026, 11, 15, 9, 16, 0)) == "2026-11-15 09:16:00"


def test_to_dict_uses_text_timestamps():
    result = make_test_alert().to_dict()
    assert result["timestamp"] == "2026-11-15 09:16:00"
    assert result["evidence"][0]["timestamp"] == "2026-11-15 09:15:00"


def test_to_dict_evidence_keeps_only_four_fields():
    row = make_test_alert().to_dict()["evidence"][0]
    assert set(row) == {"raw_line_no", "timestamp", "event_type", "source_ip"}


def test_invalid_severity_is_rejected():
    with pytest.raises(ValueError):
        Alert("R1", "x", "medium", datetime(2026, 11, 15, 9, 0, 0), "sara", "10.0.0.45", 5, "x")
