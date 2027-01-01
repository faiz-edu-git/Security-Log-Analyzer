import csv
import json
import sqlite3
from pathlib import Path

import pytest

from loganalyzer.gui_logic import (
    analyze,
    evaluation_text,
    export_csv,
    filter_alerts,
    format_alert_details,
    format_summary,
    save_to_database,
)
from loganalyzer.parser import ParserError

ROOT = Path(__file__).resolve().parent.parent
DATA = str(ROOT / "data" / "synthetic_logs.csv")
LABELS = str(ROOT / "data" / "labels.csv")
CONFIG = str(ROOT / "config.json")

RESULT = analyze(DATA, CONFIG)


def test_gui_01_analyze_returns_the_stats_errors_alerts_and_summary():
    assert RESULT["stats"] == {"read": 526, "accepted": 520, "rejected": 6}
    assert len(RESULT["errors"]) == 6
    assert len(RESULT["alerts"]) == 28
    assert len(RESULT["alert_dicts"]) == 28
    assert RESULT["summary"]["total"] == 28
    assert RESULT["alert_dicts"][0]["alert_id"] == "A-0001"


def test_gui_02_a_missing_file_raises_a_parser_error():
    with pytest.raises(ParserError):
        analyze("no_such_file.csv", CONFIG)


def test_gui_03_filter_alerts_by_severity_and_rule():
    alerts = RESULT["alert_dicts"]
    assert len(filter_alerts(alerts)) == 28
    assert len(filter_alerts(alerts, severity="High")) == 6
    assert len(filter_alerts(alerts, rule="R1")) == 14
    assert len(filter_alerts(alerts, severity="Medium", rule="R4")) == 4
    assert filter_alerts(alerts, severity="High", rule="R1") == []


def test_gui_04_the_summary_text_has_the_counts():
    text = format_summary(RESULT)
    assert "Lines read: 526 | accepted: 520 | rejected: 6" in text
    assert "Alerts: 28" in text
    assert "High 6" in text
    assert "R1 14" in text


def test_gui_05_the_details_text_has_the_reason_and_every_evidence_line():
    alert = RESULT["alert_dicts"][0]
    text = format_alert_details(alert)
    assert alert["alert_id"] in text
    assert alert["reason"] in text
    assert text.count("  line ") == len(alert["evidence"])


def test_gui_06_the_evaluation_text_shows_the_table():
    text = evaluation_text(RESULT, LABELS)
    assert "Overall" in text
    assert "100.0%" in text
    assert "6 of 6 expected lines were rejected" in text


def test_gui_07_save_to_database_writes_the_events_and_alerts(tmp_path):
    target = tmp_path / "result.db"
    save_to_database(RESULT, str(target))
    conn = sqlite3.connect(target)
    assert conn.execute("select count(*) from alerts").fetchone()[0] == 28
    assert conn.execute("select count(*) from events").fetchone()[0] == 520
    conn.close()


def test_gui_08_export_csv_writes_one_row_per_alert(tmp_path):
    target = tmp_path / "alerts.csv"
    assert export_csv(RESULT, str(target)) == 28
    with open(target, newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    assert len(rows) == 28
    assert rows[0]["alert_id"] == "A-0001"
    assert json.loads(rows[0]["evidence"])
