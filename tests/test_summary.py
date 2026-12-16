from datetime import datetime
from pathlib import Path

from loganalyzer.alerts import Alert
from loganalyzer.config import load_config
from loganalyzer.engine import run_all_rules, summarize_alerts
from loganalyzer.parser import parse_csv

ROOT = Path(__file__).resolve().parent.parent


def make_alert(rule_id, severity):
    return Alert(
        rule_id=rule_id,
        rule_name="test rule",
        severity=severity,
        timestamp=datetime(2026, 11, 15, 9, 0, 0),
        username="sara",
        source_ip="10.0.0.45",
        event_count=1,
        reason="test",
    )


def test_sum_01_no_alerts_give_zero_counts():
    summary = summarize_alerts([])
    assert summary["total"] == 0
    assert summary["by_rule"] == {"R1": 0, "R2": 0, "R3": 0, "R4": 0, "R5": 0}
    assert summary["by_severity"] == {"High": 0, "Medium": 0, "Low": 0}


def test_sum_02_alerts_are_counted_per_rule_and_per_severity():
    alerts = [
        make_alert("R1", "Medium"),
        make_alert("R1", "Medium"),
        make_alert("R2", "High"),
    ]
    summary = summarize_alerts(alerts)
    assert summary["total"] == 3
    assert summary["by_rule"] == {"R1": 2, "R2": 1, "R3": 0, "R4": 0, "R5": 0}
    assert summary["by_severity"] == {"High": 1, "Medium": 2, "Low": 0}


def test_sum_03_every_rule_and_severity_is_listed_in_a_fixed_order():
    summary = summarize_alerts([make_alert("R3", "High")])
    assert list(summary["by_rule"]) == ["R1", "R2", "R3", "R4", "R5"]
    assert list(summary["by_severity"]) == ["High", "Medium", "Low"]


def test_sum_data_counts_on_the_synthetic_data():
    events, errors, stats = parse_csv(str(ROOT / "data" / "synthetic_logs.csv"))
    config = load_config(str(ROOT / "config.json"))
    summary = summarize_alerts(run_all_rules(events, config))
    assert summary["total"] == 28
    assert summary["by_rule"] == {"R1": 14, "R2": 4, "R3": 2, "R4": 4, "R5": 4}
    assert summary["by_severity"] == {"High": 6, "Medium": 22, "Low": 0}
