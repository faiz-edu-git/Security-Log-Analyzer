import csv
from pathlib import Path

import pytest

from loganalyzer.config import load_config
from loganalyzer.engine import run_all_rules
from loganalyzer.evaluate import alert_key, load_labels, match_alerts
from loganalyzer.parser import parse_csv

ROOT = Path(__file__).resolve().parent.parent
HEADER = ["label_id", "kind", "rule_id", "username", "evidence_lines", "event_count", "note"]


def write_labels(path, rows, header=HEADER):
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)
    return path


def make_alert(rule_id, username, lines):
    return {
        "rule_id": rule_id,
        "username": username,
        "evidence": [{"raw_line_no": number} for number in lines],
    }


def make_label(kind, rule_id, username, lines, label_id="L001"):
    return {
        "label_id": label_id,
        "kind": kind,
        "rule_id": rule_id,
        "username": username,
        "evidence_lines": tuple(lines),
        "event_count": len(lines),
        "note": "test",
    }


def test_eval_01_load_labels_reads_every_column(tmp_path):
    path = write_labels(tmp_path / "labels.csv", [["L001", "alert", "R1", "sara", "9;7;8", "3", "demo"]])
    labels = load_labels(path)
    assert labels == [{
        "label_id": "L001", "kind": "alert", "rule_id": "R1", "username": "sara",
        "evidence_lines": (7, 8, 9), "event_count": 3, "note": "demo",
    }]


def test_eval_02_load_labels_with_a_missing_column_raises(tmp_path):
    path = write_labels(tmp_path / "labels.csv", [["L001", "alert"]], header=["label_id", "kind"])
    with pytest.raises(ValueError, match="missing columns"):
        load_labels(path)


def test_eval_03_load_labels_with_an_unknown_kind_raises(tmp_path):
    path = write_labels(tmp_path / "labels.csv", [["L001", "maybe", "R1", "sara", "5", "1", "x"]])
    with pytest.raises(ValueError, match="unknown kind"):
        load_labels(path)


def test_eval_04_load_labels_with_bad_evidence_lines_raises(tmp_path):
    path = write_labels(tmp_path / "labels.csv", [["L001", "alert", "R1", "sara", "5;x", "2", "x"]])
    with pytest.raises(ValueError, match="evidence_lines"):
        load_labels(path)


def test_eval_05_alert_key_sorts_the_evidence_lines():
    assert alert_key(make_alert("R1", "sara", [9, 7, 8])) == ("R1", "sara", (7, 8, 9))


def test_eval_06_an_alert_with_the_same_rule_user_and_lines_is_matched():
    labels = [make_label("alert", "R1", "sara", [7, 8, 9])]
    result = match_alerts([make_alert("R1", "sara", [9, 8, 7])], labels)
    assert len(result["matched"]) == 1
    assert result["missed"] == []
    assert result["unexpected"] == []


def test_eval_07_an_alert_without_a_label_is_unexpected():
    result = match_alerts([make_alert("R1", "sara", [7, 8, 9])], [])
    assert len(result["unexpected"]) == 1
    assert result["matched"] == []


def test_eval_08_a_label_without_an_alert_is_missed():
    labels = [make_label("alert", "R1", "sara", [7, 8, 9])]
    result = match_alerts([], labels)
    assert result["missed"] == labels


def test_eval_09_a_duplicate_alert_is_unexpected():
    labels = [make_label("alert", "R1", "sara", [7, 8, 9])]
    alerts = [make_alert("R1", "sara", [7, 8, 9]), make_alert("R1", "sara", [7, 8, 9])]
    result = match_alerts(alerts, labels)
    assert len(result["matched"]) == 1
    assert len(result["unexpected"]) == 1


def test_eval_10_no_alert_and_malformed_labels_are_not_counted_as_missed():
    labels = [
        make_label("no_alert", "R2", "ayesha", [5, 6, 7], label_id="L002"),
        make_label("malformed", "", "", [28], label_id="L051"),
    ]
    result = match_alerts([], labels)
    assert result == {"matched": [], "missed": [], "unexpected": []}


def test_eval_11_the_same_rule_and_user_with_different_lines_does_not_match():
    labels = [make_label("alert", "R1", "sara", [7, 8, 9])]
    result = match_alerts([make_alert("R1", "sara", [7, 8, 10])], labels)
    assert result["matched"] == []
    assert len(result["missed"]) == 1
    assert len(result["unexpected"]) == 1


def test_eval_data_the_engine_alerts_match_all_28_labelled_alerts():
    events, errors, stats = parse_csv(str(ROOT / "data" / "synthetic_logs.csv"))
    config = load_config(str(ROOT / "config.json"))
    alerts = [alert.to_dict() for alert in run_all_rules(events, config)]
    labels = load_labels(ROOT / "data" / "labels.csv")
    result = match_alerts(alerts, labels)
    assert len(labels) == 56
    assert len(result["matched"]) == 28
    assert result["missed"] == []
    assert result["unexpected"] == []
