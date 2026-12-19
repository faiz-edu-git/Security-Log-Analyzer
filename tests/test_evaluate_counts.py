from pathlib import Path

from loganalyzer.config import load_config
from loganalyzer.engine import run_all_rules
from loganalyzer.evaluate import check_rejected, count_results, load_labels
from loganalyzer.parser import parse_csv

ROOT = Path(__file__).resolve().parent.parent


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


def test_count_01_a_matched_alert_is_a_true_positive():
    labels = [make_label("alert", "R1", "sara", [7, 8, 9])]
    counts = count_results([make_alert("R1", "sara", [7, 8, 9])], labels)
    assert counts == {"TP": 1, "FP": 0, "FN": 0, "TN": 0}


def test_count_02_an_alert_without_a_label_is_a_false_positive():
    counts = count_results([make_alert("R1", "sara", [7, 8, 9])], [])
    assert counts == {"TP": 0, "FP": 1, "FN": 0, "TN": 0}


def test_count_03_a_label_without_an_alert_is_a_false_negative():
    labels = [make_label("alert", "R1", "sara", [7, 8, 9])]
    assert count_results([], labels) == {"TP": 0, "FP": 0, "FN": 1, "TN": 0}


def test_count_04_a_no_alert_label_without_an_alert_is_a_true_negative():
    labels = [make_label("no_alert", "R1", "nida", [5, 6, 7, 8])]
    assert count_results([], labels) == {"TP": 0, "FP": 0, "FN": 0, "TN": 1}


def test_count_05_an_alert_on_a_no_alert_case_is_a_false_positive_not_a_true_negative():
    labels = [make_label("no_alert", "R1", "nida", [5, 6, 7, 8])]
    counts = count_results([make_alert("R1", "nida", [5, 6, 7, 8, 9])], labels)
    assert counts == {"TP": 0, "FP": 1, "FN": 0, "TN": 0}


def test_count_06_a_no_alert_label_for_all_rules_is_hit_by_an_alert_of_any_rule():
    labels = [make_label("no_alert", "ALL", "omar", [30, 31])]
    counts = count_results([make_alert("R4", "omar", [30, 31, 32])], labels)
    assert counts["TN"] == 0
    assert counts["FP"] == 1


def test_count_07_an_alert_of_another_rule_does_not_spoil_a_no_alert_case():
    labels = [
        make_label("alert", "R1", "ayesha", [5, 6, 7, 8, 9], label_id="L001"),
        make_label("no_alert", "R2", "ayesha", [5, 6, 7, 8, 9, 11], label_id="L002"),
    ]
    counts = count_results([make_alert("R1", "ayesha", [5, 6, 7, 8, 9])], labels)
    assert counts == {"TP": 1, "FP": 0, "FN": 0, "TN": 1}


def test_count_08_a_duplicate_alert_is_one_true_positive_and_one_false_positive():
    labels = [make_label("alert", "R1", "sara", [7, 8, 9])]
    alerts = [make_alert("R1", "sara", [7, 8, 9]), make_alert("R1", "sara", [7, 8, 9])]
    assert count_results(alerts, labels) == {"TP": 1, "FP": 1, "FN": 0, "TN": 0}


def test_count_09_counting_one_rule_only_uses_that_rules_alerts_and_labels():
    labels = [
        make_label("alert", "R1", "sara", [7, 8, 9], label_id="L001"),
        make_label("alert", "R4", "tariq", [30, 31], label_id="L002"),
        make_label("no_alert", "ALL", "omar", [40, 41], label_id="L003"),
    ]
    alerts = [make_alert("R1", "sara", [7, 8, 9])]
    assert count_results(alerts, labels, rule_id="R1") == {"TP": 1, "FP": 0, "FN": 0, "TN": 1}
    assert count_results(alerts, labels, rule_id="R4") == {"TP": 0, "FP": 0, "FN": 1, "TN": 1}


def test_check_rejected_01_all_expected_lines_were_rejected():
    labels = [make_label("malformed", "", "", [28]), make_label("malformed", "", "", [40])]
    errors = [(28, "bad ip"), (40, "missing field")]
    assert check_rejected(errors, labels) == {"correct": [28, 40], "missed": [], "unexpected": []}


def test_check_rejected_02_an_accepted_malformed_line_is_missed():
    labels = [make_label("malformed", "", "", [28])]
    assert check_rejected([], labels) == {"correct": [], "missed": [28], "unexpected": []}


def test_check_rejected_03_a_rejected_good_line_is_unexpected():
    assert check_rejected([(12, "bad ip")], []) == {"correct": [], "missed": [], "unexpected": [12]}


def test_count_data_the_synthetic_data_gives_28_tp_and_22_tn():
    events, errors, stats = parse_csv(str(ROOT / "data" / "synthetic_logs.csv"))
    config = load_config(str(ROOT / "config.json"))
    alerts = [alert.to_dict() for alert in run_all_rules(events, config)]
    labels = load_labels(ROOT / "data" / "labels.csv")
    assert count_results(alerts, labels) == {"TP": 28, "FP": 0, "FN": 0, "TN": 22}
    assert count_results(alerts, labels, rule_id="R1")["TP"] == 14
    assert check_rejected(errors, labels)["missed"] == []
    assert len(check_rejected(errors, labels)["correct"]) == 6
    assert check_rejected(errors, labels)["unexpected"] == []
