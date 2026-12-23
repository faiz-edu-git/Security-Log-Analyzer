from pathlib import Path

import pytest

from loganalyzer.config import load_config
from loganalyzer.engine import run_all_rules
from loganalyzer.evaluate import (
    calculate_metrics,
    evaluate,
    format_metric,
    format_report,
    load_labels,
    main,
)
from loganalyzer.parser import parse_csv

ROOT = Path(__file__).resolve().parent.parent
DATA = str(ROOT / "data" / "synthetic_logs.csv")
LABELS = str(ROOT / "data" / "labels.csv")
CONFIG = str(ROOT / "config.json")


def counts(tp, fp, fn, tn):
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn}


def test_metric_01_perfect_counts_give_100_percent_and_no_false_alarms():
    metrics = calculate_metrics(counts(28, 0, 0, 22))
    assert metrics == {"precision": 1.0, "recall": 1.0, "f1": 1.0, "fpr": 0.0}


def test_metric_02_mixed_counts_are_calculated_correctly():
    metrics = calculate_metrics(counts(8, 2, 2, 8))
    assert metrics["precision"] == pytest.approx(0.8)
    assert metrics["recall"] == pytest.approx(0.8)
    assert metrics["f1"] == pytest.approx(0.8)
    assert metrics["fpr"] == pytest.approx(0.2)


def test_metric_03_no_alerts_and_no_labelled_alerts_make_precision_recall_and_f1_not_applicable():
    metrics = calculate_metrics(counts(0, 0, 0, 5))
    assert metrics["precision"] is None
    assert metrics["recall"] is None
    assert metrics["f1"] is None
    assert metrics["fpr"] == 0.0


def test_metric_04_missed_alerts_only_give_recall_0_and_precision_and_f1_not_applicable():
    metrics = calculate_metrics(counts(0, 0, 3, 0))
    assert metrics["recall"] == 0.0
    assert metrics["precision"] is None
    assert metrics["f1"] is None


def test_metric_05_no_negative_cases_make_the_false_positive_rate_not_applicable():
    assert calculate_metrics(counts(4, 0, 0, 0))["fpr"] is None


def test_metric_06_evaluate_reports_overall_and_every_rule():
    report = evaluate([], [])
    assert list(report) == ["overall", "by_rule"]
    assert list(report["by_rule"]) == ["R1", "R2", "R3", "R4", "R5"]


def test_metric_07_format_metric_shows_percent_or_not_applicable():
    assert format_metric(0.5) == "50.0%"
    assert format_metric(1.0) == "100.0%"
    assert format_metric(None) == "n/a"


def test_metric_08_the_report_table_has_a_row_per_rule_and_the_n_a_note():
    text = format_report(evaluate([], []))
    for name in ["Overall", "R1", "R2", "R3", "R4", "R5"]:
        assert name in text
    assert "n/a = not applicable" in text


def test_metric_data_the_synthetic_data_gives_100_percent_everywhere():
    events, errors, stats = parse_csv(DATA)
    alerts = [alert.to_dict() for alert in run_all_rules(events, load_config(CONFIG))]
    report = evaluate(alerts, load_labels(LABELS))
    assert report["overall"]["counts"] == counts(28, 0, 0, 22)
    assert report["overall"]["metrics"] == {
        "precision": 1.0, "recall": 1.0, "f1": 1.0, "fpr": 0.0,
    }
    assert report["by_rule"]["R3"]["counts"] == counts(2, 0, 0, 2)


def test_cli_01_a_run_prints_the_table_and_returns_0(capsys):
    assert main(["--input", DATA, "--labels", LABELS, "--config", CONFIG]) == 0
    output = capsys.readouterr().out
    assert "Overall" in output
    assert "100.0%" in output
    assert "6 of 6 expected lines were rejected" in output


def test_cli_02_a_missing_labels_file_gives_an_error_and_returns_1(capsys):
    assert main(["--input", DATA, "--labels", "no_such_file.csv", "--config", CONFIG]) == 1
    assert "Error:" in capsys.readouterr().err


def test_cli_03_output_writes_the_results_to_a_file(tmp_path):
    target = tmp_path / "results.txt"
    assert main(["--input", DATA, "--labels", LABELS, "--config", CONFIG, "--output", str(target)]) == 0
    assert "Overall" in target.read_text(encoding="utf-8")

def test_cli_04_output_creates_missing_folders(tmp_path):
    target = tmp_path / "docs" / "evidence" / "results.txt"
    assert main(["--input", DATA, "--labels", LABELS, "--config", CONFIG, "--output", str(target)]) == 0
    assert "Overall" in target.read_text(encoding="utf-8")


def test_cli_05_an_output_path_that_cannot_be_written_gives_an_error_and_returns_1(tmp_path, capsys):
    assert main(["--input", DATA, "--labels", LABELS, "--config", CONFIG, "--output", str(tmp_path)]) == 1
    assert "Error: cannot write" in capsys.readouterr().err
