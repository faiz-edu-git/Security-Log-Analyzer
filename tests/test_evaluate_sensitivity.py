"""The evaluation must notice mistakes: changing a threshold has to show up as errors."""

import copy
from pathlib import Path

import pytest

from loganalyzer.config import load_config
from loganalyzer.engine import run_all_rules
from loganalyzer.evaluate import evaluate, load_labels
from loganalyzer.parser import parse_csv

ROOT = Path(__file__).resolve().parent.parent
EVENTS, _, _ = parse_csv(str(ROOT / "data" / "synthetic_logs.csv"))
LABELS = load_labels(ROOT / "data" / "labels.csv")
BASE_CONFIG = load_config(str(ROOT / "config.json"))
LABELLED_ALERTS = sum(1 for label in LABELS if label["kind"] == "alert")


def overall_counts(section=None, key=None, value=None):
    """Evaluate with one setting changed (or none)."""
    config = copy.deepcopy(BASE_CONFIG)
    if section:
        config[section][key] = value
    alerts = [alert.to_dict() for alert in run_all_rules(EVENTS, config)]
    return evaluate(alerts, LABELS)["overall"]["counts"]


def test_sens_01_the_unchanged_config_gives_no_errors():
    counts = overall_counts()
    assert counts["FP"] == 0
    assert counts["FN"] == 0


@pytest.mark.parametrize("section, key, stricter", [
    ("r1_failed_logins", "threshold", 6),
    ("r1_failed_logins", "window_seconds", 60),
    ("r2_success_after_failures", "success_within_seconds", 60),
    ("r4_request_burst", "threshold", 10),
    ("r5_access_denied", "threshold", 4),
])
def test_sens_02_a_stricter_setting_misses_alerts(section, key, stricter):
    counts = overall_counts(section, key, stricter)
    assert counts["FN"] > 0
    assert counts["FP"] == 0


@pytest.mark.parametrize("section, key, looser", [
    ("r1_failed_logins", "threshold", 4),
    ("r1_failed_logins", "window_seconds", 180),
    ("r2_success_after_failures", "success_within_seconds", 180),
    ("r4_request_burst", "threshold", 6),
    ("r5_access_denied", "threshold", 2),
])
def test_sens_03_a_looser_setting_raises_false_alarms(section, key, looser):
    counts = overall_counts(section, key, looser)
    assert counts["FP"] > 0
    assert counts["FN"] == 0


def test_sens_04_labelled_alerts_are_always_either_found_or_missed():
    for section, key, value in [
        ("r1_failed_logins", "threshold", 6),
        ("r1_failed_logins", "threshold", 4),
        ("r4_request_burst", "threshold", 10),
    ]:
        counts = overall_counts(section, key, value)
        assert counts["TP"] + counts["FN"] == LABELLED_ALERTS
