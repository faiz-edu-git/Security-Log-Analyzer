"""Integration tests: the whole program (main.py) against the labelled data.

The labels are written by generate_logs.py from its plan, not from the rule
output, so these tests check the rules, the engine, storage and the command
line together against an independent answer.
"""

import csv
import json
import re
import sqlite3
from pathlib import Path

import pytest

from loganalyzer.generate_logs import generate, write_files
from loganalyzer.main import main

ROOT = Path(__file__).resolve().parent.parent
CONFIG = str(ROOT / "config.json")


def run_cli(tmp_path, log_path, name="run", capsys=None):
    """Run main.py on a log file. Returns (exit code, exported alerts, printed output)."""
    export = tmp_path / f"{name}_alerts.csv"
    code = main(["--input", str(log_path), "--config", CONFIG,
                 "--db", str(tmp_path / f"{name}.db"), "--export", str(export)])
    output = capsys.readouterr().out if capsys else ""
    with open(export, newline="", encoding="utf-8") as f:
        alerts = list(csv.DictReader(f))
    return code, alerts, output


def read_labels(label_path):
    with open(label_path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def alert_key(rule_id, username, lines):
    return (rule_id, username, tuple(sorted(int(n) for n in lines)))


def check_against_labels(alerts, output, labels):
    """The three checks used for every dataset."""
    got = {
        alert_key(a["rule_id"], a["username"], [e["raw_line_no"] for e in json.loads(a["evidence"])])
        for a in alerts
    }
    want = {
        alert_key(l["rule_id"], l["username"], l["evidence_lines"].split(";"))
        for l in labels if l["kind"] == "alert"
    }
    assert got == want
    assert len(alerts) == len(want)

    for label in labels:
        if label["kind"] != "no_alert":
            continue
        for a in alerts:
            same_rule = label["rule_id"] == "ALL" or a["rule_id"] == label["rule_id"]
            assert not (same_rule and a["username"] == label["username"]), label["label_id"]

    rejected = {int(n) for n in re.findall(r"^  line (\d+):", output, re.MULTILINE)}
    malformed = {int(l["evidence_lines"]) for l in labels if l["kind"] == "malformed"}
    assert rejected == malformed


def test_committed_dataset_matches_every_label(tmp_path, capsys):
    code, alerts, output = run_cli(tmp_path, ROOT / "data" / "synthetic_logs.csv", capsys=capsys)
    assert code == 0
    assert len(alerts) == 28
    check_against_labels(alerts, output, read_labels(ROOT / "data" / "labels.csv"))


@pytest.mark.parametrize("seed, copies", [(1, 2), (7, 3), (2026, 1)])
def test_other_generated_datasets_match_their_labels(tmp_path, capsys, seed, copies):
    rows, labels = generate(seed=seed, copies=copies)
    log_path = tmp_path / "log.csv"
    label_path = tmp_path / "labels.csv"
    write_files(rows, labels, str(log_path), str(label_path))
    code, alerts, output = run_cli(tmp_path, log_path, capsys=capsys)
    assert code == 0
    check_against_labels(alerts, output, read_labels(label_path))


def test_two_runs_give_identical_exports_and_ids(tmp_path):
    log = ROOT / "data" / "synthetic_logs.csv"
    run_cli(tmp_path, log, name="first")
    run_cli(tmp_path, log, name="second")
    first = (tmp_path / "first_alerts.csv").read_bytes()
    second = (tmp_path / "second_alerts.csv").read_bytes()
    assert first == second


def test_database_export_and_summary_agree(tmp_path, capsys):
    code, alerts, output = run_cli(tmp_path, ROOT / "data" / "synthetic_logs.csv", capsys=capsys)
    conn = sqlite3.connect(tmp_path / "run.db")
    in_db = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    conn.close()
    assert in_db == len(alerts) == 28
    assert f"Alerts: {in_db}" in output
    assert f"Accepted:   {events}" in output
    