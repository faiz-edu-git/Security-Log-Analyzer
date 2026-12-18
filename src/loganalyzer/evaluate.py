"""Evaluation: compare the alerts with the labels (see docs/data_dictionary.md)."""

import csv

LABEL_COLUMNS = [
    "label_id", "kind", "rule_id", "username", "evidence_lines", "event_count", "note",
]
KINDS = ("alert", "no_alert", "malformed")


def parse_lines(text, label_id):
    """Turn '5;6;7' into (5, 6, 7)."""
    try:
        return tuple(sorted(int(number) for number in text.split(";") if number.strip()))
    except ValueError:
        raise ValueError(
            f"label {label_id}: evidence_lines must be numbers separated by ';', got {text!r}"
        ) from None


def load_labels(path):
    """Read labels.csv. Returns a list of dictionaries.

    evidence_lines becomes a sorted tuple of ints and event_count an int.
    """
    with open(path, newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        missing = [name for name in LABEL_COLUMNS if name not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"labels file is missing columns: {', '.join(missing)}")

        labels = []
        for row in reader:
            if row["kind"] not in KINDS:
                raise ValueError(f"label {row['label_id']}: unknown kind {row['kind']!r}")
            labels.append({
                "label_id": row["label_id"],
                "kind": row["kind"],
                "rule_id": row["rule_id"],
                "username": row["username"],
                "evidence_lines": parse_lines(row["evidence_lines"], row["label_id"]),
                "event_count": int(row["event_count"]),
                "note": row["note"],
            })
    return labels


def alert_key(alert):
    """(rule_id, username, evidence line numbers) of an alert dictionary."""
    lines = tuple(sorted(row["raw_line_no"] for row in alert["evidence"]))
    return (alert["rule_id"], alert["username"], lines)


def label_key(label):
    """The same key for a label."""
    return (label["rule_id"], label["username"], label["evidence_lines"])


def match_alerts(alerts, labels):
    """Match alert dictionaries with the labels of kind 'alert'.

    Returns {"matched": [(label, alert), ...],
             "missed": labels with no alert,
             "unexpected": alerts with no label}.
    An alert matches a label when rule, username and evidence lines are equal.
    Each label can be matched once, so a duplicate alert is unexpected.
    """
    expected = {}
    for label in labels:
        if label["kind"] == "alert":
            expected[label_key(label)] = label

    matched = []
    unexpected = []
    for alert in alerts:
        key = alert_key(alert)
        if key in expected:
            matched.append((expected.pop(key), alert))
        else:
            unexpected.append(alert)

    missed = list(expected.values())
    return {"matched": matched, "missed": missed, "unexpected": unexpected}
