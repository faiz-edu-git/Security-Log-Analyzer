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

def hits_label(alert, label):
    """True if an alert is about the same case as a 'no_alert' label.

    Same username, the rule of the label (or any rule when the label says
    ALL), and at least one evidence line in common.
    """
    same_rule = label["rule_id"] in ("ALL", alert["rule_id"])
    same_user = alert["username"] == label["username"]
    alert_lines = {row["raw_line_no"] for row in alert["evidence"]}
    shares_a_line = not label["evidence_lines"] or bool(alert_lines & set(label["evidence_lines"]))
    return same_rule and same_user and shares_a_line


def count_results(alerts, labels, rule_id=None):
    """Count TP, FP, FN and TN.

    TP: alerts that match an 'alert' label.
    FP: alerts that match no label (every such alert counts once).
    FN: 'alert' labels without a matching alert.
    TN: 'no_alert' labels that no alert is about.
    With rule_id, only the alerts of that rule and the labels of that rule
    (plus the labels for ALL rules) are counted.
    """
    if rule_id is not None:
        alerts = [alert for alert in alerts if alert["rule_id"] == rule_id]
        labels = [label for label in labels if label["rule_id"] in (rule_id, "ALL")]

    result = match_alerts(alerts, labels)
    true_negatives = [
        label
        for label in labels
        if label["kind"] == "no_alert"
        and not any(hits_label(alert, label) for alert in alerts)
    ]
    return {
        "TP": len(result["matched"]),
        "FP": len(result["unexpected"]),
        "FN": len(result["missed"]),
        "TN": len(true_negatives),
    }


def check_rejected(errors, labels):
    """Compare the lines the parser rejected with the 'malformed' labels.

    `errors` is the list of (line_no, reason) from parse_csv.
    Returns sorted line numbers: correct (rejected and expected),
    missed (expected but accepted) and unexpected (rejected but not expected).
    """
    expected = {
        line
        for label in labels
        if label["kind"] == "malformed"
        for line in label["evidence_lines"]
    }
    rejected = {line_no for line_no, reason in errors}
    return {
        "correct": sorted(expected & rejected),
        "missed": sorted(expected - rejected),
        "unexpected": sorted(rejected - expected),
    }
