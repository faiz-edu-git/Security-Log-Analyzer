"""Evaluation: compare the alerts with the labels (see docs/data_dictionary.md)."""

import argparse
import csv
import os
import sys

# Lets "python src/loganalyzer/evaluate.py" find the loganalyzer package.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from loganalyzer.config import ConfigError, load_config  # noqa: E402
from loganalyzer.engine import RULES, run_all_rules  # noqa: E402
from loganalyzer.parser import ParserError, parse_file  # noqa: E402

RULE_IDS = [rule.RULE_ID for rule, _ in RULES]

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

def safe_divide(numerator, denominator):
    """numerator / denominator, or None (not applicable) when the denominator is 0."""
    return numerator / denominator if denominator else None


def calculate_metrics(counts):
    """Precision, recall, F1 and false positive rate from TP, FP, FN and TN.

    A metric is None (not applicable) when its denominator is zero.
    F1 is None when precision or recall is None.
    """
    tp, fp, fn, tn = counts["TP"], counts["FP"], counts["FN"], counts["TN"]
    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)
    if precision is None or recall is None:
        f1 = None
    else:
        f1 = safe_divide(2 * precision * recall, precision + recall)
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": safe_divide(fp, fp + tn),
    }


def evaluate(alerts, labels):
    """Counts and metrics overall and for each rule."""
    overall = count_results(alerts, labels)
    report = {
        "overall": {"counts": overall, "metrics": calculate_metrics(overall)},
        "by_rule": {},
    }
    for rule_id in RULE_IDS:
        counts = count_results(alerts, labels, rule_id=rule_id)
        report["by_rule"][rule_id] = {"counts": counts, "metrics": calculate_metrics(counts)}
    return report


def format_metric(value):
    """0.8 -> '80.0%', None -> 'n/a'."""
    return "n/a" if value is None else f"{value * 100:.1f}%"


def format_report(report):
    """The results as a text table."""
    lines = [
        f"{'':<8}{'TP':>5}{'FP':>5}{'FN':>5}{'TN':>5}"
        f"{'Precision':>11}{'Recall':>9}{'F1':>8}{'FPR':>8}"
    ]
    rows = [("Overall", report["overall"])]
    rows += [(rule_id, report["by_rule"][rule_id]) for rule_id in report["by_rule"]]
    for name, part in rows:
        counts, metrics = part["counts"], part["metrics"]
        lines.append(
            f"{name:<8}{counts['TP']:>5}{counts['FP']:>5}{counts['FN']:>5}{counts['TN']:>5}"
            f"{format_metric(metrics['precision']):>11}{format_metric(metrics['recall']):>9}"
            f"{format_metric(metrics['f1']):>8}{format_metric(metrics['fpr']):>8}"
        )
    lines.append("")
    lines.append("n/a = not applicable (the denominator is zero).")
    lines.append(
        "Per-rule TN counts each label for ALL rules once per rule, "
        "so the TN column does not add up to the overall TN."
    )
    return "\n".join(lines)


def format_rejected(rejected):
    """One or more lines about the malformed lines check."""
    expected = len(rejected["correct"]) + len(rejected["missed"])
    lines = [f"Malformed lines: {len(rejected['correct'])} of {expected} expected lines were rejected."]
    if rejected["missed"]:
        lines.append(f"Accepted by mistake: lines {rejected['missed']}")
    if rejected["unexpected"]:
        lines.append(f"Rejected but not labelled: lines {rejected['unexpected']}")
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        description="Run the rules on a log file and compare the alerts with the labels."
    )
    parser.add_argument("--input", required=True, help="log file (CSV or JSON)")
    parser.add_argument("--labels", required=True, help="labels.csv")
    parser.add_argument("--config", default="config.json", help="config file (default: config.json)")
    parser.add_argument("--output", help="also write the results to this text file")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        events, errors, stats = parse_file(args.input)
        config = load_config(args.config)
        labels = load_labels(args.labels)
    except (ConfigError, ParserError, ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    alerts = [alert.to_dict() for alert in run_all_rules(events, config)]
    text = "\n".join([
        f"Evaluation of {args.input} against {args.labels}",
        "",
        format_report(evaluate(alerts, labels)),
        "",
        format_rejected(check_rejected(errors, labels)),
    ])
    print(text)
    if args.output:
        try:
            folder = os.path.dirname(args.output)
            if folder:
                os.makedirs(folder, exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as file:
                file.write(text + "\n")
        except OSError as error:
            print(f"Error: cannot write {args.output}: {error}", file=sys.stderr)
            return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
