"""Sensitivity: evaluate the rules with one setting changed at a time."""

import argparse
import copy
import os
import sys

# Lets "python src/loganalyzer/sensitivity.py" find the loganalyzer package.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from loganalyzer.config import ConfigError, load_config  # noqa: E402
from loganalyzer.engine import run_all_rules  # noqa: E402
from loganalyzer.evaluate import calculate_metrics, count_results, format_metric, load_labels  # noqa: E402
from loganalyzer.parser import ParserError, parse_file  # noqa: E402

# (config section, setting, new value): one change at a time.
CHANGES = [
    ("r1_failed_logins", "threshold", 4),
    ("r1_failed_logins", "threshold", 6),
    ("r1_failed_logins", "window_seconds", 60),
    ("r1_failed_logins", "window_seconds", 180),
    ("r2_success_after_failures", "success_within_seconds", 60),
    ("r2_success_after_failures", "success_within_seconds", 180),
    ("r3_privilege_change", "enabled", False),
    ("r4_request_burst", "threshold", 6),
    ("r4_request_burst", "threshold", 10),
    ("r5_access_denied", "threshold", 2),
    ("r5_access_denied", "threshold", 4),
]


def run_scenario(name, events, labels, config):
    """Run all rules with this config and evaluate. Returns one result row."""
    alerts = [alert.to_dict() for alert in run_all_rules(events, config)]
    counts = count_results(alerts, labels)
    return {"change": name, "counts": counts, "metrics": calculate_metrics(counts)}


def run_sensitivity(events, labels, base_config, changes=CHANGES):
    """Evaluate the unchanged config, then each change on its own."""
    rows = [run_scenario("Unchanged settings", events, labels, base_config)]
    for section, key, value in changes:
        config = copy.deepcopy(base_config)
        old = config[section][key]
        config[section][key] = value
        rule = section.split("_")[0].upper()
        rows.append(run_scenario(f"{rule} {key}: {old} -> {value}", events, labels, config))
    return rows


def format_sensitivity(rows):
    """The results as a text table."""
    lines = [
        f"{'Change':<40}{'TP':>4}{'FP':>4}{'FN':>4}{'TN':>4}"
        f"{'Precision':>11}{'Recall':>9}{'F1':>8}{'FPR':>8}"
    ]
    for row in rows:
        counts, metrics = row["counts"], row["metrics"]
        lines.append(
            f"{row['change']:<40}{counts['TP']:>4}{counts['FP']:>4}{counts['FN']:>4}{counts['TN']:>4}"
            f"{format_metric(metrics['precision']):>11}{format_metric(metrics['recall']):>9}"
            f"{format_metric(metrics['f1']):>8}{format_metric(metrics['fpr']):>8}"
        )
    lines.append("")
    lines.append("n/a = not applicable (the denominator is zero).")
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        description="Evaluate the rules with one setting changed at a time."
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

    text = "\n".join([
        f"Sensitivity of {args.input} against {args.labels}",
        "",
        format_sensitivity(run_sensitivity(events, labels, config)),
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
