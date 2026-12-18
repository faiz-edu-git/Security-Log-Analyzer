"""Command-line interface for the Security Log Analyzer.

Run from the repository root, for example:

    python src/loganalyzer/main.py --input docs/sample_logs.csv
    python src/loganalyzer/main.py --input data/synthetic_logs.csv --export alerts.csv

Steps: load the config, read and validate the log file, run the rules,
save the events and alerts in a SQLite file, and print a summary.
Errors from the config, the parser or the storage are printed as one
clear line and the program ends with exit code 1.
"""

import argparse
import os
import sys

# Lets `python src/loganalyzer/main.py` find the loganalyzer package.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from loganalyzer.alerts import format_timestamp  # noqa: E402
from loganalyzer.config import ConfigError, load_config  # noqa: E402
from loganalyzer.engine import run_all_rules, summarize_alerts  # noqa: E402
from loganalyzer.parser import ParserError, parse_file, print_error_report  # noqa: E402
from loganalyzer.storage import (  # noqa: E402
    StorageError,
    export_alerts_csv,
    init_db,
    save_alerts,
    save_events,
)


def build_parser():
    """The command-line options."""
    parser = argparse.ArgumentParser(
        description="Read a log file (CSV or JSON), run the detection rules and save the alerts."
    )
    parser.add_argument("--input", required=True, help="log file to analyze (.csv or .json)")
    parser.add_argument("--config", default="config.json", help="rule settings (default: config.json)")
    parser.add_argument("--db", default="alerts.db", help="SQLite file for the results (default: alerts.db)")
    parser.add_argument("--export", help="also write the alerts to this CSV file")
    return parser


def print_summary(alerts):
    """Print the counts by severity and by rule, then every alert."""
    summary = summarize_alerts(alerts)
    print(f"Alerts: {summary['total']}")
    for severity, count in summary["by_severity"].items():
        print(f"  {severity}: {count}")
    for rule_id, count in summary["by_rule"].items():
        print(f"  {rule_id}: {count}")
    for alert in alerts:
        print(
            f"{alert.alert_id}  {alert.severity:<6}  {alert.rule_id}  "
            f"{format_timestamp(alert.timestamp)}  {alert.username}  "
            f"({alert.event_count} events)"
        )


def run(args):
    """Run the whole pipeline. Returns the exit code."""
    config = load_config(args.config)
    events, errors, stats = parse_file(args.input)
    print_error_report(errors, stats)
    if stats["read"] == 0:
        print("Warning: the input file has no log lines, so nothing was checked.", file=sys.stderr)    
    alerts = run_all_rules(events, config)

    if os.path.exists(args.db):
        print(f"Warning: {args.db} already exists and will be replaced.", file=sys.stderr)
    conn = init_db(args.db)
    try:
        save_events(conn, events)
        save_alerts(conn, [alert.to_dict() for alert in alerts])
        if args.export:
            export_alerts_csv(conn, args.export)
    finally:
        conn.close()

    print_summary(alerts)
    print(f"Saved to {args.db}")
    if args.export:
        print(f"Alerts exported to {args.export}")
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (ConfigError, ParserError, StorageError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())