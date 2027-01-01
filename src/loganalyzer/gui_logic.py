"""The logic behind the graphical interface (no windows here, so it can be tested)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from loganalyzer.alerts import format_timestamp  # noqa: E402
from loganalyzer.config import load_config  # noqa: E402
from loganalyzer.engine import run_all_rules, summarize_alerts  # noqa: E402
from loganalyzer.evaluate import (  # noqa: E402
    check_rejected,
    evaluate,
    format_rejected,
    format_report,
    load_labels,
)
from loganalyzer.parser import parse_file  # noqa: E402
from loganalyzer.storage import export_alerts_csv, init_db, save_alerts, save_events  # noqa: E402


def analyze(input_path, config_path):
    """Run the whole pipeline on a log file.

    Returns a dictionary with the parser statistics and errors, the events,
    the alerts (as Alert objects and as dictionaries) and the summary counts.
    Errors from the config or the parser are raised as ConfigError or ParserError.
    """
    config = load_config(config_path)
    events, errors, stats = parse_file(input_path)
    alerts = run_all_rules(events, config)
    return {
        "input": input_path,
        "events": events,
        "errors": errors,
        "stats": stats,
        "alerts": alerts,
        "alert_dicts": [alert.to_dict() for alert in alerts],
        "summary": summarize_alerts(alerts),
    }


def filter_alerts(alert_dicts, severity="All", rule="All"):
    """Keep the alerts with this severity and rule ('All' keeps everything)."""
    return [
        alert
        for alert in alert_dicts
        if severity in ("All", alert["severity"]) and rule in ("All", alert["rule_id"])
    ]


def format_summary(result):
    """Two or three lines of counts for the top of the window."""
    stats, summary = result["stats"], result["summary"]
    severities = " | ".join(f"{name} {count}" for name, count in summary["by_severity"].items())
    rules = " | ".join(f"{name} {count}" for name, count in summary["by_rule"].items())
    lines = [
        f"Lines read: {stats['read']} | accepted: {stats['accepted']} | rejected: {stats['rejected']}",
        f"Alerts: {summary['total']}  ({severities})",
        f"By rule: {rules}",
    ]
    if stats["read"] == 0:
        lines.append("Warning: the input file has no log lines, so nothing was checked.")
    return "\n".join(lines)


def format_alert_details(alert):
    """The reason and evidence of one alert dictionary, as text."""
    lines = [
        f"{alert['alert_id']}  {alert['rule_id']} {alert['rule_name']}  [{alert['severity']}]",
        f"Time: {alert['timestamp']}    User: {alert['username']}    IP: {alert['source_ip']}"
        f"    Events: {alert['event_count']}",
        "",
        f"Reason: {alert['reason']}",
        "",
        "Evidence:",
    ]
    for row in alert["evidence"]:
        lines.append(
            f"  line {row['raw_line_no']:>4}  {row['timestamp']}  {row['event_type']:<16} {row['source_ip']}"
        )
    return "\n".join(lines)


def evaluation_text(result, labels_path):
    """Compare the alerts of this run with a labels file. Returns the report text."""
    labels = load_labels(labels_path)
    report = evaluate(result["alert_dicts"], labels)
    rejected = check_rejected(result["errors"], labels)
    return "\n".join([
        f"Evaluation of {result['input']} against {labels_path}",
        "",
        format_report(report),
        "",
        format_rejected(rejected),
    ])


def save_to_database(result, db_path):
    """Save the events and alerts in a SQLite file (an existing file is replaced)."""
    conn = init_db(db_path)
    try:
        save_events(conn, result["events"])
        save_alerts(conn, result["alert_dicts"])
    finally:
        conn.close()


def export_csv(result, csv_path):
    """Write the alerts to a CSV file. Returns how many alerts were written."""
    conn = init_db(":memory:")
    try:
        save_alerts(conn, result["alert_dicts"])
        return export_alerts_csv(conn, csv_path)
    finally:
        conn.close()
