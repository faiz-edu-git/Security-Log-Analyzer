"""Storage for the Security Log Analyzer (SQLite).

Step 1 (9 Dec): create the database with the events and alerts tables, and
save and load normalized events.
Step 2 (10 Dec): save and load alerts (in the format of alert_format.md) and
export them to CSV. The evidence list is saved as JSON text in one column.

One database file holds one analysis run: init_db() starts with empty tables,
so running the tool twice on the same input gives the same result.
Timestamps are datetime objects in the program and text 'YYYY-MM-DD HH:MM:SS'
in the database, because SQLite has no date type (see data_dictionary.md).
"""

import csv
import json
import sqlite3
import sys
from datetime import datetime

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
ALERT_FIELDS = (
    "alert_id", "rule_id", "rule_name", "severity", "timestamp",
    "username", "source_ip", "event_count", "reason", "evidence",
)

SCHEMA = """
DROP TABLE IF EXISTS events;
DROP TABLE IF EXISTS alerts;

CREATE TABLE events (
    raw_line_no INTEGER NOT NULL,
    timestamp   TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    event_type  TEXT    NOT NULL,
    username    TEXT    NOT NULL,
    source_ip   TEXT    NOT NULL,
    message     TEXT
);

CREATE TABLE alerts (
    alert_id    TEXT    PRIMARY KEY,
    rule_id     TEXT    NOT NULL,
    rule_name   TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    timestamp   TEXT    NOT NULL,
    username    TEXT    NOT NULL,
    source_ip   TEXT    NOT NULL,
    event_count INTEGER NOT NULL,
    reason      TEXT    NOT NULL,
    evidence    TEXT    NOT NULL
);
"""


class StorageError(Exception):
    """The database cannot be opened or written."""


def init_db(path):
    """Open the SQLite file (or ':memory:') and create empty tables.

    Existing tables are dropped first, so each run starts clean.
    Returns the connection.
    """
    try:
        conn = sqlite3.connect(path)
        conn.executescript(SCHEMA)
    except sqlite3.Error as e:
        raise StorageError(f"Cannot open database '{path}': {e}")
    return conn


def save_events(conn, events):
    """Save normalized events (dicts from parser.py). Returns how many were saved."""
    rows = [
        (
            event["raw_line_no"],
            event["timestamp"].strftime(TIMESTAMP_FORMAT),
            event["source"],
            event["event_type"],
            event["username"],
            event["source_ip"],
            event["message"],
        )
        for event in events
    ]
    try:
        with conn:  # one transaction: all events are saved or none
            conn.executemany(
                "INSERT INTO events (raw_line_no, timestamp, source, event_type,"
                " username, source_ip, message) VALUES (?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
    except sqlite3.Error as e:
        raise StorageError(f"Cannot save events: {e}")
    return len(rows)


def load_events(conn):
    """Read the events back as dicts with datetime timestamps, in time order."""
    cursor = conn.execute(
        "SELECT raw_line_no, timestamp, source, event_type, username, source_ip, message"
        " FROM events ORDER BY timestamp, raw_line_no"
    )
    return [
        {
            "raw_line_no": raw_line_no,
            "timestamp": datetime.strptime(timestamp, TIMESTAMP_FORMAT),
            "source": source,
            "event_type": event_type,
            "username": username,
            "source_ip": source_ip,
            "message": message,
        }
        for raw_line_no, timestamp, source, event_type, username, source_ip, message
        in cursor
    ]

def save_alerts(conn, alerts):
    """Save alerts given as dicts in the format of alert_format.md.

    This is what Alert.to_dict() returns: timestamps are already text and
    evidence is a list. Evidence is stored as JSON text in one column.
    Every alert must already have an alert_id (the engine numbers them).
    Returns how many alerts were saved.
    """
    for alert in alerts:
        if not alert.get("alert_id"):
            raise StorageError(
                "Cannot save alerts: an alert has no alert_id. "
                "The alerts must be numbered (A-0001, A-0002 ...) before they are saved."
            )
    rows = [
        tuple(
            json.dumps(alert[name]) if name == "evidence" else alert[name]
            for name in ALERT_FIELDS
        )
        for alert in alerts
    ]
    try:
        with conn:  # all alerts are saved or none
            conn.executemany(
                "INSERT INTO alerts (" + ", ".join(ALERT_FIELDS) + ") VALUES ("
                + ", ".join("?" for _ in ALERT_FIELDS) + ")",
                rows,
            )
    except sqlite3.Error as e:
        raise StorageError(f"Cannot save alerts: {e}")
    return len(rows)

def load_alerts(conn):
    """Read the alerts back as dicts (evidence is a list again), by alert_id."""
    cursor = conn.execute(
        "SELECT " + ", ".join(ALERT_FIELDS) + " FROM alerts ORDER BY alert_id"
    )
    alerts = []
    for row in cursor:
        alert = dict(zip(ALERT_FIELDS, row))
        alert["evidence"] = json.loads(alert["evidence"])
        alerts.append(alert)
    return alerts


def export_alerts_csv(conn, path):
    """Write all alerts to a CSV file, one row per alert.

    The evidence column holds the evidence list as JSON text.
    Returns how many alerts were written.
    """
    alerts = load_alerts(conn)
    try:
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=ALERT_FIELDS)
            writer.writeheader()
            for alert in alerts:
                row = dict(alert)
                row["evidence"] = json.dumps(alert["evidence"])
                writer.writerow(row)
    except OSError as e:
        raise StorageError(f"Cannot write '{path}': {e}")
    return len(alerts)


if __name__ == "__main__":
    # Quick check: parse a log file and save its events.
    # Usage: python src/loganalyzer/storage.py docs/sample_logs.csv demo.db
    from parser import parse_file

    log_path = sys.argv[1] if len(sys.argv) > 1 else "docs/sample_logs.csv"
    db_path = sys.argv[2] if len(sys.argv) > 2 else "demo.db"
    events, errors, stats = parse_file(log_path)
    conn = init_db(db_path)
    saved = save_events(conn, events)
    print(f"parsed {stats['accepted']} events, saved {saved} to {db_path}")
    for event_type, count in conn.execute(
        "SELECT event_type, COUNT(*) FROM events GROUP BY event_type ORDER BY event_type"
    ):
        print(f"  {event_type}: {count}")
    back = load_events(conn)
    print("first event read back:", back[0]["timestamp"], back[0]["username"])
    print("round trip equal:", back == events)
    # Alerts: save one example alert (the R1 example of alert_format.md).
    example = {
        "alert_id": "A-0001",
        "rule_id": "R1",
        "rule_name": "Repeated failed logins",
        "severity": "Medium",
        "timestamp": "2026-11-15 09:16:00",
        "username": "sara",
        "source_ip": "10.0.0.45",
        "event_count": 5,
        "reason": "5 login_failed events for sara within 60 seconds (threshold: 5 within 120 seconds)",
        "evidence": [
            {"raw_line_no": 15, "timestamp": "2026-11-15 09:15:00", "event_type": "login_failed", "source_ip": "10.0.0.45"},
            {"raw_line_no": 19, "timestamp": "2026-11-15 09:16:00", "event_type": "login_failed", "source_ip": "10.0.0.45"},
        ],
    }
    print("alerts saved:", save_alerts(conn, [example]))
    print("alert round trip equal:", load_alerts(conn) == [example])
    csv_path = db_path.rsplit(".", 1)[0] + "_alerts.csv"
    print(f"exported {export_alerts_csv(conn, csv_path)} alert(s) to {csv_path}")
    conn.close()