"""Storage for the Security Log Analyzer (SQLite).

Step 1 (9 Dec): create the database with the events and alerts tables, and
save and load normalized events.
Alerts are saved and exported to CSV in the next step.

One database file holds one analysis run: init_db() starts with empty tables,
so running the tool twice on the same input gives the same result.
Timestamps are datetime objects in the program and text 'YYYY-MM-DD HH:MM:SS'
in the database, because SQLite has no date type (see data_dictionary.md).
"""

import sqlite3
import sys
from datetime import datetime

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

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
    conn.close()