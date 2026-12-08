"""Parser for the Security Log Analyzer.

Step 1: read the CSV file and keep the original line number of every row.
Step 2: convert timestamps to datetime.
Step 3: validate required fields and the IP, and build normalized events.
Step 4: parse_csv() combines everything: events sorted by time, an error
report with line numbers, and counts of lines read, accepted and rejected.
Step 5: JSON input (a list of objects) and parse_file(), which picks the
reader from the file extension. Bad JSON stops with a clear message.
"""

import csv
import ipaddress
import json
import sys
from datetime import datetime

EXPECTED_COLUMNS = 6
FIELD_NAMES = ("timestamp", "source", "event_type", "username", "source_ip", "message")
TIMESTAMP_FORMATS = ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S")


class ParserError(Exception):
    """The input file cannot be processed at all (missing, unreadable, bad JSON)."""


def parse_timestamp(text):
    """Convert a timestamp string to a datetime.

    Accepts 'YYYY-MM-DD HH:MM:SS' and 'DD/MM/YYYY HH:MM:SS'.
    Raises ValueError if the text matches neither format.
    """
    text = text.strip()
    for fmt in TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    raise ValueError(f"invalid timestamp '{text}'")


def validate_ip(text):
    """Return the IPv4 address text if valid, else raise ValueError."""
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        raise ValueError(f"invalid IPv4 address '{text}'")


def make_event(line_no, fields):
    """Validate one row (6 fields) and return a normalized event dict.

    Raises ValueError with the reason if the row must be rejected.
    """
    timestamp, source, event_type, username, source_ip, message = (
        f.strip() for f in fields
    )
    for name, value in (
        ("timestamp", timestamp),
        ("source", source),
        ("event_type", event_type),
        ("username", username),
        ("source_ip", source_ip),
    ):
        if not value:
            raise ValueError(f"missing required field '{name}'")
    return {
        "raw_line_no": line_no,
        "timestamp": parse_timestamp(timestamp),
        "source": source,
        "event_type": event_type.lower(),
        "username": username,
        "source_ip": validate_ip(source_ip),
        "message": message or None,
    }


def read_csv_rows(path):
    """Read a CSV log file.

    Returns two lists:
      rows   - (line_no, fields) for every row that has 6 columns
      errors - (line_no, reason) for every row that cannot be used
    The header is line 1, so line_no matches the line number in the file.
    """
    rows = []
    errors = []
    try:
        with open(path, newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            next(reader, None)  # skip the header (line 1)
            for fields in reader:
                line_no = reader.line_num
                if not fields:
                    errors.append((line_no, "empty row"))
                elif len(fields) != EXPECTED_COLUMNS:
                    errors.append(
                        (line_no, f"expected {EXPECTED_COLUMNS} columns, found {len(fields)}")
                    )
                else:
                    rows.append((line_no, fields))
    except (FileNotFoundError, PermissionError, UnicodeDecodeError) as e:
        raise ParserError(f"Cannot read input file '{path}': {e}")
    return rows, errors


def build_events(rows, errors):
    """Turn (line_no, fields) rows into sorted events and an error report.

    errors already holds the rows rejected earlier. Returns (events, errors, stats).
    """
    lines_read = len(rows) + len(errors)  # every data line, good or bad
    events = []
    for line_no, fields in rows:
        try:
            events.append(make_event(line_no, fields))
        except ValueError as e:
            errors.append((line_no, str(e)))
    events.sort(key=lambda event: event["timestamp"])
    errors.sort()
    stats = {
        "read": lines_read,
        "accepted": len(events),
        "rejected": len(errors),
    }
    return events, errors, stats


def parse_csv(path):
    """Parse a CSV log file.

    Returns (events, errors, stats):
      events - normalized events, sorted by timestamp
      errors - list of (line_no, reason) for every rejected line, by line number
      stats  - dict with 'read', 'accepted' and 'rejected' counts
    """
    rows, errors = read_csv_rows(path)
    return build_events(rows, errors)


def read_json_rows(path):
    """Read a JSON log file: a list of objects with the six log fields.

    The record number (1 = first record) is used as the line number.
    Returns (rows, errors) like read_csv_rows. A file that is not valid JSON,
    or is not a list, raises ParserError with a clear message.
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, PermissionError, UnicodeDecodeError) as e:
        raise ParserError(f"Cannot read input file '{path}': {e}")
    except json.JSONDecodeError as e:
        raise ParserError(
            f"Invalid JSON in '{path}': {e.msg} (line {e.lineno}, column {e.colno})"
        )
    if not isinstance(data, list):
        raise ParserError(f"Invalid JSON in '{path}': expected a list of records")

    rows = []
    errors = []
    for record_no, record in enumerate(data, start=1):
        if not isinstance(record, dict):
            errors.append((record_no, "record is not an object"))
            continue
        fields = []
        for name in FIELD_NAMES:
            value = record.get(name)
            fields.append("" if value is None else str(value))
        rows.append((record_no, fields))
    return rows, errors


def parse_json(path):
    """Parse a JSON log file. Returns (events, errors, stats) like parse_csv."""
    rows, errors = read_json_rows(path)
    return build_events(rows, errors)


def parse_file(path):
    """Parse a .csv or .json log file, chosen by the file extension."""
    lower = path.lower()
    if lower.endswith(".csv"):
        return parse_csv(path)
    if lower.endswith(".json"):
        return parse_json(path)
    raise ParserError(f"Unsupported file type '{path}': use a .csv or .json file")


def print_error_report(errors, stats):
    """Print the counts and every rejected line with its reason."""
    print(f"Lines read: {stats['read']}")
    print(f"Accepted:   {stats['accepted']}")
    print(f"Rejected:   {stats['rejected']}")
    for line_no, reason in errors:
        print(f"  line {line_no}: {reason}")


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "docs/sample_logs.csv"
    try:
        events, errors, stats = parse_file(path)
    except ParserError as e:
        print(f"Error: {e}")
        sys.exit(1)
    print_error_report(errors, stats)
    print("first event:", events[0]["timestamp"], events[0]["username"])
    print("last event: ", events[-1]["timestamp"], events[-1]["username"])
    in_order = all(
        events[i]["timestamp"] <= events[i + 1]["timestamp"]
        for i in range(len(events) - 1)
    )
    print("sorted by time:", in_order)