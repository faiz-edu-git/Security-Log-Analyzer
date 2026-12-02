"""Parser for the Security Log Analyzer.

Step 1: read the CSV file and keep the original line number of every row.
Step 2: convert timestamps to datetime.
Validation (IPs, required fields) is added in the next steps.
"""

import csv
import sys
from datetime import datetime

EXPECTED_COLUMNS = 6
TIMESTAMP_FORMATS = ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S")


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
        raise SystemExit(f"Cannot read input file '{path}': {e}")
    return rows, errors


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "docs/sample_logs.csv"
    rows, errors = read_csv_rows(path)
    print(f"rows with 6 columns: {len(rows)}")
    print(f"rejected rows: {len(errors)}")
    for line_no, reason in errors:
        print(f"  line {line_no}: {reason}")
    print("first row:", rows[0])

    # Step 2 check: try to convert the timestamp of every row.
    good = 0
    for line_no, fields in rows:
        try:
            parse_timestamp(fields[0])
            good += 1
        except ValueError as e:
            print(f"  line {line_no}: {e}")
    print(f"valid timestamps: {good} of {len(rows)}")