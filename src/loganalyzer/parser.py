"""Parser for the Security Log Analyzer.

Step 1: read the CSV file and keep the original line number of every row.
Validation (timestamps, IPs, required fields) is added in the next steps.
"""

import csv
import sys

EXPECTED_COLUMNS = 6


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
    