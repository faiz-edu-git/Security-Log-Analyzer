# Chapter 5 (part A): Implementation of the parser, configuration, storage and command line

## 5.1 Overview

This part of the implementation covers the four modules that handle the data going into and out of the rule engine: the parser (`parser.py`), the configuration loader (`config.py`), the storage module (`storage.py`) and the command-line program (`main.py`). Together they are about 600 lines of Python and use only the standard library (`csv`, `json`, `sqlite3`, `argparse`, `ipaddress`, `datetime`). The detection rules and the engine are described in part B of this chapter.

The modules follow the design of Chapter 4. Each one has one job, has its own error type, and is tested on its own. The error types are `ParserError`, `ConfigError` and `StorageError`. A function in these modules never ends the program. It raises an error, and only `main.py` decides what to print and which exit code to return.

## 5.2 The parser

### 5.2.1 Reading the file

The parser reads a log file and returns three things: the list of valid events, the list of rejected lines with the reason for each, and the counts of lines read, accepted and rejected. The function `parse_file` chooses the reader from the file extension: `.csv` goes to `parse_csv`, `.json` to `parse_json`, and any other extension raises a `ParserError`. Both readers produce the same intermediate form, a list of (line number, six fields) pairs, and share the same function `build_events` for validation. This keeps the CSV and JSON paths identical after the reading step.

For CSV the standard `csv` module is used, so a field with a comma inside quotes is read correctly. The header is line 1, so the line number of a data row is the same as the line number the user sees in a text editor. This matters because every rejected line and every alert refers to it. For JSON the file must contain a list of objects, and the record number (1 for the first record) is used as the line number. A JSON record with a missing key is treated like an empty field.

A row is rejected before validation if it is empty or does not have exactly six columns, for example `expected 6 columns, found 4`.

### 5.2.2 Validation and normalisation

Each row that has six fields is checked by `make_event`. All fields are trimmed of spaces. The five required fields (timestamp, source, event type, username and source IP) must not be empty, and only `message` may be empty. Then:

- The timestamp is converted by `parse_timestamp`, which tries two formats in turn, `YYYY-MM-DD HH:MM:SS` and `DD/MM/YYYY HH:MM:SS`, and raises an error that names the bad text if neither fits.
- The source IP is checked with the `ipaddress` module, so a value such as `999.999.1.1` is rejected, and only IPv4 addresses are accepted.
- The event type is changed to lower case.

If a check fails, `make_event` raises a `ValueError` whose message is the reason, and `build_events` catches it, stores the pair (line number, reason) and continues with the next row. This is the central design decision of the parser: **a bad line never stops the program.** It is counted, reported with its reason, and the remaining lines are processed. On the generated dataset of 526 lines, 6 lines are rejected and 520 are used (Chapter 6); in the Loghub sample all 529 lines are accepted.

The result of a valid row is a dictionary with seven keys: `raw_line_no`, `timestamp` (a `datetime` object), `source`, `event_type`, `username`, `source_ip` and `message`. After all rows are processed, the events are sorted by timestamp and the errors by line number. Sorting is done here once, so the rule engine can assume that the events are in time order.

### 5.2.3 Errors that stop the parser

Some problems affect the whole file and not one line. A missing or unreadable file, a file that is not valid UTF-8, JSON that cannot be decoded, a JSON file that is not a list, and an unsupported extension all raise `ParserError`. For invalid JSON the message contains the position of the error, for example `Invalid JSON in 'tests/data/bad.json': Expecting value (line 1, column 49)`.

An earlier version of the parser ended the program with `SystemExit` after such a problem. This was found in the code review by the other team member (defect D-02): a library function should not end the program, because the caller cannot handle the problem or test it. It was changed to raise `ParserError`, and the tests were updated.

### 5.2.4 What the parser does not check

The parser checks that the event type is present, but it does not check that it is one of the five known types. An unknown type is accepted and simply does not match any rule. This was chosen so that new log sources do not lose lines, but it means a misspelt event type is not reported. The parser also does not detect duplicate lines.

## 5.3 The configuration loader

The thresholds of the rules are not written in the rule code. They are in `config.json`, for example `"r1_failed_logins": {"threshold": 5, "window_seconds": 120}`. This lets the user change a threshold without changing the program, and it allowed the sensitivity experiments in Chapter 6, where one setting is changed at a time.

`load_config` reads the file and `validate_config` checks it before any rule runs. Every rule section and every setting must exist, every number must be a whole number greater than zero, and the `enabled` flag of R3 must be true or false. One detail was needed: in Python a boolean is also an integer, so `true` would pass an integer check, and it is excluded explicitly. Any problem raises `ConfigError` with a message that names the missing or wrong setting, such as `Missing setting: r4_request_burst.threshold`. Checking the file at the start means a typing mistake in the configuration is found in the first second and not in the middle of a run.

## 5.4 The storage module

### 5.4.1 Database design

The results are stored in SQLite, which needs no server and keeps everything in one file. There are two tables.

| Table | Content | Key |
|---|---|---|
| `events` | the seven fields of every accepted event | none (several events may share a timestamp) |
| `alerts` | the ten fields of the alert format (`alert_id`, `rule_id`, `rule_name`, `severity`, `timestamp`, `username`, `source_ip`, `event_count`, `reason`, `evidence`) | `alert_id` |

SQLite has no date type, so timestamps are stored as text in the format `YYYY-MM-DD HH:MM:SS`. This format sorts correctly as text, and `load_events` converts it back to a `datetime`. The evidence of an alert is a list of events, and it is saved as JSON text in one column, which keeps the schema small and keeps the evidence together with its alert. `load_alerts` turns it back into a list.

`init_db` drops both tables and creates them again, so **one database file always holds one run.** Running the tool twice on the same input gives the same file content, and old results can never be mixed with new ones. The cost is that an older database is replaced, which is why `main.py` prints a warning when the file already exists (defect D-04).

### 5.4.2 Safe writing

All values are passed to SQLite with `?` placeholders and never joined into the SQL text, so a username like `x'; DROP TABLE events; --` from a hostile log file is stored as plain text and cannot change the query. This matters because the usernames come from a file that the tool does not control.

Events and alerts are saved with `executemany` inside a `with conn:` block, which is one transaction: either all rows are saved or none. If SQLite reports an error, it is converted to `StorageError`.

`save_alerts` also checks that every alert has an `alert_id` before it writes anything. Without this check, two alerts with an empty id would give an unclear database error. With it, the error says that the alerts must be numbered first (defect D-03). `export_alerts_csv` reads the alerts back from the database and writes one CSV row per alert, with the evidence as JSON text, so the export is always consistent with what was stored.

## 5.5 The command-line program

`main.py` connects all modules in one command. The function `run` does the following steps in order:

1. load and validate the configuration,
2. parse the input file and print the rejected lines with the counts,
3. run the rules and number the alerts,
4. open the database (with a warning if the file exists), save the events and alerts, and export the CSV file if requested,
5. print the summary: total alerts, counts by severity and by rule, and one line for each alert.

The options are `--input` (required), `--config` (default `config.json`), `--db` (default `alerts.db`) and `--export`. The program uses the standard `argparse` module, which also produces the help text and exits with code 2 for a wrong option.

All three error types are caught in one place, in `main`. The program prints one line starting with `Error:` on the error stream and returns exit code 1. A user therefore never sees a Python traceback for a problem such as a missing file, a bad configuration or invalid JSON. Warnings (an input file with no log lines, a database that will be replaced) are printed on the error stream and the exit code stays 0, because the run itself succeeded. The empty-file warning was added after an integration run showed that an empty file gave "Lines read: 0" without any hint (defect D-06). The database connection is closed in a `finally` block, so it is closed even when a save fails.

## 5.6 Summary

The four modules turn a messy file into clean events, keep the settings outside the code, store the results in a form that can be queried, and report every problem in one clear line. The main design choices were to reject single lines instead of stopping, to raise errors instead of ending the program, to validate the configuration before use, and to make one database file hold exactly one run. The tests that check these behaviours, and the measured speed of the whole pipeline, are in Chapter 6.