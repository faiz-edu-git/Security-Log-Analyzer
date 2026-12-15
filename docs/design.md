# Design

This document describes how the Security Log Analyzer is organised: the stages a log file goes through, what each module does, and how the parts connect. Field-level details are in `data_dictionary.md` (input fields, validation, thresholds, labelling) and `event_format.md` (the normalized event). They are linked here, not copied.

## 1. Pipeline overview

1. **Read and validate.** The parser reads the input file (CSV or JSON) and checks every line.
2. **Normalize.** Accepted lines become normalized events, sorted by time. Rejected lines go to an error report.
3. **Detect.** The rule engine applies rules R1 to R5 to the events, using thresholds from the config file.
4. **Alert.** Each match produces an alert with evidence (the line numbers of the events that caused it).
5. **Store.** Events and alerts are saved to SQLite, and alerts can be exported to CSV.
6. **Report.** The command-line interface prints a summary.
7. **Evaluate.** `evaluate.py` compares the alerts with the hand-made `labels.csv` and calculates the metrics.

## 2. Modules

| Module | Purpose | Owner |
|---|---|---|
| `config.py` | Loads thresholds from the config file and checks that the values are valid | Alishba |
| `parser.py` | Reads the input, validates each line, produces normalized events and an error report | Alishba |
| `storage.py` | Saves events and alerts to SQLite and exports alerts to CSV | Alishba |
| `main.py` | Command-line interface: reads `--input` and `--config`, runs the pipeline, prints the summary | Alishba |
| `generate_logs.py`, `benchmark.py` | Create the larger labelled dataset and measure processing time | Alishba |
| `alerts.py` | Alert structure and alert IDs | Faizullah |
| `engine.py`, `rules/` | Rules R1 to R5 and the function that runs them on the events | Faizullah |
| `evaluate.py` | Compares alerts with labels and calculates precision, recall, F1 and false positive rate | Faizullah |

All code is in `src/loganalyzer/`. Tests are in `tests/`.

## 3. Data passed between the modules

**Normalized event.** One per accepted line, with the fields `raw_line_no`, `timestamp` (a datetime inside the program, text `YYYY-MM-DD HH:MM:SS` when saved), `source`, `event_type`, `username`, `source_ip` and `message`. The rules never read `message`. See `event_format.md`.

**Events list.** The parser returns the events sorted by `timestamp`, so the rules always receive them in time order.

**Alert.** The alert fields are defined in `alert_format.md` and the severity levels in `rules.md`. `storage.py` follows that format.

**Config.** Thresholds and time windows for each rule, in `config.json` (final evaluation) and `config_sample.json` (small sample tests).

## 4. Architecture diagram

```mermaid
flowchart LR
    A["Log file (CSV or JSON)"] --> B["Parser and validator<br/>parser.py"]
    CFG["config.json"] --> D["Config loader<br/>config.py"]
    B -->|"rejected lines and reasons"| E["Error report"]
    B -->|"normalized events, sorted by time"| F["Rule engine<br/>engine.py and rules/"]
    D -->|"thresholds"| F
    F -->|"alerts with evidence"| G[("Storage<br/>SQLite and CSV export")]
    B -->|"events"| G
    G --> H["CLI summary<br/>main.py"]
    E --> H
    G --> I["Evaluation<br/>evaluate.py"]
    L["labels.csv"] --> I
```

Reading the diagram: the parser is the only part that touches the raw file. Everything after it works on clean events. The rule engine gets its numbers from the config loader, so thresholds can change without changing code.

## 5. Error handling

- A line that cannot be accepted (bad timestamp, bad IP, missing required field, wrong number of columns, empty row) is rejected and never stops the program.
- Each rejected line is recorded with its line number and the reason.
- The parser reports how many lines were read, accepted and rejected.
- A missing or invalid config file stops the program with a clear message.
- A bad input file (missing, unreadable, invalid JSON) stops the program with a clear message instead of a crash.

## 6. Storage
SQLite database (one file per run) with two tables, `events` and `alerts`. `init_db` drops and recreates both tables, so running the tool twice on the same input gives the same result. The `events` table has the seven fields of the normalized event (`raw_line_no`, `timestamp`, `source`, `event_type`, `username`, `source_ip` and `message`). Timestamps are stored as text in the form `YYYY-MM-DD HH:MM:SS` because SQLite has no date type, and they are converted back to datetime when the events are loaded. The `alerts` table follows `alert_format.md`: `alert_id` (primary key), `rule_id`, `rule_name`, `severity`, `timestamp`, `username`, `source_ip`, `event_count`, `reason` and `evidence`. The evidence list is stored as JSON text in one column. Values are passed to SQL with `?` placeholders and never joined into the SQL text, so hostile input in a log line cannot change the query. Saving uses one transaction, so a failed save leaves no partly written data. `export_alerts_csv(conn, path)` writes the saved alerts to a CSV file, one row per alert, with the evidence as JSON text. Each alert refers to its events through their `raw_line_no`, so an analyst can go from an alert back to the original lines. Errors raise `StorageError`, in the same way as `ParserError` and `ConfigError`.

## 7. Rules and alerts

The rule engine (`engine.py`) receives the sorted events and the loaded
config. It runs rules R1 to R5 one after another. Each rule looks at
one event type, groups the events by username (R3 checks every event on
its own) and compares the counts and times with its thresholds from
`config.json`. No threshold is written in the code.

| Rule | Detects | Events used | Severity |
|---|---|---|---|
| R1 | Repeated failed logins | login_failed | Medium |
| R2 | Success after repeated failures | login_failed, login_success | High |
| R3 | Privileged account change | privilege_change | High |
| R4 | Unusual request volume | data_request | Medium |
| R5 | Repeated access denied | access_denied | Medium |

**How alerts are created.** When a rule finds a pattern, it creates one
alert for the whole burst, with the rule, severity, username, time, a
reason built from the real numbers, and the events as evidence. After
all rules have run, the engine sorts the alerts by timestamp, rule and
username and numbers them A-0001, A-0002 and so on, so the same input
always gives the same IDs. The rules never read the message text.
The alert fields are in `alert_format.md`. The rule definitions, test
cases and severity table are in `rules.md`.

## 8. Design decisions

- **Thresholds in a config file:** numbers can be changed without editing code, and the small sample tests and the final evaluation can use different settings.
- **Rules ignore the message text:** detection depends on event patterns, so results do not depend on the wording in the data.
- **Parser and rules are separate:** the parser can be tested alone, and the rules receive clean events.
- **Rejected lines are reported, not hidden:** an analyst can see which input could not be used.
- **SQLite for storage:** one file, no server, part of Python's standard library.
- **One owner per file:** parser, storage, config and CLI belong to one member and rules, alerts and evaluation to the other, so pull requests do not clash.
