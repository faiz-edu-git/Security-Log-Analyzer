# Security-Log-Analyzer
This is a repo made for the semester project of Cyber Security Y1 at UMT Lahore. <br>
## Group Members:
Faizullah Khan (S2024105036) \
Alishba Rafaqat (S2024105030) 

## What it does
The tool reads a log file (CSV or JSON), checks every line, runs five detection rules and saves the alerts. It can be used from the command line or from a graphical window (Tkinter).

| Rule | Detects |
|---|---|
| R1 | Repeated failed logins by one user |
| R2 | A successful login after repeated failures |
| R3 | A privilege change |
| R4 | Unusual number of data requests |
| R5 | Repeated access denied |

The thresholds are in `config.json`. Lines that cannot be used (wrong timestamp, missing field, bad IP) are rejected and reported with their line number.

## Requirements
Python 3 (developed and tested with Python 3.13 and 3.14). The tool itself uses only the standard library. `pytest` is needed to run the tests: `python -m pip install pytest`.

## How to run
Run from the repository root:

```
python src/loganalyzer/main.py --input docs/sample_logs.csv
python src/loganalyzer/main.py --input data/synthetic_logs.csv --export alerts_export.csv
```

| Option | Meaning |
|---|---|
| `--input` | Log file, `.csv` or `.json` (required) |
| `--config` | Rule settings (default: `config.json`) |
| `--db` | SQLite file for the results (default: `alerts.db`) |
| `--export` | Also write the alerts to this CSV file |

## Using the GUI
The graphical interface does the same work as the command line, in a window. Run it from the repository root:

```
python src/loganalyzer/gui.py
```

Tkinter comes with the standard Python installer on Windows, so nothing extra has to be installed.

1. Click **Browse...** next to *Log file* and choose a `.csv` or `.json` log file (for example `data/synthetic_logs.csv`). The *Config file* is `config.json` by default.
2. Click **Analyze**. The summary (lines read, accepted, rejected, alerts by severity and by rule) appears above the tabs.
3. The **Alerts** tab lists every alert. Use the *Severity* and *Rule* boxes to filter the list. Click an alert to see its reason and evidence lines below the table.
4. The **Rejected lines** tab shows every rejected line with its line number and reason.
5. **Save to database...** saves the events and alerts to a SQLite file. **Export alerts to CSV...** writes the alerts to a CSV file.
6. The **Evaluation** tab compares the alerts with a labels file (default `data/labels.csv`, so it fits `data/synthetic_logs.csv`). Click **Run evaluation** to see TP, FP, FN, TN, precision, recall, F1 and FPR for each rule and overall.

Errors (a missing file, invalid JSON, a bad config) are shown in a message box and in the status line at the bottom, and the window stays open.

## Where the results go
- The summary is printed on the screen: rejected lines with reasons, then the alerts (A-0001, A-0002 ...).
- The events and alerts are saved in the SQLite file given by `--db`. By default this is `alerts.db` in the folder where you run the command. It is replaced on every run (a warning is printed if it already exists), so one file always holds one run. Database files are ignored by Git.
- With `--export`, the alerts are also written to a CSV file (one row per alert, the evidence as JSON text).
- Errors (missing file, invalid JSON, bad config) print one line starting with `Error:` and the exit code is 1. An input file with no log lines gives a warning.

## Tests
```
python -m pytest
```

## Folders
- `src/loganalyzer/`: the program (parser, rules, engine, storage, command line, GUI)
- `tests/`: tests
- `data/`: generated dataset with labels, and a converted public log sample
- `docs/`: design, threat model, rule specification, alert format, data dictionary, weekly log