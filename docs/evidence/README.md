# Evidence

This folder holds the outputs and screenshots that support the results in the report. All commands were run from the repository root on a Windows 10 laptop with Python 3.14.5. The text files are the unchanged output of the command shown.

| File | Command or source | What it shows |
|---|---|---|
| `01-all-tests.png` | `python -m pytest -q` | Full test suite passes (236 tests at that time) |
| `02_sample_run.txt` | `python src/loganalyzer/main.py --input docs/sample_logs.csv --export demo_alerts.csv` | 63 lines read, 6 rejected (lines 58 to 63), 6 alerts |
| `03_exported_alerts.csv` | the `--export` file of the run above | The exported alerts, one row per alert, evidence as JSON text |
| `04_json_input.txt` | `python src/loganalyzer/main.py --input tests/data/sample_events.json` | JSON input: 5 records, 2 accepted, 3 rejected |
| `05_bad_json_error.txt` | `python src/loganalyzer/main.py --input tests/data/bad.json` | Invalid JSON gives one `Error:` line |
| `06_empty_file_warning.txt` | `python src/loganalyzer/main.py --input demo_empty.csv` | A file with no log lines gives a warning |
| `07_synthetic_run.txt` | `python src/loganalyzer/main.py --input data/synthetic_logs.csv` | 526 lines read, 6 rejected, 28 alerts |
| `08_loghub_run.txt` | `python src/loganalyzer/main.py --input data/loghub_openssh_sample.csv` | Public OpenSSH sample: 529 lines, 17 alerts (all R1) |
| `09_database_query.txt` | `python demo_query.py` (after the run of `07`) | Five alerts read back from the SQLite database |
| `10_evaluation.txt` | `python src/loganalyzer/evaluate.py --input data/synthetic_logs.csv --labels data/labels.csv` | TP 28, FP 0, FN 0, TN 22, and 6 of 6 malformed lines rejected |
| `evaluation_results.txt` | `evaluate.py` with `--output` | The saved evaluation result |
| `sensitivity_results.txt` | `sensitivity.py` | Evaluation with one setting changed at a time |
| `gui_summary_alerts.png` | `python src/loganalyzer/gui.py`, Alerts tab | Summary, alerts table, reason and evidence of one alert |
| `gui_rejected_lines.png` | GUI, Rejected lines tab | The 6 rejected lines with reasons |
| `gui_evaluation.png` | GUI, Evaluation tab | The same evaluation result as `10_evaluation.txt`, in the window |
| `gui_error.png` | GUI, choosing `tests/data/bad.json` | The error message box for invalid JSON; the window stays open |

Notes:
- `demo_empty.csv` and `demo_query.py` are small helper files used only for the demonstration. They are not in the repository (the `.gitignore` excludes `demo*`). `demo_empty.csv` is a CSV file with only the header line.
- The line "Warning: alerts.db already exists and will be replaced." in some outputs is expected: every run replaces the database file.
- `10_evaluation.txt` and the synthetic data give 100%. This shows that the rules follow their definitions. It does not show performance on real traffic (see Chapter 7).