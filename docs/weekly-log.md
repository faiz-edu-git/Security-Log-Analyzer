# Weekly Log

Record of weekly progress, decisions, problems and plans. One entry per week.

## Week 1 (17 to 23 November 2026)

### Work completed

#### Alishba Rafaqat
- Created the first dataset, sample_logs.csv, with normal activity and example attacks (17 Nov).
- Extended it to 63 data rows with negative cases, boundary cases (one below, at and above the planned thresholds), and 6 deliberately malformed lines (18 Nov).
- Wrote docs/data_dictionary.md: input fields, validation rules, event types, normalized event schema (19 Nov).
- Clarified that the timestamp is a datetime object inside the program and text when saved (21 Nov).
- Added the proposed detection thresholds for R1 to R5 and the labelling method, with the expected alerts and rejected lines for sample_logs.csv (22 Nov).

#### Faizullah Khan
- Studied the project brief: the five detection rules, the testing types, the evaluation metrics (TP, FP, FN, TN, precision, recall, F1, FPR) and the report structure.
- Agreed the six event fields with Alishba and wrote docs/event_format.md (18 Nov).
- Reviewed the first sample data and gave feedback on gaps: no access_denied events, too few normal and boundary cases, and messages that revealed the expected result (19 Nov).
- Updated docs/event_format.md to match docs/data_dictionary.md (added raw_line_no, the full list of sources, the missing-field rule, and which rule uses each event type) (20 Nov).
- Asked Alishba whether the parser outputs the timestamp as a datetime object or as text, and agreed the rule for alert evidence (see Decisions) (21 Nov).
- Created the src/loganalyzer/ and tests/ folders in the repository (21 Nov).
- Wrote a practice script, scratch/events_practice.py, to work with events as Python dictionaries and datetime values (23 Nov).
- Made a personal 12-week task plan for the detection and evaluation part.

### Decisions
- Log format: CSV with six fields (timestamp, source, event_type, username, source_ip, message).
- Required fields: lines with a missing required field are rejected. Only message may be empty.
- Timestamp: two input formats accepted, one normalized format.
- Rule messages are kept neutral so detection depends on event patterns, not keywords.
- Detection rules use only timestamp, event_type, username and source_ip. They never read the message text. raw_line_no is used as evidence in alerts.
- Timestamps are datetime objects inside the program. In saved files and in alert evidence they are text in the format YYYY-MM-DD HH:MM:SS.
- Proposed thresholds: R1 5 in 120 s, R2 5 failures then success, R3 any privilege change, R4 8 in 60 s, R5 3 in 120 s. To be confirmed by Faizullah.

### Problems and how they were handled
- GitHub shows a warning on the CSV preview because of the malformed lines. These lines are intentional and will be explained in the README.
- The two event format documents did not match (sources, missing-field handling). Fixed by aligning event_format.md with the data dictionary.
- The first sample data did not cover every rule (no access_denied events, few normal cases). More cases were added to the dataset.

### Plan for Week 2 (24 to 30 November)
- config.json with the thresholds (Alishba).
- Design document and architecture diagram (Alishba).
- Threat model: assets, threats, assumptions, ethics (Alishba).
- Literature review: 4 sources each, and a comparison matrix.
- Confirm the thresholds, then write the rule specifications for R1 to R5, the severity table and the alert format (Faizullah).
- Practice the time-window logic with a small script before writing the rules (Faizullah).
- Prepare the D2 package.

## Week 2 (24 to 30 November 2026)

### Work completed

#### Alishba Rafaqat

- Created config.json with the detection thresholds (24 Nov).
- Wrote docs/design.md: pipeline, modules, data passed between them, error handling, storage, and an architecture diagram (25 to 26 Nov).
- Aligned config.json and docs/data_dictionary.md with the rule specifications: R2 window of 120 s and R4 of 8 per 60 s (27 Nov).
- Wrote docs/threat_model.md: assets, threats the tool detects, threats to the tool itself, assumptions, ethics. Updated the R4 and R5 severity to Medium after the rule specifications were published (27 Nov).
- Added four sources to docs/literature_matrix.md: NIST SP 800-61 Rev. 3, Python datetime, Python csv, SQLite date and time functions (28 Nov).
- Wrote src/loganalyzer/config.py, which loads config.json and checks every value (29 Nov).
- Checked the D2 package: design, threat model, rule specifications, alert format and config are all in the repository and the thresholds and severity levels match (1 Dec).

#### Faizullah Khan

- Wrote the rule specifications for R1 to R5 in docs/rules.md: conditions, steps, examples, test cases and limitations (25 to 27 Nov).
- Confirmed the thresholds with Alishba, who aligned config.json (27 Nov).
- Wrote the severity levels with reasons (28 Nov).
- Wrote docs/alert_format.md: fields, evidence, per-rule reason text (29 and 30 Nov).
- Renamed the package folder to src/loganalyzer, because a folder name with a hyphen cannot be imported in Python (29 Nov).
- Fixed a typo in scratch/events_practice.py and a wrong reference in design.md (29 Nov).
- Checked that the rule examples match the labelled sample data and updated them (30 Nov).
- Added the rules and alerts section to docs/design.md (30 Nov).

### Decisions
- Thresholds confirmed: R1 5 failures in 120 s, R2 5 failures in 120 s then a success within 120 s of the last failure, R3 any privilege change, R4 8 requests in 60 s, R5 3 denials in 120 s.
- All rules are grouped per username. R3 checks each event on its own.
- Severity is fixed per rule: R1, R4, R5 Medium; R2, R3 High.
- One alert per burst. Alert IDs are assigned after sorting, so the same input always gives the same IDs.
- An alert's timestamp is the time the pattern was completed.
- Thresholds are kept in config.json and not in the code. A separate config_sample.json is planned for the small test files.
- Timestamps are saved as text in the format YYYY-MM-DD HH:MM:SS, because SQLite has no dedicated date and time type.
- NIST SP 800-61 Rev. 3 is cited as the current version.

### Problems and how they were handled
- The package folder name contained a hyphen and could not be imported. It was renamed.
- The examples in the rule specs did not match the sample data. They were replaced with the real labelled cases.
- NIST SP 800-61 Rev. 2, the version listed in the project brief, was withdrawn on 3 April 2025. The literature matrix cites Rev. 3 and notes the change.
- The first SQLite page chosen described an old version of SQLite. It was replaced by the Date And Time Functions page, which was checked against the current documentation.
- The R4 threshold was first proposed as 8 and later suggested as 20. It was settled at 8 per 60 s and checked against the sample data (tariq: 8 requests gives an alert, rida: 7 requests gives none).

### Plan for Week 3 (1 to 7 December)
- Literature matrix: 4 sources on detection rules and evaluation (Faizullah).
- alerts.py with the Alert class and to_dict, and the first pytest test (Faizullah).
- Test plan for the rules, and a review of the parser pull request (Faizullah).
- parser.py: read the CSV, convert both timestamp formats to datetime, validate IPs and required fields, report rejected lines, sort by time, handle JSON input (Alishba).
- Parser tests and config_sample.json. Open the parser pull request for Faizullah to review (Alishba).


## Week 3 (1 to 7 December 2026)

### Work completed

#### Alishba Rafaqat

- Wrote src/loganalyzer/parser.py step by step: read the CSV and keep line numbers (1 Dec), convert both timestamp formats to datetime (2 Dec), validate required fields and IPv4 addresses and build normalized events (3 Dec), add parse_csv with an error report, counts and time sorting (4 Dec), add JSON input and parse_file (5 Dec).
- Added the JSON input format to docs/data_dictionary.md (5 Dec).
- Wrote tests/test_parser.py and tests/test_config.py (46 tests passing) and config_sample.json with small thresholds for tests (6 Dec).
- Opened the parser pull request for Faizullah to review (7 Dec).

#### Faizullah Khan

- Wrote the literature matrix rows for NIST SP 800-92, the OWASP Logging Cheat Sheet, MITRE ATT&CK T1110 and the Google ML Crash Course metrics page (2 and 3 Dec).
- Wrote a datetime practice script (3 Dec).
- Created src/loganalyzer/alerts.py with the Alert class and the alert ID helper (4 Dec).
- Added Alert.to_dict with text timestamps, pytest.ini and tests/test_alerts.py, 5 tests passing (5 Dec).
- Wrote docs/test_plan_rules.md with the planned tests for R1 to R5 (6 Dec).
- Reviewed Alishba's parser pull request, ran her tests and left comments (7 Dec).

### Decisions

- JSON input is a list of records with the same six fields as the CSV header. The record number is used as raw_line_no.
- A file that is not valid JSON, or is not a list, stops the program with a clear message. A single bad record is rejected and reported, and the rest of the file is processed.
- CSV and JSON records go through the same validation function, so both formats give the same results.
- Events are sorted by timestamp with a stable sort, so events with the same time keep their file order.
- config_sample.json uses smaller thresholds so the test files can be short.
- format_timestamp in alerts.py is the single place that defines the text timestamp format.
- Pull requests are used only for handoffs (parser, storage, rules, engine). Everything else goes straight to main.

### Problems and how they were handled

- config_sample.json was first created in the docs folder. It was moved to the repository root, where the tests look for it.
- pytest was not installed on my computer. It was installed with pip, and the tests are run with python -m pytest.
- parser.py is already on main, so the pull request does not show it. The PR description asks Faizullah to review the file directly.

## Week 4 (8 to 14 December 2026)

### Work completed

#### Alishba Rafaqat

- Changed the parser to raise ParserError instead of ending the program, after Faizullah's review comment, and updated the tests (8 Dec).
- Wrote src/loganalyzer/storage.py: SQLite tables for events and alerts, save and load events (9 Dec), save and load alerts with the evidence as JSON text, export_alerts_csv, and tests/test_storage.py (10 Dec).
- Wrote src/loganalyzer/generate_logs.py and data/labels.csv: 526 lines with 28 expected alerts, 22 no-alert cases and 6 malformed lines. The labels are written from the plan, not from running the rules (11 and 12 Dec).
- Added the labels.csv format to docs/data_dictionary.md (12 Dec).
- Converted the Loghub OpenSSH sample to our format with anonymized IPs and usernames, wrote src/loganalyzer/convert_loghub.py, tests and docs/data_sources.md with source, licence and access date (13 Dec).
- Opened the storage pull request for Faizullah to review (14 Dec).

#### Faizullah Khan

- Wrote the time-window helper find_bursts with 11 tests (8 Dec).
- Wrote rules R1 to R5 with unit tests (9 to 13 Dec) and marked all rule tests done in the test plan.
- Opened the rules pull request with docs/rules_overview.md for the integration (14 Dec).
- Reviewed Alishba's storage module and tests (14 Dec).

### Decisions

- A burst starts at its first event and keeps adding events while they are within the window of that first event. One alert per burst.
- An alert's timestamp and IP come from the last event of the burst (for R2, the success).
- Every rule has the same interface: run(events, settings) returns a list of Alert objects. The engine numbers the alerts.
- SQLite is the primary storage. Alerts can also be exported to CSV with export_alerts_csv(conn, path).
- init_db drops and recreates the tables, so one database file is one run.
- The labels are written from the plan and not from the rule output, so the rules can be tested against them. An alert matches a label when the rule, username and evidence lines are the same.
- The raw Loghub log is not committed. Only the converted copy with replaced IPs and usernames is in the repository.

### Problems and how they were handled

- R2 was pushed one day late (11 Dec instead of 10 Dec). Caught up by 13 Dec.
- The test database files (demo.db) appeared in the project folder. They were added to .gitignore and are not committed.
- The Loghub converter missed one username that had a leading space. The regular expression was fixed and a test was added.
- Loghub says its logs are not sanitized, so the converter replaces IPs and personal-looking usernames before the sample is stored.
- On the Loghub sample, R1 raises several alerts for the same username (root) from different IPs, because the rules group by username and not by host. This is noted for the limitations chapter.

### Plan for Week 5 (15 to 21 December)

- engine.py with run_all_rules, and summarize_alerts (Faizullah).
- Pair session to connect the engine in main.py (both).
- Fix mismatches, run the rules on the synthetic data, record defects (Faizullah).
- main.py: command line with --input and --config, error messages and summary (Alishba).
- benchmark.py on a file of about 10,000 lines (Alishba).
- Check the CSV export of alerts together with Faizullah (both).


## Week 5 (15 to 21 December 2026)

### Work completed

#### Alishba Rafaqat
- Added benchmark.py and measured speed on 1,000, 10,000 and 100,000 lines (about 50,000 lines per second on 100,000 lines).
- Fixed the Loghub numbers in defects.md (L-01).
- Added integration tests that compare the CLI output with labels.csv.
- Added a warning for empty input files and updated the README.
- Prepared demo files for the video and started the Phase 2 video.

#### Faizullah Khan
- Wrote engine.py with run_all_rules and tests (15 Dec) and summarize_alerts with tests (16 Dec).
- Removed a stray alerts.csv from the repository and wrote docs/integration_notes.md after running the whole pipeline on three inputs (17 Dec).
- Wrote evaluate.py: loading labels and matching alerts (18 Dec), counting TP, FP, FN and TN and checking the rejected lines (19 Dec), precision, recall, F1 and FPR with the evaluate command (20 Dec).

### Decisions
- An alert is correct when rule, username and evidence lines match a label. Each unexpected alert is one false positive.
- A no_alert label is a true negative when no alert is about it (same username, same rule or ALL, and a shared evidence line).
- A metric with a zero denominator is reported as not applicable (n/a).

### Problems and how they were handled
- A stray alerts.csv (an export file) was committed by mistake on 16 Dec. It was removed and added to .gitignore.

### Plan for week 6 (22 to 28 December 2026)
- Final labels, evaluation run with Alishba, code freeze (23 Dec).
- Threshold sensitivity run and analysis.md (24 and 25 Dec).
- Chapters 2 and 4 (26 to 28 Dec).

## Week 6 (22 to 28 December 2026)

### Work Completed

#### Alishba Rafaqat
- Added tests/test_committed_data.py: the committed dataset and labels must equal the generator output (24 Dec).
- Tagged v0.9.1 so the tag includes my last commits after the v0.9 code freeze (24 Dec).
- Prepared the demo files and recorded my clips A1, A2 and A3 for the Phase 2 video, and uploaded them to Google Drive for Faizullah (by 26 Dec).
- Little repository work between 25 and 28 Dec.

#### Faizullah Khan
- Wrote sensitivity tests: a changed threshold must show up as errors (22 Dec).
- Fixed evaluate --output to create folders and report write errors, saved the evaluation results, closed the test plan, removed the practice folder, code freeze and tag v0.9 (23 Dec).
- Wrote sensitivity.py: evaluation with one setting changed at a time, results in docs/evidence/sensitivity_results.txt (24 Dec).
- Wrote docs/analysis.md: why the errors appear and the limits of the evaluation (25 Dec).
- Wrote the first draft of Chapter 2, the literature review (pushed 28 Dec).

### Decisions 
- Code freeze on 23 Dec (tag v0.9). After it only bug fixes.
- The evaluation is judged on whether a changed setting produces errors: every one of the 11 changes does.

### Problems and how they were handled
- The report started 2 days later than planned (Chapter 2 pushed on 28 Dec instead of 26 Dec). Recovery: one chapter per day until 4 Jan.

### Plan for week 7 (29 Dec to 4 Jan)
- Chapters 4 to 7 (29 Dec to 1 Jan), slides, viva sheet and statements (2 Jan).
- Chapter 8 with Alishba and the cross-read (3 Jan).
- GUI of the project
- Final run, PDF, tag v1.0 and submit (4 Jan).
