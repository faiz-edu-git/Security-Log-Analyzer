# Chapter 3: Requirements

## 3.1 Purpose of this chapter

This chapter states what the Security Log Analyzer must do and the conditions it must meet. The requirements come from the course brief, from the threat model (`docs/threat_model.md`) and from the problems found while building the tool. Each requirement has an identifier, so that Chapter 6 can show by which test or measurement it was checked. The last section of this chapter lists this link.

## 3.2 Users and use cases

The intended user is a security analyst, or a student acting as one, who has a log file and wants to know which accounts show signs of an attack. The tool does not need a server or a network connection. It works on a file given to it.

Three use cases describe how the tool is used.

| Use case | Steps | Result |
|---|---|---|
| UC1: Check a log file | The user gives a CSV or JSON log file. The tool validates it, runs the five rules, and prints a summary. | A list of alerts with severity and evidence, and a list of rejected lines with reasons |
| UC2: Keep and share the results | After UC1, the user saves the events and alerts in a database, or exports the alerts to a CSV file. | A SQLite file and an optional CSV file that can be queried or opened in a spreadsheet |
| UC3: Judge the rules | The user compares the alerts with a labelled data set. | Counts of true and false positives and negatives, precision, recall, F1 and false positive rate, for each rule and overall |

UC1 and UC2 are available from the command line and from the graphical interface. UC3 is available from the evaluation program and from the Evaluation tab of the graphical interface.

## 3.3 Functional requirements

### 3.3.1 Input

| ID | Requirement |
|---|---|
| FR-01 | The tool shall read log files in CSV format with the fields timestamp, source, event type, username, source IP and message. |
| FR-02 | The tool shall also read log files in JSON format (a list of objects with the same six fields). |
| FR-03 | The tool shall accept timestamps in the formats `YYYY-MM-DD HH:MM:SS` and `DD/MM/YYYY HH:MM:SS`. |
| FR-04 | The tool shall check every line. A line with a missing required field, an invalid timestamp, an invalid IPv4 address or a wrong number of columns shall be rejected. |
| FR-05 | A rejected line shall not stop the program. The tool shall report the line number and the reason for every rejected line, and the counts of lines read, accepted and rejected. |
| FR-06 | A problem with the whole file (missing file, unreadable file, invalid JSON, unsupported extension) shall give one clear error message and not a program crash. |
| FR-07 | An input file with no log lines shall give a warning. |

### 3.3.2 Detection

| ID | Requirement |
|---|---|
| FR-08 | Rule R1 shall raise an alert when one username has 5 or more failed logins within 120 seconds. |
| FR-09 | Rule R2 shall raise an alert when a successful login follows repeated failed logins for the same username within the configured time. |
| FR-10 | Rule R3 shall raise an alert for every privilege change. |
| FR-11 | Rule R4 shall raise an alert when one username makes 8 or more data requests within 60 seconds. |
| FR-12 | Rule R5 shall raise an alert when one username has 3 or more access-denied events within 120 seconds. |
| FR-13 | One continuing burst of events shall give one alert, not one alert for every extra event. |
| FR-14 | Each alert shall have a unique identifier (A-0001, A-0002 and so on), a rule, a severity (High, Medium or Low), a time, a username, a source address, a reason in words and the evidence lines that caused it. |
| FR-15 | The rules shall use only the timestamp, event type, username and IP address. They shall never read the free-text message. |
| FR-16 | The thresholds and time windows shall be read from a configuration file and not written in the rule code. A missing or invalid setting shall give an error that names the setting. |

The numbers in FR-08 to FR-12 are the default settings of `config.json`. FR-16 means they can be changed.

### 3.3.3 Output and storage

| ID | Requirement |
|---|---|
| FR-17 | The tool shall print a summary: the total number of alerts, the number for each severity and each rule, and one line for each alert. |
| FR-18 | The tool shall save all accepted events and all alerts in a SQLite database. One database file shall hold one run. |
| FR-19 | The tool shall export the alerts to a CSV file when the user asks for it. |
| FR-20 | The tool shall warn the user before it replaces an existing database file. |

### 3.3.4 Evaluation and interface

| ID | Requirement |
|---|---|
| FR-21 | The tool shall compare its alerts with a file of labels and report true positives, false positives, false negatives, true negatives, precision, recall, F1 and false positive rate for each rule and overall. |
| FR-22 | The tool shall check that the lines labelled as malformed are in fact rejected. |
| FR-23 | The tool shall be usable from the command line (`main.py`) with the options `--input`, `--config`, `--db` and `--export`, and shall return exit code 1 after an error. |
| FR-24 | The tool shall also have a graphical interface. The user shall be able to choose a log file, see the summary, the alerts (with reason and evidence), and the rejected lines, save to the database, export the CSV file, and run the evaluation. An error shall be shown in a message box and the window shall stay open. |

FR-24 was added at the end of the project, when the course teacher asked for a graphical interface in addition to the command line. It reuses the same parser, rules, storage and evaluation modules, so the two interfaces give the same results.

## 3.4 Non-functional requirements

| ID | Category | Requirement |
|---|---|---|
| NFR-01 | Robustness | No input file, however wrong, shall cause a Python traceback. All expected errors shall end in one line starting with `Error:`. |
| NFR-02 | Correctness | On the labelled synthetic data, every planted pattern shall be found and every no-alert case shall give no alert. The result shall be stated with its limits (Chapter 7). |
| NFR-03 | Performance | The processing time shall be measured and reported for logs of about 1,000, 10,000 and 100,000 lines, in three parts: parsing, rules and saving. |
| NFR-04 | Repeatability | The same input, configuration and seed shall always give the same alerts and the same generated test data. |
| NFR-05 | Security of the tool | A hostile log file shall not be able to change the behaviour of the tool. Values shall be passed to the database with placeholders, and the message text shall not influence the rules. |
| NFR-06 | Privacy | The repository shall contain no real personal data. The only real data, a public OpenSSH sample, shall have its IP addresses and user names replaced. |
| NFR-07 | Portability | The tool shall run with Python 3 and the standard library only. Only the tests need an extra package (`pytest`). |
| NFR-08 | Maintainability | Each module shall have one job and its own error type. Every module shall have automated tests. |
| NFR-09 | Usability | Every error and warning message shall say what is wrong and, where possible, where (file, line or setting). |
| NFR-10 | Traceability | Every alert shall point to the lines of the input file that caused it, so an analyst can check it by hand. |

## 3.5 Data requirements

The tool needs test data that is labelled, so that the rules can be judged. Three data sets are used.

| Data set | Purpose | Requirement |
|---|---|---|
| Hand-written sample (63 lines) | First tests and examples in the documents | Shall contain planted patterns, boundary cases and malformed lines, with the expected result written in advance |
| Generated data set (526 lines, with 56 labels) | Main evaluation and regression tests | Shall be made by a program with a fixed seed. The labels shall be written from the plan of the generator and not by running the rules |
| Loghub OpenSSH sample (529 events) | A test on data we did not write | Shall be a public sample with IP addresses and user names replaced, and with its source and licence recorded (`docs/data_sources.md`) |

The labels of the generated data set contain positive cases (a pattern that must raise an alert), boundary cases (one below, at and one above a threshold) and near-miss cases (a pattern that looks similar but must not raise an alert), as well as malformed lines that must be rejected.

## 3.6 Constraints and scope

**Constraints.** The project is done by two students in about seven weeks, with a fixed final date. The language is Python. The work must be the students' own, and any use of AI assistance must be stated and understood (Section 1.7). The tool must run on an ordinary student laptop.

**Out of scope.** The following are not required, and the report does not claim them:

- collecting logs from live systems or reading a log stream,
- blocking, stopping or answering an attack,
- detecting a log file that was changed before the tool received it,
- IPv6 addresses (the parser accepts IPv4 only),
- other log formats, such as raw syslog lines, without conversion,
- detection across many usernames from one address, known as password spraying. This is a known limitation of R1 (defect L-01).

## 3.7 How the requirements are checked

The table shows where each group of requirements is tested or measured. Chapter 6 gives the results.

| Requirements | Checked by |
|---|---|
| FR-01 to FR-07 | `test_parser.py`, `test_empty_input.py`, `test_main.py`, and the runs on the sample files with malformed lines |
| FR-08 to FR-13 | `test_rules_r1.py` to `test_rules_r5.py`, `test_engine.py`, and the boundary cases in the generated data |
| FR-14, FR-15, NFR-10 | `test_alerts.py`, the tests of the rules, and the alert format (`docs/alert_format.md`) |
| FR-16 | `test_config.py` and the sensitivity tests, where one setting is changed at a time |
| FR-17 to FR-20 | `test_main.py`, `test_main_summary.py`, `test_storage.py`, `test_review_fixes.py` |
| FR-21, FR-22 | `test_evaluate.py`, `test_evaluate_counts.py`, `test_evaluate_metrics.py`, and the evaluation run |
| FR-23 | `test_main.py` and the command runs in the evidence folder |
| FR-24 | `test_gui_logic.py`, `test_gui_window.py`, and the screenshots in the evidence folder |
| NFR-01, NFR-09 | the tests of error messages in `test_parser.py`, `test_config.py`, `test_storage.py` and `test_main.py` |
| NFR-02 | the evaluation on the generated data, and `test_integration.py` with several seeds |
| NFR-03 | `benchmark.py` and `docs/performance.md` |
| NFR-04 | `test_generate_logs.py`, `test_committed_data.py` and the repeatability test in `test_integration.py` |
| NFR-05 | `test_hostile_username_is_stored_as_plain_text` in `test_storage.py`, and the message-trap cases in the generated data (lines whose message looks like an attack but must give no alert) |
| NFR-06 | `docs/data_sources.md` and `test_convert_loghub.py` |
| NFR-07, NFR-08 | the code structure, and the full test run on a fresh copy of the repository |

NFR-05 and NFR-07 are checked partly by reading the code and the design, and not only by a test. The chapter on results says which requirements are met fully and which only partly.