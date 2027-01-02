# Chapter 6 (part A): Testing and performance of the parser, storage and command line

## 6.1 Test strategy

The tests were written together with the code, in the same week as each module, and not at the end. The aim was that a change which breaks a behaviour is found at once. The tests use `pytest`. They cover five levels.

| Level | What it checks | Example |
|---|---|---|
| Unit tests | One function with a small input and a known answer | A timestamp in the format `DD/MM/YYYY HH:MM:SS` gives the right `datetime` |
| Edge and error tests | Wrong, empty or hostile input | A file with a wrong number of columns, invalid JSON, a hostile username |
| Integration tests | The whole program against labels written by an independent plan | `main.py` on the generated data must give exactly the 28 planned alerts |
| Regression tests | A fixed defect must not come back | An empty alert identifier must raise a clear error |
| Performance tests | Speed and correctness on larger files | 100,000 lines must still give the 28 expected alerts |

The complete suite has 245 tests: 244 pass and one is skipped. The skipped test opens the graphical window, and it is skipped on a computer where Tkinter is not installed. The suite runs in less than one second. The suite was also run on a fresh copy of the repository (a new `git clone`) before the results in this chapter were written down, so that the result does not depend on files that exist only on one laptop.

This chapter covers the parser, configuration, storage, command line, data generator and benchmark. The tests of the rules, the evaluation and the sensitivity experiments are in part B.

## 6.2 Tests by module

| Module | Test file | Tests |
|---|---|---|
| Parser | `test_parser.py` | 39 |
| Configuration | `test_config.py` (and error cases in `test_main.py`) | 2 |
| Storage | `test_storage.py`, `test_review_fixes.py` | 15 + 4 |
| Command line | `test_main.py`, `test_main_summary.py`, `test_empty_input.py` | 9 + 1 + 4 |
| Data generator and committed data | `test_generate_logs.py`, `test_committed_data.py` | 6 + 2 |
| Loghub converter | `test_convert_loghub.py` | 8 |
| Integration | `test_integration.py` | 6 |
| Benchmark | `test_benchmark.py` | 5 |

These 101 tests cover the modules in this part of the project.

## 6.3 Unit and edge tests

**Parser.** The 39 tests check each step of Section 5.2. The timestamp tests use both accepted formats, a timestamp with spaces around it, and an invalid one. The IP tests use a valid address and an invalid one. The tests of `make_event` check that a valid row gives the seven fields, that the event type is changed to lower case, that an empty message becomes `None`, and that each missing required field is reported by name. The file tests check that the header is line 1 and the first data line is line 2, that a row with the wrong number of columns or an empty row is rejected with its line number, that events are sorted by time, that two events with the same time keep their order in the file, and that the counts of lines read, accepted and rejected add up. The JSON tests check valid records, bad records that are rejected without stopping the run, invalid syntax, and a JSON file that is not a list. The last tests check that the reader is chosen by the file extension and that an unsupported extension is refused. Three tests run the parser on the hand-written sample and check the counts and the rejected line numbers against the expected result written in advance in the data dictionary.

**Configuration.** The real `config.json` and the sample `config_sample.json` must both load. The error cases (a missing file, a bad value) are tested through the command line in `test_main.py`, because that is where the user sees them.

**Storage.** The 15 tests check that both tables are created, that each run starts with empty tables, that a bad path gives a `StorageError`, that events and alerts survive a save and a load unchanged (including the evidence list and a message that is `None`), that timestamps are stored as text, that saving no events is valid, and that a duplicate alert identifier raises an error without saving the new alert. The test `test_hostile_username_is_stored_as_plain_text` saves a username that contains SQL text and checks that it is stored as plain text and that the table is still there. The export tests check that the CSV file has a header and one row per alert, that it has only the header when there are no alerts, and that a bad path gives a clear error. The four review tests (`test_review_fixes.py`) check the two points that the other team member found in the code review: an empty or repeated empty alert identifier is refused, and a warning is printed when a database file will be replaced.

**Command line.** The tests run `main()` in the same process and check the printed output and the exit code. They cover a full run on the generated data, the rejected lines with their numbers, the `--export` option, the same alert identifiers on two runs, and the clear error for a missing input file, invalid JSON, a missing configuration, a bad configuration value and a database that cannot be written. The tests of empty input check that a CSV file with no lines gives a warning and exit code 0, and that a normal file gives no such warning.

## 6.4 Integration tests against independent labels

The unit tests show that each part does what its author expects. They cannot show that the parts agree with each other, or that the author's expectation is right. The integration tests in `test_integration.py` therefore run the whole program, from the command line to the database and the exported file, and compare the result with the labels.

The labels are written by the data generator from its plan, before any rule runs. The tests check four things.

1. On the committed data set, the alerts found match the 28 planned alerts. A match needs the same rule, the same username and the same evidence lines. No planned no-alert case gives an alert, and no extra alert appears.
2. The same holds for three other generated data sets (made with the seed and number of copies `(1, 2)`, `(7, 3)` and `(2026, 1)`), so the result is not specific to the one data set that was used while the rules were written.
3. Running the program twice on the same input gives the same result.
4. The summary on the screen, the rows in the database and the exported CSV file all contain the same alerts.

A further test, `test_committed_data.py`, checks that the files `data/synthetic_logs.csv` and `data/labels.csv` in the repository are exactly what the generator produces with its default seed, and that the labels contain 28 alert, 22 no_alert and 6 malformed entries. This protects the evaluation against a label file that was changed by hand. Line endings are made equal before the comparison, because the generator writes Windows line endings on Windows and Unix line endings on Linux, and the test must give the same answer on both.

## 6.5 Defects found

The defect log (`docs/defects.md`) lists every problem found during development. Most were found by the other team member in a code review or in an integration run, which is the reason for having a review at all.

| ID | What was wrong | Found by | Result |
|---|---|---|---|
| D-01 | The Loghub converter missed a username with a leading space | the author, while converting | Fixed, test added |
| D-02 | The parser ended the program with `SystemExit` | code review | Fixed: `ParserError` is raised |
| D-03 | `save_alerts` accepted an empty `alert_id` | code review | Fixed: clear `StorageError` |
| D-04 | `init_db` replaced a database file without telling the user | code review | Fixed: warning in `main.py` |
| D-05 | A generated `alerts.csv` was committed by mistake | integration run | Fixed: file removed, added to `.gitignore` |
| D-06 | An empty input file gave no warning | integration run | Fixed: warning, exit code 0 |
| L-01 | One IP address that tries many usernames is not fully covered | Loghub run | **Not fixed**, known limitation |

Most of the fixed defects (D-01 to D-04 and D-06) have a test that fails without the fix; D-05 was a file committed by mistake and is prevented by `.gitignore`. L-01 is a limit of the design of the rules, which group by username, and it is discussed in Chapter 7. In the Loghub sample, 116 of the 528 failed logins are in no alert.

## 6.6 Performance

### 6.6.1 Method

`benchmark.py` makes a log file of about 1,000, 10,000 or 100,000 lines with the data generator, and times three steps separately with `time.perf_counter()`: parsing (read, validate and sort), the rules (all five rules and the numbering of alerts), and saving to SQLite. Each size is run five times, and the table shows the median, with the fastest time in brackets, so that one slow run does not decide the result. The time to start Python and to print the summary is not included. After each run the number of alerts is compared with the number of alert labels. A fast run that gives a wrong number of alerts would be reported as wrong.

The measurements were made on one computer: Windows 10, AMD64, Python 3.14.5. They show the order of size of the speed and not an exact promise for another machine.

### 6.6.2 Results

| Lines | Parse (s) | Rules (s) | Save (s) | Total (s) | Lines per second | Alerts (expected) |
|---|---|---|---|---|---|---|
| 998 | 0.015 | 0.001 | 0.022 | 0.041 | 24,124 | 28 (28) |
| 9,990 | 0.170 | 0.012 | 0.066 | 0.244 | 41,010 | 28 (28) |
| 100,004 | 1.443 | 0.136 | 0.431 | 1.996 | 50,112 | 28 (28) |

### 6.6.3 Discussion

- **The result is correct at every size.** The number of alerts is 28 in every row, the same as the labels. The larger files are made by adding normal background events, so the planned patterns stay the same.
- **The time grows about in line with the size.** The file with 100 times more lines (998 to 100,004) took about 49 times longer, not 100 times longer. The speed in lines per second rises with the size because the first run carries a fixed cost, such as opening the database and creating the tables, that is shared by more lines.
- **Parsing is the largest part.** At 100,004 lines, parsing takes 1.443 s of 1.996 s (about 72%), saving about 22% and the rules about 7%. The rules are fast because they go through each user's events in time order. A faster total would need a faster reader and not faster rules.
- **The speed is enough for the purpose.** A file of 100,000 lines is processed in about two seconds, which is suitable for a file analysed after the event, as this tool is designed to do.

### 6.6.4 Limits of the measurement

Only one computer was used, and only one type of file (the generated data, with five event types and a fixed mix). Memory use was not measured. The tool reads the complete file into memory, so a file much larger than the tested size, for example many millions of lines, may need more memory than a laptop has. A streaming reader would remove this limit and is listed as future work.

## 6.7 What the tests do not show

A passing test suite shows that the code does what the tests ask. It does not show that the tests ask the right things. Three limits should be kept in mind.

- The labels and the rules were made by the same team. The labels come from a plan and not from the rule output, which reduces the risk, but both follow the same understanding of the five rules.
- The generated data is synthetic. The 100% result on it (part B) shows that the rules follow their definitions. It does not show how they perform on real traffic.
- Some behaviour is not tested. For example, an unknown event type is accepted by the parser (Section 5.2.4), and there is no test that asks for it to be refused, because it is not meant to be.

## 6.8 Summary

The parser, configuration, storage and command line have 101 automated tests at five levels, and the suite passes on a fresh copy of the repository. The integration tests compare the whole program with independent labels on four data sets and give the same result each time. Seven problems were found and recorded, six of them fixed and one kept as a known limit. The tool processes 100,000 lines in about two seconds, and gives the correct number of alerts at every size tested.