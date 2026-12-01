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
(To be written by Alishba.)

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

### Problems and how they were handled
- The package folder name contained a hyphen and could not be imported. It was renamed.
- The examples in the rule specs did not match the sample data. They were replaced with the real labelled cases.

### Plan for Week 3 (1 to 7 December)
- Literature matrix: 4 sources on detection rules and evaluation (Faizullah).
- alerts.py with the Alert class and to_dict, and the first pytest test (Faizullah).
- Test plan for the rules, and a review of the parser pull request (Faizullah).