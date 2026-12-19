# Integration notes (17 Dec)

## What was run
main.py was run on three inputs. Results:

| Input | Lines read | Rejected | Alerts | Notes |
|---|---|---|---|---|
| data/synthetic_logs.csv | 526 | 6 | 28 (High 6, Medium 22) | all 28 labelled alerts match on rule, username and evidence lines |
| data/loghub_openssh_sample.csv | 529 | 0 | 17 (all R1) | real log, no labels |
| docs/sample_logs.csv | 63 | 6 | 6 | first small sample |

## Checks
- Repeatability: two runs on the same input give identical CSV exports.
- CSV export: 10 columns in the order of alert_format.md, evidence is valid JSON.
- Saved data: 520 events and 28 alerts in the database for the synthetic data.
- Errors: a missing input file and invalid JSON give one clear error line and exit code 1.

## Mismatches found
1. An empty input file gave a normal-looking summary with exit code 0.
   Decision: a warning on stderr ("the input file has no log lines, so
   nothing was checked"), exit code stays 0, because an empty log can
   mean no activity. Tests added for an empty CSV, a header-only CSV and [].
2. A stray alerts.csv was committed by mistake. Removed and added to .gitignore.


## Decisions
- All the mismatches were dealt accordingly, and now data is fine
- Empty input gives a warning, exit code 0.

## Findings for Chapter 7
- In the Loghub sample, 4 IPs each tried at least 5 different usernames (430 of
  the 528 failed logins). 87 of these 430 are in no alert, because no username
  reached the threshold of 5 failures. Overall, 116 of the 528 failed logins are
  in no alert.
