# Test plan for the rules

Every test is written as one pytest function with hand-made event lists
(tests/test_rules_*.py). Status is updated when the test is written and
passing.

Types: Positive (should alert), Negative (should not alert),
Boundary (at or next to a threshold or window edge).

## R1: Repeated failed logins (5 failures in 120 s)

| ID | Case | Expected | Type | Status |
|---|---|---|---|---|
| T-R1-01 | 4 failures within 120 s | no alert | Boundary (below) | Done |
| T-R1-02 | 5 failures within 120 s | one alert, Medium | Boundary (at) | Done |
| T-R1-03 | 6 failures within 120 s | one alert (same burst) | Boundary (above) | Done |
| T-R1-04 | 5 failures, first to last exactly 120 s | one alert | Boundary (window edge) | Done |
| T-R1-05 | 5 failures, first to last 121 s | no alert | Boundary (window edge) | Done |
| T-R1-06 | 5 failures spread over 10 minutes | no alert | Negative | Done |
| T-R1-07 | 3 failures for one user and 2 for another within 120 s | no alert | Negative | Done |
| T-R1-08 | 4 failures and 1 login_success within 120 s | no alert (success not counted) | Negative | Done |

## R2: Success after repeated failures

| ID | Case | Expected | Type | Status |
|---|---|---|---|---|
| T-R2-01 | 5 failures within 120 s, success 30 s after the last | one alert, High | Positive | Done |
| T-R2-02 | 4 failures, then success | no alert | Boundary (below) | Done |
| T-R2-03 | 5 failures, success exactly 120 s after the last | one alert | Boundary (gap edge) | Done |
| T-R2-04 | 5 failures, success 121 s after the last | no alert | Boundary (gap edge) | Done |
| T-R2-05 | 5 failures, no success | no R2 alert | Negative | Done |
| T-R2-06 | success with no failures before it | no alert | Negative | Done |
| T-R2-07 | success before the failures | no alert (order matters) | Negative | Done |
| T-R2-08 | 5 failures for user A, success for user B | no alert | Negative | Done |
| T-R2-09 | 5 failures spread over 10 minutes, then success | no alert | Negative | Done |

## R3: Privileged account change

| ID | Case | Expected | Type | Status |
|---|---|---|---|---|
| T-R3-01 | one privilege_change event | one alert, High | Positive | Done |
| T-R3-02 | only login events | no alert | Negative | Done |
| T-R3-03 | two privilege_change events, different usernames | two alerts | Positive | Done |
| T-R3-04 | two privilege_change events, same username, 5 s apart | two alerts (no grouping) | Positive | Done |
| T-R3-05 | privilege_change with an empty message | one alert (message not used) | Positive | Done |
| T-R3-06 | login_success by admin, no privilege_change | no alert | Negative | Done |
| T-R3-07 | R3 switched off in the config | no alert | Negative | Done |

## R4: Unusual request volume (8 requests in 60 s)

| ID | Case | Expected | Type | Status |
|---|---|---|---|---|
| T-R4-01 | 7 requests within 60 s | no alert | Boundary (below) | Done |
| T-R4-02 | 8 requests within 60 s | one alert, Medium | Boundary (at) | Done |
| T-R4-03 | 9 requests within 60 s | one alert (same burst) | Boundary (above) | Done |
| T-R4-04 | 8 requests, first to last exactly 60 s | one alert | Boundary (window edge) | Done |
| T-R4-05 | 8 requests, first to last 61 s | no alert | Boundary (window edge) | Done |
| T-R4-06 | 8 requests spread over 10 minutes | no alert | Negative | Done |
| T-R4-07 | 5 requests for one user and 5 for another within 60 s | no alert | Negative | Done |
| T-R4-08 | 7 data_request and 1 login_failed within 60 s | no alert | Negative | Done |

## R5: Repeated access denied (3 denials in 120 s)

| ID | Case | Expected | Type | Status |
|---|---|---|---|---|
| T-R5-01 | 2 denials within 120 s | no alert | Boundary (below) | Done |
| T-R5-02 | 3 denials within 120 s | one alert, Medium | Boundary (at) | Done |
| T-R5-03 | 4 denials within 120 s | one alert (same burst) | Boundary (above) | Done |
| T-R5-04 | 3 denials, first to last exactly 120 s | one alert | Boundary (window edge) | Done |
| T-R5-05 | 3 denials, first to last 121 s | no alert | Boundary (window edge) | Done |
| T-R5-06 | 3 denials spread over 10 minutes | no alert | Negative | Done |
| T-R5-07 | 2 denials for one user and 1 for another within 120 s | no alert | Negative | Done |
| T-R5-08 | 2 access_denied and 1 login_failed within 120 s | no alert | Negative | Done |

## Cases from the labelled sample data (later, with the full pipeline)

| ID | Case | Expected | Status |
|---|---|---|---|
| T-DATA-01 | sara: 5 failures in 60 s, success 30 s after | R1 and R2 alerts | Done |
| T-DATA-02 | bilal: 6 failures in 75 s | one R1 alert | Done |
| T-DATA-03 | nida: only 4 failures | no alert | Done |
| T-DATA-04 | admin: privilege change | one R3 alert | Done |
| T-DATA-05 | tariq: 8 requests in 49 s | one R4 alert | Done |
| T-DATA-06 | guest: 5 denials in 40 s | one R5 alert | Done |
| T-DATA-07 | intern: 3 denials over 130 s | no alert | Done |

## Other tests

| ID | Case | Expected | Status |
|---|---|---|---|
| T-AL-01 to 05 | alert ID, text timestamps, evidence fields, bad severity | as in tests/test_alerts.py | Done |
| T-ENG-01 | engine sorts alerts and numbers them A-0001, A-0002... | IDs in order | Done |
| T-ENG-02 | same input run twice | identical alerts and IDs | Done |
| T-EVAL-01 | evaluate.py counts TP, FP, FN, TN | matches hand count | Done |
| T-EVAL-02 | a metric with a zero denominator | reported as "not applicable" | Done |
| T-WIN-01 to 11 | find_bursts: below, at, above threshold, window edges, spread out, two bursts, unsorted input, no growth past the window | as in tests/test_windows.py | Done |
| T-SUM-01 to 03 + data | summarize_alerts: zero counts, counts per rule and severity, fixed order, counts on the synthetic data | as in tests/test_summary.py | Done |
| T-EVAL-03 to 14 | evaluate.py: loading labels (errors), alert and label keys, matched, missed and unexpected, duplicate alert, labels 28/28 | as in tests/test_evaluate.py | Done |
| T-EVAL-15 to 27 | evaluate.py counts: TP, FP, FN, TN, per-rule counts, near-miss hits, duplicate alert, rejected lines check | as in tests/test_evaluate_counts.py | Done |
| T-EVAL-28 to 39 | evaluate.py: precision, recall, F1, FPR, zero denominators as n/a, report table, evaluate command | as in tests/test_evaluate_metrics.py | Done |
| T-SENS-01 to 04 | a stricter or looser threshold must show up as false negatives or false positives | as in tests/test_evaluate_sensitivity.py | Done |
