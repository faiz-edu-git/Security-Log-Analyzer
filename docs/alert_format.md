# Alert format

Every alert has the same fields. The rules produce alerts, storage
saves them, and evaluation compares them with the labels.

| Field | Type | Meaning | Example |
|---|---|---|---|
| alert_id | text | unique ID: A- plus a 4-digit counter | A-0001 |
| rule_id | text | which rule fired | R1 |
| rule_name | text | the rule's name | Repeated failed logins |
| severity | text | Low, Medium or High (see rules.md) | Medium |
| timestamp | text | when the pattern was completed, YYYY-MM-DD HH:MM:SS | 2026-11-15 09:03:15 |
| username | text | the account involved | sara |
| source_ip | text | source_ip of the last event of the pattern | 10.0.0.45 |
| event_count | integer | how many events are in the pattern | 5 |
| reason | text | one sentence saying why it fired, with the numbers | see example |
| evidence | list | the rows behind the alert | see example |

## Evidence
Each item in the evidence list has four fields: raw_line_no (integer),
timestamp (text, YYYY-MM-DD HH:MM:SS), event_type (text) and
source_ip (text).

## Rules for the fields
- Timestamps are datetime objects inside the program. In alerts, and
  when alerts are saved, they are text in the format YYYY-MM-DD HH:MM:SS.
- timestamp is the time of the last event that completed the pattern:
  for R1 the last failure, for R2 the success, for R3 the event itself,
  for R4 the last request, for R5 the last denial.
- alert_id: after all rules have run, the alerts are sorted by
  timestamp, then rule_id, then username, and numbered A-0001, A-0002
  and so on. The same input always gives the same IDs, which the
  repeatability test needs.
- reason is built from the real numbers, not written by hand.
- Alerts never include the message text.
- One alert per burst: if events continue past the threshold, they stay
  in the same alert and event_count shows how many there were.
- Saving: one row per alert. The evidence list is saved as JSON text in
  a single column (storage decides the details).
- raw_line_no is the line number in the input file, counting the header as line 1.
- raw_line_no is the line number in a CSV file (the header is line 1).
  For JSON input it is the record number (1 = the first record).
## Example (R1 for sara)

    {
      "alert_id": "A-0001",
      "rule_id": "R1",
      "rule_name": "Repeated failed logins",
      "severity": "Medium",
      "timestamp": "2026-11-15 09:16:00",
      "username": "sara",
      "source_ip": "10.0.0.45",
      "event_count": 5,
      "reason": "5 login_failed events for sara within 60 seconds (threshold: 5 within 120 seconds)",
      "evidence": [
        {"raw_line_no": 15, "timestamp": "2026-11-15 09:15:00", "event_type": "login_failed", "source_ip": "10.0.0.45"},
        {"raw_line_no": 16, "timestamp": "2026-11-15 09:15:15", "event_type": "login_failed", "source_ip": "10.0.0.45"},
        {"raw_line_no": 17, "timestamp": "2026-11-15 09:15:30", "event_type": "login_failed", "source_ip": "10.0.0.45"},
        {"raw_line_no": 18, "timestamp": "2026-11-15 09:15:45", "event_type": "login_failed", "source_ip": "10.0.0.45"},
        {"raw_line_no": 19, "timestamp": "2026-11-15 09:16:00", "event_type": "login_failed", "source_ip": "10.0.0.45"}
      ]
    }

## Reason and evidence for each rule

The numbers in reason come from the real events and from config.json,
so changing the config changes the text.

| Rule | reason | event_count | evidence | timestamp and source_ip |
|---|---|---|---|---|
| R1 | "{n} login_failed events for {username} within {seconds} seconds (threshold: {threshold} within {window} seconds)" | number of failures in the burst | the failed-login rows | last failure |
| R2 | "{n} login_failed events for {username} within {seconds} seconds, then a login_success {gap} seconds after the last failure (limit: {success_within} seconds)" | failures + 1 | the failed-login rows and the success row | the success |
| R3 | "privilege_change recorded for {username}" | 1 | the event row | the event |
| R4 | "{n} data_request events for {username} within {seconds} seconds (threshold: {threshold} within {window} seconds)" | number of requests in the burst | the request rows | last request |
| R5 | "{n} access_denied events for {username} within {seconds} seconds (threshold: {threshold} within {window} seconds)" | number of denials in the burst | the denied rows | last denial |

For example, sara's R2 alert has event_count 6 (5 failures and the
success), which matches Alishba's labels: lines 15 to 20.
