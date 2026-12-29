# Chapter 4: System design

## 4.1 Overview

The Security Log Analyzer is a command-line program that reads a log file,
turns every line into a normalised event, runs five detection rules on the
events, and saves the resulting alerts. The data flows in one direction:

log file -> parser -> events -> rule engine (rules R1 to R5) -> alerts ->
storage (SQLite) and CSV export

The parser and storage were designed by one team member and the rules, alerts,
engine and evaluation by the other. The modules meet at two documented
formats: the event format (docs/event_format.md) and the alert format
(docs/alert_format.md). The architecture diagram is in Figure 4.1
(docs/design.md).

## 4.2 Event format

Every log line becomes one event with seven fields:

| Field | Meaning |
|---|---|
| raw_line_no | line number in the input file (the header is line 1) |
| timestamp | when the event happened, YYYY-MM-DD HH:MM:SS |
| source | which system produced the log |
| event_type | for example login_failed, login_success, privilege_change |
| username | the account involved |
| source_ip | where the event came from (IPv4) |
| message | the original text, which the rules never read |

Inside the program the timestamp is a datetime object, so durations can be
calculated directly. Rules use only the timestamp, event type, username and
IP address. They never read the message, so detection depends on event
patterns and not on keywords.

## 4.3 Detection rules

| Rule | Events used | Condition | Severity |
|---|---|---|---|
| R1 Repeated failed logins | login_failed | 5 or more for the same username within 120 s | Medium |
| R2 Success after repeated failures | login_failed, login_success | 5 failures within 120 s, then a success within 120 s of the last failure | High |
| R3 Privileged account change | privilege_change | any such event | High |
| R4 Unusual request volume | data_request | 8 or more for the same username within 60 s | Medium |
| R5 Repeated access denied | access_denied | 3 or more for the same username within 120 s | Medium |

All thresholds and windows are stored in config.json, not in the code.
The limits are inclusive: exactly 120 seconds counts and 121 does not.

A burst starts at an event and takes the first N events whose first-to-last
time is within the window. It then keeps adding the following events while
they are still within the window of the first event. Each burst gives one
alert, so an attack that continues does not produce hundreds of alerts, and
every alert truly means "N events within the window".

## 4.4 Severity levels

Severity says how soon a person should look at an alert, not how sure the
system is that an attack happened. High is a strong sign of a compromise or a
high-impact change (R2, R3). Medium is a suspicious pattern that could be an
attack or a mistake (R1, R4, R5). Low is reserved for weak signals; no rule
uses it yet.

## 4.5 Alert format

Every alert has: alert_id, rule_id, rule_name, severity, timestamp, username,
source_ip, event_count, reason and evidence. The timestamp and IP come from
the last event of the burst (for R2, from the success). The reason is built
from the real numbers, for example "5 login_failed events for sara within 60
seconds (threshold: 5 within 120 seconds)". The evidence lists the event rows
(raw_line_no, timestamp, event type, source_ip) so that a person can check
why the alert was raised.

## 4.6 Rule interface and engine

Every rule has the same interface: run(events, settings) returns a list of
Alert objects, where settings is the rule's own section of config.json. The
engine runs all five rules, sorts the alerts by timestamp, then rule and
username, and numbers them A-0001, A-0002 and so on. Because of this order the
same input always gives the same alert IDs, which makes runs repeatable and
gives the storage a unique key.

## 4.7 Design decisions and trade-offs

- Grouping by username keeps each rule simple and explainable, but cannot
  detect password spraying across accounts (Chapter 7).
- Fixed thresholds in a configuration file are easy to change and to explain,
  but an attacker can stay below them.
- One alert per burst keeps the output readable, but a long attack is one alert.
- Ignoring the message text avoids keyword matching, but means information
  that is only in the message (for example who received new privileges in R3)
  is not used.
- Evidence, reason and severity are part of every alert, so each alert can be
  checked and none is a black box.
