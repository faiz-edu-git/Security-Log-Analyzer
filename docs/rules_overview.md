# Rules overview (for integration)

All five rules are in src/loganalyzer/rules/ and have the same interface.

| Rule | File | Config section | Events used | Severity |
|---|---|---|---|---|
| R1 Repeated failed logins | r1_failed_logins.py | r1_failed_logins | login_failed | Medium |
| R2 Success after repeated failures | r2_success_after_failures.py | r2_success_after_failures | login_failed, login_success | High |
| R3 Privileged account change | r3_privilege_change.py | r3_privilege_change | privilege_change | High |
| R4 Unusual request volume | r4_request_burst.py | r4_request_burst | data_request | Medium |
| R5 Repeated access denied | r5_access_denied.py | r5_access_denied | access_denied | Medium |

## Interface

    run(events, settings) -> list of Alert

- events: the list returned by parse_csv (normalized events, sorted by time).
- settings: the matching section of the dictionary returned by load_config.
- The result is a list of Alert objects (alerts.py). Their alert_id is empty.
  The engine sorts all alerts and numbers them A-0001, A-0002 ... before
  they are saved (storage needs a real alert_id).

## Example

    from loganalyzer.parser import parse_csv
    from loganalyzer.config import load_config
    from loganalyzer.rules import r1_failed_logins

    events, errors, stats = parse_csv("data/synthetic_logs.csv")
    config = load_config("config.json")
    alerts = r1_failed_logins.run(events, config["r1_failed_logins"])
    print(alerts[0].to_dict())

## Behaviour to know

- Rules never read the message text.
- R1, R4, R5 and R2 group events per username. R3 checks each event alone.
- One alert per burst. A burst is the first N events inside the window,
  plus the following events that are still inside the window of its
  first event (see docs/rules.md).
- An alert's timestamp and source_ip come from the last event of the
  burst (for R2, from the success). Evidence holds the burst events.
- R3 can be switched off with "enabled": false in the config.
- Inside the program timestamps are datetime objects. Alert.to_dict()
  turns them into text for storage.

## Tests

tests/test_rules_r1.py to tests/test_rules_r5.py, run with
python -m pytest. The cases follow docs/test_plan_rules.md.
