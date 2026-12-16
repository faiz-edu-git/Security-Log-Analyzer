"""Rule engine: runs every rule, then sorts and numbers the alerts."""

from loganalyzer.alerts import SEVERITIES, make_alert_id
from loganalyzer.alerts import make_alert_id
from loganalyzer.rules import (
    r1_failed_logins,
    r2_success_after_failures,
    r3_privilege_change,
    r4_request_burst,
    r5_access_denied,
)

# Each rule module with the name of its section in the config.
RULES = [
    (r1_failed_logins, "r1_failed_logins"),
    (r2_success_after_failures, "r2_success_after_failures"),
    (r3_privilege_change, "r3_privilege_change"),
    (r4_request_burst, "r4_request_burst"),
    (r5_access_denied, "r5_access_denied"),
]


def run_all_rules(events, config):
    """Run rules R1 to R5 and return all alerts, sorted and numbered.

    `events` is the list from parse_csv. `config` is the dictionary from
    load_config. The alerts are sorted by timestamp, then rule_id, then
    username, and numbered A-0001, A-0002 ... so that the same input
    always gives the same alert IDs.
    """
    alerts = []
    for rule, section in RULES:
        alerts.extend(rule.run(events, config[section]))

    alerts.sort(key=lambda alert: (alert.timestamp, alert.rule_id, alert.username))
    for number, alert in enumerate(alerts, start=1):
        alert.alert_id = make_alert_id(number)
    return alerts

def summarize_alerts(alerts):
    """Count alerts per rule and per severity.

    Returns {"total": n, "by_rule": {"R1": n, ...}, "by_severity": {"High": n, ...}}.
    Every rule and every severity is listed, also when its count is 0.
    """
    by_rule = {rule.RULE_ID: 0 for rule, _ in RULES}
    by_severity = {severity: 0 for severity in reversed(SEVERITIES)}
    for alert in alerts:
        by_rule[alert.rule_id] += 1
        by_severity[alert.severity] += 1
    return {"total": len(alerts), "by_rule": by_rule, "by_severity": by_severity}
