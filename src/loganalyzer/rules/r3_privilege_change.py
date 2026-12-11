"""R3: privileged account change (see docs/rules.md)."""

from loganalyzer.alerts import Alert

RULE_ID = "R3"
RULE_NAME = "Privileged account change"
SEVERITY = "High"
EVENT_TYPE = "privilege_change"


def run(events, settings):
    """Return one Alert for every privilege_change event.

    `settings` is the "r3_privilege_change" part of the config, for example
    {"enabled": True}. If it is switched off, no alerts are returned.
    """
    if not settings["enabled"]:
        return []

    alerts = []
    for event in events:
        if event["event_type"] != EVENT_TYPE:
            continue
        alerts.append(
            Alert(
                rule_id=RULE_ID,
                rule_name=RULE_NAME,
                severity=SEVERITY,
                timestamp=event["timestamp"],
                username=event["username"],
                source_ip=event["source_ip"],
                event_count=1,
                reason=f"{EVENT_TYPE} recorded for {event['username']}",
                evidence=[event],
            )
        )
    return alerts
