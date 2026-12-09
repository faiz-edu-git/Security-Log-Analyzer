"""R1: repeated failed logins (see docs/rules.md)."""

from collections import defaultdict

from loganalyzer.alerts import Alert
from loganalyzer.windows import find_bursts, seconds_between

RULE_ID = "R1"
RULE_NAME = "Repeated failed logins"
SEVERITY = "Medium"
EVENT_TYPE = "login_failed"


def run(events, settings):
    """Return one Alert for every burst of failed logins by the same username.

    `settings` is the "r1_failed_logins" part of the config, for example
    {"threshold": 5, "window_seconds": 120}.
    """
    threshold = settings["threshold"]
    window = settings["window_seconds"]

    failures_by_user = defaultdict(list)
    for event in events:
        if event["event_type"] == EVENT_TYPE:
            failures_by_user[event["username"]].append(event)

    alerts = []
    for username, failures in failures_by_user.items():
        for burst in find_bursts(failures, threshold, window):
            span = int(seconds_between(burst[0], burst[-1]))
            alerts.append(
                Alert(
                    rule_id=RULE_ID,
                    rule_name=RULE_NAME,
                    severity=SEVERITY,
                    timestamp=burst[-1]["timestamp"],
                    username=username,
                    source_ip=burst[-1]["source_ip"],
                    event_count=len(burst),
                    reason=(
                        f"{len(burst)} {EVENT_TYPE} events for {username} within "
                        f"{span} seconds (threshold: {threshold} within {window} seconds)"
                    ),
                    evidence=burst,
                )
            )
    return alerts
