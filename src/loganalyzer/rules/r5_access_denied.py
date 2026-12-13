"""R5: repeated access denied (see docs/rules.md)."""

from collections import defaultdict

from loganalyzer.alerts import Alert
from loganalyzer.windows import find_bursts, seconds_between

RULE_ID = "R5"
RULE_NAME = "Repeated access denied"
SEVERITY = "Medium"
EVENT_TYPE = "access_denied"


def run(events, settings):
    """Return one Alert for every burst of access denials by the same username.

    `settings` is the "r5_access_denied" part of the config, for example
    {"threshold": 3, "window_seconds": 120}.
    """
    threshold = settings["threshold"]
    window = settings["window_seconds"]

    denials_by_user = defaultdict(list)
    for event in events:
        if event["event_type"] == EVENT_TYPE:
            denials_by_user[event["username"]].append(event)

    alerts = []
    for username, denials in denials_by_user.items():
        for burst in find_bursts(denials, threshold, window):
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
