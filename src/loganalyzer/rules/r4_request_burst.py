"""R4: unusual request volume (see docs/rules.md)."""

from collections import defaultdict

from loganalyzer.alerts import Alert
from loganalyzer.windows import find_bursts, seconds_between

RULE_ID = "R4"
RULE_NAME = "Unusual request volume"
SEVERITY = "Medium"
EVENT_TYPE = "data_request"


def run(events, settings):
    """Return one Alert for every burst of data requests by the same username.

    `settings` is the "r4_request_burst" part of the config, for example
    {"threshold": 8, "window_seconds": 60}.
    """
    threshold = settings["threshold"]
    window = settings["window_seconds"]

    requests_by_user = defaultdict(list)
    for event in events:
        if event["event_type"] == EVENT_TYPE:
            requests_by_user[event["username"]].append(event)

    alerts = []
    for username, requests in requests_by_user.items():
        for burst in find_bursts(requests, threshold, window):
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
