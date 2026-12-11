"""R2: success after repeated failed logins (see docs/rules.md)."""

from collections import defaultdict

from loganalyzer.alerts import Alert
from loganalyzer.windows import find_bursts, seconds_between

RULE_ID = "R2"
RULE_NAME = "Success after repeated failures"
SEVERITY = "High"


def run(events, settings):
    """Return one Alert for every login_success that follows a burst of failures.

    `settings` is the "r2_success_after_failures" part of the config, for example
    {"failed_threshold": 5, "window_seconds": 120, "success_within_seconds": 120}.
    """
    threshold = settings["failed_threshold"]
    window = settings["window_seconds"]
    success_within = settings["success_within_seconds"]

    events_by_user = defaultdict(list)
    for event in events:
        if event["event_type"] in ("login_failed", "login_success"):
            events_by_user[event["username"]].append(event)

    alerts = []
    for username, user_events in events_by_user.items():
        user_events = sorted(user_events, key=lambda event: event["timestamp"])
        recent_failures = []  # failed logins since this user's last success
        for event in user_events:
            if event["event_type"] == "login_failed":
                recent_failures.append(event)
                continue

            # This is a login_success: look at the failures just before it.
            bursts = find_bursts(recent_failures, threshold, window)
            if bursts:
                burst = bursts[-1]
                gap = seconds_between(burst[-1], event)
                if gap <= success_within:
                    span = int(seconds_between(burst[0], burst[-1]))
                    alerts.append(
                        Alert(
                            rule_id=RULE_ID,
                            rule_name=RULE_NAME,
                            severity=SEVERITY,
                            timestamp=event["timestamp"],
                            username=username,
                            source_ip=event["source_ip"],
                            event_count=len(burst) + 1,
                            reason=(
                                f"{len(burst)} login_failed events for {username} within "
                                f"{span} seconds, then a login_success {int(gap)} seconds "
                                f"after the last failure (limit: {success_within} seconds)"
                            ),
                            evidence=burst + [event],
                        )
                    )
            recent_failures = []
    return alerts
