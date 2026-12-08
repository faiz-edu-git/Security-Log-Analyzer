"""Time-window helper used by the rules (R1, R4, R5)."""


def seconds_between(first, last):
    """Seconds from one event to a later event."""
    return (last["timestamp"] - first["timestamp"]).total_seconds()


def find_bursts(events, threshold, window_seconds):
    """Find bursts of at least `threshold` events inside `window_seconds`.

    `events` should be one kind of event for one user. Each burst starts
    at an event, takes `threshold` events in a row whose first-to-last
    time is at most `window_seconds`, and then keeps adding the next
    events while they are still inside the window of the first event.
    Returns a list of bursts. Each burst is a list of events in time order.
    """
    events = sorted(events, key=lambda event: event["timestamp"])
    bursts = []
    start = 0
    while start + threshold <= len(events):
        last_index = start + threshold - 1
        if seconds_between(events[start], events[last_index]) <= window_seconds:
            while (
                last_index + 1 < len(events)
                and seconds_between(events[start], events[last_index + 1]) <= window_seconds
            ):
                last_index += 1
            bursts.append(events[start:last_index + 1])
            start = last_index + 1
        else:
            start += 1
    return bursts