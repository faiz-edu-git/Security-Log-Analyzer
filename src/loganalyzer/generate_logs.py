"""Synthetic log generator with hand-planned labels.

Creates a larger log file (same 6-column CSV format as docs/sample_logs.csv)
and labels.csv, which says what the detection rules SHOULD do. The labels are
written from the plan below, not by running the rules, so they do not depend
on the code that is being tested (see data_dictionary.md, section 6).

Two kinds of data are mixed:
  - background activity: normal events that must not raise any alert. The gaps
    between events of one user and one type are kept above the thresholds
    (R1 needs 5 failures within 120 s, R4 8 requests within 60 s, R5 3 denials
    within 120 s), so no pattern can appear by accident.
  - planted scenarios: patterns that must raise an alert (positive), and
    near-misses that must not (boundary and negative cases). Each scenario
    belongs to its own username.
A few malformed lines are added too, and a few lines are swapped so that the
file is slightly out of time order.

The same seed always gives the same files.

Usage:
  python src/loganalyzer/generate_logs.py
  python src/loganalyzer/generate_logs.py --background-events 9500 --out big.csv --labels big_labels.csv
"""

import argparse
import csv
import os
import random
from datetime import datetime, timedelta

BASE_TIME = datetime(2026, 11, 15, 8, 0, 0)
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
LOG_HEADER = ["timestamp", "source", "event_type", "username", "source_ip", "message"]
LABEL_HEADER = ["label_id", "kind", "rule_id", "username", "evidence_lines", "event_count", "note"]

NAMES = [
    "adnan", "bushra", "danish", "emaan", "farhan", "gul", "hamza", "iqra",
    "jawad", "kiran", "laiba", "mehwish", "noman", "omer", "parveen", "qasim",
    "rabia", "saad", "tahira", "umair", "vaneeza", "waqar", "yasir", "zoya",
    "ayesha", "babar", "faisal", "hira", "imran", "junaid", "khadija", "maryam",
    "naveed", "owais", "pervaiz", "rukhsar", "sana", "talha", "uzma", "wasim",
]
SOURCES = {
    "login_success": ["auth-server", "web-portal"],
    "login_failed": ["auth-server", "web-portal"],
    "privilege_change": ["iam-service"],
    "data_request": ["api-gateway", "file-server"],
    "access_denied": ["file-server", "web-portal"],
}
MESSAGES = {
    "login_success": "Authentication event",
    "login_failed": "Authentication event",
    "privilege_change": "Account change recorded",
    "data_request": "Request received",
    "access_denied": "Access attempt",
}
# Background mix: event_type -> (share of events, minimum gap in seconds
# between two events of the same user and type).
BACKGROUND = {
    "login_success": (0.40, 5),
    "data_request": (0.35, 15),
    "login_failed": (0.15, 130),
    "access_denied": (0.10, 70),
}

# Scenarios: (name, segments, expected). A segment is (event_type, count, span,
# gap_before[, message]): `count` events spread evenly over `span` seconds,
# starting `gap_before` seconds after the end of the previous segment.
# expected: (kind, rule_id, segment numbers whose events are the evidence).
SCENARIOS = [
    ("r1_basic", [("login_failed", 6, 60, 0)], [("alert", "R1", (0,))]),
    ("r1_exact_threshold", [("login_failed", 5, 120, 0)], [("alert", "R1", (0,))]),
    ("r1_then_r2", [("login_failed", 5, 60, 0), ("login_success", 1, 0, 30)],
     [("alert", "R1", (0,)), ("alert", "R2", (0, 1))]),
    ("r2_exact_gap", [("login_failed", 5, 60, 0), ("login_success", 1, 0, 120)],
     [("alert", "R1", (0,)), ("alert", "R2", (0, 1))]),
    ("r2_just_outside", [("login_failed", 5, 60, 0), ("login_success", 1, 0, 121)],
     [("alert", "R1", (0,)), ("no_alert", "R2", (0, 1))]),
    ("r1_two_bursts", [("login_failed", 5, 60, 0), ("login_failed", 5, 60, 7200)],
     [("alert", "R1", (0,)), ("alert", "R1", (1,))]),
    ("r3_privilege_change", [("privilege_change", 1, 0, 0)], [("alert", "R3", (0,))]),
    ("r4_basic", [("data_request", 12, 40, 0)], [("alert", "R4", (0,))]),
    ("r4_exact_threshold", [("data_request", 8, 60, 0)], [("alert", "R4", (0,))]),
    ("r5_basic", [("access_denied", 4, 60, 0)], [("alert", "R5", (0,))]),
    ("r5_exact_threshold", [("access_denied", 3, 120, 0)], [("alert", "R5", (0,))]),
    ("r1_below_threshold", [("login_failed", 4, 60, 0)], [("no_alert", "R1", (0,))]),
    ("r1_just_outside", [("login_failed", 5, 121, 0)], [("no_alert", "R1", (0,))]),
    ("r1_slow_failures", [("login_failed", 6, 650, 0)], [("no_alert", "R1", (0,))]),
    ("r2_four_failures", [("login_failed", 4, 60, 0), ("login_success", 1, 0, 30)],
     [("no_alert", "R1", (0,)), ("no_alert", "R2", (0, 1))]),
    ("r4_below_threshold", [("data_request", 7, 48, 0)], [("no_alert", "R4", (0,))]),
    ("r4_just_outside", [("data_request", 8, 61, 0)], [("no_alert", "R4", (0,))]),
    ("r5_below_threshold", [("access_denied", 2, 30, 0)], [("no_alert", "R5", (0,))]),
    ("r5_just_outside", [("access_denied", 3, 121, 0)], [("no_alert", "R5", (0,))]),
    ("message_trap",
     [("login_success", 1, 0, 0, "5 failed logins, brute force"),
      ("data_request", 1, 0, 10, "privilege_change granted to admin")],
     [("no_alert", "ALL", (0, 1))]),
]

MALFORMED = [  # (line fields with {ts} {ip} {user} placeholders, reason)
    (["INVALID_TIMESTAMP", "auth-server", "login_failed", "{user}", "{ip}", "x"], "invalid timestamp"),
    (["{ts}", "file-server", "access_denied", "", "{ip}", "x"], "missing username"),
    (["{ts}", "auth-server", "login_failed", "{user}", "999.999.1.1", "x"], "invalid IPv4 address"),
    (["{ts}", "auth-server", "", "{user}", "{ip}", "x"], "missing event_type"),
    (["", "", "", "", "", ""], "missing required fields"),
    (["{ts}", "auth-server", "login_failed", "{user}"], "wrong number of columns"),
]


def make_users(count):
    """List of (username, ip). IPs are in private ranges only."""
    users = []
    for i in range(count):
        name = NAMES[i] if i < len(NAMES) else f"user{i:03d}"
        ip = ("10.0.%d.%d", "192.168.%d.%d", "172.16.%d.%d")[i % 3] % (i // 250, i % 250 + 1)
        users.append((name, ip))
    return users


def spread(count, span):
    """`count` offsets from 0 to `span`, evenly spaced."""
    if count == 1:
        return [0]
    return [round(i * span / (count - 1)) for i in range(count)]


def place_times(rng, count, span, min_gap):
    """`count` sorted times in [0, span] with at least `min_gap` between them."""
    room = span - (count - 1) * min_gap
    picks = sorted(rng.randint(0, room) for _ in range(count))
    return [pick + i * min_gap for i, pick in enumerate(picks)]


def generate(seed=42, background_events=300, copies=2, malformed=6):
    """Return (rows, labels): the lines of the log file (without header) and the label rows."""
    rng = random.Random(seed)
    events = []  # dicts: id, time, user, ip, type, message

    def add(when, user, ip, event_type, message=None):
        event = {"id": len(events), "time": when, "user": user, "ip": ip, "type": event_type,
                 "message": message or MESSAGES[event_type]}
        events.append(event)
        return event

    scenario_count = len(SCENARIOS) * copies
    users = make_users(scenario_count + max(20, background_events // 25))
    # Size of the time range: large enough for the background gaps.
    bg_users = users[scenario_count:]
    span = 86400
    for event_type, (share, gap) in BACKGROUND.items():
        per_user = background_events * share / len(bg_users)
        span = max(span, int(2 * (per_user + 1) * gap))

    # Planted scenarios, each with its own user.
    planned = []  # (scenario name, kind, rule_id, user, event list)
    user_index = 0
    for _ in range(copies):
        for name, segments, expected in SCENARIOS:
            user, ip = users[user_index]
            user_index += 1
            clock = rng.randint(0, span - 3 * 3600)
            made = []
            for segment in segments:
                event_type, count, seg_span, gap_before = segment[:4]
                clock += gap_before
                made.append([add(BASE_TIME + timedelta(seconds=clock + off), user, ip, event_type,
                                 segment[4] if len(segment) > 4 else None)
                             for off in spread(count, seg_span)])
                clock += seg_span
            for kind, rule_id, parts in expected:
                planned.append((name, kind, rule_id, user, [e for p in parts for e in made[p]]))

    # Background activity (normal behaviour, no alerts).
    for event_type, (share, gap) in BACKGROUND.items():
        for user, ip in bg_users:
            count = int(background_events * share / len(bg_users) + rng.random())
            for offset in place_times(rng, count, span, gap):
                add(BASE_TIME + timedelta(seconds=offset), user, ip, event_type)

    # Order by time, then swap a few neighbours so the file is slightly out of order.
    events.sort(key=lambda e: (e["time"], e["id"]))
    for i in range(0, len(events) - 1, 2):
        if rng.random() < 0.03:
            events[i], events[i + 1] = events[i + 1], events[i]
    rows = [{"event": e, "fields": [e["time"].strftime(TIMESTAMP_FORMAT), rng.choice(SOURCES[e["type"]]),
                                    e["type"], e["user"], e["ip"], e["message"]]} for e in events]

    # Malformed lines at random places.
    for i in range(malformed):
        template, reason = MALFORMED[i % len(MALFORMED)]
        user, ip = rng.choice(users)
        stamp = (BASE_TIME + timedelta(seconds=rng.randint(0, span))).strftime(TIMESTAMP_FORMAT)
        fields = [f.format(ts=stamp, ip=ip, user=user) for f in template]
        rows.insert(rng.randint(0, len(rows)), {"event": None, "fields": fields, "reason": reason})

    # Line numbers: the header is line 1, so the first data row is line 2.
    line_of = {r["event"]["id"]: n for n, r in enumerate(rows, start=2) if r["event"]}
    labels = []
    for name, kind, rule_id, user, evidence in planned:
        lines = sorted(line_of[e["id"]] for e in evidence)
        labels.append([kind, rule_id, user, ";".join(map(str, lines)), len(lines), name])
    for n, r in enumerate(rows, start=2):
        if not r["event"]:
            labels.append(["malformed", "", "", str(n), 1, r["reason"]])
    labels.sort(key=lambda l: (l[0] == "malformed", int(l[3].split(";")[0])))
    labels = [[f"L{i:03d}"] + l for i, l in enumerate(labels, start=1)]
    return [r["fields"] for r in rows], labels


def write_files(rows, labels, log_path, label_path):
    for path in (log_path, label_path):
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
    with open(log_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(LOG_HEADER)
        writer.writerows(rows)
    with open(label_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(LABEL_HEADER)
        writer.writerows(labels)


def main():
    parser = argparse.ArgumentParser(description="Generate a labelled synthetic log file.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--background-events", type=int, default=300, help="number of normal events")
    parser.add_argument("--copies", type=int, default=2, help="how many times each scenario is planted")
    parser.add_argument("--malformed", type=int, default=6, help="number of malformed lines")
    parser.add_argument("--out", default="data/synthetic_logs.csv")
    parser.add_argument("--labels", default="data/labels.csv")
    args = parser.parse_args()
    rows, labels = generate(args.seed, args.background_events, args.copies, args.malformed)
    write_files(rows, labels, args.out, args.labels)
    kinds = [l[1] for l in labels]
    print(f"wrote {len(rows)} lines to {args.out} (plus header)")
    print(f"wrote {len(labels)} labels to {args.labels}: {kinds.count('alert')} alert, "
          f"{kinds.count('no_alert')} no_alert, {kinds.count('malformed')} malformed")


if __name__ == "__main__":
    main()