import csv
import json
from collections import defaultdict
from pathlib import Path

from loganalyzer.generate_logs import generate, write_files
from loganalyzer.parser import parse_csv

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))


def make_files(tmp_path, **options):
    rows, labels = generate(**options)
    log_path, label_path = tmp_path / "logs.csv", tmp_path / "labels.csv"
    write_files(rows, labels, str(log_path), str(label_path))
    return log_path, label_path, rows, labels


def read_labels(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def burst_users(events, event_type, threshold, window):
    """Independent check: usernames with `threshold` events of one type inside `window` seconds."""
    times = defaultdict(list)
    for e in events:
        if e["event_type"] == event_type:
            times[e["username"]].append(e["timestamp"])
    found = set()
    for user, stamps in times.items():
        stamps.sort()
        for i in range(len(stamps) - threshold + 1):
            if (stamps[i + threshold - 1] - stamps[i]).total_seconds() <= window:
                found.add(user)
    return found


def test_same_seed_gives_same_files(tmp_path):
    a = generate(seed=7)
    b = generate(seed=7)
    assert a == b
    assert generate(seed=8) != a


def test_parser_rejects_exactly_the_malformed_labels(tmp_path):
    log_path, label_path, _, _ = make_files(tmp_path)
    events, errors, stats = parse_csv(str(log_path))
    malformed = {int(l["evidence_lines"]) for l in read_labels(label_path) if l["kind"] == "malformed"}
    assert {line for line, _ in errors} == malformed
    assert stats["accepted"] + stats["rejected"] == stats["read"]


def test_label_lines_point_to_the_right_events(tmp_path):
    log_path, label_path, _, _ = make_files(tmp_path)
    events, _, _ = parse_csv(str(log_path))
    by_line = {e["raw_line_no"]: e for e in events}
    for label in read_labels(label_path):
        if label["kind"] == "malformed":
            continue
        lines = [int(n) for n in label["evidence_lines"].split(";")]
        assert len(lines) == int(label["event_count"])
        for n in lines:
            assert by_line[n]["username"] == label["username"]


def test_expected_alerts_match_independent_window_check(tmp_path):
    log_path, label_path, _, _ = make_files(tmp_path)
    events, _, _ = parse_csv(str(log_path))
    labels = read_labels(label_path)
    r1 = CONFIG["r1_failed_logins"]
    r4 = CONFIG["r4_request_burst"]
    r5 = CONFIG["r5_access_denied"]
    expected = lambda rule: {l["username"] for l in labels if l["kind"] == "alert" and l["rule_id"] == rule}
    assert burst_users(events, "login_failed", r1["threshold"], r1["window_seconds"]) == expected("R1")
    assert burst_users(events, "data_request", r4["threshold"], r4["window_seconds"]) == expected("R4")
    assert burst_users(events, "access_denied", r5["threshold"], r5["window_seconds"]) == expected("R5")
    assert {e["username"] for e in events if e["event_type"] == "privilege_change"} == expected("R3")


def test_file_is_slightly_out_of_order(tmp_path):
    log_path, _, _, _ = make_files(tmp_path, background_events=600)
    events, _, _ = parse_csv(str(log_path))
    sorted_lines = [e["raw_line_no"] for e in sorted(events, key=lambda e: e["timestamp"])]
    assert sorted_lines != sorted(sorted_lines)


def test_larger_background_gives_more_lines_and_stays_clean(tmp_path):
    log_path, label_path, rows, _ = make_files(tmp_path, background_events=5000)
    assert len(rows) > 5000
    events, _, _ = parse_csv(str(log_path))
    labels = read_labels(label_path)
    r1 = CONFIG["r1_failed_logins"]
    expected = {l["username"] for l in labels if l["kind"] == "alert" and l["rule_id"] == "R1"}
    assert burst_users(events, "login_failed", r1["threshold"], r1["window_seconds"]) == expected