import json
from datetime import datetime
from pathlib import Path

import pytest

from loganalyzer.parser import (
    ParserError,
    make_event,
    parse_csv,
    parse_file,
    parse_json,
    parse_timestamp,
    read_csv_rows,
    validate_ip,
)

HEADER = "timestamp,source,event_type,username,source_ip,message\n"
ROOT = Path(__file__).resolve().parent.parent
SAMPLE_CSV = ROOT / "docs" / "sample_logs.csv"
FIELDS = ["2026-11-15 09:00:01", "auth-server", "login_failed", "sara", "10.0.0.45", "msg"]


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


# ---- parse_timestamp ----

def test_timestamp_iso_format():
    assert parse_timestamp("2026-11-15 09:00:01") == datetime(2026, 11, 15, 9, 0, 1)


def test_timestamp_day_first_format():
    assert parse_timestamp("15/11/2026 09:37:00") == datetime(2026, 11, 15, 9, 37, 0)


def test_timestamp_with_spaces_is_accepted():
    assert parse_timestamp("  2026-11-15 09:00:01 ") == datetime(2026, 11, 15, 9, 0, 1)


@pytest.mark.parametrize("bad", ["", "INVALID_TIMESTAMP", "2026-13-45 10:00:00", "2026-11-15"])
def test_timestamp_invalid_raises(bad):
    with pytest.raises(ValueError):
        parse_timestamp(bad)


# ---- validate_ip ----

def test_ip_valid():
    assert validate_ip("192.168.1.10") == "192.168.1.10"


@pytest.mark.parametrize("bad", ["999.999.1.1", "10.0.0", "abc", "", "::1"])
def test_ip_invalid_raises(bad):
    with pytest.raises(ValueError):
        validate_ip(bad)


# ---- make_event ----

def test_make_event_valid():
    event = make_event(15, FIELDS)
    assert event["raw_line_no"] == 15
    assert event["timestamp"] == datetime(2026, 11, 15, 9, 0, 1)
    assert event["username"] == "sara"
    assert event["source_ip"] == "10.0.0.45"


def test_make_event_lowercases_event_type():
    fields = FIELDS.copy()
    fields[2] = "LOGIN_FAILED"
    assert make_event(1, fields)["event_type"] == "login_failed"


def test_make_event_empty_message_becomes_none():
    fields = FIELDS.copy()
    fields[5] = ""
    assert make_event(1, fields)["message"] is None


@pytest.mark.parametrize("index,name", [(0, "timestamp"), (1, "source"), (2, "event_type"), (3, "username"), (4, "source_ip")])
def test_make_event_missing_required_field(index, name):
    fields = FIELDS.copy()
    fields[index] = ""
    with pytest.raises(ValueError, match=name):
        make_event(1, fields)


# ---- CSV reading ----

def test_csv_header_is_line_1_and_first_data_line_is_2(tmp_path):
    path = write(tmp_path, "a.csv", HEADER + "2026-11-15 09:00:01,auth-server,login_failed,sara,10.0.0.45,x\n")
    events, errors, stats = parse_csv(path)
    assert events[0]["raw_line_no"] == 2
    assert errors == []


def test_csv_wrong_column_count_is_rejected_with_line_number(tmp_path):
    path = write(tmp_path, "a.csv", HEADER + "2026-11-15 09:00:01,auth-server,login_failed\n")
    rows, errors = read_csv_rows(path)
    assert rows == []
    assert errors == [(2, "expected 6 columns, found 3")]


def test_csv_empty_line_is_rejected(tmp_path):
    path = write(tmp_path, "a.csv", HEADER + "\n2026-11-15 09:00:01,auth-server,login_failed,sara,10.0.0.45,x\n")
    events, errors, stats = parse_csv(path)
    assert stats["rejected"] == 1
    assert errors[0][0] == 2
    assert events[0]["raw_line_no"] == 3


def test_csv_events_are_sorted_by_time(tmp_path):
    path = write(
        tmp_path,
        "a.csv",
        HEADER
        + "2026-11-15 09:05:00,auth-server,login_failed,sara,10.0.0.45,x\n"
        + "15/11/2026 09:01:00,auth-server,login_failed,sara,10.0.0.45,x\n",
    )
    events, errors, stats = parse_csv(path)
    assert [e["raw_line_no"] for e in events] == [3, 2]


def test_csv_same_time_keeps_file_order(tmp_path):
    path = write(
        tmp_path,
        "a.csv",
        HEADER
        + "2026-11-15 09:00:00,auth-server,login_failed,aa,10.0.0.1,x\n"
        + "2026-11-15 09:00:00,auth-server,login_failed,bb,10.0.0.2,x\n",
    )
    events, _, _ = parse_csv(path)
    assert [e["username"] for e in events] == ["aa", "bb"]


def test_csv_counts_add_up(tmp_path):
    path = write(
        tmp_path,
        "a.csv",
        HEADER
        + "2026-11-15 09:00:00,auth-server,login_failed,sara,10.0.0.1,x\n"
        + "BAD,auth-server,login_failed,sara,10.0.0.1,x\n"
        + "2026-11-15 09:00:00,auth-server\n",
    )
    _, errors, stats = parse_csv(path)
    assert stats == {"read": 3, "accepted": 1, "rejected": 2}
    assert [line for line, _ in errors] == [3, 4]


def test_csv_missing_file_stops_with_clear_message(tmp_path):
    with pytest.raises(ParserError) as info:
        parse_csv(str(tmp_path / "nofile.csv"))
    assert "Cannot read input file" in str(info.value)


def test_csv_header_only_gives_no_events(tmp_path):
    path = write(tmp_path, "a.csv", HEADER)
    events, errors, stats = parse_csv(path)
    assert events == [] and errors == []
    assert stats == {"read": 0, "accepted": 0, "rejected": 0}


# ---- the real sample file (labelled by hand) ----

def test_sample_logs_counts():
    events, errors, stats = parse_csv(str(SAMPLE_CSV))
    assert stats == {"read": 63, "accepted": 57, "rejected": 6}
    assert stats["accepted"] + stats["rejected"] == stats["read"]


def test_sample_logs_rejected_lines():
    _, errors, _ = parse_csv(str(SAMPLE_CSV))
    assert [line for line, _ in errors] == [58, 59, 60, 61, 62, 63]


def test_sample_logs_line_numbers_match_labels():
    events, _, _ = parse_csv(str(SAMPLE_CSV))
    sara_failures = [e["raw_line_no"] for e in events if e["username"] == "sara" and e["event_type"] == "login_failed"]
    assert sara_failures == [15, 16, 17, 18, 19]


def test_sample_logs_alternate_date_format_is_accepted():
    events, _, _ = parse_csv(str(SAMPLE_CSV))
    line56 = [e for e in events if e["raw_line_no"] == 56][0]
    assert line56["timestamp"] == datetime(2026, 11, 15, 9, 37, 0)


# ---- JSON ----

def test_json_valid_records(tmp_path):
    record = dict(zip(["timestamp", "source", "event_type", "username", "source_ip", "message"], FIELDS))
    path = write(tmp_path, "a.json", json.dumps([record]))
    events, errors, stats = parse_json(path)
    assert stats == {"read": 1, "accepted": 1, "rejected": 0}
    assert events[0]["raw_line_no"] == 1


def test_json_bad_records_are_rejected_not_fatal(tmp_path):
    data = [
        {"timestamp": "2026-11-15 09:00:01", "source": "a", "event_type": "login_failed", "source_ip": "10.0.0.1"},
        {"timestamp": "2026-11-15 09:00:01", "source": "a", "event_type": "login_failed", "username": "u", "source_ip": "999.1.1.1"},
        "not an object",
    ]
    path = write(tmp_path, "a.json", json.dumps(data))
    events, errors, stats = parse_json(path)
    assert events == []
    assert stats == {"read": 3, "accepted": 0, "rejected": 3}
    assert [line for line, _ in errors] == [1, 2, 3]


def test_json_invalid_syntax_stops_with_clear_message(tmp_path):
    path = write(tmp_path, "bad.json", '[ {"timestamp": ')
    with pytest.raises(ParserError) as info:
        parse_json(path)
    assert "Invalid JSON" in str(info.value)


def test_json_not_a_list_stops_with_clear_message(tmp_path):
    path = write(tmp_path, "obj.json", '{"a": 1}')
    with pytest.raises(ParserError) as info:
        parse_json(path)
    assert "expected a list" in str(info.value)


# ---- parse_file ----

def test_parse_file_chooses_reader_by_extension(tmp_path):
    csv_path = write(tmp_path, "a.csv", HEADER)
    json_path = write(tmp_path, "a.json", "[]")
    assert parse_file(csv_path)[2]["read"] == 0
    assert parse_file(json_path)[2]["read"] == 0


def test_parse_file_unsupported_extension(tmp_path):
    path = write(tmp_path, "a.txt", "x")
    with pytest.raises(ParserError) as info:
        parse_file(path)
    assert "Unsupported file type" in str(info.value)