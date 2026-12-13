"""Convert the Loghub OpenSSH sample into the log format of this project.

Loghub (https://github.com/logpai/loghub) publishes real, unmodified system
logs. This script reads OpenSSH_2k.log and keeps only the lines that match two
of our event types:
  "Failed password for [invalid user] NAME from IP port N ssh2"  -> login_failed
  "Accepted password|publickey for NAME from IP port N ssh2"     -> login_success
  "message repeated N times: [ Failed password ... ]"            -> N login_failed
All other lines (disconnects, PAM messages, ...) are skipped and counted.

Sensitive data is removed (see docs/data_sources.md):
  - every IP address is replaced by a private address (10.20.x.y); the same
    original IP always gets the same new one, so patterns are kept
  - user names are replaced by user_001, user_002, ... unless the name is a
    common default account name (root, admin, test, ...) that attackers guess
  - the original message text is not copied

The log has no year. The year is a parameter (default 2026); the rules only
use time differences, so the year does not change any result.

Usage:
  python src/loganalyzer/convert_loghub.py data/raw/OpenSSH_2k.log data/loghub_openssh_sample.csv
"""

import csv
import re
import sys
from datetime import datetime

LOG_HEADER = ["timestamp", "source", "event_type", "username", "source_ip", "message"]
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}
GENERIC_NAMES = {
    "root", "admin", "administrator", "test", "guest", "user", "ubuntu", "oracle",
    "postgres", "mysql", "git", "ftp", "www", "www-data", "pi", "sshd", "support",
    "webmaster", "default", "anonymous", "cisco", "ubnt", "uucp", "nagios", "apache",
}
LINE = re.compile(r"^(\w{3}) +(\d+) (\d\d:\d\d:\d\d) \S+ sshd\[\d+\]: (.*)$")
FAILED = re.compile(r"Failed password for (?:invalid user )?\s*(\S+) from (\d+\.\d+\.\d+\.\d+) port \d+")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+) port \d+")
REPEATED = re.compile(r"message repeated (\d+) times: \[ (.*)\]$")


class Pseudonyms:
    """Replace IPs and user names by stable fake values (same input, same output)."""

    def __init__(self):
        self.ips = {}
        self.names = {}

    def ip(self, real):
        if real not in self.ips:
            n = len(self.ips)
            self.ips[real] = f"10.20.{n // 250}.{n % 250 + 1}"
        return self.ips[real]

    def name(self, real):
        if real.lower() in GENERIC_NAMES:
            return real.lower()
        if real not in self.names:
            self.names[real] = f"user_{len(self.names) + 1:03d}"
        return self.names[real]


def convert(lines, year=2026):
    """Return (rows, stats). rows are CSV rows in our 6-column format."""
    fake = Pseudonyms()
    rows = []
    stats = {"lines": 0, "login_failed": 0, "login_success": 0, "skipped": 0}
    previous_month = 0
    for text in lines:
        stats["lines"] += 1
        match = LINE.match(text.rstrip("\n"))
        if not match:
            stats["skipped"] += 1
            continue
        month, day, clock, rest = match.groups()
        if MONTHS[month] < previous_month:  # Dec -> Jan
            year += 1
        previous_month = MONTHS[month]
        stamp = datetime(year, MONTHS[month], int(day), *map(int, clock.split(":")))
        times = 1
        repeated = REPEATED.match(rest)
        if repeated:
            times, rest = int(repeated.group(1)), repeated.group(2)
        failed, accepted = FAILED.search(rest), ACCEPTED.search(rest)
        if failed:
            event_type, (name, ip), message = "login_failed", failed.groups(), "Failed SSH password"
        elif accepted:
            event_type, (name, ip), message = "login_success", accepted.groups(), "Accepted SSH login"
        else:
            stats["skipped"] += 1
            continue
        for _ in range(times):
            rows.append([stamp.strftime("%Y-%m-%d %H:%M:%S"), "auth-server", event_type,
                         fake.name(name), fake.ip(ip), message])
            stats[event_type] += 1
    stats["distinct_ips"] = len(fake.ips)
    stats["renamed_users"] = len(fake.names)
    return rows, stats


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: python convert_loghub.py <OpenSSH_2k.log> <output.csv>")
    try:
        with open(sys.argv[1], encoding="utf-8") as f:
            rows, stats = convert(f)
    except OSError as e:
        raise SystemExit(f"Cannot read '{sys.argv[1]}': {e}")
    with open(sys.argv[2], "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(LOG_HEADER)
        writer.writerows(rows)
    print(f"read {stats['lines']} lines, wrote {len(rows)} events to {sys.argv[2]}")
    print(f"  login_failed: {stats['login_failed']}, login_success: {stats['login_success']}, "
          f"skipped lines: {stats['skipped']}")
    print(f"  {stats['distinct_ips']} distinct IPs replaced, {stats['renamed_users']} user names replaced")


if __name__ == "__main__":
    main()