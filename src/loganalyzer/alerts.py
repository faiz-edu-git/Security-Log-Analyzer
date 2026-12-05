"""Alert structure and alert ID helper (see docs/alert_format.md)."""

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("Low", "Medium", "High")

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def format_timestamp(value):
    """datetime -> text like '2026-11-15 09:16:00'."""
    return value.strftime(TIMESTAMP_FORMAT)

@dataclass
class Alert:
    rule_id: str
    rule_name: str
    severity: str
    timestamp: datetime
    username: str
    source_ip: str
    event_count: int
    reason: str
    evidence: list = field(default_factory=list)
    alert_id: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}, got {self.severity!r}")

    def to_dict(self):
        """Flat dictionary with text timestamps, ready to be saved."""
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "timestamp": format_timestamp(self.timestamp),
            "username": self.username,
            "source_ip": self.source_ip,
            "event_count": self.event_count,
            "reason": self.reason,
            "evidence": [
                {
                    "raw_line_no": event["raw_line_no"],
                    "timestamp": format_timestamp(event["timestamp"]),
                    "event_type": event["event_type"],
                    "source_ip": event["source_ip"],
                }
                for event in self.evidence
            ],
        }


def make_alert_id(number):
    """Turn 1 into 'A-0001', 12 into 'A-0012'."""
    return f"A-{number:04d}"
