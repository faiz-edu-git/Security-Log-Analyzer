"""Alert structure and alert ID helper (see docs/alert_format.md)."""

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("Low", "Medium", "High")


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


def make_alert_id(number):
    """Turn 1 into 'A-0001', 12 into 'A-0012'."""
    return f"A-{number:04d}"
