import sys
sys.path.insert(0, "src")

from datetime import datetime, timedelta
from loganalyzer.alerts import Alert, make_alert_id

start = datetime(2026, 11, 15, 9, 15, 0)
evidence = []
for i, line_no in enumerate(range(15, 20)):
    evidence.append({
        "raw_line_no": line_no,
        "timestamp": start + timedelta(seconds=15 * i),
        "event_type": "login_failed",
        "source_ip": "10.0.0.45",
    })

alert = Alert(
    rule_id="R1",
    rule_name="Repeated failed logins",
    severity="Medium",
    timestamp=evidence[-1]["timestamp"],
    username="sara",
    source_ip="10.0.0.45",
    event_count=5,
    reason="5 login_failed events for sara within 60 seconds (threshold: 5 within 120 seconds)",
    evidence=evidence,
)
alert.alert_id = make_alert_id(1)

print(alert.alert_id, alert.rule_id, alert.severity, alert.timestamp)
print(len(alert.evidence), "evidence rows")

try:
    Alert("R1", "x", "medium", start, "sara", "10.0.0.45", 5, "x")
except ValueError as error:
    print("caught:", error)
