from datetime import datetime

t1 = datetime.strptime("2026-11-15 09:15:00", "%Y-%m-%d %H:%M:%S")
t2 = datetime.strptime("2026-11-15 09:16:30", "%Y-%m-%d %H:%M:%S")

print(t2-t1)
print((t2-t1).total_seconds())
print(t1.strftime("%Y-%m-%d %H:%M:%S"))