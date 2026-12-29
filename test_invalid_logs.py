
from log_parser import parse_log


test_logs = [
    "2026-12-16 10:30:01 Failed password for admin from 192.0.2.10",
    "2026-12-16 10:30:02 Failed password for admin from 2001:db8::1",
    "2026-12-16 10:30:03 Accepted password for admin from ::1"
]

for line in test_logs:
    result = parse_log(line)

    if result:
        print("Valid IP:", result["ip_address"])
    else:
        print("Invalid log:", line)
