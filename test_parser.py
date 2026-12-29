from log_parser import parse_log


test_logs = [
    "2026-12-16 10:30:01 Failed password for admin from 192.0.2.10",
    "2026-12-16 11:00:00 Accepted password for preston from 198.51.100.5",
    "This is not a valid log entry"
]

for line in test_logs:
    result = parse_log(line)

    if result:
        print("VALID LOG:", result)
    else:
        print("INVALID LOG:", line)