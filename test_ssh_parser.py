from log_parser import parse_log


logs = [
    "Dec 16 10:30:01 server sshd[1234]: Failed password for admin from 192.0.2.10 port 54321 ssh2",
    "Dec 16 11:00:00 server sshd[1250]: Accepted publickey for preston from 198.51.100.5 port 50001 ssh2",
    "Dec 16 11:05:00 server sshd[1260]: Failed password for invalid user guest from 2001:db8::1 port 50002 ssh2"
]

for line in logs:
    event = parse_log(line, year=2026)

    assert event is not None
    print(event)
    print()

print("All SSH parsing tests passed!")