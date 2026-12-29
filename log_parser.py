
import re
import ipaddress
from datetime import datetime

SIMPLE_PATTERN = re.compile(
    r"(\d{4}-\d{2}-\d{2}) "
    r"(\d{2}:\d{2}:\d{2}) "
    r"(Failed|Accepted) password for "
    r"(\w+) from (\S+)"
)


SSH_PATTERN = re.compile(
    r"([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) "
    r"(\S+) sshd\[(\d+)\]: "
    r"(Failed|Accepted) (password|publickey) for "
    r"(?:invalid user )?"
    r"(\S+) from (\S+) port (\d+) ssh2"
)


def parse_log(line, year=2026):
    line = line.strip()

    match = SIMPLE_PATTERN.fullmatch(line)

    if match:
        date, time, status, username, ip = match.groups()
        timestamp = date + " " + time
        method = "password"
        hostname = None
        port = None
        pid = None

    else:
        match = SSH_PATTERN.fullmatch(line)

        if not match:
            return None

        date_time, hostname, pid, status, method, username, ip, port = (
            match.groups()
        )

        try:
            timestamp = datetime.strptime(
                f"{year} {date_time}", "%Y %b %d %H:%M:%S"
            ).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None

    try:
        datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None

    if port is not None and not (1 <= int(port) <= 65535):
        return None

    return {
        "timestamp": timestamp,
        "username": username,
        "ip_address": str(address),
        "status": status,
        "method": method,
        "hostname": hostname,
        "port": int(port) if port is not None else None,
        "pid": int(pid) if pid is not None else None
    }
