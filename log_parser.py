
import re
import ipaddress
from datetime import datetime, timedelta, timezone

ISO_TIMESTAMP = (
    r"\d{4}-\d{2}-\d{2}[T ]"
    r"\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,6})?"
    r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)?"
)


SIMPLE_PATTERN = re.compile(
    rf"({ISO_TIMESTAMP}) "
    r"(Failed|Accepted) password for "
    r"(?:invalid user )?"
    r"(\S+) from (\S+)"
)


SSH_PATTERN = re.compile(
    rf"({ISO_TIMESTAMP}|"
    r"[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) "
    r"(\S+) sshd(?:-session)?\[(\d+)\]: "
    r"(Failed|Accepted) (password|publickey) for "
    r"(?:invalid user )?"
    r"(\S+) from (\S+) port (\d+) ssh2"
    r"(?:: ([^\r\n]+?))?"
    r"(?: \[preauth\])?"
)

def parse_utc_offset(value):
    match = re.fullmatch(
        r"([+-])(\d{2}):(\d{2})",
        value
    )

    if not match:
        raise ValueError(
            "UTC offset must use +HH:MM or -HH:MM."
        )

    sign, hours, minutes = match.groups()

    hours = int(hours)
    minutes = int(minutes)

    if hours > 23 or minutes > 59:
        raise ValueError("Invalid UTC offset.")

    offset = timedelta(
        hours=hours,
        minutes=minutes
    )

    if sign == "-":
        offset = -offset

    return timezone(offset)


def normalize_timestamp(
    value, year, source_timezone
):
    if re.match(r"^\d{4}-", value):
        timestamp = datetime.fromisoformat(value)

    else:
        timestamp = datetime.strptime(
            f"{year} {value}",
            "%Y %b %d %H:%M:%S"
        )

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(
            tzinfo=source_timezone
        )

    timestamp = timestamp.astimezone(timezone.utc)

    return timestamp.replace(
        tzinfo=None
    ).isoformat(sep=" ", timespec="auto")


def parse_log(line, year=2026, source_timezone=timezone.utc):
    line = line.strip()

    match = SIMPLE_PATTERN.fullmatch(line)

    if match:
        timestamp, status, username, ip = match.groups()
        method = "password"
        hostname = None
        port = None
        pid = None

    else:
        match = SSH_PATTERN.fullmatch(line)

        if not match:
            return None

        (
            timestamp, hostname, pid, status,
            method, username, ip, port, suffix
        ) = match.groups()

        if suffix is not None and method != "publickey":
            return None
    

    try:
        timestamp = normalize_timestamp(
            timestamp, year, source_timezone
        )

        address = ipaddress.ip_address(ip)

        port = int(port) if port is not None else None
        pid = int(pid) if pid is not None else None

    except (ValueError, OverflowError):
        return None
    
    if port is not None and not (1 <= port <= 65535):
        return None
    
    if pid is not None and pid < 1:
        return None
    

    return {
        "timestamp": timestamp,
        "username": username,
        "ip_address": str(address),
        "status": status,
        "method": method,
        "hostname": hostname,
        "port": port,
        "pid": pid
    }
