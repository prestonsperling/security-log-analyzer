from datetime import datetime, timedelta
from config import resolve_settings
from ingestion import get_scope, get_source_files


def detect_suspicious_activity(
    events, threshold=None, window=None, *, settings=None
):
    settings = resolve_settings(
        settings,
        threshold=threshold,
        window=window
    )

    threshold = settings["threshold"]
    window = settings["window"]

    spray_user_threshold = settings["spray_user_threshold"]

    account_failure_threshold = settings[
        "account_failure_threshold"
    ]

    account_ip_threshold = settings[
        "account_ip_threshold"
    ]

    success_failure_threshold = settings[
        "success_failure_threshold"
    ]

    alerts = []
    failed_logins = {}
    account_failures = {}

    events = sorted(events, key=lambda e: e["timestamp"])

    for event in events:
        ip = event["ip_address"]
        username = event["username"]
        status = event["status"]

        hostname = event.get("hostname")
        source_file = event.get("source_file")

        scope = get_scope(hostname, source_file)

        ip_key = (scope, ip)
        account_key = (scope, username)
        
        timestamp = datetime.fromisoformat(
            event["timestamp"]
        )

        window_start = timestamp - timedelta(minutes=window)

        if ip_key not in failed_logins:
            failed_logins[ip_key] = []

        if account_key not in account_failures:
            account_failures[account_key] = []

        failed_logins[ip_key] = [
            item for item in failed_logins[ip_key]
            if item["time"] >= window_start
        ]

        account_failures[account_key] = [
            item for item in account_failures[account_key]
            if item["time"] >= window_start
        ]

        if status == "Failed":
            failed_logins[ip_key].append({
                "time": timestamp,
                "username": username,
                "source_file": source_file
            })

            account_failures[account_key].append({
                "time": timestamp,
                "ip": ip,
                "source_file": source_file
            })

            ip_attempts = failed_logins[ip_key]
            user_attempts = account_failures[account_key]

            if (
                settings["brute_force_enabled"]
                and len(failed_logins[ip_key]) == threshold
            ):
                alerts.append({
                    "severity": "HIGH",
                    "type": "Potential Brute-Force Attack",
                    "ip_address": ip,
                    "hostname": hostname,
                    "source_file": source_file,
                    "source_line": event.get("source_line"),
                    "source_files": get_source_files(
                        ip_attempts, source_file
                    ),
                    "timestamp": event["timestamp"],
                    "details": (
                        f"{threshold} failed logins "
                        f"within {window} minutes"
                    )    
                })

            usernames = {
                item["username"] for item in ip_attempts
            }

            previous_usernames = {
                item["username"] for item in ip_attempts[:-1]
            }

            if (
                settings["password_spraying_enabled"]
                and len(previous_usernames)
                < spray_user_threshold
                <= len(usernames)
            ):
                alerts.append({
                    "severity": "HIGH",
                    "type": "Possible Password Spraying",
                    "ip_address": ip,
                    "hostname": hostname,
                    "source_file": source_file,
                    "source_line": event.get("source_line"),
                    "timestamp": event["timestamp"],
                    "details": (
                        f"Failed logins for {spray_user_threshold} different "
                        f"usernames within {window} minutes"
                    )
                })

            source_ips = {
                item["ip"] for item in user_attempts   
            }

            previous_ips = {
                item["ip"] for item in user_attempts[:-1]
            }

            reached_failure_threshold = (
                len(user_attempts) == account_failure_threshold
            )

            reached_ip_threshold = (
                len(previous_ips) < account_ip_threshold
                and len(source_ips) >= account_ip_threshold
            )

            if (
                settings["account_attack_enabled"]
                and len(user_attempts) >= account_failure_threshold
                and len(source_ips) >= account_ip_threshold
                and (
                    reached_failure_threshold
                    or reached_ip_threshold
                )
            ): 
                alerts.append({
                    "severity": "HIGH",
                    "type": "Multiple IPs Targeting Account",
                    "ip_address": ip,
                    "source_ips": sorted(source_ips),
                    "hostname": hostname,
                    "username": username,
                    "source_file": source_file,
                    "source_line": event.get("source_line"),
                    "source_files": get_source_files(
                        user_attempts, source_file
                    ),
                    "timestamp": event["timestamp"],
                    "details": (
                        f"Account {username} received "
                        f"{len(user_attempts)} failures "
                        f"from {len(source_ips)} IPs"
                    )
                })

        elif status == "Accepted":
            matching_failures = [
                item for item in failed_logins[ip_key]
                if item["username"] == username
            ]

            if (
                settings["success_after_failures_enabled"]
                and len(matching_failures) >= success_failure_threshold
            ):
                alerts.append({
                    "severity": "MEDIUM",
                    "type": "Successful Login After Failures",
                    "ip_address": ip,
                    "hostname": hostname,
                    "source_file": source_file,
                    "source_line": event.get("source_line"),
                    "source_files": get_source_files(
                        matching_failures, source_file
                    ),
                    "username": username,
                    "timestamp": event["timestamp"],
                    "details": (
                        f"Successful login after "
                        f"{len(matching_failures)} failures"
                    )
                })
            
            failed_logins[ip_key] = [
                item for item in failed_logins[ip_key]
                if item["username"] != username
            ]

    return alerts
                             