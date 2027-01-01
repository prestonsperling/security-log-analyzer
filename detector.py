from datetime import datetime, timedelta


def detect_suspicious_activity(events, threshold=5, window=5):
    alerts = []
   
    failed_logins = {}
    account_failures = {}

    events = sorted(events, key=lambda e: e["timestamp"])

    for event in events:
        ip = event["ip_address"]
        username = event["username"]
        status = event["status"]

        hostname = event.get("hostname")

        ip_key = (hostname, ip)
        account_key = (hostname, username)
        
        timestamp = datetime.strptime(
            event["timestamp"], "%Y-%m-%d %H:%M:%S"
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
                "username": username
            })

            account_failures[account_key].append({
                "time": timestamp,
                "ip": ip
            })

            ip_attempts = failed_logins[ip_key]
            user_attempts = account_failures[account_key]

            if len(failed_logins[ip_key]) == threshold:
                alerts.append({
                    "severity": "HIGH",
                    "type": "Potential Brute-Force Attack",
                    "ip_address": ip,
                    "hostname": hostname,
                    "timestamp": event["timestamp"],
                    "details": (
                        f"{threshold} failed logins  "
                        f"within {window} minutes"
                    )
                })

            usernames = {
                item["username"] for item in ip_attempts
            }

            previous_usernames = {
                item["username"] for item in ip_attempts[:-1]
            }

            if len(previous_usernames) < 5 <= len(usernames):
                alerts.append({
                    "severity": "HIGH",
                    "type": "Possible Password Spraying",
                    "ip_address": ip,
                    "hostname": hostname,
                    "timestamp": event["timestamp"],
                    "details": (
                        f"Failed logins for 5 different "
                        f"usernames within {window} minutes"
                    )
                })

            source_ips = {
                item["ip"] for item in user_attempts   
            }

            previous_ips = {
                item["ip"] for item in user_attempts[:-1]
            }

            reached_five_failures = len(user_attempts) == 5
            reached_three_ips = (
                len(previous_ips) < 3 and len (source_ips) >= 3
            )

            if len(user_attempts) >= 5 and (
                reached_five_failures or reached_three_ips
            ) and len(source_ips) >= 3:
                alerts.append({
                    "severity": "HIGH",
                    "type": "Multiple IPs Targeting Account",
                    "ip_address": ip,
                    "hostname": hostname,
                    "username": username,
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

            if len(matching_failures) >= 3:
                alerts.append({
                    "severity": "MEDIUM",
                    "type": "Successful Login After Failures",
                    "ip_address": ip,
                    "hostname": hostname,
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
                             