import json

from datetime import datetime, timedelta


SEVERITY_LEVELS = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}

def deduplicate_alerts(alerts):
    unique_alerts = []
    seen = set()

    for alert in alerts:
        fingerprint = json.dumps(
            alert,
            sort_keys=True
        )

        if fingerprint in seen:
            continue

        seen.add(fingerprint)
        unique_alerts.append(alert)

    return unique_alerts

def get_alert_ips(alert):
    addresses = set(alert.get("source_ips", []))

    if alert.get("ip_address"):
        addresses.add(alert["ip_address"])

    return addresses


def get_alert_usernames(alert):
    usernames = set()

    if alert.get("username"):
        usernames.add(alert["username"])

    return usernames

def correlate_alerts(alerts, window=5):

    if type(window) is not int or window < 1:
        raise ValueError(
            "Correlation window must be a positive integer."
        )

    time_window = timedelta(minutes=window)

    ordered_alerts = sorted(
        deduplicate_alerts(alerts),
        key=lambda alert: datetime.fromisoformat(
            alert["timestamp"]
        )
    )

    groups = []

    for alert in ordered_alerts:
        timestamp = datetime.fromisoformat(
            alert["timestamp"]
        )

        hostname = alert.get("hostname")
        addresses = get_alert_ips(alert)
        usernames = get_alert_usernames(alert)

        matching_groups = []

        for group in groups:
            same_host = group["hostname"] == hostname

            within_window = (
                timestamp - group["last_seen"]
                <= time_window
            )

            shared_identity = (
                bool(addresses & group["ip_addresses"])
                or bool(usernames & group["usernames"])
            )

            if (
                same_host
                and within_window
                and shared_identity
            ):
                matching_groups.append(group)

        new_group = {
            "hostname": hostname,
            "first_seen": timestamp,
            "last_seen": timestamp,
            "ip_addresses": addresses,
            "usernames": usernames,
            "alerts": [alert]
        }

        for group in matching_groups:
            new_group["first_seen"] = min(
                new_group["first_seen"],
                group["first_seen"]
            )

            new_group["ip_addresses"].update(
                group["ip_addresses"]
            )

            new_group["usernames"].update(
                group["usernames"]
            )

            new_group["alerts"].extend(
                group["alerts"]
            )

            groups.remove(group)

        groups.append(new_group)

    incidents = []

    groups.sort(
        key=lambda group: group["first_seen"]
    )

    for index, group in enumerate(groups, start=1):
        member_alerts = sorted(
            group["alerts"],
            key=lambda alert: datetime.fromisoformat(
                alert["timestamp"]
            )
        )

        severity = max(
            (alert["severity"] for alert in member_alerts),
            key=lambda value: SEVERITY_LEVELS[value]
        )

        incident = {
            "incident_id": f"INC-{index:04d}",
            "severity": severity,
            "hostname": group["hostname"],
            "first_seen": group["first_seen"].isoformat(
                sep=" "
            ),
            "last_seen": group["last_seen"].isoformat(
                sep=" "
            ),
            "ip_addresses": sorted(group["ip_addresses"]),
            "usernames": sorted(group["usernames"]),
            "alert_count": len(member_alerts),
            "alert_types": sorted({
                alert["type"] for alert in member_alerts
            }),
            "alerts": member_alerts
        }

        incidents.append(incident)

    return incidents