
def analyze_logs(events):
    total = len(events)
    successful = 0
    failed = 0
    ip_stats = {}

    for event in events:
        ip = event["ip_address"]
        status = event["status"]

        if ip not in ip_stats:
            ip_stats[ip] = {
                "successful": 0,
                "failed": 0
            }

        if status == "Accepted":
            successful += 1
            ip_stats[ip]["successful"] += 1

        elif status == "Failed":
            failed += 1
            ip_stats[ip]["failed"] += 1

    if total > 0:
        failure_rate = (failed / total) * 100
    else:
        failure_rate = 0

    return {
        "total": total,
        "successful": successful,
        "failed": failed,
        "failure_rate": failure_rate,
        "ip_stats": ip_stats
    }