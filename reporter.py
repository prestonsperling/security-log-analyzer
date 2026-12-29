import json
import os
from datetime import datetime


def generate_report(results, alerts, threshold=5, window=5, source_file=None):
    report = {
        "generated_at": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "source_file": source_file,
        "total_login_attempts": results["total"],
        "successful_logins": results["successful"],
        "failed_logins": results["failed"],
        "failure_rate": round(results["failure_rate"], 2),
        "ip_statistics": results["ip_stats"],
        "total_alerts": len(alerts),
        "alerts": alerts,
        "detection_settings": {
            "threshold": threshold,
            "window_minutes": window,
        },
    }

    return report

def save_report(report):
    os.makedirs("reports", exist_ok=True)

    file_path = "reports/security_report.json"

    with open(file_path, "w") as file:
        json.dump(report, file, indent=4)

    print(f"\nReport saved to {file_path}")