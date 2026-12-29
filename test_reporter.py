
import json
from reporter import generate_report


# Sample analysis results
results = {
    "total": 10,
    "successful": 3,
    "failed": 7,
    "failure_rate": 70.0,
    "ip_stats": {
        "192.0.2.10": {
            "successful": 1,
            "failed": 5
        }
    }
}

# Sample security alert
alerts = [
    {
        "severity": "HIGH",
        "type": "Possible Brute-Force Attack",
        "ip_address": "192.0.2.10",
        "timestamp": "2026-12-16 10:30:20",
        "details": "5 failed logins within 5 minutes"
    }
]

report = generate_report(results, alerts)

# Test the report contents
assert report["total_login_attempts"] == 10
assert report["successful_logins"] == 3
assert report["failed_logins"] == 7
assert report["failure_rate"] == 70.0
assert report["total_alerts"] == 1
assert report["alerts"][0]["severity"] == "HIGH"
assert "generated_at" in report

# Make sure report can be converted to JSON
json.dumps(report)

print("Test 1 passed: Login statistics")
print("Test 2 passed: Security alerts")
print("Test 3 passed: JSON format")
print("\nAll reporter tests passed!")


# Test a report with no security alerts
empty_results = {
    "total": 0,
    "successful": 0,
    "failed": 0,
    "failure_rate": 0,
    "ip_stats": {}
}

empty_report = generate_report(empty_results, [])

assert empty_report["total_alerts"] == 0
assert empty_report["alerts"] == []

print("Test 4 passed: No suspicious activity")
