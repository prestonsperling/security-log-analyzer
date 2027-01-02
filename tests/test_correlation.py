import unittest

from correlation import (
    deduplicate_alerts,
    correlate_alerts
)

from detector import detect_suspicious_activity
from analyzer import analyze_logs
from reporter import generate_report


class TestCorrelation(unittest.TestCase):

    def make_alert(
        self,
        time="10:00:00",
        ip="192.0.2.10",
        hostname="server1",
        username=None,
        alert_type="Potential Brute-Force Attack",
        severity="HIGH"
    ):
        return {
            "type": alert_type,
            "severity": severity,
            "ip_address": ip,
            "hostname": hostname,
            "username": username,
            "timestamp": f"2026-12-16 {time}",
            "details": "Test alert"
        }

    def test_duplicate_alerts(self):
        alert = self.make_alert()

        duplicate = dict(
            reversed(list(alert.items()))
        )

        result = deduplicate_alerts([
            alert, duplicate
        ])

        self.assertEqual(len(result), 1)

    def test_distinct_alert_types(self):
        alerts = [
            self.make_alert(),
            self.make_alert(
                alert_type="Possible Password Spraying"
            )
        ]

        self.assertEqual(
            len(deduplicate_alerts(alerts)), 2
        )

    def test_shared_ip_correlation(self):
        alerts = [
            self.make_alert(
                "10:01:00",
                alert_type="Successful Login After Failures",
                severity="MEDIUM"
            ),
            self.make_alert("10:00:00")
        ]

        incidents = correlate_alerts(alerts)

        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["alert_count"], 2)
        self.assertEqual(incidents[0]["severity"], "HIGH")

        self.assertEqual(
            incidents[0]["first_seen"],
            "2026-12-16 10:00:00"
        )

    def test_shared_username_correlation(self):
        alerts = [
            self.make_alert(
                ip="192.0.2.10",
                username="admin"
            ),
            self.make_alert(
                ip="192.0.2.20",
                username="admin"
            )
        ]

        incidents = correlate_alerts(alerts)

        self.assertEqual(len(incidents), 1)

        self.assertEqual(
            len(incidents[0]["ip_addresses"]), 2
        )

    def test_hostname_isolation(self):
        alerts = [
            self.make_alert(hostname="server1"),
            self.make_alert(hostname="server2")
        ]

        self.assertEqual(
            len(correlate_alerts(alerts)), 2
        )

    def test_unrelated_alerts(self):
        alerts = [
            self.make_alert(ip="192.0.2.10"),
            self.make_alert(ip="192.0.2.20")
        ]

        self.assertEqual(
            len(correlate_alerts(alerts)), 2
        )

    def test_exact_window_boundary(self):
        alerts = [
            self.make_alert("10:00:00"),
            self.make_alert("10:05:00")
        ]

        self.assertEqual(
            len(correlate_alerts(alerts, window=5)),
            1
        )

    def test_outside_window(self):
        alerts = [
            self.make_alert("10:00:00"),
            self.make_alert("10:05:01")
        ]

        self.assertEqual(
            len(correlate_alerts(alerts, window=5)),
            2
        )

    def test_merge_incident_groups(self):
        alerts = [
            self.make_alert(
                "10:00:00",
                ip="192.0.2.10"
            ),
            self.make_alert(
                "10:00:10",
                ip="192.0.2.20"
            )
        ]

        bridge = self.make_alert(
            "10:00:20",
            alert_type="Multiple IPs Targeting Account"
        )

        bridge["source_ips"] = [
            "192.0.2.10",
            "192.0.2.20"
        ]

        alerts.append(bridge)

        incidents = correlate_alerts(alerts)

        self.assertEqual(len(incidents), 1)

        self.assertEqual(
            incidents[0]["alert_count"], 3
        )

    def test_multiple_source_ips(self):
        alert = self.make_alert()

        alert["source_ips"] = [
            "192.0.2.10",
            "192.0.2.20",
            "192.0.2.30"
        ]

        incidents = correlate_alerts([alert])

        self.assertEqual(
            len(incidents[0]["ip_addresses"]),
            3
        )

    def test_detector_preserves_source_ips(self):
        addresses = [
            "192.0.2.10",
            "192.0.2.10",
            "192.0.2.20",
            "192.0.2.20",
            "192.0.2.30"
        ]

        events = [
            {
                "timestamp":
                    f"2026-12-16 10:00:{i:02d}",
                "status": "Failed",
                "username": "admin",
                "hostname": "server1",
                "ip_address": ip
            }
            for i, ip in enumerate(addresses)
        ]

        alerts = detect_suspicious_activity(events)

        account_alerts = [
            alert for alert in alerts
            if alert["type"] ==
                "Multiple IPs Targeting Account"
        ]

        self.assertEqual(len(account_alerts), 1)

        self.assertEqual(
            account_alerts[0]["source_ips"],
            sorted(set(addresses))
        )

    def test_empty_alerts(self):
        self.assertEqual(deduplicate_alerts([]), [])
        self.assertEqual(correlate_alerts([]), [])

    def test_report_incident_summary(self):
        alert = self.make_alert()

        alerts = [
            alert,
            alert.copy()
        ]

        results = analyze_logs([])

        report = generate_report(
            results, alerts
        )

        self.assertEqual(report["total_alerts"], 2)
        self.assertEqual(report["total_unique_alerts"], 1)

        self.assertEqual(
            report["duplicate_alert_count"], 1
        )

        self.assertEqual(report["total_incidents"], 1)

        self.assertEqual(len(report["alerts"]), 2)

    def test_invalid_correlation_window(self):
        with self.assertRaises(ValueError):
            correlate_alerts(
                [self.make_alert()],
                window=0
            )


if __name__ == "__main__":
    unittest.main()