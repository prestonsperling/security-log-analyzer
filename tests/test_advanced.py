import unittest 
import json

from log_parser import parse_log
from detector import detect_suspicious_activity
from analyzer import analyze_logs
from reporter import generate_report


class TestAdvancedDetection(unittest.TestCase):

    def make_event(
            self, time, status,
            ip="192.0.2.10", username="admin"
    ):
        return {
            "timestamp": f"2026-12-16 {time}",
            "status": status,
            "ip_address": ip,
            "username": username
        }
    

    def test_mixed_ip_versions(self):
        events = [
            self.make_event(
                "10:00:00", "Failed", "192.0.2.10"
            ),
            self.make_event(
                "10:00:10", "Failed", "2001:db8::1"
            ),
            self.make_event(
                "10:00:20", "Accepted", "2001:db8::2"
            )
        ]

        results = analyze_logs(events)

        self.assertEqual(results["total"], 3)
        self.assertEqual(results["failed"], 2)
        self.assertEqual(results["successful"], 1)

        self.assertIn("192.0.2.10", results["ip_stats"])
        self.assertIn("2001:db8::1", results["ip_stats"])
        self.assertIn("2001:db8::2", results["ip_stats"])


    def test_out_of_order_events(self):
        events = [
            self.make_event("10:00:40", "Failed"),
            self.make_event("10:00:00", "Failed"),
            self.make_event("10:00:30", "Failed"),
            self.make_event("10:00:10", "Failed"),
            self.make_event("10:00:20", "Failed")
        ]

        alerts = detect_suspicious_activity(events)

        brute_force = [
            alert for alert in alerts
            if alert["type"] == "Potential Brute-Force Attack"
        ]

        self.assertEqual(len(brute_force), 1)
        self.assertEqual(
            brute_force[0]["timestamp"],
            "2026-12-16 10:00:40"
        )


    def test_exact_time_window_boundary(self):
        events = [
            self.make_event("10:00:00", "Failed"),
            self.make_event("10:01:00", "Failed"),
            self.make_event("10:02:00", "Failed"),
            self.make_event("10:03:00", "Failed"),
            self.make_event("10:05:00", "Failed")
        ]

        alerts = detect_suspicious_activity(
            events, threshold=5, window=5
        )

        brute_force = [
            a for a in alerts
            if a["type"] == "Potential Brute-Force Attack"
        ]

        self.assertEqual(len(brute_force), 1)

    
    def test_outside_time_window(self):
        events = [
            self.make_event("10:00:00", "Failed"),
            self.make_event("10:01:00", "Failed"),
            self.make_event("10:02:00", "Failed"),
            self.make_event("10:03:00", "Failed"),
            self.make_event("10:05:01", "Failed")
        ]

        alerts = detect_suspicious_activity(
            events, threshold=5, window=5
        )

        brute_force = [
            a for a in alerts
            if a["type"] == "Potential Brute-Force Attack"
        ]

        self.assertEqual(len(brute_force), 0)


    def test_overlapping_attack_detection(self):
        usernames = [
            "admin", "root", "guest",
            "backup", "service"
        ]

        events = []

        for i, username in enumerate(usernames):
            events.append(
                self.make_event(
                    f"10:00:{i * 10:02d}",
                    "Failed",
                    "192.0.2.50",
                    username
                )
            )

        alerts = detect_suspicious_activity(events)

        types = [alert["type"] for alert in alerts]

        self.assertIn(
            "Potential Brute-Force Attack", types
        )

        self.assertIn(
            "Possible Password Spraying", types
        )


    def test_username_correlation(self):
        events = [
            self.make_event(
                "10:00:00", "Failed",
                "192.0.2.10", "admin"
            ),
            self.make_event(
                "10:00:10", "Failed",
                "192.0.2.10", "admin"
            ),
            self.make_event(
                "10:00:20", "Failed",
                "192.0.2.10", "admin"
            ),
            self.make_event(
                "10:00:30", "Accepted",
                "192.0.2.10", "guest"
            )
        ]

        alerts = detect_suspicious_activity(events)

        success_alerts = [
            a for a in alerts
            if a["type"] == "Successful Login After Failures"
        ]

        self.assertEqual(len(success_alerts), 0)


    def test_third_ip_after_five_failures(self):
        ips = [
            "192.0.2.10",
            "192.0.2.10",
            "192.0.2.10",
            "192.0.2.20",
            "192.0.2.20",
            "192.0.2.30"
        ]

        events = []

        for i, ip in enumerate(ips):
            events.append(
                self.make_event(
                    f"11:00:{i * 10:02d}",
                    "Failed",
                    ip,
                    "admin"
                )
            )

        alerts = detect_suspicious_activity(events)

        account_alerts = [
            a for a in alerts
            if a["type"] == "Multiple IPs Targeting Account"
        ]

        self.assertEqual(len(account_alerts), 1)
        self.assertEqual(
            account_alerts[0]["username"], "admin"
        )


    def test_report_integrity(self):
        events = [
            self.make_event("10:00:00", "Failed"),
            self.make_event("10:00:10", "Failed"),
            self.make_event("10:00:20", "Accepted")
        ]

        results = analyze_logs(events)
        alerts = detect_suspicious_activity(events)

        report = generate_report(
            results,
            alerts,
            threshold=5,
            window=5,
            source_file="sample_logs/test.log"
        )

        self.assertEqual(report["total_login_attempts"], 3)
        self.assertEqual(report["failed_logins"], 2)
        self.assertEqual(report["successful_logins"], 1)
        self.assertEqual(report["total_alerts"], len(alerts))

        self.assertEqual(
            report["source_file"],
            "sample_logs/test.log"
        )

        self.assertEqual(
            report["detection_settings"]["threshold"], 5
        )

        self.assertEqual(
            report["detection_settings"]["window_minutes"], 5
        )

        json.dumps(report)


if __name__ == "__main__":
    unittest.main()

