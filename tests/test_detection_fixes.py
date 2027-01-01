import unittest
from detector import detect_suspicious_activity


class TestDetectionFixes(unittest.TestCase):

    def make_event(
        self,
        second,
        status,
        username="admin",
        ip="192.0.2.10",
        hostname="server1"
    ):
        return {
            "timestamp": f"2026-12-16 10:00:{second:02d}",
            "status": status,
            "username": username,
            "ip_address": ip,
            "hostname": hostname
        }

    def test_unrelated_login_preserves_failures(self):
        events = [
            self.make_event(0, "Failed"),
            self.make_event(10, "Failed"),
            self.make_event(20, "Failed"),
            self.make_event(30, "Accepted", username="guest"),
            self.make_event(40, "Accepted")
        ]

        alerts = detect_suspicious_activity(events)

        matches = [
            alert for alert in alerts
            if alert["type"] == "Successful Login After Failures"
        ]

        self.assertEqual(len(matches), 1)

    def test_accurate_failure_count(self):
        events = [
            self.make_event(0, "Failed"),
            self.make_event(10, "Failed"),
            self.make_event(20, "Failed"),
            self.make_event(30, "Failed", username="guest"),
            self.make_event(40, "Accepted")
        ]

        alerts = detect_suspicious_activity(events)

        matches = [
            alert for alert in alerts
            if alert["type"] == "Successful Login After Failures"
        ]

        self.assertEqual(len(matches), 1)

        self.assertEqual(
            matches[0]["details"],
            "Successful login after 3 failures"
        )

    def test_no_duplicate_spraying_alerts(self):
        usernames = [
            "admin", "root", "guest",
            "backup", "service", "service", "service"
        ]

        events = [
            self.make_event(
                i,
                "Failed",
                username=username
            )
            for i, username in enumerate(usernames)
        ]

        alerts = detect_suspicious_activity(events)

        matches = [
            alert for alert in alerts
            if alert["type"] == "Possible Password Spraying"
        ]

        self.assertEqual(len(matches), 1)

    def test_brute_force_host_isolation(self):
        events = [
            self.make_event(0, "Failed", hostname="server1"),
            self.make_event(10, "Failed", hostname="server1"),
            self.make_event(20, "Failed", hostname="server1"),
            self.make_event(30, "Failed", hostname="server2"),
            self.make_event(40, "Failed", hostname="server2")
        ]

        alerts = detect_suspicious_activity(events)

        matches = [
            alert for alert in alerts
            if alert["type"] == "Potential Brute-Force Attack"
        ]

        self.assertEqual(len(matches), 0)

    def test_account_attack_host_isolation(self):
        events = [
            self.make_event(0, "Failed", ip="192.0.2.10"),
            self.make_event(10, "Failed", ip="192.0.2.10"),
            self.make_event(20, "Failed", ip="192.0.2.20"),
            self.make_event(
                30,
                "Failed",
                ip="192.0.2.20",
                hostname="server2"
            ),
            self.make_event(
                40,
                "Failed",
                ip="192.0.2.30",
                hostname="server2"
            )
        ]

        alerts = detect_suspicious_activity(events)

        matches = [
            alert for alert in alerts
            if alert["type"] == "Multiple IPs Targeting Account"
        ]

        self.assertEqual(len(matches), 0)

    def test_success_after_failures_host_isolation(self):
        events = [
            self.make_event(0, "Failed", hostname="server1"),
            self.make_event(10, "Failed", hostname="server1"),
            self.make_event(20, "Failed", hostname="server1"),
            self.make_event(30, "Accepted", hostname="server2")
        ]

        alerts = detect_suspicious_activity(events)

        matches = [
            alert for alert in alerts
            if alert["type"] == "Successful Login After Failures"
        ]

        self.assertEqual(len(matches), 0)


if __name__ == "__main__":
    unittest.main()