
import unittest

from log_parser import parse_log
from analyzer import analyze_logs
from detector import detect_suspicious_activity
from reporter import generate_report


class TestSecurityLogAnalyzer(unittest.TestCase):

    def make_event(self, time, status, ip="192.0.2.10", username="admin"
    ):
        return {
            "timestamp": f"2026-12-16 {time}",
            "status": status,
            "ip_address": ip,
            "username": username
        }

    def test_valid_log(self):
        line = (
            "2026-12-16 10:30:01 Failed password "
            "for admin from 192.0.2.10"
        )

        result = parse_log(line)

        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["status"], "Failed")

    def test_invalid_date(self):
        line = (
            "2026-99-99 10:30:01 Failed password "
            "for admin from 192.0.2.10"
        )

        self.assertIsNone(parse_log(line))

    def test_invalid_ip(self):
        line = (
            "2026-12-16 10:30:01 Failed password "
            "for admin from 999.999.999.999"
        )

        self.assertIsNone(parse_log(line))

    def test_login_statistics(self):
        events = [
            self.make_event("10:00:00", "Failed"),
            self.make_event("10:01:00", "Failed"),
            self.make_event("10:02:00", "Accepted")
        ]

        result = analyze_logs(events)

        self.assertEqual(result["total"], 3)
        self.assertEqual(result["failed"], 2)
        self.assertEqual(result["successful"], 1)

    def test_brute_force_detection(self):
        events = [
            self.make_event(f"10:00:{i:02d}", "Failed")
            for i in range(5)
        ]

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_success_after_failures(self):
        events = [
            self.make_event("10:00:00", "Failed"),
            self.make_event("10:00:10", "Failed"),
            self.make_event("10:00:20", "Failed"),
            self.make_event("10:00:30", "Accepted")
        ]

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_empty_events(self):
        result = analyze_logs([])

        self.assertEqual(result["total"], 0)
        self.assertEqual(result["failure_rate"], 0)

        alerts = detect_suspicious_activity([])
        self.assertEqual(alerts, [])

    def test_json_report(self):
        results = analyze_logs([])
        report = generate_report(results, [])

        self.assertEqual(report["total_alerts"], 0)
        self.assertEqual(report["alerts"], [])
        self.assertIn("generated_at", report)


    def test_custom_threshold(self):
        events = [
            self.make_event(f"10:00:{i:02d}", "Failed")
            for i in range(5)
        ]

        alerts = detect_suspicious_activity(
            events, threshold=8
        )

        self.assertEqual(len(alerts), 0)

    def test_custom_window(self):
        events = [
            self.make_event("10:00:00", "Failed"),
            self.make_event("10:02:00", "Failed"),
            self.make_event("10:04:00", "Failed"),
            self.make_event("10:06:00", "Failed"),
            self.make_event("10:08:00", "Failed")
        ]

        alerts = detect_suspicious_activity(
            events, threshold=5, window=5
        )

        self.assertEqual(len(alerts), 0)

        alerts = detect_suspicious_activity(
            events, threshold=5, window=10
        )

        self.assertEqual(len(alerts), 1)

    def test_real_ssh_failed_login(self):
        line = (
            "Dec 16 10:30:01 server sshd[1234]: "
            "Failed password for admin from "
            "192.0.2.10 port 54321 ssh2"
        )

        result = parse_log(line, year=2026)

        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["status"], "Failed")
        self.assertEqual(result["port"], 54321)

    def test_real_ssh_ipv6(self):
        line = (
            "Dec 16 11:05:00 server sshd[1260]: "
            "Failed password for invalid user guest "
            "from 2001:db8::1 port 50002 ssh2"
        )

        result = parse_log(line, year=2026)

        self.assertIsNotNone(result)
        self.assertEqual(result["ip_address"], "2001:db8::1")
        self.assertEqual(result["username"], "guest")

    def test_real_ssh_publickey(self):
        line = (
            "Dec 16 11:00:00 server sshd[1250]: "
            "Accepted publickey for preston from "
            "198.51.100.5 port 50001 ssh2"
        )

        result = parse_log(line, year=2026)

        self.assertIsNotNone(result)
        self.assertEqual(result["method"], "publickey")
        self.assertEqual(result["status"], "Accepted")

    def test_invalid_ssh_port(self):
        line = (
            "Dec 16 11:00:00 server sshd[1250]: "
            "Accepted password for admin from "
            "192.0.2.10 port 99999 ssh2"
        )

        self.assertIsNone(parse_log(line, year=2026))

    def test_password_spraying(self):
        usernames = [
            "admin", "guest", "root", "backup", "service"
        ]

        events = []

        for i, username in enumerate(usernames):
            event = self.make_event(
                f"10:00:{i * 10:02d}", "Failed"
            )
            event["username"] = username
            events.append(event)

        alerts = detect_suspicious_activity(events)

        spraying = [
            a for a in alerts
            if a["type"] == "Possible Password Spraying"
        ]

        self.assertEqual(len(spraying), 1)
        self.assertEqual(spraying[0]["severity"], "HIGH")

    def test_multiple_ips_one_account(self):
        ips = [
            "192.0.2.10",
            "192.0.2.10",
            "192.0.2.20",
            "192.0.2.20",
            "192.0.2.30"
        ]

        events = []

        for i, ip in enumerate(ips):
            event = self.make_event(
                f"11:00:{i * 10:02d}", "Failed", ip
            )
            event["username"] = "admin"
            events.append(event)

        alerts = detect_suspicious_activity(events)

        account_alerts = [
            a for a in alerts
            if a["type"] == "Multiple IPs Targeting Account"
        ]

        self.assertEqual(len(account_alerts), 1)
        self.assertEqual(
            account_alerts[0]["username"], "admin"
        )

    def test_no_spraying_same_username(self):
        events = []

        for i in range(5):
            event = self.make_event(
                f"12:00:{i * 10:02d}", "Failed"
            )
            event["username"] = "admin"
            events.append(event)

        alerts = detect_suspicious_activity(events)

        spraying = [
            a for a in alerts
            if a["type"] == "Possible Password Spraying"
        ]

        self.assertEqual(len(spraying), 0)

    def test_account_attack_outside_window(self):
        events = []

        for i in range(5):
            event = self.make_event(
                f"13:{i * 10:02d}:00",
                "Failed",
                f"192.0.2.{i + 10}"
            )
            event["username"] = "admin"
            events.append(event)

        alerts = detect_suspicious_activity(events)

        account_alerts = [
            a for a in alerts
            if a["type"] == "Multiple IPs Targeting Account"
        ]

        self.assertEqual(len(account_alerts), 0)



if __name__ == "__main__":
    unittest.main()
