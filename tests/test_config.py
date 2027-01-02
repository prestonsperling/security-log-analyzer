import unittest
import tempfile
import json

from pathlib import Path

from config import load_config, resolve_settings
from detector import detect_suspicious_activity


class TestConfig(unittest.TestCase):

    def make_event(
        self, second, username="admin",
        ip="192.0.2.10", status="Failed"
    ):
        return {
            "timestamp": f"2026-12-16 10:00:{second:02d}",
            "username": username,
            "ip_address": ip,
            "status": status,
            "hostname": "server"
        }

    def test_default_settings(self):
        settings = load_config()

        self.assertEqual(settings["threshold"], 5)
        self.assertEqual(settings["window"], 5)

        settings["threshold"] = 99

        self.assertEqual(
            load_config()["threshold"], 5
        )

    def test_partial_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"

            path.write_text(
                json.dumps({"threshold": 8}),
                encoding="utf-8"
            )

            settings = load_config(path)

            self.assertEqual(settings["threshold"], 8)
            self.assertEqual(settings["window"], 5)

    def test_invalid_values(self):
        invalid_settings = [
            {"threshold": 0},
            {"window": -1},
            {"threshold": True},
            {"spray_user_threshold": "5"},
            {"brute_force_enabled": 1},
            []
        ]

        for settings in invalid_settings:
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError):
                    resolve_settings(settings)

    def test_unknown_setting(self):
        with self.assertRaises(ValueError):
            resolve_settings({
                "invalid_setting": 5
            })

    def test_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"

            path.write_text(
                '{"threshold": 5, "threshold": 10}',
                encoding="utf-8"
            )

            with self.assertRaises(ValueError):
                load_config(path)

    def test_malformed_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"

            path.write_text(
                '{"threshold":',
                encoding="utf-8"
            )

            with self.assertRaises(ValueError):
                load_config(path)

    def test_custom_spraying_threshold(self):
        events = [
            self.make_event(
                i, username=f"user{i}"
            )
            for i in range(3)
        ]

        alerts = detect_suspicious_activity(
            events,
            settings={
                "spray_user_threshold": 3
            }
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["type"],
            "Possible Password Spraying"
        )

    def test_custom_account_threshold(self):
        events = [
            self.make_event(0, ip="192.0.2.10"),
            self.make_event(1, ip="192.0.2.20"),
            self.make_event(2, ip="192.0.2.10")
        ]

        alerts = detect_suspicious_activity(
            events,
            settings={
                "account_failure_threshold": 3,
                "account_ip_threshold": 2
            }
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["type"],
            "Multiple IPs Targeting Account"
        )

    def test_custom_success_threshold(self):
        events = [
            self.make_event(0),
            self.make_event(1),
            self.make_event(2, status="Accepted")
        ]

        alerts = detect_suspicious_activity(
            events,
            settings={
                "success_failure_threshold": 2
            }
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["type"],
            "Successful Login After Failures"
        )

    def test_disabled_rules(self):
        events = [
            self.make_event(i)
            for i in range(5)
        ]

        events.append(
            self.make_event(5, status="Accepted")
        )

        events.extend(
            self.make_event(
                10 + i,
                username=f"user{i}",
                ip="192.0.2.20"
            )
            for i in range(5)
        )

        events.extend(
            self.make_event(
                20 + i,
                username="target",
                ip=f"192.0.2.{30 + i % 3}"
            )
            for i in range(5)
        )

        default_alerts = detect_suspicious_activity(
            events
        )

        types = {
            alert["type"]
            for alert in default_alerts
        }

        self.assertEqual(len(types), 4)

        alerts = detect_suspicious_activity(
            events,
            settings={
                "brute_force_enabled": False,
                "password_spraying_enabled": False,
                "account_attack_enabled": False,
                "success_after_failures_enabled": False
            }
        )

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()