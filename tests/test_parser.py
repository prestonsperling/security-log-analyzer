import unittest

from log_parser import parse_log, parse_utc_offset
from detector import detect_suspicious_activity


class TestParser(unittest.TestCase):

    def test_extended_username(self):
        event = parse_log(
            "2026-12-16 10:00:00 Failed password "
            "for john-doe.smith from 192.0.2.10"
        )

        self.assertEqual(
            event["username"], "john-doe.smith"
        )

    def test_iso_timestamp(self):
        event = parse_log(
            "2026-12-16T10:00:00-08:00 server "
            "sshd[1234]: Failed password for admin "
            "from 192.0.2.10 port 54321 ssh2"
        )

        self.assertEqual(
            event["timestamp"],
            "2026-12-16 18:00:00"
        )

    def test_fractional_seconds(self):
        event = parse_log(
            "2026-12-16T10:00:00.123456Z "
            "Failed password for admin from 192.0.2.10"
        )

        self.assertEqual(
            event["timestamp"],
            "2026-12-16 10:00:00.123456"
        )

    def test_traditional_log_timezone(self):
        event = parse_log(
            "Dec 16 10:00:00 server sshd[1234]: "
            "Failed password for admin from "
            "192.0.2.10 port 54321 ssh2",
            year=2026,
            source_timezone=parse_utc_offset("-08:00")
        )

        self.assertEqual(
            event["timestamp"],
            "2026-12-16 18:00:00"
        )

    def test_simple_log_timezone(self):
        event = parse_log(
            "2026-12-16 10:00:00 Accepted password "
            "for admin from 192.0.2.10",
            source_timezone=parse_utc_offset("+02:00")
        )

        self.assertEqual(
            event["timestamp"],
            "2026-12-16 08:00:00"
        )

    def test_sshd_session_publickey(self):
        event = parse_log(
            "2026-12-16T10:00:00Z server "
            "sshd-session[1234]: Accepted publickey "
            "for admin from 192.0.2.10 port 54321 "
            "ssh2: ED25519 SHA256:ExampleFingerprint"
        )

        self.assertIsNotNone(event)
        self.assertEqual(event["method"], "publickey")

    def test_preauth_suffix(self):
        event = parse_log(
            "Dec 16 10:00:00 server sshd[1234]: "
            "Failed password for invalid user admin "
            "from 192.0.2.10 port 54321 ssh2 [preauth]"
        )

        self.assertIsNotNone(event)
        self.assertEqual(event["username"], "admin")

    def test_invalid_timestamp(self):
        timestamps = [
            "2026-99-16T10:00:00Z",
            "2026-12-16T25:00:00Z",
            "2026-12-16T10:00:00+25:00"
        ]

        for timestamp in timestamps:
            with self.subTest(timestamp=timestamp):
                event = parse_log(
                    f"{timestamp} Failed password "
                    "for admin from 192.0.2.10"
                )

                self.assertIsNone(event)

    def test_invalid_numeric_fields(self):
        for pid, port in [
            ("0", "54321"),
            ("1234", "99999"),
            ("1234", "9" * 5000)
        ]:
            with self.subTest(pid=pid, port=port[:10]):
                event = parse_log(
                    f"Dec 16 10:00:00 server sshd[{pid}]: "
                    "Failed password for admin from "
                    f"192.0.2.10 port {port} ssh2"
                )

                self.assertIsNone(event)

    def test_cross_timezone_detection(self):
        timestamps = [
            "2026-12-16T18:01:00Z",
            "2026-12-16T10:00:00-08:00"
        ]

        events = [
            parse_log(
                f"{timestamp} Failed password "
                "for admin from 192.0.2.10"
            )
            for timestamp in timestamps
        ]

        alerts = detect_suspicious_activity(
            events, threshold=2, window=5
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["timestamp"],
            "2026-12-16 18:01:00"
        )

    def test_fractional_window_boundary(self):
        timestamps = [
            "2026-12-16T10:00:00.100000Z",
            "2026-12-16T10:01:00.100001Z"
        ]

        events = [
            parse_log(
                f"{timestamp} Failed password "
                "for admin from 192.0.2.10"
            )
            for timestamp in timestamps
        ]

        alerts = detect_suspicious_activity(
            events, threshold=2, window=1
        )

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()