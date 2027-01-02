import unittest
import tempfile

from pathlib import Path
from datetime import timezone

from ingestion import collect_events
from main import read_log
from detector import detect_suspicious_activity
from correlation import correlate_alerts
from analyzer import analyze_logs
from reporter import generate_report


class TestIngestion(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.directory = Path(self.temp_dir.name)

    def write_log(self, filename, lines):
        path = self.directory / filename

        path.write_text(
            "\n".join(lines) + "\n",
            encoding="utf-8"
        )

        return str(path)

    def make_ssh(self, second, status="Failed"):
        return (
            f"Dec 16 10:00:{second:02d} server1 "
            f"sshd[1234]: {status} password for admin "
            "from 192.0.2.10 port 54321 ssh2"
        )

    def make_simple(self, second):
        return (
            f"2026-12-16 10:00:{second:02d} "
            "Failed password for admin from 192.0.2.10"
        )

    def collect(self, *paths):
        return collect_events(
            paths,
            year=2026,
            source_timezone=timezone.utc,
            reader=read_log
        )

    def test_multiple_log_files(self):
        first = self.write_log(
            "first.log",
            [self.make_ssh(0), "Invalid entry"]
        )

        second = self.write_log(
            "second.log",
            [self.make_ssh(10)]
        )

        events, stats = self.collect(first, second)

        self.assertEqual(len(events), 2)
        self.assertEqual(len(stats), 2)

        self.assertEqual(
            events[0]["source_file"], first
        )

        self.assertEqual(
            events[0]["source_line"], 1
        )

        self.assertEqual(
            stats[first]["skipped_entries"], 1
        )

    def test_duplicate_input(self):
        first = self.write_log(
            "first.log", [self.make_ssh(0)]
        )

        alias = self.directory / "alias.log"
        alias.symlink_to(first)

        with self.assertRaises(ValueError):
            self.collect(first, str(alias))

    def test_missing_file(self):
        path = str(self.directory / "missing.log")

        with self.assertRaises(ValueError):
            self.collect(path)

    def test_cross_file_detection(self):
        first = self.write_log(
            "first.log",
            [self.make_ssh(i) for i in range(3)]
        )

        second = self.write_log(
            "second.log",
            [self.make_ssh(i) for i in range(3, 5)]
        )

        events, _ = self.collect(second, first)

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["source_files"],
            sorted([first, second])
        )

        self.assertEqual(
            alerts[0]["source_file"], second
        )

        self.assertEqual(
            alerts[0]["source_line"], 2
        )

    def test_unknown_host_isolation(self):
        first = self.write_log(
            "first.log",
            [self.make_simple(i) for i in range(3)]
        )

        second = self.write_log(
            "second.log",
            [self.make_simple(i) for i in range(3, 5)]
        )

        events, _ = self.collect(first, second)

        alerts = detect_suspicious_activity(events)

        self.assertEqual(alerts, [])

    def test_unknown_host_single_file(self):
        path = self.write_log(
            "first.log",
            [self.make_simple(i) for i in range(5)]
        )

        events, _ = self.collect(path)

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 1)

    def test_success_across_files(self):
        first = self.write_log(
            "first.log",
            [self.make_ssh(i) for i in range(3)]
        )

        second = self.write_log(
            "second.log",
            [self.make_ssh(10, status="Accepted")]
        )

        events, _ = self.collect(first, second)

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["type"],
            "Successful Login After Failures"
        )

        self.assertEqual(
            alerts[0]["source_files"],
            sorted([first, second])
        )

    def test_unknown_host_incident_isolation(self):
        alerts = [
            {
                "severity": "HIGH",
                "type": "Potential Brute-Force Attack",
                "hostname": None,
                "ip_address": "192.0.2.10",
                "timestamp": "2026-12-16 10:00:00",
                "source_file": filename
            }
            for filename in ["first.log", "second.log"]
        ]

        incidents = correlate_alerts(alerts)

        self.assertEqual(len(incidents), 2)

    def test_known_host_incident_correlation(self):
        alerts = [
            {
                "severity": "HIGH",
                "type": "Potential Brute-Force Attack",
                "hostname": "server1",
                "ip_address": "192.0.2.10",
                "timestamp": "2026-12-16 10:00:00",
                "source_file": filename
            }
            for filename in ["first.log", "second.log"]
        ]

        incidents = correlate_alerts(alerts)

        self.assertEqual(len(incidents), 1)

        self.assertEqual(
            incidents[0]["source_files"],
            ["first.log", "second.log"]
        )

    def test_multi_source_report(self):
        first = self.write_log(
            "first.log", [self.make_ssh(0)]
        )

        second = self.write_log(
            "second.log", [self.make_ssh(10)]
        )

        events, stats = self.collect(first, second)

        report = generate_report(
            analyze_logs(events),
            detect_suspicious_activity(events),
            source_files=[first, second],
            source_statistics=stats
        )

        self.assertEqual(
            report["source_files"],
            [first, second]
        )

        self.assertIsNone(report["source_file"])

        self.assertEqual(
            report["total_login_attempts"], 2
        )

        self.assertEqual(
            len(report["source_statistics"]), 2
        )


if __name__ == "__main__":
    unittest.main()