import unittest
import io
import json
import tempfile

from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch
from pathlib import Path

from main import main


class TestMain(unittest.TestCase):

    def setUp(self):
        self.log = [
            "2026-12-16 10:00:00 Accepted password "
            "for admin from 192.0.2.10"
        ]

        read_patcher = patch(
            "main.read_log",
            return_value=self.log
        )

        report_patcher = patch("main.save_report")

        self.mock_read = read_patcher.start()
        self.mock_report = report_patcher.start()

        self.addCleanup(read_patcher.stop)
        self.addCleanup(report_patcher.stop)

    def run_main(self, *args):
        with redirect_stdout(io.StringIO()):
            with redirect_stderr(io.StringIO()):
                return main(list(args))

    def test_no_alerts(self):
        self.assertEqual(self.run_main(), 0)
        self.mock_report.assert_called_once()

    def test_alerts_detected(self):
        self.mock_read.return_value = [
            f"2026-12-16 10:00:{i:02d} Failed password "
            "for admin from 192.0.2.10"
            for i in range(5)
        ]

        self.assertEqual(self.run_main(), 1)
        self.mock_report.assert_called_once()

    def test_invalid_threshold(self):
        self.assertEqual(
            self.run_main("--threshold", "0"), 2
        )
        self.mock_read.assert_not_called()

    def test_invalid_window(self):
        self.assertEqual(
            self.run_main("--window", "0"), 2
        )
        self.mock_read.assert_not_called()

    def test_invalid_year(self):
        self.assertEqual(
            self.run_main("--year", "10000"), 2
        )
        self.mock_read.assert_not_called()

    def test_unknown_argument(self):
        self.assertEqual(
            self.run_main("--unknown"), 2
        )

    def test_help_argument(self):
        self.assertEqual(
            self.run_main("--help"), 0
        )
        self.mock_read.assert_not_called()

    def test_missing_file(self):
        self.mock_read.side_effect = FileNotFoundError(
            "Log file not found"
        )

        self.assertEqual(self.run_main(), 2)
        self.mock_report.assert_not_called()

    def test_invalid_encoding(self):
        self.mock_read.side_effect = UnicodeDecodeError(
            "utf-8", b"\xff", 0, 1, "Invalid encoding"
        )

        self.assertEqual(self.run_main(), 2)
        self.mock_report.assert_not_called()

    def test_no_valid_entries(self):
        self.mock_read.return_value = [
            "Invalid log entry"
        ]

        self.assertEqual(self.run_main(), 2)
        self.mock_report.assert_not_called()

    def test_report_save_failure(self):
        self.mock_report.side_effect = OSError(
            "Unable to save report"
        )

        self.assertEqual(self.run_main(), 2)

    def test_oversized_window(self):
        self.assertEqual(
            self.run_main(
                "--window", "999999999999999999"
            ),
            2
        )
        self.mock_report.assert_not_called()

    def test_partially_invalid_log(self):
        self.mock_read.return_value = self.log + [
            "Invalid log entry"
        ]

        self.assertEqual(self.run_main(), 0)
        self.mock_report.assert_called_once()

    def test_invalid_utc_offset(self):
        self.assertEqual(
            self.run_main("--utc-offset", "+25:00"),
            2
        )

        self.mock_read.assert_not_called()

    def test_custom_utc_offset(self):
        self.mock_read.return_value = [
            f"2026-12-16 10:00:{i:02d} Failed password "
            "for admin from 192.0.2.10"
            for i in range(5)
        ]

        self.assertEqual(
            self.run_main("--utc-offset=-08:00"),
            1
        )

        report = self.mock_report.call_args.args[0]

        self.assertEqual(
            report["alerts"][0]["timestamp"],
            "2026-12-16 18:00:04"
        )

    def test_report_serialization_failure(self):
        self.mock_report.side_effect = TypeError(
            "Report is not JSON serializable"
        )

        self.assertEqual(self.run_main(), 2)

    def test_custom_config_file(self):
        self.mock_read.return_value = [
            "2026-12-16 10:00:00 Failed password "
            "for admin from 192.0.2.10"
        ]

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"

            path.write_text(
                json.dumps({"threshold": 1}),
                encoding="utf-8"
            )

            self.assertEqual(
                self.run_main("--config", str(path)),
                1
            )

        report = self.mock_report.call_args.args[0]

        self.assertEqual(
            report["detection_settings"]["threshold"],
            1
        )


    def test_cli_overrides_config(self):
        self.mock_read.return_value = [
            "2026-12-16 10:00:00 Failed password "
            "for admin from 192.0.2.10"
        ]

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"

            path.write_text(
                json.dumps({"threshold": 1}),
                encoding="utf-8"
            )

            self.assertEqual(
                self.run_main(
                    "--config", str(path),
                    "--threshold", "2",
                    "--window", "10"
                ),
                0
            )

        report = self.mock_report.call_args.args[0]

        self.assertEqual(
            report["detection_settings"]["threshold"],
            2
        )

        self.assertEqual(
            report["detection_settings"]["window_minutes"],
            10
        )


    def test_invalid_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"

            path.write_text(
                json.dumps({"threshold": -5}),
                encoding="utf-8"
            )

            self.assertEqual(
                self.run_main("--config", str(path)),
                2
            )

        self.mock_read.assert_not_called()
        self.mock_report.assert_not_called()

    def test_multiple_files(self):
        self.mock_read.side_effect = [
            [
                f"Dec 16 10:00:{i:02d} server1 "
                "sshd[1234]: Failed password for admin "
                "from 192.0.2.10 port 54321 ssh2"
                for i in range(3)
            ],
            [
                f"Dec 16 10:00:{i:02d} server1 "
                "sshd[1234]: Failed password for admin "
                "from 192.0.2.10 port 54321 ssh2"
                for i in range(3, 5)
            ]
        ]

        self.assertEqual(
            self.run_main(
                "--file", "first.log",
                "--file", "second.log"
            ),
            1
        )

        report = self.mock_report.call_args.args[0]

        self.assertEqual(
            report["source_files"],
            ["first.log", "second.log"]
        )

        self.assertEqual(
            report["total_login_attempts"], 5
        )


    def test_missing_second_file(self):
        self.mock_read.side_effect = [
            self.log,
            FileNotFoundError("Second file not found")
        ]

        self.assertEqual(
            self.run_main(
                "--file", "first.log",
                "--file", "missing.log"
            ),
            2
        )

        self.mock_report.assert_not_called()


    def test_duplicate_log_argument(self):
        self.assertEqual(
            self.run_main(
                "--file", "first.log",
                "--file", "first.log"
            ),
            2
        )

        self.mock_report.assert_not_called()

if __name__ == "__main__":
    unittest.main()