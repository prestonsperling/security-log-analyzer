import unittest
import tempfile
import json
import stat

from pathlib import Path
from datetime import datetime, timezone
from uuid import UUID
from unittest.mock import patch

from reporter import generate_report, save_report


class TestReporter(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.directory = (
            Path(self.temp_dir.name) / "reports"
        )

        self.report = {
            "total_alerts": 1,
            "alerts": [
                {
                    "severity": "HIGH",
                    "type": "Potential Brute-Force Attack"
                }
            ]
        }

    def test_report_saved(self):
        path = save_report(
            self.report, self.directory
        )

        self.assertTrue(path.exists())

        with open(path, encoding="utf-8") as file:
            self.assertEqual(
                json.load(file), self.report
            )

    def test_unique_report_filenames(self):
        first = save_report(
            self.report, self.directory
        )

        second = save_report(
            self.report, self.directory
        )

        self.assertNotEqual(first, second)
        self.assertTrue(first.exists())
        self.assertTrue(second.exists())

    def test_restrictive_permissions(self):
        path = save_report(
            self.report, self.directory
        )

        file_permissions = stat.S_IMODE(
            path.stat().st_mode
        )

        directory_permissions = stat.S_IMODE(
            self.directory.stat().st_mode
        )

        self.assertEqual(file_permissions, 0o600)
        self.assertEqual(directory_permissions, 0o700)

    def test_insecure_directory(self):
        self.directory.mkdir()
        self.directory.chmod(0o755)

        with self.assertRaises(PermissionError):
            save_report(
                self.report, self.directory
            )

    def test_symbolic_link_directory(self):
        target = Path(self.temp_dir.name) / "target"
        target.mkdir(mode=0o700)

        self.directory.symlink_to(
            target,
            target_is_directory=True
        )

        with self.assertRaises(OSError):
            save_report(
                self.report, self.directory
            )

        self.assertEqual(list(target.iterdir()), [])

    def test_directory_is_regular_file(self):
        self.directory.write_text("Not a directory")

        with self.assertRaises(OSError):
            save_report(
                self.report, self.directory
            )

    def test_failed_write_cleanup(self):

        def failed_write(report, file, **kwargs):
            file.write('{"incomplete":')
            raise OSError("Simulated write failure")

        with patch(
            "reporter.json.dump",
            side_effect=failed_write
        ):
            with self.assertRaises(OSError):
                save_report(
                    self.report, self.directory
                )

        self.assertEqual(
            list(self.directory.iterdir()),
            []
        )

    def test_existing_report_not_overwritten(self):
        fixed_id = UUID(int=1)

        fixed_time = datetime(
            2026, 12, 16, 10, 0, 0,
            tzinfo=timezone.utc
        )

        with patch(
            "reporter.uuid4",
            return_value=fixed_id
        ):
            with patch("reporter.datetime") as clock:
                clock.now.return_value = fixed_time

                first = save_report(
                    self.report, self.directory
                )

                with self.assertRaises(FileExistsError):
                    save_report(
                        {"total_alerts": 99},
                        self.directory
                    )

        with open(first, encoding="utf-8") as file:
            self.assertEqual(
                json.load(file), self.report
            )

        self.assertEqual(
            list(self.directory.iterdir()),
            [first]
        )

    def test_invalid_report_cleanup(self):
        invalid_report = {
            "invalid": object()
        }

        with self.assertRaises(TypeError):
            save_report(
                invalid_report, self.directory
            )

        self.assertEqual(
            list(self.directory.iterdir()),
            []
        )

    def test_report_metadata(self):
        results = {
            "total": 0,
            "successful": 0,
            "failed": 0,
            "failure_rate": 0,
            "ip_stats": {}
        }

        report = generate_report(results, [])

        self.assertEqual(
            report["schema_version"], 1
        )

        self.assertEqual(
            report["event_timestamp_timezone"],
            "UTC"
        )

        self.assertTrue(
            report["generated_at"].endswith("+00:00")
        )


if __name__ == "__main__":
    unittest.main()