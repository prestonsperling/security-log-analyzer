import json
import os
import stat

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from config import resolve_settings
from correlation import deduplicate_alerts, correlate_alerts


def generate_report(
        results, 
        alerts, 
        threshold=None, 
        window=None, 
        source_file=None,
        *, 
        settings=None,
        source_files=None,
        source_statistics=None
    ):

    if source_files is None:
        source_files = (
            [source_file] if source_file is not None else []
        )
    else:
        source_files = list(source_files)

    source_file = (
        source_files[0] if len(source_files) == 1 else None
    )

    effective_settings = resolve_settings(
        settings,
        threshold=threshold,
        window=window
    )

    effective_settings["window_minutes"] = (
        effective_settings.pop("window")
    )

    unique_alerts = deduplicate_alerts(alerts)

    incidents = correlate_alerts(
        unique_alerts,
        window=effective_settings["correlation_window"]
    )
    
    report = {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds"),

        "event_timestamp_timezone": "UTC",
        "schema_version": 1,
        "source_file": source_file,
        "source_files": source_files,
        "source_statistics": source_statistics,
        "total_login_attempts": results["total"],
        "successful_logins": results["successful"],
        "failed_logins": results["failed"],
        "failure_rate": round(results["failure_rate"], 2),
        "ip_statistics": results["ip_stats"],
        "total_alerts": len(alerts),
        "alerts": alerts,
        "total_unique_alerts": len(unique_alerts),
        "duplicate_alert_count": len(alerts) - len(unique_alerts),
        "unique_alerts": unique_alerts,
        "total_incidents": len(incidents),
        "incidents": incidents,
        "detection_settings": effective_settings   
    }

    return report

def open_report_directory(directory):
    try:
        os.mkdir(directory, mode=0o700)

    except FileExistsError:
        pass

    directory_fd = os.open(
        directory,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    try:
        metadata = os.fstat(directory_fd)

        if metadata.st_uid != os.geteuid():
            raise PermissionError(
                "Report directory must be owned "
                "by the current user."
            )

        permissions = stat.S_IMODE(metadata.st_mode)

        if permissions & 0o077:
            raise PermissionError(
                "Report directory must not allow "
                "group or other access."
            )

    except BaseException:
        os.close(directory_fd)
        raise

    return directory_fd

def save_report(report, directory="reports"):
    directory = Path(directory)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ"
    )

    report_id = uuid4().hex

    filename = f"security_report_{timestamp}_{report_id}.json"
    temporary_name = f".{filename}.tmp"

    directory_fd = open_report_directory(directory)

    try:
        fd = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
            dir_fd=directory_fd
        )

        try:
            with os.fdopen(
                fd, "w", encoding="utf-8"
            ) as file:
                os.fchmod(file.fileno(), 0o600)

                json.dump(
                    report,
                    file,
                    indent=4,
                    allow_nan=False
                )

                file.write("\n")
                file.flush()
                os.fsync(file.fileno())

            os.link(
                temporary_name,
                filename,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
                follow_symlinks=False
            )

        finally:
            os.unlink(
                temporary_name,
                dir_fd=directory_fd
            )

    finally:
        os.close(directory_fd)

    file_path = directory / filename

    print(f"\nReport saved to {file_path}")

    return file_path