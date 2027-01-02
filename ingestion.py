from pathlib import Path

from log_parser import parse_log


def get_scope(hostname, source_file):
    if hostname:
        return ("host", hostname)

    if source_file:
        return ("file", source_file)

    return ("unknown", None)


def get_source_files(entries, trigger_source=None):
    sources = {
        entry["source_file"]
        for entry in entries
        if entry.get("source_file")
    }

    if trigger_source:
        sources.add(trigger_source)

    return sorted(sources)


def collect_events(
    log_files, *, year, source_timezone, reader
):
    events = []
    source_statistics = {}
    seen_paths = set()

    for file_path in log_files:
        file_path = str(file_path)

        resolved_path = Path(file_path).resolve()

        if resolved_path in seen_paths:
            raise ValueError(
                f"Duplicate log file: {file_path}"
            )

        seen_paths.add(resolved_path)

        statistics = {
            "total_lines": 0,
            "valid_entries": 0,
            "skipped_entries": 0
        }

        try:
            for line_number, line in enumerate(
                reader(file_path), start=1
            ):
                statistics["total_lines"] += 1

                event = parse_log(
                    line,
                    year=year,
                    source_timezone=source_timezone
                )

                if event is None:
                    statistics["skipped_entries"] += 1
                    continue

                event["source_file"] = file_path
                event["source_line"] = line_number

                events.append(event)

                statistics["valid_entries"] += 1

        except (OSError, UnicodeError) as error:
            raise ValueError(
                f"Unable to read {file_path}: {error}"
            ) from error

        source_statistics[file_path] = statistics

    return events, source_statistics