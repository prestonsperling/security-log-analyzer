import sys
import argparse

from log_parser import parse_log, parse_utc_offset
from analyzer import analyze_logs
from detector import detect_suspicious_activity
from reporter import generate_report, save_report
from config import load_config, resolve_settings

EXIT_SUCCESS = 0
EXIT_ALERTS = 1
EXIT_ERROR = 2

def read_log(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return file.readlines()


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(
        description="Analyze authentication logs for suspicious activity"
    )

    parser.add_argument(
        "--file",
        default="sample_logs/auth.log",
        help="Path to the authentication log file"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=None,
        help="Failed login attempts needed to trigger an alert"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=None,
        help="Detection time window in minutes"
    )

    parser.add_argument(
        "--year",
        type=int,
        default=2026,
        help="Year to use for SSH logs without a year"
    )

    parser.add_argument(
        "--utc-offset",
        default="+00:00",
        help="UTC offset for log without a time zone"   
    )

    parser.add_argument(
        "--config",
        default=None,
        help="Path to JSON detection configuration file"
    )

    return parser.parse_args(argv)


def main(argv=None):
    try:
        args = parse_arguments(argv)
    except SystemExit as error:
        return error.code

    log_file = args.file
    
    try:
        settings = load_config(args.config)

        settings = resolve_settings(
            settings,
            threshold=args.threshold,
            window=args.window
        )

    except (OSError, ValueError) as error:
        print(
            "Configuration error:", error,
            file=sys.stderr
        )
        return EXIT_ERROR
    
    if not 1000 <= args.year <= 9999:
        print(
            "Error: Year must be between 1000 and 9999.",
            file=sys.stderr
        )
        return EXIT_ERROR
    
    try:
        source_timezone = parse_utc_offset(args.utc_offset)

    except ValueError as error:
        print("Error:", error, file=sys.stderr)
        return EXIT_ERROR

    try:
        logs = read_log(log_file)
    except (OSError, UnicodeError) as error:
        print(
            "Error reading log file:", error,
            file=sys.stderr
            )
        return EXIT_ERROR

    events = []
    invalid_count = 0

    for line in logs:
        event = parse_log(
            line, 
            year=args.year,
            source_timezone=source_timezone)

        if event is not None:
            events.append(event)
        else:
            invalid_count += 1

    if not events:
        print(
            "Error: No valid authentication entries found.",
            file=sys.stderr
        )
        return EXIT_ERROR
    
    results = analyze_logs(events)
    
    try:
        alerts = detect_suspicious_activity(
            events,
            settings=settings
        )

        report = generate_report(
            results,
            alerts,
            source_file=log_file,
            settings=settings
        )

    except (ValueError, OverflowError) as error:
        print(
            "Error analysing events:", error,
            file=sys.stderr
        )
        return EXIT_ERROR

    print("SECURITY LOG ANALYSIS")
    print("-------------------------------")
    print("Total login attempts:", results["total"])
    print("Successful logins:", results["successful"])
    print("Failed logins:", results["failed"])
    print(f"Failure rate: {results['failure_rate']:.1f}%")
    print("Skipped log entries:", invalid_count)

    print("\nLOGIN ATTEMPTS BY IP")
    print("-------------------------------")

    for ip, stats in results["ip_stats"].items():
        print("IP Address:", ip)
        print("  Successful:", stats["successful"])
        print("  Failed:", stats["failed"])


    print("\nSUSPICIOUS ACTIVITY")
    print("-------------------------------")

    if not alerts:
        print("No suspicious activity detected.")

    for alert in report["unique_alerts"]:
        print(f"[{alert['severity']}] {alert['type']}")
        print("IP Address:", alert["ip_address"])

        if alert.get("hostname"):
            print("Hostname:", alert["hostname"])
        
        if "username" in alert:
            print("Username:", alert["username"])
        
        print("Timestamp:", alert["timestamp"])
        print("Details:", alert["details"])
        print()

    print("\nINCIDENT SUMMARY")
    print("-------------------------------")

    print("Original alerts:", report["total_alerts"])

    print(
        "Unique alerts:",
        report["total_unique_alerts"]
    )

    print(
        "Duplicate alerts:",
        report["duplicate_alert_count"]
    )

    print(
        "Total incidents:",
        report["total_incidents"]
    )

    for incident in report["incidents"]:
        print(
            f"\n[{incident['severity']}] "
            f"{incident['incident_id']}"
        )

        print(
            "Hostname:",
            incident["hostname"] or "Unknown"
        )

        print(
            "IP Addresses:",
            ", ".join(incident["ip_addresses"])
        )

        if incident["usernames"]:
            print(
                "Usernames:",
                ", ".join(incident["usernames"])
            )

        print("First seen:", incident["first_seen"])
        print("Last seen:", incident["last_seen"])
        print("Alert count:", incident["alert_count"])

        print(
            "Alert types:",
            ", ".join(incident["alert_types"])
        )

    try:
        save_report(report)
        
    except (OSError, TypeError, ValueError) as error:
        print(
            "Error saving report:", error,
            file=sys.stderr
        )
        return EXIT_ERROR
    
    if alerts:
        return EXIT_ALERTS
    
    return EXIT_SUCCESS


if __name__ == "__main__":
    sys.exit(main())