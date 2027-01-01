import sys
import argparse

from log_parser import parse_log
from analyzer import analyze_logs
from detector import detect_suspicious_activity
from reporter import generate_report, save_report

def read_log(file_path):
    with open(file_path, "r") as file:
        return file.readlines()


def parse_arguments():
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
        default=5,
        help="Failed login attempts needed to trigger an alert"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=5,
        help="Detection time window in minutes"
    )

    parser.add_argument(
        "--year",
        type=int,
        default=2026,
        help="Year to use for SSH logs without a year"
    )

    return parser.parse_args()


def main():
    args = parse_arguments()

    log_file = args.file
    threshold = args.threshold
    window = args.window

    if threshold < 1:
        print("Error: Threshold must be at least 1.")
        return
    
    if window < 1:
        print("Error: Time window must be at least 1 minute.")
        return

    try:
        logs = read_log(log_file)
    except OSError as error:
        print("Error reading log file:", error)
        sys.exit(1)

    events = []
    invalid_count = 0

    for line in logs:
        event = parse_log(line, year=args.year)

        if event is not None:
            events.append(event)
        else:
            invalid_count += 1

    results = analyze_logs(events)
    alerts = detect_suspicious_activity(
        events,
        threshold=threshold,
        window=window
    )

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

    for alert in alerts:
        print(f"[{alert['severity']}] {alert['type']}")
        print("IP Address:", alert["ip_address"])

        if alert.get("hostname"):
            print("Hostname:", alert["hostname"])
        
        if "username" in alert:
            print("Username:", alert["username"])
        
        print("Timestamp:", alert["timestamp"])
        print("Details:", alert["details"])
        print()

    report = generate_report(
        results,
        alerts,
        threshold=threshold,
        window=window,
        source_file=log_file,
    )

    try:
        save_report(report)
    except OSError as error:
        print("Error saving report:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()