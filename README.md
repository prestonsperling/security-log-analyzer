# Security Log Analyzer

![Python Security Tests](https://github.com/prestonsperling/security-log-analyzer/actions/workflows/python-tests.yml/badge.svg)

A Python command-line tool that analyzes SSH authentication logs, summarizes login activity, and flags patterns that may indicate attacks. Built as a cybersecurity portfolio project to practice log parsing, detection engineering, automated testing, and continuous integration.

## Features

- **SSH log parsing:** Supports the project's simplified authentication logs and a subset of traditional Linux OpenSSH `sshd` messages.
- **IPv4 and IPv6:** Validates source IP addresses using Python's `ipaddress` module.
- **Authentication statistics:** Counts accepted and failed logins, calculates failure rate, and summarizes results by IP address.
- **Threat detection:** Produces severity-labeled alerts for:
  - **Potential brute-force attack:** An IP reaches the configured number of failed logins within the detection window.
  - **Possible password spraying:** An IP fails authentication against five distinct usernames within the window.
  - **Multiple IPs targeting one account:** An account receives at least five failures from at least three distinct IPs within the window.
  - **Successful login after failures:** A username successfully authenticates from an IP after at least three recent failures for that same username from that IP.
- **Configurable CLI:** Choose the log file, brute-force threshold, time window, and year for syslog timestamps.
- **JSON reporting:** Saves statistics, alert details, detection settings, and source filename.
- **Automated testing:** Uses Python `unittest` and GitHub Actions on Python 3.11, 3.12, and 3.13.

## Requirements

- Python 3.11 or newer
- No third-party Python packages required

## Getting started

Clone the repository and enter the project directory:

```bash
git clone https://github.com/prestonsperling/security-log-analyzer.git
cd security-log-analyzer
```

Run the analyzer on the default sample log:

```bash
python3 main.py
```

Analyze the included SSH-style sample log:

```bash
python3 main.py --file sample_logs/ssh.log --year 2026
```

Customize the brute-force threshold and detection window:

```bash
python3 main.py --file sample_logs/ssh.log --year 2026 --threshold 8 --window 10
```

View available options:

```bash
python3 main.py --help
```

### Command-line options

| Option | Default | Description |
| --- | --- | --- |
| `--file` | `sample_logs/auth.log` | Authentication log to analyze |
| `--threshold` | `5` | Failed logins per IP needed for the brute-force alert |
| `--window` | `5` | Rolling detection window in minutes |
| `--year` | `2026` | Year assigned to traditional syslog entries that omit it |
| `--utc-offset` | `+00:00` | UTC offset for logs without explicit timezone information |

The `--threshold` option controls the general brute-force rule. Other detection rules currently use fixed thresholds; all share the configured time window.

### Exit codes

| Code | Description |
| --- | --- |
| 0 | Analysis completed without alerts |
| 1 | Analysis completed with security alerts |
| 2 | Invalid arguments or operational error |

Logs without valid authentication entries return an error.
A failed run may leave a previous JSON report in place.

## Try the detection scenarios

The `sample_logs/` directory contains synthetic examples using documentation-reserved IP addresses.

**Brute-force and successful-login pattern:**

```bash
python3 main.py --file sample_logs/ssh.log --year 2026
```

**Possible password spraying:**

```bash
python3 main.py --file sample_logs/password_spraying.log
```

**Multiple IPs targeting one account:**

```bash
python3 main.py --file sample_logs/account_attack.log
```

For example, an account-targeting scenario can produce:

```text
SUSPICIOUS ACTIVITY
-------------------------------
[HIGH] Multiple IPs Targeting Account
IP Address: 192.0.2.30
Username: admin
Timestamp: 2026-12-16 11:00:40
Details: Account admin received 5 failures from 3 IPs
```

## Reports

Each run writes a formatted JSON report to:

```text
reports/security_report.json
```

The report includes the source file, total/successful/failed login counts, failure rate, per-IP statistics, triggered alerts, and detection settings.

**Note:** The report file is overwritten on each run. Copy or rename it before another run if you want to keep the previous results. Generated reports are excluded from Git via `.gitignore`.

## Run tests

Run the complete automated test suite:

```bash
python3 -m unittest discover -s tests -v
```

You can also check Python syntax:

```bash
python3 -m compileall -q main.py analyzer.py detector.py log_parser.py reporter.py tests
```

GitHub Actions runs both checks on pushes and pull requests targeting `main`, across Python 3.11, 3.12, and 3.13. You can view results in the repository's **Actions** tab.

## Project structure

```text
security-log-analyzer/
├── .github/workflows/python-tests.yml
├── sample_logs/
│   ├── auth.log
│   ├── ssh.log
│   ├── password_spraying.log
│   └── account_attack.log
├── tests/
│   ├── test_security.py
│   └── test_advanced.py
├── main.py
├── log_parser.py
├── analyzer.py
├── detector.py
├── reporter.py
├── .gitignore
└── README.md
```

## How it works

1. `main.py` reads the selected log file and passes lines to `log_parser.py`.
2. The parser validates timestamps and IP addresses, then converts supported authentication entries into structured events.
3. `analyzer.py` calculates summary statistics.
4. `detector.py` sorts events by timestamp and evaluates suspicious patterns using rolling time windows.
5. `reporter.py` writes the findings as JSON, while `main.py` prints a terminal summary.

## Limitations

This is an educational detection tool, **not a production intrusion detection system**.

- Only specific SSH message formats are supported, including failed/accepted password logins and accepted/failed public-key logins matching the parser pattern. Many other syslog and systemd journal entries are not recognized.
- Traditional syslog timestamps omit the year; provide `--year` for the data being analyzed. Year rollover within one file is not handled automatically.
- The password-spraying rule identifies many usernames targeted by one IP. It cannot determine whether the same password was tried.
- The rolling-window rules can generate repeated alerts under some patterns, and related alerts are not deduplicated into incidents.
- Authentication outcomes are inferred from the log messages, and source IPs do not necessarily identify individual people.
- The tool analyzes existing files, not live log streams. Nonmatching lines are skipped and counted.

Use synthetic or authorized log data only, and avoid publishing real authentication logs or private network information.

## Technologies

Python 3, `argparse`, `re`, `datetime`, `ipaddress`, `json`, `unittest`, Git, and GitHub Actions.
