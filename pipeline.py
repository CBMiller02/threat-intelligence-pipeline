import json
from datetime import datetime
import argparse


def parse_ssh_failure(line):
    header, marker, details = line.partition("Failed password for ")
    if not marker:
        return None

    parts = details.split()
    if parts[:2] == ["invalid", "user"]:
        parts = parts[2:]

    header_parts = header.split()
    if not header_parts or len(parts) < 3 or parts[1] != "from":
        return None

    return {
        "timestamp": header_parts[0],
        "event_type": "login_failed",
        "source_ip": parts[2],
        "username": parts[0],
    }


def load_ssh_events(path):
    events = []

    with open(path, "r", encoding="utf-8") as log_file:
        for line in log_file:
            event = parse_ssh_failure(line)
            if event is not None:

                events.append(event)

    return events


def load_events(path):
    events = []
    required_fields = ("timestamp", "event_type", "source_ip", "username")

    with open(path, "r", encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            try:
                event = json.loads(line)
                print(line.strip())
            except json.decoder.JSONDecodeError:
                print("Invalid JSON")
                continue
            if not isinstance(event, dict) or not all(
                    isinstance(event.get(field), str) for field in required_fields
            ):
                print(f"Skipping line {line_number}: expected all four log fields as strings")
                continue

            events.append(event)

    return events


def count_failed_logins(events):
    counts = dict()
    for event in events:
        if event["event_type"] == "login_failed":
            key = (event["source_ip"], event["username"])
            counts[key] = counts.get(key, 0) + 1
    return counts


def group_failed_logins(events):
    failures = dict()
    for event in events:
        if event["event_type"] == "login_failed":
            key = (event["source_ip"], event["username"])
            timestamp_text = event["timestamp"].replace("Z", "+00:00")
            try:
                timestamp = datetime.fromisoformat(timestamp_text)
            except ValueError:
                print(f"Skipping failed login for {key[1]}: invalid timestamp")
                continue

            if timestamp.utcoffset() is None:
                print(f"Skipping failed login for {key[1]}: timestamp needs a time zone")
                continue

            if key not in failures:
                failures[key] = []

            failures[key].append(timestamp)
    return failures


# This is the failures by source function.
def group_failures_by_source(failures):
    by_source = {}

    for (source_ip, username), timestamps in failures.items():
        if source_ip not in by_source:
            by_source[source_ip] = []

        for timestamp in timestamps:
            by_source[source_ip].append((timestamp, username))

    return by_source



def detect_failed_password_guessing(failures):
    findings = []
    minimum_failures = 5

    for key, timestamps in failures.items():
        ordered_times = sorted(timestamps)

        for i in range(len(ordered_times) - minimum_failures + 1):
            window_start = ordered_times[i]
            window_end = ordered_times[i + minimum_failures - 1]
            gap_seconds = (window_end - window_start).total_seconds()

            if gap_seconds <= 120:
                source_ip, username = key
                finding = {
                    "source_ip": source_ip,
                    "username": username,
                    "failure_count": minimum_failures,
                    "window_start": window_start.isoformat(),
                    "window_end": window_end.isoformat(),
                    "duration_seconds": gap_seconds,
                    "technique_id": "T1110.001",
                    "technique_name": "Password Guessing",
                    "summary": "Possible password guessing: repeated failures against one account.",
                }
                findings.append(finding)
    return findings


def detect_password_spraying(by_source):
    findings = []

    for source_ip, attempts in by_source.items():
        ordered_attempts = sorted(attempts)

        for start_index, (window_start, _) in enumerate(ordered_attempts):
            usernames = set()

            for timestamp, username in ordered_attempts[start_index:]:
                gap_seconds = (timestamp - window_start).total_seconds()
                if gap_seconds > 120:
                    break

                usernames.add(username)

            if len(usernames) >= 3:
                findings.append({
                    "source_ip": source_ip,
                    "usernames": sorted(usernames),
                    "distinct_account_count": len(usernames),
                    "window_start": window_start.isoformat(),
                    "technique_id": "T1110.003",
                    "technique_name": "Password Spraying",
                    "summary": "Possible password spraying",
                })
                break

    return findings


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze authentication logs")
    parser.add_argument(
        "log_file",
        nargs="?",
        default="events.jsonl",
        help="Path to a JSONL log file (default: events.jsonl)",
    )
    parser.add_argument(
        "--format",
        choices=("jsonl", "ssh"),
        default="jsonl",
        help="Input log format (default: jsonl)",
    )

    args = parser.parse_args()

    if args.format == "ssh":
        events = load_ssh_events(args.log_file)
    else:
        events = load_events(args.log_file)


    failures = group_failed_logins(events)

    for finding in detect_failed_password_guessing(failures):
        print(finding)

    by_source = group_failures_by_source(failures)
    for finding in detect_password_spraying(by_source):
        print(finding)

if __name__ == "__main__":
    main()