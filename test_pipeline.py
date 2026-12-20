from datetime import datetime, timedelta, timezone

from pipeline import (
    detect_failed_password_guessing,
    detect_password_spraying,
    group_failed_logins,
    load_ssh_events,
    parse_ssh_failure
)

from pathlib import Path

start = datetime(2026, 12, 15, 18, 3, tzinfo=timezone.utc)

failures = {
    ("192.0.2.10", "charlie"): [start],
    ("192.0.2.10", "alice"): [
        start + timedelta(seconds=offset)
        for offset in (0, 30, 60, 90, 120)
    ],
}

findings = detect_failed_password_guessing(failures)

assert len(findings) == 1, f"Expected one finding, got {findings}"
assert findings[0]["username"] == "alice"
assert findings[0]["duration_seconds"] == 120.0
print("Charlie-before-Alice test passed")

too_slow = {
    ("192.0.2.10", "alice"): [
        start + timedelta(seconds=offset)
        for offset in (0, 30, 60, 90, 121)
    ],
}

assert detect_failed_password_guessing(too_slow) == []
print("121-second window test passed")

source_ip = "192.0.2.10"

later_burst = {
    source_ip: [
        (start, "charlie"),
        (start + timedelta(seconds=180), "alice"),
        (start + timedelta(seconds=190), "dave"),
        (start + timedelta(seconds=200), "erin"),
    ],
}

spray_findings = detect_password_spraying(later_burst)
assert len(spray_findings) == 1
assert spray_findings[0]["usernames"] == ["alice", "dave", "erin"]
assert spray_findings[0]["technique_id"] == "T1110.003"

one_account = {
    source_ip: [
        (start + timedelta(seconds=offset), "alice")
        for offset in (0, 10, 20, 30, 40)
    ],
}

assert detect_password_spraying(one_account) == []
print("Password spraying tests passed")

ssh_log = Path(__file__).with_name("sample_ssh.log")
ssh_events = load_ssh_events(ssh_log)
ssh_failures = group_failed_logins(ssh_events)
ssh_findings = detect_failed_password_guessing(ssh_failures)

assert len(ssh_events) == 5, f"Expected five failed logins, got {len(ssh_events)}"
assert len(ssh_findings) == 1, f"Expected one SSH finding, got {ssh_findings}"
assert ssh_findings[0]["username"] == "alice"
assert ssh_findings[0]["technique_id"] == "T1110.001"
assert ssh_findings[0]["duration_seconds"] == 120.0

print("SSH end-to-end test passed")

invalid_user_line = (
    "2026-12-15T18:03:00+00:00 lab-vm sshd[1234]: "
    "Failed password for invalid user alice from 192.0.2.10 port 51422 ssh2"
)

event = parse_ssh_failure(invalid_user_line)

assert event is not None
assert event["username"] == "alice", f"Unexpected username: {event['username']}"
assert event["source_ip"] == "192.0.2.10", f"Unexpected source IP: {event['source_ip']}"

print("SSH invalid-user test passed")

truncated_line = "2026-12-15T18:03:00+00:00 lab-vm sshd[1234]: Failed password for alice"

assert parse_ssh_failure(truncated_line) is None
print("Truncated SSH line test passed")