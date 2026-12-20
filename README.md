# Authentication Log Analyzer

A Python command-line tool that reads JSONL and SSH authentication logs,
flags possible password guessing and password spraying, and reports the
evidence behind each MITRE ATT&CK finding.

## Quick start

From the project folder, run:

```bash
python3 pipeline.py events.jsonl
python3 pipeline.py sample_ssh.log --format ssh
python3 test_pipeline.py
```

The SSH sample should produce one possible password-guessing finding for
Alice (`T1110.001`), based on five failures in 120 seconds.

# How it Works:
The tools read either JSONL or SSH authentication logs and converts failed logins into a common format with a timestamp, 
event type, source IP, and username. The password-guessing rule groups failures by IP as well as username in order to 
spot repeated attempts against one account. The password-spraying rule groups failures by IP and then counts how many
distinct accounts had failures within a two-minute window. When a rule fires, the tool reports the evidence and the 
corresponding MITRE ATT&CK technique.