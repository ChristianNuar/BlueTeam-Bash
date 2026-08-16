# BlueTeam-Bash
A lightweight Bash script for monitoring Linux log files and detecting brute force login attempts, sudo abuse, and suspicious IPs.

✅ Platforms and Technology Used (BlueTeam-Bash):

Operating System: Linux (Ubuntu/Debian-based systems)

Scripting Language: Bash

Log Sources: /var/log/auth.log, syslog

Threat Detection Focus: Brute force attacks, failed logins, sudo abuse

Security Tools: ufw (for optional auto-blocking), awk, grep, sort, uniq

Execution: Command-line (manual or cron scheduled)

Output: Terminal logs and actionable alerts

## Temporary file safety

BlueTeam-Bash creates private, unpredictable working files under `${TMPDIR:-/tmp}` with `mktemp`. An exit trap removes both files after a successful scan, an error, or a handled `HUP`, `INT`, or `TERM` signal.

## Tests

Run the syntax and temporary-file regression checks:

```bash
bash -n detect_threats.sh test_detect_threats.sh
bash test_detect_threats.sh
```
