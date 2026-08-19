# BlueTeam-Bash

BlueTeam-Bash is a one-shot triage script for a plaintext Ubuntu/Debian authentication log at `/var/log/auth.log`. It counts repeated OpenSSH failed-password events by source address and prints a compact summary of sudo-tagged entries.

It is not a live monitor, a general syslog parser, or an automatic blocking tool.

## What it checks

### Repeated SSH password failures

The script selects lines containing `Failed password`, extracts the source address from the OpenSSH message format, and counts occurrences. It prints an alert only when a source has more than `THRESHOLD` failures; with the default `THRESHOLD=5`, six failures are required.

- Data source: OpenSSH authentication messages in `/var/log/auth.log`
- ATT&CK: [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- False positives: users repeatedly mistyping passwords, approved vulnerability scanners, health checks, and many clients sharing a NAT gateway or jump host
- Tuning: adjust `THRESHOLD` to the host's normal failure rate, then validate the source against the asset role and approved testing windows before escalating. The script has no allowlist and does not block addresses.

### Sudo activity summary

The script selects lines containing `sudo:` and prints the five most frequent combinations of timestamp and the ninth whitespace-delimited field. This is a raw triage summary, not a sudo-abuse detection: it has no allowlist, command parser, risk scoring, or ATT&CK mapping, and log-format differences can change what the ninth field contains.

Use the summary to pivot into the original log and verify the invoking user, target account, command, working directory, and change window before escalating.

## Supported environment and prerequisites

- An Ubuntu/Debian-style host that writes plaintext authentication messages to the fixed path `/var/log/auth.log`
- Bash plus `awk`, `grep`, `sort`, `uniq`, `head`, `mktemp`, and `rm`
- Read permission for `/var/log/auth.log`

Systemd journal-only hosts, alternate log paths, and non-OpenSSH message formats are not supported yet.

## Usage

Run a point-in-time scan:

```bash
bash detect_threats.sh
```

The script exits with an error if `/var/log/auth.log` is unavailable. If the file exists but cannot be read, run it from an account that has permission to read authentication logs.

## Temporary file safety

BlueTeam-Bash creates private, unpredictable working files under `${TMPDIR:-/tmp}` with `mktemp`. An exit trap removes both files after a successful scan, an error, or a handled `HUP`, `INT`, or `TERM` signal.

## Tests

Run the syntax and temporary-file regression checks:

```bash
bash -n detect_threats.sh test_detect_threats.sh
bash test_detect_threats.sh
```
