#!/bin/bash

# BlueTeam-Bash: Linux Log Threat Detector
# Scans for brute force attempts and suspicious sudo activity

LOG_FILE="/var/log/auth.log"
THRESHOLD=5
TMP_FILE=""
SUDO_LOG=""

cleanup() {
  if [ -n "${TMP_FILE:-}" ]; then
    rm -f -- "$TMP_FILE"
  fi

  if [ -n "${SUDO_LOG:-}" ]; then
    rm -f -- "$SUDO_LOG"
  fi
}

create_temp_files() {
  TMP_FILE=$(mktemp "${TMPDIR:-/tmp}/blue-team-bash.ips.XXXXXX") || return 1
  SUDO_LOG=$(mktemp "${TMPDIR:-/tmp}/blue-team-bash.sudo.XXXXXX") || return 1
}

install_cleanup_traps() {
  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

main() {
  echo ""
  echo "[+] Starting threat scan..."
  echo "----------------------------------------"

  # Check if auth.log exists
  if [ ! -f "$LOG_FILE" ]; then
    echo "[!] Log file $LOG_FILE not found. Are you on Ubuntu/Debian?"
    return 1
  fi

  install_cleanup_traps

  if ! create_temp_files; then
    echo "[!] Unable to create secure temporary files."
    return 1
  fi

  # --- Brute Force Detection ---
  echo "[*] Scanning for brute force login attempts..."
  awk '/Failed password/ { print $(NF-3) }' "$LOG_FILE" | sort | uniq -c | sort -nr > "$TMP_FILE"

  while read -r count ip; do
    if [ "$count" -gt "$THRESHOLD" ]; then
      echo "[!] $ip has $count failed login attempts"
      # Uncomment below to block IPs
      # sudo ufw deny from $ip
    fi
  done < "$TMP_FILE"

  # --- Sudo Abuse Detection ---
  echo ""
  echo "[*] Scanning for suspicious sudo activity..."
  grep 'sudo:' "$LOG_FILE" | awk '{print $1, $2, $3, $9}' | sort | uniq -c | sort -nr > "$SUDO_LOG"

  echo "[+] Sudo usage summary (top commands):"
  head -5 "$SUDO_LOG"

  echo ""
  echo "[+] Threat scan complete."
  echo "----------------------------------------"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
