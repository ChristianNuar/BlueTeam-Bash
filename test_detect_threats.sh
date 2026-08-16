#!/bin/bash

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/detect_threats.sh"

TEST_DIR=$(mktemp -d)
cleanup_test_dir() {
  rm -rf -- "$TEST_DIR"
}
trap cleanup_test_dir EXIT

TARGET_FILE="$TEST_DIR/symlink-target.txt"
OLD_TMP_PATH="$TEST_DIR/suspicious_ips.txt"
PATHS_FILE="$TEST_DIR/created-paths.txt"
SIGNAL_PATHS_FILE="$TEST_DIR/signal-paths.txt"

printf 'sentinel\n' > "$TARGET_FILE"
ln -s "$TARGET_FILE" "$OLD_TMP_PATH"

(
  TMPDIR="$TEST_DIR"
  create_temp_files
  trap cleanup EXIT

  [ -f "$TMP_FILE" ]
  [ -f "$SUDO_LOG" ]
  [ ! -L "$TMP_FILE" ]
  [ ! -L "$SUDO_LOG" ]
  [ "$TMP_FILE" != "$SUDO_LOG" ]
  [ "$(stat -c '%a' "$TMP_FILE")" = "600" ]
  [ "$(stat -c '%a' "$SUDO_LOG")" = "600" ]

  printf 'analysis output\n' > "$TMP_FILE"
  printf '%s\n%s\n' "$TMP_FILE" "$SUDO_LOG" > "$PATHS_FILE"
)

IFS= read -r CREATED_TMP < "$PATHS_FILE"
IFS= read -r CREATED_SUDO < <(sed -n '2p' "$PATHS_FILE")

[ ! -e "$CREATED_TMP" ]
[ ! -e "$CREATED_SUDO" ]
[ "$(cat "$TARGET_FILE")" = "sentinel" ]
[ -L "$OLD_TMP_PATH" ]

(
  TMPDIR="$TEST_DIR"
  install_cleanup_traps
  create_temp_files
  printf '%s\n%s\n' "$TMP_FILE" "$SUDO_LOG" > "$SIGNAL_PATHS_FILE"

  while :; do
    sleep 1
  done
) &
SIGNAL_PID=$!

tries=0
while [ ! -s "$SIGNAL_PATHS_FILE" ]; do
  tries=$((tries + 1))
  if [ "$tries" -ge 50 ]; then
    echo "FAIL: timed out waiting for signal test"
    kill -TERM "$SIGNAL_PID" 2>/dev/null || true
    exit 1
  fi
  sleep 0.1
done

kill -TERM "$SIGNAL_PID"
if wait "$SIGNAL_PID"; then
  echo "FAIL: TERM handler returned a successful status"
  exit 1
else
  SIGNAL_STATUS=$?
fi
[ "$SIGNAL_STATUS" -eq 143 ]

IFS= read -r SIGNAL_TMP < "$SIGNAL_PATHS_FILE"
IFS= read -r SIGNAL_SUDO < <(sed -n '2p' "$SIGNAL_PATHS_FILE")
[ ! -e "$SIGNAL_TMP" ]
[ ! -e "$SIGNAL_SUDO" ]

echo "PASS: temporary files are private, unpredictable, and removed on exit or TERM"
