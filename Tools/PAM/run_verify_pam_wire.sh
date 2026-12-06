#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Compiles the PAM module with a stub agent socket and proves the allow/deny conversation (W1-W9).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-pam-wire.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

BIN="$WORK_DIR/verify_pam_wire"

echo "==> Compiling verify_pam_wire (with -warnings-as-errors)..."
xcrun clang -Wall -Wextra -Werror -O2 \
    -o "$BIN" \
    "$ROOT/Tools/PAM/pam_recognizeme.c" \
    "$ROOT/Tools/PAM/verify_pam_wire.c"

echo "==> Running verify_pam_wire..."
"$BIN" &
PID=$!
# The stub socket is local and non-blocking; a hang here means a case lost its peer.
{ sleep 60; kill -9 "$PID" 2>/dev/null; } >/dev/null 2>&1 &
WATCHDOG=$!
if wait "$PID"; then
    STATUS=0
else
    STATUS=$?
fi
{ kill "$WATCHDOG" "$WATCHDOG" 2>/dev/null; wait "$WATCHDOG"; } >/dev/null 2>&1 || true
exit "$STATUS"
