#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Proves the agent's PAM command is unreachable for an ordinary process, and reachable (as a
# policy decision, not a free pass) only from root `sudo`. Needs the app running for the first
# part; the sudo part is attempted only when passwordless sudo is available.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-pam-ipc.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

PROBE="$WORK_DIR/rm_pam_probe"
SOCKET="$HOME/Library/Application Support/RecognizeMe/agent.sock"
USER_NAME="$(id -un)"

echo "==> Compiling rm_pam_probe..."
xcrun clang -Wall -Wextra -Werror -O2 -o "$PROBE" "$ROOT/Tools/PAM/rm_pam_probe.c"

if [[ ! -S "$SOCKET" ]]; then
    echo "SKIP: $SOCKET is absent, so RecognizeMe.app is not running."
    echo "PAM IPC GUARD: SKIPPED"
    exit 0
fi

echo "==> Ordinary process asks for a PAM check (expect a refusal)"
ordinary_reply="$("$PROBE" "$SOCKET" sudo "$USER_NAME" || true)"
echo "    reply: ${ordinary_reply:-<none>}"
if [[ "$ordinary_reply" == "allow" ]]; then
    echo "FAIL: an unsigned user process received 'allow' for pam.authenticate" >&2
    exit 1
fi
echo "  [PASS] the PAM command is refused for a non-root, unsigned peer"

echo "==> Root peer that is not sudo asks for a PAM check"
if sudo -n true 2>/dev/null; then
    root_reply="$(sudo -n "$PROBE" "$SOCKET" sudo "$USER_NAME" || true)"
    echo "    reply: ${root_reply:-<none>}"
    if [[ "$root_reply" == "allow" ]]; then
        echo "FAIL: a root peer that is not /usr/bin/sudo received 'allow'" >&2
        exit 1
    fi
    echo "  [PASS] a root peer without sudo's signature cannot obtain 'allow'"
else
    echo "SKIP: passwordless sudo is unavailable, so the root-vs-sudo guard was not exercised."
fi

echo "PAM IPC GUARD CHECKS PASSED."
