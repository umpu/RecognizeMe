#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Builds and runs the read-only authorization-prompt probe against the live Accessibility layer.
# Usage: bash Tools/AuthorizationPromptVerification/probe_live_prompt.sh
# Open a macOS password dialog first (e.g. click the padlock in System Settings) and keep it frontmost.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-prompt-probe.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

# Reuse the exact source set of the verification suite (minus its test doubles and runner),
# so the probe links the same production code the app ships.
SOURCES=()
while IFS= read -r entry; do
    SOURCES+=("${entry/\$ROOT/$ROOT}")
done < <(
    grep -o '\$ROOT/[^"]*\.swift' "$ROOT/Tools/AuthorizationPromptVerification/run_verify_authorization_prompt.sh" \
        | grep -v 'AuthorizationPromptTestDoubles.swift' \
        | grep -v 'verify_authorization_prompt.swift'
)

BIN="$WORK_DIR/probe_live_prompt"

echo "==> Compiling live prompt probe..."
xcrun swiftc \
    -swift-version 6 \
    -default-isolation=MainActor \
    -enable-upcoming-feature MemberImportVisibility \
    -parse-as-library \
    -target arm64-apple-macos15.0 \
    "${SOURCES[@]}" \
    "$ROOT/Tools/AuthorizationPromptVerification/probe_live_prompt.swift" \
    -o "$BIN"

echo "==> Running probe..."
"$BIN"
