#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Raises the real macOS authorization dialog (SecurityAgent password sheet) and keeps it on screen,
# so the running agent and the read-only probe have something to look at. Nothing is typed into the
# sheet; when the process exits, macOS dismisses it.
#
# Usage: bash Tools/AuthorizationPromptVerification/run_trigger_live_prompt.sh [seconds]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-prompt-trigger.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

BIN="$WORK_DIR/trigger_live_prompt"

echo "==> Compiling the live prompt trigger..."
xcrun swiftc \
    -swift-version 6 \
    -parse-as-library \
    -warnings-as-errors \
    -target arm64-apple-macos15.0 \
    "$ROOT/Tools/AuthorizationPromptVerification/trigger_live_prompt.swift" \
    -o "$BIN"

echo "==> Showing the authorization dialog for ${1:-20}s (do not type into it)..."
PROMPT_SECONDS="${1:-20}" "$BIN"
