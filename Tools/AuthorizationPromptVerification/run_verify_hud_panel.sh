#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Builds and runs the runtime checks for the authorization-prompt HUD panel.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-hud-panel.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

BIN="$WORK_DIR/verify_hud_panel"

echo "==> Compiling verify_hud_panel..."
xcrun swiftc \
    -swift-version 6 \
    -default-isolation=MainActor \
    -enable-upcoming-feature MemberImportVisibility \
    -parse-as-library \
    -target arm64-apple-macos15.0 \
    "$ROOT/RecognizeMe/Agent/AuthorizationPromptHUD.swift" \
    "$ROOT/Tools/AuthorizationPromptVerification/verify_hud_panel.swift" \
    -o "$BIN"

echo "==> Running HUD panel checks..."
"$BIN"
