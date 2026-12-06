#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Compiles the authorization-prompt HUD and renders its three states into a PNG for inspection.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${1:-$ROOT/build}"
mkdir -p "$OUT_DIR"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-hud-render.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

BIN="$WORK_DIR/render_hud"

echo "==> Compiling render_hud..."
xcrun swiftc \
    -swift-version 6 \
    -default-isolation=MainActor \
    -enable-upcoming-feature MemberImportVisibility \
    -enable-upcoming-feature InferIsolatedConformances \
    -enable-upcoming-feature NonisolatedNonsendingByDefault \
    -warnings-as-errors \
    -parse-as-library \
    -target arm64-apple-macos15.0 \
    "$ROOT/RecognizeMe/Agent/AuthorizationPromptHUD.swift" \
    "$ROOT/Tools/AuthorizationPromptVerification/render_hud.swift" \
    -o "$BIN"

echo "==> Rendering HUD states..."
"$BIN" "$OUT_DIR/hud-render.png"
