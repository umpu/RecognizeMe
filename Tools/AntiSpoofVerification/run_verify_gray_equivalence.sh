#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Verifies that the Rec.601 grayscale fallback matches the Accelerate fast path bit-for-bit.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-gray.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

BIN="$WORK_DIR/verify_gray_equivalence"

echo "==> Compiling verify_gray_equivalence..."
xcrun swiftc \
    -swift-version 6 \
    -default-isolation=MainActor \
    -warnings-as-errors \
    -parse-as-library \
    -target arm64-apple-macos15.0 \
    "$ROOT/Tools/AntiSpoofVerification/verify_gray_equivalence.swift" \
    -o "$BIN"

echo "==> Running grayscale equivalence checks..."
"$BIN"
