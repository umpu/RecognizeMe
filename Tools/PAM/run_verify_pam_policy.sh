#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Compiles and executes the standalone PAM (biometric sudo) policy suite (PA1-PA14).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-pam-build.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

BIN="$WORK_DIR/verify_pam_policy"

echo "==> Compiling pam_recognizeme.so.2 (with -warnings-as-errors)..."
xcrun clang -bundle -undefined dynamic_lookup -arch arm64 \
    -Wall -Wextra -Werror -O2 \
    -o "$WORK_DIR/pam_recognizeme.so.2" "$ROOT/Tools/PAM/pam_recognizeme.c"
nm -gU "$WORK_DIR/pam_recognizeme.so.2" | grep -q "_pam_sm_authenticate" || {
    echo "pam_recognizeme.so.2 does not export pam_sm_authenticate" >&2
    exit 1
}

echo "==> Compiling verify_pam_policy (with -warnings-as-errors)..."
xcrun swiftc \
    -O \
    -swift-version 6 \
    -default-isolation=MainActor \
    -enable-upcoming-feature MemberImportVisibility \
    -enable-upcoming-feature InferIsolatedConformances \
    -enable-upcoming-feature NonisolatedNonsendingByDefault \
    -warnings-as-errors \
    -parse-as-library \
    -target arm64-apple-macos15.0 \
    "$ROOT/RecognizeMe/Agent/PAMAuthorizationPolicy.swift" \
    "$ROOT/RecognizeMeShared/PAMPeerIdentity.swift" \
    "$ROOT/Tools/PAM/verify_pam_policy.swift" \
    -o "$BIN"

echo "==> Running verify_pam_policy..."
"$BIN"
