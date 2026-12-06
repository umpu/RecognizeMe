#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Links the production authorization-prompt authenticator (plus the whole app source set that it
# needs) and checks its fail-closed contract without a camera or bundled models.
# Usage: bash Tools/AuthorizationPromptVerification/run_verify_prompt_authenticator.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-prompt-auth.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

SOURCES=()
while IFS= read -r entry; do
    SOURCES+=("$entry")
done < <(
    find "$ROOT/RecognizeMe" "$ROOT/RecognizeMeShared" "$ROOT/RecognizeMeSettings" -name "*.swift" \
        | grep -v "RecognizeMeApp.swift" \
        | grep -v "SparkleUpdateController.swift" \
        | sort
)

BIN="$WORK_DIR/verify_prompt_authenticator"

echo "==> Compiling prompt authenticator harness (${#SOURCES[@]} app sources)..."
xcrun swiftc \
    -swift-version 6 \
    -default-isolation=MainActor \
    -enable-upcoming-feature MemberImportVisibility \
    -enable-upcoming-feature NonisolatedNonsendingByDefault \
    -enable-upcoming-feature InferIsolatedConformances \
    -warnings-as-errors \
    -parse-as-library \
    -target arm64-apple-macos15.0 \
    "${SOURCES[@]}" \
    "$ROOT/Tools/AuthorizationPromptVerification/verify_prompt_authenticator.swift" \
    -o "$BIN"

# This checkout keeps Git LFS pointers instead of model weights, so the resource-lookup checks
# (A13/A14) run only when a bundle with real models is available. Point RECOGNIZEME_MODEL_BUNDLE at
# one, or rely on the installed app when it is present.
if [ -z "${RECOGNIZEME_MODEL_BUNDLE:-}" ] && [ -d "/Applications/RecognizeMe.app/Contents/Resources" ]; then
    RECOGNIZEME_MODEL_BUNDLE="/Applications/RecognizeMe.app/Contents/Resources"
fi
if [ -n "${RECOGNIZEME_MODEL_BUNDLE:-}" ]; then
    echo "==> Model bundle for A13/A14: $RECOGNIZEME_MODEL_BUNDLE"
    export RECOGNIZEME_MODEL_BUNDLE
fi

echo "==> Running prompt authenticator checks..."
"$BIN"
