#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Runs every check in this repository that works on a developer machine without building the app
# bundle (the Xcode 27 project format is not readable by older toolchains, and the live
# authorization dialog needs Accessibility permission plus a signed build).
#
# Usage: bash Tools/run_all_checks.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

failures=0
declare -a results=()

run_step() {
    local title="$1"; shift
    echo
    echo "############ $title"
    if "$@"; then
        results+=("OK      $title")
    else
        results+=("FAILED  $title")
        failures=$((failures + 1))
    fi
}

# Source type checks. The flags mirror the project's build settings: SWIFT_VERSION=6.0,
# SWIFT_DEFAULT_ACTOR_ISOLATION=MainActor, SWIFT_UPCOMING_FEATURE_MEMBER_IMPORT_VISIBILITY=YES and
# SWIFT_APPROACHABLE_CONCURRENCY=YES (NonisolatedNonsendingByDefault + InferIsolatedConformances).
run_step "Typecheck app sources (RecognizeMe, Shared, Settings)" bash -c '
    FILES=$(find RecognizeMe RecognizeMeShared RecognizeMeSettings -name "*.swift" \
        | grep -v "RecognizeMeApp.swift" | grep -v "SparkleUpdateController.swift")
    errors=$(xcrun swiftc -typecheck -swift-version 6 -default-isolation=MainActor \
        -enable-upcoming-feature MemberImportVisibility \
        -enable-upcoming-feature NonisolatedNonsendingByDefault \
        -enable-upcoming-feature InferIsolatedConformances \
        -target arm64-apple-macos15.0 $FILES 2>&1 | grep -cE "error:|warning:")
    echo "diagnostics: $errors"
    [ "$errors" -eq 0 ]
'
run_step "Localization (40 languages)" python3 Tools/verify_localization.py

# Feature suites.
run_step "Authorization prompts (trust anchors, HUD, P1-P45, A1-A14)" \
    bash Tools/AuthorizationPromptVerification/run_all.sh
run_step "Lock-screen unlock gate (regression)" \
    bash Tools/UnlockGateVerification/run_verify_unlock_gate.sh
run_step "Template evolution" \
    bash Tools/TemplateEvolutionVerification/run_verify_evolution.sh
run_step "Core security" \
    bash Tools/CoreSecurityVerification/run_verify_core_security.sh
run_step "Anti-spoof grayscale equivalence" \
    bash Tools/AntiSpoofVerification/run_verify_gray_equivalence.sh
run_step "Anti-spoof provider compiles (live T1-T5 needs OOD frames)" \
    bash Tools/AntiSpoofVerification/run_verify_antispoof.sh
run_step "PAM module for sudo (policy PA1-PA14, C module builds clean)" \
    bash Tools/PAM/run_verify_pam_policy.sh
run_step "PAM module wire protocol (stub socket, W1-W9)" \
    bash Tools/PAM/run_verify_pam_wire.sh
run_step "PAM IPC guard (unsigned peer cannot obtain allow)" \
    bash Tools/PAM/run_verify_pam_ipc_guard.sh

# A checkout that never ran "git lfs pull" keeps ~128-byte pointer files instead of model content.
# The face model then fails to load at runtime ("Compile the model with Xcode or MLModel.compileModel"),
# which surfaces only as an unhelpful "couldn't recognise the face" during enrollment, so the pointers
# are checked explicitly here instead of being mentioned in a note.
run_step "Bundled model integrity (no Git LFS pointers)" bash -c '
    hits=$(grep -rl --binary-files=text "^version https://git-lfs.github.com/spec/v1" \
        Resources/Models Models/AntiSpoofLiveness 2>/dev/null || true)
    if [ -n "$hits" ]; then
        echo "Git LFS pointer files found where model content is required:"
        echo "$hits" | sed "s/^/  /"
        echo "run: git lfs pull && git submodule update --init --recursive"
        exit 1
    fi
    echo "no Git LFS placeholders in the model directories"
'

echo
echo "================ SUMMARY ================"
for line in "${results[@]}"; do
    echo "  $line"
done

# Informational: the checks above are code-level and pass without bundled models, but a build from a
# checkout whose Git LFS content was never pulled cannot recognise anything at runtime.
weights="Resources/Models/FacePrintArcFace.mlmodelc/weights/weight.bin"
if [ -f "$weights" ]; then
    weight_bytes=$(wc -c <"$weights" | tr -d ' ')
    if [ "$weight_bytes" -lt 100000 ]; then
        echo "  NOTE    Face weights are ${weight_bytes} bytes — a Git LFS pointer, run 'git lfs pull' before building"
    else
        echo "  NOTE    Face weights present (${weight_bytes} bytes)"
    fi
else
    echo "  NOTE    Face weights missing — recognition will fail at runtime"
fi
if [ -d "Models/AntiSpoofLiveness" ] && [ -n "$(ls -A Models/AntiSpoofLiveness 2>/dev/null)" ]; then
    echo "  NOTE    Anti-spoof submodule present"
else
    echo "  NOTE    Anti-spoof submodule empty — run 'git submodule update --init --recursive' before building"
fi

if [ "$failures" -eq 0 ]; then
    echo "ALL OFFLINE CHECKS PASSED."
    exit 0
fi

echo "$failures check group(s) FAILED."
exit 1
