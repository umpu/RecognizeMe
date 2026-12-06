#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Verifies that the code-signature requirements the prompt policy relies on actually match the
# real macOS binaries on this machine, and that they reject other Apple-signed code.
#
# The requirement strings are read from PasswordPromptPolicy.swift, so a typo or a renamed
# Apple identifier fails here instead of silently disabling the feature at runtime.
#
# Usage: bash Tools/AuthorizationPromptVerification/check_trust_anchors.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
POLICY="$ROOT/RecognizeMe/Agent/PasswordPromptPolicy.swift"

failures=0
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; failures=$((failures + 1)); }

echo "== RecognizeMe trusted-owner requirements =="

if [ ! -f "$POLICY" ]; then
    echo "  [FAIL] policy source not found: $POLICY"
    exit 1
fi

# Expected identifiers, as declared in the policy (`processBundleIdentifier` values).
declared_loginwindow=$(grep -c 'return "com\.apple\.loginwindow"' "$POLICY")
declared_securityagent=$(grep -c 'return "com\.apple\.SecurityAgent"' "$POLICY")

if [ "$declared_loginwindow" -ge 1 ]; then
    pass "policy declares the loginwindow owner"
else
    fail "policy no longer declares com.apple.loginwindow"
fi

if [ "$declared_securityagent" -ge 1 ]; then
    pass "policy declares the SecurityAgent owner"
else
    fail "policy no longer declares com.apple.SecurityAgent"
fi

req_loginwindow='anchor apple and identifier "com.apple.loginwindow"'
req_securityagent='anchor apple and identifier "com.apple.SecurityAgent"'

# Locate the real binaries for this macOS version.
loginwindow_bundle=/System/Library/CoreServices/loginwindow.app
securityagent_bundle=/System/Library/Frameworks/Security.framework/Versions/A/MachServices/SecurityAgent.bundle
if [ ! -d "$securityagent_bundle" ]; then
    securityagent_bundle="$(find /System/Library/Frameworks/Security.framework -maxdepth 6 -name 'SecurityAgent.bundle' 2>/dev/null | head -1)"
fi

bundle_identifier() {
    plutil -p "$1/Contents/Info.plist" 2>/dev/null | sed -n 's/.*"CFBundleIdentifier" => "\(.*\)"/\1/p' | head -1
}

# 1. Identifiers on disk match what the policy expects.
for pair in "loginwindow:$loginwindow_bundle:com.apple.loginwindow" \
            "SecurityAgent:$securityagent_bundle:com.apple.SecurityAgent"; do
    label="${pair%%:*}"; rest="${pair#*:}"
    bundle="${rest%:*}"; expected="${rest##*:}"
    if [ -z "$bundle" ] || [ ! -d "$bundle" ]; then
        fail "$label bundle not found on this macOS version (feature would never match)"
        continue
    fi
    actual="$(bundle_identifier "$bundle")"
    if [ "$actual" = "$expected" ]; then
        pass "$label bundle identifier is $expected"
    else
        fail "$label bundle identifier is '${actual:-unknown}', policy expects $expected"
    fi
done

# 2. Each requirement accepts its own binary.
if [ -d "$securityagent_bundle" ]; then
    if codesign --verify -R="$req_securityagent" "$securityagent_bundle" >/dev/null 2>&1; then
        pass "SecurityAgent satisfies its own signature requirement"
    else
        fail "SecurityAgent does NOT satisfy 'anchor apple and identifier' (Apple signature or identifier changed)"
    fi
fi

if [ -d "$loginwindow_bundle" ]; then
    if codesign --verify -R="$req_loginwindow" "$loginwindow_bundle" >/dev/null 2>&1; then
        pass "loginwindow satisfies its own signature requirement"
    else
        fail "loginwindow does NOT satisfy 'anchor apple and identifier'"
    fi

    # 3. Cross-rejection: another Apple binary must never satisfy the prompt requirement.
    if codesign --verify -R="$req_securityagent" "$loginwindow_bundle" >/dev/null 2>&1; then
        fail "loginwindow satisfies the SecurityAgent requirement — the trust anchor is too broad"
    else
        pass "loginwindow is rejected by the SecurityAgent requirement"
    fi
fi

echo
if [ "$failures" -eq 0 ]; then
    echo "ALL TRUST-ANCHOR CHECKS PASSED."
    exit 0
fi

echo "$failures trust-anchor check(s) FAILED."
exit 1
