#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Runs every authorization-prompt check that can be executed on a developer machine without
# building the app bundle:
#   1. code-signature requirements vs the real macOS binaries,
#   2. HUD drawing (offscreen render, three states),
#   3. HUD panel behaviour in the live window server,
#   4. the P1-P45 policy/checker/monitor/injector/coordinator suite,
#   5. the production prompt authenticator (real class, no camera, no models).
#
# Usage: bash Tools/AuthorizationPromptVerification/run_all.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
failures=0

run_step() {
    local title="$1"; shift
    echo
    echo "############ $title"
    if "$@"; then
        echo "---- OK: $title"
    else
        echo "---- FAILED: $title"
        failures=$((failures + 1))
    fi
}

run_step "Trust anchors vs real macOS binaries" \
    bash "$ROOT/Tools/AuthorizationPromptVerification/check_trust_anchors.sh"
run_step "HUD drawing (offscreen render)" \
    bash "$ROOT/Tools/AuthorizationPromptVerification/run_render_hud.sh" "$ROOT/build"
run_step "HUD panel in the window server" \
    bash "$ROOT/Tools/AuthorizationPromptVerification/run_verify_hud_panel.sh"
run_step "Authorization-prompt verification suite (P1-P45)" \
    bash "$ROOT/Tools/AuthorizationPromptVerification/run_verify_authorization_prompt.sh"
run_step "Production prompt authenticator (A1-A14)" \
    bash "$ROOT/Tools/AuthorizationPromptVerification/run_verify_prompt_authenticator.sh"

echo
if [ "$failures" -eq 0 ]; then
    echo "ALL AUTHORIZATION-PROMPT CHECKS PASSED."
    exit 0
fi

echo "$failures authorization-prompt check group(s) FAILED."
exit 1
