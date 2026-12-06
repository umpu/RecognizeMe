#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Compiles and executes the standalone authorization-prompt (P1-P19) verification suite.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-auth-prompt-build.XXXXXXXXXX")"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

BIN="$WORK_DIR/verify_authorization_prompt"

echo "==> Compiling verify_authorization_prompt (with -warnings-as-errors)..."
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
    "$ROOT/RecognizeMeShared/SharedUtilities.swift" \
    "$ROOT/RecognizeMeShared/AntiSpoofModelManifest.swift" \
    "$ROOT/RecognizeMeShared/Localization.swift" \
    "$ROOT/RecognizeMeShared/RecognizeMeSettingsStore.swift" \
    "$ROOT/RecognizeMeShared/RecognizeMeCommandIPC.swift" \
    "$ROOT/RecognizeMeShared/PAMPeerIdentity.swift" \
    "$ROOT/RecognizeMeShared/FaceGlyphPaths.swift" \
    "$ROOT/RecognizeMeShared/UniformCubicBSpline.swift" \
    "$ROOT/RecognizeMe/FaceGlyph/FaceGlyphView.swift" \
    "$ROOT/RecognizeMe/Tutorial/TutorialLayoutConstants.swift" \
    "$ROOT/RecognizeMe/Tutorial/TutorialStrings.swift" \
    "$ROOT/RecognizeMe/Capture/CaptureModels.swift" \
    "$ROOT/RecognizeMe/Capture/Engine/AmbientLightSensorReader.swift" \
    "$ROOT/RecognizeMe/Capture/Engine/FaceCaptureTypes.swift" \
    "$ROOT/RecognizeMe/Capture/Engine/PoseBucketClassifier.swift" \
    "$ROOT/RecognizeMe/Tutorial/CAPackageBridge.swift" \
    "$ROOT/RecognizeMe/Notch/NotchPanelShape.swift" \
    "$ROOT/RecognizeMe/Notch/NotchScreenGeometry.swift" \
    "$ROOT/RecognizeMe/LockScreen/BiometricCarouselTiming.swift" \
    "$ROOT/RecognizeMe/LockScreen/LAUIBreathingEngine.swift" \
    "$ROOT/RecognizeMe/LockScreen/LAUIShakeAnimationBuilder.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenAnimationEngine.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenCAGlyphViews.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenCAGlyphViews+Deterministic.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenIslandController.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenIslandPanelController.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenIslandViews.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenNotchGeometry.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenSessionMonitor.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenSoundFeedback.swift" \
    "$ROOT/RecognizeMe/LockScreen/LockScreenSpaceManager.swift" \
    "$ROOT/RecognizeMe/LockScreen/SkyLightSpaceBridge.swift" \
    "$ROOT/RecognizeMe/Pipeline/Models/FacePrintTypes.swift" \
    "$ROOT/RecognizeMe/Pipeline/Models/FaceAligner.swift" \
    "$ROOT/RecognizeMe/Pipeline/Models/ArcFaceCoreMLProvider.swift" \
    "$ROOT/RecognizeMe/Pipeline/AntiSpoofing/AntiSpoofingSlot.swift" \
    "$ROOT/RecognizeMe/Pipeline/AntiSpoofing/AntiSpoofCoreMLProvider.swift" \
    "$ROOT/RecognizeMe/Pipeline/Calibration/ProbabilityCalibrator.swift" \
    "$ROOT/RecognizeMe/Pipeline/Boundary/AdjudicationBoundary.swift" \
    "$ROOT/RecognizeMe/Pipeline/Adjudication/EscrowSecretVault.swift" \
    "$ROOT/RecognizeMe/Pipeline/Adjudication/TemplateVault.swift" \
    "$ROOT/RecognizeMe/Pipeline/Adjudication/TemplateEvolutionAlgorithms.swift" \
    "$ROOT/RecognizeMe/Pipeline/Adjudication/UnlockAdjudicator.swift" \
    "$ROOT/RecognizeMe/Pipeline/Matching/IdentityMatcher.swift" \
    "$ROOT/RecognizeMe/Pipeline/Matching/DualVerdictCoordinator.swift" \
    "$ROOT/RecognizeMe/Pipeline/Sessions/AuthenticationSession.swift" \
    "$ROOT/RecognizeMe/Pipeline/Sessions/EnrollmentSession.swift" \
    "$ROOT/RecognizeMe/Agent/PasswordPromptPolicy.swift" \
    "$ROOT/RecognizeMe/Agent/PasswordPromptMonitor.swift" \
    "$ROOT/RecognizeMe/Agent/AuthorizationPromptHUD.swift" \
    "$ROOT/RecognizeMe/Agent/AuthorizationPromptCoordinator.swift" \
    "$ROOT/RecognizeMe/Agent/LockScreenUnlockGate.swift" \
    "$ROOT/RecognizeMe/Agent/LockScreenPasswordInjector.swift" \
    "$ROOT/Tools/SharedTestSupport/InMemoryTestKeyStore.swift" \
    "$ROOT/Tools/AuthorizationPromptVerification/AuthorizationPromptTestDoubles.swift" \
    "$ROOT/Tools/AuthorizationPromptVerification/verify_authorization_prompt.swift" \
    -o "$BIN"

echo "==> Running P1-P19 authorization-prompt verification suite..."
"$BIN"
