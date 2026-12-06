// SPDX-License-Identifier: GPL-3.0-only
//
//  verify_authorization_prompt.swift
//  RecognizeMe
//
//  Standalone verification suite (P1-P19) for face-driven password injection into
//  macOS authorization prompts (`com.apple.SecurityAgent`) while the session is unlocked:
//    - P1-P6  `PasswordPromptPolicy` decision matrix (trusted owner x lock state x setting).
//    - P7-P10 `SystemPasswordFocusChecker` trusted-owner / frontmost enforcement.
//    - P11-P13 `LockScreenPasswordInjector` authorization-prompt target (no Lock UI prep).
//    - P14-P18 `PasswordPromptMonitor` appear/dismiss state machine.
//    - P19    settings round-trip for `promptAuthEnabled`.
//

import CoreGraphics
import Foundation
import QuartzCore
import Synchronization

// MARK: - Verification Runner

private struct AuthorizationPromptVerificationRunner {
    private var passCount = 0
    private var failures: [String] = []
    private var currentSection = ""

    mutating func section(_ name: String) {
        currentSection = name
    }

    mutating func check(_ name: String, _ condition: Bool, _ detail: String = "") {
        if condition {
            passCount += 1
            print("  [PASS] \(name)")
        } else {
            let suffix = detail.isEmpty ? "" : " — \(detail)"
            failures.append("\(currentSection): \(name)\(suffix)")
            print("  [FAIL] \(name)\(suffix)")
        }
    }

    mutating func finish() -> Int32 {
        print("\n=== Summary: \(passCount) passed, \(failures.count) failed ===")
        if failures.isEmpty {
            print("ALL AUTHORIZATION-PROMPT VERIFICATION CHECKS PASSED.")
            return 0
        }
        for failure in failures {
            print("  - \(failure)")
        }
        return 1
    }
}

// MARK: - P1-P6: PasswordPromptPolicy Decision Matrix

private func verifyPolicyMatrix(_ runner: inout AuthorizationPromptVerificationRunner) {
    runner.section("P1-P6 PasswordPromptPolicy")

    // P1: Locked session with the loginwindow owner keeps the existing lock-screen path.
    runner.check(
        "P1 Locked session + loginwindow owner -> allow(.lockScreen)",
        PasswordPromptPolicy(promptAuthEnabled: false).decide(owner: .lockScreen, sessionLocked: true)
            == .allow(.lockScreen)
    )

    // P2: Unlocked session with an enabled setting and the SecurityAgent owner is the new path.
    runner.check(
        "P2 Unlocked session + SecurityAgent + enabled -> allow(.authorizationPrompt)",
        PasswordPromptPolicy(promptAuthEnabled: true).decide(owner: .securityAgent, sessionLocked: false)
            == .allow(.authorizationPrompt)
    )

    // P3: The feature is opt-in; a disabled setting must never authorize a prompt.
    runner.check(
        "P3 Unlocked session + SecurityAgent + disabled -> deny(.promptsDisabled)",
        PasswordPromptPolicy(promptAuthEnabled: false).decide(owner: .securityAgent, sessionLocked: false)
            == .deny(.promptsDisabled),
        "got \(PasswordPromptPolicy(promptAuthEnabled: false).decide(owner: .securityAgent, sessionLocked: false))"
    )

    // P4: While the screen is locked only the lock-screen UI may receive the password.
    runner.check(
        "P4 Locked session + SecurityAgent owner -> deny(.screenLocked)",
        PasswordPromptPolicy(promptAuthEnabled: true).decide(owner: .securityAgent, sessionLocked: true)
            == .deny(.screenLocked)
    )

    // P5: An unlocked session must never be unlocked through the lock-screen owner.
    runner.check(
        "P5 Unlocked session + loginwindow owner -> deny(.screenUnlocked)",
        PasswordPromptPolicy(promptAuthEnabled: true).decide(owner: .lockScreen, sessionLocked: false)
            == .deny(.screenUnlocked)
    )

    // P6: No trusted owner resolved (unknown process / unreadable signature) is a hard denial.
    runner.check(
        "P6 Missing trusted owner -> deny(.ownerMissing)",
        PasswordPromptPolicy(promptAuthEnabled: true).decide(owner: nil, sessionLocked: false)
            == .deny(.ownerMissing)
    )

    // P6b: Owner requirements are exact Apple code-signature expressions (no wildcard fallback).
    runner.check(
        "P6b SecRequirement expressions pin Apple identifiers",
        PasswordPromptOwner.lockScreen.secRequirementExpression == #"anchor apple and identifier "com.apple.loginwindow""#
            && PasswordPromptOwner.securityAgent.secRequirementExpression == #"anchor apple and identifier "com.apple.SecurityAgent""#
    )
}

// MARK: - P7-P13: SystemPasswordFocusChecker Trusted Owner Enforcement

/// Convenience builder for the pure focus-evaluation surface so each case states only
/// the fact under test.
private func evaluateFocus(
    lockedSessionRequired: Bool = true,
    sessionLocked: Bool = true,
    allowsAuthorizationPrompts: Bool = false,
    ownerPID: pid_t = 4242,
    owner: PasswordPromptOwner? = .lockScreen,
    frontmost: Bool = true,
    secureField: Bool = true,
    enabled: Bool = true,
    characterCount: Int? = 0,
    requireEmptyField: Bool = true,
    maxAllowedExistingCharacters: Int = 0,
    allowSelfProcess: Bool = false
) -> PasswordFocusCheckResult {
    SystemPasswordFocusChecker.evaluateFocus(
        isAccessibilityTrusted: true,
        requireLockedSession: lockedSessionRequired,
        sessionLocked: sessionLocked,
        allowsAuthorizationPrompts: allowsAuthorizationPrompts,
        allowSelfProcess: allowSelfProcess,
        selfPID: 999,
        ownerPID: ownerPID,
        owner: owner,
        isFrontmostOwner: frontmost,
        isSecureField: secureField,
        isEnabled: enabled,
        characterCount: characterCount,
        requireEmptyField: requireEmptyField,
        maxAllowedExistingCharacters: maxAllowedExistingCharacters
    )
}

/// Reason-only accessor: production verdicts carry a secret-free `detail` string for logs,
/// so assertions compare the denial reason and ignore that diagnostic text.
private extension PasswordFocusCheckResult {
    var denialReason: PasswordFocusFailureReason? {
        if case .notFocused(let reason, _) = self { return reason }
        return nil
    }
}

private func verifyFocusChecker(_ runner: inout AuthorizationPromptVerificationRunner) {
    runner.section("P7-P13 SystemPasswordFocusChecker")

    // P7: Lock-screen path is untouched — loginwindow + locked session is still accepted.
    runner.check(
        "P7 Lock screen + loginwindow owner -> focusedSecureField",
        evaluateFocus() == .focusedSecureField(ownerPID: 4242)
    )

    // P8: Unlocked desktop + SecurityAgent frontmost + opted in -> accepted.
    runner.check(
        "P8 Unlocked + SecurityAgent frontmost + enabled -> focusedSecureField",
        evaluateFocus(
            lockedSessionRequired: false,
            sessionLocked: false,
            allowsAuthorizationPrompts: true,
            owner: .securityAgent
        ) == .focusedSecureField(ownerPID: 4242)
    )

    // P9: A background SecurityAgent window must never receive the password.
    runner.check(
        "P9 Unlocked + SecurityAgent not frontmost -> focusedElementNotFrontmost",
        evaluateFocus(
            lockedSessionRequired: false,
            sessionLocked: false,
            allowsAuthorizationPrompts: true,
            owner: .securityAgent,
            frontmost: false
        ).denialReason == .focusedElementNotFrontmost
    )

    // P10: Without the setting, the checker alone must refuse authorization prompts.
    runner.check(
        "P10 Unlocked + SecurityAgent + setting off -> focusedElementNotTrustedPrompt",
        evaluateFocus(
            lockedSessionRequired: false,
            sessionLocked: false,
            allowsAuthorizationPrompts: false,
            owner: .securityAgent
        ).denialReason == .focusedElementNotTrustedPrompt
    )

    // P11: Lock screen still rejects SecurityAgent — no widening of the original gate.
    runner.check(
        "P11 Locked session + SecurityAgent owner -> focusedElementNotLoginWindow",
        evaluateFocus(owner: .securityAgent).denialReason == .focusedElementNotLoginWindow
    )

    // P12: A third-party (unresolvable) owner is refused in prompt mode.
    runner.check(
        "P12 Unlocked + unknown owner -> focusedElementNotTrustedPrompt",
        evaluateFocus(
            lockedSessionRequired: false,
            sessionLocked: false,
            allowsAuthorizationPrompts: true,
            owner: nil
        ).denialReason == .focusedElementNotTrustedPrompt
    )

    // P13: The remaining fail-closed guards still short-circuit before the owner check.
    runner.check(
        "P13a Plain text field refused",
        evaluateFocus(secureField: false).denialReason == .focusedElementNotSecureTextField
    )
    runner.check(
        "P13b Disabled field refused",
        evaluateFocus(enabled: false).denialReason == .focusedElementDisabled
    )
    runner.check(
        "P13c Manual typing refused",
        evaluateFocus(characterCount: 3).denialReason == .userAlreadyTyping
    )
    runner.check(
        "P13d Self process refused",
        evaluateFocus(ownerPID: 999).denialReason == .focusedElementOwnedBySelf
    )
    runner.check(
        "P13e Unlocked session in lock-screen mode refused",
        evaluateFocus(sessionLocked: false).denialReason == .sessionNotLocked
    )
}


// MARK: - P14-P18: LockScreenPasswordInjector Target Regimes

private func verifyInjectorTargets(_ runner: inout AuthorizationPromptVerificationRunner) async {
    runner.section("P14-P18 LockScreenPasswordInjector")

    let vault = EscrowSecretVault(
        service: "ryo.RecognizeMe.test.authPrompt.\(UUID().uuidString)",
        account: "ephemeral.test.prompt"
    )
    let secret = "PromptPass42!"
    do {
        try vault.storeSecret(Data(secret.utf8), label: "RecognizeMe Ephemeral Prompt Test")
    } catch {
        runner.check("P14 Ephemeral Keychain setup", false, "error=\(error)")
        return
    }
    defer { vault.clearSecret() }

    func makeInjector(
        state: PromptTestFocusState,
        poster: PromptTestKeystrokePoster
    ) -> LockScreenPasswordInjector {
        let checker = PromptTestFocusChecker(state: state)
        return LockScreenPasswordInjector(
            escrowVault: vault,
            focusCheckerFactory: { _ in checker },
            eventPoster: poster,
            interCharacterDelayMilliseconds: 0,
            preReturnDelayMilliseconds: 0,
            postWakeSettleMilliseconds: 0,
            initialLockUISettleMilliseconds: 0,
            revealPasswordFieldBeforeTyping: true,
            revealFieldSettleMilliseconds: 0,
            postDeleteSettleMilliseconds: 0
        )
    }

    func makeReceipt() -> UnlockAuthorizationReceipt {
        UnlockAuthorizationReceipt(
            receiptID: UUID(),
            operationID: UUID(),
            userID: UUID(),
            issuedAt: Date(),
            escrowKeyTag: vault.escrowKeyTag
        )
    }

    // P14: Authorization prompt injects the secret with no lock-screen choreography at all:
    // no ScreenSaver wake event and no hidden-field reveal character.
    do {
        let state = PromptTestFocusState()
        let poster = PromptTestKeystrokePoster(state: state)
        let adjudicator = PromptTestAdjudicator()
        let injector = makeInjector(state: state, poster: poster)
        let receipt = makeReceipt()
        await adjudicator.recordUnlocked(receipt)

        let outcome = await injector.redeemAndInject(
            receipt: receipt,
            adjudicator: adjudicator,
            target: .authorizationPrompt
        )
        let injected: Bool
        if case .injected = outcome { injected = true } else { injected = false }
        runner.check(
            "P14 Prompt target injects secret without wake/reveal",
            injected
                && poster.submittedText == secret
                && state.wakeCalls == 0
                && poster.recordedEvents.first == "CHAR:P",
            "outcome=\(outcome) wake=\(state.wakeCalls) first=\(poster.recordedEvents.first ?? "nil")"
        )
    }

    // P15: Focus lost mid-typing (dialog dismissed / another window raised) aborts with no extra characters.
    do {
        let state = PromptTestFocusState()
        state.loseFocusAfterTypedCharacters = 2
        let poster = PromptTestKeystrokePoster(state: state)
        let adjudicator = PromptTestAdjudicator()
        let injector = makeInjector(state: state, poster: poster)
        let receipt = makeReceipt()
        await adjudicator.recordUnlocked(receipt)

        let outcome = await injector.redeemAndInject(
            receipt: receipt,
            adjudicator: adjudicator,
            target: .authorizationPrompt
        )
        let abortedDuringInjection: Bool
        if case .aborted(.focusLostDuringInjection) = outcome { abortedDuringInjection = true } else { abortedDuringInjection = false }
        runner.check(
            "P15 Prompt target aborts on focus loss with exactly 2 characters",
            abortedDuringInjection && poster.typedText.count == 2 && poster.submittedText == nil,
            "outcome=\(outcome) typed=\(poster.typedText.count)"
        )
    }

    // P16: Manual typing already in the field at injection time is never overwritten.
    do {
        let state = PromptTestFocusState()
        for _ in 0..<3 { state.recordTypedCharacter() }
        let poster = PromptTestKeystrokePoster(state: state)
        let adjudicator = PromptTestAdjudicator()
        let injector = makeInjector(state: state, poster: poster)
        let receipt = makeReceipt()
        await adjudicator.recordUnlocked(receipt)

        let outcome = await injector.redeemAndInject(
            receipt: receipt,
            adjudicator: adjudicator,
            target: .authorizationPrompt
        )
        let abortedUserTyping: Bool
        if case .aborted(.userAlreadyTyping) = outcome { abortedUserTyping = true } else { abortedUserTyping = false }
        runner.check(
            "P16 Prompt target refuses a non-empty field",
            abortedUserTyping && poster.recordedEvents.isEmpty,
            "outcome=\(outcome) events=\(poster.recordedEvents)"
        )
    }

    // P17: A physical key press after the dialog appeared counts as manual input and cancels injection.
    do {
        let state = PromptTestFocusState()
        state.hardwareKeyDownAfterReference = true
        let poster = PromptTestKeystrokePoster(state: state)
        let adjudicator = PromptTestAdjudicator()
        let injector = makeInjector(state: state, poster: poster)
        let receipt = makeReceipt()
        await adjudicator.recordUnlocked(receipt)

        let outcome = await injector.redeemAndInject(
            receipt: receipt,
            adjudicator: adjudicator,
            target: .authorizationPrompt,
            typingGuardReferenceMediaTime: CACurrentMediaTime()
        )
        let abortedUserTyping: Bool
        if case .aborted(.userAlreadyTyping) = outcome { abortedUserTyping = true } else { abortedUserTyping = false }
        runner.check(
            "P17 Prompt target refuses after a physical key press",
            abortedUserTyping && poster.recordedEvents.isEmpty,
            "outcome=\(outcome) events=\(poster.recordedEvents)"
        )
    }

    // P18: Lock-screen behaviour is unchanged — ScreenSaver wake and hidden-field reveal still run.
    do {
        let state = PromptTestFocusState()
        let poster = PromptTestKeystrokePoster(state: state)
        let adjudicator = PromptTestAdjudicator()
        let injector = makeInjector(state: state, poster: poster)
        let receipt = makeReceipt()
        await adjudicator.recordUnlocked(receipt)

        let outcome = await injector.redeemAndInject(
            receipt: receipt,
            adjudicator: adjudicator,
            target: .lockScreen
        )
        let injected: Bool
        if case .injected = outcome { injected = true } else { injected = false }
        runner.check(
            "P18 Lock-screen target still wakes ScreenSaver and reveals the field",
            injected
                && state.wakeCalls >= 1
                && poster.recordedEvents.contains("CHAR:a")
                && poster.submittedText == secret,
            "outcome=\(outcome) wake=\(state.wakeCalls) first=\(poster.recordedEvents.first ?? "nil")"
        )
    }
}


// MARK: - P19-P25: PasswordPromptMonitor

@MainActor
private func verifyMonitor(_ runner: inout AuthorizationPromptVerificationRunner) async {
    runner.section("P19-P25 PasswordPromptMonitor")

    let environment = PromptTestMonitorEnvironment()
    let prober = PromptTestProber()
    let monitor = PasswordPromptMonitor(
        policyProvider: { environment.policyEnabled },
        sessionLockedProvider: { environment.sessionLocked },
        prober: prober,
        pollInterval: .milliseconds(10),
        onAppeared: { environment.appeared.append($0) },
        onDismissed: { environment.dismissed.append($0) }
    )

    // P19: first observation of a trusted prompt publishes exactly one appearance.
    prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
    await monitor.poll()
    runner.check("P19 Prompt appearance published once", environment.appeared.count == 1)

    // P20: repeated polls of the same focused window never re-publish.
    await monitor.poll()
    await monitor.poll()
    runner.check("P20 Stable prompt does not re-publish", environment.appeared.count == 1)

    // P21: losing the prompt dismisses the same identity.
    prober.set(.none)
    await monitor.poll()
    runner.check(
        "P21 Prompt dismissal carries the appeared identity",
        environment.dismissed.count == 1 && environment.dismissed.first == environment.appeared.first?.promptID
    )

    // P22: with the setting off the monitor publishes nothing at all.
    environment.policyEnabled = false
    prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
    await monitor.poll()
    runner.check("P22 Disabled setting publishes nothing", environment.appeared.count == 1)

    // P23: a locked session is owned by the lock-screen path.
    environment.policyEnabled = true
    environment.sessionLocked = true
    await monitor.poll()
    runner.check("P23 Locked session publishes nothing", environment.appeared.count == 1)

    // P24: a different dialog process is a new prompt with a new identity.
    environment.sessionLocked = false
    prober.set(.prompt(owner: .securityAgent, ownerPID: 777))
    await monitor.poll()
    runner.check(
        "P24 New dialog process yields a new prompt identity",
        environment.appeared.count == 2
            && environment.dismissed.count == 1
            && environment.appeared[1].promptID != environment.appeared[0].promptID
    )

    // P25: an unavailable Accessibility layer is not an appearance and clears the active prompt.
    prober.set(.unavailable)
    await monitor.poll()
    runner.check(
        "P25 Unavailable probe dismisses without publishing",
        environment.appeared.count == 2 && monitor.activePrompt == nil && environment.dismissed.count == 2
    )

    // P26: a non-SecurityAgent owner (lock-screen UI while unlocked) is ignored.
    prober.set(.prompt(owner: .lockScreen, ownerPID: 501))
    await monitor.poll()
    runner.check("P26 Lock-screen owner ignored on the desktop", environment.appeared.count == 2)
}


// MARK: - P27: Persisted Setting

private func verifySettings(_ runner: inout AuthorizationPromptVerificationRunner) {
    runner.section("P27 Settings")

    let defaults = RecognizeMeSettings()
    runner.check("P27a Default is off", defaults.promptAuthEnabled == false)

    var enabled = RecognizeMeSettings()
    enabled.promptAuthEnabled = true
    let encoder = JSONEncoder()
    let decoder = JSONDecoder()
    var roundTripped = false
    if let data = try? encoder.encode(enabled),
       let decoded = try? decoder.decode(RecognizeMeSettings.self, from: data) {
        roundTripped = decoded.promptAuthEnabled
    }
    runner.check("P27b Encode/decode round-trip keeps the switch", roundTripped)

    let legacy = Data(#"{"schemaVersion":1,"agentEnabled":true,"delayUnlockAfterLock":true,"maxFailedAttempts":5,"templateEvolutionEnabled":true,"idleTimeoutSeconds":120,"reauthTimeoutSeconds":0,"updatedAtISO8601":"2026-01-01T00:00:00Z"}"#.utf8)
    let legacyDecoded = try? decoder.decode(RecognizeMeSettings.self, from: legacy)
    runner.check(
        "P27c Legacy settings decode to off",
        legacyDecoded?.promptAuthEnabled == false && legacyDecoded?.agentEnabled == true
    )

    // P27d: whichever path loads the file, the clamp pass must not silently switch the feature off.
    var sanitized = RecognizeMeSettings()
    sanitized.promptAuthEnabled = true
    sanitized.sanitize()
    runner.check("P27d Sanitizing keeps the switch on", sanitized.promptAuthEnabled == true)

    // P27e: the pane compares settings for change detection, so the field must participate in it.
    var changed = RecognizeMeSettings()
    let before = changed
    changed.promptAuthEnabled = true
    runner.check(
        "P27e Switch participates in content comparison",
        !changed.isContentEquivalent(to: before) && changed != before
    )
}

// MARK: - P28-P35: AuthorizationPromptCoordinator

@MainActor
private func makePromptCoordinator(
    hud: PromptTestHUD,
    authenticator: PromptTestAuthenticator,
    injector: PromptTestInjector,
    prober: PromptTestProber,
    environment: PromptTestMonitorEnvironment,
    verdictDisplay: Duration = .milliseconds(60)
) -> AuthorizationPromptCoordinator {
    AuthorizationPromptCoordinator(
        authenticator: authenticator,
        injector: injector,
        hud: hud,
        prober: prober,
        pollInterval: .milliseconds(5),
        verdictDisplayDuration: verdictDisplay,
        isEnabled: { environment.policyEnabled },
        sessionLocked: { environment.sessionLocked }
    )
}

@MainActor
private func verifyCoordinator(_ runner: inout AuthorizationPromptVerificationRunner) async {
    runner.section("P28-P35 AuthorizationPromptCoordinator")

    // P28: appearance -> scanning HUD -> recognition -> one redemption -> success HUD -> retired.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(
            mode: .immediate(.unlocked(PromptTestFixtures.unlockedMatchInfo()))
        )
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()

        let sawSuccess = await promptTestWait { hud.events.contains("update:success") }
        let reference = injector.referenceTimes.first ?? nil
        runner.check(
            "P28a Appearance shows HUD, authenticates once and injects once",
            sawSuccess
                && hud.presentedScanning
                && authenticator.authenticateCalls == 1
                && injector.callCount == 1,
            "events=\(hud.events) auth=\(authenticator.authenticateCalls) inject=\(injector.callCount)"
        )
        runner.check(
            "P28b Typing guard anchors to the moment the dialog appeared",
            reference != nil && reference == authenticator.referenceMediaTimes.first,
            "injectRef=\(String(describing: reference)) authRef=\(String(describing: authenticator.referenceMediaTimes.first))"
        )

        let retired = await promptTestWait { coordinator.activePromptID == nil && hud.dismissCount == 1 }
        runner.check("P28c HUD retires after the verdict is shown", retired, "events=\(hud.events)")
        coordinator.stop()
    }

    // P29: the switch is the gate — nothing happens while it is off.
    do {
        let environment = PromptTestMonitorEnvironment()
        environment.policyEnabled = false
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(
            mode: .immediate(.unlocked(PromptTestFixtures.unlockedMatchInfo()))
        )
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        _ = await promptTestWait(timeout: .milliseconds(80)) { false }
        runner.check(
            "P29 Disabled setting never opens the camera or the HUD",
            hud.events.isEmpty && authenticator.authenticateCalls == 0 && injector.callCount == 0,
            "events=\(hud.events) auth=\(authenticator.authenticateCalls)"
        )
        coordinator.stop()
    }

    // P30: a rejected face shows a failure mark and never touches the Keychain.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(mode: .immediate(.rejected(summary: "no_match")))
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        let sawFailure = await promptTestWait { hud.updatedStates == ["failure"] }
        runner.check(
            "P30 Rejected face fails closed without injection",
            sawFailure && injector.callCount == 0,
            "events=\(hud.events) inject=\(injector.callCount)"
        )
        coordinator.stop()
    }

    // P31: recognition that cannot run (no template, no model) is a failure mark, not a retry loop.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(mode: .immediate(.unavailable(detail: "no_enrolled_template")))
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        let sawFailure = await promptTestWait { hud.updatedStates == ["failure"] }
        runner.check(
            "P31 Unavailable recognition shows failure and retries nothing",
            sawFailure && authenticator.authenticateCalls == 1 && injector.callCount == 0,
            "events=\(hud.events) auth=\(authenticator.authenticateCalls)"
        )
        coordinator.stop()
    }

    // P32: an aborted injection (focus stolen, manual typing) shows failure after exactly one attempt.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(
            mode: .immediate(.unlocked(PromptTestFixtures.unlockedMatchInfo()))
        )
        let injector = PromptTestInjector(outcome: .aborted(.userAlreadyTyping))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        let sawFailure = await promptTestWait { hud.updatedStates == ["failure"] }
        runner.check(
            "P32 Aborted injection shows failure with zero retries",
            sawFailure && injector.callCount == 1,
            "events=\(hud.events) inject=\(injector.callCount)"
        )
        coordinator.stop()
    }

    // P33: the dialog disappears while recognition is still running -> attempt cancelled, secret untouched.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(mode: .parkUntilCancelled)
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        let started = await promptTestWait { authenticator.authenticateCalls == 1 }
        prober.set(.none)
        await coordinator.poll()
        let cancelled = await promptTestWait {
            authenticator.cancelCalls == 1 && coordinator.activePromptID == nil && hud.dismissCount == 1
        }
        runner.check(
            "P33 Dismissed dialog cancels the attempt before any secret leaves",
            started && cancelled && injector.callCount == 0,
            "started=\(started) cancel=\(authenticator.cancelCalls) inject=\(injector.callCount) events=\(hud.events)"
        )
        coordinator.stop()
    }

    // P34: the desktop locks while the HUD is up -> the lock screen takes over immediately.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(mode: .parkUntilCancelled)
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        _ = await promptTestWait { authenticator.authenticateCalls == 1 }
        environment.sessionLocked = true
        coordinator.handleSessionLocked()
        let cancelled = await promptTestWait {
            authenticator.cancelCalls == 1 && coordinator.activePromptID == nil && hud.dismissCount == 1
        }
        runner.check(
            "P34 Session lock drops the desktop HUD and cancels the attempt",
            cancelled && injector.callCount == 0,
            "cancel=\(authenticator.cancelCalls) events=\(hud.events)"
        )
        coordinator.stop()
    }

    // P35: a success verdict is not wiped by the dialog closing right after the secret is typed.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(
            mode: .immediate(.unlocked(PromptTestFixtures.unlockedMatchInfo()))
        )
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment,
            verdictDisplay: .milliseconds(250)
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        _ = await promptTestWait { hud.events.contains("update:success") }
        prober.set(.none)
        await coordinator.poll()
        let survived = await promptTestWait(timeout: .milliseconds(120)) {
            hud.events.contains("update:failure")
        }
        let retired = await promptTestWait { coordinator.activePromptID == nil && hud.dismissCount == 1 }
        runner.check(
            "P35 Closing dialog keeps the success mark instead of flashing failure",
            !survived
                && hud.updatedStates == ["success"]
                && retired
                && authenticator.cancelCalls == 0,
            "states=\(hud.updatedStates) cancel=\(authenticator.cancelCalls) events=\(hud.events)"
        )
        coordinator.stop()
    }

    // P36: switching the feature off while the HUD is up cancels immediately, with no lock involved.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(mode: .parkUntilCancelled)
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        _ = await promptTestWait { authenticator.authenticateCalls == 1 }
        environment.policyEnabled = false
        await coordinator.poll()
        let cancelled = await promptTestWait {
            authenticator.cancelCalls == 1 && coordinator.activePromptID == nil && hud.dismissCount == 1
        }
        runner.check(
            "P36 Turning the switch off mid-attempt cancels and hides the HUD",
            cancelled && injector.callCount == 0,
            "cancel=\(authenticator.cancelCalls) events=\(hud.events)"
        )
        coordinator.stop()
    }

    // P37: a finished prompt does not wedge the coordinator — the next dialog is a fresh attempt.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(
            mode: .immediate(.unlocked(PromptTestFixtures.unlockedMatchInfo()))
        )
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment,
            verdictDisplay: .milliseconds(30)
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        let firstRetired = await promptTestWait { coordinator.activePromptID == nil && hud.dismissCount == 1 }

        prober.set(.none)
        await coordinator.poll()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 777))
        await coordinator.poll()
        let secondRetired = await promptTestWait {
            authenticator.authenticateCalls == 2 && injector.callCount == 2 && hud.dismissCount == 2
        }
        runner.check(
            "P37 A second dialog starts a fresh attempt",
            firstRetired && secondRetired && coordinator.activePromptID == nil,
            "auth=\(authenticator.authenticateCalls) inject=\(injector.callCount) dismiss=\(hud.dismissCount) events=\(hud.events)"
        )
        coordinator.stop()
    }

    // P38: a new dialog that appears while the previous verdict is still on screen is served, not ignored.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(
            mode: .immediate(.unlocked(PromptTestFixtures.unlockedMatchInfo()))
        )
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment,
            verdictDisplay: .milliseconds(400)
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        _ = await promptTestWait { hud.events.contains("update:success") }

        // Verdict still displayed: swap the dialog identity under the coordinator.
        prober.set(.none)
        await coordinator.poll()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 777))
        await coordinator.poll()
        let servedSecond = await promptTestWait {
            authenticator.authenticateCalls == 2 && injector.callCount == 2
        }
        runner.check(
            "P38 New dialog during a displayed verdict is served immediately",
            servedSecond,
            "auth=\(authenticator.authenticateCalls) inject=\(injector.callCount) events=\(hud.events)"
        )
        coordinator.stop()
    }
}

// MARK: - P40-P45: Hardening found in review

@MainActor
private func verifyPromptHardening(_ runner: inout AuthorizationPromptVerificationRunner) async {
    runner.section("P40-P45 Prompt hardening")

    // P40: locking the session must release the capture device, even though the shared ownership rule
    // refuses to stop the feed while the session is locked (that rule protects a running lock cycle,
    // and a display-sleep lock defers that cycle until wake).
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(mode: .parkUntilCancelled)
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        _ = await promptTestWait { authenticator.authenticateCalls == 1 }

        environment.sessionLocked = true
        coordinator.handleSessionLocked()
        runner.check(
            "P40 Session lock releases the camera explicitly",
            authenticator.releaseForLockCalls == 1,
            "release=\(authenticator.releaseForLockCalls) cancel=\(authenticator.cancelCalls)"
        )

        // A second notification must not release twice.
        coordinator.handleSessionLocked()
        runner.check(
            "P40b Repeated lock notification does not release twice",
            authenticator.releaseForLockCalls == 1,
            "release=\(authenticator.releaseForLockCalls)"
        )
        coordinator.stop()
    }

    // P41: the probe must not run on the main actor — Accessibility IPC to a busy SecurityAgent would
    // otherwise freeze the HUD and the settings window exactly while a dialog is up.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        prober.blockFor = 0.30
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        let monitor = PasswordPromptMonitor(
            policyProvider: { environment.policyEnabled },
            sessionLockedProvider: { environment.sessionLocked },
            prober: prober,
            pollInterval: .milliseconds(400),
            onAppeared: { environment.appeared.append($0) },
            onDismissed: { environment.dismissed.append($0) }
        )

        let pollTask = Task { @MainActor in await monitor.poll() }
        // While the probe is parked, the main actor must stay usable.
        let hopStart = ContinuousClock.now
        try? await Task.sleep(for: .milliseconds(20))
        let hopSeconds = Double((ContinuousClock.now - hopStart).components.attoseconds) / 1e18
            + Double((ContinuousClock.now - hopStart).components.seconds)
        await pollTask.value
        runner.check(
            "P41 Blocking probe does not stall the main actor",
            hopSeconds < 0.15 && environment.appeared.count == 1,
            String(format: "mainActorHop=%.3fs appeared=%d", hopSeconds, environment.appeared.count)
        )
    }

    // P42: a probe that was still in flight when the monitor stopped must not publish afterwards.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        prober.blockFor = 0.20
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        let monitor = PasswordPromptMonitor(
            policyProvider: { environment.policyEnabled },
            sessionLockedProvider: { environment.sessionLocked },
            prober: prober,
            pollInterval: .milliseconds(400),
            onAppeared: { environment.appeared.append($0) },
            onDismissed: { environment.dismissed.append($0) }
        )

        let pollTask = Task { @MainActor in await monitor.poll() }
        // Stop only once the probe is really in flight, which is the case this check pins down.
        _ = await promptTestWait { prober.callCount == 1 }
        monitor.stop()
        await pollTask.value
        runner.check(
            "P42 Probe finishing after stop publishes nothing",
            environment.appeared.isEmpty && monitor.activePrompt == nil,
            "appeared=\(environment.appeared.count)"
        )
    }

    // P43: after the password was typed into a dialog, the same SecurityAgent must not be typed into
    // again while it is still open (a rejected password counts against the account on every retry).
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(
            mode: .immediate(.unlocked(PromptTestFixtures.unlockedMatchInfo()))
        )
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = AuthorizationPromptCoordinator(
            authenticator: authenticator,
            injector: injector,
            hud: hud,
            prober: prober,
            pollInterval: .milliseconds(400),
            verdictDisplayDuration: .milliseconds(30),
            promptReattemptCooldown: 0.5,
            isEnabled: { environment.policyEnabled },
            sessionLocked: { environment.sessionLocked }
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        let injected = await promptTestWait { injector.callCount == 1 && coordinator.activePromptID == nil }

        // The dialog stays open: focus blinks off the secure field and back.
        prober.set(.none)
        await coordinator.poll()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        let suppressed = authenticator.authenticateCalls
        runner.check(
            "P43 Same dialog is not typed into twice inside the cooldown",
            injected && suppressed == 1 && injector.callCount == 1,
            "auth=\(suppressed) inject=\(injector.callCount)"
        )

        // Several focus blinks inside the cooldown must not turn into several attempts.
        for _ in 0..<3 {
            prober.set(.none)
            await coordinator.poll()
            prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
            await coordinator.poll()
        }
        runner.check(
            "P43c Repeated focus blinks still inject only once",
            authenticator.authenticateCalls == 1 && injector.callCount == 1,
            "auth=\(authenticator.authenticateCalls) inject=\(injector.callCount)"
        )

        // A dialog that shows up after the cooldown is served normally again.
        try? await Task.sleep(for: .milliseconds(600))
        prober.set(.none)
        await coordinator.poll()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        let servedAgain = await promptTestWait { authenticator.authenticateCalls == 2 }
        runner.check(
            "P43b Dialog appearing after the cooldown is served again",
            servedAgain && injector.callCount == 2,
            "auth=\(authenticator.authenticateCalls) inject=\(injector.callCount)"
        )
        coordinator.stop()
    }

    // P44: the switch is re-read after recognition, because scanning can take many seconds.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(mode: .manual)
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        _ = await promptTestWait { authenticator.authenticateCalls == 1 }

        environment.policyEnabled = false
        authenticator.resume(with: .unlocked(PromptTestFixtures.unlockedMatchInfo()))
        let dismissed = await promptTestWait { hud.dismissCount == 1 && coordinator.activePromptID == nil }
        runner.check(
            "P44 Switch turned off during recognition stops the injection quietly",
            dismissed && injector.callCount == 0 && hud.updatedStates.isEmpty,
            "states=\(hud.updatedStates) dismiss=\(hud.dismissCount) inject=\(injector.callCount)"
        )
        coordinator.stop()
    }

    // P45: the same re-read covers to the session lock, so a face matched just before the screen locked
    // never types the password into a lock screen the lock-screen path is about to own.
    do {
        let environment = PromptTestMonitorEnvironment()
        let prober = PromptTestProber()
        let hud = PromptTestHUD()
        let authenticator = PromptTestAuthenticator(mode: .manual)
        let injector = PromptTestInjector(outcome: .injected(PromptTestFixtures.injectedDiagnostics()))
        let coordinator = makePromptCoordinator(
            hud: hud,
            authenticator: authenticator,
            injector: injector,
            prober: prober,
            environment: environment
        )
        coordinator.start()
        prober.set(.prompt(owner: .securityAgent, ownerPID: 501))
        await coordinator.poll()
        _ = await promptTestWait { authenticator.authenticateCalls == 1 }

        environment.sessionLocked = true
        authenticator.resume(with: .unlocked(PromptTestFixtures.unlockedMatchInfo()))
        let dismissed = await promptTestWait { hud.dismissCount == 1 && coordinator.activePromptID == nil }
        runner.check(
            "P45 Session locked during recognition stops the injection quietly",
            dismissed && injector.callCount == 0 && hud.updatedStates.isEmpty,
            "states=\(hud.updatedStates) dismiss=\(hud.dismissCount) inject=\(injector.callCount)"
        )
        runner.check(
            "P45b Locked state also releases the camera on this path",
            authenticator.releaseForLockCalls == 1,
            "release=\(authenticator.releaseForLockCalls)"
        )
        coordinator.stop()
    }
}

// MARK: - P39: Production Checker Session Semantics

@MainActor
private func verifyCheckerSessionSemantics(_ runner: inout AuthorizationPromptVerificationRunner) {
    runner.section("P39 Production checker session requirement")

    // The injector's first gate is `checker.isSessionLocked()`. For the prompt target the checker is
    // built with `requireLockedSession: false`, where the accessor reports "the session requirement is
    // met" rather than the raw lock state. If that ever changes, prompt injection aborts with
    // `.sessionNotLocked` on a perfectly healthy desktop — this pins the semantics down.
    let promptModeChecker = SystemPasswordFocusChecker(
        requireLockedSession: false,
        allowsAuthorizationPrompts: true,
        isSessionLockedProvider: { false }
    )
    runner.check(
        "P39a Prompt-mode checker accepts an unlocked session",
        promptModeChecker.isSessionLocked()
    )

    let lockModeChecker = SystemPasswordFocusChecker(
        requireLockedSession: true,
        isSessionLockedProvider: { false }
    )
    runner.check(
        "P39b Lock-screen checker still rejects an unlocked session",
        !lockModeChecker.isSessionLocked()
    )

    let lockModeCheckerLocked = SystemPasswordFocusChecker(
        requireLockedSession: true,
        isSessionLockedProvider: { true }
    )
    runner.check(
        "P39c Lock-screen checker accepts a locked session",
        lockModeCheckerLocked.isSessionLocked()
    )

    // Prompt mode must never claim the Lock UI is up: that flag drives the ScreenSaver wake dance,
    // which has no place on a live desktop and would post keystrokes into the user's frontmost app.
    runner.check(
        "P39d Prompt-mode checker never reports the lock UI as showing",
        promptModeChecker.isLockUIShowing()
    )
}

// MARK: - Entry Point

@main
struct AuthorizationPromptVerification {
    static func main() async {
        var runner = AuthorizationPromptVerificationRunner()
        print("== Authorization-prompt verification suite ==")
        verifyPolicyMatrix(&runner)
        verifyFocusChecker(&runner)
        await verifyInjectorTargets(&runner)
        await verifyMonitor(&runner)
        verifySettings(&runner)
        await verifyCoordinator(&runner)
        await verifyPromptHardening(&runner)
        verifyCheckerSessionSemantics(&runner)
        exit(runner.finish())
    }
}
