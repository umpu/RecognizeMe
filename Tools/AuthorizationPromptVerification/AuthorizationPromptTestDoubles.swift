// SPDX-License-Identifier: GPL-3.0-only
//
//  AuthorizationPromptTestDoubles.swift
//  RecognizeMe
//
//  Test doubles for the authorization-prompt verification suite: a focus verifier that
//  reports an unlocked SecurityAgent dialog, a keystroke recorder that also feeds the
//  focus verifier's character counter, and a minimal adjudicator that can issue receipts.
//

import CoreGraphics
import Foundation
import QuartzCore
import Synchronization

// MARK: - Shared Focus State

nonisolated final class PromptTestFocusState: @unchecked Sendable {
    private let lock = NSLock()
    private var typedCharacters = 0
    private var focused = true
    private var lockUIShown = false
    private var wakeCount = 0

    var loseFocusAfterTypedCharacters: Int? = nil
    var hardwareKeyDownAfterReference = false

    func recordTypedCharacter() {
        lock.withLock {
            typedCharacters += 1
            if let limit = loseFocusAfterTypedCharacters, typedCharacters >= limit {
                focused = false
            }
        }
    }

    func recordWake() {
        lock.withLock {
            wakeCount += 1
            lockUIShown = true
        }
    }

    var isFocused: Bool {
        lock.withLock { focused }
    }

    var typedCount: Int {
        lock.withLock { typedCharacters }
    }

    var isLockUIShown: Bool {
        lock.withLock { lockUIShown }
    }

    var wakeCalls: Int {
        lock.withLock { wakeCount }
    }
}

// MARK: - Focus Verifier

nonisolated final class PromptTestFocusChecker: PasswordFocusChecking, @unchecked Sendable {
    let state: PromptTestFocusState

    init(state: PromptTestFocusState) {
        self.state = state
    }

    func isAccessibilityTrusted() -> Bool { true }
    func isSessionLocked() -> Bool { true }
    func isLockUIShowing() -> Bool { state.isLockUIShown }
    func activeInteractiveModifierFlags() -> CGEventFlags { [] }
    func hasRecentHardwareKeyDown(since referenceMediaTime: CFTimeInterval) -> Bool { false }
    func hasHardwareKeyDownAfter(_ eventMediaTime: CFTimeInterval, toleranceSeconds: CFTimeInterval) -> Bool {
        state.hardwareKeyDownAfterReference
    }

    func verifyPasswordFieldFocus(requireEmptyField: Bool) -> PasswordFocusCheckResult {
        verifyPasswordFieldFocus(requireEmptyField: requireEmptyField, maxAllowedExistingCharacters: 0)
    }

    func verifyPasswordFieldFocus(
        requireEmptyField: Bool,
        maxAllowedExistingCharacters: Int
    ) -> PasswordFocusCheckResult {
        if requireEmptyField, state.typedCount > max(0, maxAllowedExistingCharacters) {
            return .notFocused(.userAlreadyTyping)
        }
        guard state.isFocused else { return .notFocused(.focusedElementNotFrontmost) }
        return .focusedSecureField(ownerPID: 777)
    }

    func verifyFocusContinuity() -> PasswordFocusCheckResult {
        guard state.isFocused else { return .notFocused(.focusedElementNotFrontmost) }
        return .focusedSecureField(ownerPID: 777)
    }

    func focusedFieldCharacterCount() -> Int? { state.typedCount }
    func clearCachedFocus() {}
}

// MARK: - Keystroke Recorder

nonisolated final class PromptTestKeystrokePoster: KeystrokeEventPosting, @unchecked Sendable {
    private let state: PromptTestFocusState
    private let lock = NSLock()
    private var characters: [String] = []
    private var events: [String] = []
    private var submitted: String?

    init(state: PromptTestFocusState) {
        self.state = state
    }

    var typedText: String { lock.withLock { characters.joined() } }
    var recordedEvents: [String] { lock.withLock { events } }
    var submittedText: String? { lock.withLock { submitted } }

    func postScreenSaverWakeShift() -> Bool {
        state.recordWake()
        lock.withLock { events.append("WAKE") }
        return true
    }

    func postScreenSaverWakeCursorNudge() -> Bool {
        state.recordWake()
        lock.withLock { events.append("WAKE:NUPDATE") }
        return true
    }

    func postDeleteKey() -> Bool {
        lock.withLock {
            if !characters.isEmpty { characters.removeLast() }
            events.append("DELETE")
        }
        return true
    }

    func postUnicodeCharacter(_ utf16Units: [UniChar]) -> Bool {
        let character = String(utf16CodeUnits: utf16Units, count: utf16Units.count)
        lock.withLock {
            characters.append(character)
            events.append("CHAR:\(character)")
        }
        state.recordTypedCharacter()
        return true
    }

    func postReturnKey() -> Bool {
        lock.withLock {
            submitted = characters.joined()
            events.append("RETURN")
        }
        return true
    }
}

// MARK: - Adjudicator

nonisolated actor PromptTestAdjudicator: UnlockAdjudicating {
    private var outcomes: [UUID: OperationOutcome] = [:]

    func recordUnlocked(_ receipt: UnlockAuthorizationReceipt) {
        outcomes[receipt.operationID] = .unlocked(receipt: receipt, matcherAgreed: true)
    }

    func syncState() async -> AdjudicatorReadinessState { .ready(enrolledUserCount: 1) }
    func counters() async -> AdjudicatorCounters { AdjudicatorCounters() }
    func enrolledUserIDs() async -> [UUID] { [] }
    func storeEscrowedSecret(_ secretData: Data, label: String) async throws {}
    func clearEscrowedSecret() async {}
    func registerEnrolledTemplate(
        userID: UUID,
        samples: [EnrollmentFeatureSample],
        providerID: String,
        usedFewerAngles: Bool,
        faceRole: EnrolledFaceRole
    ) async throws -> UUID { userID }
    func removeEnrolledTemplate(userID: UUID) async {}
    func beginAuthenticationOperation(operationID: UUID) async throws {}
    func submitProbeFrame(_ frame: AdjudicationProbeFrame) async throws -> AdjudicationFrameResponse {
        AdjudicationFrameResponse(
            operationID: frame.operationID,
            matchedUserID: nil,
            discreteConfidence: .unknown,
            rawQualityScore: 0,
            framesEvaluated: 0,
            quorumFramesRequired: 3,
            quorumReached: false
        )
    }
    func finalizeOperation(
        operationID: UUID,
        antiSpoofingVerified: Bool,
        spoofSuspected: Bool
    ) async -> Result<OperationOutcome, OutcomeUnavailable> {
        if let existing = outcomes[operationID] { return .success(existing) }
        return .failure(.notRecorded)
    }
    func lookUpOutcome(operationID: UUID) async -> Result<OperationOutcome, OutcomeUnavailable> {
        if let existing = outcomes[operationID] { return .success(existing) }
        return .failure(.notRecorded)
    }
    func cancelOperation(operationID: UUID) async {}
    func resetLockoutAfterPasscodeAuth() async {}
    func recordVerdictDisagreement() async {}
    func commitTemplateEvolutionUpdate(
        operationID: UUID,
        receipt: UnlockAuthorizationReceipt,
        dualVerdictAgreed: Bool,
        discreteConfidence: UserIdentityConfidence,
        antiSpoofingVerified: Bool
    ) async -> TemplateEvolutionCommitOutcome {
        .skipped(reason: "test")
    }
    func templateEvolutionStatuses() async -> [TemplateEvolutionStatus] { [] }
    func resetDynamicObservations(userID: UUID) async throws -> TemplateEvolutionStatus {
        throw EscrowVaultError.secretNotConfigured
    }
}

// MARK: - Probe

nonisolated final class PromptTestProber: PasswordPromptProbing, @unchecked Sendable {
    private let lock = NSLock()
    private var result: PasswordPromptProbeResult = .none
    private var blockSeconds: TimeInterval = 0
    private var calls = 0

    var blockFor: TimeInterval {
        get { lock.withLock { blockSeconds } }
        set { lock.withLock { blockSeconds = newValue } }
    }

    var callCount: Int { lock.withLock { calls } }

    func set(_ newResult: PasswordPromptProbeResult) {
        lock.withLock { result = newResult }
    }

    func probeAuthorizationPrompt() -> PasswordPromptProbeResult {
        let (current, block) = lock.withLock {
            calls += 1
            return (result, blockSeconds)
        }
        // Stands in for Accessibility IPC to a `SecurityAgent` that is busy showing its dialog.
        if block > 0 { Thread.sleep(forTimeInterval: block) }
        return current
    }
}

// MARK: - Monitor Environment

@MainActor
final class PromptTestMonitorEnvironment {
    var policyEnabled = true
    var sessionLocked = false
    var appeared: [PasswordPromptSnapshot] = []
    var dismissed: [UUID] = []
}

// MARK: - Coordinator Doubles

@MainActor
final class PromptTestHUD: AuthorizationPromptHUDPresenting {
    private(set) var events: [String] = []

    var presentedScanning: Bool { events.contains("present:scanning") }
    var updatedStates: [String] { events.compactMap { $0.hasPrefix("update:") ? String($0.dropFirst(7)) : nil } }
    var dismissCount: Int { events.filter { $0 == "dismiss" }.count }

    func present(status: AuthorizationPromptHUDState) {
        events.append("present:\(Self.name(status))")
    }

    func update(status: AuthorizationPromptHUDState) {
        events.append("update:\(Self.name(status))")
    }

    func dismiss() {
        events.append("dismiss")
    }

    private static func name(_ state: AuthorizationPromptHUDState) -> String {
        switch state {
        case .scanning: return "scanning"
        case .success: return "success"
        case .failure: return "failure"
        }
    }
}

@MainActor
final class PromptTestAuthenticator: AuthorizationPromptAuthenticating {
    enum Mode {
        case immediate(AuthorizationPromptVerdict)
        /// Parks until cancelled, mirroring a live session that is still waiting for a face.
        case parkUntilCancelled
        /// Parks until the test releases it, so state can change while recognition is running.
        case manual
    }

    var mode: Mode
    private(set) var authenticateCalls = 0
    private(set) var cancelCalls = 0
    private(set) var releaseForLockCalls = 0
    private(set) var referenceMediaTimes: [CFTimeInterval] = []
    private var parked: CheckedContinuation<AuthorizationPromptVerdict, Never>?

    init(mode: Mode) {
        self.mode = mode
    }

    func authenticate(referenceMediaTime: CFTimeInterval) async -> AuthorizationPromptVerdict {
        authenticateCalls += 1
        referenceMediaTimes.append(referenceMediaTime)
        switch mode {
        case .immediate(let verdict):
            await Task.yield()
            return verdict
        case .parkUntilCancelled:
            return await withCheckedContinuation { continuation in
                parked = continuation
            }
        case .manual:
            return await withCheckedContinuation { continuation in
                parked = continuation
            }
        }
    }

    /// Releases a parked `.manual` attempt with the verdict the test chooses.
    func resume(with verdict: AuthorizationPromptVerdict) {
        parked?.resume(returning: verdict)
        parked = nil
    }

    func cancelActiveAttempt() {
        cancelCalls += 1
        parked?.resume(returning: .rejected(summary: "cancelled"))
        parked = nil
    }

    func releaseCameraForSessionLock() {
        releaseForLockCalls += 1
    }
}

nonisolated final class PromptTestInjector: AuthorizationPromptInjecting, @unchecked Sendable {
    private let lock = NSLock()
    private var outcome: PasswordInjectionOutcome
    private var calls = 0
    private var references: [CFTimeInterval?] = []

    init(outcome: PasswordInjectionOutcome) {
        self.outcome = outcome
    }

    var callCount: Int { lock.withLock { calls } }
    var referenceTimes: [CFTimeInterval?] { lock.withLock { references } }

    func injectPassword(
        matchInfo: IdentityMatchInfo,
        typingGuardReferenceMediaTime: CFTimeInterval?
    ) async -> PasswordInjectionOutcome {
        lock.withLock {
            calls += 1
            references.append(typingGuardReferenceMediaTime)
        }
        return lock.withLock { outcome }
    }
}

// MARK: - Coordinator Fixtures

@MainActor
enum PromptTestFixtures {
    static func injectedDiagnostics() -> PasswordInjectionDiagnostics {
        PasswordInjectionDiagnostics(
            ownerPID: 501,
            postEventAccess: true,
            lockUIPrepMs: 0,
            wokeScreenSaver: false,
            revealedPasswordField: false,
            keychainMs: 1,
            typingMs: 9,
            fieldAcceptedInput: true,
            fieldMatchedExpectedDelta: true
        )
    }

    static func unlockedMatchInfo(escrowKeyTag: String = "test-tag") -> IdentityMatchInfo {
        let operationID = UUID()
        let receipt = UnlockAuthorizationReceipt(
            receiptID: UUID(),
            operationID: operationID,
            userID: UUID(),
            issuedAt: Date(),
            escrowKeyTag: escrowKeyTag
        )
        return IdentityMatchInfo(
            userID: receipt.userID,
            antiSpoofingVerified: true,
            operationID: operationID,
            discreteConfidence: .certain,
            receipt: receipt
        )
    }
}

/// Polls a main-actor condition until it holds or the budget runs out, so timer-driven
/// coordinator transitions can be asserted deterministically.
@MainActor
func promptTestWait(
    timeout: Duration = .seconds(2),
    _ condition: () -> Bool
) async -> Bool {
    let deadline = ContinuousClock.now.advanced(by: timeout)
    while ContinuousClock.now < deadline {
        if condition() { return true }
        try? await Task.sleep(for: .milliseconds(2))
    }
    return condition()
}
