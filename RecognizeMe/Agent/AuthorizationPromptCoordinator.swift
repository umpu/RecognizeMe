// SPDX-License-Identifier: GPL-3.0-only
//
//  AuthorizationPromptCoordinator.swift
//  RecognizeMe
//
//  Wires "a trusted password prompt appeared on the unlocked desktop" to exactly one recognition
//  attempt, one Keychain redemption and one HUD verdict.
//
//  Every fail-closed decision stays in a collaborator: the monitor owns detection and prompt
//  identity, `PasswordPromptPolicy` owns owner/session trust, and the injector re-verifies focus
//  on its own before any character is typed. The coordinator only sequences the steps and makes
//  sure a prompt that disappears mid-flight cancels the attempt instead of typing into whatever
//  happened to take focus next.
//

import Foundation
import QuartzCore

// MARK: - Contracts

nonisolated enum AuthorizationPromptVerdict: Equatable, Sendable {
    /// Dual-verdict agreement with a freshly issued single-use receipt.
    case unlocked(IdentityMatchInfo)
    /// Recognition ran but refused the face (spoof suspicion, no match, lockout...).
    case rejected(summary: String)
    /// Recognition never started (no enrolled template, camera unavailable, model missing).
    case unavailable(detail: String)
}

@MainActor
protocol AuthorizationPromptAuthenticating: AnyObject {
    /// Runs one face authentication attempt. Returns when the session reaches a terminal verdict,
    /// so the caller never keeps a camera session alive after the answer is known.
    func authenticate(referenceMediaTime: CFTimeInterval) async -> AuthorizationPromptVerdict
    /// Cancels a running attempt: closes the recognition session and releases the camera.
    func cancelActiveAttempt()
    /// Releases the capture device because the session locked. Unlike the ordinary release this one
    /// deliberately ignores the lock state: the prompt attempt still owns the feed at that moment.
    func releaseCameraForSessionLock()
}

nonisolated protocol AuthorizationPromptInjecting: Sendable {
    func injectPassword(
        matchInfo: IdentityMatchInfo,
        typingGuardReferenceMediaTime: CFTimeInterval?
    ) async -> PasswordInjectionOutcome
}

@MainActor
protocol AuthorizationPromptHUDPresenting: AnyObject {
    func present(status: AuthorizationPromptHUDState)
    func update(status: AuthorizationPromptHUDState)
    func dismiss()
}

/// AppKit-free mirror of the HUD states, so the coordinator can be verified without a window server.
nonisolated enum AuthorizationPromptHUDState: Equatable, Sendable {
    case scanning
    case success
    case failure
}

// MARK: - Coordinator

@MainActor
final class AuthorizationPromptCoordinator {
    private struct ActivePrompt: Equatable {
        let promptID: UUID
        let ownerPID: pid_t
        let referenceMediaTime: CFTimeInterval
    }

    private let authenticator: any AuthorizationPromptAuthenticating
    private let injector: any AuthorizationPromptInjecting
    private let hud: any AuthorizationPromptHUDPresenting
    private let isEnabled: @MainActor () -> Bool
    private let sessionLocked: @MainActor () -> Bool
    private let recordEvent: @MainActor (String, String) -> Void
    private let verdictDisplayDuration: Duration
    private let promptReattemptCooldown: TimeInterval
    private let prober: any PasswordPromptProbing
    private let pollInterval: Duration

    private(set) var monitor: PasswordPromptMonitor?
    private var activePrompt: ActivePrompt?
    private var displayedVerdict: AuthorizationPromptHUDState?
    private var activeTask: Task<Void, Never>?
    /// The dialog that just received the password. `SecurityAgent` keeps one pid for its whole life,
    /// so a dialog that stays open (a rejected password, or focus blinking off the secure field and
    /// back) must not be typed into a second time: macOS counts every retry against the account.
    private var lastInjection: (ownerPID: pid_t, at: CFTimeInterval)?

    /// Identity of the prompt whose HUD is on screen; `nil` once the verdict retired.
    var activePromptID: UUID? { activePrompt?.promptID }

    init(
        authenticator: any AuthorizationPromptAuthenticating,
        injector: any AuthorizationPromptInjecting,
        hud: any AuthorizationPromptHUDPresenting,
        prober: any PasswordPromptProbing = SystemPasswordPromptProber(),
        pollInterval: Duration = .milliseconds(400),
        verdictDisplayDuration: Duration = .milliseconds(900),
        promptReattemptCooldown: TimeInterval = 5.0,
        isEnabled: @escaping @MainActor () -> Bool,
        sessionLocked: @escaping @MainActor () -> Bool = {
            LockScreenSessionMonitor.queryCGSessionIsLocked()
        },
        recordEvent: @escaping @MainActor (String, String) -> Void = { _, _ in }
    ) {
        self.authenticator = authenticator
        self.injector = injector
        self.hud = hud
        self.prober = prober
        self.pollInterval = pollInterval
        self.verdictDisplayDuration = verdictDisplayDuration
        self.promptReattemptCooldown = max(0, promptReattemptCooldown)
        self.isEnabled = isEnabled
        self.sessionLocked = sessionLocked
        self.recordEvent = recordEvent
    }

    // MARK: Lifecycle

    func start() {
        guard monitor == nil else { return }
        let monitor = PasswordPromptMonitor(
            policyProvider: { [isEnabled] in isEnabled() },
            sessionLockedProvider: { [sessionLocked] in sessionLocked() },
            prober: prober,
            pollInterval: pollInterval,
            onAppeared: { [weak self] snapshot in
                self?.handlePromptAppeared(snapshot)
            },
            onDismissed: { [weak self] promptID in
                self?.handlePromptDismissed(promptID)
            }
        )
        self.monitor = monitor
        monitor.start()
    }

    func stop() {
        monitor?.stop()
        monitor = nil
        cancelActivePrompt(dismissHUD: true)
    }

    /// One deterministic probe, exposed for verification without timers.
    func poll() async {
        await monitor?.poll()
    }

    /// The desktop locked while a prompt HUD was up: the lock screen owns the password field now.
    func handleSessionLocked() {
        guard activePrompt != nil else { return }
        recordEvent("prompt_cancelled_session_locked", "prompt=\(Self.shortID(activePrompt?.promptID))")
        cancelActivePrompt(dismissHUD: true)
        // `cancelActivePrompt` cannot release the device on its own: the shared camera-ownership rule
        // keeps the feed alive whenever the session is locked, so that a running lock-screen cycle is
        // never starved. Here the prompt attempt is still the owner — the lock-screen cycle has not
        // started yet — and a display-sleep lock defers that cycle until wake, which would leave the
        // camera running on a locked screen for the whole sleep.
        authenticator.releaseCameraForSessionLock()
    }

    // MARK: Prompt Lifetime

    private func handlePromptAppeared(_ snapshot: PasswordPromptSnapshot) {
        guard isEnabled(), !sessionLocked() else { return }
        if let lastInjection,
           lastInjection.ownerPID == snapshot.ownerPID,
           CACurrentMediaTime() - lastInjection.at < promptReattemptCooldown {
            let age = CACurrentMediaTime() - lastInjection.at
            // Fail closed. The password just went into this `SecurityAgent`, and the dialog identity
            // we can observe is only its pid: a rejected password leaves the same window open with a
            // cleared field, and a focus blink republishes it under a fresh prompt id. Serving it
            // again would burn one more account attempt every few seconds, so a dialog that stays
            // undecided for the whole cooldown is left to manual typing instead. A genuinely new
            // dialog that appears after the cooldown is served normally.
            recordEvent(
                "prompt_skipped_after_injection",
                String(format: "pid=%d ageMs=%.0f (manual typing)", snapshot.ownerPID, age * 1000)
            )
            return
        }
        if activePrompt != nil || activeTask != nil {
            // While a dialog is being served the monitor cannot report another one. The only case
            // left is a previous verdict still on screen: retire it and serve the new dialog rather
            // than leaving it unserved until it closes.
            guard displayedVerdict != nil else { return }
            cancelActivePrompt(dismissHUD: true)
        }

        let prompt = ActivePrompt(
            promptID: snapshot.promptID,
            ownerPID: snapshot.ownerPID,
            referenceMediaTime: CACurrentMediaTime()
        )
        activePrompt = prompt
        displayedVerdict = nil
        hud.present(status: .scanning)
        recordEvent(
            "prompt_hud_presented",
            "prompt=\(Self.shortID(prompt.promptID)) pid=\(prompt.ownerPID) target=securityAgent"
        )

        activeTask = Task { @MainActor [weak self] in
            await self?.runAttempt(for: prompt)
        }
    }

    private func handlePromptDismissed(_ promptID: UUID) {
        guard let prompt = activePrompt, prompt.promptID == promptID else { return }
        // A verdict is already on screen: let it finish its short presentation instead of blinking out.
        guard displayedVerdict == nil else { return }
        recordEvent(
            "prompt_cancelled_dismissed",
            "prompt=\(Self.shortID(promptID)) (no password typed)"
        )
        cancelActivePrompt(dismissHUD: true)
    }

    private func cancelActivePrompt(dismissHUD: Bool) {
        activeTask?.cancel()
        activeTask = nil
        let hadAttempt = activePrompt != nil
        activePrompt = nil
        displayedVerdict = nil
        if hadAttempt {
            authenticator.cancelActiveAttempt()
        }
        if dismissHUD {
            hud.dismiss()
        }
    }

    private func runAttempt(for prompt: ActivePrompt) async {
        let verdict = await authenticator.authenticate(referenceMediaTime: prompt.referenceMediaTime)
        guard !Task.isCancelled, activePrompt?.promptID == prompt.promptID else { return }

        switch verdict {
        case .unavailable(let detail):
            recordEvent("prompt_auth_unavailable", "detail=\(detail) (zero retries)")
            await presentVerdict(.failure, prompt: prompt)

        case .rejected(let summary):
            recordEvent("prompt_auth_rejected", "reason=\(summary) (zero retries)")
            await presentVerdict(.failure, prompt: prompt)

        case .unlocked(let matchInfo):
            recordEvent(
                "prompt_face_verified",
                "tier=\(matchInfo.discreteConfidence.rawValue) antiSpoof=\(matchInfo.antiSpoofingVerified)"
            )
            // Recognition can take many seconds, and the switch or the lock state may have changed
            // since the HUD appeared: the last gate before the secret leaves Keychain re-reads both.
            let enabledNow = isEnabled()
            let lockedNow = sessionLocked()
            guard enabledNow, !lockedNow else {
                recordEvent(
                    "prompt_injection_skipped_state_changed",
                    "enabled=\(enabledNow) locked=\(lockedNow) (no password typed)"
                )
                // Nothing was typed, and the user either just switched the feature off or the desktop
                // locked: a red failure mark would read as "your face was not recognised".
                cancelActivePrompt(dismissHUD: true)
                if lockedNow {
                    authenticator.releaseCameraForSessionLock()
                }
                return
            }
            let outcome = await injector.injectPassword(
                matchInfo: matchInfo,
                typingGuardReferenceMediaTime: prompt.referenceMediaTime
            )
            guard !Task.isCancelled, activePrompt?.promptID == prompt.promptID else { return }
            switch outcome {
            case .injected(let diagnostics):
                lastInjection = (prompt.ownerPID, CACurrentMediaTime())
                recordEvent("prompt_password_injected", diagnostics.summary)
                await presentVerdict(.success, prompt: prompt)
            case .aborted(let reason):
                recordEvent("prompt_injection_aborted", "reason=\(reason.rawValue) (zero retries)")
                await presentVerdict(.failure, prompt: prompt)
            }
        }
    }

    /// Shows the verdict briefly, then retires the HUD and clears the active prompt so the next
    /// dialog can start a fresh attempt.
    private func presentVerdict(
        _ status: AuthorizationPromptHUDState,
        prompt: ActivePrompt
    ) async {
        displayedVerdict = status
        hud.update(status: status)
        try? await Task.sleep(for: verdictDisplayDuration)
        guard activePrompt?.promptID == prompt.promptID else { return }
        hud.dismiss()
        activePrompt = nil
        displayedVerdict = nil
        activeTask = nil
    }

    private static func shortID(_ promptID: UUID?) -> String {
        guard let promptID else { return "nil" }
        return String(promptID.uuidString.prefix(8))
    }
}

// MARK: - HUD Conformance

extension AuthorizationPromptHUDController: AuthorizationPromptHUDPresenting {
    func present(status: AuthorizationPromptHUDState) {
        present(status: AuthorizationPromptHUDView.Status(status))
    }

    func update(status: AuthorizationPromptHUDState) {
        update(status: AuthorizationPromptHUDView.Status(status))
    }
}

extension AuthorizationPromptHUDView.Status {
    init(_ state: AuthorizationPromptHUDState) {
        switch state {
        case .scanning: self = .scanning
        case .success: self = .success
        case .failure: self = .failure
        }
    }
}

// MARK: - Production Injection Adapter

/// Sends the redeemed secret into the focused `SecurityAgent` dialog. The injector itself owns
/// every safety check (owner signature, frontmost window, empty field, no manual typing).
nonisolated struct PasswordPromptInjectorAdapter: AuthorizationPromptInjecting {
    let injector: LockScreenPasswordInjector
    let adjudicator: any UnlockAdjudicating

    func injectPassword(
        matchInfo: IdentityMatchInfo,
        typingGuardReferenceMediaTime: CFTimeInterval?
    ) async -> PasswordInjectionOutcome {
        await injector.redeemAndInject(
            receipt: matchInfo.receipt,
            adjudicator: adjudicator,
            target: .authorizationPrompt,
            typingGuardReferenceMediaTime: typingGuardReferenceMediaTime
        )
    }
}
