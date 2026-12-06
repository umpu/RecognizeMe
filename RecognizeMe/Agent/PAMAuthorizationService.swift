// SPDX-License-Identifier: GPL-3.0-only
//
//  PAMAuthorizationService.swift
//  RecognizeMe
//
//  Runs one biometric check on behalf of a PAM module (the `sudo` hook) and answers with a plain
//  allow/deny, so the caller never sees a match tier, a spoof verdict or any biometric detail.
//
//  Only one attempt may run at a time: a second `sudo` in another terminal must not start a second
//  camera session, and it must not inherit the first one's answer.
//

import Foundation
import QuartzCore

@MainActor
final class PAMAuthorizationService {
    private let authenticator: any AuthorizationPromptAuthenticating
    private let hud: AuthorizationPromptHUDController
    private let policyProvider: @MainActor () -> PAMAuthenticatePolicy
    private let recordEvent: @MainActor (_ event: String, _ detail: String) -> Void
    private var isAttemptInFlight = false

    init(authenticator: any AuthorizationPromptAuthenticating,
         hud: AuthorizationPromptHUDController,
         policyProvider: @escaping @MainActor () -> PAMAuthenticatePolicy,
         recordEvent: @escaping @MainActor (_ event: String, _ detail: String) -> Void) {
        self.authenticator = authenticator
        self.hud = hud
        self.policyProvider = policyProvider
        self.recordEvent = recordEvent
    }

    /// Answers a PAM request. `true` means "the enrolled user's live face was just verified".
    func authenticate(service: String, user: String) async -> Bool {
        let policy = policyProvider()
        switch policy.decide(service: service, user: user, attemptInFlight: isAttemptInFlight) {
        case .deny(let reason):
            recordEvent("pam_denied", "service=\(service) reason=\(reason.rawValue)")
            return false
        case .allow:
            break
        }

        isAttemptInFlight = true
        defer { isAttemptInFlight = false }

        hud.present(status: AuthorizationPromptHUDState.scanning)
        let verdict = await authenticator.authenticate(referenceMediaTime: CACurrentMediaTime())
        hud.dismiss()

        switch verdict {
        case .unlocked:
            // The desktop state may have changed while the camera was busy; a locked or disabled
            // installation must never answer allow.
            let recheck = policyProvider().decide(service: service, user: user, attemptInFlight: false)
            guard recheck.isAllowed else {
                recordEvent("pam_denied_after_match", "service=\(service) reason=\(recheck)")
                return false
            }
            recordEvent("pam_authenticated", "service=\(service)")
            return true
        case .rejected(let summary):
            recordEvent("pam_rejected", "service=\(service) detail=\(summary)")
            return false
        case .unavailable(let detail):
            recordEvent("pam_unavailable", "service=\(service) detail=\(detail)")
            return false
        }
    }

    /// Aborts an in-flight attempt (session lock, setting turned off, agent stopping).
    func cancelActiveAttempt() {
        guard isAttemptInFlight else { return }
        recordEvent("pam_cancelled", "reason=state_changed")
        authenticator.cancelActiveAttempt()
        hud.dismiss()
    }
}
