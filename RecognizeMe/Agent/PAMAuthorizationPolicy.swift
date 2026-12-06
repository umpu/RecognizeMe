// SPDX-License-Identifier: GPL-3.0-only
//
//  PAMAuthorizationPolicy.swift
//  RecognizeMe
//
//  Pure decision matrix for a biometric request that arrives from a PAM module (currently the
//  `sudo` hook in /etc/pam.d/sudo_local). It mirrors PasswordPromptPolicy: every field of the
//  request is untrusted, so the request is refused unless each gate can be proven satisfied.
//
//  The caller of this policy has already established that the peer is root and Apple-signed
//  `sudo`; nothing here may be relaxed on the strength of the request contents.
//

import Foundation

nonisolated enum PAMAuthenticateDenial: String, Equatable, Sendable {
    /// The service asked for is not on the allow list (`sudo` only).
    case unsupportedService
    /// The requested account is not the account this installation protects.
    case userMismatch
    /// Authorization prompts are disabled in System Settings.
    case promptsDisabled
    /// The session is locked, so only the lock screen may authenticate.
    case sessionLocked
    /// A face attempt is already running; concurrent requests get a clean refusal.
    case attemptInFlight
}

nonisolated enum PAMAuthenticateDecision: Equatable, Sendable {
    case allow
    case deny(PAMAuthenticateDenial)

    var isAllowed: Bool { self == .allow }
}

nonisolated struct PAMAuthenticatePolicy: Equatable, Sendable {
    /// Persisted `promptAuthEnabled` switch from System Settings.
    let promptAuthEnabled: Bool
    /// Whether the login session is currently locked.
    let sessionLocked: Bool
    /// Account name this installation may authenticate (`NSUserName()` of the app's user).
    let ownerUserName: String
    /// PAM services allowed to ask for a face check.
    let allowedServices: Set<String>

    init(promptAuthEnabled: Bool,
         sessionLocked: Bool,
         ownerUserName: String,
         allowedServices: Set<String> = ["sudo"]) {
        self.promptAuthEnabled = promptAuthEnabled
        self.sessionLocked = sessionLocked
        self.ownerUserName = ownerUserName
        self.allowedServices = allowedServices
    }

    /// Accepts only plain service tokens; the value arrives from an untrusted request.
    static func isWellFormedToken(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 32 else { return false }
        return value.allSatisfy { $0.isASCII && ($0.isLowercase || $0.isNumber || $0 == "-" || $0 == "_" || $0 == ".") }
    }

    func decide(service: String, user: String, attemptInFlight: Bool) -> PAMAuthenticateDecision {
        guard Self.isWellFormedToken(service), allowedServices.contains(service) else {
            return .deny(.unsupportedService)
        }
        guard user == ownerUserName else { return .deny(.userMismatch) }
        guard promptAuthEnabled else { return .deny(.promptsDisabled) }
        guard !sessionLocked else { return .deny(.sessionLocked) }
        guard !attemptInFlight else { return .deny(.attemptInFlight) }
        return .allow
    }
}

