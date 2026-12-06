// SPDX-License-Identifier: GPL-3.0-only
//
//  PasswordPromptPolicy.swift
//  RecognizeMe
//
//  Pure decision matrix deciding whether the escrowed login password may be typed into
//  the currently focused secure field. Two trusted owners exist, and they are mutually
//  exclusive by session state:
//    - `com.apple.loginwindow` (lock-screen UI) receives the password ONLY while the
//      session is locked. This is the original, unchanged behaviour.
//    - `com.apple.SecurityAgent` (macOS authorization dialogs: administrator password,
//      Keychain unlock, Settings authorization, installers) receives the password ONLY
//      while the session is unlocked AND the user enabled prompt authorization.
//
//  Everything else is a denial. An unresolved owner (unknown process, unreadable code
//  signature, or a spoofed window drawn by a third-party app) can never be allowed.
//

import Foundation

// MARK: - Trusted Password Field Owners

/// Process allowed to receive the escrowed login password, identified by Apple code signature.
nonisolated enum PasswordPromptOwner: String, CaseIterable, Sendable {
    /// Lock-screen UI (`loginwindow`), used only while the session is locked.
    case lockScreen
    /// macOS authorization dialog host (`SecurityAgent`), used only on an unlocked desktop.
    case securityAgent

    /// Code-signature requirement evaluated against the focused field's process.
    /// `anchor apple` restricts the match to Apple-signed binaries, so a third-party
    /// application cannot impersonate the owner by copying its bundle identifier.
    var secRequirementExpression: String {
        #"anchor apple and identifier "\#(processBundleIdentifier)""#
    }

    var processBundleIdentifier: String {
        switch self {
        case .lockScreen:
            return "com.apple.loginwindow"
        case .securityAgent:
            return "com.apple.SecurityAgent"
        }
    }
}

// MARK: - Injection Target

/// Which verification regime the injector must follow. Lock screen keeps every existing
/// gate (locked session, ScreenSaver wake, Lock UI settle, hidden-field reveal); the
/// authorization prompt runs on a live desktop and must skip that lock-screen choreography.
nonisolated enum PasswordInjectionTarget: Equatable, Sendable {
    case lockScreen
    case authorizationPrompt

    var requiresLockedSession: Bool {
        self == .lockScreen
    }

    var expectedOwner: PasswordPromptOwner {
        switch self {
        case .lockScreen:
            return .lockScreen
        case .authorizationPrompt:
            return .securityAgent
        }
    }
}

// MARK: - Decision Matrix

nonisolated enum PasswordPromptDenial: String, Equatable, Sendable {
    /// The user has not enabled authorization-prompt integration.
    case promptsDisabled
    /// The session is locked, so only the lock-screen UI may receive the password.
    case screenLocked
    /// The session is unlocked, so the lock-screen owner must never receive the password.
    case screenUnlocked
    /// No trusted owner could be resolved for the focused field.
    case ownerMissing
}

nonisolated enum PasswordPromptDecision: Equatable, Sendable {
    case allow(PasswordInjectionTarget)
    case deny(PasswordPromptDenial)

    var isAllowed: Bool {
        if case .allow = self { return true }
        return false
    }
}

nonisolated struct PasswordPromptPolicy: Equatable, Sendable {
    /// Persisted `promptAuthEnabled` switch from System Settings.
    let promptAuthEnabled: Bool

    init(promptAuthEnabled: Bool) {
        self.promptAuthEnabled = promptAuthEnabled
    }

    /// Resolves the injection regime for the focused secure field's owner.
    /// Deny is the answer whenever the state cannot be proven safe.
    func decide(owner: PasswordPromptOwner?, sessionLocked: Bool) -> PasswordPromptDecision {
        guard let owner else { return .deny(.ownerMissing) }

        if sessionLocked {
            return owner == .lockScreen ? .allow(.lockScreen) : .deny(.screenLocked)
        }

        // Unlocked desktop: only the authorization dialog host, and only when opted in.
        guard owner == .securityAgent else { return .deny(.screenUnlocked) }
        guard promptAuthEnabled else { return .deny(.promptsDisabled) }
        return .allow(.authorizationPrompt)
    }
}
