// SPDX-License-Identifier: GPL-3.0-only
//
//  PasswordPromptMonitor.swift
//  RecognizeMe
//
//  Detects the appearance and dismissal of a macOS authorization dialog that is waiting for the
//  account password (`com.apple.SecurityAgent` with a focused secure field), while the session is
//  unlocked and the user enabled prompt authorization in System Settings.
//
//  The monitor is deliberately dumb about recognition: it only publishes "a trusted password
//  prompt appeared" / "it went away". The coordinator decides whether a camera session may start,
//  and the injector re-verifies focus on its own before any secret leaves the Keychain.
//

import Foundation

// MARK: - Probe Contracts

nonisolated struct PasswordPromptSnapshot: Equatable, Sendable {
    /// Stable identity for one appearance of a prompt; a new value means a new prompt.
    let promptID: UUID
    let ownerPID: pid_t
}

nonisolated enum PasswordPromptProbeResult: Equatable, Sendable {
    case none
    case prompt(owner: PasswordPromptOwner, ownerPID: pid_t)
    case unavailable
}

nonisolated protocol PasswordPromptProbing: Sendable {
    /// Inspects the system-wide focused element. Never mutates anything and never reads field contents.
    func probeAuthorizationPrompt() -> PasswordPromptProbeResult
}

/// Production prober backed by the Accessibility API.
nonisolated struct SystemPasswordPromptProber: PasswordPromptProbing {
    func probeAuthorizationPrompt() -> PasswordPromptProbeResult {
        guard SystemPasswordFocusChecker.isAccessibilityTrustedNow() else { return .unavailable }
        guard let candidate = SystemPasswordFocusChecker.focusedAuthorizationPromptCandidate() else {
            return .none
        }
        return .prompt(owner: candidate.owner, ownerPID: candidate.ownerPID)
    }
}

// MARK: - Monitor

/// Polls the focused element and publishes one event per prompt lifetime.
@MainActor
final class PasswordPromptMonitor {
    private let policyProvider: @MainActor () -> Bool
    private let sessionLockedProvider: @MainActor () -> Bool
    private let prober: any PasswordPromptProbing
    private let onAppeared: @MainActor (PasswordPromptSnapshot) -> Void
    private let onDismissed: @MainActor (UUID) -> Void
    private let pollInterval: Duration

    private var pollingTask: Task<Void, Never>?
    /// Bumped by every `poll()` and by `stop()`, so a probe that was still talking to a busy
    /// `SecurityAgent` cannot publish its stale answer after the monitor moved on.
    private var pollGeneration: UInt64 = 0
    private(set) var activePrompt: PasswordPromptSnapshot?

    init(
        policyProvider: @escaping @MainActor () -> Bool,
        sessionLockedProvider: @escaping @MainActor () -> Bool,
        prober: any PasswordPromptProbing = SystemPasswordPromptProber(),
        pollInterval: Duration = .milliseconds(400),
        onAppeared: @escaping @MainActor (PasswordPromptSnapshot) -> Void,
        onDismissed: @escaping @MainActor (UUID) -> Void
    ) {
        self.policyProvider = policyProvider
        self.sessionLockedProvider = sessionLockedProvider
        self.prober = prober
        self.pollInterval = pollInterval
        self.onAppeared = onAppeared
        self.onDismissed = onDismissed
    }

    func start() {
        guard pollingTask == nil else { return }
        pollingTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.poll()
                let interval = self.pollInterval
                try? await Task.sleep(for: interval)
            }
        }
    }

    func stop() {
        pollGeneration &+= 1
        pollingTask?.cancel()
        pollingTask = nil
        dismissActivePrompt()
    }

    /// One deterministic probe. Exposed for verification without timers.
    func poll() async {
        pollGeneration &+= 1
        let generation = pollGeneration

        // The lock screen is handled exclusively by `LockScreenUnlockAgent` with its own gates;
        // an authorization prompt can only exist on an unlocked desktop with the feature enabled.
        guard policyProvider(), !sessionLockedProvider() else {
            dismissActivePrompt()
            return
        }

        // Accessibility IPC to a `SecurityAgent` that is busy showing its dialog can take hundreds of
        // milliseconds per attribute; probing here would stall the HUD and the settings window exactly
        // while a dialog is on screen. The probe is read-only and `Sendable`, so it runs off-actor.
        let prober = self.prober
        let result = await Task.detached(priority: .utility) {
            prober.probeAuthorizationPrompt()
        }.value

        guard generation == pollGeneration else { return }
        apply(result)
    }

    private func apply(_ result: PasswordPromptProbeResult) {
        switch result {
        case .prompt(let owner, let ownerPID):
            guard owner == .securityAgent else {
                dismissActivePrompt()
                return
            }
            if let active = activePrompt {
                // Same window keeps its identity; a different pid means the previous dialog is gone.
                guard active.ownerPID != ownerPID else { return }
                dismissActivePrompt()
            }
            let snapshot = PasswordPromptSnapshot(promptID: UUID(), ownerPID: ownerPID)
            activePrompt = snapshot
            onAppeared(snapshot)

        case .none, .unavailable:
            dismissActivePrompt()
        }
    }

    private func dismissActivePrompt() {
        guard let active = activePrompt else { return }
        activePrompt = nil
        onDismissed(active.promptID)
    }
}
