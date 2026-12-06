// SPDX-License-Identifier: GPL-3.0-only
//
//  AuthorizationPromptAuthenticator.swift
//  RecognizeMe
//
//  One face-authentication attempt driven by an authorization dialog on the unlocked desktop.
//
//  It is the prompt-mode counterpart of the lock-screen `AuthenticationSession` loop inside
//  `LockScreenUnlockAgent`: open a session, feed camera frames until the dual verdict resolves,
//  then release the camera. No lock-screen choreography is involved — the desktop is live, so
//  the only thing this type may touch is the capture device.
//

import Foundation
import QuartzCore

@MainActor
final class CameraAuthorizationPromptAuthenticator: AuthorizationPromptAuthenticating {
    private let runtime: RecognitionPipelineRuntime
    private let cameraFeed: LockScreenCameraFeed
    private let attemptDeadlineSeconds: TimeInterval

    private var session: AuthenticationSession?
    private var attemptID: UUID?
    private var continuation: CheckedContinuation<AuthorizationPromptVerdict, Never>?
    private var deadlineTask: Task<Void, Never>?
    private var isFrameInFlight = false
    private var ownsCamera = false

    init(
        runtime: RecognitionPipelineRuntime,
        cameraFeed: LockScreenCameraFeed,
        attemptDeadlineSeconds: TimeInterval = 20.0
    ) {
        self.runtime = runtime
        self.cameraFeed = cameraFeed
        self.attemptDeadlineSeconds = max(1.0, attemptDeadlineSeconds)
    }

    // MARK: - AuthorizationPromptAuthenticating

    func authenticate(referenceMediaTime: CFTimeInterval) async -> AuthorizationPromptVerdict {
        cancelActiveAttempt()

        // The capture feed has exactly one consumer. A live lock-screen cycle owns it, and hijacking
        // the callback would leave that cycle without frames, so refuse instead of racing it.
        guard !cameraFeed.isRunning else {
            return .unavailable(detail: "camera_busy_lock_screen")
        }

        // Cold CoreML loading must never stall the HUD, so build the session off `@MainActor`.
        let runtime = self.runtime
        let newSession: AuthenticationSession
        do {
            newSession = try await Task.detached(priority: .userInitiated) {
                try runtime.makeAuthenticationSession()
            }.value
        } catch {
            return .unavailable(detail: "session_create_failed=\(error.localizedDescription)")
        }
        guard !Task.isCancelled else {
            await newSession.cancel()
            return .rejected(summary: "cancelled")
        }

        let attemptID = UUID()
        self.attemptID = attemptID
        self.session = newSession

        let operationID = UUID()
        let started = await newSession.start(operationID: operationID) { [weak self] result in
            Task { @MainActor [weak self] in
                self?.handle(result, attemptID: attemptID)
            }
        }
        guard started else {
            // `start` already reported `.precheckFailure` (no template / model unavailable).
            self.attemptID = nil
            self.session = nil
            return .unavailable(detail: "precheck_failed")
        }
        guard !Task.isCancelled else {
            await newSession.cancel()
            self.attemptID = nil
            self.session = nil
            return .rejected(summary: "cancelled")
        }

        let verdict = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<AuthorizationPromptVerdict, Never>) in
                self.continuation = continuation
                self.beginCapture(attemptID: attemptID)
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.cancelActiveAttempt()
            }
        }

        switch verdict {
        case .unlocked:
            // Leave the session to finish on its own: template evolution and the receipt commit
            // are already in flight and cancelling would discard them.
            break
        case .rejected, .unavailable:
            await newSession.cancel()
        }
        if self.session === newSession {
            self.session = nil
            self.attemptID = nil
        }
        return verdict
    }

    func cancelActiveAttempt() {
        deadlineTask?.cancel()
        deadlineTask = nil
        isFrameInFlight = false
        stopCameraIfOwned()
        finish(.rejected(summary: "cancelled"))
    }

    /// Stops the capture device because the session locked. Must be called after `cancelActiveAttempt()`:
    /// that call already dropped camera ownership (it cannot stop the feed itself while the session is
    /// locked), so ownership is no longer a usable signal here. The coordinator calls this before the
    /// lock-screen agent starts its own cycle, which then opens the feed again from scratch.
    func releaseCameraForSessionLock() {
        ownsCamera = false
        guard cameraFeed.isRunning else { return }
        cameraFeed.stop()
    }

    // MARK: - Capture

    private func beginCapture(attemptID: UUID) {
        deadlineTask?.cancel()
        let deadline = attemptDeadlineSeconds
        deadlineTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(deadline))
            guard let self, !Task.isCancelled, self.attemptID == attemptID else { return }
            self.finish(.rejected(summary: "attempt_deadline"))
        }

        cameraFeed.setRasterizeCGImage(true)
        ownsCamera = true
        cameraFeed.setConsumerBusy(false)
        cameraFeed.start(
            onFrame: { [weak self] frame in
                Task { @MainActor [weak self] in
                    self?.handleFrame(frame, attemptID: attemptID)
                }
            },
            onError: { [weak self] error in
                Task { @MainActor [weak self] in
                    self?.handleFeedError(error, attemptID: attemptID)
                }
            }
        )
    }

    private func handleFrame(_ frame: LockScreenCameraFrame, attemptID: UUID) {
        guard self.attemptID == attemptID,
              let session,
              !isFrameInFlight else {
            cameraFeed.setConsumerBusy(false)
            return
        }
        guard let image = frame.image else {
            cameraFeed.setConsumerBusy(false)
            return
        }

        isFrameInFlight = true
        cameraFeed.setConsumerBusy(true)
        Task.detached(priority: .userInitiated) { [weak self] in
            let verdict = await session.submitFrame(image, timestamp: frame.timestamp)
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isFrameInFlight = false
                if verdict == nil {
                    self.cameraFeed.setConsumerBusy(false)
                }
            }
        }
    }

    private func handleFeedError(_ error: LockScreenCameraFeedError, attemptID: UUID) {
        guard self.attemptID == attemptID else { return }
        finish(.unavailable(detail: "camera_error=\(String(describing: error))"))
    }

    // MARK: - Verdict Routing

    private func handle(_ result: IdentityMatchingResult, attemptID: UUID) {
        guard self.attemptID == attemptID else { return }
        switch result {
        case .progress:
            return
        case .precheckFailure(let readiness):
            finish(.unavailable(detail: "readiness=\(String(describing: readiness))"))
        case .success(let matchInfo):
            finish(.unlocked(matchInfo))
        case .failure(_, let reason):
            finish(.rejected(summary: "reason=\(String(describing: reason))"))
        }
    }

    private func finish(_ verdict: AuthorizationPromptVerdict) {
        deadlineTask?.cancel()
        deadlineTask = nil
        isFrameInFlight = false
        stopCameraIfOwned()
        let continuation = self.continuation
        self.continuation = nil
        continuation?.resume(returning: verdict)
    }

    /// Releases the camera only when this attempt opened it and the desktop is still unlocked:
    /// a lock-screen cycle that started meanwhile owns the feed from that point on.
    private func stopCameraIfOwned() {
        guard ownsCamera else { return }
        ownsCamera = false
        guard cameraFeed.isRunning, !LockScreenSessionMonitor.queryCGSessionIsLocked() else { return }
        cameraFeed.stop()
    }
}
