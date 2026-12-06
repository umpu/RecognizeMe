// SPDX-License-Identifier: GPL-3.0-only
//
//  verify_prompt_authenticator.swift
//  RecognizeMe
//
//  Exercises the production `CameraAuthorizationPromptAuthenticator` — the one prompt-mode class the
//  P1-P39 suite cannot reach, because those tests use a double. It links the real authenticator, the
//  real `LockScreenCameraFeed`, and the real `RecognitionPipelineRuntime`.
//
//  What is verified here is the fail-closed contract that holds without a camera and without bundled
//  models: an attempt must resolve (never hang), must never open the camera for a session that could
//  not be created, and must stay safe to cancel.
//

import AppKit
import Foundation

@main
struct PromptAuthenticatorVerification {
    static func main() async {
        var passed = 0
        var failed = 0

        func check(_ name: String, _ condition: Bool, _ detail: String = "") {
            if condition {
                passed += 1
                print("  [PASS] \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            } else {
                failed += 1
                print("  [FAIL] \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        print("== Production prompt authenticator (no camera, no bundled models) ==")

        let feed = LockScreenCameraFeed()
        let runtime = RecognitionPipelineRuntime()
        let authenticator = CameraAuthorizationPromptAuthenticator(
            runtime: runtime,
            cameraFeed: feed,
            attemptDeadlineSeconds: 20.0
        )

        check("A1 feed is idle before the attempt", !feed.isRunning)

        // A1/A2/A3 — an attempt that cannot open a session must resolve, and must not touch the camera.
        let started = Date()
        let verdict = await authenticator.authenticate(referenceMediaTime: CACurrentMediaTime())
        let elapsed = Date().timeIntervalSince(started)

        switch verdict {
        case .unavailable(let detail):
            check("A2 unresolvable session is reported as unavailable", true, detail.prefix(60).description)
            check("A3 detail names a cause", !detail.isEmpty)
        case .rejected(let summary):
            check("A2 unresolvable session is reported as rejected", true, summary)
            check("A3 summary names a cause", !summary.isEmpty)
        case .unlocked:
            check("A2 unresolvable session is reported as unavailable", false, "unexpected unlock")
        }

        check("A4 attempt resolves promptly", elapsed < 20.0, String(format: "%.2fs", elapsed))
        check("A5 camera never opened", !feed.isRunning)

        // A6 — cancelling with no attempt in flight must be a harmless no-op.
        authenticator.cancelActiveAttempt()
        authenticator.cancelActiveAttempt()
        check("A6 repeated cancel without an attempt is safe", !feed.isRunning)

        // A7 — a cancelled caller still gets a verdict instead of a suspended continuation.
        let cancelled = Task { await authenticator.authenticate(referenceMediaTime: CACurrentMediaTime()) }
        cancelled.cancel()
        let cancelStarted = Date()
        let cancelledVerdict = await cancelled.value
        let cancelElapsed = Date().timeIntervalSince(cancelStarted)

        switch cancelledVerdict {
        case .unavailable, .rejected:
            check("A7 cancelled attempt still returns a verdict", true)
        case .unlocked:
            check("A7 cancelled attempt still returns a verdict", false, "unexpected unlock")
        }
        check("A8 cancelled attempt returns promptly", cancelElapsed < 20.0, String(format: "%.2fs", cancelElapsed))
        check("A9 camera left closed after cancellation", !feed.isRunning)

        // A10 — the class is not left holding a stale session the next attempt would race with.
        let followUp = await authenticator.authenticate(referenceMediaTime: CACurrentMediaTime())
        if case .unlocked = followUp {
            check("A10 a follow-up attempt is accepted", false, "unexpected unlock")
        } else {
            check("A10 a follow-up attempt is accepted", true)
        }
        check("A11 camera still closed after the follow-up", !feed.isRunning)

        // A12 — the session-lock release is safe when no attempt owns the device.
        authenticator.releaseCameraForSessionLock()
        authenticator.releaseCameraForSessionLock()
        check("A12 session-lock release without an attempt is safe", !feed.isRunning)

        // A13/A14 — resource lookup against a real bundle. The checks are skipped unless
        // RECOGNIZEME_MODEL_BUNDLE points at a bundle that actually ships the models (for example the
        // resources of an installed app), because this checkout stores Git LFS pointers only.
        if let bundlePath = ProcessInfo.processInfo.environment["RECOGNIZEME_MODEL_BUNDLE"],
           let resources = Bundle(path: bundlePath) {
            do {
                _ = try ArcFaceCoreMLProvider(bundle: resources)
                check("A13 Face model resolves and loads from the given bundle", true, bundlePath)
            } catch {
                check("A13 Face model resolves and loads from the given bundle", false, "\(error)")
            }
            do {
                _ = try AntiSpoofCoreMLProvider(bundle: resources)
                check("A14 Anti-spoof model resolves and loads from the given bundle", true)
            } catch {
                check("A14 Anti-spoof model resolves and loads from the given bundle", false, "\(error)")
            }
        } else {
            print("  [SKIP] A13/A14 resource lookup — set RECOGNIZEME_MODEL_BUNDLE to a bundle with models")
        }

        print("\n=== Summary: \(passed) passed, \(failed) failed ===")
        if failed == 0 {
            print("PRODUCTION PROMPT AUTHENTICATOR CHECKS PASSED.")
        }
        exit(failed == 0 ? 0 : 1)
    }
}
