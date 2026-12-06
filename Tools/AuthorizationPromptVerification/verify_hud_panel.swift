// SPDX-License-Identifier: GPL-3.0-only
//
//  verify_hud_panel.swift
//  RecognizeMe
//
//  Runtime check of the authorization-prompt HUD panel: it must stay above ordinary windows,
//  never take focus from the password dialog, never intercept mouse events, follow the spaces,
//  and land at the top of the screen that holds the pointer.
//
//  It opens a real (borderless, click-through) panel for a few milliseconds; nothing is typed,
//  no permission is needed, and the panel is ordered out again at the end.
//

import AppKit
import QuartzCore

@main
struct HUDVerification {
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)

        let runner = HudChecks()
        runner.run()
        exit(runner.failed == 0 ? 0 : 1)
    }
}

@MainActor
private final class HudChecks {
    private(set) var failed = 0
    private var passed = 0

    func run() {
        print("== HUD panel runtime checks ==")
        let controller = AuthorizationPromptHUDController()
        controller.present(status: .scanning)

        let expected = AuthorizationPromptHUDView.size
        let panel = NSApp.windows.first { $0.contentView is AuthorizationPromptHUDView }
        check("panel exists after present()", panel != nil)
        guard let panel else {
            finish()
            return
        }

        check("controller reports presented", controller.isPresented)
        check("panel is visible", panel.isVisible)
        check("panel floats above windows", panel.level == .screenSaver)
        check("panel ignores mouse events", panel.ignoresMouseEvents)
        check("panel never becomes key", !panel.canBecomeKey && !panel.isKeyWindow)
        check("panel is not opaque and has a clear background", !panel.isOpaque && panel.backgroundColor == .clear)
        check(
            "panel joins all spaces and full-screen apps",
            panel.collectionBehavior.contains(.canJoinAllSpaces)
                && panel.collectionBehavior.contains(.fullScreenAuxiliary)
                && panel.collectionBehavior.contains(.ignoresCycle)
        )
        check("panel does not hide on deactivate", !panel.hidesOnDeactivate)

        let size = panel.frame.size
        check(
            "panel keeps the HUD size",
            abs(size.width - expected.width) < 0.5 && abs(size.height - expected.height) < 0.5,
            "size=\(size)"
        )

        let mouseLocation = NSEvent.mouseLocation
        let screen = NSScreen.screens.first { NSMouseInRect(mouseLocation, $0.frame, false) } ?? NSScreen.main
        if let screen {
            let visible = screen.visibleFrame
            let centeredX = abs(panel.frame.midX - visible.midX) < 1.0
            let topGap = visible.maxY - panel.frame.maxY
            check(
                "panel sits centered at the top of the pointer's screen",
                centeredX && topGap >= 0 && topGap <= 24,
                "frame=\(panel.frame) visible=\(visible)"
            )
        } else {
            check("a screen is available", false)
        }

        controller.update(status: .success)
        controller.update(status: .failure)
        check("status updates keep the panel visible", panel.isVisible)

        controller.dismiss()
        check("dismiss hides the panel", !panel.isVisible)
        check("dismiss clears the presented flag", !controller.isPresented)

        controller.present(status: .scanning)
        check("panel can be shown again after dismiss", controller.isPresented && panel.isVisible)
        controller.dismiss()

        // The HUD must never activate RecognizeMe: a CLI process stays inactive throughout.
        check("application was never activated", !NSApp.isActive)

        finish()
    }

    private func check(_ name: String, _ condition: Bool, _ detail: String = "") {
        if condition {
            passed += 1
            print("  [PASS] \(name)\(detail.isEmpty ? "" : " — \(detail)")")
        } else {
            failed += 1
            print("  [FAIL] \(name)\(detail.isEmpty ? "" : " — \(detail)")")
        }
    }

    private func finish() {
        print("\n=== Summary: \(passed) passed, \(failed) failed ===")
        if failed == 0 {
            print("ALL HUD PANEL CHECKS PASSED.")
        }
    }
}
