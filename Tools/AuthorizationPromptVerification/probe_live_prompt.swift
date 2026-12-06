// SPDX-License-Identifier: GPL-3.0-only
//
//  probe_live_prompt.swift
//  RecognizeMe
//
//  Read-only diagnostic for the authorization-prompt path. Run it while a macOS password dialog
//  is on screen to see whether Accessibility exposes that dialog to a third-party process, which
//  is the one assumption of the prompt feature that cannot be checked offline.
//
//  It reads no field contents: only the focused element's pid, role, subrole, and whether the
//  owning process resolves to an Apple-signed owner and is frontmost.
//

import AppKit
import ApplicationServices
import Foundation

@main
struct LivePromptProbe {
    static func main() {
        let trusted = SystemPasswordFocusChecker.isAccessibilityTrustedNow()
        let sessionLocked = LockScreenSessionMonitor.queryCGSessionIsLocked()
        let frontmost = NSWorkspace.shared.frontmostApplication

        print("== RecognizeMe authorization-prompt probe ==")
        print("accessibilityTrusted = \(trusted)")
        print("sessionLocked        = \(sessionLocked)")
        print("frontmostApp         = \(frontmost?.bundleIdentifier ?? "nil") (pid \(frontmost?.processIdentifier ?? 0))")

        // Raw Accessibility view: what the focused element actually is, and why it is refused.
        if let (element, status) = focusedElement() {
            var pid: pid_t = 0
            AXUIElementGetPid(element, &pid)
            let role = stringAttribute(kAXRoleAttribute as CFString, element) ?? "nil"
            let subrole = stringAttribute(kAXSubroleAttribute as CFString, element) ?? "nil"
            let owner = SystemPasswordFocusChecker.systemTrustedOwner(pid: pid)
            let frontmostPID = SystemPasswordFocusChecker.systemFrontmostPID()
            print("focusedElement       = pid \(pid) role=\(role) subrole=\(subrole)")
            print("resolvedOwner        = \(owner.map(String.init(describing:)) ?? "nil (not Apple-signed SecurityAgent/loginwindow)")")
            print("frontmostMatches     = \(frontmostPID == pid) (frontmost pid \(frontmostPID ?? 0))")
            _ = status
        } else {
            print("focusedElement       = unavailable (Accessibility permission is not granted to this tool)")
        }

        switch SystemPasswordPromptProber().probeAuthorizationPrompt() {
        case .none:
            print("probe                = none (no focused password prompt right now)")
        case .unavailable:
            print("probe                = unavailable (Accessibility permission is not granted to this tool)")
        case .prompt(let owner, let ownerPID):
            print("probe                = prompt owner=\(owner) pid=\(ownerPID)")
            let policy = PasswordPromptPolicy(promptAuthEnabled: true)
            print("policy               = \(policy.decide(owner: owner, sessionLocked: sessionLocked))")
        }

        // Trust resolution does not need Accessibility: it only inspects code signatures of live pids.
        print("-- owner resolution by pid")
        for bundleID in ["com.apple.loginwindow", "com.apple.SecurityAgent"] {
            let app = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first
            if let app {
                let owner = SystemPasswordFocusChecker.systemTrustedOwner(pid: app.processIdentifier)
                print("   \(bundleID) pid \(app.processIdentifier) -> \(owner.map(String.init(describing:)) ?? "nil")")
            } else {
                print("   \(bundleID) not running")
            }
        }
        let selfOwner = SystemPasswordFocusChecker.systemTrustedOwner(pid: getpid())
        print("   self pid \(getpid()) -> \(selfOwner.map(String.init(describing:)) ?? "nil (expected: not an Apple owner)")")
    }

    private static func focusedElement() -> (AXUIElement, AXError)? {
        guard SystemPasswordFocusChecker.isAccessibilityTrustedNow() else { return nil }
        let systemWide = AXUIElementCreateSystemWide()
        var focused: CFTypeRef?
        let status = AXUIElementCopyAttributeValue(
            systemWide,
            kAXFocusedUIElementAttribute as CFString,
            &focused
        )
        guard status == .success, let focused else { return nil }
        guard CFGetTypeID(focused) == AXUIElementGetTypeID() else { return nil }
        return (unsafeDowncast(focused, to: AXUIElement.self), status)
    }

    private static func stringAttribute(_ attribute: CFString, _ element: AXUIElement) -> String? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute, &value) == .success,
              let value,
              CFGetTypeID(value) == CFStringGetTypeID() else {
            return nil
        }
        return value as? String
    }
}
