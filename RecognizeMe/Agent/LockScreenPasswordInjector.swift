// SPDX-License-Identifier: GPL-3.0-only
//
//  LockScreenPasswordInjector.swift
//  RecognizeMe
//
//  Strict fail-closed Accessibility focus verifier & per-character Unicode CGEvent injector:
//
//  HARD SECURITY & INJECTION DISCIPLINE:
//    1. Secret bytes are retrieved ONLY from `EscrowSecretVault` (macOS Keychain) after:
//         - Dual-Verdict agreement (`IdentityMatchInfo.receipt`)
//         - Independent verification via `UnlockAdjudicating.lookUpOutcome(operationID:)`
//         - Single-use receipt check + freshness window (`<= 5.0 s`) + key-tag match
//         - `AXIsProcessTrusted() == true`
//         - Focused UI element confirmed to be an enabled `AXSecureTextField` (and empty so manual
//           typing is never clobbered!)
//         - Active lock-screen session confirmed (`CGSSessionScreenIsLocked == true`) in production
//    2. Zero secret material EVER touches disk, logs, stdout/stderr, or diagnostic structures
//       (not even the secret's character count!). All transient buffers are explicitly zeroed via `memset_s`.
//    3. Character injection posts per-character Unicode strings (`CGEvent.keyboardSetUnicodeString`,
//       `virtualKey = 0`, `flags = []`) followed by Return (`kVK_Return`), NEVER using physical keycodes
//       for password characters (keyboard-layout & IME independent).
//    4. Re-checks Accessibility focus & session lock before EVERY character. If focus is lost or
//       Accessibility is unavailable, aborts immediately with ZERO retry and ZERO stray characters.
//

import AppKit
import ApplicationServices
import Carbon.HIToolbox
import CoreGraphics
import Darwin
import Foundation
import QuartzCore
@preconcurrency import Security
import Synchronization

// MARK: - Focus Verification & Injection Contracts

nonisolated enum PasswordFocusFailureReason: String, Codable, Equatable, Sendable {
    case accessibilityNotTrusted
    case sessionNotLocked
    case noFocusedElement
    case focusedElementNotSecureTextField
    case focusedElementDisabled
    case focusedElementOwnedBySelf
    case focusedElementNotLoginWindow
    /// Focused field belongs to a process that is not the trusted authorization dialog host,
    /// or authorization prompts are disabled in settings.
    case focusedElementNotTrustedPrompt
    /// The trusted authorization dialog host is not the frontmost application.
    case focusedElementNotFrontmost
    case userAlreadyTyping
}

nonisolated enum PasswordFocusCheckResult: Equatable, Sendable {
    case focusedSecureField(ownerPID: pid_t)
    case notFocused(PasswordFocusFailureReason, detail: String = "")

    var isReadyForInjection: Bool {
        if case .focusedSecureField = self { return true }
        return false
    }
}

/// Secret-free diagnostic telemetry returned after injection (NEVER contains characters or length!).
nonisolated struct PasswordInjectionDiagnostics: Equatable, Sendable {
    let ownerPID: pid_t
    let postEventAccess: Bool
    let lockUIPrepMs: Double
    let wokeScreenSaver: Bool
    let revealedPasswordField: Bool
    let keychainMs: Double
    let typingMs: Double
    let fieldAcceptedInput: Bool?
    let fieldMatchedExpectedDelta: Bool?

    var summary: String {
        let acceptedStr = fieldAcceptedInput.map(String.init) ?? "unknown"
        let exactStr = fieldMatchedExpectedDelta.map(String.init) ?? "unknown"
        return String(
            format: "pid=%d postAccess=%@ prepMs=%.1f wokeSaver=%@ revealed=%@ keychainMs=%.1f typingMs=%.1f accepted=%@ exactDelta=%@",
            ownerPID,
            postEventAccess ? "true" : "false",
            lockUIPrepMs,
            wokeScreenSaver ? "true" : "false",
            revealedPasswordField ? "true" : "false",
            keychainMs,
            typingMs,
            acceptedStr,
            exactStr
        )
    }
}

nonisolated enum PasswordInjectionOutcome: Equatable, Sendable {
    case injected(PasswordInjectionDiagnostics)
    case aborted(PasswordInjectionAbortReason)
}

nonisolated enum PasswordInjectionAbortReason: String, Codable, Equatable, Sendable {
    case accessibilityNotTrusted
    case sessionNotLocked
    case lockUINotReady
    case modifiersHeld
    case focusLostBeforeInjection
    case focusLostDuringInjection
    case userAlreadyTyping
    case receiptAlreadyConsumed
    case receiptExpired
    case receiptAdjudicatorMismatch
    case receiptKeyTagMismatch
    case escrowSecretUnavailable
    case escrowSecretMalformed
    case eventCreationFailed
}

/// Testable abstraction over macOS Accessibility focused-element inspection & lock-UI readiness.
nonisolated protocol PasswordFocusChecking: Sendable {
    func isAccessibilityTrusted() -> Bool
    func isSessionLocked() -> Bool
    /// True once `loginwindow` has raised the Lock UI (`com.apple.sessionagent.screenLockUIIsShowing == 1`).
    func isLockUIShowing() -> Bool
    /// Currently held interactive hardware modifiers (`Cmd`/`Ctrl`/`Opt`/`Shift`) that could turn
    /// injected characters into shortcuts (`Cmd+A`, `Ctrl+A`, etc.). Excludes latching Caps Lock.
    func activeInteractiveModifierFlags() -> CGEventFlags
    /// True if a physical hardware `.keyDown` occurred after `referenceMediaTime` (manual typing fallback
    /// for `NSSecureTextField`, which does not expose `kAXNumberOfCharactersAttribute`).
    func hasRecentHardwareKeyDown(since referenceMediaTime: CFTimeInterval) -> Bool
    /// True if a physical hardware `.keyDown` occurred strictly after `eventMediaTime` beyond `toleranceSeconds`
    /// (distinguishes a single Trigger-B intent keypress from ongoing manual password typing).
    func hasHardwareKeyDownAfter(_ eventMediaTime: CFTimeInterval, toleranceSeconds: CFTimeInterval) -> Bool
    func verifyPasswordFieldFocus(requireEmptyField: Bool) -> PasswordFocusCheckResult
    func verifyPasswordFieldFocus(requireEmptyField: Bool, maxAllowedExistingCharacters: Int) -> PasswordFocusCheckResult
    /// Fast focus-continuity check during character-by-character typing (defaults to full check).
    func verifyFocusContinuity() -> PasswordFocusCheckResult
    /// Reads ONLY the integer character count (`kAXNumberOfCharactersAttribute`) to verify delivery (NEVER value!).
    func focusedFieldCharacterCount() -> Int?
    /// Releases any cached Accessibility element reference after an injection attempt completes or aborts.
    func clearCachedFocus()
}

nonisolated extension PasswordFocusChecking {
    func isSessionLocked() -> Bool {
        true
    }

    func isLockUIShowing() -> Bool {
        true
    }

    func activeInteractiveModifierFlags() -> CGEventFlags {
        []
    }

    func hasRecentHardwareKeyDown(since referenceMediaTime: CFTimeInterval) -> Bool {
        false
    }

    func hasHardwareKeyDownAfter(_ eventMediaTime: CFTimeInterval, toleranceSeconds: CFTimeInterval) -> Bool {
        false
    }

    func verifyPasswordFieldFocus(requireEmptyField: Bool, maxAllowedExistingCharacters: Int) -> PasswordFocusCheckResult {
        verifyPasswordFieldFocus(requireEmptyField: requireEmptyField)
    }

    func verifyFocusContinuity() -> PasswordFocusCheckResult {
        verifyPasswordFieldFocus(requireEmptyField: false)
    }

    func focusedFieldCharacterCount() -> Int? {
        nil
    }

    func clearCachedFocus() {}
}

/// Testable abstraction over per-character Unicode CGEvent posting & non-character lock-UI wake events.
nonisolated protocol KeystrokeEventPosting: Sendable {
    func postScreenSaverWakeShift() -> Bool
    func postScreenSaverWakeCursorNudge() -> Bool
    func postDeleteKey() -> Bool
    func postUnicodeCharacter(_ utf16Units: [UniChar]) -> Bool
    func postReturnKey() -> Bool
}

nonisolated extension KeystrokeEventPosting {
    func postScreenSaverWakeShift() -> Bool {
        true
    }

    func postScreenSaverWakeCursorNudge() -> Bool {
        true
    }

    func postDeleteKey() -> Bool {
        true
    }
}

// MARK: - Production macOS Accessibility Focus Checker

nonisolated final class SystemPasswordFocusChecker: PasswordFocusChecking, Sendable {
    private struct FocusCache: @unchecked Sendable {
        var element: AXUIElement?
        var ownerPID: pid_t = 0
    }

    static let interactiveModifierMask: CGEventFlags = [
        .maskCommand,
        .maskControl,
        .maskAlternate,
        .maskShift,
    ]

    let requireLockedSession: Bool
    let allowSelfProcessForTesting: Bool
    /// Enables the `com.apple.SecurityAgent` owner while the session is unlocked. Only set when
    /// the user opted into authorization-prompt integration in System Settings.
    let allowsAuthorizationPrompts: Bool
    let isSessionLockedProvider: @Sendable () -> Bool
    let isLockUIShowingProvider: @Sendable () -> Bool
    let interactiveModifiersProvider: @Sendable () -> CGEventFlags
    let secondsSinceHardwareKeyDownProvider: @Sendable () -> CFTimeInterval
    /// Resolves which trusted Apple process owns the focused field (`loginwindow` / `SecurityAgent`).
    let ownerResolver: @Sendable (pid_t) -> PasswordPromptOwner?
    /// Process identifier of the frontmost application, required to accept an authorization prompt.
    let frontmostPIDProvider: @Sendable () -> pid_t?

    private let focusCache = Mutex<FocusCache>(FocusCache())

    init(
        requireLockedSession: Bool = true,
        allowSelfProcessForTesting: Bool = false,
        allowsAuthorizationPrompts: Bool = false,
        isSessionLockedProvider: @escaping @Sendable () -> Bool = { LockScreenSessionMonitor.queryCGSessionIsLocked() },
        isLockUIShowingProvider: @escaping @Sendable () -> Bool = { LockScreenSessionMonitor.queryLockUIIsShowing() },
        interactiveModifiersProvider: @escaping @Sendable () -> CGEventFlags = {
            CGEventSource.flagsState(.hidSystemState).intersection(SystemPasswordFocusChecker.interactiveModifierMask)
        },
        secondsSinceHardwareKeyDownProvider: @escaping @Sendable () -> CFTimeInterval = {
            CGEventSource.secondsSinceLastEventType(.hidSystemState, eventType: .keyDown)
        },
        ownerResolver: @escaping @Sendable (pid_t) -> PasswordPromptOwner? = {
            SystemPasswordFocusChecker.systemTrustedOwner(pid: $0)
        },
        frontmostPIDProvider: @escaping @Sendable () -> pid_t? = {
            SystemPasswordFocusChecker.systemFrontmostPID()
        }
    ) {
        self.requireLockedSession = requireLockedSession
        self.allowSelfProcessForTesting = allowSelfProcessForTesting
        self.allowsAuthorizationPrompts = allowsAuthorizationPrompts
        self.isSessionLockedProvider = isSessionLockedProvider
        self.isLockUIShowingProvider = isLockUIShowingProvider
        self.interactiveModifiersProvider = interactiveModifiersProvider
        self.secondsSinceHardwareKeyDownProvider = secondsSinceHardwareKeyDownProvider
        self.ownerResolver = ownerResolver
        self.frontmostPIDProvider = frontmostPIDProvider
    }

    func isAccessibilityTrusted() -> Bool {
        AXIsProcessTrusted()
    }

    func isSessionLocked() -> Bool {
        !requireLockedSession || isSessionLockedProvider()
    }

    func isLockUIShowing() -> Bool {
        !requireLockedSession || isLockUIShowingProvider()
    }

    func activeInteractiveModifierFlags() -> CGEventFlags {
        interactiveModifiersProvider().intersection(Self.interactiveModifierMask)
    }

    func hasRecentHardwareKeyDown(since referenceMediaTime: CFTimeInterval) -> Bool {
        // Ignore keyDown events at or immediately around lock / wake transitions (e.g. Ctrl+Cmd+Q).
        let graceSeconds: CFTimeInterval = 0.25
        let elapsedSinceReference = CACurrentMediaTime() - referenceMediaTime
        guard elapsedSinceReference > graceSeconds else { return false }
        let sinceKeyDown = secondsSinceHardwareKeyDownProvider()
        guard sinceKeyDown.isFinite, sinceKeyDown >= 0 else { return false }
        return sinceKeyDown < (elapsedSinceReference - graceSeconds)
    }

    func hasHardwareKeyDownAfter(_ eventMediaTime: CFTimeInterval, toleranceSeconds: CFTimeInterval) -> Bool {
        let sinceKeyDown = secondsSinceHardwareKeyDownProvider()
        let now = CACurrentMediaTime()
        guard sinceKeyDown.isFinite, sinceKeyDown >= 0 else { return false }
        let lastKeyDownMediaTime = now - sinceKeyDown
        return lastKeyDownMediaTime > (eventMediaTime + max(0.0, toleranceSeconds))
    }

    func verifyPasswordFieldFocus(requireEmptyField: Bool) -> PasswordFocusCheckResult {
        verifyPasswordFieldFocus(requireEmptyField: requireEmptyField, maxAllowedExistingCharacters: 0)
    }

    func verifyPasswordFieldFocus(requireEmptyField: Bool, maxAllowedExistingCharacters: Int) -> PasswordFocusCheckResult {
        guard isAccessibilityTrusted() else {
            return .notFocused(.accessibilityNotTrusted, detail: "AXIsProcessTrusted=false")
        }

        if requireLockedSession && !isSessionLockedProvider() {
            return .notFocused(.sessionNotLocked, detail: "CGSSessionScreenIsLocked=false")
        }

        let (focusedElement, focusStatus) = Self.copyCurrentFocusedElement()
        guard let focusedElement else {
            return .notFocused(.noFocusedElement, detail: "axErr=\(focusStatus.rawValue)")
        }

        var ownerPID: pid_t = 0
        AXUIElementGetPid(focusedElement, &ownerPID)

        // Verify the focused control is a password / secure text field (`AXSubrole == AXSecureTextField`).
        let role = Self.copyStringAttribute(kAXRoleAttribute as CFString, from: focusedElement)
        let subrole = Self.copyStringAttribute(kAXSubroleAttribute as CFString, from: focusedElement)
        let isSecureField = (subrole == (kAXSecureTextFieldSubrole as String))
            || (role == (kAXSecureTextFieldSubrole as String))

        // NOTE: only the integer count attribute is read — NEVER `kAXValueAttribute`.
        let characterCount = Self.copyIntAttribute(kAXNumberOfCharactersAttribute as CFString, from: focusedElement)
        let isEnabled = Self.copyBoolAttribute(kAXEnabledAttribute as CFString, from: focusedElement) ?? true
        let resolvedOwner = allowSelfProcessForTesting ? nil : ownerResolver(ownerPID)
        let isFrontmostOwner = frontmostPIDProvider() == ownerPID

        let result = Self.evaluateFocus(
            isAccessibilityTrusted: true,
            requireLockedSession: requireLockedSession,
            sessionLocked: isSessionLockedProvider(),
            allowsAuthorizationPrompts: allowsAuthorizationPrompts,
            allowSelfProcess: allowSelfProcessForTesting,
            selfPID: getpid(),
            ownerPID: ownerPID,
            owner: resolvedOwner,
            isFrontmostOwner: isFrontmostOwner,
            isSecureField: isSecureField,
            isEnabled: isEnabled,
            characterCount: characterCount,
            requireEmptyField: requireEmptyField,
            maxAllowedExistingCharacters: maxAllowedExistingCharacters
        )

        if case .focusedSecureField = result {
            focusCache.withLock { cache in
                cache.element = focusedElement
                cache.ownerPID = ownerPID
            }
        }
        return result
    }

    /// Pure, testable focus verdict. All macOS facts (AX trust, session state, owner resolution,
    /// frontmost application, field role/state) are gathered by the caller, so the security matrix
    /// itself carries no IPC and can be exhaustively exercised off-device.
    static func evaluateFocus(
        isAccessibilityTrusted: Bool,
        requireLockedSession: Bool,
        sessionLocked: Bool,
        allowsAuthorizationPrompts: Bool,
        allowSelfProcess: Bool,
        selfPID: pid_t,
        ownerPID: pid_t,
        owner: PasswordPromptOwner?,
        isFrontmostOwner: Bool,
        isSecureField: Bool,
        isEnabled: Bool,
        characterCount: Int?,
        requireEmptyField: Bool,
        maxAllowedExistingCharacters: Int
    ) -> PasswordFocusCheckResult {
        guard isAccessibilityTrusted else {
            return .notFocused(.accessibilityNotTrusted, detail: "AXIsProcessTrusted=false")
        }

        if requireLockedSession && !sessionLocked {
            return .notFocused(.sessionNotLocked, detail: "CGSSessionScreenIsLocked=false")
        }

        guard ownerPID > 0 else {
            return .notFocused(.noFocusedElement, detail: "ownerPID=0")
        }

        if !allowSelfProcess && ownerPID == selfPID {
            return .notFocused(.focusedElementOwnedBySelf, detail: "ownerPID=\(ownerPID)")
        }

        // Trusted-owner enforcement: never type the password into our own process or a process whose
        // Apple code signature does not match the trusted owner for the current session state.
        if !allowSelfProcess {
            let decision = PasswordPromptPolicy(promptAuthEnabled: allowsAuthorizationPrompts)
                .decide(owner: owner, sessionLocked: sessionLocked)
            switch decision {
            case .allow(.lockScreen):
                break
            case .allow(.authorizationPrompt):
                // An authorization dialog may only receive the password while it is frontmost,
                // so a background/hidden window can never harvest it.
                guard isFrontmostOwner else {
                    return .notFocused(.focusedElementNotFrontmost, detail: "ownerPID=\(ownerPID)")
                }
            case .deny(.screenLocked):
                return .notFocused(.focusedElementNotLoginWindow, detail: "ownerPID=\(ownerPID)")
            case .deny:
                return .notFocused(.focusedElementNotTrustedPrompt, detail: "ownerPID=\(ownerPID)")
            }
        }

        guard isSecureField else {
            return .notFocused(
                .focusedElementNotSecureTextField,
                detail: "ownerPID=\(ownerPID)"
            )
        }

        if !isEnabled {
            return .notFocused(.focusedElementDisabled, detail: "ownerPID=\(ownerPID)")
        }

        // Before starting injection, if the user has already started typing manually into the
        // password box, yield immediately so manual input is never corrupted!
        let allowedChars = max(0, maxAllowedExistingCharacters)
        if requireEmptyField, let charCount = characterCount, charCount > allowedChars {
            return .notFocused(.userAlreadyTyping, detail: "ownerPID=\(ownerPID) nonEmptyField=true")
        }

        return .focusedSecureField(ownerPID: ownerPID)
    }

    /// Fast 1-IPC continuity check between consecutive characters: confirms session is still locked
    /// and the currently focused AX element equals the previously verified `AXSecureTextField`.
    func verifyFocusContinuity() -> PasswordFocusCheckResult {
        guard isAccessibilityTrusted() else {
            return .notFocused(.accessibilityNotTrusted, detail: "AXIsProcessTrusted=false")
        }
        if requireLockedSession && !isSessionLockedProvider() {
            return .notFocused(.sessionNotLocked, detail: "CGSSessionScreenIsLocked=false")
        }

        let cached = focusCache.withLock { $0 }
        guard let cachedElement = cached.element else {
            return verifyPasswordFieldFocus(requireEmptyField: false)
        }

        let (currentFocused, status) = Self.copyCurrentFocusedElement()
        guard let currentFocused else {
            return .notFocused(.noFocusedElement, detail: "axErr=\(status.rawValue)")
        }
        if CFEqual(currentFocused, cachedElement) {
            return .focusedSecureField(ownerPID: cached.ownerPID)
        }
        // Focused element reference changed -> run full role/subrole verification before deciding.
        return verifyPasswordFieldFocus(requireEmptyField: false)
    }

    func focusedFieldCharacterCount() -> Int? {
        let cached = focusCache.withLock { $0 }
        guard let el = cached.element ?? Self.copyCurrentFocusedElement().0 else { return nil }
        return Self.copyIntAttribute(kAXNumberOfCharactersAttribute as CFString, from: el)
    }

    func clearCachedFocus() {
        focusCache.withLock { cache in
            cache.element = nil
            cache.ownerPID = 0
        }
    }

    private struct VerifiedProcessIdentity: Equatable, Sendable {
        let pid: pid_t
        let startSec: Int
        let startUsec: Int32
    }

    private static let axMessagingTimeoutSeconds: Float = 0.35
    /// Last process identity verified against each trusted owner's Apple requirement, keyed by owner.
    private static let cachedTrustedOwners = Mutex<[String: VerifiedProcessIdentity]>([:])

    nonisolated(unsafe) private static let systemWideElement: AXUIElement = {
        let element = AXUIElementCreateSystemWide()
        AXUIElementSetMessagingTimeout(element, axMessagingTimeoutSeconds)
        return element
    }()

    nonisolated(unsafe) private static let ownerRequirements: [PasswordPromptOwner: SecRequirement] = {
        var requirements: [PasswordPromptOwner: SecRequirement] = [:]
        for owner in PasswordPromptOwner.allCases {
            var requirement: SecRequirement?
            if SecRequirementCreateWithString(owner.secRequirementExpression as CFString, [], &requirement) == errSecSuccess,
               let requirement {
                requirements[owner] = requirement
            }
        }
        return requirements
    }()

    private static func processStartTime(pid: pid_t) -> (sec: Int, usec: Int32)? {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        let rc = sysctl(&mib, u_int(mib.count), &info, &size, nil, 0)
        guard rc == 0, size == MemoryLayout<kinfo_proc>.size else { return nil }
        let tv = info.kp_proc.p_starttime
        return (tv.tv_sec, tv.tv_usec)
    }

    /// Resolves which trusted Apple process owns `pid` by evaluating its code signature against
    /// the `loginwindow` and `SecurityAgent` requirements. Returns `nil` for anything else —
    /// including a third-party process that spoofed a bundle identifier, because `anchor apple`
    /// cannot be satisfied without an Apple signature.
    static func systemTrustedOwner(pid: pid_t) -> PasswordPromptOwner? {
        guard pid > 0 else { return nil }
        let identity = processStartTime(pid: pid).map {
            VerifiedProcessIdentity(pid: pid, startSec: $0.sec, startUsec: $0.usec)
        }

        for owner in PasswordPromptOwner.allCases {
            if let identity, cachedTrustedOwners.withLock({ $0[owner.rawValue] == identity }) {
                return owner
            }
            guard let requirement = ownerRequirements[owner] else { continue }
            let attributes: [CFString: Any] = [kSecGuestAttributePid: NSNumber(value: pid)]
            var code: SecCode?
            guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess,
                  let code,
                  SecCodeCheckValidity(code, [], requirement) == errSecSuccess else {
                continue
            }
            if let identity {
                cachedTrustedOwners.withLock { $0[owner.rawValue] = identity }
            }
            return owner
        }
        return nil
    }

    /// Process identifier of the frontmost application (system-wide), used to require that the
    /// authorization dialog which will receive the password is actually the visible front window.
    static func systemFrontmostPID() -> pid_t? {
        NSWorkspace.shared.frontmostApplication?.processIdentifier
    }

    static func isAccessibilityTrustedNow() -> Bool {
        AXIsProcessTrusted()
    }

    /// Read-only probe used by `PasswordPromptMonitor`: reports a *focused secure text field* owned by
    /// the frontmost authorization dialog host. Field contents are never read.
    static func focusedAuthorizationPromptCandidate() -> (owner: PasswordPromptOwner, ownerPID: pid_t)? {
        let (focusedElement, _) = copyCurrentFocusedElement()
        guard let focusedElement else { return nil }

        var ownerPID: pid_t = 0
        AXUIElementGetPid(focusedElement, &ownerPID)
        guard ownerPID > 0, ownerPID != getpid() else { return nil }
        guard let owner = systemTrustedOwner(pid: ownerPID), owner == .securityAgent else { return nil }
        guard systemFrontmostPID() == ownerPID else { return nil }

        let role = copyStringAttribute(kAXRoleAttribute as CFString, from: focusedElement)
        let subrole = copyStringAttribute(kAXSubroleAttribute as CFString, from: focusedElement)
        let isSecureField = (subrole == (kAXSecureTextFieldSubrole as String))
            || (role == (kAXSecureTextFieldSubrole as String))
        guard isSecureField else { return nil }

        return (owner, ownerPID)
    }

    private static func copyCurrentFocusedElement() -> (AXUIElement?, AXError) {
        let systemWide = systemWideElement
        var focusedRef: CFTypeRef?
        var focusStatus = AXUIElementCopyAttributeValue(
            systemWide,
            kAXFocusedUIElementAttribute as CFString,
            &focusedRef
        )

        if focusStatus != .success || focusedRef == nil {
            var appRef: CFTypeRef?
            let appStatus = AXUIElementCopyAttributeValue(
                systemWide,
                kAXFocusedApplicationAttribute as CFString,
                &appRef
            )
            if appStatus == .success, let appObj = appRef, CFGetTypeID(appObj) == AXUIElementGetTypeID() {
                let appElement = unsafeDowncast(appObj, to: AXUIElement.self)
                AXUIElementSetMessagingTimeout(appElement, axMessagingTimeoutSeconds)
                focusStatus = AXUIElementCopyAttributeValue(
                    appElement,
                    kAXFocusedUIElementAttribute as CFString,
                    &focusedRef
                )
            }
        }

        guard focusStatus == .success,
              let focusedObj = focusedRef,
              CFGetTypeID(focusedObj) == AXUIElementGetTypeID() else {
            return (nil, focusStatus)
        }
        let focusedElement = unsafeDowncast(focusedObj, to: AXUIElement.self)
        AXUIElementSetMessagingTimeout(focusedElement, axMessagingTimeoutSeconds)
        return (focusedElement, .success)
    }

    private static func copyStringAttribute(_ attribute: CFString, from element: AXUIElement) -> String? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute, &value) == .success else { return nil }
        return value as? String
    }

    private static func copyBoolAttribute(_ attribute: CFString, from element: AXUIElement) -> Bool? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute, &value) == .success else { return nil }
        if let num = value as? NSNumber {
            return num.boolValue
        }
        return value as? Bool
    }

    private static func copyIntAttribute(_ attribute: CFString, from element: AXUIElement) -> Int? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute, &value) == .success else { return nil }
        return (value as? NSNumber)?.intValue
    }
}

// MARK: - Production Per-Character Unicode CGEvent Poster

nonisolated struct SystemCGEventKeystrokePoster: KeystrokeEventPosting {
    let eventTapLocation: CGEventTapLocation
    let keyDownToUpMicros: useconds_t

    init(
        eventTapLocation: CGEventTapLocation = .cghidEventTap,
        keyDownToUpMicros: useconds_t = 3_000
    ) {
        self.eventTapLocation = eventTapLocation
        self.keyDownToUpMicros = keyDownToUpMicros
    }

    /// Creates an isolated `.privateState` event source (immune to live hardware modifier state)
    /// while preserving hardware `keyboardType` for `loginwindow`.
    private static func makeCleanEventSource() -> CGEventSource? {
        if let source = CGEventSource(stateID: .privateState) {
            if source.keyboardType == 0,
               let hid = CGEventSource(stateID: .hidSystemState),
               hid.keyboardType != 0 {
                source.keyboardType = hid.keyboardType
            }
            return source
        }
        return CGEventSource(stateID: .hidSystemState)
    }

    /// Posts a non-character Shift `.flagsChanged` tap to dismiss an active ScreenSaver (`SACScreenSaverStopNow`)
    /// without inserting any character into the password box or putting the display to sleep.
    func postScreenSaverWakeShift() -> Bool {
        let source = Self.makeCleanEventSource()
        let shiftKeyCode = CGKeyCode(kVK_Shift)
        guard let shiftDown = CGEvent(keyboardEventSource: source, virtualKey: shiftKeyCode, keyDown: true),
              let shiftUp = CGEvent(keyboardEventSource: source, virtualKey: shiftKeyCode, keyDown: false) else {
            return false
        }
        shiftDown.type = .flagsChanged
        shiftDown.flags = .maskShift
        shiftDown.post(tap: eventTapLocation)

        usleep(12_000)

        shiftUp.type = .flagsChanged
        shiftUp.flags = []
        shiftUp.post(tap: eventTapLocation)
        return true
    }

    /// Fallback non-character cursor nudge toward the main display center (avoiding hot corners)
    /// in case `ScreenSaverDaemon` ignored modifier-only `flagsChanged` events.
    func postScreenSaverWakeCursorNudge() -> Bool {
        let source = Self.makeCleanEventSource()
        let currentPos = CGEvent(source: nil)?.location ?? CGPoint(x: 400, y: 400)
        let bounds = CGDisplayBounds(CGMainDisplayID())
        let deltaX: CGFloat = (currentPos.x > bounds.midX) ? -32 : 32
        let nudgedPos = CGPoint(x: currentPos.x + deltaX, y: currentPos.y)
        guard let moveOut = CGEvent(
            mouseEventSource: source,
            mouseType: .mouseMoved,
            mouseCursorPosition: nudgedPos,
            mouseButton: .left
        ) else {
            return false
        }
        moveOut.setIntegerValueField(.mouseEventDeltaX, value: Int64(deltaX))
        moveOut.setIntegerValueField(.mouseEventDeltaY, value: 0)
        moveOut.post(tap: eventTapLocation)

        // Restore cursor position only when it wasn't resting on a screen edge / potential Hot Corner.
        let safeMargin: CGFloat = 24
        let nearEdge = currentPos.x < bounds.minX + safeMargin
            || currentPos.x > bounds.maxX - safeMargin
            || currentPos.y < bounds.minY + safeMargin
            || currentPos.y > bounds.maxY - safeMargin
        if !nearEdge,
           let moveBack = CGEvent(
               mouseEventSource: source,
               mouseType: .mouseMoved,
               mouseCursorPosition: currentPos,
               mouseButton: .left
           ) {
            usleep(15_000)
            moveBack.setIntegerValueField(.mouseEventDeltaX, value: Int64(-deltaX))
            moveBack.setIntegerValueField(.mouseEventDeltaY, value: 0)
            moveBack.post(tap: eventTapLocation)
        }
        return true
    }

    /// Posts Backspace (`kVK_Delete`, `flags = []`) to erase the benign reveal character before typing the password.
    func postDeleteKey() -> Bool {
        let source = Self.makeCleanEventSource()
        let deleteKeyCode = CGKeyCode(kVK_Delete)
        guard let keyDown = CGEvent(keyboardEventSource: source, virtualKey: deleteKeyCode, keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: source, virtualKey: deleteKeyCode, keyDown: false) else {
            return false
        }
        keyDown.flags = []
        keyDown.setIntegerValueField(.keyboardEventAutorepeat, value: 0)
        keyDown.post(tap: eventTapLocation)

        if keyDownToUpMicros > 0 {
            usleep(max(keyDownToUpMicros, 5_000))
        }

        keyUp.flags = []
        keyUp.post(tap: eventTapLocation)
        return true
    }

    /// Posts ONE character via `CGEvent.keyboardSetUnicodeString` (`virtualKey = 0`, `flags = []`).
    /// Uses `.privateState` source (preserves `keyboardType` while staying isolated from hardware modifiers)
    /// and clears modifier flags (`flags = []`) so Caps Lock / Cmd / Ctrl / Shift never corrupt Unicode output.
    func postUnicodeCharacter(_ utf16Units: [UniChar]) -> Bool {
        guard !utf16Units.isEmpty else { return false }
        let source = Self.makeCleanEventSource()
        guard let keyDown = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: false) else {
            return false
        }

        var units = utf16Units
        defer { RecognizeMeSecureMemory.zeroOut(&units) }

        keyDown.flags = []
        keyDown.setIntegerValueField(.keyboardEventAutorepeat, value: 0)
        keyDown.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
        keyDown.post(tap: eventTapLocation)

        if keyDownToUpMicros > 0 {
            usleep(keyDownToUpMicros)
        }

        keyUp.flags = []
        keyUp.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
        keyUp.post(tap: eventTapLocation)
        return true
    }

    /// Posts Return (`kVK_Return`, `flags = []`) to submit the password field.
    func postReturnKey() -> Bool {
        let source = Self.makeCleanEventSource()
        let returnKeyCode = CGKeyCode(kVK_Return)
        guard let keyDown = CGEvent(keyboardEventSource: source, virtualKey: returnKeyCode, keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: source, virtualKey: returnKeyCode, keyDown: false) else {
            return false
        }
        keyDown.flags = []
        keyDown.setIntegerValueField(.keyboardEventAutorepeat, value: 0)
        keyDown.post(tap: eventTapLocation)

        if keyDownToUpMicros > 0 {
            usleep(max(keyDownToUpMicros, 10_000))
        }

        keyUp.flags = []
        keyUp.post(tap: eventTapLocation)
        return true
    }
}

// MARK: - Lock-Screen Password Injector

nonisolated final class LockScreenPasswordInjector: Sendable {
    private let escrowVault: EscrowSecretVault
    /// Per-target focus verifier: the lock screen requires a locked session and `loginwindow`,
    /// the authorization prompt requires an unlocked session and a frontmost `SecurityAgent`.
    private let focusCheckerFactory: @Sendable (PasswordInjectionTarget) -> any PasswordFocusChecking
    private let eventPoster: any KeystrokeEventPosting
    private let interCharacterDelayNanoseconds: UInt64
    private let preReturnDelayNanoseconds: UInt64
    private let postWakeSettleNanoseconds: UInt64
    private let initialLockUISettleMilliseconds: Double
    private let revealPasswordFieldBeforeTyping: Bool
    private let revealFieldSettleNanoseconds: UInt64
    private let postDeleteSettleNanoseconds: UInt64
    private let screenSaverWakeTimeoutMilliseconds: Double
    private let modifierReleaseTimeoutMilliseconds: Double
    private let maxReceiptAgeSeconds: TimeInterval

    private let consumedReceiptTimestamps = Mutex<[UUID: Date]>([:])
    private static let injectionQueue = DispatchQueue(
        label: "ryo.RecognizeMe.passwordInjector",
        qos: .userInteractive
    )
    private static let maxConsumedReceiptRetentionCount = 64
    private static let pollIntervalNanoseconds: UInt64 = 15_000_000 // 15 ms
    private static let wakeCursorFallbackMilliseconds: Double = 150.0

    init(
        escrowVault: EscrowSecretVault = EscrowSecretVault(),
        focusChecker: (any PasswordFocusChecking)? = nil,
        focusCheckerFactory: (@Sendable (PasswordInjectionTarget) -> any PasswordFocusChecking)? = nil,
        eventPoster: any KeystrokeEventPosting = SystemCGEventKeystrokePoster(),
        interCharacterDelayMilliseconds: Double = 12.0,
        preReturnDelayMilliseconds: Double = 60.0,
        postWakeSettleMilliseconds: Double = 260.0,
        initialLockUISettleMilliseconds: Double = 650.0,
        revealPasswordFieldBeforeTyping: Bool = true,
        revealFieldSettleMilliseconds: Double = 100.0,
        postDeleteSettleMilliseconds: Double = 35.0,
        screenSaverWakeTimeoutMilliseconds: Double = 1_200.0,
        modifierReleaseTimeoutMilliseconds: Double = 600.0,
        maxReceiptAgeSeconds: TimeInterval = 5.0
    ) {
        self.escrowVault = escrowVault
        if let focusCheckerFactory {
            self.focusCheckerFactory = focusCheckerFactory
        } else if let focusChecker {
            self.focusCheckerFactory = { (_: PasswordInjectionTarget) in focusChecker }
        } else {
            self.focusCheckerFactory = { target in
                SystemPasswordFocusChecker(
                    requireLockedSession: target.requiresLockedSession,
                    allowsAuthorizationPrompts: target == .authorizationPrompt
                )
            }
        }
        self.eventPoster = eventPoster
        self.interCharacterDelayNanoseconds = UInt64(max(0.0, interCharacterDelayMilliseconds) * 1_000_000.0)
        self.preReturnDelayNanoseconds = UInt64(max(0.0, preReturnDelayMilliseconds) * 1_000_000.0)
        self.postWakeSettleNanoseconds = UInt64(max(0.0, postWakeSettleMilliseconds) * 1_000_000.0)
        self.initialLockUISettleMilliseconds = max(0.0, initialLockUISettleMilliseconds)
        self.revealPasswordFieldBeforeTyping = revealPasswordFieldBeforeTyping
        self.revealFieldSettleNanoseconds = UInt64(max(0.0, revealFieldSettleMilliseconds) * 1_000_000.0)
        self.postDeleteSettleNanoseconds = UInt64(max(0.0, postDeleteSettleMilliseconds) * 1_000_000.0)
        self.screenSaverWakeTimeoutMilliseconds = max(100.0, screenSaverWakeTimeoutMilliseconds)
        self.modifierReleaseTimeoutMilliseconds = max(50.0, modifierReleaseTimeoutMilliseconds)
        self.maxReceiptAgeSeconds = max(0.5, maxReceiptAgeSeconds)
    }

    /// Pre-checks Accessibility permission & password field focus without touching Keychain.
    /// When `allowPendingLockUI` is `true` and an idle ScreenSaver is active (`isLockUIShowing == false`),
    /// confirms AX trust and locked session while deferring focused-element verification until after wake.
    /// `target` selects the verification regime: lock screen (unchanged) or authorization prompt.
    func preflightFocusCheck(
        target: PasswordInjectionTarget = .lockScreen,
        allowPendingLockUI: Bool = false,
        maxAllowedExistingCharacters: Int = 0
    ) -> PasswordFocusCheckResult {
        let checker = focusCheckerFactory(target)
        if target == .lockScreen && allowPendingLockUI && !checker.isLockUIShowing() {
            guard checker.isAccessibilityTrusted() else {
                return .notFocused(.accessibilityNotTrusted, detail: "AXIsProcessTrusted=false")
            }
            guard checker.isSessionLocked() else {
                return .notFocused(.sessionNotLocked, detail: "CGSSessionScreenIsLocked=false")
            }
            return .focusedSecureField(ownerPID: 0)
        }
        return checker.verifyPasswordFieldFocus(
            requireEmptyField: true,
            maxAllowedExistingCharacters: maxAllowedExistingCharacters
        )
    }

    /// Verifies the single-use `UnlockAuthorizationReceipt` against `adjudicator`, ensures the Lock UI
    /// is awake and settled (preventing `LWScreenLock startUnlock:` from wiping the field mid-typing),
    /// confirms Accessibility + password-box focus + no held modifiers, reads the secret strictly from
    /// `EscrowSecretVault`, reveals the hidden password field, injects per-character Unicode CGEvents
    /// + Return, and scrubs all secret bytes before returning.
    ///
    /// When `intentTriggerKeyDownAt` is non-nil (Trigger B opened the unlock gate via a single `.keyDown`),
    /// that single keypress is permitted instead of aborting as `.userAlreadyTyping`, any subsequent `.keyDown`
    /// still aborts immediately, and one extra `kVK_Delete` clears any single character it may have inserted.
    ///
    /// Runs blocking AX IPC, Keychain reads, and timed per-character `CGEvent` posting on a
    /// dedicated serial GCD queue (`Self.injectionQueue`) so neither `@MainActor` nor Swift's
    /// cooperative thread pool is ever blocked by `usleep` / synchronous Accessibility calls.
    func redeemAndInject(
        receipt: UnlockAuthorizationReceipt,
        adjudicator: any UnlockAdjudicating,
        target: PasswordInjectionTarget = .lockScreen,
        lockUIShownAt: CFTimeInterval? = nil,
        intentTriggerKeyDownAt: CFTimeInterval? = nil,
        isWakePassthrough: Bool = false,
        typingGuardReferenceMediaTime: CFTimeInterval? = nil
    ) async -> PasswordInjectionOutcome {
        // 1. Validate receipt freshness & key tag before any Keychain or UI work.
        let now = Date()
        let age = now.timeIntervalSince(receipt.issuedAt)
        guard age >= -1.0 && age <= maxReceiptAgeSeconds else {
            return .aborted(.receiptExpired)
        }
        guard receipt.escrowKeyTag == escrowVault.escrowKeyTag else {
            return .aborted(.receiptKeyTagMismatch)
        }

        // 2. Independently confirm with UnlockAdjudicator that this receipt is genuinely recorded as `.unlocked`.
        let lookup = await adjudicator.lookUpOutcome(operationID: receipt.operationID)
        guard case .success(.unlocked(let recordedReceipt, _)) = lookup,
              recordedReceipt == receipt else {
            return .aborted(.receiptAdjudicatorMismatch)
        }

        // 3-7. Run all blocking AX/Keychain/CGEvent work on the dedicated serial injection queue.
        return await withCheckedContinuation { continuation in
            Self.injectionQueue.async { [self] in
                let outcome = self.executeInjectionOnDedicatedQueue(
                    receipt: receipt,
                    validationNow: now,
                    target: target,
                    lockUIShownAt: lockUIShownAt,
                    intentTriggerKeyDownAt: intentTriggerKeyDownAt,
                    isWakePassthrough: isWakePassthrough,
                    typingGuardReferenceMediaTime: typingGuardReferenceMediaTime
                )
                continuation.resume(returning: outcome)
            }
        }
    }

    private func executeInjectionOnDedicatedQueue(
        receipt: UnlockAuthorizationReceipt,
        validationNow now: Date,
        target: PasswordInjectionTarget,
        lockUIShownAt: CFTimeInterval?,
        intentTriggerKeyDownAt: CFTimeInterval?,
        isWakePassthrough: Bool,
        typingGuardReferenceMediaTime: CFTimeInterval?
    ) -> PasswordInjectionOutcome {
        let checker = focusCheckerFactory(target)
        defer { checker.clearCachedFocus() }

        // 3. Single-use receipt check (read-only pre-check before waking UI; atomic reserve before Keychain load).
        let alreadyConsumed = consumedReceiptTimestamps.withLock { $0[receipt.receiptID] != nil }
        guard !alreadyConsumed else {
            return .aborted(.receiptAlreadyConsumed)
        }

        // 4a. Confirm Accessibility trust & active lock session before preparing Lock UI.
        guard checker.isAccessibilityTrusted() else {
            return .aborted(.accessibilityNotTrusted)
        }
        guard checker.isSessionLocked() else {
            return .aborted(.sessionNotLocked)
        }

        // 4b. Prepare Lock UI:
        //   - If an idle ScreenSaver is active (`screenLockUIIsShowing == 0`), dismiss it with a harmless
        //     non-character wake event and wait for `LWScreenLock startUnlock:` -> `hidePasswordField` ->
        //     `setPasswordFieldString: ""` -> `showScreenLock:` to finish BEFORE typing character #1!
        //   - If Lock UI just appeared, wait out `_screenLockWindowDidShow`'s async `setPasswordFieldString: ""`.
        //   - Wait briefly for any physically held interactive modifier keys (Cmd/Ctrl/Opt/Shift) to release.
        let prepStart = CACurrentMediaTime()
        var wokeScreenSaver = false
        var effectiveLockUIShownAt = lockUIShownAt

        if target == .lockScreen && !checker.isLockUIShowing() {
            wokeScreenSaver = true
            guard eventPoster.postScreenSaverWakeShift() else {
                return .aborted(.eventCreationFailed)
            }

            let wakeDeadline = CACurrentMediaTime() + (screenSaverWakeTimeoutMilliseconds / 1_000.0)
            let cursorFallbackAt = CACurrentMediaTime() + (Self.wakeCursorFallbackMilliseconds / 1_000.0)
            var didNudgeCursor = false

            while !checker.isLockUIShowing() {
                guard checker.isAccessibilityTrusted() else {
                    return .aborted(.accessibilityNotTrusted)
                }
                guard checker.isSessionLocked() else {
                    return .aborted(.sessionNotLocked)
                }
                let currentTime = CACurrentMediaTime()
                if currentTime >= wakeDeadline {
                    return .aborted(.lockUINotReady)
                }
                if !didNudgeCursor && currentTime >= cursorFallbackAt {
                    didNudgeCursor = true
                    _ = eventPoster.postScreenSaverWakeCursorNudge()
                }
                Self.sleepNanoseconds(Self.pollIntervalNanoseconds)
            }

            effectiveLockUIShownAt = CACurrentMediaTime()
            if postWakeSettleNanoseconds > 0 {
                Self.sleepNanoseconds(postWakeSettleNanoseconds)
            }
        } else if target == .lockScreen, let shownAt = lockUIShownAt, initialLockUISettleMilliseconds > 0 {
            let elapsedMs = (CACurrentMediaTime() - shownAt) * 1_000.0
            let remainingMs = initialLockUISettleMilliseconds - elapsedMs
            if remainingMs > 0 {
                let remainingNs = UInt64(remainingMs * 1_000_000.0)
                Self.sleepNanoseconds(remainingNs)
            }
        }

        // Wait for any held interactive physical modifier keys (`Cmd`/`Ctrl`/`Opt`/`Shift`, e.g. from Ctrl+Cmd+Q)
        // so `.cghidEventTap` never merges them into our Unicode keystrokes and triggers `Cmd+A` / `Ctrl+A`.
        if !checker.activeInteractiveModifierFlags().isEmpty {
            let modDeadline = CACurrentMediaTime() + (modifierReleaseTimeoutMilliseconds / 1_000.0)
            while !checker.activeInteractiveModifierFlags().isEmpty {
                guard checker.isAccessibilityTrusted() else {
                    return .aborted(.accessibilityNotTrusted)
                }
                guard checker.isSessionLocked() else {
                    return .aborted(.sessionNotLocked)
                }
                if CACurrentMediaTime() >= modDeadline {
                    return .aborted(.modifiersHeld)
                }
                Self.sleepNanoseconds(Self.pollIntervalNanoseconds)
            }
        }
        let lockUIPrepMs = (CACurrentMediaTime() - prepStart) * 1_000.0

        // 4c. Confirm Accessibility trust, focused empty password box, and zero manual typing BEFORE touching Keychain!
        let maxAllowedExistingCharacters = (intentTriggerKeyDownAt != nil || isWakePassthrough) ? 1 : 0
        let verifiedOwnerPID: pid_t
        switch checker.verifyPasswordFieldFocus(
            requireEmptyField: true,
            maxAllowedExistingCharacters: maxAllowedExistingCharacters
        ) {
        case .focusedSecureField(let pid):
            verifiedOwnerPID = pid
        case .notFocused(.accessibilityNotTrusted, _):
            return .aborted(.accessibilityNotTrusted)
        case .notFocused(.sessionNotLocked, _):
            return .aborted(.sessionNotLocked)
        case .notFocused(.userAlreadyTyping, _):
            return .aborted(.userAlreadyTyping)
        case .notFocused:
            return .aborted(.focusLostBeforeInjection)
        }

        // Fallback manual-typing check because `NSSecureTextField` does not expose `kAXNumberOfCharactersAttribute`.
        // - Trigger B `.keyDown`: permit that single keypress, abort if any subsequent key was pressed.
        // - `.wakePassthrough`: permit one isolated display-wake tap (e.g. a second Spacebar tap while the
        //   backlight turns on within `0.85 s` of `shownAt`, provided no key was pressed in the last `0.15 s`),
        //   clearing it with a single `kVK_Delete` below while still aborting immediately on active typing.
        var hadIsolatedWakeKeyTap = false
        if let triggerKeyAt = intentTriggerKeyDownAt {
            if checker.hasHardwareKeyDownAfter(
                triggerKeyAt,
                toleranceSeconds: LockScreenUnlockGateDefaults.postIntentSecondKeyDownToleranceSeconds
            ) {
                return .aborted(.userAlreadyTyping)
            }
        } else if let shownAt = effectiveLockUIShownAt,
                  checker.hasRecentHardwareKeyDown(since: shownAt) {
            if isWakePassthrough {
                let checkNow = CACurrentMediaTime()
                let keyAfterWakeWindow = checker.hasHardwareKeyDownAfter(shownAt, toleranceSeconds: 0.85)
                let activelyTypingNow = checker.hasHardwareKeyDownAfter(checkNow - 0.15, toleranceSeconds: 0.0)
                if keyAfterWakeWindow || activelyTypingNow {
                    return .aborted(.userAlreadyTyping)
                }
                hadIsolatedWakeKeyTap = true
            } else {
                return .aborted(.userAlreadyTyping)
            }
        }

        // Authorization prompts: if the user physically typed after the dialog appeared, yield so the
        // injected password never mixes with manual input.
        if target == .authorizationPrompt,
           let reference = typingGuardReferenceMediaTime,
           checker.hasHardwareKeyDownAfter(reference, toleranceSeconds: 0) {
            return .aborted(.userAlreadyTyping)
        }

        // Atomically reserve single-use receipt right before reading the escrowed secret from Keychain.
        let pruneHorizon = maxReceiptAgeSeconds * 2.0
        let reserved = consumedReceiptTimestamps.withLock { seen -> Bool in
            if seen[receipt.receiptID] != nil {
                return false
            }
            if seen.count >= Self.maxConsumedReceiptRetentionCount {
                seen = seen.filter { _, seenAt in
                    now.timeIntervalSince(seenAt) <= pruneHorizon
                }
            }
            seen[receipt.receiptID] = now
            return true
        }
        guard reserved else {
            return .aborted(.receiptAlreadyConsumed)
        }

        let charCountBefore = checker.focusedFieldCharacterCount()

        // 5. Retrieve secret exclusively from Keychain EscrowSecretVault and scrub on every exit path.
        let kcStart = CACurrentMediaTime()
        var secretData: Data
        do {
            secretData = try escrowVault.loadSecretInternal()
        } catch {
            return .aborted(.escrowSecretUnavailable)
        }
        let keychainMs = (CACurrentMediaTime() - kcStart) * 1000.0
        defer {
            RecognizeMeSecureMemory.zeroOut(&secretData)
        }

        // Decode UTF-8 directly into per-scalar UTF-16 slices without allocating an immutable Swift `String`,
        // keeping surrogate pairs intact and allowing every byte of secret material to be scrubbed via `memset_s`.
        guard !secretData.isEmpty,
              var characterSlices = Self.decodeUTF8ToPerScalarUTF16(secretData) else {
            return .aborted(.escrowSecretMalformed)
        }
        let expectedSliceCount = characterSlices.count
        defer {
            RecognizeMeSecureMemory.zeroOutNested(&characterSlices)
        }

        let typingStart = CACurrentMediaTime()

        // 5.5. Reveal & clear hidden lock-screen password field before injecting any real password character.
        // On macOS with Touch ID / Apple Watch enabled, `LWDefaultScreenLockUI` initially hides the password
        // text field (`_setPasswordTextFieldHidden: 1`). The first keypress synchronously runs `Prewarm SPS`
        // (5–30+ ms), deactivates Apple Watch AutoUnlock, unhides the field, and calls `setPasswordFieldString:`.
        // Isolating that transition on a benign `"a"` + `kVK_Delete` (with an AX main-thread barrier in between)
        // guarantees password character #1 and #2 are never dropped, overwritten, or reordered.
        var revealedField = false
        if target == .lockScreen && revealPasswordFieldBeforeTyping {
            if let abortReason = checkLiveInjectionSafety(checker: checker) {
                return .aborted(abortReason)
            }
            guard eventPoster.postUnicodeCharacter([0x0061]) else {
                return .aborted(.eventCreationFailed)
            }
            revealedField = true

            if revealFieldSettleNanoseconds > 0 {
                Self.sleepNanoseconds(revealFieldSettleNanoseconds)
            }

            // Synchronous AX check also barriers against `loginwindow`'s main thread completing `keyPressed:`.
            if let abortReason = checkLiveInjectionSafety(checker: checker) {
                return .aborted(abortReason)
            }
            guard eventPoster.postDeleteKey() else {
                return .aborted(.eventCreationFailed)
            }

            if postDeleteSettleNanoseconds > 0 {
                Self.sleepNanoseconds(postDeleteSettleNanoseconds)
            }
        }

        // If Trigger B opened the gate via a single `.keyDown` (e.g. Spacebar or a letter key),
        // `loginwindow` may have inserted 1 character into the focused `NSSecureTextField`.
        // Clear at most that 1 character with a single `kVK_Delete` (silent no-op if already empty).
        var clearedIntentCharacter = false
        if (intentTriggerKeyDownAt != nil || hadIsolatedWakeKeyTap) && (charCountBefore == nil || (charCountBefore ?? 0) > 0) {
            if let abortReason = checkLiveInjectionSafety(checker: checker) {
                return .aborted(abortReason)
            }
            guard eventPoster.postDeleteKey() else {
                return .aborted(.eventCreationFailed)
            }
            clearedIntentCharacter = true

            if postDeleteSettleNanoseconds > 0 {
                Self.sleepNanoseconds(postDeleteSettleNanoseconds)
            }
        }

        // 6. Inject strictly character-by-character, re-verifying focus continuity & clean modifiers before every character!
        for slice in characterSlices {
            if let abortReason = checkLiveInjectionSafety(checker: checker) {
                return .aborted(abortReason)
            }

            guard eventPoster.postUnicodeCharacter(slice) else {
                return .aborted(.eventCreationFailed)
            }

            if interCharacterDelayNanoseconds > 0 {
                Self.sleepNanoseconds(interCharacterDelayNanoseconds)
            }
        }

        if preReturnDelayNanoseconds > 0 {
            Self.sleepNanoseconds(preReturnDelayNanoseconds)
        }

        // Secret-free delivery telemetry: ONLY booleans (`charsIncreased`, `exactDelta`), NEVER values or counts.
        let charCountAfter = checker.focusedFieldCharacterCount()
        let acceptedAny: Bool?
        let matchedDelta: Bool?
        let effectiveCharCountBefore: Int?
        if let before = charCountBefore {
            effectiveCharCountBefore = (clearedIntentCharacter && before > 0) ? (before - 1) : before
        } else {
            effectiveCharCountBefore = nil
        }
        if let before = effectiveCharCountBefore, let after = charCountAfter {
            acceptedAny = (after > before)
            matchedDelta = (after - before) == expectedSliceCount
        } else {
            acceptedAny = nil
            matchedDelta = nil
        }

        // 7. Final focus & modifier verification before pressing Return.
        if let abortReason = checkLiveInjectionSafety(checker: checker) {
            return .aborted(abortReason)
        }

        guard eventPoster.postReturnKey() else {
            return .aborted(.eventCreationFailed)
        }
        let typingMs = (CACurrentMediaTime() - typingStart) * 1000.0

        let diagnostics = PasswordInjectionDiagnostics(
            ownerPID: verifiedOwnerPID,
            postEventAccess: CGPreflightPostEventAccess(),
            lockUIPrepMs: lockUIPrepMs,
            wokeScreenSaver: wokeScreenSaver,
            revealedPasswordField: revealedField,
            keychainMs: keychainMs,
            typingMs: typingMs,
            fieldAcceptedInput: acceptedAny,
            fieldMatchedExpectedDelta: matchedDelta
        )
        return .injected(diagnostics)
    }

    private static func sleepNanoseconds(_ ns: UInt64) {
        guard ns > 0 else { return }
        var req = timespec(
            tv_sec: Int(ns / 1_000_000_000),
            tv_nsec: Int(ns % 1_000_000_000)
        )
        var rem = timespec()
        while nanosleep(&req, &rem) == -1 && errno == EINTR {
            req = rem
        }
    }

    private func checkLiveInjectionSafety(checker: any PasswordFocusChecking) -> PasswordInjectionAbortReason? {
        switch checker.verifyFocusContinuity() {
        case .focusedSecureField:
            break
        case .notFocused(.accessibilityNotTrusted, _):
            return .accessibilityNotTrusted
        case .notFocused(.sessionNotLocked, _):
            return .sessionNotLocked
        case .notFocused:
            return .focusLostDuringInjection
        }

        if !checker.activeInteractiveModifierFlags().isEmpty {
            return .modifiersHeld
        }
        return nil
    }

    private static func decodeUTF8ToPerScalarUTF16(_ data: Data) -> [[UniChar]]? {
        var decoder = UTF8()
        var iterator = data.makeIterator()
        var slices: [[UniChar]] = []
        slices.reserveCapacity(data.count)

        while true {
            switch decoder.decode(&iterator) {
            case .scalarValue(let scalar):
                var units: [UniChar] = []
                units.reserveCapacity(2)
                for unit in scalar.utf16 {
                    units.append(unit)
                }
                slices.append(units)
            case .emptyInput:
                return slices.isEmpty ? nil : slices
            case .error:
                RecognizeMeSecureMemory.zeroOutNested(&slices)
                return nil
            }
        }
    }
}
