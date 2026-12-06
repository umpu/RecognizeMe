// SPDX-License-Identifier: GPL-3.0-only
//
//  verify_pam_policy.swift
//  RecognizeMe
//
//  Standalone verification suite (PA1-PA14) for the PAM decision matrix behind biometric `sudo`:
//    - PA1-PA7  `PAMAuthenticatePolicy.decide` for service / account / setting / lock / concurrency.
//    - PA8-PA12 service-token hardening (the value arrives from an untrusted request).
//    - PA13-PA14 allow-list override and denial vocabulary stability.
//

import Foundation

// MARK: - Verification Runner

private struct PAMVerificationRunner {
    private var passCount = 0
    private var failures: [String] = []
    private var currentSection = ""

    mutating func section(_ name: String) {
        currentSection = name
    }

    mutating func check(_ name: String, _ condition: Bool, _ detail: String = "") {
        if condition {
            passCount += 1
            print("  [PASS] \(name)")
        } else {
            let suffix = detail.isEmpty ? "" : " — \(detail)"
            failures.append("\(currentSection): \(name)\(suffix)")
            print("  [FAIL] \(name)\(suffix)")
        }
    }

    mutating func finish() -> Int32 {
        print("\n=== Summary: \(passCount) passed, \(failures.count) failed ===")
        if failures.isEmpty {
            print("ALL PAM VERIFICATION CHECKS PASSED.")
            return 0
        }
        print("FAILURES:")
        for failure in failures {
            print("  - \(failure)")
        }
        return 1
    }
}

// MARK: - Helpers

private let owner = "macbookair"

private func policy(promptAuthEnabled: Bool = true,
                    sessionLocked: Bool = false,
                    ownerUserName: String = owner,
                    allowedServices: Set<String> = ["sudo"]) -> PAMAuthenticatePolicy {
    PAMAuthenticatePolicy(promptAuthEnabled: promptAuthEnabled,
                          sessionLocked: sessionLocked,
                          ownerUserName: ownerUserName,
                          allowedServices: allowedServices)
}

private func denial(_ decision: PAMAuthenticateDecision) -> PAMAuthenticateDenial? {
    if case .deny(let reason) = decision { return reason }
    return nil
}

// MARK: - PA1-PA7: Decision Matrix

private func verifyDecisionMatrix(_ runner: inout PAMVerificationRunner) {
    runner.section("PA1-PA7 decision matrix")

    let allow = policy().decide(service: "sudo", user: owner, attemptInFlight: false)
    runner.check("PA1 sudo for the owner while unlocked is allowed", allow.isAllowed, "\(allow)")

    let wrongService = policy().decide(service: "login", user: owner, attemptInFlight: false)
    runner.check("PA2 a service outside the allow list is refused",
                 denial(wrongService) == .unsupportedService, "\(wrongService)")

    let wrongUser = policy().decide(service: "sudo", user: "root", attemptInFlight: false)
    runner.check("PA3 an account other than the owner is refused",
                 denial(wrongUser) == .userMismatch, "\(wrongUser)")

    let disabled = policy(promptAuthEnabled: false).decide(service: "sudo", user: owner, attemptInFlight: false)
    runner.check("PA4 disabled authorization prompts refuse the request",
                 denial(disabled) == .promptsDisabled, "\(disabled)")

    let locked = policy(sessionLocked: true).decide(service: "sudo", user: owner, attemptInFlight: false)
    runner.check("PA5 a locked session refuses the request",
                 denial(locked) == .sessionLocked, "\(locked)")

    let busy = policy().decide(service: "sudo", user: owner, attemptInFlight: true)
    runner.check("PA6 a second concurrent request is refused",
                 denial(busy) == .attemptInFlight, "\(busy)")

    let caseSensitiveUser = policy().decide(service: "sudo", user: owner.uppercased(), attemptInFlight: false)
    runner.check("PA7 the account comparison is exact (no case folding)",
                 denial(caseSensitiveUser) == .userMismatch, "\(caseSensitiveUser)")
}

// MARK: - PA8-PA12: Untrusted Service Token

private func verifyServiceTokenHardening(_ runner: inout PAMVerificationRunner) {
    runner.section("PA8-PA12 service token hardening")

    runner.check("PA8 plain lowercase token is accepted", PAMAuthenticatePolicy.isWellFormedToken("sudo"))
    runner.check("PA9 digits, dots, dashes and underscores are accepted",
                 PAMAuthenticatePolicy.isWellFormedToken("sudo-local.1_x"))
    runner.check("PA10 an empty token is rejected", !PAMAuthenticatePolicy.isWellFormedToken(""))
    runner.check("PA11 uppercase and path characters are rejected",
                 !PAMAuthenticatePolicy.isWellFormedToken("Sudo")
                    && !PAMAuthenticatePolicy.isWellFormedToken("../../etc/passwd")
                    && !PAMAuthenticatePolicy.isWellFormedToken("sudo\u{0}extra")
                    && !PAMAuthenticatePolicy.isWellFormedToken("sudo;rm -rf /"))
    runner.check("PA12 an over-long token is rejected",
                 !PAMAuthenticatePolicy.isWellFormedToken(String(repeating: "a", count: 33))
                    && PAMAuthenticatePolicy.isWellFormedToken(String(repeating: "a", count: 32)))

    let injection = policy().decide(service: "sudo\nallow", user: owner, attemptInFlight: false)
    runner.check("PA12b a token carrying a newline never reaches the allow list",
                 denial(injection) == .unsupportedService, "\(injection)")
}

// MARK: - PA13-PA14: Allow List And Vocabulary

private func verifyAllowListAndVocabulary(_ runner: inout PAMVerificationRunner) {
    runner.section("PA13-PA14 allow list and denial vocabulary")

    let expanded = policy(allowedServices: ["sudo", "authorization"]).decide(
        service: "authorization",
        user: owner,
        attemptInFlight: false
    )
    runner.check("PA13 the allow list is the only source of accepted services", expanded.isAllowed, "\(expanded)")

    let empty = policy(allowedServices: []).decide(service: "sudo", user: owner, attemptInFlight: false)
    runner.check("PA13b an empty allow list refuses everything",
                 denial(empty) == .unsupportedService, "\(empty)")

    let expected: Set<String> = ["unsupportedService", "userMismatch", "promptsDisabled",
                                 "sessionLocked", "attemptInFlight"]
    let actual = Set([
        PAMAuthenticateDenial.unsupportedService.rawValue,
        PAMAuthenticateDenial.userMismatch.rawValue,
        PAMAuthenticateDenial.promptsDisabled.rawValue,
        PAMAuthenticateDenial.sessionLocked.rawValue,
        PAMAuthenticateDenial.attemptInFlight.rawValue,
    ])
    runner.check("PA14 denial raw values are stable for the event log", actual == expected, "\(actual)")
}

// MARK: - PA15-PA20: Who May Ask

private func peer(uid: UInt32 = 0,
                  sudoSignature: Bool = true,
                  path: String = PAMPeerIdentity.sudoExecutablePath) -> PAMPeerIdentity {
    PAMPeerIdentity(effectiveUID: uid, matchesAppleSudoSignature: sudoSignature, executablePath: path)
}

private func verifyPeerIdentity(_ runner: inout PAMVerificationRunner) {
    runner.section("PA15-PA20 peer identity")

    runner.check("PA15 root with Apple's sudo signature at /usr/bin/sudo may ask",
                 peer().mayRequestPAMAuthentication)

    runner.check("PA16 the same binary copied outside /usr/bin/sudo may not ask",
                 !peer(path: "/tmp/sudo").mayRequestPAMAuthentication)

    runner.check("PA17 root without Apple's sudo signature may not ask",
                 !peer(sudoSignature: false).mayRequestPAMAuthentication)

    runner.check("PA18 a non-root process may not ask even with sudo's signature and path",
                 !peer(uid: 501).mayRequestPAMAuthentication)

    runner.check("PA19 an unreadable executable path may not ask",
                 !peer(path: "").mayRequestPAMAuthentication)

    runner.check("PA20 the path comparison is exact",
                 !peer(path: PAMPeerIdentity.sudoExecutablePath + "/").mayRequestPAMAuthentication
                    && !peer(path: PAMPeerIdentity.sudoExecutablePath + ".bak").mayRequestPAMAuthentication)
}

// MARK: - Entry Point

@main
struct PAMPolicyVerification {
    static func main() {
        var runner = PAMVerificationRunner()
        print("== PAM (biometric sudo) verification suite ==")
        verifyDecisionMatrix(&runner)
        verifyServiceTokenHardening(&runner)
        verifyAllowListAndVocabulary(&runner)
        verifyPeerIdentity(&runner)
        exit(runner.finish())
    }
}
