// SPDX-License-Identifier: GPL-3.0-only
//
//  trigger_live_prompt.swift
//  RecognizeMe
//
//  Raises the real macOS authorization dialog (the SecurityAgent password sheet) and keeps it on
//  screen for a few seconds, so the live prompt probe and the running agent have something to look
//  at. No password is entered: the process exits and macOS dismisses the sheet.
//
//  Compile and run:
//    xcrun swiftc -swift-version 6 -parse-as-library \
//        Tools/AuthorizationPromptVerification/trigger_live_prompt.swift -o /tmp/trigger_live_prompt
//    /tmp/trigger_live_prompt
//

import Foundation
import Security

@main
struct TriggerLivePrompt {
    static func main() {
        let seconds = ProcessInfo.processInfo.environment["PROMPT_SECONDS"].flatMap(Double.init) ?? 10.0

        var authorization: AuthorizationRef?
        let createStatus = AuthorizationCreate(nil, nil, [.interactionAllowed, .extendRights, .preAuthorize], &authorization)
        guard createStatus == errAuthorizationSuccess, let authorization else {
            print("AuthorizationCreate failed: \(createStatus)")
            exit(1)
        }

        let flags: AuthorizationFlags = [.interactionAllowed, .extendRights, .destroyRights]

        // AuthorizationCopyRights blocks until the sheet is answered or dismissed, so the sheet is
        // closed on a timer instead of waiting for the caller to come back.
        Thread.detachNewThread {
            Thread.sleep(forTimeInterval: seconds)
            print("watchdog: closing the authorization sheet")
            exit(0)
        }

        print("requesting authorization; the password sheet should be on screen now")
        let acquireStatus = "system.privilege.admin".withCString { name -> OSStatus in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { itemPointer -> OSStatus in
                var rights = AuthorizationRights(count: 1, items: itemPointer)
                return AuthorizationCopyRights(authorization, &rights, nil, flags, nil)
            }
        }
        print("AuthorizationCopyRights status: \(acquireStatus)")
        AuthorizationFree(authorization, [.destroyRights])
        print("done")
    }
}
