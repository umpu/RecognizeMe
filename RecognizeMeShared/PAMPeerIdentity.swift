// SPDX-License-Identifier: GPL-3.0-only
//
//  PAMPeerIdentity.swift
//  RecognizeMeShared
//
//  What the kernel and Security.framework say about the process on the far end of the control
//  socket, expressed as a value so the rule "only Apple's sudo may ask for a face check" can be
//  tested without a camera, a real `sudo`, or an installed PAM module.
//
//  The IPC layer collects the three facts; this type alone decides.
//

import Foundation

nonisolated struct PAMPeerIdentity: Equatable, Sendable {
    /// Effective UID the kernel reports for the peer (`LOCAL_PEERCRED`).
    let effectiveUID: UInt32
    /// Whether the peer's code signature satisfies `anchor apple and identifier "com.apple.sudo"`.
    let matchesAppleSudoSignature: Bool
    /// Standardized path of the peer's executable, or `""` when it could not be read.
    let executablePath: String

    /// The only executable permitted to request a PAM decision.
    static let sudoExecutablePath = "/usr/bin/sudo"

    var mayRequestPAMAuthentication: Bool {
        effectiveUID == 0
            && matchesAppleSudoSignature
            && executablePath == Self.sudoExecutablePath
    }
}
