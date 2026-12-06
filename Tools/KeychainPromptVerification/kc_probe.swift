// SPDX-License-Identifier: GPL-3.0-only
//
//  kc_probe.swift
//  RecognizeMe
//
//  Creates and reads a throwaway login-keychain item so the keychain access dialog can be
//  observed without touching anyone's real secrets.
//
//    kc_probe create   # adds service RecognizeMe-KeychainProbe, ACL granted to this tool only
//    kc_probe read     # reads it back (prompts, because this tool owns the ACL)
//    kc_probe delete   # removes it
//
//  Reading the item with /usr/bin/security instead of kc_probe is what produces the system
//  "security wants to use your confidential information" sheet owned by com.apple.SecurityAgent.
//

import Foundation
import Security

private let probeService = "RecognizeMe-KeychainProbe"
private let probeAccount = "probe"

private func baseQuery() -> [String: Any] {
    [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: probeService,
        kSecAttrAccount as String: probeAccount,
    ]
}

private func createItem() -> Int32 {
    SecItemDelete(baseQuery() as CFDictionary)

    var attributes = baseQuery()
    attributes[kSecValueData as String] = Data("recognizeme-probe".utf8)
    attributes[kSecAttrLabel as String] = "RecognizeMe keychain probe"

    let status = SecItemAdd(attributes as CFDictionary, nil)
    if status == errSecSuccess {
        print("created \(probeService)")
        return 0
    }
    print("SecItemAdd failed: \(status)")
    return 1
}

private func readItem() -> Int32 {
    var query = baseQuery()
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne

    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess, let data = result as? Data else {
        print("SecItemCopyMatching failed: \(status)")
        return 1
    }
    print("read \(data.count) bytes")
    return 0
}

private func deleteItem() -> Int32 {
    let status = SecItemDelete(baseQuery() as CFDictionary)
    if status == errSecSuccess || status == errSecItemNotFound {
        print("deleted \(probeService)")
        return 0
    }
    print("SecItemDelete failed: \(status)")
    return 1
}

@main
struct KeychainProbe {
    static func main() {
        let command = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "read"
        switch command {
        case "create":
            exit(createItem())
        case "read":
            exit(readItem())
        case "delete":
            exit(deleteItem())
        default:
            FileHandle.standardError.write(Data("usage: kc_probe create|read|delete\n".utf8))
            exit(2)
        }
    }
}
