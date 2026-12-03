import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Only CryptoKit's opaque, device-bound representation is persisted. The ACL is
// applied to the Secure Enclave private key itself, not just its Keychain item.
private func query(_ account: String) -> [CFString: Any] {
    [kSecClass: kSecClassGenericPassword, kSecAttrService: "seccy.ml-kem.v1",
     kSecAttrAccount: account, kSecUseDataProtectionKeychain: true]
}

private func check(_ status: OSStatus) throws {
    if status != errSecSuccess { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
}

#if compiler(>=6.2)
@available(macOS 26, *)
func operation(_ op: Int32, _ suite: Int32, _ account: String, _ acl: Int32,
                       _ input: Data, _ publicKey: Data, _ context: LAContext?) throws -> Data {
    let small = suite == 768
    let tag = Data("seccy:ml-kem-\(suite):v1:".utf8)
    var q = query(account)
    if op == 0 {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        switch acl {
        case 0: break // notify
        case 1: flags.insert(.biometryAny)
        case 2: flags.insert(.biometryCurrentSet)
        case 3: flags.insert(.userPresence)
        default: throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecParam))
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
            throw error!.takeRetainedValue()
        }
        let pub: Data
        let sealed: Data
        if small {
            let key = try SecureEnclave.MLKEM768.PrivateKey(accessControl: access)
            pub = key.publicKey.rawRepresentation
            sealed = key.dataRepresentation
        } else {
            let key = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
            pub = key.publicKey.rawRepresentation
            sealed = key.dataRepresentation
        }
        let binding = "seccy-se-ml-kem-\(suite)-v1:" + pub.base64EncodedString()
        let hash = Data(SHA256.hash(data: Data(binding.utf8))).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        q = query("\(account).kem\(suite)_\(hash)")
        q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        q[kSecAttrGeneric] = pub
        q[kSecValueData] = sealed
        try check(SecItemAdd(q as CFDictionary, nil)) // never upsert another generation
        return pub
    }
    if op == 2 {
        let result = small
            ? try MLKEM768.PublicKey(rawRepresentation: publicKey).encapsulate()
            : try MLKEM1024.PublicKey(rawRepresentation: publicKey).encapsulate()
        let box = try AES.GCM.seal(input, using: wrappingKey(result.sharedSecret, tag, publicKey, result.encapsulated),
                                   authenticating: tag)
        return result.encapsulated + box.combined!
    }
    if op == 1 {
        q[kSecReturnAttributes] = true
        var item: CFTypeRef?
        try check(SecItemCopyMatching(q as CFDictionary, &item))
        guard let attrs = item as? [String: Any], let pub = attrs[kSecAttrGeneric as String] as? Data else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return pub
    }
    q[kSecReturnData] = true
    var item: CFTypeRef?
    try check(SecItemCopyMatching(q as CFDictionary, &item))
    guard let sealed = item as? Data else { throw CocoaError(.fileReadCorruptFile) }
    return try openKem(suite, sealed, publicKey, input, context)
}

private func wrappingKey(_ secret: SymmetricKey, _ tag: Data, _ publicKey: Data, _ encapsulated: Data) -> SymmetricKey {
    HKDF<SHA256>.deriveKey(inputKeyMaterial: secret, salt: tag,
                           info: publicKey + encapsulated, outputByteCount: 32)
}

@available(macOS 26, *)
func openKem(_ suite: Int32, _ sealed: Data, _ publicKey: Data, _ input: Data, _ context: LAContext?) throws -> Data {
    let small = suite == 768
    let kemSize = small ? 1088 : 1568
    let tag = Data("seccy:ml-kem-\(suite):v1:".utf8)
    let encapsulated = input.prefix(kemSize)
    let secret: SymmetricKey
    if small {
        let key = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: sealed, authenticationContext: context)
        guard key.publicKey.rawRepresentation == publicKey else { throw CocoaError(.fileReadCorruptFile) }
        secret = try key.decapsulate(encapsulated)
    } else {
        let key = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: sealed, authenticationContext: context)
        guard key.publicKey.rawRepresentation == publicKey else { throw CocoaError(.fileReadCorruptFile) }
        secret = try key.decapsulate(encapsulated)
    }
    return try AES.GCM.open(AES.GCM.SealedBox(combined: input.dropFirst(kemSize)),
                            using: wrappingKey(secret, tag, publicKey, encapsulated), authenticating: tag)
}

#endif

@_cdecl("seccy_kem_available")
func seccyKemAvailable() -> Bool {
    #if compiler(>=6.2)
    if #available(macOS 26, *) { return SecureEnclave.isAvailable }
    #endif
    return false
}

// Borrow all arguments for this call; Rust releases the returned CFData.
@_cdecl("seccy_kem")
func seccyKem(_ op: Int32, _ suite: Int32, _ account: UnsafePointer<CChar>, _ acl: Int32,
              _ input: CFData, _ pub: CFData, _ ctx: UnsafeRawPointer?,
              _ status: UnsafeMutablePointer<Int32>) -> Unmanaged<CFData>? {
    do {
        let account = String(cString: account)
        let result: Data
        if op == 4 {
            try check(SecItemDelete(query(account) as CFDictionary))
            result = Data()
        } else if op == 5 {
            var q = query("")
            q.removeValue(forKey: kSecAttrAccount)
            q[kSecMatchLimit] = kSecMatchLimitAll
            q[kSecReturnAttributes] = true
            var rows: CFTypeRef?
            try check(SecItemCopyMatching(q as CFDictionary, &rows))
            guard let attrs = rows as? [[String: Any]] else { throw CocoaError(.fileReadCorruptFile) }
            result = try JSONSerialization.data(withJSONObject: attrs.compactMap { $0[kSecAttrAccount as String] as? String })
        } else if #available(macOS 26, *) {
            #if compiler(>=6.2)
            result = try operation(op, suite, account, acl, input as Data, pub as Data,
                                   ctx.map { Unmanaged<LAContext>.fromOpaque($0).takeUnretainedValue() })
            #else
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecUnimplemented))
            #endif
        } else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecUnimplemented))
        }
        return Unmanaged.passRetained(result as CFData)
    } catch {
        let e = error as NSError
        // Preserve OSStatus for missing-item handling only for actual Keychain errors.
        status.pointee = e.domain == NSOSStatusErrorDomain ? Int32(clamping: e.code) : errSecInternalComponent
        return nil
    }
}
