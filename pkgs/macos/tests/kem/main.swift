// Run with Kem.swift on a macOS 26+ Secure Enclave. No persistent Keychain items.
import CryptoKit
import Foundation

@available(macOS 26, *)
func roundTrip(_ suite: Int32, _ pub: Data, _ sealed: Data) throws {
    let fileKey = Data((0..<32).map(UInt8.init))
    let stanza = try operation(2, suite, "", 0, fileKey, pub, nil)
    let clear = try openKem(suite, sealed, pub, stanza, nil)
    precondition(clear == fileKey)
    for offset in [0, stanza.count - 1] {
        var changed = stanza
        changed[offset] ^= 1
        precondition((try? openKem(suite, sealed, pub, changed, nil)) == nil)
    }
}

if #available(macOS 26, *) {
    let a = try SecureEnclave.MLKEM768.PrivateKey.generate()
    try roundTrip(768, a.publicKey.rawRepresentation, a.dataRepresentation)
    let b = try SecureEnclave.MLKEM1024.PrivateKey.generate()
    try roundTrip(1024, b.publicKey.rawRepresentation, b.dataRepresentation)
    print("Both Secure Enclave ML-KEM wrappers round-tripped and rejected tampering.")
} else {
    fatalError("Requires macOS 26 or newer")
}
