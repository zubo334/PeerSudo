import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Shared

/// The approver key on iOS (spec 12.1): P-256 in the Secure Enclave, usable only
/// after Face ID / Touch ID for that one signature, and lost when biometrics are
/// re-enrolled (.biometryCurrentSet). The simulator has no Secure Enclave, so debug
/// builds fall back to a software key there; release builds refuse.
final class SecureEnclaveKeys: NSObject, ApproverKeys {
    private enum Stored {
        case secureEnclave(Data)
        case software(Data)
    }

    private enum KeyError: LocalizedError {
        case noSecureEnclave, missing

        var errorDescription: String? {
            switch self {
            case .noSecureEnclave: return "この端末ではハードウェアで守られた鍵を作れません。"
            case .missing: return "鍵がありません。"
            }
        }
    }

    private let service = "dev.peersudo.approver"
    private let secureEnclaveAccount = "approver-key-secure-enclave"
    private let softwareAccount = "approver-key-software"

    func exists() -> Bool { load() != nil }

    func generate() throws {
        guard SecureEnclave.isAvailable else {
            #if DEBUG
            try save(P256.Signing.PrivateKey().rawRepresentation, account: softwareAccount)
            return
            #else
            throw KeyError.noSecureEnclave
            #endif
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }
        // dataRepresentation is the key wrapped by this device's Secure Enclave, not the key itself.
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        try save(key.dataRepresentation, account: secureEnclaveAccount)
    }

    func delete() {
        for account in [secureEnclaveAccount, softwareAccount] {
            let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account]
            SecItemDelete(query as CFDictionary)
        }
    }

    func publicKey() throws -> KotlinByteArray {
        switch load() {
        case .secureEnclave(let blob)?:
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob).publicKey.x963Representation.kotlin
        case .software(let raw)?:
            return try P256.Signing.PrivateKey(rawRepresentation: raw).publicKey.x963Representation.kotlin
        case nil:
            throw KeyError.missing
        }
    }

    func securityLevel() -> String {
        if case .software? = load() { return "software" }
        return "Secure Enclave"
    }

    func sign(title: String, subtitle: String, message: KotlinByteArray, done: @escaping (KotlinByteArray?, String?) -> Void) {
        let data = message.data
        let stored = load()
        // Secure Enclave signing blocks while Face ID / Touch ID runs, so keep it off the main thread.
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let context = LAContext()
                context.localizedReason = "\(title)：\(subtitle)"
                let signature: Data
                switch stored {
                case .secureEnclave(let blob)?:
                    let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
                    signature = try key.signature(for: data).rawRepresentation
                case .software(let raw)?:
                    try Self.authenticate(context)
                    signature = try P256.Signing.PrivateKey(rawRepresentation: raw).signature(for: data).rawRepresentation
                case nil:
                    throw KeyError.missing
                }
                DispatchQueue.main.async { done(signature.kotlin, nil) }
            } catch {
                DispatchQueue.main.async { done(nil, error.localizedDescription) }
            }
        }
    }

    private static func authenticate(_ context: LAContext) throws {
        let finished = DispatchSemaphore(value: 0)
        var failure: Error?
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: context.localizedReason) { ok, error in
            if !ok { failure = error ?? KeyError.missing }
            finished.signal()
        }
        finished.wait()
        if let failure { throw failure }
    }

    private func load() -> Stored? {
        if let blob = read(secureEnclaveAccount) { return .secureEnclave(blob) }
        if let raw = read(softwareAccount) { return .software(raw) }
        return nil
    }

    private func read(_ account: String) -> Data? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account, kSecReturnData: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    private func save(_ data: Data, account: String) throws {
        delete()
        let item: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account,
            kSecValueData: data, kSecAttrAccessible: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        ]
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }
}

private extension KotlinByteArray {
    var data: Data { Data((0..<size).map { UInt8(bitPattern: get(index: $0)) }) }
}

private extension Data {
    var kotlin: KotlinByteArray {
        let array = KotlinByteArray(size: Int32(count))
        for (i, byte) in enumerated() { array.set(index: Int32(i), value: Int8(bitPattern: byte)) }
        return array
    }
}
