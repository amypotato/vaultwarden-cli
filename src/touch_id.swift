// The only plaintext crossing the C boundary is the 64-byte user vault key.
// Keep the private key and the authentication decision inside the Secure Enclave.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

@available(macOS 14, *)
private struct Enrollment: Codable {
    let sealedPrivateKey: Data
    let encapsulatedKey: Data
    let ciphertext: Data

    typealias Key = SecureEnclave.P256.KeyAgreement.PrivateKey
    static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    static func create(_ plaintext: UnsafeRawBufferPointer, info: Data) throws -> Enrollment {
        guard let policy = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], nil
        ) else { throw Failure.unavailable }
        let key = try Key(accessControl: policy)
        let blob = key.dataRepresentation
        var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: info)
        let sealed = try sender.seal(plaintext, authenticating: blob)
        return Enrollment(sealedPrivateKey: blob, encapsulatedKey: sender.encapsulatedKey,
                          ciphertext: sealed)
    }

    func open(info: Data, context: LAContext) throws -> Data {
        guard !sealedPrivateKey.isEmpty, encapsulatedKey.count == 65, ciphertext.count == 80
        else { throw Failure.invalid }
        let key = try Key(dataRepresentation: sealedPrivateKey, authenticationContext: context)
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: Self.suite,
                                           info: info, encapsulatedKey: encapsulatedKey)
        return try recipient.open(ciphertext, authenticating: sealedPrivateKey)
    }
}

private enum Failure: Int, Error {
    case unavailable = -1, invalid = -2, denied = -3, lockedOut = -4
}

// Returns bytes written or a negative Failure. Pointers are borrowed only for this call.
@_cdecl("vw_touch_id")
public func touchID(_ enrolling: Bool, _ binding: UnsafePointer<UInt8>,
                    _ input: UnsafePointer<UInt8>, _ count: Int,
                    _ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int {
    guard #available(macOS 14, *), SecureEnclave.isAvailable else {
        return Failure.unavailable.rawValue
    }
    let context = LAContext()
    defer { context.invalidate() }
    context.localizedFallbackTitle = ""
    context.localizedReason = enrolling
        ? "Enable Touch ID for vaultwarden-cli" : "Unlock your vaultwarden-cli vault"
    var error: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
          context.biometryType == .touchID else {
        return error?.code == LAError.biometryLockout.rawValue
            ? Failure.lockedOut.rawValue : Failure.unavailable.rawValue
    }

    let info = Data(bytes: binding, count: 32)
    do {
        let enrollment: Enrollment
        if enrolling {
            guard count == 64 else { throw Failure.invalid }
            enrollment = try Enrollment.create(UnsafeRawBufferPointer(start: input, count: count),
                                               info: info)
        } else {
            enrollment = try JSONDecoder().decode(Enrollment.self,
                                                   from: Data(bytes: input, count: count))
        }
        // Verify a fresh enrollment through the same protected operation before saving it.
        var key = try enrollment.open(info: info, context: context)
        defer { key.resetBytes(in: 0..<key.count) }
        guard key.count == 64 else { throw Failure.invalid }
        if enrolling {
            let encoded = try JSONEncoder().encode(enrollment)
            guard encoded.count <= capacity else { throw Failure.invalid }
            encoded.copyBytes(to: output, count: encoded.count)
            return encoded.count
        }
        guard key.count <= capacity else { throw Failure.invalid }
        key.copyBytes(to: output, count: key.count)
        return key.count
    } catch let failure as Failure {
        return failure.rawValue
    } catch is DecodingError {
        return Failure.invalid.rawValue
    } catch {
        return Failure.denied.rawValue
    }
}
