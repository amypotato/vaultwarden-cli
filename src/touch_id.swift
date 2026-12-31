// The only plaintext crossing the C boundary is the 64-byte user vault key.
// Keep the private key and the authentication decision inside the Secure Enclave.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

private let bindingBytes = 32
private let vaultKeyBytes = 64
private let uncompressedP256Bytes = 65
private let gcmTagBytes = 16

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
        guard !sealedPrivateKey.isEmpty,
              encapsulatedKey.count == uncompressedP256Bytes,
              ciphertext.count == vaultKeyBytes + gcmTagBytes
        else { throw Failure.invalid }
        let key = try Key(dataRepresentation: sealedPrivateKey, authenticationContext: context)
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: Self.suite,
                                           info: info, encapsulatedKey: encapsulatedKey)
        return try recipient.open(ciphertext, authenticating: sealedPrivateKey)
    }
}

private enum Failure: Int, Error {
    case unavailable = -1, invalid = -2, denied = -3, lockedOut = -4, cancelled = -5
}

// Returns bytes written or a negative Failure. Pointers are borrowed only for this call.
@_cdecl("vw_touch_id")
public func touchID(_ operation: UInt8, _ binding: UnsafePointer<UInt8>,
                    _ input: UnsafePointer<UInt8>, _ count: Int,
                    _ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int {
    guard #available(macOS 14, *), SecureEnclave.isAvailable else {
        return Failure.unavailable.rawValue
    }
    let context = LAContext()
    defer { context.invalidate() }
    context.localizedFallbackTitle = ""
    // Keep these values in sync with Operation in touch_id.rs.
    switch operation {
    case 0: context.localizedReason = "Unlock your vaultwarden-cli vault"
    case 1: context.localizedReason = "Enable Touch ID for vaultwarden-cli"
    case 2: context.localizedReason = "Access a protected vaultwarden-cli item"
    default: return Failure.invalid.rawValue
    }
    let enrolling = operation == 1
    var error: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
          context.biometryType == .touchID else {
        return error?.code == LAError.biometryLockout.rawValue
            ? Failure.lockedOut.rawValue : Failure.unavailable.rawValue
    }

    let info = Data(bytes: binding, count: bindingBytes)
    do {
        let enrollment: Enrollment
        if enrolling {
            guard count == vaultKeyBytes else { throw Failure.invalid }
            enrollment = try Enrollment.create(UnsafeRawBufferPointer(start: input, count: count),
                                               info: info)
        } else {
            enrollment = try JSONDecoder().decode(Enrollment.self,
                                                   from: Data(bytes: input, count: count))
        }
        // Verify a fresh enrollment through the same protected operation before saving it.
        var key = try enrollment.open(info: info, context: context)
        defer { key.resetBytes(in: 0..<key.count) }
        guard key.count == vaultKeyBytes else { throw Failure.invalid }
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
    } catch CryptoKitError.authenticationFailure {
        return Failure.invalid.rawValue
    } catch let error as LAError {
        switch error.code {
        case .userCancel, .systemCancel, .appCancel: return Failure.cancelled.rawValue
        case .biometryLockout: return Failure.lockedOut.rawValue
        default: return Failure.denied.rawValue
        }
    } catch {
        let status = error as NSError
        if status.domain == NSOSStatusErrorDomain && status.code == Int(errSecUserCanceled) {
            return Failure.cancelled.rawValue
        }
        return Failure.denied.rawValue
    }
}
