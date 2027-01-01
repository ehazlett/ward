import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// A device's side of an unlock: it asks its person, then unwraps the keys. Touch ID here; a phone
/// can be another, given the same wrapped keys.
protocol Approver: AnyObject {
    /// Asks once for all of `spaces`. Throws `Refusal` when the person says no.
    func release(_ spaces: [Space], for device: Device, reason: String) throws -> [String: SymmetricKey]
    /// A prompt is decided on, and `release` comes next. A `cancel` from here on is for this one.
    func begin()
    /// Takes the prompt down, also if it is not up yet: something else answered, or nobody did.
    func cancel()
}

extension Approver { func begin() {} }

/// A prompt on its way up, which can be taken down at any time from when it was decided on.
final class Prompt {
    private let lock = NSLock()
    private var close: (() -> Void)?, isCancelled = false

    func begin() { lock.withLock { (close, isCancelled) = (nil, false) } }
    /// It comes up now, and `close` takes it down. False when that was asked for already: it must not then.
    func shows(_ close: @escaping () -> Void) -> Bool { lock.withLock { if !isCancelled { self.close = close }; return !isCancelled } }
    func ended() { lock.withLock { close = nil } }
    func cancel() { lock.withLock { isCancelled = true; return close }?() }
}

struct Refusal: Error {}

/// The person could not be asked here now, as behind a locked screen. Not a no.
struct Unavailable: LocalizedError {
    let errorDescription: String?
    /// The prompt was up when that began, so the person had it before them.
    let wasUp: Bool
    init(_ why: String, wasUp: Bool = false) { (errorDescription, self.wasUp) = (why, wasUp) }
}

extension Approver {
    func unwrap<K: HPKEDiffieHellmanPrivateKey>(_ spaces: [Space], device: Device, key: K) throws -> [String: SymmetricKey] {
        var out: [String: SymmetricKey] = [:]
        for s in spaces {
            guard let w = s.wraps[device.id] else { throw WardError("\(device.name) cannot open \(s.name).") }
            out[s.id] = try Crypto.unwrap(w, space: s.id, device: device.id, with: key)
            // One that lost to another made at the same time, so that this can be put right.
            for (id, f) in s.former ?? [:] where f.sealed.isEmpty {
                if let w = f.wraps[device.id] { out["\(s.id)#\(id)"] = try? Crypto.unwrap(w, space: s.id, device: device.id, with: key) }
            }
        }
        return out
    }
}

public enum Touch {
    /// A key in this Mac's Secure Enclave that takes a finger to use. A finger added or removed in
    /// System Settings ends it, and the recovery code makes another.
    static func makeDevice() throws -> Device {
        var error: Unmanaged<CFError>?
        guard SecureEnclave.isAvailable else { throw WardError("This Mac has no Secure Enclave.") }
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            throw WardError("Touch ID cannot be used now. Set it up in System Settings, or open the lid.")
        }
        guard let access = access(&error) else { throw WardError("Could not make a Touch ID key.") }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        return Device(id: Crypto.newID(), name: "Touch ID on \(Host.current().localizedName ?? "this Mac")", kind: .touchID,
                      publicKey: key.publicKey.x963Representation, handle: key.dataRepresentation, added: Date())
    }

    fileprivate static func access(_ error: inout Unmanaged<CFError>?) -> SecAccessControl? {
        SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error)
    }
}

final class TouchApprover: Approver {
    private let prompt = Prompt()

    func release(_ spaces: [Space], for device: Device, reason: String) throws -> [String: SymmetricKey] {
        guard let handle = device.handle else { throw WardError("\(device.name) has no key on this Mac.") }
        let context = LAContext()
        guard prompt.shows({ context.invalidate() }) else { throw Refusal() }
        defer { prompt.ended(); context.invalidate() }
        // One touch, whose context then uses the key for each space.
        var made: Unmanaged<CFError>?, failure: Error?
        guard let access = Touch.access(&made) else { throw WardError("Touch ID cannot be used now.") }
        // Locked out, or with the lid closed, it fails without a sheet.
        let couldAsk = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        let done = DispatchSemaphore(value: 0)
        context.evaluateAccessControl(access, operation: .useKeyKeyExchange, localizedReason: reason) { ok, error in
            if !ok { failure = error ?? Refusal() }
            done.signal()
        }
        done.wait()
        if let failure { throw Self.meaning(of: failure, couldAsk: couldAsk) }
        let key: SecureEnclave.P256.KeyAgreement.PrivateKey
        do {
            key = try .init(dataRepresentation: handle, authenticationContext: context)
            return try unwrap(spaces, device: device, key: key)
        } catch let e as WardError { throw e }
        catch { throw WardError("The Touch ID key no longer works, as happens when fingerprints change. Run: ward recover") }
    }

    /// What it means that Touch ID failed. `couldAsk` is whether it could be used right before.
    static func meaning(of failure: Error, couldAsk: Bool) -> Error {
        let why = "Touch ID: \(failure.localizedDescription)"
        switch (failure as? LAError)?.code {
        case .userCancel, .appCancel, .invalidContext, .authenticationFailed, .userFallback: return Refusal()
        // Locked: no sheet came up.
        case .notInteractive: return Unavailable(why)
        // Locked while it asked, the lid closed, or too many wrong fingers.
        case .systemCancel, .biometryNotAvailable, .biometryLockout, .biometryDisconnected: return Unavailable(why, wasUp: couldAsk)
        default: return WardError(why)
        }
    }

    func begin() { prompt.begin() }
    func cancel() { prompt.cancel() }
}

#if WARD_TESTING
/// Approves by itself, for tests of the whole program. Not in a normal build.
final class SoftwareApprover: Approver {
    private let prompt = Prompt()

    static func makeDevice() -> Device {
        let key = P256.KeyAgreement.PrivateKey()
        return Device(id: Crypto.newID(), name: ProcessInfo.processInfo.environment["WARD_TEST_NAME"] ?? "Test device", kind: .software, publicKey: key.publicKey.x963Representation,
                      handle: key.rawRepresentation, added: Date())
    }
    func release(_ spaces: [Space], for device: Device, reason: String) throws -> [String: SymmetricKey] {
        FileHandle.standardError.write(Data("PROMPT \(reason)\n".utf8))
        if ProcessInfo.processInfo.environment["WARD_TEST_ANSWER"] == "no" { throw Refusal() }
        if ProcessInfo.processInfo.environment["WARD_TEST_ANSWER"] == "locked" { throw Unavailable("Touch ID: User interaction required.") }
        if ProcessInfo.processInfo.environment["WARD_TEST_ANSWER"] == "wait" { // Nobody answers, until it is taken down.
            let done = DispatchSemaphore(value: 0)
            if prompt.shows({ done.signal() }) { done.wait() }
            prompt.ended()
            FileHandle.standardError.write(Data("TAKEN DOWN\n".utf8))
            throw Refusal()
        }
        return try unwrap(spaces, device: device, key: P256.KeyAgreement.PrivateKey(rawRepresentation: device.handle ?? Data()))
    }
    func begin() { prompt.begin() }
    func cancel() { prompt.cancel() }
}
#endif
