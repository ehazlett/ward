import CryptoKit
import Foundation

// What is stored. Names, public keys and dates are readable while locked; secrets are not.
//
//   device key (Touch ID, a phone, the recovery code)
//     └─ unwraps a space's key (HPKE)
//          └─ opens that space's secrets (AES-GCM, their metadata authenticated with them)

/// Something that can unlock: it holds a private key only it can use.
public struct Device: Codable, Equatable {
    public enum Kind: String, Codable { case touchID, recovery, phone, software }
    public var id: String
    public var name: String
    public var kind: Kind
    /// P-256, X9.63.
    public var publicKey: Data
    /// What this Mac needs to use the key: a Secure Enclave key's handle, useless on any other Mac.
    public var handle: Data?
    public var added: Date
    /// What checks this device's snapshots (`Signer`). Nil is not encoded, so older lists keep their tag.
    var signer: Data?
}

struct Wrapped: Codable, Equatable {
    var encapsulated: Data
    var ciphertext: Data
}

struct Former: Codable, Equatable {
    /// Under a key that came after it, by that one's name.
    var sealed: [String: Data] = [:]
    /// Two Macs can each make a new key at once. Until one is sealed with the other, devices open it.
    var wraps: [String: Wrapped] = [:]
}

/// Where secrets belong: "global", or a Herdr space. Each has its own key, so opening one opens no other.
public struct Space: Codable, Equatable {
    public static let global = "global"
    public var id: String
    public var name: String
    var wraps: [String: Wrapped]
    public var created: Date
    /// Tells the space's key from any other, for one that comes from a phone. Nil in keyrings from
    /// before phones, until one is paired.
    var check: Data?
    /// Counts the keys it has had, once a Mac was removed. The greater one holds.
    var generation: Int?
    /// Keys it had before, by `Crypto.name`, for what was sealed with them.
    var former: [String: Former]?
    public var isGlobal: Bool { name == Space.global }
}

public struct Item: Codable, Equatable {
    public enum Kind: String, Codable { case ssh, env }
    public var id: String
    public var space: String
    public var kind: Kind
    public var name: String
    /// Asked for every time, even while its space is unlocked.
    public var always: Bool
    /// An SSH key's public half, as the agent lists it.
    public var publicKey: Data?
    public var variables: [String]
    public var updated: Date
    /// Of a set's variables, those that are in other sets of its space too, and which. The value is only
    /// here. Such a set has a record of its own even with no value in it, for its `always`. Nil when there
    /// are none, which is not encoded, so what older Wards sealed still opens.
    var also: [String: [String]]?
    var sealed: Data = Data()

    /// The sets a variable here is in, this one first.
    func sets(of variable: String) -> [String] { [name] + (also?[variable] ?? []) }
}

struct Keyring: Codable, Equatable {
    /// The format: 4 with a variable in several sets, so that a Ward from before refuses it.
    static let newest = 4
    var version = 1
    var devices: [Device] = []
    var spaces: [Space] = []
    var items: [Item] = []
    /// Proves the devices were listed by someone who could open the global space. Checked before a
    /// new space's key is given to them, so an added line in the file does not get one.
    var devicesTag = Data()
    /// This Mac's device, and what it remembers for syncing. Never published.
    var me: String?
    var sync: SyncState?

    func space(named name: String) -> Space? { spaces.first { $0.name == name } }
    func space(id: String) -> Space? { spaces.first { $0.id == id } }

    /// Every version of the sets in a space, those not combined yet included.
    private func records(_ space: String) -> [Item] { (items + (sync?.others.map(\.item) ?? [])).filter { $0.kind == .env && $0.space == space } }

    /// The variables in a set, wherever in its space their values are.
    func variables(in set: String, space: String) -> [String] {
        records(space).reduce(into: Set<String>()) { all, i in all.formUnion(i.variables.filter { i.sets(of: $0).contains(set) }) }.sorted()
    }
    /// Whether a variable of a set asks every time: any set its value is in can have it do so.
    func asks(_ variable: String, in set: String, space: String) -> Bool {
        let all = records(space), strict = Set(all.filter(\.always).map(\.name))
        return all.contains { $0.variables.contains(variable) && $0.sets(of: variable).contains(set) && !strict.isDisjoint(with: $0.sets(of: variable)) }
    }
    /// Whether a set itself asks every time, also where it has no variables.
    func asks(set: String, space: String) -> Bool { records(space).contains { $0.name == set && $0.always } }
    /// Whether an SSH key asks every time, as any version of it can have it do.
    func asks(_ key: Item) -> Bool { key.always || sync?.others.contains { $0.item.id == key.id && $0.item.always } == true }

    /// Whether something is still there, in that space and set. Versions not combined yet count: what any of
    /// them has is there.
    func has(_ thing: Thing) -> Bool {
        guard space(id: thing.space) != nil else { return false }
        switch thing {
        case .key(let space, let id): return !keys(id, space).isEmpty
        case .variable(let space, let set, let name), .guest(_, _, let space, let set, let name): return variables(in: set, space: space).contains(name)
        case .guestKey(_, _, let space, let key): return sshKey(key, space: space) != nil
        }
    }
    /// Whether it is there and doesn't ask every time, which it does if any version has it do so.
    func stands(_ thing: Thing) -> Bool {
        guard has(thing) else { return false }
        switch thing {
        case .key(let space, let id): return !keys(id, space).contains(where: asks)
        case .variable(let space, let set, let name), .guest(_, _, let space, let set, let name): return !asks(name, in: set, space: space)
        case .guestKey(_, _, let space, let key): return sshKey(key, space: space)?.asks == false
        }
    }
    /// The SSH key of a space with this public half. It can be there under several names: the first counts, and it
    /// asks every time if any of them does.
    func sshKey(_ publicKey: Data, space: String) -> (item: Item, asks: Bool)? {
        let same = items.filter { $0.kind == .ssh && $0.space == space && $0.publicKey == publicKey }
        return same.first.map { ($0, same.contains(where: asks)) }
    }
    /// All names it has there, those in versions not combined yet included.
    func names(ofKey publicKey: Data, space: String) -> Set<String> {
        Set(items.filter { $0.kind == .ssh && $0.space == space && $0.publicKey == publicKey }.flatMap { versions(of: $0.id) }.map(\.item.name))
    }
    /// The set that a variable of a space is taken from where none was said, or that there is no telling.
    enum Place: Equatable { case none, set(String), ambiguous }
    /// The default one counts first, else one that every stored value of it is in. Versions not combined yet
    /// count, and have to agree.
    func place(of variable: String, space: String) -> Place {
        let all = records(space), with = all.filter { $0.variables.contains(variable) }
        guard let first = with.first else { return .none }
        func has(_ i: Item, _ set: String) -> Bool { i.variables.contains(variable) && i.sets(of: variable).contains(set) }
        let ids = Set(with.filter { has($0, "default") }.map(\.id))
        if !ids.isEmpty, all.allSatisfy({ !ids.contains($0.id) || has($0, "default") }) { return .set("default") }
        return first.sets(of: variable).first { set in with.allSatisfy { has($0, set) } }.map { .set($0) } ?? .ambiguous
    }
    /// The names of all variables in a space.
    func variables(space: String) -> Set<String> { records(space).reduce(into: []) { $0.formUnion($1.variables) } }
    private func keys(_ id: String, _ space: String) -> [Item] { (items + (sync?.others.map(\.item) ?? [])).filter { $0.kind == .ssh && $0.id == id && $0.space == space } }
    var shares: Bool { items.contains { $0.also != nil } || sync?.others.contains { $0.item.also != nil } == true }
}

enum Crypto {
    static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    static func newID() -> String { UUID().uuidString.lowercased() }

    private static func context(_ space: String, _ device: String) -> Data { Data("ward/v1/space/\(space)/\(device)".utf8) }

    static func wrap(_ key: SymmetricKey, space: String, for device: Device) throws -> Wrapped {
        let pub = try P256.KeyAgreement.PublicKey(x963Representation: device.publicKey)
        var s = try HPKE.Sender(recipientKey: pub, ciphersuite: suite, info: context(space, device.id))
        return Wrapped(encapsulated: s.encapsulatedKey, ciphertext: try s.seal(key.withUnsafeBytes { Data($0) }))
    }

    static func unwrap<K: HPKEDiffieHellmanPrivateKey>(_ w: Wrapped, space: String, device: String, with key: K) throws -> SymmetricKey {
        var r = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: context(space, device), encapsulatedKey: w.encapsulated)
        return SymmetricKey(data: try r.open(w.ciphertext))
    }

    /// Everything about an item but its secret, with its space's name: changing any of it on disk
    /// (moving a key to another space, dropping "always") makes the secret unreadable.
    private static func metadata(_ item: Item, in space: Space) throws -> Data {
        var bare = item
        bare.sealed = Data()
        return try JSONEncoder.stable.encode([space.id, space.name, String(decoding: JSONEncoder.stable.encode(bare), as: UTF8.self)])
    }

    static func seal(_ secret: Data, into item: Item, space: Space, key: SymmetricKey) throws -> Item {
        var out = item
        out.sealed = try AES.GCM.seal(secret, using: key, authenticating: metadata(item, in: space)).combined!
        return out
    }

    static func open(_ item: Item, space: Space, key: SymmetricKey) throws -> Data {
        // One changed on a Mac that had not heard of a new key yet is under the one before.
        for k in [key] + older(space, key) { if let data = try? openNow(item, space: space, key: k) { return data } }
        throw WardError("\(item.name) could not be opened: its record was changed outside Ward or is damaged.")
    }
    static func openNow(_ item: Item, space: Space, key: SymmetricKey) throws -> Data {
        try AES.GCM.open(.init(combined: item.sealed), using: key, authenticating: metadata(item, in: space))
    }

    /// The keys a space had before `key`, as far as that opens them.
    static func older(_ space: Space, _ key: SymmetricKey) -> [SymmetricKey] {
        guard let former = space.former, !former.isEmpty else { return [] }
        var known = [name(key, space: space.id): key], out: [SymmetricKey] = [], again = true
        while again {
            again = false
            for (id, f) in former where known[id] == nil {
                for (by, sealed) in f.sealed {
                    guard let k = known[by], let raw = try? AES.GCM.open(.init(combined: sealed), using: k, authenticating: formerContext(space.id, id)) else { continue }
                    (known[id], again) = (SymmetricKey(data: raw), true)
                    out.append(SymmetricKey(data: raw))
                    break
                }
            }
        }
        return out
    }
    static func sealFormer(_ old: SymmetricKey, space: String, under key: SymmetricKey) throws -> Data {
        try AES.GCM.seal(old.withUnsafeBytes { Data($0) }, using: key, authenticating: formerContext(space, name(old, space: space))).combined!
    }
    private static func formerContext(_ space: String, _ id: String) -> Data { Data("ward/v1/former/\(space)/\(id)".utf8) }
    /// What tells a space's keys apart.
    static func name(_ key: SymmetricKey, space: String) -> String { check(key, space: space).base64EncodedString() }

    /// Proves that someone who could open the space had a device taken out.
    static func removalProof(_ device: String, keep: Bool, space: String, key: SymmetricKey) -> Data {
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: key, info: Data("ward/v1/removal".utf8), outputByteCount: 32)
        return Data(HMAC<SHA256>.authenticationCode(for: Data("\(space)/\(device)/\(keep)".utf8), using: k))
    }

    static func devicesTag(_ devices: [Device], global: SymmetricKey) throws -> Data {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: global, info: Data("ward/v1/devices".utf8), outputByteCount: 32)
        return Data(HMAC<SHA256>.authenticationCode(for: try JSONEncoder.stable.encode(devices), using: key))
    }

    /// The list in this Mac's own keyring may still have the tag of the key before.
    static func ownDevicesAreGenuine(_ ring: Keyring, global: SymmetricKey) throws -> Bool {
        guard let space = ring.space(named: Space.global) else { return false }
        return try ([global] + older(space, global)).contains { try devicesAreGenuine(ring, global: $0) }
    }

    static func devicesAreGenuine(_ ring: Keyring, global: SymmetricKey) throws -> Bool {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: global, info: Data("ward/v1/devices".utf8), outputByteCount: 32)
        return HMAC<SHA256>.isValidAuthenticationCode(ring.devicesTag, authenticating: try JSONEncoder.stable.encode(ring.devices), using: key)
    }

    /// Proves that someone who could open the space let a VM read a variable, and how.
    static func guestTag(_ p: Permission, vm: String, key: SymmetricKey) throws -> Data { try guestTag(guestText(p, vm), key) }
    /// The same for a space that a VM may ask from.
    static func guestTag(_ a: Asking, vm: String, key: SymmetricKey) throws -> Data { try guestTag(guestText(a, vm), key) }
    private static func guestTag(_ text: Data, _ key: SymmetricKey) -> Data { Data(HMAC<SHA256>.authenticationCode(for: text, using: guestKey(key))) }
    private static func guestKey(_ key: SymmetricKey) -> SymmetricKey { HKDF<SHA256>.deriveKey(inputKeyMaterial: key, info: Data("ward/v1/guest".utf8), outputByteCount: 32) }
    private static func guestText(_ p: Permission, _ vm: String) throws -> Data { try JSONEncoder.stable.encode([vm, p.space, p.set, p.name, p.always ? "always" : "holds"]) }
    /// Of three parts, so it is never that of a permission.
    private static func guestText(_ a: Asking, _ vm: String) throws -> Data { try JSONEncoder.stable.encode([vm, a.space, "asks"]) }

    /// The same for an SSH key. Of four parts, so it is never that of a variable or a space.
    static func guestTag(_ k: KeyPermission, vm: String, key: SymmetricKey) throws -> Data { try guestTag(guestText(k, vm), key) }
    private static func guestText(_ k: KeyPermission, _ vm: String) throws -> Data { try JSONEncoder.stable.encode([vm, k.space, k.key.base64EncodedString(), k.always ? "ssh always" : "ssh holds"]) }

    /// Whether a permission is genuine, by the keys of its space at hand: the present one, and others it had
    /// (`SPACE#NAME`). Nil without the present one, and where it had another that none of these opens: that
    /// may be the one it was made with.
    static func isGenuine(_ p: Permission, vm: String, in space: Space, _ keys: [String: SymmetricKey]) -> Bool? {
        (try? guestText(p, vm)).flatMap { isGenuine(p.tag, of: $0, in: space, keys) }
    }
    static func isGenuine(_ a: Asking, vm: String, in space: Space, _ keys: [String: SymmetricKey]) -> Bool? {
        (try? guestText(a, vm)).flatMap { isGenuine(a.tag, of: $0, in: space, keys) }
    }
    static func isGenuine(_ k: KeyPermission, vm: String, in space: Space, _ keys: [String: SymmetricKey]) -> Bool? {
        (try? guestText(k, vm)).flatMap { isGenuine(k.tag, of: $0, in: space, keys) }
    }
    private static func isGenuine(_ tag: Data, of text: Data, in space: Space, _ keys: [String: SymmetricKey]) -> Bool? {
        guard let now = keys[space.id] else { return nil }
        let some = [now] + keys.filter { $0.key.hasPrefix(space.id + "#") }.values, all = some + some.flatMap { older(space, $0) }
        if all.contains(where: { HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: text, using: guestKey($0)) }) { return true }
        let known = Set(all.map { name($0, space: space.id) })
        return space.former?.keys.contains { !known.contains($0) } == true ? nil : false
    }

    static func check(_ key: SymmetricKey, space: String) -> Data {
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: key, info: Data("ward/v1/check".utf8), outputByteCount: 32)
        return Data(HMAC<SHA256>.authenticationCode(for: Data(space.utf8), using: k))
    }

    /// Whether `key` is the space's. Sealing something with a wrong one would lose it.
    static func isKey(_ key: SymmetricKey, of space: Space) -> Bool {
        guard let check = space.check else { return false }
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: key, info: Data("ward/v1/check".utf8), outputByteCount: 32)
        return HMAC<SHA256>.isValidAuthenticationCode(check, authenticating: Data(space.id.utf8), using: k)
    }

    // The recovery code is 160 random bits, so it needs no slow hashing: there is nothing to guess.
    static func newRecoveryCode() -> String {
        let bytes = SymmetricKey(size: .init(bitCount: 160)).withUnsafeBytes { Data($0) }
        let text = Array(Base32.encode(bytes))
        return stride(from: 0, to: text.count, by: 4).map { String(text[$0..<min($0 + 4, text.count)]) }.joined(separator: "-")
    }

    static func recoveryKey(_ code: String) throws -> P256.KeyAgreement.PrivateKey {
        guard let bytes = Base32.decode(code), bytes.count == 20 else { throw WardError("That is not a recovery code: it has 32 letters and digits.") }
        for n in 0..<8 { // A scalar outside the curve's range is one in 2^32.
            let raw = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: bytes), info: Data("ward/v1/recovery/\(n)".utf8), outputByteCount: 32)
            if let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: raw.withUnsafeBytes { Data($0) }) { return key }
        }
        throw WardError("The recovery code gives no key.")
    }
}
