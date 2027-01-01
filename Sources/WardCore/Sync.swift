import CryptoKit
import Foundation

// How several Macs keep one keyring. docs/icloud-sync.md says why it is this way.
//
// Each Mac publishes one file, its snapshot, that only it writes: everything it holds, with a
// counter, signed with a key of that Mac's own. Another Mac merges it, locked or not. What needs a
// secret opened (two changes to one thing, a space made twice) waits until its space is open.

/// Where the Macs' files are. Whoever can write to it is taken as hostile.
protocol Cloud: AnyObject {
    func fetch() throws -> [String: Data]
    func put(_ name: String, _ data: Data) throws
    func remove(_ names: [String]) throws
    /// Makes the place, also when it was deleted.
    func prepare() throws
}

extension Cloud { func prepare() throws {} }

/// When a field was set: a Lamport clock's count, and whose. One made knowing of another is greater.
struct Stamp: Codable, Equatable, Comparable {
    var n = 0, by = ""
    static func < (a: Stamp, b: Stamp) -> Bool { (a.n, a.by) < (b.n, b.by) }
}

/// Which changes something has in it: by Mac, the count of its last one.
typealias Seen = [String: Int]
extension Seen {
    func covers(_ other: Seen) -> Bool { other.allSatisfy { self[$0.key, default: 0] >= $0.value } }
    func joined(_ other: Seen) -> Seen { merging(other) { Swift.max($0, $1) } }
}

/// An item's history, kept beside it: inside, it would change what is authenticated with the secret.
struct Mark: Codable, Equatable {
    var seen: Seen = [:]
    /// "always", "name", and for each variable, also one since removed, "var:X" and, once it was in
    /// other sets, "in:X".
    var fields: [String: Stamp] = [:]
    /// Changes to a variable that gave way to another made at the same time, until it is set again.
    var lost: [String: Stamp] = [:]
}

struct Version: Codable, Equatable {
    var item: Item
    var mark: Mark
}

/// A key this Mac signs its snapshots with. It takes no finger, so a locked Ward can publish.
struct Signer: Codable, Equatable {
    var software: Bool
    var handle: Data

    static func make(for device: Device) throws -> (signer: Signer, publicKey: Data) {
        if device.kind == .software {
            let key = P256.Signing.PrivateKey()
            return (Signer(software: true, handle: key.rawRepresentation), key.publicKey.x963Representation)
        }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, nil) else { throw WardError("Could not make a key to sync with.") }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        return (Signer(software: false, handle: key.dataRepresentation), key.publicKey.x963Representation)
    }

    func sign(_ data: Data) throws -> Data {
        software ? try P256.Signing.PrivateKey(rawRepresentation: handle).signature(for: data).rawRepresentation
                 : try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle).signature(for: data).rawRepresentation
    }
}

/// A Mac taken out of syncing, for it to learn of.
struct Removal: Codable, Equatable {
    var device: String
    /// Whether it keeps what it has, by itself, or erases it.
    var keep: Bool
    /// By space, made with the key it had. Only someone who could open one can have asked for this, so
    /// a program on another Mac cannot have this one erased.
    var proofs: [String: Data]
    /// Nil when none of its spaces are open. There is always proof for the global one.
    func isGenuine(_ keys: [String: SymmetricKey], in ring: Keyring) -> Bool? {
        guard let global = ring.space(named: Space.global), proofs[global.id] != nil else { return false }
        let known = proofs.compactMap { id, proof in ring.space(id: id).flatMap { s in keys[id].map { (s, $0, proof) } } }
        return known.isEmpty ? nil : known.allSatisfy { s, key, proof in
            ([key] + Crypto.older(s, key)).contains { Crypto.removalProof(device, keep: keep, space: s.id, key: $0) == proof }
        }
    }
}

/// What a syncing Mac remembers beside the keyring itself.
struct SyncState: Codable, Equatable {
    var signer: Signer
    /// The highest count in any stamp here.
    var clock = 0
    /// Of this Mac's snapshots.
    var counter = 0
    /// What the last one held, to publish only news.
    var published: Data?
    var marks: [String: Mark] = [:]
    /// Removed items, with the changes that were removed. A change made without knowing brings one back.
    var removed: [String: Seen] = [:]
    /// Devices let go.
    var gone: [String] = []
    /// Versions of an item changed on two Macs at once, beside the one in `items`.
    var others: [Version] = []
    /// The newest snapshot seen from each other Mac. An older one is an old file put back.
    var seen: Seen = [:]
    /// Macs taken out, and whether this one was: it then waits to be opened, to see that it is so.
    var removals: [Removal]?
    var leaving: Removal?
}

struct Snapshot: Codable, Equatable {
    /// The global space's id: Macs with different keyrings do not mix.
    var keyring: String
    var from: String
    var counter: Int
    var clock: Int
    var devices: [Device]
    var devicesTag: Data
    var gone: [String]
    var spaces: [Space]
    var items: [Version]
    var removed: [String: Seen]
    var removals: [Removal]?
}

struct Envelope: Codable {
    static let format = 3
    /// 2 once a space had another key: a Ward from before that would mix them up. 3 with a variable in
    /// several sets, which one from before that could not open.
    var format = 1
    var from: String
    var body: Data
    var signature: Data
    static func signed(_ body: Data, from: String) -> Data { Data("ward/v1/snapshot/\(from)/".utf8) + body }
}

extension Keyring {
    /// This Mac's device. A keyring from before several Macs has one that is not the recovery code.
    var own: Device? {
        me.map { id in devices.first { $0.id == id } } ?? devices.first { $0.kind == .touchID || $0.kind == .software }
    }

    /// Spaces of one name: more than one while two Macs each made it, until both are open. The first
    /// is the one that stays, the same on every Mac.
    func spaces(named name: String) -> [Space] { spaces.filter { $0.name == name }.sorted { $0.id < $1.id } }

    /// Those this Mac can open. One made on a Mac that did not know of this one yet cannot be.
    func usable(_ name: String) -> [Space] {
        guard let own else { return [] }
        return spaces(named: name).filter { $0.wraps[own.id] != nil }
    }

    func versions(of id: String) -> [Version] {
        items.filter { $0.id == id }.map { Version(item: $0, mark: sync?.marks[id] ?? Mark()) } + (sync?.others.filter { $0.item.id == id } ?? [])
    }

    /// Notes that this Mac changed `fields` of an item, all versions of which it had before it.
    mutating func changed(_ id: String, _ fields: [String], having seen: Seen? = nil) {
        guard var s = sync, let own else { return }
        var mark = s.marks[id] ?? Mark()
        for v in versions(of: id) { mark.seen = mark.seen.joined(v.mark.seen) }
        if let seen { mark.seen = mark.seen.joined(seen) }
        s.clock += 1
        mark.seen[own.id] = s.clock
        for f in fields { mark.fields[f] = Stamp(n: s.clock, by: own.id); mark.lost[f] = nil }
        s.marks[id] = mark
        s.others.removeAll { $0.item.id == id }
        sync = s
    }

    /// Variables set on two Macs at once, for the person: only one of the two values could stay.
    var clashes: [String] {
        func who(_ s: Stamp?) -> String { plain(devices.first { $0.id == s?.by }?.name ?? "another Mac", max: 60) }
        return items.flatMap { item -> [String] in
            guard let mark = sync?.marks[item.id] else { return [] }
            return mark.lost.sorted { $0.key < $1.key }.map { f, lost in
                let v = String(f.dropFirst("var:".count)), kept = mark.fields[f]
                return "\(v) in \(space(id: item.space)?.name ?? "?")/\(item.name) was changed on two Macs at once. What \(who(kept)) did was kept, and not what \(who(lost)) did. Set it again to settle it."
            }
        }
    }

    /// Takes an item out, leaving word of it for the other Macs.
    mutating func removeItem(_ id: String) {
        let seen = versions(of: id).reduce(into: Seen()) { $0 = $0.joined($1.mark.seen) }
        items.removeAll { $0.id == id }
        guard sync != nil else { return }
        sync!.removed[id] = (sync!.removed[id] ?? [:]).joined(seen)
        sync!.marks[id] = nil
        sync!.others.removeAll { $0.item.id == id }
    }

    /// Puts an item's versions down: one in `items`, the rest beside it.
    /// The devices that were not taken out.
    var present: [Device] { devices.filter { $0.id == me || sync?.gone.contains($0.id) != true } }
    fileprivate mutating func keep(_ all: [Version], of id: String) {
        var left: [Version] = []
        for v in all where !left.contains(where: { $0.mark.seen.covers(v.mark.seen) }) {
            left.removeAll { v.mark.seen.covers($0.mark.seen) }
            left.append(v)
        }
        if let removed = sync!.removed[id] { left.removeAll { removed.covers($0.mark.seen) } }
        // Until they are combined the one used is the same on every Mac, and one that always asks if any does.
        func rank(_ v: Version) -> (Int, Int, String) { (v.item.always ? 1 : 0, v.mark.seen.values.max() ?? 0, v.item.sealed.base64EncodedString()) }
        left.sort { rank($0) > rank($1) }
        sync!.others.removeAll { $0.item.id == id }
        guard let first = left.first else { items.removeAll { $0.id == id }; sync!.marks[id] = nil; return }
        if let at = items.firstIndex(where: { $0.id == id }) { items[at] = first.item } else { items.append(first.item) }
        sync!.marks[id] = first.mark
        sync!.others += left.dropFirst()
    }
}

enum Sync {
    static let limit = 16 * 1024 * 1024
    static func file(_ device: String) -> String { "mac-\(device).json" }

    // MARK: starting

    /// Makes `ring` one that syncs, from this Mac, whose device must be in it already. The global
    /// key is needed since the list of devices changes.
    static func start(_ ring: inout Keyring, global: SymmetricKey) throws {
        guard ring.sync == nil else { return }
        guard let own = ring.own, let at = ring.devices.firstIndex(of: own) else { throw WardError("No device here can unlock. Run: ward recover") }
        guard try Crypto.devicesAreGenuine(ring, global: global) else { throw WardError("The list of devices was changed outside Ward.") }
        let made = try Signer.make(for: own)
        ring.me = own.id
        ring.version = max(ring.version, 2) // An older Ward would drop what follows when it saves, so it must refuse.
        ring.devices[at].signer = made.publicKey
        ring.sync = SyncState(signer: made.signer)
        ring.devicesTag = try Crypto.devicesTag(ring.devices, global: global)
        for item in ring.items { ring.changed(item.id, fields(of: item)) }
    }

    static func fields(of item: Item) -> [String] { ["always", "name"] + item.variables.map { "var:\($0)" } + (item.also ?? [:]).keys.sorted().map { "in:\($0)" } }

    /// A keyring for a new Mac, from what the others published, opened with the recovery code.
    static func join(_ files: [String: Data], code: String, device: Device) throws -> Keyring {
        var base: Keyring?, problem: Error?
        for name in files.keys.sorted() {
            do {
                let (envelope, s) = try read(files[name]!, name: name)
                var ring = Keyring(version: 2, devices: s.devices, spaces: s.spaces, devicesTag: s.devicesTag)
                _ = try Broker.open(ring, code: code) // Checks the list the signer is in.
                try verify(envelope, by: s.devices.first { $0.id == s.from })
                // Of several, the one to begin with is of no matter: the rest are merged into it.
                guard base == nil else { continue }
                ring.sync = SyncState(signer: Signer(software: true, handle: Data()))
                try absorb(s, into: &ring)
                ring.sync!.seen[s.from] = s.counter
                base = ring
            } catch { problem = problem ?? error }
        }
        guard var ring = base else { throw problem ?? WardError("No Mac has published a keyring there yet.") }
        var keys = try Broker.open(ring, code: code)
        for _ in files { // One may bring keys that another needs.
            _ = take(files, into: &ring, keys: keys)
            keys = try Broker.open(ring, code: code)
        }
        try admit(device, to: &ring, keys: keys, replacing: [])
        resolve(&ring, keys: keys)
        return ring
    }

    /// Gives `device`, this Mac's from now on, every space.
    static func admit(_ device: Device, to ring: inout Keyring, keys: [String: SymmetricKey], replacing old: Set<String>) throws {
        guard let global = ring.space(named: Space.global), let key = keys[global.id] else { throw WardError("The keyring has no global space.") }
        var device = device
        if var s = ring.sync {
            let made = try Signer.make(for: device)
            device.signer = made.publicKey
            // Its own snapshots so far are another device's now.
            if let me = ring.me { s.seen[me] = max(s.seen[me] ?? 0, s.counter) }
            (s.signer, s.counter, s.published) = (made.signer, 0, nil)
            s.gone = Array(Set(s.gone).union(old)).sorted()
            ring.sync = s
        }
        ring.devices.removeAll { old.contains($0.id) }
        ring.devices.append(device)
        ring.me = device.id
        for i in ring.spaces.indices {
            old.forEach { ring.spaces[i].wraps[$0] = nil }
            guard let k = keys[ring.spaces[i].id] else { throw WardError("\(ring.spaces[i].name) could not be opened.") }
            ring.spaces[i].wraps[device.id] = try Crypto.wrap(k, space: ring.spaces[i].id, for: device)
        }
        ring.devicesTag = try Crypto.devicesTag(ring.devices, global: key)
    }

    // MARK: taking in

    struct Taken { var problems: [String] = [], joined: [String] = [], waiting: [String] = [] }

    /// Merges what other Macs published. A file that is missing changes nothing.
    /// `proving` is for one thing, to tell whether a removal of this Mac is genuine; `keys` when nil.
    static func take(_ files: [String: Data], into ring: inout Keyring, keys: [String: SymmetricKey], proving: [String: SymmetricKey]? = nil) -> Taken {
        var out = Taken(), left = files.keys.sorted(), again = true
        var problems: [String] = []
        while again { // A Mac's file can be what lets another's be taken.
            again = false
            problems = []
            for name in left {
                do {
                    var next = ring
                    let (joined, waits) = try takeOne(files[name]!, name: name, into: &next, keys: keys, proving: proving ?? keys)
                    ring = next
                    if let waits { out.waiting.append(waits) }
                    left.removeAll { $0 == name }
                    if !joined.isEmpty { out.joined += joined; again = true }
                } catch { problems.append(error.localizedDescription) }
            }
            if left.isEmpty { again = false }
        }
        out.problems = problems + out.waiting
        return out
    }

    /// Returns the names of devices it brought, and what could not be done while locked.
    private static func takeOne(_ data: Data, name: String, into ring: inout Keyring, keys: [String: SymmetricKey], proving: [String: SymmetricKey]) throws -> (joined: [String], waits: String?) {
        let (envelope, s) = try read(data, name: name)
        guard let global = ring.space(named: Space.global), s.keyring == global.id else { throw WardError("\(plain(name)) belongs to another keyring.") }
        guard ring.sync?.gone.contains(s.from) == false else { return ([], nil) }
        if s.from == ring.me {
            // Newer than this Mac's own: its keyring was put back from a copy.
            try verify(envelope, by: ring.own)
            guard s.counter > ring.sync!.counter else { return ([], nil) }
            try absorb(s, into: &ring)
            ring.sync!.counter = s.counter
            return ([], nil)
        }
        if known(s.from, in: ring), let mine = s.removals?.first(where: { $0.device == ring.me }) {
            let from = ring.devices.first { $0.id == s.from }
            try verify(envelope, by: from)
            let who = plain(from!.name, max: 60)
            if mine.isGenuine(proving, in: ring) == false { throw WardError("\(who) says that this Mac was removed, but without proof. Nothing was done.") }
            ring.sync!.leaving = mine
            return ([], "This Mac was removed from syncing on \(who). \(mine.keep ? "It keeps its keys, by itself." : "Its keys are erased the next time something is approved or unlocked here.")")
        }
        var joined: [String] = [], waits: String?
        let known = ring.devices.first { $0.id == s.from }?.signer != nil
        let new = s.devices.filter { d in
            guard ring.sync?.gone.contains(d.id) == false else { return false }
            return ring.devices.first { $0.id == d.id }.map { $0.signer == nil && d.signer != nil && $0.publicKey == d.publicKey } ?? true
        }
        if !known || !new.isEmpty, keys[global.id] == nil {
            let names = new.map { plain($0.name, max: 60) }.joined(separator: " and ")
            waits = "\(names.isEmpty ? plain(s.from) : names) was let in on another Mac. Unlock the global space to check that."
            guard known else { throw WardError(waits!) }
        } else if !known || !new.isEmpty, let key = keys[global.id] {
            // Only someone who could open the global space can have made the list's tag.
            let who = plain(s.devices.first { $0.id == s.from }?.name ?? s.from, max: 60)
            var theirs = ring
            (theirs.devices, theirs.devicesTag) = (s.devices, s.devicesTag)
            if known, try !Crypto.devicesAreGenuine(theirs, global: key), try Crypto.ownDevicesAreGenuine(theirs, global: key) {
                // Let in by a Mac that has not heard of the new keys. Taken once it has.
                throw WardError("\(new.map { plain($0.name, max: 60) }.joined(separator: " and ")) was let in on a Mac that has to be unlocked once more.")
            }
            guard try Crypto.devicesAreGenuine(theirs, global: key) else { throw WardError("\(who) was not let in: its list of devices was made without the keyring's key.") }
            guard try Crypto.ownDevicesAreGenuine(ring, global: key) else { throw WardError("The list of devices was changed outside Ward.") }
            for d in new {
                if let at = ring.devices.firstIndex(where: { $0.id == d.id }) { ring.devices[at].signer = d.signer } else { ring.devices.append(d); joined.append(d.name) }
            }
            ring.devicesTag = try Crypto.devicesTag(ring.devices, global: key)
        }
        let from = ring.devices.first { $0.id == s.from }
        try verify(envelope, by: from)
        let last = ring.sync!.seen[s.from] ?? 0
        guard s.counter >= last else { throw WardError("An old file of \(plain(from!.name, max: 60))'s was put back, and was not used.") }
        if s.counter > last {
            try absorb(s, into: &ring)
            ring.sync!.seen[s.from] = s.counter
        }
        return (joined, waits)
    }

    private static func read(_ data: Data, name: String) throws -> (Envelope, Snapshot) {
        struct Format: Decodable { let format: Int }
        let bad = WardError("\(plain(name)) is damaged, and was not used.")
        guard data.count <= limit, let f = try? JSONDecoder.stable.decode(Format.self, from: data) else { throw bad }
        guard f.format <= Envelope.format else { throw WardError("\(plain(name)) was written by a newer Ward. Update this one to sync with it.") }
        guard let e = try? JSONDecoder.stable.decode(Envelope.self, from: data), let s = try? JSONDecoder.stable.decode(Snapshot.self, from: e.body),
              s.from == e.from, name == file(s.from) else { throw bad }
        return (e, s)
    }

    private static func verify(_ e: Envelope, by device: Device?) throws {
        guard let device, let pub = device.signer, let key = try? P256.Signing.PublicKey(x963Representation: pub),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: e.signature),
              key.isValidSignature(signature, for: Envelope.signed(e.body, from: e.from)) else {
            throw WardError("The file of \(plain(device?.name ?? e.from, max: 60)) was changed by something else, and was not used.")
        }
    }

    /// Merges a snapshot that is known to be genuine. Needs no secret.
    private static func absorb(_ s: Snapshot, into ring: inout Keyring) throws {
        let counts = s.items.flatMap { Array($0.mark.seen.values) + $0.mark.fields.values.map(\.n) } + s.removed.values.flatMap(\.values) + [0]
        guard s.counter > 0, s.counter < 1 << 50, s.clock < 1 << 50, counts.min()! >= 0, counts.max()! <= s.clock else { throw WardError("What \(plain(s.from)) published does not add up, and was not used.") }
        for space in s.spaces {
            if let at = ring.spaces.firstIndex(where: { $0.id == space.id }) {
                guard ring.spaces[at].name == space.name else { throw WardError("A space has two names, so nothing was merged.") }
                ring.spaces[at] = merge(ring.spaces[at], space)
            } else {
                guard !space.isGlobal else { throw WardError("There is a second global space, so nothing was merged.") }
                ring.spaces.append(space)
            }
        }
        guard s.items.allSatisfy({ v in ring.space(id: v.item.space) != nil }) else { throw WardError("What \(plain(s.from)) published is in no space, and was not used.") }
        ring.sync!.clock = max(ring.sync!.clock, s.clock)
        ring.sync!.gone = Array(Set(ring.sync!.gone).union(s.gone)).sorted()
        ring.sync!.removed.merge(s.removed) { $0.joined($1) }
        for r in s.removals ?? [] where ring.sync!.removals?.contains(where: { $0.device == r.device }) != true { ring.sync!.removals = (ring.sync!.removals ?? []) + [r] }
        if ring.spaces.contains(where: { $0.generation != nil }) { ring.version = max(ring.version, 3) }
        if s.items.contains(where: { $0.item.also != nil }) { ring.version = Keyring.newest }
        let theirs = Dictionary(grouping: s.items) { $0.item.id }
        var ids = ring.items.map(\.id)
        for v in s.items where !ids.contains(v.item.id) { ids.append(v.item.id) }
        for id in ids { ring.keep(ring.versions(of: id) + (theirs[id] ?? []), of: id) }
    }

    private static func known(_ id: String, in ring: Keyring) -> Bool { ring.devices.first { $0.id == id }?.signer != nil }

    /// Two copies of a space. The newer key holds, and the older stays for what was sealed with it.
    static func merge(_ a: Space, _ b: Space) -> Space {
        func rank(_ s: Space) -> (Int, String) { (s.generation ?? 0, s.check?.base64EncodedString() ?? "") }
        func join(_ x: [String: Former]?, _ y: [String: Former]?) -> [String: Former]? {
            guard let x, let y else { return x ?? y }
            return x.merging(y) { Former(sealed: $0.sealed.merging($1.sealed) { mine, _ in mine }, wraps: $0.wraps.merging($1.wraps) { mine, _ in mine }) }
        }
        let same = a.check == b.check || (a.generation == b.generation && (a.check == nil || b.check == nil))
        if same {
            var out = a
            out.wraps.merge(b.wraps) { mine, _ in mine }
            (out.check, out.former) = (a.check ?? b.check, join(a.former, b.former))
            return out
        }
        let (won, lost) = rank(a) > rank(b) ? (a, b) : (b, a)
        var out = won
        out.former = join(won.former, lost.former)
        // A first key without a check is among the newer one's former keys already.
        if let id = lost.check?.base64EncodedString(), out.former?[id] == nil { out.former = (out.former ?? [:]).merging([id: Former(wraps: lost.wraps)]) { mine, _ in mine } }
        return out
    }

    // MARK: taking a Mac out

    /// Takes a device out, and gives every space another key, so that what is added or changed from
    /// here on is nothing it can open. `keys` must have every space's.
    static func remove(_ device: Device, keep: Bool, from ring: inout Keyring, keys: [String: SymmetricKey]) throws {
        guard ring.sync != nil else { throw WardError("This Mac does not sync.") }
        var proofs: [String: Data] = [:], new: [String: SymmetricKey] = [:]
        let old = ring
        ring.devices.removeAll { $0.id == device.id }
        for i in ring.spaces.indices {
            let was = old.spaces[i]
            guard let k = keys[was.id] else { throw WardError("\(was.name) could not be opened.") }
            proofs[was.id] = Crypto.removalProof(device.id, keep: keep, space: was.id, key: k)
            let key = SymmetricKey(size: .bits256)
            var s = was
            s.generation = (was.generation ?? 0) + 1
            s.check = Crypto.check(key, space: s.id)
            s.former = (was.former ?? [:]).merging([Crypto.name(k, space: s.id): Former(sealed: [Crypto.name(key, space: s.id): try Crypto.sealFormer(k, space: s.id, under: key)])]) { $1 }
            s.wraps = [:]
            for d in ring.devices { s.wraps[d.id] = try Crypto.wrap(key, space: s.id, for: d) }
            ring.spaces[i] = s
            new[s.id] = key
        }
        func again(_ item: Item) throws -> Item {
            guard let space = old.space(id: item.space), let k = keys[space.id] else { throw WardError("\(item.name) is in no space.") }
            return try Crypto.seal(Crypto.open(item, space: space, key: k), into: item, space: space, key: new[space.id]!)
        }
        ring.items = try ring.items.map(again)
        ring.sync!.others = try ring.sync!.others.map { Version(item: try again($0.item), mark: $0.mark) }
        ring.sync!.gone = Array(Set(ring.sync!.gone).union([device.id])).sorted()
        ring.sync!.removals = (ring.sync!.removals ?? []) + [Removal(device: device.id, keep: keep, proofs: proofs)]
        ring.version = max(ring.version, 3)
        ring.devicesTag = try Crypto.devicesTag(ring.devices, global: new[ring.space(named: Space.global)!.id]!)
    }

    /// Makes the keyring one that is only here.
    static func leave(_ ring: inout Keyring, keys: [String: SymmetricKey]) throws {
        ring.sync = nil
        guard let global = ring.space(named: Space.global), let key = keys[global.id], try Crypto.ownDevicesAreGenuine(ring, global: key) else { return }
        let gone = ring.devices.filter { ($0.kind == .touchID || $0.kind == .software) && $0.id != ring.me }.map(\.id)
        ring.devices.removeAll { gone.contains($0.id) }
        if let at = ring.devices.firstIndex(where: { $0.id == ring.me }) { ring.devices[at].signer = nil }
        for i in ring.spaces.indices { gone.forEach { ring.spaces[i].wraps[$0] = nil } }
        ring.devicesTag = try Crypto.devicesTag(ring.devices, global: key)
    }

    // MARK: what needs keys

    /// Combines what could not be while locked, as far as `keys` go. What will not open is left as it is.
    static func resolve(_ ring: inout Keyring, keys given: [String: SymmetricKey]) {
        guard ring.sync != nil, ring.own != nil else { return }
        // One from before a space got another opens nothing new, and must not be given to anyone.
        let keys = given.filter { id, key in ring.space(id: id).map { $0.check == nil || Crypto.isKey(key, of: $0) } ?? true }
        try? letIn(&ring, keys: keys)
        // The space of each name that stays, where its key is here.
        func home(_ item: Item) -> (Space, SymmetricKey)? {
            guard let name = ring.space(id: item.space)?.name, let to = ring.spaces(named: name).first, let key = keys[to.id] else { return nil }
            return (to, key)
        }
        func open(_ item: Item) throws -> Data {
            guard let space = ring.space(id: item.space), let key = keys[space.id] else { throw WardError("It is locked.") }
            return try Crypto.open(item, space: space, key: key)
        }
        for i in ring.spaces.indices {
            let s = ring.spaces[i]
            guard let key = keys[s.id], let former = s.former else { continue }
            for (id, f) in former where f.sealed.isEmpty {
                guard let old = keys["\(s.id)#\(id)"], Crypto.name(old, space: s.id) == id, let sealed = try? Crypto.sealFormer(old, space: s.id, under: key) else { continue }
                ring.spaces[i].former![id] = Former(sealed: [Crypto.name(key, space: s.id): sealed])
            }
            // What another Mac sealed before it heard of the new key.
            for n in ring.items.indices where ring.items[n].space == s.id && (try? Crypto.openNow(ring.items[n], space: s, key: key)) == nil {
                guard let secret = try? Crypto.open(ring.items[n], space: ring.spaces[i], key: key), let sealed = try? Crypto.seal(secret, into: ring.items[n], space: s, key: key) else { continue }
                ring.items[n] = sealed
            }
        }
        // One item changed on two Macs.
        for id in Set(ring.sync!.others.map(\.item.id)).sorted() {
            let all = ring.versions(of: id)
            guard let (to, key) = all.first.flatMap({ home($0.item) }),
                  let one = try? all.dropFirst().reduce(all[0], { try combine($0, $1, into: to, key: key, open: open) }) else { continue }
            ring.keep([one], of: id)
        }
        // A space made on two Macs: its items move to the one that stays.
        for item in ring.items where !ring.sync!.others.contains(where: { $0.item.id == item.id }) {
            guard let (to, key) = home(item), to.id != item.space, let secret = try? open(item) else { continue }
            var moved = item
            moved.space = to.id
            guard let sealed = try? Crypto.seal(secret, into: moved, space: to, key: key) else { continue }
            ring.items = ring.items.map { $0.id == item.id ? sealed : $0 }
            ring.changed(item.id, [])
        }
        // Two items of one name, made apart.
        let groups = Dictionary(grouping: ring.items) { "\($0.space)/\($0.kind.rawValue)/\($0.name)" }
        for key in groups.keys.sorted() where groups[key]!.count > 1 {
            let same = groups[key]!.sorted { $0.id < $1.id }
            guard let (to, k) = home(same[0]), to.id == same[0].space, !ring.sync!.others.contains(where: { o in same.contains { $0.id == o.item.id } }) else { continue }
            for other in same.dropFirst() {
                let first = ring.versions(of: same[0].id)[0], second = ring.versions(of: other.id)[0]
                if other.kind == .env || other.publicKey == same[0].publicKey {
                    guard let one = try? combine(first, second, into: to, key: k, open: open) else { continue }
                    ring.removeItem(other.id)
                    ring.items = ring.items.map { $0.id == first.item.id ? one.item : $0 }
                    ring.sync!.marks[first.item.id] = one.mark
                    ring.changed(first.item.id, [])
                } else {
                    // Different keys: both stay, one under a longer name.
                    var renamed = other
                    renamed.name = "\(other.name.prefix(55))-\(other.id.prefix(8))"
                    guard let secret = try? open(other), let sealed = try? Crypto.seal(secret, into: renamed, space: to, key: k) else { continue }
                    ring.items = ring.items.map { $0.id == other.id ? sealed : $0 }
                    ring.changed(other.id, ["name"])
                }
            }
        }
    }

    /// Field by field, the later change. The order of the two does not matter, so each Mac that
    /// does this gets the same.
    private static func combine(_ a: Version, _ b: Version, into space: Space, key: SymmetricKey, open: (Item) throws -> Data) throws -> Version {
        var item = a.item, mark = a.mark
        func later(_ f: String) -> Bool { (b.mark.fields[f] ?? Stamp()) > (a.mark.fields[f] ?? Stamp()) }
        mark.seen = a.mark.seen.joined(b.mark.seen)
        mark.fields.merge(b.mark.fields) { max($0, $1) }
        if later("always") { item.always = b.item.always }
        if later("name") { item.name = b.item.name }
        item.updated = max(a.item.updated, b.item.updated)
        item.space = space.id
        var secret = try open(a.item)
        let other = try open(b.item)
        if item.kind == .env {
            let x = try JSONDecoder.stable.decode([String: String].self, from: secret), y = try JSONDecoder.stable.decode([String: String].self, from: other)
            var all: [String: String] = [:]
            mark.lost = [:]
            for v in Set(x.keys).union(y.keys) {
                let f = "var:\(v)", (won, gave) = later(f) ? (b, a) : (a, b)
                all[v] = later(f) ? y[v] : x[v]
                mark.lost[f] = won.mark.lost[f] ?? (won.mark.fields[f] == gave.mark.fields[f] ? gave.mark.lost[f] : nil)
                // Knowing of the other change makes it a later one, not a clash.
                if x[v] != y[v], let s = gave.mark.fields[f], won.mark.seen[s.by, default: 0] < s.n { mark.lost[f] = s }
            }
            secret = try JSONEncoder.stable.encode(all)
            item.variables = all.keys.sorted()
            let also = all.keys.reduce(into: [String: [String]]()) { $0[$1] = (later("in:\($1)") ? b.item : a.item).also?[$1] }
            item.also = also.isEmpty ? nil : also
        }
        return Version(item: try Crypto.seal(secret, into: item, space: space, key: key), mark: mark)
    }

    /// Brings the devices up to date, and gives those let in on another Mac the spaces made here.
    private static func letIn(_ ring: inout Keyring, keys: [String: SymmetricKey]) throws {
        guard let global = ring.space(named: Space.global), let key = keys[global.id], try Crypto.ownDevicesAreGenuine(ring, global: key) else { return }
        var next = ring
        let gone = Set(next.sync!.gone).subtracting([next.me ?? ""])
        next.devices.removeAll { gone.contains($0.id) }
        for i in next.spaces.indices {
            gone.forEach { next.spaces[i].wraps[$0] = nil }
            guard let k = keys[next.spaces[i].id] else { continue }
            for d in next.devices where next.spaces[i].wraps[d.id] == nil { next.spaces[i].wraps[d.id] = try Crypto.wrap(k, space: next.spaces[i].id, for: d) }
        }
        if try next.devices != ring.devices || !Crypto.devicesAreGenuine(next, global: key) { next.devicesTag = try Crypto.devicesTag(next.devices, global: key) }
        ring = next
    }

    // MARK: publishing

    /// This Mac's file, when there is news in it or the one there is not its latest.
    static func publish(_ ring: inout Keyring, over files: [String: Data], leaving: Device? = nil) throws -> (name: String, data: Data)? {
        guard var s = ring.sync, let me = leaving ?? ring.own, let global = ring.space(named: Space.global) else { return nil }
        guard s.leaving == nil else { return nil }
        guard leaving != nil || !s.gone.contains(me.id) else { throw WardError("This Mac was let go by another, so it no longer syncs.") }
        var snapshot = Snapshot(keyring: global.id, from: me.id, counter: 0, clock: 0, devices: ring.devices, devicesTag: ring.devicesTag, gone: s.gone,
                                spaces: ring.spaces, items: ring.items.map { Version(item: $0, mark: s.marks[$0.id] ?? Mark()) } + s.others, removed: s.removed, removals: s.removals)
        let digest = Data(SHA256.hash(data: try JSONEncoder.stable.encode(snapshot))), name = file(me.id)
        if digest == s.published, let there = files[name], let (e, was) = try? read(there, name: name), was.counter == s.counter, (try? verify(e, by: me)) != nil { return nil }
        if digest != s.published { s.counter += 1; s.published = digest }
        ring.sync = s
        (snapshot.counter, snapshot.clock) = (s.counter, s.clock)
        let body = try JSONEncoder.stable.encode(snapshot)
        let data = try JSONEncoder.stable.encode(Envelope(format: ring.shares ? 3 : ring.spaces.contains { $0.generation != nil } ? 2 : 1, from: me.id, body: body, signature: s.signer.sign(Envelope.signed(body, from: me.id))))
        guard data.count <= limit else { throw WardError("The keyring is too large to sync.") }
        return (name, data)
    }
}
