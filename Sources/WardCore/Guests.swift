import CryptoKit
import Foundation

// A VM reads the variables it is allowed on a socket of its own, `guest/NAME.sock`, which a VM platform
// or SSH carries into it, and asks there for others where the person lets it. Whatever opens that socket is
// "VM NAME": nothing tells one from another, so nothing the other side says is taken as more than names of
// variables, and a reason that is only shown.

/// A variable that a VM may read, in one set of one space.
struct Permission: Codable, Equatable {
    /// The space's id.
    var space: String
    var set: String
    var name: String
    /// Each read asks, and a yes opens nothing.
    var always: Bool
    /// Made with the space's key, so that a line added or changed in the file gives nothing (`Crypto.guestTag`).
    var tag = Data()

    func covers(_ other: Permission) -> Bool { (space, set, name, always) == (other.space, other.set, other.name, other.always) }
}

/// A space whose variables a VM may list and ask for. It gives no value: each request is put to the person.
struct Asking: Codable, Equatable {
    /// The space's id.
    var space: String
    /// Made with the space's key, as a permission's is. It can only be checked once the space's key is there,
    /// so a line added to the file can have a VM list names and ask. It gets no value.
    var tag = Data()
}

/// The VMs: what each may read and ask for, its socket, and how often it may ask. All of that is this Mac's
/// alone, in `guests.json`, which is read at the start and written from memory.
///
/// It has a lock of its own, for which nothing waits long. The broker's may be held when it is taken,
/// and is never taken with it held.
final class Guests {
    struct Limits {
        var connections = 8, allConnections = 32, vms = 16
        /// The spaces that one VM may ask from, and the variables it may ask for at once.
        var spaces = 16, names = 16
        /// Requests at once, and then one each so many seconds.
        var burst = 30.0, every = 2.0
        /// How long a request may take to come, a read to be answered, and the answer to be taken.
        var request = 5.0, wait = 60.0, reply = 10.0
        /// How long after a prompt ended, or a request that was listed, before a VM's next one.
        var gap = 1.5
        /// How long a VM is not put to the person after a no, and after `misses` in a row without a yes: the
        /// next of these times with each further one, and the last from then on.
        var refused = 60.0, misses = 3, pauses: [Double] = [900, 3600, 4 * 3600]
        /// The same for what a VM isn't allowed by name, which pauses by itself. The pauses are those above.
        var newRefused = 300.0, newMisses = 2
        /// What was not put to the person is logged once in so long.
        var log = 600.0
        /// The longest value given, or all those of one request.
        var value = 1 << 20
    }

    private struct File: Codable {
        var version = 1
        var guests: [String: [Permission]] = [:]
        /// Left out when there are none. A Ward from before this ignores it, and gives such a VM nothing.
        var asks: [String: [Asking]]?
    }
    private struct VM {
        var permissions: [Permission] = []
        /// In the order in which they are looked in.
        var asks: [Asking] = []
        var isEmpty: Bool { permissions.isEmpty && asks.isEmpty }
        var server: SocketServer?
        var problem: String?
    }
    /// What is remembered of a name while Ward runs, also once the VM is revoked.
    private struct Record {
        /// Raised by every `allow` and `revoke`. An approval is for the number it was asked for under.
        var changes = 0
        var allowing: [What: Allowing] = [:]
        var tokens: Double, counted: Double
        /// For what it is allowed by name, and for the rest.
        var known = Pause(), new = Pause()
    }
    /// What an `allow` is for.
    enum What { case names, spaces }
    /// Raised by every `revoke` that is to undo an `allow` which waits meanwhile, and how many wait.
    private struct Allowing { var revokes = 0, waiting = 0 }
    private struct Pause {
        var misses = 0, until = -Double.infinity
        mutating func miss(refused: Double, most: Int, _ pauses: [Double]) -> Bool {
            misses += 1
            let pause = misses >= most ? max(refused, pauses[min(misses - most, pauses.count - 1)]) : refused
            until = max(until, uptime() + pause)
            return pause > 0
        }
    }
    /// `names` are those it asks for, and `isNew` is whether it asks for or lists what wasn't allowed by name when
    /// it began, which it stays. Once ended, no value goes out on it, whatever it may by then.
    private struct Link { let connection: Connection, vm: String; var names: Set<String> = [], isNew = false, isEnded = false }
    private struct Count { var last: Double, more = 0, name: String? = nil }
    private struct Kind: Hashable { let vm, event, what: String }

    private let lock = NSLock()
    private let home: Home
    private let limits: Limits
    private let note: (_ event: String, _ caller: Caller, _ detail: String) -> Void
    /// Answers a connection to a VM's socket.
    var serve: (Connection, String) -> Void = { _, _ in }
    private var vms: [String: VM] = [:]
    private var records: [String: Record] = [:]
    private var links: [ObjectIdentifier: Link] = [:]
    private var counts: [Kind: Count] = [:]
    /// The keys are gone, or are to be. Nothing is read or allowed from then on.
    private var isErased = false
    /// What was not taken from the file, for the person.
    private var _problems: [String] = []
    /// Why nothing may be written there.
    private var blocked: String?

    static func who(_ vm: String) -> String { "VM \(vm)" }
    static func isVariable(_ name: String) -> Bool { name.count <= 128 && matches(name, "^[A-Za-z_][A-Za-z0-9_]*$") }
    static func isName(_ vm: String) -> Bool { matches(vm, "^[a-z0-9][a-z0-9-]{0,31}$") }
    /// A space's id, as `Crypto.newID` makes them.
    static func isID(_ id: String) -> Bool { UUID(uuidString: id)?.uuidString.lowercased() == id }
    private static func isSet(_ name: String) -> Bool { matches(name, "^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$") }
    /// All of it, as `$` also matches before a last newline.
    private static func matches(_ text: String, _ pattern: String) -> Bool { text.range(of: pattern, options: .regularExpression) == text.startIndex..<text.endIndex }

    init(home: Home, limits: Limits, note: @escaping (String, Caller, String) -> Void) {
        (self.home, self.limits, self.note) = (home, limits, note)
        load()
    }
    deinit { vms.values.forEach { $0.server?.stop() } }

    // MARK: the file

    private func load() {
        guard FileManager.default.fileExists(atPath: home.guests.path) else { return }
        guard let data = try? Data(contentsOf: home.guests), let file = try? JSONDecoder.stable.decode(File.self, from: data), file.version == 1 else {
            let aside = home.guestsDamaged
            if rename(home.guests.path, aside.path) == 0 {
                say("guests.json is damaged, so no VM may read anything. It is kept as \(aside.path). Allow the variables again with: ward guest allow")
            } else {
                blocked = "\(home.guests.path) is damaged and could not be moved away: \(String(cString: strerror(errno)))"
                say(blocked!)
            }
            return
        }
        // Whoever can write to the file wrote these. They become paths and are shown before any tag can be checked.
        var left = 0
        for vm in Set(file.guests.keys).union(file.asks?.keys.map { $0 } ?? []).sorted() {
            let permissions = file.guests[vm] ?? [], asks = file.asks?[vm] ?? []
            guard Self.isName(vm), vms.count < limits.vms else { left += max(1, permissions.count + asks.count); continue }
            var taken = VM()
            for p in permissions {
                guard Self.isVariable(p.name), Self.isSet(p.set), !taken.permissions.contains(where: { $0.name == p.name }) else { left += 1; continue }
                taken.permissions.append(p)
            }
            for a in asks {
                // `guest ls` shows the id of a space that is gone.
                guard Self.isID(a.space), taken.asks.count < limits.spaces, !taken.asks.contains(where: { $0.space == a.space }) else { left += 1; continue }
                taken.asks.append(a)
            }
            if !taken.isEmpty { vms[vm] = taken }
        }
        if left > 0 { say("\(left) line\(left == 1 ? "" : "s") in guests.json cannot be right, and \(left == 1 ? "was" : "were") left out.") }
    }
    private func say(_ problem: String) {
        _problems.append(problem)
        note("failed", Caller(pid: 0, command: "guest"), problem)
    }
    private func save(_ next: [String: VM]) throws {
        if let blocked { throw WardError(blocked) }
        let asks = next.mapValues(\.asks).filter { !$0.value.isEmpty }
        try Push.save(File(guests: next.mapValues(\.permissions).filter { !$0.value.isEmpty }, asks: asks.isEmpty ? nil : asks), home.guests)
    }

    // MARK: sockets

    /// Makes the socket of each VM, and removes those of none. What goes wrong is told, and stops nothing.
    func start() {
        lock.withLock {
            guard !isErased else { return }
            let mine = Set(vms.keys.map { home.guestSocket($0) })
            for f in (try? FileManager.default.contentsOfDirectory(atPath: home.guestFolder.path)) ?? [] where f.hasSuffix(".sock") {
                let path = home.guestFolder.appendingPathComponent(f).path
                if !mine.contains(path) { unlink(path) }
            }
            for vm in vms.keys.sorted() where vms[vm]!.server == nil {
                do { vms[vm]!.server = try listen(vm) } catch {
                    vms[vm]!.problem = error.localizedDescription
                    note("failed", Caller(pid: 0, command: "guest", agent: Self.who(vm)), error.localizedDescription)
                }
            }
        }
    }
    func stop() { lock.withLock { for vm in vms.keys { vms[vm]!.server?.stop(); vms[vm]!.server = nil } } }

    private func listen(_ vm: String) throws -> SocketServer {
        let folder = home.guestFolder, path = home.guestSocket(vm)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
        if let live = try? Connection(to: path) { live.close(); throw WardError("Something else listens on \(path).") }
        return try SocketServer(path: path, admit: { [weak self] in self?.admit($0, vm) ?? false }) { [weak self] link in
            guard let self else { return }
            self.serve(link, vm)
            self.lock.withLock { self.links[ObjectIdentifier(link)] = nil } // Before it is closed, so that none is shut down after.
        }
    }

    /// Notes a connection, or turns it away.
    private func admit(_ link: Connection, _ vm: String) -> Bool {
        let (known, free) = lock.withLock { () -> (Bool, Bool) in
            guard vms[vm] != nil, !isErased else { return (false, false) }
            guard links.count < limits.allConnections, links.values.filter({ $0.vm == vm }).count < limits.connections else { return (true, false) }
            links[ObjectIdentifier(link)] = Link(connection: link, vm: vm)
            return (true, true)
        }
        if known, !free { link.write(GuestProtocol.busy, within: 0.1); count(vm, "blocked", "too many at once") }
        return free
    }

    // MARK: reading

    /// What a VM's request finds: what allows each name, and where the others may be looked for.
    struct Found {
        let names: [String], permissions: [String: Permission], asks: [Asking], change: Int
        fileprivate let vm: String, link: ObjectIdentifier
        var isNew: Bool { names.contains { permissions[$0] == nil } }
    }
    /// Nil when there is no such VM. In the same step it notes on the connection what it is for, so that a
    /// revoke from here on ends it.
    func find(_ names: [String], of vm: String, on link: Connection) -> Found? {
        lock.withLock { () -> Found? in
            guard !isErased, let mine = vms[vm] else { return nil }
            let found = Found(names: names, permissions: Dictionary(uniqueKeysWithValues: mine.permissions.filter { names.contains($0.name) }.map { ($0.name, $0) }),
                              asks: mine.asks, change: records[vm]?.changes ?? 0, vm: vm, link: ObjectIdentifier(link))
            // Without asking, a name that isn't allowed gets nothing that could be revoked.
            if !found.isNew || !mine.asks.isEmpty {
                links[found.link]?.names = Set(names)
                links[found.link]?.isNew = found.isNew
            }
            return found
        }
    }
    /// The last look before values go out, which took these of the spaces that it may ask from. A `revoke` after
    /// it ends the connection, which is on record.
    func still(_ found: Found, using spaces: Set<String>) -> Bool {
        lock.withLock {
            guard !isErased, let mine = vms[found.vm], links[found.link]?.isEnded != true else { return false }
            return found.permissions.values.allSatisfy { p in mine.permissions.contains { $0.covers(p) } } && spaces.allSatisfy { s in mine.asks.contains { $0.space == s } }
        }
    }
    /// What a VM's list is made of. Nil when it may not ask. Noted on the connection as above.
    func listing(of vm: String, on link: Connection) -> (names: [String], asks: [Asking])? {
        lock.withLock { () -> ([String], [Asking])? in
            guard !isErased, let mine = vms[vm], !mine.asks.isEmpty else { return nil }
            links[ObjectIdentifier(link)]?.isNew = true
            return (mine.permissions.map(\.name), mine.asks)
        }
    }
    func changes(of vm: String) -> Int { lock.withLock { records[vm]?.changes ?? 0 } }

    /// Counts a request. False when there were too many.
    func mayAsk(_ vm: String) -> Bool {
        lock.withLock {
            let now = uptime()
            var r = record(vm)
            r.tokens = min(limits.burst, r.tokens + (now - r.counted) / limits.every)
            r.counted = now
            let may = r.tokens >= 1
            if may { r.tokens -= 1 }
            records[vm] = r
            return may
        }
    }
    private func record(_ vm: String) -> Record { records[vm] ?? Record(tokens: limits.burst, counted: uptime()) }

    /// `new`: it asks for something that the VM isn't allowed by name. That has to pass both pauses.
    func isPaused(_ vm: String, new: Bool) -> Bool {
        lock.withLock { records[vm].map { max($0.known.until, new ? $0.new.until : -.infinity) > uptime() } ?? false }
    }
    /// The person said yes to a request.
    func approved(_ vm: String, new: Bool) {
        lock.withLock {
            records[vm]?.known = Pause()
            if new { records[vm]?.new = Pause() }
        }
    }
    /// A request was put to the person and got no yes. Says which of the VM's requests have to pause: all, or
    /// only those for something new.
    func missed(_ vm: String, refused: Bool, new: Bool) -> (all: Bool, new: Bool) {
        lock.withLock {
            var r = record(vm)
            defer { records[vm] = r }
            guard new else {
                let pause = r.known.miss(refused: refused ? limits.refused : 0, most: limits.misses, limits.pauses)
                return (pause, pause)
            }
            // No prompt comes right after a no. But what the VM is allowed never gets the longer pauses for this.
            if refused { r.known.until = max(r.known.until, uptime() + limits.refused) }
            return (refused, r.new.miss(refused: refused ? limits.newRefused : 0, most: limits.newMisses, limits.pauses))
        }
    }

    // MARK: allowing and revoking

    /// Before the person is asked. Gives what `add` has to be given, and `ended` is to be called after.
    func begin(_ vm: String, _ what: What) throws -> Int {
        try lock.withLock {
            try check(vm)
            var r = record(vm)
            r.allowing[what, default: Allowing()].waiting += 1
            records[vm] = r
            return r.allowing[what]!.revokes
        }
    }
    func ended(_ vm: String, _ what: What) { lock.withLock { records[vm]!.allowing[what]!.waiting -= 1 } }
    private func check(_ vm: String) throws {
        guard !isErased else { throw Broker.erased }
        if let blocked { throw WardError(blocked) }
        guard vms[vm] != nil || vms.count < limits.vms else { throw WardError("\(limits.vms) VMs are allowed something already. Revoke one first: ward guest revoke NAME") }
    }
    static func revoked(_ vm: String) -> WardError { WardError("\(who(vm)) was revoked meanwhile, so nothing was allowed.") }

    /// Adds permissions, in place of those of the same names, unless the VM was revoked since `begin`.
    func add(_ new: [Permission], to vm: String, since revokes: Int) throws {
        try add(to: vm, .names, since: revokes) { mine in
            mine.permissions = (mine.permissions.filter { p in !new.contains { $0.name == p.name } } + new).sorted { $0.name < $1.name }
        }
    }
    /// Adds spaces to ask from, after those that are there, which keep their place.
    func add(_ new: [Asking], to vm: String, since revokes: Int) throws {
        try add(to: vm, .spaces, since: revokes) { mine in
            for a in new {
                if let i = mine.asks.firstIndex(where: { $0.space == a.space }) { mine.asks[i] = a } else { mine.asks.append(a) }
            }
            guard mine.asks.count <= limits.spaces else { throw tooMany }
        }
    }
    /// Before the person is asked.
    func checkRoom(for spaces: [String], of vm: String) throws {
        try lock.withLock { guard Set(vms[vm]?.asks.map(\.space) ?? []).union(spaces).count <= limits.spaces else { throw tooMany } }
    }
    private var tooMany: WardError { WardError("A VM may ask from \(limits.spaces) spaces at most.") }

    private func add(to vm: String, _ what: What, since revokes: Int, _ change: (inout VM) throws -> Void) throws {
        try lock.withLock {
            try check(vm)
            var r = record(vm)
            guard r.allowing[what]?.revokes == revokes else { throw Self.revoked(vm) }
            var next = vms, mine = vms[vm] ?? VM(), made: SocketServer?
            try change(&mine)
            if mine.server == nil { made = try listen(vm); (mine.server, mine.problem) = (made, nil) }
            next[vm] = mine
            do { try save(next) } catch { made?.stop(); throw error }
            r.changes += 1
            (r.known, r.new) = (Pause(), Pause())
            (records[vm], vms) = (r, next)
        }
    }

    /// What a revoke took. `cut` are the names that were being asked for on connections that it ended.
    struct Revoked { var permissions: [Permission] = [], asks: [Asking] = [], left: [Permission] = [], all = false, wasWaiting = false, cut: Set<String> = [], problem: String? }

    /// Takes names away, or all of a VM. When this returns, nothing more of their values goes out, also where
    /// the VM only asked for them. Gives back what was taken, which may be none, and why the file could not be
    /// written. Nil when there is no such VM, and none is being allowed.
    func revoke(_ names: [String]?, of vm: String) -> Revoked? {
        revoke(vm, names == nil ? [.names, .spaces] : [.names], permissions: { names?.contains($0.name) ?? true }, asks: { _ in names == nil }) { link in
            names.map { !link.names.isDisjoint(with: $0) } ?? true
        }
    }
    /// Takes away asking from these spaces, by their ids. Nothing more goes out of what was asked for, from
    /// whichever space: which one a connection is for isn't known here.
    func revoke(spaces: Set<String>, of vm: String) -> Revoked? {
        revoke(vm, [.spaces], permissions: { _ in false }, asks: { spaces.contains($0.space) }, links: \.isNew)
    }
    private func revoke(_ vm: String, _ what: [What], permissions: (Permission) -> Bool, asks: (Asking) -> Bool, links ends: (Link) -> Bool) -> Revoked? {
        lock.withLock { () -> Revoked? in
            var out = Revoked(wasWaiting: what.contains { (records[vm]?.allowing[$0]?.waiting ?? 0) > 0 })
            guard vms[vm] != nil || out.wasWaiting else { return nil }
            var r = record(vm)
            r.changes += 1
            for w in what { r.allowing[w, default: Allowing()].revokes += 1 }
            records[vm] = r
            guard var mine = vms[vm] else { out.all = true; return out }
            (out.permissions, out.asks) = (mine.permissions.filter(permissions), mine.asks.filter(asks))
            mine.permissions.removeAll(where: permissions)
            mine.asks.removeAll(where: asks)
            (out.left, out.all) = (mine.permissions, mine.isEmpty)
            for (id, l) in links where l.vm == vm && (out.all || ends(l)) {
                links[id]!.isEnded = true
                l.connection.shutDown()
                out.cut.formUnion(l.names)
            }
            if out.all { mine.server?.stop() }
            vms[vm] = out.all ? nil : mine
            do { if !out.permissions.isEmpty || !out.asks.isEmpty { try save(vms) } } catch { out.problem = error.localizedDescription }
            return out
        }
    }

    /// Before the keys are erased. It is for good, also if that fails.
    func erase() {
        lock.withLock {
            isErased = true
            for id in links.keys { links[id]!.isEnded = true; links[id]!.connection.shutDown() }
            vms.values.forEach { $0.server?.stop() }
            vms = [:]
        }
    }

    // MARK: telling

    struct Listed { let name, socket: String, problem: String?, paused, newPaused: Double?, change: Int, permissions: [Permission], asks: [Asking] }
    var all: [Listed] {
        lock.withLock {
            let now = uptime()
            return vms.sorted { $0.key < $1.key }.map { name, vm in
                let r = records[name]
                func left(_ p: Pause?) -> Double? { p.flatMap { $0.until > now ? $0.until - now : nil } }
                return Listed(name: name, socket: home.guestSocket(name), problem: vm.problem, paused: left(r?.known), newPaused: left(r?.new), change: r?.changes ?? 0,
                              permissions: vm.permissions, asks: vm.asks)
            }
        }
    }
    var problems: [String] { lock.withLock { _problems } }

    /// What nobody was asked about, which a VM can cause at will: the first of a kind is logged, and then
    /// how many there were, at most once in a while. `name` has passed the check for one.
    func count(_ vm: String, _ event: String, _ what: String, name: String? = nil) {
        lock.withLock {
            let kind = Kind(vm: vm, event: event, what: what)
            if counts[kind] != nil { counts[kind]!.more += 1; counts[kind]!.name = name; return }
            counts[kind] = Count(last: uptime())
            log(kind, 1, name)
        }
    }
    /// Logs what was counted, once it is time.
    func flush() {
        lock.withLock {
            let now = uptime()
            for (kind, c) in counts where now - c.last >= limits.log {
                counts[kind] = c.more > 0 ? Count(last: now) : nil
                if c.more > 0 { log(kind, c.more, c.name) }
            }
        }
    }
    private func log(_ kind: Kind, _ n: Int, _ name: String?) {
        note(kind.event, Caller(pid: 0, command: "guest", agent: Self.who(kind.vm)), kind.what + (name.map { ": \($0)" } ?? "") + (n > 1 ? ", \(n) times" : ""))
    }
}

/// What a guest socket speaks: one line of JSON each way, and then it is closed. It knows the read of
/// variables and the list of their names, and never sees a `Request`.
///
///     {"v":1,"get":"GH_TOKEN"}                                        {"value":"..."}
///     {"v":1,"names":["GH_TOKEN","NPM_TOKEN"],"why":"file an issue"}  {"values":{"GH_TOKEN":"...","NPM_TOKEN":"..."}}
///     {"v":1,"list":true}                                             {"names":["GH_TOKEN", ...]}
///
/// or `{"error":"refused"}`. "why" may be left out. To `names` an error has a "name" where one of them is why.
enum GuestProtocol {
    /// All that a VM is told when it gets no value. Ward's own messages name spaces, sets and Macs.
    enum Problem: String {
        case bad = "bad request", notAllowed = "not allowed", refused, timedOut = "timed out", cannotAsk = "cannot ask", unavailable, busy
        /// Sets of one space have different values for it. And: the names don't fit in one prompt.
        case ambiguous, tooLong = "too long"
    }
    /// Why nothing was given before anyone was asked, and for which variable.
    struct Unread: Error, Equatable { let problem: Problem; var name: String? }

    enum Ask: Equatable {
        /// `single` is how it was asked, which settles how it is answered.
        case read([String], why: String?, single: Bool)
        case list
    }

    static let busy = answer(.busy)
    static func answer(_ p: Problem, name: String? = nil) -> Data { line(["error": p.rawValue].merging(name.map { ["name": $0] } ?? [:]) { $1 }) }
    static func answer(_ value: String) -> Data { line(["value": value]) }
    static func answer(values: [String: String]) -> Data { line(["values": values]) }
    static func answer(names: [String]) -> Data { line(["names": names]) }
    private static func line(_ o: some Encodable) -> Data { ((try? JSONEncoder.stable.encode(o)) ?? Data("{}".utf8)) + Data("\n".utf8) }

    /// What is asked, if it is a request as it has to be.
    static func ask(_ line: Data, most: Int = Guests.Limits().names) -> Ask? {
        guard let o = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
              let v = o["v"] as? NSNumber, CFGetTypeID(v) == CFNumberGetTypeID(), !CFNumberIsFloatType(v), v == 1 else { return nil }
        switch Set(o.keys) {
        case ["v", "get"]:
            guard let name = o["get"] as? String, Guests.isVariable(name) else { return nil }
            return .read([name], why: nil, single: true)
        case ["v", "names"], ["v", "names", "why"]:
            guard let all = o["names"] as? [String], all.allSatisfy(Guests.isVariable) else { return nil }
            let names = all.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
            guard (1...most).contains(names.count) else { return nil }
            guard let said = o["why"] else { return .read(names, why: nil, single: false) }
            guard let why = said as? String, (1...120).contains(why.unicodeScalars.count) else { return nil }
            return .read(names, why: why, single: false)
        case ["v", "list"]:
            guard let yes = o["list"] as? NSNumber, CFGetTypeID(yes) == CFBooleanGetTypeID(), yes.boolValue else { return nil }
            return .list
        default: return nil
        }
    }

    static func serve(_ link: Connection, _ vm: String, _ broker: Broker) {
        let guests = broker.guests, limits = broker.guestLimits
        func say(_ p: Problem, name: String? = nil) { link.write(answer(p, name: name), within: limits.reply) }
        let line = link.line(limit: 1024, within: limits.request)
        if case .nothing = line { return }
        guard guests.mayAsk(vm) else { guests.count(vm, "blocked", "too many at once"); return say(.busy) }
        guard case .line(let text) = line, let ask = ask(text, most: limits.names) else { guests.count(vm, "blocked", "a bad request"); return say(.bad) }
        switch ask {
        case .list:
            guard let names = broker.names(for: vm, on: link) else { guests.count(vm, "blocked", "not allowed to list names"); return say(.notAllowed) }
            guests.count(vm, "listed", "the names of variables")
            link.write(answer(names: names), within: limits.reply)
        case .read(let names, let why, let single):
            guard let found = guests.find(names, of: vm, on: link) else {
                guests.count(vm, "blocked", "not allowed", name: names[0])
                return say(.notAllowed, name: single ? nil : names[0])
            }
            // Only now, as until something came it may have been a helper of the VM platform's that dialled.
            let caller = Caller(pid: link.peer, command: plain(link.peerProgram, max: 60), agent: Guests.who(vm))
            do {
                let values = try broker.read(found, why: why, of: vm, for: caller) { link.isOver }
                link.write(single ? answer(values[names[0]]!) : answer(values: values), within: limits.reply)
            } catch let e as Unread { say(e.problem, name: single ? nil : e.name) } catch {
                switch (error as? WardError)?.kind {
                case .denied: say(.refused)
                case .timedOut: say(.timedOut)
                case .cannotAsk: say(.cannotAsk)
                default: say(.unavailable)
                }
            }
        }
    }
}
