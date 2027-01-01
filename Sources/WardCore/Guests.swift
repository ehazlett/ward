import CryptoKit
import Foundation

// A VM reads the variables it is allowed on a socket of its own, `guest/NAME.sock`, which a VM platform
// or SSH carries into it. Whatever opens that socket is "VM NAME": nothing tells one from another, so
// nothing the other side says is taken as more than the name of a variable.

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

/// The VMs: what each may read, its socket, and how often it may ask. The permissions are this Mac's
/// alone, in `guests.json`, which is read at the start and written from memory.
///
/// It has a lock of its own, for which nothing waits long. The broker's may be held when it is taken,
/// and is never taken with it held.
final class Guests {
    struct Limits {
        var connections = 8, allConnections = 32, vms = 16
        /// Requests at once, and then one each so many seconds.
        var burst = 30.0, every = 2.0
        /// How long a request may take to come, a read to be answered, and the answer to be taken.
        var request = 5.0, wait = 60.0, reply = 10.0
        /// How long after a prompt ended, or a request that was listed, before a VM's next one.
        var gap = 1.5
        /// How long a VM is not put to the person after a no, and after `misses` in a row without a yes: the
        /// next of these times with each further one, and the last from then on.
        var refused = 60.0, misses = 3, pauses: [Double] = [900, 3600, 4 * 3600]
        /// What was not put to the person is logged once in so long.
        var log = 600.0
        /// The longest value given.
        var value = 1 << 20
    }

    private struct File: Codable {
        var version = 1
        var guests: [String: [Permission]] = [:]
    }
    private struct VM {
        var permissions: [Permission] = []
        var server: SocketServer?
        var problem: String?
    }
    /// What is remembered of a name while Ward runs, also once the VM is revoked.
    private struct Record {
        /// Raised by every `allow` and `revoke`. An approval is for the number it was asked for under.
        var changes = 0
        /// Raised by every `revoke`, for an `allow` that waits meanwhile, and how many do.
        var revokes = 0, allowing = 0
        var tokens: Double, counted: Double
        var misses = 0, pausedUntil = -Double.infinity
    }
    private struct Link { let connection: Connection, vm: String; var name: String? = nil }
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
        for vm in file.guests.keys.sorted() {
            guard Self.isName(vm), vms.count < limits.vms else { left += max(1, file.guests[vm]!.count); continue }
            var taken: [Permission] = []
            for p in file.guests[vm]! {
                guard Self.isVariable(p.name), Self.isSet(p.set), !taken.contains(where: { $0.name == p.name }) else { left += 1; continue }
                taken.append(p)
            }
            if !taken.isEmpty { vms[vm] = VM(permissions: taken) }
        }
        if left > 0 { say("\(left) line\(left == 1 ? "" : "s") in guests.json cannot be right, and \(left == 1 ? "was" : "were") left out.") }
    }
    private func say(_ problem: String) {
        _problems.append(problem)
        note("failed", Caller(pid: 0, command: "guest"), problem)
    }
    private func save(_ next: [String: VM]) throws {
        if let blocked { throw WardError(blocked) }
        try Push.save(File(guests: next.mapValues(\.permissions)), home.guests)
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

    /// The permission for a name, with the number of changes so far. The connection is from here on ended
    /// when that is revoked.
    func permission(_ name: String, of vm: String, on link: Connection) -> (Permission, change: Int)? {
        lock.withLock {
            guard !isErased, let p = vms[vm]?.permissions.first(where: { $0.name == name }) else { return nil }
            links[ObjectIdentifier(link)]?.name = name
            return (p, records[vm]?.changes ?? 0)
        }
    }
    /// The last look before a value goes out. A `revoke` after it ends the connection, which is on record.
    func still(_ p: Permission, of vm: String) -> Bool { lock.withLock { !isErased && vms[vm]?.permissions.contains { $0.covers(p) } == true } }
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

    func isPaused(_ vm: String) -> Bool { lock.withLock { (records[vm]?.pausedUntil ?? 0) > uptime() } }
    /// The person said yes to a read.
    func approved(_ vm: String) { lock.withLock { records[vm]?.misses = 0; records[vm]?.pausedUntil = -.infinity } }
    /// A request was put to the person and got no yes. Says whether the VM has to pause.
    func missed(_ vm: String, refused: Bool) -> Bool {
        lock.withLock {
            var r = record(vm)
            r.misses += 1
            var pause = refused ? limits.refused : 0
            if r.misses >= limits.misses { pause = max(pause, limits.pauses[min(r.misses - limits.misses, limits.pauses.count - 1)]) }
            r.pausedUntil = max(r.pausedUntil, uptime() + pause)
            records[vm] = r
            return pause > 0
        }
    }

    // MARK: allowing and revoking

    /// Before the person is asked. Gives what `add` has to be given, and `ended` is to be called after.
    func begin(_ vm: String) throws -> Int {
        try lock.withLock {
            try check(vm)
            var r = record(vm)
            r.allowing += 1
            records[vm] = r
            return r.revokes
        }
    }
    func ended(_ vm: String) { lock.withLock { records[vm]!.allowing -= 1 } }
    private func check(_ vm: String) throws {
        guard !isErased else { throw Broker.erased }
        if let blocked { throw WardError(blocked) }
        guard vms[vm] != nil || vms.count < limits.vms else { throw WardError("\(limits.vms) VMs are allowed something already. Revoke one first: ward guest revoke NAME") }
    }
    static func revoked(_ vm: String) -> WardError { WardError("\(who(vm)) was revoked meanwhile, so nothing was allowed.") }

    /// Adds permissions, in place of those of the same names, unless the VM was revoked since `begin`.
    func add(_ new: [Permission], to vm: String, since revokes: Int) throws {
        try lock.withLock {
            try check(vm)
            var r = record(vm)
            guard r.revokes == revokes else { throw Self.revoked(vm) }
            var next = vms, mine = vms[vm] ?? VM(), made: SocketServer?
            if mine.server == nil { made = try listen(vm); (mine.server, mine.problem) = (made, nil) }
            mine.permissions = (mine.permissions.filter { p in !new.contains { $0.name == p.name } } + new).sorted { $0.name < $1.name }
            next[vm] = mine
            do { try save(next) } catch { made?.stop(); throw error }
            r.changes += 1
            (r.misses, r.pausedUntil) = (0, -.infinity)
            (records[vm], vms) = (r, next)
        }
    }

    /// Takes names away, or all of a VM. When this returns, nothing more of their values goes out. Gives
    /// back what was taken, which may be none, and why the file could not be written. Nil when there is no
    /// such VM, and none is being allowed.
    func revoke(_ names: [String]?, of vm: String) -> (gone: [Permission], all: Bool, problem: String?)? {
        lock.withLock {
            guard vms[vm] != nil || (records[vm]?.allowing ?? 0) > 0 else { return nil }
            var r = record(vm)
            r.changes += 1
            r.revokes += 1
            records[vm] = r
            guard var mine = vms[vm] else { return ([], true, nil) }
            let gone = mine.permissions.filter { names?.contains($0.name) ?? true }
            mine.permissions.removeAll { p in gone.contains { $0.name == p.name } }
            let all = mine.permissions.isEmpty
            for l in links.values where l.vm == vm && (all || gone.contains { $0.name == l.name }) { l.connection.shutDown() }
            if all { mine.server?.stop() }
            vms[vm] = all ? nil : mine
            do { if !gone.isEmpty { try save(vms) } } catch { return (gone, all, error.localizedDescription) }
            return (gone, all, nil)
        }
    }

    /// Before the keys are erased. It is for good, also if that fails.
    func erase() {
        lock.withLock {
            isErased = true
            links.values.forEach { $0.connection.shutDown() }
            vms.values.forEach { $0.server?.stop() }
            vms = [:]
        }
    }

    // MARK: telling

    struct Listed { let name, socket: String, problem: String?, paused: Double?, change: Int, permissions: [Permission] }
    var all: [Listed] {
        lock.withLock {
            let now = uptime()
            return vms.sorted { $0.key < $1.key }.map { name, vm in
                let r = records[name], left = (r?.pausedUntil ?? 0) - now
                return Listed(name: name, socket: home.guestSocket(name), problem: vm.problem, paused: left > 0 ? left : nil, change: r?.changes ?? 0, permissions: vm.permissions)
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

/// What a guest socket speaks: one line of JSON each way, and then it is closed. It knows the read of one
/// variable, and never sees a `Request`.
///
///     {"v":1,"get":"GH_TOKEN"}
///     {"value":"..."}   or   {"error":"refused"}
enum GuestProtocol {
    /// All that a VM is told when it gets no value. Ward's own messages name spaces, sets and Macs.
    enum Problem: String { case bad = "bad request", notAllowed = "not allowed", refused, timedOut = "timed out", cannotAsk = "cannot ask", unavailable, busy }

    static let busy = answer(.busy)
    static func answer(_ p: Problem) -> Data { Data("{\"error\":\"\(p.rawValue)\"}\n".utf8) }
    static func answer(_ value: String) -> Data? { (try? JSONEncoder.stable.encode(["value": value])).map { $0 + Data("\n".utf8) } }

    /// The variable asked for, if it is a request as it has to be.
    static func name(_ line: Data) -> String? {
        guard let o = try? JSONSerialization.jsonObject(with: line) as? [String: Any], Set(o.keys) == ["v", "get"],
              let v = o["v"] as? NSNumber, CFGetTypeID(v) == CFNumberGetTypeID(), !CFNumberIsFloatType(v), v == 1,
              let name = o["get"] as? String, Guests.isVariable(name) else { return nil }
        return name
    }

    static func serve(_ link: Connection, _ vm: String, _ broker: Broker) {
        let guests = broker.guests, limits = broker.guestLimits
        func say(_ p: Problem) { link.write(answer(p), within: limits.reply) }
        let line = link.line(limit: 1024, within: limits.request)
        if case .nothing = line { return }
        guard guests.mayAsk(vm) else { guests.count(vm, "blocked", "too many at once"); return say(.busy) }
        guard case .line(let text) = line, let name = name(text) else { guests.count(vm, "blocked", "a bad request"); return say(.bad) }
        guard let (permission, change) = guests.permission(name, of: vm, on: link) else {
            guests.count(vm, "blocked", "not allowed", name: name)
            return say(.notAllowed)
        }
        // Only now, as until something came it may have been a helper of the VM platform's that dialled.
        let caller = Caller(pid: link.peer, command: plain(link.peerProgram, max: 60), agent: Guests.who(vm))
        do {
            let value = try broker.read(permission, change: change, of: vm, for: caller) { link.isOver }
            if let out = answer(value) { link.write(out, within: limits.reply) }
        } catch {
            switch (error as? WardError)?.kind {
            case .denied: say(.refused)
            case .timedOut: say(.timedOut)
            case .cannotAsk: say(.cannotAsk)
            default: say(.unavailable)
            }
        }
    }
}
