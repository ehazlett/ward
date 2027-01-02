import Darwin
import Foundation

/// A Unix socket only this user can use, with a thread per connection.
final class SocketServer {
    /// Wakes the thread that accepts. It stays open for as long as the server or that thread is there, so
    /// that its numbers are never another file's.
    private final class Wake {
        private var ends: [Int32] = [-1, -1]
        init() throws { guard pipe(&ends) == 0 else { throw WardError("Could not make a pipe: \(String(cString: strerror(errno)))") } }
        deinit { ends.forEach { Darwin.close($0) } }
        var reads: Int32 { ends[0] }
        func ring() { var b: UInt8 = 1; _ = Darwin.write(ends[1], &b, 1) }
    }

    let path: String
    private let wake: Wake
    private let lock = NSLock()
    private var isStopped = false

    /// `admit` may turn a connection away, having answered it. It is asked before there is a thread for it.
    init(path: String, admit: @escaping (Connection) -> Bool = { _ in true }, _ handle: @escaping (Connection) -> Void) throws {
        self.path = path
        if let live = try? Connection(to: path) { live.close(); throw WardError("Ward is running already.") }
        wake = try Wake()
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        do {
            let bound = try Self.address(path) { bind(fd, $0, $1) }
            guard bound == 0, chmod(path, 0o600) == 0, listen(fd, 64) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
                throw WardError("Could not listen on \(path): \(String(cString: strerror(errno)))")
            }
        } catch { Darwin.close(fd); throw error }
        // This thread alone closes the socket: closed elsewhere, its number could be another's by the next accept.
        Thread.detachNewThread { [wake, weak self] in
            defer { Darwin.close(fd) }
            while true {
                var wait = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0), pollfd(fd: wake.reads, events: Int16(POLLIN), revents: 0)]
                guard poll(&wait, 2, -1) >= 0 || errno == EINTR else { sleep(1); continue }
                if wait[1].revents != 0 { return }
                let c = accept(fd, nil, nil)
                if c < 0 { if ![EINTR, ECONNABORTED, EAGAIN].contains(errno) { sleep(1) }; continue }
                var uid: uid_t = 0, gid: gid_t = 0
                // It is non-blocking, as the socket it came from is.
                guard getpeereid(c, &uid, &gid) == 0, uid == getuid(), fcntl(c, F_SETFL, 0) == 0, self?.stopped != true else { Darwin.close(c); continue }
                let link = Connection(fd: c)
                guard admit(link) else { link.close(); continue }
                Thread.detachNewThread { handle(link); link.close() }
            }
        }
    }

    private var stopped: Bool { lock.withLock { isStopped } }

    /// Takes no more connections. Its path is gone when this returns, and may be another's from then on.
    /// Only the first call does anything.
    func stop() {
        lock.withLock {
            guard !isStopped else { return }
            isStopped = true
            unlink(path)
            wake.ring()
        }
    }

    static func address<T>(_ path: String, _ use: (UnsafePointer<sockaddr>, socklen_t) -> T) throws -> T {
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: a.sun_path) else { throw WardError("The socket's path is too long: \(path)") }
        withUnsafeMutableBytes(of: &a.sun_path) { $0.copyBytes(from: bytes) }
        return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { use($0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    }
}

/// One end of a socket.
final class Connection {
    private let fd: Int32
    /// False where the other side was gone before this began. macOS then doesn't let it be written to without a
    /// signal, which would end Ward, though there may be something to read.
    private let canWrite: Bool
    init(fd: Int32) {
        self.fd = fd
        var on: Int32 = 1
        canWrite = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0
    }
    convenience init(to path: String) throws {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard try SocketServer.address(path, { connect(fd, $0, $1) }) == 0 else {
            Darwin.close(fd)
            throw WardError("Ward is not running. Start it with: ward install", .notRunning)
        }
        self.init(fd: fd)
    }
    func close() { Darwin.close(fd) }
    /// Ends it for both sides, also for a write under way. What it is served by still closes it.
    func shutDown() { shutdown(fd, SHUT_RDWR) }

    /// The process at the other end.
    var peer: Int32 {
        var pid: Int32 = 0, size = socklen_t(MemoryLayout<Int32>.size)
        return getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 ? pid : 0
    }

    func read(_ count: Int) -> Data? {
        var out = Data(count: count), at = 0
        while at < count {
            let n = out.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress! + at, count - at) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return nil }
            at += n
        }
        return out
    }
    @discardableResult func write(_ data: Data) -> Bool {
        guard canWrite else { return false }
        var at = 0
        while at < data.count {
            let n = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + at, data.count - at) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return false }
            at += n
        }
        return true
    }

    // MARK: for the other side not to be waited for

    /// The name of the program at the other end, from the kernel. Nothing else is asked about it.
    var peerProgram: String {
        var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(peer, &path, UInt32(path.count)) > 0 else { return "unknown" }
        return (String(cString: path) as NSString).lastPathComponent
    }

    /// Whether the other side ended it, or sent more than it should have.
    var isOver: Bool {
        var b: UInt8 = 0
        let n = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT)
        return n >= 0 || ![EAGAIN, EINTR].contains(errno)
    }

    /// Waits until it can be read or written. False when the time is up.
    private func ready(_ events: Int32, until: Double) -> Bool {
        while true {
            let left = until - uptime()
            guard left > 0 else { return false }
            var wait = pollfd(fd: fd, events: Int16(events), revents: 0)
            let n = poll(&wait, 1, Int32(max(1, min(left, 60) * 1000)))
            if n > 0 { return true }
            if n < 0, errno != EINTR { return false }
        }
    }

    enum Line { case line(Data), bad, nothing }
    /// One line, which must be all that comes, by then. `nothing` when it ended without a byte.
    func line(limit: Int, within seconds: Double) -> Line {
        let until = uptime() + seconds
        var got = Data(), buffer = [UInt8](repeating: 0, count: limit + 1)
        while ready(POLLIN, until: until) {
            let n = recv(fd, &buffer, buffer.count - got.count, MSG_DONTWAIT)
            if n < 0, [EAGAIN, EINTR].contains(errno) { continue }
            if n <= 0 { return got.isEmpty ? .nothing : .bad }
            got.append(contentsOf: buffer[0..<n])
            if let end = got.firstIndex(of: 10) { return end == got.count - 1 ? .line(got.dropLast()) : .bad }
            if got.count > limit { return .bad }
        }
        return .bad
    }

    /// Writes all of it by then, or gives up.
    @discardableResult func write(_ data: Data, within seconds: Double) -> Bool {
        let until = uptime() + seconds
        var at = 0
        // MSG_DONTWAIT does not keep a send from waiting on macOS, only a recv.
        guard canWrite, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return false }
        defer { _ = fcntl(fd, F_SETFL, 0) }
        while at < data.count {
            let n = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + at, data.count - at) }
            if n > 0 { at += n; continue }
            if n < 0, errno == EINTR { continue }
            guard n < 0, [EAGAIN, ENOBUFS].contains(errno), ready(POLLOUT, until: until) else { return false }
        }
        return true
    }

    /// Messages both sockets use: a length, then that many bytes.
    func message(limit: Int) -> Data? {
        guard let head = read(4) else { return nil }
        var r = WireReader(head)
        guard let n = try? Int(r.uint32()), n > 0, n <= limit else { return nil }
        return read(n)
    }
    @discardableResult func send(_ body: Data) -> Bool { write(Self.framed(body)) }
    private static func framed(_ body: Data) -> Data {
        var w = WireWriter()
        w.string(body)
        return w.data
    }

    /// The same for a side that isn't trusted to go on: a message has to be there so long after its first byte.
    /// `idle` is how long to wait for that one, and is asked again each second. Nil when it ended, or is to end.
    func message(limit: Int, within seconds: Double, idle: () -> Double) -> Data? {
        let from = uptime()
        while !ready(POLLIN, until: min(from + idle(), uptime() + 1)) {
            guard uptime() < from + idle() else { return nil }
        }
        let until = uptime() + seconds
        guard let head = read(4, until: until) else { return nil }
        var r = WireReader(head)
        guard let n = try? Int(r.uint32()), n > 0, n <= limit else { return nil }
        return read(n, until: until)
    }
    private func read(_ count: Int, until: Double) -> Data? {
        var out = Data(count: count), at = 0
        while at < count {
            guard ready(POLLIN, until: until) else { return nil }
            let n = out.withUnsafeMutableBytes { recv(fd, $0.baseAddress! + at, count - at, MSG_DONTWAIT) }
            if n < 0, [EAGAIN, EINTR].contains(errno) { continue }
            if n <= 0 { return nil }
            at += n
        }
        return out
    }
    @discardableResult func send(_ body: Data, within seconds: Double) -> Bool { write(Self.framed(body), within: seconds) }

    /// Whether the other side closed it, also if there is more to read. Unlike `isOver`, one that sent its next
    /// message early is still there.
    var isHungUp: Bool {
        var wait = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        return poll(&wait, 1, 0) > 0 && Int32(wait.revents) & (POLLHUP | POLLERR | POLLNVAL) != 0
    }
}

/// The ssh-agent protocol (draft-miller-ssh-agent): it lists and signs, and nothing else. Keys are
/// listed while locked, as they are public, so ssh asks only for the one a server takes.
enum AgentProtocol {
    static let failure = Data([5]), limit = 256 * 1024

    static func serve(_ link: Connection, _ broker: Broker) {
        var known: Caller?
        while let message = link.message(limit: limit) {
            let caller = known ?? Caller.of(pid: link.peer)
            known = caller
            link.send(answer(message, broker, caller))
        }
    }

    static func answer(_ message: Data, _ broker: Broker, _ caller: Caller) -> Data {
        var r = WireReader(message), w = WireWriter()
        do {
            switch try r.byte() {
            case 11: return list(broker.sshKeys(for: caller)) // SSH_AGENTC_REQUEST_IDENTITIES
            case 13: // SSH_AGENTC_SIGN_REQUEST
                let key = try r.string(), data = try r.string(), flags = try r.uint32()
                w.byte(14); w.string(try broker.sign(data, with: key, flags: flags, for: caller))
                return w.data
            default: return failure
            }
        } catch { return failure }
    }
    static func list(_ keys: [Item]) -> Data {
        var w = WireWriter()
        w.byte(12); w.uint32(UInt32(keys.count))
        for k in keys { w.string(k.publicKey ?? Data()); w.string(k.name) }
        return w.data
    }
}

/// What the ward command, Herdr and a phone say to the broker, as JSON.
public struct Request: Codable {
    public enum Verb: String, Codable { case status, pending, watch, unlock, lock, approve, deny, list, addKey, setVariables, variables, show, showNamed, update, move, rename, remove, log, sync, startSync, removeMac, phone, unpair, testPush, guests, allowGuest, revokeGuest, allowSpaces, revokeSpaces, allowKeys, revokeKeys }
    public var verb: Verb
    /// A key's or a variable's name.
    public var name: String?
    /// For rename: the name to give it.
    public var to: String?
    /// For move: the keys and variables, or none for all of `set`. They go to a space, `to`, or into or out of a set.
    /// For showNamed: the variables, at least one. It is not `show`, as a Ward that doesn't know this would leave them
    /// out there and give the whole set.
    public var names: [String]?
    public var intoSet: String?
    public var outOfSet: String?
    /// The set of variables meant; "default" when nil.
    public var set: String?
    public var space: String?
    public var id: String?
    public var seconds: Double?
    public var since: Int?
    public var always: Bool?
    public var data: Data?
    public var values: [String: String]?
    /// For show and showNamed: whether an unlock is enough, as it is for `variables`.
    public var useUnlock: Bool?
    /// For show and showNamed: what an automation says it is for.
    public var label: String?
    /// For removeMac: whether it keeps its keys.
    public var keep: Bool?
    /// For allowGuest and revokeGuest: the VM's name. `names` are the variables, or none for all it has.
    /// For allowSpaces and revokeSpaces, `names` are the spaces that it may ask from, in order. They have verbs of their
    /// own, as a Ward that doesn't know them would take a VM's all for a revoke without variables. So do allowKeys and
    /// revokeKeys, where `names` are SSH keys, for the latter also fingerprints.
    public var vm: String?
    public var phone: Phone.Ask?
    public init(_ verb: Verb) { self.verb = verb }
}

public struct Reply: Codable {
    public struct Listed: Codable { public var name: String; public var space: String; public var kind: Item.Kind; public var always: Bool
        public var fingerprint: String?; public var type: String?; public var publicKey: Data?; public var variables: [String]; public var updated: Date }
    public struct Status: Codable { public var space: String?; public var spaces: [String]; public var unlocked: [String: Double]; public var devices: [String]
        public var copies: String; public var agentSocket: String
        /// What the person should know about syncing: files not used, and changes that gave way. Nil when
        /// this Mac does not sync.
        public var sync: [String]?
        /// The version that starts once nothing is unlocked or approved, when the app was replaced.
        public var update: String?
        /// The approvals that last. Their spaces are not among `unlocked`.
        public var holds: [Hold]? }
    /// `unlocked` is the seconds each open space has left, and `holds` the approvals that last.
    public struct Watched: Codable { public var version: Int; public var pending: [Pending]; public var unlocked: [String: Double]; public var spaces: [String]
        public var holds: [Hold]? }
    /// A VM, and the variables it may read.
    public struct Guest: Codable {
        /// Whether what allows it is as the person approved it. "not checked" while its space is locked.
        public enum State: String, Codable { case ok, notChecked = "not checked", notGenuine = "not genuine", missing
            /// Of a space: another Mac made a second one of that name, which the VM may not ask from yet.
            case allowAgain = "allow again" }
        public struct Permission: Codable { public var name: String; public var space: String; public var set: String
            /// Whether it was allowed with --always, and whether each read asks, as its set can have it do too.
            public var always: Bool; public var asks: Bool
            public var state: State
            /// For how long the VM may still read it without asking.
            public var seconds: Double? }
        public var name: String
        public var socket: String
        /// Why it has no socket.
        public var problem: String?
        /// For how long its requests are refused.
        public var paused: Double?
        public var permissions: [Permission]
        /// The same for what it isn't allowed by name, which can be longer.
        public var newPaused: Double?
        /// A space that it may list and ask from, by name, or by id for one that is gone.
        public struct Asks: Codable { public var space: String; public var state: State
            /// Variables whose prompt would be too long to show, so they can't be asked for.
            public var tooLong: [String]? }
        /// In the order in which they are looked in. Nil when it may not ask.
        public var spaces: [Asks]?
        /// What it asked for and may still read without asking, other than what it is allowed by name.
        public var approved: [Hold]?
        /// An SSH key that it may use.
        public struct Key: Codable {
            /// Nil for one that is no longer in its space.
            public var name: String?
            public var fingerprint: String; public var space: String
            /// As for a variable.
            public var always: Bool; public var asks: Bool
            /// Its name is too long for a prompt by now, so it can't be used until it has a shorter one.
            public var tooLong: Bool
            public var state: State
            public var seconds: Double? }
        /// Where its SSH agent is, and why it has none. Both are nil where it may use no key, as `keys` is.
        public var agentSocket: String?
        public var agentProblem: String?
        public var keys: [Key]?
    }
    public var guests: [Guest]?
    /// What was wrong with the file of them.
    public var problems: [String]?
    /// What the person should know of what was done, a line each.
    public var notes: [String]?
    /// `problems` is why the other Macs may not know yet.
    public struct Removed: Codable { public var mac: String; public var own: Bool; public var problems: [String] }
    public var removed: Removed?
    public var error: String?
    public var kind: WardError.Kind?
    public var watched: Watched?
    public var status: Status?
    public var items: [Listed]?
    public var pending: [Pending]?
    public var values: [String: String]?
    public var spaces: [String]?
    public var log: [Broker.Entry]?
    public var phone: Phone.Answer?
    public init() {}
}

enum Control {
    static let limit = 4 * 1024 * 1024
    static let outdated = WardError("Ward was updated, but the old version is still running. Run: ward lock. Then wait a few seconds and try again.")

    static func serve(_ link: Connection, _ broker: Broker) {
        while let message = link.message(limit: limit) {
            var reply = Reply()
            do {
                // What it does not know comes from a newer one, put here while this one runs.
                guard let q = try? JSONDecoder.stable.decode(Request.self, from: message) else { throw outdated }
                // Herdr watches all the time, so that is not worth finding out who it is.
                if q.verb == .watch { reply.watched = broker.watch(since: q.since, seconds: q.seconds ?? 0, for: link.peer) }
                else if q.verb == .phone, let ask = q.phone { reply.phone = try broker.answer(ask, pid: link.peer) }
                else { reply = try answer(q, broker, Caller.of(pid: link.peer).named(q.label)) }
            }
            catch let e as WardError { (reply.error, reply.kind) = (e.message, e.kind) }
            catch { reply.error = "Ward could not do that: \(error.localizedDescription)" }
            guard let out = try? JSONEncoder.stable.encode(reply), link.send(out) else { return }
        }
    }

    static func listed(_ item: Item, _ space: String) -> Reply.Listed {
        .init(name: item.name, space: space, kind: item.kind, always: item.always, fingerprint: item.publicKey.map(SSHKey.fingerprint),
              type: item.publicKey.map(SSHKey.type), publicKey: item.publicKey, variables: item.variables, updated: item.updated)
    }

    /// What `ward run SET -- COMMAND` runs.
    static func command(_ caller: Caller) -> String {
        caller.command.range(of: " -- ").map { String(caller.command[$0.upperBound...]) } ?? caller.command
    }

    static func answer(_ q: Request, _ broker: Broker, _ caller: Caller) throws -> Reply {
        var r = Reply()
        func name() throws -> String { guard let n = q.name, !n.isEmpty else { throw WardError("A name is needed.") }; return n }
        // Where something is changed: the space told, else those in reach, this one's before the global one.
        func places() -> [String] { q.space.map { [$0] } ?? broker.reach(of: caller).map(\.name).sorted { $0 != Space.global && $1 == Space.global } }
        // Where something is added: the space asked from, unless told, else the global one.
        let place = q.space ?? caller.candidates.first { c in broker.spaces.contains { $0.name == c } } ?? caller.candidates.last ?? Space.global
        switch q.verb {
        case .status:
            r.status = .init(space: caller.space, spaces: broker.spaces.map(\.name), unlocked: broker.unlocked, devices: broker.devices.map(\.name),
                             copies: broker.copies, agentSocket: broker.home.agentSocket, sync: broker.syncs ? broker.syncProblems + broker.clashes : nil, update: broker.update, holds: broker.holds)
        case .pending: r.pending = broker.pending
        case .watch: r.watched = broker.watch(since: q.since, seconds: q.seconds ?? 0, for: caller.pid)
        case .unlock: r.spaces = try broker.unlock(q.space, seconds: q.seconds, for: caller)
        case .lock: broker.lockNow(q.space, for: caller)
        case .approve: try broker.approve(q.id ?? "")
        case .deny: try broker.deny(q.id ?? "")
        case .list: r.items = try broker.list(q.name, set: q.set, space: q.space).map { listed($0.item, $0.space) }
        case .addKey: r.items = [listed(try broker.addKey(name: name(), wire: q.data ?? Data(), space: place, always: q.always ?? false, for: caller), place)]
        case .setVariables: r.items = [listed(try broker.setVariables(q.values ?? [:], set: q.set ?? "default", space: place, always: q.always, for: caller), place)]
        case .variables: r.values = try broker.variables(set: q.set ?? "default", in: q.space, for: caller, purpose: "run \"\(quotable(command(caller), max: 100))\"")
        case .show, .showNamed:
            let names = q.verb == .show ? q.name.map { [$0] } : q.names ?? []
            let what = names.map { Set($0).count == 1 ? plain($0[0], max: 60) : "them" } ?? "the values"
            r.values = try broker.variables(set: q.set ?? "default", in: q.space, for: caller, purpose: "SHOW \(what)", once: q.useUnlock != true, names: names)
        case .update:
            // Without a space named: this one's, or else the global one's.
            let kind: Item.Kind = q.name == nil ? .env : .ssh, wanted = q.name ?? q.set ?? "default"
            let places = places()
            let all = broker.items.filter { places.contains($0.space) }
            guard let to = places.first(where: { p in all.contains { $0.space == p && $0.item.kind == kind && $0.item.name == wanted } }) else {
                if let n = q.name, let set = all.first(where: { $0.item.variables.contains(n) })?.item.name {
                    let how = q.always == false ? "--no-always" : "--always"
                    throw WardError("Variables ask as a set, and \(plain(n, max: 60)) is in \(set). For all of it: ward update --set \(set) \(how). To put it in another set: ward update \(plain(n, max: 60)) --set NAME \(how)")
                }
                throw WardError("There is no \(kind == .ssh ? "key" : "set") named \(plain(wanted, max: 60)) in \(places.map { plain($0, max: 80) }.joined(separator: " or ")).")
            }
            let item = try broker.setAlways(q.always ?? true, name: wanted, kind: kind, space: to, for: caller)
            r.items = kind == .ssh ? [listed(item, to)] : try broker.list(set: wanted, space: to).map { listed($0.item, $0.space) }
        case .move:
            let how: Broker.Shift
            switch (q.to, q.intoSet, q.outOfSet) {
            case (let s?, nil, nil): how = .space(s)
            case (nil, let s?, nil): how = .into(s)
            case (nil, nil, let s?): how = .outOf(s)
            default: throw WardError("Say where to: a space, or into or out of a set.")
            }
            let done = try broker.shift(q.names ?? [], in: q.set, of: places(), how, always: q.always, for: caller), now = try broker.list(space: done.space)
            r.items = done.sets.map { i in listed(now.first { $0.item.id == i.id }?.item ?? i, done.space) }
        case .rename:
            guard let new = q.to else { throw WardError("A new name is needed.") }
            let old = try name(), places = places(), all = broker.items
            guard let to = places.first(where: { p in all.contains { $0.space == p && $0.item.kind == .ssh && $0.item.name == old } }) else {
                throw WardError("There is no key named \(plain(old, max: 60)) in \(places.map { plain($0, max: 80) }.joined(separator: " or ")).", .notFound)
            }
            r.items = [listed(try broker.renameKey(old, to: new, space: to, for: caller), to)]
        case .removeMac:
            guard let keep = q.keep else { throw WardError("Say whether it keeps its keys.") }
            let gone = try broker.removeMac(q.name, keep: keep, for: caller)
            r.removed = .init(mac: gone.device.name, own: gone.own, problems: gone.own ? [] : broker.whenSynced())
            r.items = gone.items.map { listed($0.item, $0.space) }
        case .remove:
            // A name alone is a key or a variable; with a set, it is that set's variable, or the set itself.
            let here = broker.items.filter { $0.space == place }.map(\.item)
            guard let name = q.name else {
                guard let set = q.set else { throw WardError("A name is needed.") }
                try broker.remove(set, kind: .env, space: place, for: caller)
                break
            }
            // Told no set, the default one's before one in a set.
            let sets = here.filter { $0.kind == .env && $0.variables.contains(name) }
            let set = q.set ?? (sets.contains { $0.name == "default" } ? "default" : sets.first?.name ?? "default")
            let isKey = q.set == nil && here.contains { $0.kind == .ssh && $0.name == name }
            if isKey && !sets.isEmpty { throw WardError("\(name) is both a key and a variable. For the variable, add --set \(set).") }
            if isKey { try broker.remove(name, kind: .ssh, space: place, for: caller); break }
            let others = broker.sets(with: name, as: set, space: place).filter { $0 != set }
            if let told = q.set, !others.isEmpty {
                throw WardError("\(name) is in \(others.joined(separator: " and ")) too. To take it out of \(told) only: ward update \(name) --rm-set \(told). To delete it from all: ward rm \(name)")
            }
            if q.set == nil, set != "default", let other = sets.first(where: { $0.name != set && !others.contains($0.name) }) {
                throw WardError("There are different values of \(name), in the sets \(set) and \(other.name). Say which one with --set.")
            }
            try broker.removeVariable(name, set: set, space: place, for: caller)
        case .phone: throw WardError("The phone's request is missing.")
        case .testPush: r.values = try broker.testPush()
        case .unpair: try broker.unpair(name(), for: caller)
        case .sync: try broker.syncNow(); r.status = try answer(Request(.status), broker, caller).status
        case .startSync:
            try broker.startSync(for: caller)
            r = try answer(Request(.sync), broker, caller)
        case .guests: (r.guests, r.problems) = (broker.guestList, broker.guests.problems)
        case .allowGuest:
            guard let vm = q.vm else { throw WardError("The VM's name is missing.") }
            try broker.allowGuest(vm, q.names ?? [], in: q.set, of: places(), always: q.always ?? false, for: caller)
            r.guests = broker.guestList.filter { $0.name == vm }
        case .revokeGuest: r.notes = try broker.revokeGuest(q.vm ?? "", q.names, for: caller)
        case .allowSpaces:
            guard let vm = q.vm else { throw WardError("The VM's name is missing.") }
            r.notes = try broker.allowSpaces(vm, q.names ?? [], for: caller)
            r.guests = broker.guestList.filter { $0.name == vm }
        case .revokeSpaces: r.notes = try broker.revokeSpaces(q.vm ?? "", q.names ?? [], for: caller)
        case .allowKeys:
            guard let vm = q.vm else { throw WardError("The VM's name is missing.") }
            try broker.allowKeys(vm, q.names ?? [], of: places(), always: q.always ?? false, for: caller)
            r.guests = broker.guestList.filter { $0.name == vm }
        case .revokeKeys: r.notes = try broker.revokeKeys(q.vm ?? "", q.names ?? [], for: caller)
        case .log: r.log = broker.log(last: Int(q.seconds ?? 20))
        }
        return r
    }
}

/// Asks a running broker.
public struct Client {
    private let link: Connection
    public init(_ home: Home) throws {
        guard home.exists else { throw WardError("Ward is not set up yet. Run: ward init", .notRunning) }
        link = try Connection(to: home.controlSocket)
    }
    /// Asks and gives the answer as it is, an error in it included.
    func exchange(_ q: Request) throws -> Reply {
        guard link.send(try JSONEncoder.stable.encode(q)), let answer = link.message(limit: Control.limit) else { throw WardError("Ward stopped answering.", .notRunning) }
        return try JSONDecoder.stable.decode(Reply.self, from: answer)
    }
    public func ask(_ q: Request) throws -> Reply {
        let r = try exchange(q)
        if let e = r.error {
            // How 1.1.0 and before say that they do not know a command.
            let unknown = DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "")).localizedDescription
            if e == "Ward could not do that: \(unknown)", let s = try? exchange(Request(.status)).status, s.update != nil { throw Control.outdated }
            throw WardError(e, r.kind ?? .other)
        }
        return r
    }
}
