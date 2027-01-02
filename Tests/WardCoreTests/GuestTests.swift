import CryptoKit
import LocalAuthentication
import XCTest
@testable import WardCore

/// VMs, each on the real socket it would be given.
final class GuestTests: XCTestCase {
    typealias FakePhone = WardTests.FakePhone
    var home: Home!, approver: FakeApprover!, code = ""
    let outside = Caller(pid: 0, command: "zsh"), claude = Caller(pid: 0, command: "x", agent: "Claude", space: "strata", candidates: ["strata"])
    private var started: [Broker] = []
    /// How a broker made from here on tells phones.
    var push: Push.Send = { _, _, _, _, _ in }
    /// This process has the other end of every socket here.
    let program = plain((CommandLine.arguments[0] as NSString).lastPathComponent, max: 20)

    /// Short, as a socket's path has to be.
    static func place() -> Home { Home(URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("g-\(UUID().uuidString.prefix(8))")) }

    override func setUpWithError() throws {
        home = Self.place()
        approver = FakeApprover()
        code = try Broker.setUp(home: home, device: approver.device)
    }
    override func tearDown() {
        started.forEach { $0.guests.stop() }
        started = []
        try? FileManager.default.removeItem(at: home.url)
    }

    /// With short gaps, unless a test is about them.
    func broker(unlock: Double = 3600, hold: Double = 20, prompts: Bool = true, tell: Double = 60, approver other: Approver? = nil,
                _ change: (inout Broker.Options) -> Void = { _ in }) throws -> Broker {
        started.forEach { $0.guests.stop() }
        var o = Broker.Options()
        (o.unlock, o.hold, o.prompts, o.tell, o.retry, o.guests.gap) = (unlock, hold, prompts, tell, 0.3, 0.02)
        change(&o)
        let b = try Broker(home: home, approver: other ?? approver, options: o, push: push)
        b.guests.start()
        started.append(b)
        return b
    }
    func set(_ b: Broker, _ v: [String: String], _ space: String = "global", set: String = "default", always: Bool? = nil) throws {
        _ = try b.setVariables(v, set: set, space: space, always: always, for: outside)
    }
    func allow(_ b: Broker, _ vm: String = "dev", _ names: String..., in set: String? = nil, of space: String = "global", always: Bool = false) throws {
        try b.allowGuest(vm, names, in: set, of: [space], always: always, for: outside)
    }
    /// Two variables and a VM that may read them, all locked and nothing asked yet.
    func ready(_ b: Broker, always: Bool = false) throws {
        try set(b, ["A": "1", "B": "2", "C": "3"])
        try allow(b, "dev", "A", "B", always: always)
        reset(b)
    }
    func reset(_ b: Broker) { b.lockNow(nil, for: outside); approver.forget() }

    /// A program in a VM.
    final class Program {
        private var fd: Int32
        init(_ path: String) throws {
            fd = socket(AF_UNIX, SOCK_STREAM, 0)
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, 4)
            guard try SocketServer.address(path, { Darwin.connect(fd, $0, $1) }) == 0 else { Darwin.close(fd); fd = -1; throw WardError("It does not answer.", .notRunning) }
        }
        deinit { close() }
        func close() { if fd >= 0 { Darwin.close(fd); fd = -1 } }
        func send(_ d: Data) { var d = d; while !d.isEmpty { let n = d.withUnsafeBytes { Darwin.write(fd, $0.baseAddress!, d.count) }; if n <= 0 { return }; d = d.dropFirst(n).isEmpty ? Data() : Data(d.dropFirst(n)) } }
        func ask(_ name: String) { send(Data("{\"v\":1,\"get\":\"\(name)\"}\n".utf8)) }
        /// All that comes until it ends. Nil if it does not in time.
        func rest(_ wait: Double = 15) -> String? {
            var out = Data(), buffer = [UInt8](repeating: 0, count: 65536)
            let until = uptime() + wait
            while uptime() < until {
                var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                guard poll(&p, 1, 50) > 0 else { continue }
                let n = Darwin.read(fd, &buffer, buffer.count)
                if n <= 0 { return String(decoding: out, as: UTF8.self) }
                out.append(contentsOf: buffer[0..<n])
            }
            return nil
        }
    }
    func connect(_ vm: String = "dev") throws -> Program { try Program(home.guestSocket(vm)) }
    func get(_ name: String, _ vm: String = "dev") throws -> String? { let p = try connect(vm); p.ask(name); return p.rest() }
    /// Asks, and comes back with the connection once `b` lists it.
    func asking(_ b: Broker, _ name: String, _ vm: String = "dev") throws -> (Program, String) {
        let before = Set(b.pending.map(\.id)), p = try connect(vm)
        p.ask(name)
        var id: String?
        soon { id = b.pending.first { $0.caller.agent == "VM \(vm)" && !before.contains($0.id) }?.id; return id != nil }
        return (p, try XCTUnwrap(id))
    }
    func value(_ v: String) -> String { "{\"value\":\"\(v)\"}\n" }
    func problem(_ p: GuestProtocol.Problem) -> String { "{\"error\":\"\(p.rawValue)\"}\n" }

    func soon(_ seconds: Double = 5, _ line: UInt = #line, _ done: () -> Bool) {
        let until = uptime() + seconds
        while uptime() < until { if done() { return }; usleep(5000) }
        XCTFail("It did not happen in \(seconds) seconds.", line: line)
    }
    func asks(_ n: Int, _ line: UInt = #line, _ body: () throws -> Void) rethrows {
        let before = approver.reasons.count
        try body()
        XCTAssertEqual(approver.reasons.count - before, n, line: line)
    }
    func waiting<T>(_ b: Broker, _ work: @escaping () throws -> T) -> () throws -> T {
        var result: Result<T, Error>?
        let done = DispatchSemaphore(value: 0), before = b.pending.count
        Thread.detachNewThread { result = Result(catching: work); done.signal() }
        for _ in 0..<400 where b.pending.count <= before && result == nil { usleep(10_000) }
        return { guard done.wait(timeout: .now() + 15) == .success else { throw WardError("It still waits.") }; return try result!.get() }
    }
    func own(_ b: Broker, _ name: String) throws { _ = try b.variables(set: "default", in: nil, for: outside, purpose: "x", names: [name]) }
    func events(_ b: Broker, _ event: String) -> [Broker.Entry] { b.log(last: 1000).filter { $0.event == event } }

    // MARK: reading

    func testAYesOpensOneVariableToOneVM() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2"]); try allow(b, "dev", "A", "B"); try allow(b, "ci", "A"); reset(b)
        try asks(1) { for _ in 0..<3 { XCTAssertEqual(try get("A"), value("1")) } }
        XCTAssertEqual(approver.reasons, ["open A of global/default to VM dev for 1 hour, through \(program)"])
        XCTAssertEqual(b.unlocked, [:])
        var hold = b.holds[0]
        XCTAssertEqual(b.holds.count, 1); XCTAssertEqual(hold.seconds, 3600, accuracy: 5)
        hold.seconds = 1; XCTAssertEqual(hold, Hold(what: "global/default/A", seconds: 1, space: "global", set: "default", name: "A", who: "VM dev"))
        try asks(1) { XCTAssertEqual(try get("B"), value("2")) }
        try asks(1) { XCTAssertEqual(try get("A", "ci"), value("1")) }
        // It is not for this Mac's programs, nor theirs for it, nor an unlock for it.
        try asks(1) { try own(b, "A"); try own(b, "A") }
        XCTAssertEqual(b.holds.map(\.who), [nil, "VM ci", "VM dev", "VM dev"])
        reset(b)
        try asks(1) { try own(b, "A") }
        try asks(1) { XCTAssertEqual(try get("A"), value("1")) }
        reset(b); _ = try b.unlock(nil, seconds: nil, for: outside)
        try asks(1) { XCTAssertEqual(try get("A"), value("1")); XCTAssertEqual(try get("A"), value("1")) }
        XCTAssertEqual(Array(b.unlocked.keys), ["global"])
    }

    func testWhatEndsAnApproval() throws {
        let b = try broker()
        try ready(b); try set(b, ["A": "s"], "strata"); reset(b)
        func moved(_ to: String, _ from: String) throws { _ = try b.shift(["A"], in: nil, of: [from], .space(to), always: nil, for: outside) }
        let ways: [(String, () throws -> Void)] = [
            ("a lock", { b.lockNow(nil, for: self.outside) }), ("a lock of its space", { b.lockNow("global", for: self.outside) }),
            ("an allow of another", { try self.allow(b, "dev", "C") }), ("a revoke of another", { try b.revokeGuest("dev", ["C"], for: self.outside) }),
            ("removed and made again", { try b.removeVariable("A", set: "default", space: "global", for: self.outside); try self.set(b, ["A": "1"]) }),
            ("moved there and back", { try moved("other", "global"); try moved("global", "other") }),
            ("asking each time and back", { for on in [true, false] { _ = try b.setAlways(on, name: "default", kind: .env, space: "global", for: self.outside) } }),
        ]
        for (name, end) in ways {
            XCTAssertEqual(try get("A"), value("1"), name); try asks(0) { XCTAssertEqual(try get("A"), value("1"), name) }
            try end()
            XCTAssertFalse(b.holds.contains { $0.who != nil }, name)
            try asks(1) { XCTAssertEqual(try get("A"), value("1"), name) }
        }
        b.lockNow("strata", for: outside)
        try asks(0) { XCTAssertEqual(try get("A"), value("1")) }
        // A change while it is asked: the yes is for that read alone.
        try allow(b, "dev", "B"); reset(b)
        let gate = DispatchSemaphore(value: 0)
        approver.answer = { gate.wait() }
        let (p, _) = try asking(b, "A"); soon { self.approver.reasons.count == 1 }
        try b.revokeGuest("dev", ["B"], for: outside); gate.signal()
        XCTAssertEqual(p.rest(), value("1")); XCTAssertEqual(b.holds, [])
        approver.answer = {}
        try asks(1) { XCTAssertEqual(try get("A"), value("1")) }
        // So it is when an allow was approved while the read waited for its turn.
        reset(b); approver.answer = { gate.wait() }
        let allowing = waiting(b) { try self.allow(b, "dev", "C") }; soon { self.approver.reasons.count == 1 }
        let (q, _) = try asking(b, "A")
        gate.signal(); try allowing()
        soon { self.approver.reasons.count == 2 }; gate.signal()
        XCTAssertEqual(q.rest(), value("1")); XCTAssertEqual(b.holds, [])
        approver.answer = {}
        try asks(1) { for _ in 0..<2 { XCTAssertEqual(try get("A"), value("1")) } }
        // None outlasts Ward.
        let c = try broker(unlock: 1)
        try asks(1) { XCTAssertEqual(try get("A"), value("1")); usleep(600_000); XCTAssertEqual(try get("A"), value("1")) }
        XCTAssertTrue(approver.reasons.last!.contains(" for 1 second,"))
        usleep(500_000) // A read did not make it longer.
        try asks(1) { XCTAssertEqual(try get("A"), value("1")) }
        XCTAssertEqual(c.unlocked, [:])
        // Right after the yes: it is for that read only, or for none.
        let d = try broker()
        approver.answer = { d.lockNow(nil, for: self.outside) }
        XCTAssertEqual(try get("A"), value("1"))
        approver.answer = {}
        d.lockNow(nil, for: outside); XCTAssertEqual(d.holds, [])
    }

    func testTwoReadsAtOnceAskOnce() throws {
        let c = try broker(prompts: false), setup = waiting(c) { try self.set(c, ["A": "1"]) }
        try c.approve(c.pending[0].id); try setup()
        let allowing = waiting(c) { try self.allow(c, "dev", "A") }
        try c.approve(c.pending[0].id); try allowing(); reset(c)
        let (one, id) = try asking(c, "A"), two = try connect()
        two.ask("A"); usleep(200_000)
        XCTAssertEqual(c.pending.map(\.id), [id]) // One is listed.
        try c.approve(id)
        XCTAssertEqual(one.rest(), value("1")); XCTAssertEqual(two.rest(), value("1"))
        XCTAssertEqual(approver.reasons.count, 1)
    }

    func testEachApprovalHasAnEndOfItsOwn() throws {
        let b = try broker(unlock: 2)
        try ready(b)
        try asks(1) { XCTAssertEqual(try get("A"), value("1")) }
        usleep(1_200_000)
        try asks(1) { XCTAssertEqual(try get("B"), value("2")) }
        usleep(1_000_000)
        XCTAssertEqual(b.holds.map(\.name), ["B"])
        try asks(0) { XCTAssertEqual(try get("B"), value("2")) }
        try asks(1) { XCTAssertEqual(try get("A"), value("1")) }
    }

    /// The same variable, asked for by this Mac's own program and two VMs at once: a yes is for one of them.
    func testAYesLetsNobodyElseGoOn() throws {
        let b = try broker(prompts: false) { $0.guests.gap = 0 }
        func yes(_ work: @escaping () throws -> Void) throws { let w = waiting(b, work); try b.approve(b.pending.last!.id); try w() }
        try yes { try self.set(b, ["A": "1"]) }; for vm in ["dev", "ci"] { try yes { try self.allow(b, vm, "A") } }; reset(b)
        let mine = waiting(b) { try self.own(b, "A") }, own = b.pending[0].id
        let (dev, one) = try asking(b, "A"), (ci, two) = try asking(b, "A", "ci")
        try b.approve(one); XCTAssertEqual(dev.rest(), value("1"))
        usleep(200_000); XCTAssertEqual(b.pending.map(\.id), [own, two]); XCTAssertEqual(b.holds.map(\.who), ["VM dev"])
        try b.approve(own); try mine()
        usleep(200_000); XCTAssertEqual(b.pending.map(\.id), [two]); XCTAssertEqual(b.holds.map(\.who), [nil, "VM dev"])
        try b.approve(two); XCTAssertEqual(ci.rest(), value("1"))
        XCTAssertEqual(approver.reasons.count, 3)
    }

    func testAlwaysAsksOnEachRead() throws {
        let b = try broker()
        try ready(b); try allow(b, "dev", "A", always: true); reset(b)
        XCTAssertEqual(try get("B"), value("2"))
        for unlocked in [false, true] {
            if unlocked { _ = try b.unlock(nil, seconds: nil, for: outside) }
            try asks(2) { for _ in 0..<2 { XCTAssertEqual(try get("A"), value("1")) } }
            XCTAssertEqual(approver.reasons.last, "use A of global/default just this once, for VM dev, through \(program)")
        }
        XCTAssertEqual(b.holds.compactMap(\.who).count, 1)
        // A set has all in it ask, also one that the variable is in besides.
        try asks(0) { XCTAssertEqual(try get("B"), value("2")) }
        for name in ["strict", "default"] {
            if name == "strict" {
                try set(b, ["S": "4"], set: "shared"); try allow(b, "dev", "S", in: "shared")
                _ = try b.shift(["S"], in: "shared", of: ["global"], .into("strict"), always: true, for: outside)
            } else { _ = try b.setAlways(true, name: "default", kind: .env, space: "global", for: outside) }
            let (n, v) = name == "strict" ? ("S", "4") : ("B", "2")
            try asks(2) { for _ in 0..<2 { XCTAssertEqual(try get(n), value(v), name) } }
            XCTAssertTrue(approver.reasons.last!.contains("just this once"))
        }
    }

    /// Anything can be saved while a prompt is up. It fails only a read whose variable is gone.
    func testAChangeElsewhereLeavesAReadThatAsksEachTime() throws {
        for byOption in [true, false] {
            let b = try broker()
            try set(b, ["A": "1"], set: "s\(byOption)", always: !byOption); try set(b, ["X": "1", "Y": "1"])
            try allow(b, "dev", "A", in: "s\(byOption)", always: byOption); _ = try b.unlock(nil, seconds: nil, for: outside)
            let gate = DispatchSemaphore(value: 0)
            approver.answer = { gate.wait() }
            var (p, _) = try asking(b, "A")
            soon { self.approver.reasons.last?.hasPrefix("use A") == true }
            try set(b, ["X": "2"])
            usleep(100_000); XCTAssertEqual(b.pending.count, 1)
            gate.signal()
            XCTAssertEqual(p.rest(), value("1"))
            // Gone, it does fail.
            (p, _) = try asking(b, "A")
            let going = waiting(b) { try b.removeVariable("A", set: "s\(byOption)", space: "global", for: self.outside) }
            gate.signal(); XCTAssertEqual(p.rest(), value("1"))
            gate.signal(); try going()
            approver.answer = {}
            XCTAssertEqual(try get("A"), problem(.unavailable))
        }
        // One that would open it for a time fails with a change of what it asked for.
        let b = try broker()
        try set(b, ["A": "1"]); try allow(b, "dev", "A", in: "default"); _ = try b.unlock(nil, seconds: nil, for: outside)
        let gate = DispatchSemaphore(value: 0)
        approver.answer = { gate.wait() }
        let (p, _) = try asking(b, "A")
        _ = try b.setAlways(true, name: "default", kind: .env, space: "global", for: outside)
        XCTAssertEqual(p.rest(), problem(.unavailable))
        gate.signal()
        approver.answer = {}
        try asks(1) { XCTAssertEqual(try get("A"), value("1")) }
    }

    func testWhatIsNotAllowedLooksTheSame() throws {
        let b = try broker()
        try ready(b); try allow(b, "ci", "C"); reset(b)
        for unlocked in [false, true] {
            if unlocked { _ = try b.unlock(nil, seconds: nil, for: outside) }
            try asks(0) { for n in ["C", "NONE", "a", String(repeating: "x", count: 128)] { XCTAssertEqual(try get(n), problem(.notAllowed), n) } }
        }
    }

    func testTheSocketDoesNothingElse() throws {
        let b = try broker { $0.guests.burst = 1000; $0.guests.request = 0.5 }, phone = FakePhone()
        try ready(b); try phone.pair(b); reset(b)
        func state() throws -> [Data] { try [home.keyring, home.guests].map { try Data(contentsOf: $0) } }
        let before = try state()
        var tries: [Data] = []
        for v in ["status", "pending", "watch", "unlock", "lock", "approve", "deny", "list", "addKey", "setVariables", "variables", "show", "showNamed", "update", "move", "rename", "remove", "log", "sync",
                  "startSync", "removeMac", "phone", "unpair", "testPush", "guests", "allowGuest", "revokeGuest", "allowSpaces", "revokeSpaces", "allowKeys", "revokeKeys"] {
            var q = Request(try XCTUnwrap(Request.Verb(rawValue: v)))
            (q.name, q.names, q.vm, q.values, q.keep) = ("A", ["A"], "dev", ["A": "x"], true)
            if v == "phone" { continue }
            let text = try JSONEncoder.stable.encode(q)
            var w = WireWriter(); w.string(text)
            tries += [w.data, text + Data("\n".utf8)]
        }
        for k in ["watch", "pair", "offer", "release", "deny", "lock", "push"] {
            var ask = Phone.Ask(try XCTUnwrap(Phone.Ask.Kind(rawValue: k))); (ask.key, ask.terms) = (phone.pub, 1)
            var q = Request(.phone); q.phone = ask
            var w = WireWriter(); w.string(try JSONEncoder.stable.encode(q))
            tries += [w.data, try JSONEncoder.stable.encode(ask) + Data("\n".utf8)]
        }
        for t in ["\n", "{\n", "[]\n", "null\n", "\"A\"\n", #"{"v":1}"# + "\n", #"{"get":"A"}"# + "\n", #"{"v":2,"get":"A"}"# + "\n", #"{"v":true,"get":"A"}"# + "\n", #"{"v":"1","get":"A"}"# + "\n",
                  #"{"v":1.0,"get":"A"}"# + "\n", #"{"v":1,"get":"A","more":1}"# + "\n", #"{"v":1,"get":["A"]}"# + "\n", #"{"v":1,"get":"A B"}"# + "\n", #"{"v":1,"get":"A\n"}"# + "\n", #"{"v":1,"get":""}"# + "\n",
                  #"{"v":1,"get":"é"}"# + "\n", #"{"v":1,"get":"\#(String(repeating: "x", count: 129))"}"# + "\n", #"{"v":1,"get":"A"}"# + String(repeating: " ", count: 1100) + "\n",
                  String(repeating: "x", count: 5000), #"{"v":1,"get":"A"}"#, #"{"v":1,"get":"A"}"# + "\nmore"] { tries.append(Data(t.utf8)) }
        for t in tries {
            let p = try connect()
            p.send(t)
            XCTAssertEqual(p.rest(3), problem(.bad), String(decoding: t.prefix(80), as: UTF8.self))
        }
        // One byte at a time is not for ever, and nothing at all is nothing.
        let slow = try connect(), start = uptime()
        for _ in 0..<7 { slow.send(Data(" ".utf8)); usleep(100_000) }
        XCTAssertEqual(slow.rest(3), problem(.bad)); XCTAssertLessThan(uptime() - start, 2)
        XCTAssertEqual(approver.reasons, []); XCTAssertEqual(try state(), before)
        XCTAssertEqual(b.unlocked, [:]); XCTAssertEqual(b.holds, []); XCTAssertEqual(b.pending, [])
        XCTAssertEqual(try get("A"), value("1"))
    }

    func testValuesAsTheyAre() throws {
        let b = try broker(), long = String(repeating: "é\"\n", count: (1 << 20) / 4)
        try set(b, ["ODD": "a\n\"b\" \\ grüße 日本 \u{2028}", "LONG": long, "OVER": long + "x"])
        try allow(b, "dev", "ODD", "LONG", "OVER"); reset(b)
        for (n, v) in [("ODD", "a\n\"b\" \\ grüße 日本 \u{2028}"), ("LONG", long)] {
            let said = try XCTUnwrap(get(n))
            XCTAssertEqual(said.last, "\n")
            XCTAssertTrue(try JSONDecoder().decode([String: String].self, from: Data(said.utf8)) == ["value": v], n)
        }
        XCTAssertEqual(try get("OVER"), problem(.unavailable))
    }

    // MARK: what is asked

    func testEveryPromptFits() throws {
        let long = "abcdefghij-abcdefghij-abcdefghij", vm = String(long.prefix(32)), name = String(repeating: "N", count: 51), space = "s" + String(repeating: "x", count: 79), set = String(repeating: "y", count: 64)
        for seconds in [1, 59, 60, 3540, 3600, 7260, 11 * 3600 + 59 * 60, 12 * 3600] as [Double] {
            for p in ["", "a", String(repeating: "p", count: 200), "a\nb\u{202E}"] {
                for time in [Broker.duration(seconds), nil] {
                    let text = try XCTUnwrap(Broker.reason(vm, reads: name, of: space, set, for: time, through: p))
                    XCTAssertLessThanOrEqual(text.count, 160)
                    for part in ["VM \(vm)", name, time ?? "just this once"] { XCTAssertTrue(text.contains(part), text) }
                    XCTAssertFalse(text.contains("\n"))
                }
            }
        }
        XCTAssertEqual(Broker.reason("staging-runner", reads: "CLOUDFLARE_API_TOKEN", of: "customer-portal", "production", for: "1 hour", through: "sshd"),
                       "open CLOUDFLARE_API_TOKEN of customer-portal/production to VM staging-runner for 1 hour, through sshd")
        // What is allowed can be asked for, however long an unlock is. One letter more is not allowed.
        let names = (30...90).map { String(repeating: "N", count: $0) }
        for unlock in [3600, 3540, 12 * 3600] as [Double] {
            let b = try broker(unlock: unlock)
            try self.set(b, Dictionary(uniqueKeysWithValues: names.map { ($0, "\($0.count)") }), "s", set: "t"); reset(b)
            for always in [true, false] {
                var most = 0
                for n in names.reversed() {
                    do { try allow(b, vm, n, of: "s", always: always); most = n.count; break }
                    catch { XCTAssertTrue("\(error)".contains("too long to show"), "\(error)"); XCTAssertEqual(approver.reasons, []) }
                }
                XCTAssertTrue((40...60).contains(most), "\(most)")
                XCTAssertLessThanOrEqual(approver.reasons[0].count, 160); XCTAssertTrue(approver.reasons[0].contains(": \(names[most - 30]) (asked by zsh)")); reset(b)
                XCTAssertEqual(try get(names[most - 30], vm), value("\(most)")); XCTAssertLessThanOrEqual(approver.reasons[0].count, 160)
                XCTAssertTrue(approver.reasons[0].contains("\(names[most - 30]) of s/t ")); XCTAssertTrue(approver.reasons[0].contains(" VM \(vm)")); reset(b)
            }
        }
    }

    func testAllowingAlwaysAsksAndSaysWhatItGives() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2"]); try set(b, ["K": "3"], "strata", set: "prod")
        _ = try b.unlock(nil, seconds: nil, for: outside); approver.forget()
        try allow(b, "dev", "A", "B", "A")
        try b.allowGuest("dev", ["K"], in: "prod", of: ["strata", "global"], always: true, for: claude)
        XCTAssertEqual(approver.reasons, ["let VM dev read UNTIL REVOKED, each for 1 hour per yes, from global/default: A, B (asked by zsh)",
                                          "let VM dev read UNTIL REVOKED, asking each time, from strata/prod: K (asked by Claude in strata)"])
        for r in approver.reasons { XCTAssertFalse(r.contains("once")) }
        XCTAssertEqual(b.holds, []) // A yes to this opens nothing yet.
        XCTAssertEqual(b.guestList[0].permissions.map { "\($0.space)/\($0.set)/\($0.name) \($0.always)" }, ["global/default/A false", "global/default/B false", "strata/prod/K true"])
        // Once more replaces it.
        try allow(b, "dev", "A", always: true)
        XCTAssertEqual(b.guestList[0].permissions.map(\.always), [true, false, true])

        // A no leaves nothing.
        approver.answer = { throw Refusal() }
        XCTAssertThrowsError(try allow(b, "new", "A")) { XCTAssertEqual(($0 as? WardError)?.kind, .denied) }
        approver.answer = {}
        XCTAssertEqual(b.guestList.map(\.name), ["dev"]); XCTAssertFalse(FileManager.default.fileExists(atPath: home.guestSocket("new")))
        // Touch ID that can't ask, and nobody else who could.
        approver.answer = { throw Unavailable("Touch ID: locked.") }
        XCTAssertThrowsError(try allow(b, "new", "A")) { XCTAssertEqual($0 as? WardError, WardError("Touch ID: locked.", .cannotAsk)) }
        approver.answer = {}
    }

    /// A set that asks every time does so for a VM too, and so does one that a variable is in besides.
    func testAllowingSaysWhatTheSetHasAskEachTime() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2", "C": "3"], set: "shared"); try set(b, ["K": "4", "L": "5"], set: "strict", always: true)
        _ = try b.shift(["B"], in: "shared", of: ["global"], .into("strict"), always: nil, for: outside); reset(b)
        try allow(b, "dev", "K", "L", in: "strict")
        try allow(b, "dev", "B", in: "shared")
        try allow(b, "dev", "A", "B", "C", in: "shared")
        try allow(b, "dev", "A", "B", in: "shared", always: true)
        try allow(b, "dev", "A", "C", in: "shared")
        XCTAssertEqual(approver.reasons, ["let VM dev read UNTIL REVOKED, asking each time, from global/strict: K, L (asked by zsh)",
                                          "let VM dev read UNTIL REVOKED, asking each time, from global/shared: B (asked by zsh)",
                                          "let VM dev read UNTIL REVOKED, each for 1 hour per yes, from global/shared: A, C; asking each time: B (asked by zsh)",
                                          "let VM dev read UNTIL REVOKED, asking each time, from global/shared: A, B (asked by zsh)",
                                          "let VM dev read UNTIL REVOKED, each for 1 hour per yes, from global/shared: A, C (asked by zsh)"])
        // And it is as the prompt said.
        try allow(b, "dev", "A", "B", "C", in: "shared"); reset(b)
        for (n, v, times) in [("A", "1", 1), ("B", "2", 2), ("C", "3", 1)] { try asks(times) { for _ in 0..<2 { XCTAssertEqual(try get(n), value(v), n) } } }
    }

    /// It is whole or it is refused, as a name that is not shown must not be allowed.
    func testAllowingWhatAsksInPartFitsOrIsRefused() throws {
        let setup = try broker(), names = (5...60).map { String(repeating: "N", count: $0) }
        try set(setup, Dictionary(uniqueKeysWithValues: (names + ["B"]).map { ($0, "1") }), set: "shared")
        _ = try setup.shift(["B"], in: "shared", of: ["global"], .into("strict"), always: nil, for: outside)
        _ = try setup.setAlways(true, name: "strict", kind: .env, space: "global", for: outside)
        for (unlock, time) in [(3600, "1 hour"), (3540, "59 minutes")] as [(Double, String)] {
            let b = try broker(unlock: unlock); reset(b)
            var most = 0
            for n in names.reversed() {
                do { try allow(b, "dev", n, "B", in: "shared"); most = n.count; break }
                catch { XCTAssertTrue("\(error)".contains("too long to show in one prompt"), "\(error)"); XCTAssertEqual(approver.reasons, []); XCTAssertEqual(b.guestList.map(\.name), []) }
            }
            XCTAssertEqual(approver.reasons, ["let VM dev read UNTIL REVOKED, each for \(time) per yes, from global/shared: \(String(repeating: "N", count: most)); asking each time: B (asked by zsh)"])
            XCTAssertEqual(approver.reasons.first?.count, 160)
            try b.revokeGuest("dev", nil, for: outside)
        }
    }

    /// A phone is shown the same. And what was allowed with `--always` is not kept by allowing it again.
    func testWhatAsksInPartOnAPhoneAndOnceMore() throws {
        let setup = try broker(), phone = FakePhone()
        try set(setup, ["A": "1", "B": "2"], set: "shared")
        _ = try setup.shift(["B"], in: "shared", of: ["global"], .into("strict"), always: nil, for: outside)
        _ = try setup.setAlways(true, name: "strict", kind: .env, space: "global", for: outside)
        try allow(setup, "dev", "A", "B", in: "shared", always: true)
        try phone.pair(setup); reset(setup)
        let b = try broker(prompts: false), allowing = waiting(b) { try self.allow(b, "dev", "B", "A", in: "shared") }
        let seen = try watch(b, phone, 1).pending[0]
        XCTAssertEqual([seen.effect, seen.purpose], ["permission", "let VM dev read UNTIL REVOKED, each for 1 hour per yes, from global/shared: A; asking each time: B"])
        try answer(b, phone, seen.id, 1); try allowing()
        XCTAssertEqual(b.guestList[0].permissions.map { "\($0.name) \($0.always) \($0.asks)" }.sorted(), ["A false false", "B false true"])
    }

    func testWhatCannotBeAllowedIsRefusedBeforeAsking() throws {
        let b = try broker(), long = (0..<3).map { "N\($0)" + String(repeating: "x", count: 25) }
        try set(b, ["A": "1", "B": "2"]); try set(b, ["D": "1"], set: "one"); try set(b, ["D": "2", "E": "3"], set: "two"); try set(b, ["S": "1"], "strata")
        try set(b, Dictionary(uniqueKeysWithValues: long.map { ($0, "1") }))
        try set(b, [long[0]: "1", long[1]: "1"], String(repeating: "s", count: 60)); reset(b)
        func refused(_ why: String, _ line: UInt = #line, _ body: () throws -> Void) {
            XCTAssertThrowsError(try body(), line: line) { XCTAssertTrue("\($0)".contains(why), "\($0)", line: line) }
        }
        for name in ["", "Dev", "-a", "a b", "../agent", "a\n", "dev.sock", String(repeating: "a", count: 33), "é"] { refused("small letters") { try allow(b, name, "A") } }
        refused("no variable NO in global") { try allow(b, "dev", "A", "NO") }
        refused("no variable A in strata") { try allow(b, "dev", "A", of: "strata") }
        refused("no variable A in global, set one") { try allow(b, "dev", "A", in: "one") }
        refused("in the sets one and two") { try allow(b, "dev", "D") }
        refused("not all in one set") { try allow(b, "dev", "A", "E") }
        refused("too long to show") { try b.allowGuest("dev", long, in: nil, of: ["global"], always: false, for: outside) }
        refused("too long to show") { try b.allowGuest("dev", Array(long[0..<2]), in: nil, of: [String(repeating: "s", count: 60)], always: false, for: outside) }
        XCTAssertEqual(approver.reasons, [])
        for i in 0..<16 { try allow(b, "vm\(i)", "A") }
        reset(b)
        refused("16 VMs") { try allow(b, "vm16", "A") }
        XCTAssertEqual(approver.reasons, [])
        try allow(b, "vm3", "B"); try b.revokeGuest("vm3", nil, for: outside); try allow(b, "vm16", "A")

        home = Home(home.url.appendingPathComponent(String(repeating: "d", count: 40)))
        defer { home = Home(home.url.deletingLastPathComponent()) }
        _ = try Broker.setUp(home: home, device: approver.device)
        let far = try broker(); try set(far, ["A": "1"]); reset(far)
        refused("too long for macOS") { try allow(far, "dev-with-a-name", "A") }
        XCTAssertEqual(approver.reasons, [])
    }

    /// Its whole text has to be seen, which an app that lists requests may not show.
    func testAllowingGoesStraightToTouchIDWhileSomethingWatches() throws {
        let b = try broker()
        try ready(b)
        let at = b.watch(since: nil, seconds: 0, for: 0).version
        Thread.detachNewThread { _ = b.watch(since: at, seconds: 1, for: 0) }
        usleep(100_000)
        try asks(1) { try allow(b, "dev", "C") }
        // A read is left to what watches.
        let (p, id) = try asking(b, "A")
        usleep(300_000); XCTAssertEqual(approver.reasons.count, 1)
        try b.approve(id)
        XCTAssertEqual(p.rest(), value("1"))
    }

    // MARK: revoking

    func testARevokeIsAtOnceAndFinal() throws {
        let b = try broker()
        try ready(b)
        let gate = DispatchSemaphore(value: 0)
        func quick(_ line: UInt = #line, _ body: () throws -> Void) rethrows { let t = uptime(); try body(); XCTAssertLessThan(uptime() - t, 2, line: line) }
        func revoked(_ answer: () throws -> Void, _ line: UInt = #line) { XCTAssertThrowsError(try answer(), line: line) { XCTAssertEqual($0 as? WardError, Guests.revoked("dev"), line: line) } }

        // While an `allow` is asked for, and its yes comes after.
        approver.answer = { gate.wait() }
        var answer = waiting(b) { try self.allow(b, "dev", "C") }
        try quick { try b.revokeGuest("dev", ["B"], for: outside) }
        gate.signal(); revoked(answer)
        XCTAssertEqual(b.guestList[0].permissions.map(\.name), ["A"])
        // Between the yes and the writing, for one that has nothing yet too.
        approver.answer = {}
        let held = DispatchSemaphore(value: 0), at = DispatchSemaphore(value: 0)
        b.onPermit = { at.signal(); held.wait() }
        answer = waiting(b) { try self.allow(b, "new", "C") }
        at.wait(); try quick { try b.revokeGuest("new", nil, for: outside) }; held.signal()
        XCTAssertThrowsError(try answer()) { XCTAssertEqual($0 as? WardError, Guests.revoked("new")) }
        XCTAssertEqual(b.guestList.map(\.name), ["dev"]); XCTAssertFalse(FileManager.default.fileExists(atPath: home.guestSocket("new")))
        b.onPermit = {}
        // While a read waits, whose yes comes after.
        approver.answer = { gate.wait() }
        reset(b)
        let (p, _) = try asking(b, "A")
        try quick { try b.revokeGuest("dev", ["A"], for: outside) }
        gate.signal()
        XCTAssertEqual(p.rest(), ""); XCTAssertEqual(b.holds, []); XCTAssertEqual(b.pending, [])
        XCTAssertThrowsError(try connect()) // Its last one, so its socket went too.
        approver.answer = {}
        XCTAssertEqual(try String(contentsOf: home.guests, encoding: .utf8), #"{"guests":{},"version":1}"#)
        // While a change here waits for the person.
        try allow(b, "dev", "A", "B"); XCTAssertEqual(try get("A"), value("1"))
        approver.answer = { gate.wait() }
        b.lockNow("strata", for: outside)
        let change = waiting(b) { try self.set(b, ["A": "9"]) }
        try quick { try b.revokeGuest("dev", ["A"], for: outside) }
        gate.signal(); try change()
        approver.answer = {}
        XCTAssertEqual(try get("A"), problem(.notAllowed))
        XCTAssertEqual(b.holds, []); XCTAssertEqual(try get("B"), value("2"))
        XCTAssertThrowsError(try b.revokeGuest("none", nil, for: outside)) { XCTAssertEqual(($0 as? WardError)?.kind, .notFound) }
        XCTAssertThrowsError(try b.revokeGuest("dev", ["C"], for: outside)) { XCTAssertEqual(($0 as? WardError)?.kind, .notFound) }
    }

    /// Programs in the VM read all the time, with an approval that lasts, while the variable is revoked.
    func testNoReadAfterARevokeGivesTheValue() throws {
        let b = try broker { $0.guests.burst = 1_000_000 }, lock = NSLock(), group = DispatchGroup()
        try ready(b)
        var round = 0, isRevoked = false, isDone = false, late: [String] = [], given = 0
        for _ in 0..<4 {
            group.enter()
            Thread.detachNewThread { [self] in
                defer { group.leave() }
                while !lock.withLock({ isDone }) {
                    let begun = lock.withLock { isRevoked ? round : nil }
                    guard let p = try? connect() else { continue }
                    p.ask("A")
                    let said = p.rest(5) ?? "nothing"
                    lock.withLock {
                        if said == value("1") { given += 1; if isRevoked, begun == round { late.append(said) } }
                        else if !["", problem(.notAllowed)].contains(said) { late.append(said) }
                    }
                }
            }
        }
        for _ in 0..<40 {
            let before = lock.withLock { given }
            soon { lock.withLock { given } > before }
            try b.revokeGuest("dev", ["A"], for: outside)
            lock.withLock { round += 1; isRevoked = true }
            usleep(20_000)
            lock.withLock { isRevoked = false }
            try allow(b, "dev", "A")
        }
        lock.withLock { isDone = true }
        XCTAssertEqual(group.wait(timeout: .now() + 10), .success)
        XCTAssertEqual(late, [])
    }

    func testAGuestThatDoesNotReadHoldsUpNobody() throws {
        let b = try broker()
        try set(b, ["BIG": String(repeating: "x", count: 1 << 20), "A": "1"]); try allow(b, "dev", "BIG", "A"); reset(b)
        XCTAssertEqual(try get("BIG")?.count, (1 << 20) + 13)
        let p = try connect()
        p.ask("BIG"); soon { self.events(b, "read").count == 2 }; usleep(100_000)
        let t = uptime()
        try own(b, "A"); XCTAssertEqual(try get("A"), value("1")); try b.revokeGuest("dev", ["BIG"], for: outside)
        XCTAssertLessThan(uptime() - t, 2)
        // What had gone out is no whole value, and no more comes.
        XCTAssertLessThan(try XCTUnwrap(p.rest(2)).count, 1 << 20)
        // And one that is never revoked is cut off in the end.
        let c = try broker { $0.guests.reply = 0.5 }
        try allow(c, "dev", "BIG")
        let q = try connect()
        q.ask("BIG"); usleep(1_500_000)
        XCTAssertLessThan(try XCTUnwrap(q.rest(2)).count, 1 << 20)
    }

    // MARK: the file

    func file() throws -> [String: Any] { try JSONSerialization.jsonObject(with: Data(contentsOf: home.guests)) as! [String: Any] }
    /// Changes what a VM has in the file, and starts Ward anew.
    func edit(_ change: (inout [String: [[String: Any]]]) -> Void) throws {
        var f = try file(), g = f["guests"] as! [String: [[String: Any]]]
        change(&g)
        f["guests"] = g
        try JSONSerialization.data(withJSONObject: f).write(to: home.guests)
    }

    func testALineThatWasNotApprovedGivesNothing() throws {
        var b = try broker()
        try ready(b); try set(b, ["A": "other"], set: "prod"); try set(b, ["A": "other"], "strata"); try allow(b, "dev", "B", always: true)
        let genuine = try Data(contentsOf: home.guests), strata = b.spaces.first { $0.name == "strata" }!.id
        let forged: [(String, String, String, (inout [String: [[String: Any]]]) -> Void)] = [
            ("another VM", "evil", "A", { $0["evil"] = $0["dev"] }),
            ("a name", "dev", "C", { $0["dev"]![0]["name"] = "C" }), ("a set", "dev", "A", { $0["dev"]![0]["set"] = "prod" }),
            ("a space", "dev", "A", { $0["dev"]![0]["space"] = strata }), ("no more always", "dev", "B", { $0["dev"]![1]["always"] = false }),
            ("always", "dev", "A", { $0["dev"]![0]["always"] = true }), ("no tag", "dev", "A", { $0["dev"]![0]["tag"] = "" }),
        ]
        for (what, vm, name, change) in forged {
            for unlocked in [false, true] {
                try genuine.write(to: home.guests); try edit(change)
                b = try broker(); if unlocked { _ = try b.unlock("strata", seconds: nil, for: outside) }
                for _ in 0..<2 { XCTAssertEqual(try get(name, vm), problem(.unavailable), what) }
                let p = try XCTUnwrap(b.guestList.first { $0.name == vm }?.permissions.first { $0.name == name })
                if unlocked { XCTAssertEqual(p.state, .notGenuine, what) }
                XCTAssertNotEqual(p.state, .ok, what)
            }
        }
        // Also while the VM has approvals, and nothing that is put there while Ward runs counts.
        try genuine.write(to: home.guests); try edit { $0["dev"]![1]["always"] = false }
        b = try broker(); XCTAssertEqual(try get("A"), value("1")); XCTAssertEqual(try get("B"), problem(.unavailable))
        try genuine.write(to: home.guests); b = try broker()
        try edit { $0["evil"] = $0["dev"]; $0["dev"] = nil }
        XCTAssertEqual(try get("A"), value("1")); XCTAssertEqual(b.guestList.map(\.name), ["dev"])
        try allow(b, "dev", "C")
        XCTAssertEqual((try file()["guests"] as! [String: Any]).keys.sorted(), ["dev"])
    }

    /// Its space had a key that cannot be opened here, which may be the one a line was made with.
    func testALineThatCannotBeProvedGivesNothing() throws {
        try ready(try broker())
        var ring = try home.load()
        let i = try XCTUnwrap(ring.spaces.firstIndex { $0.name == "global" })
        ring.spaces[i].former = ["gone": Former(sealed: ["another": Data(repeating: 1, count: 60)])]
        try home.save(ring)
        try edit { $0["dev"]![1]["tag"] = Data(repeating: 1, count: 32).base64EncodedString() }
        let b = try broker()
        for _ in 0..<2 { XCTAssertEqual(try get("B"), problem(.unavailable)) }
        XCTAssertEqual(try get("A"), value("1"))
        _ = try b.unlock(nil, seconds: nil, for: outside)
        XCTAssertEqual(try get("B"), problem(.unavailable))
        XCTAssertEqual(b.guestList[0].permissions.map(\.state), [.ok, .notChecked])
    }

    func testLinesThatCannotBeRightAreLeftOut() throws {
        let b = try broker()
        try ready(b)
        try edit { g in
            let a = g["dev"]![0]
            for vm in ["../agent", "../ward", "", "x\nlet VM ok", "UP"] { g[vm] = [a] }
            for (k, v) in [("name", "A B"), ("name", "A\n"), ("set", "../x"), ("set", "a\u{202E}b"), ("name", String(repeating: "N", count: 129))] { var l = a; l[k] = v; g["dev"]!.append(l) }
            g["dev"]!.append(a) // Twice.
        }
        let c = try broker(), server = try SocketServer(path: home.agentSocket) { _ in }
        defer { server.stop() }
        XCTAssertEqual(c.guestList.map(\.name), ["dev"]); XCTAssertEqual(c.guestList[0].permissions.map(\.name), ["A", "B"])
        XCTAssertEqual(c.guests.problems, ["11 lines in guests.json cannot be right, and were left out."])
        XCTAssertTrue(events(c, "failed").contains { $0.detail.contains("11 lines") })
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: home.guestFolder.path), ["dev.sock"])
        XCTAssertEqual(try get("A"), value("1"))
        // No more VMs than can be allowed.
        try edit { g in for i in 0..<30 { g["vm\(i)"] = g["dev"] } }
        let d = try broker()
        XCTAssertEqual(d.guestList.count, 16); XCTAssertEqual(d.guests.problems.count, 1)
    }

    func testADamagedFileIsKeptAndStopsNothing() throws {
        var b = try broker()
        try ready(b)
        for bad in ["{", "", #"{"version":9,"guests":{}}"#, #"{"version":1,"guests":{"dev":[{}]}}"#] {
            try Data(bad.utf8).write(to: home.guests)
            b = try broker()
            XCTAssertEqual(b.guestList.count, 0); XCTAssertTrue(b.guests.problems[0].contains("guests-damaged.json"), bad)
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: home.guestFolder.path), [])
            try allow(b, "dev", "A"); XCTAssertEqual(try get("A"), value("1"))
            XCTAssertEqual(try String(contentsOf: home.guestsDamaged, encoding: .utf8), bad)
        }
        // One that cannot be moved is not written over.
        try? FileManager.default.removeItem(at: home.guestsDamaged)
        try FileManager.default.createDirectory(at: home.guestsDamaged, withIntermediateDirectories: false)
        try Data("{".utf8).write(to: home.guests)
        b = try broker(); reset(b)
        XCTAssertThrowsError(try allow(b, "dev", "A")); XCTAssertEqual(approver.reasons, [])
        XCTAssertEqual(try String(contentsOf: home.guests, encoding: .utf8), "{")
        try own(b, "A")
    }

    func testPermissionsAreOnlyInTheirFile() throws {
        let b = try broker()
        try ready(b); try allow(b, "dev-unmistakable", "A"); try set(b, ["C": "4"])
        let usb = home.url.appendingPathComponent("usb"); try FileManager.default.createDirectory(at: usb, withIntermediateDirectories: false)
        let backup = try Ward.backUp(home, to: usb.path)
        for f in [home.keyring, URL(fileURLWithPath: backup.path)] + Copies.all(home).map(\.file) { XCTAssertFalse(try String(contentsOf: f, encoding: .utf8).contains("unmistakable")) }
        func mode(_ path: String) throws -> Int { try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as! Int }
        XCTAssertEqual(try mode(home.guests.path), 0o600); XCTAssertEqual(try mode(home.guestFolder.path), 0o700); XCTAssertEqual(try mode(home.guestSocket("dev")), 0o600)
        try Data().write(to: home.guestsDamaged); b.guests.stop()
        try home.erase()
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: home.url.path).filter { $0.contains("guest") }, [])
    }

    func testNothingIsAllowedOnceTheKeysAreGone() throws {
        let g = Guests(home: home, limits: Guests.Limits()) { _, _, _ in }
        defer { g.stop() }
        let since = try g.begin("dev", .names)
        g.erase()
        let p = Permission(space: "s", set: "default", name: "A", always: false)
        XCTAssertThrowsError(try g.add([p], to: "dev", since: since)) { XCTAssertEqual($0 as? WardError, Broker.erased) }
        XCTAssertThrowsError(try g.begin("dev", .names))
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.guests.path)); XCTAssertFalse(FileManager.default.fileExists(atPath: home.guestSocket("dev")))
    }

    // MARK: sockets

    func testSocketsAfterAStart() throws {
        var b = try broker()
        try ready(b); try allow(b, "ci", "A"); try allow(b, "off", "A")
        b.guests.stop()
        // As one that was killed leaves them: nobody listens, and one is of no VM.
        for vm in ["dev", "gone"] {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            XCTAssertEqual(try SocketServer.address(home.guestSocket(vm)) { Darwin.bind(fd, $0, $1) }, 0); close(fd)
        }
        try FileManager.default.createDirectory(atPath: home.guestSocket("off"), withIntermediateDirectories: false)
        b = try broker()
        XCTAssertEqual(try get("A"), value("1")); XCTAssertEqual(try get("A", "ci"), value("1"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.guestSocket("gone")))
        let off = try XCTUnwrap(b.guestList.first { $0.name == "off" }?.problem)
        XCTAssertTrue(events(b, "failed").contains { $0.who == "VM off" && $0.detail == off })
        // Allowed again, it is tried again.
        try FileManager.default.removeItem(atPath: home.guestSocket("off"))
        try allow(b, "off", "A"); XCTAssertEqual(try get("A", "off"), value("1")); XCTAssertNil(b.guestList.first { $0.name == "off" }!.problem)
    }

    func testRevokedAndAllowedAgainAtOnce() throws {
        let b = try broker { $0.guests.burst = 1000 }
        try ready(b)
        for i in 0..<200 {
            let old = try connect()
            try b.revokeGuest("dev", nil, for: outside); try allow(b, "dev", "A")
            XCTAssertTrue(FileManager.default.fileExists(atPath: home.guestSocket("dev")), "\(i)")
            if i % 20 == 0 { XCTAssertEqual(try get("A"), value("1"), "\(i)") } else { XCTAssertEqual(try get("C"), problem(.notAllowed), "\(i)") }
            old.ask("A"); XCTAssertEqual(old.rest(5), "")
        }
        // What can't be written is not allowed.
        try b.revokeGuest("dev", nil, for: outside)
        try FileManager.default.removeItem(at: home.guests); try FileManager.default.createDirectory(at: home.guests, withIntermediateDirectories: false)
        try Data().write(to: home.guests.appendingPathComponent("x"))
        XCTAssertThrowsError(try allow(b, "dev", "A"))
        XCTAssertEqual(b.guestList.count, 0); XCTAssertFalse(FileManager.default.fileExists(atPath: home.guestSocket("dev")))
        try FileManager.default.removeItem(at: home.guests)
        try allow(b, "dev", "A"); XCTAssertEqual(try get("A"), value("1"))
    }

    func testNoFileStaysOpen() throws {
        let b = try broker { $0.guests.burst = 1000 }
        try ready(b); try allow(b, "ci", "A"); _ = try get("A", "ci")
        func open() -> Int { (0..<Int32(getdtablesize())).filter { fcntl($0, F_GETFD) >= 0 }.count }
        usleep(300_000)
        let before = open()
        for _ in 0..<30 {
            let idle = try connect()
            _ = try get("NO"); _ = try get("A")
            try b.revokeGuest("dev", nil, for: outside); try allow(b, "dev", "A")
            idle.close()
        }
        soon { open() <= before + 1 }
    }

    func testSocketsComeAndGoWithoutMixingUpTheirClients() throws {
        try FileManager.default.createDirectory(at: home.guestFolder, withIntermediateDirectories: true)
        let steady = try SocketServer(path: home.agentSocket) { link in usleep(20_000); if let d = link.read(1) { link.write(Data("steady".utf8) + d) } }
        defer { steady.stop() }
        let group = DispatchGroup(), lock = NSLock()
        var wrong: [String] = []
        for n in 0..<4 {
            DispatchQueue.global().async(group: group) {
                for i in 0..<60 {
                    do {
                        let me = "\(n)-\(i)", s = try SocketServer(path: self.home.guestSocket("vm\(n)")) { link in if let d = link.read(1) { link.write(Data(me.utf8) + d) } }
                        let p = try Program(self.home.guestSocket("vm\(n)")), q = try Program(self.home.agentSocket)
                        // Written only after a while: what is accepted waits for it.
                        if i % 10 == 0 { usleep(30_000) }
                        p.send(Data("x".utf8)); q.send(Data("y".utf8))
                        let said = [p.rest(5), q.rest(5)]
                        if said != [me + "x", "steadyy"] { lock.withLock { wrong.append("\(me): \(said)") } }
                        if i % 2 == 0 { s.stop(); s.stop() } else { DispatchQueue.concurrentPerform(iterations: 4) { _ in s.stop() } }
                        if (try? Program(self.home.guestSocket("vm\(n)"))) != nil { lock.withLock { wrong.append("\(me): still there") } }
                    } catch { lock.withLock { wrong.append("\(error)") } }
                }
            }
        }
        XCTAssertEqual(group.wait(timeout: .now() + 60), .success)
        XCTAssertEqual(wrong, [])
        // A stop that comes late leaves alone what has the path by then.
        let old = try SocketServer(path: home.controlSocket) { _ in }
        old.stop()
        let new = try SocketServer(path: home.controlSocket) { $0.write(Data("new".utf8)) }
        old.stop()
        XCTAssertEqual(try Program(home.controlSocket).rest(5), "new")
        new.stop()
    }

    // MARK: the person's own requests, and how often a VM may ask

    func testAVMsRequestsComeAfterThePersonsOwn() throws {
        let b = try broker { $0.guests.gap = 0.6 }, lock = NSLock(), gate = DispatchSemaphore(value: 0)
        try ready(b); try allow(b, "ci", "A"); reset(b)
        usleep(700_000)
        var shown: [(text: String, at: Double)] = [], ended = 0.0
        approver.answer = { [approver] in
            lock.withLock { shown.append((approver!.reasons.last!, uptime())) }
            gate.wait()
            lock.withLock { ended = uptime() }
        }
        func count(_ n: Int, _ line: UInt = #line) { soon(5, line) { lock.withLock { shown.count } == n } }
        let (p, _) = try asking(b, "A")
        count(1)
        let (q, _) = try asking(b, "A", "ci"), mine = waiting(b) { try self.own(b, "B") }
        usleep(900_000); XCTAssertEqual(shown.count, 1, "a prompt that is up stays")
        gate.signal(); count(2)
        XCTAssertTrue(shown[1].text.contains("to your programs")); XCTAssertLessThan(shown[1].at - ended, 0.4)
        gate.signal(); count(3)
        XCTAssertTrue(shown[2].text.contains("VM ci")); XCTAssertGreaterThanOrEqual(shown[2].at - ended, 0.6)
        // One that leaves does not get its next one into the same place, in a list or on the sensor.
        q.close(); soon { b.pending.isEmpty }
        let at = uptime(); gate.signal()
        let next = try connect("ci"); next.ask("A")
        soon { b.pending.count == 1 }
        XCTAssertGreaterThanOrEqual(uptime() - at, 0.55)
        count(4); XCTAssertGreaterThanOrEqual(shown[3].at - at, 0.6)
        // One of the person's own is listed at once.
        let now = uptime(), another = waiting(b) { try self.own(b, "C") }
        XCTAssertEqual(b.pending.count, 2); XCTAssertLessThan(uptime() - now, 0.4)
        gate.signal(); gate.signal()
        try another(); try mine()
        XCTAssertEqual(p.rest(), value("1")); XCTAssertEqual(next.rest(), value("1"))
    }

    func testARefusalIsOnlyTheVMs() throws {
        let b = try broker(prompts: false) { $0.guests.gap = 0 }
        func yes(_ work: @escaping () throws -> Void) throws { let w = waiting(b, work); try b.approve(b.pending.last!.id); try w() }
        try yes { try self.set(b, ["A": "1"]) }; try yes { try self.allow(b, "dev", "A") }; try yes { try self.allow(b, "ci", "A") }; reset(b)
        var mine = waiting(b) { try self.own(b, "A") }
        let (ci, other) = try asking(b, "A", "ci"), (p, id) = try asking(b, "A"), second = try connect()
        second.ask("A"); usleep(100_000)
        try b.deny(id)
        XCTAssertEqual(p.rest(), problem(.refused)); XCTAssertEqual(second.rest(), problem(.refused))
        XCTAssertEqual(b.pending.count, 2)
        try b.deny(b.pending[0].id); XCTAssertThrowsError(try mine())
        XCTAssertEqual(b.pending.map(\.id), [other])
        try b.approve(other); XCTAssertEqual(ci.rest(), value("1"))
        mine = waiting(b) { try self.own(b, "A") }; try b.approve(b.pending[0].id); try mine()
        // It has to pause now, and what it may read without asking goes on.
        XCTAssertEqual(try get("A"), problem(.refused)); XCTAssertEqual(try get("A", "ci"), value("1"))
        XCTAssertEqual(b.guestList.first { $0.name == "dev" }!.paused!, 60, accuracy: 3); XCTAssertNil(b.guestList.first { $0.name == "ci" }!.paused)
        try yes { try self.allow(b, "dev", "A") }
        XCTAssertNil(b.guestList.first { $0.name == "dev" }!.paused)
        let (again, last) = try asking(b, "A"); try b.approve(last); XCTAssertEqual(again.rest(), value("1"))
    }

    /// With one more each time, as long as nobody says yes.
    func testThePauseGrowsUntilSomebodySaysYes() throws {
        let b = try broker { ($0.guests.refused, $0.guests.pauses) = (0.1, [0.4, 0.8, 1.6]) }
        try ready(b)
        approver.answer = { throw Refusal() }
        var pauses: [Double] = []
        for _ in 0..<6 {
            XCTAssertEqual(try get("A"), problem(.refused))
            let left = try XCTUnwrap(b.guestList[0].paused)
            pauses.append(left)
            try asks(0) { XCTAssertEqual(try get("A"), problem(.refused)) }
            usleep(UInt32((left + 0.05) * 1e6))
        }
        for (is_, want) in zip(pauses, [0.1, 0.1, 0.4, 0.8, 1.6, 1.6]) { XCTAssertEqual(is_, want, accuracy: 0.09) }
        approver.answer = {}
        XCTAssertEqual(try get("A"), value("1"))
        approver.answer = { throw Refusal() }; b.lockNow(nil, for: outside)
        XCTAssertEqual(try get("A"), problem(.refused)); XCTAssertEqual(try XCTUnwrap(b.guestList[0].paused), 0.1, accuracy: 0.09)
        XCTAssertEqual(Guests.Limits().pauses, [900, 3600, 14400])
    }

    /// Nobody is there, and a VM asks as often as it can: phones are told less and less.
    func testPhonesAreToldLessAndLessOfAVMThatGetsNoYes() throws {
        let lock = NSLock()
        var sent: [Double] = []
        push = { _, _, _, _, _ in lock.withLock { sent.append(uptime()) } }
        let b = try broker(tell: 0.1) {
            ($0.guests.wait, $0.guests.pauses, $0.guests.burst, $0.retry) = (0.3, [0.5, 1.5, 60], 1000, 60)
        }, phone = FakePhone()
        try ready(b); try phone.pair(b)
        _ = try phone.ask(b, .push) { ($0.token, $0.app, $0.sandbox) = (Data(repeating: 1, count: 32), "io.example.app", true) }
        reset(b)
        approver.answer = { throw Unavailable("locked") }
        let until = uptime() + 7
        while uptime() < until { _ = try get("A"); usleep(20_000) }
        XCTAssertEqual(sent.count, 5)
        XCTAssertGreaterThan(sent[3] - sent[2], 0.5); XCTAssertGreaterThan(sent[4] - sent[3], 1.5)
    }

    /// Asking and leaving before anyone is told still troubles who watches, and counts.
    func testLeavingInTimeCounts() throws {
        for way in ["a prompt", "a watcher", "a phone in use", "a Mac that cannot ask"] {
            approver.answer = {}
            let b = try broker { $0.guests.burst = 1000 }, phone = FakePhone(), gate = DispatchSemaphore(value: 0)
            try ready(b); try phone.pair(b); reset(b)
            var done = false
            defer { done = true; gate.signal() }
            approver.answer = { if way == "a Mac that cannot ask" { throw Unavailable("locked") }; while !done { if gate.wait(timeout: .now() + 0.02) == .success { break } }; throw Refusal() }
            if way == "a watcher" { Thread.detachNewThread { while !done { _ = b.watch(since: nil, seconds: 0, for: 0); usleep(10_000) } }; usleep(50_000) }
            if way == "a phone in use" { Thread.detachNewThread { while !done { _ = try? phone.ask(b, .watch) { $0.idle = 0 }; usleep(10_000) } }; usleep(50_000) }
            for i in 0..<3 {
                XCTAssertNil(b.guestList[0].paused, "\(way) \(i)")
                let (p, id) = try asking(b, "A")
                usleep(150_000); p.close()
                soon { !b.pending.contains { $0.id == id } }
                if way == "a prompt" || way == "a phone in use" { gate.signal() }
                usleep(50_000)
            }
            XCTAssertEqual(try XCTUnwrap(b.guestList[0].paused, way), 900, accuracy: 5)
            XCTAssertEqual(try get("A"), problem(.refused))
        }
    }

    /// A prompt that was up troubled the person, also if Touch ID then ended it. One that never came up did not.
    func testAPromptThatTouchIDEndedCounts() throws {
        for wasUp in [true, false] {
            approver.answer = {}
            let b = try broker()
            try ready(b)
            let before = events(b, "failed").count
            approver.answer = { throw Unavailable("Touch ID: ended.", wasUp: wasUp) }
            for _ in 0..<3 {
                XCTAssertNil(b.guestList[0].paused)
                try asks(1) { XCTAssertEqual(try get("A"), problem(.cannotAsk)) }
            }
            let failed = events(b, "failed").dropFirst(before).map(\.detail)
            if wasUp {
                XCTAssertEqual(try XCTUnwrap(b.guestList[0].paused), 900, accuracy: 5)
                try asks(0) { XCTAssertEqual(try get("A"), problem(.refused)) }
                XCTAssertEqual(failed, Array(repeating: "global/default/A, through \(program): Touch ID: ended.", count: 3))
            } else {
                XCTAssertNil(b.guestList[0].paused)
                XCTAssertEqual(failed, ["a read that nobody was asked about: A"])
            }
        }
    }

    /// It counts with refusals and not past a yes, and is that VM's alone.
    func testAPromptThatTouchIDEndedIsOnlyTheVMs() throws {
        let b = try broker { $0.guests.refused = 0.05 }
        try ready(b); try allow(b, "ci", "A"); reset(b)
        func paused(_ vm: String = "dev") -> Double? { b.guestList.first { $0.name == vm }!.paused }
        func ended(_ line: UInt = #line) throws {
            approver.answer = { throw Unavailable("Touch ID: ended.", wasUp: true) }
            try asks(1, line) { XCTAssertEqual(try get("A"), problem(.cannotAsk), line: line) }
        }
        try ended(); try ended()
        approver.answer = {}
        try asks(1) { XCTAssertEqual(try get("A"), value("1")) }
        reset(b)
        try ended(); XCTAssertNil(paused())
        approver.answer = { throw Refusal() }
        XCTAssertEqual(try get("A"), problem(.refused)); usleep(100_000)
        // The person's own are neither counted nor held up.
        approver.answer = { throw Unavailable("Touch ID: ended.", wasUp: true) }
        for _ in 0..<4 { try asks(1) { XCTAssertThrowsError(try own(b, "A")) { XCTAssertEqual($0 as? WardError, WardError("Touch ID: ended.", .cannotAsk)) } } }
        XCTAssertNil(paused())
        try ended(); XCTAssertEqual(try XCTUnwrap(paused()), 900, accuracy: 5)
        approver.answer = {}
        XCTAssertNil(paused("ci")); try asks(1) { XCTAssertEqual(try get("A", "ci"), value("1")) }
        try asks(1) { try own(b, "A") }
        try asks(0) { XCTAssertEqual(try get("A"), problem(.refused)) }
    }

    /// With a phone that may answer, the request goes on waiting for it, and counts once however often this Mac tries.
    func testAPromptThatTouchIDEndedWaitsForAPhone() throws {
        let b = try broker(), phone = FakePhone()
        try ready(b); try phone.pair(b); reset(b)
        let before = events(b, "failed").count, lock = NSLock()
        var tries = 0
        approver.answer = { let first = lock.withLock { tries += 1; return tries % 2 == 1 }; throw Unavailable("Touch ID: ended.", wasUp: first) }
        func left() throws {
            lock.withLock { tries = 0 }
            let (p, id) = try asking(b, "A")
            soon { lock.withLock { tries } >= 2 }
            p.close(); soon { !b.pending.contains { $0.id == id } }; usleep(50_000)
        }
        try left(); try left(); XCTAssertNil(b.guestList[0].paused)
        let (p, id) = try asking(b, "A")
        soon { lock.withLock { tries } >= 2 }
        try phone.unlock(b, request: id)
        XCTAssertEqual(p.rest(), value("1")); reset(b)
        for _ in 0..<3 { XCTAssertNil(b.guestList[0].paused); try left() }
        XCTAssertEqual(try XCTUnwrap(b.guestList[0].paused), 900, accuracy: 5)
        XCTAssertEqual(events(b, "failed").count - before, 5)
    }

    func testWhatTouchIDsFailuresMean() {
        func wasUp(_ code: LAError.Code, _ couldAsk: Bool) -> Bool? { (TouchApprover.meaning(of: LAError(code), couldAsk: couldAsk) as? Unavailable)?.wasUp }
        for code in [LAError.Code.systemCancel, .biometryLockout, .biometryNotAvailable, .biometryDisconnected] {
            XCTAssertEqual(wasUp(code, true), true); XCTAssertEqual(wasUp(code, false), false)
        }
        for could in [true, false] {
            XCTAssertEqual(wasUp(.notInteractive, could), false)
            for code in [LAError.Code.userCancel, .appCancel, .invalidContext, .authenticationFailed, .userFallback] {
                XCTAssertTrue(TouchApprover.meaning(of: LAError(code), couldAsk: could) is Refusal)
            }
            XCTAssertTrue(TouchApprover.meaning(of: LAError(.biometryNotEnrolled), couldAsk: could) is WardError)
        }
    }

    func testWaitingBehindAnotherVMDoesNotCount() throws {
        let b = try broker { ($0.guests.wait, $0.guests.burst) = (1.2, 1000) }, gate = DispatchSemaphore(value: 0)
        try ready(b); try allow(b, "ci", "A"); reset(b)
        approver.answer = { gate.wait(); throw Refusal() }
        for _ in 0..<3 {
            let p = try connect(); p.ask("A"); soon { self.approver.reasons.last?.contains("VM dev") == true && b.pending.count == 1 }
            for _ in 0..<2 { let q = try connect("ci"); q.ask("A"); usleep(200_000); q.close() }
            p.close(); soon { b.pending.isEmpty }; gate.signal(); usleep(100_000)
            approver.forget()
        }
        approver.answer = {}
        XCTAssertNotNil(b.guestList.first { $0.name == "dev" }!.paused); XCTAssertNil(b.guestList.first { $0.name == "ci" }!.paused)
        XCTAssertEqual(try get("A", "ci"), value("1"))
    }

    func testLimits() throws {
        let b = try broker(prompts: false) { ($0.guests.wait, $0.guests.allConnections) = (1.5, 12) }
        func yes(_ work: @escaping () throws -> Void) throws { let w = waiting(b, work); try b.approve(b.pending.last!.id); try w() }
        try yes { try self.set(b, ["A": "1", "B": "2"]) }; for vm in ["dev", "ci", "x"] { try yes { try self.allow(b, vm, "A", "B") } }; reset(b)
        // Eight at a time, and so many of all VMs.
        var open = try (0..<8).map { _ in try connect() }
        usleep(100_000)
        XCTAssertEqual(try connect().rest(1), problem(.busy))
        open += try (0..<4).map { _ in try connect("ci") }; usleep(100_000)
        XCTAssertEqual(try connect("x").rest(1), problem(.busy))
        open[11].close(); usleep(100_000)
        // Others are served meanwhile.
        let (p, id) = try asking(b, "A", "x")
        try yes { try self.own(b, "A") }
        try b.approve(id); XCTAssertEqual(p.rest(), value("1"))
        open.forEach { $0.close() }; usleep(100_000)
        // None waits longer than it may, nor is there more than one listed of a VM.
        let start = uptime(), many = try (0..<8).map { i in let p = try connect(); p.ask(i % 2 == 0 ? "A" : "B"); return p }
        usleep(300_000); XCTAssertEqual(b.pending.filter { $0.caller.agent == "VM dev" }.count, 1)
        for p in many { XCTAssertEqual(p.rest(), problem(.timedOut)) }
        XCTAssertLessThan(uptime() - start, 3.5)
        // So many requests, then one each two seconds.
        let c = try broker()
        try asks(0) {
            let said = try (0..<33).map { _ in try get("NO") }
            XCTAssertEqual(said.filter { $0 == problem(.notAllowed) }.count, 30); XCTAssertEqual(said.last, problem(.busy))
            XCTAssertEqual(try get("NO", "ci"), problem(.notAllowed))
            usleep(2_000_000); XCTAssertEqual(try get("NO"), problem(.notAllowed)); XCTAssertEqual(try get("NO"), problem(.busy))
        }
        XCTAssertEqual(c.pending, [])
        let d = Guests.Limits(); XCTAssertEqual([d.connections, d.allConnections, d.vms, d.misses], [8, 32, 16, 3]); XCTAssertEqual([d.wait, d.refused, d.gap, d.request, d.reply, d.burst, d.every], [60, 60, 1.5, 5, 10, 30, 2])
    }

    func testARequestEndsWithItsConnection() throws {
        let b = try broker()
        try ready(b)
        let gate = DispatchSemaphore(value: 0)
        approver.answer = { gate.wait(); throw Refusal() }
        let ends: [(Program) -> Void] = [{ $0.close() }, { $0.send(Data("x".utf8)) }]
        for (i, end) in ends.enumerated() {
            let (p, _) = try asking(b, "A"); soon { self.approver.reasons.count == i + 1 }
            let at = uptime(), before = approver.cancelled
            end(p)
            soon(2) { b.pending.isEmpty && self.approver.cancelled > before }
            XCTAssertLessThan(uptime() - at, 2)
            gate.signal()
        }
        approver.answer = {}
        // What connected may be gone, as long as the connection is there.
        let caller = Caller(pid: 999_999, command: "helper", agent: "VM dev")
        let found = try XCTUnwrap(b.guests.find(["A"], of: "dev", on: Connection(fd: -1)))
        XCTAssertEqual(try b.read(found, of: "dev", for: caller) { false }, ["A": "1"])
    }

    func testEveryWayOfFailingHasItsWord() throws {
        let b = try broker(hold: 0.4)
        try ready(b)
        approver.answer = { throw NSError(domain: "a private thing", code: 1) }; XCTAssertEqual(try get("A"), problem(.cannotAsk))
        approver.answer = { throw Unavailable("a private thing") }; XCTAssertEqual(try get("A"), problem(.cannotAsk))
        approver.answer = { usleep(900_000); throw Refusal() }; XCTAssertEqual(try get("A"), problem(.timedOut))
        usleep(700_000)
        approver.answer = { throw Refusal() }; XCTAssertEqual(try get("A"), problem(.refused))
        approver.answer = {}
        try allow(b, "dev", "A"); try b.removeVariable("A", set: "default", space: "global", for: outside)
        try asks(0) { XCTAssertEqual(try get("A"), problem(.unavailable)) }
        XCTAssertEqual(b.guestList[0].permissions.map(\.state), [.missing, .notChecked])
        XCTAssertTrue(events(b, "failed").contains { $0.detail.contains("not there") || $0.detail.contains("a read that nobody was asked about: A") })
    }

    // MARK: what is told

    func testTheLog() throws {
        let b = try broker { $0.guests.log = 1.5 }
        try ready(b)
        for _ in 0..<2 { _ = try get("A") }
        XCTAssertEqual(events(b, "approved").map(\.detail), ["global/default/A for 1 hour, through \(program)"])
        XCTAssertEqual(events(b, "read").map { "\($0.who): \($0.detail) \($0.pid)" }, Array(repeating: "VM dev: global/default/A, through \(program) \(getpid())", count: 2))
        approver.answer = { throw Refusal() }
        XCTAssertEqual(try get("B"), problem(.refused))
        XCTAssertEqual(events(b, "refused").map(\.detail), ["global/default/B, through \(program)"])
        // What nobody was asked about is counted.
        for _ in 0..<5 { _ = try get("B"); _ = try get("NO"); let p = try connect(); p.send(Data("secret stuff\n".utf8)); _ = p.rest() }
        func counted() -> [String] { events(b, "blocked").map { "\($0.who): \($0.detail)" }.sorted() }
        let first = ["VM dev: a bad request", "VM dev: not allowed: NO", "VM dev: refused, as it has to pause: B"]
        XCTAssertEqual(counted(), first)
        soon(4) { counted().count == 6 }
        XCTAssertEqual(counted(), (first + ["VM dev: a bad request, 4 times", "VM dev: not allowed: NO, 4 times", "VM dev: refused, as it has to pause: B, 4 times"]).sorted())
        usleep(2_500_000); XCTAssertEqual(counted().count, 6)
        let all = try String(contentsOf: home.log, encoding: .utf8)
        XCTAssertFalse(all.contains("secret stuff")); XCTAssertFalse(all.contains("\"1\""))
        XCTAssertTrue(events(b, "allowed").contains { $0.who == "zsh" && $0.detail == "VM dev: global/default: A, B" })
    }

    func testWhatIsListed() throws {
        let b = try broker()
        try ready(b); try set(b, ["K": "1"], set: "strict", always: true); try allow(b, "dev", "K", in: "strict"); reset(b)
        func states() -> [String] { b.guestList[0].permissions.map { "\($0.name) \($0.state.rawValue) \($0.always) \($0.asks) \($0.seconds != nil)" } }
        XCTAssertEqual(states(), ["A not checked false false false", "B not checked false false false", "K not checked false true false"])
        XCTAssertEqual(try get("A"), value("1"))
        try asks(0) { XCTAssertEqual(states(), ["A ok false false true", "B not checked false false false", "K not checked false true false"]) }
        _ = try b.unlock(nil, seconds: nil, for: outside)
        XCTAssertEqual(states(), ["A ok false false true", "B ok false false false", "K ok false true false"])
        XCTAssertEqual(b.guestList[0].socket, home.guestSocket("dev"))
        let json = try JSONSerialization.jsonObject(with: JSONEncoder.stable.encode(b.guestList[0])) as! [String: Any]
        XCTAssertEqual(Set(json.keys), ["name", "socket", "permissions"])
        XCTAssertEqual(try Control.answer(Request(.guests), b, outside).guests?.count, 1)
    }

    func testAnUpdateWaitsForApprovalsAndNotForWhatVMsAsk() throws {
        let b = try broker()
        try ready(b)
        XCTAssertTrue(b.isIdle)
        let gate = DispatchSemaphore(value: 0)
        approver.answer = { gate.wait() }
        let (p, _) = try asking(b, "A")
        XCTAssertTrue(b.isIdle)
        gate.signal(); XCTAssertEqual(p.rest(), value("1"))
        XCTAssertFalse(b.isIdle)
        b.lockNow(nil, for: outside); XCTAssertTrue(b.isIdle)
        let mine = waiting(b) { try self.own(b, "A") }
        XCTAssertFalse(b.isIdle); gate.signal(); try mine()
    }

    /// One that takes a while to come up, as a sheet does.
    final class SlowApprover: Approver {
        let inner: FakeApprover, prompt = Prompt(), lock = NSLock()
        private var _up: [String] = [], _stayed = 0
        var up: [String] { lock.withLock { _up } }
        init(_ inner: FakeApprover) { self.inner = inner }
        func begin() { prompt.begin() }
        func cancel() { prompt.cancel() }
        func release(_ spaces: [Space], for device: Device, reason: String) throws -> [String: SymmetricKey] {
            usleep(400_000)
            let down = DispatchSemaphore(value: 0)
            guard prompt.shows({ down.signal() }) else { throw Refusal() }
            defer { prompt.ended() }
            lock.withLock { _up.append(reason) }
            if reason.contains("dev") { down.wait(); throw Refusal() } // Left up until it is taken down.
            return try inner.unwrap(spaces, device: device, key: inner.key)
        }
    }

    func testAPromptNeverStaysUp() throws {
        let setup = try broker(); try ready(setup); try allow(setup, "ci", "A"); try setup.revokeGuest("dev", ["B"], for: outside)
        let slow = SlowApprover(approver), b = try broker(approver: slow)
        // It ends before its prompt is up, which then doesn't come.
        let (p, _) = try asking(b, "A"); usleep(100_000); p.close()
        let t = uptime()
        try own(b, "C"); XCTAssertLessThan(uptime() - t, 2)
        XCTAssertEqual(slow.up.count, 1)
        // And with it up, by a revoke. The next one is not taken down by that.
        let (q, _) = try asking(b, "A"); soon { slow.up.count == 2 }
        try b.revokeGuest("dev", nil, for: outside)
        XCTAssertEqual(try get("A", "ci"), value("1")); XCTAssertEqual(q.rest(), "")
        XCTAssertEqual(slow.up.count, 3)
    }

    // MARK: phones

    /// A phone whose app knows the terms, and one from before.
    func phones(_ b: Broker) throws -> (new: FakePhone, old: FakePhone) {
        let new = FakePhone(), old = FakePhone()
        try new.pair(b, name: "New"); try old.pair(b, name: "Old")
        for (p, id, terms) in [(new, 1, 1), (old, 2, nil)] as [(FakePhone, UInt8, Int?)] {
            _ = try p.ask(b, .push) { ($0.token, $0.app, $0.sandbox, $0.terms) = (Data(repeating: id, count: 32), "io.example.app", true, terms) }
        }
        return (new, old)
    }
    func watch(_ b: Broker, _ p: FakePhone, _ terms: Int?, idle: Double? = nil) throws -> Phone.State { try p.ask(b, .watch) { $0.terms = terms; $0.idle = idle }.state! }
    func answer(_ b: Broker, _ p: FakePhone, _ id: String, _ terms: Int?) throws {
        let o = try p.ask(b, .offer) { $0.request = id; $0.terms = terms }.offer!, sealed = try p.seal(o)
        _ = try p.ask(b, .release) { $0.offer = o.id; $0.sealed = sealed; $0.terms = terms }
    }

    func testWhatAPhoneIsShownAndCanGive() throws {
        let setup = try broker()
        try ready(setup)
        _ = try phones(setup); reset(setup)
        let (new, old) = (FakePhone(), FakePhone())
        try new.pair(setup, name: "N"); try old.pair(setup, name: "O"); reset(setup)
        let b = try broker(prompts: false)
        // A read that opens it for a time.
        var (p, id) = try asking(b, "A")
        var seen = try watch(b, new, 1).pending[0]
        XCTAssertEqual([seen.effect, "\(seen.once)", "\(seen.seconds)", seen.purpose, seen.caller.who], ["hold", "false", "3600.0", "read A from global/default, through \(program)", "VM dev"])
        seen = try watch(b, old, nil).pending[0]
        XCTAssertEqual([seen.effect, "\(seen.once)", seen.purpose], [nil, "true", "read A from global/default, through \(program)"])
        try answer(b, old, id, nil)
        XCTAssertEqual(p.rest(), value("1")); XCTAssertEqual(b.holds, [])
        XCTAssertTrue(events(b, "approved").last!.detail.hasSuffix(", on O"))
        (p, id) = try asking(b, "A")
        _ = try watch(b, new, 1); try answer(b, new, id, nil) // What the offer says counts.
        XCTAssertEqual(p.rest(), value("1")); XCTAssertEqual(b.holds, [])
        (p, id) = try asking(b, "A"); try answer(b, new, id, 1)
        XCTAssertEqual(p.rest(), value("1")); XCTAssertEqual(b.holds.map(\.who), ["VM dev"])
        XCTAssertEqual(events(b, "approved").last!.detail, "global/default/A for 1 hour, through \(program), on N")
        XCTAssertEqual(try get("A"), value("1"))
        // Every paired phone sees that, and can end it.
        for (phone, terms) in [(new, 1), (old, nil)] as [(FakePhone, Int?)] { XCTAssertEqual(try watch(b, phone, terms).holds?.map(\.who), ["VM dev"]) }
        XCTAssertNil(try watch(b, FakePhone(), 1).holds)
        _ = try old.ask(b, .lock); XCTAssertEqual(b.holds, [])

        // Letting a VM read.
        for end in ["yes", "no", "revoked"] {
            let allowing = waiting(b) { try self.allow(b, "dev", "C", always: true) }
            id = b.pending[0].id
            XCTAssertEqual(try watch(b, old, nil).pending, [])
            seen = try watch(b, new, 1).pending[0]
            XCTAssertEqual([seen.effect, "\(seen.once)", seen.purpose], ["permission", "true", "let VM dev read UNTIL REVOKED, asking each time, from global/default: C"])
            let none = WardError("Nothing waits with the id \(id).")
            for f in [{ try self.answer(b, old, id, nil) }, { try self.answer(b, new, id, nil) }, { _ = try old.ask(b, .deny) { $0.request = id } }] as [() throws -> Void] {
                XCTAssertThrowsError(try f()) { XCTAssertEqual($0 as? WardError, none) }
            }
            XCTAssertThrowsError(try old.ask(b, .offer) { $0.request = "none" }) { XCTAssertEqual($0 as? WardError, WardError("Nothing waits with the id none.")) }
            switch end {
            case "yes": try answer(b, new, id, 1); try allowing(); XCTAssertTrue(events(b, "approved").last!.detail.hasSuffix("C, on N"))
            case "no": _ = try new.ask(b, .deny) { $0.request = id; $0.terms = 1 }; XCTAssertThrowsError(try allowing()) { XCTAssertEqual(($0 as? WardError)?.kind, .denied) }
            default:
                let o = try new.ask(b, .offer) { $0.request = id; $0.terms = 1 }.offer!, sealed = try new.seal(o)
                try b.revokeGuest("dev", ["C"], for: outside)
                XCTAssertThrowsError(try new.ask(b, .release) { $0.offer = o.id; $0.sealed = sealed; $0.terms = 1 })
                XCTAssertThrowsError(try allowing()) { XCTAssertEqual($0 as? WardError, Guests.revoked("dev")) }
            }
            XCTAssertEqual(b.guestList[0].permissions.contains { $0.name == "C" }, end != "revoked" , end)
        }
        // One that asks each time is the same for both. Pairing is for neither.
        let again = waiting(b) { try self.allow(b, "dev", "A", always: true) }; try answer(b, new, b.pending[0].id, 1); try again()
        for (phone, terms) in [(new, 1), (old, nil)] as [(FakePhone, Int?)] {
            (p, id) = try asking(b, "A")
            seen = try watch(b, phone, terms).pending[0]; XCTAssertTrue(seen.once); XCTAssertNil(seen.effect)
            try answer(b, phone, id, terms); XCTAssertEqual(p.rest(), value("1")); XCTAssertEqual(b.holds, [])
        }
        let pairing = waiting(b) { try FakePhone().pair(b, name: "More") }
        id = b.pending[0].id
        XCTAssertEqual(try watch(b, new, 1).pending, []); XCTAssertThrowsError(try answer(b, new, id, 1))
        try b.deny(id); XCTAssertThrowsError(try pairing())
        // The person's own are as before for both.
        let mine = waiting(b) { try self.own(b, "A") }
        XCTAssertEqual(try watch(b, old, nil).pending, try watch(b, new, 1).pending); XCTAssertEqual(b.pending[0].effect, "hold")
        try answer(b, old, b.pending[0].id, nil); try mine()
        XCTAssertEqual(b.holds.map(\.who), [nil])
    }

    /// From an app of either kind it is the same no.
    func testANoOnAPhoneHasTheVMPause() throws {
        for terms in [1, nil] as [Int?] {
            let setup = try broker(), phone = FakePhone()
            try ready(setup); try phone.pair(setup); reset(setup)
            let b = try broker(prompts: false), (p, id) = try asking(b, "A")
            _ = try phone.ask(b, .deny) { $0.request = id; $0.terms = terms }
            XCTAssertEqual(p.rest(), problem(.refused))
            XCTAssertEqual(try XCTUnwrap(b.guestList[0].paused), 60, accuracy: 3)
            XCTAssertEqual(try get("B"), problem(.refused)); XCTAssertEqual(b.pending, [])
            XCTAssertEqual(events(b, "refused").last?.detail, "global/default/A, through \(program)")
        }
    }

    func testWhichPhonesAreTold() throws {
        let lock = NSLock()
        var sent: [(UInt8, String)] = []
        func told() -> [String] { lock.withLock { sent.map { "\($0.0) \($0.1)" }.sorted() } }
        push = { to, _, id, _, _ in lock.withLock { sent.append((UInt8(to.token.prefix(2), radix: 16)!, id)) } }
        let setup = try broker()
        try ready(setup); let (new, old) = try phones(setup); reset(setup)
        var b = try broker(prompts: false, tell: 0.5) { ($0.tellActive, $0.tellOthers, $0.guests.gap) = (0.3, 30, 0) }
        func clear() { lock.withLock { sent = [] } }
        func end(_ answers: (() throws -> Void)...) { for p in b.pending { try? b.deny(p.id) }; for a in answers { XCTAssertThrowsError(try a()) }; clear() }

        // An `allow` goes to the phone that shows it, and the other is told of the next request.
        var allowing = waiting(b) { try self.allow(b, "dev", "C") }, first = b.pending[0].id
        soon { told() == ["1 \(first)"] }
        var mine = waiting(b) { try self.own(b, "A") }, second = b.pending[1].id
        soon { told() == ["1 \(first)", "2 \(second)"] }; usleep(400_000); XCTAssertEqual(told().count, 2)
        end(allowing, mine)
        // A VM's, told to both, does not keep back one of the person's own, which is what is then told of.
        var (p, id) = try asking(b, "A")
        usleep(200_000); XCTAssertEqual(told(), [])
        soon { told() == ["1 \(id)", "2 \(id)"] }; clear()
        mine = waiting(b) { try self.own(b, "A") }; second = b.pending[1].id
        soon { told() == ["1 \(second)", "2 \(second)"] }
        // With that one told, a VM's is not.
        clear(); _ = try? b.revokeGuest("dev", ["A"], for: outside); _ = p
        (p, id) = try asking(b, "B"); usleep(900_000); XCTAssertEqual(told(), [])
        end(mine)
        let yes = waiting(b) { try self.allow(b, "dev", "A", "B") }; try b.approve(b.pending[0].id); try yes()

        // An older app in use does not put off the one that can show it. It is told at its own time.
        _ = try watch(b, new, 1); _ = try watch(b, old, nil, idle: 0); clear()
        allowing = waiting(b) { try self.allow(b, "dev", "C") }; first = b.pending[0].id
        usleep(400_000); XCTAssertEqual(told(), [])
        soon(1) { told() == ["1 \(first)"] }
        end(allowing)
        // A phone that came back with an older app, and never said so but by leaving it out.
        _ = try watch(b, new, nil)
        XCTAssertEqual((try JSONSerialization.jsonObject(with: Data(contentsOf: Push.phonesFile(home))) as! [String: [String: Any]]).values.filter { $0["terms"] != nil }.count, 0)
        b = try broker(prompts: false, tell: 0.2)
        allowing = waiting(b) { try self.allow(b, "dev", "C") }
        usleep(900_000); XCTAssertEqual(told(), [])
        // And is back to a newer one, which is known after a restart.
        _ = try watch(b, new, 1); end(allowing)
        b = try broker(tell: 30)
        approver.answer = { throw Unavailable("The lid is closed.") }
        // At once, as this Mac cannot ask. A VM's read waits for its time.
        allowing = waiting(b) { try self.allow(b, "dev", "C") }; first = b.pending[0].id
        soon(2) { told() == ["1 \(first)"] }
        try answer(b, new, first, 1); try allowing(); clear()
        (p, id) = try asking(b, "A"); usleep(700_000); XCTAssertEqual(told(), [])
        try answer(b, old, id, nil); XCTAssertEqual(p.rest(), value("1"))
        // With none that can show it, it fails at once and says what would help.
        _ = try watch(b, new, nil)
        XCTAssertThrowsError(try allow(b, "dev", "C")) { XCTAssertEqual(($0 as? WardError)?.kind, .cannotAsk); XCTAssertTrue("\($0)".contains("open it once")) }
        approver.answer = {}
    }

    func testAWatchReturnsWithEveryStartAndEnd() throws {
        let b = try broker(unlock: 2)
        try ready(b)
        let phone = FakePhone(); try phone.pair(b); reset(b)
        func wakes(_ what: String, _ holds: Int, _ work: @escaping () throws -> Void) throws {
            let at = try watch(b, phone, 1).version, start = uptime()
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { do { try work() } catch { XCTFail("\(what): \(error)") } }
            var s: Phone.State, since = at
            repeat { s = try phone.ask(b, .watch) { $0.since = since; $0.seconds = 5; $0.terms = 1 }.state!; since = s.version } while s.holds?.count != holds && uptime() - start < 5
            XCTAssertEqual(s.holds?.count, holds, what); XCTAssertLessThan(uptime() - start, 4, what)
        }
        let read = { _ = try self.get("A") }
        try wakes("a start", 1, read); try wakes("its time", 0) {}
        try wakes("a start", 1, read); try wakes("an allow", 0) { try self.allow(b, "dev", "B") }
        try wakes("a start", 1, read); try wakes("a revoke", 0) { try b.revokeGuest("dev", ["B"], for: self.outside) }
        try wakes("a start", 1, read); try wakes("a lock", 0) { b.lockNow(nil, for: self.outside) }
    }

    /// The phone app's own tests take this from here.
    func testTheMessagesAsAPhoneGetsThem() throws {
        func json(_ v: some Encodable) throws -> String { String(decoding: try JSONEncoder.stable.encode(v), as: UTF8.self) }
        let since = Date(timeIntervalSince1970: 1_800_000_000), vm = Caller(pid: 7, command: "sshd", agent: "VM dev")
        let read = Pending(id: "1a2b3c4d", caller: vm, purpose: "read GH_TOKEN from global/default, through sshd", spaces: ["global"], once: false, seconds: 3600, since: since, effect: "hold")
        XCTAssertEqual(try json(read), #"{"caller":{"agent":"VM dev","candidates":[],"command":"sshd","pid":7},"effect":"hold","id":"1a2b3c4d","once":false,"purpose":"read GH_TOKEN from global/default, through sshd","seconds":3600,"since":1800000000,"spaces":["global"]}"#)
        let allow = Pending(id: "1a2b3c4d", caller: outside, purpose: "let VM dev read UNTIL REVOKED, each for 1 hour per yes, from global/default: GH_TOKEN", spaces: ["global"], once: true, seconds: 3600, since: since, effect: "permission")
        XCTAssertEqual(try json(allow), #"{"caller":{"candidates":[],"command":"zsh","pid":0},"effect":"permission","id":"1a2b3c4d","once":true,"purpose":"let VM dev read UNTIL REVOKED, each for 1 hour per yes, from global/default: GH_TOKEN","seconds":3600,"since":1800000000,"spaces":["global"]}"#)
        XCTAssertEqual(try json(Hold(what: "global/default/GH_TOKEN", seconds: 2520, space: "global", set: "default", name: "GH_TOKEN", who: "VM dev")),
                       #"{"name":"GH_TOKEN","seconds":2520,"set":"default","space":"global","what":"global/default/GH_TOKEN","who":"VM dev"}"#)
        var ask = Phone.Ask(.watch); ask.terms = 1
        XCTAssertEqual(try json(ask), #"{"kind":"watch","terms":1}"#)
        XCTAssertEqual(Phone.version, "ward-phone-v1")
    }
}

/// VMs on Macs that sync.
final class GuestSyncTests: XCTestCase {
    let cloud = MemoryCloud()
    var code = ""
    private func two() throws -> (Mac, Mac) {
        code = ""; cloud.all = [:]; cloud.down = false
        let a = try Mac("a", cloud, code: &code)
        try a.set(["A": "1", "B": "1"]); try a.set(["S": "1"], "strata")
        let b = try Mac("b", cloud, code: &code)
        try a.openAll(); try b.openAll(); a.sync(); b.sync()
        return (a, b)
    }
    func allow(_ m: Mac, _ name: String, _ space: String = "global") throws { try m.broker.allowGuest("d", [name], in: nil, of: [space], always: false, for: m.who) }
    /// What the socket does, without one: these homes' paths are too long for it.
    func read(_ m: Mac, _ name: String) throws -> String {
        let found = try XCTUnwrap(m.broker.guests.find([name], of: "d", on: Connection(fd: -1)))
        return try m.broker.read(found, of: "d", for: Caller(pid: 0, command: "sshd", agent: "VM dev")) { false }[name]!
    }
    func asks(_ m: Mac, _ n: Int, _ line: UInt = #line, _ body: () throws -> Void) rethrows {
        let before = m.approver.reasons.count
        try body()
        XCTAssertEqual(m.approver.reasons.count - before, n, line: line)
    }

    func testAMacThatWasTakenOutGivesVMsNothing() throws {
        for (name, space) in [("A", "global"), ("S", "strata")] {
            for late in [false, true] {
                let (a, b) = try two()
                try allow(b, name, space); b.lock()
                if late { // Heard of while locked, and seen to be true by the VM's next read.
                    _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = a.broker.whenSynced(); b.sync()
                    XCTAssertTrue(b.home.exists)
                    XCTAssertThrowsError(try read(b, name)) { XCTAssertEqual($0 as? WardError, Broker.erased) }
                } else {
                    XCTAssertEqual(try read(b, name), "1")
                    _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = a.broker.whenSynced(); b.sync()
                }
                XCTAssertFalse(b.home.exists, "\(name) \(late)"); XCTAssertEqual(b.broker.guestList.count, 0); XCTAssertEqual(b.broker.holds, [])
                XCTAssertNil(b.broker.guests.find([name], of: "d", on: Connection(fd: -1)))
                XCTAssertFalse(FileManager.default.fileExists(atPath: b.home.guests.path)); XCTAssertFalse(FileManager.default.fileExists(atPath: b.home.guestFolder.path))
            }
        }
    }

    func testAnApprovalOfAVMDoesNoMoreForSyncing() throws {
        let (a, b) = try two()
        try allow(b, "A"); b.lock(); XCTAssertEqual(try read(b, "A"), "1")
        let c = try Mac("c", cloud, code: &code)
        b.sync(); XCTAssertFalse(b.broker.devices.contains { $0.name == "c" })
        // Taken out and keeping its keys, it carries on.
        _ = try a.openAll(); _ = try a.broker.removeMac("b", keep: true, for: a.who); _ = a.broker.whenSynced(); b.sync()
        try asks(b, 0) { XCTAssertEqual(try read(b, "A"), "1") }
        XCTAssertTrue(b.home.exists); XCTAssertTrue(c.home.exists)
    }

    func testARemovalWithoutProofEndsNoApprovalOfAVM() throws {
        for late in [false, true] {
            let (a, b) = try two()
            try allow(b, "A"); b.lock()
            if !late { XCTAssertEqual(try read(b, "A"), "1") }
            var s = try JSONDecoder.stable.decode(Snapshot.self, from: JSONDecoder.stable.decode(Envelope.self, from: XCTUnwrap(cloud.all["mac-a.json"])).body)
            s.counter += 1; s.removals = [Removal(device: "b", keep: false, proofs: Dictionary(uniqueKeysWithValues: s.spaces.map { ($0.id, Data(repeating: 1, count: 32)) }))]
            let body = try JSONEncoder.stable.encode(s), signer = try a.home.load().sync!.signer
            cloud.all["mac-a.json"] = try JSONEncoder.stable.encode(Envelope(from: "a", body: body, signature: signer.sign(Envelope.signed(body, from: "a"))))
            b.sync()
            try asks(b, late ? 1 : 0) { for _ in 0..<2 { XCTAssertEqual(try read(b, "A"), "1") } }
            b.sync()
            XCTAssertTrue(b.home.exists); XCTAssertEqual(b.broker.holds.map(\.who), ["VM d"]); XCTAssertEqual(b.broker.guestList.count, 1)
        }
    }

    func testOtherMacsAreNotToldWhatVMsMayRead() throws {
        let (a, b) = try two()
        try allow(a, "A"); XCTAssertEqual(try read(a, "A"), "1"); try a.set(["B": "2"]); a.sync(); b.sync()
        let tag = try XCTUnwrap(a.broker.guests.all.first?.permissions.first?.tag).base64EncodedString()
        XCTAssertTrue(try String(contentsOf: a.home.guests, encoding: .utf8).replacingOccurrences(of: "\\/", with: "/").contains(tag))
        XCTAssertFalse(cloud.all.isEmpty)
        for (name, data) in cloud.all {
            var texts = [String(decoding: data, as: UTF8.self)]
            if let e = try? JSONDecoder.stable.decode(Envelope.self, from: data) { texts.append(String(decoding: e.body, as: UTF8.self)) }
            for t in texts.map({ $0.replacingOccurrences(of: "\\/", with: "/") }) { XCTAssertFalse(t.contains(tag) || t.contains("guest"), name) }
        }
        XCTAssertEqual(b.broker.guestList.count, 0)
    }

    func testAPermissionOutlivesItsSpacesKey() throws {
        let (a, b) = try two(), c = try Mac("c", cloud, code: &code)
        for _ in 0..<4 { for m in [a, b, c] { try m.openAll() } }
        try allow(a, "A"); a.lock()
        XCTAssertEqual(try read(a, "A"), "1")
        _ = try a.broker.removeMac("c", keep: false, for: a.who); _ = a.broker.whenSynced(); a.lock()
        try asks(a, 1) { XCTAssertEqual(try read(a, "A"), "1"); XCTAssertEqual(try read(a, "A"), "1") }
        XCTAssertEqual(a.broker.guestList[0].permissions[0].state, .ok)
    }

    /// Two Macs each give a space another key. What was made with the one that loses still counts.
    func testAPermissionUnderAKeyThatLost() throws {
        for byPhone in [false, true] {
            let (a, b) = try two(), c = try Mac("c", cloud, code: &code), phone = WardTests.FakePhone()
            try phone.pair(a.broker)
            for _ in 0..<4 { for m in [a, b, c] { try m.openAll() } }
            cloud.down = true
            _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = try c.broker.removeMac("b", keep: false, for: c.who)
            for m in [a, c] { try allow(m, "A"); m.lock() }
            cloud.down = false
            for m in [a, c, a, c] { m.sync() }
            var lost = 0
            for m in [a, c] {
                let ring = try m.home.load(), former = ring.space(named: "global")!.former ?? [:]
                XCTAssertTrue(former.values.contains { $0.sealed.isEmpty })
                let keys = try m.approver.release(ring.spaces, for: m.approver.device, reason: "x"), space = ring.space(named: "global")!, p = try XCTUnwrap(m.broker.guests.all.first?.permissions.first)
                if Crypto.isGenuine(p, vm: "d", in: space, [space.id: keys[space.id]!]) != true {
                    lost += 1
                    XCTAssertNil(Crypto.isGenuine(p, vm: "d", in: space, [space.id: keys[space.id]!]), "that can't be told yet")
                }
                if byPhone, m === a {
                    // It brings the present key only. Where that does not do, the next read asks.
                    m.approver.answer = { throw Unavailable("locked") }
                    for _ in 0..<2 {
                        var said: Result<String, Error>?
                        let before = Set(m.broker.pending.map(\.id)), done = DispatchSemaphore(value: 0)
                        Thread.detachNewThread { said = Result { try self.read(m, "A") }; done.signal() }
                        for _ in 0..<300 where Set(m.broker.pending.map(\.id)).subtracting(before).isEmpty { usleep(10_000) }
                        let id = try XCTUnwrap(m.broker.pending.first?.id)
                        let o = try phone.ask(m.broker, .offer) { $0.request = id; $0.terms = 1 }.offer!, sealed = try phone.seal(o)
                        _ = try phone.ask(m.broker, .release) { $0.offer = o.id; $0.sealed = sealed; $0.terms = 1 }
                        done.wait()
                        if case .success(let v)? = said { XCTAssertEqual(v, "1"); break }
                        XCTAssertEqual(m.broker.holds, [])
                    }
                    m.approver.answer = {}; m.lock()
                }
                let before = try Data(contentsOf: m.home.keyring)
                try asks(m, 1) { for _ in 0..<3 { XCTAssertEqual(try read(m, "A"), "1") } }
                XCTAssertEqual(try Data(contentsOf: m.home.keyring), before, "a VM's read stores nothing")
                XCTAssertEqual(m.broker.guestList[0].permissions[0].state, .ok)
            }
            XCTAssertEqual(lost, 1)
        }
    }

    func testAnEraseBetweenTheYesAndTheWriting() throws {
        let (a, b) = try two()
        b.lock(); try allow(b, "B"); _ = try read(b, "B")
        b.broker.onPermit = { _ = try? a.broker.removeMac("b", keep: false, for: a.who); _ = a.broker.whenSynced(); b.sync() }
        XCTAssertThrowsError(try allow(b, "A"))
        XCTAssertFalse(b.home.exists)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: b.home.url.path).filter { $0.contains("guest") }, [])
    }
}
