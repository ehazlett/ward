import CryptoKit
import XCTest
@testable import WardCore

/// iCloud, as far as merging goes, and as bad as a test wants it.
final class MemoryCloud: Cloud {
    private let lock = NSLock()
    private var files: [String: Data] = [:]
    var all: [String: Data] { get { lock.withLock { files } } set { lock.withLock { files = newValue } } }
    var down = false, delay = 0.0
    private var _fetches = 0
    var fetches: Int { lock.withLock { _fetches } }
    func fetch() throws -> [String: Data] { lock.withLock { _fetches += 1 }; Thread.sleep(forTimeInterval: delay); if down { throw WardError("iCloud cannot be reached.") }; return all }
    func put(_ name: String, _ data: Data) throws { if down { throw WardError("iCloud cannot be reached.") }; lock.withLock { files[name] = data } }
    func remove(_ names: [String]) throws { if down { throw WardError("iCloud cannot be reached.") }; lock.withLock { names.forEach { files[$0] = nil } } }
}

final class Mac {
    let home = Home(URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("ward-\(UUID().uuidString)"))
    var approver = FakeApprover(), cloud: MemoryCloud
    let who = Caller(pid: 0, command: "test")
    private(set) var broker: Broker!

    /// The first Mac, or with a code, one that joins.
    init(_ name: String, _ cloud: MemoryCloud, code: inout String) throws {
        self.cloud = cloud
        (approver.device.id, approver.device.name) = (name, name)
        if code.isEmpty {
            code = try Broker.setUp(home: home, device: approver.device)
            try restart()
            try broker.startSync(for: who)
        } else {
            try Broker.join(home: home, cloud: cloud, code: code, device: approver.device)
            try restart()
        }
        sync()
    }
    deinit { try? FileManager.default.removeItem(at: home.url) }
    func restart() throws { broker = try Broker(home: home, approver: approver, cloud: cloud) }

    @discardableResult func sync() -> [String] { broker.exchange(); return broker.whenSynced() }
    func set(_ v: [String: String], _ space: String = "global", set: String = "default", always: Bool? = nil) throws {
        _ = try broker.setVariables(v, set: set, space: space, always: always, for: who); _ = broker.whenSynced()
    }
    func get(_ space: String = "global", set: String = "default") throws -> [String: String] {
        try broker.variables(set: set, in: space, for: who, purpose: "x")
    }
    func openAll() throws { sync(); for s in broker.spaces { _ = try broker.unlock(s.name, seconds: 60, for: who) }; sync() }
    /// Of a Mac that was taken out: opening it is what erases it.
    func openAllOrErased() throws { sync(); if home.exists { XCTAssertThrowsError(try get()) } }
    func lock() { broker.lockNow(nil, for: who) }
    /// Everything as a person sees it, secrets too.
    func view() throws -> [String: String] {
        var out: [String: String] = [:]
        for (item, space) in broker.items {
            let value = item.kind == .env ? try get(space, set: item.name).sorted { $0.key < $1.key }.map { "\($0)=\($1)" }.joined(separator: ",") : item.publicKey!.base64EncodedString()
            XCTAssertNil(out["\(space)/\(item.kind)/\(item.name)"], "two of one name")
            out["\(space)/\(item.kind)/\(item.name)"] = "\(item.always) \(value)"
        }
        return out
    }
}

final class SyncTests: XCTestCase {
    let cloud = MemoryCloud()
    var code = ""

    func two() throws -> (Mac, Mac) {
        code = ""
        let a = try Mac("a", cloud, code: &code)
        try a.set(["A": "1", "B": "1"]); try a.set(["S": "1"], "strata")
        let b = try Mac("b", cloud, code: &code)
        try a.openAll(); try b.openAll(); a.sync(); b.sync()
        XCTAssertEqual(a.sync() + b.sync(), [])
        return (a, b)
    }
    func testSharedSetsAreTheSameOnEveryMac() throws {
        let (a, b) = try two()
        func shift(_ m: Mac, _ n: String, _ how: Broker.Shift, always: Bool? = nil) throws { _ = try m.broker.shift([n], in: nil, of: ["global"], how, always: always, for: m.who); _ = m.broker.whenSynced() }
        func same(_ line: UInt = #line) throws {
            for _ in 0..<3 { try a.openAll(); try b.openAll() }
            XCTAssertEqual(try a.view(), try b.view(), line: line)
            XCTAssertEqual(a.sync() + b.sync(), [], line: line)
        }
        func format() throws -> Int { struct F: Decodable { var format: Int }; return try cloud.fetch().values.map { try JSONDecoder.stable.decode(F.self, from: $0).format }.max()! }
        XCTAssertEqual(try format(), 1)
        try shift(a, "A", .into("one"), always: true)
        XCTAssertEqual(try format(), 1)
        try shift(a, "A", .into("two"))
        XCTAssertEqual(try format(), 3) // An older Ward says to update it.
        try same()
        XCTAssertEqual(try b.get(set: "two"), ["A": "1"])
        XCTAssertEqual(b.broker.items.first { $0.item.name == "one" }?.item.always, true)

        // At once: a new value on one, another set on the other. Both stay.
        try a.set(["A": "2"], set: "two"); try shift(b, "A", .into("three"))
        try same()
        for s in ["one", "two", "three"] { XCTAssertEqual(try a.get(set: s), ["A": "2"], s) }
        // And the other way round, as which of the two versions is merged into which depends on who was later.
        try shift(a, "A", .into("four")); try b.set(["A": "3"], set: "two")
        try same()
        for s in ["one", "two", "three", "four"] { XCTAssertEqual(try b.get(set: s), ["A": "3"], s) }
        try b.set(["A": "4"], set: "two"); try b.set(["A": "5"], set: "two"); try shift(a, "A", .into("five"))
        try same()
        for s in ["one", "four", "five"] { XCTAssertEqual(try b.get(set: s), ["A": "5"], s) }
        // At once: the last one out of a set, and another into it. The set is back as it was, and still asks.
        try shift(a, "B", .into("strict"), always: true); try same()
        try a.set(["C": "3", "D": "4"]); try shift(a, "C", .into("cs")); try same()
        try shift(a, "B", .outOf("strict")); try shift(b, "C", .into("strict"))
        try same()
        XCTAssertEqual(try b.get(set: "strict"), ["B": "1", "C": "3"])
        XCTAssertEqual(a.broker.items.first { $0.item.name == "strict" }?.item.always, true)
        // At once into two different sets: it is in one place or in both, and the same on both.
        try shift(a, "C", .into("x")); try shift(b, "C", .into("y")); try same()
        XCTAssertEqual(try a.get(set: "cs"), ["C": "3"])
    }

    // MARK: approvals of one key or variable

    /// A program in a space, for which it is not another's.
    func within(_ space: String) -> Caller { Caller(pid: 0, command: "test", space: space, candidates: [space]) }
    /// A read with an unlock or an approval, and how often it asked.
    func read(_ m: Mac, _ one: String? = nil, _ set: String = "default", for who: Caller? = nil) throws -> [String: String] {
        try m.broker.variables(set: set, in: nil, for: who ?? m.who, purpose: "x", names: one.map { [$0] })
    }
    func sign(_ m: Mac, _ key: Data) throws { _ = try m.broker.sign(Data("x".utf8), with: key, flags: 0, for: m.who) }
    func asks(_ m: Mac, _ n: Int, _ line: UInt = #line, _ body: () throws -> Void) rethrows {
        let before = m.approver.reasons.count
        try body()
        XCTAssertEqual(m.approver.reasons.count - before, n, line: line)
    }
    /// Runs it on another thread, and returns once it waits, with a way to its result.
    func waiting<T>(_ m: Mac, _ work: @escaping () throws -> T) -> () throws -> T {
        var result: Result<T, Error>?
        let done = DispatchSemaphore(value: 0), before = m.broker.pending.count
        Thread.detachNewThread { result = Result(catching: work); done.signal() }
        for _ in 0..<300 where m.broker.pending.count <= before { Thread.sleep(forTimeInterval: 0.01) }
        return { guard done.wait(timeout: .now() + 10) == .success else { throw WardError("It still waits.") }; return try result!.get() }
    }
    func isMeanwhile(_ body: @autoclosure () throws -> Void, _ name: String = "", _ line: UInt = #line) {
        XCTAssertThrowsError(try body(), name, line: line) { XCTAssertEqual($0 as? WardError, Broker.changedSince, name, line: line) }
    }

    /// What another Mac does to variables while the person here is asked.
    func testWhatChangesWhileAPersonIsAskedIsNotGiven() throws {
        let (a, b) = try two()
        try a.set(["V": "1"], set: "one"); b.sync()
        func shift(_ n: String, _ how: Broker.Shift, always: Bool? = nil) throws { _ = try a.broker.shift([n], in: nil, of: ["global"], how, always: always, for: a.who); _ = a.broker.whenSynced() }
        func always(_ on: Bool, _ set: String = "default") throws { _ = try a.broker.setAlways(on, name: set, kind: .env, space: "global", for: a.who); _ = a.broker.whenSynced() }
        func remove(_ n: String) throws { try a.broker.removeVariable(n, set: "default", space: "global", for: a.who); _ = a.broker.whenSynced() }
        // The change, whether the approval of what the person saw may stay, and how it is undone.
        let changes: [(String, set: String, stays: Bool, () throws -> Void, () throws -> Void)] = [
            ("added", "default", true, { try a.set(["N": "1"]) }, { try remove("N") }),
            ("always", "default", false, { try always(true) }, { try always(false) }),
            ("removed", "default", false, { try remove("A") }, { try a.set(["A": "1"]) }),
            ("out of the set", "default", false, { try shift("A", .into("s")) }, { try shift("A", .outOf("s")) }),
            ("also in a strict set", "one", false, { try shift("V", .into("strict"), always: true) }, { try shift("V", .outOf("strict")) }),
        ]
        for (name, set, stays, change, undo) in changes {
            for undone in [false, true] {
                b.lock(); b.sync()
                var left = true
                let done = DispatchSemaphore(value: 0) // The request fails at the first change, before the rest is done.
                b.approver.answer = {
                    guard left else { return }
                    left = false
                    defer { done.signal() }
                    try change(); b.sync()
                    if undone { try undo(); b.sync() }
                }
                // Gone again before the yes, what was added is not missed.
                if stays, undone { XCTAssertEqual(try read(b, nil, set), ["A": "1", "B": "1"]) }
                else { isMeanwhile(_ = try read(b, nil, set), "\(name), undone: \(undone)") }
                XCTAssertEqual(done.wait(timeout: .now() + 10), .success)
                b.approver.answer = {}
                XCTAssertEqual(b.broker.holds.isEmpty, !stays, name)
                if !stays || !undone { try asks(b, 1) { _ = try read(b, nil, set) } }
                if !undone { try undo() }
            }
        }
        // For once is checked against what was shown too.
        b.lock(); b.sync()
        b.approver.answer = { b.approver.answer = {}; try a.set(["N": "1"]); b.sync() }
        isMeanwhile(_ = try b.broker.variables(set: "default", in: nil, for: b.who, purpose: "x", once: true))
    }

    func testAKeyThatChangesWhileAPersonIsAskedIsNotUsed() throws {
        let (a, b) = try two(), wire = try key()
        try addKey(a, "k", wire); b.sync()
        let pub = a.broker.items.first { $0.item.kind == .ssh }!.item.publicKey!
        let phone = WardTests.FakePhone(); try phone.pair(b.broker); try b.openAll(); a.sync()
        func always(_ on: Bool) throws { _ = try a.broker.setAlways(on, name: "k", kind: .ssh, space: "global", for: a.who); _ = a.broker.whenSynced() }
        let changes: [(String, () throws -> Void, () throws -> Void)] = [
            ("always", { try always(true) }, { try always(false) }),
            ("removed", { try a.broker.remove("k", kind: .ssh, space: "global", for: a.who); _ = a.broker.whenSynced() }, { try self.addKey(a, "k", wire) }),
        ]
        for (name, change, undo) in changes {
            for undone in [false, true] {
                for way in ["here", "phone", "unlock"] {
                    let why = "\(name), undone: \(undone), \(way)"
                    b.lock(); b.sync()
                    let gate = DispatchSemaphore(value: 0)
                    b.approver.answer = { gate.wait() }
                    let one = waiting(b) { try self.sign(b, pub) }, two = waiting(b) { try self.sign(b, pub) }, id = b.broker.pending[0].id
                    let offer = try phone.ask(b.broker, .offer) { $0.request = way == "phone" ? id : nil }.offer!, sealed = try phone.seal(offer)
                    try change(); b.sync()
                    if undone { try undo(); b.sync() }
                    if way == "here" { gate.signal() }
                    else if way == "phone" { XCTAssertThrowsError(try phone.ask(b.broker, .release) { $0.offer = offer.id; $0.sealed = sealed }, why); gate.signal() }
                    else { _ = try phone.ask(b.broker, .release) { $0.offer = offer.id; $0.sealed = sealed }; gate.signal() }
                    isMeanwhile(try one(), why); isMeanwhile(try two(), why)
                    b.approver.answer = {}
                    XCTAssertEqual(b.broker.holds, [], why)
                    if !undone { try undo(); b.sync() }
                    b.lock()
                    try asks(b, 1) { try sign(b, pub); try sign(b, pub) }
                    // And one that lasts ends with the change, for good.
                    try change(); b.sync(); XCTAssertEqual(b.broker.holds, [], why)
                    try undo(); b.sync(); try asks(b, 1) { try sign(b, pub) }
                }
            }
        }
    }

    func testAnApprovalEndsWithAnotherMacsChange() throws {
        let (a, b) = try two()
        b.lock()
        _ = try read(b, "A"); _ = try read(b, "B")
        try a.broker.removeVariable("A", set: "default", space: "global", for: a.who); _ = a.broker.whenSynced(); b.sync()
        XCTAssertEqual(b.broker.holds.map(\.what), ["global/default/B"])
        try a.set(["A": "1", "B": "new"]); b.sync()
        try asks(b, 0) { XCTAssertEqual(try read(b, "B"), ["B": "new"]) }
        try asks(b, 1) { XCTAssertEqual(try read(b, "A"), ["A": "1"]) }
        // The space gets another key when a Mac is taken out.
        let c = try Mac("c", cloud, code: &code)
        try settle(a, b, c); b.lock()
        _ = try read(b); XCTAssertFalse(b.broker.holds.isEmpty)
        _ = try a.broker.removeMac("c", keep: false, for: a.who); _ = a.broker.whenSynced(); b.sync()
        XCTAssertEqual(b.broker.holds, [])
        try asks(b, 1) { XCTAssertEqual(try read(b), ["A": "1", "B": "new"]); _ = try read(b) }
    }

    /// Both make a space of one name. `first` is the Mac whose one stays.
    func apart(_ a: Mac, _ b: Mac) throws -> (first: Mac, second: Mac) {
        cloud.down = true
        try a.set(["X": "1"], "sylo", set: "made"); try b.set(["X": "1"], "sylo", set: "made")
        let ids = try [a, b].map { try $0.home.load().space(named: "sylo")!.id }
        return ids[0] < ids[1] ? (a, b) : (b, a)
    }

    func testASpaceMadeTwiceIsReadAsOneAndItsApprovalsEnd() throws {
        let (a, b) = try two(), (first, second) = try apart(a, b), who = within("sylo")
        try first.set(["A": "first", "S": "same"], "sylo"); try second.set(["B": "second", "S": "same"], "sylo")
        cloud.down = false
        for m in [a, b, a] { m.lock(); m.sync() }
        let all = ["A": "first", "B": "second", "S": "same"]
        XCTAssertEqual(try read(a, nil, for: who).filter { all[$0.key] != nil }, all)
        XCTAssertEqual(a.broker.holds.filter { $0.space == "sylo" }.map(\.name), ["A", "S"]) // What was moved asks once more.
        try asks(a, 1) { for _ in 0..<2 { XCTAssertEqual(try read(a, nil, for: who).filter { all[$0.key] != nil }, all) } }
        // One that both have: that of the space that stays is still approved.
        try asks(b, 1) { for _ in 0..<2 { XCTAssertEqual(try read(b, "S", for: who), ["S": "same"]) } }
    }

    func several(_ m: Mac, _ names: [String], _ set: String = "default", for who: Caller? = nil, once: Bool = false) throws -> [String: String] {
        try m.broker.variables(set: set, in: nil, for: who ?? m.who, purpose: "SHOW them", once: once, names: names)
    }

    /// Two spaces of one name are one place to the person, with the names of both.
    func testSeveralOfASpaceMadeTwiceAreReadAsOfOne() throws {
        for once in [false, true] {
            cloud.all = [:]; cloud.down = false
            let (a, b) = try two(), (first, second) = try apart(a, b), who = within("sylo")
            try first.set(["M": "first", "S": first === a ? "a" : "b"], "sylo"); try second.set(["N": "second", "S": second === a ? "a" : "b"], "sylo")
            cloud.down = false
            for m in [a, b, a] { m.lock(); m.sync() }
            for m in [a, b] {
                try asks(m, 1) { XCTAssertEqual(try several(m, ["S", "N", "M"], for: who, once: once), ["M": "first", "N": "second", "S": "b"]) }
                XCTAssertTrue(m.approver.reasons.last!.hasPrefix(once ? "use S, N, M of sylo/default just this once, for " : "open S, N, M of sylo/default to your programs for 1 hour, for "), m.approver.reasons.last!)
                XCTAssertEqual(try read(m, "S", for: who), ["S": "b"]) // The same as by itself.
            }
            // The next round empties iCloud: what a read still has to write would be in its way.
            for m in [a, b] { _ = m.broker.whenSynced() }
        }
    }

    /// That is not the same as one of them not being there.
    func testSeveralOfASpaceThatCannotBeOpenedYet() throws {
        let (_, b) = try two()
        cloud.down = true
        var ring = try b.home.load()
        let i = try XCTUnwrap(ring.spaces.firstIndex { $0.name == "strata" })
        XCTAssertNotNil(ring.spaces[i].wraps.removeValue(forKey: "b"))
        try b.home.save(ring); try b.restart()
        try asks(b, 0) {
            XCTAssertThrowsError(try several(b, ["A", "S"], for: within("strata"))) {
                XCTAssertEqual($0 as? WardError, WardError("strata was made on another Mac, which has not let this one open it yet. Unlock it there."))
            }
        }
    }

    /// What another Mac does to one of them while the person here is asked for several.
    func testSeveralFailWhenAnotherMacChangesOne() throws {
        let (a, b) = try two(), phone = WardTests.FakePhone()
        try phone.pair(b.broker); try b.openAll(); a.sync()
        func shift(_ how: Broker.Shift, always: Bool? = nil) throws { _ = try a.broker.shift(["A"], in: nil, of: ["global"], how, always: always, for: a.who); _ = a.broker.whenSynced() }
        func always(_ on: Bool) throws { _ = try a.broker.setAlways(on, name: "default", kind: .env, space: "global", for: a.who); _ = a.broker.whenSynced() }
        let changes: [(String, () throws -> Void, () throws -> Void)] = [
            ("always", { try always(true) }, { try always(false) }),
            ("removed", { try a.broker.removeVariable("A", set: "default", space: "global", for: a.who); _ = a.broker.whenSynced() }, { try a.set(["A": "1"]) }),
            ("out of the set", { try shift(.into("s")) }, { try shift(.outOf("s")) }),
        ]
        for (name, change, undo) in changes { for undone in [false, true] { for byPhone in [false, true] {
            let why = "\(name), undone: \(undone), by phone: \(byPhone)", gate = DispatchSemaphore(value: 0)
            b.lock(); b.sync()
            b.approver.answer = { gate.wait() }
            let w = waiting(b) { try self.several(b, ["B", "A"]) }, id = b.broker.pending[0].id
            let offer = try phone.ask(b.broker, .offer) { $0.request = id; $0.terms = 2 }.offer!, sealed = try phone.seal(offer)
            try change(); b.sync()
            if undone { try undo(); b.sync() }
            if byPhone { XCTAssertThrowsError(try phone.ask(b.broker, .release) { $0.offer = offer.id; $0.sealed = sealed; $0.terms = 2 }, why) }
            gate.signal()
            isMeanwhile(_ = try w(), why)
            b.approver.answer = {}
            XCTAssertEqual(b.broker.holds, [], why)
            if !undone { try undo(); b.sync() }
        } } }
        // For this once: all of them, or none.
        b.lock(); b.sync()
        b.approver.answer = { b.approver.answer = {}; try a.broker.removeVariable("A", set: "default", space: "global", for: a.who); _ = a.broker.whenSynced(); b.sync() }
        XCTAssertThrowsError(try several(b, ["B", "A"], once: true)) { XCTAssertEqual(($0 as? WardError)?.kind, .notFound) }
    }

    /// As above, where the other Mac moves one to another space that the person asking can read too.
    func testSeveralFailWhenAnotherMacMovesOne() throws {
        let (a, b) = try two(), who = within("strata")
        func move(_ to: String, of from: String) throws { _ = try a.broker.shift(["A"], in: nil, of: [from], .space(to), always: nil, for: a.who); _ = a.broker.whenSynced() }
        for undone in [false, true] {
            b.lock(); b.sync()
            var left = true
            let done = DispatchSemaphore(value: 0) // The request fails at the first change, before the rest is done.
            b.approver.answer = {
                guard left else { return }
                left = false
                defer { done.signal() }
                try move("strata", of: "global"); b.sync()
                if undone { try move("global", of: "strata"); b.sync() }
            }
            isMeanwhile(_ = try several(b, ["B", "A"], for: who), "undone: \(undone)")
            XCTAssertEqual(done.wait(timeout: .now() + 10), .success)
            XCTAssertEqual(b.broker.holds, []); b.approver.answer = {}
            try asks(b, 1) { XCTAssertEqual(try several(b, ["B", "A"], for: who), ["A": "1", "B": "1"]) }
            XCTAssertTrue(b.approver.reasons.last!.hasPrefix(undone ? "open B, A of global/default to" : "open A of strata/default and B of global/default to"), b.approver.reasons.last!)
            if !undone { try move("global", of: "strata"); b.sync() }
        }
    }

    /// The space is open and not one yet, and only one of the two has the set.
    func testASetMovedByItsReadIsGiven() throws {
        for stays in [true, false] {
            for online in [true, false] {
                cloud.all = [:]; cloud.down = false
                let (a, b) = try two(), (first, second) = try apart(a, b), who = within("sylo")
                try (stays ? first : second).set(["ONLY": "1"], "sylo", set: "only")
                cloud.down = false
                for m in [a, b, a] { m.lock(); m.sync() }
                for m in [a, b] {
                    cloud.down = !online
                    _ = try m.broker.unlock("sylo", seconds: 60, for: who)
                    try asks(m, 0) { XCTAssertEqual(try read(m, nil, "only", for: who), ["ONLY": "1"], "stays: \(stays), online: \(online)") }
                    XCTAssertEqual(try read(m, "ONLY", "only", for: who), ["ONLY": "1"])
                    _ = m.broker.whenSynced()
                    cloud.down = false
                }
            }
        }
    }

    /// Each then gives the spaces another key, and one of the two loses, with what is sealed with it.
    func testAKeyStillOpensAfterTwoTakeAMacOutAtOnce() throws {
        let (a, b) = try two(), c = try Mac("c", cloud, code: &code)
        try addKey(a, "k", key())
        try settle(a, b, c)
        let pub = a.broker.items.first { $0.item.kind == .ssh }!.item.publicKey!
        cloud.down = true
        _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = try c.broker.removeMac("b", keep: false, for: c.who)
        a.lock(); c.lock()
        cloud.down = false
        for m in [a, c, a, c] { m.sync() }
        for m in [a, c] {
            try asks(m, 1) { for _ in 0..<4 { XCTAssertNoThrow(try sign(m, pub), m.approver.device.id); m.sync() } }
            XCTAssertEqual(m.broker.unlocked, [:])
        }
    }

    /// As with a yes that brought too few keys, or a record that was changed.
    func testAnApprovalThatOpensNothingEnds() throws {
        let (a, b) = try two()
        try addKey(a, "k", key()); b.sync()
        let pub = a.broker.items.first { $0.item.kind == .ssh }!.item.publicKey!
        var ring = try a.home.load()
        for i in ring.items.indices { ring.items[i].sealed[20] ^= 1 }
        try a.home.save(ring); try a.restart()
        for _ in 0..<2 {
            try asks(a, 1) { XCTAssertThrowsError(try sign(a, pub)) }
            try asks(a, 1) { XCTAssertThrowsError(try read(a, "A")) }
        }
        XCTAssertEqual(a.broker.holds, [])
    }

    func testAReadHasTheValueThatCountsWhileAChangeWaits() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["A": "a"]); try b.set(["B": "fromB"])
        a.lock()
        _ = try read(a) // Approved before the other's change is known.
        cloud.down = false
        b.sync(); a.sync()
        let changes: [() throws -> Void] = [{ try a.set(["A": "2"]) }, { try a.broker.removeVariable("A", set: "default", space: "global", for: a.who) }]
        for change in changes {
            let gate = DispatchSemaphore(value: 0)
            a.approver.answer = { gate.wait(); throw Refusal() }
            let before = try a.home.load(), answer = waiting(a, change)
            XCTAssertEqual(before.sync!.others.count, 1)
            try asks(a, 0) { XCTAssertEqual(try read(a), ["A": "a", "B": "fromB"]) }
            XCTAssertEqual(try a.home.load(), before, "nothing is stored")
            gate.signal()
            XCTAssertThrowsError(try answer())
        }
        a.approver.answer = {}
        try asks(a, 0) { XCTAssertEqual(try read(a), ["A": "a", "B": "fromB"]) }
        XCTAssertEqual(try a.home.load().sync!.others.count, 0)
    }

    func testAnApprovalLetsNobodyInAndCombinesNothing() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["A": "a"]); try b.set(["B": "b"])
        a.lock()
        _ = try read(a, "A")
        cloud.down = false
        b.sync()
        let c = try Mac("c", cloud, code: &code)
        a.sync(); a.sync()
        XCTAssertEqual(a.broker.holds.map(\.what), ["global/default/A"])
        XCTAssertFalse(a.broker.devices.contains { $0.name == "c" })
        XCTAssertTrue(a.broker.syncProblems.contains { $0.contains("Unlock the global space") })
        XCTAssertEqual(try a.home.load().sync!.others.count, 1)
        _ = try a.broker.unlock(nil, seconds: 60, for: a.who); a.sync()
        XCTAssertTrue(a.broker.devices.contains { $0.name == "c" })
        XCTAssertEqual(try a.home.load().sync!.others.count, 0)
        XCTAssertTrue(c.home.exists)
    }

    func testAnApprovalIsEnoughToSeeThatThisMacWasTakenOut() throws {
        for late in [false, true] {
            cloud.all = [:]
            let (a, b) = try two()
            b.lock()
            if !late { _ = try read(b, "A") }
            _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = a.broker.whenSynced()
            b.sync()
            if late { // Known while locked, and proven by the next yes, which gives nothing out.
                XCTAssertTrue(b.home.exists)
                let waits = waiting(b) { try self.read(b, "A") }
                XCTAssertThrowsError(try waits()) { XCTAssertEqual($0 as? WardError, Broker.erased) }
            }
            XCTAssertFalse(b.home.exists, "late: \(late)")
            XCTAssertThrowsError(try read(b, "A"))
        }
    }

    func testErasingFailsWhatWaits() throws {
        let (a, b) = try two(), gate = DispatchSemaphore(value: 0)
        b.lock()
        _ = try read(b, "A")
        b.approver.answer = { gate.wait() }
        let use = waiting(b) { _ = try self.read(b, "B") }, once = waiting(b) { _ = try b.broker.variables(set: "default", in: nil, for: b.who, purpose: "x", once: true) }
        _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = a.broker.whenSynced()
        b.sync(); gate.signal()
        for answer in [use, once] { XCTAssertThrowsError(try answer()) { XCTAssertEqual($0 as? WardError, Broker.erased) } }
        XCTAssertEqual(b.broker.holds, [])
    }

    func testAMacThatKeepsItsKeysLeavesWithAnUnlock() throws {
        let (a, b) = try two()
        b.lock()
        _ = try read(b, "A")
        _ = try a.broker.removeMac("b", keep: true, for: a.who); _ = a.broker.whenSynced()
        b.sync()
        XCTAssertTrue(b.broker.syncs)
        let fetches = cloud.fetches
        try asks(b, 0) { for _ in 0..<5 { XCTAssertEqual(try read(b, "A"), ["A": "1"]) } }
        try asks(b, 1) { XCTAssertEqual(try read(b, "B"), ["B": "1"]) }
        Thread.sleep(forTimeInterval: 0.3); _ = b.broker.whenSynced()
        XCTAssertEqual(cloud.fetches, fetches)
        _ = try b.broker.unlock(nil, seconds: 60, for: b.who); b.sync()
        XCTAssertFalse(b.broker.syncs); XCTAssertEqual(try b.get(), ["A": "1", "B": "1"])
    }

    /// As above, with changes of two Macs that the read combines.
    func testAMacThatKeepsItsKeysStartsNoExchangeByCombining() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["A": "a"]); try b.set(["B": "b"])
        b.lock()
        _ = try read(b)
        cloud.down = false
        a.sync(); b.sync()
        XCTAssertEqual(try b.home.load().sync!.others.count, 1)
        _ = try a.broker.removeMac("b", keep: true, for: a.who); _ = a.broker.whenSynced()
        b.sync()
        XCTAssertNotNil(try b.home.load().sync!.leaving)
        let fetches = cloud.fetches
        try asks(b, 0) { for _ in 0..<3 { XCTAssertEqual(try read(b), ["A": "a", "B": "b"]) } }
        Thread.sleep(forTimeInterval: 0.3); _ = b.broker.whenSynced()
        XCTAssertEqual(cloud.fetches, fetches)
        XCTAssertTrue(b.broker.syncs)
        _ = try b.broker.unlock(nil, seconds: 60, for: b.who); b.sync()
        XCTAssertFalse(b.broker.syncs); XCTAssertEqual(try b.get(), ["A": "a", "B": "b"])
    }

    /// The same when a sign-in combines them. On a Mac that still syncs, that is published at once.
    func testASignInThatCombinesTellsTheOthersUnlessThisMacWasTakenOut() throws {
        for out in [false, true] {
            cloud.all = [:]
            let (a, b) = try two()
            try addKey(a, "k", key()); b.sync()
            let pub = a.broker.items.first { $0.item.kind == .ssh }!.item.publicKey!
            cloud.down = true
            try a.set(["A": "a"]); try b.set(["B": "b"])
            b.lock()
            try sign(b, pub)
            cloud.down = false
            a.sync(); b.sync()
            if out { _ = try a.broker.removeMac("b", keep: true, for: a.who); _ = a.broker.whenSynced(); b.sync() }
            XCTAssertEqual(try b.home.load().sync!.leaving != nil, out)
            XCTAssertEqual(try b.home.load().sync!.others.count, 1)
            let fetches = cloud.fetches
            try asks(b, 0) { try sign(b, pub) }
            Thread.sleep(forTimeInterval: 0.3); _ = b.broker.whenSynced()
            XCTAssertEqual(try b.home.load().sync!.others.count, 0)
            XCTAssertEqual(cloud.fetches, fetches + (out ? 0 : 1))
            if out { continue }
            let ids = try snapshot("b").items.map(\.item.id)
            XCTAssertEqual(ids.count, Set(ids).count) // One version of the set, not two.
        }
    }

    /// The same with more than one waiting: neither the one that gets the yes nor another goes on.
    func testVariablesThatChangeWhileSeveralAskAreNotGiven() throws {
        let (a, b) = try two()
        let phone = WardTests.FakePhone(); try phone.pair(b.broker); try b.openAll(); a.sync()
        func always(_ on: Bool) throws { _ = try a.broker.setAlways(on, name: "default", kind: .env, space: "global", for: a.who); _ = a.broker.whenSynced() }
        func remove(_ n: String) throws { try a.broker.removeVariable(n, set: "default", space: "global", for: a.who); _ = a.broker.whenSynced() }
        let changes: [(String, grows: Bool, () throws -> Void, () throws -> Void)] = [
            ("added", true, { try a.set(["N": "1"]) }, { try remove("N") }),
            ("always", false, { try always(true) }, { try always(false) }),
            ("removed", false, { try remove("A") }, { try a.set(["A": "1"]) }),
        ]
        for (name, grows, change, undo) in changes {
            for undone in grows ? [false] : [false, true] {
                for way in ["here", "phone", "unlock"] {
                    let why = "\(name), undone: \(undone), \(way)", gate = DispatchSemaphore(value: 0)
                    b.lock(); b.sync()
                    b.approver.answer = { gate.wait() }
                    let one = waiting(b) { _ = try self.read(b) }, two = waiting(b) { _ = try self.read(b) }, id = b.broker.pending[0].id
                    let offer = try phone.ask(b.broker, .offer) { $0.request = way == "phone" ? id : nil }.offer!, sealed = try phone.seal(offer)
                    try change(); b.sync()
                    if undone { try undo(); b.sync() }
                    if way != "here" {
                        let yes = { _ = try phone.ask(b.broker, .release) { $0.offer = offer.id; $0.sealed = sealed } }
                        if way == "phone", !grows { XCTAssertThrowsError(try yes(), why) } else { try yes() }
                    }
                    b.approver.answer = {}
                    for _ in 0..<2 { gate.signal() }
                    isMeanwhile(try one(), why); isMeanwhile(try two(), why)
                    if !grows { XCTAssertEqual(b.broker.holds, [], why) }
                    if !undone { try undo(); b.sync() }
                    b.lock()
                    try asks(b, 1) { for _ in 0..<2 { XCTAssertEqual(try read(b), ["A": "1", "B": "1"], why) } }
                }
            }
        }
    }

    func testAnApprovalSeesThatARemovalIsFalse() throws {
        for late in [false, true] {
            cloud.all = [:]
            let (a, b) = try two()
            b.lock()
            if !late { _ = try read(b, "A") }
            var s = try snapshot("a")
            s.counter += 1; s.removals = [Removal(device: "b", keep: false, proofs: Dictionary(uniqueKeysWithValues: s.spaces.map { ($0.id, Data(repeating: 1, count: 32)) }))]
            let body = try JSONEncoder.stable.encode(s), signer = try a.home.load().sync!.signer
            cloud.all["mac-a.json"] = try JSONEncoder.stable.encode(Envelope(from: "a", body: body, signature: signer.sign(Envelope.signed(body, from: "a"))))
            let said = b.sync()
            XCTAssertEqual(try b.home.load().sync!.leaving != nil, late)
            if !late { XCTAssertTrue(said.contains { $0.contains("without proof") }, "\(said)") }
            try asks(b, late ? 1 : 0) { XCTAssertEqual(try read(b, "A"), ["A": "1"]) }
            b.sync()
            XCTAssertTrue(b.home.exists); XCTAssertNil(try b.home.load().sync!.leaving); XCTAssertEqual(b.broker.unlocked, [:])
            let was = try snapshot("b").counter
            try b.set(["B": "2"]); XCTAssertGreaterThan(try snapshot("b").counter, was)
        }
    }

    /// Until nothing is left to tell.
    func settle(_ macs: Mac...) throws { try settle(macs) }
    func settle(_ macs: [Mac]) throws { for _ in 0..<4 { for m in macs { try m.openAll() } } }
    func key() throws -> Data {
        var w = WireWriter()
        let k = Curve25519.Signing.PrivateKey(), pub = k.publicKey.rawRepresentation
        w.string("ssh-ed25519"); w.string(pub); w.string(k.rawRepresentation + pub); w.string("test")
        return w.data
    }
    func addKey(_ m: Mac, _ name: String, _ wire: Data, _ space: String = "global") throws {
        _ = try m.broker.addKey(name: name, wire: wire, space: space, always: false, for: m.who); _ = m.broker.whenSynced()
    }

    // MARK: merging

    func testAMacThatJoinsHasEverythingAndTheFirstStillOpens() throws {
        let (a, b) = try two()
        XCTAssertEqual(try b.view(), try a.view())
        XCTAssertEqual(try b.get("strata"), ["S": "1"])
        XCTAssertEqual(Set(a.broker.devices.map(\.name)), ["a", "b", "Recovery code"])
        try a.restart(); try b.restart()
        XCTAssertEqual(try a.get(), ["A": "1", "B": "1"])
        XCTAssertEqual(try b.get(), ["A": "1", "B": "1"])
    }

    func testChangesArriveWhileLocked() throws {
        let (a, b) = try two()
        try b.restart()
        try a.set(["A": "2"]); try addKey(a, "git", key())
        let asked = b.approver.reasons.count
        XCTAssertEqual(b.sync(), [])
        XCTAssertEqual(b.broker.items.count, 3)
        XCTAssertEqual(b.approver.reasons.count, asked)
        XCTAssertEqual(try b.get(), ["A": "2", "B": "1"])
    }

    func testBothChangeDifferentThingsWhileApart() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["A": "a"]); try a.set(["N": "a"], "strata", set: "new")
        try b.set(["B": "b", "C": "b"]); try b.set(["S": "b"], "strata")
        cloud.down = false
        try settle(a, b)
        for m in [a, b] {
            XCTAssertEqual(try m.get(), ["A": "a", "B": "b", "C": "b"])
            XCTAssertEqual(try m.get("strata"), ["S": "b"]); XCTAssertEqual(try m.get("strata", set: "new"), ["N": "a"])
        }
    }

    func testApartChangesToOneSetAreCombinedOnFirstUse() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["A": "a"]); try b.set(["C": "b"])
        cloud.down = false
        a.lock(); b.lock(); a.sync(); b.sync(); a.sync()
        XCTAssertEqual(try a.get(), ["A": "a", "B": "1", "C": "b"])
        XCTAssertEqual(try b.get(), ["A": "a", "B": "1", "C": "b"])
    }

    func testBothChangeTheSameVariable() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["A": "a"]); try b.set(["A": "b"])
        cloud.down = false
        try settle(a, b)
        XCTAssertEqual(try a.get(), try b.get())
        XCTAssertEqual(try a.get()["A"], "b") // Of two made at the same count, the greater device's.
        for m in [a, b] { // And both say so, whichever of them combined the two.
            XCTAssertEqual(m.broker.clashes, ["A in global/default was changed on two Macs at once. What b did was kept, and not what a did. Set it again to settle it."])
            XCTAssertEqual(m.broker.log(last: 100).filter { $0.event == "clash" }.count, 1)
            XCTAssertEqual(try Control.answer(Request(.status), m.broker, m.who).status?.sync, m.broker.clashes)
        }
        try a.set(["A": "b"]); try settle(a, b) // Saying it is right as it is will do.
        for m in [a, b] { XCTAssertEqual(m.broker.clashes, []) }
        try a.set(["A": "after"]); try settle(a, b)
        XCTAssertEqual(try b.get()["A"], "after") // One made knowing of the other always wins,
        XCTAssertEqual(a.broker.clashes + b.broker.clashes, []) // and is no clash.
    }

    func testOnlyARealClashIsReported() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["A": "same", "N": "a"]); try b.set(["A": "same", "B": "b"])
        cloud.down = false
        try settle(a, b)
        XCTAssertEqual(a.broker.clashes + b.broker.clashes, [])
        cloud.down = true
        try a.broker.removeVariable("A", set: "default", space: "global", for: a.who); try b.set(["A": "kept?"])
        cloud.down = false
        try settle(a, b)
        for m in [a, b] { XCTAssertEqual(m.broker.clashes.count, 1); XCTAssertTrue(m.broker.clashes[0].hasPrefix("A in")) } // Removing it is a change too.
        XCTAssertEqual(try a.get(), try b.get())
    }

    func testAlwaysAndAVariableChangedApartBothHold() throws {
        let (a, b) = try two()
        cloud.down = true
        _ = try a.broker.setAlways(true, name: "default", kind: .env, space: "global", for: a.who); try b.set(["A": "b"])
        cloud.down = false
        a.lock(); b.lock(); a.sync(); b.sync(); a.sync()
        for m in [a, b] { XCTAssertTrue(m.broker.items.first { $0.space == "global" }!.item.always) } // Before it can be combined, too.
        try settle(a, b)
        for m in [a, b] { XCTAssertTrue(m.broker.items.first { $0.space == "global" }!.item.always); XCTAssertEqual(try m.get()["A"], "b") }
    }

    func testRemovedStaysRemoved() throws {
        let (a, b) = try two()
        try a.broker.remove("default", kind: .env, space: "global", for: a.who); _ = a.broker.whenSynced()
        try settle(b, a)
        for m in [a, b] { XCTAssertEqual(m.broker.items.map(\.space), ["strata"]) }
        try b.set(["New": "1"]); try settle(a, b) // The name can be used again.
        XCTAssertEqual(try a.get(), ["New": "1"])
        try a.broker.removeVariable("S", set: "default", space: "strata", for: a.who)
        try settle(b, a)
        XCTAssertEqual(b.broker.items.count, 1)
    }

    func testAVariableRemovedOnOneAndAnotherChangedOnTheOther() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.broker.removeVariable("A", set: "default", space: "global", for: a.who); try b.set(["B": "b"])
        cloud.down = false
        try settle(a, b)
        for m in [a, b] { XCTAssertEqual(try m.get(), ["B": "b"]) }
    }

    func testRemovedOnOneAndChangedOnTheOtherIsKept() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.broker.remove("default", kind: .env, space: "global", for: a.who); try b.set(["B": "b"])
        cloud.down = false
        try settle(a, b)
        for m in [a, b] { XCTAssertEqual(try m.get(), ["A": "1", "B": "b"]) }
        try a.broker.remove("default", kind: .env, space: "global", for: a.who); _ = a.broker.whenSynced()
        try settle(b, a)
        XCTAssertEqual(b.broker.items.count, 1)
    }

    func testOneSpaceMadeOnBoth() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["X": "a", "Y": "a"], "sylo"); try b.set(["Z": "b"], "sylo"); try b.set(["Q": "b"], "sylo", set: "only-b")
        cloud.down = false
        a.lock(); b.lock(); a.sync(); b.sync(); a.sync()
        for m in [a, b] { // Usable before anything was combined.
            XCTAssertEqual(m.broker.spaces.filter { $0.name == "sylo" }.count, 1)
            XCTAssertEqual(try m.get("sylo"), ["X": "a", "Y": "a", "Z": "b"])
        }
        try settle(a, b)
        XCTAssertEqual(try a.view(), try b.view())
        XCTAssertEqual(a.broker.items.count, 4)
        try a.set(["X": "2"], "sylo"); try settle(b, a)
        XCTAssertEqual(try b.get("sylo"), ["X": "2", "Y": "a", "Z": "b"])
    }

    func testKeysOfOneNameAddedOnBoth() throws {
        let (a, b) = try two(), same = try key()
        cloud.down = true
        try addKey(a, "git", key()); try addKey(b, "git", key())
        try addKey(a, "same", same); try addKey(b, "same", same)
        cloud.down = false
        try settle(a, b)
        XCTAssertEqual(try a.view(), try b.view())
        let names = a.broker.items.filter { $0.item.kind == .ssh }.map(\.item.name).sorted()
        XCTAssertEqual(names.count, 3); XCTAssertEqual(names[0], "git"); XCTAssertTrue(names[1].hasPrefix("git-")); XCTAssertEqual(names[2], "same")
        for m in [a, b] { for k in m.broker.sshKeys(for: m.who) { XCTAssertNoThrow(try m.broker.sign(Data([1]), with: k.publicKey!, flags: 0, for: m.who)) } }
    }

    func testARenamedKeyIsRenamedOnTheOtherMac() throws {
        let (a, b) = try two()
        func rename(_ m: Mac, _ n: String, _ to: String) throws { _ = try m.broker.renameKey(n, to: to, space: "global", for: m.who); _ = m.broker.whenSynced() }
        func keys(_ m: Mac) -> [String] { m.broker.items.filter { $0.item.kind == .ssh }.map(\.item.name).sorted() }
        try addKey(a, "git", key()); try addKey(a, "two", key()); try settle(a, b)
        // Seen while locked.
        b.lock(); let asked = b.approver.reasons.count
        try rename(a, "git", "github"); b.sync()
        XCTAssertEqual(keys(b), ["github", "two"]); XCTAssertEqual(b.approver.reasons.count, asked)
        try settle(a, b)
        // Renamed on one while changed on the other, and given two names at once.
        cloud.down = true
        try rename(a, "github", "work"); _ = try b.broker.setAlways(true, name: "github", kind: .ssh, space: "global", for: b.who)
        try rename(a, "two", "a2"); try rename(b, "two", "b2")
        cloud.down = false
        try settle(a, b)
        XCTAssertEqual(try a.view(), try b.view())
        XCTAssertEqual(keys(a).count, 2); XCTAssertTrue(keys(a).contains("work")); XCTAssertTrue(keys(a).contains("a2") != keys(a).contains("b2"))
        XCTAssertTrue(a.broker.items.first { $0.item.name == "work" }!.item.always)
        // Two keys given one name apart: both stay.
        cloud.down = true
        try rename(a, "work", "same"); try addKey(b, "same", key())
        cloud.down = false
        try settle(a, b)
        XCTAssertEqual(try a.view(), try b.view()); XCTAssertEqual(keys(a).count, 3); XCTAssertEqual(keys(a).filter { $0.hasPrefix("same") }.count, 2)
        for m in [a, b] { for k in m.broker.sshKeys(for: m.who) { XCTAssertNoThrow(try m.broker.sign(Data([1]), with: k.publicKey!, flags: 0, for: m.who)) } }
    }

    func testASpaceMadeBeforeAnotherMacWasKnownOpensThereLater() throws {
        code = ""
        let a = try Mac("a", cloud, code: &code)
        let b = try Mac("b", cloud, code: &code)
        try a.restart()
        cloud.down = true
        try a.set(["A": "1"], "strata") // a has not heard of b.
        cloud.down = false
        a.lock(); a.sync(); b.sync()
        XCTAssertThrowsError(try b.get("strata")) { XCTAssertTrue("\($0)".contains("has not let this one"), "\($0)") }
        XCTAssertNoThrow(try b.broker.unlock(nil, seconds: 60, for: Caller(pid: 0, command: "x", space: "strata", candidates: ["strata"])))
        try settle(a, b)
        XCTAssertEqual(try b.get("strata"), ["A": "1"])
    }

    func testNothingIsPublishedWithoutNews() throws {
        let (a, b) = try two()
        try a.set(["A": "2"]); try settle(a, b)
        let before = cloud.all
        for _ in 0..<5 { a.sync(); b.sync() }
        XCTAssertEqual(cloud.all, before)
    }

    /// Three Macs do things at random, apart and together. In the end they agree, and nothing that
    /// was changed last and never removed is missing.
    func testAnythingInAnyOrderEndsTheSame() throws {
        let from = ProcessInfo.processInfo.environment["WARD_SEED"].flatMap(Int.init) ?? 0 // For a longer run.
        for seed in from..<from + 12 {
            var r = Seeded(state: UInt64(seed) &* 0x9E3779B97F4A7C15 &+ 1)
            cloud.all = [:]; code = ""
            let a = try Mac("a", cloud, code: &code)
            let macs = [a, try Mac("b", cloud, code: &code), try Mac("c", cloud, code: &code)]
            try settle(macs)
            for step in 0..<40 {
                let m = macs.randomElement(using: &r)!, space = ["global", "s", "t"].randomElement(using: &r)!, set = ["x", "y"].randomElement(using: &r)!
                cloud.down = Bool.random(using: &r)
                let known = m.broker.items.filter { $0.space == space && $0.item.name == set }
                do {
                    switch Int.random(in: 0..<10, using: &r) {
                    case 0..<4: try m.set([["A", "B", "C"].randomElement(using: &r)!: "\(m.approver.device.id)\(step)"], space, set: set)
                    case 4: if !known.isEmpty { try m.broker.remove(set, kind: .env, space: space, for: m.who) }
                    case 5: if let v = known.first?.item.variables.first { try m.broker.removeVariable(v, set: set, space: space, for: m.who) }
                    case 6: if !known.isEmpty { _ = try m.broker.setAlways(Bool.random(using: &r), name: set, kind: .env, space: space, for: m.who) }
                    case 7: m.lock(); m.sync()
                    case 8: try m.restart(); m.sync()
                    default: m.sync()
                    }
                } catch let e as WardError where e.message.contains("has not let this one") || e.message.contains("There is no") || e.message.contains("is gone") {}
                _ = m.broker.whenSynced()
            }
            cloud.down = false
            try settle(macs)
            let views = try macs.map { try $0.view() }
            XCTAssertEqual(views[0], views[1], "seed \(seed)"); XCTAssertEqual(views[1], views[2], "seed \(seed)")
            for m in macs { XCTAssertEqual(m.sync(), [], "seed \(seed)"); XCTAssertEqual(try m.home.load().sync!.others, [], "seed \(seed)") }
            let before = cloud.all
            for m in macs { m.sync() }
            XCTAssertEqual(cloud.all, before, "seed \(seed): still talking")
        }
    }

    // MARK: whoever can write to iCloud

    func testAnOldFilePutBackIsRefused() throws {
        let (a, b) = try two()
        try addKey(a, "gone", key()); try settle(b, a)
        let old = cloud.all["mac-a.json"]!
        try a.broker.remove("gone", kind: .ssh, space: "global", for: a.who); _ = a.broker.whenSynced()
        XCTAssertEqual(b.sync(), [])
        cloud.all["mac-a.json"] = old
        XCTAssertTrue(b.sync().first?.contains("old file") == true)
        XCTAssertFalse(b.broker.items.contains { $0.item.name == "gone" })
        try b.restart()
        XCTAssertTrue(b.sync().first?.contains("old file") == true) // Remembered.
        a.sync() // Puts its own right.
        XCTAssertEqual(b.sync(), [])
    }

    func testMissingDamagedAndAlteredFilesChangeNothing() throws {
        let (a, b) = try two(), items = b.broker.items.map(\.item), good = cloud.all["mac-a.json"]!
        cloud.all["mac-a.json"] = nil
        XCTAssertEqual(b.sync(), [])
        for bad in [Data(), Data("{}".utf8), good.prefix(good.count / 2)] {
            cloud.all["mac-a.json"] = bad
            XCTAssertTrue(b.sync().first?.contains("damaged") == true)
        }
        var e = try JSONDecoder.stable.decode(Envelope.self, from: good)
        var s = try JSONDecoder.stable.decode(Snapshot.self, from: e.body)
        s.counter += 1; s.items = []; s.removed = Dictionary(uniqueKeysWithValues: items.map { ($0.id, ["a": s.clock]) })
        e.body = try JSONEncoder.stable.encode(s)
        cloud.all["mac-a.json"] = try JSONEncoder.stable.encode(e)
        XCTAssertTrue(b.sync().first?.contains("changed by something else") == true)
        e.format = Envelope.format + 1
        cloud.all["mac-a.json"] = try JSONEncoder.stable.encode(e)
        XCTAssertTrue(b.sync().first?.contains("newer Ward") == true)
        cloud.all = [:]
        XCTAssertEqual(b.sync(), [])
        XCTAssertEqual(b.broker.items.map(\.item), items)
        XCTAssertNotNil(cloud.all["mac-b.json"]) // And its own is put back.
        a.sync(); XCTAssertNotNil(cloud.all["mac-a.json"])
    }

    func testADeviceAddedByHandGetsNoKey() throws {
        let (a, _) = try two()
        let evil = P256.Signing.PrivateKey(), unwraps = P256.KeyAgreement.PrivateKey()
        var s = try JSONDecoder.stable.decode(Snapshot.self, from: JSONDecoder.stable.decode(Envelope.self, from: cloud.all["mac-a.json"]!).body)
        s.from = "evil"; s.counter = 1
        s.devices.append(Device(id: "evil", name: "Evil", kind: .touchID, publicKey: unwraps.publicKey.x963Representation, handle: nil, added: Date(), signer: evil.publicKey.x963Representation))
        let body = try JSONEncoder.stable.encode(s)
        cloud.all["mac-evil.json"] = try JSONEncoder.stable.encode(Envelope(from: "evil", body: body, signature: evil.signature(for: Envelope.signed(body, from: "evil")).rawRepresentation))
        a.lock()
        XCTAssertTrue(a.sync().first?.contains("Unlock the global space") == true)
        try a.openAll()
        XCTAssertTrue(a.sync().first?.contains("was not let in") == true)
        try a.set(["A": "1"], "newer")
        XCTAssertFalse(a.broker.devices.contains { $0.id == "evil" })
        XCTAssertTrue(try a.home.load().spaces.allSatisfy { $0.wraps["evil"] == nil })
        // Nor does it keep others from joining.
        XCTAssertEqual(try Mac("c", cloud, code: &code).view(), try a.view())
    }

    func testAnotherKeyringsFileIsNotMixedIn() throws {
        let (a, _) = try two(), other = MemoryCloud()
        var code = ""
        _ = try Mac("z", other, code: &code)
        cloud.all["mac-z.json"] = other.all["mac-z.json"]
        XCTAssertTrue(a.sync().first?.contains("another keyring") == true)
    }

    func testStatusDoesNotWaitForICloud() throws {
        let (a, _) = try two()
        cloud.delay = 2
        a.broker.exchange()
        let begun = Date()
        _ = try Control.answer(Request(.status), a.broker, a.who)
        XCTAssertLessThan(Date().timeIntervalSince(begun), 1)
        cloud.delay = 0
        _ = a.broker.whenSynced()
    }

    func testNoSecretIsPublishedNorTheKeyThatSigns() throws {
        let (a, b) = try two()
        try a.set(["TOKEN": "hunter2-secret"]); try settle(a, b)
        let signer = try a.home.load().sync!.signer.handle
        for d in cloud.all.values {
            let body = try JSONDecoder.stable.decode(Envelope.self, from: d).body
            for secret in [Data("hunter2".utf8), Data("hunter2-secret".utf8).base64EncodedData(), signer.base64EncodedData()] { XCTAssertNil(body.range(of: secret)) }
        }
    }

    // MARK: devices

    func testJoiningNeedsTheRightCode() throws {
        _ = try two()
        var wrong = Crypto.newRecoveryCode()
        XCTAssertThrowsError(try Mac("c", cloud, code: &wrong))
        XCTAssertThrowsError(try Mac("c", MemoryCloud(), code: &code)) // Nothing there.
    }

    func testASecondMacCannotStartOverTheFirst() throws {
        _ = try two()
        var none = ""
        XCTAssertThrowsError(try Mac("c", cloud, code: &none)) { XCTAssertTrue("\($0)".contains("Join it")) }
    }

    func testRecoveringOneMacLeavesTheOther() throws {
        let (a, b) = try two()
        let next = FakeApprover()
        (next.device.id, next.device.name) = ("b2", "b2")
        try Broker.recover(home: b.home, code: code, device: next.device)
        b.approver = next
        try b.restart(); b.sync()
        try settle(a, b)
        XCTAssertEqual(Set(a.broker.devices.map(\.id)).subtracting(["a", "b2"]).count, 1) // The recovery code. The old b is gone,
        XCTAssertTrue(try a.home.load().spaces.allSatisfy { $0.wraps["b"] == nil && $0.wraps["b2"] != nil })
        try a.set(["A": "a"]); try b.set(["B": "b"]); try settle(a, b)
        XCTAssertEqual(try a.get(), ["A": "a", "B": "b"]); XCTAssertEqual(try b.get(), ["A": "a", "B": "b"])
        XCTAssertEqual(a.sync(), []) // and its file, still there, is no trouble.
    }

    func testAKeyringPutBackFromACopyCatchesUp() throws {
        let (a, b) = try two(), copy = try Data(contentsOf: b.home.keyring)
        try b.set(["B": "new"]); try settle(a, b)
        try a.broker.removeVariable("A", set: "default", space: "global", for: a.who); try settle(a, b)
        try copy.write(to: b.home.keyring)
        try b.restart()
        try settle(b, a)
        for m in [a, b] { XCTAssertEqual(try m.get(), ["B": "new"]) }
        try b.set(["C": "3"]); try settle(a, b)
        XCTAssertEqual(try a.get(), ["B": "new", "C": "3"])
        XCTAssertEqual(a.sync() + b.sync(), [])
    }

    func testABackupFromAMacThatSyncsAddsAnother() throws {
        let (a, b) = try two(), c = FakeApprover()
        (c.device.id, c.device.name) = ("c", "c")
        try b.set(["B": "later"])
        let home = Home(a.home.url.appendingPathComponent("restored"))
        try Broker.recover(a.home.load(), home: home, code: code, device: c.device, elsewhere: true)
        let broker = try Broker(home: home, approver: c, cloud: cloud)
        _ = try broker.unlock("global", seconds: 60, for: a.who); broker.exchange(); XCTAssertEqual(broker.whenSynced(), [])
        try settle(a, b); broker.exchange(); _ = broker.whenSynced()
        XCTAssertEqual(try broker.variables(set: "default", in: nil, for: a.who, purpose: "x"), ["A": "1", "B": "later"])
        XCTAssertEqual(Set(a.broker.devices.map(\.id)).intersection(["a", "b", "c"]), ["a", "b", "c"])
    }

    func testAPhonePairedOrUnpairedOnOneIsSoOnTheOther() throws {
        let (a, b) = try two(), phone = P256.KeyAgreement.PrivateKey()
        b.lock()
        var ask = Phone.Ask(.pair)
        (ask.key, ask.name) = (phone.publicKey.x963Representation, "iPhone")
        _ = try a.broker.answer(ask, pid: 0); _ = a.broker.whenSynced()
        XCTAssertTrue(b.sync().first?.contains("iPhone was let in") == true) // Not before its tag was checked.
        XCTAssertFalse(b.broker.devices.contains { $0.kind == .phone })
        try settle(b, a)
        ask.kind = .offer
        XCTAssertEqual(try b.broker.answer(ask, pid: 0).offer?.spaces.count, 2)
        try b.broker.unpair("iPhone", for: b.who); _ = b.broker.whenSynced()
        a.lock(); a.sync()
        XCTAssertThrowsError(try a.broker.answer(ask, pid: 0)) // At once, though a is locked.
        try settle(a, b)
        for m in [a, b] { XCTAssertFalse(m.broker.devices.contains { $0.kind == .phone }); XCTAssertEqual(m.sync(), []) }
    }

    func testWhatHasNotSettledIsNotCalledMissing() throws {
        let (a, b) = try two()
        cloud.down = true
        try a.set(["X": "a"]); try b.set(["Y": "b"])
        cloud.down = false
        a.lock(); b.lock(); a.sync(); b.sync(); a.sync()
        for m in [a, b] { // Before anything is read, which is what combines them.
            XCTAssertFalse(try m.home.load().sync!.others.isEmpty)
            for v in ["X", "Y"] { XCTAssertNoThrow(try m.broker.list(v, set: "default", space: "global"), v) }
        }
        for (m, v) in [(a, "X"), (b, "Y")] {
            XCTAssertEqual(try m.broker.variables(set: "default", in: nil, for: m.who, purpose: "x", names: [v == "X" ? "Y" : "X"]).count, 1)
        }
        for m in [a, b] { for v in ["X", "Y"] {
            m.lock()
            XCTAssertEqual(try m.broker.variables(set: "default", in: nil, for: m.who, purpose: "x", names: [v]).count, 1)
        } }
        // A space that this Mac cannot open yet.
        cloud.down = true; b.sync()
        var ring = try b.home.load()
        let i = try XCTUnwrap(ring.spaces.firstIndex { $0.name == "strata" })
        XCTAssertNotNil(ring.spaces[i].wraps.removeValue(forKey: "b"))
        try b.home.save(ring); try b.restart()
        for space in ["strata", nil] {
            let who = Caller(pid: 0, command: "x", space: "strata", candidates: ["strata"])
            XCTAssertNoThrow(try b.broker.list("S", set: "default", space: "strata"))
            XCTAssertThrowsError(try b.broker.variables(set: "default", in: space, for: who, purpose: "x", names: ["S"])) { XCTAssertEqual(($0 as? WardError)?.kind, .other) }
        }
    }

    // MARK: taking a Mac out

    func snapshot(_ name: String) throws -> Snapshot {
        try JSONDecoder.stable.decode(Snapshot.self, from: JSONDecoder.stable.decode(Envelope.self, from: XCTUnwrap(cloud.all["mac-\(name).json"])).body)
    }
    /// Every key a Mac can get from its keyring.
    func keys(_ m: Mac) throws -> [String: SymmetricKey] { try m.approver.release(m.home.load().spaces, for: m.approver.device, reason: "test") }

    func testAMacTakenOutCannotOpenWhatComesAfterAndErasesItsKeys() throws {
        let (a, b) = try two()
        try a.set(["A": "2"]) // So that there are copies to erase.
        b.sync(); try b.openAll(); b.lock()
        let old = try keys(b), before = try a.view()
        let gone = try a.broker.removeMac("B", keep: false, for: a.who); _ = a.broker.whenSynced()
        XCTAssertEqual(gone.items.count, 2); XCTAssertEqual(gone.device.id, "b")
        XCTAssertTrue(a.approver.reasons.last!.contains("REMOVE b from syncing and ERASE"))
        try a.set(["NEW": "secret"])
        XCTAssertNil(cloud.all["mac-b.json"])
        let s = try snapshot("a")
        for space in s.spaces {
            XCTAssertNil(space.wraps["b"]); XCTAssertFalse(Crypto.isKey(old[space.id]!, of: space))
            XCTAssertTrue(Crypto.older(space, old[space.id]!).isEmpty)
        }
        for v in s.items { XCTAssertThrowsError(try Crypto.open(v.item, space: s.spaces.first { $0.id == v.item.space }!, key: old[v.item.space]!)) }
        // Nothing here opens with the old key either, copies included.
        let copies = Copies.all(a.home)
        XCTAssertFalse(copies.isEmpty)
        for c in copies { XCTAssertTrue(try a.home.load(c.file).spaces.allSatisfy { !Crypto.isKey(old[$0.id]!, of: $0) && $0.wraps["b"] == nil }) }

        var ended = false
        b.broker.onErase = { ended = true }
        XCTAssertTrue(b.sync().first?.contains("erased the next time something is approved or unlocked here") == true)
        XCTAssertTrue(b.home.exists); XCTAssertFalse(ended)
        try b.restart(); b.broker.onErase = { ended = true }
        XCTAssertThrowsError(try b.get()) { XCTAssertTrue("\($0)".contains("erased")) }
        XCTAssertTrue(ended); XCTAssertFalse(b.home.exists)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: b.home.url.path).filter { $0.contains("keyring") || $0 == "copies" }, [])
        XCTAssertThrowsError(try b.set(["X": "1"])); b.sync()
        XCTAssertFalse(b.home.exists); XCTAssertNil(cloud.all["mac-b.json"])

        try a.restart()
        XCTAssertEqual(a.sync(), [])
        XCTAssertEqual(try a.get(), ["A": "2", "B": "1", "NEW": "secret"])
        XCTAssertEqual(try a.view()["strata/env/default"], before["strata/env/default"])
        XCTAssertEqual(try Mac("c", cloud, code: &code).view(), try a.view())
    }

    func testAnUnlockedMacErasesAtOnce() throws {
        let (a, b) = try two()
        _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = a.broker.whenSynced()
        b.sync()
        XCTAssertFalse(b.home.exists)
    }

    func testAMacTakenOutMayKeepItsKeysByItself() throws {
        let (a, b) = try two()
        cloud.down = true; try b.set(["B": "b"]); cloud.down = false
        b.broker.lockNow("global", for: b.who)
        _ = try a.broker.removeMac("b", keep: true, for: a.who); _ = a.broker.whenSynced()
        b.sync()
        XCTAssertEqual(Array(b.broker.unlocked.keys), ["strata"])
        XCTAssertTrue(b.broker.syncs) // Not without the global key.
        try b.openAll()
        XCTAssertFalse(b.broker.syncs)
        XCTAssertEqual(Set(b.broker.devices.map(\.name)), ["b", "Recovery code"])
        try a.set(["A": "a"]); try b.set(["N": "b"], "own")
        XCTAssertEqual(try b.get(), ["A": "1", "B": "b"]); XCTAssertEqual(try a.get(), ["A": "a", "B": "1"])
        XCTAssertNil(cloud.all["mac-b.json"]); XCTAssertFalse(a.broker.spaces.contains { $0.name == "own" })
        try b.restart(); XCTAssertEqual(try b.get("own"), ["N": "b"])
        XCTAssertNoThrow(try Broker.open(b.home.load(), code: code))
    }

    func testAThirdMacCarriesOnWithTheNewKeys() throws {
        let (a, b) = try two(), c = try Mac("c", cloud, code: &code)
        try settle(a, b, c)
        let old = try keys(b)
        cloud.down = true
        try c.set(["C": "c"]); try c.set(["S": "c"], "strata")
        c.lock(); cloud.down = false
        _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = a.broker.whenSynced()
        try a.set(["A": "a"])
        c.sync(); a.sync() // While c is locked.
        for m in [a, c] { // The new keys hold, and lead to the old ones without anybody's help.
            for s in try m.home.load().spaces {
                XCTAssertEqual(s.generation, 1); XCTAssertFalse(Crypto.isKey(old[s.id]!, of: s))
                for c in Copies.all(m.home) { XCTAssertFalse(try Crypto.isKey(old[s.id]!, of: XCTUnwrap(m.home.load(c.file).space(id: s.id)))) }
                XCTAssertNil(s.wraps["b"]); XCTAssertEqual(s.former?.values.contains { $0.sealed.isEmpty }, false)
            }
        }
        XCTAssertEqual(try c.get(), ["A": "a", "B": "1", "C": "c"]); XCTAssertEqual(try a.get("strata"), ["S": "c"])
        try settle(a, c)
        XCTAssertEqual(try a.view(), try c.view())
        XCTAssertEqual(Set(c.broker.devices.map(\.name)), ["a", "c", "Recovery code"])
        for m in [a, c] {
            XCTAssertEqual(m.sync(), [])
            let ring = try m.home.load(), keys = try keys(m)
            for i in ring.items { XCTAssertNoThrow(try Crypto.openNow(i, space: ring.space(id: i.space)!, key: keys[i.space]!)) }
        }
        try c.restart(); try a.restart(); XCTAssertEqual(try a.view(), try c.view())
    }

    func testTwoMacsEachTakeOneOutAtOnce() throws {
        let (a, b) = try two(), c = try Mac("c", cloud, code: &code)
        try settle(a, b, c)
        for m in [a, c] { m.sync() }
        cloud.down = true
        _ = try a.broker.removeMac("b", keep: false, for: a.who); _ = try c.broker.removeMac("b", keep: false, for: c.who)
        try a.set(["A": "a"]); try c.set(["C": "c"])
        cloud.down = false
        try settle(a, c)
        XCTAssertEqual(try a.get(), ["A": "a", "B": "1", "C": "c"]); XCTAssertEqual(try a.view(), try c.view())
        XCTAssertEqual(a.sync() + c.sync(), [])
        try a.restart(); try c.restart(); XCTAssertEqual(try a.view(), try c.view())
        XCTAssertEqual(try Mac("d", cloud, code: &code).view(), try a.view())
        try b.openAllOrErased(); XCTAssertFalse(b.home.exists)
    }

    func testAMacTakesItselfOut() throws {
        for keep in [true, false] {
            cloud.all = [:]
            let (a, b) = try two()
            let old = try a.view()
            cloud.down = true
            XCTAssertThrowsError(try a.broker.removeMac(nil, keep: keep, for: a.who)) // Not before the others can know.
            XCTAssertTrue(a.home.exists); XCTAssertTrue(a.broker.syncs)
            cloud.down = false
            _ = try a.broker.removeMac(nil, keep: keep, for: a.who)
            XCTAssertEqual(a.home.exists, keep); XCTAssertFalse(a.broker.syncs)
            b.lock(); b.sync(); try settle(b)
            XCTAssertNil(cloud.all["mac-a.json"])
            XCTAssertEqual(try b.view(), old); XCTAssertEqual(Set(b.broker.devices.map(\.name)), ["b", "Recovery code"])
            if keep { try a.restart(); XCTAssertEqual(try a.view(), old) }
        }
    }

    func testTheLastMacStopsButDoesNotErase() throws {
        let a = try Mac("a", cloud, code: &code)
        try a.set(["A": "1"])
        XCTAssertThrowsError(try a.broker.removeMac(nil, keep: false, for: a.who)); XCTAssertTrue(a.home.exists)
        XCTAssertThrowsError(try a.broker.removeMac("nobody", keep: true, for: a.who))
        _ = try a.broker.removeMac(nil, keep: true, for: a.who)
        XCTAssertEqual(cloud.all.count, 0); XCTAssertFalse(a.broker.syncs); XCTAssertEqual(try a.get(), ["A": "1"])
        try a.broker.startSync(for: a.who); a.sync()
        XCTAssertEqual(try Mac("b", cloud, code: &code).get(), ["A": "1"])
    }

    func testTheMacLeftOverDoesNotCountOnOneThatWent() throws {
        for keep in [true, false] {
            cloud.all = [:]
            let (a, b) = try two()
            _ = try b.broker.removeMac(nil, keep: keep, for: b.who)
            a.sync() // Its keys are of before, so it cannot vouch for a new list yet.
            XCTAssertEqual(Set(a.broker.devices.map(\.name)), ["a", "Recovery code"])
            XCTAssertThrowsError(try a.broker.removeMac(nil, keep: false, for: a.who)) { XCTAssertTrue("\($0)".contains("only Mac")) }
            XCTAssertThrowsError(try a.broker.removeMac("b", keep: false, for: a.who))
            XCTAssertTrue(a.home.exists); XCTAssertEqual(try a.get(), ["A": "1", "B": "1"])
            _ = a.broker.whenSynced() // The broker about to go may still write.
            try a.restart()
            _ = try a.broker.removeMac(nil, keep: true, for: a.who)
            XCTAssertEqual(a.broker.devices.count, 2); XCTAssertEqual(try a.get("strata"), ["S": "1"])
        }
    }

    func testRefusingTakesNothingOut() throws {
        let (a, b) = try two(), was = try a.home.load().spaces
        a.approver.answer = { throw Refusal() }
        XCTAssertThrowsError(try a.broker.removeMac("b", keep: false, for: a.who))
        XCTAssertEqual(try a.home.load().spaces, was); b.sync(); XCTAssertTrue(b.home.exists)
    }

    func testRemovalWithoutProofErasesNothing() throws {
        let (a, b) = try two()
        var s = try snapshot("a")
        let ring = try a.home.load()
        // A program on a can sign as a, without a finger, but has no space's key.
        for proofs in [[:], Dictionary(uniqueKeysWithValues: s.spaces.map { ($0.id, Data(repeating: 1, count: 32)) })] {
            s.counter += 1; s.removals = [Removal(device: "b", keep: false, proofs: proofs)]
            let body = try JSONEncoder.stable.encode(s)
            cloud.all["mac-a.json"] = try JSONEncoder.stable.encode(Envelope(from: "a", body: body, signature: ring.sync!.signer.sign(Envelope.signed(body, from: "a"))))
            b.sync(); XCTAssertEqual(try b.get(), ["A": "1", "B": "1"]); b.sync()
            XCTAssertTrue(b.home.exists)
            // The same while locked, when it cannot be told yet: b goes on syncing once it can.
            s.counter += 1
            let again = try JSONEncoder.stable.encode(s)
            cloud.all["mac-a.json"] = try JSONEncoder.stable.encode(Envelope(from: "a", body: again, signature: ring.sync!.signer.sign(Envelope.signed(again, from: "a"))))
            b.lock(); b.sync(); XCTAssertNil(try snapshot("b").removals)
            try b.openAll(); XCTAssertTrue(b.home.exists)
            XCTAssertNil(try b.home.load().sync!.leaving)
            if !proofs.isEmpty {
                let was = try snapshot("b").counter
                try b.set(["B": "\(was)"]); XCTAssertGreaterThan(try snapshot("b").counter, was); try b.set(["B": "1"])
            }
        }
        // Nor does one made with "keep" stand for one without.
        let k = try keys(a), id = s.spaces[0].id
        XCTAssertEqual(Removal(device: "b", keep: false, proofs: [id: Crypto.removalProof("b", keep: true, space: id, key: k[id]!)]).isGenuine(k, in: ring), false)
    }

    // MARK: what there was before

    /// The fixture is a throwaway keyring, as Ward wrote it at commit 69535b6. Its recovery code and keys
    /// were made for this test and have never protected anything.
    struct Old: Decodable { let code: String, device: Data, keyring: String }
    func testAKeyringFromBeforeOpensAndCanSync() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/keyring-69535b6.json")
        let old = try JSONDecoder().decode(Old.self, from: Data(contentsOf: file))
        let home = Home(URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("ward-\(UUID().uuidString)"))
        defer { try? FileManager.default.removeItem(at: home.url) }
        try home.create()
        try Data(old.keyring.utf8).write(to: home.keyring)
        let approver = FakeApprover(key: try .init(rawRepresentation: old.device)), who = Caller(pid: 0, command: "x")
        func check(_ b: Broker) throws {
            XCTAssertEqual(try b.variables(set: "default", in: "global", for: who, purpose: "x"), ["A": "1", "B": "two"])
            XCTAssertEqual(try b.variables(set: "prod", in: "strata", for: who, purpose: "x"), ["C": "3"])
            let strata = Caller(pid: 0, command: "x", space: "strata", candidates: ["strata"])
            XCTAssertNoThrow(try b.sign(Data([1]), with: b.sshKeys(for: strata)[0].publicKey!, flags: 0, for: strata))
        }
        var b = try Broker(home: home, approver: approver, cloud: cloud)
        try check(b)
        XCTAssertEqual(try home.load().version, 1) // Until it syncs, the Ward before can still read it.
        let sealed = try home.load().items.map(\.sealed)
        try b.startSync(for: who); XCTAssertEqual(b.whenSynced(), [])
        XCTAssertEqual(try home.load().items.map(\.sealed), sealed) // No secret was sealed again.
        b = try Broker(home: home, approver: approver, cloud: cloud)
        try check(b)
        var code = old.code
        XCTAssertEqual(try Mac("new", cloud, code: &code).get("strata", set: "prod"), ["C": "3"])
    }
}

struct Seeded: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E3779B97F4A7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9; z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
        return z ^ (z >> 31)
    }
}
