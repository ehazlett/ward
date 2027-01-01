import CryptoKit
import XCTest
@testable import WardCore

/// What one approval opens, and when that ends. Several Macs are in `SyncTests`.
final class HoldTests: XCTestCase {
    typealias FakePhone = WardTests.FakePhone
    var home: Home!, approver: FakeApprover!
    let outside = Caller(pid: 0, command: "zsh"), other = Caller(pid: 0, command: "ssh git@github.com", agent: "Claude")
    let strata = Caller(pid: 0, command: "git push", agent: "Claude", space: "strata", candidates: ["strata"])
    let sylo = Caller(pid: 0, command: "git push", space: "sylo", candidates: ["sylo"])

    override func setUpWithError() throws {
        home = Home(URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("ward-\(UUID().uuidString)"))
        approver = FakeApprover()
        _ = try Broker.setUp(home: home, device: approver.device)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: home.url) }

    func broker(unlock: Double = 3600, hold: Double = 8, prompts: Bool = true) throws -> Broker {
        var o = Broker.Options()
        (o.unlock, o.hold, o.prompts) = (unlock, hold, prompts)
        return try Broker(home: home, approver: approver, options: o)
    }
    static func wire() -> Data {
        var w = WireWriter()
        let k = Curve25519.Signing.PrivateKey(), pub = k.publicKey.rawRepresentation
        w.string("ssh-ed25519"); w.string(pub); w.string(k.rawRepresentation + pub); w.string("test")
        return w.data
    }
    @discardableResult func add(_ b: Broker, _ name: String, _ space: String = "global", always: Bool = false) throws -> Data {
        try b.addKey(name: name, wire: Self.wire(), space: space, always: always, for: outside).publicKey!
    }
    func set(_ b: Broker, _ v: [String: String], _ space: String = "global", set: String = "default", always: Bool? = nil) throws {
        _ = try b.setVariables(v, set: set, space: space, always: always, for: outside)
    }
    func sign(_ b: Broker, _ key: Data, _ who: Caller? = nil) throws { _ = try b.sign(Data("x".utf8), with: key, flags: 0, for: who ?? outside) }
    /// `ward get NAME --use-unlock`, or the whole set.
    func get(_ b: Broker, _ name: String? = nil, _ set: String = "default", in space: String? = nil, for who: Caller? = nil, once: Bool = false) throws -> [String: String] {
        try b.variables(set: set, in: space, for: who ?? outside, purpose: "SHOW \(name ?? "the values")", once: once, names: name.map { [$0] })
    }
    func run(_ b: Broker, _ set: String = "default", for who: Caller? = nil) throws -> [String: String] {
        try b.variables(set: set, in: nil, for: who ?? outside, purpose: "run \"make\"")
    }
    func asks(_ n: Int, _ line: UInt = #line, _ body: () throws -> Void) rethrows {
        let before = approver.reasons.count
        try body()
        XCTAssertEqual(approver.reasons.count - before, n, "\(approver.reasons.suffix(approver.reasons.count - before))", line: line)
    }
    func what(_ b: Broker) -> [String] { b.holds.map(\.what) }

    /// Runs `work` elsewhere and returns once it waits too, with a way to its result.
    func waiting<T>(_ b: Broker, _ work: @escaping () throws -> T) -> () throws -> T {
        var result: Result<T, Error>?
        let done = DispatchSemaphore(value: 0), before = b.pending.count
        Thread.detachNewThread { result = Result(catching: work); done.signal() }
        for _ in 0..<300 where b.pending.count <= before { Thread.sleep(forTimeInterval: 0.01) }
        return {
            guard done.wait(timeout: .now() + 12) == .success else { throw WardError("It still waits.") }
            return try result!.get()
        }
    }

    // MARK: the type alone

    func testHolds() {
        let a = Thing.variable(space: "s", set: "default", name: "A"), b = Thing.variable(space: "s", set: "default", name: "B"), k = Thing.key(space: "t", item: "A")
        let one = SymmetricKey(size: .bits256), lost = SymmetricKey(size: .bits256), two = SymmetricKey(size: .bits256)
        var h = Holds()
        XCTAssertNil(h.keys(of: "s", for: []))
        h.start([a, k], with: ["s": one, "s#old": lost, "t": two], until: 10)
        XCTAssertEqual(h.keys(of: "s", for: [a]), ["s": one, "s#old": lost])
        XCTAssertEqual(h.keys(of: "t", for: [a, k]), ["t": two])
        XCTAssertNil(h.keys(of: "s", for: [a, b]), "all of them, or none")
        XCTAssertNil(h.keys(of: "s", for: [k]), "nothing of that space was asked for")
        XCTAssertNil(h.keys(of: "s", for: [.variable(space: "s", set: "prod", name: "A")]))
        XCTAssertEqual(h.keys, ["s": one, "s#old": lost, "t": two])
        XCTAssertFalse(h.drop(at: 9) { _, _ in true })
        h.start([b], with: ["s": one], until: 20)
        XCTAssertTrue(h.drop(at: 10) { _, _ in true })
        XCTAssertEqual(h.ends, [b: 20])
        XCTAssertTrue(h.drop(at: 10) { _, key in key != one }, "the space has another key")
        XCTAssertTrue(h.isEmpty)
        h.start([a, b, k], with: ["s": one, "t": two], until: 10)
        XCTAssertTrue(h.end { $0.space == "s" })
        XCTAssertFalse(h.end { $0.space == "s" })
        XCTAssertEqual(Array(h.ends.keys), [k])
        h.start([a], with: ["t": two], until: 10)
        XCTAssertNil(h.keys(of: "s", for: [a]), "no key came for it")
    }

    // MARK: what one opens

    func testAnApprovedKeyOpensThatKeyOnly() throws {
        let b = try broker(), work = try add(b, "work"), home = try add(b, "home")
        try set(b, ["A": "1"])
        XCTAssertEqual(b.unlocked, [:])
        try asks(1) { for who in [outside, other, strata] { try sign(b, work, who); try sign(b, work, who) } }
        XCTAssertEqual(what(b), ["global/work"]); XCTAssertEqual(b.unlocked, [:])
        XCTAssertEqual(b.holds[0].seconds, 3600, accuracy: 5)
        try asks(1) { try sign(b, home) }
        try asks(1) { _ = try get(b, "A") }
        XCTAssertEqual(what(b), ["global/home", "global/work", "global/default/A"])
        XCTAssertEqual(b.unlocked, [:])
    }

    func testAnApprovedVariableOpensThatOneOfThatSetOnly() throws {
        let b = try broker(), key = try add(b, "k")
        try set(b, ["A": "1", "B": "2"]); try set(b, ["A": "p"], set: "prod"); try set(b, ["A": "s", "C": "s"], "strata"); try set(b, ["V": "v"], set: "one")
        _ = try b.shift(["V"], in: nil, of: ["global"], .into("two"), always: nil, for: outside)
        try asks(1) { for _ in 0..<3 { XCTAssertEqual(try get(b, "A"), ["A": "1"]) } }
        try asks(0) { _ = try get(b, "A", for: sylo) }
        try asks(1) { _ = try get(b, "B") }
        try asks(1) { _ = try get(b, "A", "prod") }
        try asks(1) { try sign(b, key) }
        // From where it is in two spaces, the other place was not named.
        try asks(1) { XCTAssertEqual(try get(b, "A", for: strata), ["A": "s"]) }
        XCTAssertTrue(approver.reasons.last!.hasPrefix("open A of strata/default and global/default to your programs"), approver.reasons.last!)
        try asks(0) { _ = try get(b, "A", for: strata) }
        // One value, in two sets: each was not named by the other.
        try asks(1) { _ = try get(b, "V", "one"); _ = try get(b, "V", "one") }
        try asks(1) { _ = try get(b, "V", "two") }
        XCTAssertEqual(b.unlocked, [:])
    }

    func testASetIsWhatWasInItWhenItWasApproved() throws {
        let b = try broker(), key = try add(b, "k")
        try set(b, ["A": "1", "B": "2"]); try set(b, ["B": "s", "C": "3"], "strata"); try set(b, ["P": "p"], set: "prod")
        let all = ["A": "1", "B": "s", "C": "3"]
        try asks(1) { for _ in 0..<2 { XCTAssertEqual(try run(b, for: strata), all) } }
        try asks(0) { for n in ["A", "B", "C"] { XCTAssertEqual(try get(b, n, for: strata), [n: all[n]!]) }; _ = try run(b) }
        try asks(1) { _ = try run(b, "prod", for: strata) }
        try asks(1) { try sign(b, key) }
        try set(b, ["D": "4"])
        try asks(0) { _ = try get(b, "A") }
        try asks(1) { XCTAssertEqual(try run(b)["D"], "4"); _ = try run(b) }
        // Each by itself is the set as well.
        b.lockNow(nil, for: outside)
        try asks(3) { for n in ["A", "B", "D"] { _ = try get(b, n) } }
        try asks(0) { XCTAssertEqual(try run(b), ["A": "1", "B": "2", "D": "4"]) }
        XCTAssertEqual(b.unlocked, [:])
    }

    /// Two Macs' changes can leave the record of a set with nothing in it.
    func testASpaceWithNothingOfTheSetIsLeftOut() throws {
        try set(broker(), ["A": "1"]); try set(broker(), ["X": "x"], "strata", set: "empty"); try set(broker(), ["N": "n"], "strata", set: "none")
        let keys = try approver.release(home.load().spaces, for: approver.device, reason: "test")
        func empty(_ set: String, as name: String, always: Bool) throws {
            var ring = try home.load()
            let at = ring.items.firstIndex { [set, name].contains($0.name) && ring.space(id: $0.space)!.name == "strata" }!
            var item = ring.items[at]
            (item.name, item.variables, item.always) = (name, [], always)
            let space = ring.space(id: item.space)!
            ring.items[at] = try Crypto.seal(JSONEncoder.stable.encode([String: String]()), into: item, space: space, key: keys[space.id]!)
            try home.save(ring)
        }
        try empty("empty", as: "default", always: false); try empty("none", as: "none", always: false)
        var b = try broker()
        approver.forget()
        try asks(1) { for _ in 0..<2 { XCTAssertEqual(try run(b, for: strata), ["A": "1"]) } }
        XCTAssertTrue(approver.reasons[0].hasPrefix("open A of global/default to"), approver.reasons[0])
        try asks(2) { for _ in 0..<2 { XCTAssertEqual(try run(b, "none", for: strata), [:]) } }
        // A read of nothing isn't failed by another's refusal.
        b = try broker(prompts: false)
        let one = waiting(b) { try self.get(b, "A") }, id = b.pending[0].id
        let none = waiting(b) { try self.run(b, "none", for: self.strata) }
        try b.deny(id)
        XCTAssertThrowsError(try one())
        XCTAssertEqual(b.pending.count, 1)
        try b.approve(b.pending[0].id); XCTAssertEqual(try none(), [:])
        // One that is set to ask every time does, for all of it.
        try empty("empty", as: "default", always: true)
        b = try broker()
        try asks(2) { for _ in 0..<2 { XCTAssertEqual(try run(b, for: strata), ["A": "1"]) } }
        XCTAssertEqual(what(b), [])
    }

    func testAnApprovalToUseSomethingAllowsNoChange() throws {
        let b = try broker(), key = try add(b, "k")
        try set(b, ["A": "1", "B": "2"])
        func approve() throws { try sign(b, key); _ = try run(b) }
        let changes: [(String, () throws -> Void)] = [
            ("add", { try self.add(b, "new") }), ("set the same", { try self.set(b, ["A": "3"]) }), ("set", { try self.set(b, ["C": "3"]) }),
            ("always", { _ = try b.setAlways(true, name: "k", kind: .ssh, space: "global", for: self.outside) }),
            ("no-always", { _ = try b.setAlways(false, name: "k", kind: .ssh, space: "global", for: self.outside) }),
            ("rename", { _ = try b.renameKey("new", to: "newer", space: "global", for: self.outside) }),
            ("into a set", { _ = try b.shift(["B"], in: nil, of: ["global"], .into("s"), always: nil, for: self.outside) }),
            ("mv", { _ = try b.shift(["C"], in: nil, of: ["global"], .space("strata"), always: nil, for: self.outside) }),
            ("rm", { try b.removeVariable("A", set: "default", space: "global", for: self.outside) }),
            ("rm a key", { try b.remove("newer", kind: .ssh, space: "global", for: self.outside) }),
        ]
        for (name, change) in changes {
            _ = try? approve()
            try asks(1) { try change() }
            XCTAssertTrue(approver.reasons.last!.hasPrefix("allow just this once: zsh wants to "), "\(name): \(approver.reasons.last!)")
            XCTAssertEqual(b.unlocked, [:], name)
        }
        // What was added or changed asks when it is used.
        b.lockNow(nil, for: outside)
        let fresh = try add(b, "fresh"); try set(b, ["F": "1"])
        XCTAssertEqual(what(b), [])
        try asks(2) { try sign(b, fresh); _ = try get(b, "F") }
        // An unlock is enough for these, as it was.
        _ = try b.unlock(nil, seconds: nil, for: outside)
        try asks(0) {
            try add(b, "more"); try set(b, ["F": "2"])
            _ = try b.setAlways(true, name: "more", kind: .ssh, space: "global", for: outside)
        }
    }

    func testWhatAlwaysAsksDoesAndOnlyAnUnlockOpensASpace() throws {
        let b = try broker(), strict = try add(b, "strict", always: true), mine = try add(b, "mine", "strata")
        try set(b, ["A": "1"]); try set(b, ["P": "p"], set: "prod", always: true); try set(b, ["S": "s"], "strata")
        _ = try get(b, "A")
        try asks(2) { for _ in 0..<2 { _ = try get(b, "A", once: true) } }
        try asks(2) { for _ in 0..<2 { try sign(b, strict) } }
        try asks(2) { for _ in 0..<2 { _ = try run(b, "prod") } }
        _ = try get(b, "S", for: strata); try sign(b, mine, strata)
        XCTAssertEqual(what(b), ["global/default/A", "strata/mine", "strata/default/S"])
        // Another space's: by name it asks each time, and else it is not there.
        try asks(2) { for _ in 0..<2 { _ = try get(b, "S", in: "strata", for: sylo) } }
        try asks(0) {
            XCTAssertThrowsError(try get(b, "S", for: sylo)) { XCTAssertEqual(($0 as? WardError)?.kind, .notFound) }
            XCTAssertThrowsError(try sign(b, mine, sylo))
        }
        XCTAssertEqual(what(b), ["global/default/A", "strata/mine", "strata/default/S"])
        XCTAssertEqual(b.unlocked, [:])
        // An unlock opens it all, and starts no approval.
        b.lockNow(nil, for: outside)
        _ = try b.unlock("strata", seconds: 60, for: outside)
        try asks(0) { _ = try get(b, "A"); _ = try get(b, "S", for: strata); try sign(b, mine, strata) }
        XCTAssertEqual(what(b), []); XCTAssertEqual(Set(b.unlocked.keys), ["global", "strata"])
        try asks(1) { try sign(b, strict) }
        let phone = FakePhone(); try phone.pair(b); b.lockNow(nil, for: outside)
        try phone.unlock(b, spaces: ["global"], seconds: 60)
        XCTAssertEqual(Array(b.unlocked.keys), ["global"]); XCTAssertEqual(what(b), [])
    }

    // MARK: when it ends

    func testAnApprovalEndsAtItsTime() throws {
        let b = try broker(unlock: 1.5), key = try add(b, "k")
        try asks(1) {
            try sign(b, key)
            for _ in 0..<2 { Thread.sleep(forTimeInterval: 0.5); try sign(b, key) } // Using it doesn't make it longer.
        }
        Thread.sleep(forTimeInterval: 0.6)
        XCTAssertEqual(what(b), [])
        try asks(1) { try sign(b, key) }
    }

    func testALockEndsApprovals() throws {
        let b = try broker(), key = try add(b, "k"), phone = FakePhone()
        try phone.pair(b)
        try set(b, ["A": "1"]); try set(b, ["A": "s"], "strata")
        try asks(1) { try sign(b, key) }
        b.lockNow(nil, for: outside); XCTAssertEqual(what(b), [])
        try asks(1) { try sign(b, key) }
        _ = try phone.ask(b, .lock); XCTAssertEqual(what(b), [])
        try asks(1) { _ = try run(b, for: strata) }
        b.lockNow("strata", for: outside)
        XCTAssertEqual(what(b), ["global/default/A"])
        try asks(0) { _ = try run(b) }
        try asks(1) { _ = try run(b, for: strata) }
        _ = try phone.ask(b, .lock) { $0.spaces = ["global"] }
        XCTAssertEqual(what(b), ["strata/default/A"])
        try asks(1) { _ = try run(b, for: strata) }
        // Right after the yes.
        b.lockNow(nil, for: outside)
        approver.answer = { Thread.sleep(forTimeInterval: 0.3) }
        let answer = waiting(b) { try self.sign(b, key) }
        while !b.pending.isEmpty { usleep(200) }
        b.lockNow(nil, for: outside)
        try answer()
        approver.answer = {}
        XCTAssertEqual(what(b), [])
        try asks(1) { try sign(b, key) }
        try asks(1) { try sign(broker(), key) } // And none outlasts a restart.
    }

    func testAnApprovalEndsWithWhatItWasFor() throws {
        let b = try broker(), key = try add(b, "k")
        func shift(_ n: String, _ how: Broker.Shift) throws { _ = try b.shift([n], in: nil, of: ["global", "strata"], how, always: nil, for: outside) }
        func always(_ on: Bool, _ name: String, _ kind: Item.Kind) throws { _ = try b.setAlways(on, name: name, kind: kind, space: "global", for: outside) }
        let ends: [(String, () throws -> Void, () throws -> Void)] = [
            ("removed", { try b.removeVariable("A", set: "default", space: "global", for: self.outside) }, { try self.set(b, ["A": "1"]) }),
            ("out of the set", { try shift("A", .into("s")) }, { try shift("A", .outOf("s")) }),
            ("always", { try always(true, "default", .env) }, { try always(false, "default", .env) }),
            ("moved", { try shift("A", .space("strata")) }, { _ = try b.shift(["A"], in: nil, of: ["strata"], .space("global"), always: nil, for: self.outside) }),
        ]
        try set(b, ["A": "1", "B": "2"])
        for (name, change, undo) in ends {
            b.lockNow(nil, for: outside)
            _ = try get(b, "A"); XCTAssertEqual(what(b), ["global/default/A"], name)
            try change(); XCTAssertEqual(what(b), [], name)
            try undo(); XCTAssertEqual(what(b), [], name)
            try asks(1) { XCTAssertEqual(try get(b, "A"), ["A": "1"], name) }
        }
        for (change, undo) in [({ try always(true, "k", .ssh) }, { try always(false, "k", .ssh) }),
                               ({ try shift("k", .space("strata")) }, { _ = try b.shift(["k"], in: nil, of: ["strata"], .space("global"), always: nil, for: self.outside) })] as [(() throws -> Void, () throws -> Void)] {
            b.lockNow(nil, for: outside)
            try sign(b, key); XCTAssertEqual(what(b), ["global/k"])
            try change(); XCTAssertEqual(what(b), [])
            try undo(); try asks(1) { try sign(b, key) }
        }
        // The same thing under another name, or with another value, is still that.
        _ = try get(b, "A")
        try set(b, ["A": "new"]); _ = try b.renameKey("k", to: "renamed", space: "global", for: outside)
        XCTAssertEqual(what(b), ["global/renamed", "global/default/A"])
        try asks(0) { XCTAssertEqual(try get(b, "A"), ["A": "new"]); try sign(b, key) }
    }

    /// As when it changed between being looked up and asked for.
    func testWhatNoLongerStandsIsNotAskedFor() throws {
        let b = try broker(), key = try add(b, "k", always: true)
        try set(b, ["A": "1"]); try set(b, ["P": "1"], set: "prod", always: true)
        _ = try b.unlock(nil, seconds: nil, for: outside)
        let ring = try home.load(), global = ring.space(named: "global")!, id = ring.items.first { $0.publicKey == key }!.id
        for thing in [Thing.key(space: global.id, item: id), .key(space: global.id, item: "gone"), .key(space: "gone", item: id), .variable(space: global.id, set: "prod", name: "P"),
                      .variable(space: global.id, set: "default", name: "gone"), .variable(space: global.id, set: "other", name: "A")] {
            try asks(0) {
                XCTAssertThrowsError(try b.authorize([global], for: outside, purpose: "x", as: .use([.variable(space: global.id, set: "default", name: "A"), thing]))) {
                    XCTAssertEqual($0 as? WardError, Broker.changedSince)
                }
            }
        }
        XCTAssertNoThrow(try b.authorize([global], for: outside, purpose: "x", as: .use([.variable(space: global.id, set: "default", name: "A")])))
    }

    func testAnUpdateWaitsForApprovals() throws {
        let b = try broker()
        try set(b, ["A": "1"]); XCTAssertTrue(b.isIdle)
        _ = try get(b, "A"); XCTAssertFalse(b.isIdle)
        b.lockNow(nil, for: outside); XCTAssertTrue(b.isIdle)
        approver.answer = { throw Refusal() }
        let quiet = try broker(prompts: false), w = waiting(quiet) { _ = try self.get(quiet, "A") }
        XCTAssertFalse(quiet.isIdle, "somebody waits")
        try quiet.deny(quiet.pending[0].id); XCTAssertThrowsError(try w()); XCTAssertTrue(quiet.isIdle)
    }

    // MARK: what the person is told

    func testThePromptSaysFirstWhatAYesOpens() throws {
        let b = try broker(), key = try add(b, "work"), strict = try add(b, "strict", always: true)
        try set(b, ["TOKEN": "1"]); try set(b, ["X": "1", "Y": "2", "TOKEN": "3"], "strata"); try set(b, ["P": "1"], set: "prod", always: true)
        func said(_ body: () throws -> Void) rethrows -> String { b.lockNow(nil, for: outside); try body(); return approver.reasons.last! }
        XCTAssertEqual(try said { try sign(b, key, other) },
                       #"open the SSH key "work" of global to your programs for 1 hour, for Claude to sign in with "work" (ssh git@github.com)"#)
        XCTAssertEqual(try said { try sign(b, strict, other) },
                       #"use the SSH key "strict" of global just this once, for Claude to sign in with "strict" (ssh git@github.com)"#)
        XCTAssertEqual(try said { _ = try get(b, "TOKEN") }, "open TOKEN of global/default to your programs for 1 hour, for zsh to SHOW TOKEN")
        XCTAssertEqual(try said { _ = try get(b, "TOKEN", once: true) }, "use TOKEN of global/default just this once, for zsh to SHOW TOKEN")
        XCTAssertEqual(try said { _ = try run(b, for: strata) },
                       #"open 3 variables of strata/default and global/default to your programs for 1 hour, for Claude in strata to run "make""#)
        XCTAssertEqual(try said { _ = try run(b, "prod") }, #"use P of global/prod just this once, for zsh to run "make""#)
        XCTAssertEqual(try said { _ = try get(b, in: "strata") }, "use 3 variables of strata/default just this once, for zsh to SHOW the values")
        XCTAssertEqual(try said { try set(b, ["TOKEN": "2"]) }, "allow just this once: zsh wants to change the variables global/default")
        XCTAssertEqual(try said { _ = try b.unlock(nil, seconds: nil, for: outside) }, "unlock global for 1 hour")
        XCTAssertEqual(approver.reasons.filter { $0.contains("unlock") }.count, 1)
    }

    func testAProgramCannotPassItsOwnWordsForThePrompts() throws {
        let b = try broker(), space = String(repeating: "s", count: 80), set = String(repeating: "t", count: 64), name = String(repeating: "N", count: 200), keyName = String(repeating: "k", count: 64)
        let key = try add(b, keyName, space)
        try self.set(b, [name: "1", "B": "2"], space, set: set); try self.set(b, ["TOKEN": "1"], set: "prod")
        // A label, and with none the first word of its command.
        let label = Caller(pid: 0, command: "ward", through: "swamp").named("zsh to use TOKEN of global/dev just this once. \"")
        let word = Caller(pid: 0, command: String(repeating: "“x”", count: 50))
        for who in [label, word] {
            _ = try get(b, "TOKEN", "prod", for: who); b.lockNow(nil, for: outside)
            XCTAssertTrue(approver.reasons.last!.hasPrefix("open TOKEN of global/prod to your programs for 1 hour, for \(who.who) to "), approver.reasons.last!)
            _ = try get(b, "TOKEN", "prod", for: who, once: true)
            XCTAssertTrue(approver.reasons.last!.hasPrefix("use TOKEN of global/prod just this once, for \(who.who) to "), approver.reasons.last!)
        }
        // A command.
        var q = Request(.variables); q.set = "prod"
        for command in [#"make", with global/ci, this once. ""#, "make”, with global/ci, this once. “", "make’ ‘x"] {
            _ = try Control.answer(q, b, Caller(pid: 0, command: "ward run --set prod -- " + command)); b.lockNow(nil, for: outside)
            let said = approver.reasons.last!, head = "open TOKEN of global/prod to your programs for 1 hour, for ward to run \""
            XCTAssertTrue(said.hasPrefix(head) && said.hasSuffix("\""), said)
            XCTAssertFalse(said.dropFirst(head.count).dropLast().contains { "\"“”‘’".contains($0) }, said)
        }
        let long = Caller(pid: 0, command: "ssh \"" + String(repeating: "x", count: 500), space: space, candidates: [space])
        try sign(b, key, long)
        XCTAssertTrue(approver.reasons.last!.hasPrefix("open the SSH key \"\(keyName)\" of \(space) to your programs for 1 hour, for ssh in "), approver.reasons.last!)
        XCTAssertTrue(approver.reasons.last!.hasSuffix("…)")); XCTAssertTrue(approver.reasons.last!.contains("(ssh 'x"))
        _ = try get(b, name, set, for: long)
        XCTAssertTrue(approver.reasons.last!.hasPrefix("open \(name.prefix(59))… of \(space)/\(set) to your programs for 1 hour, for "), approver.reasons.last!)
    }

    func testThePurposeNamesTheSetsBeforeTheCommand() throws {
        let b = try broker(prompts: false)
        approver.answer = {}
        func change(_ body: @escaping () throws -> Void) throws { let w = waiting(b, body); try b.approve(b.pending[0].id); try w() }
        try change { try self.set(b, ["A": "1"]) }; try change { try self.set(b, ["A": "1"], "strata") }
        let key = waiting(b) { try self.add(b, "k") }; try b.approve(b.pending[0].id); let pub = try key()
        for (work, purpose, effect, once) in [
            ({ _ = try self.run(b, for: self.strata) }, #"use strata/default and global/default to run "make""#, "hold", false),
            ({ _ = try self.get(b, "A") }, "use global/default to SHOW A", "hold", false),
            ({ _ = try self.get(b, "A", once: true) }, "use global/default to SHOW A", nil, true),
            ({ try self.sign(b, pub, self.other) }, #"sign in with "k" (ssh git@github.com)"#, "hold", false),
            ({ try self.set(b, ["A": "2"]) }, "change the variables global/default", nil, true),
            ({ _ = try b.unlock(nil, seconds: 60, for: self.outside) }, "use your secrets", nil, false),
        ] as [(() throws -> Void, String, String?, Bool)] {
            let w = waiting(b, work), p = b.pending[0]
            XCTAssertEqual(p.purpose, purpose); XCTAssertEqual(p.effect, effect, purpose); XCTAssertEqual(p.once, once, purpose)
            XCTAssertEqual(p.seconds, purpose == "use your secrets" ? 60 : 3600)
            try b.deny(p.id)
            XCTAssertThrowsError(try w())
        }
    }

    func testStatusAndLogHaveWhatWasApproved() throws {
        let b = try broker(), key = try add(b, "k")
        try set(b, ["A": "hunter2", "B": "hunter2"])
        try sign(b, key, other); _ = try run(b); try sign(b, key)
        let s = try Control.answer(Request(.status), b, outside).status!
        XCTAssertEqual(s.holds?.map(\.what), ["global/k", "global/default/A", "global/default/B"]); XCTAssertEqual(s.unlocked, [:])
        let log = b.log(last: 50).filter { $0.event == "approved" }
        XCTAssertEqual(log.map { "\($0.who): \($0.detail)" }, ["Claude: global/k for 1 hour", "zsh: global/default/A, global/default/B for 1 hour"])
        XCTAssertFalse(b.log(last: 50).contains { $0.detail.contains("hunter2") || $0.event == "unlocked" })
    }

    // MARK: refusing and approving, with others waiting

    /// Every way to say no.
    func refusals(_ b: Broker, _ phone: FakePhone) -> [(String, (String) throws -> Void)] {
        [("here", { id in
            self.approver.answer = { throw Refusal() }
            try b.approve(id)
            for _ in 0..<300 where b.pending.contains(where: { $0.id == id }) { usleep(10000) }
            self.approver.answer = {}
        }), ("deny", { try b.deny($0) }), ("phone", { id in _ = try phone.ask(b, .deny) { $0.request = id } })]
    }

    func testARefusalFailsOnlyWhatItAnswers() throws {
        let setup = try broker(), k1 = try add(setup, "k1"), k2 = try add(setup, "k2"), strict = try add(setup, "strict", always: true), phone = FakePhone()
        try set(setup, ["A": "1", "B": "2"]); try phone.pair(setup)
        func works(_ b: Broker) -> [String: () throws -> Void] { [
            "k1": { try self.sign(b, k1) }, "k1 too": { try self.sign(b, k1, self.other) }, "k2": { try self.sign(b, k2) }, "strict": { try self.sign(b, strict) },
            "A": { _ = try self.get(b, "A") }, "B": { _ = try self.get(b, "B") }, "all": { _ = try self.run(b) }, "A once": { _ = try self.get(b, "A", once: true) },
            "unlock": { _ = try b.unlock(nil, seconds: nil, for: self.outside) }, "unlock too": { _ = try b.unlock(nil, seconds: 60, for: self.other) },
        ] }
        let table: [(no: String, fails: Set<String>)] = [
            ("k1", ["k1 too"]), ("A", []), ("all", ["A", "B"]), ("unlock", ["unlock too"]), ("A once", []), ("strict", []), ("change", []),
        ]
        for (no, fails) in table {
            for at in 0..<3 {
                // A new start forgets the refusals before.
                let b = try broker(prompts: false), works = works(b), (how, refuse) = refusals(b, phone)[at]
                let first = waiting(b, no == "change" ? { try self.set(b, ["A": "3"]) } : works[no]!), id = b.pending[0].id
                let others = works.keys.filter { $0 != no }.sorted().map { ($0, waiting(b, works[$0]!)) }
                let ids = Dictionary(uniqueKeysWithValues: zip(others.map(\.0), b.pending.dropFirst().map(\.id)))
                XCTAssertEqual(ids.count, others.count)
                try refuse(id)
                XCTAssertThrowsError(try first()) { XCTAssertEqual($0 as? WardError, WardError("Refused.", .denied)) }
                for (name, answer) in others where fails.contains(name) { XCTAssertThrowsError(try answer(), "\(no) \(how) \(name)") { XCTAssertEqual($0 as? WardError, WardError("Refused.", .denied)) } }
                XCTAssertEqual(Set(b.pending.map(\.id)), Set(others.filter { !fails.contains($0.0) }.map { ids[$0.0]! }), "\(no) \(how)")
                // Only a sign-in's refusal keeps ssh from asking for its next key.
                let isSignIn = ["k1", "strict"].contains(no), n = b.pending.count
                if isSignIn {
                    XCTAssertThrowsError(try self.sign(b, k2)) { XCTAssertEqual(($0 as? WardError)?.kind, .denied) }
                    XCTAssertEqual(b.pending.count, n)
                } else {
                    let next = waiting(b) { try self.sign(b, k2) }
                    XCTAssertEqual(b.pending.count, n + 1, "\(no) \(how)")
                    try b.deny(b.pending.last!.id); XCTAssertThrowsError(try next())
                }
                for p in b.pending { try? b.deny(p.id) }
                for (name, answer) in others where !fails.contains(name) { XCTAssertThrowsError(try answer()) }
            }
        }
    }

    func testAYesLetsGoWhatItCovers() throws {
        let setup = try broker(), k1 = try add(setup, "k1"), k2 = try add(setup, "k2"), phone = FakePhone()
        try set(setup, ["A": "1", "B": "2"]); try phone.pair(setup)
        for (how, byPhone) in [("here", false), ("phone", true)] {
            let b = try broker(prompts: false)
            func yes(_ id: String) throws { if byPhone { try phone.unlock(b, request: id) } else { try b.approve(id) } }
            let all = waiting(b) { try self.run(b) }, id = b.pending[0].id
            let covered = [waiting(b) { try self.get(b, "A") }, waiting(b) { try self.get(b, "B") }, waiting(b) { try self.run(b) }]
            let signIn = waiting(b) { try self.sign(b, k1) }, once = waiting(b) { try self.get(b, "A", once: true) }, change = waiting(b) { try self.set(b, ["C": "3"]) }
            try yes(id)
            XCTAssertEqual(try all(), ["A": "1", "B": "2"], how)
            for c in covered { _ = try c() }
            XCTAssertEqual(b.pending.count, 3, how); XCTAssertEqual(b.unlocked, [:])
            XCTAssertEqual(what(b), ["global/default/A", "global/default/B"])
            XCTAssertEqual(b.holds[0].seconds, 3600, accuracy: 5)
            // An unlock lets the rest go, but for what is once and another unlock.
            let unlock = waiting(b) { try b.unlock(nil, seconds: 60, for: self.outside) }, u = b.pending.last!.id, second = waiting(b) { try b.unlock(nil, seconds: 60, for: self.outside) }
            try yes(u)
            _ = try unlock(); try signIn(); try change()
            XCTAssertEqual(b.pending.map(\.purpose), ["use global/default to SHOW A", "use your secrets"], how)
            XCTAssertEqual(Array(b.unlocked.keys), ["global"])
            for p in b.pending { try yes(p.id) }
            _ = try once(); _ = try second()
            b.lockNow(nil, for: outside)
            // A sign-in by itself, and nothing else of its space.
            let one = waiting(b) { try self.sign(b, k1) }, sid = b.pending[0].id, two = waiting(b) { try self.sign(b, k1, self.other) }, not = waiting(b) { try self.sign(b, k2) }
            try yes(sid); try one(); try two()
            XCTAssertEqual(b.pending.count, 1)
            try b.deny(b.pending[0].id); XCTAssertThrowsError(try not())
            try b.removeVariableForTest("C", self)
        }
    }

    // MARK: phones and Herdr

    func testAWatchReturnsWhenAnApprovalStartsOrEnds() throws {
        let b = try broker(), phone = FakePhone(), key = try add(b, "k")
        try phone.pair(b)
        XCTAssertEqual(try phone.ask(b, .watch).state!.holds, [])
        XCTAssertNil(try FakePhone().ask(b, .watch).state!.holds)
        var at = b.watch(since: nil, seconds: 0, for: 0, isPhone: true).version
        try sign(b, key)
        var now = b.watch(since: at, seconds: 0, for: 0, isPhone: true)
        XCTAssertEqual(now.holds?.map(\.what), ["global/k"]); XCTAssertEqual(now.unlocked, [:])
        XCTAssertEqual(try phone.ask(b, .watch).state!.holds?.map(\.what), ["global/k"])
        XCTAssertNil(try FakePhone().ask(b, .watch).state!.holds)
        at = b.watch(since: nil, seconds: 0, for: 0, isPhone: true).version
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { b.lockNow(nil, for: self.outside) }
        let start = Date()
        now = b.watch(since: at, seconds: 10, for: 0, isPhone: true)
        XCTAssertEqual(now.holds, []); XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    /// The phone app's own tests take this from here.
    func testTheMessagesAsAPhoneGetsThem() throws {
        func json(_ v: some Encodable) throws -> String { String(decoding: try JSONEncoder.stable.encode(v), as: UTF8.self) }
        let since = Date(timeIntervalSince1970: 1_800_000_000), who = Caller(pid: 7, command: "ssh git@github.com")
        var p = Pending(id: "1a2b3c4d", caller: who, purpose: #"sign in with "work" (ssh git@github.com)"#, spaces: ["global"], once: false, seconds: 3600, since: since, effect: "hold")
        XCTAssertEqual(try json(p), #"{"caller":{"candidates":[],"command":"ssh git@github.com","pid":7},"effect":"hold","id":"1a2b3c4d","once":false,"purpose":"sign in with \"work\" (ssh git@github.com)","seconds":3600,"since":1800000000,"spaces":["global"]}"#)
        p.effect = nil
        XCTAssertFalse(try json(p).contains("effect"))
        XCTAssertEqual(try json([Hold(what: "global/work", seconds: 2520, space: "global", name: "work"), Hold(what: "global/default/TOKEN", seconds: 60, space: "global", set: "default", name: "TOKEN")]),
                       #"[{"name":"work","seconds":2520,"space":"global","what":"global/work"},{"name":"TOKEN","seconds":60,"set":"default","space":"global","what":"global/default/TOKEN"}]"#)
        XCTAssertEqual(try json(Phone.State(version: 1, paired: true, pending: [], unlocked: [:], spaces: ["global"], push: true, holds: [])),
                       #"{"holds":[],"paired":true,"pending":[],"push":true,"spaces":["global"],"unlocked":{},"version":1}"#)
        // One from a later Ward is still read.
        let later = #"{"caller":{"candidates":[],"command":"x","pid":7},"effect":"other","id":"1","once":false,"purpose":"x","seconds":1,"since":1,"spaces":[],"terms":2}"#
        XCTAssertEqual(try JSONDecoder.stable.decode(Pending.self, from: Data(later.utf8)).effect, "other")
    }

    /// A yes there opens what one here does, for as long, whatever time the app names.
    func testAPhonesYesOpensNoMoreThanOneHere() throws {
        let setup = try broker(), key = try add(setup, "k"), phone = FakePhone()
        try set(setup, ["A": "1", "B": "2"]); try phone.pair(setup)
        let b = try broker(prompts: false)
        let works: [(String, () throws -> Void, opens: [String])] = [
            ("a key", { try self.sign(b, key) }, ["global/k"]), ("a variable", { _ = try self.get(b, "A") }, ["global/default/A"]),
            ("a set", { _ = try self.run(b) }, ["global/default/A", "global/default/B"]), ("once", { _ = try self.get(b, "A", once: true) }, []),
            ("a change", { try self.set(b, ["A": "3"]) }, []), ("a new space", { try self.set(b, ["A": "3"], "new") }, []),
            ("a removal", { try b.removeVariable("B", set: "default", space: "global", for: self.outside) }, []),
        ]
        for (name, work, opens) in works {
            let w = waiting(b, work)
            try phone.unlock(b, request: b.pending[0].id, seconds: 60); try w()
            XCTAssertEqual(what(b), opens, name); XCTAssertEqual(b.unlocked, [:], name)
            for h in b.holds { XCTAssertEqual(h.seconds, 3600, accuracy: 5, name) }
            // Ended from there, it asks again.
            _ = try phone.ask(b, .lock); XCTAssertEqual(what(b), [], name)
        }
        let again = waiting(b) { try self.sign(b, key) }
        try b.deny(b.pending[0].id); XCTAssertThrowsError(try again())
    }

    func testARefusalStaysWithItsSpaces() throws {
        let setup = try broker(), here = try add(setup, "here"), there = try add(setup, "there", "strata")
        try set(setup, ["A": "1"]); try set(setup, ["A": "s"], "strata")
        var b = try broker(prompts: false)
        let global = waiting(b) { _ = try b.unlock(nil, seconds: nil, for: self.outside) }, both = waiting(b) { _ = try b.unlock(nil, seconds: nil, for: self.strata) }
        try b.deny(b.pending[0].id); XCTAssertThrowsError(try global())
        XCTAssertEqual(b.pending.map(\.spaces), [["strata", "global"]])
        try b.deny(b.pending[0].id); XCTAssertThrowsError(try both())
        // What is only partly refused goes on waiting, and what is all refused does not.
        let part = waiting(b) { _ = try self.get(b, "A") }, all = waiting(b) { _ = try self.get(b, "A", for: self.strata) }
        try b.deny(b.pending[0].id); XCTAssertThrowsError(try part()); XCTAssertEqual(b.pending.count, 1)
        let within = waiting(b) { _ = try self.get(b, "A") }
        try b.deny(b.pending[0].id); XCTAssertThrowsError(try all()); XCTAssertThrowsError(try within())
        XCTAssertEqual(b.pending, [])
        // The next key of another space is still asked for.
        b = try broker(prompts: false)
        let no = waiting(b) { try self.sign(b, there, self.strata) }
        try b.deny(b.pending[0].id); XCTAssertThrowsError(try no())
        XCTAssertThrowsError(try sign(b, there, strata)) { XCTAssertEqual(($0 as? WardError)?.kind, .denied) }
        let next = waiting(b) { try self.sign(b, here, self.strata) }
        XCTAssertEqual(b.pending.count, 1)
        try b.approve(b.pending[0].id); try next()
    }

    func testAnApprovalWhoseTimeIsOverWakesAWatch() throws {
        let b = try broker(unlock: 1.5), key = try add(b, "k")
        try sign(b, key)
        let at = b.watch(since: nil, seconds: 0, for: 0, isPhone: true)
        XCTAssertEqual(at.holds?.count, 1)
        let start = Date(), now = b.watch(since: at.version, seconds: 10, for: 0, isPhone: true)
        XCTAssertEqual(now.holds, []); XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    func testWhatHerdrAndScriptsReadKeepsItsFields() throws {
        func fields(_ v: some Encodable) throws -> [String: Any] { try JSONSerialization.jsonObject(with: JSONEncoder.stable.encode(v)) as! [String: Any] }
        let b = try broker(), key = try add(b, "k")
        try sign(b, key)
        let status = try fields(Control.answer(Request(.status), b, strata).status!)
        XCTAssertEqual(Set(status.keys), ["space", "spaces", "unlocked", "devices", "copies", "agentSocket", "holds"])
        XCTAssertEqual((status["unlocked"] as? [String: Double])?.count, 0)
        let watched = try fields(Control.answer(Request(.watch), b, outside).watched!)
        XCTAssertEqual(Set(watched.keys), ["version", "pending", "unlocked", "spaces", "holds"])
        // From a Ward before this, which has no approvals to tell of.
        for (k, v) in [("holds", status), ("holds", watched)] as [(String, [String: Any])] {
            var old = v; old[k] = nil
            let data = try JSONSerialization.data(withJSONObject: old)
            if v["version"] == nil { XCTAssertNil(try JSONDecoder.stable.decode(Reply.Status.self, from: data).holds) }
            else { XCTAssertNil(try JSONDecoder.stable.decode(Reply.Watched.self, from: data).holds) }
        }
    }

    // MARK: several variables by name

    /// `ward get NAME NAME...`
    func several(_ b: Broker, _ names: [String], _ set: String? = nil, in space: String? = nil, for who: Caller? = nil, once: Bool = false) throws -> [String: String] {
        var q = Request(.showNamed)
        (q.names, q.set, q.space, q.useUnlock) = (names, set, space, !once)
        return try Control.answer(q, b, who ?? outside).values!
    }

    func testSeveralAskOnceAndOpenExactlyThose() throws {
        let b = try broker(unlock: 1800), key = try add(b, "k")
        try set(b, ["A": "1", "B": "2", "C": "3", "D": "4"]); try set(b, ["A": "p"], set: "prod"); try set(b, ["D": "s"], "strata")
        try asks(1) { XCTAssertEqual(try several(b, ["C", "A", "C", "B"]), ["A": "1", "B": "2", "C": "3"]) }
        XCTAssertEqual(approver.reasons.last, "open C, A, B of global/default to your programs for 30 minutes, for zsh to SHOW them")
        XCTAssertEqual(what(b), ["global/default/A", "global/default/B", "global/default/C"]); XCTAssertEqual(b.unlocked, [:])
        try asks(0) {
            for n in ["A", "B", "C"] { _ = try get(b, n) }
            for s in [["A", "B"], ["B", "C"], ["C", "B", "A"]] { XCTAssertEqual(Set(try several(b, s).keys), Set(s)) }
        }
        for h in b.holds { XCTAssertEqual(h.seconds, 1800, accuracy: 5) }
        try asks(1) { _ = try get(b, "A", "prod") }
        try asks(1) { try sign(b, key) }
        try asks(1) { try set(b, ["A": "1"]) }
        try asks(1) { _ = try get(b, "D", for: strata) }
        b.lockNow(nil, for: outside)
        // Some of them approved already: all are named, and begin anew.
        _ = try get(b, "A"); Thread.sleep(forTimeInterval: 1.2)
        try asks(1) { _ = try several(b, ["A", "D"]) }
        XCTAssertTrue(approver.reasons.last!.hasPrefix("open A, D of global/default to"))
        XCTAssertEqual(what(b), ["global/default/A", "global/default/D"])
        XCTAssertEqual(b.holds[0].seconds, b.holds[1].seconds, accuracy: 0.01)
        b.lockNow(nil, for: outside); XCTAssertEqual(what(b), [])
        // One name, also twice, is as `show` has it.
        for once in [false, true] {
            b.lockNow(nil, for: outside); _ = try get(b, "A", once: once); let was = approver.reasons.last
            b.lockNow(nil, for: outside); XCTAssertEqual(try several(b, ["A", "A"], once: once), ["A": "1"]); XCTAssertEqual(approver.reasons.last, was)
        }
        // An unlock is enough, and starts none.
        _ = try b.unlock(nil, seconds: 60, for: outside)
        try asks(0) { _ = try several(b, ["B", "C"]) }
        XCTAssertEqual(what(b), b.holds.map(\.what)); XCTAssertFalse(what(b).contains("global/default/B"))
    }

    func testSeveralEndTogetherAtTheTimeOfTheYes() throws {
        let b = try broker(unlock: 2)
        try set(b, ["A": "1", "B": "2", "C": "3"])
        try asks(1) {
            _ = try several(b, ["A", "B", "C"])
            for s in [["A", "B"], ["C", "A"]] { Thread.sleep(forTimeInterval: 0.6); _ = try several(b, s) } // That doesn't make it longer.
        }
        XCTAssertEqual(what(b).count, 3)
        Thread.sleep(forTimeInterval: 1)
        XCTAssertEqual(what(b), [])
        for n in ["A", "B", "C"] { try asks(1) { _ = try get(b, n) } }
    }

    /// One of the two spaces is unlocked: the prompt still has all of them, and only that one's stay open with it.
    func testSeveralWhereOneSpaceIsUnlocked() throws {
        let b = try broker()
        try set(b, ["A": "g", "C": "g"]); try set(b, ["A": "s", "X": "s", "Y": "s"], "strata")
        _ = try b.unlock("global", seconds: nil, for: outside)
        try asks(1) { for _ in 0..<2 { XCTAssertEqual(try several(b, ["X", "C", "A"], for: strata), ["X": "s", "C": "g", "A": "s"]) } }
        XCTAssertEqual(approver.reasons.last, "open X, A of strata/default and C, A of global/default to your programs for 1 hour, for Claude in strata to SHOW them")
        XCTAssertEqual(what(b).filter { $0.hasPrefix("strata") }, ["strata/default/A", "strata/default/X"])
        XCTAssertEqual(Set(what(b)).subtracting(["global/default/A", "global/default/C", "strata/default/A", "strata/default/X"]), [])
        XCTAssertEqual(Array(b.unlocked.keys), ["global"])
        try asks(1) { _ = try several(b, ["X", "Y"], for: strata) }
        try asks(0) { _ = try several(b, ["C", "A"]) }
    }

    func testAYesForSomeDoesNotLetMoreGo() throws {
        let setup = try broker()
        try set(setup, ["A": "1", "B": "2", "C": "3"])
        let b = try broker(prompts: false)
        let more = waiting(b) { try self.several(b, ["A", "B", "C"]) }, id = b.pending[0].id, some = waiting(b) { try self.several(b, ["B", "A"]) }
        try b.approve(b.pending[1].id); XCTAssertEqual(try some(), ["A": "1", "B": "2"])
        XCTAssertEqual(b.pending.map(\.id), [id]); XCTAssertEqual(what(b), ["global/default/A", "global/default/B"])
        try b.deny(id); XCTAssertThrowsError(try more())
        XCTAssertEqual(what(b), ["global/default/A", "global/default/B"])
    }

    func testThePromptForSeveralSaysWhereEachIs() throws {
        let b = try broker()
        try set(b, ["A": "g", "B": "g", "C": "g"]); try set(b, ["A": "s", "B": "s", "X": "s"], "strata")
        let who = "for Claude in strata to SHOW them", time = "to your programs for 1 hour"
        for (names, said, opens) in [
            (["X", "C"], "X of strata/default and C of global/default", ["global/default/C", "strata/default/X"]),
            (["B", "A"], "B, A of strata/default and global/default", ["global/default/A", "global/default/B", "strata/default/A", "strata/default/B"]),
            (["C", "X", "A"], "X, A of strata/default and C, A of global/default", ["global/default/A", "global/default/C", "strata/default/A", "strata/default/X"]),
        ] {
            b.lockNow(nil, for: outside)
            let got = try several(b, names, for: strata)
            XCTAssertEqual(approver.reasons.last, "open \(said) \(time), \(who)"); XCTAssertEqual(what(b), opens)
            XCTAssertEqual(got, Dictionary(uniqueKeysWithValues: names.map { ($0, $0 == "C" ? "g" : "s") }))
            _ = try several(b, names, for: strata, once: true)
            XCTAssertEqual(approver.reasons.last, "use \(said) just this once, \(who)")
        }
    }

    func testSeveralAreAllThereOrNobodyIsAsked() throws {
        let b = try broker()
        _ = try add(b, "KEY"); try set(b, ["A": "1", "B": "2"]); try set(b, ["P": "p", "Q": "q"], set: "prod")
        let hint = " What is asked for together has to be in one set: ward update A P --set NAME"
        for unlocked in [false, true] {
            b.lockNow(nil, for: outside)
            if unlocked { _ = try b.unlock(nil, seconds: nil, for: outside) }
            try asks(0) {
                for (names, set, said) in [
                    (["A", "NO", "NEITHER"], nil, "There is no variable NO in global."), (["KEY", "A"], nil, "There is no variable KEY in global."),
                    (["A", "P"], nil, "There is no variable P in global. It is in the set prod." + hint), (["A", "P"], "prod", "There is no variable A in global, set prod. It is in no set." + hint),
                    (["P", "Q"], nil, "There is no variable P in global. They are in the set prod: add --set prod"),
                    (["A", "B"], "prod", "There is no variable A in global, set prod. They are in no set: leave out --set."),
                ] as [([String], String?, String)] {
                    XCTAssertThrowsError(try several(b, names, set)) { XCTAssertEqual($0 as? WardError, WardError(said, .notFound)) }
                }
                for names in [[], nil] as [[String]?] {
                    var q = Request(.showNamed); (q.names, q.useUnlock) = (names, true)
                    XCTAssertThrowsError(try Control.answer(q, b, outside)) { XCTAssertEqual($0 as? WardError, WardError("Say which variables.")) }
                }
            }
        }
        // What the hint says to do works.
        _ = try b.shift(["A", "P"], in: nil, of: ["global"], .into("both"), always: nil, for: outside)
        XCTAssertEqual(try several(b, ["A", "P"], "both"), ["A": "1", "P": "p"])
    }

    func testNamesThatDoNotFitInOnePromptAreRefused() throws {
        let b = try broker()
        func name(_ c: String, _ n: Int) -> String { String(repeating: c, count: n) }
        /// What is left for the names, and what is between them.
        func room(_ rest: String) -> Int { 160 - "open \(rest) to your programs for 59 minutes, for 0123456789 to SHOW them".count }
        let one = room(" of global/default") - 2, two = room(" of strata/default and  of global/default")
        let here = [name("A", 20), name("B", one - 20)], over = [name("A", 20), name("C", one - 19)]
        let apart = [name("X", 20), name("Y", two - 20)], overApart = [name("X", 20), name("Z", two - 19)]
        try set(b, Dictionary(uniqueKeysWithValues: (here + [over[1], apart[1], overApart[1]]).map { ($0, "1") })); try set(b, [apart[0]: "1"], "strata")
        let long = Caller(pid: 0, command: String(repeating: "x", count: 300)), marks = Caller(pid: 0, command: "e" + String(repeating: "\u{301}", count: 300))
        let inStrata = Caller(pid: 0, command: "x", agent: String(repeating: "Agent", count: 30), space: "strata", candidates: ["strata"])
        for state in ["locked", "approved", "unlocked"] {
            b.lockNow(nil, for: outside)
            if state == "approved" { _ = try run(b, for: strata) }
            if state == "unlocked" { _ = try b.unlock(nil, seconds: nil, for: strata) }
            let open = what(b)
            for once in [true, false] {
                for (names, callers) in [(over, [outside, long, marks, strata]), (overApart, [strata, inStrata])] { for who in callers {
                    try asks(0) { XCTAssertThrowsError(try several(b, names, for: who, once: once)) {
                        let place = names == over ? "global/default" : "strata/default and global/default"
                        XCTAssertEqual($0 as? WardError, WardError("Those names are too long to show in one prompt, with where they are: \(place). Ask for fewer at a time, or for the whole set."))
                    } }
                    XCTAssertEqual(what(b), open)
                } }
                for (names, callers) in [(here, [outside, long, marks, strata]), (apart, [strata, inStrata])] { for who in callers {
                    if state == "locked" { b.lockNow(nil, for: outside) }
                    try asks(once || state == "locked" ? 1 : 0) { XCTAssertEqual(try several(b, names, for: who, once: once).count, 2) }
                    guard once || state == "locked" else { continue }
                    let said = approver.reasons.last!
                    XCTAssertLessThanOrEqual(said.unicodeScalars.count, 160); XCTAssertTrue(said.hasSuffix(" to SHOW them"), said)
                    XCTAssertTrue(said.hasPrefix(once ? "use " : "open ") && said.contains(once ? " just this once, for " : " to your programs for 1 hour, for "), said)
                    for n in names { XCTAssertTrue(said.contains(n), said) }
                    if [long, marks, inStrata].contains(who) { XCTAssertEqual(said.unicodeScalars.count, 160); XCTAssertTrue(said.contains("… to SHOW them")) }
                } }
            }
        }
        // The same names fit from outside a space, and not from where they are in both.
        try set(b, [here[0]: "s", here[1]: "s"], "strata")
        XCTAssertNoThrow(try several(b, here)); XCTAssertThrowsError(try several(b, here, for: strata)); XCTAssertNoThrow(try several(b, here, in: "global", for: strata))
        // One character can have any number of marks, which take up room too.
        let odd = "web" + String(repeating: "\u{301}", count: 90)
        try set(b, ["A": "1", "B": "2"], odd)
        try asks(0) { XCTAssertThrowsError(try several(b, ["A", "B"], in: odd)) }
    }

    func testSeveralAreForOnceWhereOneOfThemIs() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2", "V": "v"]); try set(b, ["P": "p", "Q": "q"], set: "prod", always: true); try set(b, ["S": "s", "T": "t"], "strata")
        try set(b, ["L": "l", "M": "m"], set: "lax"); _ = try b.shift(["M"], in: "lax", of: ["global"], .into("strict"), always: true, for: outside)
        for unlocked in [false, true] {
            b.lockNow(nil, for: outside)
            if unlocked { _ = try b.unlock("strata", seconds: nil, for: outside) } else { _ = try run(b); _ = try get(b, "L", "lax"); _ = try run(b, for: strata) }
            let open = what(b)
            for (names, set, space, once) in [(["A", "B"], nil, nil, true), (["P", "Q"], "prod", nil, false), (["L", "M"], "lax", nil, false), (["S", "T"], nil, "strata", false)] as [([String], String?, String?, Bool)] {
                try asks(2) { for _ in 0..<2 { XCTAssertEqual(try several(b, names, set, in: space, once: once).count, 2) } }
                XCTAssertTrue(approver.reasons.last!.hasPrefix("use \(names.joined(separator: ", ")) of \(space ?? "global")/\(set ?? "default") just this once, for "), approver.reasons.last!)
                XCTAssertEqual(what(b), open)
            }
        }
    }

    func testSeveralFailWhenOneChangesMeanwhile() throws {
        let setup = try broker()
        try set(setup, ["A": "1", "B": "2"]); try set(setup, ["X": "x"], "strata")
        let b = try broker(hold: 30, prompts: false)
        func yes(_ work: @escaping () throws -> Void) throws { let w = waiting(b, work); try b.approve(b.pending.last!.id); try w() }
        func shift(_ how: Broker.Shift, of space: String = "global") throws { try yes { _ = try b.shift(["A"], in: nil, of: [space], how, always: nil, for: self.outside) } }
        func always(_ on: Bool) throws { try yes { _ = try b.setAlways(on, name: "default", kind: .env, space: "global", for: self.outside) } }
        let changes: [(String, gone: Bool, () throws -> Void, () throws -> Void)] = [
            ("removed", true, { try yes { try b.removeVariable("A", set: "default", space: "global", for: self.outside) } }, { try yes { try self.set(b, ["A": "1"]) } }),
            ("out of the set", true, { try shift(.into("s")) }, { try shift(.outOf("s")) }),
            ("moved", true, { try shift(.space("strata")) }, { try shift(.space("global"), of: "strata") }),
            ("always", false, { try always(true) }, { try always(false) }),
        ]
        for (name, gone, change, undo) in changes { for undone in [false, true] {
            let opens = waiting(b) { try self.several(b, ["B", "A"]) }, once = waiting(b) { try self.several(b, ["B", "A"], once: true) }, id = b.pending[1].id
            try change(); if undone { try undo() }
            XCTAssertThrowsError(try opens(), name) { XCTAssertEqual($0 as? WardError, Broker.changedSince, name) }
            try b.approve(id)
            if gone, !undone { XCTAssertThrowsError(try once(), name) { XCTAssertEqual(($0 as? WardError)?.kind, .notFound, name) } } else { XCTAssertEqual(try once(), ["A": "1", "B": "2"], name) }
            XCTAssertEqual(what(b), [], name); XCTAssertEqual(b.pending, [], name)
            if !undone { try undo() }
            // And one that lasts ends for that one alone, or for both where it is the set that changed.
            let again = waiting(b) { try self.several(b, ["B", "A"]) }; try b.approve(b.pending[0].id); _ = try again()
            try change(); XCTAssertEqual(what(b), gone ? ["global/default/B"] : [], name)
            try undo(); b.lockNow(nil, for: outside)
        } }
    }

    func testAnAnswerForSeveralAnswersWhatIsInIt() throws {
        let setup = try broker(), phone = FakePhone()
        try set(setup, ["A": "1", "B": "2", "C": "3"]); try phone.pair(setup)
        for no in [true, false] {
            let b = try broker(prompts: false)
            let first = waiting(b) { try self.several(b, ["A", "B"]) }, id = b.pending[0].id
            let within = [["A"], ["B"], ["B", "A"]].map { n in waiting(b) { try self.several(b, n) } }
            let others = [["A", "C"], ["C"]].map { n in waiting(b) { try self.several(b, n) } } + [waiting(b) { try self.several(b, ["A", "B"], once: true) }, waiting(b) { try self.run(b) }]
            try no ? b.deny(id) : b.approve(id)
            for w in [first] + within {
                if no { XCTAssertThrowsError(try w()) { XCTAssertEqual($0 as? WardError, WardError("Refused.", .denied)) } } else { _ = try w() }
            }
            XCTAssertEqual(b.pending.count, others.count)
            XCTAssertEqual(what(b), no ? [] : ["global/default/A", "global/default/B"])
            // An unlock, here from a phone whose app knows nothing of these, lets all go but what is for once.
            try phone.unlock(b)
            for (i, w) in others.enumerated() where i != 2 { _ = try w() }
            XCTAssertEqual(b.pending.map(\.once), [true])
            try b.deny(b.pending[0].id); XCTAssertThrowsError(try others[2]())
        }
    }

    func testWhatWaitsAndTheLogNameEachOfSeveral() throws {
        let setup = try broker()
        try set(setup, ["A": "hunter2", "B": "hunter2"]); try set(setup, ["B": "hunter2"], "strata")
        let b = try broker(prompts: false)
        for (once, effect) in [(false, "hold"), (true, nil)] as [(Bool, String?)] {
            let w = waiting(b) { try self.several(b, ["A", "B"], for: self.strata, once: once) }, p = b.pending[0], said = "B of strata/default and A, B of global/default"
            XCTAssertEqual(p.purpose, "use \(said) to SHOW them"); XCTAssertEqual(p.effect, effect); XCTAssertEqual(p.once, once); XCTAssertEqual(p.seconds, 3600)
            try b.approve(p.id); _ = try w()
            XCTAssertEqual(b.log(last: 1).map { "\($0.event) \($0.who): \($0.detail)" }, ["read Claude in strata: \(said): SHOW them"])
            b.lockNow(nil, for: outside)
        }
        XCTAssertEqual(b.log(last: 50).filter { $0.event == "approved" }.map(\.detail), ["global/default/A, global/default/B, strata/default/B for 1 hour"])
        XCTAssertFalse(b.log(last: 50).contains { $0.detail.contains("hunter2") })
    }

    /// Only an app that says it shows all of the text gets a request for several.
    func testWhichPhonesAnswerForSeveral() throws {
        func watch(_ b: Broker, _ p: FakePhone, _ terms: Int?) throws -> [Pending] { try p.ask(b, .watch) { $0.terms = terms }.state!.pending }
        func answer(_ b: Broker, _ p: FakePhone, _ id: String, _ terms: Int?, then: Int?? = nil) throws {
            let o = try p.ask(b, .offer) { $0.request = id; $0.terms = terms }.offer!, sealed = try p.seal(o)
            if let then { _ = try watch(b, p, then) }
            _ = try p.ask(b, .release) { $0.offer = o.id; $0.sealed = sealed; $0.terms = then ?? terms }
        }
        let setup = try broker(), new = FakePhone(), old = FakePhone(), lock = NSLock()
        try set(setup, ["A": "1", "B": "2"]); try new.pair(setup, name: "New"); try old.pair(setup, name: "Old")
        for (p, n, terms) in [(new, 1, 2), (old, 2, 1)] as [(FakePhone, UInt8, Int)] {
            _ = try p.ask(setup, .push) { ($0.token, $0.app, $0.sandbox, $0.terms) = (Data(repeating: n, count: 32), "io.example.app", true, terms) }
        }
        var sent: [String] = [], o = Broker.Options()
        func told() -> [String] { lock.withLock { sent.sorted() } }
        (o.hold, o.prompts, o.tell) = (8, false, 0.1)
        var b = try Broker(home: home, approver: approver, options: o, push: { to, _, id, _, _ in lock.withLock { sent.append("\(to.token.prefix(2)) \(id)") } })
        for once in [false, true] {
            for (terms, then) in [(2, nil), (2, .some(1)), (3, nil)] as [(Int, Int??)] {
                let w = waiting(b) { try self.several(b, ["A", "B"], once: once) }, p = b.pending[0]
                XCTAssertEqual(try watch(b, new, terms), [p]); XCTAssertEqual(p.purpose, "use A, B of global/default to SHOW them")
                for (phone, less) in [(old, nil), (old, 1), (new, nil), (new, 1)] as [(FakePhone, Int?)] {
                    XCTAssertEqual(try watch(b, phone, less), [])
                    for kind in [Phone.Ask.Kind.offer, .deny] {
                        XCTAssertThrowsError(try phone.ask(b, kind) { $0.request = p.id; $0.terms = less }) { XCTAssertEqual($0 as? WardError, WardError("Nothing waits with the id \(p.id).")) }
                    }
                }
                _ = try watch(b, new, 2)
                for _ in 0..<300 where told().isEmpty { usleep(10000) }
                XCTAssertEqual(told(), ["01 \(p.id)"]); lock.withLock { sent = [] }
                try answer(b, new, p.id, terms, then: then)
                XCTAssertEqual(try w(), ["A": "1", "B": "2"])
                XCTAssertEqual(what(b), once ? [] : ["global/default/A", "global/default/B"]); XCTAssertEqual(b.unlocked, [:])
                for h in b.holds { XCTAssertEqual(h.seconds, 3600, accuracy: 5) }
                b.lockNow(nil, for: outside)
            }
        }
        var w = waiting(b) { try self.several(b, ["A", "B"]) }
        _ = try new.ask(b, .deny) { $0.request = b.pending[0].id; $0.terms = 2 }
        XCTAssertThrowsError(try w()) { XCTAssertEqual(($0 as? WardError)?.kind, .denied) }
        // All else is for both.
        for work in [{ _ = try self.get(b, "A") }, { _ = try self.several(b, ["A", "A"]) }, { _ = try self.run(b) }, { _ = try self.get(b, "A", once: true) }] as [() throws -> Void] {
            let w = waiting(b, work), id = b.pending[0].id
            XCTAssertEqual(try watch(b, old, nil), b.pending); XCTAssertEqual(try watch(b, new, 2), b.pending)
            try answer(b, old, id, nil); try w(); b.lockNow(nil, for: outside)
        }
        _ = try watch(b, old, 1); _ = try watch(b, new, 2)

        // Touch ID can't ask: a phone that can be shown it has its turn, and without one it is over at once.
        let hint = " A phone can answer this if its app supports it. If you have just updated the app, open it once."
        approver.answer = { throw Unavailable("It is locked.") }
        b = try broker(hold: 1.5)
        XCTAssertThrowsError(try several(b, ["A", "B"])) { XCTAssertEqual($0 as? WardError, WardError("Nobody answered in 1 seconds. This Mac could not ask: It is locked." + hint, .timedOut)) }
        b = try broker()
        w = waiting(b) { try self.several(b, ["A", "B"]) }
        try answer(b, new, b.pending[0].id, 2); XCTAssertEqual(try w().count, 2); b.lockNow(nil, for: outside)
        _ = try watch(b, new, 1)
        let start = Date()
        XCTAssertThrowsError(try several(b, ["A", "B"])) { XCTAssertEqual($0 as? WardError, WardError("It is locked." + hint, .cannotAsk)) }
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
        // Others say nothing of it, nor does this where no phone is paired.
        b = try broker(hold: 1)
        XCTAssertThrowsError(try get(b, "A")) { XCTAssertEqual($0 as? WardError, WardError("Nobody answered in 1 seconds. This Mac could not ask: It is locked.", .timedOut)) }
        approver.answer = {}
        try b.unpair("New", for: outside); try b.unpair("Old", for: outside)
        approver.answer = { throw Unavailable("It is locked.") }
        XCTAssertThrowsError(try several(b, ["A", "B"])) { XCTAssertEqual($0 as? WardError, WardError("It is locked.", .cannotAsk)) }
    }

    /// Uses, changes and locks from many programs at a time: all get an answer, and none more than it may.
    func testManyAtOnce() throws {
        let b = try broker(hold: 30), key = try add(b, "k")
        try set(b, ["A": "1", "B": "2"]); try set(b, ["P": "p"], set: "prod")
        let lock = NSLock(), group = DispatchGroup()
        var wrong: [String] = []
        func check(_ name: String, _ body: @escaping () throws -> Bool) {
            Thread.detachNewThread {
                for _ in 0..<15 {
                    var said: String?
                    do { if try !body() { said = "\(name): a wrong value" } } catch { if error as? WardError != Broker.changedSince { said = "\(name): \(error)" } }
                    if !b.unlocked.isEmpty { said = "\(name): a space is unlocked" }
                    if let said { lock.withLock { wrong.append(said) } }
                }
                group.leave()
            }
        }
        for _ in 0..<2 { for _ in 0..<5 { group.enter() }
            check("sign") { try self.sign(b, key); return true }
            check("one") { try self.get(b, "B") == ["B": "2"] }
            check("set") { try self.run(b).filter { $0.key != "A" } == ["B": "2"] }
            check("change") { try self.set(b, ["A": "1"]); return true }
            check("lock") { usleep(3000); b.lockNow(nil, for: self.outside); return true }
        }
        group.enter()
        check("always") {
            _ = try b.setAlways(true, name: "k", kind: .ssh, space: "global", for: self.outside)
            let still = b.holds.contains { $0.what == "global/k" }
            _ = try b.setAlways(false, name: "k", kind: .ssh, space: "global", for: self.outside)
            return !still
        }
        XCTAssertEqual(group.wait(timeout: .now() + 90), .success)
        XCTAssertEqual(wrong, [])
        XCTAssertEqual(b.pending, [])
        b.lockNow(nil, for: outside); XCTAssertTrue(b.isIdle)
    }
}

private extension Broker {
    func removeVariableForTest(_ name: String, _ t: HoldTests) throws {
        let w = t.waiting(self) { try self.removeVariable(name, set: "default", space: "global", for: t.outside) }
        try approve(pending[0].id)
        try w()
    }
}
