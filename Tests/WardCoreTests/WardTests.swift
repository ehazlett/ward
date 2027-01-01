import CryptoKit
import XCTest
@testable import WardCore

/// A device whose answers a test decides.
final class FakeApprover: Approver {
    let key: P256.KeyAgreement.PrivateKey
    init(key: P256.KeyAgreement.PrivateKey = .init()) { self.key = key }
    lazy var device = Device(id: "fake", name: "Fake", kind: .software, publicKey: key.publicKey.x963Representation, handle: nil, added: Date(timeIntervalSince1970: 0))
    private let lock = NSLock()
    private var _reasons: [String] = [], _cancelled = 0
    var reasons: [String] { lock.withLock { _reasons } }
    func forget() { lock.withLock { _reasons = [] } }
    var cancelled: Int { lock.withLock { _cancelled } }
    var answer: () throws -> Void = {}

    func release(_ spaces: [Space], for device: Device, reason: String) throws -> [String: SymmetricKey] {
        lock.withLock { _reasons.append(reason) }
        try answer()
        return try unwrap(spaces, device: device, key: key)
    }
    func cancel() { lock.withLock { _cancelled += 1 } }
}

extension Broker {
    /// Locks everything and forgets what was asked so far.
    func restartAsking(_ t: WardTests) throws { lockNow(nil, for: t.outside); t.approver.forget() }
}

final class WardTests: XCTestCase {
    var home: Home!, approver: FakeApprover!, code = ""
    let strata = Caller(pid: 0, command: "git push", agent: "Claude", space: "strata", candidates: ["strata"])
    let sylo = Caller(pid: 0, command: "git push", agent: "Codex", space: "sylo", candidates: ["sylo"])
    let outside = Caller(pid: 0, command: "zsh")

    override func setUpWithError() throws {
        home = Home(URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("ward-\(UUID().uuidString)"))
        approver = FakeApprover()
        code = try Broker.setUp(home: home, device: approver.device)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: home.url) }

    func broker(unlock: Double = 3600, hold: Double = 5, prompts: Bool = true) throws -> Broker {
        var o = Broker.Options()
        (o.unlock, o.hold, o.prompts) = (unlock, hold, prompts)
        return try Broker(home: home, approver: approver, options: o)
    }

    /// A new key file from ssh-keygen, read the way `ward key add` does.
    func makeKey(_ type: String, _ bits: String? = nil) throws -> (wire: Data, pub: String) {
        let file = home.url.appendingPathComponent("k-\(UUID().uuidString)").path
        let r = try Tool.run("/usr/bin/ssh-keygen", ["-q", "-t", type, "-N", "", "-C", "test", "-f", file] + (bits.map { ["-b", $0] } ?? []), timeout: 60)
        XCTAssertEqual(r.status, 0)
        return (try Ward.readKey(file), try String(contentsOfFile: file + ".pub", encoding: .utf8))
    }

    func set(_ b: Broker, _ values: [String: String], _ space: String, set: String = "default", always: Bool? = nil) throws {
        _ = try b.setVariables(values, set: set, space: space, always: always, for: outside)
    }

    // MARK: spaces

    func testASpaceAddsToAndOverridesTheGlobalOne() throws {
        let b = try broker()
        try set(b, ["A": "global", "B": "global"], "global")
        try set(b, ["B": "strata", "C": "strata"], "strata")
        try set(b, ["D": "sylo"], "sylo")
        XCTAssertEqual(try b.variables(set: "default", in: nil, for: strata, purpose: "x"), ["A": "global", "B": "strata", "C": "strata"])
        XCTAssertEqual(try b.variables(set: "default", in: nil, for: sylo, purpose: "x"), ["A": "global", "B": "global", "D": "sylo"])
        XCTAssertEqual(try b.variables(set: "default", in: nil, for: outside, purpose: "x"), ["A": "global", "B": "global"])
    }

    func testUnlockingOneSpaceOpensNoOther() throws {
        let b = try broker()
        try set(b, ["A": "1"], "strata"); try set(b, ["A": "2"], "sylo")
        b.lockNow(nil, for: outside)
        XCTAssertEqual(try b.unlock(nil, seconds: nil, for: strata), ["strata", "global"])
        XCTAssertEqual(Set(b.unlocked.keys), ["strata", "global"])
    }

    func testAnotherSpacesVariablesAlwaysAsk() throws {
        let b = try broker()
        try set(b, ["A": "1"], "strata")
        _ = try b.unlock(nil, seconds: nil, for: strata)
        let before = approver.reasons.count
        _ = try b.variables(set: "default", in: "strata", for: strata, purpose: "x")
        XCTAssertEqual(approver.reasons.count, before)
        _ = try b.variables(set: "default", in: "strata", for: sylo, purpose: "x")
        XCTAssertEqual(approver.reasons.count, before + 1)
        XCTAssertTrue(approver.reasons.last!.contains("Codex in sylo") && approver.reasons.last!.contains("strata/default"))
    }

    func testAWorktreesSpaceUsesItsRepositorys() throws {
        let b = try broker()
        try set(b, ["A": "1"], "strata")
        let c = Caller(pid: 0, command: "x", space: "agent-fix", candidates: ["agent-fix", "strata"])
        XCTAssertEqual(try b.variables(set: "default", in: nil, for: c, purpose: "x"), ["A": "1"])
    }

    // MARK: SSH keys

    func testEveryKeyTypeSignsAsSSHExpects() throws {
        let b = try broker()
        for (type, bits, flags) in [("ed25519", nil, 0), ("rsa", "3072", 2), ("rsa", "2048", 4), ("ecdsa", "256", 0), ("ecdsa", "384", 0), ("ecdsa", "521", 0)] as [(String, String?, UInt32)] {
            let (wire, pub) = try makeKey(type, bits), name = "\(type)-\(bits ?? "")-\(flags)"
            let item = try b.addKey(name: name, wire: wire, space: "global", always: false, for: outside)
            XCTAssertEqual(item.publicKey!.base64EncodedString(), String(pub.split(separator: " ")[1]), name)
            // ssh-keygen checks the signature: an SSHSIG around what the agent answers.
            let message = Data("hello".utf8), hash = Data(SHA512.hash(data: message))
            var inner = WireWriter(), outer = WireWriter()
            inner.data = Data("SSHSIG".utf8); ["file", "", "sha512"].forEach { inner.string($0) }; inner.string(hash)
            let signature = try b.sign(inner.data, with: item.publicKey!, flags: flags, for: outside)
            outer.data = Data("SSHSIG".utf8); outer.uint32(1); outer.string(item.publicKey!); ["file", "", "sha512"].forEach { outer.string($0) }; outer.string(signature)
            let sig = home.url.appendingPathComponent("s").path, allowed = home.url.appendingPathComponent("a").path
            try "-----BEGIN SSH SIGNATURE-----\n\(outer.data.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))\n-----END SSH SIGNATURE-----\n".write(toFile: sig, atomically: true, encoding: .utf8)
            try "me \(pub)".write(toFile: allowed, atomically: true, encoding: .utf8)
            let r = try Tool.run("/usr/bin/ssh-keygen", ["-Y", "verify", "-f", allowed, "-I", "me", "-n", "file", "-s", sig], input: message, timeout: 10)
            XCTAssertEqual(r.status, 0, "\(name): \(String(decoding: r.output + r.error, as: UTF8.self))")
        }
    }

    func testASpacesKeyIsNotThereForAnother() throws {
        let b = try broker()
        let mine = try b.addKey(name: "deploy", wire: makeKey("ed25519").wire, space: "strata", always: false, for: strata)
        let all = try b.addKey(name: "git", wire: makeKey("ed25519").wire, space: "global", always: false, for: strata)
        XCTAssertEqual(b.sshKeys(for: strata), [mine, all])
        XCTAssertEqual(b.sshKeys(for: sylo), [all])
        XCTAssertThrowsError(try b.sign(Data([1]), with: mine.publicKey!, flags: 0, for: sylo))
    }

    func testRSAWithSHA1IsRefused() throws {
        let b = try broker()
        let item = try b.addKey(name: "r", wire: makeKey("rsa", "2048").wire, space: "global", always: false, for: outside)
        XCTAssertThrowsError(try b.sign(Data([1]), with: item.publicKey!, flags: 0, for: outside))
    }

    func testTheAgentListsWhileLockedAndRefusesEverythingElse() throws {
        let b = try broker()
        _ = try b.addKey(name: "git", wire: makeKey("ed25519").wire, space: "global", always: false, for: outside)
        b.lockNow(nil, for: outside)
        let asked = approver.reasons.count
        var r = WireReader(AgentProtocol.answer(Data([11]), b, outside))
        XCTAssertEqual(try r.byte(), 12); XCTAssertEqual(try r.uint32(), 1)
        XCTAssertEqual(approver.reasons.count, asked)
        for m in [Data(), Data([17, 0, 0]), Data([18]), Data([19]), Data([22]), Data([27]), Data([13, 255, 255, 255, 255])] {
            XCTAssertEqual(AgentProtocol.answer(m, b, outside), AgentProtocol.failure)
        }
        XCTAssertEqual(b.items.count, 1)
    }

    // MARK: asking

    // MARK: for programs, such as swamp

    func kind(_ body: () throws -> Void) -> WardError.Kind? {
        do { try body(); return nil } catch { return (error as? WardError)?.kind ?? .other }
    }
    func show(_ b: Broker, _ name: String?, _ space: String? = nil, set: String = "default", unlock: Bool = true, for who: Caller? = nil) throws -> [String: String] {
        try b.variables(set: set, in: space, for: who ?? outside, purpose: "SHOW it", once: !unlock, names: name.map { [$0] })
    }

    func testReadingWithAnUnlockAsksOnlyWhileLocked() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2"], "global"); try set(b, ["K": "3"], "global", set: "prod", always: true)
        try set(b, ["S": "4"], "strata"); try b.restartAsking(self)
        for _ in 0..<3 { XCTAssertEqual(try show(b, "A"), ["A": "1"]) }
        XCTAssertEqual(approver.reasons.count, 1)
        for n in 2...3 { XCTAssertEqual(try show(b, "K", set: "prod"), ["K": "3"]); XCTAssertEqual(approver.reasons.count, n) }
        for n in 4...5 { XCTAssertEqual(try show(b, "A", unlock: false), ["A": "1"]); XCTAssertEqual(approver.reasons.count, n) }
        // Another's space is another's, open or not.
        _ = try b.unlock("strata", seconds: 60, for: outside)
        for n in 7...8 { XCTAssertEqual(try show(b, "S", "strata"), ["S": "4"]); XCTAssertEqual(approver.reasons.count, n) }
    }

    func testWhatIsNotThereIsToldApartAndAsksNobody() throws {
        let b = try broker()
        try set(b, ["A": "1"], "global"); try set(b, ["K": "3"], "global", set: "prod", always: true); try set(b, ["S": "4"], "strata")
        try b.restartAsking(self)
        for locked in [true, false] {
            if !locked { _ = try b.unlock("strata", seconds: 60, for: outside) }
            let asked = approver.reasons.count
            for (name, space, set) in [("NO", nil, "default"), ("A", "strata", "default"), ("A", nil, "prod"), ("A", nil, "none"), ("A", "nowhere", "default"), ("S", nil, "default")] as [(String, String?, String)] {
                if (name, space) != ("S", nil) { XCTAssertEqual(kind { _ = try b.list(name, set: set, space: space) }, .notFound, name) } // ls looks everywhere.
                XCTAssertEqual(kind { _ = try show(b, name, space, set: set) }, .notFound, name)
                XCTAssertEqual(kind { _ = try show(b, name, space, set: set, unlock: false) }, .notFound, name)
            }
            for (name, space, set) in [("A", "global", "default"), ("K", "global", "prod"), ("S", "strata", "default"), ("S", nil, nil)] as [(String, String?, String?)] {
                XCTAssertEqual(try b.list(name, set: set, space: space).map(\.item.variables), [[name]])
            }
            XCTAssertEqual(try b.list(space: "global").count, 2); XCTAssertEqual(try b.list(set: "prod").count, 1); XCTAssertEqual(try b.list().count, 3)
            XCTAssertEqual(approver.reasons.count, asked)
        }
    }

    func testAKeyIsNotTakenForAVariable() throws {
        let b = try broker()
        _ = try b.addKey(name: "A", wire: makeKey("ed25519").wire, space: "global", always: false, for: outside)
        XCTAssertEqual(try b.list("A").count, 1); XCTAssertEqual(kind { _ = try b.list("A", set: "default") }, .notFound)
        XCTAssertEqual(kind { _ = try show(b, "A") }, .notFound)
    }

    func testOnlyTheSpacesWithTheVariableAreOpened() throws {
        let b = try broker()
        try set(b, ["A": "global", "B": "global"], "global"); try set(b, ["B": "strata"], "strata")
        try b.restartAsking(self)
        XCTAssertEqual(try show(b, "A", for: strata), ["A": "global"]); XCTAssertEqual(b.holds.map(\.space), ["global"])
        XCTAssertEqual(try show(b, "B", for: strata), ["B": "strata"]); XCTAssertEqual(try show(b, nil, for: strata), ["A": "global", "B": "strata"])
    }

    func testEachWayOfFailingHasItsKind() throws {
        let b = try broker()
        try set(b, ["A": "1"], "global"); try b.restartAsking(self)
        approver.answer = { throw Refusal() }
        XCTAssertEqual(kind { _ = try show(b, "A") }, .denied)
        approver.answer = { throw NSError(domain: "x", code: 1) }
        XCTAssertEqual(kind { _ = try show(b, "A") }, .cannotAsk)
        XCTAssertEqual(kind { _ = try show(try broker(hold: 0.3, prompts: false), "A") }, .timedOut)
        XCTAssertEqual(kind { _ = try Client(home) }, .notRunning)
        XCTAssertEqual([.other, .notFound, .denied, .timedOut, .cannotAsk, .notRunning].map(\WardError.Kind.rawValue), [1, 3, 4, 5, 6, 7])
    }

    func testSwampIsNamed() throws {
        var c = Caller(pid: 0, command: "/x/ward get A", through: "swamp")
        XCTAssertEqual(c.who, "swamp")
        (c.agent, c.space) = ("Claude", "strata"); XCTAssertEqual(c.who, "Claude through swamp in strata")
        c.through = nil; XCTAssertEqual(c.who, "Claude in strata")
        XCTAssertEqual(Caller(pid: 0, command: "/x/ward get A").who, "ward")
    }

    func testAnAutomationSaysWhatItIsFor() throws {
        let swamp = Caller(pid: 0, command: "/x/ward get A", through: "swamp")
        XCTAssertEqual(swamp.named("Rein TestFlight").who, "Rein TestFlight")
        XCTAssertEqual(swamp.named(nil).who, "swamp")
        XCTAssertEqual(swamp.named(" \n").who, "swamp")
        XCTAssertFalse(swamp.named("a\nb\u{202E}c").who.contains("\n"))
        XCTAssertLessThanOrEqual(swamp.named(String(repeating: "x", count: 500)).who.count, 61)
        // An agent, or any other program, can't go by a name it picks.
        var agent = swamp; agent.agent = "Claude"
        XCTAssertEqual(agent.named("Rein TestFlight").who, "Claude through swamp")
        XCTAssertEqual(outside.named("Rein TestFlight").who, "zsh")
    }

    func testAnUnlockEnds() throws {
        let b = try broker(unlock: 1)
        try set(b, ["A": "1"], "global")
        _ = try b.unlock(nil, seconds: nil, for: outside)
        let asked = approver.reasons.count
        _ = try b.variables(set: "default", in: nil, for: outside, purpose: "x")
        XCTAssertEqual(approver.reasons.count, asked)
        Thread.sleep(forTimeInterval: 1.1)
        XCTAssertTrue(b.unlocked.isEmpty)
        _ = try b.variables(set: "default", in: nil, for: outside, purpose: "x")
        XCTAssertEqual(approver.reasons.count, asked + 1)
    }

    func testAlwaysAsksEachTimeAndUnlocksNothing() throws {
        let b = try broker()
        try set(b, ["A": "1"], "global", set: "prod", always: true)
        b.lockNow(nil, for: outside)
        let asked = approver.reasons.count
        for _ in 0..<2 { _ = try b.variables(set: "prod", in: nil, for: outside, purpose: "x") }
        XCTAssertEqual(approver.reasons.count, asked + 2)
        XCTAssertTrue(b.unlocked.isEmpty)
    }

    func testAlwaysCanBeChangedAndAskingLessAsks() throws {
        let b = try broker(), key = try makeKey("ed25519")
        let item = try b.addKey(name: "k", wire: key.wire, space: "global", always: false, for: outside)
        _ = try b.unlock(nil, seconds: nil, for: outside)
        func asks(_ body: () throws -> Void) rethrows -> Int { let n = approver.reasons.count; try body(); return approver.reasons.count - n }
        func sign() throws { _ = try b.sign(Data("x".utf8), with: item.publicKey!, flags: 0, for: outside) }

        XCTAssertEqual(try asks { _ = try b.setAlways(true, name: "k", kind: .ssh, space: "global", for: outside) }, 0) // Unlocked already.
        XCTAssertEqual(try asks { try sign(); try sign() }, 2)
        approver.answer = { throw Refusal() }
        XCTAssertThrowsError(try b.setAlways(false, name: "k", kind: .ssh, space: "global", for: outside))
        XCTAssertTrue(b.items[0].item.always)
        approver.answer = {}
        XCTAssertEqual(try asks { _ = try b.setAlways(false, name: "k", kind: .ssh, space: "global", for: outside) }, 1)
        XCTAssertTrue(approver.reasons.last!.contains("STOP"))
        XCTAssertEqual(try asks { try sign() }, 0)
        b.lockNow(nil, for: outside)
        XCTAssertEqual(try asks { _ = try b.setAlways(true, name: "k", kind: .ssh, space: "global", for: outside) }, 1)
        XCTAssertTrue(b.unlocked.isEmpty)
        _ = try b.setAlways(false, name: "k", kind: .ssh, space: "global", for: outside)
        XCTAssertEqual(b.items.count, 1)
        XCTAssertEqual(try broker().items[0].item.always, false) // It is saved.
        XCTAssertThrowsError(try b.setAlways(true, name: "none", kind: .ssh, space: "global", for: outside))
    }

    func testAKeyCanBeRenamedAndThatAlwaysAsks() throws {
        let b = try broker(), key = try makeKey("ed25519"), other = try makeKey("ed25519")
        let item = try b.addKey(name: "k", wire: key.wire, space: "global", always: true, for: outside)
        _ = try b.addKey(name: "taken", wire: other.wire, space: "global", always: false, for: outside)
        try set(b, ["A": "1"], "global", set: "vars")
        func rename(_ n: String, _ to: String) throws { _ = try b.renameKey(n, to: to, space: "global", for: outside) }
        func names() -> [String] { b.items.filter { $0.item.kind == .ssh }.map(\.item.name).sorted() }

        // What cannot be is refused without asking.
        var asked = approver.reasons.count
        for (n, to) in [("k", "taken"), ("k", "k"), ("k", "a b"), ("k", ""), ("k", "-x"), ("none", "x"), ("vars", "x")] { XCTAssertThrowsError(try rename(n, to), "\(n) to \(to)") }
        XCTAssertEqual(approver.reasons.count, asked)
        approver.answer = { throw Refusal() }
        XCTAssertThrowsError(try rename("k", "new"))
        XCTAssertEqual(names(), ["k", "taken"])
        approver.answer = {}

        _ = try b.unlock(nil, seconds: nil, for: outside)
        asked = approver.reasons.count
        try rename("k", "new")
        XCTAssertTrue(approver.reasons.last!.contains("RENAME the SSH key global/k to new"), approver.reasons.last!)
        try rename("taken", "vars") // A set of variables may have the name.
        XCTAssertEqual(approver.reasons.count, asked + 2) // Although it is unlocked, and this key does not always ask.
        let again = try broker()
        XCTAssertEqual(again.items.filter { $0.item.kind == .ssh }.map(\.item.name).sorted(), ["new", "vars"]) // It is saved.
        let now = again.items.first { $0.item.name == "new" }!.item
        XCTAssertEqual(now.id, item.id); XCTAssertEqual(now.publicKey, item.publicKey); XCTAssertTrue(now.always)
        XCTAssertNoThrow(try again.sign(Data("x".utf8), with: item.publicKey!, flags: 0, for: outside))
        XCTAssertTrue(approver.reasons.last!.contains("\"new\""), approver.reasons.last!)
        b.lockNow(nil, for: outside)
        try rename("new", "k")
        XCTAssertTrue(b.unlocked.isEmpty)
    }

    func testARefusalFailsTheRequest() throws {
        let b = try broker()
        try set(b, ["A": "1"], "global")
        b.lockNow(nil, for: outside)
        approver.answer = { throw Refusal() }
        XCTAssertThrowsError(try b.variables(set: "default", in: nil, for: outside, purpose: "x")) { XCTAssertEqual($0 as? WardError, WardError("Refused.", .denied)) }
        XCTAssertTrue(b.unlocked.isEmpty)
    }

    func testOneAnswerLetsEverythingWaitingForThatSpaceGo() throws {
        let b = try broker()
        try set(b, ["A": "1"], "global")
        b.lockNow(nil, for: outside)
        let asked = approver.reasons.count
        approver.answer = { Thread.sleep(forTimeInterval: 0.5) }
        let done = expectation(description: "all"); done.expectedFulfillmentCount = 5
        for _ in 0..<5 { Thread.detachNewThread { if (try? b.variables(set: "default", in: nil, for: self.outside, purpose: "x")) != nil { done.fulfill() } } }
        wait(for: [done], timeout: 4)
        XCTAssertEqual(approver.reasons.count, asked + 1)
    }

    func testNobodyAnswering() throws {
        try set(broker(), ["A": "1"], "global")
        let b = try broker(hold: 1, prompts: false)
        XCTAssertThrowsError(try b.variables(set: "default", in: nil, for: outside, purpose: "x")) { XCTAssertTrue("\($0)".contains("Nobody answered")) }
        XCTAssertTrue(b.pending.isEmpty)
    }

    func testAPromptLeftUnansweredIsTakenDownAndItsLateAnswerIgnored() throws {
        try set(broker(), ["A": "1"], "global")
        let b = try broker(hold: 1)
        approver.answer = { Thread.sleep(forTimeInterval: 1.6) }
        XCTAssertThrowsError(try b.variables(set: "default", in: nil, for: outside, purpose: "x"))
        XCTAssertEqual(approver.cancelled, 1)
        Thread.sleep(forTimeInterval: 1)
        XCTAssertTrue(b.unlocked.isEmpty)
    }

    func testARequestCanBeApprovedOrDeniedFromElsewhere() throws {
        try set(broker(), ["A": "1"], "global")
        let b = try broker(prompts: false)
        for approve in [true, false] {
            b.lockNow(nil, for: outside)
            let done = expectation(description: "answered")
            Thread.detachNewThread {
                XCTAssertEqual((try? b.variables(set: "default", in: nil, for: self.outside, purpose: "x")) != nil, approve)
                done.fulfill()
            }
            while b.pending.isEmpty { usleep(10000) }
            let asked = approver.reasons.count
            if approve { try b.approve(b.pending[0].id) } else { try b.deny(b.pending[0].id) }
            wait(for: [done], timeout: 3)
            XCTAssertEqual(approver.reasons.count, asked + (approve ? 1 : 0)) // Approving still takes the device.
        }
    }

    func testAWatcherIsLeftToAskAndTouchIDTakesOverWhenItGoes() throws {
        try set(broker(), ["A": "1"], "global")
        let b = try broker(hold: 10)
        let start = b.watch(since: nil, seconds: 0, for: 0)
        XCTAssertTrue(start.pending.isEmpty)
        let done = expectation(description: "answered")
        Thread.detachNewThread {
            XCTAssertNotNil(try? b.variables(set: "default", in: nil, for: self.outside, purpose: "x"))
            done.fulfill()
        }
        let seen = b.watch(since: start.version, seconds: 5, for: 0)
        XCTAssertEqual(seen.pending.count, 1)
        XCTAssertEqual(seen.pending.first?.seconds, 3600)
        let asked = approver.reasons.count
        _ = b.watch(since: seen.version, seconds: 1, for: 0)
        XCTAssertEqual(approver.reasons.count, asked) // Watched: nothing is asked by itself,
        wait(for: [done], timeout: 6) // and with nobody watching any more, Touch ID is.
        XCTAssertEqual(approver.reasons.count, asked + 1)
        let after = b.watch(since: seen.version, seconds: 0, for: 0)
        XCTAssertTrue(after.pending.isEmpty)
        XCTAssertEqual(after.holds?.map(\.what), ["global/default/A"])
    }

    func testAskingToUnlockGoesStraightToTouchID() throws {
        let b = try broker()
        _ = b.watch(since: nil, seconds: 0, for: 0)
        let begun = Date()
        _ = try b.unlock("global", seconds: 60, for: strata)
        XCTAssertLessThan(Date().timeIntervalSince(begun), 1)
        XCTAssertEqual(approver.reasons.last, "unlock global for 1 minute, asked for by Claude in strata")
    }

    // MARK: what is stored

    func testNoSecretIsInAnyFile() throws {
        let b = try broker()
        try set(b, ["TOKEN": "hunter2-secret"], "strata")
        _ = try b.variables(set: "default", in: nil, for: strata, purpose: "x")
        _ = b.log(last: 10)
        let files = FileManager.default.enumerator(at: home.url, includingPropertiesForKeys: nil)!.compactMap { $0 as? URL }.filter { !$0.hasDirectoryPath }
        XCTAssertGreaterThan(files.count, 2) // The copies are among them.
        for f in files {
            let data = try Data(contentsOf: f)
            XCTAssertNil(data.range(of: Data("hunter2".utf8)), f.path)
            XCTAssertNil(data.range(of: Data("hunter2-secret".utf8).base64EncodedData()), f.path)
            XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: f.path)[.posixPermissions] as? Int, 0o600, f.path)
        }
    }

    func testChangingARecordOutsideWardIsNoticed() throws {
        try set(broker(), ["A": "1"], "strata", always: true)
        let good = try home.load()
        let changes: [(inout Keyring) -> Void] = [
            { $0.items[0].always = false }, { $0.items[0].name = "other" }, { $0.items[0].variables = [] },
            { $0.spaces[1].name = "sylo" }, { $0.items[0].space = $0.spaces[0].id },
        ]
        for change in changes {
            var bad = good
            change(&bad)
            try home.save(bad)
            let b = try broker(), name = bad.items[0].name, space = bad.spaces.first { $0.id == bad.items[0].space }!.name
            XCTAssertThrowsError(try b.variables(set: name, in: space, for: strata, purpose: "x")) { XCTAssertTrue("\($0)".contains("changed outside Ward")) }
        }
    }

    func testAnAddedDeviceGetsNoNewSpacesKey() throws {
        var ring = try home.load()
        ring.devices.append(Device(id: "evil", name: "Evil", kind: .phone, publicKey: P256.KeyAgreement.PrivateKey().publicKey.x963Representation, handle: nil, added: Date()))
        try home.save(ring)
        let b = try broker()
        XCTAssertThrowsError(try set(b, ["A": "1"], "strata")) { XCTAssertTrue("\($0)".contains("devices was changed")) }
        XCTAssertEqual(b.spaces.map(\.name), ["global"])
    }

    func testRecoveryGivesANewDeviceEverything() throws {
        try set(broker(), ["A": "1"], "strata")
        let next = FakeApprover()
        next.device.id = "next"
        XCTAssertThrowsError(try Broker.recover(home: home, code: Crypto.newRecoveryCode(), device: next.device))
        try Broker.recover(home: home, code: code.lowercased().replacingOccurrences(of: "-", with: " "), device: next.device)
        XCTAssertThrowsError(try broker().variables(set: "default", in: nil, for: strata, purpose: "x")) // The old device's key is gone.
        approver = next
        XCTAssertEqual(try broker().variables(set: "default", in: nil, for: strata, purpose: "x"), ["A": "1"])
    }

    func testCopiesAreKeptAndCanRestore() throws {
        let b = try broker()
        try set(b, ["A": "1"], "strata")
        for n in 0..<8 { try set(b, ["B": "\(n)"], "global") }
        XCTAssertEqual(Copies.all(home).count, Copies.kept)
        XCTAssertEqual(try Copies.newest(home), try home.load())
        try Data("half a keyr".utf8).write(to: home.keyring)
        XCTAssertThrowsError(try broker()) { XCTAssertTrue("\($0)".contains("--from-copy")) }
        try Data().write(to: Copies.all(home)[0].file) // A damaged copy is passed over.
        try Broker.recover(Copies.newest(home), home: home, code: code, device: approver.device)
        let c = try broker()
        XCTAssertEqual(try c.variables(set: "default", in: nil, for: strata, purpose: "x"), ["A": "1", "B": "6"])
        try FileManager.default.removeItem(at: Copies.folder(home))
        try Data().write(to: Copies.folder(home)) // In the way: changes still work, and it is said.
        try set(c, ["B": "x"], "global")
        XCTAssertNotEqual(c.copies, "ok")
        try FileManager.default.removeItem(at: Copies.folder(home))
        try set(c, ["B": "y"], "global")
        XCTAssertEqual(c.copies, "ok")
    }

    func testWhatIsRemovedIsInNoCopy() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2"], "global"); try set(b, ["C": "3"], "strata")
        try b.removeVariable("A", set: "default", space: "global", for: outside)
        for c in Copies.all(home) { XCTAssertFalse(try home.load(c.file).items.contains { $0.variables.contains("A") }) }
        try set(b, ["D": "4"], "global")
        try b.remove("default", kind: .env, space: "strata", for: outside)
        for c in Copies.all(home) { XCTAssertFalse(try home.load(c.file).items.contains { $0.variables == ["C"] }) }
        XCTAssertEqual(try Copies.newest(home), try home.load())
    }

    func testABackupIsNewEachTimeAndMustBeWhole() throws {
        try set(broker(), ["A": "1"], "strata")
        let dir = home.url.appendingPathComponent("usb"), now = Date()
        XCTAssertThrowsError(try Ward.backUp(home, to: dir.path)) // No such folder.
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let made = try Ward.backUp(home, to: dir.path, now: now)
        XCTAssertTrue(made.sameDisk)
        XCTAssertThrowsError(try Ward.backUp(home, to: dir.path, now: now)) // Never over another.
        XCTAssertEqual(try Ward.check(backup: made.path, code: code), ["strata/default"])
        XCTAssertThrowsError(try Ward.check(backup: made.path, code: Crypto.newRecoveryCode()))

        var ring = try home.load(URL(fileURLWithPath: made.path))
        ring.items[0].sealed[20] ^= 1
        let bad = dir.appendingPathComponent("bad.json")
        try JSONEncoder.stable.encode(ring).write(to: bad)
        XCTAssertThrowsError(try Ward.check(backup: bad.path, code: code))
    }

    func testInstallingReplacesTheWholeApp() throws {
        let files = FileManager.default, app = home.url.appendingPathComponent("Applications/Ward.app")
        for (n, extra) in [(1, "only-in-1"), (2, "only-in-2")] {
            let new = home.url.appendingPathComponent("build\(n)/Ward.app")
            try files.createDirectory(at: new, withIntermediateDirectories: true)
            try Data("\(n)".utf8).write(to: new.appendingPathComponent("program")); try Data().write(to: new.appendingPathComponent(extra))
            try Ward.replaceApp(app, with: new)
            XCTAssertEqual(try Set(files.contentsOfDirectory(atPath: app.path)), ["program", extra])
            XCTAssertEqual(try files.contentsOfDirectory(atPath: app.deletingLastPathComponent().path), ["Ward.app"])
        }
        XCTAssertThrowsError(try Ward.replaceApp(app, with: home.url.appendingPathComponent("none/Ward.app")))
        XCTAssertEqual(try String(contentsOf: app.appendingPathComponent("program"), encoding: .utf8), "2") // Still there.
    }

    func testAnAppInApplicationsIsRunWhereItIs() {
        let folder = home.url.appendingPathComponent("Applications")
        XCTAssertTrue(Ward.isInPlace(folder.appendingPathComponent("Ward.app"), among: [folder]))
        XCTAssertFalse(Ward.isInPlace(home.url.appendingPathComponent("build/Ward.app"), among: [folder]))
        XCTAssertFalse(Ward.isInPlace(folder.appendingPathComponent("More/Ward.app"), among: [folder]))
        XCTAssertTrue(Ward.isInPlace(URL(fileURLWithPath: "/Applications/Ward.app")))
    }

    func testAReplacedAppIsNoticedOnceItIsWhole() throws {
        let files = FileManager.default, app = home.url.appendingPathComponent("Ward.app"), program = app.appendingPathComponent("Contents/MacOS/ward")
        func put(_ version: String) throws {
            try files.createDirectory(at: program.deletingLastPathComponent(), withIntermediateDirectories: true)
            try PropertyListSerialization.data(fromPropertyList: ["CFBundleShortVersionString": version, "WardCommit": "abc"], format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
            try Data(version.utf8).write(to: program, options: .atomic)
        }
        try put("1.0.0")
        let installed = try XCTUnwrap(Installed(program: program))
        XCTAssertNil(installed.replacement { _ in true })
        let held = try FileHandle(forReadingFrom: program); defer { try? held.close() } // As a running program holds its file.
        try files.removeItem(at: app)
        XCTAssertNil(installed.replacement { _ in true }) // Gone, for a moment or for good.
        try put("1.1.0")
        XCTAssertNil(installed.replacement { _ in false })
        XCTAssertNil(installed.replacement()) // It is not signed.
        XCTAssertEqual(installed.replacement { _ in true }, "1.1.0 (abc)")
        XCTAssertNil(Installed(program: home.url.appendingPathComponent("bin/ward")))
    }

    func testAnUpdateWaitsUntilNothingIsUnlocked() throws {
        let b = try broker()
        XCTAssertTrue(b.isIdle)
        try set(b, ["A": "1"], "global")
        _ = try b.unlock(nil, seconds: nil, for: outside)
        XCTAssertFalse(b.isIdle)
        b.lockNow(nil, for: outside)
        XCTAssertTrue(b.isIdle)
    }

    func testRemovingAsks() throws {
        let b = try broker()
        try set(b, ["A": "1"], "global")
        approver.answer = { throw Refusal() }
        XCTAssertThrowsError(try b.remove("default", kind: .env, space: "global", for: outside))
        XCTAssertEqual(b.items.count, 1)
    }

    func testRemovingOneVariableKeepsTheRest() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2"], "global")
        let asked = approver.reasons.count
        try b.removeVariable("A", set: "default", space: "global", for: outside)
        XCTAssertEqual(approver.reasons.count, asked + 1)
        XCTAssertTrue(approver.reasons.last!.contains("REMOVE A from global/default"))
        XCTAssertEqual(try b.variables(set: "default", in: nil, for: outside, purpose: "x"), ["B": "2"])
        XCTAssertThrowsError(try b.removeVariable("A", set: "default", space: "global", for: outside))
        try b.removeVariable("B", set: "default", space: "global", for: outside)
        XCTAssertTrue(b.items.isEmpty)
    }

    // MARK: sets

    func shift(_ b: Broker, _ names: [String], from set: String? = nil, of space: String = "global", _ how: Broker.Shift, always: Bool? = nil) throws {
        _ = try b.shift(names, in: set, of: [space], how, always: always, for: outside)
    }
    func read(_ b: Broker, _ set: String = "default", _ space: String = "global") -> [String: String]? { try? b.variables(set: set, in: space, for: outside, purpose: "x") }
    func asks(_ body: () throws -> Void) rethrows -> Int { let n = approver.reasons.count; try body(); return approver.reasons.count - n }

    func testAVariableIsInSeveralSetsWithOneValue() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2", "C": "3"], "global")
        XCTAssertEqual(try asks { try shift(b, ["A", "B"], .into("one")) }, 1)
        XCTAssertEqual(approver.reasons.last!.contains("PUT in global/one: A, B"), true, approver.reasons.last!)
        XCTAssertEqual(read(b), ["C": "3"])
        XCTAssertEqual(read(b, "one"), ["A": "1", "B": "2"])
        try shift(b, ["A"], .into("two"))
        XCTAssertEqual(read(b, "one"), ["A": "1", "B": "2"])
        XCTAssertEqual(read(b, "two"), ["A": "1"])
        XCTAssertEqual(b.items.first { $0.item.name == "two" }?.item.variables, ["A"])
        XCTAssertEqual(try home.load().items.filter { $0.variables.contains("A") }.count, 1)
        // Set through either, it is new in both, and the prompt says so.
        try set(b, ["A": "new", "D": "4"], "global", set: "two")
        XCTAssertEqual(read(b, "one")?["A"], "new")
        XCTAssertEqual(read(b, "two"), ["A": "new", "D": "4"])
        XCTAssertNil(read(b, "one")?["D"])
        XCTAssertEqual(try b.variables(set: "two", in: nil, for: outside, purpose: "x", names: ["A"]), ["A": "new"])
        XCTAssertEqual(read(try broker(), "two"), ["A": "new", "D": "4"]) // It is saved.

        // Out of the set that has the value, then of its last.
        try shift(b, ["A"], .outOf("one"))
        XCTAssertEqual(read(b, "one"), ["B": "2"])
        XCTAssertEqual(read(b, "two"), ["A": "new", "D": "4"])
        try shift(b, ["A"], .outOf("two"))
        XCTAssertEqual(read(b, "two"), ["D": "4"])
        XCTAssertEqual(read(b), ["A": "new", "C": "3"])
        try shift(b, ["D"], .outOf("two"))
        XCTAssertFalse(b.items.contains { $0.item.name == "two" }) // An empty set is gone.
    }

    func testWhatCannotBeMovedIsRefusedWithoutAsking() throws {
        let b = try broker(), key = try makeKey("ed25519")
        _ = try b.addKey(name: "k", wire: key.wire, space: "global", always: false, for: outside)
        try set(b, ["A": "1", "B": "2"], "global"); try set(b, ["A": "own"], "global", set: "one"); try set(b, ["B": "own"], "global", set: "two")
        try set(b, ["A": "there"], "strata")
        let before = try home.load()
        XCTAssertEqual(try asks {
            for (n, how) in [("A", Broker.Shift.into("one")), ("A", .into("default")), ("A", .into("a b")), ("none", .into("one")), ("k", .into("one")), ("A", .outOf("two")), ("A", .outOf("default")),
                             ("A", .outOf("one")), ("A", .space("global")), ("none", .space("strata"))] {
                XCTAssertThrowsError(try shift(b, [n], how), "\(n) \(how)")
            }
            XCTAssertThrowsError(try shift(b, ["B"], from: "two", .into("default"))) { XCTAssertTrue("\($0.localizedDescription)".contains("--rm-set")) }
            XCTAssertThrowsError(try shift(b, ["A"], .into("three"))) // Which of the two?
            XCTAssertThrowsError(try shift(b, ["A"], from: "default", .space("strata"))) // It has one.
            XCTAssertThrowsError(try shift(b, ["B", "none"], .into("three")))
            XCTAssertThrowsError(try shift(b, [], .space("strata")))
            XCTAssertThrowsError(try shift(b, [], from: "none", .space("strata")))
        }, 0)
        approver.answer = { throw Refusal() }
        XCTAssertThrowsError(try shift(b, ["B"], from: "default", .into("three")))
        XCTAssertEqual(try home.load().items, before.items)
        approver.answer = {}
        try shift(b, ["A"], from: "default", .into("three"))
        XCTAssertEqual(read(b, "one"), ["A": "own"])
        XCTAssertEqual(read(b, "three"), ["A": "1"])
    }

    func testTheStrictestSetOfAVariableDecides() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2"], "global")
        _ = try b.unlock(nil, seconds: nil, for: outside)
        try shift(b, ["A"], .into("strict"), always: true)
        XCTAssertTrue(approver.reasons.last!.contains("to ask EVERY time"))
        XCTAssertEqual(asks { _ = read(b); _ = read(b) }, 0)
        try shift(b, ["A"], .into("loose"))
        XCTAssertEqual(asks { _ = read(b, "loose"); _ = read(b, "loose") }, 2)
        try set(b, ["C": "3"], "global", set: "loose")
        XCTAssertEqual(try asks { _ = try b.variables(set: "loose", in: nil, for: outside, purpose: "x", names: ["C"]) }, 0) // Not one of those.
        XCTAssertTrue(try b.list("A", set: "loose")[0].item.always)
        XCTAssertFalse(try b.list("C", set: "loose")[0].item.always)
        XCTAssertEqual(try asks { try set(b, ["A": "4"], "global", set: "loose") }, 1)

        // What stops asking is said, and is not by chance.
        try shift(b, ["A"], .outOf("strict"))
        XCTAssertTrue(approver.reasons.last!.contains("STOP asking"))
        XCTAssertEqual(asks { _ = read(b, "loose") }, 0)
        _ = try b.setAlways(true, name: "default", kind: .env, space: "global", for: outside)
        XCTAssertEqual(try asks { XCTAssertThrowsError(try shift(b, ["B"], .into("loose"))) }, 0)
        try shift(b, ["B"], .into("loose"), always: false)
        XCTAssertTrue(approver.reasons.last!.contains("STOP asking"))
        // All of a set there already is made to ask.
        try set(b, ["D": "1"], "global")
        try shift(b, ["D"], .into("loose"), always: true)
        XCTAssertTrue(approver.reasons.last!.contains("ALL of it"))
        // A new set asks as the one it came from did.
        try set(b, ["E": "1"], "global", always: true)
        try shift(b, ["E"], .into("fresh"))
        XCTAssertEqual(asks { _ = read(b, "fresh") }, 1)
    }

    func testMovingToAnotherSpaceTakesTheSetsAlong() throws {
        let b = try broker(), key = try makeKey("ed25519")
        let item = try b.addKey(name: "k", wire: key.wire, space: "global", always: true, for: outside)
        try set(b, ["A": "1", "B": "2", "C": "3"], "global")
        try shift(b, ["A", "B"], .into("one"), always: true); try shift(b, ["A"], .into("two"))
        try shift(b, ["A", "C", "k"], .space("strata")) // A new one.
        XCTAssertTrue(approver.reasons.last!.contains("MOVE from global to strata"))
        XCTAssertEqual(read(b, "one"), ["B": "2"])
        XCTAssertNil(read(b, "two")); XCTAssertNil(read(b))
        XCTAssertEqual(read(b, "one", "strata"), ["A": "1"]); XCTAssertEqual(read(b, "two", "strata"), ["A": "1"]); XCTAssertEqual(read(b, "default", "strata"), ["C": "3"])
        XCTAssertTrue(try b.list("A", set: "two", space: "strata")[0].item.always)
        let moved = b.items.filter { $0.item.kind == .ssh }
        XCTAssertEqual(moved.map(\.space), ["strata"]); XCTAssertTrue(moved[0].item.always)
        _ = try b.sign(Data("x".utf8), with: item.publicKey!, flags: 0, for: strata)
        // A whole set.
        try shift(b, [], from: "one", .space("sylo"))
        XCTAssertEqual(read(b, "one", "sylo"), ["B": "2"])
        XCTAssertNil(read(b, "one"))
        for c in Copies.all(home) { XCTAssertFalse(try home.load(c.file).items.contains { i in i.variables.contains("B") && (try? home.load().space(id: i.space)?.name) == "global" }) }
    }

    func testRemovingASetKeepsWhatAnotherHas() throws {
        let b = try broker()
        try set(b, ["A": "1", "B": "2"], "global", set: "one")
        try shift(b, ["A"], .into("two")); try shift(b, ["A"], .into("three"))
        try b.remove("one", kind: .env, space: "global", for: outside)
        XCTAssertNil(read(b, "one")); XCTAssertEqual(read(b, "two"), ["A": "1"]); XCTAssertEqual(read(b, "three"), ["A": "1"])
        try b.remove("three", kind: .env, space: "global", for: outside)
        XCTAssertNil(read(b, "three")); XCTAssertEqual(read(b, "two"), ["A": "1"])
        try shift(b, ["A"], .into("four"))
        try b.removeVariable("A", set: "four", space: "global", for: outside)
        XCTAssertTrue(approver.reasons.last!.contains("global/four and global/two"))
        XCTAssertTrue(b.items.isEmpty)
    }

    func testTheSetsOfAVariableCannotBeChangedInTheFile() throws {
        let b = try broker()
        try set(b, ["A": "1"], "global", set: "one", always: true)
        XCTAssertEqual(try home.load().version, 1) // As before, until something is shared.
        try shift(b, ["A"], .into("two"))
        var ring = try home.load()
        XCTAssertEqual(ring.version, 4)
        let at = ring.items.firstIndex { $0.variables == ["A"] }!
        ring.items[at].also = ["A": ["two", "loose"]]
        try home.save(ring)
        XCTAssertNil(read(try broker(), "loose"))
    }

    func testAnOldWardStillRunningIsSaidToBe() throws {
        let b = try broker(), unknown = Data(#"{"verb":"fromTheFuture"}"#.utf8)
        let server = try SocketServer(path: home.controlSocket) { Control.serve($0, b) }
        let link = try Connection(to: home.controlSocket)
        XCTAssertTrue(link.send(unknown))
        let said = try JSONDecoder.stable.decode(Reply.self, from: XCTUnwrap(link.message(limit: 1 << 20)))
        XCTAssertEqual(said.error, Control.outdated.message)
        link.close()
        _ = server

        // One from before says it its own way. That is only taken for this when there is an update.
        for (update, wanted) in [("9.9.9", true), (nil, false)] as [(String?, Bool)] {
            let old = Home(home.url.appendingPathComponent(wanted ? "o1" : "o2"))
            try FileManager.default.createDirectory(at: old.url, withIntermediateDirectories: true)
            try old.save(home.load())
            b.update = update
            let s = try SocketServer(path: old.controlSocket) { link in
                while let m = link.message(limit: 1 << 20) {
                    var r = Reply()
                    if String(decoding: m, as: UTF8.self).contains("status") { r = try! Control.answer(Request(.status), b, self.outside) }
                    else { do { _ = try JSONDecoder.stable.decode(Request.self, from: unknown) } catch { r.error = "Ward could not do that: \(error.localizedDescription)" } }
                    _ = link.send(try! JSONEncoder.stable.encode(r))
                }
            }
            XCTAssertThrowsError(try Client(old).ask(Request(.move))) { XCTAssertEqual($0.localizedDescription == Control.outdated.message, wanted, $0.localizedDescription) }
            _ = s
        }
    }

    // MARK: the small parts

    func testEnvFiles() throws {
        let text = "# c\nexport A=1\nB=\"two \\\"words\\\"\\n\"\nC='x # $y'\nD=a b # c\nE=\nF=a=b#c\r\n"
        XCTAssertEqual(try Ward.parse(env: text), ["A": "1", "B": "two \"words\"\n", "C": "x # $y", "D": "a b", "E": "", "F": "a=b#c"])
        XCTAssertThrowsError(try Ward.parse(env: "A=\"open"))
        XCTAssertThrowsError(try Ward.parse(env: "nonsense"))
    }

    func testPromptsCannotBeForged() { XCTAssertEqual(plain("a\nb\u{202E}c\u{1B}[2J"), "a b c [2J") }

    func testBigNumbers() {
        for (a, m) in [(0x12345678, 0xFE01), (5, 7), (7, 7), (0xFFFFFFFF, 0xFFFF), (0x80000000, 0x8001)] {
            let bytes = (0..<4).map { UInt8(a >> (24 - 8 * $0) & 255) }
            let r = DER.mod(Data(bytes), Data([UInt8(m >> 8), UInt8(m & 255)])).reduce(0) { $0 << 8 | Int($1) }
            XCTAssertEqual(r, a % m)
        }
        XCTAssertEqual(DER.minusOne(Data([1, 0, 0])), Data([0, 255, 255]))
    }

    func testBase32() {
        let d = Data((0..<20).map { UInt8($0 * 13 % 256) })
        XCTAssertEqual(Base32.decode(Base32.encode(d)), d)
        XCTAssertNil(Base32.decode("U*"))
    }

    // MARK: phones

    /// A phone's side, with a key in memory for the one in its Secure Enclave.
    final class FakePhone {
        let key = P256.KeyAgreement.PrivateKey()
        var pub: Data { key.publicKey.x963Representation }
        func ask(_ b: Broker, _ kind: Phone.Ask.Kind, _ fill: (inout Phone.Ask) -> Void = { _ in }) throws -> Phone.Answer {
            var q = Phone.Ask(kind)
            q.key = pub
            fill(&q)
            return try b.answer(q, pid: 0)
        }
        func pair(_ b: Broker, name: String = "iPhone") throws { _ = try ask(b, .pair) { $0.name = name } }
        func seal(_ o: Phone.Offer, change: (Data) -> Data = { $0 }) throws -> Phone.Sealed {
            var keys: [String: Data] = [:]
            for s in o.spaces {
                let k = try Crypto.unwrap(Wrapped(encapsulated: s.wrapped.encapsulated, ciphertext: s.wrapped.ciphertext), space: s.id, device: o.device, with: key)
                keys[s.id] = change(k.withUnsafeBytes { Data($0) })
            }
            var to = try HPKE.Sender(recipientKey: P256.KeyAgreement.PublicKey(x963Representation: o.key), ciphersuite: Crypto.suite, info: Phone.context(offer: o.id, device: o.device))
            let text = try to.seal(JSONEncoder.stable.encode(keys))
            return .init(encapsulated: to.encapsulatedKey, ciphertext: text)
        }
        func unlock(_ b: Broker, request: String? = nil, spaces: [String]? = nil, seconds: Double? = nil) throws {
            let o = try ask(b, .offer) { $0.request = request; $0.spaces = spaces; $0.seconds = seconds }.offer!
            let sealed = try seal(o)
            _ = try ask(b, .release) { $0.offer = o.id; $0.sealed = sealed }
        }
    }

    /// Runs `work` elsewhere and returns once it waits, with a way to its result.
    func waiting<T>(on b: Broker, _ work: @escaping () throws -> T) -> () throws -> T {
        var result: Result<T, Error>?
        let done = expectation(description: "answered")
        Thread.detachNewThread { result = Result(catching: work); done.fulfill() }
        for _ in 0..<300 where b.pending.isEmpty { Thread.sleep(forTimeInterval: 0.01) }
        return { self.wait(for: [done], timeout: 10); return try result!.get() }
    }

    func testAPairedPhoneUnlocks() throws {
        let b = try broker(), phone = FakePhone()
        try set(b, ["A": "1"], "strata")
        XCTAssertThrowsError(try phone.ask(b, .offer))
        XCTAssertFalse(try phone.ask(b, .watch).state!.paired)
        try phone.pair(b)
        XCTAssertTrue(approver.reasons.last!.contains(Phone.code(for: phone.pub)))
        XCTAssertTrue(try phone.ask(b, .watch).state!.paired)
        b.lockNow(nil, for: outside)
        let asked = approver.reasons.count
        try phone.unlock(b, spaces: ["strata"], seconds: 60)
        XCTAssertEqual(Array(b.unlocked.keys), ["strata"])
        XCTAssertEqual(b.unlocked["strata"]!, 60, accuracy: 2)
        try phone.unlock(b)
        XCTAssertEqual(Set(b.unlocked.keys), ["strata", "global"])
        // What it opened really opens, and seals what Touch ID can open again.
        XCTAssertEqual(try b.variables(set: "default", in: nil, for: strata, purpose: "x"), ["A": "1"])
        try set(b, ["B": "2"], "strata")
        XCTAssertEqual(approver.reasons.count, asked)
        let again = try broker()
        XCTAssertEqual(try again.variables(set: "default", in: nil, for: strata, purpose: "x"), ["A": "1", "B": "2"])
        _ = try phone.ask(b, .lock)
        XCTAssertEqual(b.unlocked, [:])
        XCTAssertTrue(b.log(last: 20).contains { $0.event == "unlocked" && $0.who == "iPhone" })
    }

    func testAPhoneAnswersWhatWaits() throws {
        let b = try broker(), phone = FakePhone()
        try set(b, ["A": "1"], "strata", always: true)
        try phone.pair(b)
        b.lockNow(nil, for: outside)
        // Touch ID is left showing: the phone's answer takes it down.
        let gate = DispatchSemaphore(value: 0)
        approver.answer = { gate.wait(); throw Refusal() }
        defer { gate.signal() }
        let before = approver.cancelled
        let answer = waiting(on: b) { try b.variables(set: "default", in: nil, for: self.strata, purpose: "run it") }
        let state = try phone.ask(b, .watch).state!
        XCTAssertEqual(state.pending.map(\.once), [true])
        try phone.unlock(b, request: state.pending[0].id)
        XCTAssertEqual(try answer(), ["A": "1"])
        XCTAssertEqual(approver.cancelled, before + 1)
        XCTAssertEqual(b.unlocked, [:], "for once leaves nothing open")
        XCTAssertThrowsError(try phone.unlock(b, request: state.pending[0].id))
    }

    func testAPhoneRefuses() throws {
        let b = try broker(prompts: false), phone = FakePhone()
        let pairing = waiting(on: b) { try phone.pair(b) }
        // It is not shown to phones, and none can answer it.
        let id = b.pending[0].id
        XCTAssertEqual(try phone.ask(b, .watch).state!.pending, [])
        try b.approve(id)
        try pairing()
        try setting(b)
        let answer = waiting(on: b) { try b.unlock(nil, seconds: nil, for: self.outside) }
        _ = try phone.ask(b, .deny) { $0.request = b.pending[0].id }
        XCTAssertThrowsError(try answer()) { XCTAssertEqual($0 as? WardError, WardError("Refused.", .denied)) }
    }
    private func setting(_ b: Broker) throws { b.lockNow(nil, for: outside) }

    func testALockedMacLeavesItToAPhone() throws {
        var o = Broker.Options()
        (o.hold, o.tell, o.retry) = (4, 60, 0.3)
        let sentLock = NSLock()
        var sent = 0
        let b = try Broker(home: home, approver: approver, options: o, push: { _, _, _, _, _ in sentLock.withLock { sent += 1 } })
        func locked() { approver.answer = { throw Unavailable("Touch ID: User interaction required.") } }
        func ask() throws { _ = try b.unlock(nil, seconds: nil, for: self.strata) }
        func kind(_ e: Error) -> WardError.Kind? { (e as? WardError)?.kind }

        // With no phone there is nothing to wait for, nor for what only Touch ID here allows.
        locked()
        var start = Date()
        XCTAssertThrowsError(try ask()) { XCTAssertEqual(kind($0), .cannotAsk) }
        let phone = FakePhone()
        XCTAssertThrowsError(try phone.pair(b))
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
        approver.answer = {}
        try phone.pair(b)
        _ = try phone.ask(b, .push) { ($0.token, $0.app, $0.sandbox, $0.tag) = (Data(repeating: 1, count: 32), "io.example.app", true, "mac-1") }

        // The phone is told at once, once, and answers.
        b.lockNow(nil, for: outside)
        locked()
        start = Date()
        let answer = waiting(on: b) { try ask() }
        Thread.sleep(forTimeInterval: 1.5)
        XCTAssertEqual(sentLock.withLock { sent }, 1)
        try phone.unlock(b, request: b.pending[0].id)
        try answer()
        XCTAssertLessThan(Date().timeIntervalSince(start), 3.5)

        // Touch ID asks again once it can.
        b.lockNow(nil, for: outside)
        let back = waiting(on: b) { try ask() }
        approver.answer = {}
        try back()

        // Nobody answers: it says why this Mac did not.
        b.lockNow(nil, for: outside)
        locked()
        XCTAssertThrowsError(try ask()) {
            XCTAssertEqual(kind($0), .timedOut)
            XCTAssertTrue($0.localizedDescription.contains("User interaction required"))
        }
        // A no is still a no.
        approver.answer = { throw Refusal() }
        XCTAssertThrowsError(try ask()) { XCTAssertEqual(kind($0), .denied) }
    }

    func testAPhoneIsToldOfWhatWaits() throws {
        var o = Broker.Options()
        (o.hold, o.prompts, o.tell) = (4, false, 0.3)
        let sentLock = NSLock()
        var sent: [(to: Push.Phone, kind: Push.Kind, sealed: Data?)] = [], gone = false
        func all() -> [(to: Push.Phone, kind: Push.Kind, sealed: Data?)] { sentLock.withLock { sent } }
        let b = try Broker(home: home, approver: approver, options: o, push: { to, kind, _, until, sealed in
            XCTAssertLessThan(until.timeIntervalSinceNow, 4)
            try sentLock.withLock { sent.append((to, kind, sealed)); if gone { throw Push.Gone() } }
        })
        let phone = FakePhone(), token = Data(repeating: 0xAB, count: 32), notices = P256.KeyAgreement.PrivateKey()
        func want(_ p: FakePhone, _ t: Data?) throws { _ = try p.ask(b, .push) { ($0.token, $0.app, $0.sandbox, $0.tag, $0.notices) = (t, "io.example.app", true, "mac-1", notices.publicKey.x963Representation) } }
        XCTAssertThrowsError(try want(phone, token), "only a paired one")
        try Ward.setPush(home, on: false)
        XCTAssertEqual(try phone.ask(b, .watch).state!.push, false)
        try Ward.setPush(home, on: true)
        XCTAssertEqual(try phone.ask(b, .watch).state!.push, true)
        let pairing = waiting(on: b) { try phone.pair(b) }
        try b.approve(b.pending[0].id)
        try pairing()
        XCTAssertThrowsError(try want(phone, Data([1])))
        try want(phone, token)

        // One answered in time tells nobody, and nor does another phone's pairing.
        b.lockNow(nil, for: outside)
        let quick = waiting(on: b) { try b.unlock(nil, seconds: nil, for: self.strata) }
        try b.approve(b.pending[0].id)
        _ = try quick()
        b.lockNow(nil, for: outside)
        let other = FakePhone(), second = waiting(on: b) { try other.pair(b, name: "Other") }
        Thread.sleep(forTimeInterval: 1.5)
        try b.deny(b.pending[0].id)
        XCTAssertThrowsError(try second())
        XCTAssertEqual(all().count, 0)

        // Two that wait are said once, with the first of them sealed for the phone.
        let one = waiting(on: b) { try b.unlock(nil, seconds: nil, for: self.strata) }
        let two = DispatchQueue(label: "two")
        two.async { _ = try? b.unlock(nil, seconds: nil, for: self.sylo) }
        Thread.sleep(forTimeInterval: 2.5)
        XCTAssertEqual(all().count, 1)
        XCTAssertEqual(all().first?.to, Push.Phone(token: token, app: "io.example.app", sandbox: true, tag: "mac-1", notices: notices.publicKey.x963Representation))
        let sealed = try XCTUnwrap(all().first?.sealed)
        var open = try HPKE.Recipient(privateKey: notices, ciphersuite: Crypto.suite, info: Data("ward/v1/notice/mac-1".utf8), encapsulatedKey: sealed.prefix(65))
        let text = try open.open(sealed.dropFirst(65))
        XCTAssertEqual(text.count, 256)
        XCTAssertEqual(try JSONDecoder.stable.decode(Push.Notice.self, from: text).who, "Claude in strata")
        XCTAssertEqual(all().first?.kind, .waiting)
        XCTAssertThrowsError(try one())
        two.sync {}

        // It is kept over a restart, until Apple says the app is gone.
        let again = try Broker(home: home, approver: approver, options: o, push: { _, _, _, _, _ in throw Push.Gone() })
        XCTAssertEqual(try again.testPush().count, 1)
        XCTAssertEqual(try again.testPush(), [:])
        gone = false
        try want(phone, nil)
        XCTAssertEqual(try b.testPush(), [:])
        try Ward.setPush(home, on: false)
        XCTAssertThrowsError(try b.testPush())
    }

    func testThePhoneInUseIsToldFirst() throws {
        var o = Broker.Options()
        (o.hold, o.prompts, o.tell, o.tellActive, o.tellOthers, o.active) = (12, false, 60, 1, 2, 30)
        let sentLock = NSLock(), start = Date()
        var sent: [(to: UInt8, at: Double)] = [], failing: UInt8?
        func told() -> [UInt8] { sentLock.withLock { sent.map(\.to) } }
        let b = try Broker(home: home, approver: approver, options: o, push: { to, _, _, _, _ in
            let id = UInt8(to.token.prefix(2), radix: 16)!
            try sentLock.withLock { sent.append((id, Date().timeIntervalSince(start))); if failing == id { throw WardError("no") } }
        })
        let pad = FakePhone(), phone = FakePhone()
        for (p, name, id) in [(pad, "iPad", 1), (phone, "iPhone", 2)] as [(FakePhone, String, UInt8)] {
            let pairing = waiting(on: b) { try p.pair(b, name: name) }
            try b.approve(b.pending[0].id)
            try pairing()
            _ = try p.ask(b, .push) { ($0.token, $0.app, $0.sandbox) = (Data(repeating: id, count: 32), "io.example.app", true) }
        }
        func touch(_ p: FakePhone, idle: Double = 0) throws { _ = try p.ask(b, .watch) { $0.idle = idle } }
        /// Runs `check` while a request waits, then refuses it.
        func request(_ check: () throws -> Void) throws {
            b.lockNow(nil, for: outside)
            sentLock.withLock { sent = [] }
            let answer = waiting(on: b) { try b.unlock(nil, seconds: nil, for: self.strata) }
            try check()
            for p in b.pending { try b.deny(p.id) }
            XCTAssertThrowsError(try answer())
        }
        func pause(_ s: Double) { Thread.sleep(forTimeInterval: s) }

        // The one touched last is first, and the other comes after it, once.
        try touch(phone, idle: 10)
        try touch(pad)
        try request {
            pause(0.5); XCTAssertEqual(told(), [])
            pause(1.2); XCTAssertEqual(told(), [1])
            pause(2); XCTAssertEqual(told(), [1, 2])
            pause(1); XCTAssertEqual(told(), [1, 2])
            let at = sentLock.withLock { sent.map(\.at) }
            XCTAssertEqual(at[1] - at[0], 2, accuracy: 0.5)
        }
        // Answered in between, the other hears nothing.
        try touch(pad)
        try request { pause(1.7); XCTAssertEqual(told(), [1]) }
        pause(2.5)
        XCTAssertEqual(told(), [1])
        // Picked up while something waits, the other one is first.
        try touch(pad)
        try request { pause(0.4); try touch(phone); pause(1.3); XCTAssertEqual(told(), [2]) }
        // One that can't be told keeps nobody waiting.
        failing = 1
        try touch(pad)
        try request { pause(2); XCTAssertEqual(told(), [1, 2]) }
        failing = nil
        // Watching without a touch for long is not use, nor is a touch without watching.
        pause(3.2)
        try request { pause(1.7); XCTAssertEqual(told(), []) }
        try touch(FakePhone()) // Not paired.
        try request { pause(1.7); XCTAssertEqual(told(), []) }
    }

    func testAPhoneLeftAloneIsNotInUse() throws {
        var o = Broker.Options()
        (o.hold, o.prompts, o.tell, o.tellActive, o.tellOthers, o.active) = (6, false, 2, 0.3, 60, 30)
        let sentLock = NSLock()
        var sent = 0
        let b = try Broker(home: home, approver: approver, options: o, push: { _, _, _, _, _ in sentLock.withLock { sent += 1 } })
        let phone = FakePhone(), pairing = waiting(on: b) { try phone.pair(b) }
        try b.approve(b.pending[0].id)
        try pairing()
        _ = try phone.ask(b, .push) { ($0.token, $0.app, $0.sandbox) = (Data(repeating: 1, count: 32), "io.example.app", true) }
        b.lockNow(nil, for: outside)
        _ = try phone.ask(b, .watch) { $0.idle = 31 }
        let answer = waiting(on: b) { try b.unlock(nil, seconds: nil, for: self.strata) }
        Thread.sleep(forTimeInterval: 1.2)
        XCTAssertEqual(sentLock.withLock { sent }, 0)
        Thread.sleep(forTimeInterval: 1.5)
        XCTAssertEqual(sentLock.withLock { sent }, 1)
        try b.deny(b.pending[0].id)
        XCTAssertThrowsError(try answer())
    }

    func testWhatTheRelayIsTold() throws {
        let phone = Push.Phone(token: Data(repeating: 0xAB, count: 32), app: "io.example.app", sandbox: true, tag: "mac-1")!
        let body = try JSONSerialization.jsonObject(with: Push.Relay.body(phone, .waiting, "req", seconds: 90)) as! NSDictionary
        XCTAssertEqual(body, ["app": "io.example.app", "kind": "ward.waiting", "token": String(repeating: "ab", count: 32), "sandbox": true, "tag": "mac-1", "id": "req", "seconds": 90])
        XCTAssertNil(Push.Phone(token: Data(repeating: 1, count: 32), app: "a.b", sandbox: true, tag: nil, notices: Data([4])))
        XCTAssertNil(Push.settings(home).relay)
        for bad in ["http://a.b", "https://", "a.b", "https://u:p@a.b", "https://a.b?x"] { XCTAssertThrowsError(try Ward.setPush(home, on: true, relay: bad), bad) }
        try Ward.setPush(home, on: true, relay: "https://push.example.com/")
        try Ward.setPush(home, on: false)
        XCTAssertEqual(Push.settings(home), .init(off: true, relay: "https://push.example.com"))
        try Ward.setPush(home, on: true, relay: Push.relay)
        XCTAssertEqual(Push.settings(home), .init())
    }

    func testOnePhoneCannotLetInAnother() throws {
        let b = try broker(prompts: false), phone = FakePhone(), other = FakePhone()
        let first = waiting(on: b) { try phone.pair(b) }
        try b.approve(b.pending[0].id)
        try first()
        let second = waiting(on: b) { try other.pair(b, name: "Other") }
        let id = b.pending[0].id
        XCTAssertEqual(try phone.ask(b, .watch).state!.pending, [])
        XCTAssertThrowsError(try phone.unlock(b, request: id))
        XCTAssertThrowsError(try phone.ask(b, .deny) { $0.request = id })
        // Nor does unlocking everything let it through.
        try phone.unlock(b)
        XCTAssertEqual(b.pending.map(\.id), [id])
        try b.deny(id)
        XCTAssertThrowsError(try second())
        XCTAssertFalse(try other.ask(b, .watch).state!.paired)
    }

    func testAnOfferIsAnsweredOnceAndWithTheRightKey() throws {
        let b = try broker(), phone = FakePhone(), other = FakePhone()
        try phone.pair(b); try other.pair(b)
        XCTAssertEqual(b.devices.filter { $0.kind == .phone }.map(\.name), ["iPhone", "iPhone 2"])
        b.lockNow(nil, for: outside)
        func offer() throws -> Phone.Offer { try phone.ask(b, .offer).offer! }
        var o = try offer()
        let wrong = try phone.seal(o) { Data($0.reversed()) }
        XCTAssertThrowsError(try phone.ask(b, .release) { $0.offer = o.id; $0.sealed = wrong })
        XCTAssertEqual(b.unlocked, [:])
        // That used it up.
        let right = try phone.seal(o)
        XCTAssertThrowsError(try phone.ask(b, .release) { $0.offer = o.id; $0.sealed = right })
        // Nor does an answer to one do for the next, or from another phone.
        let next = try offer()
        XCTAssertThrowsError(try phone.ask(b, .release) { $0.offer = next.id; $0.sealed = right })
        o = try offer()
        let theirs = try phone.seal(o)
        XCTAssertThrowsError(try other.ask(b, .release) { $0.offer = o.id; $0.sealed = theirs })
        XCTAssertEqual(b.unlocked, [:])
    }

    func testAPhoneWatchingLeavesTouchIDToAsk() throws {
        let b = try broker(), phone = FakePhone()
        try phone.pair(b)
        try set(b, ["A": "1"], "global")
        b.lockNow(nil, for: outside)
        let at = try phone.ask(b, .watch).state!.version, before = approver.reasons.count
        Thread.detachNewThread { _ = try? phone.ask(b, .watch) { $0.since = at; $0.seconds = 5 } }
        Thread.sleep(forTimeInterval: 0.1)
        XCTAssertEqual(try b.variables(set: "default", in: nil, for: outside, purpose: "x"), ["A": "1"])
        XCTAssertEqual(approver.reasons.count, before + 1)
    }

    func testUnpairing() throws {
        let b = try broker(), phone = FakePhone()
        try phone.pair(b)
        let o = try phone.ask(b, .offer).offer!, sealed = try phone.seal(o)
        XCTAssertThrowsError(try b.unpair("Fake", for: outside), "only phones")
        let before = approver.reasons.count
        try b.unpair("iPhone", for: outside)
        XCTAssertEqual(approver.reasons.count, before + 1)
        XCTAssertThrowsError(try phone.ask(b, .release) { $0.offer = o.id; $0.sealed = sealed })
        XCTAssertThrowsError(try phone.ask(b, .offer))
        XCTAssertFalse(try home.load().spaces.contains { $0.wraps[o.device] != nil })
        // The list still counts as genuine: a new space can be made.
        try set(b, ["A": "1"], "strata")
    }

    func testPairingDoesNotVouchForAnAddedDevice() throws {
        var ring = try home.load()
        ring.devices.append(Device(id: "evil", name: "Evil", kind: .phone, publicKey: FakePhone().pub, handle: nil, added: Date(timeIntervalSince1970: 0)))
        try home.save(ring)
        let b = try broker()
        XCTAssertThrowsError(try FakePhone().pair(b)) { XCTAssertTrue("\($0)".contains("outside Ward")) }
    }

    func testAKeyringFromBeforePhonesTakesOne() throws {
        var ring = try home.load()
        for i in ring.spaces.indices { ring.spaces[i].check = nil }
        try home.save(ring)
        XCTAssertFalse(String(decoding: try Data(contentsOf: home.keyring), as: UTF8.self).contains("\"check\""))
        let b = try broker(), phone = FakePhone()
        try phone.pair(b)
        b.lockNow(nil, for: outside)
        try phone.unlock(b)
        XCTAssertEqual(Array(b.unlocked.keys), ["global"])
        // A space made since is the phone's to open too, and the recovery code still opens all.
        try set(b, ["A": "1"], "strata")
        b.lockNow(nil, for: outside)
        try phone.unlock(b)
        XCTAssertEqual(Set(b.unlocked.keys), ["strata", "global"])
        XCTAssertEqual(try Broker.open(home.load(), code: code).count, 2)
    }

    func testThisProcessIsFound() {
        let c = Caller.of(pid: getpid())
        XCTAssertTrue(c.command.contains("xctest"), c.command)
    }
}
