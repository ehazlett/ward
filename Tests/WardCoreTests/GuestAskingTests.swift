import CryptoKit
import XCTest
@testable import WardCore

/// VMs that may ask for what they aren't allowed by name.
extension GuestTests {
    func allowSpaces(_ b: Broker, _ vm: String = "dev", _ spaces: String...) throws { _ = try b.allowSpaces(vm, spaces, for: outside) }
    /// Variables in two spaces and a VM that may ask from both, all locked and nothing asked yet.
    func readyToAsk(_ b: Broker) throws {
        try set(b, ["W": "w", "BOTH": "web"], "web"); try set(b, ["G": "g", "H": "h", "BOTH": "global"])
        try allowSpaces(b, "dev", "web", "global")
        reset(b)
    }
    func said(_ line: String, _ vm: String = "dev") throws -> String? { let p = try connect(vm); p.send(Data((line + "\n").utf8)); return p.rest() }
    func request(_ names: [String], why: String? = nil) throws -> String {
        var o: [String: Any] = ["v": 1, "names": names]
        o["why"] = why
        return String(decoding: try JSONSerialization.data(withJSONObject: o), as: UTF8.self)
    }
    func several(_ names: [String], why: String? = nil, _ vm: String = "dev") throws -> String? { try said(request(names, why: why), vm) }
    func values(_ v: [String: String]) -> String { String(decoding: GuestProtocol.answer(values: v), as: UTF8.self) }
    func problem(_ p: GuestProtocol.Problem, _ name: String) -> String { "{\"error\":\"\(p.rawValue)\",\"name\":\"\(name)\"}\n" }
    func refused(_ why: String, _ kind: WardError.Kind? = nil, _ line: UInt = #line, _ body: () throws -> Void) {
        XCTAssertThrowsError(try body(), line: line) {
            XCTAssertTrue("\($0)".contains(why), "\($0)", line: line)
            if let kind { XCTAssertEqual(($0 as? WardError)?.kind, kind, line: line) }
        }
    }
    /// Sends a line and comes back once it is listed.
    func listed(_ b: Broker, _ line: String, _ at: UInt = #line) throws -> (Program, String) {
        let before = Set(b.pending.map(\.id)), p = try connect()
        p.send(Data((line + "\n").utf8))
        var id: String?
        soon(5, at) { id = b.pending.first { $0.caller.agent == "VM dev" && !before.contains($0.id) }?.id; return id != nil }
        return (p, try XCTUnwrap(id, line: at))
    }
    func guest(_ b: Broker, _ vm: String = "dev") throws -> Reply.Guest { try XCTUnwrap(b.guestList.first { $0.name == vm }) }

    // MARK: turning it on

    func testAllowingASpaceAsksOnceAndGivesNoValue() throws {
        var b = try broker()
        try set(b, ["W": "1"], "web"); try set(b, ["G": "1"]); try set(b, ["T": "1"], "third"); reset(b)
        try asks(1) { XCTAssertEqual(try b.allowSpaces("dev", ["web", "global", "web"], for: outside), []) }
        XCTAssertEqual(approver.reasons, ["let VM dev ask for ANY variable in web, global and list them, UNTIL REVOKED. Gives no value yet (asked by zsh)"])
        XCTAssertEqual(b.holds, []); XCTAssertEqual(try guest(b).permissions.count, 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: try guest(b).socket))
        // One more is looked in last, and one that is there keeps its place.
        try allowSpaces(b, "dev", "third", "web")
        XCTAssertEqual(try guest(b).spaces?.map(\.space), ["web", "global", "third"])
        b = try broker(); reset(b)
        XCTAssertEqual(try guest(b).spaces?.map { "\($0.space) \($0.state.rawValue)" }, ["web not checked", "global not checked", "third not checked"])
        try asks(1) { XCTAssertEqual(try get("T"), value("1")) }
        XCTAssertEqual(try guest(b).spaces?.map(\.state), [.notChecked, .notChecked, .ok])
        // A no changes nothing.
        let before = try Data(contentsOf: home.guests)
        approver.answer = { throw Refusal() }
        refused("Refused", .denied) { try allowSpaces(b, "new", "web") }
        approver.answer = {}
        XCTAssertEqual(try Data(contentsOf: home.guests), before); XCTAssertFalse(FileManager.default.fileExists(atPath: home.guestSocket("new")))
    }

    func testWhatCannotBeAskedFromIsRefusedBeforeAsking() throws {
        let b = try broker(), vm = String(repeating: "v", count: 32)
        func space(_ n: Int) -> String { String(repeating: "s", count: n) }
        for n in [20, 25, 26, 80] { try set(b, ["A": "1"], space(n)) }
        for i in 0..<17 { try set(b, ["A": "1"], "s\(i)") }
        reset(b)
        refused("no space named none", .notFound) { try allowSpaces(b, "dev", "s1", "none") }
        refused("small letters") { try allowSpaces(b, "Dev", "s1") }
        refused("which spaces") { _ = try b.allowSpaces("dev", [], for: outside) }
        refused("16 spaces") { _ = try b.allowSpaces("dev", (0..<17).map { "s\($0)" }, for: outside) }
        refused("a shorter name, or allow it the variables by name") { try allowSpaces(b, vm, space(26)) }
        refused("one space at a time") { try allowSpaces(b, vm, space(20), "s1", "s2", "s3", "s4") }
        XCTAssertEqual(approver.reasons, []); XCTAssertEqual(b.guestList.count, 0)
        for n in [20, 25] { try allowSpaces(b, vm, space(n)) }
        XCTAssertEqual(approver.reasons.map(\.count).max(), 153); XCTAssertEqual(approver.reasons.count, 2)
        // Sixteen in all, however many at once.
        for i in 0..<16 { try allowSpaces(b, "dev", "s\(i)") }
        refused("16 spaces") { try allowSpaces(b, "dev", "s16") }
        try allowSpaces(b, "dev", "s3")
    }

    /// What is there is tried before the person is asked.
    func testVariablesTooLongToAskForAreNamed() throws {
        let b = try broker(), vm = String(repeating: "v", count: 32), long = String(repeating: "L", count: 100), space = String(repeating: "s", count: 25)
        try set(b, [long: "1"], "web"); try set(b, [long: "1", "A": "1"], "some"); try set(b, ["A": "1"], space, set: String(repeating: "t", count: 64)); try set(b, ["A": "1"], "empty")
        try b.removeVariable("A", set: "default", space: "empty", for: outside); reset(b)
        refused("would be too long to show. Give the VM a shorter name") { try allowSpaces(b, "dev", "web") }
        refused("would be too long to show") { try allowSpaces(b, vm, space) }
        XCTAssertEqual(approver.reasons, [])
        try allowSpaces(b, "dev", "empty")
        let notes = try b.allowSpaces("dev", ["some"], for: outside)
        XCTAssertEqual(notes.count, 1); XCTAssertTrue(notes[0].contains("from some: \(long)."))
        XCTAssertEqual(try guest(b).spaces?.map(\.tooLong), [nil, [long]])
        reset(b)
        try asks(0) { XCTAssertEqual(try get(long), problem(.tooLong)) }
        try asks(1) { XCTAssertEqual(try get("A"), value("1")) }
    }

    // MARK: asking

    func testAYesToNewAccess() throws {
        var b = try broker()
        try readyToAsk(b); try allowSpaces(b, "ci", "global"); reset(b)
        func state() throws -> [Data] { try [home.keyring, home.guests].map { try Data(contentsOf: $0) } }
        let before = try state()
        try asks(1) { for _ in 0..<3 { XCTAssertEqual(try get("G"), value("g")) } }
        XCTAssertEqual(approver.reasons, ["give VM dev NEW ACCESS to G of global/default for 1 hour, through \(program)"])
        XCTAssertEqual(b.holds.map { [$0.what, $0.who] }, [["global/default/G", "VM dev"]])
        XCTAssertEqual(try guest(b).approved?.map(\.what), ["global/default/G"])
        try asks(1) { XCTAssertEqual(try get("H"), value("h")) }
        try asks(1) { XCTAssertEqual(try get("G", "ci"), value("g")) }
        try asks(1) { try own(b, "G") }
        XCTAssertEqual(b.unlocked, [:]); XCTAssertEqual(try state(), before)
        // Counted from the yes.
        b = try broker(unlock: 1)
        try asks(1) { XCTAssertEqual(try get("G"), value("g")); usleep(600_000); XCTAssertEqual(try get("G"), value("g")) }
        usleep(500_000)
        try asks(1) { XCTAssertEqual(try get("G"), value("g")) }
        XCTAssertTrue(approver.reasons.last!.contains("NEW ACCESS")); XCTAssertEqual(try state(), before)
    }

    func testWhichValueANameStandsFor() throws {
        let b = try broker()
        try readyToAsk(b)
        try asks(1) { XCTAssertEqual(try get("BOTH"), value("web")) }
        XCTAssertTrue(approver.reasons.last!.contains("BOTH of web/default"))
        // The default set first, then the one that all values are in.
        try set(b, ["G": "prod", "P": "p", "TWO": "same", "ONE": "one"], set: "prod"); try set(b, ["TWO": "same"], set: "staging")
        _ = try b.shift(["ONE"], in: "prod", of: ["global"], .into("staging"), always: nil, for: outside); reset(b)
        XCTAssertEqual(try get("G"), value("g"))
        XCTAssertEqual(try get("P"), value("p")); XCTAssertTrue(approver.reasons.last!.contains("P of global/prod"))
        XCTAssertEqual(try get("ONE"), value("one")); XCTAssertTrue(approver.reasons.last!.contains("ONE of global/prod"))
        try asks(0) { XCTAssertEqual(try get("TWO"), problem(.ambiguous)); XCTAssertEqual(try several(["G", "TWO"]), problem(.ambiguous, "TWO")) }
        // An earlier space that is ambiguous doesn't pass it on.
        try set(b, ["X": "1"], "web", set: "a"); try set(b, ["X": "2"], "web", set: "b"); try set(b, ["X": "3"]); reset(b)
        try asks(0) { XCTAssertEqual(try get("X"), problem(.ambiguous)) }
        // What is allowed by name is that, wherever else the name is.
        try allow(b, "dev", "BOTH"); try allow(b, "dev", "TWO", in: "staging"); reset(b)
        XCTAssertEqual(try get("BOTH"), value("global")); XCTAssertEqual(try get("TWO"), value("same"))
        XCTAssertFalse(approver.reasons.contains { $0.contains("NEW ACCESS") })
        try b.removeVariable("BOTH", set: "default", space: "global", for: outside); reset(b)
        try asks(0) { XCTAssertEqual(try get("BOTH"), problem(.unavailable)) }
    }

    func testSeveralWithOneYes() throws {
        let b = try broker()
        try readyToAsk(b); try allow(b, "dev", "H"); reset(b)
        try asks(1) {
            XCTAssertEqual(try several(["H", "W", "G", "W"]), values(["W": "w", "G": "g", "H": "h"]))
            for (n, v) in [("W", "w"), ("G", "g"), ("H", "h")] { XCTAssertEqual(try get(n), value(v)) }
            XCTAssertEqual(try several(["G", "H"]), values(["G": "g", "H": "h"]))
        }
        XCTAssertEqual(approver.reasons, ["give VM dev NEW ACCESS to W of web/default and G of global/default; allowed already: H of global/default; for 1 hour, through \(program)"])
        XCTAssertEqual(b.holds.count, 3); XCTAssertEqual(try guest(b).approved?.map(\.name), ["G", "W"])
        // One that isn't open has all asked for.
        try asks(1) { XCTAssertEqual(try several(["BOTH", "G"]), values(["BOTH": "web", "G": "g"])) }
        reset(b)
        try asks(0) {
            XCTAssertEqual(try several(["G", "NONE", "ALSO"]), problem(.notAllowed, "NONE"))
            XCTAssertEqual(try several([]), problem(.bad)); XCTAssertEqual(try several((0..<17).map { "N\($0)" }), problem(.bad))
        }
        XCTAssertEqual(b.holds, [])
        // Without asking on, several that it is allowed are one request too.
        try allow(b, "ci", "G", "H"); reset(b)
        try asks(1) { XCTAssertEqual(try several(["G", "H"], "ci"), values(["G": "g", "H": "h"])) }
        XCTAssertEqual(approver.reasons, ["open G, H of global/default to VM ci for 1 hour, through \(program)"])
        // An allowed one that is gone is named, with the word that it has by itself.
        try b.removeVariable("H", set: "default", space: "global", for: outside); reset(b)
        try asks(0) { XCTAssertEqual(try several(["G", "H"], "ci"), problem(.unavailable, "H")); XCTAssertEqual(try get("H", "ci"), problem(.unavailable)) }
        // With too much at once nothing is given.
        try set(b, ["B1": String(repeating: "x", count: 600_000), "B2": String(repeating: "x", count: 600_000)]); reset(b)
        XCTAssertEqual(try several(["B1", "B2"]), problem(.unavailable))
    }
    func several(_ names: [String], _ vm: String) throws -> String? { try several(names, why: nil, vm) }

    func testOneThatAsksEachTimeHasAllGivenOnce() throws {
        let b = try broker()
        try readyToAsk(b); try set(b, ["S": "s"], set: "strict", always: true); try set(b, ["M": "m"], set: "mild"); try set(b, ["N": "n"])
        _ = try b.shift(["M"], in: "mild", of: ["global"], .into("strict"), always: nil, for: outside); try allow(b, "dev", "N", always: true); reset(b)
        for (name, v, of) in [("S", "s", "strict"), ("M", "m", "mild")] {
            try asks(2) { for _ in 0..<2 { XCTAssertEqual(try several(["G", name]), values(["G": "g", name: v])) } }
            XCTAssertEqual(approver.reasons.last, "give VM dev NEW ACCESS to G of global/default and \(name) of global/\(of) just this once, through \(program)")
        }
        try asks(1) { XCTAssertEqual(try several(["G", "N"]), values(["G": "g", "N": "n"])) }
        XCTAssertEqual(approver.reasons.last, "give VM dev NEW ACCESS to G of global/default; allowed already: N of global/default; just this once, through \(program)")
        XCTAssertEqual(b.holds, [])
        try asks(1) { XCTAssertEqual(try get("G"), value("g")) }
    }

    // MARK: the prompt

    func testPromptsForNewAccess() throws {
        func w(_ n: String, _ s: String = "web", new: Bool = true) -> Broker.Wanted { .init(name: n, space: s, set: "default", isNew: new) }
        func text(_ all: [Broker.Wanted], _ time: String? = "1 hour", _ why: String? = nil, by: String = "sshd") -> String? { Broker.reason("dev", asks: all, for: time, through: by, saying: why)?.text }
        XCTAssertEqual(text([w("GH_TOKEN")], "1 hour", "file an issue"), #"give VM dev NEW ACCESS to GH_TOKEN of web/default for 1 hour, through sshd. The VM says: "file an issue""#)
        XCTAssertEqual(text([w("GH_TOKEN", new: false), w("NPM_TOKEN", "global")]), "give VM dev NEW ACCESS to NPM_TOKEN of global/default; allowed already: GH_TOKEN of web/default; for 1 hour, through sshd")
        XCTAssertEqual(text([w("A"), w("B")], nil), "give VM dev NEW ACCESS to A, B of web/default just this once, through sshd")
        XCTAssertEqual(text([w("A", new: false), w("B", new: false)]), "open A, B of web/default to VM dev for 1 hour, through sshd")
        XCTAssertEqual(text([w("A", new: false)], "1 hour", "file an issue"), #"open A of web/default to VM dev for 1 hour, through sshd. The VM says: "file an issue""#)
        XCTAssertEqual(Broker.reason("dev", asks: [w("A")], for: "1 hour", through: "sshd", saying: "file an issue")?.purpose, #"give VM dev NEW ACCESS to A of web/default, through sshd. The VM says: "file an issue""#)
        // Nothing but the program and the reason is ever cut, the reason first to go.
        for time in ["1 second", "1 hour", "59 minutes", nil] {
            for why in [nil, "fix", String(repeating: "w", count: 120)] {
                for by in ["sshd", String(repeating: "p", count: 60)] {
                    var fitted = true
                    for n in 1...128 {
                        let name = String(repeating: "N", count: n), all = text([w(name)], time, why, by: by)
                        // Whether it fits says nothing of the time, the program or the reason.
                        XCTAssertEqual(all != nil, text([w(name)]) != nil)
                        if all == nil { fitted = false; continue }
                        XCTAssertTrue(fitted)
                        XCTAssertLessThanOrEqual(all!.unicodeScalars.count, 160)
                        XCTAssertTrue(all!.hasPrefix("give VM dev NEW ACCESS to \(name) of web/default \(time.map { "for \($0)" } ?? "just this once"), through \(by.prefix(9).prefix(4))"), all!)
                        if why?.count == 120, all!.contains("The VM says") { XCTAssertTrue(all!.hasSuffix("…\"")); XCTAssertEqual(all!.unicodeScalars.count, 160) }
                    }
                    XCTAssertFalse(fitted)
                }
            }
        }
        XCTAssertNil(text([w("A"), w("B", String(repeating: "s", count: 130))]))
    }

    func testWhatDoesNotFitAsksNobodyWhateverIsApproved() throws {
        let b = try broker(), names = (0..<4).map { "N\($0)" + String(repeating: "x", count: 30) }
        try set(b, Dictionary(uniqueKeysWithValues: names.map { ($0, "1") })); try allowSpaces(b, "dev", "global"); reset(b)
        try asks(0) { XCTAssertEqual(try several(names), problem(.tooLong)) }
        try asks(4) { for n in names { XCTAssertEqual(try get(n), value("1")) } }
        try asks(0) { XCTAssertEqual(try several(names), problem(.tooLong)) }
    }

    /// It is asked as it was without one.
    func testAReasonNeverTakesAReadAway() throws {
        let b = try broker(), vm = String(repeating: "v", count: 20), space = String(repeating: "s", count: 50), name = String(repeating: "N", count: 40)
        try set(b, [name: "1"], space); try set(b, ["A": "1"]); try allow(b, vm, "A")
        // Longer than one prompt to allow it has room for, so it is put there as an older one would be.
        let place = b.spaces.first { $0.name == space }!, key = try approver.unwrap([place], device: approver.device, key: approver.key)[place.id]!
        var p = Permission(space: place.id, set: "default", name: name, always: false); p.tag = try Crypto.guestTag(p, vm: vm, key: key)
        try b.guests.add([p], to: vm, since: 0); reset(b)
        XCTAssertEqual(try get(name, vm), value("1")); let text = approver.reasons; reset(b)
        XCTAssertEqual(text.count, 1); XCTAssertTrue(text[0].hasPrefix("open \(name) of "))
        XCTAssertEqual(try several([name], why: "file an issue", vm), values([name: "1"])); XCTAssertEqual(approver.reasons, text)
        XCTAssertEqual(try several(["A"], why: " \u{3164} ", vm), values(["A": "1"])); XCTAssertEqual(approver.reasons.last, "open A of global/default to VM \(vm) for 1 hour, through \(program)")
        reset(b)
        XCTAssertEqual(try several(["A"], why: "file an issue", vm), values(["A": "1"])); XCTAssertTrue(approver.reasons[0].hasSuffix(#". The VM says: "file an issue""#), approver.reasons[0])
    }

    func testNothingInAReasonEndsItsQuotes() {
        func q(_ s: String, max: Int = 120) -> String { quotable(s, max: max, tight: true) }
        var quotes = (0...0x10FFFF as ClosedRange<UInt32>).compactMap(Unicode.Scalar.init).filter { $0.properties.isQuotationMark }
        XCTAssertGreaterThan(quotes.count, 20)
        quotes += ([0x02BA, 0x02DD, 0x02EE, 0x02F5, 0x02F6, 0x05F2, 0x05F4, 0x1CD3, 0x2033, 0x2034, 0x2036, 0x2037, 0x2057] + Array(0x275B...0x275E) + [0x2760, 0x276E, 0x276F, 0x3003] + Array(0x1F676...0x1F678)
            + [0x60, 0xB4, 0x02B9] + Array(0x02BB...0x02BF) + [0x02C8, 0x02CA, 0x02CB, 0x02F4, 0x0374, 0x0384, 0x055A, 0x05F3, 0x07F4, 0x07F5, 0x1FBD, 0x1FBF, 0x1FEF, 0x1FFD, 0x1FFE, 0x2032, 0x2035, 0xA78B, 0xA78C, 0xFF40])
            .map { Unicode.Scalar($0 as UInt32)! }
        for c in quotes {
            for mark in ["", "\u{301}", "\u{300}", "\u{342}", "\u{20DD}", "\u{FE0F}"] {
                XCTAssertEqual(q("a\(c)\(mark)b"), "a'b", "\(String(c.value, radix: 16)) \(mark.unicodeScalars.map { String($0.value, radix: 16) })")
                XCTAssertEqual(quotable("a\(c)\(mark)b", max: 10), "a'b")
            }
            XCTAssertEqual(q("a\(c)\(c)b"), "a'b")
        }
        XCTAssertEqual(q("a" + String(repeating: "\u{301}", count: 300) + "b"), "áb"); XCTAssertEqual(q("\u{301}a"), "a"); XCTAssertEqual(q("\u{301}\u{20DD}"), "")
        XCTAssertEqual(q("cafe\u{301}"), "café")
        for s in ["''", "\"\"", "\"\u{301}\"", "\u{2018}\u{20DD}\u{201D}'"] { XCTAssertEqual(q("a\(s)b"), "a'b") }
        for gap in ["   ", " \t\n", "\u{3000}\u{3000}", "\u{3164}\u{3164}", "\u{2800}\u{2800}", "\u{115F}\u{1160}\u{FFA0}", "\u{202E}\u{200B}", "\r\n\u{2028}", "\u{FE0F} \u{34F} "] {
            XCTAssertEqual(q("\(gap)a\(gap)b\(gap)"), "a b", gap.unicodeScalars.map { String($0.value, radix: 16) }.joined(separator: " ")); XCTAssertEqual(q(gap), "")
        }
        XCTAssertEqual(q(String(repeating: "é", count: 20), max: 10), String(repeating: "é", count: 9) + "…")
        // A command keeps its own.
        XCTAssertEqual(quotable("sh -c  \"echo ''\"", max: 100), "sh -c  'echo '''")
    }

    func testAReasonInTheLog() throws {
        let b = try broker()
        try readyToAsk(b); try allow(b, "dev", "H"); reset(b)
        XCTAssertEqual(try several(["G", "W"], why: "say \"hi\"\nnow"), values(["G": "g", "W": "w"]))
        _ = try several(["G"], why: "unseen")
        approver.answer = { throw Refusal() }
        XCTAssertEqual(try several(["H"], why: "a no"), problem(.refused))
        let what = "global/default/G, web/default/W", why = ", saying \"say 'hi' now\""
        XCTAssertEqual(events(b, "approved").map(\.detail), ["\(what) for 1 hour, through \(program)\(why)"])
        XCTAssertEqual(events(b, "read").map(\.detail), ["\(what), through \(program)\(why)", "global/default/G, through \(program)"])
        XCTAssertEqual(events(b, "refused").map(\.detail), ["global/default/H, through \(program), saying \"a no\""])
        for why in ["", String(repeating: "é", count: 121)] { XCTAssertEqual(try several(["G"], why: why), problem(.bad)) }
        XCTAssertEqual(try several(["G"], why: String(repeating: "é", count: 120)), values(["G": "g"]))
    }

    // MARK: the list, and a VM that may not ask

    func testTheListOfNames() throws {
        let b = try broker { $0.guests.burst = 5; $0.guests.every = 1000; $0.guests.log = 1.5 }
        try readyToAsk(b); try set(b, ["T": "1", "U": "1"], "third", set: "prod"); try allow(b, "dev", "T", of: "third")
        _ = try b.addKey(name: "akey", wire: HoldTests.wire(), space: "global", always: false, for: outside); reset(b)
        try asks(0) { for _ in 0..<5 { XCTAssertEqual(try said(#"{"v":1,"list":true}"#), #"{"names":["BOTH","G","H","T","W"]}"# + "\n") } }
        XCTAssertEqual(try said(#"{"v":1,"list":true}"#), problem(.busy))
        XCTAssertEqual(events(b, "listed").map { "\($0.who): \($0.detail)" }, ["VM dev: the names of variables"])
        soon(4) { self.events(b, "listed").count == 2 }
        XCTAssertEqual(events(b, "listed").last?.detail, "the names of variables, 4 times")
    }
    func testAVMThatMayNotAskLearnsNothing() throws {
        let b = try broker { $0.guests.burst = 1000 }
        try ready(b); try allowSpaces(b, "ci", "global"); reset(b)
        try asks(0) {
            XCTAssertEqual(try said(#"{"v":1,"list":true}"#), problem(.notAllowed))
            for n in ["C", "NONE"] { XCTAssertEqual(try get(n), problem(.notAllowed)); XCTAssertEqual(try several(["A", n]), problem(.notAllowed, n)) }
            for bad in [#"{"v":1,"list":false}"#, #"{"v":1,"list":1}"#, #"{"v":1,"list":"true"}"#, #"{"v":2,"list":true}"#, #"{"v":1,"list":true,"get":"A"}"#, #"{"v":1,"names":"A"}"#, #"{"v":1,"names":[1]}"#,
                        #"{"v":1,"names":["A B"]}"#, #"{"v":1,"names":["A",null]}"#, #"{"v":1,"names":["A"],"why":1}"#, #"{"v":1,"names":["A"],"why":null}"#, #"{"v":1,"names":["A"],"more":1}"#, #"{"v":1,"get":"A","why":"x"}"#,
                        #"{"names":["A"]}"#, #"{"v":true,"names":["A"]}"#] { XCTAssertEqual(try said(bad), problem(.bad), bad) }
        }
    }

    // MARK: pauses

    func testANoToNewAccessPausesItForLonger() throws {
        let b = try broker { ($0.guests.refused, $0.guests.newRefused, $0.guests.pauses) = (0.3, 0.8, [1.2, 1.5, 1.8]) }
        try readyToAsk(b); try allow(b, "dev", "H"); try allow(b, "ci", "H"); try allowSpaces(b, "ci", "global"); reset(b)
        for (i, want) in [0.8, 1.2, 1.5, 1.8, 1.8].enumerated() {
            approver.answer = { throw Refusal() }
            try asks(1) { XCTAssertEqual(try get("G"), problem(.refused)) }
            let now = try guest(b)
            XCTAssertEqual(try XCTUnwrap(now.newPaused), want, accuracy: 0.15, "\(i)"); XCTAssertEqual(try XCTUnwrap(now.paused), 0.3, accuracy: 0.15, "\(i)")
            try asks(0) { XCTAssertEqual(try get("H"), problem(.refused)); XCTAssertEqual(try several(["H", "W"]), problem(.refused)) }
            usleep(350_000)
            // What it is allowed goes on, and a yes to that ends nothing for the rest.
            approver.answer = {}
            try asks(1) { XCTAssertEqual(try get("H"), value("h"), "\(i)") }
            try asks(0) { XCTAssertEqual(try get("G"), problem(.refused), "\(i)") }
            try asks(2) { XCTAssertEqual(try get("H", "ci"), value("h")); try own(b, "H") }
            reset(b)
            usleep(UInt32((try guest(b).newPaused ?? 0) * 1e6) + 50_000)
        }
        // A yes to new access does.
        try asks(1) { XCTAssertEqual(try get("G"), value("g")) }; reset(b)
        approver.answer = { throw Refusal() }
        XCTAssertEqual(try get("G"), problem(.refused)); XCTAssertEqual(try XCTUnwrap(try guest(b).newPaused), 0.8, accuracy: 0.15)
        // So does an `allow` of either kind.
        for way in [{ try self.allow(b, "dev", "H") }, { try self.allowSpaces(b, "dev", "web") }] as [() throws -> Void] {
            approver.answer = {}; try way()
            XCTAssertNil(try guest(b).paused); XCTAssertNil(try guest(b).newPaused)
            approver.answer = { throw Refusal() }; XCTAssertEqual(try get("G"), problem(.refused))
        }
        let d = Guests.Limits(); XCTAssertEqual([d.newRefused, Double(d.newMisses)], [300, 2])
    }

    /// A pause is for what would need a prompt.
    func testWhatIsApprovedGoesOnDuringAPause() throws {
        let b = try broker()
        try readyToAsk(b); try allow(b, "dev", "H"); reset(b)
        XCTAssertEqual(try get("G"), value("g")); XCTAssertEqual(try get("H"), value("h"))
        approver.answer = { throw Refusal() }
        XCTAssertEqual(try get("W"), problem(.refused))
        try asks(0) { for _ in 0..<2 { XCTAssertEqual(try get("G"), value("g")); XCTAssertEqual(try get("H"), value("h")); XCTAssertEqual(try get("W"), problem(.refused)) } }
    }

    func testOnlyWhatPausesFails() throws {
        let b = try broker(prompts: false) { ($0.guests.wait, $0.guests.gap) = (1, 0) }
        func yes(_ work: @escaping () throws -> Void) throws { let w = waiting(b, work); try b.approve(b.pending.last!.id); try w() }
        try yes { try self.set(b, ["G": "g", "H": "h"]) }; try yes { try self.allow(b, "dev", "H") }; try yes { try self.allowSpaces(b, "dev", "global") }; reset(b)
        var stop = false
        defer { stop = true }
        Thread.detachNewThread { while !stop { _ = b.watch(since: nil, seconds: 0, for: 0); usleep(20_000) } } // So that they are seen.
        usleep(50_000)
        let (first, _) = try asking(b, "G"); XCTAssertEqual(first.rest(), problem(.timedOut)); XCTAssertNil(try guest(b).newPaused)
        let (second, _) = try asking(b, "G"); usleep(600_000)
        let third = try connect(), allowed = try connect(); third.ask("G"); usleep(50_000); allowed.ask("H")
        XCTAssertEqual(second.rest(), problem(.timedOut)); XCTAssertEqual(third.rest(), problem(.refused))
        soon { b.pending.count == 1 }
        try b.approve(b.pending[0].id); XCTAssertEqual(allowed.rest(), value("h"))
        XCTAssertEqual(try XCTUnwrap(try guest(b).newPaused), 900, accuracy: 5); XCTAssertNil(try guest(b).paused)
    }

    /// A phone in front that isn't shown a request says nothing of it.
    func testAPhoneThatIsNotShownItDoesNotCount() throws {
        for terms in [1, 2] {
            approver.answer = {}
            let b = try broker { ($0.guests.wait, $0.guests.gap) = (0.5, 0) }, phone = FakePhone(), gate = DispatchSemaphore(value: 0)
            try readyToAsk(b); try phone.pair(b); reset(b)
            approver.answer = { gate.wait() }
            let mine = waiting(b) { try self.own(b, "H") } // Its prompt is up all the while.
            var stop = false
            Thread.detachNewThread { while !stop { _ = try? phone.ask(b, .watch) { $0.terms = terms; $0.idle = 0 }; usleep(20_000) } }
            usleep(100_000)
            let before = events(b, "failed").count
            for _ in 0..<2 { let (p, _) = try asking(b, "G"); XCTAssertEqual(p.rest(), problem(.timedOut)) }
            XCTAssertEqual(try guest(b).newPaused != nil, terms == 2)
            XCTAssertEqual(events(b, "failed").dropFirst(before).map(\.detail).filter { $0.hasPrefix("global/default/G") }.count, terms == 2 ? 2 : 0)
            stop = true; gate.signal(); try mine(); try b.revokeGuest("dev", nil, for: outside)
        }
    }

    // MARK: taking it back

    func testRevokingASpaceSaysWhatMayStillBeRead() throws {
        let b = try broker()
        try readyToAsk(b); try allow(b, "dev", "H"); try allow(b, "dev", "W", of: "web"); reset(b)
        XCTAssertEqual(try several(["G", "W"]), values(["G": "g", "W": "w"]))
        try asks(0) {
            XCTAssertEqual(try b.revokeSpaces("dev", ["web"], for: outside), ["VM dev may still read W of web/default and H of global/default. To end that too: ward guest revoke dev W H"])
            XCTAssertEqual(b.holds, [])
            XCTAssertEqual(try guest(b).spaces?.map(\.space), ["global"])
        }
    }

    func testWhatARevokeOfASpaceLeaves() throws {
        var b = try broker()
        try readyToAsk(b); try allow(b, "dev", "H"); reset(b)
        refused("could not ask from third. VM dev may still read H of global/default. To end that too: ward guest revoke dev H", .notFound) { try b.revokeSpaces("dev", ["third"], for: outside) }
        refused("could not ask from third. The rest is revoked. VM dev may still read H", .notFound) { try b.revokeSpaces("dev", ["web", "third"], for: outside) }
        refused("No VM named none", .notFound) { try b.revokeSpaces("none", ["web"], for: outside) }
        XCTAssertEqual(try guest(b).spaces?.map(\.space), ["global"])
        try asks(0) { XCTAssertEqual(try get("W"), problem(.notAllowed)) }
        try asks(1) { XCTAssertEqual(try get("BOTH"), value("global")) }
        try b.revokeSpaces("dev", ["global"], for: outside)
        XCTAssertNil(try guest(b).spaces); try asks(0) { XCTAssertEqual(try get("G"), problem(.notAllowed)) }
        try asks(1) { XCTAssertEqual(try get("H"), value("h")) }
        // With nothing left of either kind it goes, and stays gone.
        try allowSpaces(b, "dev", "global"); try b.revokeGuest("dev", ["H"], for: outside)
        XCTAssertEqual(try guest(b).permissions.count, 0); XCTAssertTrue(FileManager.default.fileExists(atPath: home.guestSocket("dev")))
        for whole in [true, false] {
            if whole { try b.revokeGuest("dev", nil, for: outside) } else { try b.revokeSpaces("dev", ["global"], for: outside) }
            XCTAssertEqual(b.guestList.count, 0); XCTAssertFalse(FileManager.default.fileExists(atPath: home.guestSocket("dev")))
            XCTAssertEqual(try String(contentsOf: home.guests, encoding: .utf8), #"{"guests":{},"version":1}"#)
            b = try broker(); XCTAssertEqual(b.guestList.count, 0)
            try allowSpaces(b, "dev", "global")
        }
        // For one of two it is still so after a start.
        try allowSpaces(b, "dev", "web"); try b.revokeSpaces("dev", ["global"], for: outside); b = try broker()
        XCTAssertEqual(try guest(b).spaces?.map(\.space), ["web"])
    }

    func testRevokingANameThatWasAskedFor() throws {
        let b = try broker()
        try readyToAsk(b)
        refused("was not allowed G. VM dev may still ask you for G", .notFound) { try b.revokeGuest("dev", ["G"], for: outside) }
        XCTAssertEqual(try get("G"), value("g"))
        XCTAssertEqual(try b.revokeGuest("dev", ["G"], for: outside), ["VM dev may still ask you for G. To end that too, revoke the space with --space."])
        XCTAssertEqual(b.holds, []); try asks(1) { XCTAssertEqual(try get("G"), value("g")) }
        b.lockNow(nil, for: outside); try asks(1) { XCTAssertEqual(try get("G"), value("g")) }
        try allowSpaces(b, "dev", "web"); XCTAssertEqual(b.holds, [])
        // One that waits.
        let gate = DispatchSemaphore(value: 0)
        approver.answer = { gate.wait() }
        let (p, _) = try listed(b, request(["G", "W"]))
        try b.revokeGuest("dev", ["W"], for: outside); gate.signal()
        XCTAssertEqual(p.rest(), ""); XCTAssertEqual(b.holds, [])
    }

    func testARevokeWhileRequestsWait() throws {
        let b = try broker(prompts: false) { $0.guests.gap = 0 }
        func yes(_ work: @escaping () throws -> Void) throws { let w = waiting(b, work); try b.approve(b.pending.last!.id); try w() }
        func setUp() throws { try yes { try self.allow(b, "dev", "H") }; try yes { try self.allowSpaces(b, "dev", "web", "global") }; reset(b) }
        try yes { try self.set(b, ["G": "g", "H": "h"]) }; try yes { try self.set(b, ["W": "w"], "web") }; try setUp()
        // Only what is new, from whichever space.
        let (new, _) = try asking(b, "G"), allowed = try connect(); allowed.ask("H"); usleep(100_000)
        try b.revokeSpaces("dev", ["web"], for: outside)
        XCTAssertEqual(new.rest(), ""); soon { b.pending.count == 1 }
        try b.approve(b.pending[0].id); XCTAssertEqual(allowed.rest(), value("h")); XCTAssertEqual(b.holds, [])

        // What each revoke does to an `allow` that waits.
        let ends: [(String, () throws -> Void, names: Bool, spaces: Bool)] = [
            ("the VM", { try b.revokeGuest("dev", nil, for: self.outside) }, true, true), ("a name", { try b.revokeGuest("dev", ["H"], for: self.outside) }, true, false),
            ("another space", { try b.revokeSpaces("dev", ["web"], for: self.outside) }, false, true),
        ]
        for (what, end, names, spaces) in ends {
            for (isNames, fails) in [(true, names), (false, spaces)] {
                try setUp()
                let allow = waiting(b) { if isNames { try self.allow(b, "dev", "G") } else { try self.allowSpaces(b, "dev", "global") } }
                let id = b.pending[0].id
                try end()
                if fails { XCTAssertThrowsError(try allow(), what) { XCTAssertEqual($0 as? WardError, Guests.revoked("dev"), what) } } else { try b.approve(id); try allow() }
                XCTAssertEqual(b.guestList.first?.permissions.contains { $0.name == "G" } ?? false, isNames && !fails, what)
                if b.guestList.count > 0 { try b.revokeGuest("dev", nil, for: outside) }
            }
        }
        // With only that prompt to undo, it is enough.
        let first = waiting(b) { try self.allowSpaces(b, "dev", "global") }
        try b.revokeSpaces("dev", ["global"], for: outside)
        XCTAssertThrowsError(try first()); XCTAssertEqual(b.guestList.count, 0)
    }

    /// The yes has come, and nothing has been written yet.
    func testARevokeBetweenTheYesAndTheAnswer() throws {
        let b = try broker()
        try readyToAsk(b)
        b.onPermit = { try? b.revokeSpaces("dev", ["web"], for: self.outside) }
        XCTAssertThrowsError(try allowSpaces(b, "dev", "web")) { XCTAssertEqual($0 as? WardError, Guests.revoked("dev")) }
        b.onPermit = {}
        XCTAssertEqual(try guest(b).spaces?.map(\.space), ["global"])
        // What a request found before a revoke gives nothing after it, also with the name allowed or asking back
        // on by then.
        let serve = b.guests.serve
        for (what, end) in [("space", { try b.revokeSpaces("dev", ["global"], for: self.outside) }), ("name", { _ = try? b.revokeGuest("dev", ["G"], for: self.outside) })] as [(String, () throws -> Void)] {
            for then in [{}, { try self.allow(b, "dev", "G") }, { try self.allowSpaces(b, "dev", "global") }] as [() throws -> Void] {
                try allowSpaces(b, "dev", "global")
                let found = DispatchSemaphore(value: 0), go = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0)
                var before = false, after = true
                b.guests.serve = { link, vm in
                    let f = b.guests.find(["G"], of: vm, on: link)!
                    before = b.guests.still(f, using: [f.asks[0].space]); found.signal(); go.wait()
                    after = b.guests.still(f, using: [f.asks[0].space]); done.signal()
                }
                let p = try connect(); found.wait()
                try end(); try then(); go.signal(); done.wait()
                XCTAssertTrue(before, what); XCTAssertFalse(after, what); XCTAssertEqual(p.rest(), "")
                try allow(b, "dev", "H"); try? b.revokeGuest("dev", ["G"], for: outside)
            }
        }
        b.guests.serve = serve; try b.revokeGuest("dev", ["H"], for: outside)
        try allowSpaces(b, "dev", "global")
        // On a real connection, with the yes given and the revoke before the values are out.
        for way in ["space", "name", "VM"] {
            reset(b)
            let gate = DispatchSemaphore(value: 0), up = DispatchSemaphore(value: 0)
            approver.answer = { up.signal(); gate.wait() }
            let (p, _) = try listed(b, request(["G", "H"])); up.wait()
            DispatchQueue.global().async { gate.signal() }
            switch way {
            case "space": try b.revokeSpaces("dev", ["global"], for: outside)
            case "name": _ = try? b.revokeGuest("dev", ["G"], for: outside)
            default: try b.revokeGuest("dev", nil, for: outside)
            }
            let late = b.holds
            XCTAssertEqual(late, [], way)
            XCTAssertNotNil(p.rest())
            XCTAssertEqual(b.holds, [], way)
            approver.answer = {}; try allowSpaces(b, "dev", "global")
        }
    }

    /// Programs in the VM ask all the time, with an approval that lasts, while asking is taken away.
    func testNothingIsGivenAfterARevokeOfItsSpace() throws {
        let b = try broker { $0.guests.burst = 1_000_000 }, lock = NSLock(), group = DispatchGroup()
        try readyToAsk(b); try allow(b, "dev", "H"); reset(b)
        var round = 0, isRevoked = false, isDone = false, late: [String] = [], given = 0
        for i in 0..<4 {
            group.enter()
            Thread.detachNewThread { [self] in
                defer { group.leave() }
                while !lock.withLock({ isDone }) {
                    let begun = lock.withLock { isRevoked ? round : nil }
                    guard let p = try? connect() else { continue }
                    p.send(Data((i == 0 ? #"{"v":1,"list":true}"# : #"{"v":1,"names":["G","H"]}"#).utf8) + Data("\n".utf8))
                    let said = p.rest(5) ?? "nothing"
                    lock.withLock {
                        if said.contains(#""G""#), !said.contains("error") { given += 1; if isRevoked, begun == round { late.append(said) } }
                        else if !said.contains(#""names""#), !["", problem(.notAllowed), problem(.notAllowed, "G")].contains(said) { late.append(said) }
                    }
                }
            }
        }
        for _ in 0..<30 {
            let before = lock.withLock { given }
            soon { lock.withLock { given } > before }
            try b.revokeSpaces("dev", ["global"], for: outside)
            lock.withLock { round += 1; isRevoked = true }
            usleep(20_000)
            lock.withLock { isRevoked = false }
            try allowSpaces(b, "dev", "global")
        }
        lock.withLock { isDone = true }
        XCTAssertEqual(group.wait(timeout: .now() + 10), .success)
        XCTAssertEqual(late, [])
    }

    func testAListThatIsSlowToGoOutEndsWithARevoke() throws {
        let b = try broker()
        try set(b, Dictionary(uniqueKeysWithValues: (0..<3000).map { ("N\($0)" + String(repeating: "x", count: 60), "1") })); try set(b, ["A": "1"], "web")
        try allow(b, "dev", "A", of: "web"); try allowSpaces(b, "dev", "global"); reset(b)
        let p = try connect()
        p.send(Data((#"{"v":1,"list":true}"# + "\n").utf8)); soon { self.events(b, "listed").count == 1 }; usleep(200_000)
        try b.revokeSpaces("dev", ["global"], for: outside)
        XCTAssertFalse(try XCTUnwrap(p.rest(2)).hasSuffix("\n"))
    }

    // MARK: changes meanwhile, and the file

    func testAChangeWhileNewAccessIsAskedFor() throws {
        let changes: [(String, (GuestTests, Broker) throws -> Void)] = [
            ("removed", { t, b in try b.removeVariable("G", set: "default", space: "global", for: t.outside) }),
            ("moved", { t, b in _ = try b.shift(["G"], in: nil, of: ["global"], .space("other"), always: nil, for: t.outside) }),
            ("in a set", { t, b in _ = try b.shift(["G"], in: nil, of: ["global"], .into("prod"), always: nil, for: t.outside) }),
            ("asks", { t, b in _ = try b.setAlways(true, name: "default", kind: .env, space: "global", for: t.outside) }),
        ]
        for (what, change) in changes {
            approver.answer = {}
            try? FileManager.default.removeItem(at: home.url)
            code = try Broker.setUp(home: home, device: approver.device)
            let b = try broker(prompts: false)
            func yes(_ work: @escaping () throws -> Void) throws { let w = waiting(b, work); try b.approve(b.pending.last!.id); try w() }
            try yes { try self.set(b, ["G": "g", "H": "h"]) }; try yes { try self.set(b, ["W": "w"], "web") }; try yes { try self.allowSpaces(b, "dev", "web", "global") }; reset(b)
            let (p, _) = try listed(b, request(["W", "G"]))
            try yes { try change(self, b) }
            XCTAssertEqual(p.rest(), problem(.unavailable), what); XCTAssertEqual(b.holds, [], what)
        }
    }

    func testALineToAskThatWasNotApproved() throws {
        var b = try broker()
        try readyToAsk(b); try allow(b, "dev", "H"); reset(b)
        func edit(_ change: (inout [String: [[String: Any]]]) -> Void) throws {
            var f = try file(), a = f["asks"] as? [String: [[String: Any]]] ?? [:]
            change(&a); f["asks"] = a
            try JSONSerialization.data(withJSONObject: f).write(to: home.guests)
        }
        let genuine = try Data(contentsOf: home.guests), web = b.spaces.first { $0.name == "web" }!.id, global = b.spaces.first { $0.name == "global" }!.id
        let forged: [(String, String, (inout [String: [[String: Any]]]) -> Void)] = [
            ("another VM", "evil", { $0["evil"] = $0["dev"] }), ("no tag", "dev", { $0["dev"]![1]["tag"] = "" }), ("another space's", "dev", { $0["dev"]![1]["tag"] = $0["dev"]![0]["tag"] }),
        ]
        for (what, vm, change) in forged {
            try genuine.write(to: home.guests); try edit(change)
            b = try broker(); reset(b)
            try asks(1) { XCTAssertEqual(try several(["W", "G"], vm), problem(.unavailable), what) }
            XCTAssertEqual(b.holds, [], what)
            _ = try b.unlock(nil, seconds: nil, for: outside)
            XCTAssertEqual(try guest(b, vm).spaces?.last?.state, .notGenuine, what)
        }
        // What can't be right is left out, and nothing of it is shown.
        try genuine.write(to: home.guests)
        try edit { a in
            let tag = a["dev"]![0]["tag"]!
            for s in ["\u{1B}[2Jx", "a\nb", web.uppercased(), "", web] { a["dev"]!.append(["space": s, "tag": tag]) }
            a["../x"] = [["space": web, "tag": tag]]
        }
        b = try broker()
        XCTAssertEqual(try guest(b).spaces?.map(\.space), ["web", "global"]); XCTAssertEqual(b.guests.problems, ["6 lines in guests.json cannot be right, and were left out."])
        // One for a space that is gone is shown by its id, and can be taken away by that.
        try genuine.write(to: home.guests); let gone = Crypto.newID()
        try edit { $0["dev"]!.insert(["space": gone, "tag": ""], at: 0) }
        b = try broker(); reset(b)
        XCTAssertEqual(try guest(b).spaces?.map { "\($0.space) \($0.state.rawValue)" }, ["\(gone) missing", "web not checked", "global not checked"])
        XCTAssertEqual(try get("G"), value("g"))
        try b.revokeSpaces("dev", [gone], for: outside); XCTAssertEqual(try guest(b).spaces?.count, 2)
        // No more of them than can be allowed, and no more VMs of both kinds.
        try edit { a in for _ in 0..<20 { a["dev"]!.append(["space": Crypto.newID(), "tag": ""]) }; for i in 0..<20 { a["vm\(i)"] = [["space": global, "tag": ""]] } }
        b = try broker(); XCTAssertEqual(b.guestList.count, 16); XCTAssertEqual(try guest(b).spaces?.count, 16)
    }

    func testTheFileIsAsBeforeWithoutAsking() throws {
        let b = try broker()
        try ready(b)
        XCTAssertEqual(try file().keys.sorted(), ["guests", "version"])
        let before = try Data(contentsOf: home.guests)
        try allowSpaces(b, "dev", "global"); try allowSpaces(b, "ci", "global")
        XCTAssertEqual(try file().keys.sorted(), ["asks", "guests", "version"])
        XCTAssertEqual((try file()["guests"] as! [String: Any]).keys.sorted(), ["dev"]) // So one from before gives ci nothing.
        try b.revokeSpaces("dev", ["global"], for: outside); try b.revokeGuest("ci", nil, for: outside)
        XCTAssertEqual(try Data(contentsOf: home.guests), before)
        XCTAssertEqual(try get("A"), value("1"))
    }

    // MARK: phones

    func testWhichPhonesGetNewAccess() throws {
        let setup = try broker()
        try readyToAsk(setup); try allow(setup, "dev", "H"); let phone = FakePhone(), old = FakePhone()
        try phone.pair(setup, name: "N"); try old.pair(setup, name: "O"); reset(setup)
        let b = try broker(prompts: false)
        for (line, purpose) in [(try request(["G"], why: "file an issue"), #"give VM dev NEW ACCESS to G of global/default, through \#(program). The VM says: "file an issue""#),
                                (try request(["H", "W"]), "give VM dev NEW ACCESS to W of web/default; allowed already: H of global/default, through \(program)")] {
            let (p, id) = try listed(b, line)
            for terms in [nil, 1] as [Int?] {
                XCTAssertEqual(try watch(b, old, terms).pending, [])
                refused("Nothing waits") { try answer(b, old, id, terms) }
                refused("Nothing waits") { _ = try old.ask(b, .deny) { $0.request = id; $0.terms = terms } }
            }
            let seen = try watch(b, phone, 2).pending[0]
            XCTAssertEqual([seen.purpose, seen.effect, "\(seen.once)", "\(seen.seconds)"], [purpose, "hold", "false", "3600.0"])
            try answer(b, phone, id, 2)
            XCTAssertTrue(try XCTUnwrap(p.rest()).hasPrefix(#"{"values""#))
        }
        XCTAssertEqual(b.holds.map(\.name), ["G", "H", "W"]); XCTAssertTrue(events(b, "approved").first!.detail.hasSuffix(", saying \"file an issue\", on N"))
        reset(b)
        // A reason for what it is allowed is on no phone.
        for terms in [nil, 1, 2] as [Int?] {
            let (p, id) = try listed(b, request(["H"], why: "file an issue"))
            XCTAssertEqual(try watch(b, phone, terms).pending.map(\.purpose), ["read H from global/default, through \(program)"])
            try answer(b, phone, id, terms); XCTAssertEqual(p.rest(), values(["H": "h"])); reset(b)
        }
        // Letting it ask.
        let allowing = waiting(b) { try self.allowSpaces(b, "ci", "web") }, id = b.pending[0].id
        XCTAssertEqual(try watch(b, old, 1).pending, []); refused("Nothing waits") { try answer(b, old, id, 1) }
        let seen = try watch(b, phone, 2).pending[0]
        XCTAssertEqual([seen.purpose, seen.effect], ["let VM ci ask for ANY variable in web and list them, UNTIL REVOKED. Gives no value yet", "permission"])
        try answer(b, phone, id, 2); try allowing(); XCTAssertEqual(try guest(b, "ci").spaces?.map(\.space), ["web"])
        // With none that can show it and no Touch ID, it is told at once.
        let c = try broker()
        _ = try watch(c, phone, 1); _ = try watch(c, old, nil)
        approver.answer = { throw Unavailable("locked") }
        let t = uptime(); XCTAssertEqual(try get("G"), problem(.cannotAsk)); XCTAssertLessThan(uptime() - t, 2)
        refused("open it once", .cannotAsk) { try allowSpaces(c, "ci", "global") }
        _ = try watch(c, phone, 2)
        let (p, other) = try asking(c, "G"); try answer(c, phone, other, 2); XCTAssertEqual(p.rest(), value("g"))
    }

    func testWhichPhonesAreToldOfNewAccess() throws {
        let lock = NSLock()
        var sent: [UInt8] = []
        push = { to, _, _, _, _ in lock.withLock { sent.append(UInt8(to.token.prefix(2), radix: 16)!) } }
        let setup = try broker()
        try readyToAsk(setup); let (new, old) = try phones(setup); reset(setup)
        let b = try broker(prompts: false, tell: 0.2)
        _ = try watch(b, new, 2); _ = try watch(b, old, 1)
        let (p, id) = try asking(b, "G")
        soon { lock.withLock { sent } == [1] }; usleep(400_000); XCTAssertEqual(lock.withLock { sent }, [1])
        try b.deny(id); XCTAssertEqual(p.rest(), problem(.refused))
    }

    func testTheVerbs() throws {
        let b = try broker()
        try set(b, ["W": "w"], "web"); reset(b)
        var q = Request(.allowSpaces); (q.vm, q.names) = ("dev", ["web"])
        let r = try Control.answer(q, b, outside)
        XCTAssertEqual(r.guests?.first?.spaces?.map { "\($0.space) \($0.state.rawValue)" }, ["web not checked"]); XCTAssertEqual(r.notes, [])
        let json = try JSONSerialization.jsonObject(with: JSONEncoder.stable.encode(try guest(b))) as! [String: Any]
        XCTAssertEqual(Set(json.keys), ["name", "socket", "permissions", "spaces"])
        q.verb = .revokeSpaces
        XCTAssertEqual(try Control.answer(q, b, outside).notes, []); XCTAssertEqual(b.guestList.count, 0)
    }

    // MARK: at the edges

    /// What a space is called is shown as it is, in every prompt, and can't start a line.
    func testASpaceWithAnOddName() throws {
        let b = try broker()
        for (space, shown) in [("a, global", "a, global"), ("say \"hi\"", "say \"hi\""), ("宇宙", "宇宙")] {
            try set(b, ["ODD": space], space); reset(b)
            try allowSpaces(b, "dev", space)
            XCTAssertEqual(approver.reasons.last, "let VM dev ask for ANY variable in \(shown) and list them, UNTIL REVOKED. Gives no value yet (asked by zsh)")
            XCTAssertEqual(try several(["ODD"], why: "fix"), values(["ODD": space]))
            XCTAssertEqual(approver.reasons.last, "give VM dev NEW ACCESS to ODD of \(shown)/default for 1 hour, through \(program). The VM says: \"fix\"")
            try b.revokeSpaces("dev", [space], for: outside)
        }
    }

    /// As many as a request may have, and a reason in a wide script that is as long as one may be.
    func testTheMostThatFits() throws {
        let b = try broker(), all = Dictionary(uniqueKeysWithValues: "ABCDEFGHIJKLMNOP".map { (String($0), "1") })
        try set(b, all); try allowSpaces(b, "dev", "global"); reset(b)
        try asks(1) { XCTAssertEqual(try several(all.keys.sorted()), values(all)) }
        XCTAssertTrue(approver.reasons[0].contains("A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P of global/default for 1 hour"))
        reset(b)
        // Repeats count once.
        try asks(1) { XCTAssertEqual(try several(all.keys.sorted() + ["A"]), values(all)) }
        reset(b)
        XCTAssertEqual(try several(["A"], why: String(repeating: "密", count: 120)), values(["A": "1"]))
        XCTAssertEqual(approver.reasons[0].unicodeScalars.count, 160); XCTAssertTrue(approver.reasons[0].hasSuffix("密…\""))
    }

    /// Another Mac's space that isn't shared with this one any more: nothing of it is listed or asked for, and a
    /// later space's value isn't given in its place.
    func testASpaceThatThisMacCannotOpen() throws {
        var b = try broker()
        try readyToAsk(b)
        var ring = try home.load()
        ring.spaces[ring.spaces.firstIndex { $0.name == "web" }!].wraps = [:]
        try home.save(ring); b = try broker(); approver.forget()
        try asks(0) {
            XCTAssertEqual(try said(#"{"v":1,"list":true}"#), #"{"names":["BOTH","G","H"]}"# + "\n")
            for n in ["W", "BOTH"] { XCTAssertEqual(try get(n), problem(.notAllowed), n) }
            XCTAssertEqual(try several(["G", "W"]), problem(.notAllowed, "W"))
        }
        try asks(1) { XCTAssertEqual(try get("G"), value("g")) }
        approver.forget()
        XCTAssertThrowsError(try allowSpaces(b, "ci", "web")); XCTAssertEqual(approver.reasons, [])
    }

    /// Several that are all allowed by name are more than an app that can't show it all is given, too.
    func testSeveralAllowedNamesNeedAPhoneThatShowsThemAll() throws {
        let setup = try broker()
        try ready(setup); let phone = FakePhone(); try phone.pair(setup); reset(setup)
        let b = try broker(prompts: false), (p, id) = try listed(b, request(["A", "B"]))
        for terms in [nil, 1] as [Int?] { XCTAssertEqual(try watch(b, phone, terms).pending, []); refused("Nothing waits") { try answer(b, phone, id, terms) } }
        XCTAssertEqual(try watch(b, phone, 2).pending.map(\.purpose), ["open A, B of global/default to VM dev, through \(program)"])
        try answer(b, phone, id, 2); XCTAssertEqual(p.rest(), values(["A": "1", "B": "2"]))
    }
}

extension GuestSyncTests {
    private func ask(_ m: Mac, _ names: [String]) throws -> [String: String] {
        let found = try XCTUnwrap(m.broker.guests.find(names, of: "d", on: Connection(fd: -1)))
        return try m.broker.read(found, of: "d", for: Caller(pid: 0, command: "sshd", agent: "VM d")) { false }
    }
    private func list(_ m: Mac) -> [String]? { m.broker.names(for: "d", on: Connection(fd: -1)) }
    private func notAllowed(_ m: Mac, _ name: String, _ what: String, _ line: UInt = #line) {
        let before = m.approver.reasons.count
        XCTAssertThrowsError(try ask(m, [name]), what, line: line) { XCTAssertEqual($0 as? GuestProtocol.Unread, .init(problem: .notAllowed, name: name), what, line: line) }
        XCTAssertEqual(m.approver.reasons.count, before, what, line: line)
    }

    /// Two Macs each make a space `web` before they meet, and the VM was let ask from one of them.
    func testASecondSpaceOfAName() throws {
        for mineStays in [true, false] {
            var a: Mac!, b: Mac!, first = "", second = ""
            repeat {
                for m in [a, b] { _ = m?.broker.whenSynced() }
                code = ""; cloud.all = [:]; cloud.down = false
                a = try Mac("a", cloud, code: &code); try a.set(["X": "global", "G": "g"])
                b = try Mac("b", cloud, code: &code); for m in [a!, b!, a!, b!] { try m.openAll() }
                cloud.down = true
                try a.set(["W": "w"], "web"); try b.set(["X": "web", "Y": "y"], "web")
                first = a.broker.spaces.first { $0.name == "web" }!.id; second = b.broker.spaces.first { $0.name == "web" }!.id
            } while (first < second) != mineStays
            _ = try a.broker.allowSpaces("d", ["web", "global"], for: a.who)
            XCTAssertEqual(try ask(a, ["X"]), ["X": "global"]); a.lock()
            // Here, and not combined.
            cloud.down = false; b.sync(); a.sync()
            XCTAssertEqual(try a.home.load().spaces(named: "web").count, 2)
            let what = "\(mineStays)"
            notAllowed(a, "X", what); notAllowed(a, "Y", what)
            XCTAssertEqual(list(a), ["G", "W", "X"])
            XCTAssertEqual(a.broker.guestList[0].spaces?.map { "\($0.space) \($0.state.rawValue)" }, ["web allow again", "global not checked"])
            XCTAssertEqual(try ask(a, ["W", "G"]), ["W": "w", "G": "g"])
            a.lock()

            // Allowed again and unlocked, with nothing combined for good meanwhile.
            cloud.down = true
            _ = try a.broker.allowSpaces("d", ["web"], for: a.who)
            XCTAssertEqual(a.broker.guestList[0].spaces?.map(\.space), ["web", "global"])
            for unlocked in [false, true] {
                if unlocked { _ = try a.broker.unlock("web", seconds: 60, for: a.who); _ = a.broker.whenSynced() }
                let before = try Data(contentsOf: a.home.keyring)
                try asks(a, 1) { for _ in 0..<2 { XCTAssertEqual(try ask(a, ["X", "W", "G"]), ["X": "web", "W": "w", "G": "g"], what) } }
                XCTAssertEqual(try Data(contentsOf: a.home.keyring), before, "a VM's read stores nothing"); XCTAssertEqual(list(a), ["G", "W", "X", "Y"])
                a.lock()
            }
            // A revoke takes both.
            try a.broker.revokeSpaces("d", ["web"], for: a.who)
            XCTAssertEqual(a.broker.guestList[0].spaces?.map(\.space), ["global"]); XCTAssertEqual(try ask(a, ["X"]), ["X": "global"]); a.lock()

            // The same once they are combined, for a VM that was let ask from this Mac's only.
            a.broker.guests.stop()
            var f = try JSONSerialization.jsonObject(with: Data(contentsOf: a.home.guests)) as! [String: Any]
            let keys = try a.approver.release(a.home.load().spaces, for: a.approver.device, reason: "x"), global = (f["asks"] as! [String: [[String: Any]]])["d"]![0]
            var mine = Asking(space: first); mine.tag = try Crypto.guestTag(mine, vm: "d", key: keys[first]!)
            f["asks"] = ["d": [["space": first, "tag": mine.tag.base64EncodedString()], global]]
            try JSONSerialization.data(withJSONObject: f).write(to: a.home.guests); try a.restart()
            cloud.down = false
            for m in [a!, b!, a!] { try m.openAll() }; a.lock()
            XCTAssertEqual(Set(try a.home.load().items.filter { [first, second].contains($0.space) }.map(\.space)), [min(first, second)])
            if mineStays { XCTAssertEqual(try ask(a, ["X", "W"]), ["X": "web", "W": "w"]) }
            else {
                notAllowed(a, "X", what); notAllowed(a, "W", what)
                XCTAssertEqual(a.broker.guestList[0].spaces?.first?.state, .allowAgain)
                _ = try a.broker.allowSpaces("d", ["web"], for: a.who)
                XCTAssertEqual(try ask(a, ["X", "W"]), ["X": "web", "W": "w"])
            }
            XCTAssertNotEqual(a.broker.guestList[0].spaces?.first?.state, .allowAgain)
            for m in [a!, b!] { _ = m.broker.whenSynced() } // What they still write is not for the next two.
        }
    }

    /// Both have the name, and nobody can say which is meant until they are combined.
    func testANameInBothSpacesOfAName() throws {
        code = ""; cloud.all = [:]
        let a = try Mac("a", cloud, code: &code), b = try Mac("b", cloud, code: &code)
        for m in [a, b, a, b] { try m.openAll() }
        cloud.down = true; try a.set(["X": "1"], "web"); try b.set(["X": "2"], "web"); a.lock()
        cloud.down = false; b.sync(); a.sync()
        cloud.down = true; _ = try a.broker.allowSpaces("d", ["web"], for: a.who)
        XCTAssertThrowsError(try ask(a, ["X"])) { XCTAssertEqual($0 as? GuestProtocol.Unread, .init(problem: .ambiguous, name: "X")) }
        cloud.down = false; try a.openAll(); a.lock()
        XCTAssertEqual(try ask(a, ["X"]).count, 1)
    }

    /// Another Mac takes a variable away, or has it ask each time, while the prompt is up.
    func testAnotherMacsChangeWhileNewAccessIsAskedFor() throws {
        for always in [false, true] {
            code = ""; cloud.all = [:]; cloud.down = false
            let a = try Mac("a", cloud, code: &code); try a.set(["A": "1", "B": "1"])
            let b = try Mac("b", cloud, code: &code); for m in [a, b, a, b] { try m.openAll() }
            _ = try a.broker.allowSpaces("d", ["global"], for: a.who); a.lock()
            a.approver.answer = {
                if always { _ = try? b.broker.setAlways(true, name: "default", kind: .env, space: "global", for: b.who) }
                else { try? b.broker.removeVariable("A", set: "default", space: "global", for: b.who) }
                _ = b.broker.whenSynced(); a.sync()
            }
            XCTAssertThrowsError(try ask(a, ["A", "B"]), "\(always)")
            XCTAssertEqual(a.broker.holds, [])
            for m in [a, b] { _ = m.broker.whenSynced() }
        }
    }

    /// Two Macs changed a variable at once in a space `web` that this one didn't make, and nothing is combined
    /// yet. It gets one of theirs or nothing, and never what a later space has.
    func testAVariableChangedTwiceInASecondSpaceOfAName() throws {
        for mineStays in [true, false] {
            var a: Mac!, b: Mac!, c: Mac!, first = "", second = ""
            repeat {
                for m in [a, b, c] { _ = m?.broker.whenSynced() }
                code = ""; cloud.all = [:]; cloud.down = false
                a = try Mac("a", cloud, code: &code); try a.set(["X": "global"])
                b = try Mac("b", cloud, code: &code); c = try Mac("c", cloud, code: &code)
                for m in [a!, b!, c!, a!, b!, c!] { try m.openAll() }
                cloud.down = true; try a.set(["W": "w"], "web"); a.lock()
                cloud.down = false; try b.set(["X": "0"], "web"); try c.openAll()
                first = a.broker.spaces.first { $0.name == "web" }!.id; second = b.broker.spaces.first { $0.name == "web" }!.id
            } while (first < second) != mineStays
            XCTAssertNotEqual(first, second)
            cloud.down = true; try b.set(["X": "1"], "web"); try c.set(["X": "2"], "web"); b.lock(); c.lock()
            cloud.down = false; b.sync(); c.sync(); a.sync(); cloud.down = true
            let ring = try a.home.load()
            XCTAssertEqual(ring.spaces(named: "web").count, 2)
            XCTAssertGreaterThan(Set(ring.items.filter { $0.space == second }.map(\.id)).map { ring.versions(of: $0).count }.max() ?? 0, 1, "not combined yet")
            _ = try a.broker.allowSpaces("d", ["web", "global"], for: a.who); a.lock()
            if let got = try? ask(a, ["X"]) { XCTAssertTrue([["X": "1"], ["X": "2"]].contains(got), "\(got)") } else { XCTAssertEqual(a.broker.holds, []) }
            cloud.down = false
            for m in [a!, b!, c!] { _ = m.broker.whenSynced() }
        }
    }
}
