import XCTest
@testable import WardCore

/// A VM's SSH keys where several things happen at once, and what is left of them after a restart.
extension GuestTests {
    /// Only the one kind of thing ends with a revoke that takes the last of it, also after a restart.
    func testTheLastOfOneKindLeavesTheOther() throws {
        var b = try broker(), (github, _, _) = try readyToSign(b); try set(b, ["A": "1"]); try allow(b, "dev", "A")
        try b.revokeGuest("dev", ["A"], for: outside)
        for _ in 0..<2 {
            XCTAssertEqual(try guest(b).permissions.count, 0); XCTAssertEqual(try ssh().list()?.count, 2)
            try asks(0) { XCTAssertEqual(try get("A"), problem(.notAllowed)) }; try asks(1) { try signs(github) }
            b = try broker()
        }
        try allow(b, "dev", "A"); try b.revokeKeys("dev", ["github", "deploy"], for: outside)
        for _ in 0..<2 {
            XCTAssertNil(try guest(b).keys); XCTAssertFalse(exists(home.guestAgentSocket("dev"))); XCTAssertEqual(try get("A"), value("1"))
            b = try broker()
        }
    }

    /// Those that wait for their turn by the rate end with a revoke, and hold up nobody else meanwhile.
    func testARevokeEndsWhatWaitsForTheRate() throws {
        let b = try broker { ($0.guests.agentBurst, $0.guests.agentRate) = (4, 0.1) }, (github, _, infra) = try readyToSign(b)
        try allowKeys(b, "ci", "infra"); try set(b, ["A": "1"]); try allow(b, "dev", "A"); try signs(github); try signs(infra, "ci"); _ = try get("A")
        for all in [false, true] {
            let s = try ssh(); for _ in 0..<4 { s.link.send(Data([11])) }
            let waits = try (0..<3).map { _ in try ssh() }; usleep(200_000); waits.forEach { $0.ask(github) }; usleep(300_000)
            let t = uptime()
            try signs(infra, "ci"); XCTAssertEqual(try get("A"), value("1")); _ = b.sshKeys(for: outside); _ = try b.sign(Data("x".utf8), with: infra, flags: 0, for: outside)
            XCTAssertLessThan(uptime() - t, 1)
            let u = uptime()
            if all { try b.revokeGuest("dev", nil, for: outside) } else { try b.revokeKeys("dev", ["github", "deploy"], for: outside) }
            for w in waits { XCTAssertNil(w.hear(5)) }
            XCTAssertLessThan(uptime() - u, 1)
            if !all { try allowKeys(b, "dev", "github"); reset(b); try signs(infra, "ci"); _ = try get("A") }
        }
    }

    /// A yes that comes with a revoke: the signature is out before the revoke returns, or never.
    func testNothingArrivesOnceARevokeHasReturned() throws {
        let b = try broker(), (github, _, _) = try readyToSign(b)
        var late = 0, early = 0
        for i in 0..<60 {
            reset(b)
            let gate = DispatchSemaphore(value: 0), up = DispatchSemaphore(value: 0)
            approver.answer = { up.signal(); gate.wait() }
            let s = try ssh(); s.ask(github); up.wait(); gate.signal(); usleep(UInt32(i) * 50)
            try b.revokeKeys("dev", ["github"], for: outside)
            if Self.isSigned(s.hear(5), by: github) { early += 1 } // Sent before the revoke took the connection.
            XCTAssertEqual(b.holds, [])
            let again = try ssh(); if Self.isSigned(again.sign(github), by: github) { late += 1 }
            approver.answer = {}; try allowKeys(b, "dev", "github")
        }
        XCTAssertEqual(late, 0); XCTAssertLessThan(early, 60)
    }

    /// The client left while it waited for its turn: nobody is asked for it.
    func testAClientThatLeavesWhileItWaitsForTheRateAsksNobody() throws {
        let b = try broker { ($0.guests.agentBurst, $0.guests.agentRate) = (1, 1) }, (github, _, _) = try readyToSign(b)
        let s = try ssh(); XCTAssertNotNil(s.list()); s.ask(github); usleep(200_000)
        try asks(0) { s.close(); usleep(1_800_000) }
        try asks(1) { try signs(github) }
    }

    /// The VM that waits the longest is not the one whose place became free.
    func testAPlaceThatIsFreeWakesItsOwnVM() throws {
        let b = try broker { $0.guests.agentConnections = 1 }, (github, _, infra) = try readyToSign(b)
        try allowKeys(b, "ci", "infra"); try signs(github); try signs(infra, "ci")
        for _ in 0..<5 {
            let mine = try ssh(), other = try ssh("ci"); XCTAssertNotNil(mine.list()); XCTAssertNotNil(other.list())
            // Each looks again once a second by itself, so this is well within that.
            let longest = try ssh("ci"); longest.ask(infra); usleep(100_000)
            let next = try ssh(); next.ask(github); usleep(100_000)
            let t = uptime(); mine.close()
            XCTAssertTrue(Self.isSigned(next.hear(), by: github)); XCTAssertLessThan(uptime() - t, 0.5)
            other.close(); XCTAssertTrue(Self.isSigned(longest.hear(), by: infra))
        }
    }

    /// Requests by other programs of the VM don't get past a pause, by another key either.
    func testAPauseIsForEveryKey() throws {
        let b = try broker(), (github, deploy, _) = try readyToSign(b); approver.answer = { throw Refusal() }
        try asks(1) { try fails(github); for _ in 0..<5 { try fails(deploy); try fails(github) } }
        XCTAssertEqual(events(b, "refused").filter { $0.who == "VM dev" }.count, 1)
        // For this VM only.
        approver.answer = {}; try allowKeys(b, "ci", "infra")
        let infra = try XCTUnwrap(b.items.first { $0.0.name == "infra" }?.0.publicKey); try asks(1) { try signs(infra, "ci") }
        try asks(0) { try fails(github) }
    }

    /// Allowed again with the opposite of `--always`, in both directions, without a second line.
    func testAllowingAgainReplacesTheLine() throws {
        let b = try broker(), (github, _, _) = try readyToSign(b)
        for always in [true, false] {
            try allowKeys(b, "dev", "github", always: always); reset(b)
            XCTAssertEqual(try guest(b).keys?.map(\.name), ["github", "deploy"]); XCTAssertEqual(try guest(b).keys?[0].always, always)
            try asks(always ? 2 : 1) { try signs(github); try signs(github) }
        }
    }
}

extension GuestSyncTests {
    /// Two Macs each made a space `web`, and the VM's key is in the one that goes when they are combined.
    func testAKeyOfASpaceThatIsCombinedAway() throws {
        for mineStays in [true, false] {
            var a: Mac!, b: Mac!, first = "", second = ""
            repeat {
                for m in [a, b] { _ = m?.broker.whenSynced() }
                code = ""; cloud.all = [:]; cloud.down = false
                a = try Mac("a", cloud, code: &code); b = try Mac("b", cloud, code: &code); for m in [a!, b!, a!, b!] { try m.openAll() }
                cloud.down = true
                _ = try a.broker.addKey(name: "github", wire: HoldTests.wire(), space: "web", always: false, for: a.who); try b.set(["Y": "y"], "web")
                first = a.broker.spaces.first { $0.name == "web" }!.id; second = b.broker.spaces.first { $0.name == "web" }!.id
            } while (first < second) != mineStays
            let what = "stays: \(mineStays)", key = try a.home.load().items.first { $0.name == "github" }!.publicKey!
            let opens = try a.approver.release(a.home.load().spaces, for: a.approver.device, reason: "x")[first]!
            var line = KeyPermission(space: first, key: key, always: false); line.tag = try Crypto.guestTag(line, vm: "d", key: opens)
            let json: [String: Any] = ["version": 1, "guests": [String: Any](), "keys": ["d": [["space": first, "key": key.base64EncodedString(), "always": false, "tag": line.tag.base64EncodedString()] as [String: Any]]]]
            try JSONSerialization.data(withJSONObject: json).write(to: a.home.guests); try a.restart(); a.lock()
            func sign() throws { _ = try a.broker.sign(Data("x".utf8), with: key, flags: 0, ofVM: "d", on: Connection(fd: -1), for: Caller(pid: 0, command: "sshd", agent: "VM d")) }
            XCTAssertNoThrow(try sign(), what); a.lock()
            cloud.down = false; b.sync()
            for m in [a!, b!, a!] { try m.openAll() }; a.lock()
            XCTAssertEqual(Set(try a.home.load().items.filter { [first, second].contains($0.space) }.map(\.space)), [min(first, second)], what)
            let before = a.approver.reasons.count
            if mineStays { XCTAssertNoThrow(try sign(), what) } else {
                XCTAssertThrowsError(try sign(), what); XCTAssertEqual(a.approver.reasons.count, before, what)
                XCTAssertEqual(a.broker.guestList[0].keys?.map(\.state), [.missing]); XCTAssertEqual(a.broker.sshKeys(ofVM: "d").count, 0)
            }
            for m in [a!, b!] { _ = m.broker.whenSynced() }
        }
    }
}
