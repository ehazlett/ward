import CryptoKit
import XCTest
@testable import WardCore

/// A VM's SSH agent, on the real socket it would be given.
extension GuestTests {
    /// What ssh is to an agent.
    final class SSH {
        let link: Connection
        private var isOpen = true
        init(_ path: String) throws { link = try Connection(to: path) }
        deinit { close() }
        func close() { if isOpen { isOpen = false; link.close() } }
        /// Nil when it ended, or nothing came in time.
        func hear(_ wait: Double = 15) -> Data? { link.message(limit: 1 << 20, within: wait) { wait } }
        func say(_ message: Data, _ wait: Double = 15) -> Data? { link.send(message) ? hear(wait) : nil }
        func list() -> [String]? { say(Data([11])).flatMap(Self.names) }
        func sign(_ key: Data, _ text: String = "x", flags: UInt32 = 0, _ wait: Double = 15) -> Data? { say(Self.request(key, text, flags: flags), wait) }
        func ask(_ key: Data, _ text: String = "x") { link.send(Self.request(key, text)) }

        static func request(_ key: Data, _ text: String = "x", flags: UInt32 = 0) -> Data {
            var w = WireWriter()
            w.byte(13); w.string(key); w.string(Data(text.utf8)); w.uint32(flags)
            return w.data
        }
        /// Each key's name and fingerprint.
        static func names(_ answer: Data) -> [String]? {
            var r = WireReader(answer)
            guard (try? r.byte()) == 12, let n = try? r.uint32() else { return nil }
            return (0..<n).compactMap { _ in (try? r.string()).flatMap { k in (try? r.text()).map { "\($0) \(SSHKey.fingerprint(k))" } } }
        }
    }
    static let no = Data([5])
    /// Whether it is a signature of `text` that this public key verifies.
    static func isSigned(_ answer: Data?, by key: Data, _ text: String = "x") -> Bool {
        guard let answer else { return false }
        var r = WireReader(answer), k = WireReader(key)
        guard (try? r.byte()) == 14, let whole = try? r.string() else { return false }
        var s = WireReader(whole)
        guard let how = try? s.text(), let raw = try? s.string(), let type = try? k.text() else { return false }
        let data = Data(text.utf8)
        func ecdsa(_ n: Int) -> (point: Data, raw: Data)? {
            var v = WireReader(raw)
            guard how == type, (try? k.text()) != nil, let point = try? k.string(), let a = try? v.mpint(), let b = try? v.mpint() else { return nil }
            return (point, Data(count: n - a.count) + a + Data(count: n - b.count) + b)
        }
        switch type {
        case "ssh-ed25519": return how == type && (try? k.string()).flatMap { try? Curve25519.Signing.PublicKey(rawRepresentation: $0) }?.isValidSignature(raw, for: data) == true
        case "ecdsa-sha2-nistp256":
            return ecdsa(32).map { e in (try? P256.Signing.PublicKey(x963Representation: e.point).isValidSignature(.init(rawRepresentation: e.raw), for: data)) == true } ?? false
        case "ecdsa-sha2-nistp384":
            return ecdsa(48).map { e in (try? P384.Signing.PublicKey(x963Representation: e.point).isValidSignature(.init(rawRepresentation: e.raw), for: data)) == true } ?? false
        case "ecdsa-sha2-nistp521":
            return ecdsa(66).map { e in (try? P521.Signing.PublicKey(x963Representation: e.point).isValidSignature(.init(rawRepresentation: e.raw), for: data)) == true } ?? false
        case "ssh-rsa":
            guard let e = try? k.mpint(), let n = try? k.mpint() else { return false }
            let der = DER.sequence([DER.integer(n), DER.integer(e)]), what = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary
            guard let pub = SecKeyCreateWithData(der as CFData, what, nil), ["rsa-sha2-256", "rsa-sha2-512"].contains(how) else { return false }
            return SecKeyVerifySignature(pub, how == "rsa-sha2-256" ? .rsaSignatureMessagePKCS1v15SHA256 : .rsaSignatureMessagePKCS1v15SHA512, data as CFData, raw as CFData, nil)
        default: return false
        }
    }

    @discardableResult func add(_ b: Broker, _ name: String, _ space: String = "global", wire: Data = HoldTests.wire(), always: Bool = false) throws -> Data {
        try b.addKey(name: name, wire: wire, space: space, always: always, for: outside).publicKey!
    }
    func allowKeys(_ b: Broker, _ vm: String = "dev", _ names: String..., of space: String = "global", always: Bool = false) throws {
        try b.allowKeys(vm, names, of: [space], always: always, for: outside)
    }
    /// Three keys and a VM that may use two of them, all locked and nothing asked yet.
    func readyToSign(_ b: Broker, always: Bool = false) throws -> (github: Data, deploy: Data, infra: Data) {
        let keys = (try add(b, "github"), try add(b, "deploy"), try add(b, "infra"))
        try allowKeys(b, "dev", "github", "deploy", always: always)
        reset(b)
        return keys
    }
    func ssh(_ vm: String = "dev") throws -> SSH { try SSH(home.guestAgentSocket(vm)) }
    func sign(_ key: Data, _ vm: String = "dev", _ text: String = "x") throws -> Bool { Self.isSigned(try ssh(vm).sign(key, text), by: key, text) }
    func signs(_ key: Data, _ vm: String = "dev", _ line: UInt = #line) throws { XCTAssertTrue(try sign(key, vm), line: line) }
    func fails(_ key: Data, _ vm: String = "dev", _ line: UInt = #line) throws { XCTAssertEqual(try ssh(vm).sign(key), Self.no, line: line) }
    /// Asks for a signature, and comes back once `b` lists that.
    func signing(_ b: Broker, _ key: Data, _ vm: String = "dev", _ line: UInt = #line) throws -> (SSH, String) {
        let before = Set(b.pending.map(\.id)), s = try ssh(vm)
        s.ask(key)
        var id: String?
        soon(5, line) { id = b.pending.first { $0.caller.agent == "VM \(vm)" && !before.contains($0.id) }?.id; return id != nil }
        return (s, try XCTUnwrap(id, line: line))
    }
    func named(_ name: String, _ key: Data) -> String { "\(name) \(SSHKey.fingerprint(key))" }
    func exists(_ path: String) -> Bool { FileManager.default.fileExists(atPath: path) }
    /// Answers the next request of this work, where nothing prompts by itself.
    func yes<T>(_ b: Broker, _ work: @escaping () throws -> T) throws -> T { let w = waiting(b, work); try b.approve(b.pending.last!.id); return try w() }

    // MARK: allowing

    func testAllowingAKeyAsksOnceAndMakesAnAgent() throws {
        var b = try broker()
        let github = try add(b, "github"); try add(b, "deploy", always: true); try add(b, "github", "web")
        for unlocked in [false, true] {
            reset(b); if unlocked { _ = try b.unlock(nil, seconds: nil, for: outside) }
            try asks(1) { try allowKeys(b, "dev", "github") }
            XCTAssertEqual(approver.reasons.last, "let VM dev USE SSH keys UNTIL REVOKED, each for 1 hour per yes, of global: github (asked by zsh)")
        }
        XCTAssertEqual(try guest(b).agentSocket, home.guestAgentSocket("dev"))
        XCTAssertEqual(home.guestAgentSocket("dev"), home.guestFolder.path + "/dev.ssh.sock")
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: home.guestAgentSocket("dev"))[.posixPermissions] as? Int, 0o600)
        // Each time, by the option or by the key, and both in one.
        try allowKeys(b, "dev", "github", always: true)
        XCTAssertEqual(approver.reasons.last, "let VM dev USE SSH keys UNTIL REVOKED, asking each time, of global: github (asked by zsh)")
        try allowKeys(b, "dev", "deploy")
        XCTAssertEqual(approver.reasons.last, "let VM dev USE SSH keys UNTIL REVOKED, asking each time, of global: deploy (asked by zsh)")
        try allowKeys(b, "dev", "github", "deploy")
        XCTAssertEqual(approver.reasons.last, "let VM dev USE SSH keys UNTIL REVOKED, each for 1 hour per yes, of global: github; asking each time: deploy (asked by zsh)")
        XCTAssertEqual(try guest(b).keys?.map(\.name), ["github", "deploy"]); XCTAssertEqual(try guest(b).keys?.map(\.asks), [false, true])
        // The first place that has them all, as for a variable.
        try b.allowKeys("ci", ["github"], of: ["web", "global"], always: false, for: outside)
        XCTAssertEqual(try guest(b, "ci").keys?.map(\.space), ["web"])
        b = try broker()
        XCTAssertTrue(exists(home.guestAgentSocket("dev"))); try asks(1) { try signs(github) }
        // A no changes nothing.
        let before = try Data(contentsOf: home.guests)
        approver.answer = { throw Refusal() }
        refused("Refused", .denied) { try allowKeys(b, "new", "github") }
        refused("Refused", .denied) { try allowKeys(b, "dev", "github", always: true) }
        XCTAssertEqual(try Data(contentsOf: home.guests), before); XCTAssertFalse(exists(home.guestAgentSocket("new"))); XCTAssertEqual(b.guestList.map(\.name), ["ci", "dev"])
    }

    func testWhatKeysCannotBeAllowedIsRefusedBeforeAsking() throws {
        var b = try broker()
        _ = try readyToSign(b); try add(b, "away", "web"); try set(b, ["VAR": "1"])
        let long = String(repeating: "k", count: 64); try add(b, long)
        for i in 0..<15 { try add(b, "k\(i)") }
        var ring = try home.load()
        ring.spaces[ring.spaces.firstIndex { $0.name == "web" }!].wraps = [:]
        try home.save(ring); b = try broker(); approver.forget()
        let before = try Data(contentsOf: home.guests)
        refused("no key named nope", .notFound) { try allowKeys(b, "dev", "nope") }
        refused("no key named VAR", .notFound) { try allowKeys(b, "dev", "VAR") }
        refused("no key named github in nowhere", .notFound) { try allowKeys(b, "dev", "github", of: "nowhere") }
        refused("another Mac") { try allowKeys(b, "dev", "away", of: "web") }
        refused("another Mac") { try b.allowKeys("dev", ["away"], of: ["web", "global"], always: false, for: outside) }
        refused("one prompt") { try allowKeys(b, "dev", long, "github", "deploy", "infra", "k0", "k1", "k2") }
        refused("shorter name") { try allowKeys(b, String(repeating: "v", count: 27), long) }
        refused("small letters") { try allowKeys(b, "dev.ssh", "github") }
        refused("Say which") { try b.allowKeys("dev", [], of: ["global"], always: false, for: outside) }
        XCTAssertEqual(approver.reasons, []); XCTAssertEqual(try Data(contentsOf: home.guests), before)
        // One more than a VM may have.
        for names in [["k0", "k1", "k2", "k3", "k4"], ["k5", "k6", "k7", "k8", "k9"], ["k10", "k11", "k12", "k13"]] { try b.allowKeys("dev", names, of: ["global"], always: false, for: outside) }
        XCTAssertEqual(try guest(b).keys?.count, 16)
        asks(0) { refused("16 SSH keys") { try allowKeys(b, "dev", "k14") } }
        try asks(1) { try allowKeys(b, "dev", "github") } // It has that.
        // Two places that have one each.
        try add(b, "there", "other")
        asks(0) { refused("one space at a time") { try b.allowKeys("ci", ["github", "there"], of: ["other", "global"], always: false, for: outside) } }
    }

    func testEveryPromptForAKeyFits() throws {
        func text(_ vm: Int, _ key: Int, _ time: String?, _ space: String = "global", by: String = "sshd") -> String? {
            Broker.reason(String(repeating: "v", count: vm), signsWith: String(repeating: "k", count: key), of: space, for: time, through: by)
        }
        XCTAssertEqual(Broker.reason("dev", signsWith: "github", of: "global", for: "1 hour", through: "sshd"), #"open the SSH key "github" of global to VM dev for 1 hour, through sshd"#)
        XCTAssertEqual(Broker.reason("dev", signsWith: "github", of: "global", for: nil, through: "sshd"), #"use the SSH key "github" of global just this once, for VM dev, through sshd"#)
        for (vm, key) in [(3, 64), (32, 40), (32, 45), (20, 60)] {
            for time in ["59 minutes", nil] {
                guard let t = text(vm, key, time, String(repeating: "s", count: 80), by: String(repeating: "p", count: 200)) else { continue }
                XCTAssertLessThanOrEqual(t.unicodeScalars.count, 160)
                XCTAssertTrue(t.contains(String(repeating: "v", count: vm)) && t.contains("\"" + String(repeating: "k", count: key) + "\"") && t.contains(time.map { " for \($0)" } ?? "just this once"))
            }
        }
        XCTAssertNil(text(32, 64, "59 minutes")); XCTAssertNil(text(32, 64, nil)); XCTAssertNotNil(text(3, 64, "59 minutes"))
        // Nothing in a name that was changed by hand ends the quotes.
        XCTAssertEqual(Broker.reason("dev", signsWith: "a\" of x\n", of: "global", for: nil, through: "p"), "use the SSH key \"a' of x \" of global just this once, for VM dev, through p")
        // Two long names, with a caller that has one too.
        let b = try broker(), long = Caller(pid: 0, command: String(repeating: "z", count: 300))
        let names = [String(repeating: "a", count: 30), String(repeating: "b", count: 30)]
        for n in names { try add(b, n) }
        try b.allowKeys("dev", names, of: ["global"], always: false, for: long)
        XCTAssertEqual(approver.reasons.last!.unicodeScalars.count, 160); XCTAssertTrue(approver.reasons.last!.contains(names.joined(separator: ", ")))
    }

    // MARK: listing and signing

    func testAnAgentListsAndSignsWithWhatItsVMIsAllowed() throws {
        let b = try broker(), (github, deploy, infra) = try readyToSign(b)
        try allowKeys(b, "ci", "infra"); try set(b, ["A": "1"]); try allow(b, "var", "A"); reset(b)
        try asks(0) {
            XCTAssertEqual(try ssh().list(), [named("github", github), named("deploy", deploy)])
            XCTAssertEqual(try ssh("ci").list(), [named("infra", infra)])
            XCTAssertFalse(exists(home.guestAgentSocket("var"))); XCTAssertNil(try guest(b, "var").agentSocket)
            // What isn't allowed, whatever else may use it.
            try fails(infra); try fails(Data("nonsense".utf8)); try fails(HoldTests.wire())
        }
        try asks(1) { for _ in 0..<3 { try signs(github) } }
        XCTAssertEqual(approver.reasons, [#"open the SSH key "github" of global to VM dev for 1 hour, through \#(program)"#])
        var hold = b.holds[0]; hold.seconds = 1
        XCTAssertEqual(b.holds.count, 1); XCTAssertEqual(hold, Hold(what: "global/github", seconds: 1, space: "global", name: "github", who: "VM dev"))
        XCTAssertEqual(b.unlocked, [:])
        try asks(1) { try signs(deploy) }; try asks(1) { try signs(infra, "ci") }
        func own(_ k: Data) throws { _ = try b.sign(Data("x".utf8), with: k, flags: 0, for: outside) }
        // No yes is for more than who asked.
        try asks(0) { try fails(infra); try fails(github, "ci") }
        try asks(1) { try own(github) }
        reset(b); try own(github); try own(infra)
        try asks(0) { try fails(infra) }; try asks(1) { try signs(github) }
        reset(b); _ = try b.unlock(nil, seconds: nil, for: outside)
        try asks(0) { try fails(infra) }; try asks(1) { try signs(github); try signs(github) }
        XCTAssertEqual(Array(b.unlocked.keys), ["global"])
        XCTAssertEqual(events(b, "signed").filter { $0.who == "VM dev" }.last?.detail, "global/github, through \(program)")
        XCTAssertTrue(events(b, "blocked").contains { $0.who == "VM dev" && $0.detail == "an SSH key it is not allowed" })
        b.lockNow(nil, for: outside); XCTAssertEqual(b.holds, []); try asks(1) { try signs(github) }
        // Several on one connection.
        let s = try ssh()
        for i in 0..<5 { XCTAssertEqual(s.list()?.count, 2); XCTAssertTrue(Self.isSigned(s.sign(github, "\(i)"), by: github, "\(i)")) }
    }

    func testEveryTypeOfKeySigns() throws {
        let b = try broker(unlock: 1), folder = home.url.appendingPathComponent("k")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        for (type, bits) in [("ecdsa", "256"), ("ecdsa", "384"), ("ecdsa", "521"), ("rsa", "2048")] {
            let file = folder.appendingPathComponent(type + bits).path
            XCTAssertEqual(try Tool.run("/usr/bin/ssh-keygen", ["-q", "-t", type, "-b", bits, "-N", "", "-f", file], timeout: 30).status, 0)
            let key = try add(b, type + bits, wire: Ward.readKey(file))
            XCTAssertTrue(SSHKey.isPublic(key)); XCTAssertFalse(SSHKey.isPublic(key + Data([0]))); XCTAssertFalse(SSHKey.isPublic(key.dropLast()))
            try allowKeys(b, "dev", type + bits)
            if type == "rsa" {
                for flags in [2, 4] as [UInt32] { XCTAssertTrue(Self.isSigned(try ssh().sign(key, flags: flags), by: key)) }
                XCTAssertEqual(try ssh().sign(key), Self.no, "SHA-1")
            } else { for _ in 0..<8 { try signs(key) } }
        }
        // And only until its time is over.
        let github = try add(b, "github"); try allowKeys(b, "dev", "github"); reset(b)
        try asks(1) { try signs(github); try signs(github) }; usleep(1_100_000); try asks(1) { try signs(github) }
    }

    func testAKeyThatAsksEachTime() throws {
        let b = try broker(), (github, _, infra) = try readyToSign(b, always: true)
        try asks(2) { try signs(github); try signs(github) }
        XCTAssertEqual(approver.reasons.last, #"use the SSH key "github" of global just this once, for VM dev, through \#(program)"#)
        _ = try b.setAlways(true, name: "infra", kind: .ssh, space: "global", for: outside); try allowKeys(b, "dev", "infra")
        try asks(2) { try signs(infra); try signs(infra) }
        XCTAssertEqual(b.holds, [])
        // Set so while an approval lasts, that ends.
        try allowKeys(b, "dev", "github"); try signs(github); try asks(0) { try signs(github) }
        _ = try b.setAlways(true, name: "github", kind: .ssh, space: "global", for: outside); XCTAssertEqual(b.holds, [])
        try asks(2) { try signs(github); try signs(github) }
    }

    func testTheAgentDoesNothingElse() throws {
        let b = try broker { $0.guests.request = 0.5; $0.guests.burst = 1000 }, (github, _, _) = try readyToSign(b)
        try set(b, ["A": "1"]); try allow(b, "dev", "A"); reset(b); try signs(github); approver.forget()
        func state() throws -> [Data] { try [home.keyring, home.guests].map { try Data(contentsOf: $0) } }
        let before = try state(), s = try ssh()
        for type in UInt8.min...UInt8.max where ![11, 13].contains(type) {
            for body in [Data(), HoldTests.wire(), github] { XCTAssertEqual(s.say(Data([type]) + body), Self.no, "\(type)") }
        }
        var bind = WireWriter(); bind.byte(27); bind.string("session-bind@openssh.com"); bind.string(github)
        let whole = SSH.request(github)
        for bad in [bind.data, Data([13]), whole.dropLast(), whole + Data([0]), Data([11, 0]), Data([13]) + Data(repeating: 255, count: 20), Data(#"{"v":1,"get":"A"}"#.utf8)] { XCTAssertEqual(s.say(Data(bad)), Self.no) }
        XCTAssertEqual(s.list()?.count, 2)
        // What isn't even a message.
        for raw in [Data(#"{"v":1,"get":"A"}"#.utf8) + Data("\n".utf8), Data([0, 0, 0, 0]), Data([0, 4, 0, 1]) + Data(count: 9)] { let t = try ssh(); t.link.write(raw); XCTAssertNil(t.hear(3)) }
        // And the socket for variables is no agent.
        for m in [Data([11]), whole] { let p = try connect(); var w = WireWriter(); w.string(m); p.send(w.data); XCTAssertEqual(p.rest(3), problem(.bad)) }
        XCTAssertEqual(approver.reasons, []); XCTAssertEqual(try state(), before); XCTAssertEqual(b.holds.count, 1)
    }

    // MARK: taking keys back

    func testARevokedKeySignsNoMore() throws {
        var b = try broker(), (github, deploy, infra) = try readyToSign(b)
        try set(b, ["github": "v"]); try allow(b, "dev", "github")
        let open = try ssh(); XCTAssertTrue(Self.isSigned(open.sign(github), by: github)); approver.forget()
        XCTAssertEqual(try b.revokeKeys("dev", ["github"], for: outside), ["Taken back: github of global \(SSHKey.fingerprint(github))", "VM dev may still use: deploy of global \(SSHKey.fingerprint(deploy))"])
        XCTAssertEqual(open.sign(github), Self.no); XCTAssertEqual(open.list(), [named("deploy", deploy)])
        XCTAssertEqual(approver.reasons, []); XCTAssertEqual(b.holds, [])
        XCTAssertEqual(try guest(b).permissions.map(\.name), ["github"], "the variable of that name")
        try signs(deploy)
        b = try broker(); XCTAssertEqual(try ssh().list(), [named("deploy", deploy)])
        refused("not allowed an SSH key github", .notFound) { try b.revokeKeys("dev", ["github"], for: outside) }
        // The reverse: a variable that it never had, while the key is approved. It stays allowed, and asks anew as after any revoke.
        try b.revokeGuest("dev", ["github"], for: outside); try allowKeys(b, "dev", "github"); try signs(github)
        refused("was not allowed github", .notFound) { try b.revokeGuest("dev", ["github"], for: outside) }
        try asks(1) { try signs(github) }
        for end in [{ b.lockNow(nil, for: self.outside) }, { try self.allow(b, "dev", "github") }, { try self.allowKeys(b, "dev", "infra") }, { try b.revokeKeys("dev", ["infra"], for: self.outside) }] as [() throws -> Void] {
            try signs(github); try end(); XCTAssertEqual(b.holds, []); try asks(1) { try signs(github) }
        }
        // By fingerprint, with one that isn't there, and the last one.
        let last = try ssh(); XCTAssertEqual(last.list()?.count, 2)
        refused("infra. The rest is revoked.", .notFound) { try b.revokeKeys("dev", [SSHKey.fingerprint(github), "infra"], for: outside) }
        XCTAssertEqual(try b.revokeKeys("dev", ["deploy"], for: outside).last, "VM dev may use no SSH key now.")
        XCTAssertNil(last.say(Data([11]), 3)); XCTAssertFalse(exists(home.guestAgentSocket("dev"))); XCTAssertEqual(try get("github"), value("v"))
        XCTAssertNil(try guest(b).agentSocket)
        b = try broker(); XCTAssertFalse(exists(home.guestAgentSocket("dev")))
        // All of it, and a VM that had only a key.
        try allowKeys(b, "dev", "github"); try allowKeys(b, "ci", "infra"); let dev = try ssh(), ci = try ssh("ci")
        XCTAssertNotNil(dev.list()); XCTAssertNotNil(ci.list()); approver.forget()
        XCTAssertEqual(try b.revokeGuest("dev", nil, for: outside), ["Nor may it use an SSH key."]); try b.revokeKeys("ci", ["infra"], for: outside)
        XCTAssertNil(dev.list()); XCTAssertNil(ci.list()); XCTAssertEqual(b.guestList.count, 0); XCTAssertEqual(approver.reasons, [])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: home.guestFolder.path), [])
        refused("No VM named dev", .notFound) { try b.revokeKeys("dev", ["github"], for: outside) }
        _ = infra
    }

    /// The same name in two spaces: both are taken, and said.
    func testARevokeByNameTakesItFromEverySpace() throws {
        let b = try broker(), one = try add(b, "github"), two = try add(b, "github", "web")
        try allowKeys(b, "dev", "github"); try allowKeys(b, "dev", "github", of: "web")
        XCTAssertEqual(try ssh().list(), [named("github", one), named("github", two)])
        XCTAssertEqual(try b.revokeKeys("dev", ["github"], for: outside), ["Taken back: github of global \(SSHKey.fingerprint(one))", "Taken back: github of web \(SSHKey.fingerprint(two))", "VM dev may use no SSH key now."])
    }

    func testARevokeWhileASignatureOrAnAllowWaits() throws {
        let b = try broker(prompts: false)
        let github = try yes(b) { try self.add(b, "github") }, deploy = try yes(b) { try self.add(b, "deploy") }
        for all in [false, true] {
            func revoke() throws { if all { try b.revokeGuest("dev", nil, for: outside) } else { try b.revokeKeys("dev", ["github"], for: outside) } }
            try yes(b) { try self.allowKeys(b, "dev", "github", "deploy") }; reset(b)
            let (s, _) = try signing(b, github), second = try ssh(); second.ask(github)
            let t = uptime(); try revoke(); XCTAssertLessThan(uptime() - t, 2)
            for x in [s, second] { XCTAssertFalse(Self.isSigned(x.hear(5), by: github)) }
            soon { b.pending.isEmpty }
            // A yes to an allow from before it allows nothing.
            for what in ["keys", "names"] {
                if what == "names" { try yes(b) { try self.set(b, ["V": "1"]) } }
                let allowing = waiting(b) { what == "keys" ? try self.allowKeys(b, "dev", "github") : try self.allow(b, "dev", "V") }, id = b.pending.last!.id
                if all { _ = try? b.revokeGuest("dev", nil, for: outside) } else { _ = try? b.revokeKeys("dev", ["github"], for: outside) }
                try? b.approve(id)
                if what == "keys" || all { XCTAssertThrowsError(try allowing()) { XCTAssertEqual($0 as? WardError, Guests.revoked("dev")) } } else { try allowing() }
            }
            XCTAssertNotEqual(b.guestList.first?.keys?.contains { $0.name == "github" }, true)
            if !all { XCTAssertEqual(try ssh().list(), [named("deploy", deploy)]) }
        }
        // Between the yes and its being written.
        let c = try broker(); c.onPermit = { _ = try? c.revokeKeys("dev", ["github"], for: self.outside) }
        XCTAssertThrowsError(try allowKeys(c, "dev", "github")) { XCTAssertEqual($0 as? WardError, Guests.revoked("dev")) }
        // A revoke of a variable leaves it be.
        c.onPermit = { _ = try? c.revokeGuest("dev", ["V"], for: self.outside) }
        try allowKeys(c, "dev", "github"); XCTAssertEqual(try guest(c).keys?.map(\.name), ["github"])
    }

    func testARevokeBetweenTheYesAndTheSignature() throws {
        let b = try broker(), (github, _, _) = try readyToSign(b)
        // What was found before a revoke is nothing after it, also where it is allowed again by then.
        let serve = b.guests.serveAgent
        for again in [false, true] {
            let found = DispatchSemaphore(value: 0), go = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0)
            var before = false, after = true
            b.guests.serveAgent = { link, vm in
                let f = b.guests.findKey(github, of: vm, on: link)!
                before = b.guests.still(f.line, of: vm, on: link); found.signal(); go.wait()
                after = b.guests.still(f.line, of: vm, on: link); done.signal()
            }
            let s = try ssh(); found.wait()
            try b.revokeKeys("dev", ["github"], for: outside); if again { try allowKeys(b, "dev", "github") }
            go.signal(); done.wait()
            XCTAssertTrue(before); XCTAssertFalse(after); XCTAssertNil(s.hear(5))
            if !again { try allowKeys(b, "dev", "github") }
        }
        b.guests.serveAgent = serve
        for _ in 0..<20 {
            reset(b)
            let gate = DispatchSemaphore(value: 0), up = DispatchSemaphore(value: 0)
            approver.answer = { up.signal(); gate.wait() }
            let s = try ssh(); s.ask(github); up.wait()
            DispatchQueue.global().async { gate.signal() }
            try b.revokeKeys("dev", ["github"], for: outside)
            XCTAssertEqual(b.holds, [])
            _ = s.hear(5)
            XCTAssertEqual(b.holds, [])
            approver.answer = {}; try allowKeys(b, "dev", "github")
        }
    }

    /// Programs in the VM sign all the time, with an approval that lasts, while the key is taken away.
    func testNoSignatureAfterARevoke() throws {
        let b = try broker { ($0.guests.agentBurst, $0.guests.agentRate) = (1e9, 1e9) }, (github, deploy, _) = try readyToSign(b), lock = NSLock(), group = DispatchGroup()
        var round = 0, isRevoked = false, isDone = false, late = 0, given = 0, others = 0
        for i in 0..<4 {
            group.enter()
            Thread.detachNewThread { [self] in
                defer { group.leave() }
                var s: SSH?
                while !lock.withLock({ isDone }) {
                    if s == nil || i % 2 == 0 { s = try? ssh() }
                    let begun = lock.withLock { isRevoked ? round : nil }, said = s?.sign(github, "x", 5)
                    if said == nil { s = nil }
                    let isSigned = Self.isSigned(said, by: github)
                    lock.withLock { if isSigned { given += 1; if isRevoked, begun == round { late += 1 } } }
                    if i == 0, (try? sign(deploy)) == true { lock.withLock { others += 1 } }
                }
            }
        }
        for _ in 0..<30 {
            let before = lock.withLock { given }
            soon { lock.withLock { given } > before }
            try b.revokeKeys("dev", ["github"], for: outside)
            lock.withLock { round += 1; isRevoked = true }
            usleep(20_000)
            lock.withLock { isRevoked = false }
            try allowKeys(b, "dev", "github")
        }
        lock.withLock { isDone = true }
        XCTAssertEqual(group.wait(timeout: .now() + 20), .success)
        XCTAssertEqual(late, 0); XCTAssertGreaterThan(others, 0)
    }

    // MARK: changes to the key, and the file

    func testWhatBecomesOfAPermissionWhenItsKeyChanges() throws {
        let b = try broker(), (github, _, _) = try readyToSign(b), print = SSHKey.fingerprint(github)
        try signs(github)
        _ = try b.renameKey("github", to: "work", space: "global", for: outside)
        try asks(0) { try signs(github) } // Nor does its approval end.
        XCTAssertEqual(try ssh().list()?.first, named("work", github)); XCTAssertEqual(b.holds.map(\.what), ["global/work"])
        // Another of the old name.
        let other = try add(b, "github"); reset(b); try asks(0) { try fails(other) }
        _ = try b.shift(["work"], in: nil, of: ["global"], .space("web"), always: nil, for: outside); reset(b)
        try asks(0) { try fails(github) }
        XCTAssertEqual(try guest(b).keys?.map(\.state), [.missing, .notChecked]); XCTAssertEqual(try guest(b).keys?.map(\.name), [nil, "deploy"]); XCTAssertEqual(try guest(b).keys?[0].fingerprint, print)
        XCTAssertEqual(try ssh().list()?.count, 1)
        _ = try b.shift(["work"], in: nil, of: ["web"], .space("global"), always: nil, for: outside); reset(b)
        try asks(1) { try signs(github) }
        try b.remove("work", kind: .ssh, space: "global", for: outside); XCTAssertEqual(b.holds, []); try fails(github)
        refused("not allowed an SSH key work") { try b.revokeKeys("dev", ["work"], for: outside) }
        XCTAssertEqual(try b.revokeKeys("dev", [print], for: outside)[0], "Taken back: of global \(print)")
    }

    func testAKeyThatChangesWhileThePromptIsUp() throws {
        for (what, change) in [("removed", { b in try b.remove("github", kind: .ssh, space: "global", for: self.outside) }), ("moved", { b in _ = try b.shift(["github"], in: nil, of: ["global"], .space("web"), always: nil, for: self.outside) }),
                               ("each time", { b in _ = try b.setAlways(true, name: "github", kind: .ssh, space: "global", for: self.outside) })] as [(String, (Broker) throws -> Void)] {
            let b = try broker(prompts: false), name = "github"
            let key = try yes(b) { try self.add(b, name) }; try yes(b) { try self.allowKeys(b, "dev", name) }; reset(b)
            let (s, id) = try signing(b, key), changing = waiting(b) { try change(b) }
            try b.approve(b.pending.first { $0.caller.agent == nil }!.id); try changing()
            XCTAssertEqual(s.hear(5), Self.no, what); try? b.approve(id); XCTAssertEqual(b.holds, [], what)
            if what != "removed" { try yes(b) { try b.remove(name, kind: .ssh, space: what == "moved" ? "web" : "global", for: self.outside) } }
            try b.revokeGuest("dev", nil, for: outside)
        }
    }

    func testANameThatBecameTooLong() throws {
        let b = try broker(), vm = String(repeating: "v", count: 27), github = try add(b, "github"), long = String(repeating: "k", count: 64)
        try allowKeys(b, vm, "github"); try signs(github, vm); XCTAssertEqual(try guest(b, vm).keys?[0].tooLong, false)
        _ = try b.renameKey("github", to: long, space: "global", for: outside); reset(b)
        try asks(0) { try fails(github, vm) }
        XCTAssertEqual(try guest(b, vm).keys?[0].tooLong, true)
        XCTAssertTrue(events(b, "blocked").contains { $0.who == "VM \(vm)" && $0.detail == "too long for a prompt: \(long)" })
        _ = try b.renameKey(long, to: "short", space: "global", for: outside); reset(b); try asks(1) { try signs(github, vm) }
    }

    func testTheSameKeyUnderTwoNames() throws {
        let b = try broker(), wire = HoldTests.wire(), key = try add(b, "one", wire: wire); try add(b, "two", wire: wire)
        try allowKeys(b, "dev", "one", "two"); reset(b)
        XCTAssertEqual(try guest(b).keys?.count, 1); XCTAssertEqual(try ssh().list(), [named("one", key)])
        try asks(1) { try signs(key); try signs(key) }; XCTAssertTrue(approver.reasons[0].contains("\"one\""))
        try b.remove("one", kind: .ssh, space: "global", for: outside)
        try asks(0) { try signs(key) }; XCTAssertEqual(try ssh().list(), [named("two", key)])
        try add(b, "one", wire: wire, always: true); XCTAssertEqual(b.holds, [])
        try asks(2) { try signs(key); try signs(key) }; XCTAssertEqual(try guest(b).keys?[0].asks, true)
        try b.revokeKeys("dev", ["one"], for: outside); XCTAssertEqual(b.guestList.count, 0)
    }

    private func editKeys(_ change: (inout [String: [[String: Any]]]) -> Void) throws {
        var f = try file(), k = f["keys"] as? [String: [[String: Any]]] ?? [:]
        change(&k); f["keys"] = k
        try JSONSerialization.data(withJSONObject: f).write(to: home.guests)
    }

    func testALineForAKeyThatWasNotApprovedGivesNothing() throws {
        var b = try broker(), (github, deploy, infra) = try readyToSign(b), there = try add(b, "github", "web")
        try allowKeys(b, "dev", "deploy", always: true)
        let genuine = try Data(contentsOf: home.guests), web = b.spaces.first { $0.name == "web" }!.id
        let forged: [(String, String, Data, (inout [String: [[String: Any]]]) -> Void)] = [
            ("another VM", "evil", github, { $0["evil"] = $0["dev"] }), ("a key", "dev", infra, { $0["dev"]![0]["key"] = infra.base64EncodedString() }),
            ("a space", "dev", there, { $0["dev"]![0]["space"] = web; $0["dev"]![0]["key"] = there.base64EncodedString() }),
            ("no more always", "dev", deploy, { $0["dev"]![1]["always"] = false }), ("always", "dev", github, { $0["dev"]![0]["always"] = true }), ("no tag", "dev", github, { $0["dev"]![0]["tag"] = "" }),
        ]
        for (what, vm, key, change) in forged {
            try genuine.write(to: home.guests); try editKeys(change); b = try broker()
            for _ in 0..<2 { try fails(key, vm) }
            XCTAssertEqual(b.holds, [], what)
            _ = try b.unlock("web", seconds: nil, for: outside)
            XCTAssertEqual(try guest(b, vm).keys?.first { $0.fingerprint == SSHKey.fingerprint(key) }?.state, .notGenuine, what)
        }
        // A variable's tag is for no key, and the reverse.
        try genuine.write(to: home.guests); b = try broker(); try signs(github)
        XCTAssertEqual(try guest(b).keys?[0].state, .ok)
    }

    func testLinesForKeysThatCannotBeRightAreLeftOut() throws {
        let b = try broker(), (github, _, _) = try readyToSign(b)
        try editKeys { k in
            let a = k["dev"]![0]
            for vm in ["../agent", "a.ssh", ""] { k[vm] = [a] }
            for (f, v) in [("key", ""), ("key", Data("ssh-ed25519".utf8).base64EncodedString()), ("key", (github + Data([0])).base64EncodedString()), ("space", "global"), ("space", "../x")] { var l = a; l[f] = v; k["dev"]!.append(l) }
            k["dev"]!.append(a)
        }
        var c = try broker()
        XCTAssertEqual(c.guests.problems, ["9 lines in guests.json cannot be right, and were left out."]); XCTAssertEqual(try ssh().list()?.count, 2)
        try editKeys { k in
            k["dev"] = (0..<20).map { _ in var l = k["dev"]![0]; var r = WireReader(HoldTests.wire()), w = WireWriter(); w.string(try! r.text()); w.string(try! r.string()); l["key"] = w.data.base64EncodedString(); return l }
        }
        c = try broker(); XCTAssertEqual(try guest(c).keys?.count, 16); XCTAssertEqual(c.guests.problems, ["7 lines in guests.json cannot be right, and were left out."])
    }

    /// Names in the keyring's file are only names until what they are of is opened.
    func testAllowingFailsWhereTheKeyringWasChangedByHand() throws {
        for what in ["names", "public halves"] {
            var b = try broker(); let a = "a-\(what.prefix(1))", z = "z-\(what.prefix(1))"
            try add(b, a); try add(b, z)
            var ring = try home.load()
            let i = ring.items.firstIndex { $0.name == a }!, j = ring.items.firstIndex { $0.name == z }!
            if what == "names" { (ring.items[i].name, ring.items[j].name) = (z, a) } else { (ring.items[i].publicKey, ring.items[j].publicKey) = (ring.items[j].publicKey, ring.items[i].publicKey) }
            try home.save(ring); b = try broker(); approver.forget()
            try asks(1) { XCTAssertThrowsError(try allowKeys(b, "dev", a)) }
            XCTAssertEqual(b.guestList.count, 0); XCTAssertFalse(exists(home.guestAgentSocket("dev")))
        }
    }

    func testTheFileIsAsBeforeWithoutKeys() throws {
        let b = try broker(); try ready(b)
        let before = try Data(contentsOf: home.guests); XCTAssertFalse(String(decoding: before, as: UTF8.self).contains("keys"))
        try add(b, "github"); try allowKeys(b, "dev", "github"); XCTAssertEqual(try (file()["keys"] as? [String: Any])?.count, 1)
        try b.revokeKeys("dev", ["github"], for: outside); XCTAssertEqual(try Data(contentsOf: home.guests), before)
        let c = try broker(); XCTAssertEqual(c.guests.problems, []); XCTAssertEqual(try get("A"), value("1"))
    }

    func testAgentsSocketsAfterAStart() throws {
        var b = try broker(); let (github, _, _) = try readyToSign(b); try set(b, ["A": "1"]); try allow(b, "dev", "A"); try allow(b, "var", "A"); b.guests.stop()
        XCTAssertFalse(exists(home.guestAgentSocket("dev")))
        for path in [home.guestAgentSocket("dev"), home.guestAgentSocket("var"), home.guestAgentSocket("gone")] {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0); XCTAssertEqual(try SocketServer.address(path) { Darwin.bind(fd, $0, $1) }, 0); close(fd)
        }
        b = try broker(); try signs(github)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: home.guestFolder.path).sorted(), ["dev.sock", "dev.ssh.sock", "var.sock"]); b.guests.stop()
        // One that can't be made leaves the other, and is tried again.
        try FileManager.default.createDirectory(atPath: home.guestAgentSocket("dev"), withIntermediateDirectories: false)
        b = try broker(); XCTAssertEqual(try get("A"), value("1"))
        XCTAssertNotNil(try guest(b).agentProblem); XCTAssertNil(try guest(b).problem)
        try allow(b, "dev", "A"); XCTAssertNotNil(try guest(b).agentProblem); XCTAssertThrowsError(try allowKeys(b, "dev", "github"))
        try FileManager.default.removeItem(atPath: home.guestAgentSocket("dev"))
        try allow(b, "dev", "A"); XCTAssertNil(try guest(b).agentProblem); try signs(github)
    }

    // MARK: how much a VM may ask

    func testTheAgentsLimitsThatShip() {
        let l = Guests.Limits()
        XCTAssertEqual([Double(l.keys), Double(l.agentConnections), l.agentBurst, l.agentRate, l.agentIdle, l.agentIdleBusy, l.request, l.reply, l.wait, l.gap], [16, 16, 600, 10, 600, 60, 5, 10, 60, 1.5])
        XCTAssertEqual([l.refused, Double(l.misses)] + l.pauses, [60, 3, 900, 3600, 14400])
    }

    func testWardMakesRoomForFiles() throws {
        var was = rlimit(); XCTAssertEqual(getrlimit(RLIMIT_NOFILE, &was), 0)
        defer { setrlimit(RLIMIT_NOFILE, &was) }
        for (soft, then) in [(256, 4096), (5000, 5000)] as [(rlim_t, rlim_t)] {
            var now = rlimit(rlim_cur: soft, rlim_max: was.rlim_max); XCTAssertEqual(setrlimit(RLIMIT_NOFILE, &now), 0)
            XCTAssertNil(Ward.allowFiles()); getrlimit(RLIMIT_NOFILE, &now); XCTAssertEqual(now.rlim_cur, then)
        }
    }

    func testAConnectionThatSaysNothingEnds() throws {
        let b = try broker { ($0.guests.request, $0.guests.agentIdle, $0.guests.agentIdleBusy, $0.guests.agentConnections) = (0.5, 4, 0.3, 2) }
        let (github, _, _) = try readyToSign(b); try signs(github)
        func ends(_ s: SSH, _ line: UInt = #line) -> Double { let t = uptime(); XCTAssertNil(s.hear(8), line: line); return uptime() - t }
        for part in [Data([0]), Data([0, 0, 0, 9]), Data([0, 0, 0, 9, 11])] { let s = try ssh(); s.link.write(part); XCTAssertLessThan(ends(s), 2) }
        // While no other waits, it may take its time. Two that do nothing give way to a third.
        let quiet = try ssh(), other = try ssh(); XCTAssertNotNil(quiet.list()); XCTAssertNotNil(other.list())
        usleep(1_500_000); XCTAssertNotNil(quiet.list())
        try signs(github)
        XCTAssertTrue(events(b, "slowed").contains { $0.who == "VM dev" && $0.detail == "too many connections at once" })
        let t = uptime(), alone = try ssh(); _ = alone.list(); _ = ends(alone); XCTAssertGreaterThan(uptime() - t, 3.5)
    }

    func testPastItsConnectionsAVMWaits() throws {
        let b = try broker { ($0.guests.agentConnections, $0.guests.gap, $0.guests.wait) = (3, 0, 15) }, (github, _, infra) = try readyToSign(b)
        try allowKeys(b, "ci", "infra"); try set(b, ["A": "1"]); try allow(b, "dev", "A"); try signs(infra, "ci"); _ = try get("A")
        // While a prompt is up: then a yes, a no, and a revoke.
        for how in ["yes", "no", "revoke"] {
            try allowKeys(b, "dev", "github"); _ = try get("A"); try signs(infra, "ci"); approver.forget()
            let gate = DispatchSemaphore(value: 0)
            approver.answer = { gate.wait(); if how == "no" { throw Refusal() } }
            let all = try (0..<8).map { _ in try ssh() }; all.forEach { $0.ask(github) }
            soon { self.approver.reasons.count == 1 }; usleep(300_000)
            let t = uptime(); try signs(infra, "ci"); XCTAssertEqual(try get("A"), value("1")); _ = b.sshKeys(for: outside); XCTAssertLessThan(uptime() - t, 1, how)
            XCTAssertEqual(approver.reasons.count, 1)
            if how == "revoke" { try b.revokeGuest("dev", nil, for: outside) }
            gate.signal(); let said = all.map { s in defer { s.close() }; return s.hear(10) } // As ssh does.
            XCTAssertEqual(said.filter { Self.isSigned($0, by: github) }.count, how == "yes" ? 8 : 0, how)
            if how == "no" { XCTAssertEqual(said, Array(repeating: Self.no, count: 8)) }
            XCTAssertEqual(approver.reasons.count, 1, how); approver.answer = {}
            if how != "revoke" { try allow(b, "dev", "A") } else { try allow(b, "dev", "A"); _ = try get("A") }
        }
    }

    /// Two VMs past their limit at once: what frees a place or takes a VM away wakes the one it is for at once.
    func testTwoVMsPastTheirConnections() throws {
        let b = try broker { $0.guests.agentConnections = 1 }, (github, _, infra) = try readyToSign(b)
        try allowKeys(b, "ci", "infra"); try signs(github); try signs(infra, "ci")
        for _ in 0..<5 {
            let first = try ssh(), other = try ssh("ci"); XCTAssertNotNil(first.list()); XCTAssertNotNil(other.list())
            let second = try ssh(), last = try ssh("ci"); second.ask(github); last.ask(infra)
            usleep(200_000); let t = uptime()
            first.close(); XCTAssertTrue(Self.isSigned(second.hear(), by: github)); XCTAssertLessThan(uptime() - t, 0.5)
            let u = uptime(); try b.revokeGuest("ci", nil, for: outside)
            XCTAssertNil(last.hear()); XCTAssertNil(other.list()); XCTAssertLessThan(uptime() - u, 0.5)
            try allowKeys(b, "ci", "infra"); try signs(infra, "ci")
        }
    }

    /// Writing to a client that was gone before its turn came must not end Ward.
    func testClientsThatLeaveBeforeTheirTurn() throws {
        let b = try broker { ($0.guests.agentConnections, $0.guests.burst) = (1, 1000) }, (github, _, _) = try readyToSign(b); try set(b, ["A": "1"]); try allow(b, "dev", "A"); try signs(github); _ = try get("A")
        for _ in 0..<10 {
            let first = try ssh(); XCTAssertNotNil(first.list())
            for _ in 0..<5 { let s = try ssh(); s.link.send(Data([11])); s.ask(github); s.close(); let p = try connect(); p.ask("A"); p.close() }
            first.close(); try signs(github)
        }
        XCTAssertEqual(try get("A"), value("1"))
    }

    func testPastItsMessagesAVMWaits() throws {
        let b = try broker { ($0.guests.agentBurst, $0.guests.agentRate) = (10, 10) }, (github, _, infra) = try readyToSign(b); try allowKeys(b, "ci", "infra"); try signs(infra, "ci"); try signs(github)
        let s = try ssh(), t = uptime()
        for _ in 0..<19 { XCTAssertTrue(Self.isSigned(s.sign(github), by: github)) }
        XCTAssertGreaterThan(uptime() - t, 0.8); XCTAssertLessThan(uptime() - t, 4)
        let u = uptime(); try signs(infra, "ci"); XCTAssertLessThan(uptime() - u, 0.5)
        XCTAssertEqual(events(b, "slowed").map { "\($0.who): \($0.detail)" }, ["VM dev: too many messages to its agent"])
    }

    func testOneYesIsForAllThatWait() throws {
        let b = try broker { $0.guests.wait = 15 }, (github, _, _) = try readyToSign(b)
        func twelve(_ n: Int, _ meanwhile: () throws -> Void, _ line: UInt = #line) throws {
            reset(b); let gate = DispatchSemaphore(value: 0); approver.answer = { gate.wait() }
            let all = try (0..<12).map { _ in try ssh() }; all.forEach { $0.ask(github) }
            soon(5, line) { self.approver.reasons.count == 1 }; usleep(300_000)
            approver.answer = {}; try meanwhile(); gate.signal()
            for s in all { XCTAssertTrue(Self.isSigned(s.hear(), by: github), line: line) }
            XCTAssertEqual(approver.reasons.count, n, line: line)
        }
        try twelve(1) {}
        // What the VM is allowed besides changes while they wait, which makes none of them ask by itself.
        try set(b, ["A": "1"]); try allow(b, "dev", "A")
        try twelve(1) { try b.revokeGuest("dev", ["A"], for: outside) }
        try twelve(1) { try b.revokeKeys("dev", ["deploy"], for: outside) }
        try asks(0) { try signs(github) }
    }

    func testAKeyThatAsksEachTimeDoesSoForAllThatWait() throws {
        let b = try broker { ($0.guests.wait, $0.guests.gap) = (15, 0) }, (github, _, _) = try readyToSign(b, always: true)
        let all = try (0..<12).map { _ in try ssh() }; all.forEach { $0.ask(github) }
        for s in all { XCTAssertTrue(Self.isSigned(s.hear(), by: github)) }
        XCTAssertEqual(approver.reasons.count, 12); XCTAssertEqual(b.holds, [])
    }

    func testAPromptGoesWithItsClient() throws {
        let b = try broker(prompts: false); let github = try yes(b) { try self.add(b, "github") }; try yes(b) { try self.allowKeys(b, "dev", "github") }; reset(b)
        var (s, _) = try signing(b, github); s.close(); soon(3) { b.pending.isEmpty }
        (s, _) = try signing(b, github); s.link.send(Data([11])); s.close(); soon(3) { b.pending.isEmpty }
        // One that is still there, having sent the next already.
        let id: String; try b.revokeGuest("dev", nil, for: outside); try yes(b) { try self.allowKeys(b, "dev", "github") }
        (s, id) = try signing(b, github); s.link.send(Data([11])); usleep(1_500_000)
        XCTAssertEqual(b.pending.map(\.id), [id]); try b.approve(id)
        XCTAssertTrue(Self.isSigned(s.hear(), by: github)); XCTAssertEqual(s.hear().flatMap(SSH.names), [named("github", github)])
    }

    func testAPauseIsForKeysAndVariables() throws {
        let b = try broker { $0.guests.wait = 1 }, (github, deploy, _) = try readyToSign(b); try set(b, ["A": "1"]); try allow(b, "dev", "A"); reset(b); try signs(deploy)
        approver.answer = { throw Refusal() }
        try asks(1) { try fails(github); try fails(github); XCTAssertEqual(try get("A"), problem(.refused)) }
        try asks(0) { try signs(deploy) } // That is approved.
        XCTAssertEqual(try XCTUnwrap(guest(b).paused), 60, accuracy: 3)
        approver.answer = {}; try allow(b, "dev", "A"); XCTAssertNil(try guest(b).paused); try asks(1) { try signs(github) }
        // Nobody answers, three times in a row.
        reset(b); let gate = DispatchSemaphore(value: 0); approver.answer = { _ = gate.wait(timeout: .now() + 1.1); throw Refusal() }
        for i in 1...3 { XCTAssertNil(try guest(b).paused, "\(i)"); try fails(github) }
        XCTAssertEqual(try XCTUnwrap(guest(b).paused), 900, accuracy: 3)
        try asks(0) { try fails(deploy); XCTAssertEqual(try get("A"), problem(.refused)) }
        XCTAssertTrue(events(b, "failed").contains { $0.who == "VM dev" && $0.detail.hasPrefix("global/github, through") && $0.detail.contains("Nobody answered") })
        usleep(1_200_000); approver.answer = {}; try allowKeys(b, "dev", "github"); XCTAssertNil(try guest(b).paused); try signs(github)
    }

    /// A no counts as one also where something else of the VM's changed while it was asked.
    func testANoAfterAChangeOfSomethingElseStillPauses() throws {
        let b = try broker(), (github, _, _) = try readyToSign(b), gate = DispatchSemaphore(value: 0)
        approver.answer = { gate.wait(); throw Refusal() }
        let all = try (0..<4).map { _ in try ssh() }; all.forEach { $0.ask(github) }; soon { self.approver.reasons.count == 1 }; usleep(200_000)
        try b.revokeKeys("dev", ["deploy"], for: outside); gate.signal()
        for s in all { XCTAssertEqual(s.hear(), Self.no) }
        XCTAssertEqual(approver.reasons.count, 1); XCTAssertNotNil(try guest(b).paused)
    }

    // MARK: phones, and telling

    func testWhatAPhoneIsShownOfKeys() throws {
        let setup = try broker(), (github, _, _) = try readyToSign(setup); let phone = FakePhone(); try phone.pair(setup); reset(setup)
        let b = try broker(prompts: false)
        var (s, id) = try signing(b, github)
        XCTAssertEqual(try watch(b, phone, 1).pending.map(\.purpose), [#"sign in with "github" of global, through \#(program)"#]); XCTAssertEqual(try watch(b, phone, 1).pending.map(\.effect), ["hold"])
        XCTAssertEqual(try watch(b, phone, nil).pending.map(\.once), [true])
        try answer(b, phone, id, nil); XCTAssertTrue(Self.isSigned(s.hear(), by: github)); XCTAssertEqual(b.holds, [])
        (s, id) = try signing(b, github); try answer(b, phone, id, 1); XCTAssertTrue(Self.isSigned(s.hear(), by: github)); XCTAssertEqual(b.holds.map(\.who), ["VM dev"])
        try signs(github)
        let allowing = waiting(b) { try self.allowKeys(b, "ci", "infra") }; id = b.pending[0].id
        for terms in [nil, 1] as [Int?] { XCTAssertEqual(try watch(b, phone, terms).pending, []); refused("Nothing waits") { try answer(b, phone, id, terms) } }
        XCTAssertEqual(try watch(b, phone, 2).pending.map(\.purpose), ["let VM ci USE SSH keys UNTIL REVOKED, each for 1 hour per yes, of global: infra"]); XCTAssertEqual(try watch(b, phone, 2).pending.map(\.effect), ["permission"])
        try answer(b, phone, id, 2); try allowing(); XCTAssertEqual(try ssh("ci").list()?.count, 1)
    }

    func testWhatIsListedOfKeys() throws {
        let b = try broker(), (github, _, _) = try readyToSign(b); try set(b, ["G": "g"]); try allowSpaces(b, "dev", "global"); reset(b)
        XCTAssertEqual(try guest(b).keys?.map(\.state), [.notChecked, .notChecked])
        try signs(github); _ = try get("G")
        let g = try guest(b); XCTAssertEqual(g.keys?.map(\.state), [.ok, .notChecked]); XCTAssertEqual(try XCTUnwrap(g.keys?[0].seconds), 3600, accuracy: 5); XCTAssertNil(g.keys?[1].seconds)
        XCTAssertEqual(g.approved?.map(\.what), ["global/default/G"]) // Not the key, which has its own line.
        XCTAssertEqual(events(b, "allowed").map(\.detail).first, "VM dev: SSH keys of global: github, deploy")
        // By the verbs.
        var q = Request(.allowKeys); (q.vm, q.names, q.space, q.always) = ("ci", ["infra"], "global", true)
        XCTAssertEqual(try Control.answer(q, b, outside).guests?.first?.keys?.map(\.always), [true])
        q = Request(.revokeKeys); (q.vm, q.names) = ("ci", ["infra"]); XCTAssertEqual(try Control.answer(q, b, outside).notes?.count, 2)
    }

    func testNoFileOfAnAgentStaysOpen() throws {
        let b = try broker { ($0.guests.agentBurst, $0.guests.agentConnections) = (1e6, 2) }, (github, _, _) = try readyToSign(b); try signs(github)
        func open() -> Int { (0..<Int32(getdtablesize())).filter { fcntl($0, F_GETFD) >= 0 }.count }
        usleep(300_000); let before = open()
        for _ in 0..<20 {
            let some = try (0..<4).map { _ in try ssh() }; _ = some[0].list()
            try b.revokeKeys("dev", ["github", "deploy"], for: outside); try allowKeys(b, "dev", "github", "deploy"); try signs(github)
        }
        soon { open() <= before + 1 }
    }
}

extension GuestSyncTests {
    private func sign(_ m: Mac, _ key: Data) throws -> Bool {
        let d = try m.broker.sign(Data("x".utf8), with: key, flags: 0, ofVM: "d", on: Connection(fd: -1), for: Caller(pid: 0, command: "sshd", agent: "VM d"))
        var w = WireWriter(); w.byte(14); w.string(d)
        return GuestTests.isSigned(w.data, by: key)
    }
    private func two() throws -> (Mac, Mac, Data) {
        code = ""; cloud.all = [:]; cloud.down = false
        let a = try Mac("a", cloud, code: &code), key = try a.broker.addKey(name: "github", wire: HoldTests.wire(), space: "global", always: false, for: a.who).publicKey!
        let b = try Mac("b", cloud, code: &code); for m in [a, b, a, b] { try m.openAll() }
        return (a, b, key)
    }
    private func allowKey(_ m: Mac) throws {
        // These homes' paths are too long for a socket, so what an `allow` writes is made here.
        let ring = try m.home.load(), space = ring.space(named: "global")!, k = ring.items.first { $0.name == "github" }!.publicKey!
        let opens = try m.approver.release([space], for: m.approver.device, reason: "x")[space.id]!
        var line = KeyPermission(space: space.id, key: k, always: false); line.tag = try Crypto.guestTag(line, vm: "d", key: opens)
        try JSONEncoder.stable.encode(["version": AnyEncodable(1), "guests": AnyEncodable([String: [Permission]]()), "keys": AnyEncodable(["d": [line]])]).write(to: m.home.guests)
        try m.restart(); m.lock(); m.approver.forget()
    }
    private struct AnyEncodable: Encodable { let it: Encodable; init(_ it: Encodable) { self.it = it }; func encode(to e: Encoder) throws { try it.encode(to: e) } }

    func testAnotherMacsChangeToAKeyWhileItsPromptIsUp() throws {
        let long = String(repeating: "k", count: 64)
        for what in ["each time", "removed", "moved", "renamed"] {
            let (a, b, key) = try two()
            try allowKey(a)
            a.approver.answer = {
                switch what {
                case "each time": _ = try? b.broker.setAlways(true, name: "github", kind: .ssh, space: "global", for: b.who)
                case "removed": try? b.broker.remove("github", kind: .ssh, space: "global", for: b.who)
                case "moved": _ = try? b.broker.shift(["github"], in: nil, of: ["global"], .space("web"), always: nil, for: b.who)
                default: _ = try? b.broker.renameKey("github", to: long, space: "global", for: b.who)
                }
                _ = b.broker.whenSynced(); a.sync()
            }
            if what == "renamed" { XCTAssertTrue(try sign(a, key)) } else { XCTAssertThrowsError(try sign(a, key), what); XCTAssertEqual(a.broker.holds, [], what) }
            a.approver.answer = {}
            switch what {
            case "renamed": XCTAssertEqual(a.broker.sshKeys(ofVM: "d").map(\.name), [long]); XCTAssertEqual(a.broker.holds.map(\.name), [long])
            case "each time": for _ in 0..<2 { XCTAssertTrue(try sign(a, key)) }; XCTAssertEqual(a.broker.holds, [])
            default: XCTAssertEqual(a.broker.guestList[0].keys?.map(\.state), [.missing]); XCTAssertEqual(a.broker.sshKeys(ofVM: "d").count, 0)
            }
            for m in [a, b] { _ = m.broker.whenSynced() }
        }
    }

    func testAKeysPermissionOutlivesItsSpacesKey() throws {
        let (a, _, key) = try two(), c = try Mac("c", cloud, code: &code)
        for m in [a, c, a, c] { try m.openAll() }
        try allowKey(a); XCTAssertTrue(try sign(a, key))
        _ = try a.broker.removeMac("c", keep: false, for: a.who); _ = a.broker.whenSynced(); a.lock()
        XCTAssertTrue(try sign(a, key)); XCTAssertEqual(a.broker.guestList[0].keys?[0].state, .ok)
    }
}
