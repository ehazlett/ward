import CryptoKit
import Foundation

/// What a paired phone and the broker say to each other. `ward mobile`, run over SSH, carries it: a
/// line of JSON each way. The phone is known by its public key, whose private half needs its owner's
/// face or finger, so nothing here is secret but what is sealed.
public enum Phone {
    /// What `ward mobile --check` prints, so an app can tell whether this Ward has it.
    public static let version = "ward-phone-v1"

    public struct Ask: Codable {
        public enum Kind: String, Codable { case watch, pair, offer, release, deny, lock, push }
        public var kind: Kind
        /// The phone's public key: P-256, X9.63.
        public var key: Data?
        /// What the phone is called, when pairing.
        public var name: String?
        /// For watch: the version seen last, and how long to wait for another.
        public var since: Int?
        /// For watch, how long to wait; for offer, how long to unlock for.
        public var seconds: Double?
        /// For watch: seconds since the person last touched the phone or typed there. The one used
        /// last is told first of what waits. Older apps leave it out, and never count as in use.
        public var idle: Double?
        /// The waiting request meant, for offer and deny.
        public var request: String?
        /// The spaces' names, for offer and lock; all of them when nil.
        public var spaces: [String]?
        /// For release: the offer answered, and the spaces' keys sealed for it.
        public var offer: String?
        public var sealed: Sealed?
        /// For push: where Apple finds the app, or nil to be told nothing more.
        public var token: Data?
        /// For push: the app's bundle id, whether it is a development build, and its own name for this Mac.
        public var app: String?
        public var sandbox: Bool?
        public var tag: String?
        /// For push: the key to seal what waits for, P-256, X9.63. Without one, only that something does is said.
        public var notices: Data?
        /// The newest kind of yes that the app can show, sent with every ask. 1: it knows `Pending.effect` with
        /// both its values, and `Hold.who`. Without it a VM's read is given only once, and letting a VM read is
        /// neither shown nor can be answered. 2: also, it shows the whole of `Pending.purpose`, uncut, at every text
        /// size, before it lets the person say yes. Without it a request for several variables by name, a VM's
        /// for something that it isn't allowed by name, and letting a VM ask from a space or use SSH keys are neither shown nor can be
        /// answered.
        public var terms: Int?
        public init(_ kind: Kind) { self.kind = kind }
    }

    public struct Answer: Codable {
        public var error: String?
        public var state: State?
        public var offer: Offer?
        public init() {}
    }

    public struct State: Codable {
        public var version: Int
        /// Whether this phone's key may unlock.
        public var paired: Bool
        /// What the phone may answer. Pairing another is not among it.
        public var pending: [Pending]
        /// Seconds each open space has left.
        public var unlocked: [String: Double]
        public var spaces: [String]
        /// Whether this Mac can tell phones that something waits. Older Wards leave it out.
        public var push: Bool?
        /// The approvals that last, each for one key or variable, for a paired phone, those of VMs too (`who`).
        /// It gets them whatever its `terms`. Their spaces are not
        /// among `unlocked`; locking them ends these. Older Wards leave it out. `Hold` and
        /// `Pending.effect` say how to read what is not known.
        public var holds: [Hold]?
    }

    /// One unlock put to the phone. It opens the spaces' keys and seals them for `key`, which the
    /// broker made for this and forgets with the answer.
    public struct Offer: Codable {
        public struct Locked: Codable { public var id: String; public var name: String; public var wrapped: Sealed }
        public var id: String
        public var device: String
        public var key: Data
        public var spaces: [Locked]
    }

    /// Something only one key can open (HPKE).
    public struct Sealed: Codable, Equatable {
        public var encapsulated: Data
        public var ciphertext: Data
    }

    static func context(offer: String, device: String) -> Data { Data("ward/v1/release/\(offer)/\(device)".utf8) }

    /// What both screens show while pairing: 40 bits of the key's hash, so another key cannot be made
    /// to match in the time there is.
    public static func code(for key: Data) -> String {
        let text = Base32.encode(Data(SHA256.hash(data: Data("ward/v1/pair/".utf8) + key).prefix(5)))
        return "\(text.prefix(4))-\(text.suffix(4))"
    }

    /// Carries asks from standard input to the broker and its answers back, until either ends.
    public static func bridge(_ home: Home) {
        func say(_ a: Answer) {
            guard let data = try? JSONEncoder.stable.encode(a) else { return }
            FileHandle.standardOutput.write(data + Data("\n".utf8))
        }
        func fail(_ why: String) { var a = Answer(); a.error = why; say(a) }
        do {
            let client = try Client(home)
            while let line = readLine() {
                guard let ask = try? JSONDecoder.stable.decode(Ask.self, from: Data(line.utf8)) else { fail("This Ward does not know that request."); continue }
                var q = Request(.phone)
                q.phone = ask
                let reply = try client.exchange(q)
                if let e = reply.error { fail(e) } else { say(reply.phone ?? Answer()) }
            }
        } catch { fail(error.localizedDescription) }
    }
}
