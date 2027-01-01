import CryptoKit
import Foundation

/// Tells paired phones that something waits, through Chime: a relay that has the app's push key,
/// so that nobody needs one of their own. It has to work while everything is locked.
///
/// The relay is given where Apple finds the app and the app's own name for this Mac, and which of
/// two fixed notifications to show. What waits goes with it sealed, for that phone alone to open.
struct Push {
    static let relay = "https://push.nytra.io"

    /// What this Mac was told of it, in a file that need not be there.
    struct Settings: Codable, Equatable { var off: Bool?; var relay: String? }

    /// Where a phone is told, by the id of its device in the keyring.
    struct Phone: Codable, Equatable {
        /// What Apple knows the app on that phone by, as hex.
        var token: String
        /// The app's bundle id.
        var app: String
        /// A development build of the app, which Apple serves apart.
        var sandbox: Bool
        /// The app's own name for this Mac, given back to it.
        var tag: String?
        /// The key what waits is sealed for: P-256, X9.63. Not the one that unlocks, as the phone
        /// opens this without its owner's face. Older apps have none, and are told only that something waits.
        var notices: Data?
        /// The `Phone.Ask.terms` it sent last, if any, so that they are known after a restart.
        var terms: Int?

        init?(token: Data, app: String, sandbox: Bool, tag: String?, notices: Data? = nil) {
            guard (16...200).contains(token.count), app.range(of: "^[A-Za-z0-9.-]{1,155}$", options: .regularExpression) != nil,
                  tag.map({ $0.count <= 100 }) ?? true,
                  notices.map({ (try? P256.KeyAgreement.PublicKey(x963Representation: $0)) != nil }) ?? true else { return nil }
            (self.token, self.app, self.sandbox, self.tag, self.notices) = (token.map { String(format: "%02x", $0) }.joined(), app, sandbox, tag, notices)
        }
    }

    /// What the phone shows of a request.
    struct Notice: Codable, Equatable {
        /// "Claude in strata"
        var who: String
        /// `sign in with "work"`
        var purpose: String

        init(_ p: Pending) { (who, purpose) = (plain(p.caller.who, max: 80), plain(p.purpose)) }

        /// Sealed for a phone (HPKE): the encapsulated key, 65 bytes, then the rest. Nil when it has no key.
        func sealed(for phone: Phone) throws -> Data? {
            guard let key = phone.notices else { return nil }
            var text = try JSONEncoder.stable.encode(self)
            // Its length would tell some requests apart.
            text.append(Data(repeating: UInt8(ascii: " "), count: 256 - text.count % 256))
            var s = try HPKE.Sender(recipientKey: P256.KeyAgreement.PublicKey(x963Representation: key), ciphersuite: Crypto.suite, info: Data("ward/v1/notice/\(phone.tag ?? "")".utf8))
            return s.encapsulatedKey + (try s.seal(text))
        }
    }

    /// Apple no longer takes this phone's token: the app is gone, or has another.
    struct Gone: Error {}

    /// How one is sent; tests have their own.
    typealias Send = (_ to: Phone, _ kind: Kind, _ id: String, _ until: Date, _ sealed: Data?) throws -> Void
    enum Kind: String { case waiting = "ward.waiting", test = "ward.test" }

    // MARK: files

    static func settingsFile(_ home: Home) -> URL { home.url.appendingPathComponent("push-relay.json") }
    static func phonesFile(_ home: Home) -> URL { home.url.appendingPathComponent("push-phones.json") }

    static func settings(_ home: Home) -> Settings { load(settingsFile(home)) ?? Settings() }
    static func isOn(_ home: Home) -> Bool { settings(home).off != true }

    static func load<T: Decodable>(_ file: URL) -> T? { (try? Data(contentsOf: file)).flatMap { try? JSONDecoder.stable.decode(T.self, from: $0) } }

    static func save(_ value: some Encodable, _ file: URL) throws {
        let next = file.deletingLastPathComponent().appendingPathComponent(".\(file.lastPathComponent).\(getpid()).tmp")
        try? FileManager.default.removeItem(at: next)
        guard FileManager.default.createFile(atPath: next.path, contents: try JSONEncoder.stable.encode(value), attributes: [.posixPermissions: 0o600]),
              rename(next.path, file.path) == 0 else { throw WardError("Could not write \(file.path).") }
    }

    // MARK: the relay

    struct Relay {
        let home: Home

        static func body(_ phone: Phone, _ kind: Kind, _ id: String, seconds: Int, sealed: Data? = nil) throws -> Data {
            struct Body: Encodable { var app, kind, token: String, sandbox: Bool, tag: String?, id: String, seconds: Int, sealed: Data? }
            return try JSONEncoder.stable.encode(Body(app: phone.app, kind: kind.rawValue, token: phone.token, sandbox: phone.sandbox, tag: phone.tag, id: id, seconds: seconds, sealed: sealed))
        }

        private var url: String {
            #if WARD_TESTING
            // Never the real one from a test.
            return ProcessInfo.processInfo.environment["WARD_TEST_PUSH"] ?? "http://127.0.0.1:9"
            #else
            return Push.settings(home).relay ?? Push.relay
            #endif
        }

        func send(_ phone: Phone, _ kind: Kind, _ id: String, _ until: Date, _ sealed: Data?) throws {
            guard let to = URL(string: url + "/v1/notify") else { throw WardError("\(plain(url)) is not a relay's address.") }
            for attempt in 1... {
                var q = URLRequest(url: to, timeoutInterval: 12)
                q.httpMethod = "POST"
                q.httpBody = try Self.body(phone, kind, id, seconds: max(1, Int(until.timeIntervalSinceNow)), sealed: sealed)
                q.setValue("application/json", forHTTPHeaderField: "Content-Type")
                let (status, error, message) = Self.post(q)
                switch (status, error) {
                case (200, _): return
                // Its own word for it, as a proxy in between may say 410 of something else.
                case (410, "gone"): throw Gone()
                case (0, _), (429, _), (500..., _):
                    // Worth another go, while anyone could still answer.
                    guard error != "refused", attempt < 4, until.timeIntervalSinceNow > 10 else { throw WardError("\(to.host ?? "The relay") could not send it: \(plain(message))") }
                    Thread.sleep(forTimeInterval: 2)
                default: throw WardError("\(to.host ?? "The relay") refused it: \(plain(message)) (\(status))")
                }
            }
        }

        private final class Box { var value = (0, "", "no answer") }
        private static func post(_ q: URLRequest) -> (Int, String, String) {
            let done = DispatchSemaphore(value: 0), box = Box()
            URLSession.shared.dataTask(with: q) { data, response, error in
                let said = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
                box.value = ((response as? HTTPURLResponse)?.statusCode ?? 0, said?["error"] as? String ?? "",
                             said?["message"] as? String ?? error?.localizedDescription ?? "no reason given")
                done.signal()
            }.resume()
            done.wait()
            return box.value
        }
    }
}

extension Ward {
    /// Turns telling phones on, or off. A relay of one's own needs an app of one's own.
    public static func setPush(_ home: Home, on: Bool, relay: String? = nil) throws {
        guard home.exists else { throw WardError("Ward is not set up yet. Run: ward init", .notRunning) }
        var next = Push.settings(home)
        next.off = on ? nil : true
        if var relay {
            while relay.hasSuffix("/") { relay.removeLast() }
            guard let url = URLComponents(string: relay), url.scheme == "https", url.host?.isEmpty == false, url.user == nil, url.query == nil, url.fragment == nil else {
                throw WardError("The relay's address starts with https://.")
            }
            next.relay = relay == Push.relay ? nil : relay
        }
        try Push.save(next, Push.settingsFile(home))
    }
}
