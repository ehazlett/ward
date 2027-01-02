import CryptoKit
import Foundation
import Security

/// An SSH private key, as ssh-add hands one to an agent: its type, its numbers and a comment.
struct SSHKey {
    private enum Secret {
        case ed25519(Curve25519.Signing.PrivateKey)
        case p256(P256.Signing.PrivateKey), p384(P384.Signing.PrivateKey), p521(P521.Signing.PrivateKey)
        case rsa(SecKey)
    }
    let type: String
    /// The public key in SSH's form, which names the key to the agent's clients.
    let publicKey: Data
    let comment: String
    private let secret: Secret

    /// `wire` is the body of SSH_AGENTC_ADD_IDENTITY.
    init(wire: Data) throws {
        var r = WireReader(wire), w = WireWriter()
        type = try r.text()
        w.string(type)
        switch type {
        case "ssh-ed25519":
            let pub = try r.string(), both = try r.string()
            guard both.count == 64 else { throw WardError("The Ed25519 key is malformed.") }
            let key = try Curve25519.Signing.PrivateKey(rawRepresentation: both.prefix(32))
            guard key.publicKey.rawRepresentation == pub else { throw WardError("The Ed25519 key's halves do not match.") }
            w.string(pub)
            secret = .ed25519(key)
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            let curve = try r.string(), point = try r.string(), d = try r.mpint()
            func padded(_ n: Int) -> Data { Data(count: max(0, n - d.count)) + d }
            let derived: Data
            switch type.suffix(3) {
            case "256": let k = try P256.Signing.PrivateKey(rawRepresentation: padded(32)); secret = .p256(k); derived = k.publicKey.x963Representation
            case "384": let k = try P384.Signing.PrivateKey(rawRepresentation: padded(48)); secret = .p384(k); derived = k.publicKey.x963Representation
            default: let k = try P521.Signing.PrivateKey(rawRepresentation: padded(66)); secret = .p521(k); derived = k.publicKey.x963Representation
            }
            guard derived == point else { throw WardError("The ECDSA key's halves do not match.") }
            w.string(curve); w.string(point)
        case "ssh-rsa":
            let n = try r.mpint(), e = try r.mpint(), d = try r.mpint(), iqmp = try r.mpint(), p = try r.mpint(), q = try r.mpint()
            guard n.count >= 256 else { throw WardError("The RSA key is shorter than 2048 bits.") }
            let der = DER.sequence([Data([0]), n, e, d, p, q, DER.mod(d, DER.minusOne(p)), DER.mod(d, DER.minusOne(q)), iqmp].map(DER.integer))
            let attributes = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate] as CFDictionary
            guard let key = SecKeyCreateWithData(der as CFData, attributes, nil) else { throw WardError("The RSA key is malformed.") }
            w.mpint(e); w.mpint(n)
            secret = .rsa(key)
        case let t where t.hasPrefix("sk-"):
            throw WardError("\(t) keys live in a security key already: ssh uses them without Ward.")
        default:
            throw WardError("Ward cannot sign with \(plain(type, max: 40)) keys.")
        }
        publicKey = w.data
        comment = plain(try r.text())
    }

    /// Signs as the agent protocol answers: the signature's algorithm, then its bytes.
    func sign(_ data: Data, flags: UInt32) throws -> Data {
        var w = WireWriter()
        func ecdsa(_ raw: Data) -> Data {
            var s = WireWriter()
            s.mpint(raw.prefix(raw.count / 2)); s.mpint(raw.suffix(raw.count / 2))
            return s.data
        }
        switch secret {
        case .ed25519(let k): w.string(type); w.string(try k.signature(for: data))
        case .p256(let k): w.string(type); w.string(ecdsa(try k.signature(for: data).rawRepresentation))
        case .p384(let k): w.string(type); w.string(ecdsa(try k.signature(for: data).rawRepresentation))
        case .p521(let k): w.string(type); w.string(ecdsa(try k.signature(for: data).rawRepresentation))
        case .rsa(let k):
            // Without a flag the client wants SHA-1, which servers no longer take.
            let (name, algorithm): (String, SecKeyAlgorithm)
            if flags & 4 != 0 { (name, algorithm) = ("rsa-sha2-512", .rsaSignatureMessagePKCS1v15SHA512) }
            else if flags & 2 != 0 { (name, algorithm) = ("rsa-sha2-256", .rsaSignatureMessagePKCS1v15SHA256) }
            else { throw WardError("The client asked for an RSA signature with SHA-1, which is not safe.") }
            guard let s = SecKeyCreateSignature(k, algorithm, data as CFData, nil) else { throw WardError("The RSA key could not sign.") }
            w.string(name); w.string(s as Data)
        }
        return w.data
    }

    static func fingerprint(_ publicKey: Data) -> String {
        "SHA256:" + Data(SHA256.hash(data: publicKey)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    /// Whether it is, in all its bytes, the public half of a key that Ward can sign with.
    static func isPublic(_ publicKey: Data) -> Bool {
        var r = WireReader(publicKey), w = WireWriter()
        guard let type = try? r.text() else { return false }
        w.string(type)
        switch type {
        case "ssh-ed25519":
            guard let pub = try? r.string(), pub.count == 32 else { return false }
            w.string(pub)
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            guard let curve = try? r.text(), curve == type.suffix(8), let point = try? r.string() else { return false }
            switch curve {
            case "nistp256": guard (try? P256.Signing.PublicKey(x963Representation: point)) != nil else { return false }
            case "nistp384": guard (try? P384.Signing.PublicKey(x963Representation: point)) != nil else { return false }
            default: guard (try? P521.Signing.PublicKey(x963Representation: point)) != nil else { return false }
            }
            w.string(curve); w.string(point)
        case "ssh-rsa":
            guard let e = try? r.mpint(), let n = try? r.mpint(), !e.isEmpty, (256...2048).contains(n.count) else { return false }
            w.mpint(e); w.mpint(n)
        default: return false
        }
        return w.data == publicKey
    }

    static func type(of publicKey: Data) -> String {
        var r = WireReader(publicKey)
        return (try? r.text()) ?? "unknown"
    }
}

/// The little of ASN.1 and big numbers an RSA key takes to load: ssh leaves out d mod p-1 and d mod q-1.
enum DER {
    static func tagged(_ tag: UInt8, _ body: Data) -> Data {
        var out = Data([tag])
        if body.count < 128 { out.append(UInt8(body.count)) } else {
            var n = body.count, bytes = Data()
            while n > 0 { bytes.insert(UInt8(n & 255), at: 0); n >>= 8 }
            out.append(0x80 | UInt8(bytes.count)); out.append(bytes)
        }
        return out + body
    }
    static func integer(_ v: Data) -> Data {
        let d = Data(v.drop { $0 == 0 })
        return tagged(2, d.isEmpty ? Data([0]) : d[0] & 0x80 != 0 ? Data([0]) + d : d)
    }
    static func sequence(_ parts: [Data]) -> Data { tagged(0x30, parts.reduce(Data(), +)) }

    static func minusOne(_ v: Data) -> Data {
        var out = [UInt8](v)
        for i in out.indices.reversed() {
            if out[i] > 0 { out[i] -= 1; break }
            out[i] = 255
        }
        return Data(out)
    }

    /// a mod m, a bit at a time: slow, but only done when a key is loaded.
    static func mod(_ a: Data, _ m: Data) -> Data {
        let m = [0] + [UInt8](m)
        var r = [UInt8](repeating: 0, count: m.count)
        for byte in a {
            for bit in (0..<8).reversed() {
                var carry = byte >> UInt8(bit) & 1
                for i in r.indices.reversed() { let next = r[i] >> 7; r[i] = r[i] << 1 | carry; carry = next }
                if !r.lexicographicallyPrecedes(m) {
                    var borrow = 0
                    for i in r.indices.reversed() {
                        let v = Int(r[i]) - Int(m[i]) - borrow
                        borrow = v < 0 ? 1 : 0
                        r[i] = UInt8(truncatingIfNeeded: v)
                    }
                }
            }
        }
        return Data(r)
    }
}
