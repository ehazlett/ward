import Foundation

/// An error whose text is for the person.
public struct WardError: Error, LocalizedError, Equatable {
    /// What a program does about it. `get`, `has` and `ls` exit with the number, so none may change.
    public enum Kind: Int32, Codable { case other = 1, notFound = 3, denied, timedOut, cannotAsk, notRunning }
    public let message: String, kind: Kind
    public init(_ message: String, _ kind: Kind = .other) { (self.message, self.kind) = (message, kind) }
    public var errorDescription: String? { message }
}

/// Seconds since boot, sleep included. An unlock is measured with it, so changing the clock or
/// closing the lid does not stretch one.
func uptime() -> Double { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9 }

extension JSONEncoder {
    /// The same value always gives the same bytes: metadata is authenticated in this form.
    static var stable: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        e.dateEncodingStrategy = .secondsSince1970
        return e
    }
}

extension JSONDecoder {
    static var stable: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .secondsSince1970
        return d
    }
}

/// Text from another program, made safe to show in a prompt or terminal: one line, no control or
/// direction-changing characters, bounded.
public func plain(_ text: String, max: Int = 160) -> String {
    var out = String.UnicodeScalarView()
    for s in text.unicodeScalars {
        switch s.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned: out.append(" ")
        default: out.append(s)
        }
    }
    let s = String(out)
    return s.count > max ? String(s.prefix(max - 1)) + "…" : s
}

/// The same for a command, which is shown last and in quotes: none of its own can end them.
func quotable(_ command: String, max: Int) -> String {
    String(plain(command, max: max).map { "\"\u{201C}\u{201D}\u{201E}\u{201F}\u{2018}\u{2019}\u{201A}\u{201B}\u{00AB}\u{00BB}\u{2033}\u{FF02}".contains($0) ? "'" : $0 })
}

/// Reads the SSH wire format (RFC 4251).
struct WireReader {
    private var rest: Data.SubSequence
    init(_ data: Data) { rest = data[...] }
    var isEmpty: Bool { rest.isEmpty }

    mutating func byte() throws -> UInt8 {
        guard let b = rest.popFirst() else { throw WardError("The SSH message is cut short.") }
        return b
    }
    mutating func uint32() throws -> UInt32 {
        var v: UInt32 = 0
        for _ in 0..<4 { v = v << 8 | UInt32(try byte()) }
        return v
    }
    mutating func string() throws -> Data {
        let n = Int(try uint32())
        guard n <= rest.count else { throw WardError("The SSH message is cut short.") }
        defer { rest = rest.dropFirst(n) }
        return Data(rest.prefix(n))
    }
    mutating func text() throws -> String { String(decoding: try string(), as: UTF8.self) }
    /// A positive integer's bytes, without the leading zero.
    mutating func mpint() throws -> Data { Data(try string().drop { $0 == 0 }) }
}

/// Writes the SSH wire format.
struct WireWriter {
    var data = Data()
    mutating func byte(_ b: UInt8) { data.append(b) }
    mutating func uint32(_ v: UInt32) { withUnsafeBytes(of: v.bigEndian) { data.append(contentsOf: $0) } }
    mutating func string(_ d: Data) { uint32(UInt32(d.count)); data.append(d) }
    mutating func string(_ s: String) { string(Data(s.utf8)) }
    mutating func mpint(_ d: Data) {
        let v = Data(d.drop { $0 == 0 })
        string(v.first.map { $0 & 0x80 != 0 } == true ? Data([0]) + v : v)
    }
}

/// The recovery code's letters: no I, L, O or U to misread.
enum Base32 {
    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func encode(_ data: Data) -> String {
        var out = "", bits = 0, held = 0
        for b in data {
            held = held << 8 | Int(b); bits += 8
            while bits >= 5 { bits -= 5; out.append(alphabet[held >> bits & 31]) }
            held &= (1 << bits) - 1
        }
        if bits > 0 { out.append(alphabet[held << (5 - bits) & 31]) }
        return out
    }

    static func decode(_ text: String) -> Data? {
        var out = Data(), bits = 0, held = 0
        for c in text.uppercased() where !c.isWhitespace && c != "-" {
            let fixed: Character = c == "O" ? "0" : c == "I" || c == "L" ? "1" : c
            guard let v = alphabet.firstIndex(of: fixed) else { return nil }
            held = held << 5 | v; bits += 5
            if bits >= 8 { bits -= 8; out.append(UInt8(held >> bits & 255)); held &= (1 << bits) - 1 }
        }
        return out
    }
}
