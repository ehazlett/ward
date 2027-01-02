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
    let s = String(oneLine(text))
    return s.count > max ? String(s.prefix(max - 1)) + "…" : s
}
private func oneLine(_ text: String) -> String.UnicodeScalarView {
    var out = String.UnicodeScalarView()
    for s in text.unicodeScalars {
        switch s.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned: out.append(" ")
        default: out.append(s)
        }
    }
    return out
}

/// The first `max` Unicode scalars, the last of them "…" where there are more. One character can have any
/// number of marks, so a prompt's room is counted in these.
func cut(_ text: String, max: Int) -> String {
    let all = text.unicodeScalars
    return all.count > max ? String(String.UnicodeScalarView(all.prefix(max - 1))) + "…" : text
}

/// The same for a command, or what a VM says it is for, which is shown last and in quotes: nothing in it can
/// end them, or look as if it did. So no mark is left that could change the look of what it follows, which takes
/// some from scripts that need them. `max` is in Unicode scalars. With `tight` there is also only one of
/// several quotes or blanks in a row: two single quotes look like a double one, and a gap can move what
/// follows to the start of a line.
func quotable(_ text: String, max: Int, tight: Bool = false) -> String {
    var out = String.UnicodeScalarView()
    for s in oneLine(text.precomposedStringWithCanonicalMapping) {
        var s = s
        if isQuote(s) { s = "'" }
        switch s.properties.generalCategory {
        case .nonspacingMark, .spacingMark, .enclosingMark: continue
        default: break
        }
        if tight {
            // Some are drawn as nothing and are no white space: Hangul's fillers, and Braille's blank.
            if s.properties.isWhitespace || s.properties.isDefaultIgnorableCodePoint || s == "\u{2800}" { s = " " }
            if s == " " || s == "'", s == out.last { continue }
        }
        out.append(s)
    }
    return cut(tight ? String(out).trimmingCharacters(in: [" "]) : String(out), max: max)
}

/// Whether it is a quote or looks like one. Composed with a mark, it still does.
private func isQuote(_ s: Unicode.Scalar) -> Bool {
    let bare = String(s).decomposedStringWithCanonicalMapping.unicodeScalars.first ?? s
    return bare.properties.isQuotationMark || likeQuotes.contains(bare)
}
/// What looks like a quote and isn't one to Unicode: like a double one, and then like a single one, as two of
/// those look like a double one.
private let likeQuotes: Set<Unicode.Scalar> = Set([
    0x02BA, 0x02DD, 0x02EE, 0x02F5, 0x02F6, 0x05F2, 0x05F4, 0x1CD3, 0x2033, 0x2034, 0x2036, 0x2037, 0x2057, 0x275B, 0x275C, 0x275D, 0x275E, 0x2760, 0x276E, 0x276F,
    0x3003, 0x1F676, 0x1F677, 0x1F678,
    0x0060, 0x00B4, 0x02B9, 0x02BB, 0x02BC, 0x02BD, 0x02BE, 0x02BF, 0x02C8, 0x02CA, 0x02CB, 0x02F4, 0x0384, 0x055A, 0x05F3, 0x07F4, 0x07F5, 0x1FBD, 0x1FBF, 0x1FFE,
    0x2032, 0x2035, 0xA78B, 0xA78C, 0xFF40,
].compactMap { Unicode.Scalar($0 as UInt32) })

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
