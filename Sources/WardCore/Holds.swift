import CryptoKit
import Foundation

/// What one approval can open: an SSH key, or a variable of a set. The same variable in another set
/// or space is another thing, as the person was not told of that one.
enum Thing: Hashable {
    case key(space: String, item: String)
    case variable(space: String, set: String, name: String)
    /// A variable for one VM, and not for this Mac's own programs. `change` is the VM's number of changes
    /// when it was asked for (`Guests`), so that none from before an `allow` or a `revoke` is for a later read.
    case guest(vm: String, change: Int, space: String, set: String, name: String)
    /// An SSH key for one VM, by its public half: a rename leaves it, and another key of that name is another thing.
    case guestKey(vm: String, change: Int, space: String, key: Data)

    /// The space's id.
    var space: String {
        switch self { case .key(let s, _), .variable(let s, _, _), .guest(_, _, let s, _, _), .guestKey(_, _, let s, _): s }
    }
    /// Whose it is, where it is a VM's.
    var guest: (vm: String, change: Int)? {
        switch self { case .guest(let vm, let change, _, _, _), .guestKey(let vm, let change, _, _): (vm, change); default: nil }
    }
    /// The variable's name, where it is a VM's. A key can have the same name, and is never meant by it.
    var guestVariable: String? { if case .guest(_, _, _, _, let name) = self { name } else { nil } }
    func isOf(vm: String) -> Bool { guest?.vm == vm }
}

/// The approvals that last. Each lets one thing be used without asking until its time, while the rest
/// of its space stays locked. That is a rule for requests, and not encryption: the key kept here is
/// the whole space's, as what is in a space is sealed with that.
struct Holds {
    private struct Held { var keys: [String: SymmetricKey], until: Double }
    private var all: [Thing: Held] = [:]

    var isEmpty: Bool { all.isEmpty }
    /// When each ends.
    var ends: [Thing: Double] { all.mapValues(\.until) }
    /// Every key held, by its space's id.
    var keys: [String: SymmetricKey] { all.values.reduce(into: [:]) { $0.merge($1.keys) { mine, _ in mine } } }

    /// Starts one for each of `things`, anew where there is one. `opened` is all that the yes opened. A
    /// space's former key (`SPACE#NAME`) is kept with its present one, as something may still be sealed
    /// with it.
    mutating func start(_ things: [Thing], with opened: [String: SymmetricKey], until: Double) {
        for t in things { all[t] = Held(keys: opened.filter { id, _ in id == t.space || id.hasPrefix(t.space + "#") }, until: until) }
    }

    /// The keys of a space, if all of `things` in it are held, and there are any.
    func keys(of space: String, for things: [Thing]) -> [String: SymmetricKey]? {
        var out: [String: SymmetricKey] = [:]
        for t in things where t.space == space {
            guard let held = all[t], held.keys[space] != nil else { return nil }
            out.merge(held.keys) { mine, _ in mine }
        }
        return out.isEmpty ? nil : out
    }

    /// Ends those that `over` says so of. Says whether there were any.
    @discardableResult mutating func end(where over: (Thing) -> Bool) -> Bool {
        let before = all.count
        all = all.filter { !over($0.key) }
        return all.count != before
    }

    /// Ends those whose time has come, or whose space `isCurrent` says has another key by now.
    mutating func drop(at now: Double, isCurrent: (String, SymmetricKey) -> Bool) -> Bool {
        let before = all.count
        all = all.filter { t, held in held.until > now && held.keys[t.space].map { isCurrent(t.space, $0) } == true }
        return all.count != before
    }
}
