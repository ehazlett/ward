import Darwin
import Foundation

/// Who is asking: the process on the other end of a socket, what started it, and its Herdr space.
/// It is found out here, from the kernel and Herdr, not taken from the request.
public struct Caller: Codable, Equatable {
    public var pid: Int32
    /// Its command line.
    public var command: String
    /// The coding agent it runs under, if one: "Claude".
    public var agent: String?
    /// The automation it runs under, if one: "swamp". Like the rest, a label and no proof: another
    /// program can go by its name.
    public var through: String?
    /// What the automation says this is for: "Rein TestFlight". Its word alone, so only `named` sets it.
    public var label: String?
    /// Its Herdr terminal and space.
    public var terminal: String?
    public var space: String?
    /// The names its space may have in Ward, best first: a worktree's space also goes by its repository.
    var candidates: [String] = []

    /// The same, going by what an automation says it is for. An agent keeps its own name, whatever it
    /// says, as the person has to see that it is one that asks.
    func named(_ label: String?) -> Caller {
        guard through != nil, agent == nil, let label = label.map({ plain($0, max: 60).trimmingCharacters(in: .whitespaces) })?.nonEmpty else { return self }
        var c = self
        c.label = label
        return c
    }

    /// "Claude in strata", for prompts and the log.
    public var who: String {
        if let label { return label }
        let name = [agent, through].compactMap { $0 }.joined(separator: " through ").nonEmpty
            ?? command.split(separator: " ").first.map { ($0 as NSString).lastPathComponent } ?? "A program"
        return space.map { "\(name) in \($0)" } ?? name
    }

    static let agents = ["claude": "Claude", "codex": "Codex", "opencode": "OpenCode", "gemini": "Gemini", "agy": "Antigravity",
                         "aider": "aider", "amp": "Amp", "cursor-agent": "Cursor", "pi": "Pi"]

    static let automations = ["swamp": "swamp"]

    static func of(pid: Int32) -> Caller {
        var chain: [(pid: Int32, args: [String])] = [], hint: String?, at = pid
        while at > 1, chain.count < 40 {
            let (args, env) = arguments(of: at)
            chain.append((at, args))
            hint = hint ?? env.first { $0.hasPrefix("HC_TERMINAL_ID=") }.map { String($0.dropFirst(15)) }
            at = parent(of: at)
        }
        func first(_ names: [String: String]) -> String? { chain.lazy.compactMap { $0.args.first.flatMap { names[($0 as NSString).lastPathComponent] } }.first }
        let place = Herdr.place(of: chain.map(\.pid), hint: hint)
        return Caller(pid: pid, command: plain(chain.first?.args.joined(separator: " ") ?? ""), agent: first(agents), through: first(automations),
                      terminal: place?.terminal, space: place?.names.first, candidates: place?.names ?? [])
    }

    static func parent(of pid: Int32) -> Int32 {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return 0 }
        return Int32(info.pbi_ppid)
    }

    /// A process's arguments and environment. Apple's own programs hide their environment.
    static func arguments(of pid: Int32) -> (args: [String], env: [String]) {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return ([], []) }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return ([], []) }
        let count = Int(buffer.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
        var at = 4
        while at < size, buffer[at] != 0 { at += 1 } // The program's path,
        while at < size, buffer[at] == 0 { at += 1 } // and its padding.
        var words: [String] = []
        while at < size {
            let end = buffer[at..<size].firstIndex(of: 0) ?? size
            if end == at, words.count >= count { break }
            words.append(String(decoding: buffer[at..<end], as: UTF8.self))
            at = end + 1
        }
        return (Array(words.prefix(count)), Array(words.dropFirst(count)))
    }
}

private extension String { var nonEmpty: String? { isEmpty ? nil : self } }

/// What Herdr knows of its terminals, asked through its `hc` command.
enum Herdr {
    private struct Terminal: Decodable {
        struct Labels: Decodable { let where_: String?; let space: String?
            enum CodingKeys: String, CodingKey { case where_ = "where", space = "herdr.space" } }
        let address: String
        let pid: Int32?
        let labels: Labels?
    }

    /// The terminal one of these processes is the shell of, and its space's names.
    static func place(of pids: [Int32], hint: String?) -> (terminal: String, names: [String])? {
        guard let hc = Tool.find("hc") else { return nil }
        func get(_ address: String) -> Terminal? {
            guard let r = try? Tool.run(hc, ["get", address, "--json"], timeout: 5), r.status == 0 else { return nil }
            return try? JSONDecoder().decode(Terminal.self, from: r.output)
        }
        // The hint comes from the asking side's environment: it only says where to look first.
        if let hint, hint.range(of: "^t[0-9a-z]+$", options: .regularExpression) != nil,
           let t = get(hint), let pid = t.pid, pids.contains(pid) { return (t.address, names(t)) }
        struct Listed: Decodable { let address: String }
        guard let r = try? Tool.run(hc, ["ls", "--json"], timeout: 5), r.status == 0 else { return nil }
        for address in addresses(r.output) where address != hint {
            if let t = get(address), let pid = t.pid, pids.contains(pid) { return (t.address, names(t)) }
        }
        return nil
    }

    static func addresses(_ json: Data) -> [String] {
        func find(_ v: Any) -> [String] {
            if let list = v as? [Any] { return list.flatMap(find) }
            guard let o = v as? [String: Any] else { return [] }
            return (o["address"] as? String).map { [$0] } ?? o.values.flatMap(find)
        }
        return (try? JSONSerialization.jsonObject(with: json)).map(find) ?? []
    }

    private static func names(_ t: Terminal) -> [String] {
        // "strata / 2" is the second tab of strata.
        guard let label = t.labels?.where_, let cut = label.range(of: " / ", options: .backwards) else { return [] }
        let name = String(label[..<cut.lowerBound])
        guard let id = t.labels?.space, let folder = folder(ofSpace: id), let repo = repository(ofWorktree: folder) else { return [name] }
        return name == repo ? [name] : [name, repo]
    }

    private static func folder(ofSpace id: String) -> String? {
        struct Answer: Decodable { struct Space: Decodable { let id: String; let folder: String? }; let spaces: [Space] }
        guard let app = Tool.find("herdr-app"), let r = try? Tool.run(app, ["ls"], timeout: 5), r.status == 0 else { return nil }
        return (try? JSONDecoder().decode(Answer.self, from: r.output))?.spaces.first { $0.id == id }?.folder
    }

    /// The name of the repository a linked worktree belongs to; nil for any other folder.
    static func repository(ofWorktree folder: String) -> String? {
        guard let text = try? String(contentsOfFile: folder + "/.git", encoding: .utf8),
              text.hasPrefix("gitdir: "), let cut = text.range(of: "/.git/worktrees/") else { return nil }
        return (String(text[text.index(text.startIndex, offsetBy: 8)..<cut.lowerBound]) as NSString).lastPathComponent
    }
}
