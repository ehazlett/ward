import Foundation

/// Where Ward keeps its files: ~/.local/share/ward, or $WARD_HOME.
public struct Home {
    public let url: URL
    public init(_ url: URL) { self.url = url }
    public init() {
        if let own = ProcessInfo.processInfo.environment["WARD_HOME"], !own.isEmpty { url = URL(fileURLWithPath: own) }
        else { url = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/share/ward") }
    }
    public var agentSocket: String { url.appendingPathComponent("agent.sock").path }
    public var controlSocket: String { url.appendingPathComponent("ward.sock").path }
    var keyring: URL { url.appendingPathComponent("keyring.json") }
    /// What VMs may read, one that was damaged, and their sockets. Of this Mac alone: in no copy, backup or
    /// other Mac.
    var guests: URL { url.appendingPathComponent("guests.json") }
    var guestsDamaged: URL { url.appendingPathComponent("guests-damaged.json") }
    var guestFolder: URL { url.appendingPathComponent("guest") }
    func guestSocket(_ vm: String) -> String { guestFolder.appendingPathComponent("\(vm).sock").path }
    /// No VM's name has a dot, so this is never another's socket for variables.
    func guestAgentSocket(_ vm: String) -> String { guestFolder.appendingPathComponent("\(vm).ssh.sock").path }
    var log: URL { url.appendingPathComponent("log.jsonl") }
    public var exists: Bool { FileManager.default.fileExists(atPath: keyring.path) }

    public func create() throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
    }

    func load() throws -> Keyring {
        guard exists else { throw WardError("Ward is not set up yet. Run: ward init") }
        return try load(keyring)
    }

    func load(_ file: URL) throws -> Keyring {
        let data = try Data(contentsOf: file)
        let ring: Keyring
        do { ring = try JSONDecoder.stable.decode(Keyring.self, from: data) }
        catch { throw WardError(file == keyring ? "\(file.path) is damaged. Run: ward recover --from-copy" : "\(file.path) is not a Ward backup, or is damaged.") }
        guard (1...Keyring.newest).contains(ring.version) else { throw WardError("This keyring was made by a newer Ward.") }
        return ring
    }

    /// Deletes every copy of the keyring that Ward keeps here, and what goes with it.
    func erase() throws {
        let files = FileManager.default
        for f in try files.contentsOfDirectory(at: url, includingPropertiesForKeys: nil) {
            let name = f.lastPathComponent
            if name == "copies" || name.hasPrefix("push-") || name.hasPrefix("keyring") || name.hasPrefix(".keyring")
                || name == "guest" || name.hasPrefix("guests") || name.hasPrefix(".guests") { try files.removeItem(at: f) }
        }
    }

    func save(_ ring: Keyring) throws {
        let next = url.appendingPathComponent(".keyring.\(getpid()).tmp")
        try JSONEncoder.stable.encode(ring).write(to: next)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: next.path)
        guard rename(next.path, keyring.path) == 0 else { throw WardError("Could not write \(keyring.path): \(String(cString: strerror(errno)))") }
    }
}

/// The last few keyrings, kept beside the one in use, for when that is damaged. They hold what it
/// does, encrypted the same way. They are on the same disk, so they are no backup.
enum Copies {
    static let kept = 5

    static func folder(_ home: Home) -> URL { home.url.appendingPathComponent("copies") }

    /// Newest first. They are numbered, as a clock can be set back.
    static func all(_ home: Home) -> [(number: Int, file: URL)] {
        let files = (try? FileManager.default.contentsOfDirectory(at: folder(home), includingPropertiesForKeys: nil)) ?? []
        return files.compactMap { f in
            let name = f.deletingPathExtension().lastPathComponent
            guard f.pathExtension == "json", name.hasPrefix("keyring-"), let n = Int(name.dropFirst(8)) else { return nil }
            return (n, f)
        }.sorted { $0.0 > $1.0 }
    }

    static func add(_ ring: Keyring, _ home: Home) throws {
        let there = all(home), last = there.first.flatMap { try? home.load($0.file) }
        if last == ring { return }
        let dir = folder(home), files = FileManager.default
        try files.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let to = dir.appendingPathComponent(String(format: "keyring-%06d.json", (there.first?.number ?? 0) + 1)), next = dir.appendingPathComponent(".next")
        try JSONEncoder.stable.encode(ring).write(to: next)
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: next.path)
        guard rename(next.path, to.path) == 0 else { throw WardError("Could not write \(to.path): \(String(cString: strerror(errno)))") }
        // What was removed for good goes from here too. What only syncing noted is not worth a copy.
        let drop = switch last {
        case let last? where forgets(ring, last): there
        case let last? where same(ring, last): [there[0]]
        default: Array(there.dropFirst(kept - 1))
        }
        for c in drop { try files.removeItem(at: c.file) }
    }

    private static func same(_ a: Keyring, _ b: Keyring) -> Bool { a.items == b.items && a.spaces == b.spaces && a.devices == b.devices }
    private static func forgets(_ new: Keyring, _ old: Keyring) -> Bool {
        let now = Dictionary(new.items.map { ($0.id, Set($0.variables)) }) { a, _ in a }
        // Under keys made since, what is there would still open for a Mac that was removed.
        if old.spaces.contains(where: { s in s.check != nil && new.space(id: s.id).map { $0.check != s.check } == true }) { return true }
        return old.items.contains { now[$0.id]?.isSuperset(of: $0.variables) != true } || !Set(old.devices.map(\.id)).isSubset(of: new.devices.map(\.id))
    }

    /// The newest that can be read.
    static func newest(_ home: Home) throws -> Keyring {
        guard let ring = all(home).lazy.compactMap({ try? home.load($0.file) }).first else { throw WardError("There is no copy of the keyring in \(folder(home).path).") }
        return ring
    }
}

/// Other programs Ward runs.
enum Tool {
    struct Result { let status: Int32; let output: Data; let error: Data }

    /// Ward may be started by launchd, which has no PATH to speak of.
    static func find(_ name: String) -> String? {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return ["\(home)/.local/bin", "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"].map { "\($0)/\(name)" }
            .first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    static func run(_ path: String, _ args: [String], in dir: URL? = nil, input: Data? = nil, timeout: Double,
                    environment: [String: String] = [:]) throws -> Result {
        let p = Process(), out = Pipe(), err = Pipe(), inp = Pipe()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.currentDirectoryURL = dir
        p.environment = ProcessInfo.processInfo.environment.merging(environment) { $1 }
        p.standardOutput = out; p.standardError = err
        p.standardInput = input == nil ? FileHandle.nullDevice : inp
        try p.run()
        let killer = DispatchWorkItem { p.terminate() }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
        var error = Data()
        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) { error = err.fileHandleForReading.readDataToEndOfFile() }
        if let input {
            DispatchQueue.global().async(group: group) {
                try? inp.fileHandleForWriting.write(contentsOf: input)
                try? inp.fileHandleForWriting.close()
            }
        }
        let output = out.fileHandleForReading.readDataToEndOfFile()
        group.wait()
        p.waitUntilExit()
        killer.cancel()
        return Result(status: p.terminationStatus, output: output, error: error)
    }
}
