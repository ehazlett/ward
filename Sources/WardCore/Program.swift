import Darwin
import Foundation

/// What the ward command does itself, rather than ask a running broker.
public enum Ward {
    private static func parts() throws -> (Approver, () throws -> Device) {
        #if WARD_TESTING
        return (SoftwareApprover(), SoftwareApprover.makeDevice)
        #else
        return (TouchApprover(), Touch.makeDevice)
        #endif
    }

    /// Returns the recovery code.
    public static func setUp(_ home: Home) throws -> String {
        guard !home.exists else { throw WardError("Ward is set up already, in \(home.url.path).") }
        return try Broker.setUp(home: home, device: parts().1())
    }

    public enum Source { case keyring, copy }

    public static func recover(_ home: Home, code: String, from: Source) throws {
        if (try? Client(home)) != nil { throw WardError("Stop the running Ward first.") }
        let ring = switch from { case .keyring: try home.load(); case .copy: try Copies.newest(home) }
        _ = try Broker.open(ring, code: code) // Before anything is moved, or a finger asked for.
        if from != .keyring, home.exists { // It may be damaged only in part, so it is kept.
            let aside = home.url.appendingPathComponent("keyring-replaced-\(Int(Date().timeIntervalSince1970)).json")
            try FileManager.default.copyItem(at: home.keyring, to: aside)
        }
        try Broker.recover(ring, home: home, code: code, device: parts().1())
    }

    /// Sets Ward up from a backup, on a Mac that has none.
    public static func recover(_ home: Home, code: String, backup: String) throws {
        // What is there may be newer than the backup, so it is never written over.
        guard !home.exists else { throw WardError("Ward is set up already, in \(home.url.path). Move its keyring.json away first.") }
        try Broker.recover(home.load(file(backup)), home: home, code: code, device: parts().1(), elsewhere: true)
    }

    /// Run by way of a link, a program in an app is not seen as part of it, and iCloud does not let it
    /// in. This starts it again by its own path, and returns only when there is no need.
    public static func enterApp() {
        guard Bundle.main.bundleIdentifier == nil, let link = Bundle.main.executableURL else { return }
        let own = link.resolvingSymlinksInPath()
        guard own.path != link.path, own.path.hasSuffix(".app/Contents/MacOS/ward") else { return }
        var args = ([own.path] + CommandLine.arguments.dropFirst()).map { strdup($0) } + [nil]
        execv(own.path, &args)
    }

    /// Sets this Mac up with the keyring that others sync.
    public static func joinSync(_ home: Home, code: () throws -> String) throws {
        guard !home.exists else { throw WardError("Ward is set up already, in \(home.url.path). To replace that keyring, move its keyring.json away first.") }
        guard let cloud = ICloud.shared else { throw Broker.noCloud }
        guard try !cloud.fetch().isEmpty else { throw WardError("No Mac syncs yet. On one that has your keys: ward sync start") }
        try Broker.join(home: home, cloud: cloud, code: code(), device: parts().1())
    }

    /// iCloud Drive's folder, where this Mac has one.
    public static var iCloud: String? {
        let drive = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Mobile Documents/com~apple~CloudDocs").path
        return FileManager.default.fileExists(atPath: drive) ? drive : nil
    }

    public struct Backup {
        public let path: String, items: Int
        /// It would go with this Mac's disk.
        public let sameDisk: Bool
    }

    /// Copies the keyring into a folder, as a new file each time: an older backup may hold what was
    /// since removed.
    public static func backUp(_ home: Home, to folder: String, now: Date = Date()) throws -> Backup {
        let ring = try home.load(), dir = file(folder), files = FileManager.default
        var isFolder: ObjCBool = false
        guard files.fileExists(atPath: dir.path, isDirectory: &isFolder), isFolder.boolValue else { throw WardError("There is no folder \(dir.path).") }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd-HHmmss"
        let to = dir.appendingPathComponent("ward-\(f.string(from: now)).json")
        try JSONEncoder.stable.encode(ring).write(to: to, options: .withoutOverwriting)
        try? files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: to.path) // Not every disk has them.
        guard try home.load(to) == ring else { throw WardError("\(to.path) did not read back the same. Do not rely on it.") }
        func disk(_ u: URL) -> NSObject? { (try? u.resourceValues(forKeys: [.volumeIdentifierKey]))?.volumeIdentifier as? NSObject }
        let path = to.resolvingSymlinksInPath().path
        let synced = ["/Library/Mobile Documents/", "/Library/CloudStorage/"].contains { path.contains($0) }
        return Backup(path: to.path, items: ring.items.count, sameDisk: !synced && disk(dir) == disk(home.url))
    }

    /// Opens every secret in a backup with the recovery code, and keeps none. Returns their names.
    public static func check(backup: String, code: String) throws -> [String] {
        let ring = try Home().load(file(backup)), keys = try Broker.open(ring, code: code)
        return try ring.items.map { item in
            guard let space = ring.space(id: item.space), let key = keys[space.id] else { throw WardError("\(item.name) belongs to no space in the backup.") }
            _ = try Crypto.open(item, space: space, key: key)
            return "\(space.name)/\(item.name)"
        }.sorted()
    }

    private static func file(_ path: String) -> URL { URL(fileURLWithPath: (path as NSString).expandingTildeInPath) }

    /// Its version, and the commit it was built from. Only an app has them.
    public static var version: String {
        guard let own = Bundle.main.executableURL?.resolvingSymlinksInPath(), let app = Installed.app(of: own) else { return "built from source" }
        return Installed.version(of: app) ?? "unknown"
    }

    /// Runs until it is told to stop.
    public static func serve(_ home: Home, options: Broker.Options, whenReady: Bool = false) throws -> Never {
        while whenReady, !home.exists { sleep(2) } // Started at login before `ward init`.
        shield()
        umask(0o077)
        let files = allowFiles()
        let broker = try Broker(home: home, approver: parts().0, options: options, cloud: ICloud.shared)
        if let files { broker.say(files) }
        let control = try SocketServer(path: home.controlSocket) { Control.serve($0, broker) }
        let agent = try SocketServer(path: home.agentSocket) { AgentProtocol.serve($0, broker) }
        broker.guests.start() // After those, whose paths are then known to be Ward's own.
        func stop() { agent.stop(); control.stop(); broker.guests.stop() }
        print("Ward is running. SSH_AUTH_SOCK=\(home.agentSocket)")
        fflush(stdout)
        var stops: [DispatchSourceSignal] = []
        for s in [SIGINT, SIGTERM, SIGHUP] {
            signal(s, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: s, queue: .main)
            source.setEventHandler { stop(); exit(0) }
            source.resume()
            stops.append(source)
        }
        // Homebrew only replaces the app. The new one is started while nothing is unlocked or approved, so that an
        // update locks nobody out of what they are doing.
        let updates = DispatchSource.makeTimerSource(queue: .global())
        if whenReady, let installed = Installed() {
            updates.schedule(deadline: .now() + 10, repeating: 10, leeway: .seconds(2))
            updates.setEventHandler {
                broker.update = installed.replacement()
                guard broker.update != nil, broker.isIdle else { return }
                print("The app was replaced. Starting the new one."); fflush(stdout)
                stop(); exit(0) // launchd starts it again.
            }
        }
        updates.activate()
        // launchd starts it again, to wait for a keyring. The answer goes out first.
        broker.onErase = { DispatchQueue.main.asyncAfter(deadline: .now() + 1) { stop(); exit(0) } }
        guard let cloud = ICloud.shared else { withExtendedLifetime((stops, updates)) { dispatchMain() } }
        broker.exchange()
        // Asking what is new is a small request, and pushes were seen not to come, so Ward does not
        // count on them. This also gets out a change made offline.
        let timer = DispatchSource.makeTimerSource(queue: .global())
        var subscribed = false
        timer.schedule(deadline: .now() + 1, repeating: 60, leeway: .seconds(10))
        timer.setEventHandler {
            if !subscribed, broker.syncs { subscribed = (try? cloud.subscribe()) != nil }
            broker.exchange()
        }
        timer.resume()
        withExtendedLifetime((stops, timer, updates)) { cloud.listen { broker.exchange() } }
    }

    private static let label = "io.nytra.ward"
    private static var plist: URL { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/\(label).plist") }

    /// Where `ward install` puts the command.
    public static var command: String { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin/ward").path }

    /// Where `ward install` puts the app, when this is one. `command` is then a link into it.
    static var app: URL { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/Ward.app") }

    /// Where an app stays that something else put there, such as Homebrew: it is run in place, as a copy
    /// would miss its updates.
    static func isInPlace(_ bundle: URL, among folders: [URL] = [URL(fileURLWithPath: "/Applications"), app.deletingLastPathComponent()]) -> Bool {
        folders.contains { $0.resolvingSymlinksInPath().path == bundle.deletingLastPathComponent().resolvingSymlinksInPath().path }
    }

    /// Puts this program at `command` and has launchd run the broker, now and at each login.
    public static func install(_ home: Home) throws {
        guard let own = Bundle.main.executableURL?.resolvingSymlinksInPath() else { throw WardError("Ward could not find its own file.") }
        let to = URL(fileURLWithPath: command)
        let bundle = own.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        if bundle.pathExtension == "app" {
            let stays = isInPlace(bundle)
            if !stays { try replaceApp(with: bundle) }
            let program = stays ? own : app.appendingPathComponent("Contents/MacOS/ward")
            let link = to.deletingLastPathComponent().appendingPathComponent(".ward.new")
            try FileManager.default.createDirectory(at: to.deletingLastPathComponent(), withIntermediateDirectories: true)
            unlink(link.path)
            guard symlink(program.path, link.path) == 0, rename(link.path, to.path) == 0 else { throw WardError("Could not write \(to.path): \(String(cString: strerror(errno)))") }
            try installService(home, program: program.path)
            // The one from before, now that nothing runs from it.
            if stays, bundle.path != app.resolvingSymlinksInPath().path, Bundle(url: app)?.bundleIdentifier == label { try? FileManager.default.removeItem(at: app) }
            return
        }
        if own.path != to.resolvingSymlinksInPath().path {
            try FileManager.default.createDirectory(at: to.deletingLastPathComponent(), withIntermediateDirectories: true)
            let next = to.deletingLastPathComponent().appendingPathComponent(".ward.new")
            try? FileManager.default.removeItem(at: next)
            try FileManager.default.copyItem(at: own, to: next)
            // Moved into place: writing over a running program's file would end it.
            guard rename(next.path, to.path) == 0 else { throw WardError("Could not write \(to.path): \(String(cString: strerror(errno)))") }
        }
        try installService(home, program: to.path)
    }

    /// The old app is moved away whole, never written over: the broker may be running from it.
    static func replaceApp(_ app: URL = app, with new: URL) throws {
        let files = FileManager.default, dir = app.deletingLastPathComponent()
        let next = dir.appendingPathComponent(".Ward.new.app"), old = dir.appendingPathComponent(".Ward.old.app")
        try files.createDirectory(at: dir, withIntermediateDirectories: true)
        for u in [next, old] where files.fileExists(atPath: u.path) { try files.removeItem(at: u) }
        try files.copyItem(at: new, to: next)
        if files.fileExists(atPath: app.path) { try files.moveItem(at: app, to: old) }
        do { try files.moveItem(at: next, to: app) } catch { try? files.moveItem(at: old, to: app); throw error }
        try? files.removeItem(at: old)
    }

    /// Undoes `install`. The secrets stay.
    public static func uninstall() throws {
        try removeService()
        unlink(command)
        if Bundle(url: app)?.bundleIdentifier == label { try FileManager.default.removeItem(at: app) }
    }

    private static func installService(_ home: Home, program: String) throws {
        try home.create()
        let log = home.url.appendingPathComponent("service.log").path
        let job: [String: Any] = [
            "Label": label, "ProgramArguments": [program, "serve", "--when-ready"], "RunAtLoad": true, "KeepAlive": true,
            "LimitLoadToSessionType": "Aqua", "ProcessType": "Interactive", "StandardOutPath": log, "StandardErrorPath": log,
            "EnvironmentVariables": ["WARD_HOME": home.url.path],
        ]
        _ = try? Tool.run("/bin/launchctl", ["bootout", "gui/\(getuid())/\(label)"], timeout: 15)
        try FileManager.default.createDirectory(at: plist.deletingLastPathComponent(), withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: job, format: .xml, options: 0).write(to: plist, options: .atomic)
        var problem = ""
        for _ in 0..<10 { // The old one can take a moment to go.
            let r = try Tool.run("/bin/launchctl", ["bootstrap", "gui/\(getuid())", plist.path], timeout: 15)
            if r.status == 0 { return }
            problem = String(decoding: r.error, as: UTF8.self)
            usleep(500_000)
        }
        throw WardError("launchd did not take the service: \(plain(problem))")
    }

    private static func removeService() throws {
        _ = try Tool.run("/bin/launchctl", ["bootout", "gui/\(getuid())/\(label)"], timeout: 15)
        try? FileManager.default.removeItem(at: plist)
    }

    /// Makes room for the connections of all VMs at their limits beside the Mac's own: a launched process may have
    /// 256 files. Gives back what went wrong, which stops nothing.
    private static func allowFiles() -> String? {
        var files = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &files) == 0 else { return "The limit of open files could not be read: \(String(cString: strerror(errno)))" }
        let most = min(4096, files.rlim_max)
        guard files.rlim_cur < most else { return nil }
        files.rlim_cur = most
        return setrlimit(RLIMIT_NOFILE, &files) == 0 ? nil : "The limit of open files could not be raised: \(String(cString: strerror(errno)))"
    }

    /// Keeps the broker's memory from core dumps and debuggers.
    private static func shield() {
        var none = rlimit(rlim_cur: 0, rlim_max: 0)
        setrlimit(RLIMIT_CORE, &none)
        #if !DEBUG
        typealias Ptrace = @convention(c) (Int32, Int32, UnsafeMutableRawPointer?, Int32) -> Int32
        if let f = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ptrace") { _ = unsafeBitCast(f, to: Ptrace.self)(31, 0, nil, 0) } // PT_DENY_ATTACH
        #endif
    }

    /// Reads a private key file by having ssh-add hand it to an agent that exists for that one key,
    /// so every format it knows works and it asks for the passphrase itself.
    public static func readKey(_ file: String) throws -> Data {
        var template = Array("/tmp/ward.XXXXXXXX".utf8CString)
        guard mkdtemp(&template) != nil else { throw WardError("Could not make a temporary folder.") }
        let dir = String(cString: template), path = dir + "/s"
        defer { rmdir(dir) }
        let lock = NSLock()
        var got: Data?
        let server = try SocketServer(path: path) { link in
            while let m = link.message(limit: AgentProtocol.limit) {
                let isKey = m.first == 17 && !String(decoding: m.prefix(64), as: UTF8.self).contains("-cert-v01") // SSH_AGENTC_ADD_IDENTITY
                if isKey { lock.withLock { got = got ?? Data(m.dropFirst()) } }
                link.send(isKey ? Data([6]) : AgentProtocol.failure)
            }
        }
        defer { server.stop() }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
        p.arguments = ["-q", "--", (file as NSString).expandingTildeInPath]
        p.environment = ProcessInfo.processInfo.environment.merging(["SSH_AUTH_SOCK": path]) { $1 }
        try p.run()
        p.waitUntilExit()
        guard let key = lock.withLock({ got }) else { throw WardError("ssh-add could not read \(file).") }
        return key
    }

    /// The variables in a .env file: NAME=value lines, with quotes, comments and `export` as usual.
    public static func parse(env text: String) throws -> [String: String] {
        var out: [String: String] = [:]
        for (n, raw) in text.components(separatedBy: .newlines).enumerated() {
            var line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("export ") { line = String(line.dropFirst(7)).trimmingCharacters(in: .whitespaces) }
            guard let eq = line.firstIndex(of: "=") else { throw WardError("Line \(n + 1) is not NAME=value.") }
            let name = line[..<eq].trimmingCharacters(in: .whitespaces)
            var value = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if let q = value.first, q == "\"" || q == "'" {
                var body = "", rest = value.dropFirst(), closed = false
                while let c = rest.popFirst() {
                    if c == q { closed = true; break }
                    if c == "\\", q == "\"", let next = rest.popFirst() {
                        body += next == "n" ? "\n" : next == "t" ? "\t" : "\"\\$`".contains(next) ? String(next) : "\\\(next)"
                    } else { body.append(c) }
                }
                guard closed else { throw WardError("Line \(n + 1) has a quote that does not end. Values over several lines are not read.") }
                value = body
            } else if let c = value.range(of: " #") { value = value[..<c.lowerBound].trimmingCharacters(in: .whitespaces) }
            out[name] = value
        }
        return out
    }
}
