import Darwin
import Foundation

/// Has Homebrew put the latest version in the place of the one it installed. The running broker sees that by itself.
public struct Updater {
    static let cask = "ehazlett/tap/ward"
    let brew: String, app: URL

    /// Nil when this program isn't the one Homebrew installed, such as a build of one's own.
    init?(prefix: URL, program: URL?) {
        let brew = prefix.appendingPathComponent("bin/brew").path, files = FileManager.default
        guard let program = program?.resolvingSymlinksInPath(), let app = Installed.app(of: program),
              files.isExecutableFile(atPath: brew), files.fileExists(atPath: prefix.appendingPathComponent("Caskroom/ward").path),
              prefix.appendingPathComponent("bin/ward").resolvingSymlinksInPath().path == program.path else { return nil }
        (self.brew, self.app) = (brew, app)
    }

    /// Where Homebrew is. A test build never looks at the real one, which would update the installed Ward.
    private static var homebrew: URL {
        #if WARD_TESTING
        return URL(fileURLWithPath: ProcessInfo.processInfo.environment["WARD_TEST_BREW"] ?? "/nonexistent")
        #else
        return URL(fileURLWithPath: "/opt/homebrew") // The cask is for Apple silicon only.
        #endif
    }

    /// Gives back what to say once it is done.
    public static func run() throws -> String {
        guard let u = Updater(prefix: homebrew, program: Bundle.main.executableURL) else {
            throw WardError("This Ward was not installed by Homebrew, so it can't update itself. To install it with Homebrew: brew install --cask \(cask)")
        }
        return try u.update()
    }

    func update() throws -> String {
        let old = try version()
        try Foreground.run(brew, [["update"], ["upgrade", "--cask", Self.cask]]) {
            WardError("brew \($0.joined(separator: " ")) failed or was stopped, so Ward may not be the latest version. Homebrew says why above.")
        }
        let new = try version()
        guard new != old else { return "Ward is still \(old): Homebrew installed nothing newer." }
        return "Updated Ward from \(old) to \(new).\nIf Ward is running, the new version starts once nothing is unlocked or approved. To have it at once, run ward lock."
    }

    private func version() throws -> String {
        guard let v = Installed.version(of: app) else {
            throw WardError("No version can be read from \(app.path). To install it again: brew reinstall --cask \(Self.cask)")
        }
        return v
    }
}

/// Runs programs as a shell would, with the terminal theirs: they can ask something, and Ctrl-C ends them. Process
/// puts them in the background, where reading stops them and Ctrl-C doesn't reach them.
enum Foreground {
    private static var interrupted: sig_atomic_t = 0

    /// One after another, until one fails or the person stops them.
    static func run(_ program: String, _ commands: [[String]], failure: ([String]) -> WardError) throws {
        interrupted = 0
        // This waits for the program to end, and then says what came of it. A program gets the default back.
        let signals = [SIGINT, SIGQUIT], before = signals.map { signal($0) { _ in Foreground.interrupted = 1 } }
        defer { for (s, old) in zip(signals, before) { signal(s, old) } }
        for c in commands {
            // A program can finish in spite of Ctrl-C, but then the next one isn't wanted.
            guard interrupted == 0, run(program, c) == 0 else { throw failure(c) }
        }
    }

    /// The exit code, or nil if it didn't start or a signal ended it.
    private static func run(_ program: String, _ arguments: [String]) -> Int32? {
        var argv: [UnsafeMutablePointer<CChar>?] = ([program] + arguments).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        var pid: pid_t = 0, status: Int32 = 0
        guard posix_spawn(&pid, program, nil, nil, &argv, environ) == 0 else { return nil }
        while waitpid(pid, &status, 0) < 0 { guard errno == EINTR else { return nil } }
        return status & 0x7f == 0 ? status >> 8 & 0xff : nil
    }
}
