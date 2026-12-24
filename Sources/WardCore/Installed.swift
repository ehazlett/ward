import Foundation
import Security

/// The app a broker runs from, to notice that another was put in its place.
struct Installed {
    let program: URL, app: URL
    private let file: UInt64

    /// Nil when it is not an app.
    init?(program: URL? = Bundle.main.executableURL?.resolvingSymlinksInPath()) {
        guard let program, let app = Self.app(of: program), let file = Self.file(program) else { return nil }
        (self.program, self.app, self.file) = (program, app, file)
    }

    /// The version of the app that is there now, if it is another one and is all there: while it is being
    /// copied, its signature does not add up.
    func replacement(isWhole: (URL) -> Bool = Installed.isWhole) -> String? {
        guard let now = Self.file(program), now != file, isWhole(app) else { return nil }
        return Self.version(of: app) ?? "a new version"
    }

    static func app(of program: URL) -> URL? {
        let app = program.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return app.pathExtension == "app" ? app : nil
    }

    /// Read from the file, as Bundle remembers what was there before.
    static func version(of app: URL) -> String? {
        guard let data = try? Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")),
              let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let version = info["CFBundleShortVersionString"] as? String else { return nil }
        return version + ((info["WardCommit"] as? String).map { " (\($0))" } ?? "")
    }

    static func isWhole(_ app: URL) -> Bool {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), nil) == errSecSuccess
    }

    private static func file(_ u: URL) -> UInt64? {
        (try? FileManager.default.attributesOfItem(atPath: u.path))?[.systemFileNumber] as? UInt64
    }
}
