import XCTest
@testable import WardCore

/// `ward update`, with a Homebrew that only writes down what it was told. What takes a terminal is in scripts/e2e.sh.
final class UpdaterTests: XCTestCase {
    var folder: URL!, prefix: URL!, app: URL!, program: URL!

    override func setUpWithError() throws {
        folder = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("ward-\(UUID().uuidString)")
        prefix = folder.appendingPathComponent("homebrew")
        app = folder.appendingPathComponent("Applications/Ward.app")
        program = app.appendingPathComponent("Contents/MacOS/ward")
        let files = FileManager.default
        for d in [prefix.appendingPathComponent("bin"), prefix.appendingPathComponent("Caskroom/ward"), program.deletingLastPathComponent()] {
            try files.createDirectory(at: d, withIntermediateDirectories: true)
        }
        try Data().write(to: program)
        try files.createSymbolicLink(at: prefix.appendingPathComponent("bin/ward"), withDestinationURL: program)
        try info("1.0.0").write(to: plist)
        try brew("")
    }
    override func tearDown() { try? FileManager.default.removeItem(at: folder) }

    var plist: URL { app.appendingPathComponent("Contents/Info.plist") }
    func info(_ version: String) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleShortVersionString": version, "WardCommit": "abc"], format: .xml, options: 0)
    }
    /// A brew that logs its arguments and then does this, with the command as $1.
    func brew(_ does: String) throws {
        let file = prefix.appendingPathComponent("bin/brew")
        try Data("#!/bin/sh\necho \"$*\" >>'\(folder.path)/log'\n\(does)\n".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: file.path)
    }
    var asked: [String] { ((try? String(contentsOf: folder.appendingPathComponent("log"), encoding: .utf8)) ?? "").split(separator: "\n").map(String.init) }
    let both = ["update", "upgrade --cask ehazlett/tap/ward"]

    func update() throws -> String { try XCTUnwrap(Updater(prefix: prefix, program: program)).update() }
    func problem(_ line: UInt = #line) -> String {
        var text = ""
        XCTAssertThrowsError(try update(), line: line) { text = $0.localizedDescription }
        return text
    }

    func testANewVersion() throws {
        try info("1.1.0").write(to: folder.appendingPathComponent("new"))
        try brew("[ $1 = update ] || cp '\(folder.path)/new' '\(plist.path)'")
        let said = try update()
        XCTAssertTrue(said.hasPrefix("Updated Ward from 1.0.0 (abc) to 1.1.0 (abc).\n"), said)
        XCTAssertTrue(said.contains("once nothing is unlocked or approved"), said)
        XCTAssertEqual(asked, both)
    }

    func testNothingNewer() throws {
        XCTAssertEqual(try update(), "Ward is still 1.0.0 (abc): Homebrew installed nothing newer.")
        XCTAssertEqual(asked, both)
    }

    func testAFailedCommandIsNamed() throws {
        try brew("[ $1 != update ]")
        XCTAssertTrue(problem().hasPrefix("brew update failed"))
        XCTAssertEqual(asked, ["update"])
        try brew("[ $1 = update ] || exit 3")
        XCTAssertTrue(problem().hasPrefix("brew upgrade --cask ehazlett/tap/ward failed"))
        XCTAssertEqual(asked, ["update"] + both)
        try brew("[ $1 = update ] || kill -9 $$")
        XCTAssertTrue(problem().hasPrefix("brew upgrade --cask ehazlett/tap/ward failed"))
    }

    func testAnAppThatIsGoneAfterwards() throws {
        try brew("[ $1 = update ] || rm '\(plist.path)'")
        XCTAssertTrue(problem().contains("brew reinstall --cask ehazlett/tap/ward"))
        XCTAssertEqual(asked, both)
    }

    func testOnlyForTheWardThatHomebrewInstalled() throws {
        let files = FileManager.default
        func found(_ p: URL? = nil) -> Bool { Updater(prefix: prefix, program: p ?? program) != nil }
        XCTAssertTrue(found())
        XCTAssertTrue(found(prefix.appendingPathComponent("bin/ward"))) // As it is started.
        XCTAssertFalse(found(folder.appendingPathComponent("build/Ward.app/Contents/MacOS/ward")))
        XCTAssertNil(Updater(prefix: prefix, program: nil))

        let link = prefix.appendingPathComponent("bin/ward"), build = folder.appendingPathComponent("ward")
        try Data().write(to: build)
        try files.removeItem(at: link)
        XCTAssertFalse(found())
        try files.createSymbolicLink(at: link, withDestinationURL: build)
        XCTAssertFalse(found())
        XCTAssertFalse(found(build)) // Not an app.
        try files.removeItem(at: link)
        try files.createSymbolicLink(at: link, withDestinationURL: program)
        XCTAssertTrue(found())

        try files.removeItem(at: prefix.appendingPathComponent("Caskroom/ward"))
        XCTAssertFalse(found())
        try files.createDirectory(at: prefix.appendingPathComponent("Caskroom/ward"), withIntermediateDirectories: true)
        try files.removeItem(at: prefix.appendingPathComponent("bin/brew"))
        XCTAssertFalse(found())
        XCTAssertEqual(asked, [])
    }
}
