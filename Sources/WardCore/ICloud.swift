import AppKit
import CloudKit
import Security

/// The Macs' snapshots in the owner's private iCloud database: a record for each, in a zone of
/// Ward's own. Only the signed app may use it (scripts/build-app.sh).
final class ICloud: Cloud {
    static let container = "iCloud.io.nytra.ward", type = "Snapshot", field = "file"

    /// Nil in a build that iCloud would not let in, where asking for the container would crash.
    static let shared: ICloud? = {
        guard Bundle.main.bundleIdentifier == "io.nytra.ward", let task = SecTaskCreateFromSelf(nil),
              let mine = SecTaskCopyValueForEntitlement(task, "com.apple.developer.icloud-container-identifiers" as CFString, nil) as? [String],
              mine.contains(container) else { return nil }
        return ICloud()
    }()

    private let db = CKContainer(identifier: ICloud.container).privateCloudDatabase
    private let zone: CKRecordZone.ID
    private let lock = NSLock()
    // What was fetched so far, so that only news is.
    private var files: [String: Data] = [:]
    private var token: CKServerChangeToken?

    private init() {
        var name = "ward"
        #if WARD_TESTING
        name = ProcessInfo.processInfo.environment["WARD_TEST_ZONE"] ?? "ward-test"
        #endif
        zone = CKRecordZone.ID(zoneName: name)
    }

    func fetch() throws -> [String: Data] {
        try lock.withLock {
            do { try fetchNews() } catch let e as CKError where e.code == .changeTokenExpired {
                (files, token) = ([:], nil)
                try fetchNews()
            } catch let e as CKError where e.code == .zoneNotFound {
                (files, token) = ([:], nil) // Nobody has published yet.
            } catch { throw Self.told(error) }
            return files
        }
    }

    private func fetchNews() throws {
        var more = true
        while more {
            let since = token
            let (changed, gone, next, moreComing) = try Self.wait { [db, zone] in
                let r = try await db.recordZoneChanges(inZoneWith: zone, since: since)
                // An asset's file is only there for a while, so it is read at once.
                let changed = try r.modificationResultsByID.values.map { try $0.get().record }.filter { $0.recordType == Self.type }.map { record -> (String, Data) in
                    guard let url = (record[Self.field] as? CKAsset)?.fileURL else { return (record.recordID.recordName, Data()) }
                    return (record.recordID.recordName, try Data(contentsOf: url))
                }
                return (changed, r.deletions.map(\.recordID.recordName), r.changeToken, r.moreComing)
            }
            for (name, data) in changed { files[name] = data }
            gone.forEach { files[$0] = nil }
            (token, more) = (next, moreComing)
        }
    }

    func put(_ name: String, _ data: Data) throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("ward-\(UUID().uuidString)")
        try data.write(to: file, options: .withoutOverwriting)
        defer { try? FileManager.default.removeItem(at: file) }
        func save() throws {
            try Self.wait { [db, zone] in
                let record = CKRecord(recordType: Self.type, recordID: .init(recordName: name, zoneID: zone))
                record[Self.field] = CKAsset(fileURL: file)
                // Only this Mac writes this record, so what is there is only ever its older one.
                let r = try await db.modifyRecords(saving: [record], deleting: [], savePolicy: .allKeys)
                for one in r.saveResults.values { _ = try one.get() }
            }
        }
        do { try save() } catch let e as CKError where e.code == .zoneNotFound {
            do { try prepare(); try save() } catch { throw Self.told(error) }
        } catch { throw Self.told(error) }
    }

    func remove(_ names: [String]) throws {
        do {
            try Self.wait { [db, zone] in
                let r = try await db.modifyRecords(saving: [], deleting: names.map { .init(recordName: $0, zoneID: zone) })
                for one in r.deleteResults.values {
                    do { try one.get() } catch let e as CKError where e.code == .unknownItem {}
                }
            }
        } catch { throw Self.told(error) }
    }

    func prepare() throws {
        do { try Self.wait { [db, zone] in _ = try await db.save(CKRecordZone(zoneID: zone)) } } catch { throw Self.told(error) }
    }

    /// Has iCloud tell this Mac of changes by push. Without it Ward still looks now and then.
    func subscribe() throws {
        try Self.wait { [db] in
            let s = CKDatabaseSubscription(subscriptionID: "ward"), info = CKSubscription.NotificationInfo()
            info.shouldSendContentAvailable = true
            s.notificationInfo = info
            _ = try await db.save(s)
        }
    }

    private final class Box<T> { var result: Result<T, Error>? }
    private static func wait<T>(_ body: @escaping () async throws -> T) throws -> T {
        let done = DispatchSemaphore(value: 0), box = Box<T>(), lock = NSLock()
        let task = Task.detached {
            let r: Result<T, Error>
            do { r = .success(try await body()) } catch { r = .failure(error) }
            lock.withLock { box.result = r }
            done.signal()
        }
        guard done.wait(timeout: .now() + 45) == .success else { task.cancel(); throw WardError("iCloud did not answer.") }
        return try lock.withLock { box.result! }.get()
    }

    private static func told(_ error: Error) -> Error {
        guard let e = error as? CKError else { return error }
        switch e.code {
        case .notAuthenticated: return WardError("This Mac is not signed in to iCloud. Sign in, in System Settings.")
        case .networkUnavailable, .networkFailure, .serviceUnavailable, .requestRateLimited, .zoneBusy: return WardError("iCloud cannot be reached now. Ward will try again.")
        case .quotaExceeded: return WardError("Your iCloud storage is full.")
        case .userDeletedZone: return WardError("Ward's data was deleted from iCloud. To put it back from this Mac: ward sync start")
        default: return WardError("iCloud: \(plain(e.localizedDescription, max: 200))")
        }
    }

    /// Runs the program from here on, calling `changed` when iCloud says another Mac did something.
    func listen(_ changed: @escaping () -> Void) -> Never {
        let app = NSApplication.shared, delegate = Listener(changed)
        app.setActivationPolicy(.prohibited)
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
        exit(0)
    }

    private final class Listener: NSObject, NSApplicationDelegate {
        let changed: () -> Void
        init(_ changed: @escaping () -> Void) { self.changed = changed }
        func applicationDidFinishLaunching(_ n: Notification) { NSApp.registerForRemoteNotifications() }
        func application(_ a: NSApplication, didReceiveRemoteNotification u: [String: Any]) { changed() }
        func application(_ a: NSApplication, didFailToRegisterForRemoteNotificationsWithError e: Error) {
            FileHandle.standardError.write(Data("No push from iCloud: \(e.localizedDescription)\n".utf8))
        }
    }
}
