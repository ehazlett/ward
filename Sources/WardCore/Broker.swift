import CryptoKit
import Foundation

/// A request waiting for a person.
public struct Pending: Codable, Equatable {
    public var id: String
    public var caller: Caller
    /// What it would do: `sign in with "work"`.
    public var purpose: String
    public var spaces: [String]
    /// Saying yes leaves nothing open afterwards.
    public var once: Bool
    /// How long what a yes opens stays open.
    public var seconds: Double
    public var since: Date
    /// "hold": a yes lets only what `purpose` names go on without asking, for `seconds`, and unlocks no
    /// space. "permission": a yes lasts until it is revoked, and unlocks nothing; `seconds` means nothing.
    /// Nil for an unlock, and for what leaves nothing open. One that a reader doesn't know is to be shown
    /// as something to answer at the Mac, and not as an unlock.
    public var effect: String?
}

/// An approval that lasts: one SSH key or variable that is used without asking until its time.
public struct Hold: Codable, Equatable {
    /// To be shown as it is: "global/work", "global/default/TOKEN". Where a reader finds fields that it
    /// doesn't know, it shows this and doesn't say whom the approval is for.
    public var what: String
    /// How long it has left.
    public var seconds: Double
    public var space: String
    /// Nil for an SSH key.
    public var set: String?
    public var name: String
    /// Whom it is for, where that is not this Mac's own programs: "VM dev".
    public var who: String?
}

/// Holds the secrets, and lets them be used only while a person has said so.
///
/// An unlocked space is its key in memory with a time to drop it. A request that needs a locked one
/// waits, is put to the person, and carries on, or fails when they refuse or nobody answers. A yes to
/// it opens what it was for (`Holds`), and only one to an unlock opens the space.
public final class Broker {
    public struct Options {
        /// How long an unlock lasts, and an approval of a key or a variable.
        public var unlock: Double = 3600
        /// How long a request waits for an answer.
        public var hold: Double = 120
        /// Ask through Touch ID as soon as something waits, unless something is watching (Herdr),
        /// which shows the request first and approves it over the control socket. Off, never by itself.
        public var prompts = true
        /// How long a request waits before paired phones are told of it. At once when Touch ID can't ask.
        public var tell: Double = 30
        /// How long it waits before the phone in use is told, which shows it already, and how long
        /// after that before the others are.
        public var tellActive: Double = 5
        public var tellOthers: Double = 20
        /// How long after its last touch or key a phone still counts as in use.
        public var active: Double = 120
        /// How soon Touch ID is tried again after it could not ask.
        public var retry: Double = 5
        /// What VMs are held to.
        var guests = Guests.Limits()
        public init() {}
    }
    static let longest: Double = 12 * 3600
    private var _update: String?

    /// What a request is, which settles when it goes on without asking and what a yes opens.
    enum Kind {
        /// Opens its spaces, for so long. Always asks.
        case unlock(Double)
        /// Uses these things, at least one, which a yes opens for a time. Asks unless each of its spaces
        /// is open, or has some of them and all of those are held.
        case use([Thing])
        /// Changes something, and opens nothing. Asks unless its spaces are open: being allowed to use
        /// something does not allow changing it.
        case change
        /// Always asks, and opens nothing.
        case once
        /// A VM's read of these, at least one, which a yes opens to that VM for a time. Asks unless all are held: a
        /// space that is open says nothing of a VM. With `asks` each read does, and a yes opens nothing.
        case guest([Thing], asks: Bool)
        /// Lets a VM read or ask for something from now on. Always asks, and opens nothing by itself.
        case permit(vm: String, Guests.What)

        /// It goes straight to Touch ID, also while something watches: the person has just asked for it, or
        /// needs to see all of its text.
        var isDirect: Bool { switch self { case .unlock, .permit: true; default: false } }
    }

    /// The VM's side of a read.
    final class Guest {
        let vm: String
        /// It asks for something that the VM isn't allowed by name.
        let isNew: Bool
        /// Whether its connection ended. What it is served by lives on then.
        let isGone: () -> Bool
        /// What it is in the log: the variables with their places, what it does, and the reason that it gave.
        var names = "", purpose = "", why = ""
        /// Its prompt was up, or something else showed it, so the person was troubled with it.
        var prompted = false, shown = false
        var asked: Bool { prompted || shown }
        /// It had a yes of its own.
        var approved = false
        /// For a signature: what allows it.
        var line: KeyPermission?
        fileprivate var counted = false
        init(vm: String, isNew: Bool, isGone: @escaping () -> Bool) { (self.vm, self.isNew, self.isGone) = (vm, isNew, isGone) }
    }

    private final class Waiting {
        let info: Pending, needs: [Space], deadline: Double
        /// Only `Broker.renew` changes it.
        var kind: Kind
        /// When it was made.
        let began = uptime()
        /// What the person is told here.
        let reason: String
        /// It is ssh's, which tries its next key at once when one is refused.
        let quietly: Bool
        /// The least `Phone.Ask.terms` of a phone that may be shown it, and so answer it.
        let least: Int
        var keys: [String: SymmetricKey]? { didSet { noteEnd() } }
        var failure: Error? { didSet { noteEnd() } }
        /// When it was answered, or given up.
        private(set) var ended: Double?
        private func noteEnd() { if ended == nil, settled { ended = uptime() } }
        var chosen: Bool
        init(info: Pending, needs: [Space], kind: Kind, reason: String, quietly: Bool, least: Int, deadline: Double, chosen: Bool) {
            (self.info, self.needs, self.kind, self.reason, self.quietly, self.least, self.deadline, self.chosen) = (info, needs, kind, reason, quietly, least, deadline, chosen)
        }
        /// Only for Touch ID on this Mac: pairing a phone.
        var here = false
        /// Set for a VM's read. It is listed, and can be answered, once it is its turn; all else is at once.
        var guest: Guest?
        var listed = true
        /// Why this Mac could not ask, while a phone still may, and when it tries again.
        var stuck: (why: String, retry: Double)?
        /// All phones were told of it, or were left to another request that they were told of.
        var told = false
        /// The phone in use, and since when the request shows there.
        var active: (id: String, since: Double)?
        /// The phone in use had its turn, at this time. The others' comes after it.
        var toldActive: Double?
        /// The phones it was sent to, by their device's id.
        var sentTo: Set<String> = []
        var settled: Bool { keys != nil || failure != nil }
    }

    let home: Home
    private let options: Options
    private let approver: Approver
    private let cloud: Cloud?
    private let syncing = DispatchQueue(label: "ward.sync")
    private var _syncProblems: [String] = []
    /// An exchange is waiting to begin.
    private var queued = false
    private var isErased = false
    /// Called once this Mac's keys are erased. There is nothing left to serve then.
    var onErase: () -> Void = {}
    private var copyProblem: String?

    private let lock = NSCondition()
    /// Changed by `replace` only.
    private var ring: Keyring
    /// The spaces that are unlocked, by `unlock` only.
    private var open: [String: (key: SymmetricKey, until: Double)] = [:]
    /// What single approvals opened. Each is for something that stands (`Keyring.stands`).
    private var held = Holds()
    private var waiting: [Waiting] = []
    private var asking: Waiting?
    /// When the last prompt of any kind went, and the last listed request ended that is no longer in `waiting`.
    private var promptEnded = -Double.infinity, listedEnded = -Double.infinity
    /// What VMs may read.
    let guests: Guests
    var guestLimits: Guests.Limits { options.guests }
    /// For tests: between the yes to an `allow` and its being written.
    var onPermit: () -> Void = {}
    /// Spaces a person just refused a sign-in for, so ssh trying its next key does not ask again at once.
    private var refused: [Set<String>: Double] = [:]
    /// Grows with every change to what waits or is open, for `watch`. Starts at the time, so one
    /// from before a restart is never taken for a current one.
    private var version = Int(Date().timeIntervalSince1970 * 1000)
    private var watchers = 0
    private var watched = -Double.infinity
    /// Unlocks put to phones and not yet answered. Each is answered once.
    private var offers: [String: Offered] = [:]
    private struct Offered { let key: P256.KeyAgreement.PrivateKey, device: Device, spaces: [Space], request: String?, seconds: Double, until: Double, terms: Int }
    /// The `terms` last heard from each phone since Ward started, by its device's id.
    private var heard: [String: Int] = [:]
    /// Where phones are told that something waits, by their device's id.
    private var pushTo: [String: Push.Phone]
    private let push: Push.Send
    /// When each phone was last touched, and whether its app is in front: it watches only then.
    private var seen: [String: Seen] = [:]
    private struct Seen { var input = -Double.infinity, watches = 0, watched = -Double.infinity }
    private let pushing = DispatchQueue(label: "ward.push", attributes: .concurrent)
    /// One change to the keyring at a time.
    private let writing = NSLock()

    init(home: Home, approver: Approver, options: Options = Options(), cloud: Cloud? = nil, push: Push.Send? = nil) throws {
        self.home = home
        self.approver = approver
        self.options = options
        self.cloud = cloud
        self.push = push ?? Push.Relay(home: home).send
        pushTo = Push.load(Push.phonesFile(home)) ?? [:]
        ring = try home.load()
        guests = Guests(home: home, limits: options.guests, note: Self.noting(home, logging))
        guests.serve = { [weak self] link, vm in if let self { GuestProtocol.serve(link, vm, self) } }
        guests.serveAgent = { [weak self] link, vm in if let self { GuestAgent.serve(link, vm, self) } }
        copy(ring)
        Thread.detachNewThread { [weak self] in while let self { self.askNext() } }
        Thread.detachNewThread { [weak self] in while self != nil { Thread.sleep(forTimeInterval: 1); self?.expire(); self?.guests.flush() } }
    }

    // MARK: setting up

    /// Makes a keyring with a global space. Returns the recovery code, which is kept nowhere.
    static func setUp(home: Home, device: Device) throws -> String {
        guard !home.exists else { throw WardError("Ward is set up already, in \(home.url.path).") }
        try home.create()
        let code = Crypto.newRecoveryCode()
        var ring = Keyring()
        ring.devices = [device, Device(id: Crypto.newID(), name: "Recovery code", kind: .recovery,
                                       publicKey: try Crypto.recoveryKey(code).publicKey.x963Representation, handle: nil, added: Date())]
        let (space, key) = try newSpace(Space.global, for: ring.devices)
        ring.spaces = [space]
        ring.me = device.id
        ring.devicesTag = try Crypto.devicesTag(ring.devices, global: key)
        try home.save(ring)
        return code
    }

    /// Opens everything with the recovery code and gives it to `device`, in place of this Mac's old one.
    static func recover(home: Home, code: String, device: Device) throws {
        try recover(home.load(), home: home, code: code, device: device)
    }

    /// The key of each space, by its id.
    static func open(_ ring: Keyring, code: String) throws -> [String: SymmetricKey] {
        guard let recovery = ring.devices.first(where: { $0.kind == .recovery }) else { throw WardError("This keyring has no recovery code.") }
        let secret = try Crypto.recoveryKey(code)
        guard secret.publicKey.x963Representation == recovery.publicKey else { throw WardError("That is not this keyring's recovery code.") }
        var keys: [String: SymmetricKey] = [:]
        for s in ring.spaces {
            guard let w = s.wraps[recovery.id] else { throw WardError("The recovery code cannot open \(s.name).") }
            keys[s.id] = try Crypto.unwrap(w, space: s.id, device: recovery.id, with: secret)
        }
        guard let global = ring.space(named: Space.global), try Crypto.ownDevicesAreGenuine(ring, global: keys[global.id]!) else {
            throw WardError("The list of devices was changed outside Ward.")
        }
        return keys
    }

    /// `elsewhere`: the keyring is a copy that may be another Mac's. Where Macs sync, that one stays.
    static func recover(_ from: Keyring, home: Home, code: String, device: Device, elsewhere: Bool = false) throws {
        var ring = from
        let keys = try open(ring, code: code)
        try home.create()
        let old = ring.sync == nil ? ring.devices.filter { $0.kind == device.kind }.map(\.id) : elsewhere ? [] : [ring.me].compactMap { $0 }
        try Sync.admit(device, to: &ring, keys: keys, replacing: Set(old))
        try home.save(ring)
    }

    /// Sets this Mac up with the keyring other Macs sync, beside them.
    static func join(home: Home, cloud: Cloud, code: String, device: Device) throws {
        guard !home.exists else { throw WardError("Ward is set up already, in \(home.url.path). Move its keyring.json away first.") }
        let ring = try Sync.join(cloud.fetch(), code: code, device: device)
        try home.create()
        try home.save(ring)
    }

    private static func newSpace(_ name: String, for devices: [Device]) throws -> (Space, SymmetricKey) {
        let key = SymmetricKey(size: .bits256)
        var space = Space(id: Crypto.newID(), name: name, wraps: [:], created: Date())
        space.check = Crypto.check(key, space: space.id)
        for d in devices { space.wraps[d.id] = try Crypto.wrap(key, space: space.id, for: d) }
        return (space, key)
    }

    // MARK: asking

    /// The keys of `needs`, once a person has allowed it. `what` names what is used, for the prompt, and
    /// `action` what for; without them `purpose` says it all. `saying` is the whole prompt where it has words
    /// of its own, and `onlyHere` keeps phones from answering. So does `terms`, with those whose app says less.
    func authorize(_ needs: [Space], for caller: Caller, purpose: String, as kind: Kind = .once, what: String? = nil, to action: String? = nil,
                   quietly: Bool = false, saying: String? = nil, onlyHere: Bool = false, terms: Int = 0, guest: Guest? = nil) throws -> [String: SymmetricKey] {
        lock.lock()
        defer { lock.unlock() }
        guard !isErased else { throw Self.erased }
        dropExpired()
        let kind = renewed(kind, for: guest)
        // Looked up just before, and maybe changed since.
        guard Self.stands(kind, in: ring) else { throw Self.changedSince }
        if let keys = ready(needs, kind) { try checkRemoval(keys); return keys }
        // Not before: what a yes has opened goes on while the VM has to pause.
        if let guest, guests.isPaused(guest.vm, new: guest.isNew) { throw Self.paused }
        let ids = Set(needs.map(\.id)), hold = guest == nil ? options.hold : min(options.hold, options.guests.wait)
        if let until = refused[ids], until > uptime(), quietly { throw WardError("Refused.", .denied) }
        var info = Pending(id: String(Crypto.newID().prefix(8)), caller: caller, purpose: purpose, spaces: Self.names(needs), once: false,
                           seconds: min(options.unlock, Self.longest), since: Date())
        switch kind {
        case .unlock(let seconds): info.seconds = min(seconds, Self.longest)
        case .use, .guest(_, asks: false): info.effect = "hold"
        case .change, .once, .guest(_, asks: true): info.once = true
        case .permit: (info.once, info.effect) = (true, "permission")
        }
        let mine = Waiting(info: info, needs: needs, kind: kind, reason: saying ?? Self.reason(info, kind, what, action ?? purpose), quietly: quietly, least: terms,
                           deadline: uptime() + hold, chosen: options.prompts && (kind.isDirect || onlyHere || !isWatched))
        (mine.here, mine.guest, mine.listed) = (onlyHere, guest, guest == nil)
        waiting.append(mine)
        if mine.listed { changed() }
        while !mine.settled {
            let left = mine.deadline - uptime()
            if left <= 0 {
                mine.failure = WardError("Nobody answered in \(Int(hold)) seconds." + (mine.stuck.map { " This Mac could not ask: \($0.why)" } ?? "") + (mine.least > 1 ? hint(mine) : ""), .timedOut)
                break
            }
            if let guest { if guest.isGone() { mine.failure = WardError("What asked is gone."); break } }
            else if caller.pid > 0, kill(caller.pid, 0) != 0, errno == ESRCH { mine.failure = WardError("What asked is gone."); break }
            if options.prompts, !mine.chosen, !isWatched { mine.chosen = true; lock.broadcast() } // Herdr went away.
            var due = mine.listed ? nil : listInTurn(mine)
            if guest != nil { noteShown() }
            if mine.listed, !onlyHere { due = tellInTurn(mine, left: left) }
            lock.wait(until: Date(timeIntervalSinceNow: max(0.01, min(left, 1, due.map { $0 - uptime() } ?? 1))))
        }
        waiting.removeAll { $0 === mine }
        if mine.listed { listedEnded = max(listedEnded, mine.ended ?? uptime()); changed() } else { lock.broadcast() }
        if asking === mine { approver.cancel() } // It gave up, or was answered elsewhere.
        if guest != nil { settleGuest(mine) }
        if let failure = mine.failure {
            if guest != nil { throw failure is Refusal ? WardError("Refused.", .denied) : failure } // `read` logs it.
            note(failure is Refusal ? "refused" : "failed", caller, purpose)
            if failure is Refusal { throw WardError("Refused.", .denied) }
            throw failure
        }
        try checkRemoval(mine.keys!)
        return mine.keys!
    }

    /// What the person is asked. What a yes opens comes first and what the asking program can choose last:
    /// its name or label, then its command. So neither can pass for the answer to what is opened, and a
    /// prompt that is cut short keeps that.
    private static func reason(_ info: Pending, _ kind: Kind, _ what: String?, _ action: String) -> String {
        let who = info.caller.who, time = duration(info.seconds)
        switch kind {
        case .unlock:
            return "unlock \(info.spaces.joined(separator: " and ")) for \(time)" + (info.caller.agent == nil && info.caller.through == nil ? "" : ", asked for by \(who)")
        case .use: return "open \(what ?? "this") to your programs for \(time), for \(who) to \(action)"
        case .change, .once:
            if let what { return "use \(what) just this once, for \(who) to \(action)" }
            return "allow just this once: \(who) wants to \(action)"
        case .guest, .permit: return action // They have words of their own.
        }
    }

    /// Acts on word that this Mac was taken out, where `keys` prove it. With `lock` held.
    private func checkRemoval(_ keys: [String: SymmetricKey]) throws {
        guard let removal = ring.sync?.leaving, removal.isGenuine(keys, in: ring) == true else { return }
        if !removal.keep { eraseNow(); throw Self.erased }
        // It becomes a keyring by itself, which takes the global key of an unlock.
        guard let global = ring.space(named: Space.global), open[global.id] != nil else { return }
        DispatchQueue.global().async { self.exchange() } // `lock` is held here.
    }

    /// The keys a request needs, if it may go on without asking.
    private func ready(_ needs: [Space], _ kind: Kind) -> [String: SymmetricKey]? {
        var things: [Thing] = []
        switch kind {
        case .unlock, .once, .permit, .guest(_, asks: true): return nil
        case .guest(let things, asks: false):
            var out: [String: SymmetricKey] = [:]
            for id in Set(things.map(\.space)) {
                guard let keys = held.keys(of: id, for: things) else { return nil }
                out.merge(keys) { mine, _ in mine }
            }
            return out
        case .use(let some): things = some
        case .change: break
        }
        var out: [String: SymmetricKey] = [:]
        for s in needs {
            if let key = open[s.id]?.key { out[s.id] = key }
            else if let keys = held.keys(of: s.id, for: things) { out.merge(keys) { mine, _ in mine } }
            else { return nil }
        }
        return out
    }

    /// Puts one waiting request to the person at a time.
    private func askNext() {
        lock.lock()
        // The person's own first. A VM chooses when its own request ends, so the next prompt for one keeps
        // away from a finger that is meant for the last.
        let now = uptime(), early = promptEnded + options.guests.gap - now
        func may(_ w: Waiting) -> Bool { w.chosen && w.listed && !w.settled && (w.stuck?.retry ?? 0) <= now }
        guard let next = waiting.first(where: { $0.guest == nil && may($0) }) ?? (early > 0 ? nil : waiting.first(where: may)) else {
            lock.wait(until: Date(timeIntervalSinceNow: early > 0 ? min(1, early) : 1))
            lock.unlock()
            return
        }
        asking = next
        next.guest?.prompted = true
        approver.begin()
        let device = ring.own
        lock.unlock()

        let answer = Result { () throws -> [String: SymmetricKey] in
            guard let device else { throw WardError("No device here can unlock. Run: ward recover") }
            return try approver.release(next.needs, for: device, reason: next.reason)
        }

        lock.lock()
        asking = nil
        promptEnded = uptime()
        switch answer {
        case .success(let keys):
            guard !next.settled else { break } // It gave up while the finger was on its way.
            allow(next, with: keys)
        case .failure(let error):
            guard !next.settled else { break } // Taken down: it was answered elsewhere, or gave up.
            if let error = error as? Unavailable {
                if !error.wasUp { next.guest?.prompted = false } // Nobody saw one.
                if !next.here, phoneCanOpen(next) {
                    next.stuck = (error.localizedDescription, uptime() + options.retry)
                    noteShown()
                    break
                }
            }
            // Not a no, but Touch ID that could not ask, or could not open anything.
            if error is Refusal { refuse(next) } else { next.failure = WardError(error.localizedDescription + hint(next), .cannotAsk) }
        }
        changed()
        lock.unlock()
    }

    private func phoneCanOpen(_ w: Waiting) -> Bool {
        ring.present.contains { d in d.kind == .phone && w.needs.allSatisfy { $0.wraps[d.id] != nil } && shown(w, terms: terms(of: d.id)) != nil }
    }
    /// What would have a phone answer instead, where one is paired that cannot be shown this.
    private func hint(_ w: Waiting) -> String {
        guard ring.present.contains(where: { $0.kind == .phone && terms(of: $0.id) < w.least }) else { return "" }
        return " A phone can answer this if its app supports it. If you have just updated the app, open it once."
    }

    /// The person said no to a waiting request, here or elsewhere. Others fail with it only where that
    /// answers them too.
    private func refuse(_ w: Waiting) {
        w.failure = Refusal()
        if let guest = w.guest { // Nobody else's. Whoever says no has seen it.
            guest.shown = true
            return settleGuest(w)
        }
        let ids = Set(w.needs.map(\.id))
        if w.quietly { refused[ids] = uptime() + 5 }
        for other in waiting where !other.settled {
            switch (w.kind, other.kind) {
            case (.use(let no), .use(let things)) where Set(things).isSubset(of: no): other.failure = Refusal()
            case (.unlock, .unlock) where Set(other.needs.map(\.id)) == ids: other.failure = Refusal()
            default: break
            }
        }
    }

    /// Lets a waiting request go on, and opens what it was for.
    /// `terms` are those of the phone it came from, if one did.
    private func allow(_ w: Waiting, with keys: [String: SymmetricKey], from phone: String? = nil, terms: Int = .max) {
        w.guest?.approved = true
        w.keys = keys
        let place = phone.map { ", on \($0)" } ?? ""
        switch w.kind {
        case .unlock: unlock(w.needs, with: keys, seconds: w.info.seconds, for: w.info.caller, from: phone)
        case .use(let things):
            held.start(things, with: keys, until: uptime() + w.info.seconds)
            letGo()
            let begun = list(things).map(\.what)
            if !begun.isEmpty { note("approved", w.info.caller, "\(begun.joined(separator: ", ")) for \(Self.duration(w.info.seconds))\(place)") }
        case .guest(_, asks: false) where terms >= 1:
            guard let g = w.guest else { break }
            for other in waiting where other.guest?.vm == g.vm { other.kind = renewed(other.kind, for: other.guest) }
            // Only for what allowed it as it was asked for. What was changed meanwhile is for this read to see.
            guard case .guest(let things, _) = w.kind, things.allSatisfy({ $0.guest?.change == guests.changes(of: g.vm) }) else { break }
            held.start(things, with: keys, until: uptime() + w.info.seconds)
            letGo()
            if things.contains(where: { held.ends[$0] != nil }) { note("approved", w.info.caller, "\(g.names) for \(Self.duration(w.info.seconds)), through \(w.info.caller.command)\(g.why)\(place)") }
        case .guest: if phone != nil { note("approved", w.info.caller, (w.guest?.purpose ?? w.info.purpose) + (w.guest?.why ?? "") + place) }
        case .change, .once, .permit: if phone != nil { note("approved", w.info.caller, w.info.purpose + place) }
        }
    }

    private func unlock(_ spaces: [Space], with keys: [String: SymmetricKey], seconds: Double, for caller: Caller, from phone: String? = nil) {
        for (id, key) in keys { open[id] = (key, uptime() + seconds) }
        note("unlocked", caller, "\(spaces.map(\.name).joined(separator: " and ")) for \(Self.duration(seconds))" + (phone.map { ", on \($0)" } ?? ""))
        letGo()
    }

    /// Lets everything waiting go on that need not ask any more.
    private func letGo() {
        dropExpired() // A space may have got another key while the person was asked.
        for w in waiting where !w.settled { w.keys = ready(w.needs, w.kind) }
    }

    /// Whether what a request is for is still as it was asked. A VM's read that asks each time only needs
    /// it to be there.
    private static func stands(_ kind: Kind, in ring: Keyring) -> Bool {
        switch kind {
        case .use(let things): things.allSatisfy(ring.stands)
        case .guest(let things, let asks): things.allSatisfy(asks ? ring.has : ring.stands)
        case .unlock, .change, .once, .permit: true
        }
    }

    // MARK: a VM's requests

    /// A request to sign is for the VM's number of changes now, as long as what allows it that key stands: an `allow` or a
    /// `revoke` of something else, while it waits, doesn't make each of several ask by itself. An approval is never
    /// carried over, as only what waits comes here. With `lock` held.
    private func renewed(_ kind: Kind, for guest: Guest?) -> Kind {
        guard let guest, let line = guest.line, case .guest(_, let asks) = kind, let change = guests.change(of: guest.vm, with: line) else { return kind }
        return .guest([.guestKey(vm: guest.vm, change: change, space: line.space, key: line.key)], asks: asks)
    }

    private static let paused = WardError("Its requests are refused for a while.", .denied)
    private static func revoked(_ vm: String) -> WardError { WardError("\(Guests.who(vm)) was revoked.") }

    /// Lists a VM's request once it is the first of that VM's, and no listed request of any kind has just
    /// ended: it must not take that one's place under a finger on a phone. Gives back when to look again, if
    /// that is known. With `lock` held.
    private func listInTurn(_ w: Waiting) -> Double? {
        guard waiting.first(where: { $0.guest?.vm == w.guest?.vm && !$0.settled }) === w else { return nil }
        let last = waiting.reduce(listedEnded) { $1.listed ? max($0, $1.ended ?? -.infinity) : $0 }, due = last + options.guests.gap
        guard uptime() >= due else { return due }
        w.listed = true
        changed()
        return nil
    }

    /// Notes which of the VMs' requests the person has before them now. A phone that isn't shown one says nothing
    /// of it. With `lock` held.
    private func noteShown() {
        let phones = seen.filter { $0.value.watches > 0 || uptime() - $0.value.watched < 3 }.map { terms(of: $0.key) }, isWatched = self.isWatched
        for w in waiting where w.listed && !w.settled && (isWatched || w.stuck != nil || phones.contains { shown(w, terms: $0) != nil }) { w.guest?.shown = true }
    }

    /// Counts how a VM's request ended, if the person was troubled with it, and has the VM pause where that
    /// is due, its others that wait included. With `lock` held.
    private func settleGuest(_ w: Waiting) {
        guard let g = w.guest, !g.counted else { return }
        g.counted = true
        if g.approved { guests.approved(g.vm, new: g.isNew); return }
        w.kind = renewed(w.kind, for: g)
        // What the person did elsewhere is not the VM's doing: an `allow`, a `revoke`, a change.
        guard g.asked, let failure = w.failure, ![Self.changedSince, Self.erased].contains(failure as? WardError),
              case .guest(let things, _) = w.kind, things.allSatisfy({ $0.guest?.change == guests.changes(of: g.vm) }) else { return }
        let paused = guests.missed(g.vm, refused: failure is Refusal, new: g.isNew)
        guard paused.all || paused.new else { return }
        for other in waiting where other.guest?.vm == g.vm && !other.settled && (paused.all || other.guest?.isNew == true) { other.failure = Self.paused }
        changed()
    }

    private func changed() { version += 1; lock.broadcast() }
    private var isWatched: Bool { watchers > 0 || uptime() - watched < 3 }

    /// What waits and what is open, as soon as that differs from `since`, or after `seconds`. While
    /// something watches (and for a moment between two calls) requests are left for it to show. A
    /// phone does not count: it may be in a pocket, so Touch ID still asks.
    /// `phone` is its device's id, if it is paired, and `idle` how long ago it was last touched.
    func watch(since: Int?, seconds: Double, for pid: Int32, isPhone: Bool = false, phone: String? = nil, idle: Double? = nil) -> Reply.Watched {
        lock.lock()
        if !isPhone { watchers += 1 }
        if let phone {
            if let idle, idle >= 0 { seen[phone, default: Seen()].input = max(seen[phone]?.input ?? -.infinity, uptime() - idle) }
            seen[phone, default: Seen()].watches += 1
            lock.broadcast() // What waits may be shown there now.
        }
        noteShown()
        let deadline = uptime() + min(max(seconds, 0), 60)
        while version == since, uptime() < deadline, pid <= 0 || kill(pid, 0) == 0 { lock.wait(until: Date(timeIntervalSinceNow: 0.5)) }
        if !isPhone { watchers -= 1; watched = uptime() }
        if let phone { seen[phone]?.watches -= 1; seen[phone]?.watched = uptime() }
        let at = version
        lock.unlock()
        return .init(version: at, pending: pending, unlocked: unlocked, spaces: spaces.map(\.name), holds: holds)
    }

    private func expire() { lock.withLock { dropExpired() } }
    private func dropExpired() {
        let now = uptime()
        for (id, held) in open where held.until <= now || ring.space(id: id).map({ $0.check != nil && !Crypto.isKey(held.key, of: $0) }) == true { open[id] = nil; changed() }
        if held.drop(at: now, isCurrent: { id, key in ring.space(id: id).map { $0.check == nil || Crypto.isKey(key, of: $0) } == true }) { changed() }
        refused = refused.filter { $0.value > now }
        offers = offers.filter { $0.value.until > now }
    }

    static func duration(_ s: Double) -> String {
        let n = Int(s.rounded())
        func unit(_ v: Int, _ word: String) -> String { "\(v) \(word)\(v == 1 ? "" : "s")" }
        if n >= 3600 { return n % 3600 < 60 ? unit(n / 3600, "hour") : "\(n / 3600)h \(n % 3600 / 60)m" }
        return n >= 60 ? unit(n / 60, "minute") : unit(n, "second")
    }

    // MARK: the control socket's questions

    public var pending: [Pending] { lock.withLock { waiting.filter { $0.listed && !$0.settled }.map(\.info) } }

    /// Puts a waiting request to Touch ID. It approves nothing by itself.
    public func approve(_ id: String) throws { try settle(id) { $0.chosen = true; $0.stuck?.retry = 0 } }
    public func deny(_ id: String) throws { try settle(id, refuse) }
    /// `terms` are a phone's, if one answers.
    private func settle(_ id: String, terms: Int? = nil, _ change: (Waiting) -> Void) throws {
        try lock.withLock {
            change(try waitingRequest(id, terms: terms))
            lock.broadcast()
        }
    }
    private func waitingRequest(_ id: String, terms: Int? = nil) throws -> Waiting {
        guard let w = waiting.first(where: { $0.info.id == id && $0.listed && !$0.settled }), terms == nil || shown(w, terms: terms!) != nil else {
            throw WardError("Nothing waits with the id \(plain(id, max: 40)).")
        }
        return w
    }

    /// The version that starts once nothing is unlocked or approved, when the app was replaced.
    var update: String? {
        get { lock.withLock { _update } }
        set { lock.withLock { _update = newValue } }
    }
    /// Nothing is unlocked, no approval lasts and nobody waits, VMs aside: one could make requests at will.
    var isIdle: Bool { unlocked.isEmpty && holds.isEmpty && lock.withLock { !waiting.contains { $0.guest == nil && !$0.settled } } }

    /// Seconds each open space has left.
    public var unlocked: [String: Double] {
        lock.withLock {
            dropExpired()
            return Dictionary(open.compactMap { id, held in ring.space(id: id).map { ($0.name, held.until - uptime()) } }) { min($0, $1) }
        }
    }
    /// The approvals that last, which are not among `unlocked`.
    public var holds: [Hold] { lock.withLock { dropExpired(); return list(Array(held.ends.keys)) } }
    /// As a person knows them, with the time each has left. With `lock` held.
    private func list(_ things: [Thing]) -> [Hold] {
        let now = uptime(), ends = held.ends
        let all = things.compactMap { t -> Hold? in
            guard let end = ends[t], let space = ring.space(id: t.space)?.name else { return nil }
            switch t {
            case .key(_, let id):
                guard let name = ring.versions(of: id).first?.item.name else { return nil }
                return Hold(what: "\(space)/\(name)", seconds: end - now, space: space, name: name)
            case .variable(_, let set, let name): return Hold(what: "\(space)/\(set)/\(name)", seconds: end - now, space: space, set: set, name: name)
            case .guest(let vm, _, _, let set, let name):
                return Hold(what: "\(space)/\(set)/\(name)", seconds: end - now, space: space, set: set, name: name, who: Guests.who(vm))
            case .guestKey(let vm, _, _, let key):
                guard let name = ring.sshKey(key, space: t.space)?.item.name else { return nil }
                return Hold(what: "\(space)/\(name)", seconds: end - now, space: space, name: name, who: Guests.who(vm))
            }
        }
        // Two Macs can each have made a space of one name.
        return Dictionary(all.map { ([$0.what, $0.who], $0) }) { $0.seconds < $1.seconds ? $0 : $1 }.values
            .sorted { ($0.space, $0.set ?? "", $0.name, $0.who ?? "") < ($1.space, $1.set ?? "", $1.name, $1.who ?? "") }
    }
    /// One of each name.
    public var spaces: [Space] { lock.withLock { ring.spaces.reduce(into: []) { all, s in if !all.contains(where: { $0.name == s.name }) { all.append(s) } } } }
    private static func names(_ spaces: [Space]) -> [String] { spaces.map(\.name).reduce(into: []) { if !$0.contains($1) { $0.append($1) } } }
    /// A set's variables are all that are in it, also those whose value another set has.
    public var items: [(item: Item, space: String)] {
        lock.withLock {
            ring.items.map { i in
                var item = i
                if i.kind == .env { item.variables = ring.variables(in: i.name, space: i.space) }
                return (item, ring.space(id: i.space)?.name ?? "?")
            }
        }
    }
    /// Without those taken out, which stay in the list itself until it can be vouched for again.
    var devices: [Device] { lock.withLock { ring.present } }
    /// How keeping copies of the keyring goes.
    public var copies: String { lock.withLock { copyProblem } ?? "ok" }

    /// Locks a space, or all of them, and ends the approvals in it.
    public func lockNow(_ name: String?, for caller: Caller) {
        lock.withLock {
            if let name {
                for s in ring.spaces(named: name) { open = open.filter { !$0.key.hasPrefix(s.id) }; held.end { $0.space == s.id } }
            } else { (open, held) = ([:], Holds()) }
            changed()
            note("locked", caller, name ?? "everything")
        }
    }

    /// The caller's own space, when Ward has one for it, then the global one.
    func reach(of caller: Caller) -> [Space] {
        lock.withLock {
            let own = caller.candidates.lazy.map { self.ring.usable($0) }.first { !$0.isEmpty } ?? []
            return (own + ring.usable(Space.global)).reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
        }
    }

    public func unlock(_ name: String?, seconds: Double?, for caller: Caller) throws -> [String] {
        var needs = reach(of: caller)
        if let name { needs = try known(name) + (name == Space.global ? [] : known(Space.global)) }
        let ttl = seconds ?? options.unlock
        guard ttl >= 1, ttl <= Self.longest else { throw WardError("An unlock lasts from a second to \(Self.duration(Self.longest)).") }
        _ = try authorize(needs, for: caller, purpose: "use your secrets", as: .unlock(ttl))
        exchange() // What waited for this to be open.
        return Self.names(needs)
    }

    /// The spaces of a name that this Mac can open: two while another Mac made one as well.
    private func known(_ name: String) throws -> [Space] {
        let (all, usable) = lock.withLock { (ring.spaces(named: name), ring.usable(name)) }
        guard !all.isEmpty else { throw WardError("Ward has no space named \(plain(name, max: 60)).", .notFound) }
        guard !usable.isEmpty else { throw WardError("\(plain(name, max: 60)) was made on another Mac, which has not let this one open it yet. Unlock it there.") }
        return usable
    }

    // MARK: telling phones

    /// What a phone is shown of a request, by what its app says it knows (`Phone.Ask.terms`). Nil is nothing:
    /// then it is not told of it either, and cannot answer it. With `lock` held.
    private func shown(_ w: Waiting, terms: Int) -> Pending? {
        guard !w.here, w.listed, terms >= w.least else { return nil }
        var p = w.info
        switch w.kind {
        // One that could only say that this unlocks the space has it for one read.
        case .guest where terms < 1: (p.once, p.effect) = (true, nil)
        default: break
        }
        return p
    }
    /// What the app on a phone last said it knows. Also from before a restart, for one that is told of requests.
    private func terms(of phone: String) -> Int { heard[phone] ?? pushTo[phone]?.terms ?? 0 }
    /// Every ask of a phone says it. An app that was put back to an older version says nothing, and must not
    /// have the newer one's again after a restart.
    private func hear(_ terms: Int?, from device: Device) {
        lock.withLock {
            let now = max(0, terms ?? 0)
            if self.terms(of: device.id) != now { lock.broadcast() }
            heard[device.id] = now
            guard var to = pushTo[device.id], (to.terms ?? 0) != now else { return }
            to.terms = now == 0 ? nil : now
            try? keepPush(to, for: device) // If that fails, the next ask tries again.
        }
    }

    /// The phone the person uses now, of those that show `w`: its app is in front, and it was touched last,
    /// not long ago.
    private func activePhone(for w: Waiting) -> String? {
        let now = uptime()
        return seen.filter { id, s in
            (s.watches > 0 || now - s.watched < 3) && now - s.input < options.active && ring.present.contains { $0.id == id } && shown(w, terms: terms(of: id)) != nil
        }.max { $0.value.input < $1.value.input }?.key
    }

    /// Tells the phone in use first, as the person may be about to answer there, and the others
    /// later. With none in use, all of them at once. Gives back when to look again, if there is more
    /// to do. With `lock` held.
    private func tellInTurn(_ w: Waiting, left: Double) -> Double? {
        guard !w.told else { return nil }
        let now = uptime()
        if let at = w.toldActive {
            if now < at + options.tellOthers { return at + options.tellOthers }
            tellPhones(w, left: left)
            return nil
        }
        // One that is left before its turn keeps it: the person was there a moment ago.
        if let id = activePhone(for: w) { w.active = (id, w.active?.since ?? now) }
        if let active = w.active {
            if now < active.since + options.tellActive { return active.since + options.tellActive }
            w.toldActive = now
            tellPhones(w, left: left, only: active.id)
            return now + options.tellOthers
        }
        // Not at once for a VM where this Mac can't ask: it could ring a phone at any hour.
        if (w.stuck != nil && w.guest == nil) || now >= w.began + options.tell { tellPhones(w, left: left); return nil }
        return w.began + options.tell
    }

    /// Says on the phones that something waits, or on `only` one of them. Another that waits by then
    /// is seen there as well, so it is not said twice, if that phone is shown it. For one of the person's own,
    /// VMs' requests do not count. With `lock` held.
    private func tellPhones(_ w: Waiting, left: Double, only: String? = nil) {
        if only == nil { w.told = true }
        guard Push.isOn(home) else { return }
        func counts(_ other: Waiting, _ phone: String) -> Bool { !other.settled && (w.guest != nil || other.guest == nil) && shown(other, terms: terms(of: phone)) != nil }
        let phones = ring.present.filter { d in
            d.kind == .phone && pushTo[d.id] != nil && !w.sentTo.contains(d.id) && (only == nil || only == d.id) && shown(w, terms: terms(of: d.id)) != nil
                && !waiting.contains { $0 !== w && counts($0, d.id) && ($0.told || (only != nil && $0.sentTo.contains(d.id))) }
        }
        w.sentTo.formUnion(phones.map(\.id))
        if !phones.isEmpty { w.guest?.shown = true }
        for device in phones {
            // Those that came together get here in any order: it is the first of them that is told of.
            let first = w.guest != nil ? w : waiting.first { counts($0, device.id) } ?? w
            let until = Date(timeIntervalSinceNow: first === w ? left : first.deadline - uptime()), info = first.info
            let to = pushTo[device.id]!
            pushing.async {
                guard let problem = self.tell(device, at: to, info, until: until) else { return }
                self.lock.withLock {
                    self.note("not told", Caller(pid: 0, command: "push"), "\(device.name): \(problem)")
                    // The others need not wait for one that could not be told.
                    if only != nil { w.toldActive = -.infinity; self.lock.broadcast() }
                }
            }
        }
    }

    /// Sends one, and gives back what went wrong.
    private func tell(_ device: Device, at to: Push.Phone, _ what: Pending?, until: Date) -> String? {
        do {
            // One that cannot be sealed is still said to wait.
            let sealed = what.flatMap { try? Push.Notice($0).sealed(for: to) }
            try push(to, what == nil ? .test : .waiting, what?.id ?? "test", until, sealed)
            return nil
        }
        catch is Push.Gone {
            lock.withLock { if pushTo[device.id] == to { try? keepPush(nil, for: device) } }
            return "Apple does not know it any more. Open the app there again."
        } catch { return error.localizedDescription }
    }

    /// With `lock` held. Those of phones no longer paired go as well.
    private func keepPush(_ phone: Push.Phone?, for device: Device) throws {
        var next = pushTo.filter { id, _ in ring.present.contains { $0.id == id } }
        next[device.id] = phone
        guard next != pushTo else { return }
        try Push.save(next, Push.phonesFile(home))
        pushTo = next
    }

    /// Sends a test to every phone that wants to be told. By its name, what went wrong, or nothing.
    func testPush() throws -> [String: String] {
        guard Push.isOn(home) else { throw WardError("Notifications are off on this Mac. Run: ward push on") }
        let phones = lock.withLock { ring.present.compactMap { d in d.kind == .phone ? pushTo[d.id].map { (d, $0) } : nil } }
        return Dictionary(phones.map { ($0.name, tell($0, at: $1, nil, until: Date(timeIntervalSinceNow: 60)) ?? "") }) { $1 }
    }

    // MARK: phones

    func answer(_ ask: Phone.Ask, pid: Int32) throws -> Phone.Answer {
        var a = Phone.Answer()
        let terms = ask.terms ?? 0
        if let known = phone(ask.key) { hear(ask.terms, from: known) }
        if ask.kind == .watch {
            let w = watch(since: ask.since, seconds: ask.seconds ?? 0, for: pid, isPhone: true, phone: phone(ask.key)?.id, idle: ask.idle)
            let mine = lock.withLock { waiting.filter { !$0.settled }.compactMap { shown($0, terms: terms) } }, paired = phone(ask.key) != nil
            a.state = .init(version: w.version, paired: paired, pending: mine, unlocked: w.unlocked, spaces: w.spaces, push: Push.isOn(home), holds: paired ? w.holds : nil)
            return a
        }
        if ask.kind == .pair { try pair(name: ask.name ?? "", key: ask.key ?? Data(), pid: pid); return a }
        guard let device = phone(ask.key) else { throw WardError("This phone is not paired with Ward.") }
        let caller = Caller(pid: pid, command: "ward mobile", agent: device.name)
        switch ask.kind {
        case .offer: a.offer = try offer(to: device, request: ask.request, spaces: ask.spaces, seconds: ask.seconds, terms: terms)
        case .release: try release(ask.offer ?? "", ask.sealed, from: device, caller)
        case .deny:
            try settle(ask.request ?? "", terms: terms, refuse)
        case .lock: if let some = ask.spaces { some.forEach { lockNow($0, for: caller) } } else { lockNow(nil, for: caller) }
        case .push:
            var to: Push.Phone?
            if let token = ask.token {
                to = Push.Phone(token: token, app: ask.app ?? "", sandbox: ask.sandbox ?? false, tag: ask.tag, notices: ask.notices)
                guard to != nil else { throw WardError("That is not where Apple finds an app.") }
                to!.terms = terms > 0 ? terms : nil
            }
            try lock.withLock { try keepPush(to, for: device) }
        case .watch, .pair: break
        }
        return a
    }

    private func phone(_ key: Data?) -> Device? { lock.withLock { ring.devices.first { $0.kind == .phone && $0.publicKey == key && ring.sync?.gone.contains($0.id) != true } } }

    /// Lets a phone unlock every space, once Touch ID here has said so. Both screens show a code, so
    /// that another program's key does not get in under the phone's name.
    private func pair(name wanted: String, key: Data, pid: Int32) throws {
        guard (try? P256.KeyAgreement.PublicKey(x963Representation: key)) != nil else { throw WardError("That is not a phone's key.") }
        writing.lock()
        defer { writing.unlock() }
        if phone(key) != nil { return }
        var next = lock.withLock { ring }
        guard next.devices.filter({ $0.kind == .phone }).count < 10 else { throw WardError("Ten phones are paired already. Remove one with: ward unpair NAME") }
        let base = plain(wanted, max: 40).trimmingCharacters(in: .whitespaces), first = base.isEmpty ? "Phone" : base
        var name = first, n = 2
        while next.devices.contains(where: { $0.name == name }) { name = "\(first) \(n)"; n += 1 }
        let device = Device(id: Crypto.newID(), name: name, kind: .phone, publicKey: key, handle: nil, added: Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded()))
        let code = Phone.code(for: key), caller = Caller(pid: pid, command: "ward mobile", agent: name)
        // One this Mac cannot open yet is given to the phone by the Mac that can.
        let mine = next.spaces.filter { s in next.own.map { s.wraps[$0.id] != nil } ?? false }
        let keys = try authorize(mine, for: caller, purpose: "unlock Ward from now on, if its screen shows \(code)",
                                 saying: "let \(name) unlock Ward from now on. Its screen must show \(code)", onlyHere: true)
        try checkDevices(next, keys)
        next.devices.append(device)
        for i in next.spaces.indices {
            guard let key = keys[next.spaces[i].id] else { continue }
            next.spaces[i].wraps[device.id] = try Crypto.wrap(key, space: next.spaces[i].id, for: device)
            next.spaces[i].check = Crypto.check(key, space: next.spaces[i].id)
        }
        next.devicesTag = try Crypto.devicesTag(next.devices, global: keys[next.space(named: Space.global)!.id]!)
        try commit(next)
        lock.withLock { note("paired", caller, "\(name), \(code)") }
    }

    /// Stops a phone from unlocking. What it holds is of no use without the keyring's part.
    func unpair(_ name: String, for caller: Caller) throws {
        writing.lock()
        defer { writing.unlock() }
        var next = lock.withLock { ring }
        guard let device = next.devices.first(where: { $0.kind == .phone && $0.name == name }) else { throw WardError("No phone named \(plain(name, max: 60)) is paired.") }
        guard let global = next.space(named: Space.global) else { throw WardError("The keyring has no global space.") }
        let keys = try authorize([global], for: caller, purpose: "stop \(device.name) from unlocking Ward")
        try checkDevices(next, keys)
        next.devices.removeAll { $0.id == device.id }
        next.sync?.gone.append(device.id)
        for i in next.spaces.indices { next.spaces[i].wraps[device.id] = nil }
        next.devicesTag = try Crypto.devicesTag(next.devices, global: keys[global.id]!)
        lock.withLock { offers = offers.filter { $0.value.device.id != device.id }; heard[device.id] = nil; try? keepPush(nil, for: device) }
        try commit(next)
        lock.withLock { note("unpaired", caller, device.name) }
    }

    /// The list is about to be vouched for again: it must be the one vouched for last.
    private func checkDevices(_ ring: Keyring, _ keys: [String: SymmetricKey]) throws {
        guard let global = ring.space(named: Space.global), let key = keys[global.id], try Crypto.ownDevicesAreGenuine(ring, global: key) else {
            throw WardError("The list of devices was changed outside Ward, so it was left as it is.")
        }
    }

    private func offer(to device: Device, request: String?, spaces names: [String]?, seconds: Double?, terms: Int) throws -> Phone.Offer {
        let ttl = seconds ?? options.unlock
        guard ttl >= 1, ttl <= Self.longest else { throw WardError("An unlock lasts from a second to \(Self.duration(Self.longest)).") }
        let named = try names.map { try $0.flatMap(known) } ?? lock.withLock { ring.spaces.filter { $0.wraps[device.id] != nil } }
        return try lock.withLock {
            dropExpired()
            let needs = try request.map { try waitingRequest($0, terms: terms).needs } ?? named
            guard !needs.isEmpty, offers.count < 32 else { throw WardError("There is nothing to unlock.") }
            let id = Crypto.newID(), key = P256.KeyAgreement.PrivateKey()
            let locked = try needs.map { s -> Phone.Offer.Locked in
                guard let w = ring.space(id: s.id)?.wraps[device.id] else { throw WardError("\(device.name) cannot open \(s.name).") }
                return .init(id: s.id, name: s.name, wrapped: .init(encapsulated: w.encapsulated, ciphertext: w.ciphertext))
            }
            offers[id] = Offered(key: key, device: device, spaces: needs, request: request, seconds: ttl, until: uptime() + 120, terms: terms)
            return .init(id: id, device: device.id, key: key.publicKey.x963Representation, spaces: locked)
        }
    }

    private func release(_ id: String, _ sealed: Phone.Sealed?, from device: Device, _ caller: Caller) throws {
        try lock.withLock {
            dropExpired()
            guard let offer = offers.removeValue(forKey: id), offer.device.id == device.id, let sealed else { throw WardError("That took too long. Try again.") }
            let got: [String: Data]
            do {
                var r = try HPKE.Recipient(privateKey: offer.key, ciphersuite: Crypto.suite, info: Phone.context(offer: id, device: device.id), encapsulatedKey: sealed.encapsulated)
                got = try JSONDecoder.stable.decode([String: Data].self, from: r.open(sealed.ciphertext))
            } catch { throw WardError("The phone's answer could not be opened.") }
            var keys: [String: SymmetricKey] = [:]
            for s in offer.spaces {
                guard let data = got[s.id], let now = ring.space(id: s.id), Crypto.isKey(SymmetricKey(data: data), of: now) else {
                    throw WardError("The phone's key does not open \(s.name). Pair it again.")
                }
                keys[s.id] = SymmetricKey(data: data)
            }
            // What the app knew when it showed the request, which is what made the offer.
            if let request = offer.request { allow(try waitingRequest(request, terms: offer.terms), with: keys, from: device.name, terms: offer.terms) }
            else { unlock(offer.spaces, with: keys, seconds: offer.seconds, for: caller) }
            changed()
        }
    }

    // MARK: SSH keys

    func sshKeys(for caller: Caller) -> [Item] {
        let reach = reach(of: caller).map(\.id)
        let all = lock.withLock { ring.items.filter { $0.kind == .ssh } }
        return reach.flatMap { id in all.filter { $0.space == id } }
    }

    func sign(_ data: Data, with publicKey: Data, flags: UInt32, for caller: Caller) throws -> Data {
        let before = lock.withLock { ring }
        guard let item = sshKeys(for: caller).first(where: { $0.publicKey == publicKey }), let space = before.space(id: item.space) else {
            throw WardError("Ward has no such key for this space.")
        }
        let purpose = "sign in with \"\(item.name)\" (\(quotable(caller.command, max: 80)))", thing = Thing.key(space: space.id, item: item.id), asks = before.asks(item)
        let given = try authorize([space], for: caller, purpose: purpose, as: asks ? .once : .use([thing]), what: "the SSH key \"\(item.name)\" of \(space.name)", quietly: true)
        // Combined first, as the record may still be sealed with a key that its space no longer has.
        let (now, keys) = try tidy(given)
        let same = now.items.filter { i in i.kind == .ssh && i.publicKey == publicKey && now.space(id: i.space)?.name == space.name }
        guard let found = same.first(where: { $0.id == item.id }) ?? same.first, let home = now.space(id: found.space), let key = keys[home.id],
              asks || !now.asks(found) else { throw Self.changedSince }
        let wire = try opening([thing]) { try Crypto.open(found, space: home, key: key) }
        let signature = try SSHKey(wire: wire).sign(data, flags: flags)
        note("signed", caller, "\(space.name)/\(item.name)")
        return signature
    }

    // MARK: variables

    /// A set's variables for a command, the caller's space over the global one.
    /// With `names`, only those variables, each from the space whose value counts. Whether they are all there
    /// is seen before anyone is asked. `purpose` is what they are for, as in `run "make"`.
    func variables(set name: String, in only: String?, for caller: Caller, purpose: String, once: Bool = false, names asked: [String]? = nil) throws -> [String: String] {
        let wanted = asked?.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        guard wanted?.isEmpty != true else { throw WardError("Say which variables.") } // Not the whole set.
        let mine = reach(of: caller), from = try only.map { try known($0) } ?? mine
        let before = lock.withLock { ring }
        /// What of the set is in a space, by name.
        func names(_ s: Space, _ ring: Keyring) -> [String] { ring.variables(in: name, space: s.id).filter { wanted?.contains($0) ?? true } }
        func spaces(_ found: [(Space, Item)]) -> [Space] { found.map(\.0).reduce(into: []) { all, s in if !all.contains(where: { $0.id == s.id }) { all.append(s) } } }
        let places = spaces(sets(name, with: wanted, in: from, of: before)), gone = wanted?.first { sets(name, with: [$0], in: from, of: before).isEmpty }
        guard gone == nil, !places.isEmpty else { throw missing(gone, of: wanted, set: name, in: only, from, for: caller) }
        // Another space's variables are only given out one time, with the person told whose they are.
        let foreign = from.contains { s in !mine.contains { $0.id == s.id } }
        let things = places.flatMap { s in names(s, before).map { Thing.variable(space: s.id, set: name, name: $0) } }
        // One where the set has nothing left is not needed, unless it has the set ask.
        let needs = things.isEmpty ? places : places.filter { s in !names(s, before).isEmpty || before.asks(set: name, space: s.id) }
        let asks = needs.contains { s in before.asks(set: name, space: s.id) || names(s, before).contains { before.asks($0, in: name, space: s.id) } }
        let paths = needs.reversed().map { "\($0.name)/\(name)" }.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        let different = Set(needs.flatMap { names($0, before) })
        let always = once || foreign || asks || things.isEmpty, kind: Kind = always ? .once : .use(things)
        let given: [String: SymmetricKey], used: String
        if let wanted, wanted.count > 1 {
            // All of them by name, with where they are.
            let lists = paths.map { path in (path, wanted.filter { n in needs.contains { "\($0.name)/\(name)" == path && names($0, before).contains(n) } }.joined(separator: ", ")) }
            let all = Set(lists.map(\.1)).count == 1 ? "\(lists[0].1) of \(paths.joined(separator: " and "))" : lists.map { "\($1) of \($0)" }.joined(separator: " and ")
            // Seen for the longest prompt there can be, so that whether they fit never depends on who asks, on
            // how, or on what is open.
            func text(_ time: String?, _ who: String) -> String? { Self.reason(using: all, for: time, by: who, to: purpose) }
            guard text("59 minutes", "") != nil, let text = text(always ? nil : Self.duration(min(options.unlock, Self.longest)), caller.who) else {
                throw WardError("Those names are too long to show in one prompt, with where they are: \(paths.joined(separator: " and ")). Ask for fewer at a time, or for the whole set.")
            }
            used = all
            given = try authorize(needs, for: caller, purpose: "use \(all) to \(purpose)", as: kind, saying: text, terms: 2)
        } else {
            let what = different.isEmpty ? "the variables" : different.count == 1 ? plain(different.first!, max: 60) : "\(different.count) variables"
            used = paths.joined(separator: ", ")
            given = try authorize(needs, for: caller, purpose: "use \(paths.joined(separator: " and ")) to \(purpose)",
                                  as: kind, what: "\(what) of \(paths.joined(separator: " and "))", to: purpose)
        }

        // Looked up again with other Macs' changes, which can have moved it all to another space of the
        // same name. So what the person was shown is told by names.
        struct Shown: Hashable { let space: String, name: String }
        let shown = Set(places.flatMap { s in names(s, before).map { Shown(space: s.name, name: $0) } })
        let (now, keys) = try tidy(given)
        let found = sets(name, with: wanted, in: Self.names(from).flatMap(now.usable), of: now)
        var out: [String: String] = [:]
        for s in spaces(found) {
            let has = names(s, now)
            guard has.allSatisfy({ shown.contains(Shown(space: s.name, name: $0)) }), has.isEmpty || keys[s.id] != nil,
                  always || !has.contains(where: { now.asks($0, in: name, space: s.id) }) else { throw Self.changedSince }
        }
        for (s, item) in found {
            guard let key = keys[s.id] else { continue } // Nothing of the set is there.
            let values = try opening(things) { try decode(Crypto.open(item, space: s, key: key)) }
            out.merge(values.filter { item.sets(of: $0.key).contains(name) }) { $1 }
        }
        if let wanted { out = out.filter { wanted.contains($0.key) } }
        let lost = wanted?.first { out[$0] == nil }
        guard lost == nil, !out.isEmpty || shown.isEmpty else { throw missing(lost, of: wanted, set: name, in: only, from, for: caller) }
        note("read", caller, "\(used): \(plain(purpose))")
        return out
    }

    /// Opens something with a yes for `things`. Where its keys won't do, the yes is of no more use, and
    /// the next request asks.
    private func opening<T>(_ things: [Thing], _ body: () throws -> T) throws -> T { try opening(where: things.contains, body) }
    private func opening<T>(where things: (Thing) -> Bool, _ body: () throws -> T) throws -> T {
        do { return try body() } catch {
            lock.withLock { if held.end(where: things) { changed() } }
            throw error
        }
    }

    /// What there is, by name: nobody is asked and nothing opened. Narrowed to a space, to a set (whose
    /// variables these then are) and to one name, which must be there.
    func list(_ name: String? = nil, set: String? = nil, space: String? = nil) throws -> [(item: Item, space: String)] {
        let now = lock.withLock { ring }
        let found = items.compactMap { item, place -> (item: Item, space: String)? in
            guard space == nil || place == space, set == nil || (item.kind == .env && item.name == set) else { return nil }
            var item = item
            if item.kind == .ssh { item.always = now.asks(item); return name == nil || item.name == name ? (item, place) : nil }
            if let name {
                guard item.variables.contains(name) else { return nil }
                item.variables = [name]
            }
            item.always = item.always || item.variables.contains { now.asks($0, in: item.name, space: item.space) }
            return (item, place)
        }
        if let name, found.isEmpty {
            let place = [space.map { "in \(plain($0, max: 60))" }, set.map { "in the set \(plain($0, max: 60))" }].compactMap { $0 }.joined(separator: ", ")
            throw WardError("There is nothing named \(plain(name, max: 60))\(place.isEmpty ? "" : " \(place)").", .notFound)
        }
        return found
    }

    /// The sets that the value `set` has for a variable is in.
    func sets(with variable: String, as set: String, space: String) -> [String] {
        lock.withLock { () -> [String] in
            let desk = Desk(next: ring)
            return ring.spaces(named: space).lazy.compactMap { desk.holder(of: variable, in: set, $0) }.first?.sets(of: variable).sorted() ?? []
        }
    }

    /// What has the values of the set of that name in `from`, the one that counts most last; with
    /// `names`, what has any of those. A change from another Mac not combined yet counts too: until it is, that one may be
    /// the last word.
    private func sets(_ name: String, with names: [String]?, in from: [Space], of ring: Keyring) -> [(Space, Item)] {
        from.reversed().flatMap { s in
            ring.items.filter { i in
                guard i.kind == .env, i.space == s.id else { return false }
                let all = [i] + (ring.sync?.others.map(\.item).filter { $0.id == i.id } ?? [])
                if i.name == name, names == nil { return true }
                return all.contains { v in v.variables.contains { (names?.contains($0) ?? true) && v.sets(of: $0).contains(name) } }
            }.sorted { ($0.name == name ? 1 : 0, $0.id) < ($1.name == name ? 1 : 0, $1.id) }.map { (s, $0) }
        }
    }

    /// `one` isn't there, which was asked for as one of `wanted`.
    private func missing(_ one: String?, of wanted: [String]?, set name: String, in only: String?, _ from: [Space], for caller: Caller) -> WardError {
        // A space this Mac cannot open yet may have it: that is not the same as there being none.
        let shut = lock.withLock { () -> String? in
            let names = only.map { [$0] } ?? caller.candidates + [Space.global]
            return ring.spaces.first { s in
                names.contains(s.name) && !from.contains { $0.id == s.id }
                    && ring.items.contains { $0.kind == .env && $0.space == s.id && $0.name == name && (one.map($0.variables.contains) ?? true) }
            }?.name
        }
        if let shut { return WardError("\(plain(shut, max: 60)) was made on another Mac, which has not let this one open it yet. Unlock it there.") }
        let places = Self.names(from).joined(separator: " or ")
        guard let one else { return WardError("There are no variables named \(plain(name, max: 60)) in \(places).", .notFound) }
        let sets = items.filter { i in from.contains { $0.id == i.item.space } && i.item.kind == .env && i.item.variables.contains(one) }.map(\.item.name).sorted()
        var hint = sets.first.map { $0 == "default" ? " It is in no set." : " It is in the set \($0): add --set \($0)" } ?? ""
        if let wanted, wanted.count > 1, let has = sets.first { // Adding that one's set could leave others out.
            let now = lock.withLock { ring }
            let all = Set(now.items.filter { $0.kind == .env }.flatMap { i in i.variables.flatMap(i.sets) }).sorted().filter { set in
                wanted.allSatisfy { n in from.contains { now.variables(in: set, space: $0.id).contains(n) } }
            }
            if all.contains("default") { hint = " They are in no set: leave out --set." }
            else if let set = all.first { hint = " They are in the set \(set): add --set \(set)" }
            else {
                hint = (has == "default" ? " It is in no set." : " It is in the set \(has).")
                    + " What is asked for together has to be in one set: ward update \(wanted.map { plain($0, max: 60) }.joined(separator: " ")) --set NAME"
            }
        }
        return WardError("There is no variable \(plain(one, max: 60)) in \(places)\(name == "default" ? "" : ", set \(plain(name, max: 60))").\(hint)", .notFound)
    }

    private func decode(_ data: Data) throws -> [String: String] { try JSONDecoder.stable.decode([String: String].self, from: data) }

    // MARK: VMs

    /// A sheet of Touch ID's was read in full at this length.
    private static let longestReason = 160

    /// What the person is asked for several variables by name: for so long, or just this once when nil. Only who
    /// asks is ever cut. Nil if that would get no room: a name that is not shown must not be allowed. Counted in
    /// Unicode scalars, as one character can have any number of marks.
    static func reason(using what: String, for time: String?, by who: String, to action: String) -> String? {
        let start = time.map { "open \(what) to your programs for \($0), for " } ?? "use \(what) just this once, for ", end = " to \(action)"
        let room = longestReason - start.unicodeScalars.count - end.unicodeScalars.count, name = plain(who).unicodeScalars
        guard room >= 10 else { return nil }
        return start + (name.count > room ? String(String.UnicodeScalarView(name.prefix(room - 1))) + "…" : String(name)) + end
    }

    /// What the person is asked for a VM's read: for so long, or just this once when nil. What opens comes
    /// first, and the name of the program at the other end, which the asking side can choose, last. That is
    /// cut first, then those of the space and the set. Nil if it is still too long: a prompt never goes out
    /// without all of the VM's name, the variable's or the time.
    static func reason(_ vm: String, reads name: String, of space: String, _ set: String, for time: String?, through program: String) -> String? {
        for (p, s) in [(20, 30), (10, 30), (10, 12)] {
            let place = "\(plain(space, max: s))/\(plain(set, max: s))", by = plain(program, max: p)
            let text = time.map { "open \(name) of \(place) to VM \(vm) for \($0), through \(by)" }
                ?? "use \(name) of \(place) just this once, for VM \(vm), through \(by)"
            if text.count <= longestReason { return text }
        }
        return nil
    }

    /// A variable that a VM asks for, with its space's name and set.
    struct Wanted { let name, space, set: String, isNew: Bool }

    /// What the person is asked for a VM's request that is for something new, for several variables or has a
    /// reason: for so long, or just this once when nil. What opens comes first, what the VM isn't allowed by
    /// name before the rest. Then comes the program, and last the reason, in quotes, as the VM can write
    /// anything there. Only those two are ever cut, the reason first to go: `says` is whether any of it is left.
    /// `purpose` is the same without the time. Nil if the rest doesn't fit with any time there can be: then
    /// nobody may be asked. Counted in Unicode scalars.
    static func reason(_ vm: String, asks wanted: [Wanted], for time: String?, through program: String, saying why: String? = nil) -> (text: String, purpose: String, says: Bool)? {
        let new = wanted.filter(\.isNew), old = wanted.filter { !$0.isNew }, mixed = !new.isEmpty && !old.isEmpty
        let start = new.isEmpty ? "open \(places(old)) to VM \(vm)" : "give VM \(vm) NEW ACCESS to \(places(new))" + (mixed ? "; allowed already: \(places(old))" : "")
        func when(_ time: String?) -> String { (mixed ? "; " : " ") + (time.map { "for \($0)" } ?? "just this once") }
        func count(_ s: String) -> Int { s.unicodeScalars.count }
        let by = ", through ", most = longestReason - count(start) - count(by)
        guard most - max(count(when("59 minutes")), count(when(nil))) >= 10 else { return nil }
        let room = most - count(when(time)), says = (". The VM says: \"", "\""), said = why.map { quotable($0, max: 120, tight: true) } ?? ""
        var end = cut(plain(program, max: .max), max: room)
        if !said.isEmpty {
            let name = quotable(program, max: .max), left = room - count(says.0 + says.1)
            let short = cut(name, max: max(10, left - count(said))), rest = left - count(short)
            if rest >= 10 { end = short + says.0 + cut(said, max: rest) + says.1; return (start + when(time) + by + end, start + by + end, true) }
        }
        return (start + when(time) + by + end, start + by + end, false)
    }
    /// "A, B of web/default and C of global/default". All of it, whatever its length.
    private static func places(_ wanted: [Wanted]) -> String {
        var lists: [(place: String, names: [String])] = []
        for w in wanted {
            let place = "\(plain(w.space, max: .max))/\(plain(w.set, max: .max))"
            if let i = lists.firstIndex(where: { $0.place == place }) { lists[i].names.append(w.name) } else { lists.append((place, [w.name])) }
        }
        return lists.map { "\($0.names.joined(separator: ", ")) of \($0.place)" }.joined(separator: " and ")
    }

    /// Where a name is that a VM isn't allowed, by the spaces that it may ask from. Spaces of one name count as
    /// one: with the name in one that the VM may not ask from, or that this Mac can't open yet, nobody can say
    /// that a later space's is what was meant.
    private static func place(of name: String, asks: [Asking], in ring: Keyring) throws -> (space: Space, set: String, line: Asking) {
        let usable = { (s: Space) in ring.own.map { s.wraps[$0.id] != nil } ?? false }
        for group in names(asks.compactMap { ring.space(id: $0.space) }) {
            let having = ring.spaces(named: group).filter { ring.place(of: name, space: $0.id) != .none }
            guard let space = having.first else { continue }
            guard having.allSatisfy({ s in usable(s) && asks.contains { $0.space == s.id } }) else { throw Nowhere.elsewhere }
            guard having.count == 1, case .set(let set) = ring.place(of: name, space: space.id) else { throw Nowhere.ambiguous }
            return (space, set, asks.first { $0.space == space.id }!)
        }
        throw Nowhere.none
    }
    private enum Nowhere: Error { case none, elsewhere, ambiguous }

    /// The names that a VM may ask for and those it is allowed. Asks nobody, and needs nothing opened. Nil for one
    /// that may not ask.
    func names(for vm: String, on link: Connection) -> [String]? {
        guard let (allowed, asks) = guests.listing(of: vm, on: link) else { return nil }
        return lock.withLock {
            let spaces = asks.compactMap { a in ring.space(id: a.space) }.filter { s in ring.own.map { s.wraps[$0.id] != nil } ?? false }
            return Set(spaces.flatMap { ring.variables(space: $0.id) }.filter(Guests.isVariable) + allowed).sorted()
        }
    }

    /// The values of the variables that a VM asks for, once the person has said so: all or none. Nothing it does
    /// is kept in the keyring.
    func read(_ found: Guests.Found, why: String? = nil, of vm: String, for caller: Caller, isGone: @escaping () -> Bool) throws -> [String: String] {
        struct Part { let name: String, space: Space, set: String, permission: Permission?, line: Asking?, thing: Thing }
        typealias Unread = GuestProtocol.Unread
        let before = lock.withLock { ring }, guest = Guest(vm: vm, isNew: found.isNew, isGone: isGone)
        /// The one that it fails for, where there is one.
        var cause: String?
        do {
            let parts = try found.names.map { n -> Part in
                func thing(_ space: String, _ set: String) -> Thing { .guest(vm: vm, change: found.change, space: space, set: set, name: n) }
                cause = n
                if let p = found.permissions[n] { // It decides, also if its variable is gone.
                    guard let space = before.space(id: p.space), let own = before.own, space.wraps[own.id] != nil, before.has(thing(p.space, p.set)) else {
                        throw WardError("It is not there, or this Mac cannot open it yet.")
                    }
                    return Part(name: n, space: space, set: p.set, permission: p, line: nil, thing: thing(space.id, p.set))
                }
                do {
                    let (space, set, line) = try Self.place(of: n, asks: found.asks, in: before)
                    return Part(name: n, space: space, set: set, permission: nil, line: line, thing: thing(space.id, set))
                } catch Nowhere.ambiguous {
                    guests.count(vm, "blocked", "different values in several sets or spaces", name: n)
                    throw Unread(problem: .ambiguous, name: n)
                } catch {
                    guests.count(vm, "blocked", "not allowed\(error as? Nowhere == .elsewhere ? ", in a second space of that name" : "")", name: n)
                    throw Unread(problem: .notAllowed, name: n)
                }
            }
            cause = nil
            let things = parts.map(\.thing), asks = parts.contains { $0.permission?.always == true || before.asks($0.name, in: $0.set, space: $0.space.id) }
            let time = asks ? nil : Self.duration(min(options.unlock, Self.longest)), by = caller.command
            let asked = Self.reason(vm, asks: parts.map { .init(name: $0.name, space: $0.space.name, set: $0.set, isNew: $0.permission == nil) }, for: time, through: by, saying: why)
            guest.names = parts.map { "\(plain($0.space.name, max: 80))/\($0.set)/\($0.name)" }.joined(separator: ", ")
            guest.why = why.map { quotable($0, max: 120, tight: true) }.flatMap { $0.isEmpty ? nil : ", saying \"\($0)\"" } ?? ""
            let text: String, purpose: String, terms: Int
            if parts.count == 1, !guest.isNew {
                // As it was before a VM could give a reason, which takes no read away and no phone is sent.
                let p = parts[0]
                guard let plainly = Self.reason(vm, reads: p.name, of: p.space.name, p.set, for: time, through: by) else { throw WardError("Its prompt would be too long.") }
                (text, purpose, terms) = (asked?.says == true ? asked!.text : plainly, "read \(p.name) from \(plain(p.space.name, max: 80))/\(p.set), through \(by)", 0)
                guest.purpose = purpose
            } else {
                // Whatever is approved, so that what fits doesn't depend on that.
                guard let asked else {
                    guests.count(vm, "blocked", "too long for a prompt", name: found.names.joined(separator: ", "))
                    throw Unread(problem: .tooLong)
                }
                (text, purpose, terms) = (asked.text, asked.purpose, 2)
                guest.purpose = "read \(guest.names), through \(by)"
            }
            let spaces = parts.map(\.space).reduce(into: [Space]()) { all, s in if !all.contains(where: { $0.id == s.id }) { all.append(s) } }
            let given = try authorize(spaces, for: caller, purpose: purpose, as: .guest(things, asks: asks), saying: text, terms: terms, guest: guest)

            var values: [String: String] = [:], size = 0
            for space in spaces {
                // As a read here would have it, with what other Macs did. That can also bring the key that the
                // permission was made with.
                let (now, keys) = try tidy(given, only: space.id)
                for p in parts where p.space.id == space.id {
                    cause = p.name
                    // Where one fails, a yes that was for all of them is of no use for any.
                    let value = try opening(guest.approved ? things : [p.thing]) { () throws -> String in
                        guard let here = now.space(id: space.id), let key = keys[here.id], now.has(p.thing) else { throw Self.changedSince }
                        guard guest.approved || !now.asks(p.name, in: p.set, space: here.id) else { throw Self.changedSince }
                        guard (p.permission.map { Crypto.isGenuine($0, vm: vm, in: here, keys) } ?? p.line.map { Crypto.isGenuine($0, vm: vm, in: here, keys) } ?? nil) == true else {
                            throw WardError("What allows it was changed outside Ward, or its key is gone. Allow it again.")
                        }
                        var out: [String: String] = [:]
                        for (s, item) in sets(p.set, with: [p.name], in: [here], of: now) {
                            out.merge(try decode(Crypto.open(item, space: s, key: key)).filter { $0.key == p.name && item.sets(of: $0.key).contains(p.set) }) { $1 }
                        }
                        guard let value = out[p.name] else { throw Self.changedSince }
                        return value
                    }
                    size += value.utf8.count
                    if value.utf8.count <= options.guests.value { cause = nil }
                    guard size <= options.guests.value else { throw WardError("\(parts.count == 1 ? "It is" : "They are") too long for a VM.") }
                    values[p.name] = value
                }
            }
            guard guests.still(found, using: Set(parts.filter { $0.line != nil }.map(\.space.id))) else { throw Self.revoked(vm) }
            note("read", caller, "\(guest.names), through \(by)\(guest.asked || guest.approved ? guest.why : "")")
            return values
        } catch let e as Unread { throw e } catch {
            let kind = (error as? WardError)?.kind, isNo = kind == .denied
            // What the person had before them has an entry of its own. A VM can cause the rest at will.
            if guest.asked { note(isNo ? "refused" : "failed", caller, "\(guest.names), through \(caller.command)\(guest.why)" + (isNo ? "" : ": \(error.localizedDescription)")) }
            else {
                guests.count(vm, isNo ? "blocked" : "failed", isNo ? "refused, as it has to pause" : "a read that nobody was asked about", name: cause ?? found.names.joined(separator: ", "))
                if let cause, !guest.approved { throw Unread(problem: .unavailable, name: cause) }
            }
            throw error
        }
    }

    // MARK: a VM's SSH keys

    private static func canOpen(_ space: Space, _ ring: Keyring) -> Bool { ring.own.map { space.wraps[$0.id] != nil } ?? false }

    /// What a VM's agent lists: the keys it is allowed that are there and that this Mac can open. Asks nobody.
    func sshKeys(ofVM vm: String) -> [Item] {
        let lines = guests.keys(of: vm), ring = lock.withLock { self.ring }
        return lines.compactMap { k in ring.space(id: k.space).flatMap { Self.canOpen($0, ring) ? ring.sshKey(k.key, space: k.space)?.item : nil } }
    }

    /// What the person is asked for a VM's signature: for so long, or just this once when nil. The VM's name, the key's
    /// and the time are never cut: nil if they don't fit. The program is first to go, and then the space's name.
    /// Counted in Unicode scalars.
    static func reason(_ vm: String, signsWith key: String, of space: String, for time: String?, through program: String) -> String? {
        let name = quotable(key, max: .max)
        for (p, s) in [(20, 30), (10, 30), (10, 12)] {
            let place = cut(plain(space, max: .max), max: s), by = cut(plain(program, max: .max), max: p)
            let text = time.map { "open the SSH key \"\(name)\" of \(place) to VM \(vm) for \($0), through \(by)" }
                ?? "use the SSH key \"\(name)\" of \(place) just this once, for VM \(vm), through \(by)"
            if text.unicodeScalars.count <= longestReason { return text }
        }
        return nil
    }
    /// Whether that fits whatever the time and the program are, so that it never depends on those.
    private static func fits(key: String, of space: String, for vm: String) -> Bool {
        ["59 minutes", nil].allSatisfy { reason(vm, signsWith: key, of: space, for: $0, through: "0123456789") != nil }
    }

    /// Signs for a VM with a key it is allowed, once the person has said so. Only a yes for this VM and this key lets
    /// the next one go on without asking.
    func sign(_ data: Data, with publicKey: Data, flags: UInt32, ofVM vm: String, on link: Connection, for caller: Caller) throws -> Data {
        guard let (line, change) = guests.findKey(publicKey, of: vm, on: link) else {
            guests.count(vm, "blocked", "an SSH key it is not allowed")
            throw WardError("It is not allowed that key.")
        }
        let before = lock.withLock { ring }, guest = Guest(vm: vm, isNew: false) { link.isHungUp }
        guest.line = line
        var name: String?, isCounted = false
        do {
            guard let space = before.space(id: line.space), Self.canOpen(space, before), let (item, strict) = before.sshKey(publicKey, space: space.id) else {
                throw WardError("It is not there, or this Mac cannot open it yet.")
            }
            name = plain(item.name, max: 80)
            guest.names = "\(plain(space.name, max: 80))/\(name!)"
            let asks = line.always || strict, by = caller.command, purpose = "sign in with \"\(quotable(item.name, max: .max))\" of \(plain(space.name, max: 80)), through \(by)"
            guest.purpose = purpose
            guard Self.fits(key: item.name, of: space.name, for: vm),
                  let text = Self.reason(vm, signsWith: item.name, of: space.name, for: asks ? nil : Self.duration(min(options.unlock, Self.longest)), through: by) else {
                guests.count(vm, "blocked", "too long for a prompt", name: name)
                isCounted = true
                throw WardError("Its prompt would be too long.")
            }
            let thing = Thing.guestKey(vm: vm, change: change, space: space.id, key: publicKey)
            let given = try authorize([space], for: caller, purpose: purpose, as: .guest([thing], asks: asks), saying: text, guest: guest)

            // As a read has it: with what other Macs did, which can also bring the key that the permission was made with.
            let (now, keys) = try tidy(given, only: space.id)
            func isThis(_ t: Thing) -> Bool { if case .guestKey(vm, _, space.id, publicKey) = t { true } else { false } }
            let key = try opening(where: isThis) { () throws -> SSHKey in
                guard let here = now.space(id: space.id), let opens = keys[here.id], let (found, strict) = now.sshKey(publicKey, space: here.id), guest.approved || !strict else { throw Self.changedSince }
                guard Crypto.isGenuine(line, vm: vm, in: here, keys) == true else { throw WardError("What allows it was changed outside Ward, or its key is gone. Allow it again.") }
                let key = try SSHKey(wire: Crypto.open(found, space: here, key: opens))
                guard key.publicKey == publicKey else { throw WardError("\(name!) is not the key that its record says.") }
                return key
            }
            let signature = try key.sign(data, flags: flags)
            guard guests.still(line, of: vm, on: link) else { throw Self.revoked(vm) }
            note("signed", caller, "\(guest.names), through \(by)")
            return signature
        } catch {
            let isNo = (error as? WardError)?.kind == .denied
            // As for a read.
            if guest.asked { note(isNo ? "refused" : "failed", caller, "\(guest.names), through \(caller.command)" + (isNo ? "" : ": \(error.localizedDescription)")) }
            else if !isCounted { guests.count(vm, isNo ? "blocked" : "failed", isNo ? "refused, as it has to pause" : "a signature that nobody was asked about", name: name) }
            throw error
        }
    }

    /// Lets a VM list these SSH keys and ask to sign with them from now on, and makes its agent's socket, once the person
    /// has said so. They are looked for as `ward update` does, in the first of `places` that has them all.
    func allowKeys(_ vm: String, _ names: [String], of places: [String], always: Bool, for caller: Caller) throws {
        try checkName(ofVM: vm, withKeys: true)
        let names = names.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        guard !names.isEmpty else { throw WardError("Say which SSH keys it may use.") }
        let revokes = try guests.begin(vm, .keys)
        defer { guests.ended(vm, .keys) }

        let before = lock.withLock { ring }
        func key(_ n: String, _ s: Space, _ ring: Keyring) -> Item? { ring.items.first { $0.kind == .ssh && $0.space == s.id && $0.name == n } }
        let homes = places.flatMap(before.usable)
        guard let space = homes.first(where: { s in names.allSatisfy { key($0, s, before) != nil } }) else {
            guard let missing = names.first(where: { n in !homes.contains { key(n, $0, before) != nil } }) else { throw WardError("Those are not all in one space. Allow them one space at a time.") }
            if let shut = places.flatMap(before.spaces(named:)).first(where: { !Self.canOpen($0, before) && key(missing, $0, before) != nil }) {
                throw WardError("\(plain(shut.name, max: 60)) was made on another Mac, which has not let this one open it yet. Unlock it there.")
            }
            throw WardError("There is no key named \(plain(missing, max: 60)) in \(places.map { plain($0, max: 80) }.joined(separator: " or ")).", .notFound)
        }
        let wanted = try names.map { n -> (name: String, key: Data, asks: Bool) in
            guard let k = key(n, space, before)?.publicKey, SSHKey.isPublic(k), let same = before.sshKey(k, space: space.id) else { throw WardError("The record of \(plain(n, max: 60)) is damaged.") }
            // It can be there under another name too, which is then the one in the prompt for a signature.
            for n in [n, same.item.name] where !Self.fits(key: n, of: space.name, for: vm) {
                throw WardError("The prompt for a signature with \(plain(n, max: 80)) would be too long to show. Give the VM or the key a shorter name.")
            }
            return (n, k, same.asks)
        }
        let publicKeys = wanted.reduce(into: [Data]()) { if !$0.contains($1.key) { $0.append($1.key) } }
        try guests.checkRoom(forKeys: publicKeys, of: vm)

        func list(_ some: [(name: String, key: Data, asks: Bool)]) -> String { some.map { quotable($0.name, max: .max) }.joined(separator: ", ") }
        let strict = wanted.filter { always || $0.asks }, lasting = wanted.filter { !always && !$0.asks }
        let how = lasting.isEmpty ? "asking each time" : "each for \(Self.duration(min(options.unlock, Self.longest))) per yes"
        let what = lasting.isEmpty || strict.isEmpty ? list(wanted) : "\(list(lasting)); asking each time: \(list(strict))"
        let purpose = "let VM \(vm) USE SSH keys UNTIL REVOKED, \(how), of \(plain(space.name, max: .max)): \(what)"
        // A name that is not shown must not be allowed. Only who asks is ever cut.
        let room = Self.longestReason - (purpose + " (asked by )").unicodeScalars.count
        guard room >= 10 else { throw WardError("Those names are too long to show in one prompt. Allow fewer at a time, or give the VM a shorter name.") }
        let given = try authorize([space], for: caller, purpose: purpose, as: .permit(vm: vm, .keys), saying: "\(purpose) (asked by \(cut(plain(caller.who), max: room)))", terms: 2)
        onPermit()

        // Only what opens proves that a name is this key's: someone could have changed that in the file.
        let (now, keys) = try tidy(given, only: space.id)
        guard let here = now.space(id: space.id), let opens = keys[here.id], here.check == nil || Crypto.isKey(opens, of: here) else { throw Self.changedSince }
        for w in wanted {
            guard let item = key(w.name, here, now), item.publicKey == w.key, now.sshKey(w.key, space: here.id)?.asks == w.asks else { throw Self.changedSince }
            guard try SSHKey(wire: Crypto.open(item, space: here, key: opens)).publicKey == w.key else { throw WardError("\(w.name) is not the key that its record says.") }
        }
        try guests.add(publicKeys.map { k in
            var line = KeyPermission(space: here.id, key: k, always: always)
            line.tag = try Crypto.guestTag(line, vm: vm, key: opens)
            return line
        }, to: vm, since: revokes)
        lock.withLock { if held.end(where: { $0.isOf(vm: vm) }) { changed() } }
        note("allowed", caller, "VM \(vm): SSH keys of \(plain(space.name, max: 80)): \(list(wanted))\(always ? ", asking each time" : "")")
    }

    /// Takes SSH keys away from a VM: by name, in whichever space, or by fingerprint. Asks nobody and waits for nobody:
    /// once it returns, no further signature with them goes out. Says which those were, and what is left.
    @discardableResult func revokeKeys(_ vm: String, _ names: [String], for caller: Caller) throws -> [String] {
        guard !names.isEmpty else { throw WardError("Say which SSH keys.") }
        let before = lock.withLock { ring }
        func isNamed(_ n: String, _ k: KeyPermission) -> Bool { n == SSHKey.fingerprint(k.key) || before.names(ofKey: k.key, space: k.space).contains(n) }
        guard let r = guests.revoke(keys: { k in names.contains { isNamed($0, k) } }, of: vm) else { throw WardError("No VM named \(plain(vm, max: 40)) is allowed anything.", .notFound) }
        _ = end(vm, r, [.keys]) { _, things in things.contains { t in if case .guestKey(_, _, _, let key) = t { r.keys.contains { $0.key == key } } else { false } } }
        func told(_ k: KeyPermission) -> String {
            let space = before.space(id: k.space).map { plain($0.name, max: 80) }
            return [before.sshKey(k.key, space: k.space).map { plain($0.item.name, max: 80) }, space.map { "of \($0)" }, SSHKey.fingerprint(k.key)].compactMap { $0 }.joined(separator: " ")
        }
        if r.all || !r.keys.isEmpty || r.wasWaiting { note("revoked", caller, "VM \(vm)\(r.keys.isEmpty ? ": the SSH keys that were being allowed" : ": SSH key \(r.keys.map(told).joined(separator: ", "))")") }
        try checkSaved(r)
        let notes = r.keys.map { "Taken back: \(told($0))" } + (r.keysLeft.isEmpty ? ["VM \(vm) may use no SSH key now."] : r.keysLeft.map { "VM \(vm) may still use: \(told($0))" })
        let missing = r.wasWaiting ? [] : names.filter { n in !r.keys.contains { isNamed(n, $0) } }
        if !missing.isEmpty {
            throw WardError((["VM \(vm) was not allowed an SSH key \(missing.map { plain($0, max: 80) }.joined(separator: ", ")).\(r.keys.isEmpty ? "" : " The rest is revoked.")"] + notes).joined(separator: "\n"), .notFound)
        }
        return notes
    }

    private func checkName(ofVM vm: String, withKeys: Bool = false) throws {
        guard Guests.isName(vm) else { throw WardError("A VM's name is small letters, digits and dashes, up to 32.") }
        let path = withKeys ? home.guestAgentSocket(vm) : home.guestSocket(vm), room = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
        guard path.utf8.count <= room else { throw WardError("The socket's path would be too long for macOS, which takes \(room) characters: \(path)") }
    }

    /// Lets a VM read variables of one set from now on, and makes its socket, once the person has said so.
    /// Each name replaces what the VM had of that name. They are looked for as `ward update` does, in the
    /// first of `places` that has them all.
    func allowGuest(_ vm: String, _ names: [String], in set: String?, of places: [String], always: Bool, for caller: Caller) throws {
        try checkName(ofVM: vm)
        let names = names.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        guard !names.isEmpty else { throw WardError("Say which variables it may read.") }
        let revokes = try guests.begin(vm, .names)
        defer { guests.ended(vm, .names) }

        let before = lock.withLock { ring }, homes = places.flatMap { (try? known($0)) ?? [] }, within = places.map { plain($0, max: 80) }.joined(separator: " or ")
        func sets(_ s: Space) -> [String] {
            let all = Set(before.items.filter { $0.kind == .env && $0.space == s.id }.flatMap { i in i.variables.flatMap(i.sets) + [i.name] })
            return all.filter { set == nil || $0 == set }.filter { n in Set(names).isSubset(of: before.variables(in: n, space: s.id)) }.sorted()
        }
        guard let (space, found) = homes.lazy.map({ ($0, sets($0)) }).first(where: { !$0.1.isEmpty }) else {
            let missing = names.first { n in !homes.contains { s in before.items.contains { $0.kind == .env && $0.space == s.id && $0.variables.contains(n) && (set == nil || $0.sets(of: n).contains(set!)) } } }
            guard let missing else { throw WardError("Those are not all in one set of one space. Allow them one set at a time.") }
            throw WardError("There is no variable \(plain(missing, max: 60)) in \(within)\(set.map { ", set \(plain($0, max: 60))" } ?? "").", .notFound)
        }
        guard found.count == 1 || found.contains("default") else {
            throw WardError("\(names.count == 1 ? "\(names[0]) is" : "They are") in the sets \(found.joined(separator: " and ")). Say which one with --set.")
        }
        let from = found.contains("default") ? "default" : found[0], list = names.joined(separator: ", "), fewer = "Allow fewer at a time, or give the VM a shorter name."
        // A name that is not shown must not be allowed.
        guard list.count <= 80 else { throw WardError("Those names are too long to show in one prompt. \(fewer)") }
        for n in names where [nil, "59 minutes"].contains(where: { Self.reason(vm, reads: n, of: space.name, from, for: $0, through: "0123456789") == nil }) {
            throw WardError("The prompt for a read of \(n) would be too long to show. Give the VM a shorter name.")
        }
        // A set can have some of them ask each time, or all.
        let strict = names.filter { always || before.asks($0, in: from, space: space.id) }, lasting = names.filter { !strict.contains($0) }
        let how = lasting.isEmpty ? "asking each time" : "each for \(Self.duration(min(options.unlock, Self.longest))) per yes"
        let what = lasting.isEmpty || strict.isEmpty ? list : "\(lasting.joined(separator: ", ")); asking each time: \(strict.joined(separator: ", "))"
        let purpose = "let VM \(vm) read UNTIL REVOKED, \(how), from \(plain(space.name, max: 80))/\(from): \(what)"
        guard let text = [40, 20].lazy.map({ "\(purpose) (asked by \(plain(caller.who, max: $0)))" }).first(where: { $0.count <= Self.longestReason }) else {
            throw WardError("That is too long to show in one prompt. \(fewer)")
        }
        let keys = try authorize([space], for: caller, purpose: purpose, as: .permit(vm: vm, .names), saying: text, terms: 1)
        onPermit()
        let now = lock.withLock { ring }
        guard let key = keys[space.id], let here = now.space(id: space.id), here.check == nil || Crypto.isKey(key, of: here),
              names.allSatisfy({ now.has(.variable(space: space.id, set: from, name: $0)) }) else { throw Self.changedSince }
        try guests.add(names.map { n in
            var p = Permission(space: space.id, set: from, name: n, always: always)
            p.tag = try Crypto.guestTag(p, vm: vm, key: key)
            return p
        }, to: vm, since: revokes)
        lock.withLock { if held.end(where: { $0.isOf(vm: vm) }) { changed() } }
        note("allowed", caller, "VM \(vm): \(plain(space.name, max: 80))/\(from): \(list)\(always ? ", asking each time" : "")")
    }

    /// Whether a variable of a space can be asked for: its prompt has to fit by itself.
    private static func fits(_ name: String, of space: String, _ set: String, for vm: String) -> Bool {
        Guests.isVariable(name) && reason(vm, asks: [.init(name: name, space: space, set: set, isNew: true)], for: nil, through: "") != nil
    }
    /// The variables of a space that are too long to be asked for. Those that there is no telling which of are left out.
    private static func tooLong(in space: Space, for vm: String, _ ring: Keyring) -> [String] {
        ring.variables(space: space.id).filter { n in
            if case .set(let set) = ring.place(of: n, space: space.id) { !fits(n, of: space.name, set, for: vm) } else { false }
        }.sorted()
    }

    /// Lets a VM list and ask for all variables of these spaces from now on, and makes its socket, once the
    /// person has said so. They come after those it may ask from already. It gives no value. Gives back what the
    /// person should know besides.
    func allowSpaces(_ vm: String, _ names: [String], for caller: Caller) throws -> [String] {
        try checkName(ofVM: vm)
        let names = names.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        guard !names.isEmpty else { throw WardError("Say which spaces it may ask from.") }
        let revokes = try guests.begin(vm, .spaces)
        defer { guests.ended(vm, .spaces) }
        // Two Macs can each have made a space of one name: each is allowed by itself.
        let homes = try names.flatMap(known), before = lock.withLock { ring }
        try guests.checkRoom(for: homes.map(\.id), of: vm)
        let list = names.map { plain($0, max: .max) }.joined(separator: ", ")
        func asking(_ list: String) -> String { "let VM \(vm) ask for ANY variable in \(list) and list them, UNTIL REVOKED. Gives no value yet" }
        func room(_ list: String) -> Int { Self.longestReason - (asking(list) + " (asked by )").unicodeScalars.count }
        guard room(list) >= 10 else {
            throw WardError("That is too long to show in one prompt. " + (names.count > 1 && names.allSatisfy { room(plain($0, max: .max)) >= 10 } ? "Allow one space at a time."
                : "Give the VM a shorter name, or allow it the variables by name: ward guest allow \(vm) NAME"))
        }
        var notes: [String] = []
        for s in homes {
            let all = before.variables(space: s.id), long = Self.tooLong(in: s, for: vm, before)
            guard all.isEmpty ? Self.fits(String(repeating: "N", count: 10), of: s.name, "default", for: vm) : long.count < all.count else {
                throw WardError("The prompt for a variable of \(plain(s.name, max: 80)) would be too long to show. Give the VM a shorter name.")
            }
            if !long.isEmpty { notes.append("Too long to ask for from \(plain(s.name, max: 80)): \(long.map { plain($0, max: 200) }.joined(separator: ", ")). Allow the VM those by name, or give it a shorter name.") }
        }
        for n in names where before.spaces(named: n).count > before.usable(n).count {
            notes.append("Another Mac made a space \(plain(n, max: 80)) too, which this one cannot open yet. Once it can, allow \(plain(n, max: 80)) again.")
        }
        let keys = try authorize(homes, for: caller, purpose: asking(list), as: .permit(vm: vm, .spaces), saying: "\(asking(list)) (asked by \(cut(plain(caller.who), max: room(list))))", terms: 2)
        onPermit()
        let now = lock.withLock { ring }
        try guests.add(homes.map { s in
            guard let key = keys[s.id], let here = now.space(id: s.id), here.check == nil || Crypto.isKey(key, of: here) else { throw Self.changedSince }
            var a = Asking(space: s.id)
            a.tag = try Crypto.guestTag(a, vm: vm, key: key)
            return a
        }, to: vm, since: revokes)
        lock.withLock { if held.end(where: { $0.isOf(vm: vm) }) { changed() } }
        note("allowed", caller, "VM \(vm): to ask for anything in \(list)")
        return notes
    }

    /// Takes variables away from a VM, or all it has with its socket. Asks nobody and waits for nobody: once
    /// it returns, nothing more of their values goes out, also of one that it only asked for. Gives back what
    /// the person should know besides.
    @discardableResult func revokeGuest(_ vm: String, _ names: [String]?, for caller: Caller) throws -> [String] {
        guard let r = guests.revoke(names, of: vm) else { throw WardError("No VM named \(plain(vm, max: 40)) is allowed anything.", .notFound) }
        let gone = r.permissions.map(\.name)
        let ended = end(vm, r, names == nil ? [.names, .spaces, .keys] : [.names]) { _, things in things.contains { t in names.map { n in t.guestVariable.map(n.contains) ?? false } ?? true } }
        let asked = (names ?? []).filter { !gone.contains($0) && ended.contains($0) }
        if r.all || !gone.isEmpty || !asked.isEmpty { note("revoked", caller, "VM \(vm)\(r.all ? "" : ": \((gone + asked).joined(separator: ", "))")") }
        try checkSaved(r)
        let before = lock.withLock { ring }, asks = guests.all.first { $0.name == vm }?.asks ?? []
        let again = (names ?? []).filter { n in do { _ = try Self.place(of: n, asks: asks, in: before); return true } catch { return error as? Nowhere == .ambiguous } }
        let notes = again.isEmpty ? r.keys.isEmpty ? [] : ["Nor may it use an SSH key."] : ["VM \(vm) may still ask you for \(again.map { plain($0, max: 60) }.joined(separator: ", ")). To end that too, revoke the space with --space."]
        let missing = (names ?? []).filter { !gone.contains($0) && !asked.contains($0) }
        if !missing.isEmpty {
            throw WardError((["VM \(vm) was not allowed \(missing.map { plain($0, max: 60) }.joined(separator: ", ")).\(gone.isEmpty && asked.isEmpty ? "" : " The rest is revoked.")"] + notes).joined(separator: " "), .notFound)
        }
        return notes
    }

    /// Takes from a VM that it may ask from these spaces, by name, or by id for one that is gone. What it is
    /// allowed by name stays. Asks nobody. Gives back what the person should know besides.
    @discardableResult func revokeSpaces(_ vm: String, _ names: [String], for caller: Caller) throws -> [String] {
        let before = lock.withLock { ring }
        let ids = names.map { n in (name: n, ids: Set(before.spaces(named: n).map(\.id) + (Guests.isID(n) ? [n] : []))) }, all = ids.reduce(into: Set<String>()) { $0.formUnion($1.ids) }
        guard !names.isEmpty else { throw WardError("Say which spaces.") }
        guard let r = guests.revoke(spaces: all, of: vm) else { throw WardError("No VM named \(plain(vm, max: 40)) is allowed anything.", .notFound) }
        _ = end(vm, r, [.spaces]) { guest, _ in guest.isNew }
        let list = { (some: [String]) in some.map { plain($0, max: 80) }.joined(separator: ", ") }
        let missing = r.wasWaiting ? [] : ids.filter { n in !r.asks.contains { n.ids.contains($0.space) } }.map(\.name)
        if missing.count < names.count { note("revoked", caller, "VM \(vm)\(r.all ? "" : ": to ask from \(list(names.filter { !missing.contains($0) }))")") }
        try checkSaved(r)
        var notes: [String] = []
        if !r.left.isEmpty {
            let first = r.left.filter { all.contains($0.space) } + r.left.filter { !all.contains($0.space) }
            let places = Self.places(first.map { p in .init(name: p.name, space: before.space(id: p.space)?.name ?? "?", set: p.set, isNew: false) })
            notes = ["VM \(vm) may still read \(places). To end that too: ward guest revoke \(vm) \(first.map(\.name).joined(separator: " "))"]
        }
        if !missing.isEmpty {
            throw WardError((["VM \(vm) could not ask from \(list(missing)).\(missing.count < names.count ? " The rest is revoked." : "")"] + notes).joined(separator: " "), .notFound)
        }
        return notes
    }

    private func checkSaved(_ r: Guests.Revoked) throws {
        if let problem = r.problem { throw WardError("It is revoked, but that could not be saved, so it will be undone when Ward starts again: \(problem)") }
    }
    /// Ends a VM's approvals, the `allow`s that wait of these kinds, and its requests that `ends` says so of, or all
    /// with the VM gone. Gives back the names that were approved, or asked for by what it ended.
    private func end(_ vm: String, _ r: Guests.Revoked, _ what: [Guests.What], where ends: (Guest, [Thing]) -> Bool) -> Set<String> {
        lock.withLock {
            var names = r.cut.union(held.ends.keys.filter { $0.isOf(vm: vm) }.compactMap(\.guestVariable))
            held.end { $0.isOf(vm: vm) }
            for w in waiting where !w.settled {
                switch w.kind {
                case .permit(vm, let of) where what.contains { $0 == of }: w.failure = Guests.revoked(vm)
                case .guest(let things, _):
                    guard let guest = w.guest, guest.vm == vm, r.all || ends(guest, things) else { continue }
                    names.formUnion(things.compactMap(\.guestVariable))
                    w.failure = Self.revoked(vm)
                default: break
                }
            }
            changed()
            return names
        }
    }

    /// The VMs and what each may read and ask for. Asks nobody.
    var guestList: [Reply.Guest] {
        let all = guests.all
        return lock.withLock {
            dropExpired()
            let ends = held.ends, now = uptime()
            return all.map { g in
                /// The keys of a space that are at hand, with what these of the VM's approvals hold.
                func keys(_ space: String, _ things: [Thing]) -> [String: SymmetricKey] {
                    var keys = open.filter { $0.key == space || $0.key.hasPrefix(space + "#") }.mapValues(\.key)
                    for t in things { keys.merge(held.keys(of: space, for: [t]) ?? [:]) { mine, _ in mine } }
                    return keys
                }
                func state(_ isGenuine: Bool?) -> Reply.Guest.State { switch isGenuine { case true?: .ok; case false?: .notGenuine; case nil: .notChecked } }
                var named: Set<Thing> = []
                let permissions = g.permissions.map { p -> Reply.Guest.Permission in
                    let thing = Thing.guest(vm: g.name, change: g.change, space: p.space, set: p.set, name: p.name), space = ring.space(id: p.space)
                    named.insert(thing)
                    return .init(name: p.name, space: space?.name ?? "?", set: p.set, always: p.always, asks: p.always || ring.asks(p.name, in: p.set, space: p.space),
                                 state: space.map { ring.has(thing) ? state(Crypto.isGenuine(p, vm: g.name, in: $0, keys(p.space, [thing]))) : .missing } ?? .missing, seconds: ends[thing].map { $0 - now })
                }
                var guest = Reply.Guest(name: g.name, socket: g.socket, problem: g.problem, paused: g.paused, permissions: permissions)
                guest.newPaused = g.newPaused
                (guest.agentSocket, guest.agentProblem) = (g.agentSocket, g.agentProblem)
                guest.keys = g.keys.isEmpty ? nil : g.keys.map { k in
                    let thing = Thing.guestKey(vm: g.name, change: g.change, space: k.space, key: k.key), space = ring.space(id: k.space), found = ring.sshKey(k.key, space: k.space)
                    return .init(name: found?.item.name, fingerprint: SSHKey.fingerprint(k.key), space: space?.name ?? "?", always: k.always, asks: k.always || found?.asks == true,
                                 tooLong: found.map { !Self.fits(key: $0.item.name, of: space?.name ?? "?", for: g.name) } ?? false,
                                 state: space.flatMap { s in found == nil ? nil : state(Crypto.isGenuine(k, vm: g.name, in: s, keys(k.space, [thing]))) } ?? .missing, seconds: ends[thing].map { $0 - now })
                }
                guard !g.asks.isEmpty else { return guest }
                // One for all spaces of a name, and one for each that is gone.
                var spaces: [Reply.Guest.Asks] = []
                let approved = ends.keys.filter { $0.isOf(vm: g.name) }
                for a in g.asks {
                    guard let space = ring.space(id: a.space) else { spaces.append(.init(space: a.space, state: .missing)); continue }
                    guard !spaces.contains(where: { $0.space == space.name }) else { continue }
                    let same = ring.spaces(named: space.name), mine = same.compactMap { s in g.asks.first { $0.space == s.id }.map { (s, $0) } }
                    let states = mine.map { state(Crypto.isGenuine($1, vm: g.name, in: $0, keys($0.id, approved))) }
                    let another = same.contains { s in !mine.contains { $0.0.id == s.id } && !ring.variables(space: s.id).isEmpty }
                    let long = Set(mine.flatMap { Self.tooLong(in: $0.0, for: g.name, ring) }).sorted()
                    spaces.append(.init(space: space.name, state: states.contains(.notGenuine) ? .notGenuine : another ? .allowAgain : states.contains(.notChecked) ? .notChecked : .ok,
                                        tooLong: long.isEmpty ? nil : long))
                }
                guest.spaces = spaces
                let others = list(ends.keys.filter { $0.isOf(vm: g.name) && $0.guestVariable != nil && !named.contains($0) })
                guest.approved = others.isEmpty ? nil : others
                return guest
            }
        }
    }

    // MARK: changes

    func addKey(name: String, wire: Data, space: String, always: Bool, for caller: Caller) throws -> Item {
        let key = try SSHKey(wire: wire)
        return try change(name: name, kind: .ssh, space: space, for: caller, purpose: "add the SSH key \"\(name)\" to \(space)") { old, _ in
            guard old == nil else { throw WardError("\(space) has a key named \(name) already.") }
            return (wire, Item(id: Crypto.newID(), space: "", kind: .ssh, name: name, always: always, publicKey: key.publicKey, variables: [], updated: Date()))
        }
    }

    /// Adds variables to a set, made if need be. `always` nil keeps what it was.
    func setVariables(_ values: [String: String], set name: String, space: String, always: Bool?, for caller: Caller) throws -> Item {
        for v in values.keys where v.range(of: "^[A-Za-z_][A-Za-z0-9_]*$", options: .regularExpression) == nil {
            throw WardError("\(plain(v, max: 60)) is not a variable's name.")
        }
        guard !values.isEmpty else { throw WardError("There are no variables to add.") }
        try Self.checkName(name)
        writing.lock()
        defer { writing.unlock() }
        var desk = Desk(next: lock.withLock { ring })
        let homes = desk.next.spaces(named: space)
        /// The other sets that what is set here is in: their value is the same one.
        func others() -> [String] { Set(homes.flatMap { s in values.keys.flatMap { v in desk.holder(of: v, in: name, s)?.sets(of: v) ?? [] } }).subtracting([name]).sorted() }
        let shared = others()
        let once = homes.contains { s in desk.set(name, s)?.always == true || values.keys.contains { desk.next.asks($0, in: name, space: s.id) } }
        let purpose = "change the variables \(space)/\(name)\(shared.isEmpty ? "" : ", also in \(shared.joined(separator: " and "))")"
        let (home, keys) = try enter(space, &desk.next, for: caller, purpose: purpose, once: once)
        desk.keys = keys
        guard others().allSatisfy(shared.contains) else { throw Self.meanwhile }
        let isNew = desk.set(name, home) == nil
        var item = desk.set(name, home) ?? Self.newSet(name, in: home)
        item.always = always ?? item.always
        var mine = values
        for (v, value) in values {
            guard let there = desk.holder(of: v, in: name, home), there.name != name else { continue }
            mine[v] = nil
            try desk.put(there, desk.values(there).merging([v: value]) { $1 }, in: home, setting: [v])
        }
        try desk.put(item, desk.values(item).merging(mine) { $1 }, in: home, setting: Array(mine.keys))
        try commit(desk.next)
        lock.withLock { note(isNew ? "added" : "changed", caller, "\(space)/\(name)") }
        return desk.set(name, home)!
    }

    /// Whether a key or a set asks every time. Making it ask less always asks.
    func setAlways(_ always: Bool, name: String, kind: Item.Kind, space: String, for caller: Caller) throws -> Item {
        let what = "\(kind == .ssh ? "the SSH key" : "the variables") \(space)/\(name)"
        return try change(name: name, kind: kind, space: space, for: caller,
                          purpose: always ? "have \(what) ask EVERY time" : "STOP \(what) asking every time", once: !always) { old, open in
            guard var item = old else { throw WardError("\(what) is gone.") }
            let secret = try open(item)
            item.always = always
            item.updated = Date()
            return (secret, item)
        }
    }

    /// Gives an SSH key another name. Always asks: prompts name the key, so names that something else
    /// could change would have the person allow the wrong one.
    func renameKey(_ name: String, to new: String, space: String, for caller: Caller) throws -> Item {
        try Self.checkName(new)
        let homes = try known(space)
        func has(_ n: String) -> Bool { lock.withLock { ring.items.contains { i in i.kind == .ssh && i.name == n && homes.contains { $0.id == i.space } } } }
        guard has(name) else { throw WardError("There is no key named \(plain(name, max: 60)) in \(plain(space, max: 80)).", .notFound) }
        guard name != new else { throw WardError("That is its name already.") }
        guard !has(new) else { throw WardError("\(space) has a key named \(new) already.") }
        return try change(name: name, kind: .ssh, space: space, for: caller, purpose: "RENAME the SSH key \(space)/\(name) to \(new)", once: true) { old, open in
            guard var item = old else { throw WardError("That key is gone.") }
            let secret = try open(item)
            item.name = new
            item.updated = Date()
            return (secret, item)
        }
    }

    /// Takes one variable out of a set, and the set with its last one.
    func removeVariable(_ variable: String, set name: String, space: String, for caller: Caller) throws {
        writing.lock()
        defer { writing.unlock() }
        let homes = try known(space)
        var desk = Desk(next: lock.withLock { ring })
        func sets() -> [String]? { homes.lazy.compactMap { desk.holder(of: variable, in: name, $0) }.first?.sets(of: variable).sorted() }
        guard let was = sets() else { throw WardError("There is no \(plain(variable, max: 60)) in \(plain(space, max: 80))/\(plain(name, max: 60)).") }
        let (home, keys) = try enter(space, &desk.next, for: caller, purpose: "REMOVE \(variable) from \(was.map { "\(space)/\($0)" }.joined(separator: " and ")) for good", once: true)
        desk.keys = keys
        guard sets() == was, let item = desk.holder(of: variable, in: name, home) else { throw Self.meanwhile }
        try desk.put(item, desk.values(item).filter { $0.key != variable }, in: home)
        desk.clear(home)
        try commit(desk.next)
        lock.withLock { note("removed", caller, "\(variable) from \(was.map { "\(space)/\($0)" }.joined(separator: ", "))") }
    }

    static let changedSince = WardError("That was changed meanwhile. Try again.")
    private static let meanwhile = WardError("Another Mac changed that meanwhile. Try again.")
    private static func newSet(_ name: String, in space: Space, always: Bool = false) -> Item {
        Item(id: Crypto.newID(), space: space.id, kind: .env, name: name, always: always, publicKey: nil, variables: [], updated: Date())
    }

    /// A keyring being changed, with the keys of the spaces it is changed in.
    private struct Desk {
        var next: Keyring
        var keys: [String: SymmetricKey] = [:]

        func set(_ name: String, _ space: Space) -> Item? { next.items.first { $0.kind == .env && $0.space == space.id && $0.name == name } }
        func key(_ name: String, _ space: Space) -> Item? { next.items.first { $0.kind == .ssh && $0.space == space.id && $0.name == name } }
        /// What has the value a set has for a variable: the set itself before one that shares it.
        func holder(of variable: String, in set: String, _ space: Space) -> Item? {
            next.items.filter { $0.kind == .env && $0.space == space.id && $0.variables.contains(variable) && $0.sets(of: variable).contains(set) }
                .min { ($0.name == set ? 0 : 1, $0.id) < ($1.name == set ? 0 : 1, $1.id) }
        }
        func secret(_ item: Item) throws -> Data {
            guard let space = next.space(id: item.space), let key = keys[space.id] else { throw WardError("\(item.name) is locked.") }
            return try Crypto.open(item, space: space, key: key)
        }
        /// A set's as they are stored, whatever else was changed in `item` since. None for one not put down yet.
        func values(_ item: Item) throws -> [String: String] {
            guard let stored = next.items.first(where: { $0.id == item.id }) else { return [:] }
            return try JSONDecoder.stable.decode([String: String].self, from: secret(stored))
        }

        /// Puts a set down with these values, noting for other Macs what is new in it.
        mutating func put(_ item: Item, _ values: [String: String], in space: Space, setting: [String] = []) throws {
            let old = next.items.first { $0.id == item.id }, was = try old.map(self.values) ?? [:]
            var item = item
            item.variables = values.keys.sorted()
            item.also = item.also?.filter { values[$0.key] != nil && !$0.value.isEmpty }
            if item.also?.isEmpty == true { item.also = nil }
            if item.also != nil { next.version = Keyring.newest }
            item.updated = Date()
            let vars = Set(was.keys).union(values.keys).filter { was[$0] != values[$0] || setting.contains($0) }.map { "var:\($0)" }
            let ins = Set((old?.also ?? [:]).keys).union((item.also ?? [:]).keys).filter { old?.also?[$0] != item.also?[$0] }.map { "in:\($0)" }
            try place(item, JSONEncoder.stable.encode(values), in: space, vars + ins + (old?.always != item.always ? ["always"] : []) + (old == nil ? ["name"] : []))
        }
        mutating func place(_ item: Item, _ secret: Data, in space: Space, _ fields: [String]) throws {
            let sealed = try Crypto.seal(secret, into: item, space: space, key: keys[space.id]!)
            next.items.removeAll { $0.id == item.id }
            next.items.append(sealed)
            next.changed(item.id, fields)
        }
        /// Drops the sets of a space that nothing is in any more.
        mutating func clear(_ space: Space) {
            for i in next.items where i.kind == .env && i.space == space.id && next.variables(in: i.name, space: space.id).isEmpty { next.removeItem(i.id) }
        }
    }

    // MARK: moving

    enum Shift {
        /// In another set as well; what was in none leaves the default one.
        case into(String)
        /// Out of a set, and back to the default one from its last.
        case outOf(String)
        /// To another space, with the sets it is in.
        case space(String)
    }

    /// Changes where keys and variables are, all or none. There is only ever one of each: what is in
    /// several sets has one value. Always asks, as it changes who can have them. `names` empty means all
    /// of `set`, which otherwise tells which of several is meant. They come from the first of `places`
    /// that has them. `always` is for the sets they go to; nil keeps what those had, and is refused where
    /// something would stop asking by being put there.
    func shift(_ names: [String], in set: String?, of places: [String], _ how: Shift, always: Bool?, for caller: Caller) throws -> (sets: [Item], space: String) {
        var set = set
        if case .outOf(let s) = how { set = s }
        if case .into(let s) = how {
            try Self.checkName(s)
            guard s != "default" else { throw WardError("Default is for what is in no set. To take one out of a set: ward update NAME --rm-set SET") }
        }
        if case .outOf("default") = how { throw WardError("Default is for what is in no set. To put one in a set: ward update NAME --set SET") }
        writing.lock()
        defer { writing.unlock() }
        var desk = Desk(next: lock.withLock { ring })
        func called(_ n: String) -> String { plain(n, max: 60) }

        /// A variable, the sets it is in, that with its value first, and those it is to be in.
        struct Step: Equatable { var variable: String, was: [String], will: [String] }
        struct Plan: Equatable { var keys: [String] = [], steps: [Step] = [], flags: [String: Bool] = [:], stops = false, starts = false, whole = false }

        func holders(_ v: String, _ s: Space) -> [Item] {
            desk.next.items.filter { $0.kind == .env && $0.space == s.id && $0.variables.contains(v) && (set == nil || $0.sets(of: v).contains(set!)) }
        }
        var moves = false, target: String?
        if case .space(let s) = how { (moves, target) = (true, s) }
        func isKey(_ n: String, _ s: Space) -> Bool { moves && set == nil && desk.key(n, s) != nil }
        let names = names.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        let within = places.map { plain($0, max: 80) }.joined(separator: " or ")
        guard !names.isEmpty || set != nil else { throw WardError("Say what to move.") }
        let homes = places.compactMap { try? known($0).first }
        guard let old = homes.first(where: { s in names.isEmpty ? desk.set(set!, s) != nil : names.allSatisfy { isKey($0, s) || !holders($0, s).isEmpty } }) else {
            guard !names.isEmpty else { throw WardError("There is no set named \(called(set!)) in \(within).", .notFound) }
            guard let gone = names.first(where: { n in !homes.contains { isKey(n, $0) || !holders(n, $0).isEmpty } }) else { throw WardError("Those are not all in one space. Do them one at a time.") }
            if !moves, homes.contains(where: { desk.key(gone, $0) != nil }) { throw WardError("\(called(gone)) is an SSH key, and only variables go in sets.") }
            throw WardError("There is no \(moves ? "key or variable" : "variable") \(called(gone)) in \(within)\(set.map { ", set \(called($0))" } ?? "").", .notFound)
        }
        let to = target ?? old.name
        guard !moves || to != old.name else { throw WardError("\(names.isEmpty ? "That is" : names.map(called).joined(separator: " and ") + (names.count == 1 ? " is" : " are")) in \(called(to)) already.") }

        func plan() throws -> Plan {
            var p = Plan()
            let there = desk.next.spaces(named: to).first
            for n in names.isEmpty ? desk.next.variables(in: set!, space: old.id) : names {
                var found = holders(n, old)
                if isKey(n, old) {
                    guard found.isEmpty else { throw WardError("\(called(n)) is both a key and a variable. For the variable, name its set with --set.") }
                    guard there.flatMap({ desk.key(n, $0) }) == nil else { throw WardError("\(to) has a key named \(n) already.") }
                    p.keys.append(n)
                    continue
                }
                if case .into(let s) = how, let has = desk.holder(of: n, in: s, old) {
                    throw WardError(found.count == 1 && found[0].id == has.id ? "\(n) is in \(s) already." : "\(s) has a \(n) of its own already. Remove one of the two first.")
                }
                if let set, found.count > 1 { found = [desk.holder(of: n, in: set, old)!] }
                guard found.count == 1 else {
                    guard !found.isEmpty else { throw Self.meanwhile }
                    throw WardError("There are \(found.count) different values of \(called(n)), in the sets \(found.map(\.name).sorted().joined(separator: " and ")). Say which one with \(moves ? "--set" : "--from").")
                }
                let was = found[0].sets(of: n)
                var will = was
                switch how {
                case .into(let s): will = was == ["default"] ? [s] : was + [s]
                case .outOf(let s): will.removeAll { $0 == s }; if will.isEmpty { will = ["default"] }
                case .space: break
                }
                if let there, let s = will.first(where: { s in desk.holder(of: n, in: s, there).map { $0.id != found[0].id } ?? false }) {
                    throw WardError("\(to)/\(s) has a \(n) already. Remove one of the two first.")
                }
                p.steps.append(Step(variable: n, was: was, will: will))
            }
            // How each set they go to is to ask.
            for s in Set(p.steps.flatMap(\.will)).sorted() {
                let now = there.flatMap { desk.set(s, $0) }?.always
                let goes: Bool = { switch how { case .into(let x): x == s; case .outOf: false; case .space: true } }()
                // A new set asks as the one in its place did.
                let before = moves ? desk.set(s, old)?.always : p.steps.contains { $0.will == [s] && $0.was == ["default"] } ? desk.set("default", old)?.always : nil
                p.flags[s] = (goes ? always : nil) ?? now ?? before ?? false
                if let now, now != p.flags[s] {
                    if now { p.stops = true } else { p.starts = true; p.whole = !desk.next.variables(in: s, space: there!.id).isEmpty }
                }
            }
            for step in p.steps {
                let asked = desk.next.asks(step.variable, in: step.was[0], space: old.id), will = step.will.contains { p.flags[$0]! }
                if asked, !will {
                    if case .outOf = how {} else if always == nil {
                        throw WardError("\(step.variable) asks every time, and \(to)/\(step.will.last!) doesn't. Add --always to have all of that set ask, or --no-always to have \(step.variable) stop.")
                    }
                    p.stops = true
                }
                if !asked, will { p.starts = true }
            }
            for k in p.keys { if let always, let now = desk.key(k, old)?.always, now != always { if now { p.stops = true } else { p.starts = true } } }
            return p
        }

        let was = try plan(), what = was.keys.map { "the SSH key \($0)" } + was.steps.map(\.variable), list = what.joined(separator: ", ")
        // What becomes of them comes first, as a long prompt is cut short.
        let place: String, purpose: String
        switch how {
        case .into(let s): (place, purpose) = ("put in \(to)/\(s)", "PUT in \(to)/\(s)")
        case .outOf(let s): (place, purpose) = ("taken out of \(to)/\(s)", "TAKE out of \(to)/\(s)")
        case .space: (place, purpose) = ("from \(old.name) to \(to)", "MOVE from \(old.name) to \(to)")
        }
        let asks = was.stops ? ", to STOP asking every time" : was.whole ? ", and have ALL of it ask every time" : was.starts ? ", to ask EVERY time" : ""
        let spaces = try known(old.name)
        let (space, keys) = try enter(to, and: spaces, &desk.next, for: caller, purpose: "\(purpose)\(asks): \(list.count > 80 ? "\(what.count) of them" : list)", once: true)
        desk.keys = keys
        // Another Mac's changes may have come in with that.
        guard try plan() == was else { throw Self.meanwhile }

        for k in was.keys {
            let key = desk.key(k, old)!, secret = try desk.secret(key)
            var moved = key
            (moved.id, moved.space, moved.always, moved.updated) = (Crypto.newID(), space.id, always ?? key.always, Date())
            try desk.place(moved, secret, in: space, ["always", "name"])
            desk.next.removeItem(key.id)
        }
        for step in was.steps {
            let v = step.variable, home = step.will[0], also = Array(step.will.dropFirst())
            var from = desk.holder(of: v, in: step.was[0], old)!
            var values = try desk.values(from)
            if moves || home != from.name {
                guard let value = values.removeValue(forKey: v) else { throw Self.meanwhile }
                try desk.put(from, values, in: old)
                var target = desk.set(home, space) ?? Self.newSet(home, in: space)
                (target.always, target.also) = (was.flags[home]!, (target.also ?? [:]).merging([v: also]) { $1 })
                try desk.put(target, desk.values(target).merging([v: value]) { $1 }, in: space)
            } else {
                from.also = (from.also ?? [:]).merging([v: also]) { $1 }
                try desk.put(from, values, in: old)
            }
        }
        for s in Set(was.steps.flatMap(\.will)) {
            // Put down again, so that another Mac that drops the set meanwhile does not take its `always` along.
            var item = desk.set(s, space) ?? Self.newSet(s, in: space)
            item.always = was.flags[s]!
            try desk.put(item, desk.values(item), in: space)
        }
        desk.clear(old)
        try commit(desk.next)
        lock.withLock { note("moved", caller, "\(list): \(place)") }
        let sets: [String] = { switch how { case .into(let s): [s]; default: Set(was.steps.flatMap(\.will)).sorted() } }()
        return (was.keys.compactMap { desk.key($0, space) } + sets.compactMap { desk.set($0, space) }, to)
    }

    private static func checkName(_ name: String) throws {
        guard name.range(of: "^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$", options: .regularExpression) != nil else {
            throw WardError("A name is letters, digits, dots, dashes and underscores, up to 64.")
        }
    }

    private func change(name: String, kind: Item.Kind, space spaceName: String, for caller: Caller, purpose: String, once: Bool = false,
                        _ body: (Item?, (Item) throws -> Data) throws -> (Data, Item)) throws -> Item {
        try Self.checkName(name)
        writing.lock()
        defer { writing.unlock() }
        var next = lock.withLock { ring }
        let homes = next.spaces(named: spaceName)
        let once = once || next.items.contains { i in homes.contains { $0.id == i.space } && i.kind == kind && i.name == name && i.always }
        let (space, keys) = try enter(spaceName, &next, for: caller, purpose: purpose, once: once)
        let key = keys[space.id]!
        let old = next.items.first { $0.space == space.id && $0.kind == kind && $0.name == name }
        var (secret, item) = try body(old) { try Crypto.open($0, space: space, key: key) }
        item.space = space.id
        // Another Mac's change may have brought one of the new name while this one asked.
        guard item.name == name || !next.items.contains(where: { $0.id != item.id && $0.space == space.id && $0.kind == kind && $0.name == item.name }) else {
            throw WardError("\(space.name) has one named \(item.name) already.")
        }
        item = try Crypto.seal(secret, into: item, space: space, key: key)
        next.items.removeAll { $0.id == item.id }
        next.items.append(item)
        // What changed, for another Mac that changes something else in it meanwhile.
        next.changed(item.id, (old?.always != item.always ? ["always"] : []) + (old?.name != item.name ? ["name"] : []))
        try commit(next)
        lock.withLock {
            if item.name != name { note("renamed", caller, "\(space.name)/\(name) to \(item.name)") }
            else { note(old == nil ? "added" : "changed", caller, "\(space.name)/\(item.name)") }
        }
        return item
    }

    /// Opens a space to change something in it, made if need be, and `others` with it. With `writing` held.
    private func enter(_ name: String, and others: [Space] = [], _ next: inout Keyring, for caller: Caller, purpose: String, once: Bool) throws -> (Space, [String: SymmetricKey]) {
        guard !name.isEmpty, name.count <= 80, plain(name, max: 80) == name else { throw WardError("That space's name cannot be used.") }
        func open(_ first: [Space]) throws -> [String: SymmetricKey] {
            let needs = others.reduce(into: first) { all, s in if !all.contains(where: { $0.id == s.id }) { all.append(s) } }
            let keys = try authorize(needs, for: caller, purpose: purpose, as: once ? .once : .change)
            Sync.resolve(&next, keys: opened(and: keys))
            return keys
        }
        if !next.spaces(named: name).isEmpty {
            let homes = try known(name)
            return (homes[0], try open(homes))
        }
        guard let global = next.space(named: Space.global) else { throw WardError("The keyring has no global space.") }
        var keys = try open([global])
        guard try Crypto.ownDevicesAreGenuine(next, global: keys[global.id]!) else {
            throw WardError("The list of devices was changed outside Ward, so no new space was made.")
        }
        let (space, key) = try Self.newSpace(name, for: next.devices)
        next.spaces.append(space)
        keys[space.id] = key
        return (space, keys)
    }

    /// Always asks: what is removed is gone from the copies as well. A set's variables that are in
    /// another too only leave this one.
    func remove(_ name: String, kind: Item.Kind, space spaceName: String, for caller: Caller) throws {
        writing.lock()
        defer { writing.unlock() }
        let homes = try known(spaceName)
        var desk = Desk(next: lock.withLock { ring })
        func gone() -> [Item] { desk.next.items.filter { i in homes.contains { $0.id == i.space } && i.kind == kind && i.name == name } }
        guard !gone().isEmpty else { throw WardError("There is no \(plain(name, max: 60)) in \(spaceName).") }
        let (home, keys) = try enter(spaceName, &desk.next, for: caller, purpose: "REMOVE \(spaceName)/\(name) for good", once: true)
        desk.keys = keys
        if kind == .env {
            for item in desk.next.items where item.kind == .env && item.space == home.id && item.name != name && item.also?.values.contains(where: { $0.contains(name) }) == true {
                var item = item
                item.also = item.also!.mapValues { $0.filter { $0 != name } }
                try desk.put(item, desk.values(item), in: home)
            }
            for item in gone() { // Its values that another set has too go there.
                let values = try desk.values(item)
                for (v, others) in (item.also ?? [:]).sorted(by: { $0.key < $1.key }) {
                    guard let first = others.first, let value = values[v] else { continue }
                    var target = desk.set(first, home) ?? Self.newSet(first, in: home, always: item.always)
                    target.also = (target.also ?? [:]).merging([v: Array(others.dropFirst())]) { $1 }
                    try desk.put(target, desk.values(target).merging([v: value]) { mine, _ in mine }, in: home)
                }
            }
        }
        for item in gone() { desk.next.removeItem(item.id) }
        try commit(desk.next)
        lock.withLock { note("removed", caller, "\(spaceName)/\(name)") }
    }

    private func commit(_ next: Keyring, tell: Bool = true) throws {
        guard !lock.withLock({ isErased }) else { throw Self.erased }
        try home.save(next)
        let old = lock.withLock { let old = ring; replace(next); return old }
        for c in next.clashes where !old.clashes.contains(c) { note("clash", Caller(pid: 0, command: "sync"), c) }
        copy(next)
        if tell { exchange() }
    }

    /// The only way the keyring in memory changes. In the same step it ends the approvals, and fails the
    /// requests to use something, whose things no longer stand: gone, moved, or asking every time. Also a
    /// request that has its yes and has not gone on yet, and also if the change is undone before the yes.
    /// So every approval and every such request is for what stands. With `lock` held.
    private func replace(_ next: Keyring) {
        ring = next
        held.end { !next.stands($0) }
        for w in waiting where w.failure == nil {
            if isErased { w.failure = Self.erased }
            else if !Self.stands(w.kind, in: next) { w.failure = Self.changedSince }
        }
        changed()
    }

    // MARK: other Macs

    public var syncs: Bool { lock.withLock { ring.sync != nil } }
    /// What stopped a file being used, for the person. Empty when all is well. Answers at once,
    /// though iCloud may not.
    public var syncProblems: [String] { lock.withLock { _syncProblems } }
    /// The same, once what was asked for so far is done.
    func whenSynced() -> [String] { syncing.sync {}; return syncProblems }
    /// Variables two Macs set at once.
    public var clashes: [String] { lock.withLock { ring.clashes } }

    static let noCloud = WardError("This build of Ward cannot use iCloud. Build the app: scripts/build-app.sh")

    /// Lets this Mac's keyring be synced. Other Macs then join it.
    func startSync(for caller: Caller) throws {
        guard let cloud else { throw Self.noCloud }
        try cloud.prepare()
        if syncs { try syncNow(); return } // It was deleted from iCloud, and is wanted back.
        writing.lock()
        defer { writing.unlock() }
        var next = lock.withLock { ring }
        guard next.sync == nil else { return }
        guard let global = next.space(named: Space.global) else { throw WardError("The keyring has no global space.") }
        // Two that each began by themselves could not tell an old copy from a change.
        guard try cloud.fetch().isEmpty else { throw WardError("Another Mac syncs already. Join it from a Mac without a keyring, with: ward sync join") }
        let keys = try authorize([global], for: caller, purpose: "sync your keyring with your other Macs")
        try Sync.start(&next, global: keys[global.id]!)
        try commit(next)
    }

    static let erased = WardError("This Mac was removed from syncing, and its keys were erased.")
    /// With `lock` held.
    private func eraseNow() {
        guard !isErased else { return }
        guests.erase() // First, so that an `allow` with its yes brings none back.
        do { try home.erase() } catch { note("failed", Caller(pid: 0, command: "sync"), "erase: \(error.localizedDescription)"); return }
        (isErased, open, held, offers, pushTo) = (true, [:], Holds(), [:], [:])
        replace(Keyring())
        note("erased", Caller(pid: 0, command: "sync"), "this Mac was removed from syncing")
        onErase()
    }

    struct Removed { let device: Device, own: Bool, items: [(item: Item, space: String)] }

    /// Takes a Mac out: this one, or another by name. It keeps its keys by itself, or erases them,
    /// and everything here gets new ones. Returns what it could open.
    func removeMac(_ name: String?, keep: Bool, for caller: Caller) throws -> Removed {
        guard let cloud else { throw Self.noCloud }
        try syncNow()
        writing.lock()
        defer { writing.unlock() }
        var next = lock.withLock { ring }
        guard let state = next.sync, state.leaving == nil, let own = next.own else { throw WardError("This Mac no longer syncs.") }
        // One that is out already has no keys to count on, though it may still be in the list.
        let macs = next.present.filter { $0.kind == .touchID || $0.kind == .software }
        let found = name.map { n in macs.filter { [n.lowercased(), "touch id on \(n.lowercased())"].contains($0.name.lowercased()) } } ?? [own]
        guard let device = found.first else { throw WardError("No Mac named \(plain(name!, max: 60)) syncs. ward status lists the devices.") }
        guard found.count == 1 else { throw WardError("\(found.count) Macs are named \(plain(name!, max: 60)). Rename one in System Settings and join it again.") }
        let isOwn = device.id == own.id, all = items
        guard macs.count > 1 else {
            guard keep else { throw WardError("This is the only Mac that syncs, so erasing it would leave no keys anywhere. To stop syncing and keep them: ward sync remove --keep") }
            guard let global = next.space(named: Space.global) else { throw WardError("The keyring has no global space.") }
            let keys = try authorize([global], for: caller, purpose: "STOP syncing, and delete what is in iCloud")
            try cloud.remove(Array(cloud.fetch().keys))
            try Sync.leave(&next, keys: keys)
            try commit(next, tell: false)
            lock.withLock { _syncProblems = [] }
            return Removed(device: device, own: true, items: [])
        }
        if let shut = next.spaces.first(where: { $0.wraps[own.id] == nil }) { throw WardError("This Mac cannot open \(shut.name) yet, so it cannot give it a new key. Unlock it on the Mac that made it.") }
        let who = isOwn ? "THIS Mac" : device.name
        let keys = try authorize(next.spaces, for: caller, purpose: "REMOVE \(who) from syncing\(keep ? "" : " and ERASE its keys")")
        Sync.resolve(&next, keys: opened(and: keys))
        try checkDevices(next, keys)
        let mine = next
        try Sync.remove(device, keep: keep, from: &next, keys: keys)
        guard isOwn else {
            try commit(next)
            lock.withLock { note("removed", caller, "\(device.name), \(keep ? "which keeps its keys" : "whose keys are to be erased")") }
            return Removed(device: device, own: false, items: all)
        }
        // The others must have it before anything here goes.
        guard let out = try Sync.publish(&next, over: [:], leaving: own) else { throw WardError("There was nothing to publish.") }
        try cloud.put(out.name, out.data)
        if keep {
            next = mine
            try Sync.leave(&next, keys: keys)
            try commit(next, tell: false)
            lock.withLock { note("removed", caller, "this Mac, which keeps its keys"); _syncProblems = [] }
        } else {
            lock.withLock { eraseNow() }
            guard lock.withLock({ isErased }) else { throw WardError("This Mac no longer syncs, but its keys could not all be deleted. They are in \(home.url.path).") }
        }
        return Removed(device: device, own: true, items: all)
    }

    /// Takes in what other Macs published and publishes what is new here, in the background.
    func exchange() {
        guard let cloud, !lock.withLock({ defer { self.queued = true }; return self.queued }) else { return }
        syncing.async { [weak self] in
            guard let self else { return }
            self.lock.withLock { self.queued = false } // What changes from here on needs another.
            self.exchangeNow(cloud)
        }
    }

    /// The same, and waits for it.
    func syncNow() throws {
        guard cloud != nil else { throw Self.noCloud }
        guard syncs else { throw WardError("This Mac does not sync yet. On your first Mac: ward sync start. On another: ward sync join") }
        exchange()
        _ = whenSynced()
    }


    private func exchangeNow(_ cloud: Cloud) {
        guard lock.withLock({ ring.sync != nil }) else { return }
        do {
            let files = try cloud.fetch()
            var out: (name: String, data: Data)?, taken = Sync.Taken()
            try writing.withLock {
                // What was approved by itself only tells whether a removal is genuine. Combining, letting
                // in and leaving take an unlock.
                let before = lock.withLock { ring }, keys = opened(and: [:])
                let proving = lock.withLock { held.keys }.merging(keys) { $1 }
                var next = before
                // Noted while locked, and now seen to be false: this Mac goes on as before.
                if let removal = next.sync?.leaving, removal.isGenuine(proving, in: next) == false { next.sync!.leaving = nil }
                taken = Sync.take(files, into: &next, keys: keys, proving: proving)
                if let removal = next.sync?.leaving, removal.isGenuine(proving, in: next) == true {
                    guard removal.keep else { return lock.withLock { eraseNow() } }
                    // Its list of devices is vouched for with the global key.
                    if let global = next.space(named: Space.global), keys[global.id] != nil { try Sync.leave(&next, keys: keys) }
                    if next != before { try commit(next, tell: false) }
                    return
                }
                Sync.resolve(&next, keys: keys)
                do { out = try Sync.publish(&next, over: files) } catch { taken.problems.append(error.localizedDescription) }
                // Saved first: a snapshot's number is never used for two.
                if next != before { try commit(next, tell: false) }
            }
            let sync = Caller(pid: 0, command: "sync")
            lock.withLock {
                for name in taken.joined { note("joined", sync, plain(name, max: 80)) }
                for p in taken.problems where !_syncProblems.contains(p) { note("not synced", sync, p) }
                _syncProblems = taken.problems
            }
            if let out { try cloud.put(out.name, out.data) }
            // What a Mac that was taken out had published. This one has what was in it.
            let old = lock.withLock { ring.sync?.gone ?? [] }.map(Sync.file).filter { files[$0] != nil }
            if !old.isEmpty { try cloud.remove(old) }
        } catch { lock.withLock { _syncProblems = [error.localizedDescription] } }
    }

    /// `keys`, and those of the spaces that are open.
    private func opened(and keys: [String: SymmetricKey]) -> [String: SymmetricKey] {
        lock.withLock { dropExpired(); return open.mapValues(\.key).merging(keys) { $1 } }
    }

    /// Combines what two Macs did, now that its space can be opened. Gives the keyring with that done, and
    /// the keys that did it. While a change waits or an exchange runs, which save for themselves, it is a
    /// copy for the one that asks: nothing of it is kept. So it is with `only`, a space's id, which leaves out the
    /// keys of all others: with those of two spaces of one name, the copy would have one's variables in the other.
    private func tidy(_ keys: [String: SymmetricKey], only: String? = nil) throws -> (ring: Keyring, keys: [String: SymmetricKey]) {
        let all = opened(and: keys).filter { id, _ in only == nil || id == only || id.hasPrefix(only! + "#") }, mayKeep = only == nil && writing.try()
        defer { if mayKeep { writing.unlock() } }
        let before = lock.withLock { ring }
        var next = before
        Sync.resolve(&next, keys: all)
        // A Mac that was taken out has nothing to publish, and leaves with an unlock.
        if mayKeep, next != before { try? commit(next, tell: next.sync?.leaving == nil) }
        guard !lock.withLock({ isErased }) else { throw Self.erased }
        return (next, all)
    }

    private func copy(_ ring: Keyring) {
        var problem: String?
        do { try Copies.add(ring, home) } catch { problem = error.localizedDescription }
        lock.withLock { copyProblem = problem }
    }

    // MARK: the log

    public struct Entry: Codable { public var at: Date; public var event: String; public var who: String; public var pid: Int32; public var detail: String }

    private let logging = DispatchQueue(label: "ward.log")
    /// Names and commands, never a secret.
    private func note(_ event: String, _ caller: Caller, _ detail: String) { Self.noting(home, logging)(event, caller, detail) }
    /// What went wrong with Ward itself.
    func say(_ problem: String) { note("failed", Caller(pid: 0, command: "serve"), problem) }
    /// The same for what has no broker.
    private static func noting(_ home: Home, _ logging: DispatchQueue) -> (String, Caller, String) -> Void {
        { event, caller, detail in
            let entry = Entry(at: Date(), event: event, who: caller.who, pid: caller.pid, detail: detail)
            logging.async {
                guard let line = try? JSONEncoder.stable.encode(entry) else { return }
                let fd = Darwin.open(home.log.path, O_WRONLY | O_APPEND | O_CREAT, 0o600)
                guard fd >= 0 else { return }
                let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                try? file.write(contentsOf: line + Data("\n".utf8))
            }
        }
    }

    public func log(last n: Int) -> [Entry] {
        logging.sync {
            let lines = ((try? Data(contentsOf: home.log)) ?? Data()).split(separator: 10).suffix(max(0, n))
            return lines.compactMap { try? JSONDecoder.stable.decode(Entry.self, from: Data($0)) }
        }
    }
}
