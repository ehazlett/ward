import Darwin
import Foundation
import WardCore

let usage = """
Keep SSH keys and environment variables behind Touch ID.

Usage: ward <command> [options]

Keys and variables:
  add FILE [NAME]        Add an SSH key
  set NAME...            Set variables (prompts for each value)
  set --file .env        Import variables from a file
  ls [NAME]              List keys and variables, without values
  get [NAME...]          Print variables with one approval, or all of them
  run -- COMMAND...      Run a command with your variables set
  pub NAME               Print an SSH public key
  rename NAME NEW        Rename an SSH key
  update NAME            Turn --always or --no-always on for a key (--set for variables)
  update NAME... --set S Put variables in a set (--rm-set to take them out)
  mv NAME... --to SPACE  Move keys or variables to another space (--set for a whole set)
  rm NAME                Delete a key or variable

Locking:
  unlock [--for 30m]     Unlock for an hour, or for the time given
  lock                   Lock everything
  status                 Show what is unlocked and what is waiting
  log [N]                Show recent activity
  pending                List waiting requests
  approve ID, deny ID    Answer a waiting request

Sync and backup:
  sync start             Sync this Mac through iCloud
  sync join              Set up a new Mac with your synced keys
  sync                   Sync now
  sync remove [MAC]      Stop syncing a Mac (--keep or --erase its keys)
  backup FOLDER          Save an encrypted backup (--icloud for iCloud Drive)
  backup --check FILE    Test a backup with your recovery code
  recover --from FILE    Restore a backup on a new Mac
  recover                Set up Touch ID again (--from-copy if the keyring is damaged)

Virtual machines:
  guest allow VM NAME... Let a VM read variables, asking you (--always to be asked each time)
  guest allow VM --space SPACE
                         Let a VM list and ask for anything in a space (repeat --space for more)
  guest allow VM --ssh KEY
                         Let a VM use an SSH key, asking you (repeat --ssh for more)
  guest ls               Show VMs, what they may read or use and where they may ask
  guest revoke VM [NAME] Take that back, for some variables or the whole VM (--space to end asking,
                         --ssh KEY for an SSH key)

Phones:
  mobile                 Connect a phone app (run over SSH by the app)
  push [on|off]          Test, enable or disable phone notifications
  unpair NAME            Remove a phone

Setup:
  install                Start Ward at login and set it up
  uninstall              Stop Ward and remove it, keeping your keys
  init                   Create a keyring without installing
  serve                  Run in the foreground (--unlock 1h, --hold 2m, --no-prompt)
  update                 Update Ward to the latest version
  version                Print the version

Options:
  --space NAME           Use a space (default: the current one, or global)
  --global               Use the global space
  --set NAME             Use a named set of variables, such as prod
  --always               Ask for Touch ID on every use (with add, set, update and guest allow)
  --use-unlock           Skip the prompt while unlocked or approved, and print no newline (with get)
  --as TEXT              Say what an automation such as swamp asks for (with get)
  --json                 Print JSON (with ls, get, status and guest ls)

Exit codes for get and ls:
  1 error, 2 bad usage, 3 not found, 4 denied, 5 timed out, 6 could not ask, 7 not running

To use Ward for SSH:
  export SSH_AUTH_SOCK=\(Home().agentSocket)
"""

func fail(_ text: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("ward: \(text)\n".utf8))
    exit(code)
}

/// The arguments: words, and the options each command says it takes.
struct Arguments {
    var words: [String] = [], options: [String: String] = [:], flags: Set<String> = [], command: [String]?
    /// Every space named, in order and once each.
    var places: [String] = []
    /// Every SSH key named with --ssh, in the same way.
    var keys: [String] = []

    init(_ args: [String]) {
        var rest = args[...]
        while let a = rest.popFirst() {
            if a == "--" { command = Array(rest); break }
            switch a {
            case "--space", "--set", "--file", "--for", "--unlock", "--hold", "--since", "--wait", "--from", "--to", "--rm-set", "--check", "--relay", "--as", "--ssh":
                guard let v = rest.popFirst() else { fail("\(a) needs a value.", 2) }
                options[a] = v
                if a == "--space", !places.contains(v) { places.append(v) }
                if a == "--ssh", !keys.contains(v) { keys.append(v) }
            case "-h": flags.insert("--help")
            case "--global", "--always", "--no-always", "--no-prompt", "--from-copy", "--keep", "--erase", "--when-ready", "--use-unlock", "--json", "--icloud", "--help", "--version":
                flags.insert(a)
                if a == "--global", !places.contains(Space.global) { places.append(Space.global) }
            case let a where a.hasPrefix("-") && a.count > 1: fail("There is no option \(a). See: ward help", 2)
            default: words.append(a)
            }
        }
    }
    var space: String? { flags.contains("--global") ? Space.global : options["--space"] }
    func word(_ i: Int, _ what: String) -> String {
        guard i < words.count else { fail("\(what) is missing. See: ward help", 2) }
        return words[i]
    }
    func seconds(_ option: String) -> Double? {
        guard let text = options[option] else { return nil }
        let units: [String: Double] = ["s": 1, "m": 60, "h": 3600], unit = units[String(text.suffix(1))] ?? 0
        guard unit > 0, let n = Double(text.dropLast()), n > 0 else { fail("\(option) is a time such as 90s, 30m or 2h.", 2) }
        return n * unit
    }
}

func hidden(_ prompt: String) -> String {
    guard isatty(STDIN_FILENO) == 1 else { return readLine() ?? "" }
    guard let c = getpass(prompt) else { fail("Nothing was typed.") }
    return String(cString: c)
}

func time(_ s: Double) -> String { s >= 3600 ? "\(Int(s) / 3600)h \(Int(s) % 3600 / 60)m" : s >= 60 ? "\(Int(s) / 60)m" : "\(Int(s))s" }

/// A name as it can be typed in a shell.
func typed(_ name: String) -> String { name.range(of: "^[A-Za-z0-9._@/-]+$", options: .regularExpression) != nil ? name : "'" + name.replacingOccurrences(of: "'", with: "'\\''") + "'" }

func printJSON(_ value: some Encodable) throws {
    let e = JSONEncoder()
    e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    e.dateEncodingStrategy = .iso8601
    print(String(decoding: try e.encode(value), as: UTF8.self))
}

func setUp(_ home: Home) throws {
    let code = try Ward.setUp(home)
    print("""
    Ward is set up in \(home.url.path).

    Your recovery code, shown only now. It opens everything if Touch ID stops working, so keep
    it off this Mac:

        \(code)

    Next, add a key: ward add ~/.ssh/id_ed25519 --global
    """)
}

/// Whether the exit code tells what went wrong. Not for run, whose code is its command's.
var saysWhy = false

func main() throws {
    // For programs, not people, so it is not among the options.
    // "phone" is its name before, which apps still call.
    if ["mobile", "phone"].contains(CommandLine.arguments.dropFirst().first) {
        if CommandLine.arguments.contains("--check") { print(Phone.version) } else { Phone.bridge(Home()) }
        return
    }
    let home = Home(), args = Arguments(Array(CommandLine.arguments.dropFirst()))
    let verb = args.words.first ?? (args.flags.contains("--version") ? "version" : "help")
    if args.flags.contains("--help") || verb == "help" { print(usage); return }
    saysWhy = ["get", "ls"].contains(verb)
    func ask(_ v: Request.Verb, _ fill: (inout Request) -> Void = { _ in }) throws -> Reply {
        var q = Request(v)
        q.space = args.space
        q.set = args.options["--set"]
        fill(&q)
        return try Client(home).ask(q)
    }

    switch verb {
    case "init": try setUp(home)
    case "backup":
        if let file = args.options["--check"] {
            let names = try Ward.check(backup: file, code: hidden("Recovery code: "))
            print("Your recovery code opens all \(names.count) in it\(names.isEmpty ? "." : ": \(names.joined(separator: ", ")).")")
            break
        }
        var folder = args.words.count > 1 ? args.words[1] : ""
        if args.flags.contains("--icloud") {
            guard folder.isEmpty else { fail("Give a folder or --icloud, not both.", 2) }
            guard let drive = Ward.iCloud else { fail("iCloud Drive is not turned on for this Mac.") }
            folder = drive + "/Ward"
            try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        }
        guard !folder.isEmpty else { fail("Say where, as in: ward backup /Volumes/USB, or: ward backup --icloud", 2) }
        let made = try Ward.backUp(home, to: folder)
        print("Backed up \(made.items) to \(made.path)")
        if made.sameDisk { print("That is on the same disk as Ward: copy it off this Mac.") }
        print("It opens with your recovery code, so keep the two apart. To try that: ward backup --check FILE")
    case "recover":
        if let file = args.options["--from"] {
            try Ward.recover(home, code: hidden("Recovery code: "), backup: file)
            print("Everything is back, and Touch ID on this Mac can unlock it. Next, if you have not: ward install")
            break
        }
        try Ward.recover(home, code: hidden("Recovery code: "), from: args.flags.contains("--from-copy") ? .copy : .keyring)
        print("Touch ID on this Mac can unlock Ward again. Next: ward serve")
    case "sync":
        switch args.words.dropFirst().first {
        case "join":
            Ward.enterApp()
            try Ward.joinSync(home) { hidden("Recovery code: ") }
            print("This Mac has your keys, and Touch ID here can unlock them. Next, if you have not: ward install")
        case "remove":
            let mac = args.words.count > 2 ? args.words.dropFirst(2).joined(separator: " ") : nil
            var keep = args.flags.contains("--keep")
            guard !(keep && args.flags.contains("--erase")) else { fail("Give --keep or --erase, not both.", 2) }
            if !keep, !args.flags.contains("--erase") {
                guard isatty(STDIN_FILENO) == 1 else { fail("Say --keep, for it to keep its keys, or --erase.", 2) }
                print("Should \(mac ?? "this Mac") keep its own copy of your keys, which no longer syncs?\nIf not, they are erased there. For a lost Mac, say no. [y/n] ", terminator: "")
                switch readLine()?.lowercased() { case "y", "yes": keep = true; case "n", "no": break; default: fail("Nothing was changed.") }
            }
            let r = try ask(.removeMac) { $0.name = mac; $0.keep = keep }, gone = r.removed!
            if gone.own { print(keep ? "This Mac no longer syncs, and keeps its keys." : "This Mac no longer syncs, and its keys are erased."); break }
            print("\(gone.mac) no longer syncs. What you add or change from now on, it cannot open.")
            if !gone.problems.isEmpty { print("It may not have reached iCloud yet; Ward keeps trying: \(gone.problems.joined(separator: " "))") }
            guard !keep else { break }
            print("It erases its keys when Ward there is next online and something is approved or unlocked there.\n\nIf it is lost or stolen, also remove it from your Apple Account, and replace these where they are\nused, since it had them:")
            for i in r.items ?? [] { print("  \(i.space)  \(i.kind == .ssh ? "key \(i.name)" : "\(i.name): \(i.variables.joined(separator: ", "))")") }
        case let sub where sub == nil || sub == "start":
            let said = try ask(sub == nil ? .sync : .startSync).status!.sync ?? []
            print(said.isEmpty ? "In step with iCloud." : said.joined(separator: "\n"))
            if sub == "start" { print("On your other Mac: ward sync join, with your recovery code.") }
        default: fail("It is ward sync, or ward sync start, join or remove.", 2)
        }
    case "serve":
        var o = Broker.Options()
        o.unlock = args.seconds("--unlock") ?? o.unlock
        o.hold = args.seconds("--hold") ?? o.hold
        #if WARD_TESTING
        o.tell = ProcessInfo.processInfo.environment["WARD_TEST_TELL"].flatMap(Double.init) ?? o.tell
        #endif
        o.prompts = !args.flags.contains("--no-prompt")
        try Ward.serve(home, options: o, whenReady: args.flags.contains("--when-ready"))
    case "version":
        print("ward \(Ward.version)")
    case "install":
        try Ward.install(home)
        print("Ward is installed as \(Ward.command), and runs now and at each login.")
        if home.exists { break }
        // The code is for a person's eyes, so it is not printed into a script's or an agent's output.
        guard isatty(STDOUT_FILENO) == 1 else { print("Finish in a terminal with: ward init"); break }
        print("")
        try setUp(home)
    case "uninstall":
        try Ward.uninstall()
        print("Ward is uninstalled. Your secrets are still in \(home.url.path), for if you install it again.")

    case "status":
        let s = try ask(.status).status!
        if args.flags.contains("--json") { return try printJSON(s) }
        print("Space     \(s.space ?? "none found here, so global; --space NAME picks one")")
        for name in s.spaces { print("\(s.unlocked[name] == nil ? "Locked  " : "Unlocked")  \(name)\(s.unlocked[name].map { "  \(time($0)) left" } ?? "")") }
        let holds = s.holds ?? []
        for h in holds where h.set == nil && h.who == nil { print("Approved  \(h.what), \(time(h.seconds)) left") }
        let sets = Dictionary(grouping: holds.filter { $0.set != nil && $0.who == nil }) { [$0.space, $0.set!, time($0.seconds)] }
        for (k, of) in sets.sorted(by: { $0.key.lexicographicallyPrecedes($1.key) }) { print("Approved  \(k[0])/\(k[1]): \(of.map(\.name).joined(separator: ", ")), \(k[2]) left") }
        for h in holds { if let who = h.who { print("Approved  \(who): \(h.what), \(time(h.seconds)) left") } }
        print("Devices   \(s.devices.joined(separator: ", "))")
        if s.copies != "ok" { print("Copies    \(s.copies)") }
        if let sync = s.sync { (sync.isEmpty ? ["ok"] : sync).forEach { print("Sync      \($0)") } }
        if let update = s.update { print("Update    \(update) starts once nothing is unlocked or approved. To do that now: ward lock") }
        for p in try ask(.pending).pending ?? [] { print("Waiting   \(p.id)  \(p.caller.who): \(p.purpose)") }
    case "watch": // For Herdr: what waits and what is open, once it differs from --since.
        try printJSON(ask(.watch) { $0.since = args.options["--since"].flatMap(Int.init); $0.seconds = args.seconds("--wait") }.watched!)
    case "unlock":
        print("Unlocked \(try ask(.unlock) { $0.seconds = args.seconds("--for") }.spaces!.joined(separator: " and ")).")
    case "unpair":
        let name = args.words.dropFirst().joined(separator: " ")
        guard !name.isEmpty else { fail("Say which: ward status lists the devices.", 2) }
        _ = try ask(.unpair) { $0.name = name }
        print("\(name) can no longer unlock Ward. If it is lost, take its key out of ~/.ssh/authorized_keys as well.")
    case "guest":
        let vm = args.words.count > 2 ? args.words[2] : nil, names = Array(args.words.dropFirst(3))
        switch args.words.dropFirst().first {
        case "allow" where !args.keys.isEmpty:
            guard let vm, names.isEmpty, args.options["--set"] == nil else { fail("With --ssh, give only the VM and its keys, as in: ward guest allow dev --ssh github\nVariables are allowed by themselves: ward guest allow dev API_TOKEN", 2) }
            guard args.places.count < 2 else { fail("SSH keys come from one space. Allow them one space at a time.", 2) }
            let always = args.flags.contains("--always"), g = try ask(.allowKeys) { ($0.vm, $0.names, $0.always) = (vm, args.keys, always) }.guests![0], list = args.keys.joined(separator: ", ")
            let strict = args.keys.filter { n in g.keys?.contains { $0.name == n && $0.asks } == true }
            let asks = always ? "Each signature asks you."
                : strict.isEmpty ? "The first signature with each asks you."
                : args.keys.allSatisfy(strict.contains) ? "Each signature asks you, as the key does."
                : "Each signature with \(strict.joined(separator: ", ")) asks you, as the key does. For the others, the first one does."
            print("""
            VM \(vm) may use the SSH key\(args.keys.count == 1 ? "" : "s") \(list) until you revoke it. \(asks)
            Its SSH agent is \(g.agentSocket ?? "not there")
            Bring that into the VM, and set SSH_AUTH_SOCK there to where it is. Then, in the VM: ssh-add -l
            """)
        case "revoke" where !args.keys.isEmpty:
            guard let vm, names.isEmpty, args.places.isEmpty, args.options["--set"] == nil else { fail("With --ssh, give only the VM and its keys, whichever space they are in, as in: ward guest revoke dev --ssh github", 2) }
            for n in try ask(.revokeKeys, { ($0.vm, $0.names) = (vm, args.keys) }).notes ?? [] { print(n) }
        case "allow":
            guard let vm, !names.isEmpty || !args.places.isEmpty else {
                fail("Say which VM and what it may read, as in: ward guest allow dev API_TOKEN\nOr where it may ask for anything, as in: ward guest allow dev --space web\nOr which SSH key it may use, as in: ward guest allow dev --ssh github", 2)
            }
            guard !names.isEmpty else {
                guard !args.flags.contains("--always"), args.options["--set"] == nil else { fail("--always and --set are for variables by name, as in: ward guest allow dev API_TOKEN --always", 2) }
                let r = try ask(.allowSpaces) { ($0.vm, $0.names) = (vm, args.places) }, g = r.guests![0]
                print("""
                VM \(vm) may list the variables in these spaces and ask for any, until you revoke it: \((g.spaces ?? []).map(\.space).joined(separator: ", "))
                It looks for a name in that order. It gets no value without a yes from you.
                Its socket is \(g.socket)
                Bring that into the VM as /run/host/ward.sock, or set WARD_SOCKET there to where it is. Then, in the VM: ward ls
                """)
                for n in r.notes ?? [] { print(n) }
                break
            }
            guard args.places.count < 2 else { fail("Variables by name come from one space. Give one, or leave the names out to let the VM ask for anything in them.", 2) }
            let always = args.flags.contains("--always"), g = try ask(.allowGuest) { ($0.vm, $0.names, $0.always) = (vm, names, always) }.guests![0]
            let strict = names.filter { n in g.permissions.contains { $0.name == n && $0.asks } }
            let asks = always ? "Each read asks you."
                : strict.isEmpty ? "The first read of each asks you."
                : names.allSatisfy(strict.contains) ? "Each read asks you, as its set does."
                : "Each read of \(strict.joined(separator: ", ")) asks you, as its set does. For the others, the first read of each does."
            print("""
            VM \(vm) may read \(names.joined(separator: ", ")) until you revoke it. \(asks)
            Its socket is \(g.socket)
            Bring that into the VM as /run/host/ward.sock, or set WARD_SOCKET there to where it is. Then, in the VM: ward get \(names[0])
            """)
        case "revoke":
            guard let vm else { fail("Say which VM, as in: ward guest revoke dev", 2) }
            if names.isEmpty, !args.places.isEmpty {
                guard args.options["--set"] == nil else { fail("Asking is by space, so leave out --set. For a variable, give its name: ward guest revoke dev API_TOKEN", 2) }
                let r = try ask(.revokeSpaces) { ($0.vm, $0.names) = (vm, args.places) }
                print("VM \(vm) may no longer ask from \(args.places.joined(separator: ", ")).")
                for n in r.notes ?? [] { print(n) }
                break
            }
            let r = try ask(.revokeGuest) { ($0.vm, $0.names) = (vm, names.isEmpty ? nil : names) }
            print(names.isEmpty ? "VM \(vm) may read nothing any more." : "VM \(vm) may no longer read \(names.joined(separator: ", ")).")
            for n in r.notes ?? [] { print(n) }
        case "ls":
            let r = try ask(.guests), guests = r.guests!
            if args.flags.contains("--json") {
                struct Out: Encodable { let guests: [Reply.Guest], problems: [String] }
                return try printJSON(Out(guests: guests, problems: r.problems ?? []))
            }
            for p in r.problems ?? [] { print("Problem: \(p)") }
            if guests.isEmpty { print("No VM may read anything. Allow one with: ward guest allow VM NAME") }
            for g in guests {
                print("\(g.name)  \(g.socket)")
                if let p = g.problem { print("  no socket: \(p)") }
                if let s = g.agentSocket { print("  SSH agent  \(s)") }
                if let p = g.agentProblem { print("  no SSH agent: \(p)") }
                if let s = g.paused { print("  paused, \(time(s)) left: nobody said yes to its last requests") }
                if let s = g.newPaused { print("  paused for what it is not allowed by name, \(time(s)) left") }
                let wide = g.permissions.map(\.name.count).max() ?? 0
                for p in g.permissions {
                    let asks = p.seconds.map { "approved, \(time($0)) left" } ?? (p.always ? "always asks" : p.asks ? "always asks, as its set does" : "asks")
                    print("  \(p.name.padding(toLength: max(wide, p.name.count), withPad: " ", startingAt: 0))  \(p.space)/\(p.set)  \(asks)  \(p.state.rawValue)")
                }
                for k in g.keys ?? [] {
                    guard let name = k.name else {
                        print("  SSH key \(k.fingerprint)  \(k.space)  missing")
                        continue
                    }
                    let asks = k.seconds.map { "approved, \(time($0)) left" } ?? (k.always ? "always asks" : k.asks ? "always asks, as the key does" : "asks")
                    print("  SSH key \(name)  \(k.space)  \(asks)  \(k.state.rawValue)")
                    if k.tooLong { print("    name too long for a prompt, so it can't be used. Give it a shorter one: ward rename \(typed(name)) NEW --space \(typed(k.space))") }
                }
                for s in g.spaces ?? [] {
                    print("  may ask from \(s.space)  \(s.state.rawValue)")
                    if s.state == .allowAgain { print("    another Mac made a space \(s.space) too: ward guest allow \(g.name) --space \(typed(s.space))") }
                    if let long = s.tooLong { print("    too long to ask for: \(long.joined(separator: ", "))") }
                }
                for h in g.approved ?? [] { print("  asked for \(h.what)  approved, \(time(h.seconds)) left") }
            }
        default: fail("It is ward guest allow, ls or revoke.", 2)
        }
    case "push":
        switch args.words.dropFirst().first {
        case "on":
            try Ward.setPush(home, on: true, relay: args.options["--relay"])
            print("Ward can send notifications. Turn them on in the app, under Ward, then try it with: ward push")
        case "off":
            try Ward.setPush(home, on: false)
            print("Ward sends no notifications from this Mac.")
        case nil:
            let told = try ask(.testPush).values!
            if told.isEmpty { print("No phone wants notifications yet. Turn them on in the app, under Ward.") }
            for (name, problem) in told.sorted(by: { $0.key < $1.key }) { print("\(name): \(problem.isEmpty ? "sent" : problem)") }
            if told.values.contains(where: { !$0.isEmpty }) { exit(1) }
        default: fail("It is ward push, or ward push on or off.", 2)
        }
    case "lock":
        _ = try ask(.lock)
        print("Locked\(args.space.map { " \($0)" } ?? "").")
    case "pending":
        for p in try ask(.pending).pending ?? [] { print("\(p.id)  \(p.caller.who): \(p.purpose)\n          pid \(p.caller.pid): \(p.caller.command)") }
    case "approve", "deny":
        _ = try ask(verb == "approve" ? .approve : .deny) { $0.id = args.word(1, "The request's id") }

    case "ls":
        guard args.words.count <= 2 else { fail("Give one name, or none for all of them.", 2) }
        let items = try ask(.list) { $0.name = args.words.count > 1 ? args.words[1] : nil }.items!
        if args.flags.contains("--json") { return try printJSON(items) }
        if items.isEmpty { print(args.space != nil || args.options["--set"] != nil ? "Nothing there." : "Nothing yet. Add a key with: ward add FILE, or a variable with: ward set NAME") }
        let status = try ask(.status).status!
        for space in Set(items.map(\.space)).sorted(by: { ($0 != Space.global ? 1 : 0, $0) < ($1 != Space.global ? 1 : 0, $1) }) {
            print("\(space)\(space == status.space ? " (this space)" : "")  \(status.unlocked[space].map { "unlocked, \(time($0)) left" } ?? "locked")")
            let here = items.filter { $0.space == space }.sorted { ($0.kind == .ssh ? 0 : 1, $0.name) < ($1.kind == .ssh ? 0 : 1, $1.name) }
            let wide = here.flatMap { $0.kind == .ssh ? [$0.name.count] : $0.variables.map(\.count) }.max() ?? 0
            for i in here {
                func note(_ name: String) -> String {
                    if i.always { return "  always asks" }
                    let set = i.kind == .ssh ? nil : i.name
                    return status.holds?.first { $0.who == nil && $0.space == space && $0.set == set && $0.name == name }.map { "  approved, \(time($0.seconds)) left" } ?? ""
                }
                func row(_ kind: String, _ name: String, _ rest: String) {
                    print("  \(kind)  \((name.padding(toLength: max(wide, name.count), withPad: " ", startingAt: 0) + rest))")
                }
                if i.kind == .ssh { row("key", i.name, "  \(i.type ?? "") \(i.fingerprint ?? "")\(note(i.name))") }
                else { for v in i.variables { row("var", v, "\(i.name == "default" ? "" : "  set \(i.name)")\(note(v))") } }
            }
        }
    case "add":
        let file = args.word(1, "The key's file"), name = args.words.count > 2 ? args.words[2] : (file as NSString).lastPathComponent
        let wire = try Ward.readKey(file)
        let i = try ask(.addKey) { $0.name = name; $0.data = wire; $0.always = args.flags.contains("--always") }.items![0]
        print("Added \(i.name) to \(i.space): \(i.type!) \(i.fingerprint!)")
    case "pub":
        let name = args.word(1, "The key's name")
        let found = try ask(.list).items!.filter { $0.kind == .ssh && $0.name == name && (args.space == nil || $0.space == args.space) }
        guard !found.isEmpty else { fail("There is no key named \(name).") }
        for i in found { print("\(i.type!) \(i.publicKey!.base64EncodedString()) \(i.name)") }
    case "set":
        let names = Array(args.words.dropFirst())
        if names.contains(where: { $0.contains("=") }) { fail("Leave the value out: it would stay in your shell's history. ward set NAME asks for it.", 2) }
        var values: [String: String] = [:]
        if let file = args.options["--file"] {
            guard names.isEmpty else { fail("Give names or --file, not both.", 2) }
            values = try Ward.parse(env: String(contentsOfFile: (file as NSString).expandingTildeInPath, encoding: .utf8))
        } else if names.isEmpty {
            fail("Name the variable, as in: ward set API_TOKEN, or give a file: ward set --file .env", 2)
        } else {
            for name in names { // Piped, each value is a line.
                let value = hidden("\(name): ")
                guard !value.isEmpty else { fail("\(name) has no value, so nothing was changed.") }
                values[name] = value
            }
        }
        let i = try ask(.setVariables) { $0.values = values; $0.always = args.flags.contains("--always") ? true : nil }.items![0]
        print("Set \(values.keys.sorted().joined(separator: ", ")) in \(i.space)\(i.name == "default" ? "" : ", set \(i.name)")")
    case "get":
        let names = args.words.dropFirst().reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }, name = names.first, several = names.count > 1
        let quiet = args.flags.contains("--use-unlock"), values = try ask(several ? .showNamed : .show) {
            if several { $0.names = names } else { $0.name = name }
            $0.useUnlock = quiet; $0.label = args.options["--as"]
        }.values!
        if args.flags.contains("--json") { try printJSON(values) }
        else if several {
            // What reads the lines would take a part of a value for the whole, or for another variable.
            if let n = names.first(where: { values[$0]!.contains(where: \.isNewline) }) { fail("The value of \(n) has a line break. Add --json to get them all.") }
            for n in names { print("\(n)=\(values[n]!)") }
        }
        else if let name, quiet { FileHandle.standardOutput.write(Data(values[name]!.utf8)) }
        else if let name { print(values[name]!) } else { for (k, v) in values.sorted(by: { $0.key < $1.key }) { print("\(k)=\(v)") } }
    case "update" where CommandLine.arguments.count == 2: // With nothing after it. Otherwise it is for keys and variables.
        print(try Updater.run())
    case "update":
        let set = args.options["--set"], name = set == nil ? args.word(1, "The key's name") : nil
        let on = args.flags.contains("--always"), off = args.flags.contains("--no-always")
        let names = Array(args.words.dropFirst()), out = args.options["--rm-set"]
        if out != nil || (set != nil && !names.isEmpty) {
            guard !names.isEmpty else { fail("Say which variables, as in: ward update API_TOKEN --rm-set \(out!)", 2) }
            guard out == nil || set == nil else { fail("Give --set or --rm-set, not both.", 2) }
            guard out == nil || !(on || off) else { fail("--always and --no-always go with --set.", 2) }
            guard !(on && off) else { fail("Say --always or --no-always, not both.", 2) }
            let items = try ask(.move) { ($0.names, $0.intoSet, $0.outOfSet, $0.set, $0.always) = (names, set, out, args.options["--from"], on ? true : off ? false : nil) }.items!
            let what = names.joined(separator: ", ")
            if let out { print("Took \(what) out of \(items[0].space)/\(out). Now in: \(items.map(\.name).joined(separator: ", "))") }
            else { print("Put \(what) in \(items[0].space)/\(items[0].name), which \(items[0].always ? "asks every time" : "doesn't ask every time").") }
            break
        }
        guard args.words.count <= (set == nil ? 2 : 1) else { fail("Give one key's name, or --set and a set's.", 2) }
        guard on != off else { fail("Say --always or --no-always, as in: ward update \(name ?? "--set \(set!)") --always", 2) }
        let i = try ask(.update) { $0.name = name; $0.always = on }.items![0]
        if off, i.always { print("That is off for \(i.space)/\(i.name), but it still asks every time: something in it is in a set that does."); break }
        print("\(i.space)/\(i.name) \(i.always ? "asks every time" : "doesn't ask every time").")
    case "mv":
        let names = Array(args.words.dropFirst()), on = args.flags.contains("--always"), off = args.flags.contains("--no-always")
        guard let to = args.options["--to"], !names.isEmpty || args.options["--set"] != nil else { fail("Say what to move and where, as in: ward mv API_TOKEN --to web", 2) }
        guard !(on && off) else { fail("Say --always or --no-always, not both.", 2) }
        for i in try ask(.move, { ($0.names, $0.to, $0.always) = (names, to, on ? true : off ? false : nil) }).items! {
            print("Moved to \(i.space)/\(i.name), which \(i.always ? "asks every time" : "doesn't ask every time").")
        }
    case "rename":
        let name = args.word(1, "The key's name"), new = args.word(2, "Its new name")
        guard args.words.count == 3, args.options["--set"] == nil else { fail("Give an SSH key's name and its new one, as in: ward rename github work", 2) }
        let i = try ask(.rename) { $0.name = name; $0.to = new }.items![0]
        print("Renamed \(i.space)/\(name) to \(i.name).")
    case "rm":
        let name = args.words.count > 1 ? args.words[1] : nil
        guard name != nil || args.options["--set"] != nil else { fail("Say what to remove: ward rm NAME, or a whole set: ward rm --set NAME", 2) }
        _ = try ask(.remove) { $0.name = name }
        print("Removed \(name ?? "the set \(args.options["--set"]!)").")

    case "run":
        guard let command = args.command, let program = command.first else { fail("Put the command after --, as in: ward run -- make deploy", 2) }
        if args.words.count > 1 { fail("Put the command after --, and a set's name after --set.", 2) }
        for (k, v) in try ask(.variables).values! { setenv(k, v, 1) }
        var argv = command.map { strdup($0) } + [nil]
        execvp(program, &argv)
        fail("\(program): \(String(cString: strerror(errno)))", 127)

    case "log":
        let f = DateFormatter()
        f.dateFormat = "MMM d HH:mm:ss"
        for e in try ask(.log, { $0.seconds = args.words.count > 1 ? Double(args.words[1]) : nil }).log! {
            print("\(f.string(from: e.at))  \(e.event.padding(toLength: 9, withPad: " ", startingAt: 0)) \(e.who): \(e.detail)")
        }
    default: fail("There is no command \(verb). See: ward help", 2)
    }
}

do { try main() } catch {
    fail(error.localizedDescription, saysWhy ? (error as? WardError)?.kind.rawValue ?? 1 : 1)
}
