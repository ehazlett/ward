# Using Ward

## Spaces

A space is a named group of keys and variables, usually one per project. Each has its own encryption key, so
unlocking one doesn't open the others. The `global` space holds what you use everywhere.

```sh
ward set API_TOKEN --space web        # creates the space if needed
ward run --space web -- make deploy
```

When you name a space other than the one you're in, Ward asks for Touch ID every time.

With Herdr, Ward uses the space of the terminal you're in, plus `global`. If a variable is in both, the
space's value is used. Git worktrees use their repository's space. Without Herdr, you're in `global`.

## When Ward asks

| You run | One approval covers |
| --- | --- |
| `ssh`, `git` | that SSH key, for an hour |
| `ward get NAME --use-unlock` | that variable of that set, for an hour |
| `ward run`, `ward get --use-unlock` | the variables in the set at that moment, for an hour |
| `ward add`, `ward set`, `ward update --always` | that one change |
| `ward unlock` | everything in the space and in `global`, for an hour |
| `ward get`, and anything that removes, moves, renames or pairs | that one time |

During that hour, any of your programs can use what you approved. Ward doesn't ask for what an unlock covers, except
for the last row, for what has `--always`, and for spaces you aren't in. A variable added to a set makes the next
`ward run` ask again.

To approve several things at once, use a whole set with `ward run` or `ward get --json --use-unlock`, or open everything
with `ward unlock`, such as before adding many keys. `ward status` and `ward ls` show what is approved and for how long,
and `ward lock` ends it.

## Sets

A set is a separate group of variables within a space. You only get it by name:

```sh
ward set API_TOKEN --set prod
ward run --set prod -- make deploy
```

Put variables you already have in a set, or take them out:

```sh
ward update DB_USER DB_PASSWORD --set prod --always
ward update DB_USER --rm-set prod
```

A variable in a set is no longer in the default one, so plain `ward run` doesn't get it. It can be in several
sets: they share one value, so changing it in one changes it in all. It asks every time if any of its sets does.
Out of its last set, it goes back to the default one. `--always` applies to the whole set.

Two sets can still have different values under the same name, if you `ward set` each of them. Use `--from SET` to
say which one you mean. `ward rm NAME` deletes a variable from every set that shares it.

## Moving to another space

```sh
ward mv API_TOKEN github --to web     # variables and SSH keys
ward mv --set prod --to web           # a whole set
```

Variables stay in their sets. Ward makes the space if needed. Changing a variable's sets and moving to another
space always ask for Touch ID.

## Asking every time

Add `--always` to be asked on every use, even while the space is unlocked or the same thing was just approved:

```sh
ward add ~/.ssh/id_ed25519 prod --always
ward update prod --no-always          # change it later
ward update --set prod --always       # for a set of variables
```

## Backups

```sh
ward backup ~/Backups                 # or --icloud
ward backup --check ~/Backups/ward-2026-01-01-120000.json
```

Values are encrypted, but names, public keys and settings are readable. You need the recovery code to restore a
backup, so don't store the two together. To restore on a new Mac, run `ward recover --from FILE`, then
`ward install`.

## Syncing Macs

Run `ward sync start` on your first Mac. On each new one, run `ward sync join` before `ward install`, and enter
your recovery code. After that, unlock the global space on the first Mac so it can accept the new one.

Keep Ward up to date on all of them. Once a variable is in several sets, a Mac with Ward 1.0 stops syncing until you
update it.

Every Mac has a full copy and works offline. If two of them change the same variable at the same time, Ward
keeps one value and tells you which in `ward status`.

To remove a Mac, use its name from `ward status`:

```sh
ward sync remove laptop --keep        # stops syncing, keeps its keys
ward sync remove laptop --erase       # deletes its keys once online and something is approved or unlocked there
```

Removing a Mac changes the encryption keys, so it can't read anything you add later. It may still have what it
had before. **If you lose a Mac, replace the keys and secrets Ward lists**, and remove the Mac from your Apple
Account too.

Sync only works in the signed app that Homebrew installs.

## Scripts

```sh
ward ls NAME --global --set default                  # check that a variable exists; never asks
ward get NAME --global --set default --use-unlock    # print the value; asks unless it is approved or unlocked
ward get --global --set default --use-unlock --json  # print the whole set as {"NAME": "value"}
ward ls --json                                       # list everything, without values
```

Pass the space and set explicitly so your script works the same from any terminal.

- `--as TEXT` names what an automation asks for, such as `--as "Nightly build"`. Prompts, notifications and the log
  then show that in place of "swamp". Ward ignores it from other programs, and when a coding agent is behind it.
- `get` asks for Touch ID on every call unless you add `--use-unlock`. That also drops the trailing newline.
- With `--use-unlock`, each variable asks once in an hour. To be asked once for all of them, read the whole set with
  `--json`, or run `ward unlock` first. If nobody is there to answer, the call fails.
- Sets marked `--always` and spaces you aren't in ask on every call regardless. Reading the whole set at once helps
  there as well.
- Without `--set`, `ls NAME` looks through SSH keys and every set.

`ls --json` returns a list. Variables look like this, where `name` is the set:

```json
{"kind": "env", "space": "global", "name": "default", "variables": ["API_TOKEN"], "always": false, "updated": "2026-01-01T12:00:00Z"}
```

SSH keys have `"kind": "ssh"`, plus `type`, `fingerprint` and `publicKey`. New fields may be added.

`get` and `ls` exit with:

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Any other error |
| 2 | Bad usage |
| 3 | Not found |
| 4 | Denied, or the prompt was dismissed |
| 5 | Timed out |
| 6 | Couldn't ask, or Touch ID failed |
| 7 | Ward isn't running or isn't set up |

Only 3 means the variable doesn't exist. `ward run` exits with your command's code.

## Showing requests in another app

`ward watch --since VERSION --wait 20s` prints JSON when a request comes in, or something is approved, locks or
unlocks. While an app keeps calling it, Ward leaves it to that app to show requests, and `ward approve ID` brings up
Touch ID. If nothing is watching, Ward prompts by itself.

`unlocked` lists whole spaces, and `holds` single approvals. A request with `"effect": "hold"` opens only what its
`purpose` names, for `seconds`. The comments in `Sources/WardCore/Broker.swift` say how to show them.

## Unlocking from a phone

A phone app can unlock Ward and answer requests by running `ward mobile` over SSH. Messages are one line of JSON
each; see `Sources/WardCore/Phone.swift` for the format.

- Pairing needs Touch ID on your Mac, where you check that the code matches the one on your phone.
- Your Mac and phone can both show a request. The first answer counts, and opens the same from either.
- Approving a request on the phone opens only what it names. An app that doesn't know of single approvals yet says that
  the space is unlocked, then shows it as locked, without a lock button. To end the approval, use `ward lock`, or
  unlock and lock the space in the app.
- If Touch ID isn't available, because the screen is locked or the lid is closed, Ward waits two minutes for a
  paired phone.
- To remove a phone, run `ward unpair NAME`. If you lost it, delete its key from `~/.ssh/authorized_keys` as well.

If you turn on notifications in the app, Ward sends one when a request has waited 30 seconds, or at once when Touch ID
can't ask. If you are using the app on one device, that one is notified after 5 seconds instead, and your others 20
seconds later. A device is in use while the app is open there and you touched it or typed in the last 2 minutes.
One notification can stand for several requests: while one waits that you were told of, others that come are not
announced. The app lists them all.

Notifications go through a
relay at `push.nytra.io`, because Apple only accepts them from the app's developer. The relay sees your phone's
push token, a random ID for your Mac and the time. The notification says who asks and for what, sealed so that
only your phone can read it. The relay can't, and can't approve it either. Ward
doesn't contact it unless you turn notifications on. Use `ward push off` to disable them on a Mac, or
`ward push on --relay URL` to use your own relay.
