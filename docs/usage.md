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
| `ward get NAME NAME... --use-unlock` | each of those variables of that set, for an hour |
| `ward run`, `ward get --use-unlock` | the variables in the set at that moment, for an hour |
| `ward add`, `ward set`, `ward update --always` | that one change |
| `ward unlock` | everything in the space and in `global`, for an hour |
| `ward get`, and anything that removes, moves, renames or pairs | that one time |
| `ward guest allow` | a VM may read those variables until you revoke it |
| `ward guest allow VM --space SPACE` | a VM may list and ask for the variables in that space until you revoke it |
| a VM's `ward get NAME...` | those variables, for that VM, for an hour |
| `ward guest allow VM --ssh KEY` | a VM may list that SSH key and ask to sign with it until you revoke it |
| a VM's `ssh`, `git` | that SSH key, for that VM, for an hour |

During that hour, any of your programs can use what you approved. Ward doesn't ask for what an unlock covers, except
for the last six rows, for what has `--always`, and for spaces you aren't in. A variable added to a set makes the next
`ward run` ask again.

To approve several things at once, name the variables with `ward get`, use a whole set with `ward run` or
`ward get --json --use-unlock`, or open everything with `ward unlock`, such as before adding many
keys. `ward status` and `ward ls` show what is approved and for how long, and `ward lock` ends it.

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
ward get A B C --global --set default --use-unlock   # print several as NAME=value lines; asks once for all of them
ward get --global --set default --use-unlock --json  # print the whole set as {"NAME": "value"}
ward ls --json                                       # list everything, without values
```

Pass the space and set explicitly so your script works the same from any terminal.

- `--as TEXT` names what an automation asks for, such as `--as "Nightly build"`. Prompts, notifications and the log
  then show that in place of "swamp". Ward ignores it from other programs, and when a coding agent is behind it.
- `get` asks for Touch ID on every call unless you add `--use-unlock`. That also drops the trailing newline of a
  single variable.
- With `--use-unlock`, each variable asks once in an hour. To be asked once for several, name them in one call, read the
  whole set with `--json`, or run `ward unlock` first. If nobody is there to answer, the call fails.
- Sets marked `--always` and spaces you aren't in ask on every call regardless. Reading the whole set at once helps
  there as well.
- When you name several, the prompt shows every name, and one approval covers exactly those. With `--use-unlock`, each
  can then be read by itself for the hour. If one of them asks every time, the whole request is for that one time.
- Several variables have to be in one set. If one isn't there, the call fails without asking. To put them in one:
  `ward update A B --set NAME`.
- The whole prompt has to fit in 160 characters, with the space and the set. That is about five names. A name that is
  both in your space and in `global` is shown for each, so it counts twice. If they don't fit, Ward refuses without
  asking: ask for fewer at a time, or for the whole set.
- Several variables are printed on a line each, so if a value has a line break, the call fails unless you add `--json`. The whole set
  doesn't check that, so use `--json` there too.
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

## Virtual machines

A program in a VM on your Mac can read a variable from Ward, if you allowed that VM the variable and approve the
read. If you let it, it can also list what a space has and ask you for it, and its `ssh` and `git` can
[sign with the SSH keys](#ssh-keys-for-a-vm) you allowed it. It reaches nothing else: it can't change or unlock anything.

```sh
ward guest allow dev API_TOKEN NPM_TOKEN      # also --space, --global, --set
ward guest allow dev DEPLOY_KEY --always      # ask on every read
ward guest ls                                 # also --json
ward guest revoke dev DEPLOY_KEY              # or without a name, for the whole VM
```

`allow` always asks for Touch ID, and lasts until you revoke it. It makes a socket for the VM and prints its path,
such as `~/.local/share/ward/guest/dev.sock`. Whatever can open that socket counts as the VM `dev`, so give each VM
its own.

In the VM:

```sh
ward get API_TOKEN
ward get API_TOKEN NPM_TOKEN                  # NAME=value lines, with one approval; --json for an object
```

The first read of each variable asks you. That VM can then read that variable for an hour without asking, or for as
long as `ward serve --unlock` says. `ward lock` ends it, and so does any `allow` or `revoke` for the VM. A variable
that you allowed with `--always`, or that is in a set marked `--always`, asks on every read, and the prompt for
`allow` says so. Unlocking a space doesn't let a VM read without asking, and approving a VM's read doesn't open
anything for your Mac's own programs.

### Letting a VM ask

If you don't know yet what a VM will need, let it ask for anything in the spaces you name:

```sh
ward guest allow dev --space web --global     # repeat --space for more
ward guest revoke dev --space web             # takes it back for that space, and asks nobody
```

With variable names, `allow` says what the VM may read. With only `--space`, it lets the VM list the variables there and
ask for them, also those you add later. That gives it no value: each request asks you, and the prompt says NEW ACCESS.
`allow` needs Touch ID for either, and makes the VM's socket.

In the VM:

```sh
ward ls                                       # the names it may ask for, without values
ward get GH_TOKEN NPM_TOKEN --why "file an issue"
```

- A yes gives exactly the variables in the prompt to that VM, for an hour or as long as `ward serve --unlock` says.
  Nothing is saved, so after that it asks again. If one of them asks every time, the whole request is for that one time.
- `--why` takes up to 120 characters. The prompt shows them last, in quotes after "The VM says:", and cuts them if there
  is no room. Accents and marks that some scripts need can be missing.
- Up to 16 variables can be asked for at once, and the prompt has to fit in 160 characters with the VM's name, every
  variable, space and set. That is about three names with a short reason. Otherwise Ward refuses without asking: ask for
  fewer, or give the VM a shorter name. `allow` and `ward guest ls` name the variables that are too long even alone.
- If one of several isn't there, the VM gets none of them, and nobody is asked.

Ward looks for a name in the spaces in the order you gave them, and takes it from the first that has it. Spaces that you
allow later come last. To change the order, revoke and allow them again. Within a space, the default set counts first,
then the set that the variable is in. If several sets have values of their own for it, Ward can't tell which is meant and
refuses. Put it in both sets with one value (`ward update NAME --from prod --set staging`, once the other value is
removed), or choose one with `ward guest allow dev NAME --set prod`. A variable that you allowed by name is always that
one.

`ward guest revoke dev --space web` ends the VM's approvals and its waiting requests for new access. What you allowed it by
name stays, and Ward prints it. `ward guest revoke dev NAME` ends an approval that the VM asked for too, but it can ask
again. Without a name or space, `revoke` takes everything.

`ward guest ls` shows the spaces, with "not checked" while they are locked. "allow again" means that another Mac made
a space of the same name. Until you run `ward guest allow` for it again, the VM can't ask for what is only there.

Ward 1.4.0 and older give nothing to a VM that may only ask, but can't turn asking off either. Before you go back to
one, run `ward guest revoke VM --space SPACE`. After updating again, check `ward guest ls`.

### SSH keys for a VM

Let a VM use some of your SSH keys, and no others:

```sh
ward guest allow dev --ssh github             # repeat --ssh for more; also --space, --global, --always
ward guest ls                                 # the keys, and where the VM's SSH agent is
ward guest revoke dev --ssh github            # takes it back, and asks nobody
ward guest revoke dev                         # takes back everything, variables too
```

`allow` always asks for Touch ID. It makes a second socket for the VM and prints its path, such as
`~/.local/share/ward/guest/dev.ssh.sock`. That is an SSH agent with only these keys: the VM can't see the others, or ask
for them. The private keys stay in Ward. Keys are allowed by themselves, not in one command with variables. Names can be
given for one space at a time, and a VM can have up to 16 keys.

Bring that socket into the VM and point `SSH_AUTH_SOCK` at it. If your VM platform can
[carry a Unix socket](#getting-the-socket-into-the-vm), it does so for this one as for the other. Or use SSH:

```sh
ssh me@vm rm -f /home/me/ward-ssh.sock        # one left by an earlier connection isn't replaced
ssh -N -o ExitOnForwardFailure=yes -R /home/me/ward-ssh.sock:$HOME/.local/share/ward/guest/dev.ssh.sock me@vm
```

Then, in the VM, where nothing of Ward's has to be installed:

```sh
export SSH_AUTH_SOCK=/home/me/ward-ssh.sock
ssh-add -l                                    # lists only the keys you allowed
git fetch
```

Don't forward `agent.sock`, Ward's own agent, or use `ssh -A` to the VM with it. That gives the VM every key.

- The first signature with each key asks you, and the prompt names the key and the VM. After a yes, that VM can sign with
  that key for an hour, or for as long as `ward serve --unlock` says. `ward lock` ends it, and so does any `allow` or
  `revoke` for the VM. With `--always`, for the VM or on the key, every signature asks.
- What you approved for your Mac's own programs or for another VM doesn't count, nor does an unlocked space. Approving a
  VM's signature opens nothing for them either.
- A key keeps its permission when you rename it. If you delete or move it, the VM can't use it, and `ward guest ls` shows
  it as missing, with its fingerprint. If you add the same key again, it is allowed again, so revoke it if you don't
  want that: `ward guest revoke dev --ssh SHA256:...`.
- `revoke --ssh NAME` takes that name's key from every space, and prints the space and fingerprint of each key it took and
  what the VM still has. To be sure that nothing is left, use `ward guest revoke dev`.
- The prompt has to fit in 160 characters with both names. If a new name of the key is too long for that, signing
  fails without asking, and `ward guest ls` and `ward log` say so. Give it a shorter one.
- The socket is there while the VM has a key. When you revoke its last one, it goes, and comes back at the same path when
  you allow one again. If your VM platform looks for the socket only when the VM starts, restart the VM then. SSH
  finds it again by itself.

If `git` or `ssh` in a VM suddenly fails, with "agent refused operation" or "Permission denied", it can be that Ward
refuses the VM's requests for a while: after you said no for a minute, and after three prompts in a row that nobody
approved for 15 minutes or more. That also holds up the VM's variables, unless they are approved already, and the
reverse. A timer in the VM that runs `git fetch` while you are away can cause it. `ward guest ls` shows the pause, and
running `ward guest allow` for the VM again clears it. See [When a VM asks too much](#when-a-vm-asks-too-much).

Many connections at once wait for each other and don't fail: Ward answers 16 of a VM's at a time, and 64 more wait. Past
that, new ones are refused. After 600 messages at once, which is about 200 logins, it answers 10 a second.

A server usually takes six tries, and `ssh` offers the agent's keys one by one. If a VM has more keys than that, say
which one is for which server. Put its public half (`ward pub github`) in a file in the VM, and in `~/.ssh/config` there:

```
Host github.com
  IdentityFile ~/.ssh/github.pub
  IdentitiesOnly yes
```

Ward 1.5.0 and older know no keys of VMs: they remove the socket, and keep or drop what you allowed without saying so.
Before you go back to one, run `ward guest revoke VM --ssh KEY`. After updating again, check `ward guest ls`.

### Getting the client into the VM

The client is a single file for Linux. Releases have `ward-linux-arm64` and `ward-linux-amd64`, with checksums, and
`scripts/build-guest.sh` builds them. Put the one for your VM in its image as `/usr/local/bin/ward`, with mode 0755.
It looks for the socket at `/run/host/ward.sock`, or wherever `WARD_SOCKET` says.

Its exit codes are those [listed above](#scripts), where 3 means that the VM isn't allowed the variable or that it
isn't there, and 7 that nothing answered. An older client can ask for one variable at a time, also for one that it isn't
allowed yet. `ward ls`, several names and `--why` need a new one on both sides.

### Updating the client

In the VM:

```sh
ward update
```

It replaces its own file with the one from the latest release on GitHub, if that is newer. If anything goes wrong, or you
stop it, the client you had stays as it was. Where your user can't write, as in `/usr/local/bin`, it prints the `sudo`
command to run instead.

- Clients of Ward 1.5.0 and older have no `ward update`. Replace those by hand once, as above.
- The VM needs to reach `github.com` and where it keeps its files, `*.githubusercontent.com`, over HTTPS, and needs the
  usual certificates (the `ca-certificates` package). Your Mac isn't involved.
- Behind a proxy, set `HTTPS_PROXY`. `sudo` drops it unless told otherwise, so the command that Ward prints has
  `--preserve-env` with its name.
- A VM made again from an old image has the old client again, so update the image too.
- A client that you built yourself doesn't update itself.

[Security](security.md#what-it-doesnt-protect-against) says what you trust when you update.

### Getting the socket into the VM

If your VM platform can bring a Unix socket of the host into a VM, give it the path that `allow` printed, as
`/run/host/ward.sock` in the VM. It has to connect to the socket as your own user, make one connection to Ward for
each in the VM, and pass on when either side closes. Ward takes a prompt down when the program in the VM stops, which
it only learns that way. Restarting Ward needs nothing done in the VM.

SSH can do it for any VM that runs an SSH server, and you don't need root there:

```sh
ssh me@vm rm -f /home/me/ward.sock            # one left by an earlier connection isn't replaced
ssh -N -o ExitOnForwardFailure=yes -R /home/me/ward.sock:$HOME/.local/share/ward/guest/dev.sock me@vm
```

While that runs, in the VM:

```sh
WARD_SOCKET=/home/me/ward.sock ward get API_TOKEN
```

The socket can be anywhere that user can write. `/run/host` usually isn't there, and only root can make it. With
`StreamLocalBindUnlink yes` in the VM's `sshd_config`, you can skip the first step. Only that user and root can use
the socket in the VM.

### When a VM asks too much

A VM's requests wait for yours, and show one at a time. After you refuse one, Ward refuses the VM's others for a
minute. After three in a row that nobody approved, it does for 15 minutes, then for an hour after one more, and for 4
hours after each one from then on. Approving a read, or `ward guest allow`, clears that. `ward guest ls` shows it.

For what the VM isn't allowed by name, it is stricter. After a no, Ward refuses such requests for 5 minutes, and after two
in a row that nobody approved for 15 minutes, then an hour, then 4 hours. What the VM is allowed by name pauses only for
the one minute then. Approving new access clears both, and so does `ward guest allow`. Approving a read of something
allowed doesn't clear the pause for new access. Nothing that is approved already stops working during a pause.

Variables and SSH keys that you allowed the VM count together here, and pause together.

A phone with notifications is told of a VM's request too. To stop a VM while you are away, revoke it over SSH:

```sh
ssh my-mac /opt/homebrew/bin/ward guest revoke dev
```

`ward lock` and refusing on the phone don't stop a VM from asking again later.

## Showing requests in another app

`ward watch --since VERSION --wait 20s` prints JSON when a request comes in, or something is approved, locks or
unlocks. While an app keeps calling it, Ward leaves it to that app to show requests, and `ward approve ID` brings up
Touch ID. If nothing is watching, Ward prompts by itself.

`unlocked` lists whole spaces, and `holds` single approvals. A request with `"effect": "hold"` opens only what its
`purpose` names, for `seconds`. With `"effect": "permission"` it lets a VM read, use or ask for something until that is revoked. In
`holds`, `who` says which VM an approval is for, and is left out for your Mac's own programs. The comments in
`Sources/WardCore/Broker.swift` say how to show them.

## Unlocking from a phone

A phone app can unlock Ward and answer requests by running `ward mobile` over SSH. Messages are one line of JSON
each; see `Sources/WardCore/Phone.swift` for the format.

- Pairing needs Touch ID on your Mac, where you check that the code matches the one on your phone.
- Your Mac and phone can both show a request. The first answer counts, and opens the same from either.
- Approving a request on the phone opens only what it names. An app that doesn't know of single approvals yet says that
  the space is unlocked, then shows it as locked, without a lock button. To end the approval, use `ward lock`, or
  unlock and lock the space in the app.
- A VM's read or signature can be approved from a phone. If the app supports approvals for VMs, that lasts for the hour, and
  `ward guest allow` can be approved there as well. With another app, each approval is for a single read or signature, and
  `ward guest allow` isn't shown. After updating the app, open it once so that Ward knows. Revoking takes the Mac, or
  SSH.
- A request for several variables by name needs an app that supports it, which shows every name at any text size. Other
  apps aren't shown the request or told of it, and if Touch ID isn't available, it fails at once. Until yours supports
  it, answer at the Mac, or unlock the space from the app, which is enough for a request with `--use-unlock` but opens
  everything in the space.
- So do a VM's request for new access or for several variables, and `ward guest allow` with only `--space` or with `--ssh`. Until your app
  supports it, answer those at the Mac. If Touch ID can't ask then, the VM is told so at once. A reason that a VM gives for
  reading something it is allowed is only shown at the Mac.
- If Touch ID isn't available, because the screen is locked or the lid is closed, Ward waits two minutes for a
  paired phone.
- To remove a phone, run `ward unpair NAME`. If you lost it, delete its key from `~/.ssh/authorized_keys` as well.

If you turn on notifications in the app, Ward sends one when a request has waited 30 seconds, or at once when Touch ID
can't ask. If you are using the app on one device, that one is notified after 5 seconds instead, and your others 20
seconds later. A device is in use while the app is open there and you touched it or typed in the last 2 minutes.
One notification can stand for several requests: while one waits that you were told of, others that come are not
announced. The app lists them all. A VM's request never keeps one of your own from being announced, and is not
announced before its 30 seconds because Touch ID can't ask.

Notifications go through a
relay at `push.nytra.io`, because Apple only accepts them from the app's developer. The relay sees your phone's
push token, a random ID for your Mac and the time. The notification says who asks and for what, sealed so that
only your phone can read it. The relay can't, and can't approve it either. Ward
doesn't contact it unless you turn notifications on. Use `ward push off` to disable them on a Mac, or
`ward push on --relay URL` to use your own relay.
