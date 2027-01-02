# Ward

Ward keeps your SSH keys and environment variables encrypted on your Mac and unlocks them with Touch ID.
It works as an SSH agent, and it can run commands with your variables set, so keys and `.env` files don't
have to sit on disk in plain text.

If a script or coding agent needs a key while Ward is locked, you get a prompt showing what's asking.

## Install

```sh
brew install --cask ehazlett/tap/ward
ward install
```

`ward install` starts Ward at login and shows you a recovery code. Save it somewhere other than your Mac.
You need it if Touch ID stops working or you move to a new machine.

To use Ward for SSH, add this to your shell profile:

```sh
export SSH_AUTH_SOCK=~/.local/share/ward/agent.sock
```

Ward requires macOS 14 or later and an Apple silicon Mac with Touch ID.

## Usage

Add an SSH key, then use `ssh` and `git` as usual:

```sh
ward add ~/.ssh/id_ed25519 github
ssh git@github.com
```

Store variables and run something with them:

```sh
ward set API_TOKEN          # prompts for the value
ward set --file .env        # imports a file
ward run -- make deploy
```

The first use of a key asks for Touch ID. That key can then be used for an hour without asking, and everything else
still asks for itself. `ward run` asks once for all the variables it uses, and `ward unlock` opens everything at once.
Use `ward lock` to lock it all sooner, or `--always` to have a key ask every time:

```sh
ward update github --always
```

See what you have, and what has been using it:

```sh
ward ls
ward status
ward log
```

Run `ward help` for everything else.

### Spaces

Use spaces to keep projects apart. Each has its own encryption key, and anything outside a space is
`global`.

```sh
ward set API_TOKEN --space web
ward run --space web -- make deploy
```

If you use Herdr, Ward picks the space for the terminal you're in.

### Virtual machines

Let a VM on your Mac read single variables or use single SSH keys, each with your approval:

```sh
ward guest allow dev API_TOKEN
ward guest allow dev --space web     # or let it list a space and ask you for anything in it
ward guest allow dev --ssh github    # an SSH agent for the VM, with only this key
```

[Using Ward](docs/usage.md#virtual-machines) has the setup for the VM.

### Sync and backups

```sh
ward sync start             # on your first Mac
ward sync join              # on each new Mac, before ward install
ward backup ~/Backups
```

Sync goes through your own iCloud account. Values are encrypted before they leave your Mac, but the names
of keys and variables are not.

## Updating

```sh
ward update
```

On your Mac, this has Homebrew install the latest version, as `brew update && brew upgrade ward` does. The new version
starts once nothing is unlocked or approved. To have it at once, run `ward lock`.

In a VM, the same command [updates the client there](docs/usage.md#updating-the-client).

## Uninstalling

```sh
ward uninstall
brew uninstall ward
```

Your keys stay in `~/.local/share/ward` until you delete them.

## More

- [Using Ward](docs/usage.md): spaces, scripts, sync, backups, VMs and phones
- [Security](docs/security.md): how it works and what it doesn't protect against
- [How sync works](docs/icloud-sync.md)

## Building

```sh
swift build -c release
swift test --parallel
scripts/e2e.sh              # needs Go, for the client that runs in VMs
scripts/build-guest.sh      # that client, for Linux
(cd guest && go vet ./... && go test ./...)
```

`.build/release/ward install` installs your build. Sync needs the signed app, which takes a Developer ID
certificate and `scripts/build-app.sh`. Set `WARD_HOME` to a temporary folder while developing so you don't
touch your own keys, and never install a build made with `-DWARD_TESTING`, because it approves every request.

## License

[Apache 2.0](LICENSE)
