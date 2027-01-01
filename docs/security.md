# Security

## How it works

- Each space has its own key, encrypted (HPKE, P-256) for every device that can unlock it: your Mac's Secure
  Enclave through Touch ID, your recovery code, and any paired phones.
- Values are encrypted with the space's key (AES-GCM). Names, public keys and settings are readable, but
  changing them makes the value fail to decrypt.
- Approving a request opens only what the prompt names: one SSH key, one variable of a set, several that it
  lists by name, or the variables a set has at that moment. It lasts an hour, including time asleep, and using it
  doesn't make it longer. Change the time with `ward serve --unlock`. Everything else in the space still asks.
- A prompt for several variables by name has every name, space and set in full. Only the name of the program that asks is
  cut. If that doesn't fit, Ward refuses the request and asks nobody. Phones get such a request only if their app says that
  it shows all of it. Ward takes the app's word for that.
- Approving a change, such as `ward set` or `ward rm`, allows that one change and leaves nothing open. Nor does an
  approval to use something allow changing it.
- Only `ward unlock`, or unlocking from a phone, opens whole spaces.
- An approval ends early with `ward lock`, when Ward stops, and when what it was for is removed, moved, or set to ask
  every time. If that happens while a prompt is up, the request fails and has to be made again.
- Keeping the rest of the space locked is a rule that Ward applies, not encryption. While an approval or an unlock
  lasts, Ward holds the key of the whole space in memory.
- SSH private keys never leave Ward. It does the signing itself, and lists public keys even while locked.
- Everything is stored in `~/.local/share/ward/keyring.json`. The last few versions are in `copies/` next to
  it, which protects against a damaged file but isn't a backup.
- Where Macs sync, an approval is enough to check that this Mac was really removed, and to erase its keys if that was
  asked for. Using something approved also combines what two Macs changed in its space, so that you get the value
  that counts. Otherwise syncing waits for `ward unlock`: to accept a new Mac, for one.
- A VM gets a socket of its own, which answers the read of one variable by name and nothing else. Both what the VM may
  read and each read need your approval. What you allowed is kept in `guests.json`, on this Mac only, and sealed with
  the space's key, so that a line added or changed there gives nothing.
- Approving a VM's read opens one variable to that VM, for as long as an unlock lasts. It ends with the time, with
  `ward lock`, with any `ward guest allow` or `revoke` for the VM, when Ward stops, and when the variable is removed,
  moved or set to ask every time. It unlocks nothing for other programs, and an unlock opens nothing to a VM. As above,
  this is a rule of Ward's, which has the space's key in memory meanwhile.
- A new version of Ward starts only once such approvals have ended, like any other.
- Ward gets the calling process from the kernel, not from what the caller says. Each use is recorded in
  `log.jsonl`, without values.

## What it doesn't protect against

- While something is approved, any program running as you that can reach it can use it, not only the one that asked.
  The prompt says so. While a space is unlocked, that goes for everything in it.
- A VM's name says which socket was used, and nothing more. Whatever can open the socket has what you allowed the VM,
  and shares an approval while it lasts: every program in the VM, another VM on any platform that is given the same
  socket, and any program running as you. Keeping one VM from another's socket is up to your VM platform. With
  `--always`, each read asks. The program that a prompt names after "through" is the one that carries the socket, and
  only a label.
- A variable that a VM has read can't be taken back. Revoking stops further reads. If you don't trust the VM any
  more, replace the value.
- A VM can learn from the answers whether you refused, didn't answer or couldn't be asked, and from a quick one that
  an approval lasts. It isn't told whether a variable exists that it may not read.
- `ward guest revoke` holds as long as `guests.json` isn't put back. Someone who can write to your files could restore an
  older copy, which brings back what you had allowed then once Ward restarts.
- With an app that supports it, a phone can allow a VM to read something until you revoke it, and revoking takes the
  Mac or SSH. To end a VM's approval from a phone, use the app's lock button if it shows such approvals. Otherwise
  unlock and then lock in the app, or run `ward lock` over SSH.
- Ward works out the current space from terminal labels, which other programs running as you can change. Check
  the prompt: it starts with what you would open, and its space. The names after that come from the program that asks.
- A command that gets your variables can print, save or send them.
- A program running as you could replace the `ward` binary or show a fake prompt.
- Ward doesn't delete the original key files you add. Remove them yourself once you have a backup.
