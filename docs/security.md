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
- A VM gets a socket of its own, which answers the read of variables by name, the list of their names if you let the VM
  ask, and nothing else. SSH keys have another one, below. Both what the VM may read and each read need your approval. What you allowed is kept in
  `guests.json`, on this Mac only, and sealed with the space's key, so that a line added or changed there gives no value.
- Letting a VM ask from a space (`ward guest allow VM --space SPACE`) gives it the names of all variables there, also of
  those you add later and while everything is locked, and lets it bring up prompts. It gives no value: each request has a
  prompt that says NEW ACCESS, with the VM's name and every variable, space and set in full. What doesn't fit is refused.
- Approving a VM's request opens the variables in the prompt to that VM, for as long as an unlock lasts. It ends with the
  time, with `ward lock`, with any `ward guest allow` or `revoke` for the VM, when Ward stops, and when the variable is removed,
  moved or set to ask every time. It unlocks nothing for other programs, and an unlock opens nothing to a VM. As above,
  this is a rule of Ward's, which has the space's key in memory meanwhile.
- A VM that you allow an SSH key (`ward guest allow VM --ssh KEY`) gets a second socket: an SSH agent that lists and signs with
  only that VM's keys, and refuses everything else. What you allowed is kept by the public key in `guests.json`, sealed in
  the same way, so a line added there can have a key listed and a prompt shown, but gives no signature. Each key asks for
  itself, and a yes is for that VM and that key. No approval of the Mac's or of another VM, and no unlock, lets a VM sign.
- Once `ward guest revoke` returns, the VM gets no further signature with what it took, also on connections that are open
  and for requests that wait. `ward guest revoke VM` is the one that doesn't depend on names: `revoke --ssh NAME` looks the
  name up in `keyring.json`, which can't be checked without asking you, so look at the fingerprints it prints.
- A new version of Ward starts only once such approvals have ended, like any other.
- Ward never updates itself unasked. On a Mac, `ward update` runs Homebrew, which checks the download against the
  checksum in Ward's tap, and the app is signed and notarized. In a VM, it downloads the client from Ward's releases on
  GitHub, over HTTPS only, and installs it if it matches the checksum there and says it is that version. No option or
  variable of Ward's changes where it looks.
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
- An SSH key that you allow a VM signs anything, for any server that takes that key. Ward doesn't know or show which server
  a signature is for, or whether it is for a login at all. With a key for a Git server, the VM can do whatever the key
  can do there, in every repository. Use a key of its own for each VM, with only the access it needs.
- While a VM's signature is approved, every program in the VM can sign with that key, and so can whatever else can open the
  socket. With `--always`, each signature asks.
- If this Mac has Remote Login on and takes a key that you allow a VM, the VM can log in to the Mac as you. It is then one of
  your own programs, and can use all that is approved or unlocked there. Don't allow a VM such a key.
- Revoking a key stops new signatures. It doesn't end SSH sessions that are open already, which the VM keeps until they
  are closed there or on the server.
- A key that you delete from Ward and add again, or move away and back, is allowed to the VM again. Each signature still
  asks as before. Revoke the key as well if the VM shouldn't have it.
- `ssh -A` in the VM passes the VM's keys on to the server it logs in to, which can ask for signatures while that connection
  lasts. And forwarding Ward's main socket, `agent.sock`, into a VM gives the VM every key, with the Mac's approvals. Forward
  only the VM's own.
- A VM can learn from the answers whether you refused, didn't answer or couldn't be asked, and from a quick one that
  an approval lasts. It isn't told whether a variable exists that it may neither read nor ask for. One that may ask from a
  space also learns which variables are there, and whether sets have different values for one. It isn't told spaces or sets.
- The reason in a VM's prompt is only a claim. Any program in the VM can write anything there, so Ward shows it last, in
  quotes after "The VM says:", and nothing in it can end the quotes. Decide by what comes before it.
- The seal on `guests.json` can only be checked once the space's key is there. So a line added by hand could have a VM list
  a space's names and ask, though it gets no value, also after a yes. Whoever can write that file can already read the names
  in `keyring.json`. The order of the spaces isn't sealed: the prompt says which one a variable is from.
- `ward guest revoke` holds as long as `guests.json` isn't put back. Someone who can write to your files could restore an
  older copy, which brings back what you had allowed then once Ward restarts.
- With an app that supports it, a phone can allow a VM to read something until you revoke it, and revoking takes the
  Mac or SSH. To end a VM's approval from a phone, use the app's lock button if it shows such approvals. Otherwise
  unlock and then lock in the app, or run `ward lock` over SSH.
- Updating the client in a VM trusts Ward's GitHub repository, as downloading it by hand does. The checksum comes from the
  same release as the client, and the client isn't signed. So it catches a damaged download, and not a release that someone
  changed: whoever can do that can run code in each VM that updates, as root if you use `sudo`.
- Ward works out the current space from terminal labels, which other programs running as you can change. Check
  the prompt: it starts with what you would open, and its space. The names after that come from the program that asks.
- A command that gets your variables can print, save or send them.
- A program running as you could replace the `ward` binary or show a fake prompt.
- Ward doesn't delete the original key files you add. Remove them yourself once you have a backup.
