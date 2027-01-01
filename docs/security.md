# Security

## How it works

- Each space has its own key, encrypted (HPKE, P-256) for every device that can unlock it: your Mac's Secure
  Enclave through Touch ID, your recovery code, and any paired phones.
- Values are encrypted with the space's key (AES-GCM). Names, public keys and settings are readable, but
  changing them makes the value fail to decrypt.
- Approving a request opens only what the prompt names: one SSH key, one variable of a set, or the variables a set has
  at that moment. It lasts an hour, including time asleep, and using it doesn't make it longer. Change the time with
  `ward serve --unlock`. Everything else in the space still asks.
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
- Ward gets the calling process from the kernel, not from what the caller says. Each use is recorded in
  `log.jsonl`, without values.

## What it doesn't protect against

- While something is approved, any program running as you that can reach it can use it, not only the one that asked.
  The prompt says so. While a space is unlocked, that goes for everything in it.
- Ward works out the current space from terminal labels, which other programs running as you can change. Check
  the prompt: it starts with what you would open, and its space. The names after that come from the program that asks.
- A command that gets your variables can print, save or send them.
- A program running as you could replace the `ward` binary or show a fake prompt.
- Ward doesn't delete the original key files you add. Remove them yourself once you have a backup.
