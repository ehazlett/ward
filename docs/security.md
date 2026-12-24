# Security

## How it works

- Each space has its own key, encrypted (HPKE, P-256) for every device that can unlock it: your Mac's Secure
  Enclave through Touch ID, your recovery code, and any paired phones.
- Values are encrypted with the space's key (AES-GCM). Names, public keys and settings are readable, but
  changing them makes the value fail to decrypt.
- Unlocking keeps the space's key in memory for an hour, including time asleep. Change that with
  `ward serve --unlock`.
- SSH private keys never leave Ward. It does the signing itself, and lists public keys even while locked.
- Everything is stored in `~/.local/share/ward/keyring.json`. The last few versions are in `copies/` next to
  it, which protects against a damaged file but isn't a backup.
- Ward gets the calling process from the kernel, not from what the caller says. Each use is recorded in
  `log.jsonl`, without values.

## What it doesn't protect against

- While a space is unlocked, any program running as you in that space can use what's in it.
- Ward works out the current space from terminal labels, which other programs running as you can change. Check
  the space and command shown in the prompt.
- A command that gets your variables can print, save or send them.
- A program running as you could replace the `ward` binary or show a fake prompt.
- Ward doesn't delete the original key files you add. Remove them yourself once you have a backup.
