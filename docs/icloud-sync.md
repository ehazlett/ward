# How Ward syncs through iCloud

For anyone changing `Sources/WardCore/Sync.swift`. To use it, see [Using Ward](usage.md).

Several Macs keep the same SSH keys and variables. Each unlocks with its own Touch ID, holds the whole
keyring and works without iCloud. What one adds, changes or removes becomes so on the others, neither
loses the other's changes, and nothing in iCloud can be read without a device that was let in.

## Who it guards against

Whoever can write to the place in iCloud is taken as hostile. They must not be able to:

- **read a secret**: only wrapped keys and sealed items leave the Mac;
- **let their own device in** by adding a line to the list of devices;
- **undo a change** by putting an old file back, such as a removed key, or `always` going back to off. Every
  old file is genuine, so signatures alone do not catch this: each Mac remembers the newest it has seen from
  each other Mac;
- **delete everything** and have every Mac follow. Missing files are not removals.

Someone who only withholds files cannot be told from a Mac that is off. Names of keys, variables and
spaces, public keys and settings are readable in iCloud, as they are in the keyring.

## What the keyring's format gives

- A space's key is wrapped (HPKE) once for each device, in `Space.wraps[device.id]`. Letting in another Mac is
  one more wrap for each space, and no secret is sealed again.
- Each `Item` is sealed on its own, with its other fields and its space's id and name authenticated. Items
  can be merged one by one, while locked, and one that was altered does not open.
- Touch ID keys are in the Secure Enclave. `Device.handle` works only on the Mac that made it.

**Adding a field to `Item` or `Device` can lock people out.** They are authenticated as encoded, so a new
field that is always encoded makes every existing secret refuse to open. An optional left nil is not
encoded, and is safe. `testAKeyringFromBeforeOpensAndCanSync` proves it with a keyring from an older Ward.

## Merging

- Each Mac publishes one **snapshot** that only it writes: all it holds, a counter, and a signature by a
  key of that Mac's own. The key takes no finger, so a locked Ward can publish and merge.
  `Cloud` is what iCloud has to provide: `fetch` all of them, `put` one.
- **Who is trusted.** `Device.signer` is in the tagged list of devices. A device that arrives is taken only
  while the global space is open, when the tag of the list it came in can be checked. Until then
  `ward status` says it waits. A device let go is distrusted at once, locked or not.
- **What changed** is kept beside each item, in `Mark`, not in it: which changes it has seen from each
  Mac, and a Lamport stamp for each field and variable. Clocks differ between Macs, so times are not used.
- `keyring.json` becomes version 2 when a Mac starts to sync, so an older Ward refuses it. Until then it
  stays 1. A snapshot from a newer Ward is left alone, and `ward status` says so.
- **Single approvals** open one key or variable, and not its space. An exchange uses their keys to check whether a
  removal of this Mac is genuine, and for nothing else: it lets no Mac in, combines nothing and doesn't leave by
  them. Using what was approved combines changes with its space's key, in a copy that isn't kept while another change is
  being made.
- The broker never rereads `keyring.json`. A merge goes through it, under `writing`, and ends in `commit`.

| Two Macs, apart | What comes of it |
|---|---|
| change different things, or different variables of a set | both hold |
| change the same variable | one wins, the same on each Mac: the later stamp, then the greater device id. Both say so in `ward status` and the log until it is set again |
| remove, and change | the change wins and the item stays |
| rename a key, both | one name wins, the same on each Mac |
| make the same space | one space, with the items of both |
| add keys of one name | both stay, one as `name-` and part of its id. The same key becomes one |

What needs a secret (the last two, and two changes to one item) is combined once the space is open, or
something in it is used. Until then both Macs use the same version, and one that always asks if either does.

An old snapshot, an altered or damaged one and one from another keyring are refused and reported. A
missing one changes nothing.

## Taking a Mac out

- `Sync.remove` gives every space a new key (`generation` counts them) and seals everything again. The key
  before is kept under the new one (`former`), for what a Mac that had not heard yet still sealed with it.
  The greater generation holds; of two made at once, the greater `check`, and the other is kept in `former`
  with its wraps until a Mac opens both. Copies of the keyring under older keys are deleted.
- The Mac learns of it from a signed `Removal` in another's snapshot. It acts only once something is approved
  or unlocked, on proof made with the keys it had: signing takes no finger, so a
  program on one Mac could else erase another.
- To erase, one approval is enough. A Mac that keeps its keys finishes leaving once the global space is unlocked.
- Erasing is a request: a Mac that stays offline, or whose Ward was tampered with, keeps what it had. The
  SSH keys it could open should be replaced where they are used.
- The last Mac cannot be erased. A Mac that is out stops counting at once, though the list of devices keeps
  it until the global space is next open.
- The keyring becomes version 3 and snapshots format 2, which older Wards refuse. Update every Mac first.

**Known limit.** With three Macs or more, two that each take out a different one at the same moment each make a
new key, and the one that holds was also made for the Mac the other took out. Taking either out again makes
another.

## CloudKit

- `ICloud.swift` is the `Cloud`: a record of type `Snapshot` for each Mac, with an asset `file`, in the zone
  `ward` of the private database. Ward syncs after each change, every minute, and on a push. Pushes were seen
  not to come, so nothing counts on them.
- `scripts/build-app.sh` makes `Ward.app` from a certificate and `Signing/ward.provisionprofile` (Developer ID,
  for all Macs). A development profile makes one that uses the development database.
- Run by its link, `ward` is not seen as part of the app. Only `sync join` needs iCloud outside the service,
  and starts itself again by its own path (`Ward.enterApp`).
- Production has no record types until the schema is deployed from development, and a type cannot be
  removed from it after.

## Trying it

`swift test` plays several Macs with an iCloud in memory; `WARD_SEED=N` tries other random orders. That covers
merging, not CloudKit itself or Touch ID.
