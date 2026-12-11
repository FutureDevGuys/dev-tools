---
authority: canonical
owner: dev-cache
---

# ADR 0146: Bounded cache growth with per-entry locks

status: proposed
verification: hermetic source tests and a full-volume run on Linux passed; installed-release acceptance pending

## Context

Dev Cache filled every volume it was given. On a 99 GiB volume it held 72 GiB and left nothing free, although automatic maintenance was on with an 8 GiB free-space minimum. Five faults each allowed that on their own:

1. Applied collection needed the root lock exclusively, while every routed command holds it shared until it exits ([ADR 0127](0127-active-workload-root-coordination.md)). Servers started through `npx` and `uvx` run for days, so collection never ran.
2. The cache had no size limit unless one was configured, so a larger volume only took longer to fill.
3. A pass under pressure was limited to 32 actions, smallest leftovers first. With more than 700 tiny leftovers waiting, one pass freed 41 MB of the 13 GB it needed, and the next attempt came an hour later.
4. Nothing used within 24 hours could be collected, even on a full volume.
5. A full volume broke collection itself. It could not write its journal, the writability probe failed before collection was reached, and interrupted writes left empty lease files that stopped every later plan.

## Decision

**Entries have their own locks.** A routed command takes a shared kernel lock on each entry it uses, and on its workspace, before it creates or touches them, and keeps the locks until it exits. Collection claims the entries of one action exclusively and without waiting. If the claim fails, the entry is in use and stays. With the claim held, collection rereads the evidence the action was planned from, and leaves the entry alone if anything changed. It then moves the entry into trash, releases the claim and deletes the bytes. A command that needs an entry at that moment waits for the move, or for an sccache server to stop, which is limited to 30 seconds. The native tool inherits the locks, so if only the wrapper is killed the tool keeps its entries. An orderly end unlocks them, so a server that the tool leaves behind does not hold them. The locks are 4,096 files under `control/entry-locks`, chosen by a hash of the entry's identifier, so they never accumulate and never need deleting. Two entries that share a file can only postpone each other's collection.

**Every entry is deleted the same way.** Collection no longer runs native cleanup commands such as `npm cache clean`, `uv cache prune` or `go clean`. They existed because a shared cache might be in use, and the entry lock now settles that. They also freed less than the pass had counted on: npm never removes `_npx`, and a cache last used through `npx` or `uvx` had recorded that launcher, so its cleanup would have run an unrelated package. An idle cache is moved to trash whole, and its tool creates it again. Only sccache still needs its tool, to stop the server that holds the cache.

**Collection shares the root.** It holds the root lock shared, like any command, and `control/gc.lock` so that only one collection runs at a time. Root relocation, migration, explicit artifact removal and workspace identity reconciliation still need the root exclusively. A collection skips reconciliation while commands are running, and a command that starts during it waits up to two seconds for the root.

**The size is always limited.** An unset `gc.max_bytes` means a quarter of the volume, up to 64 GiB. The limit applies to workspaces and shared caches. Final outputs and stored artifacts do not count, because no pressure pass removes them. After a routed command, the cache is measured at most every 15 minutes, and less often when measuring is slow. A cache over its limit is trimmed to a tenth below it.

**Defaults follow the volume.** Fixed free-space defaults of 50 and 100 GiB suit neither a small laptop disk, where they can never be met, nor a user who should not need to tune anything. An unset minimum is a tenth of the volume up to 50 GiB, and an unset target is a fifth up to 100 GiB. A new configuration file holds only choices, so later releases can improve defaults. The exact values that earlier releases wrote into every file count as unset.

**Under pressure, bytes bound a pass, not actions.** The oldest idle entries go first until the targets are met. `gc.pressure_min_age_hours` now defaults to 4 and protects recent entries from the size limit only. While free space is below the configured minimum (or below a quarter of the volume or 10 GiB, if the minimum is larger), recent idle entries go as well, until twice that much is free. A pass that restores the minimum is repeated as soon as space runs short again; one that could not is repeated at most a tenth of the time. A command that finds space short while another pass runs waits for that pass, up to 30 seconds.

**A full volume can always be recovered.** Failed record writes remove their temporary file, and older leftovers are ignored and swept. Collection keeps a 1 MiB reserve that it spends when the volume is full. A transaction now commits by removing its journal, which needs no space, so trash without a journal is always safe to delete. When the journal cannot be written at all, a single directory is moved into trash without one, because that rename is atomic. Opening a root that is too full for the writability probe collects once and tries again. One unreadable journal, record or directory does not stop the rest.

**Dev Cache says when it cannot help.** If free space is still short after every idle entry is gone, it prints one line with the space that running commands hold.

Recovery of an interrupted collection claims its entries first. If a command has rebuilt an entry meanwhile, the rebuilt one stays and the older staged copy is deleted.

This supersedes the parts of ADR 0127 that exclude collection while any command runs, the exclusive applied collection of [ADR 0100](0100-nonblocking-cache-observation-and-setup.md) and [ADR 0103](0103-dev-cache-indexed-gc-size-observation.md), and the exclusive-root premise of [ADR 0107](0107-owner-linked-cargo-orphan-gc.md), whose admission evidence is otherwise unchanged. The shared root lease that ADR 0127 gives a running command stays.

## Compatibility

Lease records gain `entry_locks: true`. A record without it comes from an earlier release, which holds no entry locks, so its live process still protects its entries. A record with it is live only while its locks are held, so a reused process ID no longer protects an entry forever. Earlier releases still need the root exclusively to collect, so they cannot collect while a command of this release runs.

## Limits

- A volume that an earlier release filled to the last block, with no automatic-maintenance record to give up, may need one file deleted by hand before the first collection.
- Commands are not refused when space is short. One command, or several at once, can write more than is free before they end, and then fail as they would without Dev Cache. The next command recovers the space. The free-space minimum is the margin for this, so it should exceed what is usually written at once.
- Entries in use are never removed. A package cache that a long-running server holds, such as npm's, can grow until that server ends.
- A command started by an earlier release between planning and removal, or an earlier release's `artifact get`, is not protected by an entry lock. This can only happen while both releases are in use.
- The limits are enforced by routed commands. A volume-level quota is the only hard ceiling on what native tools write.
