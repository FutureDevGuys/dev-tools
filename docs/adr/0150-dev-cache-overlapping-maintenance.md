---
authority: canonical
owner: dev-cache
---

# ADR 0150: One optional maintenance pass for overlapping commands

status: proposed
verification: Linux overlap and routing checks passed; installed release pending

## Context

[ADR 0146](0146-bounded-cache-growth-with-per-entry-locks.md) protects active entries and admits only one applied collection. Its sizing check runs before the collector lock. Several builds finishing together could see the same stale markers and each walk the cache. If a routine pass was due, they could also collect in succession on the same stale observation.

## Decision

After the native workload finishes, activity is recorded and its lease released, as before. If optional maintenance looks due, try a nonblocking, domain-local `control/post-command.lock`. If busy or unavailable, leave the work for the holder or a later command. The holder checks **both** markers again, measures only if due, and keeps the guard through any resulting automatic collection and its marker write. No waiter treats contention as a successful observation. The operating system releases a dead holder's lock. The zero-length lock file remains for reuse.

This guard grants no mutation authority. The existing collector, root lease, entry claims, deletion evidence and limits still apply. Explicit collection and low-free-space recovery do not take the new lock. They can still overlap sizing and a command under actual space pressure can still wait for the existing collector. The first observer's scan remains synchronous. Older binaries ignore the guard and may duplicate work; no marker or configuration migration is required.

## Verification

A Linux check paused the first intercepted Cargo process while sizing a synthetic cache after its build. On the previous dispatcher a second independent Cargo build opened an unrelated intermediate tree once when only sizing was due, three times when routine collection was also due. With the guard it opened it zero times in both cases and published neither marker before the first resumed. The second binary ran, a separate intercepted C link ran, and UV generated shell completion during the pause. The first then finished normally. These are traversal counts, not a latency guarantee.

The Unix regression in `compiler_hot_path.rs` holds the guard across a routed command and checks native status and output, completed activity, deferred scans, retry after release, and forced low-free-space maintenance. All state is disposable. No live cache or installed release was used.
