---
authority: canonical
owner: dev-cache
---

# ADR 0149: Keep UV shell discovery independent of cache maintenance

status: proposed
verification: Linux source and native CLI checks passed; installed release pending

## Context

Even after [ADR 0143](0143-uv-completion-global-options.md), startup commands such as `uvx --offline --generate-shell-completion zsh` and `uv tool dir --bin` could consult Dev Cache configuration, wait for a lease, or trigger maintenance. Neither the generated script nor the installation path depends on the managed caches.

## Decision

Extend [ADR 0123](0123-completion-intercept-passthrough.md) and replace ADR 0143's leading-only UVX rule. After the same recognized global options, directly delegate:

- `uvx --generate-shell-completion`, with separate or attached shell selector;
- `uv tool dir` and `uv python dir`, each optionally followed by `--bin`.

The native executable still owns argument errors, output, and status. Only the first root command is eligible. Known option values are consumed once, not searched. Unknown grammar, a workload or `--` ends recognition. `uv cache dir` continues to report the routed location. Explicit execution, version routing, and ordinary cache users are unchanged. No schema or migration is needed.

## Verification

On Linux, the four new forms tested against the previous dispatch failed with exit 10 under invalid configuration or 12 under an exclusive root lock. In each case the unprefixed completion controls still worked. The revised intercept matched native UV and UVX 0.13.13 stdout, stderr and exit status in 37 cases under each condition, including missing and invalid selectors. Inotify saw no opens, reads or writes on the private configuration or existing cache tree during these calls; this does not detect metadata-only checks. Hermetic tests in `completion_intercept.rs` cover positive and negative dispatch and, on Unix, process invocation and cache isolation.
