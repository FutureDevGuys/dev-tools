---
authority: canonical
owner: port-guard
---

# ADR 0151: Port Guard, a firewall guard that other firewall tools can't undo

status: proposed
verification: hermetic Linux source tests and virtual machine restarts passed; installed-release acceptance pending

## Context

Firewall tools on one Linux machine don't know about each other. Tailscale puts a rule that accepts its whole network ahead of UFW's chains. Ports that Docker publishes never reach UFW's input rules. A port that is closed in one tool can therefore be open, and a check that one tool's rules come first fails as soon as another starts.

## Decision

Add `port-guard`, a Linux product that limits chosen ports to approved devices from its own nftables table.

- The table only drops packets. A drop is final in netfilter and an accept ends only the table that issued it, so the order of other tools' rules stops mattering. The main firewall still has to let approved devices in.
- It checks traffic right after connection tracking. Address translation always comes later, so this covers published container ports. It checks again at local delivery, which covers ports redirected to a guarded one.
- It lets in answers to connections the machine opened. It does not let in established inbound traffic, so withdrawing a device's access takes effect at once. Tracking connections also makes the kernel reassemble split packets first; unassembled IPv6 fragments can hide their port.
- Rules load as one transaction. `apply` counts the rules that arrived before it records how nft lists them, so a table emptied at that moment is never taken for the real one. `verify` and `doctor` compare later listings with that record.
- The table's comment marks it and names its state directory. A table that port-guard did not create, or that belongs to another state directory, is never replaced or removed.
- An empty or invalid configuration is an error, and `apply` then makes sure the last rules that worked are in place. After a restart nothing else would be loaded, and a typo would leave every port open.
- A state directory that can't be used is an error too, but `apply` loads the rules first. An open port is worse than a missing record. The unit waits until the disk is writable, which on many distributions is later than the earliest units.
- It runs as root at startup, so its configuration and state live in `/etc/port-guard.d` and `/var/lib/port-guard` instead of a user's XDG directories. It refuses configuration that other users can change, and links. Configuration files and the record name their schema. `init` writes a file that only root can read. Messages name the file, line and reason, and never repeat raw text from the configuration or nft's output.
- `unit` prints the systemd files and never installs them. The guard is a one-shot command, not a background service.
- As in the other products, the program is a thin wrapper around its library. The library's only function runs the command line, so a root program built from this source can include the guard before there is a release.

Shared crates own bounded execution, the lock, the state document, completions and product identity.

The product joins the inventory as planned, at the `build_info` stage. The common `update` commands and the release registry entry come with its first signed release, as for the other planned products. Like Dev Auth, it should be installed from an exact release and stay outside unattended updates, because it runs as root and guards access.

## Alternatives

- **Rules inside UFW.** Any tool that inserts an earlier rule undoes them. This is the failure that prompted the product.
- **A table owned by a running process.** nftables can protect such a table from `nft flush ruleset`, but it needs a resident daemon, which Dev Tools does not install. The `nftables.service` addition covers the common cause instead, with a gap of moments. `verify` reports a manual flush.

## Verification

- `tests/sandbox` sends TCP and UDP packets over IPv4 and IPv6 between network namespaces, through rules shaped like UFW's, Tailscale's and Docker's. It first shows that each blocked case gets through without the guard. It also covers rules added by another tool, a wiped firewall, tampering, simultaneous starts, configuration mistakes before and after a restart, split packets and removal.
- `tests/config.rs` and `tests/cli.rs` cover configuration mistakes, the starter file, the printed units and the common commands.
- By hand, a virtual machine was set up as the guide says and restarted from a disk that starts out read-only, with a client outside it. The guard was up before the network each time: without `nftables.service`, with Arch's and with one like Debian's, after a typo, and with a disk that stayed read-only. An earlier version didn't wait for the disk, and brought the network up with every port open.
- Still open: real Tailscale, Docker and UFW installations, other distributions, nft versions other than 1.1.7, and the signed release.
