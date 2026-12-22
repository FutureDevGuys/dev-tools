---
authority: canonical
owner: port-guard
---

# port-guard

Limits chosen ports on a Linux machine to approved devices, whatever your firewall, VPN or Docker does.

Firewall tools get in each other's way. Tailscale accepts everything from your tailnet before UFW sees it, and ports that Docker publishes skip UFW entirely. A port you closed in UFW can still be open. `port-guard` keeps your protected ports in its own nftables table, which only ever drops packets. In Linux's packet filter a drop is final, so no accept rule that another tool adds can let a blocked device in. [ADR 0151](adr/0151-port-guard.md) records the design.

## Set it up

You need Linux with nftables and systemd. It has been tested with nftables 1.1.7. There is no release yet, so build it from a checkout:

```sh
cargo build --release --locked -p port-guard
sudo install -Dm755 target/release/port-guard /usr/local/bin/port-guard
sudo port-guard init
```

`init` writes `/etc/port-guard.d/port-guard.toml` for you to fill in, and never replaces a file. A filled-in one looks like this:

```toml
schema = "port-guard-config-v1"

[service.jellyfin]
ports = ["8096/tcp", "7359/udp"]

[[allow]]
service = "jellyfin"
from = "192.168.1.0/24"
interface = "eth0"
```

Then have systemd load it at startup, start it and check the result:

```sh
port-guard unit | sudo tee /etc/systemd/system/port-guard.service
port-guard unit --nftables | sudo install -Dm644 /dev/stdin /etc/systemd/system/nftables.service.d/port-guard.conf
sudo systemctl enable --now port-guard
sudo port-guard status
```

The second file matters only if you use `nftables.service`, which clears every table when it stops and usually when it starts. It is harmless otherwise. If you installed the program somewhere else, add `--executable PATH` to both `unit` commands. The program runs as root, so keep it where only root can change it.

`port-guard` never opens a port. If your main firewall blocks incoming traffic by default, it still has to let the approved devices through. With UFW:

```sh
sudo ufw allow in on eth0 from 192.168.1.0/24 to any port 8096 proto tcp
```

After you edit the configuration, run `sudo port-guard apply`. If there is a mistake, it says what to fix, and the last rules that worked stay active or are loaded again. That also holds when the machine restarts before you fix it.

## Configuration

All `.toml` files in `/etc/port-guard.d` are read together. That lets you share one file of services between machines while each machine lists its own devices in another. `--config DIR` reads another directory, and `--state DIR` keeps the record of loaded rules somewhere other than `/var/lib/port-guard`. Both must be absolute paths, links are not followed, and only root should be able to change the folders above them. Use the same options every time: a guard loaded with one state directory can't be managed with another. `unit` carries them over.

| Key | Meaning |
|---|---|
| `schema` | Every file starts with `schema = "port-guard-config-v1"`. |
| `[service.NAME]` | A group of ports with one set of approved devices. Names use lowercase letters, digits and dashes. |
| `ports` | Entries such as `"443/tcp"` or `"5000-5010/udp"`. No two services can share a port. |
| `[[allow]]` | Lets a device reach the service named in `service`. Repeat it for more devices. |
| `from` | An IPv4 or IPv6 address, or a network such as `"192.168.1.0/24"`. |
| `interface` | The network interface the traffic must arrive on. It doesn't have to exist yet, so USB adapters work. |

An `allow` needs `from`, `interface` or both. With both, traffic must match both. A service with no `allow` can be reached only from the machine itself, which is always allowed. Answers to connections the machine opens are always let in.

## Make a service depend on the guard

A system service can refuse to start unless its ports are guarded. List the ports it really uses. This loads the guard if something removed it, and keeps the service from starting if the configuration doesn't cover them or has a mistake:

```ini
# /etc/systemd/system/jellyfin.service.d/port-guard.conf
[Service]
ExecStartPre=+/usr/local/bin/port-guard apply 8096/tcp 7359/udp
```

The `+` gives this one command the root access it needs, whatever user the service runs as. User services (`systemctl --user`) can't do this. Their ports are still guarded.

## Commands

| Command | What it does |
|---|---|
| `init` | Writes a starter configuration. |
| `apply [PORT...]` | Loads the guard, unless it is already up to date. Given ports, it fails and changes nothing if the configuration doesn't cover them. |
| `verify [PORT...]` | Fails unless the guard is loaded and unchanged. |
| `status` | Shows each service, who may reach it and how much was blocked. |
| `render` | Prints the firewall rules without loading them. |
| `remove` | Unloads the guard, which leaves every guarded port unprotected. Anything that runs `apply` loads it again: the unit at the next start, the `nftables.service` addition, and services that depend on the guard. |
| `unit [--nftables]` | Prints the systemd files. It never installs them. |
| `doctor [--json]` | Runs the same check as `verify` without creating or locking anything. |

With the usual directories, all of them need root except `unit`, `build-info` and `completion`.

`build-info --json` and `completion` follow the [product standard](product-standard.md). The common `update` commands arrive with the first release. Exit codes are `0` for success, `1` when the guard isn't in place or the system refused, `2` for a mistake in the command or configuration, and `4` when something else changed the guard's rules or could change its files or state.

## Limits

- **Programs on this machine count as this machine.** A reverse proxy, an SSH tunnel or `tailscale serve` can still pass outside traffic to a guarded port. Virtual machines with user-mode networking count as this machine too, because an ordinary program here carries their traffic. Expect the same of rootless containers.
- **Other containers and virtual machines count as other devices.** If one needs a guarded port on this machine, allow its bridge, such as `interface = "docker0"`.
- **This machine's own broadcasts and multicasts count as the network's.** If a program here looks for a guarded service on this same machine that way, allow this machine's own address.
- **Containers' own addresses aren't covered.** Ports published on this machine are. A device that can route straight to a container's address is not stopped.
- **`nft flush ruleset` removes the guard too.** With the `nftables.service` addition it comes back moments after that service starts, reloads or stops. If the guard can't be loaded again, the journal says so. After a manual flush, guarded ports are exposed until `port-guard apply` runs. `port-guard doctor` reports a missing guard either way.
- **Open connections are cut off as well.** Loading the guard stops a device that isn't approved, even if it was already connected. There are two exceptions: connections a router has offloaded to a flowtable, and connections opened before anything on the machine tracked connections. Think twice before guarding the SSH port you're connected through.
- **The guard loads even if its state directory can't be used,** for example on a disk that has become read-only. The unit and any service that depends on the guard then fail and say why, because `verify` can no longer confirm the rules.
- **Stopping the unit keeps the guard.** Use `port-guard remove` to take it down.

## Tests

`cargo test -p port-guard` needs no root. It sends real packets through real nftables and iptables rules inside throwaway network namespaces, including rules shaped like UFW's, Tailscale's and Docker's. If your system doesn't allow that it prints `SKIPPED`; set `PORT_GUARD_REQUIRE_SANDBOX=1` to make that a failure.
