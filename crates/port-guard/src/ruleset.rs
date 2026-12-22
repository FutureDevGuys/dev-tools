//! Turns a policy into one nftables table.
//!
//! The table only ever drops packets. In netfilter a drop is final, while an accept
//! ends only the table that issued it. No accept rule that another tool adds, before
//! or after this one, can therefore let a blocked packet in.

use crate::config::{Policy, Ports, Protocol, Service, ServiceName, Source};
use std::path::Path;

pub const TABLE: &str = "inet port_guard";

/// Marks the table, so that one somebody else wrote is never replaced or removed. The
/// rest of the mark names the directory with its record, because a guard loaded with
/// one --state directory must not be managed with another.
pub const MARK: &str = "managed by port-guard, state in ";

pub fn counter(name: &ServiceName) -> String {
    format!("blocked_{}", identifier(name))
}

/// Dashes are the only allowed character that nft identifiers lack.
fn identifier(name: &ServiceName) -> String {
    name.as_str().replace('-', "_")
}

/// How many rules a script from this module loads.
pub fn count(script: &str) -> usize {
    let lines = script.lines().filter_map(|line| line.strip_prefix("\t\t"));
    lines.filter(|line| !line.starts_with("type ")).count()
}

pub fn render(policy: &Policy, state: &Path) -> String {
    let mut script = String::new();
    for (name, service) in policy {
        script += &format!("\tcounter {} {{ }}\n", counter(name));
        script += &format!("\tchain service_{} {{\n", identifier(name));
        for source in &service.allowed {
            script += &format!("\t\t{} return\n", source_match(source));
        }
        script += &format!("\t\tcounter name {} drop\n\t}}\n", counter(name));
    }
    // Right after the kernel starts tracking the connection. Address translation always
    // comes later, so this covers ports that Docker publishes, which never reach the
    // input hook, as well as this machine's own. Skips routed traffic.
    script +=
        "\tchain before_nat {\n\t\ttype filter hook prerouting priority -199; policy accept;\n";
    script += &dispatch(policy, "fib daddr type local ");
    // After it: catches another port redirected here, and broadcast and multicast.
    script +=
        "\tchain to_host {\n\t\ttype filter hook input priority filter - 10; policy accept;\n";
    script += &dispatch(policy, "");
    // nft runs the file as one transaction. Declaring the table first lets the
    // delete succeed when nothing is loaded yet.
    format!(
        "table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\n\tcomment \"{MARK}{}\"\n{script}}}\n",
        state.display()
    )
}

pub fn unload() -> String {
    format!("table {TABLE}\ndelete table {TABLE}\n")
}

fn dispatch(policy: &Policy, scope: &str) -> String {
    let mut rules = String::from("\t\tiif lo accept\n");
    // Outgoing connections can use any free port, even a guarded one, and their answers
    // must get back. Only the reply direction is safe: accepting everything established
    // would keep a device connected after its access is withdrawn. Tracking connections
    // also makes the kernel reassemble split packets first. Unassembled, they can hide
    // their port from the rules below.
    rules += "\t\tct state established ct direction reply accept\n";
    for (name, service) in policy {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let ports = port_list(service, protocol);
            if !ports.is_empty() {
                let chain = identifier(name);
                rules +=
                    &format!("\t\t{scope}{protocol} dport {{ {ports} }} jump service_{chain}\n");
            }
        }
    }
    rules + "\t}\n"
}

fn port_list(service: &Service, protocol: Protocol) -> String {
    let ranges: Vec<_> = service
        .ports
        .iter()
        .filter(|ports| ports.protocol == protocol)
        .map(Ports::range)
        .collect();
    ranges.join(", ")
}

fn source_match(source: &Source) -> String {
    let interface = source
        .interface
        .as_ref()
        .map(|interface| format!("iifname \"{interface}\""));
    let network = source.network.as_ref().map(|network| {
        let family = if network.address.is_ipv4() {
            "ip"
        } else {
            "ip6"
        };
        format!("{family} saddr {network}")
    });
    [interface, network]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
}
