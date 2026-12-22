//! Reads the *.toml files in one directory into a checked policy.
//!
//! Services and the devices allowed to reach them can live in different files,
//! so a shared file can define ports while each machine names its own devices.

use crate::failure::{Failure, Result};
use dev_tools_installation::{read_atomic_file, DocumentAuthority};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, Metadata},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub type Policy = BTreeMap<ServiceName, Service>;

/// What a single value in the file can be turned into, or what is wrong with it.
type Parsed<T> = std::result::Result<T, String>;

pub struct Service {
    pub ports: Vec<Ports>,
    pub allowed: Vec<Source>,
}

/// Where allowed traffic comes from. At least one part is always set.
pub struct Source {
    pub interface: Option<Interface>,
    pub network: Option<Network>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(try_from = "String")]
pub struct ServiceName(String);

#[derive(Deserialize)]
#[serde(try_from = "String")]
pub struct Interface(String);

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct Ports {
    pub protocol: Protocol,
    pub first: u16,
    pub last: u16,
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
pub struct Network {
    pub address: IpAddr,
    pub prefix: u32,
}

/// Every file names its format, so that a later version can tell old files from new ones.
const SCHEMA: &str = "port-guard-config-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    schema: String,
    #[serde(default)]
    service: BTreeMap<ServiceName, Definition>,
    #[serde(default)]
    allow: Vec<Allow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    ports: Vec<Ports>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allow {
    service: ServiceName,
    interface: Option<Interface>,
    from: Option<Network>,
}

pub fn load(directory: &Path) -> Result<Policy> {
    let shown = directory.display();
    if !require_trusted(directory)?.is_dir() {
        let message = format!("{shown} is not a directory; links are not followed");
        return Err(Failure::Configuration(message));
    }
    let mut paths = fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<io::Result<Vec<_>>>()
        })
        .map_err(|error| Failure::Configuration(format!("cannot read {shown}: {error}")))?;
    paths.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == "toml")
    });
    paths.sort();

    let mut files = Vec::new();
    for path in paths {
        let text = read(&path)?;
        let file: File = toml::from_str(&text)
            .map_err(|error| Failure::Configuration(explain(&path, &text, &error)))?;
        if file.schema != SCHEMA {
            let message = format!("{}: start it with schema = \"{SCHEMA}\"", path.display());
            return Err(Failure::Configuration(message));
        }
        files.push((path, file));
    }
    let policy = combine(files).map_err(Failure::Configuration)?;
    // A renamed or misplaced file must not quietly drop all protection.
    if policy.is_empty() {
        return Err(Failure::Configuration(format!(
            "{shown} defines no services; to stop guarding, use port-guard remove"
        )));
    }
    Ok(policy)
}

fn combine(files: Vec<(PathBuf, File)>) -> Parsed<Policy> {
    let mut policy = Policy::new();
    let mut allows = Vec::new();
    for (path, file) in files {
        let shown = path.display().to_string();
        for (name, Definition { ports }) in file.service {
            if ports.is_empty() {
                return Err(format!("{shown}: {name} lists no ports"));
            }
            if policy.contains_key(&name) {
                return Err(format!("{shown}: another file already defines {name}"));
            }
            let allowed = Vec::new();
            policy.insert(name, Service { ports, allowed });
        }
        allows.extend(file.allow.into_iter().map(|allow| (shown.clone(), allow)));
    }
    for (shown, allow) in allows {
        let name = allow.service;
        if allow.interface.is_none() && allow.from.is_none() {
            return Err(format!(
                "{shown}: the allow for {name} needs from, interface or both"
            ));
        }
        policy
            .get_mut(&name)
            .ok_or_else(|| format!("{shown}: allow names {name}, which no file defines"))?
            .allowed
            .push(Source {
                interface: allow.interface,
                network: allow.from,
            });
    }
    reject_shared_ports(&policy)?;
    Ok(policy)
}

/// Fails unless the configuration covers every one of these ports. A program states
/// the ports it really uses, so a typo in the configuration can't go unnoticed.
pub fn require_covered(policy: &Policy, needed: &[Ports]) -> Result<()> {
    for ports in needed {
        let guarded = |port| {
            policy
                .values()
                .flat_map(|service| &service.ports)
                .any(|known| {
                    known.protocol == ports.protocol && (known.first..=known.last).contains(&port)
                })
        };
        if !(ports.first..=ports.last).all(guarded) {
            let message = format!("the configuration does not guard {ports}");
            return Err(Failure::Configuration(message));
        }
    }
    Ok(())
}

/// Says where a file is wrong and why. Leaves out raw text from it: this can end up in
/// the system journal, and the text could be a secret pasted in the wrong place.
fn explain(path: &Path, text: &str, error: &toml::de::Error) -> String {
    let place = error.span().map(|span| {
        let before = text.bytes().take(span.start);
        let line = before.filter(|byte| *byte == b'\n').count() + 1;
        format!(", line {line}")
    });
    let message = error.message();
    let quoting = ["unknown field", "invalid type", "invalid value"]
        .into_iter()
        .find(|problem| message.starts_with(problem));
    let reason = match (quoting, message.rsplit_once(", expected ")) {
        (Some(problem), Some((_, expected))) => format!("{problem}, expected {expected}"),
        _ => message.to_owned(),
    };
    format!("{}{}: {reason}", path.display(), place.unwrap_or_default())
}

/// Reads exactly the file that was checked, even if its name starts pointing elsewhere.
fn read(path: &Path) -> Result<String> {
    let shown = path.display();
    let file = require_trusted(path)?;
    if !file.is_file() {
        let message = format!("{shown} is not a regular file; links are not followed");
        return Err(Failure::Configuration(message));
    }
    let checked = DocumentAuthority {
        owner_uid: file.uid(),
        mode: file.mode() & 0o777,
        limit: 1 << 20,
    };
    let document = read_atomic_file(path, &checked)
        .map_err(|error| Failure::Integrity(format!("cannot safely read {shown}: {error:#}")))?;
    let bytes = document.map(|document| document.bytes).unwrap_or_default();
    String::from_utf8(bytes)
        .map_err(|error| Failure::Configuration(format!("{shown} is not text: {error}")))
}

/// Root acts on these paths, so nobody else may be able to change what they name.
fn require_trusted(path: &Path) -> Result<Metadata> {
    let shown = path.display();
    let named = fs::symlink_metadata(path)
        .map_err(|error| Failure::Configuration(format!("cannot read {shown}: {error}")))?;
    let caller = rustix::process::geteuid().as_raw();
    if ![0, caller].contains(&named.uid()) {
        return Err(Failure::Integrity(format!("{shown} must belong to root")));
    }
    // A link's own mode means nothing, and callers refuse links anyway.
    if !named.is_symlink() && named.mode() & 0o022 != 0 {
        return Err(Failure::Integrity(format!(
            "other users can change {shown}; run chmod go-w on it"
        )));
    }
    Ok(named)
}

/// One port can only follow one service's rules.
fn reject_shared_ports(policy: &Policy) -> Parsed<()> {
    let mut claims: Vec<_> = policy
        .iter()
        .flat_map(|(name, service)| service.ports.iter().map(move |ports| (ports, name)))
        .collect();
    claims.sort_by_key(|(ports, _)| (ports.protocol, ports.first));
    // Once sorted, any overlap at all shows up between two neighbors.
    for ((left, owner), (right, other)) in claims.iter().zip(claims.iter().skip(1)) {
        if left.protocol == right.protocol && right.first <= left.last {
            return Err(format!("{owner} ({left}) and {other} ({right}) overlap"));
        }
    }
    Ok(())
}

impl ServiceName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ServiceName {
    type Error = String;

    fn try_from(name: String) -> Parsed<Self> {
        // The name becomes part of nftables identifiers.
        let valid = (1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        valid.then_some(Self(name)).ok_or_else(|| {
            "a service name uses only lowercase letters, digits and dashes, up to 32".to_owned()
        })
    }
}

impl TryFrom<String> for Interface {
    type Error = String;

    // The name goes into the firewall script, so a quote must never get through.
    fn try_from(name: String) -> Parsed<Self> {
        let valid = (1..=15).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.@-".contains(&byte));
        valid.then_some(Self(name)).ok_or_else(|| {
            "that is not a network interface name; ip -br link lists them".to_owned()
        })
    }
}

impl TryFrom<String> for Ports {
    type Error = String;

    fn try_from(text: String) -> Parsed<Self> {
        let parse = || {
            let (range, protocol) = text.split_once('/')?;
            let protocol = match protocol {
                "tcp" => Protocol::Tcp,
                "udp" => Protocol::Udp,
                _ => return None,
            };
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            let (first, last) = (first.parse().ok()?, last.parse().ok()?);
            (0 < first && first <= last).then_some(Self {
                protocol,
                first,
                last,
            })
        };
        parse().ok_or_else(|| "not a port; write 443/tcp or 5000-5010/udp".to_owned())
    }
}

impl TryFrom<String> for Network {
    type Error = String;

    fn try_from(text: String) -> Parsed<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text.as_str(), None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| "not an IP address or network".to_owned())?;
        if let IpAddr::V6(v6) = address {
            // Such a device sends plain IPv4, so this form would never match it.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return Err(format!("write {v4} instead of its IPv6 form"));
            }
        }
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => width,
            // A zero prefix would allow everyone, which is never what a guard means.
            Some(prefix) => prefix
                .parse()
                .ok()
                .filter(|prefix| (1..=width).contains(prefix))
                .ok_or_else(|| format!("the prefix must be from /1 to /{width}"))?,
        };
        let start = first_address(address, prefix);
        if start != address {
            return Err(format!(
                "write {address} for the device or {start}/{prefix} for the network"
            ));
        }
        Ok(Self { address, prefix })
    }
}

fn first_address(address: IpAddr, prefix: u32) -> IpAddr {
    match address {
        IpAddr::V4(v4) => Ipv4Addr::from(u32::from(v4) & (u32::MAX << (32 - prefix))).into(),
        IpAddr::V6(v6) => Ipv6Addr::from(u128::from(v6) & (u128::MAX << (128 - prefix))).into(),
    }
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for Interface {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

impl Ports {
    pub fn range(&self) -> String {
        if self.first == self.last {
            self.first.to_string()
        } else {
            format!("{}-{}", self.first, self.last)
        }
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.range(), self.protocol)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match (&self.network, &self.interface) {
            (Some(network), Some(interface)) => write!(f, "{network} on {interface}"),
            (Some(network), None) => write!(f, "{network}"),
            (None, Some(interface)) => write!(f, "anything on {interface}"),
            (None, None) => Ok(()),
        }
    }
}
