//! The few nft operations the guard needs.

use crate::{
    failure::{Failure, Result},
    ruleset::{MARK, TABLE},
};
use dev_tools_command::{
    run_bounded_command_with_anonymous_public_input_and_cancellation, BoundedCommand,
    BoundedCommandOutput,
};
use serde::{de::IgnoredAny, Deserialize};
use std::{collections::BTreeMap, path::Path, sync::atomic::AtomicBool, time::Duration};

/// Runs a script as one transaction: it takes effect completely or not at all.
pub fn run(script: &str) -> Result<()> {
    checked(nft(&[], script)?).map(drop)
}

/// The loaded table without its packet counts, or nothing if it isn't loaded. Fails if
/// the table isn't this guard's, so nothing else is ever replaced or removed.
pub fn listing(state: &Path) -> Result<Option<String>> {
    let output = nft(&["-s"], &format!("list table {TABLE}\n"))?;
    if !output.status.success() && text(&output.stderr).contains("No such file or directory") {
        return Ok(None);
    }
    let listing = checked(output)?;
    // Only the table's own comment counts. A rule may well mention the same words.
    let owner = listing.lines().find_map(|line| {
        let comment = line.strip_prefix("\tcomment \"")?.strip_suffix('"')?;
        comment.strip_prefix(MARK)
    });
    match owner {
        Some(owner) if Path::new(owner) == state => Ok(Some(listing)),
        Some(owner) => Err(Failure::Integrity(format!(
            "the loaded guard keeps its record in {owner}; use --state {owner}"
        ))),
        None => Err(Failure::Integrity(format!(
            "a table named {TABLE} already exists, and port-guard did not create it"
        ))),
    }
}

/// Packets dropped since the guard was loaded, by counter name.
pub fn dropped() -> Result<BTreeMap<String, u64>> {
    let counters = contents()?.into_iter().filter_map(|entry| entry.counter);
    Ok(counters
        .map(|counter| (counter.name, counter.packets))
        .collect())
}

pub fn rule_count() -> Result<usize> {
    let rules = contents()?.into_iter().filter_map(|entry| entry.rule);
    Ok(rules.count())
}

#[derive(Deserialize)]
struct Contents {
    nftables: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    counter: Option<Counter>,
    rule: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct Counter {
    name: String,
    packets: u64,
}

/// What the table holds, as JSON. The usual listing is laid out for people to read.
fn contents() -> Result<Vec<Entry>> {
    let output = checked(nft(&["-j"], &format!("list table {TABLE}\n"))?)?;
    let contents: Contents = serde_json::from_str(&output)
        .map_err(|_| Failure::Operation("nft described its rules in an unknown way".to_owned()))?;
    Ok(contents.nftables)
}

fn nft(options: &[&str], script: &str) -> Result<BoundedCommandOutput> {
    // Distributions disagree on the directory. A fixed list keeps the caller's PATH
    // from choosing what root runs.
    let program = ["/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft"]
        .map(Path::new)
        .into_iter()
        .find(|path| path.exists())
        .ok_or_else(|| {
            Failure::Operation("nft is missing; install the nftables package".to_owned())
        })?;
    let arguments: Vec<_> = options.iter().chain(&["-f", "-"]).map(Into::into).collect();
    let request = BoundedCommand {
        executable: program,
        arguments: &arguments,
        environment: &BTreeMap::from([("LC_ALL".into(), "C".into())]),
        cwd: Some(Path::new("/")),
        timeout: Duration::from_secs(10),
        output_limit: 4 << 20,
    };
    run_bounded_command_with_anonymous_public_input_and_cancellation(
        &request,
        script.as_bytes(),
        &AtomicBool::new(false),
    )
    .map_err(|error| Failure::Operation(format!("cannot run {}: {error}", program.display())))
}

fn checked(output: BoundedCommandOutput) -> Result<String> {
    if output.status.success() {
        return Ok(text(&output.stdout));
    }
    // nft quotes the rules it was given, and those don't belong in the system journal.
    let advice = if rustix::process::geteuid().is_root() {
        "to see why, run: port-guard render | nft -c -f -"
    } else {
        "run this as root"
    };
    Err(Failure::Operation(format!(
        "nft could not read or change {TABLE}; {advice}"
    )))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
