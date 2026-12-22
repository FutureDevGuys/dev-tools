//! Loads the guard, and later proves it is still the one that was loaded.

use crate::{
    config::{self, Policy, Ports, ServiceName},
    failure::{Failure, Result},
    nft, ruleset,
};
use dev_tools_installation::{
    ensure_owned_directory, read_atomic_document, write_atomic_document, DocumentAuthority,
    InstallationLock,
};
use rustix::{io::Errno, process::geteuid};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fs, io,
    path::{Path, PathBuf},
};

pub struct Guard<'a> {
    config: &'a Path,
    state: &'a Path,
    /// Nothing is written without it.
    lock: Option<InstallationLock>,
}

const RECORD_SCHEMA: &str = "port-guard-loaded-v1";

/// The last rules that loaded, and how nft listed them straight afterwards. Comparing
/// listings spots any change without having to interpret firewall rules here.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Loaded {
    schema: String,
    script: String,
    live: String,
}

impl<'a> Guard<'a> {
    /// Only looks, and leaves no trace. Another port-guard may be busy meanwhile.
    pub fn inspect(config: &'a Path, state: &'a Path) -> Self {
        Self {
            config,
            state,
            lock: None,
        }
    }

    /// Holds a lock until dropped. Services that start together all check the guard,
    /// so its configuration, its rules and the record of them must stay in step.
    pub fn open(config: &'a Path, state: &'a Path) -> Result<Self> {
        let lock = ensure_owned_directory(state, user(), 0o700)
            .and_then(|()| InstallationLock::acquire(&state.join("lock")))
            .map_err(|error| {
                let message = format!("cannot use {}: {error:#}", state.display());
                if !geteuid().is_root() {
                    return Failure::Operation(message + "; run this as root");
                }
                let from_system =
                    |cause: &(dyn Error + 'static)| cause.is::<io::Error>() || cause.is::<Errno>();
                if error.chain().any(from_system) {
                    Failure::Operation(message)
                } else {
                    let rule = "only root may have access to it, and links are not followed";
                    Failure::Integrity(format!("{message}; {rule}"))
                }
            })?;
        Ok(Self {
            config,
            state,
            lock: Some(lock),
        })
    }

    /// Loads the guard unless it is already up to date. Changes nothing if the
    /// configuration doesn't cover every needed port. Says what is guarded now.
    ///
    /// If the state directory can't be used, this loads the guard first and fails
    /// afterwards. Early in startup, for example, the disk may still be read-only, and
    /// an open port is worse than a missing record.
    pub fn apply(config: &'a Path, state: &'a Path, needed: &[Ports]) -> Result<String> {
        match Self::open(config, state) {
            Ok(guard) => guard.update(needed),
            Err(trouble) if !geteuid().is_root() => Err(trouble),
            Err(trouble) => {
                let outcome = Self::inspect(config, state).update(needed);
                let outcome = outcome.unwrap_or_else(|failure| failure.to_string());
                Err(trouble.with_note(outcome.trim_end()))
            }
        }
    }

    fn update(&self, needed: &[Ports]) -> Result<String> {
        let policy = config::load(self.config).map_err(|mistake| self.keep_guarding(mistake))?;
        config::require_covered(&policy, needed)?;
        let script = ruleset::render(&policy, self.state);
        let outcome = match self.problem(&script)? {
            None => "Already guarding".to_owned(),
            Some(problem) => {
                self.load(script)?;
                match problem {
                    // Somebody should know, even though it is repaired now.
                    Failure::Integrity(change) => format!("{change}\nNow guarding again:"),
                    _ => "Now guarding".to_owned(),
                }
            }
        };
        Ok(format!("{outcome} {}.\n", names(&policy).join(", ")))
    }

    pub fn verify(&self, needed: &[Ports]) -> Result<Policy> {
        let policy = config::load(self.config)?;
        config::require_covered(&policy, needed)?;
        match self.problem(&ruleset::render(&policy, self.state))? {
            Some(problem) => Err(problem.with_note("Run port-guard apply to load it again.")),
            None => Ok(policy),
        }
    }

    pub fn status(&self) -> Result<String> {
        let policy = self.verify(&[])?;
        let dropped = nft::dropped()?;
        let mut report = format!("Active and matches {}.\n", self.config.display());
        for (name, service) in &policy {
            let ports: Vec<_> = service.ports.iter().map(ToString::to_string).collect();
            report += &format!("\n{name}: {}\n  allowed: this machine\n", ports.join(", "));
            for source in &service.allowed {
                report += &format!("  allowed: {source}\n");
            }
            let packets = dropped.get(&ruleset::counter(name)).copied().unwrap_or(0);
            report += &format!("  blocked: {packets} packet(s) since loading\n");
        }
        Ok(report)
    }

    /// Needs no valid configuration. Forgets the rules too, or a later mistake in the
    /// configuration would bring them back.
    pub fn remove(&self) -> Result<()> {
        if nft::listing(self.state)?.is_some() {
            nft::run(&ruleset::unload())?;
        }
        self.forget()
    }

    /// Reports a configuration mistake, and makes sure the last rules that worked are in
    /// place. Usually they still are. After a restart nothing is loaded yet, and without
    /// them a typo would leave every port open.
    fn keep_guarding(&self, mistake: Failure) -> Failure {
        let outcome = match (nft::listing(self.state), self.loaded()) {
            (Ok(live), Some(last)) if live.as_ref() == Some(&last.live) => {
                "The rules loaded earlier are still active.".to_owned()
            }
            (Ok(_), Some(last)) => match self.load(last.script) {
                Ok(()) => "Loaded the last rules that worked instead.".to_owned(),
                Err(error) => format!("The last rules that worked would not load: {error}"),
            },
            (Ok(None), None) => "Nothing is guarded.".to_owned(),
            (Ok(Some(_)), None) => {
                "Some rules are loaded, but there is no usable record to check them against."
                    .to_owned()
            }
            (Err(error), _) => error.to_string(),
        };
        mistake.with_note(&outcome)
    }

    fn load(&self, script: String) -> Result<()> {
        // A firewall service that starts at this very moment may wipe the guard just after
        // it loads. It does so once, so trying again settles it. Counting the rules after
        // listing them shows any wipe up to then. Otherwise the record could describe an
        // emptied guard, and verify would take that for the real one.
        let expected = ruleset::count(&script);
        let mut attempts = 0..5;
        let live = loop {
            if attempts.next().is_none() {
                let message = "something keeps removing the guard as soon as it loads";
                return Err(Failure::Operation(message.to_owned()));
            }
            nft::run(&script)?;
            match nft::listing(self.state)? {
                Some(live) if nft::rule_count().ok() == Some(expected) => break live,
                _ => {}
            }
        };
        if self.lock.is_none() {
            return Ok(());
        }
        let schema = RECORD_SCHEMA.to_owned();
        let loaded = Loaded {
            schema,
            script,
            live,
        };
        self.remember(&loaded).map_err(|failure| {
            failure.with_note("The new rules are active, but verify can't confirm them.")
        })
    }

    fn remember(&self, loaded: &Loaded) -> Result<()> {
        let path = self.record_path();
        let failed = |error: &dyn std::fmt::Display| {
            Failure::Operation(format!("cannot write {}: {error:#}", path.display()))
        };
        let bytes = serde_json::to_vec(loaded).map_err(|error| failed(&error))?;
        let current = match read_atomic_document(&path, &authority()) {
            Ok(document) => document.map(|document| document.identity),
            // Damaged. Only root can have put it here, and the new one takes its place.
            Err(_) => self.forget().map(|()| None)?,
        };
        write_atomic_document(&path, &bytes, &authority(), current.as_ref())
            .map(drop)
            .map_err(|error| failed(&error))
    }

    fn forget(&self) -> Result<()> {
        let path = self.record_path();
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                let message = format!("cannot remove {}: {error}", path.display());
                Err(Failure::Operation(message))
            }
            _ => Ok(()),
        }
    }

    /// Why the live firewall doesn't match these rules, if it doesn't.
    fn problem(&self, script: &str) -> Result<Option<Failure>> {
        let Some(live) = nft::listing(self.state)? else {
            let message = "The guard is not loaded.";
            return Ok(Some(Failure::Operation(message.to_owned())));
        };
        let Some(loaded) = self.loaded() else {
            let message = "There is no usable record of what was loaded.";
            return Ok(Some(Failure::Operation(message.to_owned())));
        };
        Ok(if loaded.script != script {
            let message = "The configuration changed after the guard was loaded.";
            Some(Failure::Operation(message.to_owned()))
        } else if loaded.live != live {
            let message = "Something changed the guard's rules after they were loaded.";
            Some(Failure::Integrity(message.to_owned()))
        } else {
            None
        })
    }

    /// Nothing if no rules were loaded before, or if the record can't be relied on.
    fn loaded(&self) -> Option<Loaded> {
        let document = read_atomic_document(&self.record_path(), &authority()).ok()??;
        let loaded: Loaded = serde_json::from_slice(&document.bytes).ok()?;
        (loaded.schema == RECORD_SCHEMA).then_some(loaded)
    }

    fn record_path(&self) -> PathBuf {
        self.state.join("loaded.json")
    }
}

pub fn names(policy: &Policy) -> Vec<&str> {
    policy.keys().map(ServiceName::as_str).collect()
}

fn authority() -> DocumentAuthority {
    DocumentAuthority {
        owner_uid: user(),
        mode: 0o600,
        limit: 16 << 20,
    }
}

fn user() -> u32 {
    geteuid().as_raw()
}
