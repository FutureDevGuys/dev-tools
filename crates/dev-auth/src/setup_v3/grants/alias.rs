//! The `sudo-rs` stand-in of the grant component (ADR 0147): a root-owned
//! symlink to the installed release executable, published, replaced and
//! removed like the transparent `git` and `gh` launchers. Setup never
//! replaces or removes a `sudo-rs` that it does not own.
use super::*;

pub(super) const SUDO_RS: &str = "/usr/local/bin/sudo-rs";

/// One state of the stand-in path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Link {
    Absent,
    To(PathBuf),
}

/// The stand-in path and the owner that its symlink must have.
pub(super) struct Alias {
    pub path: PathBuf,
    pub owner_uid: u32,
}

impl Alias {
    pub(super) fn system() -> Self {
        Self {
            path: PathBuf::from(SUDO_RS),
            owner_uid: 0,
        }
    }

    /// One look at the path. Anything but absence or a symlink of the
    /// expected owner is foreign, and setup refuses it.
    pub(super) fn observe(&self) -> Result<Link> {
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Link::Absent),
            Err(error) => {
                Err(error).with_context(|| format!("inspect launcher {}", self.path.display()))
            }
            Ok(metadata)
                if metadata.file_type().is_symlink() && metadata.uid() == self.owner_uid =>
            {
                Ok(Link::To(fs::read_link(&self.path).with_context(|| {
                    format!("read launcher {}", self.path.display())
                })?))
            }
            Ok(_) => bail!(
                "refusing to replace an unowned launcher: {}",
                self.path.display()
            ),
        }
    }

    /// Move the path from `expected` to `target`, after a fresh look finds
    /// `expected`. Returns whether the path changed.
    pub(super) fn publish(&self, expected: &Link, target: &Link) -> Result<bool> {
        if self.observe()? != *expected {
            bail!(
                "launcher changed outside retained ownership: {}",
                self.path.display()
            );
        }
        if expected == target {
            return Ok(false);
        }
        match target {
            Link::Absent => fs::remove_file(&self.path)
                .with_context(|| format!("remove launcher {}", self.path.display()))?,
            Link::To(executable) => {
                let temporary = self
                    .path
                    .with_extension(format!("new-{}", std::process::id()));
                std::os::unix::fs::symlink(executable, &temporary)
                    .with_context(|| format!("stage launcher {}", self.path.display()))?;
                if let Err(error) = fs::rename(&temporary, &self.path) {
                    let _ = fs::remove_file(&temporary);
                    return Err(error)
                        .with_context(|| format!("install launcher {}", self.path.display()));
                }
            }
        }
        if let Some(parent) = self.path.parent() {
            fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .context("sync launcher directory")?;
        }
        Ok(true)
    }
}

/// The stand-in that `plan` installs: a link to its release executable while
/// the component is transparent, like the sudoers rule, and otherwise none.
pub(super) fn desired(plan: &SetupPlanV3) -> Link {
    if plan.intent.activation == Activation::Transparent {
        Link::To(release_executable(&plan.installation))
    } else {
        Link::Absent
    }
}

pub(super) fn release_executable(installation: &SetupPlan) -> PathBuf {
    installation
        .paths
        .data_root
        .join("versions")
        .join(&installation.request.version)
        .join("dev-auth")
}

/// The identity of a link target, as the grant payload records it.
pub(super) fn target_identity(executable: &Path) -> ArtifactIdentity {
    identity(executable.as_os_str().as_bytes())
}

/// The retained state of the stand-in before `generation` changed it.
pub(super) fn before(generation: &RetainedSetupGeneration) -> Result<Link> {
    let object = retained_object(generation, "grant_sudo_rs")?;
    match (&object.current.identity, &object.bytes) {
        (None, None) => Ok(Link::Absent),
        (Some(meta), None)
            if meta.object_type == "symlink"
                && meta.owner_uid == 0
                && meta.link_target.as_ref().is_some_and(|target| {
                    target_identity(target)
                        == (ArtifactIdentity {
                            length: meta.length,
                            sha256: meta.sha256.clone(),
                        })
                }) =>
        {
            Ok(Link::To(meta.link_target.clone().unwrap_or_default()))
        }
        _ => bail!("retained sudo-rs launcher has invalid custody"),
    }
}

/// Whether setup owns the observed stand-in `meta`: a root-owned symlink to
/// this release's executable, or to one in `recorded`, the links that the
/// previous generation published or retained as its owned prior state. This
/// is the rule of the transparent launchers, with the retained generation in
/// place of the previous installation receipt.
pub(super) fn owned(
    meta: &CurrentFileIdentity,
    executable: &Path,
    recorded: &[ArtifactIdentity],
) -> bool {
    meta.object_type == "symlink"
        && meta.owner_uid == 0
        && meta.link_target.as_ref().is_some_and(|target| {
            let found = target_identity(target);
            found.length == meta.length
                && found.sha256 == meta.sha256
                && (target == executable || recorded.contains(&found))
        })
}

/// The links that `previous` owns: the one its transparent payload published,
/// and the root-owned link it retained as the state before it, which its own
/// planning accepted only as owned.
pub(super) fn recorded(previous: Option<&RetainedSetupGeneration>) -> Vec<ArtifactIdentity> {
    let Some(previous) = previous else {
        return Vec::new();
    };
    let published = previous
        .plan
        .grant_payload
        .get("sudo_rs")
        .filter(|_| previous.plan.intent.activation == Activation::Transparent)
        .cloned();
    let retained = before(previous).ok().and_then(|link| match link {
        Link::To(target) => Some(target_identity(&target)),
        Link::Absent => None,
    });
    published.into_iter().chain(retained).collect()
}

/// A transition may start only from the retained state before it, or from
/// the state that it publishes, as an interrupted run leaves either one.
pub(super) fn require_known(current: &Link, before: &Link, desired: &Link) -> Result<()> {
    if current != before && current != desired {
        bail!("sudo-rs launcher changed outside the retained before/candidate pair");
    }
    Ok(())
}

/// Restoration, repair and uninstall may also start from absence, for
/// example after root removed the link by hand: absence is safe, and
/// publishing recreates the state that each of them leaves.
pub(super) fn require_known_or_absent(current: &Link, before: &Link, desired: &Link) -> Result<()> {
    if *current == Link::Absent {
        return Ok(());
    }
    require_known(current, before, desired)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        _root: tempfile::TempDir,
        alias: Alias,
        release: PathBuf,
    }

    fn fixture() -> Fixture {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let release = root.path().join("versions/0.5.9/dev-auth");
        Fixture {
            alias: Alias {
                path: bin.join("sudo-rs"),
                owner_uid: nix::unistd::Uid::effective().as_raw(),
            },
            release,
            _root: root,
        }
    }

    #[test]
    fn setup_installs_keeps_and_removes_its_stand_in() {
        let fixture = fixture();
        let installed = Link::To(fixture.release.clone());
        assert_eq!(fixture.alias.observe().unwrap(), Link::Absent);
        assert!(fixture.alias.publish(&Link::Absent, &installed).unwrap());
        assert_eq!(fs::read_link(&fixture.alias.path).unwrap(), fixture.release);
        assert_eq!(fixture.alias.observe().unwrap(), installed);
        assert!(
            !fixture.alias.publish(&installed, &installed).unwrap(),
            "a second apply keeps the stand-in unchanged"
        );
        assert_eq!(fs::read_link(&fixture.alias.path).unwrap(), fixture.release);
        assert!(fixture.alias.publish(&installed, &Link::Absent).unwrap());
        assert!(fs::symlink_metadata(&fixture.alias.path).is_err());
        assert!(!fixture.alias.publish(&Link::Absent, &Link::Absent).unwrap());
        let names = fs::read_dir(fixture.alias.path.parent().unwrap())
            .unwrap()
            .count();
        assert_eq!(names, 0, "no staged link remains");
    }

    #[test]
    fn restoration_returns_a_replaced_stand_in_to_its_previous_release() {
        let fixture = fixture();
        let previous = PathBuf::from("/usr/local/lib/dev-auth/versions/0.5.8/dev-auth");
        std::os::unix::fs::symlink(&previous, &fixture.alias.path).unwrap();
        let before = Link::To(previous.clone());
        let installed = Link::To(fixture.release.clone());
        assert!(fixture.alias.publish(&before, &installed).unwrap());
        require_known(&fixture.alias.observe().unwrap(), &before, &installed).unwrap();
        assert!(fixture.alias.publish(&installed, &before).unwrap());
        assert_eq!(fs::read_link(&fixture.alias.path).unwrap(), previous);
    }

    #[test]
    fn restoration_recreates_a_previous_stand_in_removed_by_hand() {
        let fixture = fixture();
        let previous = PathBuf::from("/usr/local/lib/dev-auth/versions/0.5.8/dev-auth");
        std::os::unix::fs::symlink(&previous, &fixture.alias.path).unwrap();
        let before = Link::To(previous.clone());
        let installed = Link::To(fixture.release.clone());
        assert!(fixture.alias.publish(&before, &installed).unwrap());
        fs::remove_file(&fixture.alias.path).unwrap();
        let current = fixture.alias.observe().unwrap();
        assert_eq!(current, Link::Absent);
        assert!(
            require_known(&current, &before, &installed).is_err(),
            "an upgrade's own apply still starts only from its pair"
        );
        require_known_or_absent(&current, &before, &installed).unwrap();
        assert!(fixture.alias.publish(&current, &before).unwrap());
        assert_eq!(fs::read_link(&fixture.alias.path).unwrap(), previous);
    }

    #[test]
    fn setup_refuses_a_foreign_sudo_rs() {
        let fixture = fixture();
        fs::write(&fixture.alias.path, b"#!/bin/sh\n").unwrap();
        let error = fixture.alias.observe().unwrap_err().to_string();
        assert!(
            error.contains("refusing to replace an unowned launcher"),
            "{error}"
        );
        assert!(fixture
            .alias
            .publish(&Link::Absent, &Link::To(fixture.release.clone()))
            .is_err());
        assert_eq!(fs::read(&fixture.alias.path).unwrap(), b"#!/bin/sh\n");

        // A symlink that setup did not publish is not one it may replace.
        fs::remove_file(&fixture.alias.path).unwrap();
        let elsewhere = PathBuf::from("/opt/sudo-rs/bin/sudo-rs");
        std::os::unix::fs::symlink(&elsewhere, &fixture.alias.path).unwrap();
        let current = fixture.alias.observe().unwrap();
        assert!(
            require_known(&current, &Link::Absent, &Link::To(fixture.release.clone())).is_err()
        );
        assert!(fixture
            .alias
            .publish(&Link::Absent, &Link::To(fixture.release.clone()))
            .is_err());
        assert_eq!(fs::read_link(&fixture.alias.path).unwrap(), elsewhere);
    }

    fn link(target: &str, owner_uid: u32) -> CurrentFileIdentity {
        let found = target_identity(Path::new(target));
        CurrentFileIdentity {
            object_type: "symlink".into(),
            owner_uid,
            mode: 0o777,
            link_count: 1,
            length: found.length,
            sha256: found.sha256,
            link_target: Some(target.into()),
        }
    }

    #[test]
    fn only_a_root_link_to_a_release_that_setup_installed_is_owned() {
        let executable = Path::new("/usr/local/lib/dev-auth/versions/0.5.9/dev-auth");
        let previous = "/usr/local/lib/dev-auth/versions/0.5.8/dev-auth";
        let recorded = [target_identity(Path::new(previous))];
        assert!(owned(
            &link(executable.to_str().unwrap(), 0),
            executable,
            &[]
        ));
        assert!(owned(&link(previous, 0), executable, &recorded));
        assert!(
            !owned(&link(previous, 0), executable, &[]),
            "a link that no retained generation recorded is foreign"
        );
        assert!(!owned(
            &link("/opt/sudo-rs/bin/sudo-rs", 0),
            executable,
            &recorded
        ));
        assert!(!owned(
            &link(executable.to_str().unwrap(), 1000),
            executable,
            &[]
        ));
        let mut file = link(executable.to_str().unwrap(), 0);
        file.object_type = "file".into();
        file.link_target = None;
        assert!(!owned(&file, executable, &[]));
    }
}
