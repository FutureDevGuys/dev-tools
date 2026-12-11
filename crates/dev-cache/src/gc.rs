use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use wait_timeout::ChildExt;
use walkdir::WalkDir;

use crate::artifacts::{self, ArtifactRecord};
use crate::cargo_intercept;
use crate::config::{GcConfig, GcLimits};
use crate::lease::{
    active_resource_ids, observe_active_resource_ids, CollectorLock, EntryClaim, RootLease,
};
use crate::repository::{
    classify_identity_record, current_identity_record, records_describe_same_workspace,
    scan_identity_issues, validate_identity_record, IdentityDisposition, IdentityIssue,
    IdentityRecord,
};
use crate::resources::{self, CleanupStrategy, ResourceKind, ResourceRecord};
use crate::root::RootHandle;
use crate::util::{now_unix, sweep_interrupted_writes, write_json_atomic};

mod orphan;

#[derive(Clone, Debug, Default)]
pub struct GcOverrides {
    pub max_bytes: Option<u64>,
    pub min_free_bytes: Option<u64>,
    pub target_free_bytes: Option<u64>,
    pub stale_after_days: Option<u64>,
    pub max_actions: Option<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GcAction {
    pub kind: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub companion_paths: Vec<PathBuf>,
    pub bytes: u64,
    pub reason: String,
    pub strategy: String,
    pub resource_id: Option<String>,
    pub last_used_unix: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GcAbstention {
    pub resource_id: Option<String>,
    pub path: PathBuf,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GcFailure {
    pub resource_id: Option<String>,
    pub path: PathBuf,
    pub phase: String,
    pub error: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GcReport {
    pub applied: bool,
    pub complete: bool,
    pub bytes_before: u64,
    pub bytes_selected: u64,
    pub bytes_reclaimed: u64,
    pub free_before: u64,
    pub free_after: u64,
    pub target_free_bytes: u64,
    pub target_shortfall_bytes: u64,
    pub size_limit_bytes: u64,
    pub size_limit_shortfall_bytes: u64,
    /// Cache the running commands hold, which no collection can remove.
    pub in_use_bytes: u64,
    pub actions: Vec<GcAction>,
    pub abstentions: Vec<GcAbstention>,
    pub failures: Vec<GcFailure>,
    pub trash_backlog: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct MaintenanceStatus {
    pub resources: usize,
    pub catalog_issues: Vec<resources::CatalogIssue>,
    pub repository_issues: Vec<IdentityIssue>,
    pub hazards: std::collections::BTreeMap<String, Vec<String>>,
    pub trash_backlog: usize,
    pub last_automatic: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_automatic_error: Option<AutomaticGcObservationError>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomaticGcObservationError {
    Unreadable,
    Malformed,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct TrashJournal {
    schema_version: u32,
    transaction_id: String,
    resource_id: Option<String>,
    original_paths: Vec<PathBuf>,
    trash_path: PathBuf,
    committed: bool,
    created_unix: u64,
}

pub(crate) fn limits(root: &RootHandle, policy: &GcConfig) -> Result<GcLimits> {
    Ok(policy.limits(fs2::total_space(&root.root)?))
}

/// Whether the volume is below its free-space minimum. Cheap: one filesystem call.
pub fn free_space_short(root: &RootHandle, policy: &GcConfig) -> Result<bool> {
    Ok(fs2::available_space(&root.root)? < limits(root, policy)?.min_free)
}

/// Whether another process is collecting right now.
pub(crate) fn collection_running(root: &RootHandle) -> bool {
    CollectorLock::try_new(root).is_ok_and(|lock| lock.is_none())
}

/// Whether the cache has outgrown its limit. Walks the whole cache.
pub fn size_limit_exceeded(root: &RootHandle, policy: &GcConfig) -> Result<bool> {
    let disposable = crate::space::measure_paths_with_progress(root, &[], |_| {})
        .map_err(anyhow::Error::msg)?
        .disposable;
    Ok(disposable > limits(root, policy)?.size)
}

pub fn pressure_needed(root: &RootHandle, policy: &GcConfig) -> Result<bool> {
    Ok(free_space_short(root, policy)? || size_limit_exceeded(root, policy)?)
}

pub fn maintenance_status(root: &RootHandle) -> Result<MaintenanceStatus> {
    let (records, issues) = resources::scan(root)?;
    let (last_automatic, last_automatic_error) =
        match fs::read(root.control().join("last-automatic-gc.json")) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(record) => (Some(record), None),
                Err(_) => (None, Some(AutomaticGcObservationError::Malformed)),
            },
            Err(error) if error.kind() == ErrorKind::NotFound => (None, None),
            Err(_) => (None, Some(AutomaticGcObservationError::Unreadable)),
        };
    Ok(MaintenanceStatus {
        resources: records.len(),
        catalog_issues: issues,
        repository_issues: scan_identity_issues(root)?,
        hazards: resources::hazard_map(&records),
        trash_backlog: trash_backlog(root)?,
        last_automatic,
        last_automatic_error,
    })
}

pub fn collect(
    root: &RootHandle,
    policy: &GcConfig,
    artifact_stale_after_days: u64,
    overrides: &GcOverrides,
    apply: bool,
) -> Result<GcReport> {
    collect_with_progress(
        root,
        policy,
        artifact_stale_after_days,
        overrides,
        apply,
        |_| {},
    )
}

pub(crate) fn collect_with_progress(
    root: &RootHandle,
    policy: &GcConfig,
    artifact_stale_after_days: u64,
    overrides: &GcOverrides,
    apply: bool,
    mut progress: impl FnMut(u64),
) -> Result<GcReport> {
    let mut coordination = Coordination::try_new(root, apply)?
        .context("cache root is busy with another collection or a root-wide operation")?;
    collect_with_lease(
        root,
        policy,
        artifact_stale_after_days,
        overrides,
        &mut coordination,
        &mut progress,
    )
}

/// What one collection holds. An applied collection shares the root with
/// running commands, so it never waits for them to finish and they never fail
/// because of it; entry claims decide what it may remove.
struct Coordination {
    root: Option<RootLease>,
    collector: Option<CollectorLock>,
}

impl Coordination {
    fn try_new(root: &RootHandle, apply: bool) -> Result<Option<Self>> {
        if !apply {
            return Ok(RootLease::try_shared_read_only(root)?.map(|lease| Self {
                root: Some(lease),
                collector: None,
            }));
        }
        let Some(lease) = RootLease::try_shared(root, "gc")? else {
            return Ok(None);
        };
        // Bookkeeping needs a little room even on a completely full volume.
        spend_reserve(root);
        let Some(collector) = CollectorLock::try_new(root)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            root: Some(lease),
            collector: Some(collector),
        }))
    }

    /// Run a root-wide step if no command is using the root, else `None`.
    fn exclusively<T>(
        &mut self,
        root: &RootHandle,
        step: impl FnOnce() -> Result<T>,
    ) -> Result<Option<T>> {
        self.root = None;
        let result = RootLease::try_exclusive(root)?.map(|_lease| step());
        self.root = Some(RootLease::shared(root, "gc")?);
        result.transpose()
    }
}

/// Collect unless another collection or a root-wide operation is under way.
/// Running commands do not prevent it.
pub fn collect_if_idle(
    root: &RootHandle,
    policy: &GcConfig,
    artifact_stale_after_days: u64,
    overrides: &GcOverrides,
    apply: bool,
) -> Result<Option<GcReport>> {
    let Some(mut coordination) = Coordination::try_new(root, apply)? else {
        return Ok(None);
    };
    collect_with_lease(
        root,
        policy,
        artifact_stale_after_days,
        overrides,
        &mut coordination,
        &mut |_| {},
    )
    .map(Some)
}

fn collect_with_lease(
    root: &RootHandle,
    policy: &GcConfig,
    artifact_stale_after_days: u64,
    overrides: &GcOverrides,
    coordination: &mut Coordination,
    progress: &mut dyn FnMut(u64),
) -> Result<GcReport> {
    progress(0);
    let apply = coordination.collector.is_some();
    let mut failures = Vec::new();
    crate::space::validate_root(root)
        .map_err(anyhow::Error::msg)
        .context("cache root is not safe to collect")?;
    if apply {
        recover_trash(root, &mut failures)?;
        for directory in ["leases", "resources"] {
            sweep_interrupted_writes(&root.control().join(directory))?;
        }
    }
    let free_before = fs2::available_space(&root.root)?;
    let stale_days = overrides
        .stale_after_days
        .unwrap_or(policy.stale_after_days);
    let GcLimits {
        size: size_limit,
        min_free,
        target_free,
        critical_free: floor,
    } = limits(
        root,
        &GcConfig {
            max_bytes: overrides.max_bytes.or(policy.max_bytes),
            min_free_bytes: overrides.min_free_bytes.or(policy.min_free_bytes),
            target_free_bytes: overrides.target_free_bytes.or(policy.target_free_bytes),
            ..policy.clone()
        },
    )?;
    let now = now_unix();
    let active_resource_ids = if apply {
        active_resource_ids(root)?
    } else {
        observe_active_resource_ids(root)?
    };
    let active_paths = active_resource_paths(root, &active_resource_ids)?;
    let mut abstentions = Vec::new();
    let (repository_actions, repository_abstentions) =
        repository_actions(root, now, stale_days, policy, &active_paths)?;
    let mut actions = repository_actions;
    abstentions.extend(repository_abstentions);
    let (artifact_actions, artifact_abstentions) =
        artifact_actions(root, now, artifact_stale_after_days)?;
    actions.extend(artifact_actions);
    abstentions.extend(artifact_abstentions);
    let (records, catalog_issues) = resources::scan(root)?;
    let catalog_complete = catalog_issues.is_empty();
    let (resource_actions, resource_abstentions) = resource_actions(
        root,
        now,
        stale_days,
        policy,
        &active_resource_ids,
        &records,
        catalog_issues,
    )?;
    actions.extend(resource_actions);
    abstentions.extend(resource_abstentions);
    let orphan_groups = orphan::link_actions(
        &orphan::Admission {
            root,
            policy,
            now,
            active_paths: &active_paths,
        },
        &records,
        catalog_complete,
        &mut actions,
        &mut abstentions,
    );
    remove_nested_actions(&mut actions);
    let (bytes_before, in_use_bytes) =
        measure_action_sizes(root, &mut actions, &active_paths, progress).map_err(|error| {
            // What recovery could not read is usually why measuring fails.
            failures
                .iter()
                .fold(error, |error, failure| error.context(failure.error.clone()))
        })?;
    let space_short = free_before < min_free;
    let oversized = bytes_before > size_limit;
    actions.sort_by(|left, right| {
        action_age_rank(left)
            .cmp(&action_age_rank(right))
            .then(left.last_used_unix.cmp(&right.last_used_unix))
            .then(left.resource_id.cmp(&right.resource_id))
            .then(left.path.cmp(&right.path))
    });
    // Oldest first, until the targets are met. Entries used recently go only
    // while the volume itself is nearly full.
    let needed_for_free = if space_short {
        target_free.saturating_sub(free_before)
    } else {
        0
    };
    let needed_for_size = if oversized {
        // Leave a margin, so the next command does not start another pass.
        bytes_before - (size_limit - size_limit / 10)
    } else {
        0
    };
    let needed = needed_for_free.max(needed_for_size);
    let critical = if free_before < floor {
        // Clear past the floor, or the next command starts right at it.
        (2 * floor).saturating_sub(free_before)
    } else {
        0
    };
    let mut selected = 0_u64;
    let mut retained = Vec::with_capacity(actions.len());
    for action in actions {
        let wanted = match action.reason.as_str() {
            "pressure" => selected < needed,
            "critical-pressure" => selected < critical,
            _ => true,
        };
        if wanted {
            selected = selected
                .checked_add(action.bytes)
                .context("selected cache bytes overflow")?;
            retained.push(action);
        }
    }
    actions = retained;
    let mut work_remaining = false;
    if let Some(limit) = overrides.max_actions {
        work_remaining = actions.len() > limit;
        actions.truncate(limit);
    }
    let bytes_selected = selected_bytes(&actions)?;
    if apply {
        let planned = records
            .iter()
            .map(|record| (record.resource_id.as_str(), record))
            .collect::<HashMap<_, _>>();
        let context = ApplyContext {
            root,
            policy,
            planned: &planned,
            orphans: &orphan_groups,
        };
        for action in &actions {
            match context.apply(action, coordination) {
                Ok(None) => {}
                Ok(Some(reason)) => abstentions.push(GcAbstention {
                    resource_id: action.resource_id.clone(),
                    path: action.path.clone(),
                    reason: reason.to_owned(),
                }),
                Err(error) => failures.push(GcFailure {
                    resource_id: action.resource_id.clone(),
                    path: action.path.clone(),
                    phase: "apply".to_owned(),
                    error: format!("{error:#}"),
                }),
            }
        }
        keep_reserve(root);
    }
    let free_after = fs2::available_space(&root.root)?;
    // A preview never reclaims bytes. Reuse its initial observation rather than
    // scanning the whole domain again or attributing concurrent work to GC.
    let bytes_after = if apply {
        let measurement = crate::space::measure_paths_with_progress(root, &[], progress)
            .map_err(anyhow::Error::msg)
            .context("observe cache size after applied collection; actions may already have changed cache state")?;
        measurement.disposable
    } else {
        bytes_before
    };
    let bytes_reclaimed = if apply {
        bytes_before.saturating_sub(bytes_after)
    } else {
        0
    };
    let target_shortfall_bytes = if space_short {
        target_free.saturating_sub(free_after)
    } else {
        0
    };
    let size_limit_shortfall_bytes = bytes_after.saturating_sub(size_limit);
    // Trash that cannot be listed is certainly not cleared.
    let trash_backlog = trash_backlog(root).unwrap_or(1);
    Ok(GcReport {
        applied: apply,
        complete: failures.is_empty() && trash_backlog == 0 && !work_remaining,
        bytes_before,
        bytes_selected,
        bytes_reclaimed,
        free_before,
        free_after,
        target_free_bytes: target_free,
        target_shortfall_bytes,
        size_limit_bytes: size_limit,
        size_limit_shortfall_bytes,
        in_use_bytes,
        actions,
        abstentions,
        failures,
        trash_backlog,
    })
}

/// Room for the records a collection writes before it has freed anything.
const RESERVE_BYTES: u64 = 1024 * 1024;

fn reserve_path(root: &RootHandle) -> PathBuf {
    root.control().join("gc-reserve")
}

fn spend_reserve(root: &RootHandle) {
    if fs2::available_space(&root.root).is_ok_and(|free| free < RESERVE_BYTES) {
        let _ = fs::remove_file(reserve_path(root));
        // A root filled before it had a reserve still has this record, which
        // the collection writes again at its end.
        let _ = fs::remove_file(root.control().join("last-automatic-gc.json"));
    }
}

/// Best effort: a collection works without the reserve unless the volume is
/// completely full.
fn keep_reserve(root: &RootHandle) {
    let path = reserve_path(root);
    if fs::symlink_metadata(&path).is_err()
        && fs2::available_space(&root.root).is_ok_and(|free| free > 64 * RESERVE_BYTES)
        && fs::write(&path, vec![0xA5; RESERVE_BYTES as usize]).is_err()
    {
        let _ = fs::remove_file(&path);
    }
}

fn measured_action(action: &GcAction) -> bool {
    // Artifact objects retain record/companion accounting; identity rehomes
    // retain their zero-byte estimate. These are not directory-size candidates.
    !matches!(action.kind.as_str(), "artifact" | "repository-identity")
}

fn measure_action_sizes(
    root: &RootHandle,
    actions: &mut [GcAction],
    active_paths: &[PathBuf],
    progress: &mut dyn FnMut(u64),
) -> Result<(u64, u64)> {
    let in_use = active_paths
        .iter()
        .filter(|path| path.is_dir())
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let paths = actions
        .iter()
        .filter(|action| measured_action(action))
        .flat_map(|action| measured_paths(action).iter().cloned())
        .chain(in_use.iter().cloned())
        .collect::<Vec<_>>();
    let measurement = crate::space::measure_paths_with_progress(root, &paths, progress)
        .map_err(anyhow::Error::msg)
        .context("observe cache sizes before collection actions")?;
    for action in actions.iter_mut().filter(|action| measured_action(action)) {
        action.bytes = measured_paths(action)
            .iter()
            .try_fold(0_u64, |total, path| {
                total
                    .checked_add(
                        *measurement
                            .paths
                            .get(path)
                            .context("missing admitted cache size observation")?,
                    )
                    .context("compound cache size overflow")
            })?;
    }
    // An entry inside another entry in use is already part of its size.
    let in_use_bytes = in_use
        .iter()
        .filter(|path| {
            !path
                .ancestors()
                .skip(1)
                .any(|parent| in_use.contains(parent))
        })
        .map(|path| measurement.paths[path])
        .sum();
    Ok((measurement.disposable, in_use_bytes))
}

fn measured_paths(action: &GcAction) -> &[PathBuf] {
    if action.kind == orphan::ACTION_KIND {
        &action.companion_paths
    } else {
        std::slice::from_ref(&action.path)
    }
}

fn selected_bytes(actions: &[GcAction]) -> Result<u64> {
    actions
        .iter()
        .try_fold(0_u64, |total, action| total.checked_add(action.bytes))
        .context("selected cache bytes overflow")
}

fn resource_actions(
    root: &RootHandle,
    now: u64,
    stale_days: u64,
    policy: &GcConfig,
    active_resource_ids: &std::collections::BTreeSet<String>,
    records: &[ResourceRecord],
    issues: Vec<resources::CatalogIssue>,
) -> Result<(Vec<GcAction>, Vec<GcAbstention>)> {
    let mut actions = Vec::new();
    let mut abstentions = issues
        .into_iter()
        .map(|issue| GcAbstention {
            resource_id: None,
            path: issue.path,
            reason: issue.reason,
        })
        .collect::<Vec<_>>();
    for record in records {
        let path = match resources::absolute_path(root, record) {
            Ok(path) => path,
            Err(error) => {
                abstentions.push(GcAbstention {
                    resource_id: Some(record.resource_id.clone()),
                    path: root.platform_root.join(&record.relative_path),
                    reason: format!("invalid resource containment: {error:#}"),
                });
                continue;
            }
        };
        if active_resource_ids.contains(&record.resource_id) {
            abstentions.push(GcAbstention {
                resource_id: Some(record.resource_id.clone()),
                path,
                reason: "resource is held by an active routed command".to_owned(),
            });
            continue;
        }
        if record.cleanup == CleanupStrategy::Retain {
            abstentions.push(GcAbstention {
                resource_id: Some(record.resource_id.clone()),
                path,
                reason: "retained final build outputs are not disposable cache".to_owned(),
            });
            continue;
        }
        if !record.hazards.is_empty() {
            abstentions.push(GcAbstention {
                resource_id: Some(record.resource_id.clone()),
                path,
                reason: format!(
                    "resource has persistent safety hazards: {}",
                    record
                        .hazards
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
            continue;
        }
        if !path.exists() {
            continue;
        }
        let last_used = record
            .last_completed_unix
            .unwrap_or(record.last_started_unix)
            .max(record.last_maintained_unix.unwrap_or(0));
        let age = now.saturating_sub(last_used);
        let stale_after_seconds = if matches!(
            record.kind,
            ResourceKind::GoTemp | ResourceKind::CcacheTemp | ResourceKind::GenericTemp
        ) {
            policy.temp_grace_hours.saturating_mul(3_600)
        } else {
            stale_days.saturating_mul(86_400)
        };
        let reason = if age >= stale_after_seconds {
            "stale"
        } else if age >= policy.pressure_min_age_hours.saturating_mul(3_600) {
            "pressure"
        } else {
            "critical-pressure"
        };
        actions.push(GcAction {
            kind: format!("{:?}", record.kind).to_lowercase(),
            path: path.clone(),
            destination: None,
            companion_paths: Vec::new(),
            bytes: 0, // Filled from the shared domain observation after metadata admission.
            reason: reason.to_owned(),
            strategy: format!("{:?}", record.cleanup).to_lowercase(),
            resource_id: Some(record.resource_id.clone()),
            last_used_unix: last_used,
        });
    }
    Ok((actions, abstentions))
}

fn repository_actions(
    root: &RootHandle,
    now: u64,
    stale_days: u64,
    policy: &GcConfig,
    active_paths: &[PathBuf],
) -> Result<(Vec<GcAction>, Vec<GcAbstention>)> {
    let mut actions = Vec::new();
    let mut abstentions = Vec::new();
    if !root.repos().is_dir() {
        return Ok((actions, abstentions));
    }
    for prefix in fs::read_dir(root.repos())? {
        let prefix = prefix?;
        if !prefix.file_type()?.is_dir() {
            continue;
        }
        let entries = match fs::read_dir(prefix.path()) {
            Ok(entries) => entries,
            Err(error) => {
                abstentions.push(GcAbstention {
                    resource_id: None,
                    path: prefix.path(),
                    reason: format!("workspace directory cannot be read: {error}"),
                });
                continue;
            }
        };
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let identity_path = entry.path().join("identity.json");
            let record = match fs::read(&identity_path)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| {
                    serde_json::from_slice::<IdentityRecord>(&bytes).map_err(Into::into)
                }) {
                Ok(record) => record,
                Err(error) => {
                    abstentions.push(GcAbstention {
                        resource_id: None,
                        path: entry.path(),
                        reason: format!("invalid repository ownership record: {error:#}"),
                    });
                    continue;
                }
            };
            match classify_identity_record(root, &entry.path(), &record) {
                Ok(IdentityDisposition::RootScoped {
                    legacy_path: _,
                    destination,
                }) => {
                    if path_overlaps_any(&entry.path(), active_paths)
                        || path_overlaps_any(&destination, active_paths)
                    {
                        abstentions.push(GcAbstention {
                            resource_id: None,
                            path: entry.path(),
                            reason: "workspace identity is held by an active routed command"
                                .to_owned(),
                        });
                        continue;
                    }
                    if let Err(error) =
                        verify_identity_reconciliation(root, &entry.path(), &destination, &record)
                    {
                        abstentions.push(GcAbstention {
                            resource_id: None,
                            path: entry.path(),
                            reason: format!(
                                "workspace identity reconciliation abstained: {error:#}"
                            ),
                        });
                        continue;
                    }
                    actions.push(GcAction {
                        kind: "repository-identity".to_owned(),
                        path: entry.path(),
                        destination: Some(destination),
                        companion_paths: Vec::new(),
                        bytes: 0,
                        reason: "identity-reconciliation".to_owned(),
                        strategy: "atomic-rehome".to_owned(),
                        resource_id: None,
                        last_used_unix: record.last_used_unix,
                    });
                    continue;
                }
                Ok(IdentityDisposition::UnknownSelfBound { destination }) => {
                    if is_empty_identity_duplicate(root, &entry.path(), &destination, &record)? {
                        actions.push(GcAction {
                            kind: "repository-identity-duplicate".to_owned(),
                            path: entry.path(),
                            destination: None,
                            companion_paths: Vec::new(),
                            bytes: 0, // Filled from the shared domain observation.
                            reason: "duplicate-identity-record".to_owned(),
                            strategy: "owneddirectory".to_owned(),
                            resource_id: None,
                            last_used_unix: record.last_used_unix,
                        });
                    } else {
                        abstentions.push(GcAbstention {
                            resource_id: None,
                            path: entry.path(),
                            reason: "workspace identity generation is unknown and is not an empty duplicate"
                                .to_owned(),
                        });
                    }
                    continue;
                }
                Ok(IdentityDisposition::Current) => {}
                Err(error) => {
                    abstentions.push(GcAbstention {
                        resource_id: None,
                        path: entry.path(),
                        reason: format!("invalid repository ownership record: {error:#}"),
                    });
                    continue;
                }
            }
            let age = now.saturating_sub(record.last_used_unix);
            let orphan = !record.canonical_worktree.exists();
            let threshold = if orphan {
                policy.orphan_grace_days.saturating_mul(86_400)
            } else {
                stale_days.saturating_mul(86_400)
            };
            if age >= threshold && !path_overlaps_any(&entry.path(), active_paths) {
                actions.push(GcAction {
                    kind: "repository".to_owned(),
                    path: entry.path(),
                    destination: None,
                    companion_paths: Vec::new(),
                    bytes: 0, // Filled from the shared domain observation.
                    reason: if orphan { "orphan" } else { "stale" }.to_owned(),
                    strategy: "owneddirectory".to_owned(),
                    resource_id: None,
                    last_used_unix: record.last_used_unix,
                });
            }
        }
    }
    Ok((actions, abstentions))
}

fn active_resource_paths(
    root: &RootHandle,
    active_resource_ids: &std::collections::BTreeSet<String>,
) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for resource_id in active_resource_ids {
        // Without a catalog record there is nothing to plan against, and the
        // entry's lock still keeps it out of reach.
        if let Some(record) = resources::get(root, resource_id)? {
            paths.push(resources::absolute_path(root, &record)?);
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn path_overlaps_any(path: &Path, active_paths: &[PathBuf]) -> bool {
    active_paths
        .iter()
        .any(|active| active.starts_with(path) || path.starts_with(active))
}

fn artifact_actions(
    root: &RootHandle,
    now: u64,
    stale_days: u64,
) -> Result<(Vec<GcAction>, Vec<GcAbstention>)> {
    let mut actions = Vec::new();
    let mut abstentions = Vec::new();
    let metadata = crate::util::join_slashed(&root.platform_root, "artifacts/metadata");
    if !metadata.is_dir() {
        return Ok((actions, abstentions));
    }
    for entry in fs::read_dir(metadata)? {
        let entry = entry?;
        let record = match fs::read(entry.path())
            .map_err(anyhow::Error::from)
            .and_then(|bytes| serde_json::from_slice::<ArtifactRecord>(&bytes).map_err(Into::into))
        {
            Ok(record) => record,
            Err(error) => {
                abstentions.push(GcAbstention {
                    resource_id: None,
                    path: entry.path(),
                    reason: format!("malformed artifact metadata: {error:#}"),
                });
                continue;
            }
        };
        if now.saturating_sub(record.last_verified_unix) < stale_days.saturating_mul(86_400) {
            continue;
        }
        let object = match artifacts::object_path(root, &record.digest) {
            Ok(path) => path,
            Err(error) => {
                abstentions.push(GcAbstention {
                    resource_id: None,
                    path: entry.path(),
                    reason: format!("invalid artifact digest: {error:#}"),
                });
                continue;
            }
        };
        let required_metadata = artifacts::metadata_path(root, &record.digest)?;
        if required_metadata != entry.path() {
            abstentions.push(GcAbstention {
                resource_id: None,
                path: entry.path(),
                reason: "artifact metadata filename does not match its digest".to_owned(),
            });
            continue;
        }
        let mut companions = Vec::new();
        if object.exists() {
            companions.push(object.clone());
        }
        companions.push(entry.path());
        actions.push(GcAction {
            kind: "artifact".to_owned(),
            path: object,
            destination: None,
            companion_paths: companions,
            bytes: record.size.saturating_add(entry.metadata()?.len()),
            reason: "stale".to_owned(),
            strategy: "owneddirectory".to_owned(),
            resource_id: Some(record.digest),
            last_used_unix: record.last_verified_unix,
        });
    }
    Ok((actions, abstentions))
}

fn remove_nested_actions(actions: &mut Vec<GcAction>) {
    // A large plan must not compare every resource against every workspace.
    // Use path-depth ancestor checks with logarithmic root lookups instead of
    // scanning every repository for every action.
    let repository_roots = actions
        .iter()
        .filter(|action| action.kind == "repository" || action.kind == orphan::ACTION_KIND)
        .flat_map(|action| measured_paths(action).iter().cloned())
        .collect::<std::collections::BTreeSet<_>>();
    let covers_all_paths = repository_roots.contains(Path::new(""));
    actions.retain(|action| {
        // Ancestors stop at a rooted Windows prefix (for example C:\), whereas
        // starts_with also accepts its prefix-only form (C:).
        let prefix_is_root = match action.path.components().next() {
            Some(std::path::Component::Prefix(prefix)) => {
                repository_roots.contains(Path::new(prefix.as_os_str()))
            }
            _ => false,
        };
        action.kind == "repository"
            || action.kind == orphan::ACTION_KIND
            || (!covers_all_paths
                && !prefix_is_root
                && !action
                    .path
                    .ancestors()
                    .any(|ancestor| repository_roots.contains(ancestor)))
    });
}

/// Everything an action is checked against before it removes anything.
struct ApplyContext<'a> {
    root: &'a RootHandle,
    policy: &'a GcConfig,
    planned: &'a HashMap<&'a str, &'a ResourceRecord>,
    orphans: &'a BTreeMap<PathBuf, orphan::Evidence>,
}

impl ApplyContext<'_> {
    /// Apply one action, or say why it no longer applies. Its entries are
    /// claimed only until they are out of the cache; deleting the bytes, which
    /// is the slow part, happens after commands can use those entries again.
    fn apply(
        &self,
        action: &GcAction,
        coordination: &mut Coordination,
    ) -> Result<Option<&'static str>> {
        let root = self.root;
        let retained = root.platform_root.join("outputs");
        if std::iter::once(&action.path)
            .chain(&action.companion_paths)
            .chain(action.destination.iter())
            .any(|path| path.starts_with(&retained) || retained.starts_with(path))
        {
            bail!("retained output paths cannot be collected");
        }
        let identity_step = match action.kind.as_str() {
            "repository-identity" => Some(reconcile_repository_identity as fn(_, _) -> _),
            "repository-identity-duplicate" => {
                Some(remove_empty_identity_duplicate as fn(_, _) -> _)
            }
            _ => None,
        };
        if let Some(step) = identity_step {
            // Moving a workspace rewrites records of entries below it.
            return Ok(
                match coordination.exclusively(root, || step(root, action))? {
                    Some(()) => None,
                    None => {
                        Some("workspace identity is reconciled when no routed command is running")
                    }
                },
            );
        }
        let workspace = matches!(action.kind.as_str(), "repository" | orphan::ACTION_KIND)
            .then(|| action.path.file_name())
            .flatten()
            .map(|name| name.to_string_lossy().into_owned());
        let Some(claim) = EntryClaim::try_new(root, workspace.iter().chain(&action.resource_id))?
        else {
            return Ok(Some("entry is in use by a running command"));
        };
        if action.kind == orphan::ACTION_KIND {
            let staged = orphan::apply(
                root,
                self.policy,
                action,
                self.orphans
                    .get(&action.path)
                    .context("missing current orphan admission")?,
            )?;
            drop(claim);
            return staged.delete().map(|()| None);
        }
        let mut all_absent = true;
        for path in std::iter::once(&action.path).chain(&action.companion_paths) {
            all_absent &= observe_path(path)?.is_none();
        }
        if all_absent {
            return Ok(None);
        }
        if !self.unchanged(action)? {
            return Ok(Some(
                "entry was used again after this collection was planned",
            ));
        }
        let record = action
            .resource_id
            .as_deref()
            .filter(|_| action.kind != "artifact")
            .and_then(|id| self.planned.get(id).copied());
        if record.is_some_and(|record| record.cleanup == CleanupStrategy::Retain) {
            bail!("retained final outputs cannot be collected");
        }
        if let Some(record) =
            record.filter(|record| record.cleanup == CleanupStrategy::SccacheServerAware)
        {
            stop_sccache(record, &action.path)?;
        }
        let staged = stage(root, action)?;
        if let Some(record) = record {
            resources::remove_record(root, &record.resource_id)?;
        }
        if action.kind == "repository" {
            for (id, nested) in self.planned {
                if resources::absolute_path(root, nested)
                    .is_ok_and(|path| path.starts_with(&action.path))
                {
                    resources::remove_record(root, id)?;
                }
            }
        }
        drop(claim);
        staged.delete()?;
        Ok(None)
    }

    /// Commands run while a collection plans. Once its entries are claimed,
    /// only evidence that still reads as planned may be acted on.
    fn unchanged(&self, action: &GcAction) -> Result<bool> {
        let root = self.root;
        Ok(
            match (action.kind.as_str(), action.resource_id.as_deref()) {
                ("repository", _) => {
                    let bytes = fs::read(action.path.join("identity.json"))?;
                    serde_json::from_slice::<IdentityRecord>(&bytes)?.last_used_unix
                        == action.last_used_unix
                }
                ("artifact", Some(digest)) => {
                    let bytes = fs::read(artifacts::metadata_path(root, digest)?)?;
                    serde_json::from_slice::<ArtifactRecord>(&bytes)?.last_verified_unix
                        == action.last_used_unix
                }
                (_, Some(id)) => {
                    resources::get(root, id)?.as_ref() == self.planned.get(id).copied()
                }
                _ => bail!("collection action has no ownership evidence"),
            },
        )
    }
}

fn remove_empty_identity_duplicate(root: &RootHandle, action: &GcAction) -> Result<()> {
    let record: IdentityRecord = serde_json::from_slice(
        &fs::read(action.path.join("identity.json"))
            .with_context(|| format!("read duplicate identity {}", action.path.display()))?,
    )
    .context("parse duplicate workspace identity")?;
    let destination = match classify_identity_record(root, &action.path, &record)? {
        IdentityDisposition::UnknownSelfBound { destination } => destination,
        _ => bail!("workspace identity changed after the collection plan was created"),
    };
    if !is_empty_identity_duplicate(root, &action.path, &destination, &record)? {
        bail!("workspace identity is no longer a safe empty duplicate");
    }
    stage(root, action)?.delete()?;
    remove_empty_prefix(action.path.parent(), &root.repos())
}

fn verify_identity_reconciliation(
    root: &RootHandle,
    source: &Path,
    destination: &Path,
    source_record: &IdentityRecord,
) -> Result<()> {
    validate_action_path(root, source)?;
    validate_action_destination(root, destination)?;
    if source == destination {
        return Ok(());
    }
    if !destination.exists() {
        return Ok(());
    }
    let destination_record: IdentityRecord =
        serde_json::from_slice(&fs::read(destination.join("identity.json")).with_context(
            || format!("read current workspace identity {}", destination.display()),
        )?)
        .context("parse current workspace identity")?;
    validate_identity_record(root, destination, &destination_record)?;
    if !records_describe_same_workspace(source_record, &destination_record) {
        bail!("current destination describes a different workspace");
    }
    verify_mergeable_tree(root, source, destination, true)
}

fn is_empty_identity_duplicate(
    root: &RootHandle,
    source: &Path,
    destination: &Path,
    source_record: &IdentityRecord,
) -> Result<bool> {
    if source == destination || !destination.is_dir() {
        return Ok(false);
    }
    validate_action_path(root, source)?;
    validate_action_destination(root, destination)?;
    if !contains_only_identity_and_empty_directories(source)? {
        return Ok(false);
    }
    let destination_record: IdentityRecord = match fs::read(destination.join("identity.json"))
        .map_err(anyhow::Error::from)
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(Into::into))
    {
        Ok(record) => record,
        Err(_) => return Ok(false),
    };
    if validate_identity_record(root, destination, &destination_record).is_err() {
        return Ok(false);
    }
    Ok(records_describe_same_workspace(
        source_record,
        &destination_record,
    ))
}

fn contains_only_identity_and_empty_directories(source: &Path) -> Result<bool> {
    let identity = source.join("identity.json");
    let mut found_identity = false;
    for entry in WalkDir::new(source).follow_links(false) {
        let entry = entry?;
        if entry.path() == source {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
            return Ok(false);
        }
        if metadata.is_dir() {
            continue;
        }
        if metadata.is_file() && entry.path() == identity {
            found_identity = true;
            continue;
        }
        return Ok(false);
    }
    Ok(found_identity)
}

fn reconcile_repository_identity(root: &RootHandle, action: &GcAction) -> Result<()> {
    let destination = action
        .destination
        .as_deref()
        .context("workspace identity action has no destination")?;
    let source_record: IdentityRecord = serde_json::from_slice(
        &fs::read(action.path.join("identity.json"))
            .with_context(|| format!("read workspace identity {}", action.path.display()))?,
    )
    .context("parse workspace identity during reconciliation")?;
    let disposition = classify_identity_record(root, &action.path, &source_record)?;
    let legacy_path = match disposition {
        IdentityDisposition::RootScoped {
            legacy_path,
            destination: expected,
        } if expected == destination => legacy_path,
        _ => bail!("workspace identity changed after the collection plan was created"),
    };
    verify_identity_reconciliation(root, &action.path, destination, &source_record)?;
    if action.path != destination {
        if destination.exists() {
            resources::rebase_under(root, &legacy_path, destination)?;
            merge_tree(root, &action.path, destination, true)?;
        } else {
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&action.path, destination).with_context(|| {
                format!(
                    "atomically rehome workspace cache {} to {}",
                    action.path.display(),
                    destination.display()
                )
            })?;
            resources::rebase_under(root, &legacy_path, destination)?;
        }
    } else {
        resources::rebase_under(root, &legacy_path, destination)?;
    }
    let mut current = current_identity_record(root, &source_record);
    if let Ok(bytes) = fs::read(destination.join("identity.json")) {
        if let Ok(existing) = serde_json::from_slice::<IdentityRecord>(&bytes) {
            if validate_identity_record(root, destination, &existing).is_ok()
                && records_describe_same_workspace(&source_record, &existing)
            {
                current.created_unix = current.created_unix.min(existing.created_unix);
                current.last_used_unix = current.last_used_unix.max(existing.last_used_unix);
            }
        }
    }
    write_json_atomic(&destination.join("identity.json"), &current)?;
    remove_empty_prefix(action.path.parent(), &root.repos())?;
    Ok(())
}

fn verify_mergeable_tree(
    root: &RootHandle,
    source: &Path,
    destination: &Path,
    workspace_root: bool,
) -> Result<()> {
    validate_action_path(root, source)?;
    validate_action_destination(root, destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        if workspace_root && entry.file_name() == "identity.json" {
            continue;
        }
        let source_child = entry.path();
        let destination_child = destination.join(entry.file_name());
        let source_type = entry.file_type()?;
        if source_type.is_symlink() || is_reparse_point(&entry.metadata()?) {
            bail!(
                "workspace cache contains a link at {}",
                source_child.display()
            );
        }
        if !destination_child.exists() {
            continue;
        }
        let destination_metadata = fs::symlink_metadata(&destination_child)?;
        if destination_metadata.file_type().is_symlink() || is_reparse_point(&destination_metadata)
        {
            bail!(
                "current workspace cache contains a link at {}",
                destination_child.display()
            );
        }
        if source_type.is_dir() && destination_metadata.is_dir() {
            verify_mergeable_tree(root, &source_child, &destination_child, false)?;
        } else if source_type.is_file()
            && destination_metadata.is_file()
            && files_equal(&source_child, &destination_child)?
        {
            continue;
        } else {
            bail!(
                "workspace cache collision differs at {}",
                destination_child.display()
            );
        }
    }
    Ok(())
}

fn merge_tree(
    root: &RootHandle,
    source: &Path,
    destination: &Path,
    workspace_root: bool,
) -> Result<()> {
    verify_mergeable_tree(root, source, destination, workspace_root)?;
    let mut identity = None;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_child = entry.path();
        if workspace_root && entry.file_name() == "identity.json" {
            identity = Some(source_child);
            continue;
        }
        let destination_child = destination.join(entry.file_name());
        if !destination_child.exists() {
            fs::rename(&source_child, &destination_child)?;
        } else if entry.file_type()?.is_dir() {
            merge_tree(root, &source_child, &destination_child, false)?;
        } else {
            fs::remove_file(&source_child)?;
        }
    }
    if let Some(identity) = identity {
        fs::remove_file(identity)?;
    }
    fs::remove_dir(source)?;
    Ok(())
}

fn files_equal(left: &Path, right: &Path) -> Result<bool> {
    if fs::metadata(left)?.len() != fs::metadata(right)?.len() {
        return Ok(false);
    }
    let mut left = fs::File::open(left)?;
    let mut right = fs::File::open(right)?;
    let mut left_buffer = [0_u8; 64 * 1024];
    let mut right_buffer = [0_u8; 64 * 1024];
    loop {
        let left_read = left.read(&mut left_buffer)?;
        let right_read = right.read(&mut right_buffer)?;
        if left_read != right_read || left_buffer[..left_read] != right_buffer[..right_read] {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
    }
}

fn validate_action_destination(root: &RootHandle, path: &Path) -> Result<()> {
    if !path.starts_with(root.repos()) || path == root.repos() {
        bail!(
            "workspace identity destination is outside workspace storage: {}",
            path.display()
        );
    }
    if let Some(parent) = path.parent() {
        validate_action_path(root, parent)?;
    }
    Ok(())
}

fn remove_empty_prefix(prefix: Option<&Path>, boundary: &Path) -> Result<()> {
    if let Some(prefix) = prefix.filter(|prefix| *prefix != boundary) {
        if prefix.is_dir() && fs::read_dir(prefix)?.next().is_none() {
            fs::remove_dir(prefix)?;
        }
    }
    Ok(())
}

/// Entries already moved out of the cache, waiting to be deleted.
struct Staged {
    trash: PathBuf,
}

impl Staged {
    fn delete(self) -> Result<()> {
        remove_path(&self.trash)
    }
}

fn stage(root: &RootHandle, action: &GcAction) -> Result<Staged> {
    let transaction_id = uuid::Uuid::new_v4().simple().to_string();
    let trash_path = root.trash().join(&transaction_id);
    let journal_path = root
        .control()
        .join("gc-journal")
        .join(format!("{transaction_id}.json"));
    let mut paths = if action.companion_paths.is_empty() {
        vec![action.path.clone()]
    } else {
        action.companion_paths.clone()
    };
    paths.sort();
    paths.dedup();
    for path in &paths {
        validate_action_path(root, path)?;
    }
    let journal = TrashJournal {
        schema_version: 1,
        transaction_id: transaction_id.clone(),
        resource_id: action.resource_id.clone(),
        original_paths: paths.clone(),
        trash_path: trash_path.clone(),
        committed: false,
        created_unix: now_unix(),
    };
    if let Err(error) = write_json_atomic(&journal_path, &journal) {
        let ([path], true) = (paths.as_slice(), crate::util::is_storage_full(&error)) else {
            return Err(error);
        };
        // No room for a journal, and only deleting makes room. One directory
        // needs none: its rename is atomic, so it is either still in place or
        // already committed.
        fs::rename(path, &trash_path)
            .with_context(|| format!("move {} into owned GC trash", path.display()))?;
        return Ok(Staged { trash: trash_path });
    }
    fs::create_dir_all(&trash_path)?;
    for (index, path) in paths.iter().enumerate() {
        let staged = observe_path(path).and_then(|metadata| {
            if metadata.is_none() {
                return Ok(());
            }
            fs::rename(path, trash_path.join(index.to_string()))
                .with_context(|| format!("move {} into owned GC trash", path.display()))
        });
        if let Err(error) = staged {
            if let Err(rollback) = restore_uncommitted(root, &journal) {
                bail!(
                    "move {} into owned GC trash failed: {error:#}; rollback also failed: {rollback:#}",
                    path.display()
                );
            }
            fs::remove_file(&journal_path)?;
            return Err(error);
        }
    }
    // Removing the journal commits: trash without one is always finished by
    // deleting it. Unlike writing a new state, this needs no free space.
    fs::remove_file(&journal_path)?;
    Ok(Staged { trash: trash_path })
}

/// Finish interrupted deletions. One that cannot finish is reported and stays
/// in the backlog; it does not stop the rest of the collection.
fn recover_trash(root: &RootHandle, failures: &mut Vec<GcFailure>) -> Result<()> {
    let directory = root.control().join("gc-journal");
    validate_action_path(root, &directory)?;
    let Some(metadata) = observe_path(&directory)? else {
        return Ok(());
    };
    if !metadata.is_dir() {
        bail!(
            "GC journal path is not a directory: {}",
            directory.display()
        );
    }
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        if entry.path().extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        if let Err(error) = recover_transaction(root, &entry.path()) {
            failures.push(GcFailure {
                resource_id: None,
                path: entry.path(),
                phase: "recover".to_owned(),
                error: format!("{error:#}"),
            });
        }
    }
    sweep_interrupted_writes(&root.control().join("gc-journal"))?;
    if let Err(error) = delete_unjournaled_trash(root, &directory) {
        failures.push(GcFailure {
            resource_id: None,
            path: root.trash(),
            phase: "recover".to_owned(),
            error: format!("{error:#}"),
        });
    }
    Ok(())
}

/// A transaction writes its journal before it stages anything and removes it to
/// commit, so trash without a journal has already left the cache for good.
fn delete_unjournaled_trash(root: &RootHandle, journals: &Path) -> Result<()> {
    validate_action_path(root, &root.trash())?;
    if !observe_path(&root.trash())?.is_some_and(|metadata| metadata.is_dir()) {
        return Ok(());
    }
    for entry in fs::read_dir(root.trash())
        .with_context(|| format!("inspect GC path {}", root.trash().display()))?
    {
        let path = entry?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if observe_path(&journals.join(format!("{name}.json")))?.is_none() {
            remove_path(&path)?;
        }
    }
    Ok(())
}

fn recover_transaction(root: &RootHandle, journal_path: &Path) -> Result<()> {
    let journal: TrashJournal = serde_json::from_slice(&fs::read(journal_path)?)
        .with_context(|| format!("parse GC journal {}", journal_path.display()))?;
    if journal.schema_version != 1
        || journal.transaction_id.is_empty()
        || journal.trash_path != root.trash().join(&journal.transaction_id)
        || !journal.trash_path.starts_with(root.trash())
    {
        bail!("invalid GC journal {}", journal_path.display());
    }
    validate_action_path(root, &journal.trash_path)?;
    if observe_path(&journal.trash_path)?.is_some() {
        if journal.committed {
            remove_path(&journal.trash_path)?;
        } else {
            // A command may be creating one of these entries again.
            let entries = journal
                .original_paths
                .iter()
                .filter_map(|path| path.file_name())
                .map(|name| name.to_string_lossy().into_owned())
                .chain(journal.resource_id.clone())
                .collect::<Vec<_>>();
            let _claim = EntryClaim::try_new(root, &entries)?
                .context("an interrupted collection's entry is in use")?;
            restore_uncommitted(root, &journal)?;
        }
    }
    if observe_path(&journal.trash_path)?.is_none() {
        fs::remove_file(journal_path)?;
    }
    Ok(())
}

fn restore_uncommitted(root: &RootHandle, journal: &TrashJournal) -> Result<()> {
    if journal.committed {
        bail!("refusing to roll back a committed GC transaction");
    }
    for (index, original) in journal.original_paths.iter().enumerate().rev() {
        validate_action_path(root, original)?;
        let staged = journal.trash_path.join(index.to_string());
        if observe_path(&staged)?.is_none() {
            continue;
        }
        if observe_path(original)?.is_some() {
            // A command rebuilt this entry. What was staged is the older copy
            // of a disposable cache, and goes with the rest of the trash.
            continue;
        }
        if let Some(parent) = original.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&staged, original).with_context(|| {
            format!(
                "restore {} from uncommitted GC transaction",
                original.display()
            )
        })?;
    }
    remove_path(&journal.trash_path)
}

fn stop_sccache(record: &ResourceRecord, path: &Path) -> Result<()> {
    // The server leaves by itself after a while without work, and then
    // `--stop-server` fails because it has nothing to stop.
    if !sccache_is_listening(&record.native_environment) {
        return Ok(());
    }
    let program = resolve_program(record, "sccache")?;
    let mut server = Command::new(program)
        .arg("--stop-server")
        .env("SCCACHE_DIR", path)
        .envs(&record.native_environment)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("stop owned sccache server")?;
    match server.wait_timeout(Duration::from_secs(30))? {
        Some(status) if status.success() => Ok(()),
        Some(_) if !sccache_is_listening(&record.native_environment) => Ok(()),
        Some(status) => bail!("sccache refused to stop its owned server: {status}"),
        None => {
            let _ = server.kill();
            let _ = server.wait();
            bail!("sccache did not stop its owned server within 30 seconds")
        }
    }
}

/// Whether anything answers where the recorded sccache server listens. Only a
/// definite refusal counts as no.
fn sccache_is_listening(environment: &BTreeMap<String, String>) -> bool {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    #[cfg(unix)]
    if let Some(socket) = environment.get("SCCACHE_SERVER_UDS") {
        return match std::os::unix::net::UnixStream::connect(socket) {
            // sccache spells an abstract socket `\x00name`, which is no path.
            Err(error) if matches!(error.kind(), ConnectionRefused | NotFound) => {
                socket.starts_with("\\x00")
            }
            _ => true,
        };
    }
    let port = match environment.get("SCCACHE_SERVER_PORT") {
        Some(port) => port.parse().ok(),
        None => Some(4226),
    };
    port.is_none_or(|port: u16| {
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        std::net::TcpStream::connect_timeout(&address, Duration::from_secs(5))
            .err()
            .is_none_or(|error| error.kind() != ConnectionRefused)
    })
}

fn resolve_program(record: &ResourceRecord, fallback: &str) -> Result<PathBuf> {
    if let Some(program) = record.native_program.as_ref().filter(|path| path.is_file()) {
        return Ok(program.clone());
    }
    cargo_intercept::resolve_real_command(fallback, &std::env::current_exe()?)
}

fn validate_action_path(root: &RootHandle, path: &Path) -> Result<()> {
    if !path.starts_with(&root.platform_root) || path == root.platform_root {
        bail!(
            "GC candidate is outside the runtime domain: {}",
            path.display()
        );
    }
    let relative = path.strip_prefix(&root.platform_root)?;
    let mut current = root.platform_root.clone();
    for component in relative.components() {
        if !matches!(component, std::path::Component::Normal(_)) {
            bail!("GC candidate contains a non-normal component");
        }
        current.push(component.as_os_str());
        if observe_path(&current)?.is_some_and(|metadata| {
            metadata.file_type().is_symlink() || is_reparse_point(&metadata)
        }) {
            bail!(
                "GC candidate contains a symbolic link: {}",
                current.display()
            );
        }
    }
    Ok(())
}

fn remove_path(path: &Path) -> Result<()> {
    let Some(metadata) = observe_path(path)? else {
        return Ok(());
    };
    if metadata.is_dir() {
        if let Err(error) = fs::remove_dir_all(path) {
            if error.kind() != ErrorKind::PermissionDenied {
                return Err(error.into());
            }
            // Some tools write-protect the directories they cache.
            for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
                if entry.file_type().is_dir() {
                    make_writable(entry.path())?;
                }
            }
            fs::remove_dir_all(path)?;
        }
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn make_writable(directory: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn make_writable(_directory: &Path) -> Result<()> {
    Ok(())
}

fn observe_path(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspect GC path {}", path.display())),
    }
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

fn trash_backlog(root: &RootHandle) -> Result<usize> {
    let trash = root.trash();
    validate_action_path(root, &trash)?;
    let Some(metadata) = observe_path(&trash)? else {
        return Ok(0);
    };
    if !metadata.is_dir() {
        bail!("GC trash path is not a directory: {}", trash.display());
    }
    Ok(fs::read_dir(trash)?.count())
}

fn action_age_rank(action: &GcAction) -> u8 {
    match action.reason.as_str() {
        "identity-reconciliation" | "duplicate-identity-record" => 0,
        "stale-temp" => 1,
        "orphan" => 2,
        "stale" => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod planning_tests {
    use super::*;

    fn action(kind: &str, path: impl Into<PathBuf>, id: usize) -> GcAction {
        GcAction {
            kind: kind.to_owned(),
            path: path.into(),
            destination: Some(PathBuf::from(format!("destination/{id}"))),
            companion_paths: vec![PathBuf::from(format!("companion/{id}"))],
            bytes: id as u64,
            reason: "stale".to_owned(),
            strategy: "owneddirectory".to_owned(),
            resource_id: Some(id.to_string()),
            last_used_unix: id as u64,
        }
    }

    fn reference_filter(actions: &mut Vec<GcAction>) {
        let roots = actions
            .iter()
            .filter(|action| action.kind == "repository")
            .map(|action| action.path.clone())
            .collect::<Vec<_>>();
        actions.retain(|action| {
            action.kind == "repository" || !roots.iter().any(|root| action.path.starts_with(root))
        });
    }

    #[test]
    fn shared_measurement_preserves_artifact_and_reconciliation_estimates() {
        let temp = tempfile::tempdir().unwrap();
        let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
        let cache = root.shared().join("candidate");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join("payload"), b"cache bytes").unwrap();
        let artifact = root.artifacts().join("artifact");
        fs::write(&artifact, b"object").unwrap();
        let repository = root.repos().join("identity");
        fs::create_dir(&repository).unwrap();
        fs::write(repository.join("identity.json"), b"identity").unwrap();
        let mut actions = vec![
            action("resource", &cache, 0),
            action("artifact", &artifact, 123),
            action("repository-identity", &repository, 0),
            action("repository-identity-duplicate", &repository, 0),
        ];
        let (total, _) = measure_action_sizes(&root, &mut actions, &[], &mut |_| {}).unwrap();
        assert_eq!(total, 11 + 8, "workspace and cache payload, no records");
        assert_eq!(actions[0].bytes, 11);
        assert_eq!(
            actions[1].bytes, 123,
            "artifact record/companion estimate changed"
        );
        assert_eq!(
            actions[2].bytes, 0,
            "rehome must retain its zero-byte estimate"
        );
        assert_eq!(actions[3].bytes, 8);
    }

    #[test]
    fn selected_action_size_overflow_is_an_error_before_mutation() {
        let mut actions = vec![action("artifact", "one", 0), action("resource", "two", 1)];
        actions[0].bytes = u64::MAX;
        assert!(selected_bytes(&actions).is_err());
        actions[0].bytes -= 1;
        assert_eq!(selected_bytes(&actions).unwrap(), u64::MAX);
    }

    #[test]
    fn indexed_nested_actions_match_component_wise_reference() {
        let paths = [
            "cache/repos/a",
            "cache/repos/a/",
            "cache/repos/a/temp/cache",
            "cache/repos/ab/temp/cache",
            "cache/repos/a/./temp/cache",
            "cache/repos/a/../b/cache",
            "cache/repos/b",
            "cache/shared/cache",
            "cache/repos",
            ".",
            "",
        ];
        // Exercise parent/child roots, duplicates, exact matches, sibling name
        // prefixes, component normalization, and original action ordering.
        for mask in 0_u32..(1 << paths.len()) {
            let mut actions = paths
                .iter()
                .enumerate()
                .map(|(index, path)| {
                    action(
                        if mask & (1 << index) == 0 {
                            "resource"
                        } else {
                            "repository"
                        },
                        path,
                        index,
                    )
                })
                .collect::<Vec<_>>();
            let mut expected = actions.clone();
            reference_filter(&mut expected);
            remove_nested_actions(&mut actions);
            assert_eq!(
                serde_json::to_value(&actions).unwrap(),
                serde_json::to_value(&expected).unwrap(),
                "repository mask {mask}"
            );
        }
    }

    #[test]
    fn large_nested_plan_preserves_roots_and_unrelated_actions() {
        let count = 12_000;
        let mut actions = Vec::with_capacity(count * 3);
        for index in 0..count {
            let root = PathBuf::from("cache/repos").join(format!("{index:08}"));
            actions.push(action("repository", &root, index * 3));
            actions.push(action("resource", root.join("temp/cache"), index * 3 + 1));
            actions.push(action(
                "artifact",
                PathBuf::from("cache/shared").join(format!("{index:08}")),
                index * 3 + 2,
            ));
        }
        remove_nested_actions(&mut actions);
        assert_eq!(actions.len(), count * 2);
        for (index, pair) in actions.as_chunks::<2>().0.iter().enumerate() {
            assert_eq!(pair[0].kind, "repository");
            assert_eq!(pair[0].bytes, (index * 3) as u64);
            assert_eq!(pair[1].kind, "artifact");
            assert_eq!(pair[1].bytes, (index * 3 + 2) as u64);
        }
    }

    #[test]
    fn indexed_nested_actions_match_absolute_path_reference() {
        let paths = [
            "/cache/repos/a",
            "/cache/repos/a/temp/cache",
            "/cache/repos/ab/temp/cache",
            "/cache/repos/a/./temp/cache",
            "/cache/shared/cache",
            "/cache/repos/a/../b/cache",
            "/",
            "",
        ];
        for mask in 0_u32..(1 << paths.len()) {
            let mut actions = paths
                .iter()
                .enumerate()
                .map(|(index, path)| {
                    action(
                        if mask & (1 << index) == 0 {
                            "resource"
                        } else {
                            "repository"
                        },
                        path,
                        index,
                    )
                })
                .collect::<Vec<_>>();
            let mut expected = actions.clone();
            reference_filter(&mut expected);
            remove_nested_actions(&mut actions);
            assert_eq!(
                serde_json::to_value(&actions).unwrap(),
                serde_json::to_value(&expected).unwrap(),
                "absolute repository mask {mask}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn indexed_nested_actions_match_windows_prefix_reference() {
        for root in [r"C:", r"C:\", r"\\server\share", r"\\?\C:\"] {
            let mut actions = vec![
                action("repository", root, 0),
                action("resource", r"C:\cache\item", 1),
                action("resource", r"C:cache\item", 2),
                action("resource", r"\\server\share\cache\item", 3),
                action("resource", r"\\?\C:\cache\item", 4),
                action("resource", r"D:\cache\item", 5),
            ];
            let mut expected = actions.clone();
            reference_filter(&mut expected);
            remove_nested_actions(&mut actions);
            assert_eq!(
                serde_json::to_value(&actions).unwrap(),
                serde_json::to_value(&expected).unwrap(),
                "Windows repository root {root}"
            );
        }
    }
}
