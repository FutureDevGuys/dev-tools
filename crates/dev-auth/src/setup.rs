use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(target_os = "linux")]
pub(crate) mod maintenance;
#[cfg(all(test, target_os = "linux"))]
mod recovery_native;
#[cfg(target_os = "linux")]
pub(crate) mod restoration;
#[cfg(all(test, target_os = "linux"))]
mod restoration_durability;
#[cfg(target_os = "linux")]
mod strong_assets_completion;
#[cfg(target_os = "linux")]
mod strong_helper_completion;
#[cfg(target_os = "linux")]
pub use maintenance::{
    install_privilege_policy, maintenance_installation_identity,
    validate_installed_maintenance_helper, validate_running_maintenance_helper,
};

const RECEIPT_SCHEMA: &str = "dev-auth-install-v2";
pub(crate) const INSTALLATION_DIRECTORY_MODE: u32 = 0o755;

pub fn setup_template(name: &str) -> Result<&'static str> {
    match name {
        "deployment" => Ok(include_str!("../deployment-v1.example.toml")),
        "administrator-policy" => Ok(include_str!("../policy-v2.example.toml")),
        "user-only-policy" => Ok(include_str!("../policy-v2-user-only.example.toml")),
        "user-config" => Ok(include_str!("../config-v2.example.toml")),
        "administrator-policy-v3" => Ok(include_str!("../policy-v3.example.toml")),
        "user-only-policy-v3" => Ok(include_str!("../policy-v3-user-only.example.toml")),
        "user-config-v3" => Ok(include_str!("../config-v3.example.toml")),
        "binding-deployment" => Ok(include_str!("../binding-deployment.example.toml")),
        "binding-user-only-policy" => Ok(include_str!("../binding-policy-v3.example.toml")),
        "binding-user-config" => Ok(include_str!("../binding-config-v3.example.toml")),
        "administrator-grant-policy" => {
            Ok(include_str!("../administrator-grant-policy.example.json"))
        }
        "privilege-deployment" => Ok(include_str!("../privilege-deployment.example.toml")),
        "credential-grant-deployment" => {
            Ok(include_str!("../credential-grant-deployment.example.toml"))
        }
        _ => bail!(
            "setup template must be one of: {}",
            crate::SETUP_TEMPLATE_NAMES.join(", ")
        ),
    }
}
const RECEIPT_LIMIT: u64 = 64 * 1024;
const POLICY_LIMIT: u64 = 1024 * 1024;
const BINARY_LIMIT: u64 = 256 * 1024 * 1024;
const SYSTEM_ASSET_LIMIT: u64 = 64 * 1024;
const BROKER_READY_ATTEMPTS: usize = 10;
const BROKER_READY_DELAY: Duration = Duration::from_millis(250);
pub(crate) const WORKLOAD_ALIAS_RECEIPT_SCHEMA: &str = "dev-auth-workload-aliases-v1";
pub(crate) const DESKTOP_ENTRY_RECEIPT_SCHEMA: &str = "dev-auth-desktop-entries-v1";
const PRODUCT_ALIASES: [&str; 5] = [
    "dev-auth",
    "git-credential-dev-auth",
    "git-dev-auth",
    "gh-dev-auth",
    "ssh-keygen-dev-auth",
];
const TRANSPARENT_ALIASES: [&str; 2] = ["git", "gh"];
const SYSTEM_CREDENTIAL_PATH: &str = "/etc/credstore.encrypted/dev-auth.op-service-account-token";
const SYSTEM_CREDENTIAL_DIRECTORY: &str = "/etc/credstore.encrypted/dev-auth-slots";
const PRIVILEGED_LAUNCHER_PATH: &str = "/usr/local/lib/dev-auth/dev-auth-workload-launcher";

fn privileged_launcher_mode_for_version(version: &str) -> Result<u32> {
    validate_version(version)?;
    #[cfg(target_os = "linux")]
    if semver::Version::parse(version)? >= semver::Version::new(0, 4, 0) {
        return Ok(0o4755);
    }
    Ok(0o755)
}

fn privileged_launcher_mode_for_executable(executable: &Path) -> Result<u32> {
    let version = executable
        .parent()
        .and_then(Path::file_name)
        .and_then(OsStr::to_str)
        .context("privileged launcher source has no version identity")?;
    privileged_launcher_mode_for_version(version)
}

fn publish_privileged_launcher_mode(executable: &Path, launcher: &Path) -> Result<()> {
    let mode = privileged_launcher_mode_for_executable(executable)?;
    if fs::symlink_metadata(launcher)?.mode() & 0o7777 == mode {
        return Ok(());
    }
    fs::set_permissions(launcher, fs::Permissions::from_mode(mode))
        .context("publish receipt-bound workload launcher permissions")?;
    File::open(launcher)?
        .sync_all()
        .context("sync workload launcher permissions")
}
const SETUP_HELPER_PATH: &str = "/usr/local/lib/dev-auth/dev-auth-setup-helper";
const SETUP_HELPER_RECEIPT_SCHEMA: &str = "dev-auth-setup-helper-v1";
const SETUP_HELPER_PROTOCOL: &str = "dev-auth-setup-helper-v1";
const SETUP_HELPER_RECEIPT_NAME: &str = "setup-helper-v1.json";
const SETUP_HELPER_INTRODUCED_VERSION: &str = "0.3.8";
const SYSTEM_ASSETS: [(&str, &str, u32); 5] = [
    (
        "/etc/sysusers.d/dev-auth.conf",
        "u dev-auth - \"dev-auth workload identity broker\" /nonexistent /usr/bin/nologin\n",
        0o644,
    ),
    (
        "/etc/systemd/system/dev-auth-broker.socket",
        "[Unit]\nDescription=Dev Auth public broker socket\n\n[Socket]\nListenStream=/run/dev-auth/broker.sock\nFileDescriptorName=public\nDirectoryMode=0755\nSocketMode=0666\nSocketUser=root\nSocketGroup=root\nRemoveOnStop=yes\nService=dev-auth-broker.service\n\n[Install]\nWantedBy=sockets.target\n",
        0o644,
    ),
    (
        "/etc/systemd/system/dev-auth-broker-control.socket",
        "[Unit]\nDescription=Dev Auth supervisor control socket\n\n[Socket]\nListenStream=/run/dev-auth/control.sock\nFileDescriptorName=control\nDirectoryMode=0755\nSocketMode=0600\nSocketUser=root\nSocketGroup=root\nRemoveOnStop=yes\nService=dev-auth-broker.service\n\n[Install]\nWantedBy=sockets.target\n",
        0o644,
    ),
    (
        "/etc/systemd/system/dev-auth-broker.service",
        "[Unit]\nDescription=Dev Auth protected workload identity broker\nRequires=dev-auth-broker.socket dev-auth-broker-control.socket\nAfter=network-online.target\n\n[Service]\nType=simple\nUser=dev-auth\nGroup=dev-auth\nRuntimeDirectory=dev-auth-provider\nRuntimeDirectoryMode=0700\nEnvironment=HOME=/run/dev-auth-provider\nSockets=dev-auth-broker.socket dev-auth-broker-control.socket\nExecStart=/usr/local/bin/dev-auth broker serve\nLoadCredentialEncrypted=op-service-account-token:/etc/credstore.encrypted/dev-auth-slots\nRestart=on-failure\nRestartSec=2s\nUMask=0077\nNoNewPrivileges=yes\nPrivateDevices=yes\nPrivateTmp=yes\nProtectClock=yes\nProtectControlGroups=yes\nProtectHome=yes\nProtectHostname=yes\nProtectKernelLogs=yes\nProtectKernelModules=yes\nProtectKernelTunables=yes\nProtectSystem=strict\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nRestrictNamespaces=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\n\n[Install]\nWantedBy=multi-user.target\n",
        0o644,
    ),
    (
        "/usr/share/polkit-1/actions/com.futuredevguys.dev-auth.policy",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE policyconfig PUBLIC \"-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN\" \"http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n<policyconfig>\n  <vendor>Future Dev Guys</vendor>\n  <vendor_url>https://github.com/FutureDevGuys/dev-tools</vendor_url>\n  <action id=\"com.futuredevguys.dev-auth.launch-workload\">\n    <description>Launch an administrator-approved dev-auth workload</description>\n    <message>Authentication is required to launch this dev-auth workload</message>\n    <defaults>\n      <allow_any>no</allow_any>\n      <allow_inactive>no</allow_inactive>\n      <allow_active>auth_self</allow_active>\n    </defaults>\n    <annotate key=\"org.freedesktop.policykit.exec.path\">/usr/local/lib/dev-auth/dev-auth-workload-launcher</annotate>\n  </action>\n</policyconfig>\n",
        0o644,
    ),
];

pub(crate) fn installation_current_state_paths(
    paths: &SetupPaths,
    mode: InstallMode,
) -> Vec<(String, String, PathBuf)> {
    let mut current = vec![
        (
            "installation_receipt".into(),
            "system".into(),
            paths.data_root.join("install-v2.json"),
        ),
        (
            "shared_installation_receipt".into(),
            "system".into(),
            paths.data_root.join("installation-receipt-v1.json"),
        ),
        (
            "active_release_pointer".into(),
            "system".into(),
            paths.data_root.join("active"),
        ),
        (
            "previous_release_pointer".into(),
            "system".into(),
            paths.data_root.join("previous"),
        ),
    ];
    current.extend(PRODUCT_ALIASES.into_iter().map(|alias| {
        (
            "product_launcher".into(),
            alias.into(),
            paths.bin_dir.join(alias),
        )
    }));
    current.extend(TRANSPARENT_ALIASES.into_iter().map(|alias| {
        (
            "transparent_launcher".into(),
            alias.into(),
            paths.bin_dir.join(alias),
        )
    }));
    if mode == InstallMode::Strong {
        current.push((
            "privileged_workload_launcher".into(),
            "system".into(),
            PathBuf::from(PRIVILEGED_LAUNCHER_PATH),
        ));
        current.push((
            "privileged_setup_helper".into(),
            "system".into(),
            PathBuf::from(SETUP_HELPER_PATH),
        ));
        current.push((
            "setup_helper_receipt".into(),
            "system".into(),
            setup_helper_receipt_path(paths),
        ));
        current.extend(linux_system_assets().into_iter().map(|(path, _, _)| {
            (
                "system_integration".into(),
                path.display().to_string(),
                path.to_path_buf(),
            )
        }));
    }
    current
}

#[cfg(target_os = "linux")]
pub(crate) fn maintenance_current_state_paths(version: &str) -> Vec<(String, String, PathBuf)> {
    if !maintenance::supports_version(version) {
        return Vec::new();
    }
    [
        ("privileged_maintenance_helper", maintenance::HELPER_PATH),
        ("maintenance_helper_receipt", maintenance::RECEIPT_PATH),
        ("maintenance_polkit_action", maintenance::POLKIT_PATH),
        ("maintenance_policy", maintenance::POLICY_PATH),
    ]
    .into_iter()
    .map(|(kind, path)| (kind.into(), "system".into(), PathBuf::from(path)))
    .collect()
}

pub(crate) fn user_integration_receipt_paths(
    home: &Path,
    user: &str,
) -> Vec<(String, String, PathBuf)> {
    vec![
        (
            "workload_launcher_receipt".into(),
            user.into(),
            workload_alias_receipt_path(home),
        ),
        (
            "desktop_entry_receipt".into(),
            user.into(),
            desktop_entry_receipt_path(home),
        ),
    ]
}

pub(crate) fn receipt_owned_user_integration_objects(
    home: &Path,
    user: &str,
    owner_uid: u32,
    mode: InstallMode,
) -> Result<Vec<crate::setup_v3::CurrentPathIdentity>> {
    use crate::setup_v3::{CurrentFileIdentity, CurrentPathIdentity};
    let mut objects = Vec::new();
    if let Some(receipt) = read_workload_alias_receipt(home, owner_uid)? {
        for alias in &receipt.aliases {
            let path = home.join(".local/bin").join(alias);
            let metadata =
                fs::symlink_metadata(&path).context("inspect retained workload launcher")?;
            let target = fs::read_link(&path).context("read retained workload launcher")?;
            if !metadata.file_type().is_symlink()
                || (metadata.uid() != owner_uid
                    && !(metadata.uid() == 0
                        && cfg!(target_os = "linux")
                        && mode == InstallMode::Strong
                        && nix::unistd::Uid::effective().is_root()))
                || target.as_os_str() != std::ffi::OsStr::new(&receipt.executable)
                || metadata.nlink() != 1
            {
                bail!("retained workload launcher does not match its receipt");
            }
            use std::os::unix::ffi::OsStrExt;
            let bytes = target.as_os_str().as_bytes();
            objects.push(CurrentPathIdentity {
                kind: "workload_launcher".into(),
                subject: user.into(),
                path,
                identity: Some(CurrentFileIdentity {
                    object_type: "symlink".into(),
                    owner_uid: metadata.uid(),
                    mode: metadata.mode() & 0o7777,
                    link_count: 1,
                    length: bytes.len() as u64,
                    sha256: format!("{:x}", Sha256::digest(bytes)),
                    link_target: Some(target),
                }),
            });
        }
    }
    if let Some(receipt) = read_desktop_entry_receipt(home, owner_uid)? {
        for (name, digest) in &receipt.entries {
            let path = desktop_entry_directory(home).join(name);
            let metadata = fs::symlink_metadata(&path).context("inspect retained desktop entry")?;
            let document = dev_tools_installation::read_atomic_document(
                &path,
                &dev_tools_installation::DocumentAuthority {
                    owner_uid,
                    mode: metadata.mode() & 0o777,
                    limit: RECEIPT_LIMIT,
                },
            )?
            .context("retained desktop entry disappeared")?;
            if document.identity.sha256 != *digest {
                bail!("retained desktop entry does not match its receipt");
            }
            objects.push(CurrentPathIdentity {
                kind: "desktop_entry".into(),
                subject: user.into(),
                path,
                identity: Some(CurrentFileIdentity {
                    object_type: "file".into(),
                    owner_uid,
                    mode: metadata.mode() & 0o777,
                    link_count: 1,
                    length: document.identity.length,
                    sha256: digest.clone(),
                    link_target: None,
                }),
            });
        }
    }
    Ok(objects)
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InstallMode {
    Strong,
    UserOnly,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupPaths {
    pub data_root: PathBuf,
    pub bin_dir: PathBuf,
}

impl SetupPaths {
    pub fn user_only(home: &Path) -> Self {
        Self {
            data_root: home.join(".local/share/dev-auth"),
            bin_dir: home.join(".local/bin"),
        }
    }

    pub fn strong() -> Self {
        Self {
            data_root: PathBuf::from("/usr/local/lib/dev-auth"),
            bin_dir: PathBuf::from("/usr/local/bin"),
        }
    }

    fn receipt_path(&self) -> PathBuf {
        self.data_root.join("install-v2.json")
    }

    pub(crate) fn versioned_binary(&self, version: &str) -> PathBuf {
        self.data_root
            .join("versions")
            .join(version)
            .join("dev-auth")
    }
}

fn shared_installation_layout(
    paths: &SetupPaths,
    mode: InstallMode,
) -> dev_tools_installation::VersionedLayout {
    dev_tools_installation::VersionedLayout {
        product: "dev-auth".into(),
        data_root: paths.data_root.clone(),
        bin_dir: paths.bin_dir.clone(),
        artifact_name: "dev-auth".into(),
        owner_uid: match mode {
            InstallMode::Strong => 0,
            InstallMode::UserOnly => nix::unistd::Uid::effective().as_raw(),
        },
        directory_mode: INSTALLATION_DIRECTORY_MODE,
        bin_directory_mode: None,
    }
}

fn shared_product_aliases() -> Vec<String> {
    let mut aliases = PRODUCT_ALIASES
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    aliases.sort();
    aliases
}

fn verify_shared_installation(
    paths: &SetupPaths,
    receipt: &InstallReceipt,
) -> Result<dev_tools_installation::VersionedReceipt> {
    let shared = dev_tools_installation::verify_versioned_installation(
        &shared_installation_layout(paths, receipt.mode),
    )?;
    require_shared_receipt_agreement(receipt, &shared)?;
    Ok(shared)
}

fn require_shared_receipt_agreement(
    receipt: &InstallReceipt,
    shared: &dev_tools_installation::VersionedReceipt,
) -> Result<()> {
    if shared.active_version != receipt.version
        || shared.active_identity.length != receipt.executable_length
        || shared.active_identity.sha256 != receipt.executable_sha256
        || shared.aliases != shared_product_aliases()
    {
        bail!("shared installation receipt disagrees with dev-auth product metadata");
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest {
    #[serde(
        default,
        skip_serializing_if = "crate::deployment::SetupPurpose::is_credentials"
    )]
    pub purpose: crate::deployment::SetupPurpose,
    pub mode: InstallMode,
    pub version: String,
    pub source_executable: PathBuf,
    pub native_git: PathBuf,
    pub native_gh: PathBuf,
    pub activate_transparent_launchers: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupPlan {
    pub schema: String,
    pub paths: SetupPaths,
    pub request: InstallRequest,
    pub source_length: u64,
    pub source_sha256: String,
    #[serde(default)]
    pub verified_release: Option<crate::release_manifest::VerifiedDevAuthRelease>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstallReceipt {
    #[serde(
        default,
        skip_serializing_if = "crate::deployment::SetupPurpose::is_credentials"
    )]
    pub purpose: crate::deployment::SetupPurpose,
    pub schema: String,
    pub mode: InstallMode,
    pub version: String,
    pub executable: String,
    pub bin_dir: String,
    pub executable_length: u64,
    pub executable_sha256: String,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub root_generation: Option<u64>,
    #[serde(default)]
    pub manifest_generation: Option<u64>,
    pub native_git: String,
    pub native_gh: String,
    pub product_aliases: Vec<String>,
    pub transparent_aliases: Vec<String>,
    #[serde(default)]
    pub privileged_launcher: Option<String>,
    #[serde(default)]
    pub system_assets: BTreeMap<String, String>,
    #[serde(default)]
    pub previous_release: Option<RetainedRelease>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetainedRelease {
    pub version: String,
    pub executable_length: u64,
    pub executable_sha256: String,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub root_generation: Option<u64>,
    #[serde(default)]
    pub manifest_generation: Option<u64>,
    #[serde(default)]
    pub system_assets: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupHelperReceipt {
    pub schema: String,
    pub protocol: String,
    pub helper_path: String,
    pub helper_length: u64,
    pub helper_sha256: String,
    pub source_version: String,
    pub source_target: String,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub root_generation: Option<u64>,
    #[serde(default)]
    pub manifest_generation: Option<u64>,
    pub active_executable: String,
    pub active_executable_length: u64,
    pub active_executable_sha256: String,
    pub install_receipt_path: String,
    pub install_receipt_schema: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupReport {
    pub schema: String,
    pub mode: InstallMode,
    pub version: String,
    pub executable: String,
    pub product_aliases_ready: bool,
    pub transparent_launchers_active: bool,
    pub native_git: String,
    pub native_gh: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UninstallReport {
    pub schema: String,
    pub mode: InstallMode,
    pub version: String,
    pub preserved_policy: bool,
    pub preserved_credential: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StateCleanupReport {
    pub schema: String,
    pub mode: InstallMode,
    pub policy_removed: bool,
    pub user_config_removed: bool,
    pub credential_revoked: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserIntegrationReport {
    pub schema: String,
    pub workload_launchers_ready: bool,
    pub desktop_entries_ready: bool,
}

pub(crate) fn v3_launcher_readiness(
    setup: &SetupReport,
    integrations: Option<&UserIntegrationReport>,
) -> (bool, bool) {
    let workload_tool_plane_ready = setup.product_aliases_ready
        && integrations
            .is_some_and(|report| report.workload_launchers_ready && report.desktop_entries_ready);
    let launcher_resolution_ready = setup.transparent_launchers_active;
    (workload_tool_plane_ready, launcher_resolution_ready)
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupReadinessReport {
    pub schema: String,
    pub mode: InstallMode,
    pub installed: bool,
    pub authenticated_release: bool,
    pub policy_ready: bool,
    pub user_config_ready: bool,
    pub policy_resolution_ready: bool,
    pub credential_ready: bool,
    pub broker_ready: bool,
    pub workload_launchers_ready: bool,
    pub desktop_entries_ready: bool,
    pub workload_tool_plane_ready: bool,
    /// Receipt-owned global same-name Git and GitHub CLI launchers are active.
    pub transparent_launchers_active: bool,
    /// Normal command resolution is fully active for the requested deployment.
    pub launcher_resolution_ready: bool,
    pub next_action: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryStatus {
    Usable,
    Absent,
    Unsafe,
    Unsupported,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DiscoveredPath {
    pub path: String,
    pub status: DiscoveryStatus,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupDiscoveryReport {
    pub schema: String,
    pub mode: InstallMode,
    pub platform: String,
    pub strong_backend_available: bool,
    pub running_executable: String,
    pub programs: BTreeMap<String, Vec<DiscoveredPath>>,
    pub workload_launchers: BTreeMap<String, Vec<DiscoveredPath>>,
    pub desktop_entries: BTreeMap<String, Vec<DiscoveredPath>>,
    pub blockers: Vec<SetupPrerequisiteBlocker>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupPrerequisiteBlocker {
    pub component: String,
    pub status: DiscoveryStatus,
    pub required_for: String,
    pub package_hints: BTreeMap<String, String>,
}

struct ConfiguredWorkloadDiscovery {
    launchers: BTreeMap<String, Vec<DiscoveredPath>>,
    desktop_entries: BTreeMap<String, Vec<DiscoveredPath>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkloadAliasReceipt {
    pub(crate) schema: String,
    pub(crate) executable: String,
    pub(crate) aliases: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopEntryReceipt {
    pub(crate) schema: String,
    pub(crate) entries: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct V1MigrationPreview {
    pub schema: String,
    pub source_path: String,
    pub source_sha256: String,
    pub workspace_roots: Vec<String>,
    pub github_owners: Vec<String>,
    pub github_repositories: Vec<String>,
    pub execution_profiles: Vec<String>,
    pub ssh_profiles: Vec<String>,
    pub unresolved: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct V1MigrationReport {
    pub schema: String,
    pub source_path: String,
    pub source_sha256: String,
    pub backup_path: String,
    pub user_config_path: String,
    pub user_config_sha256: String,
}

pub fn build_plan(paths: &SetupPaths, request: &InstallRequest) -> Result<SetupPlan> {
    validate_install_request(paths, request)?;
    let (source_length, source_sha256) = file_identity(&request.source_executable)?;
    Ok(SetupPlan {
        schema: binary_plan_schema(request.purpose).into(),
        paths: paths.clone(),
        request: request.clone(),
        source_length,
        source_sha256,
        verified_release: None,
    })
}

pub fn build_verified_release_plan(
    mode: InstallMode,
    activate_transparent_launchers: bool,
    verified: crate::release_manifest::VerifiedDevAuthRelease,
) -> Result<SetupPlan> {
    build_verified_release_plan_with_native_programs(
        mode,
        activate_transparent_launchers,
        verified,
        PathBuf::from("/usr/bin/git"),
        PathBuf::from("/usr/bin/gh"),
    )
}

pub fn build_verified_release_plan_with_native_programs(
    mode: InstallMode,
    activate_transparent_launchers: bool,
    verified: crate::release_manifest::VerifiedDevAuthRelease,
    native_git: PathBuf,
    native_gh: PathBuf,
) -> Result<SetupPlan> {
    let artifact = fs::canonicalize(&verified.artifact_path)
        .context("resolve the verified release artifact")?;
    let paths = match mode {
        InstallMode::Strong => SetupPaths::strong(),
        InstallMode::UserOnly => {
            let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
                .context("effective user account does not exist")?;
            SetupPaths::user_only(&user.dir)
        }
    };
    let request = InstallRequest {
        purpose: Default::default(),
        mode,
        version: verified.version.clone(),
        source_executable: artifact,
        native_git,
        native_gh,
        activate_transparent_launchers,
    };
    let mut plan = build_plan(&paths, &request)?;
    if plan.source_length != verified.artifact_length
        || plan.source_sha256 != verified.artifact_sha256
    {
        bail!("verified release artifact changed before setup planning");
    }
    plan.verified_release = Some(verified);
    validate_plan(&plan)?;
    Ok(plan)
}

pub fn discover_plan(mode: InstallMode, activate_transparent_launchers: bool) -> Result<SetupPlan> {
    let paths = match mode {
        InstallMode::Strong => SetupPaths::strong(),
        InstallMode::UserOnly => {
            let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
                .context("effective user account does not exist")?;
            SetupPaths::user_only(&user.dir)
        }
    };
    let source_executable = fs::canonicalize(std::env::current_exe()?)
        .context("resolve the running dev-auth executable")?;
    let native_git = discover_native_program(
        &[Path::new("/usr/bin/git"), Path::new("/bin/git")],
        "native Git",
        &paths.bin_dir,
    )?;
    let native_gh = discover_native_program(
        &[Path::new("/usr/bin/gh"), Path::new("/bin/gh")],
        "native GitHub CLI",
        &paths.bin_dir,
    )?;
    build_plan(
        &paths,
        &InstallRequest {
            purpose: Default::default(),
            mode,
            version: env!("CARGO_PKG_VERSION").into(),
            source_executable,
            native_git,
            native_gh,
            activate_transparent_launchers,
        },
    )
}

pub fn discover_setup(mode: InstallMode) -> Result<SetupDiscoveryReport> {
    discover_setup_with_configuration(mode, None, &[])
}

pub fn discover_setup_with_configuration(
    mode: InstallMode,
    administrator_policy: Option<&Path>,
    user_configurations: &[(String, PathBuf)],
) -> Result<SetupDiscoveryReport> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("effective user account does not exist")?;
    let running_executable = fs::canonicalize(std::env::current_exe()?)
        .context("resolve the running dev-auth executable")?;
    let policy = administrator_policy
        .map(|path| {
            crate::runtime_policy::parse_runtime_administrator(&read_discovery_document(
                path,
                "administrator policy",
            )?)
        })
        .transpose()?;
    if policy.is_none() && !user_configurations.is_empty() {
        bail!("configured workload discovery requires --administrator-policy");
    }
    if let Some(policy) = &policy {
        let expected_mode = match mode {
            InstallMode::Strong => crate::policy_v2::SystemMode::Strong,
            InstallMode::UserOnly => crate::policy_v2::SystemMode::UserOnly,
        };
        if policy.mode() != expected_mode {
            bail!("administrator policy mode disagrees with discovery mode");
        }
    }
    let programs = discover_programs(mode, user.uid.as_raw(), policy.as_ref());
    let configured = discover_configured_workloads(mode, policy.as_ref(), user_configurations)?;
    let strong_blockers = setup_prerequisite_blockers(InstallMode::Strong, &programs);
    let strong_backend_available = strong_backend_available_from_blockers(&strong_blockers);
    let mut blockers = if mode == InstallMode::Strong {
        strong_blockers
    } else {
        setup_prerequisite_blockers(mode, &programs)
    };
    blockers.extend(
        configured
            .launchers
            .iter()
            .filter_map(|(subject, candidates)| {
                if candidates
                    .iter()
                    .any(|candidate| candidate.status == DiscoveryStatus::Usable)
                {
                    return None;
                }
                let status = if candidates
                    .iter()
                    .any(|candidate| candidate.status == DiscoveryStatus::Unsafe)
                {
                    DiscoveryStatus::Unsafe
                } else {
                    DiscoveryStatus::Absent
                };
                Some(SetupPrerequisiteBlocker {
                    component: format!("workload_launcher:{subject}"),
                    status,
                    required_for: "workload_admission".into(),
                    package_hints: BTreeMap::new(),
                })
            }),
    );
    blockers.sort_by(|left, right| left.component.cmp(&right.component));
    Ok(SetupDiscoveryReport {
        schema: "dev-auth-setup-discovery-v1".into(),
        mode,
        platform: std::env::consts::OS.into(),
        strong_backend_available,
        running_executable: running_executable.display().to_string(),
        programs,
        workload_launchers: configured.launchers,
        desktop_entries: configured.desktop_entries,
        blockers,
    })
}

fn discover_programs(
    mode: InstallMode,
    owner_uid: u32,
    policy: Option<&crate::runtime_policy::RuntimeAdministrator>,
) -> BTreeMap<String, Vec<DiscoveredPath>> {
    let mut candidates = BTreeMap::<String, Vec<PathBuf>>::from([
        ("git".into(), vec!["/usr/bin/git".into(), "/bin/git".into()]),
        ("gh".into(), vec!["/usr/bin/gh".into(), "/bin/gh".into()]),
        (
            "op".into(),
            vec!["/usr/bin/op".into(), "/usr/local/bin/op".into()],
        ),
        ("ssh".into(), vec!["/usr/bin/ssh".into(), "/bin/ssh".into()]),
        (
            "ssh_keygen".into(),
            vec!["/usr/bin/ssh-keygen".into(), "/bin/ssh-keygen".into()],
        ),
        ("pkexec".into(), vec!["/usr/bin/pkexec".into()]),
        ("systemd_run".into(), vec!["/usr/bin/systemd-run".into()]),
        (
            "systemd_creds".into(),
            vec!["/usr/bin/systemd-creds".into()],
        ),
        (
            "systemd_sysusers".into(),
            vec!["/usr/bin/systemd-sysusers".into()],
        ),
        ("systemctl".into(), vec!["/usr/bin/systemctl".into()]),
        ("bubblewrap".into(), vec!["/usr/bin/bwrap".into()]),
        ("firejail".into(), vec!["/usr/bin/firejail".into()]),
        ("podman".into(), vec!["/usr/bin/podman".into()]),
    ]);
    if let Some(policy) = policy {
        candidates.remove("op");
        for (name, path) in policy.programs() {
            candidates.insert(name.into(), vec![PathBuf::from(path)]);
        }
        for (name, path) in policy.provider_programs() {
            candidates.insert(format!("provider:{name}"), vec![PathBuf::from(path)]);
        }
        for (name, adapter) in policy.sandbox_adapters() {
            candidates.insert(
                format!("sandbox:{name}"),
                vec![PathBuf::from(&adapter.executable)],
            );
        }
    }
    candidates
        .into_iter()
        .map(|(name, candidates)| {
            let discovered = discover_owned_paths(&candidates, mode, owner_uid, true);
            (name, discovered)
        })
        .collect()
}

fn discover_configured_workloads(
    mode: InstallMode,
    policy: Option<&crate::runtime_policy::RuntimeAdministrator>,
    user_configurations: &[(String, PathBuf)],
) -> Result<ConfiguredWorkloadDiscovery> {
    if policy.is_none() && user_configurations.is_empty() {
        return Ok(ConfiguredWorkloadDiscovery {
            launchers: BTreeMap::new(),
            desktop_entries: BTreeMap::new(),
        });
    }
    let policy = policy.context("configured workload discovery requires --administrator-policy")?;

    let mut launchers = BTreeMap::new();
    let mut desktop_entries = BTreeMap::new();
    let mut users = BTreeSet::new();
    for (user_name, source) in user_configurations {
        if !users.insert(user_name.clone()) {
            bail!("configured workload discovery contains a duplicate user");
        }
        let account = nix::unistd::User::from_name(user_name)?
            .with_context(|| format!("configured discovery user {user_name} does not exist"))?;
        let bytes = read_discovery_document(source, "user configuration")?;
        let workloads = match policy {
            crate::runtime_policy::RuntimeAdministrator::Legacy(_) => {
                crate::policy_v2::parse_user_config_v2(&bytes)?
                    .workloads
                    .into_iter()
                    .map(|workload| (workload.name, workload.launcher, workload.desktop.is_some()))
                    .collect::<Vec<_>>()
            }
            crate::runtime_policy::RuntimeAdministrator::Logical(_) => {
                crate::policy_v3::parse_user_config_v3(&bytes)?
                    .workloads
                    .into_iter()
                    .map(|workload| (workload.name, workload.launcher, workload.desktop.is_some()))
                    .collect::<Vec<_>>()
            }
        };
        for (name, launcher_name, desktop) in workloads {
            let launcher = policy
                .trusted_launchers()
                .get(&launcher_name)
                .with_context(|| {
                    format!(
                        "configured workload {} references an unknown launcher",
                        name
                    )
                })?;
            let subject = format!("{user_name}:{name}");
            launchers.insert(
                subject.clone(),
                discover_owned_paths(&[PathBuf::from(launcher)], mode, account.uid.as_raw(), true),
            );
            if desktop {
                let path = account
                    .dir
                    .join(".local/share/applications")
                    .join(format!("dev-auth-{name}.desktop"));
                desktop_entries.insert(
                    subject,
                    discover_owned_paths(&[path], mode, account.uid.as_raw(), false),
                );
            }
        }
    }
    Ok(ConfiguredWorkloadDiscovery {
        launchers,
        desktop_entries,
    })
}

fn read_discovery_document(path: &Path, description: &str) -> Result<Vec<u8>> {
    if !path.is_absolute() {
        bail!("{description} path must be absolute");
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open {description} {}", path.display()))?;
    let before = file
        .metadata()
        .with_context(|| format!("inspect {description} {}", path.display()))?;
    if !before.file_type().is_file()
        || before.nlink() != 1
        || before.mode() & 0o022 != 0
        || before.len() > POLICY_LIMIT
    {
        bail!("{description} has unsafe discovery authority");
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    Read::by_ref(&mut file)
        .take(POLICY_LIMIT + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {description}"))?;
    let after = file
        .metadata()
        .with_context(|| format!("reinspect {description}"))?;
    if bytes.len() as u64 > POLICY_LIMIT
        || bytes.len() as u64 != before.len()
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        bail!("{description} changed while being read");
    }
    Ok(bytes)
}

fn strong_backend_available_from_blockers(blockers: &[SetupPrerequisiteBlocker]) -> bool {
    cfg!(target_os = "linux")
        && !blockers.iter().any(|blocker| {
            matches!(
                blocker.component.as_str(),
                "linux_strong_backend"
                    | "pkexec"
                    | "systemd_run"
                    | "systemd_creds"
                    | "systemd_sysusers"
                    | "systemctl"
                    | "cgroup_v2"
                    | "pidfd"
                    | "systemd_runtime"
                    | "systemd_full_identity_users"
            )
        })
}

fn setup_prerequisite_blockers(
    mode: InstallMode,
    programs: &BTreeMap<String, Vec<DiscoveredPath>>,
) -> Vec<SetupPrerequisiteBlocker> {
    let mut required = vec!["git", "gh", "op", "ssh", "ssh_keygen"];
    required.extend(
        programs
            .keys()
            .filter(|name| name.starts_with("provider:"))
            .map(String::as_str),
    );
    if mode == InstallMode::Strong {
        required.extend([
            "pkexec",
            "systemd_run",
            "systemd_creds",
            "systemd_sysusers",
            "systemctl",
        ]);
    }
    let mut blockers = required
        .into_iter()
        .filter_map(|component| {
            let candidates = programs.get(component)?;
            if candidates
                .iter()
                .any(|candidate| candidate.status == DiscoveryStatus::Usable)
            {
                return None;
            }
            let status = if candidates
                .iter()
                .any(|candidate| candidate.status == DiscoveryStatus::Unsafe)
            {
                DiscoveryStatus::Unsafe
            } else {
                DiscoveryStatus::Absent
            };
            Some(prerequisite_blocker(
                component,
                status,
                if mode == InstallMode::Strong {
                    "strong_setup"
                } else {
                    "user_only_setup"
                },
            ))
        })
        .collect::<Vec<_>>();
    if mode == InstallMode::Strong {
        if !cfg!(target_os = "linux") {
            blockers.push(prerequisite_blocker(
                "linux_strong_backend",
                DiscoveryStatus::Unsupported,
                "strong_setup",
            ));
        } else {
            if !Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
                blockers.push(prerequisite_blocker(
                    "cgroup_v2",
                    DiscoveryStatus::Absent,
                    "strong_admission",
                ));
            }
            #[cfg(target_os = "linux")]
            if rustix::process::pidfd_open(
                rustix::process::getpid(),
                rustix::process::PidfdFlags::empty(),
            )
            .is_err()
            {
                blockers.push(prerequisite_blocker(
                    "pidfd",
                    DiscoveryStatus::Unsupported,
                    "strong_admission",
                ));
            }
            if !Path::new("/run/systemd/system").is_dir() {
                blockers.push(prerequisite_blocker(
                    "systemd_runtime",
                    DiscoveryStatus::Absent,
                    "strong_admission",
                ));
            }
            if !systemd_supports_full_identity_users(Path::new("/usr/bin/systemd-run")) {
                blockers.push(prerequisite_blocker(
                    "systemd_full_identity_users",
                    DiscoveryStatus::Unsupported,
                    "strong_admission",
                ));
            }
        }
    }
    blockers.sort_by(|left, right| left.component.cmp(&right.component));
    blockers
}

pub(crate) fn require_setup_prerequisites(
    mode: InstallMode,
    owner_uid: u32,
    policy: &crate::runtime_policy::RuntimeAdministrator,
) -> Result<()> {
    let programs = discover_programs(mode, owner_uid, Some(policy));
    let blockers = setup_prerequisite_blockers(mode, &programs);
    if !blockers.is_empty() {
        let components = blockers
            .iter()
            .map(|blocker| blocker.component.as_str())
            .collect::<Vec<_>>()
            .join(",");
        bail!("dev-auth setup prerequisites are not ready: {components}");
    }
    Ok(())
}

fn prerequisite_blocker(
    component: &str,
    status: DiscoveryStatus,
    required_for: &str,
) -> SetupPrerequisiteBlocker {
    let packages = match component {
        "git" => [("arch", "git"), ("debian", "git"), ("fedora", "git")],
        "gh" => [("arch", "github-cli"), ("debian", "gh"), ("fedora", "gh")],
        "op" => [
            ("arch", "1password-cli"),
            ("debian", "1password-cli"),
            ("fedora", "1password-cli"),
        ],
        "ssh" | "ssh_keygen" => [
            ("arch", "openssh"),
            ("debian", "openssh-client"),
            ("fedora", "openssh-clients"),
        ],
        "pkexec" => [
            ("arch", "polkit"),
            ("debian", "polkitd-pkla"),
            ("fedora", "polkit"),
        ],
        "systemd_run"
        | "systemd_creds"
        | "systemd_sysusers"
        | "systemctl"
        | "systemd_runtime"
        | "systemd_full_identity_users" => [
            ("arch", "systemd"),
            ("debian", "systemd"),
            ("fedora", "systemd"),
        ],
        _ => [("arch", ""), ("debian", ""), ("fedora", "")],
    };
    SetupPrerequisiteBlocker {
        component: component.into(),
        status,
        required_for: required_for.into(),
        package_hints: packages
            .into_iter()
            .filter(|(_, package)| !package.is_empty())
            .map(|(distribution, package)| (distribution.into(), package.into()))
            .collect(),
    }
}

fn systemd_supports_full_identity_users(executable: &Path) -> bool {
    let arguments = [std::ffi::OsString::from("--version")];
    let environment = BTreeMap::new();
    let Ok(output) = dev_tools_command::run_bounded_command(&dev_tools_command::BoundedCommand {
        executable,
        arguments: &arguments,
        environment: &environment,
        cwd: None,
        timeout: Duration::from_secs(2),
        output_limit: 64 * 1024,
    }) else {
        return false;
    };
    output.status.success() && parse_systemd_major_version(&output.stdout).is_some_and(|v| v >= 257)
}

fn parse_systemd_major_version(output: &[u8]) -> Option<u32> {
    let first = output.split(|byte| *byte == b'\n').next()?;
    let first = std::str::from_utf8(first).ok()?;
    let mut fields = first.split_ascii_whitespace();
    if fields.next()? != "systemd" {
        return None;
    }
    fields.next()?.parse().ok()
}

pub fn setup_readiness(mode: InstallMode) -> Result<SetupReadinessReport> {
    let paths = match mode {
        InstallMode::Strong => SetupPaths::strong(),
        InstallMode::UserOnly => {
            let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
                .context("effective user account does not exist")?;
            SetupPaths::user_only(&user.dir)
        }
    };
    setup_readiness_at(&paths, mode)
}

pub fn setup_readiness_at(paths: &SetupPaths, mode: InstallMode) -> Result<SetupReadinessReport> {
    let mut report = SetupReadinessReport {
        schema: "dev-auth-setup-readiness-v2".into(),
        mode,
        installed: false,
        authenticated_release: false,
        policy_ready: false,
        user_config_ready: false,
        policy_resolution_ready: false,
        credential_ready: false,
        broker_ready: false,
        workload_launchers_ready: false,
        desktop_entries_ready: false,
        workload_tool_plane_ready: false,
        transparent_launchers_active: false,
        launcher_resolution_ready: false,
        next_action: "verify_release_and_apply_plan".into(),
    };
    let receipt_metadata = match fs::symlink_metadata(paths.receipt_path()) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(error) => return Err(error).context("inspect setup readiness receipt"),
        Ok(metadata) => metadata,
    };
    let privileged = nix::unistd::Uid::effective().is_root();
    if legacy_private_strong_receipt_requires_privileged_plan(
        mode,
        privileged,
        receipt_metadata.mode(),
    ) {
        report.installed = true;
        report.next_action = "run_privileged_setup_plan".into();
        return Ok(report);
    }
    let receipt = read_receipt(&paths.receipt_path())?;
    if receipt.mode != mode {
        bail!("installed dev-auth mode does not match the requested readiness mode");
    }
    let setup = if readiness_requires_private_installation_verification(mode, privileged) {
        verify_at(paths)?
    } else {
        verify_receipted_installation_at(paths, &receipt, false)?
    };
    report.installed = true;
    report.transparent_launchers_active = setup.transparent_launchers_active;
    report.authenticated_release = receipt.source_commit.is_some()
        && receipt.root_generation.is_some()
        && receipt.manifest_generation.is_some();
    if !report.authenticated_release {
        report.next_action = "install_authenticated_release".into();
        return Ok(report);
    }

    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("effective user account does not exist")?;
    let policy_path = match mode {
        InstallMode::Strong => PathBuf::from(crate::policy_store::SYSTEM_POLICY_PATH),
        InstallMode::UserOnly => crate::policy_store::runtime_user_policy_path(&user)?,
    };
    let policy = match fs::symlink_metadata(&policy_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.next_action = match mode {
                InstallMode::Strong => "install_system_policy",
                InstallMode::UserOnly => "install_user_policy",
            }
            .into();
            return Ok(report);
        }
        Err(error) => return Err(error).context("inspect setup policy readiness"),
        Ok(_) => match mode {
            InstallMode::Strong => {
                crate::policy_store::load_runtime_system_policy_at(&policy_path)?
            }
            InstallMode::UserOnly => {
                crate::policy_store::load_runtime_user_policy_at(&policy_path, user.uid.as_raw())?
            }
        },
    };
    report.policy_ready = true;

    let user_config_path = crate::policy_store::runtime_user_config_path(&policy, &user);
    let user_config = match fs::symlink_metadata(&user_config_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.next_action = "install_user_config".into();
            return Ok(report);
        }
        Err(error) => return Err(error).context("inspect user configuration readiness"),
        Ok(_) => {
            crate::policy_store::read_runtime_user_config_at(&user_config_path, user.uid.as_raw())?
        }
    };
    report.user_config_ready = true;
    if !policy
        .allowed_users()
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&user.name))
    {
        bail!("effective user is outside the administrator policy");
    }
    let resolved = policy.resolve_user(&user.name, &user_config)?;
    report.policy_resolution_ready = true;

    let required_slots = resolved
        .authority_profiles
        .values()
        .flat_map(|profile| profile.credential_slots.iter().map(String::as_str))
        .collect::<BTreeSet<_>>();
    match mode {
        InstallMode::Strong => {
            let broker_ready = matches!(
                crate::broker_client::probe_system_broker(),
                crate::broker_protocol::BrokerSessionProbe::NoSession
                    | crate::broker_protocol::BrokerSessionProbe::Verified { .. }
            );
            let privileged_credential_ready = privileged
                && required_slots
                    .iter()
                    .all(|slot| system_service_credential_slot_ready(slot));
            let (credential_ready, broker_ready, next_action) =
                strong_runtime_readiness(broker_ready, privileged, privileged_credential_ready);
            report.credential_ready = credential_ready;
            report.broker_ready = broker_ready;
            if let Some(next_action) = next_action {
                report.next_action = next_action.into();
                return Ok(report);
            }
        }
        InstallMode::UserOnly => {
            report.credential_ready = required_slots
                .iter()
                .all(|slot| crate::runtime::user_broker_service_token_for_slot(slot).is_ok());
            if !report.credential_ready {
                report.next_action = "enroll_user_credential".into();
                return Ok(report);
            }
            report.broker_ready = true;
        }
    }

    let integrations = match verify_user_integrations_at(
        &user.dir,
        Path::new(&receipt.executable),
        &resolved.workloads,
        user.uid.as_raw(),
    ) {
        Ok(integrations) => integrations,
        Err(_) => {
            report.next_action = "update_user_config".into();
            return Ok(report);
        }
    };
    report.workload_launchers_ready = integrations.workload_launchers_ready;
    report.desktop_entries_ready = integrations.desktop_entries_ready;
    let launcher_readiness = v3_launcher_readiness(&setup, Some(&integrations));
    report.workload_tool_plane_ready = launcher_readiness.0;
    report.launcher_resolution_ready = launcher_readiness.1;
    if !report.launcher_resolution_ready {
        report.next_action = "apply_transparent_activation_plan".into();
        return Ok(report);
    }
    report.next_action = "ready".into();
    Ok(report)
}

fn strong_runtime_readiness(
    broker_ready: bool,
    privileged: bool,
    privileged_credential_ready: bool,
) -> (bool, bool, Option<&'static str>) {
    if broker_ready {
        return (true, true, None);
    }
    if !privileged {
        return (false, false, Some("run_privileged_setup_plan"));
    }
    if !privileged_credential_ready {
        return (false, false, Some("enroll_system_credential"));
    }
    (true, false, Some("start_system_broker"))
}

fn readiness_requires_private_installation_verification(
    mode: InstallMode,
    privileged: bool,
) -> bool {
    mode == InstallMode::UserOnly || privileged
}

fn legacy_private_strong_receipt_requires_privileged_plan(
    mode: InstallMode,
    privileged: bool,
    receipt_mode: u32,
) -> bool {
    mode == InstallMode::Strong && !privileged && receipt_mode & 0o777 == 0o600
}

pub fn transparent_launchers_resolve_first_at(
    paths: &SetupPaths,
    executable: &Path,
    path_environment: &OsStr,
) -> Result<bool> {
    let expected = fs::canonicalize(executable).context("resolve installed dev-auth executable")?;
    for command in TRANSPARENT_ALIASES {
        let mut resolved = None;
        for directory in std::env::split_paths(path_environment) {
            if !directory.is_absolute() {
                bail!("PATH contains a relative launcher directory");
            }
            let candidate = directory.join(command);
            match fs::symlink_metadata(&candidate) {
                Ok(_) => {
                    resolved = Some(
                        fs::canonicalize(&candidate)
                            .with_context(|| format!("resolve {command} from PATH"))?,
                    );
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("inspect {command} from PATH"));
                }
            }
        }
        if resolved.as_ref() != Some(&expected) {
            return Ok(false);
        }
        if fs::canonicalize(paths.bin_dir.join(command)).ok().as_ref() != Some(&expected) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn discover_owned_paths(
    candidates: &[PathBuf],
    mode: InstallMode,
    owner_uid: u32,
    executable: bool,
) -> Vec<DiscoveredPath> {
    candidates
        .iter()
        .map(|path| {
            let status = match fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    DiscoveryStatus::Absent
                }
                Err(_) => DiscoveryStatus::Unsafe,
                Ok(metadata) => {
                    let base_safe = metadata.file_type().is_file()
                        && !metadata.file_type().is_symlink()
                        && metadata.mode() & 0o022 == 0
                        && (!executable || metadata.mode() & 0o111 != 0);
                    let authority_safe = base_safe
                        && discovery_path_authority_is_safe(path, mode, owner_uid).unwrap_or(false);
                    if authority_safe {
                        DiscoveryStatus::Usable
                    } else {
                        DiscoveryStatus::Unsafe
                    }
                }
            };
            DiscoveredPath {
                path: path.display().to_string(),
                status,
            }
        })
        .collect()
}

fn discovery_path_authority_is_safe(
    path: &Path,
    mode: InstallMode,
    owner_uid: u32,
) -> Result<bool> {
    if !path.is_absolute() {
        return Ok(false);
    }
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)?;
        let owner_allowed = match mode {
            InstallMode::Strong => metadata.uid() == 0,
            InstallMode::UserOnly => metadata.uid() == 0 || metadata.uid() == owner_uid,
        };
        if metadata.file_type().is_symlink() || !owner_allowed || metadata.mode() & 0o022 != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn render_plan(plan: &SetupPlan) -> Result<(Vec<u8>, String)> {
    validate_plan(plan)?;
    let bytes = serde_json::to_vec_pretty(plan).context("serialize setup plan")?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    Ok((bytes, digest))
}

pub fn apply_plan(plan: &SetupPlan, approved_sha256: &str) -> Result<SetupReport> {
    let (_, digest) = render_plan(plan)?;
    if digest != approved_sha256 {
        bail!("setup plan does not match the approved digest");
    }
    let (source_length, source_sha256) = file_identity(&plan.request.source_executable)?;
    if source_length != plan.source_length || source_sha256 != plan.source_sha256 {
        bail!("setup executable changed after plan approval");
    }
    install_at_with_release(
        &plan.paths,
        &plan.request,
        plan.verified_release.as_ref(),
        &dev_tools_installation::ArtifactIdentity {
            length: plan.source_length,
            sha256: plan.source_sha256.clone(),
        },
    )
}

pub fn write_plan_at(path: &Path, plan: &SetupPlan) -> Result<String> {
    let (content, digest) = render_plan(plan)?;
    write_private_public_document(path, &content, "setup plan")?;
    Ok(digest)
}

fn write_private_public_document(path: &Path, content: &[u8], description: &str) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{description} path has no parent"))?;
    if !parent.is_dir() {
        bail!("{description} parent is not a directory");
    }
    let temporary = path.with_extension(format!("new-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .with_context(|| format!("create temporary {description}"))?;
    file.write_all(content)
        .with_context(|| format!("write {description}"))?;
    file.sync_all()
        .with_context(|| format!("sync {description}"))?;
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error).with_context(|| format!("publish {description}"))
        }
    }
}

pub fn read_plan_at(path: &Path) -> Result<SetupPlan> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect setup plan {}", path.display()))?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > RECEIPT_LIMIT
    {
        bail!("dev-auth setup plan is unsafe");
    }
    let mut input = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .context("open setup plan")?
        .take(RECEIPT_LIMIT + 1)
        .read_to_end(&mut input)
        .context("read setup plan")?;
    let plan: SetupPlan = serde_json::from_slice(&input).context("parse setup plan")?;
    validate_plan(&plan)?;
    Ok(plan)
}

pub fn preview_v1_migration() -> Result<V1MigrationPreview> {
    let owner_uid = nix::unistd::Uid::effective().as_raw();
    if owner_uid == 0 {
        bail!("v1 migration preview must run as the native user");
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("effective user account does not exist")?;
    let source = user.dir.join(".config/dev-auth/config.toml");
    preview_v1_migration_at(&source, owner_uid)
}

pub fn preview_v1_migration_at(source: &Path, owner_uid: u32) -> Result<V1MigrationPreview> {
    let (_, config, source_sha256) = read_v1_configuration_at(source, owner_uid)?;

    let mut owners = config
        .github
        .installations
        .iter()
        .map(|installation| installation.owner.to_ascii_lowercase())
        .collect::<Vec<_>>();
    owners.sort();
    owners.dedup();
    let mut repositories = config
        .github
        .installations
        .iter()
        .flat_map(|installation| installation.repositories.iter())
        .map(|repository| repository.to_ascii_lowercase())
        .collect::<Vec<_>>();
    repositories.sort();
    repositories.dedup();
    let mut execution_profiles = config.profiles.keys().cloned().collect::<Vec<_>>();
    execution_profiles.sort();
    let mut ssh_profiles = config.ssh_profiles.keys().cloned().collect::<Vec<_>>();
    ssh_profiles.sort();

    Ok(V1MigrationPreview {
        schema: "dev-auth-v1-migration-preview-v1".into(),
        source_path: source.display().to_string(),
        source_sha256,
        workspace_roots: config
            .git
            .map(|git| git.workspace_roots)
            .unwrap_or_default(),
        github_owners: owners,
        github_repositories: repositories,
        execution_profiles,
        ssh_profiles,
        unresolved: vec![
            "administrator policy approval and installation".into(),
            "trusted workload launcher identities".into(),
            "workload-to-authority-profile mappings".into(),
            "sandbox adapter selection and acceptance".into(),
        ],
    })
}

pub fn write_v1_migration_preview_at(path: &Path, preview: &V1MigrationPreview) -> Result<String> {
    let content = serde_json::to_vec_pretty(preview).context("serialize v1 migration preview")?;
    if content.len() as u64 > RECEIPT_LIMIT {
        bail!("v1 migration preview exceeds the size limit");
    }
    write_private_public_document(path, &content, "v1 migration preview")?;
    Ok(format!("{:x}", Sha256::digest(&content)))
}

pub fn migrate_v1_configuration(
    user_config_source: &Path,
    approved_user_config_sha256: &str,
    approved_v1_sha256: &str,
) -> Result<V1MigrationReport> {
    let (_, installation) = current_runtime_installation()?;
    let _lease = configuration_exclusion(installation.mode)?;
    let owner_uid = nix::unistd::Uid::effective().as_raw();
    if owner_uid == 0 {
        bail!("v1 migration must run as the native non-root user");
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("effective user account does not exist")?;
    let source = user.dir.join(".config/dev-auth/config.toml");
    let (legacy_bytes, legacy, source_sha256) = read_v1_configuration_at(&source, owner_uid)?;
    validate_current_digest(&legacy_bytes, approved_v1_sha256)?;

    let user_config_bytes =
        read_approved_public_document(user_config_source, approved_user_config_sha256)?;
    let user_config = crate::policy_v2::parse_user_config_v2(&user_config_bytes)?;
    let (_, receipt) = current_runtime_installation()?;
    let system_policy = match receipt.mode {
        InstallMode::Strong => crate::policy_store::load_system_policy()?,
        InstallMode::UserOnly => crate::policy_store::load_user_policy_at(
            &crate::policy_store::user_policy_path(&user),
            owner_uid,
        )?,
    };
    let resolved =
        crate::policy_v2::resolve_policy_for_user(&system_policy, &user.name, &user_config)?;
    validate_v1_migration_resolution(&legacy, &resolved, &user.dir)?;

    let backup = user
        .dir
        .join(".config/dev-auth/migrations/v1")
        .join(&source_sha256)
        .join("config.toml");
    let backup_parent = backup.parent().context("v1 backup path has no parent")?;
    ensure_directory_chain_for_owner(backup_parent, owner_uid, 0o700)?;
    install_policy_document(&backup, &legacy_bytes, owner_uid, 0o600)?;
    let destination = install_or_update_user_config_unlocked(
        user_config_source,
        approved_user_config_sha256,
        None,
    )?;

    Ok(V1MigrationReport {
        schema: "dev-auth-v1-migration-v1".into(),
        source_path: source.display().to_string(),
        source_sha256,
        backup_path: backup.display().to_string(),
        user_config_path: destination.display().to_string(),
        user_config_sha256: approved_user_config_sha256.to_ascii_lowercase(),
    })
}

fn read_v1_configuration_at(
    source: &Path,
    owner_uid: u32,
) -> Result<(Vec<u8>, crate::Config, String)> {
    let metadata = fs::symlink_metadata(source)
        .with_context(|| format!("inspect v1 configuration {}", source.display()))?;
    if !source.is_absolute()
        || !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > POLICY_LIMIT
    {
        bail!("v1 configuration has unsafe filesystem authority");
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(source)
        .context("open v1 configuration")?
        .take(POLICY_LIMIT + 1)
        .read_to_end(&mut bytes)
        .context("read v1 configuration")?;
    if bytes.len() as u64 > POLICY_LIMIT {
        bail!("v1 configuration exceeds the size limit");
    }
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let config = crate::parse_config(&bytes)?;
    Ok((bytes, config, digest))
}

fn validate_v1_migration_resolution(
    legacy: &crate::Config,
    resolved: &crate::policy_v2::ResolvedPolicy,
    native_home: &Path,
) -> Result<()> {
    if legacy.programs.op != resolved.programs.op
        || legacy.programs.git != resolved.programs.git
        || legacy.programs.gh != resolved.programs.gh
        || legacy.programs.ssh_keygen != resolved.programs.ssh_keygen
    {
        bail!("v2 policy changes a legacy credential-bearing program");
    }

    let legacy_references = legacy.declared_secret_references();
    for profile in resolved.authority_profiles.values() {
        if !profile
            .secret_references
            .iter()
            .all(|reference| legacy_references.contains(reference))
        {
            bail!("v2 policy introduces a secret reference outside the v1 configuration");
        }
    }
    for workload in resolved.workloads.values() {
        if !workload
            .secret_references
            .iter()
            .all(|reference| legacy_references.contains(reference))
        {
            bail!("v2 workload introduces a secret reference outside the v1 configuration");
        }
    }

    let required_permissions = legacy
        .github
        .permissions
        .iter()
        .map(|(name, value)| {
            let permission = match value.as_str() {
                "read" => crate::policy_v2::Permission::Read,
                "write" => crate::policy_v2::Permission::Write,
                _ => bail!("v1 GitHub permission has an unsupported value"),
            };
            Ok((name.as_str(), permission))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let github_profiles = resolved
        .authority_profiles
        .values()
        .filter_map(|profile| profile.github.as_ref())
        .filter(|github| {
            github.app_id == legacy.github.app_id
                && github.private_key_ref == legacy.github.private_key_ref
                && required_permissions
                    .iter()
                    .all(|(name, permission)| github.permissions.get(*name) == Some(permission))
        })
        .collect::<Vec<_>>();
    if github_profiles.is_empty() {
        bail!("v2 policy does not resolve the v1 GitHub App authority");
    }
    for installation in &legacy.github.installations {
        let owner = installation.owner.to_ascii_lowercase();
        let repositories = installation
            .repositories
            .iter()
            .map(|repository| repository.to_ascii_lowercase())
            .collect::<BTreeSet<_>>();
        if !github_profiles.iter().any(|github| {
            github.owners.contains(&owner)
                && github
                    .installation_ids
                    .contains(&installation.installation_id)
                && (installation.all_repositories || repositories.is_subset(&github.repositories))
        }) {
            bail!("v2 policy does not resolve a declared v1 GitHub installation");
        }
    }

    if let Some(git) = &legacy.git {
        let legacy_roots = git
            .workspace_roots
            .iter()
            .map(|root| expand_v1_workspace_root(root, native_home))
            .collect::<Result<Vec<_>>>()?;
        let mut matched_root = false;
        for workload in resolved.workloads.values() {
            let profile = resolved
                .authority_profiles
                .get(&workload.authority_profile)
                .context("resolved workload references a missing authority profile")?;
            for root in &workload.workspace_roots {
                let root = Path::new(&root.path);
                if !legacy_roots
                    .iter()
                    .any(|legacy_root| root == legacy_root || root.starts_with(legacy_root))
                {
                    bail!("v2 workload widens the v1 workspace-root boundary");
                }
                matched_root = true;
                if profile.git_identity.as_ref()
                    != Some(&crate::policy_v2::GitIdentityConfig {
                        name: git.author_name.clone(),
                        email: git.author_email.clone(),
                    })
                {
                    bail!("v2 workload changes the v1 Git author identity");
                }
            }
        }
        if !matched_root {
            bail!("v2 policy does not map any v1 workspace root");
        }

        let ssh_profile = legacy
            .ssh_profiles
            .get(&git.ssh_profile)
            .context("v1 Git SSH profile is missing")?;
        for key in &ssh_profile.keys {
            let matched = resolved
                .authority_profiles
                .values()
                .any(|profile| match key.purpose {
                    crate::SshKeyPurpose::Signing => {
                        profile.signing_key.as_ref().is_some_and(|candidate| {
                            candidate.private_key_ref == key.private_key_ref
                                && candidate.fingerprint == key.fingerprint
                        })
                    }
                    crate::SshKeyPurpose::Authentication => {
                        profile.ssh_keys.iter().any(|candidate| {
                            candidate.private_key_ref == key.private_key_ref
                                && candidate.fingerprint == key.fingerprint
                        })
                    }
                });
            if !matched {
                bail!("v2 policy does not resolve a v1 SSH operation key");
            }
        }
    }
    Ok(())
}

fn expand_v1_workspace_root(root: &str, native_home: &Path) -> Result<PathBuf> {
    let expanded = if root == "~" {
        native_home.to_path_buf()
    } else if let Some(relative) = root.strip_prefix("~/") {
        native_home.join(relative)
    } else {
        PathBuf::from(root)
    };
    if !expanded.is_absolute() {
        bail!("v1 workspace root cannot be resolved to an absolute native path");
    }
    Ok(expanded)
}

pub fn install_at(paths: &SetupPaths, request: &InstallRequest) -> Result<SetupReport> {
    let (length, sha256) = file_identity(&request.source_executable)?;
    install_at_with_release(
        paths,
        request,
        None,
        &dev_tools_installation::ArtifactIdentity { length, sha256 },
    )
}

fn install_at_with_release(
    paths: &SetupPaths,
    request: &InstallRequest,
    verified_release: Option<&crate::release_manifest::VerifiedDevAuthRelease>,
    approved_source: &dev_tools_installation::ArtifactIdentity,
) -> Result<SetupReport> {
    validate_install_request(paths, request)?;
    let prior_receipt = match fs::symlink_metadata(paths.receipt_path()) {
        Ok(_) => Some(read_receipt(&paths.receipt_path())?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("inspect prior installation receipt"),
    };
    if prior_receipt
        .as_ref()
        .is_some_and(|prior| prior.mode != request.mode)
    {
        bail!("installation mode cannot change in place");
    }
    if let Some(prior) = &prior_receipt {
        require_preserving_purpose(prior.purpose, request.purpose)?;
    }
    if prior_receipt.as_ref().is_some_and(|prior| {
        prior.version != request.version && !prior.transparent_aliases.is_empty()
    }) {
        bail!("same-name launchers must be deactivated before a version update");
    }
    if prior_receipt
        .as_ref()
        .is_some_and(|prior| prior.version != request.version)
    {
        match request.mode {
            InstallMode::Strong => require_broker_sockets_absent()?,
            InstallMode::UserOnly => require_user_sessions_absent()?,
        }
    }
    let (requested_source_length, requested_source_sha256) =
        file_identity(&request.source_executable)?;
    if requested_source_length != approved_source.length
        || requested_source_sha256 != approved_source.sha256
        || verified_release.is_some_and(|release| {
            release.artifact_length != approved_source.length
                || release.artifact_sha256 != approved_source.sha256
        })
    {
        bail!("setup executable differs from the fixed installation authority");
    }
    if let Some(prior) = prior_receipt.as_ref() {
        validate_release_transition(prior, request, &requested_source_sha256, verified_release)?;
    }
    ensure_directory_chain(&paths.data_root, request.mode)?;
    ensure_directory_chain(&paths.bin_dir, request.mode)?;
    let shared_layout = shared_installation_layout(paths, request.mode);
    let shared_aliases = shared_product_aliases();
    if !dev_tools_installation::versioned_installation_receipt_exists(&shared_layout)? {
        if let Some(prior) = prior_receipt.as_ref() {
            let prior_executable = PathBuf::from(&prior.executable);
            if prior.mode == InstallMode::Strong {
                detach_legacy_privileged_launcher(&prior_executable, prior)?;
            }
            dev_tools_installation::adopt_versioned_installation(
                &dev_tools_installation::VersionedAdoption {
                    layout: shared_layout.clone(),
                    version: prior.version.clone(),
                    identity: dev_tools_installation::ArtifactIdentity {
                        length: prior.executable_length,
                        sha256: prior.executable_sha256.clone(),
                    },
                    aliases: shared_aliases.clone(),
                },
                |_| Ok(()),
            )?;
        }
    }
    let setup_helper_existing_current_owned = if request.mode == InstallMode::Strong {
        prepare_setup_helper_install_recovery(
            paths,
            prior_receipt.as_ref(),
            &request.version,
            requested_source_length,
            &requested_source_sha256,
        )?
    } else {
        false
    };
    #[cfg(target_os = "linux")]
    if request.mode == InstallMode::Strong {
        let candidate = selected_installation_receipt(
            paths,
            request,
            verified_release,
            prior_receipt.as_ref(),
            approved_source,
        );
        maintenance::prepare_install(paths, &candidate, prior_receipt.as_ref())?;
    }
    let shared_report = dev_tools_installation::apply_versioned_installation(
        &dev_tools_installation::VersionedInstallRequest {
            layout: shared_layout,
            version: request.version.clone(),
            source: request.source_executable.clone(),
            identity: approved_source.clone(),
            aliases: shared_aliases,
        },
        |_| Ok(()),
    )?;
    let executable = paths.versioned_binary(&shared_report.receipt.active_version);
    let (executable_length, executable_sha256) = file_identity(&executable)?;
    if executable_length != approved_source.length || executable_sha256 != approved_source.sha256 {
        bail!("published setup executable differs from the fixed installation authority");
    }
    if request.mode == InstallMode::Strong {
        install_privileged_launcher(&executable, Path::new(PRIVILEGED_LAUNCHER_PATH), paths)?;
        install_linux_system_assets(prior_receipt.as_ref())?;
    }
    if request.activate_transparent_launchers {
        install_aliases(
            &paths.bin_dir,
            &executable,
            &TRANSPARENT_ALIASES,
            prior_receipt.as_ref(),
        )?;
    }

    let receipt = selected_installation_receipt(
        paths,
        request,
        verified_release,
        prior_receipt.as_ref(),
        approved_source,
    );
    if request.mode == InstallMode::Strong {
        if release_supports_setup_helper(&receipt) {
            let source_target = verified_release
                .map(|release| release.target.clone())
                .unwrap_or(crate::release_manifest::target_id()?);
            reconcile_setup_helper(
                paths,
                &receipt,
                &source_target,
                SetupHelperReconcileOptions {
                    prior_receipt: prior_receipt.as_ref(),
                    allow_current_without_sidecar: setup_helper_existing_current_owned,
                },
            )?;
        } else if let Some(prior) = prior_receipt
            .as_ref()
            .filter(|prior| release_supports_setup_helper(prior))
        {
            remove_setup_helper(paths, prior)?;
        }
    }
    #[cfg(target_os = "linux")]
    maintenance::reconcile(paths, &receipt, prior_receipt.as_ref())?;
    write_receipt(&paths.receipt_path(), &receipt)?;
    verify_at(paths)
}

/// Construct product receipt content from already-selected installation
/// authority. This performs no observation, authentication or publication.
fn selected_installation_receipt(
    paths: &SetupPaths,
    request: &InstallRequest,
    verified_release: Option<&crate::release_manifest::VerifiedDevAuthRelease>,
    prior_receipt: Option<&InstallReceipt>,
    source: &dev_tools_installation::ArtifactIdentity,
) -> InstallReceipt {
    let preserved_provenance = prior_receipt.filter(|prior| {
        prior.version == request.version && prior.executable_sha256 == source.sha256
    });
    let source_commit = verified_release
        .map(|release| release.source_commit.clone())
        .or_else(|| preserved_provenance.and_then(|prior| prior.source_commit.clone()));
    let root_generation = verified_release
        .map(|release| release.root_generation)
        .or_else(|| preserved_provenance.and_then(|prior| prior.root_generation));
    let manifest_generation = verified_release
        .map(|release| release.manifest_generation)
        .or_else(|| preserved_provenance.and_then(|prior| prior.manifest_generation));

    let previous_release = match prior_receipt {
        Some(prior) if prior.version == request.version => prior.previous_release.clone(),
        Some(prior) => Some(retained_release(prior)),
        None => None,
    };
    InstallReceipt {
        purpose: request.purpose,
        schema: RECEIPT_SCHEMA.into(),
        mode: request.mode,
        version: request.version.clone(),
        executable: paths
            .versioned_binary(&request.version)
            .display()
            .to_string(),
        bin_dir: paths.bin_dir.display().to_string(),
        executable_length: source.length,
        executable_sha256: source.sha256.clone(),
        source_commit,
        root_generation,
        manifest_generation,
        native_git: request.native_git.display().to_string(),
        native_gh: request.native_gh.display().to_string(),
        product_aliases: PRODUCT_ALIASES.iter().map(ToString::to_string).collect(),
        transparent_aliases: if request.activate_transparent_launchers {
            TRANSPARENT_ALIASES
                .iter()
                .map(ToString::to_string)
                .collect()
        } else {
            Vec::new()
        },
        privileged_launcher: (request.mode == InstallMode::Strong)
            .then(|| PRIVILEGED_LAUNCHER_PATH.to_owned()),
        system_assets: if request.mode == InstallMode::Strong {
            system_asset_digests()
        } else {
            BTreeMap::new()
        },
        previous_release,
    }
}

fn validate_release_transition(
    prior: &InstallReceipt,
    request: &InstallRequest,
    requested_source_sha256: &str,
    verified_release: Option<&crate::release_manifest::VerifiedDevAuthRelease>,
) -> Result<()> {
    require_preserving_purpose(prior.purpose, request.purpose)?;
    let prior_authenticated = prior.source_commit.is_some()
        || prior.root_generation.is_some()
        || prior.manifest_generation.is_some();
    if prior_authenticated
        && !(prior.source_commit.is_some()
            && prior.root_generation.is_some()
            && prior.manifest_generation.is_some())
    {
        bail!("installed authenticated-release receipt is incomplete");
    }
    let Some(release) = verified_release else {
        if prior_authenticated
            && (prior.version != request.version
                || prior.executable_sha256 != requested_source_sha256)
        {
            bail!("an authenticated installation cannot be replaced by an unsigned artifact");
        }
        return Ok(());
    };
    if let Some(prior_root) = prior.root_generation {
        if release.root_generation < prior_root {
            bail!("release root generation cannot roll back");
        }
    }
    if let Some(prior_manifest) = prior.manifest_generation {
        if release.manifest_generation < prior_manifest {
            bail!("release manifest generation cannot roll back");
        }
        if prior.version != release.version && release.manifest_generation == prior_manifest {
            bail!("version updates require a newer release manifest generation");
        }
        if release.manifest_generation == prior_manifest
            && (prior.version != release.version
                || prior.source_commit.as_deref() != Some(release.source_commit.as_str())
                || prior.executable_sha256 != release.artifact_sha256)
        {
            bail!("release manifest generation cannot identify different source");
        }
    }
    Ok(())
}

pub fn current_installation() -> Result<(SetupPaths, InstallReceipt)> {
    let (paths, receipt, _) = current_installation_identity()?;
    verify_shared_installation(&paths, &receipt)?;
    verify_exact_alias_set(
        &paths.bin_dir,
        &paths.data_root.join("active"),
        &receipt.product_aliases,
        &PRODUCT_ALIASES,
        false,
    )?;
    verify_exact_alias_set(
        &paths.bin_dir,
        Path::new(&receipt.executable),
        &receipt.transparent_aliases,
        &TRANSPARENT_ALIASES,
        true,
    )?;
    Ok((paths, receipt))
}

/// Resolves the receipt-owned running executable without entering the installation mutation lane.
/// Strong-mode runtime artifacts are root-owned and immutable to the native workload user.
pub fn running_executable_has_version_layout() -> Result<bool> {
    let executable = std::env::current_exe().context("locate running executable")?;
    Ok(executable
        .parent()
        .and_then(|parent| parent.parent())
        .and_then(|parent| parent.file_name())
        == Some(OsStr::new("versions")))
}

pub(crate) fn current_runtime_installation() -> Result<(SetupPaths, InstallReceipt)> {
    let (paths, receipt, metadata) = current_installation_identity()?;
    let expected_owner = match receipt.mode {
        InstallMode::Strong => 0,
        InstallMode::UserOnly => nix::unistd::Uid::effective().as_raw(),
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.nlink() != 1
        || metadata.uid() != expected_owner
        || metadata.mode() & 0o777 != 0o755
        || metadata.len() != receipt.executable_length
    {
        bail!("running dev-auth executable has unsafe filesystem authority");
    }
    Ok((paths, receipt))
}

fn current_installation_identity() -> Result<(SetupPaths, InstallReceipt, fs::Metadata)> {
    let executable = fs::canonicalize(std::env::current_exe()?)
        .context("resolve the running dev-auth executable")?;
    let version_dir = executable
        .parent()
        .context("installed dev-auth executable has no version directory")?;
    let versions_dir = version_dir
        .parent()
        .context("installed dev-auth executable has no versions directory")?;
    if versions_dir.file_name().and_then(|name| name.to_str()) != Some("versions") {
        bail!("running dev-auth executable is outside the standalone version layout");
    }
    let data_root = versions_dir
        .parent()
        .context("installed dev-auth executable has no data root")?
        .to_path_buf();
    let receipt = read_receipt(&data_root.join("install-v2.json"))?;
    let paths = SetupPaths {
        data_root,
        bin_dir: PathBuf::from(&receipt.bin_dir),
    };
    if receipt.schema != RECEIPT_SCHEMA {
        bail!("dev-auth installation receipt schema is unsupported");
    }
    validate_version(&receipt.version)?;
    validate_directory(&paths.data_root, receipt.mode)?;
    validate_directory(&paths.bin_dir, receipt.mode)?;
    let receipted_executable = paths.versioned_binary(&receipt.version);
    if receipted_executable != executable || Path::new(&receipt.executable) != executable {
        bail!("running dev-auth executable is not the receipt-owned active version");
    }
    let metadata = fs::symlink_metadata(&executable)
        .context("inspect running receipt-owned dev-auth executable")?;
    Ok((paths, receipt, metadata))
}

/// Legacy maintenance verification, including shared installation recovery.
/// Use `verify_at_read_only` when observation must not change managed state.
pub fn verify_at(paths: &SetupPaths) -> Result<SetupReport> {
    let receipt = read_receipt(&paths.receipt_path())?;
    verify_receipted_installation_at(paths, &receipt, true)
}

/// Verify receipt-owned installed state without creating or recovering files.
/// Pending binary transitions require an explicit recovery operation.
pub fn verify_at_read_only(paths: &SetupPaths) -> Result<SetupReport> {
    let receipt = read_receipt(&paths.receipt_path())?;
    verify_receipted_installation_read_only(paths, &receipt)
}

fn verify_receipted_installation_read_only(
    paths: &SetupPaths,
    receipt: &InstallReceipt,
) -> Result<SetupReport> {
    #[cfg(target_os = "linux")]
    {
        let shared = dev_tools_installation::observe_versioned_installation(
            &shared_installation_layout(paths, receipt.mode),
            BINARY_LIMIT,
        )?
        .context("shared installation receipt is absent")?;
        require_shared_receipt_agreement(receipt, &shared)?;
        verify_receipted_installation_at(paths, receipt, false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, receipt);
        bail!("read-only installation verification requires a native observation backend");
    }
}

/// Observe only the installed binary identity after a candidate-owned update.
/// The old process cannot validate successor helper text against its own
/// compiled payload. Complete native acceptance belongs to the candidate;
/// receipt, bytes, aliases and shared ledger are still freshly observed here.
#[cfg(target_os = "linux")]
pub(crate) fn observe_update_installation_identity_at(
    paths: &SetupPaths,
) -> Result<InstallReceipt> {
    let receipt = read_receipt(&paths.receipt_path())?;
    let shared = dev_tools_installation::observe_versioned_installation(
        &shared_installation_layout(paths, receipt.mode),
        BINARY_LIMIT,
    )?
    .context("updated shared installation receipt is absent")?;
    require_shared_receipt_agreement(&receipt, &shared)?;
    verify_receipted_installation_components(
        paths,
        &receipt,
        false,
        StrongAssetVerification::None,
    )?;
    Ok(receipt)
}

/// Revalidate an already-approved setup candidate without disposable release
/// inputs. The caller must first establish the exact private transition record.
/// The returned proof can complete only this retained installation generation.
#[cfg(test)]
fn retained_candidate_validation(
    plan: &SetupPlan,
    prior: Option<(&InstallReceipt, &dev_tools_installation::VersionedReceipt)>,
) -> Result<RetainedCandidateValidation> {
    retained_candidate_validation_from_source(plan, prior, None)
}

pub(crate) fn retained_candidate_validation_from_source(
    plan: &SetupPlan,
    prior: Option<(&InstallReceipt, &dev_tools_installation::VersionedReceipt)>,
    running_candidate: Option<&Path>,
) -> Result<RetainedCandidateValidation> {
    let expected_product = match fs::symlink_metadata(plan.paths.receipt_path()) {
        Ok(_) => Some(read_receipt(&plan.paths.receipt_path())?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if prior.is_some() {
                bail!("missing product receipt is outside initial recovery");
            }
            None
        }
        Err(error) => return Err(error).context("inspect retained candidate receipt"),
    };
    let pending_upgrade = prior.is_some_and(|(prior, _)| {
        let mut inactive = prior.clone();
        inactive.transparent_aliases.clear();
        plan.request.mode == prior.mode
            && prior.version != plan.request.version
            && expected_product.as_ref() == Some(&inactive)
    });
    let receipt_pending = expected_product.is_none() || pending_upgrade;
    if receipt_pending
        && plan.request.mode == InstallMode::Strong
        && (!nix::unistd::Uid::effective().is_root() || plan.paths != SetupPaths::strong())
    {
        bail!("strong receipt completion requires the native system owner and layout");
    }
    let receipt = if receipt_pending {
        selected_installation_receipt(
            &plan.paths,
            &plan.request,
            plan.verified_release.as_ref(),
            prior.map(|(receipt, _)| receipt),
            &dev_tools_installation::ArtifactIdentity {
                length: plan.source_length,
                sha256: plan.source_sha256.clone(),
            },
        )
    } else {
        expected_product
            .clone()
            .context("candidate product receipt is absent")?
    };
    let publication_expected = if pending_upgrade {
        let current_mode = fs::symlink_metadata(plan.paths.receipt_path())?.mode() & 0o7777;
        if !matches!(current_mode, 0o600 | 0o644) {
            bail!("prior product receipt has unsupported publication permissions");
        }
        let observed = dev_tools_installation::read_atomic_document(
            &plan.paths.receipt_path(),
            &dev_tools_installation::DocumentAuthority {
                owner_uid: shared_installation_layout(&plan.paths, plan.request.mode).owner_uid,
                mode: current_mode,
                limit: RECEIPT_LIMIT,
            },
        )?
        .context("prior product receipt disappeared during recovery admission")?;
        if Some(serde_json::from_slice::<InstallReceipt>(&observed.bytes)?) != expected_product {
            bail!("prior product receipt changed during recovery admission");
        }
        Some(ReceiptPublicationExpected {
            identity: observed.identity,
            mode: current_mode,
        })
    } else {
        None
    };
    if plan.schema != binary_plan_schema(plan.request.purpose)
        || receipt.purpose != plan.request.purpose
        || receipt.mode != plan.request.mode
        || receipt.version != plan.request.version
        || receipt.executable_length != plan.source_length
        || receipt.executable_sha256 != plan.source_sha256
        || Path::new(&receipt.native_git) != plan.request.native_git
        || Path::new(&receipt.native_gh) != plan.request.native_gh
        || plan.request.activate_transparent_launchers
    {
        bail!("installed release does not match the retained setup candidate");
    }
    match &plan.verified_release {
        Some(release)
            if release.schema == "dev-auth-verified-release-v1"
                && release.version == receipt.version
                && release.artifact_length == receipt.executable_length
                && release.artifact_sha256 == receipt.executable_sha256
                && release.artifact_path == plan.request.source_executable
                && release.root_generation > 0
                && release.manifest_generation > 0
                && release.target == crate::release_manifest::target_id()?
                && Some(&release.source_commit) == receipt.source_commit.as_ref()
                && Some(release.root_generation) == receipt.root_generation
                && Some(release.manifest_generation) == receipt.manifest_generation => {}
        None if receipt.mode == InstallMode::UserOnly => {}
        _ => bail!("retained setup release authority does not match the installation receipt"),
    }
    let binary_source = match fs::symlink_metadata(&receipt.executable) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && receipt_pending => {
            running_candidate
                .context("unstaged installation requires the approved running candidate")?
                .to_path_buf()
        }
        _ => PathBuf::from(&receipt.executable),
    };
    let mut validation = plan.clone();
    validation.request.source_executable = binary_source.clone();
    validation.verified_release = None;
    validate_plan(&validation)?;
    let candidate_shared = retained_candidate_shared_receipt(plan, &receipt, prior)?;
    let prior_shared = prior.map(|(_, shared)| shared.clone());
    let initial_unstaged = receipt_pending
        && prior_shared.is_none()
        && binary_source != Path::new(&receipt.executable);
    #[cfg(target_os = "linux")]
    let (journal_pending, binary_forward, strong_completion) = {
        let layout = shared_installation_layout(&plan.paths, plan.request.mode);
        let observed = if initial_unstaged {
            require_initial_binary_absence(&layout)?;
            dev_tools_installation::VersionedRecoveryObservation {
                receipt: None,
                journal_pending: false,
            }
        } else {
            dev_tools_installation::observe_versioned_installation_transition(
                &layout,
                prior_shared.as_ref(),
                &candidate_shared,
                BINARY_LIMIT,
                |_| Ok(()),
            )?
        };
        let binary_forward = receipt_pending && observed.receipt == prior_shared;
        if !binary_forward && observed.receipt.as_ref() != Some(&candidate_shared) {
            bail!("setup recovery still requires a committed candidate binary receipt");
        }
        let mut strong_completion = None;
        if binary_forward {
            verify_forward_binary_candidate(
                plan,
                &receipt,
                prior_shared.as_ref(),
                observed.journal_pending,
                !observed.journal_pending,
                &binary_source,
            )?;
        } else {
            if receipt_pending && receipt.mode == InstallMode::Strong {
                verify_receipted_installation_components(
                    &plan.paths,
                    &receipt,
                    false,
                    StrongAssetVerification::None,
                )?;
            } else {
                verify_receipted_installation_at(&plan.paths, &receipt, false)?;
            }
        }
        if receipt_pending && receipt.mode == InstallMode::Strong {
            let assets = strong_assets_completion::StrongAssetsCompletion::observe(
                &plan.paths,
                &receipt,
                prior.map(|(receipt, _)| receipt),
            )?;
            let helper = strong_helper_completion::StrongHelperCompletion::observe(
                &plan.paths,
                &receipt,
                prior.map(|(receipt, _)| receipt),
                &binary_source,
            )?;
            let launcher = restoration::StrongLauncherCompletion::observe(
                &plan.paths,
                &receipt,
                prior.map(|(receipt, _)| receipt),
                &binary_source,
            )?;
            strong_completion = Some(StrongCompletion {
                maintenance: maintenance::Completion::observe(
                    &plan.paths,
                    &receipt,
                    prior.map(|(receipt, _)| receipt),
                    &binary_source,
                )?,
                assets,
                helper,
                launcher,
            });
        }
        (observed.journal_pending, binary_forward, strong_completion)
    };
    #[cfg(not(target_os = "linux"))]
    let (journal_pending, binary_forward) = {
        verify_receipted_installation_read_only(&plan.paths, &receipt)?;
        (false, false)
    };
    Ok(RetainedCandidateValidation {
        plan: plan.clone(),
        receipt,
        prior_shared,
        candidate_shared,
        journal_pending,
        receipt_pending,
        binary_forward,
        expected_product,
        publication_expected,
        binary_source,
        initial_unstaged,
        #[cfg(target_os = "linux")]
        strong_completion,
    })
}

pub(crate) struct RetainedCandidateValidation {
    plan: SetupPlan,
    receipt: InstallReceipt,
    prior_shared: Option<dev_tools_installation::VersionedReceipt>,
    candidate_shared: dev_tools_installation::VersionedReceipt,
    journal_pending: bool,
    receipt_pending: bool,
    binary_forward: bool,
    expected_product: Option<InstallReceipt>,
    publication_expected: Option<ReceiptPublicationExpected>,
    binary_source: PathBuf,
    initial_unstaged: bool,
    #[cfg(target_os = "linux")]
    strong_completion: Option<StrongCompletion>,
}

#[cfg(target_os = "linux")]
struct StrongCompletion {
    maintenance: Option<maintenance::Completion>,
    launcher: restoration::StrongLauncherCompletion,
    assets: strong_assets_completion::StrongAssetsCompletion,
    helper: strong_helper_completion::StrongHelperCompletion,
}

struct ReceiptPublicationExpected {
    identity: dev_tools_installation::ArtifactIdentity,
    mode: u32,
}

impl RetainedCandidateValidation {
    pub(crate) fn validate(&self, plan: &SetupPlan) -> Result<()> {
        if plan != &self.plan {
            bail!("retained candidate proof cannot validate another installation plan");
        }
        Ok(())
    }

    pub(crate) fn binary_recovery_action(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        if self.strong_completion.as_ref().is_some_and(|strong| {
            strong
                .maintenance
                .as_ref()
                .is_some_and(maintenance::Completion::needs_publication)
                || strong.launcher.needs_publication()
                || strong.assets.needs_publication()
                || strong.helper.needs_publication()
        }) {
            return if self.publication_expected.is_some() {
                "complete_upgrade_strong_installation"
            } else {
                "complete_initial_strong_installation"
            };
        }
        if self.binary_forward {
            if self.prior_shared.is_some() {
                "complete_upgrade_binary_installation"
            } else {
                "complete_initial_binary_installation"
            }
        } else if self.publication_expected.is_some() {
            "complete_upgrade_binary_receipt"
        } else if self.receipt_pending {
            "complete_initial_binary_receipt"
        } else {
            "settle_binary_transition"
        }
    }

    /// Complete only the retained binary candidate. User-only recovery may
    /// restore the retained prior endpoint and publish fixed approved bytes.
    pub(crate) fn finish_binary_transition(
        &self,
        mut record_change: impl FnMut(bool),
    ) -> Result<bool> {
        if !self.journal_pending && !self.receipt_pending {
            // No binary mutation is selected. The following read-only product
            // deactivation check still rejects a journal appearing afterward.
            return Ok(false);
        }
        #[cfg(target_os = "linux")]
        {
            let layout = shared_installation_layout(&self.plan.paths, self.plan.request.mode);
            self.require_selected_product_receipt()?;
            if self.receipt_pending && self.receipt.mode == InstallMode::Strong {
                if self.binary_forward {
                    self.verify_strong_observed()?;
                } else {
                    self.verify_candidate_before_completion(false)?;
                }
            }
            if self.binary_forward {
                verify_forward_binary_candidate(
                    &self.plan,
                    &self.receipt,
                    self.prior_shared.as_ref(),
                    self.journal_pending,
                    !self.journal_pending,
                    &self.binary_source,
                )?;
            }
            let (mut changed, installed) = if self.initial_unstaged {
                // There may be no installation lock or bin/versions layout yet.
                // Absence is only observation; conditional publication checks
                // it again under the shared installation lock before staging.
                require_initial_binary_absence(&layout)?;
                (false, None)
            } else {
                dev_tools_installation::recover_versioned_installation_transition(
                    &layout,
                    self.prior_shared.as_ref(),
                    &self.candidate_shared,
                    BINARY_LIMIT,
                    |_| {
                        self.require_selected_product_receipt()?;
                        let current =
                            dev_tools_installation::read_versioned_installation_receipt(&layout)?;
                        if self.binary_forward {
                            if current != self.prior_shared {
                                bail!("prior binary state changed before forward recovery");
                            }
                            verify_forward_binary_candidate(
                                &self.plan,
                                &self.receipt,
                                self.prior_shared.as_ref(),
                                self.journal_pending,
                                false,
                                &self.binary_source,
                            )?;
                            self.verify_strong_observed()?;
                        } else if current.as_ref() != Some(&self.candidate_shared) {
                            bail!("committed setup candidate changed before binary settlement");
                        } else {
                            self.verify_candidate_before_completion(true)?;
                        }
                        Ok(())
                    },
                )?
            };
            record_change(changed);
            if self.binary_forward {
                if installed != self.prior_shared {
                    bail!("binary recovery did not restore the retained prior endpoint");
                }
                self.require_selected_product_receipt()?;
                self.verify_strong_observed()?;
                let report = dev_tools_installation::apply_versioned_installation_if_unchanged(
                    &dev_tools_installation::VersionedInstallRequest {
                        layout: layout.clone(),
                        version: self.receipt.version.clone(),
                        source: self.binary_source.clone(),
                        identity: self.candidate_shared.active_identity.clone(),
                        aliases: self.candidate_shared.aliases.clone(),
                    },
                    self.prior_shared.as_ref(),
                    |_| {
                        self.require_selected_product_receipt()?;
                        // Shared publication has just verified the exact staged
                        // artifact under this lock; retain product layout checks.
                        verify_forward_binary_candidate(
                            &self.plan,
                            &self.receipt,
                            self.prior_shared.as_ref(),
                            false,
                            false,
                            Path::new(&self.receipt.executable),
                        )?;
                        self.verify_strong_observed()
                    },
                )?;
                record_change(report.changed);
                changed |= report.changed;
                if report.receipt != self.candidate_shared {
                    bail!("binary activation differs from retained authority");
                }
            } else if installed.as_ref() != Some(&self.candidate_shared) {
                bail!("binary settlement did not retain the approved candidate");
            }
            if let Some(strong) = &self.strong_completion {
                changed |= strong.launcher.complete(
                    || {
                        self.require_selected_product_receipt()?;
                        self.verify_committed_candidate_base()?;
                        strong.assets.verify_observed()?;
                        strong.helper.verify_observed()?;
                        if let Some(maintenance) = &strong.maintenance {
                            maintenance.verify_observed()?;
                        }
                        Ok(())
                    },
                    &mut record_change,
                )?;
                changed |= strong.assets.complete(
                    || {
                        self.require_selected_product_receipt()?;
                        self.verify_committed_candidate_base()?;
                        strong.launcher.verify_complete()?;
                        strong.helper.verify_observed()?;
                        if let Some(maintenance) = &strong.maintenance {
                            maintenance.verify_observed()?;
                        }
                        Ok(())
                    },
                    &mut record_change,
                )?;
                let published = strong.helper.complete(
                    || {
                        self.require_selected_product_receipt()?;
                        self.verify_candidate_except_helper()?;
                        if let Some(maintenance) = &strong.maintenance {
                            maintenance.verify_observed()?;
                        }
                        Ok(())
                    },
                    &mut record_change,
                )?;
                changed |= published;
                if let Some(maintenance) = &strong.maintenance {
                    changed |= maintenance.complete(
                        || {
                            self.require_selected_product_receipt()?;
                            self.verify_candidate_except_helper()?;
                            verify_setup_helper(&self.plan.paths, &self.receipt)
                        },
                        &mut record_change,
                    )?;
                }
            }
            if self.receipt_pending {
                self.require_selected_product_receipt()?;
                if self.receipt.mode == InstallMode::Strong {
                    self.verify_complete_candidate()?;
                }
                let authority = dev_tools_installation::DocumentAuthority {
                    owner_uid: layout.owner_uid,
                    mode: receipt_permissions(self.receipt.mode),
                    limit: RECEIPT_LIMIT,
                };
                let bytes = serde_json::to_vec_pretty(&self.receipt)?;
                let published = match &self.publication_expected {
                    Some(expected) => dev_tools_installation::ExistingDocumentDirectory::open(
                        &self.plan.paths.data_root,
                        layout.owner_uid,
                    )?
                    .replace(
                        OsStr::new("install-v2.json"),
                        &bytes,
                        &authority,
                        &dev_tools_installation::DocumentAuthority {
                            mode: expected.mode,
                            ..authority.clone()
                        },
                        &expected.identity,
                    )?,
                    None => dev_tools_installation::write_atomic_document(
                        &self.plan.paths.receipt_path(),
                        &bytes,
                        &authority,
                        None,
                    )?,
                };
                record_change(published);
                changed |= published;
                verify_receipted_installation_read_only(&self.plan.paths, &self.receipt)?;
            }
            Ok(changed)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &mut record_change;
            bail!("binary transition settlement requires a native Linux backend")
        }
    }

    #[cfg(target_os = "linux")]
    fn verify_candidate_except_helper(&self) -> Result<()> {
        self.verify_committed_candidate_base()?;
        self.verify_candidate_assets_except_helper()
    }

    #[cfg(target_os = "linux")]
    fn verify_committed_candidate_base(&self) -> Result<()> {
        let observed = dev_tools_installation::observe_versioned_installation_transition(
            &shared_installation_layout(&self.plan.paths, self.receipt.mode),
            self.prior_shared.as_ref(),
            &self.candidate_shared,
            BINARY_LIMIT,
            |_| Ok(()),
        )?;
        if observed.receipt.as_ref() != Some(&self.candidate_shared) {
            bail!("committed candidate changed before helper completion");
        }
        self.verify_candidate_base()
    }

    #[cfg(target_os = "linux")]
    fn verify_candidate_base(&self) -> Result<()> {
        verify_receipted_installation_components(
            &self.plan.paths,
            &self.receipt,
            false,
            StrongAssetVerification::None,
        )?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_candidate_assets_except_helper(&self) -> Result<()> {
        verify_receipted_installation_components(
            &self.plan.paths,
            &self.receipt,
            false,
            StrongAssetVerification::LauncherAndDefinitions,
        )?;
        restoration::require_candidate_services_stopped()
    }

    #[cfg(target_os = "linux")]
    fn verify_candidate_before_completion(&self, installation_lock_held: bool) -> Result<()> {
        if self.strong_completion.is_some() {
            if installation_lock_held {
                // The shared recovery callback has validated its exact current
                // receipt and artifacts while holding the installation lock.
                self.verify_candidate_base()?;
            } else {
                self.verify_committed_candidate_base()?;
            }
            self.verify_strong_observed()
        } else {
            self.verify_complete_candidate()
        }
    }

    #[cfg(target_os = "linux")]
    fn verify_strong_observed(&self) -> Result<()> {
        if let Some(strong) = &self.strong_completion {
            strong.launcher.verify_observed()?;
            strong.assets.verify_observed()?;
            strong.helper.verify_observed()?;
            if let Some(maintenance) = &strong.maintenance {
                maintenance.verify_observed()?;
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_complete_candidate(&self) -> Result<()> {
        verify_receipted_installation_at(&self.plan.paths, &self.receipt, false)?;
        if self.receipt_pending && self.receipt.mode == InstallMode::Strong {
            restoration::require_candidate_services_stopped()?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn require_selected_product_receipt(&self) -> Result<()> {
        if let Some(expected) = &self.expected_product {
            if &read_receipt(&self.plan.paths.receipt_path())? != expected {
                bail!("selected setup product receipt changed before binary settlement");
            }
            if let Some(expected) = &self.publication_expected {
                let observed = dev_tools_installation::read_atomic_document(
                    &self.plan.paths.receipt_path(),
                    &dev_tools_installation::DocumentAuthority {
                        owner_uid: shared_installation_layout(
                            &self.plan.paths,
                            self.plan.request.mode,
                        )
                        .owner_uid,
                        mode: expected.mode,
                        limit: RECEIPT_LIMIT,
                    },
                )?
                .context("selected prior product receipt disappeared")?;
                if observed.identity != expected.identity {
                    bail!("selected prior product receipt bytes changed");
                }
            }
            Ok(())
        } else {
            match fs::symlink_metadata(self.plan.paths.receipt_path()) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                _ => bail!("initial product receipt is no longer absent"),
            }
        }
    }
}

/// Product-owned admission for incomplete retained activation, not a fallback
/// from a failed complete-installation verifier. Shared code owns artifact I/O.
#[cfg(target_os = "linux")]
fn verify_forward_binary_candidate(
    plan: &SetupPlan,
    receipt: &InstallReceipt,
    prior: Option<&dev_tools_installation::VersionedReceipt>,
    journal_pending: bool,
    verify_artifact: bool,
    binary_source: &Path,
) -> Result<()> {
    let unstaged = binary_source != Path::new(&receipt.executable);
    if unstaged {
        if journal_pending {
            bail!("unstaged recovery requires a settled retained endpoint");
        }
        match fs::symlink_metadata(&receipt.executable) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => bail!("unstaged candidate destination changed"),
        }
    }
    if receipt.mode == InstallMode::Strong
        && (!nix::unistd::Uid::effective().is_root() || plan.paths != SetupPaths::strong())
    {
        bail!("strong binary recovery requires the native system owner and layout");
    }
    if receipt
        .previous_release
        .as_ref()
        .map(|previous| &previous.version)
        != prior.map(|prior| &prior.active_version)
        || Path::new(&receipt.executable) != plan.paths.versioned_binary(&receipt.version)
    {
        bail!("staged candidate is outside retained installation authority");
    }
    validate_directory(&plan.paths.data_root, receipt.mode)?;
    for directory in [
        plan.paths.bin_dir.clone(),
        plan.paths.data_root.join("versions"),
    ] {
        if unstaged && prior.is_none() {
            match dev_tools_installation::ExistingDocumentDirectory::open(
                &directory,
                nix::unistd::Uid::effective().as_raw(),
            ) {
                Ok(_) => validate_directory(&directory, receipt.mode)?,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) => {}
                Err(error) => return Err(error),
            }
        } else {
            validate_directory(&directory, receipt.mode)?;
        }
    }
    let version_directory = plan.paths.data_root.join("versions").join(&receipt.version);
    match fs::symlink_metadata(&version_directory) {
        Err(error) if unstaged && error.kind() == std::io::ErrorKind::NotFound => {}
        _ => validate_directory(&version_directory, receipt.mode)?,
    }
    // A journal's artifact is checked by shared observation/recovery. Explicit
    // candidate observation is needed when no journal describes staged bytes.
    if verify_artifact {
        dev_tools_installation::copy_verified_artifact_to_staging(
            binary_source,
            &dev_tools_installation::DocumentAuthority {
                owner_uid: nix::unistd::Uid::effective().as_raw(),
                mode: 0o755,
                limit: BINARY_LIMIT,
            },
            &dev_tools_installation::ArtifactIdentity {
                length: receipt.executable_length,
                sha256: receipt.executable_sha256.clone(),
            },
            &mut std::io::sink(),
        )?;
    }
    let active = plan.paths.data_root.join("active");
    let mut allowed_active = Vec::new();
    let mut allowed_previous = Vec::new();
    if let Some(prior) = prior {
        let prior_active = plan.paths.versioned_binary(&prior.active_version);
        allowed_active.push(prior_active.clone());
        if let Some(version) = &prior.previous_version {
            allowed_previous.push(plan.paths.versioned_binary(version));
        }
        if journal_pending {
            allowed_previous.push(prior_active);
        }
    }
    if journal_pending {
        allowed_active.push(PathBuf::from(&receipt.executable));
    }
    let mut pointers = vec![
        (active.clone(), allowed_active),
        (plan.paths.data_root.join("previous"), allowed_previous),
    ];
    pointers.extend(shared_product_aliases().into_iter().map(|alias| {
        (
            plan.paths.bin_dir.join(alias),
            if journal_pending || prior.is_some() {
                vec![active.clone()]
            } else {
                Vec::new()
            },
        )
    }));
    for (path, allowed_targets) in pointers {
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    && fs::read_link(&path)
                        .ok()
                        .is_some_and(|target| allowed_targets.contains(&target)) => {}
            _ => bail!("binary activation contains an unowned pointer"),
        }
    }
    verify_exact_alias_set(
        &plan.paths.bin_dir,
        Path::new(&receipt.executable),
        &receipt.transparent_aliases,
        &TRANSPARENT_ALIASES,
        true,
    )?;
    validate_receipted_native_tools(receipt)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_initial_binary_absence(layout: &dev_tools_installation::VersionedLayout) -> Result<()> {
    if dev_tools_installation::observe_versioned_installation(layout, BINARY_LIMIT)?.is_some() {
        bail!("initial binary absence changed before recovery");
    }
    Ok(())
}

fn retained_candidate_shared_receipt(
    plan: &SetupPlan,
    candidate: &InstallReceipt,
    prior: Option<(&InstallReceipt, &dev_tools_installation::VersionedReceipt)>,
) -> Result<dev_tools_installation::VersionedReceipt> {
    let layout = shared_installation_layout(&plan.paths, plan.request.mode);
    let expected_previous = match prior {
        Some((receipt, shared)) => {
            if receipt.schema != RECEIPT_SCHEMA
                || receipt.mode != plan.request.mode
                || Path::new(&receipt.executable) != plan.paths.versioned_binary(&receipt.version)
                || Path::new(&receipt.bin_dir) != plan.paths.bin_dir
            {
                bail!("retained prior installation has incompatible ownership");
            }
            require_shared_receipt_agreement(receipt, shared)?;
            if shared.previous_version
                != receipt.previous_release.as_ref().map(|r| r.version.clone())
                || shared.previous_identity
                    != receipt.previous_release.as_ref().map(|r| {
                        dev_tools_installation::ArtifactIdentity {
                            length: r.executable_length,
                            sha256: r.executable_sha256.clone(),
                        }
                    })
            {
                bail!("retained prior installation histories disagree");
            }
            validate_release_transition(
                receipt,
                &plan.request,
                &plan.source_sha256,
                plan.verified_release.as_ref(),
            )?;
            if receipt.version == candidate.version {
                if receipt.executable_length != candidate.executable_length
                    || receipt.executable_sha256 != candidate.executable_sha256
                {
                    bail!("a retained version cannot identify changed candidate bytes");
                }
                receipt.previous_release.clone()
            } else {
                Some(retained_release(receipt))
            }
        }
        None => None,
    };
    if candidate.previous_release != expected_previous
        || Path::new(&candidate.bin_dir) != plan.paths.bin_dir
    {
        bail!("candidate history differs from the retained installation generation");
    }
    if plan.verified_release.is_none() {
        let preserved = prior
            .map(|(receipt, _)| receipt)
            .filter(|receipt| receipt.version == candidate.version);
        if candidate.source_commit != preserved.and_then(|receipt| receipt.source_commit.clone())
            || candidate.root_generation != preserved.and_then(|receipt| receipt.root_generation)
            || candidate.manifest_generation
                != preserved.and_then(|receipt| receipt.manifest_generation)
        {
            bail!("candidate provenance is outside retained release authority");
        }
    }
    Ok(dev_tools_installation::VersionedReceipt {
        schema: "dev-tools-versioned-installation-v1".into(),
        product: layout.product,
        data_root: layout.data_root,
        bin_dir: layout.bin_dir,
        artifact_name: layout.artifact_name,
        active_version: candidate.version.clone(),
        active_identity: dev_tools_installation::ArtifactIdentity {
            length: candidate.executable_length,
            sha256: candidate.executable_sha256.clone(),
        },
        previous_version: expected_previous.as_ref().map(|r| r.version.clone()),
        previous_identity: expected_previous.as_ref().map(|r| {
            dev_tools_installation::ArtifactIdentity {
                length: r.executable_length,
                sha256: r.executable_sha256.clone(),
            }
        }),
        aliases: shared_product_aliases(),
    })
}

fn verify_receipted_installation_at(
    paths: &SetupPaths,
    receipt: &InstallReceipt,
    verify_private_shared_receipt: bool,
) -> Result<SetupReport> {
    verify_receipted_installation_components(
        paths,
        receipt,
        verify_private_shared_receipt,
        StrongAssetVerification::Complete,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StrongAssetVerification {
    Complete,
    #[cfg(target_os = "linux")]
    LauncherAndDefinitions,
    #[cfg(target_os = "linux")]
    None,
}

fn verify_receipted_installation_components(
    paths: &SetupPaths,
    receipt: &InstallReceipt,
    verify_private_shared_receipt: bool,
    strong: StrongAssetVerification,
) -> Result<SetupReport> {
    if receipt.schema != RECEIPT_SCHEMA {
        bail!("dev-auth installation receipt schema is unsupported");
    }
    validate_version(&receipt.version)?;
    validate_directory(&paths.data_root, receipt.mode)?;
    validate_directory(&paths.bin_dir, receipt.mode)?;
    let executable = PathBuf::from(&receipt.executable);
    let expected_executable = paths.versioned_binary(&receipt.version);
    if executable != expected_executable {
        bail!("dev-auth installation receipt names an unexpected executable");
    }
    let (length, digest) = file_identity(&executable)?;
    if length != receipt.executable_length || digest != receipt.executable_sha256 {
        bail!("installed dev-auth executable does not match its receipt");
    }
    if verify_private_shared_receipt {
        verify_shared_installation(paths, receipt)?;
    }
    verify_exact_alias_set(
        &paths.bin_dir,
        &paths.data_root.join("active"),
        &receipt.product_aliases,
        &PRODUCT_ALIASES,
        false,
    )?;
    verify_exact_alias_set(
        &paths.bin_dir,
        &executable,
        &receipt.transparent_aliases,
        &TRANSPARENT_ALIASES,
        true,
    )?;
    validate_receipted_native_tools(receipt)?;
    if receipt.mode == InstallMode::Strong {
        if match strong {
            StrongAssetVerification::Complete => true,
            #[cfg(target_os = "linux")]
            StrongAssetVerification::LauncherAndDefinitions => true,
            #[cfg(target_os = "linux")]
            StrongAssetVerification::None => false,
        } {
            verify_linux_system_assets_against(&receipt.system_assets)?;
            verify_privileged_launcher(&executable, receipt)?;
        }
        if strong == StrongAssetVerification::Complete {
            #[cfg(target_os = "linux")]
            maintenance::verify(paths, receipt)?;
            if release_supports_setup_helper(receipt) {
                verify_setup_helper(paths, receipt)?;
            } else {
                verify_setup_helper_absent(paths)?;
            }
        }
    }

    Ok(SetupReport {
        schema: "dev-auth-setup-report-v1".into(),
        mode: receipt.mode,
        version: receipt.version.clone(),
        executable: executable.display().to_string(),
        product_aliases_ready: true,
        transparent_launchers_active: !receipt.transparent_aliases.is_empty(),
        native_git: receipt.native_git.clone(),
        native_gh: receipt.native_gh.clone(),
    })
}

/// Verifies public runtime state without opening or recovering the private installation receipt.
pub(crate) fn verify_runtime_installation_at(
    paths: &SetupPaths,
    receipt: &InstallReceipt,
) -> Result<SetupReport> {
    verify_receipted_installation_at(paths, receipt, false)
}

pub fn repair_at(paths: &SetupPaths) -> Result<SetupReport> {
    let receipt = read_receipt(&paths.receipt_path())?;
    #[cfg(target_os = "linux")]
    if let Some(report) = maintenance::resume_rollback(paths, &receipt)? {
        return Ok(report);
    }
    if let Some(report) = resume_interrupted_setup_helper_rollback(paths, &receipt)? {
        return Ok(report);
    }
    let approved_source = dev_tools_installation::ArtifactIdentity {
        length: receipt.executable_length,
        sha256: receipt.executable_sha256.clone(),
    };
    let request = InstallRequest {
        purpose: receipt.purpose,
        mode: receipt.mode,
        version: receipt.version,
        source_executable: PathBuf::from(receipt.executable),
        native_git: PathBuf::from(receipt.native_git),
        native_gh: PathBuf::from(receipt.native_gh),
        activate_transparent_launchers: !receipt.transparent_aliases.is_empty(),
    };
    install_at_with_release(paths, &request, None, &approved_source)
}

/// Runs binary-only rollback at the native owner's canonical installation.
/// The exclusive lease remains held through all nested installation recovery.
pub fn rollback_native(mode: InstallMode) -> Result<SetupReport> {
    with_native_setup_exclusion(mode, "rollback", rollback_at)
}

pub fn repair_native(mode: InstallMode) -> Result<SetupReport> {
    with_native_setup_exclusion(mode, "repair", |paths| {
        require_legacy_maintenance_state(paths)?;
        repair_at(paths)
    })
}

pub fn uninstall_native(mode: InstallMode) -> Result<UninstallReport> {
    with_native_setup_exclusion(mode, "uninstall", |paths| {
        require_legacy_maintenance_state(paths)?;
        uninstall_at(paths)
    })
}

fn require_legacy_maintenance_state(paths: &SetupPaths) -> Result<()> {
    require_no_full_setup_transition(
        paths,
        "full setup generation requires transaction-aware maintenance",
    )
}

fn require_no_full_setup_transition(paths: &SetupPaths, refusal: &'static str) -> Result<()> {
    match fs::symlink_metadata(crate::setup_transition::state_path(paths)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect full setup maintenance authority"),
        Ok(_) => bail!("{refusal}"),
    }
}

fn with_native_setup_exclusion<T>(
    mode: InstallMode,
    operation: &'static str,
    apply: impl FnOnce(&SetupPaths) -> Result<T>,
) -> Result<T> {
    let (paths, _lease) = native_setup_exclusion(mode, operation)?;
    apply(&paths)
}

pub(crate) fn configuration_exclusion(
    mode: InstallMode,
) -> Result<dev_tools_installation::InstallationLock> {
    let (paths, lease) = native_setup_exclusion(mode, "configuration maintenance")?;
    require_legacy_maintenance_state(&paths)?;
    Ok(lease)
}

fn native_setup_exclusion(
    mode: InstallMode,
    operation: &'static str,
) -> Result<(SetupPaths, dev_tools_installation::InstallationLock)> {
    if !cfg!(target_os = "linux") {
        bail!("native {operation} coordination is not available on this platform");
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("setup maintenance native account is absent")?;
    let (paths, lock) = match mode {
        InstallMode::Strong if user.uid.is_root() => (
            SetupPaths::strong(),
            crate::setup_transition::lock_path(crate::deployment::DeploymentMode::Strong, None)?,
        ),
        InstallMode::UserOnly if !user.uid.is_root() => (
            SetupPaths::user_only(&user.dir),
            crate::setup_transition::lock_path(
                crate::deployment::DeploymentMode::UserOnly,
                Some(user.uid.as_raw()),
            )?,
        ),
        _ => bail!("{operation} requires the installation's native owner"),
    };
    let lease = dev_tools_installation::InstallationLock::try_acquire(&lock)?
        .with_context(|| format!("{operation} requires active workloads and setup to finish"))?;
    require_strong_maintenance_quiescence(&paths, mode)?;
    #[cfg(target_os = "linux")]
    if mode == InstallMode::Strong {
        require_independent_setup_execution()?;
        restoration::require_grant_domain_empty()?;
    }
    if mode == InstallMode::UserOnly {
        require_user_sessions_absent()?;
    }
    Ok((paths, lease))
}

/// Every native strong exclusive writer calls this after acquiring its stable
/// setup lock. Synthetic layouts and user-only installations do not acquire a
/// system execution-domain claim. No environment variable bypasses this fence.
pub(crate) fn require_strong_maintenance_quiescence(
    paths: &SetupPaths,
    mode: InstallMode,
) -> Result<()> {
    if mode != InstallMode::Strong || paths != &SetupPaths::strong() {
        return Ok(());
    }
    if !nix::unistd::Uid::effective().is_root() {
        bail!("strong setup mutation requires the native system owner");
    }
    #[cfg(target_os = "linux")]
    {
        restoration::require_maintenance_absence()
    }
    #[cfg(not(target_os = "linux"))]
    {
        bail!("strong setup mutation requires native maintenance cleanup observation")
    }
}

/// Test-only observation of the exact native writer boundary. Acquires and drops
/// the existing runtime exclusion lease; never changes installation state.
#[cfg(all(target_os = "linux", feature = "native-privilege-fixture"))]
pub fn native_fixture_probe_strong_writer_admission() -> Result<()> {
    let lock = crate::setup_transition::lock_path(crate::deployment::DeploymentMode::Strong, None)?;
    let metadata =
        fs::symlink_metadata(&lock).context("fixture requires an existing setup lease")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        bail!("fixture setup lease has unsafe custody");
    }
    let (_, lease) = native_setup_exclusion(InstallMode::Strong, "fixture writer admission")?;
    drop(lease);
    Ok(())
}

/// Low-level binary receipt rollback. Native callers use `rollback_native`
/// to serialize this operation with full setup and workload admission.
pub fn rollback_at(paths: &SetupPaths) -> Result<SetupReport> {
    // This legacy operation only swaps executable receipts. It cannot restore
    // the policy/integration generation retained by full setup, even when that
    // generation is already accepted. Do not enter helper or journal recovery
    // before rejecting that incompatible authority.
    require_no_full_setup_transition(
        paths,
        "binary-only rollback cannot restore a full setup generation",
    )?;
    let mut receipt = read_receipt(&paths.receipt_path())?;
    #[cfg(target_os = "linux")]
    if let Some(report) = maintenance::resume_rollback(paths, &receipt)? {
        return Ok(report);
    }
    if let Some(report) = resume_interrupted_setup_helper_rollback(paths, &receipt)? {
        return Ok(report);
    }
    if restore_interrupted_setup_helper_installation(paths, &receipt)? {
        return repair_at(paths);
    }
    if release_supports_setup_helper(&receipt) {
        reconcile_setup_helper(
            paths,
            &receipt,
            &crate::release_manifest::target_id()?,
            SetupHelperReconcileOptions {
                prior_receipt: None,
                allow_current_without_sidecar: true,
            },
        )?;
    }
    #[cfg(target_os = "linux")]
    maintenance::reconcile(paths, &receipt, None)?;
    verify_at(paths)?;
    if !receipt.transparent_aliases.is_empty() {
        deactivate_transparent_launchers_at(paths)?;
        receipt = read_receipt(&paths.receipt_path())?;
    }
    if receipt.mode == InstallMode::Strong {
        stop_system_broker_at(paths)?;
    }
    let Some(previous) = receipt.previous_release.clone() else {
        return verify_at(paths);
    };
    validate_version(&previous.version)?;
    let layout = shared_installation_layout(paths, receipt.mode);
    let shared = dev_tools_installation::verify_versioned_installation(&layout)?;
    if shared.active_version == receipt.version {
        let expected = dev_tools_installation::ArtifactIdentity {
            length: previous.executable_length,
            sha256: previous.executable_sha256.clone(),
        };
        let rolled_back =
            dev_tools_installation::rollback_versioned_installation(&layout, |candidate| {
                let (length, sha256) = file_identity(candidate)?;
                if length != expected.length || sha256 != expected.sha256 {
                    bail!("retained dev-auth release does not match product metadata");
                }
                Ok(())
            })?;
        if rolled_back.receipt.active_version != previous.version
            || rolled_back.receipt.active_identity != expected
        {
            bail!("shared installation rollback selected an unexpected release");
        }
    } else if shared.active_version != previous.version
        || shared.previous_version.as_deref() != Some(receipt.version.as_str())
        || shared.active_identity.length != previous.executable_length
        || shared.active_identity.sha256 != previous.executable_sha256
    {
        bail!("shared installation state cannot resume the product rollback");
    }

    let installed_receipt = receipt.clone();
    let current = retained_release(&receipt);
    receipt.version = previous.version;
    receipt.executable = paths
        .versioned_binary(&receipt.version)
        .display()
        .to_string();
    receipt.executable_length = previous.executable_length;
    receipt.executable_sha256 = previous.executable_sha256;
    receipt.source_commit = previous.source_commit;
    receipt.root_generation = previous.root_generation;
    receipt.manifest_generation = previous.manifest_generation;
    receipt.system_assets = previous.system_assets;
    receipt.previous_release = Some(current);
    receipt.transparent_aliases.clear();
    if receipt.mode == InstallMode::Strong {
        if receipt.system_assets != system_asset_digests() {
            bail!("retained release requires incompatible system service assets");
        }
        install_privileged_launcher(
            Path::new(&receipt.executable),
            Path::new(PRIVILEGED_LAUNCHER_PATH),
            paths,
        )?;
        if release_supports_setup_helper(&receipt) {
            reconcile_setup_helper(
                paths,
                &receipt,
                &crate::release_manifest::target_id()?,
                SetupHelperReconcileOptions {
                    prior_receipt: Some(&installed_receipt),
                    allow_current_without_sidecar: false,
                },
            )?;
        } else if release_supports_setup_helper(&installed_receipt) {
            remove_setup_helper(paths, &installed_receipt)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if maintenance::supports_version(&receipt.version) {
            maintenance::reconcile(paths, &receipt, Some(&installed_receipt))?;
        } else {
            maintenance::remove(paths, &installed_receipt)?;
        }
    }
    write_receipt(&paths.receipt_path(), &receipt)?;
    verify_at(paths)
}

fn retained_release(receipt: &InstallReceipt) -> RetainedRelease {
    RetainedRelease {
        version: receipt.version.clone(),
        executable_length: receipt.executable_length,
        executable_sha256: receipt.executable_sha256.clone(),
        source_commit: receipt.source_commit.clone(),
        root_generation: receipt.root_generation,
        manifest_generation: receipt.manifest_generation,
        system_assets: receipt.system_assets.clone(),
    }
}

pub fn uninstall_at(paths: &SetupPaths) -> Result<UninstallReport> {
    let mut receipt = read_receipt(&paths.receipt_path())?;
    #[cfg(target_os = "linux")]
    if maintenance::resume_rollback(paths, &receipt)?.is_some() {
        receipt = read_receipt(&paths.receipt_path())?;
    }
    if resume_interrupted_setup_helper_rollback(paths, &receipt)?.is_some() {
        receipt = read_receipt(&paths.receipt_path())?;
    }
    if restore_interrupted_setup_helper_installation(paths, &receipt)? {
        repair_at(paths)?;
        receipt = read_receipt(&paths.receipt_path())?;
    }
    if release_supports_setup_helper(&receipt) {
        reconcile_setup_helper(
            paths,
            &receipt,
            &crate::release_manifest::target_id()?,
            SetupHelperReconcileOptions {
                prior_receipt: None,
                allow_current_without_sidecar: true,
            },
        )?;
    }
    #[cfg(target_os = "linux")]
    maintenance::reconcile(paths, &receipt, None)?;
    verify_at(paths)?;
    if !receipt.transparent_aliases.is_empty() {
        deactivate_transparent_launchers_at(paths)?;
        receipt = read_receipt(&paths.receipt_path())?;
    }
    if receipt.mode == InstallMode::Strong {
        if !nix::unistd::Uid::effective().is_root() {
            bail!("strong installation removal requires root");
        }
        stop_system_broker()?;
    } else {
        let owner_uid = nix::unistd::Uid::effective().as_raw();
        let home = paths
            .data_root
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .context("user-only installation has no native home")?;
        if paths != &SetupPaths::user_only(home) {
            bail!("user-only installation is outside the native user product layout");
        }
        let had_workload_receipt = read_workload_alias_receipt(home, owner_uid)?.is_some();
        reconcile_workload_launchers_at(home, Path::new(&receipt.executable), &[], owner_uid)?;
        reconcile_desktop_entries_at(home, &BTreeMap::new(), owner_uid)?;
        if had_workload_receipt {
            remove_empty_workload_alias_receipt(home, &receipt.executable, owner_uid)?;
        }
    }

    let executable = PathBuf::from(&receipt.executable);
    if receipt.mode == InstallMode::Strong {
        if release_supports_setup_helper(&receipt) {
            remove_setup_helper(paths, &receipt)?;
        }
        #[cfg(target_os = "linux")]
        maintenance::remove(paths, &receipt)?;
        remove_privileged_launcher(&executable, &receipt)?;
        remove_linux_system_assets(&receipt)?;
    }
    dev_tools_installation::uninstall_versioned_installation(&shared_installation_layout(
        paths,
        receipt.mode,
    ))?;
    fs::remove_file(paths.receipt_path()).context("remove installation receipt")?;
    remove_directory_if_empty(Some(&paths.data_root))?;
    if receipt.mode == InstallMode::Strong {
        run_system_command(
            Path::new("/usr/bin/systemctl"),
            &[OsStr::new("daemon-reload")],
            "reload removed system service definitions",
        )?;
    }
    Ok(UninstallReport {
        schema: "dev-auth-uninstall-report-v1".into(),
        mode: receipt.mode,
        version: receipt.version,
        preserved_policy: true,
        preserved_credential: true,
    })
}

pub fn purge_system_state() -> Result<StateCleanupReport> {
    if !nix::unistd::Uid::effective().is_root() {
        bail!("system-state cleanup requires root");
    }
    require_uninstalled_layout(&SetupPaths::strong())?;
    require_broker_sockets_absent()?;
    let policy_path = Path::new(crate::policy_store::SYSTEM_POLICY_PATH);
    let policy = match fs::symlink_metadata(policy_path) {
        Ok(_) => Some(crate::policy_store::load_system_policy()?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("inspect administrator policy before cleanup"),
    };
    let mut credential_revoked = remove_system_credential_slots(policy.as_ref())?;
    credential_revoked |= remove_optional_state_file(
        Path::new(SYSTEM_CREDENTIAL_PATH),
        0,
        0o077,
        BINARY_LIMIT,
        "legacy encrypted system credential",
    )?;
    let policy_removed =
        remove_optional_state_file(policy_path, 0, 0o022, POLICY_LIMIT, "administrator policy")?;
    Ok(StateCleanupReport {
        schema: "dev-auth-state-cleanup-v1".into(),
        mode: InstallMode::Strong,
        policy_removed,
        user_config_removed: false,
        credential_revoked,
    })
}

pub fn purge_user_state() -> Result<StateCleanupReport> {
    let owner_uid = nix::unistd::Uid::effective().as_raw();
    if owner_uid == 0 {
        bail!("user-state cleanup requires a native non-root user");
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("effective user account does not exist")?;
    require_uninstalled_layout(&SetupPaths::user_only(&user.dir))?;
    if !matches!(
        crate::broker_client::active_claim_and_probe()?.0,
        crate::broker_protocol::LocalSessionClaim::Absent
    ) {
        bail!("user state cannot be removed inside an admitted workload");
    }
    let policy_path = crate::policy_store::user_policy_path(&user);
    let policy = match fs::symlink_metadata(&policy_path) {
        Ok(_) => Some(crate::policy_store::load_user_policy_at(
            &policy_path,
            owner_uid,
        )?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("inspect user policy before cleanup"),
    };
    if let Some(policy) = &policy {
        for slot in policy.credential_slots.keys() {
            crate::runtime::revoke_user_broker_service_token_for_slot(slot)?;
        }
    } else {
        crate::runtime::revoke_user_broker_service_token()?;
    }
    let policy_removed = remove_optional_state_file(
        &policy_path,
        owner_uid,
        0o077,
        POLICY_LIMIT,
        "user-only administrator policy",
    )?;
    let user_config_removed = remove_optional_state_file(
        &crate::policy_store::user_config_path(&user),
        owner_uid,
        0o077,
        POLICY_LIMIT,
        "user configuration",
    )?;
    Ok(StateCleanupReport {
        schema: "dev-auth-state-cleanup-v1".into(),
        mode: InstallMode::UserOnly,
        policy_removed,
        user_config_removed,
        credential_revoked: true,
    })
}

fn remove_system_credential_slots(
    policy: Option<&crate::policy_v2::SystemPolicyV2>,
) -> Result<bool> {
    let directory = Path::new(SYSTEM_CREDENTIAL_DIRECTORY);
    let metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("inspect system credential slot directory"),
    };
    let policy = policy
        .context("system credential slots remain without administrator policy cleanup authority")?;
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
    {
        bail!("system credential slot directory has unsafe cleanup authority");
    }
    let declared = policy.credential_slots.keys().collect::<BTreeSet<_>>();
    let mut entries = fs::read_dir(directory)
        .context("enumerate system credential slots")?
        .map(|entry| entry.context("read system credential slot entry"))
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut removed = false;
    for entry in entries {
        let slot = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("system credential slot name is not UTF-8"))?;
        validate_credential_slot(&slot)?;
        if !declared.contains(&slot) {
            bail!("system credential slot is not owned by administrator policy");
        }
        removed |= remove_optional_state_file(
            &entry.path(),
            0,
            0o077,
            BINARY_LIMIT,
            "encrypted system credential slot",
        )?;
    }
    fs::remove_dir(directory).context("remove empty system credential slot directory")?;
    Ok(removed)
}

fn require_uninstalled_layout(paths: &SetupPaths) -> Result<()> {
    match fs::symlink_metadata(paths.receipt_path()) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => bail!("dev-auth must be uninstalled before state cleanup"),
        Err(error) => return Err(error).context("inspect installation receipt before cleanup"),
    }
    for alias in PRODUCT_ALIASES.into_iter().chain(TRANSPARENT_ALIASES) {
        match fs::symlink_metadata(paths.bin_dir.join(alias)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => bail!("dev-auth launcher artifacts remain before state cleanup"),
            Err(error) => return Err(error).context("inspect launcher before state cleanup"),
        }
    }
    Ok(())
}

fn require_broker_sockets_absent() -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    bail!("system broker socket cleanup requires a native platform backend");
    #[cfg(target_os = "linux")]
    {
        for socket in [
            crate::broker_client::SYSTEM_BROKER_SOCKET,
            crate::broker_client::SYSTEM_CONTROL_SOCKET,
        ] {
            match fs::symlink_metadata(socket) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => bail!("system broker socket remains before state cleanup"),
                Err(error) => return Err(error).context("inspect broker socket before cleanup"),
            }
        }
        Ok(())
    }
}

pub(crate) fn require_user_sessions_absent() -> Result<()> {
    let owner_uid = nix::unistd::Uid::effective().as_raw();
    if owner_uid == 0 {
        bail!("user-only installation requires a native non-root user");
    }
    require_user_sessions_absent_at(
        &PathBuf::from(format!("/run/user/{owner_uid}/dev-auth-v3/user-sessions")),
        owner_uid,
    )
}

fn require_user_sessions_absent_at(sessions: &Path, owner_uid: u32) -> Result<()> {
    let metadata = match fs::symlink_metadata(sessions) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect user workload sessions"),
    };
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        bail!("user workload session directory has unsafe authority");
    }
    let mut entries = fs::read_dir(sessions).context("enumerate user workload sessions")?;
    if entries.next().transpose()?.is_some() {
        bail!("user workload sessions must stop before a version update");
    }
    Ok(())
}

fn remove_optional_state_file(
    path: &Path,
    owner_uid: u32,
    forbidden_mode: u32,
    limit: u64,
    description: &str,
) -> Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("inspect {description}")),
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & forbidden_mode != 0
        || metadata.len() > limit
    {
        bail!("{description} has unsafe cleanup authority");
    }
    fs::remove_file(path).with_context(|| format!("remove {description}"))?;
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("sync {description} directory"))?;
    }
    Ok(true)
}

fn remove_privileged_launcher(executable: &Path, receipt: &InstallReceipt) -> Result<()> {
    verify_privileged_launcher(executable, receipt)?;
    let launcher = receipt
        .privileged_launcher
        .as_deref()
        .context("strong installation receipt has no privileged launcher")?;
    fs::remove_file(launcher).context("remove privileged workload launcher")
}

fn remove_linux_system_assets(receipt: &InstallReceipt) -> Result<()> {
    if receipt.system_assets != system_asset_digests() {
        bail!("system assets are not owned by this product version");
    }
    verify_linux_system_assets()?;
    for (path, _, _) in linux_system_assets() {
        fs::remove_file(path)
            .with_context(|| format!("remove dev-auth system asset {}", path.display()))?;
    }
    Ok(())
}

fn remove_directory_if_empty(path: Option<&Path>) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => {
            Err(error).with_context(|| format!("remove empty directory {}", path.display()))
        }
    }
}

fn remove_empty_workload_alias_receipt(
    home: &Path,
    executable: &str,
    owner_uid: u32,
) -> Result<()> {
    let receipt = read_workload_alias_receipt(home, owner_uid)?
        .context("workload alias receipt disappeared during uninstall")?;
    if !receipt.aliases.is_empty() || receipt.executable != executable {
        bail!("workload alias receipt changed during uninstall");
    }
    fs::remove_file(workload_alias_receipt_path(home))
        .context("remove empty workload alias receipt")
}

pub fn privileged_launcher_path() -> &'static Path {
    Path::new(PRIVILEGED_LAUNCHER_PATH)
}

pub fn validate_running_privileged_launcher() -> Result<PathBuf> {
    let (paths, receipt) = validated_privileged_launcher_installation()?;
    Ok(paths.versioned_binary(&receipt.version))
}

fn current_installation_from_privileged_launcher(
    launcher: &Path,
) -> Result<(SetupPaths, InstallReceipt)> {
    let data_root = launcher
        .parent()
        .context("privileged launcher has no product root")?
        .to_path_buf();
    let receipt = read_receipt(&data_root.join("install-v2.json"))?;
    if receipt.schema != RECEIPT_SCHEMA || receipt.mode != InstallMode::Strong {
        bail!("privileged launcher receipt is invalid");
    }
    validate_version(&receipt.version)?;
    let paths = SetupPaths {
        data_root,
        bin_dir: PathBuf::from(&receipt.bin_dir),
    };
    validate_directory(&paths.data_root, InstallMode::Strong)?;
    validate_directory(&paths.bin_dir, InstallMode::Strong)?;
    let executable = paths.versioned_binary(&receipt.version);
    if Path::new(&receipt.executable) != executable {
        bail!("privileged launcher receipt names an unexpected executable");
    }
    let metadata = fs::symlink_metadata(&executable)
        .context("inspect privileged launcher receipt executable")?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() != receipt.executable_length
    {
        bail!("privileged launcher executable does not match its receipt");
    }
    Ok((paths, receipt))
}

pub fn deactivate_transparent_launchers_at(paths: &SetupPaths) -> Result<SetupReport> {
    let mut receipt = read_receipt(&paths.receipt_path())?;
    if receipt.schema != RECEIPT_SCHEMA {
        bail!("dev-auth installation receipt schema is unsupported");
    }
    let executable = PathBuf::from(&receipt.executable);
    for alias in &receipt.transparent_aliases {
        remove_owned_alias(&paths.bin_dir.join(alias), &executable)?;
    }
    receipt.transparent_aliases.clear();
    write_receipt(&paths.receipt_path(), &receipt)?;
    verify_at(paths)
}

pub fn activate_transparent_launchers_at(paths: &SetupPaths) -> Result<SetupReport> {
    let mut receipt = read_receipt(&paths.receipt_path())?;
    if receipt.schema != RECEIPT_SCHEMA {
        bail!("dev-auth installation receipt schema is unsupported");
    }
    if !receipt.transparent_aliases.is_empty() {
        return verify_at(paths);
    }
    verify_at(paths)?;
    if receipt.mode == InstallMode::Strong {
        match crate::broker_client::probe_system_broker() {
            crate::broker_protocol::BrokerSessionProbe::NoSession => {}
            crate::broker_protocol::BrokerSessionProbe::Verified { .. } => {
                bail!("refusing launcher activation from inside a workload session")
            }
            crate::broker_protocol::BrokerSessionProbe::Invalid { reason }
            | crate::broker_protocol::BrokerSessionProbe::Unavailable { reason } => {
                bail!("system broker is not ready for launcher activation: {reason}")
            }
        }
    }

    let executable = PathBuf::from(&receipt.executable);
    install_aliases(
        &paths.bin_dir,
        &executable,
        &TRANSPARENT_ALIASES,
        Some(&receipt),
    )?;
    receipt.transparent_aliases = TRANSPARENT_ALIASES
        .iter()
        .map(ToString::to_string)
        .collect();
    if let Err(error) = write_receipt(&paths.receipt_path(), &receipt) {
        for alias in TRANSPARENT_ALIASES {
            let _ = remove_owned_alias(&paths.bin_dir.join(alias), &executable);
        }
        return Err(error).context("record transparent launcher activation");
    }
    verify_at(paths)
}

pub fn start_system_broker() -> Result<SetupReport> {
    if !nix::unistd::Uid::effective().is_root() {
        bail!("system broker activation requires root");
    }
    let (paths, _) = current_installation()?;
    start_system_broker_at(&paths)
}

pub fn start_system_broker_at(paths: &SetupPaths) -> Result<SetupReport> {
    if !nix::unistd::Uid::effective().is_root() || *paths != SetupPaths::strong() {
        bail!("system broker activation requires root and the system layout");
    }
    let receipt = read_receipt(&paths.receipt_path())?;
    if receipt.mode != InstallMode::Strong {
        bail!("system broker activation requires a strong installation");
    }
    verify_at(paths)?;
    let policy = crate::policy_store::load_runtime_system_policy_at(Path::new(
        crate::policy_store::SYSTEM_POLICY_PATH,
    ))?;
    if Path::new(policy.programs()["git"]) != Path::new(&receipt.native_git)
        || Path::new(policy.programs()["gh"]) != Path::new(&receipt.native_gh)
    {
        bail!("administrator policy and installation receipt disagree on native tools");
    }
    for slot in policy.credential_slot_names() {
        if !system_service_credential_slot_ready(slot) {
            bail!("encrypted system broker credential slot is not ready");
        }
    }
    run_system_command(
        Path::new("/usr/bin/systemd-sysusers"),
        &[OsStr::new("/etc/sysusers.d/dev-auth.conf")],
        "create the protected broker account",
    )?;
    run_system_command(
        Path::new("/usr/bin/systemctl"),
        &[OsStr::new("daemon-reload")],
        "reload system service definitions",
    )?;
    run_system_command(
        Path::new("/usr/bin/systemctl"),
        &[
            OsStr::new("enable"),
            OsStr::new("--now"),
            OsStr::new("dev-auth-broker.socket"),
            OsStr::new("dev-auth-broker-control.socket"),
        ],
        "activate broker sockets",
    )?;
    let readiness = wait_for_system_broker_with(crate::broker_client::probe_system_broker, || {
        std::thread::sleep(BROKER_READY_DELAY)
    });
    if let Err(error) = readiness {
        let cleanup = run_system_command(
            Path::new("/usr/bin/systemctl"),
            &[
                OsStr::new("disable"),
                OsStr::new("--now"),
                OsStr::new("dev-auth-broker.socket"),
                OsStr::new("dev-auth-broker-control.socket"),
                OsStr::new("dev-auth-broker.service"),
            ],
            "contain broker after failed startup",
        );
        if let Err(cleanup_error) = cleanup {
            bail!("{error:#}; broker containment also failed: {cleanup_error:#}");
        }
        return Err(error);
    }
    verify_at(paths)
}

fn wait_for_system_broker_with<Probe, Pause>(mut probe: Probe, mut pause: Pause) -> Result<()>
where
    Probe: FnMut() -> crate::broker_protocol::BrokerSessionProbe,
    Pause: FnMut(),
{
    let mut last_unavailable = None;
    for attempt in 0..BROKER_READY_ATTEMPTS {
        match probe() {
            crate::broker_protocol::BrokerSessionProbe::NoSession => return Ok(()),
            crate::broker_protocol::BrokerSessionProbe::Verified { .. } => {
                bail!("system broker activation ran inside an admitted workload")
            }
            crate::broker_protocol::BrokerSessionProbe::Invalid { reason } => {
                bail!("system broker did not become ready: {reason}")
            }
            crate::broker_protocol::BrokerSessionProbe::Unavailable { reason } => {
                last_unavailable = Some(reason);
                if attempt + 1 < BROKER_READY_ATTEMPTS {
                    pause();
                }
            }
        }
    }
    bail!(
        "system broker did not become ready: {}",
        last_unavailable.context("broker readiness retry ended without an observation")?
    )
}

pub fn stop_system_broker() -> Result<SetupReport> {
    if !nix::unistd::Uid::effective().is_root() {
        bail!("system broker deactivation requires root");
    }
    let (paths, _) = current_installation()?;
    stop_system_broker_at(&paths)
}

pub fn stop_system_broker_at(paths: &SetupPaths) -> Result<SetupReport> {
    if !nix::unistd::Uid::effective().is_root() || *paths != SetupPaths::strong() {
        bail!("system broker deactivation requires root and the system layout");
    }
    let receipt = read_receipt(&paths.receipt_path())?;
    if receipt.mode != InstallMode::Strong {
        bail!("system broker deactivation requires a strong installation");
    }
    if !receipt.transparent_aliases.is_empty() {
        bail!("transparent launchers must be deactivated before stopping the broker");
    }
    run_system_command(
        Path::new("/usr/bin/systemctl"),
        &[
            OsStr::new("disable"),
            OsStr::new("--now"),
            OsStr::new("dev-auth-broker.socket"),
            OsStr::new("dev-auth-broker-control.socket"),
            OsStr::new("dev-auth-broker.service"),
        ],
        "stop broker services",
    )?;
    verify_at(paths)
}

fn run_system_command(program: &Path, arguments: &[&OsStr], description: &str) -> Result<()> {
    validate_native_program(program, description)?;
    let status = Command::new(program)
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| description.to_string())?;
    if !status.success() {
        bail!("{description} failed");
    }
    Ok(())
}

fn validate_install_request(paths: &SetupPaths, request: &InstallRequest) -> Result<()> {
    if request.mode == InstallMode::Strong && !cfg!(target_os = "linux") {
        bail!("strong setup is supported only on Linux");
    }
    validate_version(&request.version)?;
    if !paths.data_root.is_absolute() || !paths.bin_dir.is_absolute() {
        bail!("dev-auth setup paths must be absolute");
    }
    if paths.data_root.starts_with(&paths.bin_dir) || paths.bin_dir.starts_with(&paths.data_root) {
        bail!("dev-auth data and launcher directories must not contain one another");
    }
    validate_native_program(&request.source_executable, "setup executable")?;
    validate_native_tool_selection(
        request.purpose,
        request.mode,
        &request.version,
        &request.native_git,
        &request.native_gh,
        request.activate_transparent_launchers,
    )?;
    if request.purpose.is_credentials()
        && (request.native_git == request.native_gh
            || request.native_git.starts_with(&paths.bin_dir)
            || request.native_gh.starts_with(&paths.bin_dir))
    {
        bail!("native programs must be distinct and outside the managed launcher directory");
    }
    if request.mode == InstallMode::Strong && request.activate_transparent_launchers {
        bail!("strong setup activates same-name launchers only after broker readiness");
    }
    if request.mode == InstallMode::Strong {
        if request.purpose.is_credentials() {
            validate_root_owned_executable(&request.native_git, "native Git")?;
            validate_root_owned_executable(&request.native_gh, "native GitHub CLI")?;
        }
        for (path, description) in [
            (Path::new("/usr/bin/pkexec"), "polkit workload launcher"),
            (
                Path::new("/usr/bin/systemd-run"),
                "transient workload service manager",
            ),
            (
                Path::new("/usr/bin/systemd-creds"),
                "system credential tool",
            ),
            (
                Path::new("/usr/bin/systemd-sysusers"),
                "system account manager",
            ),
            (Path::new("/usr/bin/systemctl"), "system service manager"),
        ] {
            validate_root_owned_executable(path, description)?;
        }
    }
    Ok(())
}

pub fn linux_system_assets() -> Vec<(&'static Path, &'static str, u32)> {
    SYSTEM_ASSETS
        .iter()
        .map(|(path, content, mode)| (Path::new(path), *content, *mode))
        .collect()
}

pub fn enroll_system_service_credential(value: &[u8]) -> Result<()> {
    enroll_system_service_credential_slot("automation", value)
}

pub fn enroll_system_service_credential_slot(slot: &str, value: &[u8]) -> Result<()> {
    if nix::unistd::Uid::effective().as_raw() != 0 {
        bail!("system service credential enrollment requires root");
    }
    let destination = system_credential_slot_path(slot)?;
    store_system_service_credential_at(
        Path::new("/usr/bin/systemd-creds"),
        &destination,
        slot,
        value,
        0,
        false,
    )
}

pub fn rotate_system_service_credential(value: &[u8]) -> Result<()> {
    if nix::unistd::Uid::effective().as_raw() != 0 {
        bail!("system service credential rotation requires root");
    }
    let (paths, _) = current_installation()?;
    rotate_system_service_credential_at(&paths, value)
}

pub fn rotate_system_service_credential_at(paths: &SetupPaths, value: &[u8]) -> Result<()> {
    rotate_system_service_credential_slot_at(paths, "automation", value)
}

pub fn rotate_system_service_credential_slot_at(
    paths: &SetupPaths,
    slot: &str,
    value: &[u8],
) -> Result<()> {
    if !nix::unistd::Uid::effective().is_root() || *paths != SetupPaths::strong() {
        bail!("system service credential rotation requires root and the system layout");
    }
    require_stopped_strong_installation_at(paths)?;
    let destination = system_credential_slot_path(slot)?;
    store_system_service_credential_at(
        Path::new("/usr/bin/systemd-creds"),
        &destination,
        slot,
        value,
        0,
        true,
    )
}

pub fn revoke_system_service_credential() -> Result<()> {
    if nix::unistd::Uid::effective().as_raw() != 0 {
        bail!("system service credential revocation requires root");
    }
    let (paths, _) = current_installation()?;
    revoke_system_service_credential_at(&paths)
}

pub fn revoke_system_service_credential_at(paths: &SetupPaths) -> Result<()> {
    revoke_system_service_credential_slot_at(paths, "automation")
}

pub fn revoke_system_service_credential_slot_at(paths: &SetupPaths, slot: &str) -> Result<()> {
    if !nix::unistd::Uid::effective().is_root() || *paths != SetupPaths::strong() {
        bail!("system service credential revocation requires root and the system layout");
    }
    require_stopped_strong_installation_at(paths)?;
    let path = system_credential_slot_path(slot)?;
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect system service credential"),
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
    {
        bail!("system service credential has unsafe revocation authority");
    }
    fs::remove_file(path).context("remove encrypted system service credential")
}

fn require_stopped_strong_installation() -> Result<()> {
    let (paths, _) = current_installation()?;
    require_stopped_strong_installation_at(&paths)
}

fn require_stopped_strong_installation_at(paths: &SetupPaths) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        bail!("strong installation maintenance requires a native platform backend");
    }
    #[cfg(target_os = "linux")]
    {
        let receipt = read_receipt(&paths.receipt_path())?;
        if receipt.mode != InstallMode::Strong || !receipt.transparent_aliases.is_empty() {
            bail!("operation requires a stopped, deactivated strong installation");
        }
        for socket in [
            crate::broker_client::SYSTEM_BROKER_SOCKET,
            crate::broker_client::SYSTEM_CONTROL_SOCKET,
        ] {
            if fs::symlink_metadata(socket).is_ok() {
                bail!("operation requires stopped broker sockets");
            }
        }
        Ok(())
    }
}

pub fn system_service_credential_ready() -> bool {
    system_service_credential_slot_ready("automation")
}

pub fn system_service_credential_slot_ready(slot: &str) -> bool {
    observe_system_credential_slot(slot) == crate::diagnostics::CredentialObservation::Present
}

pub(crate) fn observe_system_credential_slot(
    slot: &str,
) -> crate::diagnostics::CredentialObservation {
    use crate::diagnostics::CredentialObservation;
    let Ok(path) = system_credential_slot_path(slot) else {
        return CredentialObservation::Unsafe;
    };
    observe_credential_file(&path, 0)
}

fn observe_credential_file(
    path: &Path,
    owner_uid: u32,
) -> crate::diagnostics::CredentialObservation {
    use crate::diagnostics::CredentialObservation;
    let Some(parent) = path.parent() else {
        return CredentialObservation::Unsafe;
    };
    let parent = match fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(error) => return credential_metadata_error(&error),
    };
    if !parent.file_type().is_dir()
        || parent.file_type().is_symlink()
        || parent.uid() != owner_uid
        || parent.mode() & 0o077 != 0
    {
        return CredentialObservation::Unsafe;
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return credential_metadata_error(&error),
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() == 0
        || metadata.len() > BINARY_LIMIT
    {
        return CredentialObservation::Unsafe;
    }
    CredentialObservation::Present
}

fn credential_metadata_error(error: &std::io::Error) -> crate::diagnostics::CredentialObservation {
    if error.kind() == std::io::ErrorKind::NotFound {
        crate::diagnostics::CredentialObservation::Missing
    } else {
        crate::diagnostics::CredentialObservation::NotObservable
    }
}

fn system_credential_slot_path(slot: &str) -> Result<PathBuf> {
    validate_credential_slot(slot)?;
    Ok(Path::new(SYSTEM_CREDENTIAL_DIRECTORY).join(slot))
}

fn validate_credential_slot(slot: &str) -> Result<()> {
    let mut bytes = slot.bytes();
    if slot.is_empty()
        || slot.len() > 64
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        bail!("credential slot is invalid");
    }
    Ok(())
}

pub fn user_service_credential_ready() -> bool {
    crate::runtime::user_broker_service_token().is_ok()
}

pub fn install_system_policy(source: &Path, approved_sha256: &str) -> Result<PathBuf> {
    reconcile_system_policy(source, approved_sha256, None)
}

pub fn reconcile_system_policy(
    source: &Path,
    approved_sha256: &str,
    current_sha256: Option<&str>,
) -> Result<PathBuf> {
    let _lease = configuration_exclusion(InstallMode::Strong)?;
    reconcile_system_policy_at(
        &SetupPaths::strong(),
        source,
        approved_sha256,
        current_sha256,
    )
}

pub fn reconcile_system_policy_at(
    paths: &SetupPaths,
    source: &Path,
    approved_sha256: &str,
    current_sha256: Option<&str>,
) -> Result<PathBuf> {
    reconcile_system_policy_with_bound_launchers_at(
        paths,
        source,
        approved_sha256,
        current_sha256,
        &BTreeMap::new(),
    )
}

pub fn update_system_policy(
    source: &Path,
    approved_sha256: &str,
    current_sha256: &str,
) -> Result<PathBuf> {
    let _lease = configuration_exclusion(InstallMode::Strong)?;
    if nix::unistd::Uid::effective().as_raw() != 0 {
        bail!("administrator policy update requires root");
    }
    require_stopped_strong_installation()?;
    let bytes = read_approved_public_document(source, approved_sha256)?;
    let policy = crate::runtime_policy::parse_runtime_administrator(&bytes)?;
    validate_system_policy_programs(&policy)?;
    let destination = PathBuf::from(crate::policy_store::SYSTEM_POLICY_PATH);
    replace_policy_document(&destination, &bytes, 0, 0o644, current_sha256)?;
    Ok(destination)
}

pub fn install_user_policy(source: &Path, approved_sha256: &str) -> Result<PathBuf> {
    let _lease = configuration_exclusion(InstallMode::UserOnly)?;
    let owner_uid = nix::unistd::Uid::effective().as_raw();
    if owner_uid == 0 {
        bail!("user-only policy must be installed by its native user");
    }
    let (_, receipt) = current_runtime_installation()?;
    if receipt.mode != InstallMode::UserOnly {
        bail!("user-only policy cannot configure a strong installation");
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("effective user account does not exist")?;
    let bytes = read_approved_public_document(source, approved_sha256)?;
    let policy = crate::runtime_policy::parse_runtime_administrator(&bytes)?;
    validate_user_policy_programs(&policy, &user, owner_uid)?;
    let destination = crate::policy_store::user_policy_destination(&policy, &user);
    install_policy_document(&destination, &bytes, owner_uid, 0o600)?;
    Ok(destination)
}

pub fn install_user_policy_for_account_at(
    paths: &SetupPaths,
    source: &Path,
    approved_sha256: &str,
    user_name: &str,
) -> Result<PathBuf> {
    reconcile_user_policy_for_account_at(paths, source, approved_sha256, user_name, None)
}

pub fn reconcile_user_policy_for_account_at(
    paths: &SetupPaths,
    source: &Path,
    approved_sha256: &str,
    user_name: &str,
    current_sha256: Option<&str>,
) -> Result<PathBuf> {
    let user = nix::unistd::User::from_name(user_name)?
        .context("user-only policy names an unknown native account")?;
    let owner_uid = user.uid.as_raw();
    if nix::unistd::Uid::effective() != user.uid || *paths != SetupPaths::user_only(&user.dir) {
        bail!("user-only policy requires its native account layout");
    }
    let receipt = read_receipt(&paths.receipt_path())?;
    if receipt.mode != InstallMode::UserOnly {
        bail!("user-only policy cannot configure a strong installation");
    }
    let bytes = read_approved_public_document(source, approved_sha256)?;
    let policy = crate::runtime_policy::parse_runtime_administrator(&bytes)?;
    validate_user_policy_programs(&policy, &user, owner_uid)?;
    let destination = crate::policy_store::user_policy_destination(&policy, &user);
    match (fs::symlink_metadata(&destination), current_sha256) {
        (Err(error), _) if error.kind() == std::io::ErrorKind::NotFound => {
            install_policy_document(&destination, &bytes, owner_uid, 0o600)?;
        }
        (Err(error), _) => return Err(error).context("inspect user-only policy"),
        (Ok(_), _) if fs::read(&destination)? == bytes => {
            install_policy_document(&destination, &bytes, owner_uid, 0o600)?;
        }
        (Ok(_), Some(current)) => {
            if !matches!(
                crate::broker_client::active_claim_and_probe()?.0,
                crate::broker_protocol::LocalSessionClaim::Absent
            ) {
                bail!("user-only policy cannot change inside an admitted workload");
            }
            crate::policy_store::resolve_runtime_config_at(
                &policy,
                &user.name,
                &crate::policy_store::runtime_user_config_path(&policy, &user),
                owner_uid,
            )
            .context("updated user-only policy would invalidate the user configuration")?;
            replace_policy_document(&destination, &bytes, owner_uid, 0o600, current)?;
        }
        (Ok(_), None) => install_policy_document(&destination, &bytes, owner_uid, 0o600)?,
    }
    Ok(destination)
}

pub fn update_user_policy(
    source: &Path,
    approved_sha256: &str,
    current_sha256: &str,
) -> Result<PathBuf> {
    let _lease = configuration_exclusion(InstallMode::UserOnly)?;
    let owner_uid = nix::unistd::Uid::effective().as_raw();
    if owner_uid == 0 {
        bail!("user-only policy update requires a native non-root user");
    }
    let (_, receipt) = current_runtime_installation()?;
    if receipt.mode != InstallMode::UserOnly {
        bail!("user-only policy cannot update a strong installation");
    }
    if !matches!(
        crate::broker_client::active_claim_and_probe()?.0,
        crate::broker_protocol::LocalSessionClaim::Absent
    ) {
        bail!("user-only policy cannot change inside an admitted workload");
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("effective user account does not exist")?;
    let bytes = read_approved_public_document(source, approved_sha256)?;
    let policy = crate::runtime_policy::parse_runtime_administrator(&bytes)?;
    validate_user_policy_programs(&policy, &user, owner_uid)?;
    crate::policy_store::resolve_runtime_config_at(
        &policy,
        &user.name,
        &crate::policy_store::runtime_user_config_path(&policy, &user),
        owner_uid,
    )
    .context("updated user-only policy would invalidate the active user configuration")?;
    let destination = crate::policy_store::user_policy_destination(&policy, &user);
    replace_policy_document(&destination, &bytes, owner_uid, 0o600, current_sha256)?;
    Ok(destination)
}

pub fn install_user_config(source: &Path, approved_sha256: &str) -> Result<PathBuf> {
    install_or_update_user_config(source, approved_sha256, None)
}

pub fn install_strong_user_config(
    source: &Path,
    approved_sha256: &str,
    user_name: &str,
) -> Result<PathBuf> {
    let _lease = configuration_exclusion(InstallMode::Strong)?;
    install_user_config_for_account_at(&SetupPaths::strong(), source, approved_sha256, user_name)
}

pub fn install_user_config_for_account_at(
    paths: &SetupPaths,
    source: &Path,
    approved_sha256: &str,
    user_name: &str,
) -> Result<PathBuf> {
    reconcile_user_config_for_account_at(paths, source, approved_sha256, user_name, None)
}

pub fn reconcile_user_config_for_account_at(
    paths: &SetupPaths,
    source: &Path,
    approved_sha256: &str,
    user_name: &str,
    current_sha256: Option<&str>,
) -> Result<PathBuf> {
    reconcile_user_config_for_account_with_integrations_at(
        paths,
        source,
        approved_sha256,
        user_name,
        current_sha256,
        true,
    )
}

/// Install a validated user configuration without publishing workload entrypoints.
///
/// Full setup uses this while the candidate is inactive. Workload launchers and
/// desktop entries are reconciled only after credential and broker readiness.
pub fn reconcile_inactive_user_config_for_account_at(
    paths: &SetupPaths,
    source: &Path,
    approved_sha256: &str,
    user_name: &str,
    current_sha256: Option<&str>,
) -> Result<PathBuf> {
    reconcile_user_config_for_account_with_integrations_at(
        paths,
        source,
        approved_sha256,
        user_name,
        current_sha256,
        false,
    )
}

fn reconcile_user_config_for_account_with_integrations_at(
    paths: &SetupPaths,
    source: &Path,
    approved_sha256: &str,
    user_name: &str,
    current_sha256: Option<&str>,
    reconcile_integrations: bool,
) -> Result<PathBuf> {
    let user = nix::unistd::User::from_name(user_name)?
        .context("user configuration names an unknown native account")?;
    let bytes = read_approved_public_document(source, approved_sha256)?;
    let installation = read_receipt(&paths.receipt_path())?;
    match installation.mode {
        InstallMode::Strong => {
            if !nix::unistd::Uid::effective().is_root() || *paths != SetupPaths::strong() {
                bail!("strong user configuration requires root and the system layout");
            }
        }
        InstallMode::UserOnly => {
            if nix::unistd::Uid::effective() != user.uid
                || *paths != SetupPaths::user_only(&user.dir)
            {
                bail!("user-only configuration requires its native account layout");
            }
        }
    }
    let policy = match installation.mode {
        InstallMode::Strong => crate::policy_store::load_runtime_system_policy_at(Path::new(
            crate::policy_store::SYSTEM_POLICY_PATH,
        ))?,
        InstallMode::UserOnly => crate::policy_store::load_runtime_user_policy_at(
            &crate::policy_store::runtime_user_policy_path(&user)?,
            user.uid.as_raw(),
        )?,
    };
    if !policy
        .allowed_users()
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&user.name))
    {
        bail!("native user is outside administrator policy");
    }
    let resolved = policy.resolve_user(&user.name, &bytes)?;
    let executable = PathBuf::from(&installation.executable);
    let aliases = resolved.workloads.keys().cloned().collect::<Vec<_>>();
    let owner_uid = user.uid.as_raw();
    if reconcile_integrations {
        preflight_workload_launchers_at(&user.dir, &executable, &aliases, owner_uid)?;
        preflight_desktop_entries_at(&user.dir, &resolved.workloads, owner_uid)?;
    }
    let destination = crate::policy_store::runtime_user_config_path(&policy, &user);
    if installation.mode == InstallMode::Strong {
        repair_exact_root_owned_user_document(&destination, &bytes, &user)?;
    }
    let old_workloads = preflight_user_config_destination(
        &destination,
        &bytes,
        current_sha256,
        owner_uid,
        &policy,
        &user.name,
        reconcile_integrations,
    )?;
    let old_aliases = old_workloads.keys().cloned().collect::<Vec<_>>();
    let result = (|| {
        if reconcile_integrations {
            reconcile_workload_launchers_at(&user.dir, &executable, &aliases, owner_uid)?;
            reconcile_desktop_entries_at(&user.dir, &resolved.workloads, owner_uid)?;
        }
        match current_sha256 {
            Some(current) => {
                replace_policy_document(&destination, &bytes, owner_uid, 0o600, current)
            }
            None => install_policy_document(&destination, &bytes, owner_uid, 0o600),
        }
    })();
    if let Err(error) = result {
        if reconcile_integrations {
            let alias_rollback =
                reconcile_workload_launchers_at(&user.dir, &executable, &old_aliases, owner_uid);
            let desktop_rollback =
                reconcile_desktop_entries_at(&user.dir, &old_workloads, owner_uid);
            if alias_rollback.is_err() || desktop_rollback.is_err() {
                bail!(
                    "user configuration apply failed and integration rollback was incomplete: {error:#}"
                );
            }
        }
        return Err(error).context("apply user configuration transaction");
    }
    Ok(destination)
}

pub fn update_user_config(
    source: &Path,
    approved_sha256: &str,
    current_sha256: &str,
) -> Result<PathBuf> {
    install_or_update_user_config(source, approved_sha256, Some(current_sha256))
}

fn install_or_update_user_config(
    source: &Path,
    approved_sha256: &str,
    current_sha256: Option<&str>,
) -> Result<PathBuf> {
    let (_, installation) = current_runtime_installation()?;
    let _lease = configuration_exclusion(installation.mode)?;
    install_or_update_user_config_unlocked(source, approved_sha256, current_sha256)
}

// The native public wrapper or full setup owns exclusion before entering here.
fn install_or_update_user_config_unlocked(
    source: &Path,
    approved_sha256: &str,
    current_sha256: Option<&str>,
) -> Result<PathBuf> {
    let owner_uid = nix::unistd::Uid::effective().as_raw();
    if owner_uid == 0 {
        bail!("user configuration must be installed by its native user");
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("effective user account does not exist")?;
    let bytes = read_approved_public_document(source, approved_sha256)?;
    let (_, receipt) = current_runtime_installation()?;
    let system_policy = match receipt.mode {
        InstallMode::Strong => crate::policy_store::load_runtime_system_policy_at(Path::new(
            crate::policy_store::SYSTEM_POLICY_PATH,
        ))?,
        InstallMode::UserOnly => crate::policy_store::load_runtime_user_policy_at(
            &crate::policy_store::runtime_user_policy_path(&user)?,
            owner_uid,
        )?,
    };
    if !system_policy
        .allowed_users()
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&user.name))
    {
        bail!("native user is outside administrator policy");
    }
    let resolved = system_policy.resolve_user(&user.name, &bytes)?;
    let (installation_paths, installation) = current_runtime_installation()?;
    let executable = PathBuf::from(&installation.executable);
    let aliases = resolved.workloads.keys().cloned().collect::<Vec<_>>();
    preflight_workload_launchers_at(&user.dir, &executable, &aliases, owner_uid)?;
    preflight_desktop_entries_at(&user.dir, &resolved.workloads, owner_uid)?;
    let destination = crate::policy_store::runtime_user_config_path(&system_policy, &user);
    let old_workloads = preflight_user_config_destination(
        &destination,
        &bytes,
        current_sha256,
        owner_uid,
        &system_policy,
        &user.name,
        true,
    )?;
    let old_aliases = old_workloads.keys().cloned().collect::<Vec<_>>();
    let result = (|| {
        reconcile_workload_launchers_at(&user.dir, &executable, &aliases, owner_uid)?;
        reconcile_desktop_entries_at(&user.dir, &resolved.workloads, owner_uid)?;
        match current_sha256 {
            Some(current) => {
                replace_policy_document(&destination, &bytes, owner_uid, 0o600, current)
            }
            None => install_policy_document(&destination, &bytes, owner_uid, 0o600),
        }
    })();
    if let Err(error) = result {
        let alias_rollback =
            reconcile_workload_launchers_at(&user.dir, &executable, &old_aliases, owner_uid);
        let desktop_rollback = reconcile_desktop_entries_at(&user.dir, &old_workloads, owner_uid);
        if alias_rollback.is_err() || desktop_rollback.is_err() {
            bail!(
                "user configuration update failed and launcher rollback was incomplete: {error:#}"
            );
        }
        return Err(error).context("apply user configuration transaction");
    }
    if installation.mode == InstallMode::UserOnly
        && installation_paths != SetupPaths::user_only(&user.dir)
    {
        bail!("user-only installation is outside the native user product layout");
    }
    Ok(destination)
}

fn workload_alias_receipt_path(home: &Path) -> PathBuf {
    home.join(".local/share/dev-auth/workload-aliases-v1.json")
}

fn desktop_entry_receipt_path(home: &Path) -> PathBuf {
    home.join(".local/share/dev-auth/desktop-entries-v1.json")
}

fn desktop_entry_directory(home: &Path) -> PathBuf {
    home.join(".local/share/applications")
}

pub fn verify_user_integrations_at(
    home: &Path,
    executable: &Path,
    workloads: &BTreeMap<String, crate::policy_v2::ResolvedWorkload>,
    owner_uid: u32,
) -> Result<UserIntegrationReport> {
    let aliases = workloads.keys().cloned().collect::<Vec<_>>();
    verify_user_integrations_with_aliases_at(home, executable, workloads, &aliases, owner_uid)
}

pub fn verify_user_integrations_with_aliases_at(
    home: &Path,
    executable: &Path,
    workloads: &BTreeMap<String, crate::policy_v2::ResolvedWorkload>,
    aliases: &[String],
    owner_uid: u32,
) -> Result<UserIntegrationReport> {
    validate_workload_alias_names(aliases)?;
    validate_native_program(executable, "workload broker executable")?;
    let workload_receipt = read_workload_alias_receipt(home, owner_uid)?;
    if aliases.is_empty() {
        if workload_receipt
            .as_ref()
            .is_some_and(|receipt| !receipt.aliases.is_empty())
        {
            bail!("workload launcher receipt contains undeclared aliases");
        }
    } else {
        let receipt = workload_receipt
            .as_ref()
            .context("workload launcher receipt is not installed")?;
        if receipt.executable != executable.display().to_string()
            || receipt.aliases.as_slice() != aliases
        {
            bail!("workload launcher receipt does not match the resolved policy");
        }
        for alias in aliases {
            let path = home.join(".local/bin").join(alias);
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("inspect workload launcher {}", path.display()))?;
            if !metadata.file_type().is_symlink() || fs::read_link(&path)? != executable {
                bail!("workload launcher does not match its receipt");
            }
        }
    }

    let desired = desired_desktop_entries(home, workloads)?;
    let expected_digests = desired
        .iter()
        .map(|(name, content)| (name.clone(), format!("{:x}", Sha256::digest(content))))
        .collect::<BTreeMap<_, _>>();
    let desktop_receipt = read_desktop_entry_receipt(home, owner_uid)?;
    if expected_digests.is_empty() {
        if desktop_receipt
            .as_ref()
            .is_some_and(|receipt| !receipt.entries.is_empty())
        {
            bail!("desktop entry receipt contains undeclared entries");
        }
    } else {
        let receipt = desktop_receipt
            .as_ref()
            .context("desktop entry receipt is not installed")?;
        if receipt.entries != expected_digests {
            bail!("desktop entry receipt does not match the resolved policy");
        }
        let directory = desktop_entry_directory(home);
        let directory_metadata =
            fs::symlink_metadata(&directory).context("inspect desktop entry directory")?;
        if !directory_metadata.file_type().is_dir()
            || directory_metadata.file_type().is_symlink()
            || directory_metadata.uid() != owner_uid
            || directory_metadata.mode() & 0o022 != 0
        {
            bail!("desktop entry directory has unsafe authority");
        }
        for (name, content) in &desired {
            let path = directory.join(name);
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("inspect desktop workload entry {}", path.display()))?;
            if !metadata.file_type().is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != owner_uid
                || metadata.mode() & 0o022 != 0
                || fs::read(&path)? != *content
            {
                bail!("desktop workload entry does not match its receipt");
            }
        }
    }

    Ok(UserIntegrationReport {
        schema: "dev-auth-user-integration-report-v1".into(),
        workload_launchers_ready: true,
        desktop_entries_ready: true,
    })
}

pub(crate) fn desired_desktop_entries(
    home: &Path,
    workloads: &BTreeMap<String, crate::policy_v2::ResolvedWorkload>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let bin = home.join(".local/bin");
    workloads
        .iter()
        .filter_map(|(name, workload)| {
            workload.desktop.as_ref().map(|desktop| {
                let launcher = bin.join(name);
                let launcher = launcher
                    .to_str()
                    .context("desktop workload launcher path is not UTF-8")?;
                let mut content = format!(
                    "[Desktop Entry]\nType=Application\nVersion=1.0\nName={}\nExec={}\nTerminal={}\nCategories=Development;\nX-Dev-Auth-Workload={}\n",
                    desktop.display_name.replace('\\', "\\\\"),
                    quote_desktop_exec_token(launcher)?,
                    if desktop.terminal { "true" } else { "false" },
                    name,
                );
                if let Some(icon) = &desktop.icon {
                    content.push_str(&format!("Icon={icon}\n"));
                }
                Ok((format!("dev-auth-{name}.desktop"), content.into_bytes()))
            })
        })
        .collect()
}

fn quote_desktop_exec_token(value: &str) -> Result<String> {
    if value.is_empty() || value.chars().any(char::is_control) {
        bail!("desktop workload launcher path is invalid");
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        if matches!(character, '\\' | '"' | '`' | '$') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    Ok(quoted)
}

fn preflight_desktop_entries_at(
    home: &Path,
    workloads: &BTreeMap<String, crate::policy_v2::ResolvedWorkload>,
    owner_uid: u32,
) -> Result<()> {
    let desired = desired_desktop_entries(home, workloads)?;
    let directory = desktop_entry_directory(home);
    if directory.exists() {
        let metadata =
            fs::symlink_metadata(&directory).context("inspect desktop entry directory")?;
        if !metadata.file_type().is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != owner_uid
            || metadata.mode() & 0o022 != 0
        {
            bail!("desktop entry directory has unsafe authority");
        }
    }
    let previous = read_desktop_entry_receipt(home, owner_uid)?;
    for (name, content) in &desired {
        let path = directory.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                let current = fs::read(&path)?;
                let current_digest = format!("{:x}", Sha256::digest(&current));
                let owned = metadata.file_type().is_file()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == owner_uid
                    && metadata.mode() & 0o022 == 0
                    && (current == *content
                        || previous
                            .as_ref()
                            .and_then(|receipt| receipt.entries.get(name))
                            == Some(&current_digest));
                if !owned {
                    bail!("refusing to replace an unowned desktop workload entry");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect desktop workload entry"),
        }
    }
    Ok(())
}

pub fn reconcile_desktop_entries_at(
    home: &Path,
    workloads: &BTreeMap<String, crate::policy_v2::ResolvedWorkload>,
    owner_uid: u32,
) -> Result<()> {
    preflight_desktop_entries_at(home, workloads, owner_uid)?;
    let desired = desired_desktop_entries(home, workloads)?;
    let directory = desktop_entry_directory(home);
    let previous = read_desktop_entry_receipt(home, owner_uid)?;
    if desired.is_empty() && previous.is_none() {
        return sync_existing_integration_directory(
            desktop_entry_receipt_path(home)
                .parent()
                .context("desktop receipt has no parent")?,
            owner_uid,
        );
    }
    ensure_directory_chain_for_owner(&directory, owner_uid, 0o755)?;
    if let Some(previous) = &previous {
        for (name, digest) in previous
            .entries
            .iter()
            .filter(|(name, _)| !desired.contains_key(*name))
        {
            let path = directory.join(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata)
                    if metadata.file_type().is_file()
                        && !metadata.file_type().is_symlink()
                        && metadata.uid() == owner_uid
                        && format!("{:x}", Sha256::digest(fs::read(&path)?)) == *digest =>
                {
                    fs::remove_file(path).context("remove retired desktop workload entry")?
                }
                Ok(_) => bail!("refusing to remove a drifted desktop workload entry"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("inspect retired desktop workload entry"),
            }
        }
    }
    let mut entry_digests = BTreeMap::new();
    for (name, content) in desired {
        let path = directory.join(&name);
        if fs::read(&path).ok().as_deref() != Some(content.as_slice()) {
            write_public_user_file(&path, &content, owner_uid, 0o644, "desktop workload entry")?;
        }
        entry_digests.insert(name, format!("{:x}", Sha256::digest(&content)));
    }
    // Entry absence/publication must be durable before its ownership receipt
    // can be removed or replaced. Otherwise restart could expose an entry
    // whose receipt discarded the authority needed to remove it.
    sync_existing_integration_directory(&directory, owner_uid)?;
    let receipt_path = desktop_entry_receipt_path(home);
    if entry_digests.is_empty() {
        match fs::remove_file(&receipt_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("remove empty desktop entry receipt"),
        }
        return sync_existing_integration_directory(
            receipt_path
                .parent()
                .context("desktop receipt has no parent")?,
            owner_uid,
        );
    }
    let receipt = DesktopEntryReceipt {
        schema: DESKTOP_ENTRY_RECEIPT_SCHEMA.into(),
        entries: entry_digests,
    };
    let bytes = serde_json::to_vec_pretty(&receipt).context("serialize desktop entry receipt")?;
    ensure_directory_chain_for_owner(
        receipt_path
            .parent()
            .context("desktop entry receipt has no parent")?,
        owner_uid,
        0o755,
    )?;
    write_owned_public_document(
        &receipt_path,
        &bytes,
        owner_uid,
        0o600,
        "desktop entry receipt",
    )
}

fn write_public_user_file(
    path: &Path,
    content: &[u8],
    owner_uid: u32,
    mode: u32,
    description: &str,
) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{description} has no parent"))?;
    ensure_directory_chain_for_owner(parent, owner_uid, 0o755)?;
    let temporary = path.with_extension(format!("new-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .with_context(|| format!("create temporary {description}"))?;
    file.write_all(content)
        .with_context(|| format!("write {description}"))?;
    file.sync_all()
        .with_context(|| format!("sync {description}"))?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))
        .with_context(|| format!("set {description} permissions"))?;
    set_owner_if_root(&temporary, owner_uid)?;
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error).with_context(|| format!("publish {description}"))
        }
    }
}

fn read_desktop_entry_receipt(home: &Path, owner_uid: u32) -> Result<Option<DesktopEntryReceipt>> {
    let path = desktop_entry_receipt_path(home);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect desktop entry receipt"),
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > RECEIPT_LIMIT
    {
        bail!("desktop entry receipt has unsafe authority");
    }
    let receipt: DesktopEntryReceipt =
        serde_json::from_slice(&fs::read(path)?).context("parse desktop entry receipt")?;
    if receipt.schema != DESKTOP_ENTRY_RECEIPT_SCHEMA
        || receipt.entries.keys().any(|name| {
            !name.starts_with("dev-auth-")
                || !name.ends_with(".desktop")
                || name.contains(['/', '\\'])
        })
        || receipt.entries.values().any(|digest| {
            digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    {
        bail!("desktop entry receipt is invalid");
    }
    Ok(Some(receipt))
}

fn preflight_workload_launchers_at(
    home: &Path,
    executable: &Path,
    aliases: &[String],
    owner_uid: u32,
) -> Result<()> {
    validate_workload_alias_names(aliases)?;
    validate_native_program(executable, "workload broker executable")?;
    let bin_dir = home.join(".local/bin");
    if bin_dir.exists() {
        let metadata =
            fs::symlink_metadata(&bin_dir).context("inspect workload launcher directory")?;
        if !metadata.file_type().is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != owner_uid
            || metadata.mode() & 0o022 != 0
        {
            bail!("workload launcher directory has unsafe authority");
        }
    }
    let previous = read_workload_alias_receipt(home, owner_uid)?;
    for alias in aliases {
        let path = bin_dir.join(alias);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                let owned = metadata.file_type().is_symlink()
                    && (fs::read_link(&path).ok().as_deref() == Some(executable)
                        || previous.as_ref().is_some_and(|receipt| {
                            receipt.aliases.contains(alias)
                                && fs::read_link(&path).ok().as_deref()
                                    == Some(Path::new(&receipt.executable))
                        }));
                if !owned {
                    bail!(
                        "refusing to replace an unowned workload launcher: {}",
                        path.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect workload launcher"),
        }
    }
    Ok(())
}

pub fn reconcile_workload_launchers_at(
    home: &Path,
    executable: &Path,
    aliases: &[String],
    owner_uid: u32,
) -> Result<()> {
    preflight_workload_launchers_at(home, executable, aliases, owner_uid)?;
    let bin_dir = home.join(".local/bin");
    let previous = read_workload_alias_receipt(home, owner_uid)?;
    if aliases.is_empty() && previous.is_none() {
        return Ok(());
    }
    ensure_directory_chain_for_owner(&bin_dir, owner_uid, 0o755)?;
    if let Some(previous) = &previous {
        for alias in previous
            .aliases
            .iter()
            .filter(|alias| !aliases.contains(alias))
        {
            let path = bin_dir.join(alias);
            match fs::symlink_metadata(&path) {
                Ok(_) => remove_owned_alias(&path, Path::new(&previous.executable))?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("inspect retired workload launcher"),
            }
        }
    }
    for alias in aliases {
        let path = bin_dir.join(alias);
        if fs::read_link(&path).ok().as_deref() == Some(executable) {
            continue;
        }
        let temporary = path.with_extension(format!("new-{}", std::process::id()));
        symlink(executable, &temporary).context("stage workload launcher")?;
        #[cfg(target_os = "linux")]
        assign_staged_workload_link_owner(&temporary, executable, owner_uid)?;
        if let Err(error) = fs::rename(&temporary, &path) {
            let _ = fs::remove_file(&temporary);
            return Err(error).context("publish workload launcher");
        }
    }
    sync_existing_integration_directory(&bin_dir, owner_uid)?;
    let receipt = WorkloadAliasReceipt {
        schema: WORKLOAD_ALIAS_RECEIPT_SCHEMA.into(),
        executable: executable.display().to_string(),
        aliases: aliases.to_vec(),
    };
    let bytes = serde_json::to_vec_pretty(&receipt).context("serialize workload alias receipt")?;
    let path = workload_alias_receipt_path(home);
    let parent = path
        .parent()
        .context("workload alias receipt has no parent")?;
    ensure_directory_chain_for_owner(parent, owner_uid, 0o755)?;
    write_owned_public_document(&path, &bytes, owner_uid, 0o600, "workload alias receipt")
}

#[cfg(target_os = "linux")]
fn assign_staged_workload_link_owner(path: &Path, target: &Path, owner_uid: u32) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let link = rustix::fs::open(
        path,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    let held = rustix::fs::fstat(&link)?;
    if held.st_mode & nix::libc::S_IFMT != nix::libc::S_IFLNK
        || held.st_uid != nix::unistd::Uid::effective().as_raw()
        || held.st_nlink != 1
        || rustix::fs::readlinkat(&link, "", Vec::new())?.as_bytes()
            != target.as_os_str().as_bytes()
    {
        bail!("staged workload launcher has changed authority");
    }
    if held.st_uid != owner_uid {
        if !nix::unistd::Uid::effective().is_root() {
            bail!("staged workload launcher requires its native owner");
        }
        let owner = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(owner_uid))?
            .context("workload launcher native owner is absent")?;
        // Empty-path operation addresses the held symlink itself. A pathname
        // replacement cannot redirect this privileged ownership change, and
        // neither open nor chown follows the installed executable target.
        rustix::fs::chownat(
            &link,
            "",
            Some(rustix::fs::Uid::from_raw(owner_uid)),
            Some(rustix::fs::Gid::from_raw(owner.gid.as_raw())),
            rustix::fs::AtFlags::EMPTY_PATH | rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )?;
    }
    let current = rustix::fs::fstat(&link)?;
    let named = fs::symlink_metadata(path)?;
    if current.st_uid != owner_uid || (held.st_dev, held.st_ino) != (named.dev(), named.ino()) {
        bail!("staged workload launcher changed before publication");
    }
    Ok(())
}

fn sync_existing_integration_directory(path: &Path, owner_uid: u32) -> Result<()> {
    if !path.is_absolute() {
        bail!("integration directory is not absolute");
    }
    // Integration callers own ancestor trust and writer exclusion. Retain the
    // admitted leaf for synchronization; never create a missing directory on a
    // receipt-absence retry or follow a replacement symbolic link.
    let directory = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
    {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("open integration directory for synchronization"),
    };
    let held = directory.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if !held.is_dir()
        || held.uid() != owner_uid
        || held.mode() & 0o022 != 0
        || !named.is_dir()
        || named.file_type().is_symlink()
        || (held.dev(), held.ino()) != (named.dev(), named.ino())
    {
        bail!("integration directory has unsafe synchronization authority");
    }
    directory
        .sync_all()
        .context("synchronize integration directory")
}

fn write_owned_public_document(
    path: &Path,
    content: &[u8],
    owner_uid: u32,
    mode: u32,
    description: &str,
) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{description} path has no parent"))?;
    ensure_directory_chain_for_owner(parent, owner_uid, 0o755)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != owner_uid
                || metadata.mode() & 0o777 != mode
            {
                bail!("{description} has unsafe replacement authority");
            }
            if fs::read(path)? == content {
                return Ok(());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("inspect {description}")),
    }
    let temporary = path.with_extension(format!("new-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .with_context(|| format!("create temporary {description}"))?;
    if let Err(error) = (|| -> Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        set_owner_if_root(&temporary, owner_uid)?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })() {
        let _ = fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("publish {description}"));
    }
    Ok(())
}

fn read_workload_alias_receipt(
    home: &Path,
    owner_uid: u32,
) -> Result<Option<WorkloadAliasReceipt>> {
    let path = workload_alias_receipt_path(home);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect workload alias receipt"),
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > RECEIPT_LIMIT
    {
        bail!("workload alias receipt has unsafe authority");
    }
    let bytes = fs::read(&path).context("read workload alias receipt")?;
    let receipt: WorkloadAliasReceipt =
        serde_json::from_slice(&bytes).context("parse workload alias receipt")?;
    if receipt.schema != WORKLOAD_ALIAS_RECEIPT_SCHEMA {
        bail!("workload alias receipt schema is unsupported");
    }
    validate_workload_alias_names(&receipt.aliases)?;
    Ok(Some(receipt))
}

pub(crate) fn validate_workload_alias_names(aliases: &[String]) -> Result<()> {
    if aliases.windows(2).any(|pair| pair[0] >= pair[1]) {
        bail!("workload launcher aliases must be sorted and unique");
    }
    for alias in aliases {
        if alias.is_empty()
            || alias.len() > 64
            || !alias.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
            || PRODUCT_ALIASES.contains(&alias.as_str())
            || TRANSPARENT_ALIASES.contains(&alias.as_str())
            || alias == "dev-auth-workload-launcher"
        {
            bail!("workload launcher alias is invalid or reserved");
        }
    }
    Ok(())
}

pub fn resolve_current_workload_alias(alias: &str) -> Result<crate::policy_v2::ResolvedWorkload> {
    let owner_uid = nix::unistd::Uid::effective().as_raw();
    if owner_uid == 0 {
        bail!("workload launcher alias must run as its native user");
    }
    validate_workload_alias_names(&[alias.to_owned()])?;
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
        .context("native user account does not exist")?;
    let (_, installation) = current_runtime_installation()?;
    let executable = PathBuf::from(&installation.executable);
    verify_current_workload_alias_link(alias, &user.dir, owner_uid, &executable)?;
    let policy = match installation.mode {
        InstallMode::Strong => crate::policy_store::load_resolved_policy_for_uid(owner_uid)?,
        InstallMode::UserOnly => {
            crate::policy_store::load_user_only_resolved_policy_for_uid(owner_uid)?
        }
    };
    policy
        .workloads
        .get(alias)
        .cloned()
        .context("workload launcher is absent from the resolved user policy")
}

fn read_approved_public_document(source: &Path, approved_sha256: &str) -> Result<Vec<u8>> {
    if !source.is_absolute()
        || approved_sha256.len() != 64
        || !approved_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("public configuration source or digest is invalid");
    }
    let metadata = fs::symlink_metadata(source).context("inspect public configuration source")?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > POLICY_LIMIT
    {
        bail!("public configuration source is unsafe");
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(source)
        .context("open public configuration source")?
        .take(POLICY_LIMIT + 1)
        .read_to_end(&mut bytes)
        .context("read public configuration source")?;
    if bytes.len() as u64 > POLICY_LIMIT
        || format!("{:x}", Sha256::digest(&bytes)) != approved_sha256.to_ascii_lowercase()
    {
        bail!("public configuration does not match the approved digest");
    }
    Ok(bytes)
}

fn validate_system_policy_programs(
    policy: &crate::runtime_policy::RuntimeAdministrator,
) -> Result<()> {
    if policy.mode() != crate::policy_v2::SystemMode::Strong {
        bail!("administrator policy document has the wrong mode");
    }
    for (description, path) in policy
        .programs()
        .into_iter()
        .chain(policy.provider_programs())
    {
        validate_root_owned_executable(Path::new(path), description)?;
    }
    for path in policy.trusted_launchers().values() {
        validate_root_owned_executable(Path::new(path), "trusted workload launcher")?;
    }
    for adapter in policy.sandbox_adapters().values() {
        validate_root_owned_executable(
            Path::new(&adapter.executable),
            "sandbox adapter executable",
        )?;
    }
    Ok(())
}

fn validate_user_policy_programs(
    policy: &crate::runtime_policy::RuntimeAdministrator,
    user: &nix::unistd::User,
    owner_uid: u32,
) -> Result<()> {
    if policy.mode() != crate::policy_v2::SystemMode::UserOnly {
        bail!("user-only policy document has the wrong mode");
    }
    if !policy
        .allowed_users()
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&user.name))
    {
        bail!("user-only policy does not admit the native user");
    }
    for (description, path) in policy
        .programs()
        .into_iter()
        .chain(policy.provider_programs())
    {
        validate_user_or_root_executable(Path::new(path), owner_uid, description)?;
    }
    for path in policy.trusted_launchers().values() {
        validate_user_or_root_executable(Path::new(path), owner_uid, "trusted workload launcher")?;
    }
    for adapter in policy.sandbox_adapters().values() {
        validate_user_or_root_executable(
            Path::new(&adapter.executable),
            owner_uid,
            "sandbox adapter executable",
        )?;
    }
    Ok(())
}

fn preflight_user_config_destination(
    destination: &Path,
    new_bytes: &[u8],
    current_sha256: Option<&str>,
    owner_uid: u32,
    system_policy: &crate::runtime_policy::RuntimeAdministrator,
    native_user: &str,
    resolve_current_workloads: bool,
) -> Result<BTreeMap<String, crate::policy_v2::ResolvedWorkload>> {
    match fs::symlink_metadata(destination) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if current_sha256.is_some() {
                bail!("user configuration update has no current document");
            }
            Ok(BTreeMap::new())
        }
        Err(error) => Err(error).context("inspect current user configuration"),
        Ok(_) => {
            let current_bytes =
                crate::policy_store::read_runtime_user_config_at(destination, owner_uid)?;
            match current_sha256 {
                Some(_) if current_bytes == new_bytes => {}
                Some(expected) => validate_current_digest(&current_bytes, expected)?,
                None if current_bytes == new_bytes => {}
                None => bail!("user configuration already exists; use a digest-bound update"),
            }
            if resolve_current_workloads {
                Ok(system_policy
                    .resolve_user(native_user, &current_bytes)?
                    .workloads)
            } else {
                Ok(BTreeMap::new())
            }
        }
    }
}

fn repair_exact_root_owned_user_document(
    destination: &Path,
    expected: &[u8],
    user: &nix::unistd::User,
) -> Result<()> {
    let metadata = match fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.uid() == user.uid.as_raw() => return Ok(()),
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect interrupted user configuration"),
    };
    if !nix::unistd::Uid::effective().is_root()
        || metadata.uid() != 0
        || !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > POLICY_LIMIT
    {
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(destination)
        .context("open interrupted user configuration")?;
    let before = file
        .metadata()
        .context("inspect held interrupted user configuration")?;
    if !before.file_type().is_file()
        || before.uid() != 0
        || before.nlink() != 1
        || before.mode() & 0o777 != 0o600
        || before.len() > POLICY_LIMIT
        || metadata.dev() != before.dev()
        || metadata.ino() != before.ino()
    {
        bail!("root-owned user configuration changed before ownership repair");
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    Read::by_ref(&mut file)
        .take(POLICY_LIMIT + 1)
        .read_to_end(&mut bytes)
        .context("read interrupted user configuration")?;
    let after = file
        .metadata()
        .context("reinspect held interrupted user configuration")?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || bytes != expected
    {
        bail!("root-owned user configuration is not an exact interrupted setup artifact");
    }
    nix::unistd::fchown(&file, Some(user.uid), Some(user.gid))
        .context("restore interrupted user configuration ownership")?;
    let repaired = file
        .metadata()
        .context("verify repaired user configuration ownership")?;
    let published =
        fs::symlink_metadata(destination).context("reinspect published user configuration")?;
    if repaired.uid() != user.uid.as_raw()
        || repaired.gid() != user.gid.as_raw()
        || published.dev() != repaired.dev()
        || published.ino() != repaired.ino()
        || published.uid() != user.uid.as_raw()
    {
        bail!("interrupted user configuration ownership repair did not persist");
    }
    Ok(())
}

fn validate_current_digest(bytes: &[u8], expected: &str) -> Result<()> {
    if expected.len() != 64
        || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
        || format!("{:x}", Sha256::digest(bytes)) != expected.to_ascii_lowercase()
    {
        bail!("current configuration does not match the approved replacement digest");
    }
    Ok(())
}

fn replace_policy_document(
    destination: &Path,
    bytes: &[u8],
    owner_uid: u32,
    mode: u32,
    current_sha256: &str,
) -> Result<()> {
    let metadata = fs::symlink_metadata(destination)
        .with_context(|| format!("inspect configuration document {}", destination.display()))?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o777 != mode
        || metadata.len() > POLICY_LIMIT
    {
        bail!("configuration document has unsafe replacement authority");
    }
    let current = fs::read(destination).context("read current configuration document")?;
    validate_current_digest(&current, current_sha256)?;
    if current == bytes {
        return Ok(());
    }
    let parent = destination
        .parent()
        .context("configuration destination has no parent")?;
    let temporary = destination.with_extension(format!("new-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .context("create replacement configuration document")?;
    if let Err(error) = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        set_owner_if_root(&temporary, owner_uid)?;
        fs::rename(&temporary, destination)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })() {
        let _ = fs::remove_file(&temporary);
        return Err(error).context("publish replacement configuration document");
    }
    Ok(())
}

fn install_policy_document(
    destination: &Path,
    bytes: &[u8],
    owner_uid: u32,
    mode: u32,
) -> Result<()> {
    let parent = destination
        .parent()
        .context("configuration destination has no parent")?;
    ensure_directory_chain_for_owner(parent, owner_uid, 0o755)?;
    match fs::symlink_metadata(destination) {
        Ok(metadata) => {
            if !metadata.file_type().is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != owner_uid
                || metadata.mode() & 0o777 != mode
                || fs::read(destination)? != bytes
            {
                bail!("refusing to overwrite a drifted configuration document");
            }
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect configuration destination"),
    }
    let temporary = destination.with_extension(format!("new-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .context("create configuration document")?;
    file.write_all(bytes)
        .context("write configuration document")?;
    file.sync_all().context("sync configuration document")?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))
        .context("set configuration document permissions")?;
    set_owner_if_root(&temporary, owner_uid)?;
    fs::rename(&temporary, destination).context("publish configuration document")
}

#[cfg(test)]
fn enroll_system_service_credential_at(
    systemd_creds: &Path,
    destination: &Path,
    value: &[u8],
    owner_uid: u32,
) -> Result<()> {
    store_system_service_credential_at(
        systemd_creds,
        destination,
        "automation",
        value,
        owner_uid,
        false,
    )
}

fn store_system_service_credential_at(
    systemd_creds: &Path,
    destination: &Path,
    slot: &str,
    value: &[u8],
    owner_uid: u32,
    replace: bool,
) -> Result<()> {
    validate_native_program(systemd_creds, "systemd-creds")?;
    validate_credential_slot(slot)?;
    if value.is_empty()
        || value.len() as u64 > RECEIPT_LIMIT
        || value.contains(&b'\0')
        || value
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .count()
            != 1
    {
        bail!("service credential must be exactly one bounded nonempty line");
    }
    let parent = destination
        .parent()
        .context("system credential path has no parent")?;
    ensure_directory_chain_for_owner(parent, owner_uid, 0o700)?;
    let parent_metadata =
        fs::symlink_metadata(parent).context("inspect private system credential directory")?;
    if parent_metadata.mode() & 0o077 != 0 {
        bail!("system credential directory is not private");
    }
    match fs::symlink_metadata(destination) {
        Ok(metadata) => {
            if !replace {
                bail!("system service credential already exists; use the rotation workflow");
            }
            if !metadata.file_type().is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != owner_uid
                || metadata.mode() & 0o077 != 0
                || metadata.len() == 0
                || metadata.len() > BINARY_LIMIT
            {
                bail!("system service credential has unsafe rotation authority");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && replace => {
            bail!("system service credential is not enrolled")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect system service credential"),
    }
    let temporary = destination.with_extension(format!("new-{}", std::process::id()));
    let credential_name = format!("--name=op-service-account-token_{slot}");
    let mut child = Command::new(systemd_creds)
        .args([
            "encrypt",
            &credential_name,
            "-",
            temporary
                .to_str()
                .context("system credential path is not UTF-8")?,
        ])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start systemd credential encryption")?;
    let write_result = child
        .stdin
        .take()
        .context("systemd credential encryption has no stdin")?
        .write_all(value);
    let status = child
        .wait()
        .context("wait for systemd credential encryption")?;
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temporary);
        return Err(error).context("write service credential to encryption pipe");
    }
    if !status.success() {
        let _ = fs::remove_file(&temporary);
        bail!("systemd credential encryption failed");
    }
    let initial_metadata =
        fs::symlink_metadata(&temporary).context("inspect encrypted system service credential")?;
    if !initial_metadata.file_type().is_file()
        || initial_metadata.file_type().is_symlink()
        || initial_metadata.uid() != owner_uid
        || initial_metadata.len() == 0
        || initial_metadata.len() > BINARY_LIMIT
    {
        let _ = fs::remove_file(&temporary);
        bail!("encrypted system service credential is unsafe");
    }
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
        .context("protect encrypted system service credential")?;
    fs::rename(&temporary, destination).context("publish encrypted system service credential")?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("sync encrypted system service credential directory")
}

fn ensure_directory_chain_for_owner(path: &Path, owner_uid: u32, mode: u32) -> Result<()> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("inspect credential directory {}", path.display()))?;
        if !metadata.file_type().is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != owner_uid
            || metadata.mode() & 0o022 != 0
        {
            bail!("system credential directory has unsafe authority");
        }
        return Ok(());
    }
    let parent = path
        .parent()
        .context("credential directory has no parent")?;
    ensure_directory_chain_for_owner(parent, owner_uid, mode)?;
    fs::create_dir(path).with_context(|| format!("create {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("set permissions on {}", path.display()))?;
    set_owner_if_root(path, owner_uid)?;
    Ok(())
}

fn set_owner_if_root(path: &Path, owner_uid: u32) -> Result<()> {
    let current = fs::symlink_metadata(path)
        .with_context(|| format!("inspect owned path {}", path.display()))?
        .uid();
    if current == owner_uid {
        return Ok(());
    }
    if !nix::unistd::Uid::effective().is_root() {
        bail!("created path does not belong to the native user");
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(owner_uid))?
        .context("created path owner is not a native account")?;
    nix::unistd::chown(path, Some(user.uid), Some(user.gid))
        .with_context(|| format!("assign native ownership to {}", path.display()))
}

fn system_asset_digests() -> BTreeMap<String, String> {
    linux_system_assets()
        .into_iter()
        .map(|(path, content, _)| {
            (
                path.display().to_string(),
                format!("{:x}", Sha256::digest(content.as_bytes())),
            )
        })
        .collect()
}

pub(crate) fn validate_system_asset_receipt_shape(
    receipt: &BTreeMap<String, String>,
) -> Result<()> {
    let expected_paths = linux_system_assets()
        .into_iter()
        .map(|(path, _, _)| path.display().to_string())
        .collect::<BTreeSet<_>>();
    if receipt.keys().cloned().collect::<BTreeSet<_>>() != expected_paths
        || receipt.values().any(|digest| {
            digest.len() != 64
                || !digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        })
    {
        bail!("dev-auth system asset receipt has an unsupported ownership shape");
    }
    Ok(())
}

fn install_linux_system_assets(prior_receipt: Option<&InstallReceipt>) -> Result<()> {
    for (path, content, mode) in linux_system_assets() {
        let parent = path.parent().context("system asset path has no parent")?;
        ensure_directory_chain(parent, InstallMode::Strong)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.file_type().is_file()
                    || metadata.file_type().is_symlink()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o777 != mode
                {
                    bail!(
                        "refusing to replace a drifted system asset: {}",
                        path.display()
                    );
                }
                let existing = fs::read(path)?;
                if existing == content.as_bytes() {
                    continue;
                }
                let existing_digest = format!("{:x}", Sha256::digest(&existing));
                let prior_owned = prior_receipt.is_some_and(|receipt| {
                    receipt.system_assets.get(&path.display().to_string()) == Some(&existing_digest)
                });
                if !prior_owned {
                    bail!(
                        "refusing to replace a drifted system asset: {}",
                        path.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect dev-auth system asset"),
        }
        let temporary = path.with_extension(format!("new-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .context("create dev-auth system asset")?;
        file.write_all(content.as_bytes())
            .context("write dev-auth system asset")?;
        file.sync_all().context("sync dev-auth system asset")?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))
            .context("set dev-auth system asset permissions")?;
        fs::rename(&temporary, path).context("publish dev-auth system asset")?;
    }
    Ok(())
}

fn verify_linux_system_assets() -> Result<()> {
    verify_linux_system_assets_against(&system_asset_digests())
}

fn verify_linux_system_assets_against(receipt: &BTreeMap<String, String>) -> Result<()> {
    validate_system_asset_receipt_shape(receipt)?;
    for (path, _content, mode) in linux_system_assets() {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("open dev-auth system asset {}", path.display()))?;
        let metadata = file
            .metadata()
            .with_context(|| format!("inspect dev-auth system asset {}", path.display()))?;
        if !metadata.file_type().is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o777 != mode
            || metadata.len() > SYSTEM_ASSET_LIMIT
        {
            bail!("dev-auth system asset does not match product policy");
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        Read::by_ref(&mut file)
            .take(SYSTEM_ASSET_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        let after = file
            .metadata()
            .with_context(|| format!("reinspect dev-auth system asset {}", path.display()))?;
        let published = fs::symlink_metadata(path)
            .with_context(|| format!("reinspect published system asset {}", path.display()))?;
        if bytes.len() as u64 > SYSTEM_ASSET_LIMIT
            || metadata.dev() != after.dev()
            || metadata.ino() != after.ino()
            || metadata.len() != after.len()
            || metadata.mtime() != after.mtime()
            || metadata.mtime_nsec() != after.mtime_nsec()
            || !published.file_type().is_file()
            || published.file_type().is_symlink()
            || published.dev() != after.dev()
            || published.ino() != after.ino()
            || receipt.get(&path.display().to_string())
                != Some(&format!("{:x}", Sha256::digest(&bytes)))
        {
            bail!("dev-auth system asset does not match its receipt");
        }
    }
    Ok(())
}

fn discover_native_program(
    candidates: &[&Path],
    description: &str,
    managed_bin_dir: &Path,
) -> Result<PathBuf> {
    for candidate in candidates {
        if candidate.starts_with(managed_bin_dir) {
            continue;
        }
        if validate_native_program(candidate, description).is_ok() {
            return Ok((*candidate).to_path_buf());
        }
    }
    bail!("{description} was not found at an approved system path")
}

fn validate_plan(plan: &SetupPlan) -> Result<()> {
    if plan.schema != binary_plan_schema(plan.request.purpose) {
        bail!("dev-auth setup plan schema is unsupported");
    }
    if plan.source_length == 0
        || plan.source_length > BINARY_LIMIT
        || plan.source_sha256.len() != 64
        || !plan
            .source_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("dev-auth setup plan contains an invalid source identity");
    }
    if let Some(release) = &plan.verified_release {
        let reverified = crate::release_manifest::verify_dev_auth_release(
            &release.root_path,
            &release.manifest_path,
            &release.artifact_path,
        )?;
        if &reverified != release
            || release.schema != "dev-auth-verified-release-v1"
            || release.version != plan.request.version
            || release.artifact_path != plan.request.source_executable
            || release.artifact_length != plan.source_length
            || release.artifact_sha256 != plan.source_sha256
            || release.manifest_generation == 0
            || release.root_generation == 0
        {
            bail!("verified release identity does not match the setup plan");
        }
    }
    validate_install_request(&plan.paths, &plan.request)
}

fn validate_version(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || value.starts_with(['.', '-'])
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        bail!("dev-auth version is invalid");
    }
    Ok(())
}

fn ensure_directory_chain(path: &Path, mode: InstallMode) -> Result<()> {
    if path.exists() {
        validate_directory(path, mode)?;
        return Ok(());
    }
    let parent = path.parent().context("setup directory has no parent")?;
    if !parent.exists() {
        ensure_directory_chain(parent, mode)?;
    } else {
        validate_directory(parent, mode)?;
    }
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).with_context(|| format!("create {}", path.display())),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("set permissions on {}", path.display()))?;
    validate_directory(path, mode)
}

fn validate_directory(path: &Path, mode: InstallMode) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect setup directory {}", path.display()))?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        bail!(
            "setup directory is not a real directory: {}",
            path.display()
        );
    }
    let expected_uid = match mode {
        InstallMode::Strong => 0,
        InstallMode::UserOnly => nix::unistd::Uid::effective().as_raw(),
    };
    if metadata.uid() != expected_uid {
        bail!("setup directory has the wrong owner: {}", path.display());
    }
    if metadata.mode() & 0o022 != 0 {
        bail!(
            "setup directory is group- or world-writable: {}",
            path.display()
        );
    }
    Ok(())
}

fn validate_native_program(path: &Path, description: &str) -> Result<()> {
    if !path.is_absolute() {
        bail!("{description} path must be absolute");
    }
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect {description} at {}", path.display()))?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        bail!("{description} must be a regular non-symlink file");
    }
    if metadata.mode() & 0o111 == 0 {
        bail!("{description} is not executable");
    }
    if metadata.mode() & 0o022 != 0 {
        bail!("{description} is group- or world-writable");
    }
    Ok(())
}

pub(crate) fn validate_root_owned_executable(path: &Path, description: &str) -> Result<()> {
    validate_native_program(path, description)?;
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("inspect {description} path {}", current.display()))?;
        if metadata.file_type().is_symlink() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0
        {
            bail!("{description} path is not root-owned immutable authority");
        }
    }
    Ok(())
}

pub(crate) fn validate_user_or_root_executable(
    path: &Path,
    owner_uid: u32,
    description: &str,
) -> Result<()> {
    validate_native_program(path, description)?;
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("inspect {description} path {}", current.display()))?;
        if metadata.file_type().is_symlink()
            || (metadata.uid() != 0 && metadata.uid() != owner_uid)
            || metadata.mode() & 0o022 != 0
        {
            bail!("{description} path is outside the user-only trust boundary");
        }
    }
    Ok(())
}

pub fn setup_helper_path() -> &'static Path {
    Path::new(SETUP_HELPER_PATH)
}

fn setup_helper_receipt_path(paths: &SetupPaths) -> PathBuf {
    paths.data_root.join(SETUP_HELPER_RECEIPT_NAME)
}

fn release_supports_setup_helper(receipt: &InstallReceipt) -> bool {
    receipt.mode == InstallMode::Strong && version_supports_setup_helper(&receipt.version)
}

fn version_supports_setup_helper(version: &str) -> bool {
    semver::Version::parse(version)
        .ok()
        .zip(semver::Version::parse(SETUP_HELPER_INTRODUCED_VERSION).ok())
        .is_some_and(|(version, introduced)| version >= introduced)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SetupHelperReleaseIdentity {
    version: String,
    executable: PathBuf,
    length: u64,
    sha256: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct SetupHelperReconcileOptions<'a> {
    prior_receipt: Option<&'a InstallReceipt>,
    allow_current_without_sidecar: bool,
}

fn expected_setup_helper_receipt(
    helper: &Path,
    receipt: &InstallReceipt,
    source_target: &str,
) -> SetupHelperReceipt {
    SetupHelperReceipt {
        schema: SETUP_HELPER_RECEIPT_SCHEMA.into(),
        protocol: SETUP_HELPER_PROTOCOL.into(),
        helper_path: helper.display().to_string(),
        helper_length: receipt.executable_length,
        helper_sha256: receipt.executable_sha256.clone(),
        source_version: receipt.version.clone(),
        source_target: source_target.into(),
        source_commit: receipt.source_commit.clone(),
        root_generation: receipt.root_generation,
        manifest_generation: receipt.manifest_generation,
        active_executable: receipt.executable.clone(),
        active_executable_length: receipt.executable_length,
        active_executable_sha256: receipt.executable_sha256.clone(),
        install_receipt_path: helper
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join("install-v2.json")
            .display()
            .to_string(),
        install_receipt_schema: RECEIPT_SCHEMA.into(),
    }
}

fn read_setup_helper_receipt_at(path: &Path, owner_uid: u32) -> Result<SetupHelperReceipt> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect setup helper receipt {}", path.display()))?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o777 != 0o644
        || metadata.nlink() != 1
        || metadata.len() == 0
        || metadata.len() > RECEIPT_LIMIT
    {
        bail!("setup helper receipt has unsafe filesystem authority");
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
        .context("open setup helper receipt")?;
    let held = file
        .metadata()
        .context("inspect held setup helper receipt")?;
    if metadata.dev() != held.dev()
        || metadata.ino() != held.ino()
        || metadata.len() != held.len()
        || held.uid() != owner_uid
        || held.nlink() != 1
        || held.mode() & 0o777 != 0o644
    {
        bail!("setup helper receipt changed before it was opened");
    }
    let mut bytes = Vec::with_capacity(held.len() as usize);
    Read::by_ref(&mut file)
        .take(RECEIPT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .context("read setup helper receipt")?;
    let after = file
        .metadata()
        .context("reinspect held setup helper receipt")?;
    if bytes.len() as u64 != held.len()
        || held.dev() != after.dev()
        || held.ino() != after.ino()
        || held.len() != after.len()
        || held.mtime() != after.mtime()
        || held.mtime_nsec() != after.mtime_nsec()
    {
        bail!("setup helper receipt changed while it was read");
    }
    serde_json::from_slice(&bytes).context("parse setup helper receipt")
}

fn setup_helper_receipt_matches(
    sidecar: &SetupHelperReceipt,
    helper: &Path,
    receipt: &InstallReceipt,
) -> Result<()> {
    let target = crate::release_manifest::target_id()?;
    let expected = expected_setup_helper_receipt(helper, receipt, &target);
    if sidecar != &expected {
        bail!("setup helper receipt does not match the active installation");
    }
    Ok(())
}

fn setup_helper_receipt_matches_release_identity(
    sidecar: &SetupHelperReceipt,
    helper: &Path,
    install_receipt_path: &Path,
    release: &SetupHelperReleaseIdentity,
) -> Result<()> {
    match (
        sidecar.source_commit.as_deref(),
        sidecar.root_generation,
        sidecar.manifest_generation,
    ) {
        (None, None, None) => {}
        (Some(commit), Some(root_generation), Some(manifest_generation))
            if commit.len() == 40
                && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
                && root_generation > 0
                && manifest_generation > 0 => {}
        _ => bail!("setup helper receipt has incomplete release provenance"),
    }
    if sidecar.schema != SETUP_HELPER_RECEIPT_SCHEMA
        || sidecar.protocol != SETUP_HELPER_PROTOCOL
        || Path::new(&sidecar.helper_path) != helper
        || sidecar.helper_length != release.length
        || sidecar.helper_sha256 != release.sha256
        || sidecar.source_version != release.version
        || sidecar.source_target != crate::release_manifest::target_id()?
        || Path::new(&sidecar.active_executable) != release.executable
        || sidecar.active_executable_length != release.length
        || sidecar.active_executable_sha256 != release.sha256
        || Path::new(&sidecar.install_receipt_path) != install_receipt_path
        || sidecar.install_receipt_schema != RECEIPT_SCHEMA
    {
        bail!("setup helper receipt does not match the interrupted installation transition");
    }
    Ok(())
}

fn interrupted_setup_helper_release(
    paths: &SetupPaths,
    committed: &InstallReceipt,
    shared: &dev_tools_installation::VersionedReceipt,
) -> Result<Option<SetupHelperReleaseIdentity>> {
    if committed.mode != InstallMode::Strong || release_supports_setup_helper(committed) {
        return Ok(None);
    }
    if shared.product != "dev-auth"
        || shared.data_root != paths.data_root
        || shared.bin_dir != paths.bin_dir
        || shared.artifact_name != "dev-auth"
        || shared.aliases != shared_product_aliases()
    {
        bail!("shared installation receipt cannot prove a setup helper transition");
    }
    if shared.active_version == committed.version {
        if shared.active_identity.length == committed.executable_length
            && shared.active_identity.sha256 == committed.executable_sha256
        {
            return Ok(None);
        }
        bail!("shared active release disagrees with the committed pre-helper receipt");
    }
    let active = setup_helper_release_from_shared_active(paths, shared)?;
    if shared.previous_version.as_deref() != Some(committed.version.as_str())
        || shared.previous_identity.as_ref().is_none_or(|identity| {
            identity.length != committed.executable_length
                || identity.sha256 != committed.executable_sha256
        })
    {
        return Ok(None);
    }
    Ok(Some(active))
}

fn setup_helper_release_from_shared_active(
    paths: &SetupPaths,
    shared: &dev_tools_installation::VersionedReceipt,
) -> Result<SetupHelperReleaseIdentity> {
    if shared.product != "dev-auth"
        || shared.data_root != paths.data_root
        || shared.bin_dir != paths.bin_dir
        || shared.artifact_name != "dev-auth"
        || shared.aliases != shared_product_aliases()
        || !version_supports_setup_helper(&shared.active_version)
    {
        bail!("shared installation receipt cannot prove a setup helper release");
    }
    Ok(SetupHelperReleaseIdentity {
        version: shared.active_version.clone(),
        executable: paths.versioned_binary(&shared.active_version),
        length: shared.active_identity.length,
        sha256: shared.active_identity.sha256.clone(),
    })
}

fn interrupted_first_install_setup_helper_release(
    paths: &SetupPaths,
    shared: &dev_tools_installation::VersionedReceipt,
    requested_version: &str,
    requested_length: u64,
    requested_sha256: &str,
) -> Result<SetupHelperReleaseIdentity> {
    let active = setup_helper_release_from_shared_active(paths, shared)?;
    if shared.previous_version.is_some()
        || shared.previous_identity.is_some()
        || active.version != requested_version
        || active.length != requested_length
        || active.sha256 != requested_sha256
    {
        bail!("setup helper artifacts do not match the interrupted first installation");
    }
    Ok(active)
}

fn setup_helper_artifacts_present_at(helper: &Path, sidecar_path: &Path) -> Result<bool> {
    for (path, description) in [
        (helper, "setup helper"),
        (sidecar_path, "setup helper receipt"),
    ] {
        match fs::symlink_metadata(path) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("inspect {description}")),
        }
    }
    Ok(false)
}

fn validate_interrupted_setup_helper_artifacts_at(
    helper: &Path,
    sidecar_path: &Path,
    install_receipt_path: &Path,
    release: &SetupHelperReleaseIdentity,
    owner_uid: u32,
) -> Result<()> {
    if helper.parent() != sidecar_path.parent()
        || helper.parent() != install_receipt_path.parent()
        || helper.file_name() != Some(OsStr::new("dev-auth-setup-helper"))
        || sidecar_path.file_name() != Some(OsStr::new(SETUP_HELPER_RECEIPT_NAME))
        || install_receipt_path.file_name() != Some(OsStr::new("install-v2.json"))
    {
        bail!("interrupted setup helper artifacts are outside their fixed product layout");
    }
    let source_metadata = fs::symlink_metadata(&release.executable)
        .context("inspect interrupted setup helper source")?;
    if !source_metadata.file_type().is_file()
        || source_metadata.file_type().is_symlink()
        || source_metadata.uid() != owner_uid
        || source_metadata.nlink() != 1
        || source_metadata.mode() & 0o777 != 0o755
        || file_identity(&release.executable)? != (release.length, release.sha256.clone())
    {
        bail!("interrupted setup helper source has unsafe filesystem authority");
    }
    let helper_present = validate_setup_helper_slot(helper, owner_uid, 0o755, "setup helper")?;
    let sidecar_present =
        validate_setup_helper_slot(sidecar_path, owner_uid, 0o644, "setup helper receipt")?;
    if helper_present && file_identity(helper)? != (release.length, release.sha256.clone()) {
        bail!("interrupted setup helper executable is not owned by the active release");
    }
    if sidecar_present {
        let sidecar = read_setup_helper_receipt_at(sidecar_path, owner_uid)?;
        setup_helper_receipt_matches_release_identity(
            &sidecar,
            helper,
            install_receipt_path,
            release,
        )?;
    }
    Ok(())
}

fn restore_interrupted_privileged_launcher_at(
    launcher: &Path,
    committed: &InstallReceipt,
    interrupted: &SetupHelperReleaseIdentity,
    owner_uid: u32,
) -> Result<()> {
    let committed_executable = Path::new(&committed.executable);
    let committed_identity = (
        committed.executable_length,
        committed.executable_sha256.clone(),
    );
    let committed_metadata = fs::symlink_metadata(committed_executable)
        .context("inspect committed executable during setup helper recovery")?;
    if !committed_metadata.file_type().is_file()
        || committed_metadata.file_type().is_symlink()
        || committed_metadata.uid() != owner_uid
        || committed_metadata.nlink() != 1
        || committed_metadata.mode() & 0o777 != 0o755
        || file_identity(committed_executable)? != committed_identity
    {
        bail!("committed executable has unsafe filesystem authority during setup helper recovery");
    }
    let metadata = match fs::symlink_metadata(launcher) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect interrupted privileged launcher"),
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o755
    {
        bail!("interrupted privileged launcher has unsafe filesystem authority");
    }
    let launcher_identity = file_identity(launcher)?;
    if launcher_identity == committed_identity {
        publish_privileged_launcher_mode(committed_executable, launcher)?;
        return Ok(());
    }
    if launcher_identity != (interrupted.length, interrupted.sha256.clone()) {
        bail!("refusing to replace a privileged launcher not owned by the interrupted transition");
    }
    publish_executable_copy(
        committed_executable,
        launcher,
        owner_uid,
        "interrupted privileged workload launcher",
    )?;
    publish_privileged_launcher_mode(committed_executable, launcher)
}

fn inspect_interrupted_setup_helper_release(
    paths: &SetupPaths,
    committed: &InstallReceipt,
) -> Result<Option<SetupHelperReleaseIdentity>> {
    if committed.mode != InstallMode::Strong || release_supports_setup_helper(committed) {
        return Ok(None);
    }
    let Some(shared) = dev_tools_installation::inspect_versioned_installation(
        &shared_installation_layout(paths, committed.mode),
    )?
    else {
        return Ok(None);
    };
    interrupted_setup_helper_release(paths, committed, &shared)
}

fn prepare_setup_helper_install_recovery(
    paths: &SetupPaths,
    committed: Option<&InstallReceipt>,
    requested_version: &str,
    requested_length: u64,
    requested_sha256: &str,
) -> Result<bool> {
    let helper = Path::new(SETUP_HELPER_PATH);
    let sidecar = setup_helper_receipt_path(paths);
    let artifacts_present = setup_helper_artifacts_present_at(helper, &sidecar)?;
    let Some(committed) = committed else {
        if !artifacts_present {
            return Ok(false);
        }
        let Some(shared) = dev_tools_installation::inspect_versioned_installation(
            &shared_installation_layout(paths, InstallMode::Strong),
        )?
        else {
            bail!("refusing to adopt setup helper artifacts without an installation receipt");
        };
        let active = interrupted_first_install_setup_helper_release(
            paths,
            &shared,
            requested_version,
            requested_length,
            requested_sha256,
        )?;
        validate_interrupted_setup_helper_artifacts_at(
            helper,
            &sidecar,
            &paths.receipt_path(),
            &active,
            0,
        )?;
        return Ok(true);
    };
    if release_supports_setup_helper(committed) {
        return Ok(committed.version == requested_version
            && committed.executable_length == requested_length
            && committed.executable_sha256 == requested_sha256);
    }
    let Some(interrupted) = inspect_interrupted_setup_helper_release(paths, committed)? else {
        if artifacts_present {
            bail!(
                "pre-helper installation contains setup helper artifacts without an interrupted-transition receipt"
            );
        }
        return Ok(false);
    };
    validate_interrupted_setup_helper_artifacts_at(
        helper,
        &sidecar,
        &paths.receipt_path(),
        &interrupted,
        0,
    )?;
    if interrupted.version == requested_version
        && interrupted.length == requested_length
        && interrupted.sha256 == requested_sha256
    {
        return Ok(true);
    }
    if committed.version != requested_version
        || committed.executable_length != requested_length
        || committed.executable_sha256 != requested_sha256
    {
        bail!("a different release cannot replace an interrupted setup helper transition");
    }
    restore_interrupted_privileged_launcher_at(
        Path::new(PRIVILEGED_LAUNCHER_PATH),
        committed,
        &interrupted,
        0,
    )?;
    remove_interrupted_setup_helper_artifacts_at(
        helper,
        &sidecar,
        &paths.receipt_path(),
        &interrupted,
        0,
    )?;
    Ok(false)
}

fn restore_interrupted_setup_helper_installation(
    paths: &SetupPaths,
    committed: &InstallReceipt,
) -> Result<bool> {
    let Some(interrupted) = inspect_interrupted_setup_helper_release(paths, committed)? else {
        return Ok(false);
    };
    let helper = Path::new(SETUP_HELPER_PATH);
    let sidecar = setup_helper_receipt_path(paths);
    validate_interrupted_setup_helper_artifacts_at(
        helper,
        &sidecar,
        &paths.receipt_path(),
        &interrupted,
        0,
    )?;
    restore_interrupted_privileged_launcher_at(
        Path::new(PRIVILEGED_LAUNCHER_PATH),
        committed,
        &interrupted,
        0,
    )?;
    remove_interrupted_setup_helper_artifacts_at(
        helper,
        &sidecar,
        &paths.receipt_path(),
        &interrupted,
        0,
    )?;
    Ok(true)
}

fn resume_interrupted_setup_helper_rollback(
    paths: &SetupPaths,
    installed: &InstallReceipt,
) -> Result<Option<SetupReport>> {
    if installed.mode != InstallMode::Strong
        || !release_supports_setup_helper(installed)
        || installed.previous_release.is_none()
    {
        return Ok(None);
    }
    let active_pointer = paths.data_root.join("active");
    match fs::symlink_metadata(&active_pointer) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect active release during rollback recovery"),
        Ok(metadata)
            if metadata.file_type().is_symlink()
                && fs::read_link(&active_pointer)? == Path::new(&installed.executable) =>
        {
            return Ok(None);
        }
        Ok(_) => {}
    }
    let shared = dev_tools_installation::verify_versioned_installation(
        &shared_installation_layout(paths, installed.mode),
    )?;
    let Some(resumed) = interrupted_setup_helper_rollback_receipt(paths, installed, &shared)?
    else {
        return Ok(None);
    };

    let helper = Path::new(SETUP_HELPER_PATH);
    let sidecar_path = setup_helper_receipt_path(paths);
    let installed_release = SetupHelperReleaseIdentity {
        version: installed.version.clone(),
        executable: PathBuf::from(&installed.executable),
        length: installed.executable_length,
        sha256: installed.executable_sha256.clone(),
    };
    validate_interrupted_setup_helper_artifacts_at(
        helper,
        &sidecar_path,
        &paths.receipt_path(),
        &installed_release,
        0,
    )?;
    if validate_setup_helper_slot(&sidecar_path, 0, 0o644, "setup helper receipt")? {
        let sidecar = read_setup_helper_receipt_at(&sidecar_path, 0)?;
        setup_helper_receipt_matches(&sidecar, helper, installed)?;
    }

    restore_interrupted_privileged_launcher_at(
        Path::new(PRIVILEGED_LAUNCHER_PATH),
        &resumed,
        &installed_release,
        0,
    )?;
    remove_interrupted_setup_helper_artifacts_at(
        helper,
        &sidecar_path,
        &paths.receipt_path(),
        &installed_release,
        0,
    )?;
    write_receipt(&paths.receipt_path(), &resumed)?;
    verify_at(paths).map(Some)
}

fn interrupted_setup_helper_rollback_receipt(
    paths: &SetupPaths,
    installed: &InstallReceipt,
    shared: &dev_tools_installation::VersionedReceipt,
) -> Result<Option<InstallReceipt>> {
    if installed.mode != InstallMode::Strong || !release_supports_setup_helper(installed) {
        return Ok(None);
    }
    let Some(previous) = installed.previous_release.as_ref() else {
        return Ok(None);
    };
    if shared.active_version == installed.version {
        return Ok(None);
    }
    if shared.product != "dev-auth"
        || shared.data_root != paths.data_root
        || shared.bin_dir != paths.bin_dir
        || shared.artifact_name != "dev-auth"
        || shared.active_version != previous.version
        || shared.active_identity.length != previous.executable_length
        || shared.active_identity.sha256 != previous.executable_sha256
        || shared.previous_version.as_deref() != Some(installed.version.as_str())
        || shared.previous_identity.as_ref().is_none_or(|identity| {
            identity.length != installed.executable_length
                || identity.sha256 != installed.executable_sha256
        })
        || shared.aliases != shared_product_aliases()
    {
        return Ok(None);
    }
    if !installed.transparent_aliases.is_empty() {
        bail!("interrupted setup helper rollback retained same-name launchers");
    }
    let mut resumed = installed.clone();
    let current = retained_release(installed);
    resumed.version = previous.version.clone();
    resumed.executable = paths
        .versioned_binary(&resumed.version)
        .display()
        .to_string();
    resumed.executable_length = previous.executable_length;
    resumed.executable_sha256 = previous.executable_sha256.clone();
    resumed.source_commit = previous.source_commit.clone();
    resumed.root_generation = previous.root_generation;
    resumed.manifest_generation = previous.manifest_generation;
    resumed.system_assets = previous.system_assets.clone();
    resumed.previous_release = Some(current);
    resumed.transparent_aliases.clear();
    if resumed.system_assets != system_asset_digests() {
        bail!("retained release requires incompatible system service assets");
    }
    Ok(Some(resumed))
}

fn remove_interrupted_setup_helper_artifacts_at(
    helper: &Path,
    sidecar_path: &Path,
    install_receipt_path: &Path,
    release: &SetupHelperReleaseIdentity,
    owner_uid: u32,
) -> Result<()> {
    validate_interrupted_setup_helper_artifacts_at(
        helper,
        sidecar_path,
        install_receipt_path,
        release,
        owner_uid,
    )?;
    if validate_setup_helper_slot(helper, owner_uid, 0o755, "setup helper")? {
        if file_identity(helper)? != (release.length, release.sha256.clone()) {
            bail!("setup helper changed before interrupted-transition removal");
        }
        fs::remove_file(helper).context("remove interrupted setup helper")?;
    }
    if validate_setup_helper_slot(sidecar_path, owner_uid, 0o644, "setup helper receipt")? {
        let sidecar = read_setup_helper_receipt_at(sidecar_path, owner_uid)?;
        setup_helper_receipt_matches_release_identity(
            &sidecar,
            helper,
            install_receipt_path,
            release,
        )?;
        fs::remove_file(sidecar_path).context("remove interrupted setup helper receipt")?;
    }
    if let Some(parent) = helper.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .context("sync interrupted setup helper removal")?;
    }
    Ok(())
}

fn validate_setup_helper_slot(
    path: &Path,
    owner_uid: u32,
    expected_mode: u32,
    description: &str,
) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspect {description}")),
        Ok(metadata)
            if metadata.file_type().is_file()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == owner_uid
                && metadata.nlink() == 1
                && metadata.mode() & 0o777 == expected_mode =>
        {
            Ok(true)
        }
        Ok(_) => bail!("{description} has unsafe filesystem authority"),
    }
}

fn write_setup_helper_receipt_at(
    path: &Path,
    receipt: &SetupHelperReceipt,
    owner_uid: u32,
) -> Result<()> {
    let content = serde_json::to_vec_pretty(receipt).context("serialize setup helper receipt")?;
    if content.len() as u64 > RECEIPT_LIMIT {
        bail!("setup helper receipt exceeds the size limit");
    }
    let parent = path
        .parent()
        .context("setup helper receipt has no parent")?;
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).context("create setup helper receipt temporary")?;
    temporary
        .as_file_mut()
        .write_all(&content)
        .context("write setup helper receipt")?;
    temporary
        .as_file_mut()
        .set_permissions(fs::Permissions::from_mode(0o644))
        .context("protect setup helper receipt")?;
    temporary
        .as_file_mut()
        .sync_all()
        .context("sync setup helper receipt")?;
    let metadata = temporary
        .as_file()
        .metadata()
        .context("inspect staged setup helper receipt")?;
    if metadata.uid() != owner_uid || metadata.nlink() != 1 || metadata.mode() & 0o777 != 0o644 {
        bail!("staged setup helper receipt has unsafe filesystem authority");
    }
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .context("publish setup helper receipt")?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("sync setup helper receipt directory")
}

fn reconcile_setup_helper_at(
    source: &Path,
    helper: &Path,
    sidecar_path: &Path,
    receipt: &InstallReceipt,
    source_target: &str,
    owner_uid: u32,
    options: SetupHelperReconcileOptions<'_>,
) -> Result<()> {
    if !release_supports_setup_helper(receipt) {
        bail!("the selected dev-auth release does not provide the receipt-owned setup helper");
    }
    if Path::new(&receipt.executable) != source
        || file_identity(source)? != (receipt.executable_length, receipt.executable_sha256.clone())
    {
        bail!("setup helper source does not match the active installation receipt");
    }
    let source_metadata = fs::symlink_metadata(source).context("inspect setup helper source")?;
    if !source_metadata.file_type().is_file()
        || source_metadata.file_type().is_symlink()
        || source_metadata.uid() != owner_uid
        || source_metadata.nlink() != 1
        || source_metadata.mode() & 0o777 != 0o755
    {
        bail!("setup helper source has unsafe filesystem authority");
    }
    if source_target != crate::release_manifest::target_id()? {
        bail!("setup helper source target does not match this platform");
    }
    if helper.parent() != sidecar_path.parent()
        || sidecar_path.file_name() != Some(OsStr::new(SETUP_HELPER_RECEIPT_NAME))
    {
        bail!("setup helper artifacts are outside their fixed product layout");
    }

    let helper_present = validate_setup_helper_slot(helper, owner_uid, 0o755, "setup helper")?;
    let sidecar_present =
        validate_setup_helper_slot(sidecar_path, owner_uid, 0o644, "setup helper receipt")?;
    let sidecar = sidecar_present
        .then(|| read_setup_helper_receipt_at(sidecar_path, owner_uid))
        .transpose()?;
    let sidecar_owns_current = sidecar
        .as_ref()
        .is_some_and(|value| setup_helper_receipt_matches(value, helper, receipt).is_ok());
    let sidecar_owns_prior = sidecar.as_ref().is_some_and(|value| {
        options.prior_receipt.is_some_and(|prior| {
            release_supports_setup_helper(prior)
                && setup_helper_receipt_matches(value, helper, prior).is_ok()
        })
    });
    let helper_is_current = helper_present
        && file_identity(helper)? == (receipt.executable_length, receipt.executable_sha256.clone());
    if sidecar_present && !sidecar_owns_current && !sidecar_owns_prior {
        bail!("refusing to replace an unowned setup helper receipt");
    }
    if helper_present && !helper_is_current && !sidecar_owns_current && !sidecar_owns_prior {
        bail!("refusing to replace an unowned setup helper executable");
    }
    if helper_present
        && helper_is_current
        && sidecar.is_none()
        && !options.allow_current_without_sidecar
    {
        bail!("refusing to adopt a setup helper executable without receipt ownership");
    }

    if !helper_is_current {
        publish_executable_copy(source, helper, owner_uid, "setup helper")?;
    }
    let expected = expected_setup_helper_receipt(helper, receipt, source_target);
    if sidecar.as_ref() != Some(&expected) {
        write_setup_helper_receipt_at(sidecar_path, &expected, owner_uid)?;
    }
    verify_setup_helper_at(helper, sidecar_path, receipt, owner_uid)
}

fn verify_setup_helper_at(
    helper: &Path,
    sidecar_path: &Path,
    receipt: &InstallReceipt,
    owner_uid: u32,
) -> Result<()> {
    if !release_supports_setup_helper(receipt) {
        bail!("installed dev-auth release predates the receipt-owned setup helper");
    }
    if !validate_setup_helper_slot(helper, owner_uid, 0o755, "setup helper")?
        || !validate_setup_helper_slot(sidecar_path, owner_uid, 0o644, "setup helper receipt")?
    {
        bail!("receipt-owned setup helper is incomplete");
    }
    if file_identity(helper)? != (receipt.executable_length, receipt.executable_sha256.clone()) {
        bail!("setup helper executable does not match the active installation");
    }
    let sidecar = read_setup_helper_receipt_at(sidecar_path, owner_uid)?;
    setup_helper_receipt_matches(&sidecar, helper, receipt)
}

fn remove_setup_helper_at(
    helper: &Path,
    sidecar_path: &Path,
    receipt: &InstallReceipt,
    owner_uid: u32,
) -> Result<()> {
    let helper_present = validate_setup_helper_slot(helper, owner_uid, 0o755, "setup helper")?;
    let sidecar_present =
        validate_setup_helper_slot(sidecar_path, owner_uid, 0o644, "setup helper receipt")?;
    if !helper_present && !sidecar_present {
        return Ok(());
    }
    if !sidecar_present {
        bail!("setup helper cannot be removed without its ownership receipt");
    }
    let sidecar = read_setup_helper_receipt_at(sidecar_path, owner_uid)?;
    setup_helper_receipt_matches(&sidecar, helper, receipt)?;
    if helper_present {
        if file_identity(helper)? != (sidecar.helper_length, sidecar.helper_sha256.clone()) {
            bail!("setup helper changed before receipt-owned removal");
        }
        fs::remove_file(helper).context("remove receipt-owned setup helper")?;
    }
    fs::remove_file(sidecar_path).context("remove setup helper receipt")?;
    if let Some(parent) = helper.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .context("sync setup helper removal")?;
    }
    Ok(())
}

fn reconcile_setup_helper(
    paths: &SetupPaths,
    receipt: &InstallReceipt,
    source_target: &str,
    options: SetupHelperReconcileOptions<'_>,
) -> Result<()> {
    if *paths != SetupPaths::strong() || receipt.mode != InstallMode::Strong {
        bail!("setup helper installation requires the strong system layout");
    }
    reconcile_setup_helper_at(
        Path::new(&receipt.executable),
        Path::new(SETUP_HELPER_PATH),
        &setup_helper_receipt_path(paths),
        receipt,
        source_target,
        0,
        options,
    )
}

fn verify_setup_helper(paths: &SetupPaths, receipt: &InstallReceipt) -> Result<()> {
    verify_setup_helper_at(
        Path::new(SETUP_HELPER_PATH),
        &setup_helper_receipt_path(paths),
        receipt,
        0,
    )
}

fn verify_setup_helper_absent(paths: &SetupPaths) -> Result<()> {
    let sidecar = setup_helper_receipt_path(paths);
    for (path, description) in [
        (Path::new(SETUP_HELPER_PATH), "setup helper"),
        (sidecar.as_path(), "setup helper receipt"),
    ] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("inspect {description}")),
            Ok(_) => bail!("pre-helper dev-auth release retains an unexpected {description}"),
        }
    }
    Ok(())
}

fn remove_setup_helper(paths: &SetupPaths, receipt: &InstallReceipt) -> Result<()> {
    remove_setup_helper_at(
        Path::new(SETUP_HELPER_PATH),
        &setup_helper_receipt_path(paths),
        receipt,
        0,
    )
}

pub(crate) fn validated_setup_helper_path(
    paths: &SetupPaths,
    receipt: &InstallReceipt,
) -> Result<PathBuf> {
    if *paths != SetupPaths::strong() || receipt.mode != InstallMode::Strong {
        bail!("setup helper is available only for the strong system installation");
    }
    if !release_supports_setup_helper(receipt) {
        bail!(
            "this pre-helper dev-auth release requires one authenticated package or deployment-client bootstrap before privileged setup can be self-hosted"
        );
    }
    verify_setup_helper(paths, receipt)?;
    Ok(PathBuf::from(SETUP_HELPER_PATH))
}

pub fn validate_installed_setup_helper() -> Result<PathBuf> {
    validate_root_owned_executable(Path::new(SETUP_HELPER_PATH), "receipt-owned setup helper")?;
    let paths = SetupPaths::strong();
    let receipt = read_receipt(&paths.receipt_path())?;
    validated_setup_helper_path(&paths, &receipt)
}

pub fn validate_running_setup_helper() -> Result<PathBuf> {
    let current = fs::canonicalize(std::env::current_exe()?)
        .context("resolve running setup helper executable")?;
    if current != Path::new(SETUP_HELPER_PATH) {
        bail!("privileged setup requires the dedicated receipt-owned setup helper identity");
    }
    validate_root_owned_executable(Path::new(SETUP_HELPER_PATH), "receipt-owned setup helper")?;
    let paths = SetupPaths::strong();
    let receipt = read_receipt(&paths.receipt_path())?;
    validated_setup_helper_path(&paths, &receipt)?;
    Ok(PathBuf::from(receipt.executable))
}

fn install_privileged_launcher(
    executable: &Path,
    launcher: &Path,
    paths: &SetupPaths,
) -> Result<()> {
    if launcher != Path::new(PRIVILEGED_LAUNCHER_PATH)
        || launcher.parent() != Some(paths.data_root.as_path())
    {
        bail!("privileged launcher path is outside the strong product root");
    }
    let executable_metadata = fs::symlink_metadata(executable)
        .context("inspect versioned executable for privileged launcher")?;
    if executable_metadata.uid() != 0
        || executable_metadata.nlink() != 1
        || executable_metadata.mode() & 0o7777 != 0o755
    {
        bail!("privileged launcher source is not root-owned");
    }
    let executable_identity = file_identity(executable)?;
    match fs::symlink_metadata(launcher) {
        Ok(metadata) => {
            if !metadata.file_type().is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || !matches!(metadata.mode() & 0o7777, 0o755 | 0o4755)
                || metadata.nlink() != 1
            {
                bail!("privileged workload launcher has unsafe authority");
            }
            if file_identity(launcher)? == executable_identity {
                publish_privileged_launcher_mode(executable, launcher)?;
                return Ok(());
            }
            let prior = read_receipt(&paths.receipt_path())?;
            let prior_executable = PathBuf::from(&prior.executable);
            if prior.mode != InstallMode::Strong
                || prior.privileged_launcher.as_deref() != launcher.to_str()
                || file_identity(launcher)?
                    != (prior.executable_length, prior.executable_sha256.clone())
                || file_identity(&prior_executable)?
                    != (prior.executable_length, prior.executable_sha256.clone())
            {
                bail!("refusing to replace an unowned privileged workload launcher");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect privileged workload launcher"),
    }
    publish_executable_copy(executable, launcher, 0, "privileged workload launcher")?;
    publish_privileged_launcher_mode(executable, launcher)?;
    verify_privileged_launcher_copy(executable, launcher)
}

fn detach_legacy_privileged_launcher(executable: &Path, receipt: &InstallReceipt) -> Result<()> {
    if receipt.mode != InstallMode::Strong
        || receipt.privileged_launcher.as_deref() != Some(PRIVILEGED_LAUNCHER_PATH)
        || Path::new(&receipt.executable) != executable
    {
        bail!("legacy privileged launcher receipt is invalid");
    }
    let launcher = Path::new(PRIVILEGED_LAUNCHER_PATH);
    let executable_metadata =
        fs::symlink_metadata(executable).context("inspect legacy versioned executable")?;
    let launcher_metadata =
        fs::symlink_metadata(launcher).context("inspect legacy privileged launcher")?;
    if !launcher_metadata.file_type().is_file()
        || launcher_metadata.file_type().is_symlink()
        || launcher_metadata.uid() != 0
        || launcher_metadata.mode() & 0o777 != 0o755
        || file_identity(executable)?
            != (receipt.executable_length, receipt.executable_sha256.clone())
        || file_identity(launcher)?
            != (receipt.executable_length, receipt.executable_sha256.clone())
    {
        bail!("legacy privileged launcher does not match its receipt");
    }
    if !same_file_identity(&launcher_metadata, &executable_metadata) {
        if executable_metadata.nlink() != 1 || launcher_metadata.nlink() != 1 {
            bail!("legacy privileged launcher has unexpected link authority");
        }
        return Ok(());
    }
    if executable_metadata.nlink() != 2 {
        bail!("legacy privileged launcher has unexpected hardlink authority");
    }
    let temporary = launcher.with_extension(format!("detach-{}", std::process::id()));
    stage_executable_copy(
        executable,
        &temporary,
        &(receipt.executable_length, receipt.executable_sha256.clone()),
    )?;
    if let Err(error) = fs::rename(&temporary, launcher) {
        let _ = fs::remove_file(&temporary);
        return Err(error).context("detach legacy privileged launcher hardlink");
    }
    verify_privileged_launcher_copy(executable, launcher)
}

fn stage_executable_copy(source: &Path, temporary: &Path, expected: &(u64, String)) -> Result<()> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(source)
        .context("open executable copy source")?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(temporary)
        .context("create executable copy temporary")?;
    std::io::copy(&mut input, &mut output).context("copy executable")?;
    output.sync_all().context("sync executable copy")?;
    fs::set_permissions(temporary, fs::Permissions::from_mode(0o755))
        .context("protect executable copy")?;
    if &file_identity(temporary)? != expected {
        let _ = fs::remove_file(temporary);
        bail!("executable copy changed before publication");
    }
    Ok(())
}

fn publish_executable_copy(
    source: &Path,
    destination: &Path,
    owner_uid: u32,
    description: &str,
) -> Result<()> {
    let expected = file_identity(source)?;
    let temporary = destination.with_extension(format!("new-{}", std::process::id()));
    match fs::symlink_metadata(&temporary) {
        Ok(metadata)
            if metadata.file_type().is_file()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == owner_uid
                && metadata.nlink() == 1
                && metadata.mode() & 0o777 == 0o755
                && file_identity(&temporary)? == expected =>
        {
            fs::remove_file(&temporary)
                .with_context(|| format!("remove interrupted {description} temporary"))?;
        }
        Ok(_) => bail!("interrupted {description} temporary has unsafe authority"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspect {description} temporary"));
        }
    }
    stage_executable_copy(source, &temporary, &expected)?;
    let metadata = fs::symlink_metadata(&temporary)
        .with_context(|| format!("inspect staged {description}"))?;
    if metadata.uid() != owner_uid || metadata.nlink() != 1 || metadata.mode() & 0o777 != 0o755 {
        let _ = fs::remove_file(&temporary);
        bail!("staged {description} has unsafe filesystem authority");
    }
    if let Err(error) = fs::rename(&temporary, destination) {
        let _ = fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("publish {description}"));
    }
    if let Some(parent) = destination.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("sync {description} directory"))?;
    }
    Ok(())
}

fn verify_privileged_launcher(executable: &Path, receipt: &InstallReceipt) -> Result<()> {
    if receipt.mode != InstallMode::Strong
        || receipt.privileged_launcher.as_deref() != Some(PRIVILEGED_LAUNCHER_PATH)
    {
        bail!("strong installation receipt does not own the privileged launcher");
    }
    verify_privileged_launcher_copy(executable, Path::new(PRIVILEGED_LAUNCHER_PATH))
}

fn verify_privileged_launcher_copy(source: &Path, target: &Path) -> Result<()> {
    let source_metadata =
        fs::symlink_metadata(source).context("inspect privileged launcher source")?;
    let target_metadata =
        fs::symlink_metadata(target).context("inspect privileged workload launcher")?;
    if !target_metadata.file_type().is_file()
        || target_metadata.file_type().is_symlink()
        || target_metadata.uid() != 0
        || target_metadata.mode() & 0o7777 != privileged_launcher_mode_for_executable(source)?
        || target_metadata.nlink() != 1
        || source_metadata.nlink() != 1
        || source_metadata.mode() & 0o7777 != 0o755
        || file_identity(source)? != file_identity(target)?
    {
        bail!("privileged workload launcher does not match the receipt-owned executable");
    }
    Ok(())
}

fn same_file_identity(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn install_aliases(
    bin_dir: &Path,
    executable: &Path,
    aliases: &[&str],
    prior_receipt: Option<&InstallReceipt>,
) -> Result<()> {
    for name in aliases {
        let alias = bin_dir.join(name);
        match fs::symlink_metadata(&alias) {
            Ok(metadata) => {
                let target = fs::read_link(&alias).ok();
                let prior_owned = prior_receipt.is_some_and(|receipt| {
                    target.as_deref() == Some(Path::new(&receipt.executable))
                        && (receipt.product_aliases.iter().any(|value| value == name)
                            || receipt
                                .transparent_aliases
                                .iter()
                                .any(|value| value == name))
                });
                if !metadata.file_type().is_symlink()
                    || (target.as_deref() != Some(executable) && !prior_owned)
                {
                    bail!(
                        "refusing to replace an unowned launcher: {}",
                        alias.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("inspect launcher {}", alias.display()));
            }
        }
    }
    for name in aliases {
        let alias = bin_dir.join(name);
        if fs::read_link(&alias).ok().as_deref() == Some(executable) {
            continue;
        }
        replace_launcher_link(&alias, executable)?;
    }
    Ok(())
}

/// Point the launcher `alias` at `executable` through a temporary symlink
/// and a rename, so the path is never absent, and remove the temporary link
/// if the rename fails.
pub(crate) fn replace_launcher_link(alias: &Path, executable: &Path) -> Result<()> {
    let temporary = alias.with_extension(format!("new-{}", std::process::id()));
    symlink(executable, &temporary)
        .with_context(|| format!("stage launcher {}", alias.display()))?;
    if let Err(error) = fs::rename(&temporary, alias) {
        let _ = fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("install launcher {}", alias.display()));
    }
    Ok(())
}

fn verify_exact_alias_set(
    bin_dir: &Path,
    executable: &Path,
    receipt_aliases: &[String],
    allowed_aliases: &[&str],
    allow_empty: bool,
) -> Result<()> {
    let expected: Vec<String> = allowed_aliases.iter().map(ToString::to_string).collect();
    if receipt_aliases != expected && !(allow_empty && receipt_aliases.is_empty()) {
        bail!("dev-auth installation receipt contains an unexpected alias");
    }
    for alias in receipt_aliases {
        let path = bin_dir.join(alias);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect launcher {}", path.display()))?;
        if !metadata.file_type().is_symlink() || fs::read_link(&path)? != executable {
            bail!(
                "dev-auth launcher does not match its receipt: {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn remove_owned_alias(alias: &Path, executable: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(alias)
        .with_context(|| format!("inspect launcher {}", alias.display()))?;
    if !metadata.file_type().is_symlink() || fs::read_link(alias)? != executable {
        bail!("refusing to remove a launcher that is not receipt-owned");
    }
    fs::remove_file(alias).with_context(|| format!("remove launcher {}", alias.display()))
}

fn file_identity(path: &Path) -> Result<(u64, String)> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open executable {}", path.display()))?;
    let opened = file.metadata().context("inspect opened executable")?;
    let identity = dev_tools_installation::ArtifactIdentity::from_open_unix_file(
        &mut file,
        BINARY_LIMIT,
        |metadata| {
            if metadata.mode() & 0o111 == 0 || metadata.mode() & 0o022 != 0 {
                bail!("installed dev-auth executable has unsafe permissions");
            }
            Ok(())
        },
    )?;
    let named = fs::symlink_metadata(path).context("reinspect executable path")?;
    if !named.is_file() || !same_file_identity(&opened, &named) {
        bail!("installed dev-auth executable path changed while being read");
    }
    Ok((identity.length, identity.sha256))
}

pub(crate) fn setup_executable_identity(path: &Path) -> Result<(u64, String)> {
    file_identity(path)
}

fn write_receipt(path: &Path, receipt: &InstallReceipt) -> Result<()> {
    let content = serde_json::to_vec_pretty(receipt).context("serialize install receipt")?;
    if content.len() as u64 > RECEIPT_LIMIT {
        bail!("dev-auth installation receipt exceeds the size limit");
    }
    let temporary = path.with_extension(format!("new-{}", std::process::id()));
    let mode = receipt_permissions(receipt.mode);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temporary)
        .with_context(|| format!("create {}", temporary.display()))?;
    file.write_all(&content).context("write install receipt")?;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .context("set install receipt permissions")?;
    file.sync_all().context("sync install receipt")?;
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error).context("publish install receipt")
        }
    }
}

fn read_receipt(path: &Path) -> Result<InstallReceipt> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect install receipt {}", path.display()))?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > RECEIPT_LIMIT
        || metadata.nlink() != 1
        || !receipt_mode_is_safe(metadata.mode())
    {
        bail!("dev-auth installation receipt is unsafe");
    }
    let mut input = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .context("open install receipt")?
        .take(RECEIPT_LIMIT + 1)
        .read_to_end(&mut input)
        .context("read install receipt")?;
    let receipt: InstallReceipt =
        serde_json::from_slice(&input).context("parse install receipt")?;
    let expected_owner = match receipt.mode {
        InstallMode::Strong => 0,
        InstallMode::UserOnly => nix::unistd::Uid::effective().as_raw(),
    };
    if metadata.uid() != expected_owner
        || !receipt_mode_matches_installation(metadata.mode(), receipt.mode)
    {
        bail!("dev-auth installation receipt has unsafe ownership or permissions");
    }
    Ok(receipt)
}

fn receipt_permissions(mode: InstallMode) -> u32 {
    match mode {
        InstallMode::Strong => 0o644,
        InstallMode::UserOnly => 0o600,
    }
}

fn receipt_mode_is_safe(mode: u32) -> bool {
    matches!(mode & 0o777, 0o600 | 0o644)
}

fn receipt_mode_matches_installation(mode: u32, installation_mode: InstallMode) -> bool {
    match installation_mode {
        InstallMode::Strong => matches!(mode & 0o777, 0o600 | 0o644),
        InstallMode::UserOnly => mode & 0o777 == 0o600,
    }
}

pub(crate) fn binary_plan_schema(purpose: crate::deployment::SetupPurpose) -> &'static str {
    if purpose.is_credentials() {
        "dev-auth-setup-plan-v2"
    } else {
        "dev-auth-setup-binary-plan-v3"
    }
}

fn validate_native_tool_selection(
    purpose: crate::deployment::SetupPurpose,
    mode: InstallMode,
    version: &str,
    git: &Path,
    gh: &Path,
    transparent: bool,
) -> Result<()> {
    if purpose == crate::deployment::SetupPurpose::PrivilegeOnly {
        if !cfg!(target_os = "linux")
            || mode != InstallMode::Strong
            || semver::Version::parse(version)? < semver::Version::new(0, 5, 0)
            || !git.as_os_str().is_empty()
            || !gh.as_os_str().is_empty()
            || transparent
        {
            bail!("privilege-only installation has incompatible credential-tool authority");
        }
        return Ok(());
    }
    validate_native_program(git, "native Git")?;
    validate_native_program(gh, "native GitHub CLI")?;
    Ok(())
}

fn validate_receipted_native_tools(receipt: &InstallReceipt) -> Result<()> {
    validate_native_tool_selection(
        receipt.purpose,
        receipt.mode,
        &receipt.version,
        Path::new(&receipt.native_git),
        Path::new(&receipt.native_gh),
        !receipt.transparent_aliases.is_empty(),
    )
}

pub(crate) fn build_verified_privilege_release_plan(
    verified: crate::release_manifest::VerifiedDevAuthRelease,
) -> Result<SetupPlan> {
    let request = InstallRequest {
        purpose: crate::deployment::SetupPurpose::PrivilegeOnly,
        mode: InstallMode::Strong,
        version: verified.version.clone(),
        source_executable: fs::canonicalize(&verified.artifact_path)?,
        native_git: PathBuf::new(),
        native_gh: PathBuf::new(),
        activate_transparent_launchers: false,
    };
    let mut plan = build_plan(&SetupPaths::strong(), &request)?;
    if plan.source_length != verified.artifact_length
        || plan.source_sha256 != verified.artifact_sha256
    {
        bail!("privilege release changed before planning");
    }
    plan.verified_release = Some(verified);
    validate_plan(&plan)?;
    Ok(plan)
}

pub(crate) fn require_preserving_purpose(
    prior: crate::deployment::SetupPurpose,
    next: crate::deployment::SetupPurpose,
) -> Result<()> {
    if prior != next {
        bail!("installation purpose changes require a complete preserving setup transition");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn require_independent_setup_execution() -> Result<()> {
    let group = crate::linux_admission::read_unified_cgroup(std::process::id())?;
    if setup_is_in_privilege_domain(&group) {
        bail!(
            "setup and recovery require independent native approval outside administrator-grant execution; use --authorize polkit from an ordinary terminal"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn setup_is_in_privilege_domain(group: &Path) -> bool {
    group.components().any(|component| {
        let std::path::Component::Normal(name) = component else {
            return false;
        };
        let Some(name) = name.to_str() else {
            return false;
        };
        name.starts_with("dev-auth-maintenance-")
            || name == "dev-auth-grants.service"
            || name
                .strip_prefix("dev-auth-grants-accept-")
                .and_then(|name| name.strip_suffix(".service"))
                .is_some_and(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
    })
}

pub(crate) fn read_install_receipt_at(paths: &SetupPaths) -> Result<Option<InstallReceipt>> {
    match fs::symlink_metadata(paths.receipt_path()) {
        Ok(_) => read_receipt(&paths.receipt_path()).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("inspect current installation receipt"),
    }
}

pub(crate) fn validated_privileged_launcher_installation() -> Result<(SetupPaths, InstallReceipt)> {
    let current = std::env::current_exe().context("resolve privileged workload launcher")?;
    if current != Path::new(PRIVILEGED_LAUNCHER_PATH) {
        bail!("privileged workload dispatch requires the dedicated launcher identity");
    }
    let (paths, receipt) = current_installation_from_privileged_launcher(&current)?;
    let executable = paths.versioned_binary(&receipt.version);
    verify_privileged_launcher(&executable, &receipt)?;
    Ok((paths, receipt))
}

pub(crate) fn verify_current_workload_alias_link(
    alias: &str,
    home: &Path,
    owner_uid: u32,
    executable: &Path,
) -> Result<()> {
    validate_workload_alias_names(&[alias.to_owned()])?;
    let receipt = read_workload_alias_receipt(home, owner_uid)?
        .context("workload launcher receipt is not installed")?;
    if !receipt.aliases.iter().any(|value| value == alias)
        || Path::new(&receipt.executable) != executable
    {
        bail!("workload launcher is outside the installed alias set");
    }
    let path = home.join(".local/bin").join(alias);
    let metadata = fs::symlink_metadata(&path).context("inspect current workload launcher")?;
    if !metadata.file_type().is_symlink() || fs::read_link(&path)? != executable {
        bail!("current workload launcher does not match its receipt");
    }
    Ok(())
}

pub(crate) fn reconcile_system_policy_with_bound_launchers_at(
    paths: &SetupPaths,
    source: &Path,
    approved_sha256: &str,
    current_sha256: Option<&str>,
    selected_mutable_launchers: &BTreeMap<PathBuf, u32>,
) -> Result<PathBuf> {
    if !cfg!(target_os = "linux") {
        bail!("strong administrator policy mutation requires a native platform backend");
    }
    if !nix::unistd::Uid::effective().is_root() || *paths != SetupPaths::strong() {
        bail!("administrator policy installation requires root and the system layout");
    }
    if !selected_mutable_launchers.is_empty() {
        #[cfg(target_os = "linux")]
        crate::setup_v3::require_pending_binding_policy_selection(
            paths,
            approved_sha256,
            selected_mutable_launchers,
        )?;
        #[cfg(not(target_os = "linux"))]
        bail!("mutable binding publication requires a native Linux backend");
    }
    let bytes = read_approved_public_document(source, approved_sha256)?;
    let policy = crate::runtime_policy::parse_runtime_administrator(&bytes)?;
    validate_system_policy_programs_with_bindings(&policy, selected_mutable_launchers)?;
    let destination = PathBuf::from(crate::policy_store::SYSTEM_POLICY_PATH);
    match (fs::symlink_metadata(&destination), current_sha256) {
        (Err(error), _) if error.kind() == std::io::ErrorKind::NotFound => {
            install_policy_document(&destination, &bytes, 0, 0o644)?;
        }
        (Err(error), _) => return Err(error).context("inspect administrator policy"),
        (Ok(_), _) if fs::read(&destination)? == bytes => {
            install_policy_document(&destination, &bytes, 0, 0o644)?;
        }
        (Ok(_), Some(current)) => {
            require_stopped_strong_installation_at(paths)?;
            replace_policy_document(&destination, &bytes, 0, 0o644, current)?;
        }
        (Ok(_), None) => install_policy_document(&destination, &bytes, 0, 0o644)?,
    }
    Ok(destination)
}

fn validate_system_policy_programs_with_bindings(
    policy: &crate::runtime_policy::RuntimeAdministrator,
    selected_mutable_launchers: &BTreeMap<PathBuf, u32>,
) -> Result<()> {
    if policy.mode() != crate::policy_v2::SystemMode::Strong {
        bail!("administrator policy document has the wrong mode");
    }
    for (description, path) in policy
        .programs()
        .into_iter()
        .chain(policy.provider_programs())
    {
        validate_root_owned_executable(Path::new(path), description)?;
    }
    for path in policy.trusted_launchers().values() {
        match selected_mutable_launchers.get(Path::new(path)) {
            Some(uid) if *uid > 0 => validate_user_or_root_executable(
                Path::new(path),
                *uid,
                "setup-bound mutable workload launcher",
            )?,
            Some(_) => bail!("setup-bound mutable launcher has no native owner"),
            None => validate_root_owned_executable(Path::new(path), "trusted workload launcher")?,
        }
    }
    if selected_mutable_launchers.keys().any(|path| {
        !policy
            .trusted_launchers()
            .values()
            .any(|trusted| Path::new(trusted) == path)
    }) {
        bail!("setup-bound mutable launcher is outside administrator policy");
    }
    for adapter in policy.sandbox_adapters().values() {
        validate_root_owned_executable(
            Path::new(&adapter.executable),
            "sandbox adapter executable",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    fn initial_receipt_recovery_fixture() -> (tempfile::TempDir, SetupPlan, Vec<u8>) {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let git = root.path().join("git");
        let gh = root.path().join("gh");
        for path in [&source, &git, &gh] {
            fs::write(path, b"approved initial candidate").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let paths = SetupPaths::user_only(&root.path().join("home"));
        let request = InstallRequest {
            purpose: Default::default(),
            mode: InstallMode::UserOnly,
            version: "0.4.0".into(),
            source_executable: source,
            native_git: git,
            native_gh: gh,
            activate_transparent_launchers: false,
        };
        let plan = build_plan(&paths, &request).unwrap();
        install_at(&paths, &request).unwrap();
        let bytes = fs::read(paths.receipt_path()).unwrap();
        fs::remove_file(paths.receipt_path()).unwrap();
        (root, plan, bytes)
    }

    #[cfg(target_os = "linux")]
    fn initial_receipt_recovery_journal(plan: &SetupPlan) -> (PathBuf, Vec<u8>) {
        let next: serde_json::Value = serde_json::from_slice(
            &fs::read(plan.paths.data_root.join("installation-receipt-v1.json")).unwrap(),
        )
        .unwrap();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema": "dev-tools-versioned-transition-v1", "prior": null, "next": next,
        }))
        .unwrap();
        let path = plan.paths.data_root.join("installation-transition-v1.json");
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        (path, bytes)
    }

    #[cfg(target_os = "linux")]
    fn initial_unstaged_recovery_fixture(
        remove_layout: bool,
    ) -> (tempfile::TempDir, SetupPlan, Vec<u8>, PathBuf) {
        let (root, plan, expected) = initial_receipt_recovery_fixture();
        let source = root.path().join("approved-recovery-candidate");
        let candidate = plan.paths.versioned_binary(&plan.request.version);
        fs::copy(&candidate, &source).unwrap();
        fs::remove_file(&candidate).unwrap();
        fs::remove_file(&plan.request.source_executable).unwrap();
        fs::remove_file(plan.paths.data_root.join("installation-receipt-v1.json")).unwrap();
        fs::remove_file(plan.paths.data_root.join("active")).unwrap();
        for alias in shared_product_aliases() {
            fs::remove_file(plan.paths.bin_dir.join(alias)).unwrap();
        }
        if remove_layout {
            fs::remove_file(plan.paths.data_root.join("installation.lock")).unwrap();
            fs::remove_dir(candidate.parent().unwrap()).unwrap();
            fs::remove_dir(plan.paths.data_root.join("versions")).unwrap();
            fs::remove_dir(&plan.paths.bin_dir).unwrap();
        }
        (root, plan, expected, source)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_unstaged_recovery_completes_with_and_without_installation_layout() {
        for remove_layout in [false, true] {
            let (_root, plan, expected, source) = initial_unstaged_recovery_fixture(remove_layout);
            let proof =
                retained_candidate_validation_from_source(&plan, None, Some(&source)).unwrap();
            assert!(proof.initial_unstaged);
            assert_eq!(
                plan.paths.data_root.join("installation.lock").exists(),
                !remove_layout
            );
            assert_eq!(plan.paths.bin_dir.exists(), !remove_layout);
            let mut changed = false;
            assert!(proof
                .finish_binary_transition(|value| changed |= value)
                .unwrap());
            assert!(changed);
            assert_eq!(fs::read(plan.paths.receipt_path()).unwrap(), expected);
            verify_at_read_only(&plan.paths).unwrap();
            fs::remove_file(&source).unwrap();
            assert!(!retained_candidate_validation(&plan, None)
                .unwrap()
                .finish_binary_transition(|_| panic!("retry mutated"))
                .unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_unstaged_recovery_rejects_new_journal_without_creating_layout() {
        let (_root, plan, _, source) = initial_unstaged_recovery_fixture(true);
        let proof = retained_candidate_validation_from_source(&plan, None, Some(&source)).unwrap();
        let journal = plan.paths.data_root.join("installation-transition-v1.json");
        fs::write(&journal, b"unowned journal").unwrap();
        assert!(retained_candidate_validation_from_source(&plan, None, Some(&source)).is_err());
        assert!(proof
            .finish_binary_transition(|_| panic!("journal rejection mutated"))
            .is_err());
        assert_eq!(fs::read(journal).unwrap(), b"unowned journal");
        assert!(!plan.paths.data_root.join("installation.lock").exists());
        assert!(!plan.paths.bin_dir.exists());
        assert!(!plan.paths.receipt_path().exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_unstaged_recovery_preserves_foreign_launcher_and_symlinked_layout() {
        let (root, plan, _, source) = initial_unstaged_recovery_fixture(true);
        let proof = retained_candidate_validation_from_source(&plan, None, Some(&source)).unwrap();
        let foreign = root.path().join("foreign-bin");
        fs::create_dir(&foreign).unwrap();
        symlink(&foreign, &plan.paths.bin_dir).unwrap();
        assert!(retained_candidate_validation_from_source(&plan, None, Some(&source)).is_err());
        assert!(proof
            .finish_binary_transition(|_| panic!("symlink rejection mutated"))
            .is_err());
        assert_eq!(fs::read_link(&plan.paths.bin_dir).unwrap(), foreign);
        assert_eq!(fs::read_dir(&foreign).unwrap().count(), 0);
        fs::remove_file(&plan.paths.bin_dir).unwrap();
        fs::create_dir(&plan.paths.bin_dir).unwrap();
        let launcher = plan.paths.bin_dir.join("dev-auth");
        fs::write(&launcher, b"independent launcher").unwrap();
        assert!(retained_candidate_validation_from_source(&plan, None, Some(&source)).is_err());
        assert!(proof
            .finish_binary_transition(|_| panic!("launcher rejection mutated"))
            .is_err());
        assert_eq!(fs::read(launcher).unwrap(), b"independent launcher");
        assert!(!plan.paths.data_root.join("installation.lock").exists());
        assert!(!plan.paths.receipt_path().exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_unstaged_recovery_rejects_late_shared_installation() {
        let (_root, plan, _, source) = initial_unstaged_recovery_fixture(true);
        let proof = retained_candidate_validation_from_source(&plan, None, Some(&source)).unwrap();
        let mut other = plan.request.clone();
        other.version = "0.4.0-independent".into();
        other.source_executable = source.clone();
        install_at(&plan.paths, &other).unwrap();
        // Leave product absence while retaining the unrelated complete binary
        // installation; receipt absence alone cannot authorize its replacement.
        fs::remove_file(plan.paths.receipt_path()).unwrap();
        assert!(retained_candidate_validation_from_source(&plan, None, Some(&source)).is_err());
        assert!(proof
            .finish_binary_transition(|_| panic!("installation collision mutated"))
            .is_err());
        assert_eq!(
            dev_tools_installation::observe_versioned_installation(
                &shared_installation_layout(&plan.paths, InstallMode::UserOnly),
                BINARY_LIMIT,
            )
            .unwrap()
            .unwrap()
            .active_version,
            other.version
        );
        assert!(!plan.paths.versioned_binary(&plan.request.version).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_receipt_recovery_completes_only_the_committed_user_candidate() {
        for journal_pending in [false, true] {
            let (_root, plan, expected) = initial_receipt_recovery_fixture();
            let journal = journal_pending.then(|| initial_receipt_recovery_journal(&plan));
            fs::remove_file(&plan.request.source_executable).unwrap();
            let proof = retained_candidate_validation(&plan, None).unwrap();
            assert!(proof.receipt_pending);
            assert!(!plan.paths.receipt_path().exists());
            if let Some((path, bytes)) = &journal {
                assert_eq!(fs::read(path).unwrap(), *bytes);
            }
            assert_eq!(
                proof.binary_recovery_action(),
                "complete_initial_binary_receipt"
            );
            let mut known_change = false;
            assert!(proof
                .finish_binary_transition(|changed| known_change |= changed)
                .unwrap());
            assert!(known_change);
            assert_eq!(fs::read(plan.paths.receipt_path()).unwrap(), expected);
            assert_eq!(
                fs::metadata(plan.paths.receipt_path()).unwrap().mode() & 0o777,
                0o600
            );
            if let Some((path, _)) = journal {
                assert!(!path.exists());
            }
            let settled = retained_candidate_validation(&plan, None).unwrap();
            assert!(!settled
                .finish_binary_transition(|_| panic!("settled receipt mutated"))
                .unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_receipt_recovery_rejects_late_collision() {
        let (_root, plan, _) = initial_receipt_recovery_fixture();
        let (journal, bytes) = initial_receipt_recovery_journal(&plan);
        let proof = retained_candidate_validation(&plan, None).unwrap();
        fs::write(plan.paths.receipt_path(), b"unowned receipt").unwrap();
        assert!(proof
            .finish_binary_transition(|_| panic!("collision caused mutation"))
            .is_err());
        assert_eq!(
            fs::read(plan.paths.receipt_path()).unwrap(),
            b"unowned receipt"
        );
        assert_eq!(fs::read(&journal).unwrap(), bytes);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_forward_recovery_completes_partial_and_restored_absence() {
        for journal_pending in [true, false] {
            let (_root, plan, expected) = initial_receipt_recovery_fixture();
            let journal = journal_pending.then(|| initial_receipt_recovery_journal(&plan));
            fs::remove_file(plan.paths.data_root.join("installation-receipt-v1.json")).unwrap();
            for alias in shared_product_aliases() {
                if !journal_pending || alias == "dev-auth" {
                    fs::remove_file(plan.paths.bin_dir.join(alias)).unwrap();
                }
            }
            if !journal_pending {
                fs::remove_file(plan.paths.data_root.join("active")).unwrap();
            }
            fs::remove_file(&plan.request.source_executable).unwrap();
            let proof = retained_candidate_validation(&plan, None).unwrap();
            assert!(proof.binary_forward);
            assert_eq!(
                proof.binary_recovery_action(),
                "complete_initial_binary_installation"
            );
            if let Some((path, bytes)) = &journal {
                assert_eq!(fs::read(path).unwrap(), *bytes);
            }
            let mut changed = false;
            assert!(proof
                .finish_binary_transition(|value| changed |= value)
                .unwrap());
            assert!(changed);
            assert_eq!(fs::read(plan.paths.receipt_path()).unwrap(), expected);
            verify_at_read_only(&plan.paths).unwrap();
            assert!(!retained_candidate_validation(&plan, None)
                .unwrap()
                .finish_binary_transition(|_| panic!("retry mutated"))
                .unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_forward_recovery_rejects_unknown_aliases_and_changed_candidate() {
        let (_root, plan, _) = initial_receipt_recovery_fixture();
        let (journal, bytes) = initial_receipt_recovery_journal(&plan);
        fs::remove_file(plan.paths.data_root.join("installation-receipt-v1.json")).unwrap();
        let alias = plan.paths.bin_dir.join("dev-auth");
        fs::remove_file(&alias).unwrap();
        fs::write(&alias, b"independently owned command").unwrap();
        let active = fs::read_link(plan.paths.data_root.join("active")).unwrap();
        assert!(retained_candidate_validation(&plan, None).is_err());
        assert_eq!(fs::read(&journal).unwrap(), bytes);
        assert_eq!(fs::read(&alias).unwrap(), b"independently owned command");
        assert_eq!(
            fs::read_link(plan.paths.data_root.join("active")).unwrap(),
            active
        );
        fs::remove_file(alias).unwrap();
        let proof = retained_candidate_validation(&plan, None).unwrap();
        fs::write(
            plan.paths.versioned_binary(&plan.request.version),
            b"changed candidate",
        )
        .unwrap();
        assert!(proof
            .finish_binary_transition(|_| panic!("rejection mutated"))
            .is_err());
        assert!(retained_candidate_validation(&plan, None).is_err());
        assert_eq!(fs::read(journal).unwrap(), bytes);
        assert!(!plan.paths.receipt_path().exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_forward_recovery_retains_known_restoration_on_late_collision() {
        let (_root, plan, _) = initial_receipt_recovery_fixture();
        let (journal, _) = initial_receipt_recovery_journal(&plan);
        fs::remove_file(plan.paths.data_root.join("installation-receipt-v1.json")).unwrap();
        let proof = retained_candidate_validation(&plan, None).unwrap();
        let mut changed = false;
        assert!(proof
            .finish_binary_transition(|value| {
                changed |= value;
                if value {
                    fs::write(plan.paths.receipt_path(), b"late independent receipt").unwrap();
                }
            })
            .is_err());
        assert!(changed);
        assert!(!journal.exists());
        assert!(!plan.paths.data_root.join("active").exists());
        assert!(!plan
            .paths
            .data_root
            .join("installation-receipt-v1.json")
            .exists());
        assert_eq!(
            fs::read(plan.paths.receipt_path()).unwrap(),
            b"late independent receipt"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_receipt_recovery_retains_known_settlement_on_later_publication_failure() {
        let (_root, plan, _) = initial_receipt_recovery_fixture();
        let (journal, _) = initial_receipt_recovery_journal(&plan);
        let proof = retained_candidate_validation(&plan, None).unwrap();
        let mut known_change = false;
        let result = proof.finish_binary_transition(|changed| {
            known_change |= changed;
            if changed {
                fs::write(plan.paths.receipt_path(), b"late independent receipt").unwrap();
            }
        });
        assert!(result.is_err());
        assert!(known_change);
        assert!(!journal.exists());
        assert_eq!(
            fs::read(plan.paths.receipt_path()).unwrap(),
            b"late independent receipt"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn initial_receipt_recovery_does_not_admit_upgrade_or_strong_absence() {
        let (_root, mut plan, bytes) = initial_receipt_recovery_fixture();
        let prior: InstallReceipt = serde_json::from_slice(&bytes).unwrap();
        let shared = retained_candidate_shared_receipt(&plan, &prior, None).unwrap();
        assert!(retained_candidate_validation(&plan, Some((&prior, &shared))).is_err());
        plan.request.mode = InstallMode::Strong;
        assert!(retained_candidate_validation(&plan, None).is_err());
        assert!(!plan.paths.receipt_path().exists());
    }

    #[cfg(target_os = "linux")]
    struct UpgradeReceiptFixture {
        _root: tempfile::TempDir,
        plan: SetupPlan,
        prior: InstallReceipt,
        prior_shared: dev_tools_installation::VersionedReceipt,
        expected: Vec<u8>,
    }

    #[cfg(target_os = "linux")]
    impl UpgradeReceiptFixture {
        fn new(journal_pending: bool) -> Self {
            let (root, initial, bytes) = initial_receipt_recovery_fixture();
            fs::write(initial.paths.receipt_path(), &bytes).unwrap();
            fs::set_permissions(
                initial.paths.receipt_path(),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let prior: InstallReceipt = serde_json::from_slice(&bytes).unwrap();
            let prior_shared = retained_candidate_shared_receipt(&initial, &prior, None).unwrap();
            let mut request = initial.request.clone();
            request.version = "0.4.1".into();
            fs::write(
                &request.source_executable,
                b"approved distinct upgrade candidate",
            )
            .unwrap();
            let plan = build_plan(&initial.paths, &request).unwrap();
            install_at(&initial.paths, &request).unwrap();
            let expected = fs::read(initial.paths.receipt_path()).unwrap();
            fs::write(initial.paths.receipt_path(), &bytes).unwrap();
            if journal_pending {
                let (journal, _) = initial_receipt_recovery_journal(&plan);
                let mut document: serde_json::Value =
                    serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
                document["prior"] = serde_json::to_value(&prior_shared).unwrap();
                fs::write(journal, serde_json::to_vec(&document).unwrap()).unwrap();
            }
            fs::remove_file(&request.source_executable).unwrap();
            Self {
                _root: root,
                plan,
                prior,
                prior_shared,
                expected,
            }
        }

        fn proof(&self) -> Result<RetainedCandidateValidation> {
            retained_candidate_validation(&self.plan, Some((&self.prior, &self.prior_shared)))
        }

        fn make_uncommitted(&self) {
            fs::write(
                self.plan
                    .paths
                    .data_root
                    .join("installation-receipt-v1.json"),
                serde_json::to_vec(&self.prior_shared).unwrap(),
            )
            .unwrap();
        }

        fn make_unstaged(&self, retain_version_directory: bool) -> PathBuf {
            self.make_uncommitted();
            let candidate: InstallReceipt = serde_json::from_slice(&self.expected).unwrap();
            let next = retained_candidate_shared_receipt(
                &self.plan,
                &candidate,
                Some((&self.prior, &self.prior_shared)),
            )
            .unwrap();
            dev_tools_installation::recover_versioned_installation_transition(
                &shared_installation_layout(&self.plan.paths, InstallMode::UserOnly),
                Some(&self.prior_shared),
                &next,
                BINARY_LIMIT,
                |_| Ok(()),
            )
            .unwrap();
            let source = self._root.path().join("running-candidate");
            fs::copy(&candidate.executable, &source).unwrap();
            fs::remove_file(&candidate.executable).unwrap();
            if !retain_version_directory {
                fs::remove_dir(Path::new(&candidate.executable).parent().unwrap()).unwrap();
            }
            source
        }

        fn proof_from_source(&self, source: &Path) -> Result<RetainedCandidateValidation> {
            retained_candidate_validation_from_source(
                &self.plan,
                Some((&self.prior, &self.prior_shared)),
                Some(source),
            )
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unstaged_upgrade_recovery_publishes_only_the_retained_running_candidate() {
        for retain_version_directory in [false, true] {
            let fixture = UpgradeReceiptFixture::new(true);
            let source = fixture.make_unstaged(retain_version_directory);
            assert!(fixture.proof().is_err());
            let proof = fixture.proof_from_source(&source).unwrap();
            assert!(proof.binary_forward);
            assert_eq!(proof.binary_source, source);
            assert!(!fixture
                .plan
                .paths
                .versioned_binary(&fixture.plan.request.version)
                .exists());
            let mut changed = false;
            assert!(proof
                .finish_binary_transition(|value| changed |= value)
                .unwrap());
            assert!(changed);
            assert_eq!(
                fs::read(fixture.plan.paths.receipt_path()).unwrap(),
                fixture.expected
            );
            verify_at_read_only(&fixture.plan.paths).unwrap();
            fs::remove_file(source).unwrap();
            assert!(!fixture
                .proof()
                .unwrap()
                .finish_binary_transition(|_| panic!("retry mutated"))
                .unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unstaged_upgrade_recovery_rejects_changed_source_before_mutation() {
        let fixture = UpgradeReceiptFixture::new(true);
        let source = fixture.make_unstaged(false);
        let proof = fixture.proof_from_source(&source).unwrap();
        fs::write(&source, b"unapproved replacement candidate").unwrap();
        assert!(fixture.proof_from_source(&source).is_err());
        assert!(proof
            .finish_binary_transition(|_| panic!("rejection mutated"))
            .is_err());
        assert!(!fixture
            .plan
            .paths
            .versioned_binary(&fixture.plan.request.version)
            .exists());
        assert_eq!(
            read_receipt(&fixture.plan.paths.receipt_path()).unwrap(),
            fixture.prior
        );
        assert_eq!(
            dev_tools_installation::observe_versioned_installation(
                &shared_installation_layout(&fixture.plan.paths, InstallMode::UserOnly),
                BINARY_LIMIT,
            )
            .unwrap(),
            Some(fixture.prior_shared)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unstaged_upgrade_recovery_preserves_late_candidate_collision() {
        let fixture = UpgradeReceiptFixture::new(true);
        let source = fixture.make_unstaged(true);
        let proof = fixture.proof_from_source(&source).unwrap();
        let candidate = fixture
            .plan
            .paths
            .versioned_binary(&fixture.plan.request.version);
        fs::write(&candidate, b"independent destination bytes").unwrap();
        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(fixture.proof_from_source(&source).is_err());
        assert!(proof
            .finish_binary_transition(|_| panic!("collision mutated"))
            .is_err());
        assert_eq!(
            fs::read(candidate).unwrap(),
            b"independent destination bytes"
        );
        assert_eq!(
            read_receipt(&fixture.plan.paths.receipt_path()).unwrap(),
            fixture.prior
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unstaged_upgrade_recovery_does_not_substitute_source_for_journal_artifact() {
        let fixture = UpgradeReceiptFixture::new(true);
        let source = fixture.make_unstaged(false);
        let proof = fixture.proof_from_source(&source).unwrap();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema": "dev-tools-versioned-transition-v1",
            "prior": fixture.prior_shared,
            "next": proof.candidate_shared,
        }))
        .unwrap();
        let journal = fixture
            .plan
            .paths
            .data_root
            .join("installation-transition-v1.json");
        fs::write(&journal, &bytes).unwrap();
        fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(fixture.proof_from_source(&source).is_err());
        assert!(proof
            .finish_binary_transition(|_| panic!("journal rejection mutated"))
            .is_err());
        assert_eq!(fs::read(journal).unwrap(), bytes);
        assert!(!fixture
            .plan
            .paths
            .versioned_binary(&fixture.plan.request.version)
            .exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upgrade_receipt_recovery_completes_only_the_committed_retained_candidate() {
        for journal_pending in [false, true] {
            let fixture = UpgradeReceiptFixture::new(journal_pending);
            let proof = fixture.proof().unwrap();
            assert!(proof.receipt_pending);
            assert!(!proof.binary_forward);
            assert_eq!(
                proof.binary_recovery_action(),
                "complete_upgrade_binary_receipt"
            );
            let mut changed = false;
            assert!(proof
                .finish_binary_transition(|value| changed |= value)
                .unwrap());
            assert!(changed);
            assert_eq!(
                fs::read(fixture.plan.paths.receipt_path()).unwrap(),
                fixture.expected
            );
            verify_at_read_only(&fixture.plan.paths).unwrap();
            assert!(!fixture
                .proof()
                .unwrap()
                .finish_binary_transition(|_| panic!("retry mutated"))
                .unwrap());
            assert!(fixture
                .plan
                .paths
                .versioned_binary(&fixture.prior.version)
                .is_file());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upgrade_receipt_recovery_preserves_observed_journal_and_late_changed_authority() {
        let fixture = UpgradeReceiptFixture::new(true);
        let shared_path = fixture
            .plan
            .paths
            .data_root
            .join("installation-receipt-v1.json");
        let committed = fs::read(&shared_path).unwrap();
        fs::write(
            &shared_path,
            serde_json::to_vec(&fixture.prior_shared).unwrap(),
        )
        .unwrap();
        let journal = fixture
            .plan
            .paths
            .data_root
            .join("installation-transition-v1.json");
        let journal_bytes = fs::read(&journal).unwrap();
        assert!(fixture.proof().unwrap().binary_forward);
        assert_eq!(fs::read(&journal).unwrap(), journal_bytes);
        fs::write(&shared_path, committed).unwrap();
        let proof = fixture.proof().unwrap();
        // Even a semantically equal independent rewrite is outside the exact
        // product document selected for replacement by this proof.
        let replacement = serde_json::to_vec(&fixture.prior).unwrap();
        fs::write(fixture.plan.paths.receipt_path(), &replacement).unwrap();
        assert!(proof
            .finish_binary_transition(|_| panic!("rejection mutated"))
            .is_err());
        assert_eq!(fs::read(&journal).unwrap(), journal_bytes);
        assert_eq!(
            fs::read(fixture.plan.paths.receipt_path()).unwrap(),
            replacement
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upgrade_forward_recovery_completes_uncommitted_and_restored_prior_endpoints() {
        for journal_pending in [true, false] {
            let fixture = UpgradeReceiptFixture::new(true);
            fixture.make_uncommitted();
            let layout = shared_installation_layout(&fixture.plan.paths, InstallMode::UserOnly);
            if !journal_pending {
                let candidate: InstallReceipt = serde_json::from_slice(&fixture.expected).unwrap();
                let next = retained_candidate_shared_receipt(
                    &fixture.plan,
                    &candidate,
                    Some((&fixture.prior, &fixture.prior_shared)),
                )
                .unwrap();
                dev_tools_installation::recover_versioned_installation_transition(
                    &layout,
                    Some(&fixture.prior_shared),
                    &next,
                    BINARY_LIMIT,
                    |_| Ok(()),
                )
                .unwrap();
            } else {
                fs::remove_file(fixture.plan.paths.bin_dir.join("dev-auth")).unwrap();
            }
            let proof = fixture.proof().unwrap();
            assert!(proof.binary_forward);
            assert_eq!(
                proof.binary_recovery_action(),
                "complete_upgrade_binary_installation"
            );
            let mut changed = false;
            assert!(proof
                .finish_binary_transition(|value| changed |= value)
                .unwrap());
            assert!(changed);
            assert_eq!(
                fs::read(fixture.plan.paths.receipt_path()).unwrap(),
                fixture.expected
            );
            verify_at_read_only(&fixture.plan.paths).unwrap();
            assert!(!fixture
                .proof()
                .unwrap()
                .finish_binary_transition(|_| panic!("retry mutated"))
                .unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upgrade_forward_recovery_preserves_unknown_pointers_and_records_prior_restoration() {
        let fixture = UpgradeReceiptFixture::new(true);
        fixture.make_uncommitted();
        let active_path = fixture.plan.paths.data_root.join("active");
        let active = fs::read_link(&active_path).unwrap();
        fs::remove_file(&active_path).unwrap();
        fs::write(&active_path, b"independent pointer file").unwrap();
        assert!(fixture.proof().is_err());
        assert_eq!(fs::read(&active_path).unwrap(), b"independent pointer file");
        fs::remove_file(&active_path).unwrap();
        symlink(active, &active_path).unwrap();
        let proof = fixture.proof().unwrap();
        let mut changed = false;
        assert!(proof
            .finish_binary_transition(|value| {
                changed |= value;
                if value {
                    fs::write(
                        fixture.plan.paths.receipt_path(),
                        b"late independent receipt",
                    )
                    .unwrap();
                }
            })
            .is_err());
        assert!(changed);
        assert_eq!(
            fs::read_link(&active_path).unwrap(),
            fixture.plan.paths.versioned_binary(&fixture.prior.version)
        );
        assert_eq!(
            dev_tools_installation::read_versioned_installation_receipt(
                &shared_installation_layout(&fixture.plan.paths, InstallMode::UserOnly)
            )
            .unwrap(),
            Some(fixture.prior_shared)
        );
        assert_eq!(
            fs::read(fixture.plan.paths.receipt_path()).unwrap(),
            b"late independent receipt"
        );
        assert!(!fixture
            .plan
            .paths
            .data_root
            .join("installation-transition-v1.json")
            .exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upgrade_receipt_recovery_rejects_unsigned_successor_of_authenticated_prior() {
        let mut fixture = UpgradeReceiptFixture::new(false);
        fixture.prior.source_commit = Some("a".repeat(40));
        fixture.prior.root_generation = Some(1);
        fixture.prior.manifest_generation = Some(1);
        let prior_bytes = serde_json::to_vec_pretty(&fixture.prior).unwrap();
        fs::write(fixture.plan.paths.receipt_path(), &prior_bytes).unwrap();
        assert!(fixture.proof().is_err());
        assert_eq!(
            fs::read(fixture.plan.paths.receipt_path()).unwrap(),
            prior_bytes
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upgrade_receipt_recovery_admits_only_the_retained_inactive_prior() {
        let mut fixture = UpgradeReceiptFixture::new(false);
        // Retention predates deactivation, but current product authority must
        // already have surrendered its transparent launcher claim.
        fixture.prior.transparent_aliases = TRANSPARENT_ALIASES
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(fixture.proof().is_ok());
        let active = serde_json::to_vec_pretty(&fixture.prior).unwrap();
        fs::write(fixture.plan.paths.receipt_path(), &active).unwrap();
        assert!(fixture.proof().is_err());
        assert_eq!(fs::read(fixture.plan.paths.receipt_path()).unwrap(), active);
        fixture.plan.request.mode = InstallMode::Strong;
        assert!(fixture.proof().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upgrade_receipt_recovery_retains_known_settlement_after_a_late_independent_receipt() {
        let fixture = UpgradeReceiptFixture::new(true);
        let proof = fixture.proof().unwrap();
        let mut changed = false;
        assert!(proof
            .finish_binary_transition(|value| {
                changed |= value;
                if value {
                    fs::write(fixture.plan.paths.receipt_path(), b"independent receipt").unwrap();
                }
            })
            .is_err());
        assert!(changed);
        assert!(!fixture
            .plan
            .paths
            .data_root
            .join("installation-transition-v1.json")
            .exists());
        assert_eq!(
            fs::read(fixture.plan.paths.receipt_path()).unwrap(),
            b"independent receipt"
        );
    }

    #[test]
    fn installation_rejects_source_replacement_after_outer_plan_validation() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let git = root.path().join("git");
        let gh = root.path().join("gh");
        for path in [&source, &git, &gh] {
            fs::write(path, b"approved").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (length, sha256) = file_identity(&source).unwrap();
        let authority = dev_tools_installation::ArtifactIdentity { length, sha256 };
        let paths = SetupPaths::user_only(&root.path().join("home"));
        let request = InstallRequest {
            purpose: Default::default(),
            mode: InstallMode::UserOnly,
            version: "0.4.0".into(),
            source_executable: source.clone(),
            native_git: git,
            native_gh: gh,
            activate_transparent_launchers: false,
        };
        // Simulate replacement after the caller validated its immutable plan.
        fs::write(&source, b"replaced").unwrap();
        let error = install_at_with_release(&paths, &request, None, &authority).unwrap_err();
        assert!(error.to_string().contains("fixed installation authority"));
        assert!(!paths.data_root.exists());
        assert!(!paths.bin_dir.exists());
    }

    #[test]
    fn executable_identity_preserves_regular_hardlinked_legacy_sources() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        fs::write(&source, b"abc").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        fs::hard_link(&source, root.path().join("legacy-alias")).unwrap();
        assert_eq!(
            file_identity(&source).unwrap(),
            (3, format!("{:x}", Sha256::digest(b"abc")))
        );
    }

    #[test]
    fn executable_identity_rejects_symlinks_fifo_modes_and_oversize() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        fs::write(&source, b"abc").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.path().join("link");
        symlink(&source, &link).unwrap();
        assert!(file_identity(&link).is_err());
        let fifo = root.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert!(file_identity(&fifo).is_err());
        for mode in [0o644, 0o775, 0o757] {
            fs::set_permissions(&source, fs::Permissions::from_mode(mode)).unwrap();
            assert!(file_identity(&source).is_err(), "accepted mode {mode:o}");
        }
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&source)
            .unwrap()
            .set_len(BINARY_LIMIT + 1)
            .unwrap();
        assert!(file_identity(&source).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux subordinate UID/GID mappings and a native nobody account"]
    fn root_workload_publication_assigns_link_not_target_to_native_account() {
        use super::*;
        if !nix::unistd::Uid::effective().is_root() {
            let arguments = [
                std::ffi::OsString::from("--user"),
                "--map-auto".into(),
                "--map-root-user".into(),
                std::env::current_exe().unwrap().into_os_string(),
                "--exact".into(),
                "setup::tests::root_workload_publication_assigns_link_not_target_to_native_account"
                    .into(),
                "--ignored".into(),
                "--nocapture".into(),
            ];
            let output =
                dev_tools_command::run_bounded_command(&dev_tools_command::BoundedCommand {
                    executable: Path::new("/usr/bin/unshare"),
                    arguments: &arguments,
                    environment: &BTreeMap::new(),
                    cwd: None,
                    timeout: Duration::from_secs(30),
                    output_limit: 16 * 1024,
                })
                .unwrap();
            assert!(
                output.status.success(),
                "stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let executable = root.path().join("root-owned-executable");
        fs::write(&executable, b"non-executed root executable fixture").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let original = fs::metadata(&executable).unwrap();
        let owner = nix::unistd::User::from_name("nobody")
            .unwrap()
            .unwrap()
            .uid
            .as_raw();
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        rustix::fs::chownat(
            rustix::fs::CWD,
            &home,
            Some(rustix::fs::Uid::from_raw(owner)),
            None,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .unwrap();
        reconcile_workload_launchers_at(&home, &executable, &["worker".into()], owner).unwrap();
        let path = home.join(".local/bin/worker");
        let link = fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            link.uid(),
            owner,
            "published workload link has wrong native owner"
        );
        assert_eq!(fs::read_link(&path).unwrap(), executable);
        let target = fs::metadata(&executable).unwrap();
        assert_eq!(
            (target.uid(), target.mode(), target.ino()),
            (original.uid(), original.mode(), original.ino())
        );
        receipt_owned_user_integration_objects(&home, "fixture", owner, InstallMode::UserOnly)
            .unwrap();
        reconcile_workload_launchers_at(&home, &executable, &["worker".into()], owner).unwrap();
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), link.ino());
        rustix::fs::chownat(
            rustix::fs::CWD,
            &path,
            Some(rustix::fs::Uid::ROOT),
            None,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .unwrap();
        assert!(receipt_owned_user_integration_objects(
            &home,
            "fixture",
            owner,
            InstallMode::UserOnly
        )
        .is_err());
        let retained =
            receipt_owned_user_integration_objects(&home, "fixture", owner, InstallMode::Strong)
                .expect("root strong capture preserves a receipted legacy root link");
        assert_eq!(retained[0].identity.as_ref().unwrap().owner_uid, 0);
        assert_eq!(fs::symlink_metadata(&path).unwrap().uid(), 0);
        assert_eq!(fs::metadata(&executable).unwrap().ino(), original.ino());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_guarded_successor_versions_receive_enrolled_launcher_mode() {
        assert_eq!(
            super::privileged_launcher_mode_for_version("0.3.11").unwrap(),
            0o755
        );
        assert_eq!(
            super::privileged_launcher_mode_for_version("0.3.12").unwrap(),
            0o755
        );
        assert_eq!(
            super::privileged_launcher_mode_for_version("0.4.0").unwrap(),
            0o4755
        );
        assert!(super::privileged_launcher_mode_for_version("../0.4.0").is_err());
    }
    #[test]
    fn credential_observation_uses_metadata_without_reading_material() {
        use super::*;
        use crate::diagnostics::CredentialObservation;
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let slot = root.path().join("fixture-slot");
        let owner = nix::unistd::Uid::effective().as_raw();
        assert_eq!(
            observe_credential_file(&slot, owner),
            CredentialObservation::Missing
        );
        fs::write(&slot, b"synthetic encrypted bytes, not a credential").unwrap();
        fs::set_permissions(&slot, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            observe_credential_file(&slot, owner),
            CredentialObservation::Present
        );
        fs::set_permissions(&slot, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            observe_credential_file(&slot, owner),
            CredentialObservation::Unsafe
        );
        fs::remove_file(&slot).unwrap();
        symlink(root.path().join("absent-target"), &slot).unwrap();
        assert_eq!(
            observe_credential_file(&slot, owner),
            CredentialObservation::Unsafe
        );
        fs::remove_file(&slot).unwrap();
        nix::unistd::mkfifo(&slot, nix::sys::stat::Mode::S_IRUSR).unwrap();
        assert_eq!(
            observe_credential_file(&slot, owner),
            CredentialObservation::Unsafe
        );
    }

    #[test]
    fn unavailable_credential_metadata_is_not_reported_as_missing() {
        use super::*;
        use crate::diagnostics::CredentialObservation;
        for error in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::Other,
        ] {
            assert_eq!(
                credential_metadata_error(&std::io::Error::from(error)),
                CredentialObservation::NotObservable
            );
        }
        assert_eq!(
            credential_metadata_error(&std::io::Error::from(std::io::ErrorKind::NotFound)),
            CredentialObservation::Missing
        );
    }
    use super::*;

    fn setup_helper_test_receipt(
        source: &Path,
        version: &str,
        manifest_generation: Option<u64>,
    ) -> InstallReceipt {
        let (executable_length, executable_sha256) = file_identity(source).unwrap();
        InstallReceipt {
            purpose: Default::default(),
            schema: RECEIPT_SCHEMA.into(),
            mode: InstallMode::Strong,
            version: version.into(),
            executable: source.display().to_string(),
            bin_dir: "/usr/local/bin".into(),
            executable_length,
            executable_sha256,
            source_commit: manifest_generation.map(|_| "a".repeat(40)),
            root_generation: manifest_generation.map(|_| 7),
            manifest_generation,
            native_git: "/usr/bin/git".into(),
            native_gh: "/usr/bin/gh".into(),
            product_aliases: PRODUCT_ALIASES.iter().map(ToString::to_string).collect(),
            transparent_aliases: Vec::new(),
            privileged_launcher: Some(PRIVILEGED_LAUNCHER_PATH.into()),
            system_assets: system_asset_digests(),
            previous_release: None,
        }
    }

    fn setup_helper_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, InstallReceipt) {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let source = root.path().join("dev-auth");
        fs::write(&source, b"dev-auth setup helper test executable").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        let helper = root.path().join("dev-auth-setup-helper");
        let sidecar = root.path().join("setup-helper-v1.json");
        let receipt = setup_helper_test_receipt(&source, "0.3.8", Some(19));
        (root, source, helper, sidecar, receipt)
    }

    #[test]
    fn retained_candidate_history_preserves_exact_prior_bytes_and_provenance() {
        let (root, source, _, _, mut prior) = setup_helper_fixture();
        let paths = SetupPaths::user_only(&root.path().join("home"));
        prior.mode = InstallMode::UserOnly;
        prior.executable = paths.versioned_binary(&prior.version).display().to_string();
        prior.bin_dir = paths.bin_dir.display().to_string();
        prior.privileged_launcher = None;
        prior.system_assets.clear();
        prior.source_commit = None;
        prior.root_generation = None;
        prior.manifest_generation = None;
        let mut plan = SetupPlan {
            schema: "dev-auth-setup-plan-v2".into(),
            paths,
            request: InstallRequest {
                purpose: Default::default(),
                mode: InstallMode::UserOnly,
                version: prior.version.clone(),
                source_executable: source,
                native_git: PathBuf::from(&prior.native_git),
                native_gh: PathBuf::from(&prior.native_gh),
                activate_transparent_launchers: false,
            },
            source_length: prior.executable_length,
            source_sha256: prior.executable_sha256.clone(),
            verified_release: None,
        };
        let prior_shared = retained_candidate_shared_receipt(&plan, &prior, None).unwrap();
        assert_eq!(
            retained_candidate_shared_receipt(&plan, &prior, Some((&prior, &prior_shared)))
                .unwrap(),
            prior_shared
        );
        let mut changed = prior.clone();
        changed.executable_sha256 = "d".repeat(64);
        assert!(
            retained_candidate_shared_receipt(&plan, &changed, Some((&prior, &prior_shared)))
                .is_err()
        );
        let mut invented = prior.clone();
        invented.source_commit = Some("e".repeat(40));
        assert!(retained_candidate_shared_receipt(&plan, &invented, None).is_err());
        let mut inconsistent = prior_shared.clone();
        inconsistent.previous_version = Some("0.3.0".into());
        inconsistent.previous_identity = Some(prior_shared.active_identity.clone());
        assert!(
            retained_candidate_shared_receipt(&plan, &prior, Some((&prior, &inconsistent)))
                .is_err()
        );

        plan.request.version = "0.4.0".into();
        plan.source_sha256 = changed.executable_sha256.clone();
        changed.version = plan.request.version.clone();
        changed.executable = plan
            .paths
            .versioned_binary(&changed.version)
            .display()
            .to_string();
        changed.previous_release = Some(retained_release(&prior));
        let next =
            retained_candidate_shared_receipt(&plan, &changed, Some((&prior, &prior_shared)))
                .unwrap();
        assert_eq!(next.active_version, "0.4.0");
        assert_eq!(next.previous_version, Some(prior.version.clone()));
        assert_eq!(
            next.previous_identity,
            Some(prior_shared.active_identity.clone())
        );
        changed.previous_release.as_mut().unwrap().source_commit = Some("f".repeat(40));
        assert!(
            retained_candidate_shared_receipt(&plan, &changed, Some((&prior, &prior_shared)))
                .is_err()
        );
    }

    struct SetupHelperTransitionFixture {
        _root: tempfile::TempDir,
        paths: SetupPaths,
        committed: InstallReceipt,
        next: InstallReceipt,
        shared: dev_tools_installation::VersionedReceipt,
        helper: PathBuf,
        sidecar: PathBuf,
        owner_uid: u32,
        target: String,
    }

    #[derive(Clone, Copy)]
    enum SetupHelperArtifactState {
        HelperOnly,
        SidecarOnly,
        Pair,
    }

    impl SetupHelperTransitionFixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let paths = SetupPaths {
                data_root: root.path().to_path_buf(),
                bin_dir: root.path().join("bin"),
            };
            fs::create_dir(&paths.bin_dir).unwrap();
            let committed_executable = paths.versioned_binary("0.3.7");
            let next_executable = paths.versioned_binary("0.3.8");
            fs::create_dir_all(committed_executable.parent().unwrap()).unwrap();
            fs::create_dir_all(next_executable.parent().unwrap()).unwrap();
            fs::write(&committed_executable, b"committed pre-helper executable").unwrap();
            fs::write(&next_executable, b"interrupted helper-capable executable").unwrap();
            fs::set_permissions(&committed_executable, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&next_executable, fs::Permissions::from_mode(0o755)).unwrap();
            let mut committed = setup_helper_test_receipt(&committed_executable, "0.3.7", Some(18));
            committed.bin_dir = paths.bin_dir.display().to_string();
            let mut next = setup_helper_test_receipt(&next_executable, "0.3.8", Some(19));
            next.bin_dir = paths.bin_dir.display().to_string();
            let shared = dev_tools_installation::VersionedReceipt {
                schema: "dev-tools-versioned-installation-v1".into(),
                product: "dev-auth".into(),
                data_root: paths.data_root.clone(),
                bin_dir: paths.bin_dir.clone(),
                artifact_name: "dev-auth".into(),
                active_version: next.version.clone(),
                active_identity: dev_tools_installation::ArtifactIdentity {
                    length: next.executable_length,
                    sha256: next.executable_sha256.clone(),
                },
                previous_version: Some(committed.version.clone()),
                previous_identity: Some(dev_tools_installation::ArtifactIdentity {
                    length: committed.executable_length,
                    sha256: committed.executable_sha256.clone(),
                }),
                aliases: shared_product_aliases(),
            };
            let helper = paths.data_root.join("dev-auth-setup-helper");
            let sidecar = setup_helper_receipt_path(&paths);
            Self {
                _root: root,
                paths,
                committed,
                next,
                shared,
                helper,
                sidecar,
                owner_uid: nix::unistd::Uid::effective().as_raw(),
                target: crate::release_manifest::target_id().unwrap(),
            }
        }

        fn publish(&self, state: SetupHelperArtifactState) {
            if matches!(
                state,
                SetupHelperArtifactState::HelperOnly | SetupHelperArtifactState::Pair
            ) {
                publish_executable_copy(
                    Path::new(&self.next.executable),
                    &self.helper,
                    self.owner_uid,
                    "test setup helper",
                )
                .unwrap();
            }
            if matches!(
                state,
                SetupHelperArtifactState::SidecarOnly | SetupHelperArtifactState::Pair
            ) {
                write_setup_helper_receipt_at(
                    &self.sidecar,
                    &expected_setup_helper_receipt(&self.helper, &self.next, &self.target),
                    self.owner_uid,
                )
                .unwrap();
            }
        }

        fn interrupted_release(&self) -> SetupHelperReleaseIdentity {
            interrupted_setup_helper_release(&self.paths, &self.committed, &self.shared)
                .unwrap()
                .unwrap()
        }
    }

    fn assert_stale_pre_helper_transition_recovery(state: SetupHelperArtifactState) {
        let fixture = SetupHelperTransitionFixture::new();
        let interrupted = fixture.interrupted_release();
        fixture.publish(state);
        validate_interrupted_setup_helper_artifacts_at(
            &fixture.helper,
            &fixture.sidecar,
            &fixture.paths.receipt_path(),
            &interrupted,
            fixture.owner_uid,
        )
        .unwrap();
        remove_interrupted_setup_helper_artifacts_at(
            &fixture.helper,
            &fixture.sidecar,
            &fixture.paths.receipt_path(),
            &interrupted,
            fixture.owner_uid,
        )
        .unwrap();
        assert!(!fixture.helper.exists());
        assert!(!fixture.sidecar.exists());

        fixture.publish(state);
        reconcile_setup_helper_at(
            Path::new(&fixture.next.executable),
            &fixture.helper,
            &fixture.sidecar,
            &fixture.next,
            &fixture.target,
            fixture.owner_uid,
            SetupHelperReconcileOptions {
                prior_receipt: Some(&fixture.committed),
                allow_current_without_sidecar: true,
            },
        )
        .unwrap();
        verify_setup_helper_at(
            &fixture.helper,
            &fixture.sidecar,
            &fixture.next,
            fixture.owner_uid,
        )
        .unwrap();
    }

    fn assert_first_install_transition_retry(state: SetupHelperArtifactState) {
        let fixture = SetupHelperTransitionFixture::new();
        let mut shared = fixture.shared.clone();
        shared.previous_version = None;
        shared.previous_identity = None;
        fixture.publish(state);
        let interrupted = interrupted_first_install_setup_helper_release(
            &fixture.paths,
            &shared,
            &fixture.next.version,
            fixture.next.executable_length,
            &fixture.next.executable_sha256,
        )
        .unwrap();
        validate_interrupted_setup_helper_artifacts_at(
            &fixture.helper,
            &fixture.sidecar,
            &fixture.paths.receipt_path(),
            &interrupted,
            fixture.owner_uid,
        )
        .unwrap();
        reconcile_setup_helper_at(
            Path::new(&fixture.next.executable),
            &fixture.helper,
            &fixture.sidecar,
            &fixture.next,
            &fixture.target,
            fixture.owner_uid,
            SetupHelperReconcileOptions {
                prior_receipt: None,
                allow_current_without_sidecar: true,
            },
        )
        .unwrap();
        verify_setup_helper_at(
            &fixture.helper,
            &fixture.sidecar,
            &fixture.next,
            fixture.owner_uid,
        )
        .unwrap();
    }

    #[test]
    fn stale_pre_helper_receipt_recovers_helper_only_for_removal_and_exact_retry() {
        assert_stale_pre_helper_transition_recovery(SetupHelperArtifactState::HelperOnly);
    }

    #[test]
    fn stale_pre_helper_receipt_recovers_sidecar_only_for_removal_and_exact_retry() {
        assert_stale_pre_helper_transition_recovery(SetupHelperArtifactState::SidecarOnly);
    }

    #[test]
    fn stale_pre_helper_receipt_recovers_full_pair_for_removal_and_exact_retry() {
        assert_stale_pre_helper_transition_recovery(SetupHelperArtifactState::Pair);
    }

    #[test]
    fn aligned_pre_helper_shared_receipt_does_not_enter_upgrade_recovery() {
        let fixture = SetupHelperTransitionFixture::new();
        fs::remove_file(&fixture.next.executable).unwrap();
        fs::remove_dir(Path::new(&fixture.next.executable).parent().unwrap()).unwrap();
        let previous_executable = fixture.paths.versioned_binary("0.3.6");
        fs::create_dir_all(previous_executable.parent().unwrap()).unwrap();
        fs::write(&previous_executable, b"retained pre-helper executable").unwrap();
        fs::set_permissions(&previous_executable, fs::Permissions::from_mode(0o755)).unwrap();
        let (previous_length, previous_sha256) = file_identity(&previous_executable).unwrap();
        let mut shared = fixture.shared.clone();
        shared.active_version = fixture.committed.version.clone();
        shared.active_identity = dev_tools_installation::ArtifactIdentity {
            length: fixture.committed.executable_length,
            sha256: fixture.committed.executable_sha256.clone(),
        };
        shared.previous_version = Some("0.3.6".into());
        shared.previous_identity = Some(dev_tools_installation::ArtifactIdentity {
            length: previous_length,
            sha256: previous_sha256,
        });

        assert_eq!(fixture.next.version, "0.3.8");
        assert!(!fixture.helper.exists());
        assert!(!fixture.sidecar.exists());
        assert!(
            interrupted_setup_helper_release(&fixture.paths, &fixture.committed, &shared)
                .unwrap()
                .is_none()
        );
        assert!(!fixture.helper.exists());
        assert!(!fixture.sidecar.exists());
        assert!(!Path::new(&fixture.next.executable).exists());
    }

    #[test]
    fn aligned_pre_helper_version_with_mismatched_identity_fails_closed() {
        let fixture = SetupHelperTransitionFixture::new();
        fs::remove_file(&fixture.next.executable).unwrap();
        fs::remove_dir(Path::new(&fixture.next.executable).parent().unwrap()).unwrap();
        let mut shared = fixture.shared.clone();
        shared.active_version = fixture.committed.version.clone();
        shared.active_identity = dev_tools_installation::ArtifactIdentity {
            length: fixture.committed.executable_length + 1,
            sha256: fixture.committed.executable_sha256.clone(),
        };

        let error = interrupted_setup_helper_release(&fixture.paths, &fixture.committed, &shared)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "shared active release disagrees with the committed pre-helper receipt"
        );
        assert!(!fixture.helper.exists());
        assert!(!fixture.sidecar.exists());
        assert!(!Path::new(&fixture.next.executable).exists());
    }

    #[test]
    fn first_helper_install_retries_helper_only_publication() {
        assert_first_install_transition_retry(SetupHelperArtifactState::HelperOnly);
    }

    #[test]
    fn first_helper_install_retries_sidecar_only_publication() {
        assert_first_install_transition_retry(SetupHelperArtifactState::SidecarOnly);
    }

    #[test]
    fn first_helper_install_retries_full_pair_publication() {
        assert_first_install_transition_retry(SetupHelperArtifactState::Pair);
    }

    #[test]
    fn interrupted_helper_removal_preserves_pre_helper_rollback_target() {
        let fixture = SetupHelperTransitionFixture::new();
        fixture.publish(SetupHelperArtifactState::Pair);
        fs::remove_file(&fixture.helper).unwrap();

        let mut installed = fixture.next.clone();
        installed.previous_release = Some(retained_release(&fixture.committed));
        let mut shared = fixture.shared.clone();
        shared.active_version = fixture.committed.version.clone();
        shared.active_identity = dev_tools_installation::ArtifactIdentity {
            length: fixture.committed.executable_length,
            sha256: fixture.committed.executable_sha256.clone(),
        };
        shared.previous_version = Some(installed.version.clone());
        shared.previous_identity = Some(dev_tools_installation::ArtifactIdentity {
            length: installed.executable_length,
            sha256: installed.executable_sha256.clone(),
        });

        let resumed =
            interrupted_setup_helper_rollback_receipt(&fixture.paths, &installed, &shared)
                .unwrap()
                .unwrap();
        assert_eq!(resumed.version, fixture.committed.version);
        assert_eq!(
            resumed.executable_sha256,
            fixture.committed.executable_sha256
        );
        assert_eq!(
            resumed
                .previous_release
                .as_ref()
                .map(|release| &release.version),
            Some(&installed.version)
        );

        let installed_release = SetupHelperReleaseIdentity {
            version: installed.version.clone(),
            executable: PathBuf::from(&installed.executable),
            length: installed.executable_length,
            sha256: installed.executable_sha256.clone(),
        };
        remove_interrupted_setup_helper_artifacts_at(
            &fixture.helper,
            &fixture.sidecar,
            &fixture.paths.receipt_path(),
            &installed_release,
            fixture.owner_uid,
        )
        .unwrap();
        assert!(!fixture.helper.exists());
        assert!(!fixture.sidecar.exists());
    }

    #[test]
    fn current_helper_release_skips_rollback_recovery_before_shared_link_verification() {
        let fixture = SetupHelperTransitionFixture::new();
        let mut installed = fixture.next.clone();
        installed.previous_release = Some(retained_release(&fixture.committed));
        symlink(
            Path::new(&installed.executable),
            fixture.paths.data_root.join("active"),
        )
        .unwrap();

        assert!(
            resume_interrupted_setup_helper_rollback(&fixture.paths, &installed)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn setup_helper_install_verify_repair_and_remove_are_receipt_owned() {
        let (_root, source, helper, sidecar, receipt) = setup_helper_fixture();
        let owner_uid = nix::unistd::Uid::effective().as_raw();
        let target = crate::release_manifest::target_id().unwrap();

        reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .unwrap();
        verify_setup_helper_at(&helper, &sidecar, &receipt, owner_uid).unwrap();
        assert_eq!(fs::read(&helper).unwrap(), fs::read(&source).unwrap());
        let helper_metadata = fs::symlink_metadata(&helper).unwrap();
        assert!(helper_metadata.file_type().is_file());
        assert_eq!(helper_metadata.mode() & 0o777, 0o755);
        assert_eq!(helper_metadata.nlink(), 1);
        assert_eq!(helper_metadata.uid(), owner_uid);
        let sidecar_metadata = fs::symlink_metadata(&sidecar).unwrap();
        assert_eq!(sidecar_metadata.mode() & 0o777, 0o644);
        assert_eq!(sidecar_metadata.nlink(), 1);
        assert_eq!(sidecar_metadata.uid(), owner_uid);
        let sidecar_receipt = read_setup_helper_receipt_at(&sidecar, owner_uid).unwrap();
        assert_eq!(sidecar_receipt.schema, SETUP_HELPER_RECEIPT_SCHEMA);
        assert_eq!(sidecar_receipt.protocol, SETUP_HELPER_PROTOCOL);
        assert_eq!(sidecar_receipt.source_version, receipt.version);
        assert_eq!(sidecar_receipt.source_target, target);
        assert_eq!(sidecar_receipt.source_commit, receipt.source_commit);
        assert_eq!(sidecar_receipt.root_generation, receipt.root_generation);
        assert_eq!(
            sidecar_receipt.manifest_generation,
            receipt.manifest_generation
        );
        assert_eq!(sidecar_receipt.active_executable, receipt.executable);
        assert_eq!(
            sidecar_receipt.active_executable_sha256,
            receipt.executable_sha256
        );

        fs::remove_file(&helper).unwrap();
        reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .unwrap();
        verify_setup_helper_at(&helper, &sidecar, &receipt, owner_uid).unwrap();

        fs::write(&helper, b"tampered helper").unwrap();
        reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .unwrap();
        verify_setup_helper_at(&helper, &sidecar, &receipt, owner_uid).unwrap();

        fs::write(&sidecar, b"tampered sidecar").unwrap();
        assert!(reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .is_err());
        assert_eq!(fs::read(&sidecar).unwrap(), b"tampered sidecar");

        fs::remove_file(&sidecar).unwrap();
        write_setup_helper_receipt_at(
            &sidecar,
            &expected_setup_helper_receipt(&helper, &receipt, &target),
            owner_uid,
        )
        .unwrap();

        remove_setup_helper_at(&helper, &sidecar, &receipt, owner_uid).unwrap();
        assert!(!helper.exists());
        assert!(!sidecar.exists());
    }

    #[test]
    fn setup_helper_refuses_symlinks_and_unprovable_double_tamper() {
        let (root, source, helper, sidecar, receipt) = setup_helper_fixture();
        let owner_uid = nix::unistd::Uid::effective().as_raw();
        let target = crate::release_manifest::target_id().unwrap();
        let outside = root.path().join("outside");
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, &helper).unwrap();
        assert!(reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"outside");

        fs::remove_file(&helper).unwrap();
        reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .unwrap();
        fs::write(&helper, b"tampered helper").unwrap();
        fs::write(&sidecar, b"tampered sidecar").unwrap();
        assert!(reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .is_err());
    }

    #[test]
    fn setup_helper_sidecar_mismatch_is_detected_and_not_overwritten() {
        let (_root, source, helper, sidecar, receipt) = setup_helper_fixture();
        let owner_uid = nix::unistd::Uid::effective().as_raw();
        let target = crate::release_manifest::target_id().unwrap();
        reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&sidecar).unwrap()).unwrap();
        value["source_version"] = serde_json::Value::String("9.9.9".into());
        fs::write(&sidecar, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
        assert!(verify_setup_helper_at(&helper, &sidecar, &receipt, owner_uid).is_err());

        assert!(reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .is_err());
    }

    #[test]
    fn rollback_to_a_pre_helper_release_removes_only_validated_setup_helper_artifacts() {
        let (_root, source, helper, sidecar, receipt) = setup_helper_fixture();
        let owner_uid = nix::unistd::Uid::effective().as_raw();
        let target = crate::release_manifest::target_id().unwrap();
        reconcile_setup_helper_at(
            &source,
            &helper,
            &sidecar,
            &receipt,
            &target,
            owner_uid,
            SetupHelperReconcileOptions::default(),
        )
        .unwrap();

        assert!(release_supports_setup_helper(&receipt));
        let previous = setup_helper_test_receipt(&source, "0.3.7", Some(18));
        assert!(!release_supports_setup_helper(&previous));
        remove_setup_helper_at(&helper, &sidecar, &receipt, owner_uid).unwrap();
        assert!(!helper.exists());
        assert!(!sidecar.exists());
    }

    #[test]
    fn setup_helper_execution_path_rejects_a_writable_ancestor() {
        let root = tempfile::tempdir().unwrap();
        let writable = root.path().join("writable");
        fs::create_dir(&writable).unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        let helper = writable.join("dev-auth-setup-helper");
        fs::write(&helper, b"dev-auth setup helper test executable").unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(validate_root_owned_executable(&helper, "receipt-owned setup helper").is_err());
    }

    #[test]
    fn strong_receipts_are_public_read_only_and_user_receipts_remain_private() {
        assert_eq!(receipt_permissions(InstallMode::Strong), 0o644);
        assert_eq!(receipt_permissions(InstallMode::UserOnly), 0o600);
        assert!(receipt_mode_is_safe(0o644));
        assert!(receipt_mode_is_safe(0o600));
        assert!(!receipt_mode_is_safe(0o664));
        assert!(!receipt_mode_is_safe(0o755));
        assert!(receipt_mode_matches_installation(
            0o600,
            InstallMode::Strong
        ));
        assert!(receipt_mode_matches_installation(
            0o644,
            InstallMode::Strong
        ));
        assert!(receipt_mode_matches_installation(
            0o600,
            InstallMode::UserOnly
        ));
        assert!(!receipt_mode_matches_installation(
            0o644,
            InstallMode::UserOnly
        ));
    }

    #[test]
    fn unprivileged_strong_readiness_uses_the_live_broker_as_credential_proof() {
        assert!(!readiness_requires_private_installation_verification(
            InstallMode::Strong,
            false
        ));
        assert!(readiness_requires_private_installation_verification(
            InstallMode::Strong,
            true
        ));
        assert!(readiness_requires_private_installation_verification(
            InstallMode::UserOnly,
            false
        ));
        assert_eq!(
            strong_runtime_readiness(false, false, false),
            (false, false, Some("run_privileged_setup_plan"))
        );
        assert_eq!(
            strong_runtime_readiness(true, false, false),
            (true, true, None)
        );
        assert_eq!(
            strong_runtime_readiness(false, true, false),
            (false, false, Some("enroll_system_credential"))
        );
        assert_eq!(
            strong_runtime_readiness(false, true, true),
            (true, false, Some("start_system_broker"))
        );
    }

    #[test]
    fn unprivileged_readiness_reports_the_safe_upgrade_for_a_private_legacy_receipt() {
        assert!(legacy_private_strong_receipt_requires_privileged_plan(
            InstallMode::Strong,
            false,
            0o100600
        ));
        assert!(!legacy_private_strong_receipt_requires_privileged_plan(
            InstallMode::Strong,
            true,
            0o100600
        ));
        assert!(!legacy_private_strong_receipt_requires_privileged_plan(
            InstallMode::Strong,
            false,
            0o100644
        ));
        assert!(!legacy_private_strong_receipt_requires_privileged_plan(
            InstallMode::UserOnly,
            false,
            0o100600
        ));
    }

    #[test]
    fn strong_backend_availability_includes_runtime_admission_blockers() {
        let runtime_blocker =
            prerequisite_blocker("cgroup_v2", DiscoveryStatus::Absent, "strong_admission");
        assert!(!strong_backend_available_from_blockers(&[runtime_blocker]));

        let account_manager =
            prerequisite_blocker("systemd_sysusers", DiscoveryStatus::Absent, "strong_setup");
        assert!(!strong_backend_available_from_blockers(&[account_manager]));

        let unrelated_blocker =
            prerequisite_blocker("git", DiscoveryStatus::Absent, "strong_setup");
        assert!(strong_backend_available_from_blockers(&[unrelated_blocker]));
    }

    #[test]
    fn workload_discovery_is_configuration_driven_and_has_no_product_names() {
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
            .unwrap()
            .unwrap();
        let root = tempfile::tempdir_in(&user.dir).unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let launcher = root.path().join("future-agent");
        fs::write(&launcher, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        let git = root.path().join("native-git");
        let gh = root.path().join("native-gh");
        let op = root.path().join("native-op");
        let ssh = root.path().join("native-ssh");
        let ssh_keygen = root.path().join("native-ssh-keygen");
        for program in [&git, &gh, &op, &ssh, &ssh_keygen] {
            fs::write(program, b"#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let policy = root.path().join("policy.toml");
        fs::write(
            &policy,
            format!(
                r#"version = 2
mode = "user_only"
allowed_users = ["{}"]

[programs]
op = "{}"
git = "{}"
gh = "{}"
ssh = "{}"
ssh_keygen = "{}"

[trusted_launchers]
future = "{}"

[github_apps]
[credential_slots]
[authority_caps]
[workspace_caps]
"#,
                user.name,
                op.display(),
                git.display(),
                gh.display(),
                ssh.display(),
                ssh_keygen.display(),
                launcher.display()
            ),
        )
        .unwrap();
        let config = root.path().join("config.toml");
        fs::write(
            &config,
            r#"version = 2

[[workloads]]
name = "future-agent"
launcher = "future"
profile = "unused"
secret_references = []
workspace_roots = []
desktop = { display_name = "Future Agent", terminal = false }

[workloads.sandbox]
mode = "none"
adapters = []
"#,
        )
        .unwrap();

        let empty = discover_setup(InstallMode::UserOnly).unwrap();
        assert!(empty.workload_launchers.is_empty());
        assert!(empty.desktop_entries.is_empty());

        let configured = discover_setup_with_configuration(
            InstallMode::UserOnly,
            Some(&policy),
            &[(user.name.clone(), config)],
        )
        .unwrap();
        assert_eq!(
            configured.workload_launchers[&format!("{}:future-agent", user.name)][0].status,
            DiscoveryStatus::Usable
        );
        assert_eq!(
            configured.programs["git"][0].path,
            git.display().to_string()
        );
        assert_eq!(configured.programs["op"][0].path, op.display().to_string());
        assert_eq!(
            configured.programs["ssh"][0].path,
            ssh.display().to_string()
        );
        assert_eq!(
            configured.desktop_entries[&format!("{}:future-agent", user.name)][0].status,
            DiscoveryStatus::Absent
        );
        assert!(!configured
            .blockers
            .iter()
            .any(|blocker| blocker.component.starts_with("workload_launcher:")));
        assert!(!configured.workload_launchers.contains_key("codex"));
        assert!(!configured.workload_launchers.contains_key("claude"));
    }

    #[test]
    fn v3_readiness_requires_both_private_tool_plane_and_global_transparent_launchers() {
        let mut setup = SetupReport {
            schema: "dev-auth-setup-report-v2".into(),
            mode: InstallMode::UserOnly,
            version: "0.3.0-test".into(),
            executable: "/opt/dev-auth/dev-auth".into(),
            native_git: "/usr/bin/git".into(),
            native_gh: "/usr/bin/gh".into(),
            product_aliases_ready: true,
            transparent_launchers_active: false,
        };
        let integrations = UserIntegrationReport {
            schema: "dev-auth-user-integration-v1".into(),
            workload_launchers_ready: true,
            desktop_entries_ready: true,
        };
        assert_eq!(
            v3_launcher_readiness(&setup, Some(&integrations)),
            (true, false)
        );
        setup.transparent_launchers_active = true;
        assert_eq!(
            v3_launcher_readiness(&setup, Some(&integrations)),
            (true, true)
        );
        assert_eq!(v3_launcher_readiness(&setup, None), (false, true));
    }

    #[test]
    fn full_identity_user_namespace_requires_systemd_257_or_newer() {
        assert_eq!(
            parse_systemd_major_version(b"systemd 257 (257.9)\n"),
            Some(257)
        );
        assert_eq!(parse_systemd_major_version(b"systemd 261\n"), Some(261));
        assert_eq!(parse_systemd_major_version(b"systemd 256\n"), Some(256));
        assert_eq!(parse_systemd_major_version(b"not-systemd 261\n"), None);
        assert_eq!(parse_systemd_major_version(b"systemd future\n"), None);
    }

    #[test]
    fn authenticated_installations_reject_unsigned_and_generation_rollback_updates() {
        let prior = InstallReceipt {
            purpose: Default::default(),
            schema: RECEIPT_SCHEMA.into(),
            mode: InstallMode::UserOnly,
            version: "0.3.0".into(),
            executable: "/opt/dev-auth/0.3.0/dev-auth".into(),
            bin_dir: "/opt/dev-auth/bin".into(),
            executable_length: 10,
            executable_sha256: "a".repeat(64),
            source_commit: Some("b".repeat(40)),
            root_generation: Some(4),
            manifest_generation: Some(10),
            native_git: "/usr/bin/git".into(),
            native_gh: "/usr/bin/gh".into(),
            product_aliases: Vec::new(),
            transparent_aliases: Vec::new(),
            privileged_launcher: None,
            system_assets: BTreeMap::new(),
            previous_release: None,
        };
        let mut request = InstallRequest {
            purpose: Default::default(),
            mode: InstallMode::UserOnly,
            version: "0.3.1".into(),
            source_executable: PathBuf::from("/opt/candidate/dev-auth"),
            native_git: PathBuf::from("/usr/bin/git"),
            native_gh: PathBuf::from("/usr/bin/gh"),
            activate_transparent_launchers: false,
        };
        let mut release = crate::release_manifest::VerifiedDevAuthRelease {
            schema: "dev-auth-verified-release-v1".into(),
            root_path: PathBuf::from("/tmp/root.json"),
            manifest_path: PathBuf::from("/tmp/manifest.json"),
            root_generation: 4,
            manifest_generation: 11,
            version: request.version.clone(),
            source_commit: "c".repeat(40),
            target: "linux-x86_64".into(),
            artifact_path: request.source_executable.clone(),
            artifact_url: "https://example.invalid/dev-auth".into(),
            artifact_length: 10,
            artifact_sha256: "d".repeat(64),
            root_sha256: "e".repeat(64),
            manifest_sha256: "f".repeat(64),
        };

        assert!(
            validate_release_transition(&prior, &request, &release.artifact_sha256, None).is_err()
        );
        release.root_generation = 3;
        assert!(validate_release_transition(
            &prior,
            &request,
            &release.artifact_sha256,
            Some(&release),
        )
        .is_err());
        release.root_generation = 4;
        release.manifest_generation = 9;
        assert!(validate_release_transition(
            &prior,
            &request,
            &release.artifact_sha256,
            Some(&release),
        )
        .is_err());
        release.manifest_generation = 10;
        assert!(validate_release_transition(
            &prior,
            &request,
            &release.artifact_sha256,
            Some(&release),
        )
        .is_err());
        release.manifest_generation = 11;
        assert!(validate_release_transition(
            &prior,
            &request,
            &release.artifact_sha256,
            Some(&release),
        )
        .is_ok());

        request.version = prior.version.clone();
        assert!(
            validate_release_transition(&prior, &request, &prior.executable_sha256, None,).is_ok()
        );
    }

    #[test]
    fn system_asset_receipt_accepts_prior_content_only_for_the_exact_owned_path_set() {
        let mut prior = system_asset_digests();
        let first = prior.values_mut().next().unwrap();
        *first = "0".repeat(64);
        validate_system_asset_receipt_shape(&prior).unwrap();

        let mut missing = prior.clone();
        missing.pop_first();
        assert!(validate_system_asset_receipt_shape(&missing).is_err());

        *prior.values_mut().next().unwrap() = "A".repeat(64);
        assert!(validate_system_asset_receipt_shape(&prior).is_err());
    }

    #[test]
    fn broker_startup_retries_transient_unavailability_before_activation() {
        let probes = std::cell::RefCell::new(std::collections::VecDeque::from([
            crate::broker_protocol::BrokerSessionProbe::Unavailable {
                reason: "broker is loading its protected credential".into(),
            },
            crate::broker_protocol::BrokerSessionProbe::Unavailable {
                reason: "broker is loading policy".into(),
            },
            crate::broker_protocol::BrokerSessionProbe::NoSession,
        ]));
        let pauses = std::cell::Cell::new(0);

        wait_for_system_broker_with(
            || probes.borrow_mut().pop_front().unwrap(),
            || pauses.set(pauses.get() + 1),
        )
        .unwrap();

        assert_eq!(pauses.get(), 2);
        assert!(probes.borrow().is_empty());
    }

    #[test]
    fn system_credential_enrollment_and_rotation_are_explicit() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let tool = root.path().join("systemd-creds");
        fs::write(
            &tool,
            "#!/bin/sh\nset -eu\ntest \"$1\" = encrypt\ntest \"$2\" = --name=op-service-account-token_automation\ntest \"$3\" = -\numask 077\ncat > \"$4\"\n",
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        let destination = root.path().join("credstore/service-token");
        let owner = nix::unistd::Uid::effective().as_raw();
        enroll_system_service_credential_at(&tool, &destination, b"test-service-token\n", owner)
            .unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"test-service-token\n");
        assert_eq!(
            fs::symlink_metadata(&destination).unwrap().mode() & 0o777,
            0o600
        );
        assert!(
            enroll_system_service_credential_at(&tool, &destination, b"replacement\n", owner,)
                .is_err()
        );
        store_system_service_credential_at(
            &tool,
            &destination,
            "automation",
            b"replacement\n",
            owner,
            true,
        )
        .unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"replacement\n");
        assert_eq!(
            fs::symlink_metadata(&destination).unwrap().mode() & 0o777,
            0o600
        );

        fs::remove_file(&destination).unwrap();
        assert!(store_system_service_credential_at(
            &tool,
            &destination,
            "automation",
            b"missing-current\n",
            owner,
            true,
        )
        .is_err());
    }

    #[test]
    fn policy_replacement_is_compare_and_swap_and_never_follows_drift() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let destination = root.path().join("policy.toml");
        fs::write(&destination, b"version = 1\n").unwrap();
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o600)).unwrap();
        let owner = nix::unistd::Uid::effective().as_raw();
        let current = format!("{:x}", Sha256::digest(b"version = 1\n"));
        replace_policy_document(&destination, b"version = 2\n", owner, 0o600, &current).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"version = 2\n");

        assert!(
            replace_policy_document(&destination, b"version = 3\n", owner, 0o600, &current,)
                .is_err()
        );
        assert_eq!(fs::read(&destination).unwrap(), b"version = 2\n");

        let outside = root.path().join("outside");
        fs::write(&outside, b"outside\n").unwrap();
        fs::remove_file(&destination).unwrap();
        std::os::unix::fs::symlink(&outside, &destination).unwrap();
        let outside_digest = format!("{:x}", Sha256::digest(b"outside\n"));
        assert!(replace_policy_document(
            &destination,
            b"replacement\n",
            owner,
            0o600,
            &outside_digest,
        )
        .is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"outside\n");
    }

    #[test]
    fn state_cleanup_is_idempotent_and_never_follows_a_symlink() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let owner = nix::unistd::Uid::effective().as_raw();
        let state = root.path().join("state.toml");
        fs::write(&state, b"version = 2\n").unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            remove_optional_state_file(&state, owner, 0o077, POLICY_LIMIT, "test state").unwrap()
        );
        assert!(
            !remove_optional_state_file(&state, owner, 0o077, POLICY_LIMIT, "test state").unwrap()
        );

        let outside = root.path().join("outside");
        fs::write(&outside, b"preserve").unwrap();
        symlink(&outside, &state).unwrap();
        assert!(
            remove_optional_state_file(&state, owner, 0o077, POLICY_LIMIT, "test state").is_err()
        );
        assert_eq!(fs::read(&outside).unwrap(), b"preserve");
    }

    #[test]
    fn v1_migration_requires_an_explicit_non_widening_v2_resolution() {
        let legacy = crate::parse_config(
            br#"
version = 1

[programs]
op = "/usr/bin/op"
gh = "/usr/bin/gh"
git = "/usr/bin/git"
ssh_add = "/usr/bin/ssh-add"
ssh_keygen = "/usr/bin/ssh-keygen"

[git]
workspace_roots = ["/srv/source"]
author_name = "Automation Agent"
author_email = "automation@example.invalid"
ssh_profile = "automation"

[github]
app_id = 42
private_key_ref = "op://Machine Vault/github-app/private-key"
repository_selection = "selected"
discover_installations = false
permissions = { actions = "read", checks = "read", contents = "write", metadata = "read", pull_requests = "write", statuses = "read" }

[[github.installations]]
owner = "ExampleOrg"
installation_id = 101
repositories = ["api"]

[[ssh_profiles.automation.keys]]
purpose = "authentication"
private_key_ref = "op://Machine Vault/release/ssh-private-key"
fingerprint = "SHA256:5QH+7oUNO/MqyIzx8cLnowDLL1ZieiobwK9fp361KnI"

[[ssh_profiles.automation.keys]]
purpose = "signing"
private_key_ref = "op://Machine Vault/release/signing-private-key"
fingerprint = "SHA256:MAZx0fmOBVsH2stM9hAveivu4wCDmzwJoBJNZlN3g8w"
"#,
        )
        .unwrap();
        let system = crate::policy_v2::parse_system_policy_v2(
            br#"
version = 2
mode = "strong"
allowed_users = ["automation"]

[programs]
op = "/usr/bin/op"
git = "/usr/bin/git"
gh = "/usr/bin/gh"
ssh = "/usr/bin/ssh"
ssh_keygen = "/usr/bin/ssh-keygen"

[trusted_launchers]
agent = "/opt/dev-auth/agent"

[github_apps.automation]
app_id = 42
repository_selection = "selected"
private_key_references = ["op://Machine Vault/github-app/private-key"]

[credential_slots.automation]
users = ["automation"]
authority_caps = ["release"]
secret_references = ["op://Machine Vault/github-app/private-key", "op://Machine Vault/release/ssh-private-key", "op://Machine Vault/release/signing-private-key"]

[authority_caps.release]
github_apps = ["automation"]
owners = ["ExampleOrg"]
repositories = ["api"]
permissions = { actions = "read", checks = "read", contents = "write", metadata = "read", pull_requests = "write", statuses = "read" }
installation_ids = [101]
signing = true
ssh = true
git_identities = [{ name = "Automation Agent", email = "automation@example.invalid" }]
secret_references = ["op://Machine Vault/github-app/private-key", "op://Machine Vault/release/ssh-private-key", "op://Machine Vault/release/signing-private-key"]

[workspace_caps.source]
path = "/srv/source"
access = "read_write"
"#,
        )
        .unwrap();
        let user = crate::policy_v2::parse_user_config_v2(
            br#"
version = 2

[authority_profiles.publish]
cap = "release"
signing = true
signing_key = { private_key_ref = "op://Machine Vault/release/signing-private-key", public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPWR87z4BHtBodJUStB0X7zUDrgyLhM3kQ3Sxo8X4lrY", fingerprint = "SHA256:MAZx0fmOBVsH2stM9hAveivu4wCDmzwJoBJNZlN3g8w" }
ssh = true
ssh_keys = [{ private_key_ref = "op://Machine Vault/release/ssh-private-key", public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPuruylR5Dw9TRBXnt/aS8+Sj1dH3mUEcqFz8iItXZaZ dev-auth-policy-test", fingerprint = "SHA256:5QH+7oUNO/MqyIzx8cLnowDLL1ZieiobwK9fp361KnI" }]
git_identity = { name = "Automation Agent", email = "automation@example.invalid" }
secret_references = ["op://Machine Vault/github-app/private-key", "op://Machine Vault/release/ssh-private-key", "op://Machine Vault/release/signing-private-key"]

[authority_profiles.publish.github]
app_cap = "automation"
private_key_ref = "op://Machine Vault/github-app/private-key"
owners = ["ExampleOrg"]
repositories = ["api"]
permissions = { actions = "read", checks = "read", contents = "write", metadata = "read", pull_requests = "write", statuses = "read" }

[[workloads]]
name = "release-agent"
launcher = "agent"
profile = "publish"
secret_references = []
workspace_roots = [{ cap = "source", path = "/srv/source", access = "read_write" }]

[workloads.sandbox]
mode = "none"
adapters = []
"#,
        )
        .unwrap();
        let resolved = crate::policy_v2::resolve_policy(&system, &user).unwrap();

        validate_v1_migration_resolution(&legacy, &resolved, Path::new("/home/automation"))
            .unwrap();

        let mut widened = resolved.clone();
        widened
            .workloads
            .get_mut("release-agent")
            .unwrap()
            .workspace_roots[0]
            .path = "/srv/unapproved".into();
        assert!(
            validate_v1_migration_resolution(&legacy, &widened, Path::new("/home/automation"))
                .is_err()
        );
    }
}
