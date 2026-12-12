use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{bail, Context, Result};
use clap::{error::ErrorKind, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use dev_tools_product::{BuildInfo, ProductId};
use serde::Serialize;

use crate::adapter::{Adapter, AdapterContext};
use crate::artifacts;
use crate::cargo_intercept;
use crate::cargo_outputs;
use crate::config::{Config, EnvironmentOverrides};
use crate::dispatch::{classify_invocation, is_intercept_name, uv_root_version_request, Dispatch};
use crate::gc::{self, GcOverrides};
use crate::install;
use crate::lease::{ActiveLease, RootLease};
use crate::migrate;
use crate::provenance;
use crate::repository::Repository;
use crate::resources::{self, NativeTool};
use crate::root::RootHandle;
use crate::util::{join_slashed, now_unix, write_json_atomic};

#[derive(Parser, Debug)]
#[command(
    name = "dev-cache",
    version,
    about = "Route disposable development caches safely"
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    #[arg(long, value_enum, global = true)]
    mode: Option<Mode>,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<CommandKind>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    On,
    Off,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CompletionShell {
    Bash,
    Elvish,
    Fish,
    #[value(name = "powershell", alias = "power-shell")]
    PowerShell,
    Zsh,
}

#[derive(Subcommand, Debug)]
enum CommandKind {
    /// Show checkout-independent product build information.
    BuildInfo,
    /// Generate a completion script from the live command definition.
    Completion {
        #[arg(value_enum)]
        shell: CompletionShell,
        /// Write atomically to a file instead of standard output.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Show effective routing state for the current worktree.
    Status {
        /// Include the exhaustive resource, workspace and maintenance audit.
        #[arg(long)]
        full: bool,
    },
    /// Check configuration, root ownership, PATH activation, and adapter tools.
    Doctor,
    /// Summarize space used by each owned cache class.
    Report,
    /// Read bounded resource catalog metadata without scanning cache payloads.
    Inventory(crate::inventory::InventoryArgs),
    /// Print the routed path for an adapter.
    Path {
        #[arg(value_enum)]
        adapter: Adapter,
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Resolve retained Cargo output storage for the current toolchain.
        #[arg(long)]
        final_outputs: bool,
    },
    /// Run a command with one adapter's native cache environment.
    Exec(ExecArgs),
    /// Inspect configuration or initialize an owned cache root.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Plan or apply lease-safe garbage collection.
    Gc(GcArgs),
    /// Experimental, unqualified native build-cache preview or selected prune.
    #[cfg(feature = "experimental-container-cache")]
    ContainerCache(crate::native_cache::NativeCacheArgs),
    /// Manage verified disposable build artifacts.
    Artifacts {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    /// Copy this executable into a user bin directory.
    Install {
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        #[arg(long)]
        activate: bool,
        #[arg(long)]
        intercept_dir: Option<PathBuf>,
    },
    /// Reconcile ownership-checked intercepts for supported installed tools.
    Activate {
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        #[arg(long)]
        intercept_dir: Option<PathBuf>,
    },
    /// Remove only command intercepts owned by dev-cache.
    Deactivate {
        #[arg(long)]
        intercept_dir: Option<PathBuf>,
    },
    /// Remove dev-cache files created by its self-installer.
    Uninstall {
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        #[arg(long)]
        intercept_dir: Option<PathBuf>,
    },
    /// Plan or copy a existing cache into its routed destination.
    Migrate(MigrateArgs),
}

#[derive(Args, Debug)]
struct ExecArgs {
    #[arg(value_enum)]
    adapter: Adapter,
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    program: Vec<OsString>,
}

#[derive(Subcommand, Debug)]
enum ConfigCommand {
    /// Print effective configuration.
    Show,
    /// Validate effective configuration.
    Check,
    /// Claim an empty directory and write configuration.
    InitRoot {
        root: PathBuf,
        #[arg(long)]
        force_config: bool,
    },
    /// Atomically move the configured root on its current filesystem and update configuration.
    RelocateRoot {
        #[arg(value_name = "ROOT")]
        replacement: PathBuf,
    },
}

#[derive(Args, Debug)]
struct GcArgs {
    #[arg(long)]
    apply: bool,
    #[arg(long, hide = true)]
    automatic: bool,
    #[arg(long)]
    max_bytes: Option<u64>,
    #[arg(long)]
    min_free_bytes: Option<u64>,
    #[arg(long)]
    target_free_bytes: Option<u64>,
    #[arg(long)]
    stale_after_days: Option<u64>,
}

#[derive(Subcommand, Debug)]
enum ArtifactCommand {
    /// Copy and verify a file into the BLAKE3 CAS.
    Put { source: PathBuf },
    /// Verify and restore one CAS object.
    Get {
        digest: String,
        destination: PathBuf,
    },
    /// List artifact metadata.
    List,
    /// Verify one artifact or the whole CAS.
    Verify { digest: Option<String> },
    /// Remove one disposable CAS object.
    Remove { digest: String },
}

#[derive(Args, Debug)]
struct MigrateArgs {
    #[arg(value_enum)]
    adapter: Adapter,
    source: PathBuf,
    #[arg(long)]
    repo: Option<PathBuf>,
    /// Select a cache resource when an adapter owns more than one (for example Go modules).
    #[arg(long)]
    resource: Option<String>,
    #[arg(long)]
    apply: bool,
    #[arg(long)]
    remove_source: bool,
}

#[derive(Serialize)]
struct StatusReport {
    enabled: bool,
    configured_root: Option<PathBuf>,
    root_valid: bool,
    platform: Option<String>,
    domain_id: Option<String>,
    physical_root_id: Option<String>,
    worktree: Option<PathBuf>,
    worktree_cache: Option<PathBuf>,
    routing_complete: bool,
    intercept_directory: PathBuf,
    path_entries: Vec<PathBuf>,
    routed_adapters: Vec<String>,
    real_executables: HashMap<String, Option<PathBuf>>,
    adapter_versions: HashMap<String, Option<String>>,
    effective_paths: HashMap<String, Vec<PathBuf>>,
    abstentions: Vec<String>,
    override_reasons: Vec<String>,
    provenance: Option<serde_json::Value>,
    maintenance: Option<gc::MaintenanceStatus>,
    maintenance_scope: &'static str,
}

struct AdapterStatusDetails {
    real_executables: HashMap<String, Option<PathBuf>>,
    adapter_versions: HashMap<String, Option<String>>,
    effective_paths: HashMap<String, Vec<PathBuf>>,
    abstentions: Vec<String>,
    override_reasons: Vec<String>,
    applicable_adapters: HashSet<String>,
}

#[derive(Clone, Debug, Serialize)]
struct AdapterActivationClassification {
    adapter: String,
    state: String,
    enabled: bool,
    installed: bool,
    supported: bool,
    explicit_override: Option<PathBuf>,
    detail: Option<String>,
}

pub fn main_entry(argv0: OsString, args: Vec<OsString>) -> i32 {
    let result = if invoked_as_cargo(&argv0) {
        run_cargo(args)
    } else if invoked_as_rustup(&argv0) {
        run_rustup(args)
    } else if let Some((adapter, command)) = invoked_adapter(&argv0, &args) {
        run_adapter_intercept(adapter, &command, args)
    } else if is_intercept_name(&argv0.to_string_lossy()) {
        run_intercept_passthrough(&argv0, args)
    } else {
        run_cli(argv0, args)
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("dev-cache: {error:#}");
            if error.to_string().contains("busy") {
                12
            } else {
                10
            }
        }
    }
}

fn run_intercept_passthrough(argv0: &OsStr, args: Vec<OsString>) -> Result<i32> {
    let command = Path::new(argv0)
        .file_stem()
        .and_then(|value| value.to_str())
        .context("resolve intercepted command name")?;
    let real = cargo_intercept::resolve_real_command(command, &env::current_exe()?)?;
    cargo_intercept::delegate(&real, &args, &[], None)
}

fn invoked_adapter(argv0: &OsStr, args: &[OsString]) -> Option<(Adapter, String)> {
    let stem = Path::new(argv0)
        .file_stem()?
        .to_string_lossy()
        .to_lowercase();
    let adapter = match classify_invocation(&stem, args) {
        Dispatch::Adapter(adapter) => adapter,
        Dispatch::Delegate => return None,
    };
    Some((adapter, stem))
}

fn invoked_as_rustup(argv0: &OsStr) -> bool {
    Path::new(argv0)
        .file_stem()
        .is_some_and(|stem| stem.to_string_lossy().eq_ignore_ascii_case("rustup"))
}

fn invoked_as_cargo(argv0: &OsStr) -> bool {
    Path::new(argv0)
        .file_stem()
        .is_some_and(|stem| stem.to_string_lossy().eq_ignore_ascii_case("cargo"))
}

fn run_cli(argv0: OsString, args: Vec<OsString>) -> Result<i32> {
    let mut cli = match Cli::try_parse_from(std::iter::once(argv0).chain(args)) {
        Ok(cli) => cli,
        Err(error) => {
            let exit_code = match error.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => 0,
                _ => 2,
            };
            error.print()?;
            return Ok(exit_code);
        }
    };
    let command = cli
        .command
        .take()
        .unwrap_or(CommandKind::Status { full: false });
    match command {
        #[cfg(feature = "experimental-container-cache")]
        CommandKind::ContainerCache(args) => {
            let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let signal = cancelled.clone();
            ctrlc::set_handler(move || {
                signal.store(true, std::sync::atomic::Ordering::Release);
            })
            .context("install native-cache cancellation handler")?;
            let report = crate::native_cache::execute(&args, &cancelled);
            print_value(cli.json, &report)?;
            return Ok(report.exit_code);
        }
        CommandKind::BuildInfo => {
            print_standard_build_info(cli.json)?;
            return Ok(0);
        }
        CommandKind::Completion { shell, output } => {
            if let Some(changed) = generate_completion(shell, output.as_deref())? {
                print_value(
                    cli.json,
                    &serde_json::json!({"completion":output,"changed":changed}),
                )?;
            }
            return Ok(0);
        }
        CommandKind::Config {
            command: ConfigCommand::InitRoot { root, force_config },
        } => return init_root(&cli, &root, force_config),
        CommandKind::Config {
            command: ConfigCommand::RelocateRoot { replacement },
        } => return relocate_root(&cli, &replacement),
        CommandKind::Install {
            bin_dir,
            activate,
            intercept_dir,
        } => {
            let bin_dir = bin_dir.unwrap_or_else(install::default_bin_dir);
            let target = install::install(&bin_dir)?;
            let activation = if activate {
                Some(install::activate(
                    &bin_dir,
                    &intercept_dir.unwrap_or_else(install::default_intercept_dir),
                )?)
            } else {
                None
            };
            print_value(
                cli.json,
                &serde_json::json!({"installed":target,"activation":activation}),
            )?;
            return Ok(0);
        }
        CommandKind::Activate {
            bin_dir,
            intercept_dir,
        } => {
            let result = install::activate(
                &bin_dir.unwrap_or_else(install::default_bin_dir),
                &intercept_dir.unwrap_or_else(install::default_intercept_dir),
            )?;
            print_value(
                cli.json,
                &serde_json::json!({"activated":result.changed,"target":result.target}),
            )?;
            if !cli.json {
                println!(
                    "UPDATE_ALL_RESULT {}",
                    serde_json::json!({
                        "outcome": if result.changed { "updated" } else { "no_op" },
                        "detail": if result.changed {
                            "Reconciled compiler and package-manager intercept files"
                        } else {
                            "Intercept files already match this Dev Cache installation"
                        }
                    })
                );
            }
            return Ok(0);
        }
        CommandKind::Deactivate { intercept_dir } => {
            let changed =
                install::deactivate(&intercept_dir.unwrap_or_else(install::default_intercept_dir))?;
            print_value(cli.json, &serde_json::json!({"deactivated":changed}))?;
            return Ok(0);
        }
        CommandKind::Uninstall {
            bin_dir,
            intercept_dir,
        } => {
            let changed = install::uninstall(
                &bin_dir.unwrap_or_else(install::default_bin_dir),
                &intercept_dir.unwrap_or_else(install::default_intercept_dir),
            )?;
            print_value(cli.json, &serde_json::json!({"uninstalled":changed}))?;
            return Ok(0);
        }
        _ => {}
    }
    let (config, config_path) = effective_config(&cli)?;
    match command {
        CommandKind::Status { full } => {
            print_value(cli.json, &status_report(&config, full)?)?;
            Ok(0)
        }
        CommandKind::Doctor => doctor(&config, config_path.as_deref(), cli.json),
        CommandKind::Report => report(&config, cli.json),
        CommandKind::Inventory(args) => {
            let root = observe_root(&config)?;
            let report = crate::inventory::observe(&root, &config.gc, args)?;
            let exit_code = report.exit_code();
            print_value(cli.json, &report)?;
            Ok(exit_code)
        }
        CommandKind::Path {
            adapter,
            repo,
            final_outputs,
        } => path_command(&config, adapter, repo.as_deref(), final_outputs, cli.json),
        CommandKind::Exec(exec) => exec_command(&config, exec),
        CommandKind::Config {
            command: ConfigCommand::Show,
        } => {
            print_config(&config, cli.json)?;
            Ok(0)
        }
        CommandKind::Config {
            command: ConfigCommand::Check,
        } => {
            config.validate()?;
            print_value(
                cli.json,
                &serde_json::json!({"valid":true,"config":config_path}),
            )?;
            Ok(0)
        }
        CommandKind::Gc(args) => gc_command(&config, args, cli.json),
        CommandKind::Artifacts { command } => artifact_command(&config, command, cli.json),
        CommandKind::Migrate(args) => migrate_command(&config, args, cli.json),
        CommandKind::Config {
            command: ConfigCommand::InitRoot { .. },
        }
        | CommandKind::Config {
            command: ConfigCommand::RelocateRoot { .. },
        }
        | CommandKind::Install { .. }
        | CommandKind::Activate { .. }
        | CommandKind::Deactivate { .. }
        | CommandKind::Uninstall { .. } => bail!("internal command dispatch error"),
        CommandKind::Completion { .. } | CommandKind::BuildInfo => {
            bail!("internal command dispatch error")
        }
        #[cfg(feature = "experimental-container-cache")]
        CommandKind::ContainerCache(_) => bail!("internal command dispatch error"),
    }
}

fn print_standard_build_info(json: bool) -> Result<()> {
    // Product-owned observational extension; shared/signed schemas are unchanged.
    #[derive(Serialize)]
    struct DevCacheBuildInfo {
        #[serde(flatten)]
        common: BuildInfo,
        native_container_cache: &'static str,
    }
    let info = BuildInfo::from_build_values(
        ProductId::parse("dev-cache")?,
        env!("CARGO_PKG_VERSION"),
        option_env!("DEV_TOOLS_GIT_COMMIT"),
        option_env!("DEV_TOOLS_GIT_DIRTY"),
        option_env!("DEV_TOOLS_BUILD_TARGET"),
        option_env!("DEV_TOOLS_BUILD_PROFILE"),
        option_env!("DEV_TOOLS_BUILD_UNIX"),
    )?;
    print_value(
        json,
        &DevCacheBuildInfo {
            common: info,
            native_container_cache: if cfg!(feature = "experimental-container-cache") {
                "experimental-unqualified"
            } else {
                "disabled"
            },
        },
    )
}

fn generate_completion(shell: CompletionShell, output: Option<&Path>) -> Result<Option<bool>> {
    let shell = match shell {
        CompletionShell::Bash => dev_tools_completion::Shell::Bash,
        CompletionShell::Elvish => dev_tools_completion::Shell::Elvish,
        CompletionShell::Fish => dev_tools_completion::Shell::Fish,
        CompletionShell::PowerShell => dev_tools_completion::Shell::PowerShell,
        CompletionShell::Zsh => dev_tools_completion::Shell::Zsh,
    };
    let payload = dev_tools_completion::render(shell, Cli::command(), "dev-cache")?;
    if let Some(path) = output {
        if fs::read(path).ok().as_deref() == Some(payload.as_slice()) {
            return Ok(Some(false));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temporary = path.with_extension(format!("dev-cache-partial-{}", std::process::id()));
        fs::write(&temporary, payload)?;
        fs::rename(&temporary, path)?;
        Ok(Some(true))
    } else {
        use std::io::Write;
        std::io::stdout().write_all(&payload)?;
        Ok(None)
    }
}

fn effective_config(cli: &Cli) -> Result<(Config, Option<PathBuf>)> {
    let (config, path) = Config::load(cli.config.as_deref())?;
    let config = config.with_environment(EnvironmentOverrides {
        root: cli.root.clone(),
        mode: cli.mode.map(|mode| matches!(mode, Mode::On)),
        real_cargo: None,
    })?;
    Ok((config, path))
}

fn init_root(cli: &Cli, root_path: &Path, force_config: bool) -> Result<i32> {
    let root = RootHandle::initialize(root_path)?;
    let path = cli
        .config
        .clone()
        .unwrap_or_else(crate::config::default_config_path);
    if path.exists() {
        let existing = Config::parse(&fs::read_to_string(&path)?)?;
        let existing_root = existing
            .root
            .as_deref()
            .map(crate::util::path_from_home)
            .and_then(|configured| crate::util::canonicalize(&configured).ok());
        if existing_root.as_deref() == Some(root.root.as_path()) {
            print_value(
                cli.json,
                &serde_json::json!({"initialized":false,"root":root.root,"root_id":root.marker.root_id,"domain_id":root.domain_id,"config":path}),
            )?;
            return Ok(0);
        }
        if !force_config {
            bail!(
                "configuration already exists with a different root: {}; use --force-config to replace it",
                path.display()
            );
        }
    }
    let config = Config {
        root: Some(root.root.clone()),
        ..Config::default()
    };
    config.write_atomic(&path)?;
    print_value(
        cli.json,
        &serde_json::json!({"initialized":true,"root":root.root,"root_id":root.marker.root_id,"domain_id":root.domain_id,"config":path}),
    )?;
    Ok(0)
}

fn relocate_root(cli: &Cli, replacement: &Path) -> Result<i32> {
    let (mut config, _loaded_path) = effective_config(cli)?;
    let current = config
        .root
        .as_deref()
        .context("routing root is not configured")?;
    let root = RootHandle::open(current)?;
    let lease = RootLease::exclusive(&root)?;
    let relocated = root.relocate(replacement)?;
    config.version = 2;
    config.root = Some(relocated.root.clone());
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(crate::config::default_config_path);
    if let Err(error) = config.write_atomic(&config_path) {
        bail!(
            "cache root moved to {}, but configuration update failed: {error:#}; rerun with DEV_CACHE_ROOT set to the new path",
            relocated.root.display()
        );
    }
    drop(lease);
    print_value(
        cli.json,
        &serde_json::json!({"relocated":true,"root":relocated.root,"domain_id":relocated.domain_id,"config":config_path}),
    )?;
    Ok(0)
}

/// Open the root for use. A completely full volume refuses even the writability
/// probe, and only a collection can end that, so collect once and try again.
fn open_root(config: &Config) -> Result<RootHandle> {
    let error = match prepare_root(config) {
        Err(error) if crate::util::is_storage_full(&error) && config.maintenance.automatic => error,
        result => return result,
    };
    match observe_root(config).and_then(|root| run_automatic_gc(&root, config, true)) {
        Ok(Some(report)) if report.free_after > 0 => prepare_root(config),
        Ok(Some(report)) => {
            let reason = report.failures.first().map_or_else(
                || "no idle cache is left to clear".to_owned(),
                |failure| format!("{}: {}", failure.path.display(), failure.error),
            );
            Err(error.context(format!("the cache volume is full and {reason}")))
        }
        Ok(None) => {
            Err(error.context("the cache volume is full and another collection is running"))
        }
        Err(failed) => Err(error.context(format!(
            "the cache volume is full and collection failed: {failed:#}"
        ))),
    }
}

fn prepare_root(config: &Config) -> Result<RootHandle> {
    if !config.enabled {
        bail!("routing is disabled");
    }
    RootHandle::open(
        config
            .root
            .as_deref()
            .context("routing root is not configured")?,
    )
}

fn observe_root(config: &Config) -> Result<RootHandle> {
    if !config.enabled {
        bail!("routing is disabled");
    }
    RootHandle::observe(
        config
            .root
            .as_deref()
            .context("routing root is not configured")?,
    )
}

fn status_report(config: &Config, full: bool) -> Result<StatusReport> {
    let intercept = install::default_intercept_dir();
    if !config.enabled {
        return Ok(StatusReport {
            enabled: false,
            configured_root: config.root.clone(),
            root_valid: false,
            platform: None,
            domain_id: None,
            physical_root_id: None,
            worktree: None,
            worktree_cache: None,
            routing_complete: false,
            intercept_directory: intercept,
            path_entries: env::var_os("PATH")
                .map(|path| env::split_paths(&path).collect())
                .unwrap_or_default(),
            routed_adapters: Vec::new(),
            real_executables: HashMap::new(),
            adapter_versions: HashMap::new(),
            effective_paths: HashMap::new(),
            abstentions: vec!["routing disabled".to_owned()],
            override_reasons: vec!["routing disabled".to_owned()],
            provenance: provenance::process_report(),
            maintenance: None,
            maintenance_scope: "not_observed",
        });
    }
    let root = observe_root(config)?;
    let mut probes = NativeProbes::diagnostic();
    let mut activation = install::activation_audit(&intercept);
    let classifications = classify_activation(config, &mut activation, &mut probes);
    let maintenance = full.then(|| gc::maintenance_status(&root)).transpose()?;
    status_report_observed(
        config,
        &root,
        &activation,
        &classifications,
        maintenance,
        &mut probes,
    )
}

fn status_report_observed(
    config: &Config,
    root: &RootHandle,
    activation: &install::ActivationAudit,
    classifications: &[AdapterActivationClassification],
    maintenance: Option<gc::MaintenanceStatus>,
    probes: &mut NativeProbes,
) -> Result<StatusReport> {
    let intercept = install::default_intercept_dir();
    let repository = Repository::discover(&env::current_dir()?, root)?;
    let details = status_adapter_details(config, root, repository.as_ref(), probes)?;
    let routed_adapters = enabled_adapter_names(config)
        .into_iter()
        .filter(|name| {
            name == "temp"
                || (details.applicable_adapters.contains(name)
                    && activation.adapter_routed(name)
                    && classifications.iter().any(|classification| {
                        classification.adapter == *name && classification.state == "eligible"
                    })
                    && !activation.entrypoints.iter().any(|entry| {
                        entry.adapters.contains(name)
                            && entry
                                .classifications
                                .contains(&"explicit_override".to_owned())
                    })
                    && !details
                        .override_reasons
                        .iter()
                        .any(|reason| reason.starts_with(&format!("{name}:"))))
        })
        .collect();
    Ok(StatusReport {
        enabled: true,
        configured_root: config.root.clone(),
        root_valid: true,
        platform: Some(root.platform.clone()),
        domain_id: Some(root.domain_id.clone()),
        physical_root_id: Some(root.marker.root_id.clone()),
        worktree: repository.as_ref().map(|repo| repo.worktree.clone()),
        worktree_cache: repository.map(|repo| repo.cache_dir),
        routing_complete: activation.healthy(),
        intercept_directory: intercept,
        path_entries: env::var_os("PATH")
            .map(|path| env::split_paths(&path).collect())
            .unwrap_or_default(),
        routed_adapters,
        real_executables: details.real_executables,
        adapter_versions: details.adapter_versions,
        effective_paths: details.effective_paths,
        abstentions: details.abstentions,
        override_reasons: details.override_reasons,
        provenance: provenance::process_report(),
        maintenance_scope: if maintenance.is_some() {
            "full"
        } else {
            "not_observed"
        },
        maintenance,
    })
}

fn status_adapter_details(
    config: &Config,
    root: &RootHandle,
    repository: Option<&Repository>,
    probes: &mut NativeProbes,
) -> Result<AdapterStatusDetails> {
    let mut real_executables = HashMap::new();
    let mut adapter_versions = HashMap::new();
    let mut effective_paths = HashMap::new();
    let mut abstentions = Vec::new();
    let mut override_reasons = Vec::new();
    let mut applicable_adapters = HashSet::new();
    let mut cargo_build_dir_capable = None;
    let current_dir = env::current_dir()?;
    let inherited: HashMap<String, String> = env::vars().collect();
    for adapter in [
        Adapter::Cargo,
        Adapter::Sccache,
        Adapter::Go,
        Adapter::Npm,
        Adapter::Pnpm,
        Adapter::Uv,
        Adapter::Pip,
        Adapter::Ccache,
        Adapter::Zig,
        Adapter::Meson,
        Adapter::Bun,
        Adapter::Yarn,
        Adapter::Temp,
    ] {
        let name = format!("{adapter:?}").to_lowercase();
        if !adapter_enabled(config, adapter) {
            abstentions.push(format!("{name}: disabled by configuration"));
            continue;
        }
        if let Some(program) = adapter.default_program() {
            let intercept = install::intercept_target(&install::default_intercept_dir(), program);
            let real = if adapter == Adapter::Cargo {
                config
                    .cargo
                    .real_path
                    .clone()
                    .filter(|path| path.is_file())
                    .or_else(|| cargo_intercept::resolve_real_command(program, &intercept).ok())
            } else {
                cargo_intercept::resolve_real_command(program, &intercept).ok()
            };
            if real.is_none() {
                abstentions.push(format!("{name}: executable not found"));
            }
            let version = real.as_ref().and_then(|program| {
                let stdout = if adapter == Adapter::Cargo {
                    // Diagnostics must not ask a Rustup proxy to install a toolchain.
                    // Reuse this bounded observation only for this same invocation context.
                    let stdout = cargo_intercept::cargo_version_stdout(program, &[], None).ok()?;
                    cargo_build_dir_capable =
                        cargo_intercept::supports_build_dir_version(&stdout).ok();
                    Cow::Owned(stdout)
                } else {
                    probes.stdout(program, adapter.version_args())?
                };
                let text = String::from_utf8_lossy(&stdout);
                text.lines()
                    .next()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
            });
            adapter_versions.insert(name.clone(), version);
            let applicable = real
                .as_deref()
                .is_some_and(|real| probes.supports_default_adapter(adapter, real));
            if applicable {
                applicable_adapters.insert(name.clone());
            } else if real.is_some() {
                abstentions.push(format!(
                    "{name}: installed version is unsupported or ambiguous"
                ));
            }
            real_executables.insert(name.clone(), real);
        }
        if adapter.default_program().is_some() && !applicable_adapters.contains(&name) {
            effective_paths.insert(name, Vec::new());
            continue;
        }
        if let Some(repository) = repository {
            let context = AdapterContext {
                worktree_cache: repository.cache_dir.clone(),
                shared_cache: root.shared(),
                domain_id: root.domain_id.clone(),
                inherited: inherited.clone(),
            };
            let defaults = adapter.environment(&AdapterContext {
                worktree_cache: repository.cache_dir.clone(),
                shared_cache: root.shared(),
                domain_id: root.domain_id.clone(),
                inherited: HashMap::new(),
            });
            let inherited_defaults = adapter.environment(&context);
            for variable in defaults.keys() {
                if !inherited_defaults.contains_key(variable) && inherited.contains_key(variable) {
                    override_reasons.push(format!(
                        "{name}:{variable}: inherited native environment override"
                    ));
                }
            }
            let filtered = if let Some(real) = real_executables
                .get(&name)
                .and_then(|program| program.as_deref())
            {
                filtered_adapter_values(
                    adapter,
                    &context,
                    real,
                    adapter.default_program().unwrap_or_default(),
                    &[],
                    &current_dir,
                    probes,
                )
            } else {
                inherited_defaults.clone()
            };
            for variable in inherited_defaults.keys() {
                if !filtered.contains_key(variable) {
                    override_reasons.push(format!(
                        "{name}:{variable}: persistent native configuration or adapter applicability"
                    ));
                }
            }
            let mut paths = filtered
                .values()
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .collect::<Vec<_>>();
            paths.sort();
            paths.dedup();
            effective_paths.insert(name, paths);
        }
    }
    let native_layout = [
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_BUILD_DIR",
    ]
    .iter()
    .any(|name| {
        env::var_os(name).is_some()
            && !(config.cargo.final_outputs && provenance::inherited_is_managed(&inherited, name))
    });
    if native_layout {
        let reason = "cargo: inherited explicit build or target directory".to_owned();
        abstentions.push(reason.clone());
        override_reasons.push(reason);
    }
    if config.cargo.enabled && config.cargo.final_outputs {
        if let Some(real) = real_executables
            .get("cargo")
            .and_then(|real| real.as_deref())
        {
            let args = [OsString::from("build")];
            let result = match cargo_build_dir_capable {
                Some(true) => cargo_outputs::target_dir(
                    root,
                    &cargo_outputs::Invocation {
                        real,
                        prefix: Vec::new(),
                        args: &args,
                    },
                    &current_dir,
                ),
                Some(false) => Err(anyhow::anyhow!("Cargo 1.91 or newer is required")),
                None => Err(anyhow::anyhow!("Cargo version unavailable or unrecognized")),
            };
            match result {
                Ok(path) => effective_paths
                    .entry("cargo".to_owned())
                    .or_default()
                    .push(path),
                Err(error) => {
                    let reason =
                        format!("cargo: retained final-output routing unavailable: {error:#}");
                    abstentions.push(reason.clone());
                    override_reasons.push(reason);
                }
            }
        }
    }
    override_reasons.sort();
    override_reasons.dedup();
    Ok(AdapterStatusDetails {
        real_executables,
        adapter_versions,
        effective_paths,
        abstentions,
        override_reasons,
        applicable_adapters,
    })
}

fn doctor(config: &Config, config_path: Option<&Path>, json: bool) -> Result<i32> {
    let mut checks = Vec::new();
    let config_ok = config.validate().is_ok();
    checks.push(serde_json::json!({"name":"config","ok":config_ok,"path":config_path}));
    let mut maintenance_ok = true;
    let mut observed_root = None;
    let mut observed_maintenance = None;
    let mut root_error = None;
    let (root_check, root_ok) = if config.enabled {
        match observe_root(config) {
            Ok(root) => {
                let maintenance = gc::maintenance_status(&root)?;
                maintenance_ok = maintenance.catalog_issues.is_empty()
                    && maintenance.repository_issues.is_empty()
                    && maintenance.trash_backlog == 0
                    && maintenance.last_automatic_error.is_none()
                    && maintenance.last_automatic.as_ref().is_none_or(|last| {
                        last.get("error").is_none()
                            && last
                                .get("complete")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(true)
                    });
                checks.push(serde_json::json!({
                    "name":"maintenance",
                    "ok":maintenance_ok,
                    "status":maintenance,
                }));
                let check = serde_json::json!({"name":"root","ok":true,"path":root.root});
                observed_maintenance = Some(maintenance);
                observed_root = Some(root);
                (check, true)
            }
            Err(error) => {
                root_error = Some(format!("{error:#}"));
                (
                    serde_json::json!({"name":"root","ok":false,"error":root_error}),
                    false,
                )
            }
        }
    } else {
        (
            serde_json::json!({"name":"root","ok":true,"disabled":true}),
            true,
        )
    };
    checks.push(root_check);
    let mut probes = NativeProbes::diagnostic();
    let mut activation = install::activation_audit(&install::default_intercept_dir());
    let classifications = classify_activation(config, &mut activation, &mut probes);
    let activation_ok = !config.enabled || activation.healthy();
    checks.push(serde_json::json!({
        "name":"intercept-path",
        "ok":!config.enabled || activation.path_state == "active",
        "state":activation.path_state,
        "occurrences":activation.path_occurrences,
    }));
    checks.push(serde_json::json!({
        "name":"entrypoint-activation",
        "ok":activation_ok,
        "mandatory_failures":activation.entrypoints.iter().filter(|entry| entry.mandatory && !entry.ok).count(),
    }));
    let status_result = if let Some(root) = observed_root.as_ref() {
        status_report_observed(
            config,
            root,
            &activation,
            &classifications,
            observed_maintenance,
            &mut probes,
        )
    } else if !config.enabled {
        status_report(config, false)
    } else {
        Err(anyhow::anyhow!(
            root_error.unwrap_or_else(|| "root observation failed".to_owned())
        ))
    };
    let (status, status_ok) = match status_result {
        Ok(report) => (serde_json::to_value(report).unwrap_or_default(), true),
        Err(error) => (serde_json::json!({"error":format!("{error:#}")}), false),
    };
    checks.push(serde_json::json!({"name":"status-report","ok":status_ok}));
    print_value(
        json,
        &serde_json::json!({
            "checks":checks,
            "activation":activation,
            "adapter_classifications":classifications,
            "status":status,
        }),
    )?;
    Ok(
        if config_ok && root_ok && activation_ok && status_ok && maintenance_ok {
            0
        } else {
            1
        },
    )
}

fn classify_activation(
    config: &Config,
    audit: &mut install::ActivationAudit,
    probes: &mut NativeProbes,
) -> Vec<AdapterActivationClassification> {
    let adapters = [
        Adapter::Cargo,
        Adapter::Sccache,
        Adapter::Go,
        Adapter::Npm,
        Adapter::Pnpm,
        Adapter::Uv,
        Adapter::Pip,
        Adapter::Ccache,
        Adapter::Zig,
        Adapter::Meson,
        Adapter::Bun,
        Adapter::Yarn,
    ];
    let mut classifications = Vec::new();
    for adapter in adapters {
        let name = format!("{adapter:?}").to_lowercase();
        let enabled = config.enabled && adapter_enabled(config, adapter);
        let real = audit
            .entrypoints
            .iter()
            .find(|entry| entry.command == adapter.default_program().unwrap_or_default())
            .and_then(|entry| entry.real_executable.as_deref());
        let installed = real.is_some();
        let supported = real.is_some_and(|real| probes.supports_default_adapter(adapter, real));
        let explicit_override = match adapter {
            Adapter::Cargo => config.cargo.real_path.clone(),
            _ => None,
        };
        let override_valid = explicit_override.as_ref().is_none_or(|path| path.is_file());
        let (state, detail) = if !enabled {
            (
                "intentional_abstention",
                Some("adapter is disabled by configuration".to_owned()),
            )
        } else if explicit_override.is_some() && !override_valid {
            (
                "invalid_override",
                Some("the explicit real executable does not exist".to_owned()),
            )
        } else if !installed {
            (
                "absent",
                Some("default executable is not installed".to_owned()),
            )
        } else if !supported {
            (
                "unsupported_version",
                Some("installed version is unsupported or ambiguous".to_owned()),
            )
        } else if explicit_override.is_some() {
            (
                "explicit_override",
                Some("routing uses an explicit real executable".to_owned()),
            )
        } else {
            ("eligible", None)
        };
        classifications.push(AdapterActivationClassification {
            adapter: name,
            state: state.to_owned(),
            enabled,
            installed,
            supported,
            explicit_override,
            detail,
        });
    }

    for entry in &mut audit.entrypoints {
        let relevant: Vec<&AdapterActivationClassification> = classifications
            .iter()
            .filter(|classification| entry.adapters.contains(&classification.adapter))
            .collect();
        entry.classifications = relevant
            .iter()
            .map(|classification| classification.state.clone())
            .collect();
        entry.classifications.sort();
        entry.classifications.dedup();
        if matches!(
            entry.state.as_str(),
            "stale_intercept"
                | "stale_intercept_precedence"
                | "duplicate_intercept_path"
                | "unowned_intercept"
                | "recursive"
        ) {
            entry.mandatory = true;
            entry.ok = false;
            continue;
        }
        if entry.command == "rustup" {
            if let Some(override_path) = env::var_os("DEV_CACHE_REAL_RUSTUP").map(PathBuf::from) {
                entry.classifications.push("explicit_override".to_owned());
                if !override_path.is_file() {
                    entry.state = "invalid_override".to_owned();
                    entry.detail = Some("DEV_CACHE_REAL_RUSTUP does not name a file".to_owned());
                    entry.mandatory = true;
                    entry.ok = false;
                    continue;
                }
            }
        }
        if relevant
            .iter()
            .any(|classification| classification.state == "invalid_override")
        {
            entry.state = "invalid_override".to_owned();
            entry.mandatory = entry.installed;
            entry.ok = !entry.mandatory;
            continue;
        }
        let eligible = relevant.iter().any(|classification| {
            matches!(
                classification.state.as_str(),
                "eligible" | "explicit_override"
            )
        });
        if entry.installed && !eligible {
            let classification = relevant
                .iter()
                .find(|classification| classification.state == "unsupported_version")
                .or_else(|| {
                    relevant
                        .iter()
                        .find(|classification| classification.state == "intentional_abstention")
                })
                .map(|classification| classification.state.as_str())
                .unwrap_or("intentional_abstention");
            entry.state = classification.to_owned();
            entry.mandatory = false;
            entry.ok = true;
        } else {
            entry.mandatory = entry.installed && eligible;
            if !entry.mandatory && entry.state == "absent" {
                entry.ok = true;
            }
        }
    }
    classifications
}

fn enabled_adapter_names(config: &Config) -> Vec<String> {
    [
        Adapter::Cargo,
        Adapter::Sccache,
        Adapter::Go,
        Adapter::Npm,
        Adapter::Pnpm,
        Adapter::Uv,
        Adapter::Pip,
        Adapter::Ccache,
        Adapter::Zig,
        Adapter::Meson,
        Adapter::Bun,
        Adapter::Yarn,
    ]
    .into_iter()
    .filter(|adapter| adapter_enabled(config, *adapter))
    .map(|adapter| format!("{adapter:?}").to_lowercase())
    .collect()
}

fn report(config: &Config, json: bool) -> Result<i32> {
    let root = observe_root(config)?;
    let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let signal = cancelled.clone();
    ctrlc::set_handler(move || {
        signal.store(true, std::sync::atomic::Ordering::Release);
    })
    .context("install report cancellation handler")?;
    let free_bytes = fs2::available_space(&root.root).ok();
    let mut progress = crate::space::Progress::default();
    let started = std::time::Instant::now();
    let mut observation = crate::space::observe(&root, &cancelled, |entries| {
        if progress.due(started.elapsed()) {
            crate::space::write_progress(&mut std::io::stderr().lock(), entries);
        }
    });
    if free_bytes.is_none() && observation.complete {
        observation.fail("free-space-unavailable");
    }
    let exit_code = if observation.cancelled {
        130
    } else if observation.complete {
        0
    } else {
        1
    };
    let report = serde_json::json!({
        "root": root.root,
        "platform": root.platform,
        "free_bytes": free_bytes,
        "bytes": observation.bytes,
        "repos_bytes": observation.repos_bytes,
        "shared_bytes": observation.shared_bytes,
        "artifacts_bytes": observation.artifacts_bytes,
        "other_bytes": observation.other_bytes,
        "retained_outputs_bytes": observation.retained_outputs_bytes,
        "complete": observation.complete,
        "cancelled": observation.cancelled,
        "error_kind": observation.error_kind,
        "entries_observed": observation.entries_observed,
        "files_observed": observation.files_observed,
        "links_skipped": observation.links_skipped,
        "measurement": "live-apparent-bytes",
    });
    print_value(json, &report)?;
    Ok(exit_code)
}

fn path_command(
    config: &Config,
    adapter: Adapter,
    repo_path: Option<&Path>,
    final_outputs: bool,
    json: bool,
) -> Result<i32> {
    let root = observe_root(config)?;
    let path = if final_outputs {
        if adapter != Adapter::Cargo || !config.cargo.final_outputs {
            bail!("retained paths require Cargo and cargo.final_outputs=true");
        }
        let real = cargo_intercept::resolve_real_cargo(config, &env::current_exe()?)?;
        let args = [OsString::from("build")];
        let cwd = crate::util::canonicalize(
            &repo_path
                .map(Path::to_path_buf)
                .unwrap_or(env::current_dir()?),
        )?;
        if !cargo_intercept::cargo_build_dir_capability(&real, &args, Some(&cwd))? {
            bail!("retained Cargo output routing requires Cargo 1.91 or newer");
        }
        cargo_outputs::target_dir(
            &root,
            &cargo_outputs::Invocation {
                real: &real,
                prefix: Vec::new(),
                args: &args,
            },
            &cwd,
        )?
    } else {
        adapter_path(&root, adapter, repo_path)?
    };
    if json {
        print_value(true, &serde_json::json!({"adapter":adapter,"path":path}))?;
    } else {
        println!("{}", path.display());
    }
    Ok(0)
}

fn adapter_path(root: &RootHandle, adapter: Adapter, repo_path: Option<&Path>) -> Result<PathBuf> {
    let repository = if matches!(adapter, Adapter::Cargo | Adapter::Temp) {
        Some(
            Repository::discover(repo_path.unwrap_or(&env::current_dir()?), root)?
                .context("resolve workspace scope")?,
        )
    } else {
        None
    };
    Ok(match adapter {
        Adapter::Cargo => {
            let workspace = repository.context("Cargo adapter requires workspace context")?;
            join_slashed(&root.shared(), "cargo/intermediate")
                .join(
                    workspace
                        .cache_dir
                        .file_name()
                        .context("workspace cache path has no identity component")?,
                )
                .join("{workspace-path-hash}")
        }
        Adapter::Temp => join_slashed(
            &repository
                .context("temp adapter requires repository context")?
                .cache_dir,
            "temp/generic",
        ),
        Adapter::Sccache => root.shared().join("sccache"),
        Adapter::Go => root.shared().join("go-build"),
        Adapter::Npm => root.shared().join("npm"),
        Adapter::Pnpm => root.shared().join("pnpm-store"),
        Adapter::Uv => root.shared().join("uv"),
        Adapter::Pip => root.shared().join("pip"),
        Adapter::Ccache => root.shared().join("ccache"),
        Adapter::Zig => root.shared().join("zig"),
        Adapter::Meson => join_slashed(&root.shared(), "meson/packages"),
        Adapter::Bun => join_slashed(&root.shared(), "bun/install"),
        Adapter::Yarn => join_slashed(&root.shared(), "yarn/classic"),
    })
}

fn exec_command(config: &Config, args: ExecArgs) -> Result<i32> {
    ensure_adapter_enabled(config, args.adapter)?;
    let (program, program_args) = args.program.split_first().context("missing program")?;
    if args.adapter == Adapter::Cargo && config.cargo.final_outputs {
        if !Path::new(program)
            .file_stem()
            .is_some_and(|stem| stem.to_string_lossy().eq_ignore_ascii_case("cargo"))
        {
            bail!("retained Cargo output routing requires an explicit cargo command");
        }
        let real = if Path::new(program).is_absolute() {
            PathBuf::from(program)
        } else {
            cargo_intercept::resolve_real_cargo(config, &env::current_exe()?)?
        };
        let informational =
            cargo_intercept::is_help_request(program_args.iter().map(|arg| arg.to_string_lossy()))
                || cargo_intercept::is_version_request(program_args);
        let invocation = cargo_outputs::Invocation {
            real: &real,
            prefix: Vec::new(),
            args: program_args,
        };
        let supported = if needs_final_discovery(config, &invocation, informational)? {
            cargo_intercept::cargo_build_dir_capability(&real, program_args, None)?
        } else {
            !informational && cargo_intercept::cargo_supports_build_dir(&real, program_args)
        };
        let routing = cargo_routing(config, program_args, informational, supported, &invocation)?;
        let code = delegate_cargo(&real, program_args, &routing, None)?;
        finish_cargo_routing(routing, config);
        return Ok(code);
    }
    let root = open_root(config)?;
    let repository = Repository::discover(&env::current_dir()?, &root)?
        .context("resolve current workspace scope")?;
    maybe_automatic_gc(&root, config, true);
    let mut setup_lease = RootLease::shared(&root, &format!("exec:{:?}", args.adapter))?;
    let (mut environment, mut resource_ids) =
        adapter_environment(&root, &mut setup_lease, &repository, args.adapter)?;
    if args.adapter == Adapter::Cargo && config.sccache.enabled {
        let (sccache_environment, sccache_resources) =
            adapter_environment(&root, &mut setup_lease, &repository, Adapter::Sccache)?;
        environment.extend(sccache_environment);
        resource_ids.extend(sccache_resources);
        if let Some(size) = &config.sccache.cache_size {
            environment
                .entry("SCCACHE_CACHE_SIZE".to_owned())
                .or_insert_with(|| size.clone());
        }
    }
    let (program, program_args) = args.program.split_first().context("missing program")?;
    let resolved_program = if args.adapter == Adapter::Cargo
        && Path::new(program)
            .file_stem()
            .is_some_and(|stem| stem.to_string_lossy().eq_ignore_ascii_case("cargo"))
    {
        cargo_intercept::resolve_real_cargo(config, &env::current_exe()?)?.into_os_string()
    } else {
        program.clone()
    };
    if resource_ids.is_empty() {
        drop(setup_lease);
        return cargo_intercept::delegate(Path::new(&resolved_program), program_args, &[], None);
    }
    let active_lease = setup_lease.into_active(&resource_ids)?;
    let status = Command::new(&resolved_program)
        .args(program_args)
        .envs(environment)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("run {}", Path::new(&resolved_program).display()))?;
    let code = status.code().unwrap_or(1);
    resources::complete(&root, &resource_ids)?;
    drop(active_lease);
    maybe_automatic_gc(&root, config, false);
    Ok(code)
}

fn adapter_environment(
    root: &RootHandle,
    lease: &mut RootLease,
    repository: &Repository,
    adapter: Adapter,
) -> Result<(HashMap<String, String>, Vec<String>)> {
    let values = adapter_values(root, repository, adapter);
    let resources = prepare_adapter_environment(
        root,
        lease,
        repository,
        adapter,
        &values,
        &NativeTool::default(),
        &BTreeSet::new(),
    )?;
    Ok((values, resources))
}

fn adapter_values(
    root: &RootHandle,
    repository: &Repository,
    adapter: Adapter,
) -> HashMap<String, String> {
    let inherited = env::vars().collect();
    let context = AdapterContext {
        worktree_cache: repository.cache_dir.clone(),
        shared_cache: root.shared(),
        domain_id: root.domain_id.clone(),
        inherited,
    };
    let mut values = adapter.environment(&context);
    provenance::attach(
        &context.inherited,
        &mut values,
        &format!("{adapter:?}").to_lowercase(),
    );
    values
}

fn prepare_adapter_environment(
    root: &RootHandle,
    lease: &mut RootLease,
    repository: &Repository,
    adapter: Adapter,
    values: &HashMap<String, String>,
    native: &NativeTool,
    hazards: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let routed_paths: Vec<PathBuf> = values
        .iter()
        .filter(|(name, _)| name.as_str() != provenance::ENV_NAME)
        .map(|(_, value)| PathBuf::from(value))
        .filter(|path| path.is_absolute())
        .collect();
    // From here until the command ends, collection leaves these entries alone.
    lease.hold(
        resources::routed_ids(root, values)?
            .iter()
            .chain([&repository.identity]),
    )?;
    repository.touch(root)?;
    let mut native = native.clone();
    if values.contains_key("SCCACHE_DIR") {
        for name in ["SCCACHE_SERVER_PORT", "SCCACHE_SERVER_UDS"] {
            // An address the user chose is not routed, but collection needs it.
            if let Some(value) = values.get(name).cloned().or_else(|| env::var(name).ok()) {
                native.environment.insert(name.to_owned(), value);
            }
        }
    }
    let resource_ids = resources::register_routed(root, adapter, values, &native, hazards)?;
    for path in &routed_paths {
        if path.to_string_lossy().contains("{workspace-path-hash}") {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
        } else {
            fs::create_dir_all(path)?;
        }
    }
    Ok(resource_ids)
}

fn gc_command(config: &Config, args: GcArgs, json: bool) -> Result<i32> {
    if args.automatic && !config.enabled {
        return Ok(0);
    }
    let root = if args.apply || args.automatic {
        match prepare_root(config) {
            // Too full even for the writability probe, which this pass can end.
            Err(error) if crate::util::is_storage_full(&error) => observe_root(config)?,
            root => root?,
        }
    } else {
        observe_root(config)?
    };
    if args.automatic {
        if !config.maintenance.automatic {
            return Ok(0);
        }
        let pressure = gc::pressure_needed(&root, &config.gc)?;
        let Some(report) = run_automatic_gc(&root, config, pressure)? else {
            if json {
                print_value(
                    true,
                    &serde_json::json!({"complete":true,"deferred":"another collection or root-wide operation"}),
                )?;
            }
            return Ok(0);
        };
        if json {
            print_value(true, &report)?;
        }
        return Ok(if report.complete { 0 } else { 1 });
    }
    let overrides = GcOverrides {
        max_bytes: args.max_bytes,
        min_free_bytes: args.min_free_bytes,
        target_free_bytes: args.target_free_bytes,
        stale_after_days: args.stale_after_days,
        max_actions: None,
    };
    let started = std::time::Instant::now();
    let mut progress = crate::space::Progress::default();
    let report = gc::collect_with_progress(
        &root,
        &config.gc,
        config.artifacts.stale_after_days,
        &overrides,
        args.apply,
        |entries| {
            if progress.due(started.elapsed()) {
                crate::space::write_gc_progress(&mut std::io::stderr().lock(), entries);
            }
        },
    )?;
    let complete = report.complete;
    print_value(json, &report)?;
    Ok(if args.apply && !complete { 1 } else { 0 })
}

fn artifact_command(config: &Config, command: ArtifactCommand, json: bool) -> Result<i32> {
    if !config.artifacts.enabled {
        bail!("artifact CAS is disabled");
    }
    let root = open_root(config)?;
    match command {
        ArtifactCommand::Put { source } => print_value(json, &artifacts::put(&root, &source)?)?,
        ArtifactCommand::Get {
            digest,
            destination,
        } => print_value(json, &artifacts::get(&root, &digest, &destination)?)?,
        ArtifactCommand::List => print_value(json, &artifacts::list(&root)?)?,
        ArtifactCommand::Verify { digest } => {
            print_value(json, &artifacts::verify(&root, digest.as_deref())?)?
        }
        ArtifactCommand::Remove { digest } => {
            artifacts::remove(&root, &digest)?;
            print_value(json, &serde_json::json!({"removed":digest}))?;
        }
    }
    Ok(0)
}

fn migrate_command(config: &Config, args: MigrateArgs, json: bool) -> Result<i32> {
    let root = if args.apply {
        open_root(config)?
    } else {
        observe_root(config)?
    };
    let repository = if matches!(args.adapter, Adapter::Temp) {
        Repository::discover(args.repo.as_deref().unwrap_or(&env::current_dir()?), &root)?
    } else {
        None
    };
    let report = migrate::migrate_resource(
        &root,
        repository.as_ref(),
        args.adapter,
        args.resource.as_deref(),
        &args.source,
        args.apply,
        args.remove_source,
    )?;
    print_value(json, &report)?;
    Ok(0)
}

fn run_adapter_intercept(adapter: Adapter, command: &str, args: Vec<OsString>) -> Result<i32> {
    let (config, _) = Config::load(None)?;
    let current_exe = env::current_exe()?;
    let real = cargo_intercept::resolve_real_command(command, &current_exe)?;
    let help = cargo_intercept::is_help_request(args.iter().map(|arg| arg.to_string_lossy()));
    let informational = help
        || cargo_intercept::is_version_request(&args)
        || (command == "uv" && uv_root_version_request(&args));
    if informational || !config.enabled {
        let help_status = if config.enabled {
            format!("{command} routing configured; no cache paths opened for help/version")
        } else {
            "routing disabled".to_owned()
        };
        let prefix = help.then(|| cargo_help_prefix(&help_status));
        return cargo_intercept::delegate(&real, &args, &[], prefix.as_deref());
    }
    let compiler_intercept = matches!(command, "cc" | "c++" | "gcc" | "g++" | "clang" | "clang++");
    if compiler_intercept && env::var_os("CCACHE_DISABLE").is_some() {
        return cargo_intercept::delegate(&real, &args, &[], None);
    }
    let mut probes = NativeProbes::Uncached;
    if adapter == Adapter::Meson && !meson_version_at_least(&real, command, &mut probes) {
        return cargo_intercept::delegate(&real, &args, &[], None);
    }
    if adapter == Adapter::Bun && !probes.version_at_least(&real, &["--version"], (1, 0)) {
        return cargo_intercept::delegate(&real, &args, &[], None);
    }
    if !adapter_enabled(&config, adapter) {
        return cargo_intercept::delegate(&real, &args, &[], None);
    }
    let current_dir = env::current_dir()?;
    let preview_context = AdapterContext {
        worktree_cache: preview_root().join("workspace"),
        shared_cache: preview_root().join("cache"),
        domain_id: "preview".to_owned(),
        inherited: env::vars().collect(),
    };
    let preview = filtered_adapter_values(
        adapter,
        &preview_context,
        &real,
        command,
        &args,
        &current_dir,
        &mut probes,
    );
    if preview.is_empty() {
        if compiler_intercept {
            let ccache = cargo_intercept::resolve_real_command("ccache", &current_exe)?;
            let mut delegated = Vec::with_capacity(args.len() + 1);
            delegated.push(real.into_os_string());
            delegated.extend(args);
            return cargo_intercept::delegate(&ccache, &delegated, &[], None);
        }
        return cargo_intercept::delegate(&real, &args, &[], None);
    }
    let root = match open_root(&config) {
        Ok(root) => root,
        Err(error) if is_read_only_root_failure(&error) => {
            return delegate_without_cache(&real, &args, compiler_intercept);
        }
        Err(error) => return Err(error),
    };
    let workspace = match Repository::discover(&current_dir, &root)
        .and_then(|workspace| workspace.context("resolve current workspace scope"))
    {
        Ok(workspace) => workspace,
        Err(error) if is_read_only_root_failure(&error) => {
            return delegate_without_cache(&real, &args, compiler_intercept);
        }
        Err(error) => return Err(error),
    };
    // Compiler aliases and cache launchers run once per compilation, not once
    // per build. Outer routed tools and explicit GC own full-root maintenance.
    let automatic_maintenance = !matches!(adapter, Adapter::Ccache | Adapter::Sccache);
    if automatic_maintenance {
        maybe_automatic_gc(&root, &config, true);
    }
    let mut setup_lease = match RootLease::shared(&root, &format!("intercept:{command}")) {
        Ok(lease) => lease,
        Err(error) if is_read_only_root_failure(&error) => {
            return delegate_without_cache(&real, &args, compiler_intercept);
        }
        Err(error) => return Err(error),
    };
    let context = AdapterContext {
        worktree_cache: workspace.cache_dir.clone(),
        shared_cache: root.shared(),
        domain_id: root.domain_id.clone(),
        inherited: env::vars().collect(),
    };
    let mut environment = filtered_adapter_values(
        adapter,
        &context,
        &real,
        command,
        &args,
        &current_dir,
        &mut probes,
    );
    provenance::attach(
        &context.inherited,
        &mut environment,
        &format!("{adapter:?}").to_lowercase(),
    );
    let native = native_tool(&real, command, &args, adapter);
    let hazards = adapter_hazards(adapter, &args, &current_dir);
    let resource_ids = match prepare_adapter_environment(
        &root,
        &mut setup_lease,
        &workspace,
        adapter,
        &environment,
        &native,
        &hazards,
    ) {
        Ok(resources) => resources,
        Err(error) if is_read_only_root_failure(&error) => {
            return delegate_without_cache(&real, &args, compiler_intercept);
        }
        Err(error) => return Err(error),
    };
    if resource_ids.is_empty() {
        // Auxiliary settings (for example a server port) are not a routed
        // resource. Native overrides must retain the entire original environment.
        drop(setup_lease);
        return cargo_intercept::delegate(&real, &args, &[], None);
    }
    let active_lease = match setup_lease.into_active(&resource_ids) {
        Ok(lease) => lease,
        Err(error) if is_read_only_root_failure(&error) => {
            return delegate_without_cache(&real, &args, compiler_intercept);
        }
        Err(error) => return Err(error),
    };
    let routed: Vec<(String, String)> = environment.into_iter().collect();
    let code = if compiler_intercept {
        let ccache = cargo_intercept::resolve_real_command("ccache", &current_exe)?;
        let mut delegated = Vec::with_capacity(args.len() + 1);
        delegated.push(real.into_os_string());
        delegated.extend(args);
        cargo_intercept::delegate(&ccache, &delegated, &routed, None)?
    } else {
        cargo_intercept::delegate(&real, &args, &routed, None)?
    };
    if let Err(error) = resources::complete(&root, &resource_ids) {
        if is_read_only_root_failure(&error) {
            if !compiler_intercept {
                eprintln!("dev-cache: cache root became read-only after the tool ran; its exit status is preserved");
            }
        } else {
            return Err(error);
        }
    }
    drop(active_lease);
    if automatic_maintenance {
        maybe_automatic_gc(&root, &config, false);
    }
    Ok(code)
}

fn is_read_only_root_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io| io.kind() == io::ErrorKind::ReadOnlyFilesystem)
    })
}

fn delegate_without_cache(real: &Path, args: &[OsString], compiler_intercept: bool) -> Result<i32> {
    if !compiler_intercept {
        eprintln!(
            "dev-cache: cache root is read-only; running the original tool without cache routing"
        );
    }
    let remove = managed_cargo_removals(&[]);
    cargo_intercept::delegate_with_removals(real, args, &[], &remove, None)
}

fn preview_root() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\dev-cache-preview")
    } else {
        PathBuf::from("/dev-cache-preview")
    }
}

fn filtered_adapter_values(
    adapter: Adapter,
    context: &AdapterContext,
    real: &Path,
    command: &str,
    args: &[OsString],
    current_dir: &Path,
    probes: &mut NativeProbes,
) -> HashMap<String, String> {
    let mut environment = adapter.environment(context);
    if adapter == Adapter::Uv && !probes.version_at_least(real, &["--version"], (0, 7)) {
        environment.remove("UV_PYTHON_CACHE_DIR");
    }
    if adapter == Adapter::Yarn && !yarn_is_classic(real, command, args, probes) {
        environment.remove("YARN_CACHE_FOLDER");
    }
    apply_native_cli_overrides(adapter, command, args, &mut environment);
    apply_persistent_overrides(adapter, real, current_dir, &mut environment, probes);
    environment
}

fn apply_persistent_overrides(
    adapter: Adapter,
    real: &Path,
    current_dir: &Path,
    environment: &mut HashMap<String, String>,
    probes: &mut NativeProbes,
) {
    match adapter {
        Adapter::Go => {
            let goenv = probes.stdout(real, &["env", "GOENV"]).and_then(|stdout| {
                std::str::from_utf8(&stdout)
                    .ok()
                    .map(|value| PathBuf::from(value.trim()))
            });
            if let Some(contents) = goenv
                .filter(|path| path.is_file())
                .and_then(|path| fs::read_to_string(path).ok())
            {
                for (key, variable) in [
                    ("GOCACHE", "GOCACHE"),
                    ("GOMODCACHE", "GOMODCACHE"),
                    ("GOTMPDIR", "GOTMPDIR"),
                ] {
                    if config_line_present(&contents, key) {
                        environment.remove(variable);
                    }
                }
            }
        }
        Adapter::Npm | Adapter::Pnpm => {
            for path in ancestor_config_files(current_dir, ".npmrc")
                .into_iter()
                .chain(ancestor_config_files(current_dir, "pnpm-workspace.yaml"))
                .chain(std::iter::once(crate::config::home_dir().join(".npmrc")))
                .chain(std::iter::once(
                    crate::config::home_dir().join(".config/pnpm/rc"),
                ))
            {
                let Ok(contents) = fs::read_to_string(path) else {
                    continue;
                };
                if config_line_present(&contents, "cache") {
                    environment.remove("npm_config_cache");
                    environment.remove("pnpm_config_cache_dir");
                }
                if config_line_present(&contents, "store-dir")
                    || config_line_present(&contents, "store_dir")
                    || config_line_present(&contents, "use-running-store-server")
                    || config_line_present(&contents, "use-store-server")
                {
                    environment.remove("pnpm_config_store_dir");
                }
            }
        }
        Adapter::Pip => {
            let candidates = [
                env::var_os("PIP_CONFIG_FILE").map(PathBuf::from),
                Some(crate::config::home_dir().join(".config/pip/pip.conf")),
                Some(crate::config::home_dir().join(".pip/pip.conf")),
                env::var_os("VIRTUAL_ENV").map(|path| PathBuf::from(path).join("pip.conf")),
                env::var_os("APPDATA").map(|path| PathBuf::from(path).join("pip/pip.ini")),
            ];
            if candidates.into_iter().flatten().any(|path| {
                fs::read_to_string(path)
                    .ok()
                    .is_some_and(|contents| config_line_present(&contents, "cache-dir"))
            }) {
                environment.remove("PIP_CACHE_DIR");
            }
        }
        Adapter::Uv => {
            let mut candidates = Vec::new();
            for ancestor in current_dir.ancestors() {
                candidates.push((ancestor.join("uv.toml"), false));
                candidates.push((ancestor.join("pyproject.toml"), true));
            }
            candidates.push((crate::config::home_dir().join(".config/uv/uv.toml"), false));
            let configured = candidates.into_iter().any(|(path, pyproject)| {
                let Ok(contents) = fs::read_to_string(path) else {
                    return false;
                };
                let Ok(value) = toml::from_str::<toml::Value>(&contents) else {
                    return true;
                };
                let table = if pyproject {
                    value
                        .get("tool")
                        .and_then(|tool| tool.get("uv"))
                        .and_then(toml::Value::as_table)
                } else {
                    value.as_table()
                };
                table.is_some_and(|table| table.contains_key("cache-dir"))
            });
            if configured {
                environment.remove("UV_CACHE_DIR");
            }
        }
        Adapter::Ccache => {
            let path = env::var_os("CCACHE_CONFIGPATH")
                .map(PathBuf::from)
                .unwrap_or_else(|| crate::config::home_dir().join(".config/ccache/ccache.conf"));
            if let Ok(contents) = fs::read_to_string(path) {
                if config_line_present(&contents, "cache_dir") {
                    environment.remove("CCACHE_DIR");
                }
                if config_line_present(&contents, "temporary_dir") {
                    environment.remove("CCACHE_TEMPDIR");
                }
            }
        }
        Adapter::Sccache if sccache_remote_or_disabled() || sccache_config_is_ambiguous() => {
            environment.remove("SCCACHE_DIR");
        }
        Adapter::Bun => {
            if env::var_os("BUN_INSTALL_GLOBAL_STORE").is_some() {
                environment.remove("BUN_INSTALL_CACHE_DIR");
            }
            let configured = ancestor_config_files(current_dir, "bunfig.toml")
                .into_iter()
                .chain(std::iter::once(
                    crate::config::home_dir().join(".bunfig.toml"),
                ))
                .any(|path| match fs::read_to_string(&path) {
                    Ok(contents) => toml::from_str::<toml::Value>(&contents)
                        .map(|value| toml_contains_normalized_key(&value, "globalstore"))
                        .unwrap_or(true),
                    Err(_) => path.exists(),
                });
            if configured {
                environment.remove("BUN_INSTALL_CACHE_DIR");
            }
        }
        Adapter::Yarn => {
            let configured = ancestor_config_files(current_dir, ".yarnrc")
                .into_iter()
                .chain(ancestor_config_files(current_dir, ".yarnrc.yml"))
                .chain(std::iter::once(crate::config::home_dir().join(".yarnrc")))
                .chain(std::iter::once(
                    crate::config::home_dir().join(".yarnrc.yml"),
                ))
                .filter_map(|path| fs::read_to_string(path).ok())
                .any(|contents| {
                    config_line_present(&contents, "cache-folder")
                        || config_line_present(&contents, "cacheFolder")
                        || config_line_present(&contents, "enableGlobalCache")
                });
            if configured {
                environment.remove("YARN_CACHE_FOLDER");
            }
        }
        _ => {}
    }
}

fn toml_contains_normalized_key(value: &toml::Value, desired: &str) -> bool {
    match value {
        toml::Value::Table(table) => table.iter().any(|(key, child)| {
            key.to_ascii_lowercase().replace(['-', '_', ' '], "") == desired
                || toml_contains_normalized_key(child, desired)
        }),
        toml::Value::Array(values) => values
            .iter()
            .any(|child| toml_contains_normalized_key(child, desired)),
        _ => false,
    }
}

fn sccache_remote_or_disabled() -> bool {
    [
        "SCCACHE_BUCKET",
        "SCCACHE_ENDPOINT",
        "SCCACHE_REDIS",
        "SCCACHE_MEMCACHED",
        "SCCACHE_GCS_BUCKET",
        "SCCACHE_AZURE_CONNECTION_STRING",
        "SCCACHE_DISABLE",
    ]
    .iter()
    .any(|name| env::var_os(name).is_some())
}

fn sccache_config_is_ambiguous() -> bool {
    let path = env::var_os("SCCACHE_CONF")
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::config::home_dir().join(".config/sccache/config"));
    let Ok(contents) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(value) = toml::from_str::<toml::Value>(&contents) else {
        return true;
    };
    value
        .get("cache")
        .and_then(toml::Value::as_table)
        .is_some_and(|cache| cache.keys().any(|key| key != "disk"))
}

fn ancestor_config_files(start: &Path, name: &str) -> Vec<PathBuf> {
    start
        .ancestors()
        .map(|ancestor| ancestor.join(name))
        .collect()
}

fn config_line_present(contents: &str, key: &str) -> bool {
    contents.lines().any(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            return false;
        }
        line.split_once(['=', ':'])
            .is_some_and(|(candidate, _)| candidate.trim().eq_ignore_ascii_case(key))
    })
}

enum NativeProbes {
    // One read-only report, with unchanged inherited environment and cwd.
    // Keep the executed path, not an inode or canonical alias: argv[0] can
    // affect behavior. Contextual probes such as Cargo capability stay separate.
    Diagnostic(HashMap<(OsString, Vec<OsString>), io::Result<Output>>),
    Uncached,
}

impl NativeProbes {
    fn diagnostic() -> Self {
        Self::Diagnostic(HashMap::new())
    }

    fn stdout(&mut self, program: &Path, args: &[impl AsRef<OsStr>]) -> Option<Cow<'_, [u8]>> {
        let Self::Diagnostic(results) = self else {
            return Command::new(program)
                .args(args)
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| Cow::Owned(output.stdout));
        };
        let key = (
            program.as_os_str().to_os_string(),
            args.iter().map(|arg| arg.as_ref().to_os_string()).collect(),
        );
        results
            .entry(key)
            // Retain failures too. Display and applicability interpret the
            // same observation independently, including their UTF-8 policy.
            .or_insert_with_key(|(program, args)| Command::new(program).args(args).output())
            .as_ref()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| Cow::Borrowed(output.stdout.as_slice()))
    }

    fn version(&mut self, program: &Path, args: &[impl AsRef<OsStr>]) -> Option<(u64, u64)> {
        let stdout = self.stdout(program, args)?;
        parse_program_version(std::str::from_utf8(&stdout).ok()?)
    }

    fn version_at_least(
        &mut self,
        program: &Path,
        args: &[impl AsRef<OsStr>],
        required: (u64, u64),
    ) -> bool {
        self.version(program, args)
            .is_some_and(|version| version >= required)
    }

    fn supports_default_adapter(&mut self, adapter: Adapter, program: &Path) -> bool {
        let args = adapter.version_args();
        match adapter {
            Adapter::Meson => self.version_at_least(program, args, (1, 3)),
            Adapter::Bun => self.version_at_least(program, args, (1, 0)),
            Adapter::Yarn => self
                .version(program, args)
                .is_some_and(|(major, _)| major < 2),
            _ => true,
        }
    }
}

fn meson_version_at_least(program: &Path, command: &str, probes: &mut NativeProbes) -> bool {
    let args = if command.starts_with("python") {
        &["-m", "mesonbuild.mesonmain", "--version"][..]
    } else {
        &["--version"][..]
    };
    probes.version_at_least(program, args, (1, 3))
}

fn yarn_is_classic(
    program: &Path,
    command: &str,
    args: &[OsString],
    probes: &mut NativeProbes,
) -> bool {
    let version = if command == "corepack" {
        let Some(manager) = args.first() else {
            return false;
        };
        probes.version(program, &[manager.as_os_str(), OsStr::new("--version")])
    } else {
        probes.version(program, &["--version"])
    };
    version.is_some_and(|(major, _)| major < 2)
}

fn parse_program_version(output: &str) -> Option<(u64, u64)> {
    output.split_whitespace().find_map(|token| {
        let token = token.trim_start_matches(|character: char| !character.is_ascii_digit());
        let mut parts = token.split('.');
        Some((
            parts.next()?.parse::<u64>().ok()?,
            parts.next()?.parse::<u64>().ok()?,
        ))
    })
}

fn apply_native_cli_overrides(
    adapter: Adapter,
    command: &str,
    args: &[OsString],
    environment: &mut HashMap<String, String>,
) {
    let (command, args) = nested_command(command, args);
    let has = |names: &[&str]| {
        args.iter()
            .take_while(|arg| *arg != OsStr::new("--"))
            .any(|arg| {
                let arg = arg.to_string_lossy();
                names
                    .iter()
                    .any(|name| arg == *name || arg.starts_with(&format!("{name}=")))
            })
    };
    match adapter {
        Adapter::Npm if has(&["--cache"]) => {
            environment.remove("npm_config_cache");
        }
        Adapter::Pnpm => {
            if command == "pnpx"
                || args.first().is_some_and(|arg| arg == "dlx")
                || has(&["--use-running-store-server", "--use-store-server"])
            {
                environment.remove("pnpm_config_store_dir");
            }
            if has(&["--store-dir"]) {
                environment.remove("pnpm_config_store_dir");
            }
            if has(&["--cache-dir"]) {
                environment.remove("pnpm_config_cache_dir");
            }
        }
        Adapter::Uv => {
            if has(&["--no-cache"]) {
                environment.remove("UV_CACHE_DIR");
                environment.remove("UV_PYTHON_CACHE_DIR");
            } else if has(&["--cache-dir"]) {
                environment.remove("UV_CACHE_DIR");
            }
        }
        Adapter::Pip => {
            if has(&["--no-cache-dir", "--cache-dir"]) {
                environment.remove("PIP_CACHE_DIR");
            }
        }
        Adapter::Ccache if command == "ccache" && has(&["--set-config", "-o"]) => {
            environment.remove("CCACHE_DIR");
            environment.remove("CCACHE_TEMPDIR");
        }
        Adapter::Zig => {
            if has(&["--global-cache-dir"]) {
                environment.remove("ZIG_GLOBAL_CACHE_DIR");
            }
            if has(&["--cache-dir"]) {
                environment.remove("ZIG_LOCAL_CACHE_DIR");
            }
        }
        Adapter::Bun => {
            if has(&["--global", "-g"]) {
                environment.remove("BUN_INSTALL_CACHE_DIR");
            }
        }
        Adapter::Yarn if has(&["--cache-folder"]) => {
            environment.remove("YARN_CACHE_FOLDER");
        }
        _ => {}
    }
}

fn nested_command<'a>(command: &'a str, args: &'a [OsString]) -> (&'a str, &'a [OsString]) {
    if command != "corepack" {
        return (command, args);
    }
    let Some(manager) = args.first().and_then(|value| value.to_str()) else {
        return (command, args);
    };
    (manager, &args[1..])
}

fn native_tool(real: &Path, command: &str, args: &[OsString], adapter: Adapter) -> NativeTool {
    if adapter == Adapter::Ccache && command != "ccache" {
        return NativeTool::default();
    }
    let mut prefix = Vec::new();
    if command == "corepack" {
        if let Some(manager) = args.first().and_then(|value| value.to_str()) {
            prefix.push(manager.to_owned());
        }
    } else if adapter == Adapter::Pip && (command.starts_with("python") || command == "py") {
        let module = args.iter().position(|value| value == "-m");
        if let Some(index) =
            module.filter(|index| args.get(index + 1).is_some_and(|value| value == "pip"))
        {
            prefix.extend(
                args[..=index + 1]
                    .iter()
                    .map(|value| value.to_string_lossy().into_owned()),
            );
        }
    }
    NativeTool {
        program: Some(real.to_path_buf()),
        prefix,
        environment: std::collections::BTreeMap::new(),
    }
}

fn adapter_hazards(adapter: Adapter, args: &[OsString], current_dir: &Path) -> BTreeSet<String> {
    let mut hazards = BTreeSet::new();
    match adapter {
        Adapter::Uv => {
            let cli_mode = args.iter().enumerate().find_map(|(index, value)| {
                let value = value.to_string_lossy();
                value
                    .strip_prefix("--link-mode=")
                    .map(str::to_owned)
                    .or_else(|| {
                        (value == "--link-mode")
                            .then(|| args.get(index + 1)?.to_str().map(str::to_owned))
                            .flatten()
                    })
            });
            let mode = cli_mode
                .or_else(|| env::var("UV_LINK_MODE").ok())
                .or_else(|| configured_uv_link_mode(current_dir).ok().flatten());
            if mode
                .as_deref()
                .is_some_and(|mode| mode.eq_ignore_ascii_case("symlink"))
            {
                hazards.insert("uv-symlink-mode".to_owned());
            }
        }
        Adapter::Bun => {
            if env::var_os("BUN_INSTALL_GLOBAL_STORE").is_some() {
                hazards.insert("bun-global-store".to_owned());
            }
        }
        Adapter::Sccache if sccache_remote_or_disabled() => {
            hazards.insert("sccache-remote-or-foreign-server".to_owned());
        }
        Adapter::Pnpm
            if args.iter().any(|arg| {
                matches!(
                    arg.to_str(),
                    Some("--use-running-store-server" | "--use-store-server")
                )
            }) =>
        {
            hazards.insert("pnpm-external-store-server".to_owned());
        }
        _ => {}
    }
    hazards
}

fn configured_uv_link_mode(current_dir: &Path) -> Result<Option<String>> {
    let candidates = current_dir
        .ancestors()
        .flat_map(|ancestor| {
            [
                (ancestor.join("uv.toml"), false),
                (ancestor.join("pyproject.toml"), true),
            ]
        })
        .chain(std::iter::once((
            crate::config::home_dir().join(".config/uv/uv.toml"),
            false,
        )));
    for (path, pyproject) in candidates {
        if !path.is_file() {
            continue;
        }
        let value: toml::Value = toml::from_str(&fs::read_to_string(&path)?)
            .with_context(|| format!("parse uv configuration {}", path.display()))?;
        let table = if pyproject {
            value
                .get("tool")
                .and_then(|tool| tool.get("uv"))
                .and_then(toml::Value::as_table)
        } else {
            value.as_table()
        };
        if let Some(mode) = table
            .and_then(|table| table.get("link-mode"))
            .and_then(toml::Value::as_str)
        {
            return Ok(Some(mode.to_owned()));
        }
    }
    Ok(None)
}

fn run_cargo(args: Vec<OsString>) -> Result<i32> {
    let (config, _) = Config::load(None)?;
    let current_exe = env::current_exe()?;
    let real = cargo_intercept::resolve_real_cargo(&config, &current_exe)?;
    let help = cargo_intercept::is_help_request(args.iter().map(|arg| arg.to_string_lossy()));
    let informational = help || cargo_intercept::is_version_request(&args);
    let invocation = cargo_outputs::Invocation {
        real: &real,
        prefix: Vec::new(),
        args: &args,
    };
    let supports_build_dir = if needs_final_discovery(&config, &invocation, informational)? {
        cargo_intercept::cargo_build_dir_capability(&real, &args, None)?
    } else {
        !informational && cargo_intercept::cargo_supports_build_dir(&real, &args)
    };
    let routing = match cargo_routing(
        &config,
        &args,
        informational,
        supports_build_dir,
        &invocation,
    ) {
        Ok(routing) => routing,
        Err(error) if is_read_only_root_failure(&error) => {
            return delegate_without_cache(&real, &args, false);
        }
        Err(error) => return Err(error),
    };
    let prefix = help.then(|| cargo_help_prefix(&routing.status));
    let code = delegate_cargo(&real, &args, &routing, prefix.as_deref())?;
    finish_cargo_routing(routing, &config);
    Ok(code)
}

fn run_rustup(args: Vec<OsString>) -> Result<i32> {
    let (config, _) = Config::load(None)?;
    let current_exe = env::current_exe()?;
    let real = cargo_intercept::resolve_real_rustup(&current_exe)?;
    let Some(cargo_args) = cargo_intercept::rustup_cargo_args(&args) else {
        return cargo_intercept::delegate(&real, &args, &[], None);
    };
    let help = cargo_intercept::is_help_request(cargo_args.iter().map(|arg| arg.to_string_lossy()));
    let informational = help || cargo_intercept::is_version_request(cargo_args);
    let prefix_len = args.len() - cargo_args.len();
    let invocation = cargo_outputs::Invocation {
        real: &real,
        prefix: args[..prefix_len].to_vec(),
        args: cargo_args,
    };
    let supports_build_dir = if needs_final_discovery(&config, &invocation, informational)? {
        cargo_intercept::rustup_cargo_build_dir_capability(&real, &args)?
    } else {
        !informational && cargo_intercept::rustup_cargo_supports_build_dir(&real, &args)
    };
    let routing = match cargo_routing(
        &config,
        cargo_args,
        informational,
        supports_build_dir,
        &invocation,
    ) {
        Ok(routing) => routing,
        Err(error) if is_read_only_root_failure(&error) => {
            return delegate_without_cache(&real, &args, false);
        }
        Err(error) => return Err(error),
    };
    let prefix = help.then(|| cargo_help_prefix(&routing.status));
    let code = delegate_cargo(&real, &args, &routing, prefix.as_deref())?;
    finish_cargo_routing(routing, &config);
    Ok(code)
}

fn needs_final_discovery(
    config: &Config,
    invocation: &cargo_outputs::Invocation<'_>,
    informational: bool,
) -> Result<bool> {
    Ok(config.enabled
        && config.cargo.enabled
        && config.cargo.final_outputs
        && !informational
        && cargo_outputs::eligible(invocation, &env::current_dir()?).is_ok())
}

struct CargoRouting {
    environment: Vec<(String, String)>,
    status: String,
    lease: Option<ActiveLease>,
    maintenance_root: Option<RootHandle>,
    resource_ids: Vec<String>,
}

fn cargo_routing(
    config: &Config,
    args: &[OsString],
    help: bool,
    supports_build_dir: bool,
    invocation: &cargo_outputs::Invocation<'_>,
) -> Result<CargoRouting> {
    let mut routed = Vec::new();
    let mut status = if help && config.enabled && config.cargo.enabled {
        "Cargo routing configured; no cache paths opened for help/version".to_owned()
    } else {
        "routing disabled".to_owned()
    };
    let mut lease = None;
    let mut maintenance_root = None;
    let mut resource_ids = Vec::new();
    let inherited = env::vars().collect();
    let explicit_layout = [
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_BUILD_DIR",
    ]
    .iter()
    .any(|name| {
        env::var_os(name).is_some()
            && !(config.cargo.final_outputs && provenance::inherited_is_managed(&inherited, name))
    }) || cargo_intercept::has_explicit_target_dir(args)
        || cargo_intercept::has_explicit_config(args);
    if config.enabled && config.cargo.enabled && !explicit_layout && !supports_build_dir && !help {
        let current_dir = env::current_dir()?;
        let repository_start = cargo_intercept::repository_start(args, &current_dir);
        match cargo_intercept::persistent_layout_override(&current_dir) {
            Ok(true) => {
                status = "routing bypassed by persistent Cargo layout configuration".to_owned();
            }
            Err(error) => {
                status = format!(
                    "routing abstained because Cargo configuration is unreadable: {error:#}"
                );
            }
            Ok(false) => {
                let wrapper_is_explicit = cargo_wrapper_is_explicit();
                let persistent_wrapper = cargo_intercept::persistent_compiler_wrapper(&current_dir);
                if config.sccache.enabled
                    && !wrapper_is_explicit
                    && find_on_path("sccache").is_some()
                    && matches!(&persistent_wrapper, Ok(false))
                {
                    let root = open_root(config)?;
                    let repository = Repository::discover(&repository_start, &root)?
                        .context("resolve Cargo workspace scope")?;
                    maybe_automatic_gc(&root, config, true);
                    let mut setup_lease = RootLease::shared(&root, "cargo-sccache")?;
                    let (mut environment, registered) = adapter_environment(
                        &root,
                        &mut setup_lease,
                        &repository,
                        Adapter::Sccache,
                    )?;
                    resource_ids.extend(registered);
                    if resource_ids.is_empty() {
                        drop(setup_lease);
                        status = "Cargo is older than 1.91; native target layout preserved and sccache injection abstained because no managed resources remain".to_owned();
                    } else {
                        if let Some(size) = &config.sccache.cache_size {
                            environment
                                .entry("SCCACHE_CACHE_SIZE".to_owned())
                                .or_insert_with(|| size.clone());
                        }
                        environment.insert("RUSTC_WRAPPER".to_owned(), "sccache".to_owned());
                        routed.extend(environment);
                        lease = Some(setup_lease.into_active(&resource_ids)?);
                        maintenance_root = Some(root);
                        status = "Cargo is older than 1.91; native target layout preserved and sccache routing is active".to_owned();
                    }
                } else if persistent_wrapper.is_err() {
                    status = "routing abstained because Cargo wrapper configuration is unreadable"
                        .to_owned();
                } else {
                    status = "Cargo is older than 1.91; native target layout preserved and sccache injection abstained"
                        .to_owned();
                }
            }
        }
        return Ok(CargoRouting {
            environment: routed,
            status,
            lease,
            maintenance_root,
            resource_ids,
        });
    }
    if config.enabled && config.cargo.enabled && !explicit_layout && supports_build_dir {
        let current_dir = env::current_dir()?;
        let repository_start = cargo_intercept::repository_start(args, &current_dir);
        match cargo_intercept::persistent_layout_override(&current_dir) {
            Ok(true) => {
                status = "routing bypassed by persistent Cargo layout configuration".to_owned();
                return Ok(CargoRouting {
                    environment: routed,
                    status,
                    lease,
                    maintenance_root,
                    resource_ids,
                });
            }
            Err(error) => {
                status = format!(
                    "routing abstained because Cargo configuration is unreadable: {error:#}"
                );
                return Ok(CargoRouting {
                    environment: routed,
                    status,
                    lease,
                    maintenance_root,
                    resource_ids,
                });
            }
            Ok(false) => {}
        }
        let route_final = config.cargo.final_outputs && !help;
        if route_final {
            if let Err(error) = cargo_outputs::eligible(invocation, &current_dir) {
                eprintln!("dev-cache: final output routing abstained: {error:#}");
                return Ok(CargoRouting {
                    environment: routed,
                    status: "native Cargo layout preserved".to_owned(),
                    lease,
                    maintenance_root,
                    resource_ids,
                });
            }
        }
        let root = match open_root(config) {
            Ok(root) => root,
            Err(error) if help => {
                return Ok(CargoRouting {
                    environment: routed,
                    status: format!("routing unavailable: {error:#}"),
                    lease,
                    maintenance_root,
                    resource_ids,
                });
            }
            Err(error) => return Err(error),
        };
        if let Some(repository) = Repository::discover(&repository_start, &root)? {
            let final_target = if route_final {
                Some(cargo_outputs::target_dir(&root, invocation, &current_dir)?)
            } else {
                None
            };
            maybe_automatic_gc(&root, config, true);
            let mut setup_lease = RootLease::shared(&root, "cargo")?;
            let mut environment = adapter_values(&root, &repository, Adapter::Cargo);
            if let Some(target) = final_target {
                environment.insert(
                    "CARGO_TARGET_DIR".to_owned(),
                    target
                        .to_str()
                        .context("non-Unicode output root")?
                        .to_owned(),
                );
                provenance::attach(&inherited, &mut environment, "cargo");
            }
            let registered = prepare_adapter_environment(
                &root,
                &mut setup_lease,
                &repository,
                Adapter::Cargo,
                &environment,
                &NativeTool::default(),
                &BTreeSet::new(),
            )?;
            resource_ids.extend(registered);
            if config.sccache.enabled {
                let (sccache_environment, registered) =
                    adapter_environment(&root, &mut setup_lease, &repository, Adapter::Sccache)?;
                environment.extend(sccache_environment);
                resource_ids.extend(registered);
                if let Some(size) = &config.sccache.cache_size {
                    environment
                        .entry("SCCACHE_CACHE_SIZE".to_owned())
                        .or_insert_with(|| size.clone());
                }
                let wrapper_is_explicit = cargo_wrapper_is_explicit();
                if !wrapper_is_explicit
                    && find_on_path("sccache").is_some()
                    && matches!(
                        cargo_intercept::persistent_compiler_wrapper(&current_dir),
                        Ok(false)
                    )
                {
                    environment.insert("RUSTC_WRAPPER".to_owned(), "sccache".to_owned());
                }
            }
            status = format!(
                "routing active; workspace={}; build-dir={}",
                repository.worktree.display(),
                join_slashed(&root.shared(), "cargo/intermediate/{workspace-path-hash}").display()
            );
            provenance::attach(&inherited, &mut environment, "cargo");
            routed.extend(environment);
            lease = Some(setup_lease.into_active(&resource_ids)?);
            maintenance_root = Some(root);
        }
    } else if config.enabled && config.cargo.enabled && explicit_layout {
        status = "routing bypassed by explicit Cargo build or target directory".to_owned();
    } else if config.enabled && config.cargo.enabled && !help && !supports_build_dir {
        status = "routing abstained because Cargo is older than 1.91 or its version is unknown"
            .to_owned();
    }
    Ok(CargoRouting {
        environment: routed,
        status,
        lease,
        maintenance_root,
        resource_ids,
    })
}

fn delegate_cargo(
    real: &Path,
    args: &[OsString],
    routing: &CargoRouting,
    prefix: Option<&str>,
) -> Result<i32> {
    let remove = managed_cargo_removals(&routing.environment);
    cargo_intercept::delegate_with_removals(real, args, &routing.environment, &remove, prefix)
}

fn managed_cargo_removals(environment: &[(String, String)]) -> Vec<&'static str> {
    let inherited = env::vars().collect();
    if provenance::inherited_is_managed(&inherited, "CARGO_TARGET_DIR") {
        [
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_TARGET_DIR",
            "CARGO_BUILD_BUILD_DIR",
            "RUSTC_WRAPPER",
        ]
        .into_iter()
        .filter(|name| {
            provenance::inherited_is_managed(&inherited, name)
                && !environment.iter().any(|(key, _)| key == name)
        })
        .collect()
    } else {
        Vec::new()
    }
}

fn cargo_wrapper_is_explicit() -> bool {
    let inherited = env::vars().collect();
    [
        "RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "SCCACHE_DISABLE",
    ]
    .iter()
    .any(|name| env::var_os(name).is_some() && !provenance::inherited_is_managed(&inherited, name))
}

fn finish_cargo_routing(routing: CargoRouting, config: &Config) {
    if let Some(root) = routing.maintenance_root.as_ref() {
        let _ = resources::complete(root, &routing.resource_ids);
    }
    drop(routing.lease);
    if let Some(root) = routing.maintenance_root.as_ref() {
        maybe_automatic_gc(root, config, false);
    }
}

fn cargo_help_prefix(status: &str) -> String {
    let help = Cli::command().render_help().to_string();
    format!("dev-cache: {status}\n\n{help}\n")
}

/// Keep the cache bounded as part of ordinary use. Before a command this only
/// checks free space; afterwards it also checks the cache's size and does the
/// routine upkeep when either is due.
fn maybe_automatic_gc(root: &RootHandle, config: &Config, before_command: bool) {
    if !config.maintenance.automatic {
        return;
    }
    let previous = last_automatic_gc(root);
    let recorded = |key: &str| previous.as_ref().and_then(|value| value[key].as_u64());
    let since = |time: u64| now_unix().saturating_sub(time);
    if gc::free_space_short(root, &config.gc).unwrap_or(false) {
        let min_free = gc::limits(root, &config.gc).map_or(0, |limits| limits.min_free);
        // A pass that restored the minimum leaves nothing to wait for. One that
        // could not is repeated at most a tenth of the time, so a volume that
        // other files fill does not slow every command down.
        let settled = recorded("free_after").is_some_and(|free| free >= min_free);
        if !settled
            && recorded("last_attempt_unix")
                .is_some_and(|last| since(last) < recorded("took_ms").unwrap_or(0) / 100)
        {
            return;
        }
        // Another command's pass may be freeing the space this one needs.
        let started = std::time::Instant::now();
        let mut outcome = run_automatic_gc(root, config, true);
        while matches!(outcome, Ok(None))
            && gc::collection_running(root)
            && started.elapsed().as_secs() < 30
        {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if !gc::free_space_short(root, &config.gc).unwrap_or(false) {
                return;
            }
            outcome = run_automatic_gc(root, config, true);
        }
        if let Ok(Some(report)) = outcome {
            if report.free_after < min_free {
                let gib = |bytes: u64| bytes as f64 / (1_u64 << 30) as f64;
                eprintln!(
                    "dev-cache: {} has {:.1} GiB free, below its {:.1} GiB minimum, with nothing idle left to clear. Running commands hold {:.1} GiB of cache; the rest of the volume is not Dev Cache's.",
                    root.root.display(),
                    gib(report.free_after),
                    gib(min_free),
                    gib(report.in_use_bytes),
                );
            }
        }
        return;
    }
    if before_command {
        return;
    }
    let routine_due = |record: Option<&serde_json::Value>| {
        record
            .and_then(|value| value["last_success_unix"].as_u64())
            .is_none_or(|last| {
                since(last) >= config.maintenance.interval_hours.saturating_mul(3_600)
            })
    };
    let marker = root.control().join("last-size-check.json");
    if !routine_due(previous.as_ref()) && size_check_recent(&marker) {
        return;
    }

    // A herd of finishing builds can all see the same old markers. Never wait
    // on another observer; recheck both markers if it finished in the meantime.
    // This lock must not gate low-space recovery or grant collection authority.
    let Ok(Some(_observer)) = crate::lease::PostCommandLock::try_new(root) else {
        return;
    };
    let routine_due = routine_due(last_automatic_gc(root).as_ref());
    let outgrown = !size_check_recent(&marker) && size_check_outgrown(root, config, &marker);
    if routine_due || outgrown {
        let _ = run_automatic_gc(root, config, outgrown);
    }
}

/// Measure at most every 15 minutes of use, less often when measuring is slow.
fn size_check_recent(marker: &Path) -> bool {
    let previous = fs::read(marker)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    previous.is_some_and(|stamp| {
        let checked = stamp["checked_unix"].as_u64().unwrap_or(0);
        let took = stamp["took_ms"].as_u64().unwrap_or(0);
        now_unix().saturating_sub(checked) < (took / 10).max(900)
    })
}

fn size_check_outgrown(root: &RootHandle, config: &Config, marker: &Path) -> bool {
    let started = std::time::Instant::now();
    let outgrown = gc::size_limit_exceeded(root, &config.gc).unwrap_or(false);
    let _ = write_json_atomic(
        marker,
        &serde_json::json!({
            "checked_unix": now_unix(),
            "took_ms": started.elapsed().as_millis() as u64,
        }),
    );
    outgrown
}

fn last_automatic_gc(root: &RootHandle) -> Option<serde_json::Value> {
    fs::read(root.control().join("last-automatic-gc.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

fn run_automatic_gc(
    root: &RootHandle,
    config: &Config,
    pressure: bool,
) -> Result<Option<gc::GcReport>> {
    let marker = root.control().join("last-automatic-gc.json");
    let last_success = last_automatic_gc(root)
        .as_ref()
        .and_then(|value| value["last_success_unix"].as_u64());
    let started = std::time::Instant::now();
    let result = gc::collect_if_idle(
        root,
        &config.gc,
        config.artifacts.stale_after_days,
        &GcOverrides {
            // Under pressure the targets bound the pass. Counting actions there
            // would let many tiny entries keep it from the large ones.
            max_actions: (!pressure).then_some(64),
            ..GcOverrides::default()
        },
        true,
    );
    let now = now_unix();
    match result {
        Ok(Some(report)) => {
            // The outcome matters more than its record, which a full volume refuses.
            let _ = write_json_atomic(
                &marker,
                &serde_json::json!({
                    "schema_version": 1,
                    "last_attempt_unix": now,
                    "last_success_unix": report.complete.then_some(now).or(last_success),
                    "complete": report.complete,
                    "pressure": pressure,
                    "took_ms": started.elapsed().as_millis() as u64,
                    "bytes_reclaimed": report.bytes_reclaimed,
                    "free_after": report.free_after,
                    "target_shortfall_bytes": report.target_shortfall_bytes,
                    "size_limit_bytes": report.size_limit_bytes,
                    "size_limit_shortfall_bytes": report.size_limit_shortfall_bytes,
                    "in_use_bytes": report.in_use_bytes,
                    "failures": report.failures,
                    "trash_backlog": report.trash_backlog,
                }),
            );
            Ok(Some(report))
        }
        Ok(None) => Ok(None),
        Err(error) => {
            let _ = write_json_atomic(
                &marker,
                &serde_json::json!({
                    "schema_version": 1,
                    "last_attempt_unix": now,
                    "last_success_unix": last_success,
                    "complete": false,
                    "pressure": pressure,
                    "took_ms": started.elapsed().as_millis() as u64,
                    "error": format!("{error:#}"),
                }),
            );
            Err(error)
        }
    }
}

fn ensure_adapter_enabled(config: &Config, adapter: Adapter) -> Result<()> {
    if !adapter_enabled(config, adapter) {
        bail!("{adapter:?} adapter is disabled by configuration");
    }
    Ok(())
}

fn adapter_enabled(config: &Config, adapter: Adapter) -> bool {
    match adapter {
        Adapter::Cargo => config.cargo.enabled,
        Adapter::Sccache => config.sccache.enabled,
        Adapter::Go => config.adapters.go,
        Adapter::Npm => config.adapters.npm,
        Adapter::Pnpm => config.adapters.pnpm,
        Adapter::Uv => config.adapters.uv,
        Adapter::Pip => config.adapters.pip,
        Adapter::Ccache => config.adapters.ccache,
        Adapter::Zig => config.adapters.zig,
        Adapter::Meson => config.adapters.meson,
        Adapter::Bun => config.adapters.bun,
        Adapter::Yarn => config.adapters.yarn,
        Adapter::Temp => config.adapters.temp,
    }
}

fn find_on_path(program: &str) -> Option<PathBuf> {
    env::var_os("PATH").and_then(|path| {
        env::split_paths(&path)
            .map(|dir| {
                dir.join(if cfg!(windows) {
                    format!("{program}.exe")
                } else {
                    program.to_owned()
                })
            })
            .find(|candidate| candidate.is_file())
    })
}

fn print_config(config: &Config, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(config)?);
    } else {
        print!("{}", toml::to_string_pretty(config)?);
    }
    Ok(())
}

fn print_value<T: Serialize>(json: bool, value: &T) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        let value = serde_json::to_value(value)?;
        if let Some(object) = value.as_object() {
            for (key, value) in object {
                println!("{key}: {}", display_json(value));
            }
        } else if let Some(array) = value.as_array() {
            for item in array {
                println!("{}", display_json(item));
            }
        } else {
            println!("{}", display_json(&value));
        }
    }
    Ok(())
}

fn display_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(value) => value.clone(),
        _ => value.to_string(),
    }
}

#[cfg(test)]
mod read_only_fallback_tests {
    use super::*;

    #[test]
    fn only_native_read_only_failures_allow_unrouted_delegation() {
        let read_only = anyhow::Error::new(io::Error::from(io::ErrorKind::ReadOnlyFilesystem))
            .context("create private cache-root write probe");
        assert!(is_read_only_root_failure(&read_only));
        let denied = anyhow::Error::new(io::Error::from(io::ErrorKind::PermissionDenied))
            .context("create private cache-root write probe");
        assert!(!is_read_only_root_failure(&denied));
        assert!(!is_read_only_root_failure(&anyhow::anyhow!(
            "cache-root volume identity changed"
        )));
    }
}
