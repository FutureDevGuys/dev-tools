use crate::completions::CompletionSyncArgs;
use crate::config::{
    init_config_file, load_run_inspection_root, load_runtime_config, parse_engine_mode,
    parse_ui_mode, validate_config, DashboardQuitBehavior as ConfigDashboardQuitBehavior,
    MouseRowStrideMode as ConfigMouseRowStrideMode, RuntimeConfig, TaskPolicy,
};
use crate::logging::RunLogSink;
use crate::sections::Sections;
use crate::tasks::{run_async, PrivilegeSession, TaskPolicies};
use crate::ui::{MouseRowStride, UiModeResolved};
use crate::updaters::{detected_builtin_tasks, HostOs};
use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use is_terminal::IsTerminal;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "update-all")]
#[command(disable_help_subcommand = true)]
#[command(
    about = "Run selected updater tasks; manage shell completions with explicit subcommands.",
    long_about = "Run selected updater tasks; manage shell completions with explicit subcommands.\n\nBuilt-in and custom updater tasks are catalog-driven. Selected builtin/dev-tools-* tasks can check releases and update installed managed products; the legacy install.auto_update field does not control them or perform a hidden startup update. Use --only, --exclude, or [updaters] configuration to select tasks.\n\nOrdinary task runs do not implicitly refresh completions: the built-in catalog currently has no completion task. Use `update-all completions sync` explicitly. User-owned custom tasks can invoke that command themselves.\n\nCatalog-linked tasks can declare relationships such as including `skills` with `npm`, and command candidates let `skills` run directly when available or through `npx --no-install skills` when only the local npm package is resolvable."
)]
pub struct RunCli {
    #[command(subcommand)]
    subcommand: Option<RunSubcommand>,

    #[arg(long = "engine-mode", value_enum)]
    engine_mode: Option<EngineMode>,

    #[arg(long = "jobs")]
    jobs: Option<String>,

    #[arg(long = "ui", value_enum)]
    ui: Option<UiMode>,

    #[arg(long = "dashboard", default_value_t = false)]
    dashboard: bool,

    #[arg(long = "plain", default_value_t = false)]
    plain: bool,

    #[arg(long = "debug-report", default_value_t = false)]
    debug_report: bool,

    #[arg(long = "config")]
    config: Option<PathBuf>,

    /// Request a non-forced OS restart after tasks finish, even when updates fail.
    #[arg(
        long = "restart-after",
        visible_alias = "reboot",
        default_value_t = false
    )]
    restart_after: bool,

    /// Seconds of dashboard inactivity before closing for --restart-after (default: 180).
    #[arg(
        long = "restart-idle-secs",
        requires = "restart_after",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    restart_idle_secs: Option<u64>,

    #[arg(long = "fail-fast", default_value_t = false)]
    fail_fast: bool,

    #[arg(
        long = "bootstrap",
        default_value_t = false,
        help = "Include the Windows user-scope foundations bootstrap task for this run"
    )]
    bootstrap: bool,

    #[arg(
        long = "only",
        help = "Run only the selected updater ids or sections; catalog-linked tasks may include related maintenance such as skills with npm"
    )]
    only: Option<String>,

    #[arg(
        long = "exclude",
        help = "Exclude comma-separated updater ids or functional categories"
    )]
    exclude: Option<String>,

    #[arg(
        long = "completions",
        help = "Legacy completion task mode: off or refresh (inactive in ordinary built-in runs; use completions sync)"
    )]
    completions: Option<String>,

    #[arg(
        long = "completion-provider",
        help = "Legacy completion task providers (inactive in ordinary built-in runs; use completions sync --providers)"
    )]
    completion_provider: Option<String>,

    #[arg(long = "version", default_value_t = false)]
    version: bool,

    #[arg(long = "build-info", hide = true, default_value_t = false)]
    build_info: bool,
}

#[derive(clap::Subcommand, Debug)]
enum RunSubcommand {
    /// Inspect or mutate this product's authenticated managed installation.
    Update(CommonUpdateCli),
    /// Show checkout-independent product build information.
    BuildInfo(BuildInfoCli),
    /// Emit shell completion for update-all itself.
    Completion(CompletionCli),
    /// Manage binary-owned completion generation and installation.
    Completions(CompletionsCli),
    /// Install, inspect, update, or roll back authenticated update-all releases.
    #[command(name = "self")]
    SelfCommand(SelfCli),
    /// Install and update authenticated Dev Tools products.
    Product(ProductCli),
    /// Read, write, validate, and install update-all config files.
    Config(ConfigCli),
    /// Browse prior run artifacts.
    Restore(RestoreCli),
    /// Inspect and prune persisted run artifacts.
    Runs(RunsCli),
    /// Open a prior run by UUID, display name, or run directory name.
    Resume(ResumeCli),
    /// Rename a prior run by UUID, display name, or run directory name.
    Rename(RenameCli),
    /// Print detected built-in updater tasks for the current host.
    List(ListCli),
    /// Preview task selection using only local configuration and filesystem observations.
    Plan,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum EngineMode {
    Sync,
    Async,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum UiMode {
    Auto,
    Plain,
    Dashboard,
}

#[derive(clap::Args, Debug)]
#[command(about = "Emit shell completion for update-all itself.")]
struct CompletionCli {
    #[arg(value_name = "SHELL")]
    shell: Option<String>,

    #[arg(long = "shell")]
    shell_flag: Option<String>,
}

#[derive(clap::Args, Debug)]
struct BuildInfoCli {
    /// Emit the common machine-readable schema.
    #[arg(long = "json", default_value_t = false)]
    json: bool,
}

#[derive(clap::Args, Debug)]
#[command(about = "Browse prior update-all run artifacts.")]
struct RestoreCli {
    #[arg(value_name = "QUERY")]
    query: Option<String>,

    #[arg(long = "limit", default_value_t = 25)]
    limit: usize,

    #[arg(long = "json", default_value_t = false)]
    json: bool,
}

#[derive(clap::Args, Debug)]
#[command(about = "Inspect and prune persisted update-all runs.")]
struct RunsCli {
    #[command(subcommand)]
    command: RunsCommand,
}

#[derive(clap::Subcommand, Debug)]
enum RunsCommand {
    /// Enforce configured run retention without affecting updater state.
    Prune(RunsPruneCli),
    /// Inspect run evidence locally without repairing or replaying anything.
    Inspect(RunsInspectCli),
}

#[derive(clap::Args, Debug)]
struct RunsInspectCli {
    /// Exact UUID, display name, or directory basename. Without --by, the basename takes precedence.
    query: Option<String>,
    /// Match only the selected recorded field. Requires QUERY.
    #[arg(long, value_enum, requires = "query")]
    by: Option<RunInspectionField>,
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RunInspectionField {
    Uuid,
    DisplayName,
}

#[derive(clap::Args, Debug)]
struct RunsPruneCli {
    /// Report the runs that would be removed without deleting them.
    #[arg(long = "dry-run", default_value_t = false)]
    dry_run: bool,
}

#[derive(clap::Args, Debug)]
#[command(about = "Show a prior update-all run by UUID, display name, or run directory name.")]
struct ResumeCli {
    #[arg(value_name = "QUERY")]
    query: String,

    #[arg(long = "json", default_value_t = false)]
    json: bool,
}

#[derive(clap::Args, Debug)]
#[command(about = "Rename a prior update-all run.")]
struct RenameCli {
    #[arg(value_name = "QUERY")]
    query: String,

    #[arg(value_name = "DISPLAY_NAME")]
    display_name: String,
}

impl RunCli {
    fn run_local_plan(self) -> Result<()> {
        if self.restart_after
            || self.dashboard
            || self.plain
            || self.ui.is_some()
            || self.jobs.is_some()
            || self.engine_mode.is_some()
            || self.fail_fast
            || self.completions.is_some()
            || self.completion_provider.is_some()
            || self.debug_report
        {
            return Err(crate::InvalidPlan(
                "plan accepts only configuration, selection, and bootstrap options".into(),
            )
            .into());
        }
        let start = std::time::Instant::now();
        let runtime = load_runtime_config(self.config)
            .map_err(|error| crate::InvalidPlan(format!("{error:#}")))?;
        let config_ms = start.elapsed().as_secs_f64() * 1000.0;
        let flags = Sections::from_cli_selectors(&self.only, &self.exclude)?;
        let mut updaters = runtime.updaters;
        if self.bootstrap {
            updaters.bootstrap.enabled = true;
        }
        let host = HostOs::current();
        let tasks = crate::tasks::local_plan(&flags, &host, &updaters)
            .map_err(|error| crate::InvalidPlan(format!("{error:#}")))?;
        let report = serde_json::json!({
            "schema": "update-all-local-plan-v1",
            "mode": "local_preview",
            "coverage": "partial",
            "notice": "Local task selection only. Probes and refresh were not run; no currentness or task outcome is asserted.",
            "host_os": host.as_str(),
            "tasks": tasks,
            "measurement": {
                "config_ms": config_ms,
                "selection_ms": (start.elapsed().as_secs_f64() * 1000.0 - config_ms),
            }
        });
        let mut stdout = io::stdout().lock();
        serde_json::to_writer_pretty(&mut stdout, &report).context("write local plan")?;
        writeln!(&mut stdout).context("terminate local plan output")?;
        stdout.flush().context("flush local plan output")?;
        Ok(())
    }

    pub fn run(mut self) -> Result<()> {
        if self.version {
            crate::ua_outln!("update-all {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }

        if self.build_info {
            crate::ua_outln!(
                "{}",
                serde_json::to_string_pretty(&crate::build_info::current_build_info())?
            );
            return Ok(());
        }

        match self.subcommand.take() {
            Some(RunSubcommand::Update(cli)) => return cli.run(),
            Some(RunSubcommand::BuildInfo(cli)) => return cli.run(),
            Some(RunSubcommand::Completion(cli)) => return cli.run(),
            Some(RunSubcommand::Completions(cli)) => return cli.run(self.config),
            Some(RunSubcommand::SelfCommand(cli)) => return cli.run_with_default_path(self.config),
            Some(RunSubcommand::Product(cli)) => return cli.run(),
            Some(RunSubcommand::Config(cli)) => return cli.run_with_default_path(self.config),
            Some(RunSubcommand::Restore(cli)) => return cli.run(self.config),
            Some(RunSubcommand::Runs(cli)) => return cli.run(self.config),
            Some(RunSubcommand::Resume(cli)) => return cli.run(self.config),
            Some(RunSubcommand::Rename(cli)) => return cli.run(self.config),
            Some(RunSubcommand::List(cli)) => return cli.run(),
            Some(RunSubcommand::Plan) => return self.run_local_plan(),
            None => {}
        }

        let restart = if self.restart_after {
            let request = crate::restart::RestartRequest::prepare()?;
            crate::ua_errln!(
                "WARNING: --restart-after is enabled. Save your work: this computer will be asked to restart after tasks finish, even if updates fail or are deferred. The completed dashboard closes after its inactivity timeout; dashboard input resets the timer. Cancellation prevents restart. No forced restart or automatic elevation will be used."
            );
            Some(request)
        } else {
            None
        };

        let startup_cfg = Some(
            load_runtime_config(self.config.clone())
                .map_err(|error| crate::InvalidPlan(format!("{error:#}")))?,
        );
        // No hidden startup update: auto_update remains readable but inert.
        // Selected built-in product-update tasks can still check and activate
        // managed releases through their visible update-if-installed commands.

        if self.dashboard && self.plain {
            bail!("--dashboard and --plain are mutually exclusive");
        }

        let mut runtime_cfg = startup_cfg
            .ok_or_else(|| anyhow::anyhow!("runtime config unavailable after startup checks"))?;
        if self.bootstrap {
            runtime_cfg.updaters.bootstrap.enabled = true;
        }

        let engine_mode = self
            .engine_mode
            .or_else(|| parse_engine_mode_env("UPDATE_ALL_ENGINE_MODE"))
            .or(Some(runtime_cfg.engine.mode))
            .unwrap_or(EngineMode::Async);

        let jobs = self.jobs.clone().unwrap_or_else(|| {
            env::var("UPDATE_ALL_JOBS").unwrap_or_else(|_| runtime_cfg.engine.jobs.clone())
        });

        let explicit_ui = if self.dashboard {
            Some(UiMode::Dashboard)
        } else if self.plain {
            Some(UiMode::Plain)
        } else {
            self.ui
        };

        let ui_requested = explicit_ui
            .or_else(|| parse_ui_mode_env("UPDATE_ALL_UI"))
            .or(Some(runtime_cfg.ui.mode))
            .unwrap_or(UiMode::Dashboard);

        let ui = resolve_ui(ui_requested)?;
        if matches!(ui_requested, UiMode::Plain | UiMode::Dashboard) {
            persist_ui_choice(ui_requested);
        }

        let completions_mode = resolve_completion_mode(
            self.completions
                .clone()
                .or_else(|| env::var("UPDATE_ALL_COMPLETIONS_MODE").ok()),
        )?;

        let completion_providers = self
            .completion_provider
            .clone()
            .or_else(|| env::var("UPDATE_ALL_COMPLETION_PROVIDERS").ok())
            .unwrap_or_else(|| "npm,path,pipx,uv,go".to_string());

        let completion_discover = env::var("UPDATE_ALL_COMPLETION_DISCOVER")
            .ok()
            .unwrap_or_else(|| "0".to_string());

        let completion_strict = env::var("UPDATE_ALL_COMPLETION_STRICT")
            .ok()
            .unwrap_or_else(|| "warn".to_string());

        let completion_report = env::var("UPDATE_ALL_COMPLETION_REPORT")
            .ok()
            .unwrap_or_else(|| "compact".to_string());

        let completion_paths = resolve_completion_paths();
        let run_log = open_run_log(&runtime_cfg.logging.run_dir, runtime_cfg.logging.timestamps)?;
        let task_policies = resolve_task_policies(&runtime_cfg);
        let mouse_row_stride = resolve_mouse_row_stride(&runtime_cfg);

        let fail_fast = self.fail_fast || runtime_cfg.engine.fail_fast;
        let host_os = HostOs::current();
        let engine_label = match engine_mode {
            EngineMode::Sync => "sync",
            EngineMode::Async => "async",
        };
        if let Some(src) = runtime_cfg.source_path.as_ref() {
            crate::ua_outln!("Using config: {}", src.display());
        }
        crate::ua_outln!("Run logs: {}", run_log.run_dir().display());
        crate::ua_outln!("Run ID: {}", run_log.run_id());

        // This closure owns every controlled return after journal admission.
        let run_result = (|| {
            let flags = Sections::from_cli_selectors(&self.only, &self.exclude)?;
            run_async(crate::tasks::AsyncContext {
                flags,
                host_os,
                updater_config: runtime_cfg.updaters.clone(),
                jobs: if matches!(engine_mode, EngineMode::Sync) {
                    "1".to_string()
                } else {
                    jobs
                },
                engine_mode: engine_label,
                ui,
                fail_fast,
                ui_persist_until_exit: runtime_cfg.ui.persist_until_exit || self.restart_after,
                restart_idle_timeout: self.restart_after.then(|| {
                    std::time::Duration::from_secs(
                        self.restart_idle_secs
                            .unwrap_or(runtime_cfg.ui.restart_idle_secs),
                    )
                }),
                completions_mode,
                completion_providers,
                completion_discover,
                completion_strict,
                completion_report,
                filter_progress_noise: runtime_cfg.logging.filter_progress_noise,
                rc_root: completion_paths.rc_root,
                completion_managed_root: completion_paths.managed_root,
                completion_config_path: runtime_cfg.source_path.clone(),
                completion_catalog_path: completion_paths.catalog_path,
                completion_registry_path: completion_paths.registry_path,
                run_log: Some(run_log.clone()),
                task_policies,
                interactive_runtime: runtime_cfg.interactive.clone(),
                privilege_session: Arc::new(PrivilegeSession::default()),
                dashboard_quit_behavior: map_dashboard_quit_behavior(
                    runtime_cfg.ui.dashboard_quit_behavior,
                ),
                mouse_row_stride,
                quit_cancel_grace: std::time::Duration::from_millis(
                    runtime_cfg.ui.quit_cancel_grace_ms,
                ),
                show_global_log: runtime_cfg.ui.show_global_log,
                max_in_memory_lines: runtime_cfg.logging.max_in_memory_lines,
                max_events_per_frame: runtime_cfg.ui.max_events_per_frame,
                task_colors: runtime_cfg.logging.task_colors,
                note_verbosity: runtime_cfg.ui.note_verbosity,
                debug_report: self.debug_report,
            })
        })();
        let (status, exit_code) = task_run_outcome(&run_result);
        let reason = run_result.as_ref().err().map(|error| format!("{error:#}"));
        let finalization = run_log.finalize_task_run(
            host_os.as_str(),
            ui.as_str(),
            engine_label,
            status,
            exit_code,
            reason.as_deref(),
        );

        let retention = crate::runs::RunRetentionPolicy {
            max_age_days: runtime_cfg.logging.retention_max_age_days,
            max_runs: runtime_cfg.logging.retention_max_runs,
            max_bytes: runtime_cfg.logging.retention_max_bytes,
        };
        if let Err(error) = crate::runs::prune_runs(
            &runtime_cfg.logging.run_dir,
            retention,
            now_unix_ms_u64(),
            Some(run_log.run_dir()),
            false,
        ) {
            crate::ua_errln!(
                "update-all: run retention failed; continuing without pruning diagnostics: {error:#}"
            );
        }
        if let Err(error) = finalization {
            return Err(error.context(format!(
                "failed to persist terminal run evidence (observed task-run outcome: {status}, exit {exit_code})"
            )));
        }
        if let Some(restart) = restart {
            if run_result.is_ok() || run_log.restart_eligible()? {
                restart.request(&run_log)?;
            }
        }
        run_result
    }
}

impl BuildInfoCli {
    fn run(self) -> Result<()> {
        let info = crate::build_info::current_product_build_info()?;
        if self.json {
            crate::ua_outln!("{}", serde_json::to_string_pretty(&info)?);
        } else {
            crate::ua_outln!("{} {}", info.product, info.version);
            crate::ua_outln!("source_commit={}", info.source_commit);
            crate::ua_outln!("source_state={:?}", info.source_state);
            crate::ua_outln!("target={}", info.target);
            crate::ua_outln!("profile={:?}", info.profile);
            crate::ua_outln!("built_unix={}", info.built_unix);
        }
        Ok(())
    }
}

impl CompletionCli {
    fn resolved_shell(&self) -> &str {
        self.shell_flag
            .as_deref()
            .or(self.shell.as_deref())
            .unwrap_or("zsh")
    }

    fn run(self) -> Result<()> {
        let shell = self.resolved_shell();
        let output = crate::completions::generate_update_all_completion(shell)?;
        crate::ua_out!("{output}");
        Ok(())
    }
}

impl RestoreCli {
    fn run(self, default_config_path: Option<PathBuf>) -> Result<()> {
        let root = read_only_run_history_root(default_config_path)?;
        let mut runs = if let Some(query) = self.query.as_deref() {
            crate::runs::resolve_run_query(&root, query)?
        } else {
            crate::runs::scan_runs(&root)?
        };
        runs.truncate(self.limit.max(1));
        if self.json {
            crate::ua_outln!("{}", serde_json::to_string_pretty(&runs_json(&runs))?);
            return Ok(());
        }
        print_run_table(&runs);
        if runs.is_empty() || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Ok(());
        }
        crate::ua_out!("select run number to view, or Enter to exit: ");
        io::stdout().flush().ok();
        let mut input = String::new();
        io::stdin().read_line(&mut input).ok();
        let selected = input.trim().parse::<usize>().ok();
        if let Some(idx) = selected.and_then(|idx| idx.checked_sub(1)) {
            if let Some(run) = runs.get(idx) {
                print_run_detail(run);
            }
        }
        Ok(())
    }
}

impl RunsCli {
    fn run(self, default_config_path: Option<PathBuf>) -> Result<()> {
        match self.command {
            RunsCommand::Inspect(cli) => {
                use crate::runs::RunInspectionQuery;
                let root = read_only_run_history_root(default_config_path)?;
                let query = match (cli.query.as_deref(), cli.by) {
                    (Some(query), Some(RunInspectionField::Uuid)) => {
                        RunInspectionQuery::Uuid(query)
                    }
                    (Some(query), Some(RunInspectionField::DisplayName)) => {
                        RunInspectionQuery::DisplayName(query)
                    }
                    (Some(query), None) => RunInspectionQuery::Auto(query),
                    (None, _) => RunInspectionQuery::All,
                };
                let report = crate::runs::inspect_runs(&root, query)?;
                if cli.json {
                    crate::ua_outln!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    crate::ua_outln!(
                        "Read-only artifact inspection; recorded status does not prove current execution or package health."
                    );
                    crate::ua_outln!(
                        "Available means readable snapshots, not a verified final invocation outcome."
                    );
                    for run in &report.runs {
                        crate::ua_outln!(
                            "{}: metadata={}, run artifact={}, evidence={}, recorded status={}, tasks={}, issues={}",
                            run.directory_name.escape_default(),
                            run.metadata_status,
                            run.run_artifact_status,
                            run.evidence_status,
                            run.recorded_status.as_deref().unwrap_or("unknown"),
                            known_count(run.task_count),
                            known_count(run.issue_count)
                        );
                    }
                }
                Ok(())
            }
            RunsCommand::Prune(cli) => {
                let runtime = load_runtime_config(default_config_path)
                    .map_err(|error| crate::InvalidPlan(format!("{error:#}")))?;
                let report = crate::runs::prune_runs(
                    &runtime.logging.run_dir,
                    crate::runs::RunRetentionPolicy {
                        max_age_days: runtime.logging.retention_max_age_days,
                        max_runs: runtime.logging.retention_max_runs,
                        max_bytes: runtime.logging.retention_max_bytes,
                    },
                    now_unix_ms_u64(),
                    None,
                    cli.dry_run,
                )?;
                crate::ua_outln!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
        }
    }
}

impl ResumeCli {
    fn run(self, default_config_path: Option<PathBuf>) -> Result<()> {
        let root = read_only_run_history_root(default_config_path)?;
        let matches = crate::runs::resolve_run_query(&root, &self.query)?;
        let Some(run) = select_run_match(&matches)? else {
            bail!("no update-all run matched '{}'", self.query);
        };
        if self.json {
            crate::ua_outln!("{}", serde_json::to_string_pretty(&run_json(run))?);
        } else {
            print_run_detail(run);
        }
        Ok(())
    }
}

impl RenameCli {
    fn run(self, default_config_path: Option<PathBuf>) -> Result<()> {
        let trimmed = self.display_name.trim();
        if trimmed.is_empty() {
            bail!("display name cannot be empty");
        }
        let root = load_runtime_config(default_config_path)
            .map_err(|error| crate::InvalidPlan(format!("{error:#}")))?
            .logging
            .run_dir;
        let matches = crate::runs::resolve_run_query(&root, &self.query)?;
        let Some(run) = select_run_match_for_rename(&matches, &self.query)? else {
            bail!("no update-all run matched '{}'", self.query);
        };
        let metadata = if run.path.join("run-meta.json").exists() {
            crate::runs::rename_metadata(&run.path, trimmed, now_unix_ms_u64())?
        } else {
            let mut metadata = run.metadata.clone();
            metadata.display_name = trimmed.to_string();
            metadata.updated_unix_ms = now_unix_ms_u64();
            crate::runs::write_metadata_atomic(&run.path, &metadata)?;
            metadata
        };
        crate::ua_outln!(
            "Renamed run {} to {}",
            metadata.run_id,
            metadata.display_name
        );
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct RunSummaryJson {
    run_id: String,
    display_name: String,
    status: String,
    created_unix_ms: u64,
    updated_unix_ms: u64,
    selected_tasks: Vec<String>,
    task_count: Option<usize>,
    issue_count: Option<usize>,
    exit_code: Option<i32>,
    elapsed_ms: Option<u64>,
    run_json_status: String,
    path: String,
}

fn read_only_run_history_root(default_config_path: Option<PathBuf>) -> Result<PathBuf> {
    load_run_inspection_root(default_config_path)
        .map_err(|error| crate::InvalidPlan(format!("{error:#}")).into())
}

fn open_run_log(root: &Path, timestamps: bool) -> Result<Arc<RunLogSink>> {
    RunLogSink::new(root, timestamps).map(Arc::new).with_context(|| {
        "cannot initialize the authoritative run journal; no tasks started. Configure a writable absolute [logging].run_dir (logging.run_dir) or absolute XDG_STATE_HOME".to_string()
    })
}

fn task_run_outcome(result: &Result<()>) -> (&'static str, i32) {
    match result {
        Ok(()) => ("completed", 0),
        Err(error) if error.downcast_ref::<crate::Cancelled>().is_some() => ("canceled", 3),
        Err(error) if error.downcast_ref::<crate::InvalidPlan>().is_some() => ("failed", 3),
        Err(error) if error.downcast_ref::<crate::Deferred>().is_some() => ("failed", 2),
        Err(error) if error.downcast_ref::<crate::IntegrityFailure>().is_some() => ("failed", 4),
        Err(_) => ("failed", 1),
    }
}

fn select_run_match(
    matches: &[crate::runs::RunSummary],
) -> Result<Option<&crate::runs::RunSummary>> {
    if matches.len() <= 1 {
        return Ok(matches.first());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        if let Some(run) = matches.first() {
            crate::ua_errln!(
                "warning: multiple runs matched; using most recently updated {} ({})",
                run.metadata.display_name,
                run.metadata.run_id
            );
        }
        return Ok(matches.first());
    }
    print_run_table(matches);
    crate::ua_out!("multiple runs matched; select run number [1]: ");
    io::stdout().flush().ok();
    let mut input = String::new();
    io::stdin().read_line(&mut input).ok();
    let selected = input.trim().parse::<usize>().ok().unwrap_or(1);
    Ok(selected
        .checked_sub(1)
        .and_then(|idx| matches.get(idx))
        .or_else(|| matches.first()))
}

fn select_run_match_for_rename<'a>(
    matches: &'a [crate::runs::RunSummary],
    query: &str,
) -> Result<Option<&'a crate::runs::RunSummary>> {
    select_run_match_for_rename_with_tty(
        matches,
        query,
        io::stdin().is_terminal(),
        io::stdout().is_terminal(),
    )
}

fn select_run_match_for_rename_with_tty<'a>(
    matches: &'a [crate::runs::RunSummary],
    query: &str,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
) -> Result<Option<&'a crate::runs::RunSummary>> {
    if matches.len() <= 1 {
        return Ok(matches.first());
    }
    if stdin_is_tty && stdout_is_tty {
        return select_run_match(matches);
    }

    let mut exact_matches = matches
        .iter()
        .filter(|run| crate::runs::run_matches_exact_query(run, query));
    if let Some(first) = exact_matches.next() {
        if exact_matches.next().is_none() {
            return Ok(Some(first));
        }
    }

    bail!(
        "multiple update-all runs matched '{}'; non-interactive rename requires a unique exact run id, display name, or run directory name",
        query
    );
}

fn known_count(value: Option<usize>) -> String {
    value.map_or_else(|| "?".to_string(), |count| count.to_string())
}

fn print_run_table(runs: &[crate::runs::RunSummary]) {
    let now = now_unix_ms_u64();
    crate::ua_outln!(
        "{:<4} {:<24} {:<15} {:<10} {:<9} {:<9} {:>6} {:<12} path",
        "#",
        "display",
        "id",
        "status",
        "created",
        "modified",
        "issues",
        "tasks"
    );
    for (idx, run) in runs.iter().enumerate() {
        crate::ua_outln!(
            "{:<4} {:<24} {:<15} {:<10} {:<9} {:<9} {:>6} {:<12} {}",
            idx + 1,
            truncate_cell(&run.metadata.display_name, 24),
            truncate_cell(&run.metadata.run_id, 15),
            truncate_cell(&run.metadata.status, 10),
            truncate_cell(&relative_time_label(run.metadata.created_unix_ms, now), 9),
            truncate_cell(&relative_time_label(run.metadata.updated_unix_ms, now), 9),
            known_count(run.issue_count),
            truncate_cell(&run.metadata.selected_tasks.join(","), 12),
            run.path.display()
        );
    }
}

fn print_run_detail(run: &crate::runs::RunSummary) {
    crate::ua_outln!("Run: {}", run.metadata.display_name);
    crate::ua_outln!("ID: {}", run.metadata.run_id);
    crate::ua_outln!("Status: {}", run.metadata.status);
    let now = now_unix_ms_u64();
    crate::ua_outln!(
        "Created: {} ({})",
        run.metadata.created_unix_ms,
        relative_time_label(run.metadata.created_unix_ms, now)
    );
    crate::ua_outln!(
        "Updated: {} ({})",
        run.metadata.updated_unix_ms,
        relative_time_label(run.metadata.updated_unix_ms, now)
    );
    crate::ua_outln!("Path: {}", run.path.display());
    crate::ua_outln!("Run artifact: {}", run.run_json_status.as_str());
    crate::ua_outln!(
        "Exit code: {}",
        run.exit_code
            .map_or_else(|| "-".to_string(), |v| v.to_string())
    );
    crate::ua_outln!(
        "Elapsed ms: {}",
        run.elapsed_ms
            .map_or_else(|| "-".to_string(), |v| v.to_string())
    );
    crate::ua_outln!("Tasks: {}", run.metadata.selected_tasks.join(","));
    crate::ua_outln!("Task count: {}", known_count(run.task_count));
    crate::ua_outln!("Issue count: {}", known_count(run.issue_count));
}

fn runs_json(runs: &[crate::runs::RunSummary]) -> Vec<RunSummaryJson> {
    runs.iter().map(run_json).collect()
}

fn run_json(run: &crate::runs::RunSummary) -> RunSummaryJson {
    RunSummaryJson {
        run_id: run.metadata.run_id.clone(),
        display_name: run.metadata.display_name.clone(),
        status: run.metadata.status.clone(),
        created_unix_ms: run.metadata.created_unix_ms,
        updated_unix_ms: run.metadata.updated_unix_ms,
        selected_tasks: run.metadata.selected_tasks.clone(),
        task_count: run.task_count,
        issue_count: run.issue_count,
        exit_code: run.exit_code,
        elapsed_ms: run.elapsed_ms,
        run_json_status: run.run_json_status.as_str().to_string(),
        path: run.path.display().to_string(),
    }
}

fn truncate_cell(value: &str, width: usize) -> String {
    if value.chars().count() <= width {
        return value.to_string();
    }
    if width <= 3 {
        return ".".repeat(width);
    }
    let kept = width.saturating_sub(3);
    let mut out = value.chars().take(kept).collect::<String>();
    out.push_str("...");
    out
}

fn relative_time_label(timestamp_unix_ms: u64, now_unix_ms: u64) -> String {
    if timestamp_unix_ms == 0 {
        return "-".to_string();
    }
    let (future, delta_ms) = if timestamp_unix_ms > now_unix_ms {
        (true, timestamp_unix_ms.saturating_sub(now_unix_ms))
    } else {
        (false, now_unix_ms.saturating_sub(timestamp_unix_ms))
    };
    let secs = delta_ms / 1000;
    let label = if secs < 5 {
        return "now".to_string();
    } else if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3_600)
    } else if secs < 31_536_000 {
        format!("{}d", secs / 86_400)
    } else {
        format!("{}y", secs / 31_536_000)
    };
    if future {
        format!("in {label}")
    } else {
        format!("{label} ago")
    }
}

fn now_unix_ms_u64() -> u64 {
    u64::try_from(now_unix_ms()).unwrap_or(u64::MAX)
}

fn resolve_completion_mode(requested: Option<String>) -> Result<String> {
    let mode = requested
        .unwrap_or_else(|| "refresh".to_string())
        .trim()
        .to_ascii_lowercase();
    match mode.as_str() {
        "off" | "refresh" => Ok(mode),
        "refresh+audit" => bail!(
            "completion mode 'refresh+audit' is retired; use public 'refresh', or invoke the one-release legacy bridge explicitly with `update-all completions sync --apply --rc-root <absolute-root> --shell <shell> --audit-command <absolute-executable>`"
        ),
        other => bail!("invalid completion mode '{other}'; expected off or refresh"),
    }
}

struct CompletionPaths {
    rc_root: PathBuf,
    managed_root: PathBuf,
    powershell_root: Option<PathBuf>,
    catalog_path: PathBuf,
    registry_path: PathBuf,
}

struct TempCompletionCatalog {
    path: PathBuf,
}

impl TempCompletionCatalog {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempCompletionCatalog {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn resolve_completion_paths() -> CompletionPaths {
    let rc_root = env::var("RC_ROOT")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let managed_root = env::var("UPDATE_ALL_COMPLETION_ROOT")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_completion_managed_root);

    let catalog_path = env::var("UPDATE_ALL_COMPLETION_CATALOG")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| managed_root.join("cache/managed-tools.json"));

    let registry_path = env::var("UPDATE_ALL_COMPLETION_REGISTRY")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| managed_root.join("cache/audit-registry.json"));

    let powershell_root = env::var("UPDATE_ALL_POWERSHELL_ROOT")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var("UPDATE_ALL_POWERSHELL_ROOT")
                .ok()
                .filter(|p| !p.trim().is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            rc_root
                .parent()
                .map(|home| home.join(".config/update-all/powershell"))
        })
        .or_else(|| {
            env::var("HOME")
                .ok()
                .filter(|p| !p.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".config/update-all/powershell"))
        });

    CompletionPaths {
        rc_root,
        managed_root,
        powershell_root,
        catalog_path,
        registry_path,
    }
}

pub(crate) fn default_completion_managed_root() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local_app_data).join("update-all/completions");
        }
    }

    // The XDG specification ignores empty and relative base directories on Unix.
    if let Some(xdg_data_home) = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| !cfg!(unix) || path.is_absolute())
    {
        return xdg_data_home.join("update-all/completions");
    }

    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".local/share/update-all/completions");
    }

    env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("/"))
        .join(".local/share/update-all/completions")
}

fn resolve_managed_completion_root(
    explicit: Option<PathBuf>,
    defaults: &CompletionPaths,
) -> Result<PathBuf> {
    let root = explicit.unwrap_or_else(|| defaults.managed_root.clone());
    if !root.is_absolute() {
        bail!(
            "managed completion root must be absolute: {}",
            root.display()
        );
    }
    Ok(root)
}

fn write_completion_apply_managed_catalog(
    catalog: &crate::completions::registry::Registry,
    providers_csv: &str,
) -> Result<TempCompletionCatalog> {
    let filtered =
        crate::completions::filter_completion_catalog_for_providers(catalog, providers_csv);
    let payload = serde_json::to_vec_pretty(&filtered).context("serialize effective catalog")?;
    let base_ms = now_unix_ms();
    for attempt in 0..32 {
        let mut path = env::temp_dir();
        path.push(format!(
            "update-all-managed-catalog-{}-{base_ms}-{attempt}.json",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                if let Err(err) = file.write_all(&payload) {
                    let _ = fs::remove_file(&path);
                    return Err(err).with_context(|| {
                        format!(
                            "write temporary completion managed catalog {}",
                            path.display()
                        )
                    });
                }
                return Ok(TempCompletionCatalog { path });
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "create temporary completion managed catalog {}",
                        path.display()
                    )
                });
            }
        }
    }
    bail!("could not allocate temporary completion managed catalog path after 32 attempts")
}

fn parse_engine_mode_env(key: &str) -> Option<EngineMode> {
    let v = env::var(key).ok()?;
    parse_engine_mode(&v)
}

fn parse_ui_mode_env(key: &str) -> Option<UiMode> {
    let v = env::var(key).ok()?;
    parse_ui_mode(&v)
}

fn resolve_ui(ui: UiMode) -> Result<UiModeResolved> {
    Ok(resolve_ui_with_tty(ui, io::stdout().is_terminal()))
}

fn resolve_ui_with_tty(ui: UiMode, stdout_is_tty: bool) -> UiModeResolved {
    match ui {
        UiMode::Plain => UiModeResolved::Plain,
        UiMode::Dashboard => UiModeResolved::Dashboard,
        UiMode::Auto => {
            if stdout_is_tty {
                UiModeResolved::Dashboard
            } else {
                UiModeResolved::Plain
            }
        }
    }
}

fn ui_state_file() -> Option<PathBuf> {
    if let Ok(p) = env::var("UPDATE_ALL_UI_STATE_FILE") {
        if !p.trim().is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let cache_dir = env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var("HOME")
                .ok()
                .filter(|p| !p.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })?;
    Some(cache_dir.join("update_all_ui_mode.txt"))
}

fn persist_ui_choice(ui: UiMode) {
    let Some(path) = ui_state_file() else { return };
    let val = match ui {
        UiMode::Plain => "plain",
        UiMode::Dashboard => "dashboard",
        UiMode::Auto => return,
    };
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::write(path, format!("{val}\n"));
}

fn resolve_task_policies(cfg: &crate::config::RuntimeConfig) -> TaskPolicies {
    let npm_install_default = env_u64("UPDATE_ALL_NPM_INSTALL_TIMEOUT_SECS", 180);
    let pipx_upgrade_default = env_u64("UPDATE_ALL_PIPX_UPGRADE_TIMEOUT_SECS", 600);
    TaskPolicies {
        npm_install: cfg
            .policy_or_default("npm_install", TaskPolicy::new(npm_install_default, 0, 0)),
        pipx_upgrade: cfg
            .policy_or_default("pipx_upgrade", TaskPolicy::new(pipx_upgrade_default, 0, 0)),
        system_update: cfg.policy_or_default("system_update", TaskPolicy::new(3600, 0, 0)),
        aur_update: cfg.policy_or_default("aur_update", TaskPolicy::new(10800, 0, 0)),
        tool_update: cfg.policy_or_default("tool_update", TaskPolicy::new(600, 0, 0)),
        extra: cfg.tasks.clone(),
    }
}

fn env_u64(name: &str, fallback: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(fallback)
}

fn now_unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

fn map_dashboard_quit_behavior(
    value: ConfigDashboardQuitBehavior,
) -> crate::ui::DashboardQuitBehavior {
    match value {
        ConfigDashboardQuitBehavior::CancelAll => crate::ui::DashboardQuitBehavior::CancelAll,
        ConfigDashboardQuitBehavior::Detach => crate::ui::DashboardQuitBehavior::Detach,
    }
}

fn resolve_mouse_row_stride(runtime_cfg: &crate::config::RuntimeConfig) -> MouseRowStride {
    let configured = env::var("UPDATE_ALL_UI_MOUSE_ROW_STRIDE")
        .ok()
        .and_then(|v| ConfigMouseRowStrideMode::parse(&v))
        .unwrap_or(runtime_cfg.ui.mouse_row_stride);
    match configured {
        ConfigMouseRowStrideMode::Auto => MouseRowStride::Auto,
        ConfigMouseRowStrideMode::One => MouseRowStride::One,
        ConfigMouseRowStrideMode::Two => MouseRowStride::Two,
    }
}

// ---- `update-all completions ...` --------------------------------------------

#[derive(clap::Args, Debug)]
#[command(
    about = "Generate, publish, and inspect managed shell completions.",
    long_about = "Generate, publish, and inspect managed shell completions.\n\nUse `sync` to probe enabled providers and publish an immutable snapshot, then `init <shell>` to print the read-only startup line for Bash, Zsh, Fish, Elvish, or PowerShell. The `install` command and sync's `--apply` flag are explicit legacy compatibility surfaces for Zsh and PowerShell only. Managed completion sync starts from the repo catalog, then additively merges user entries from your config under `[[completions.tools]]`. Matching `(provider, name)` entries can disable a repo-managed tool on your machine without editing the repository. Catalog entries can mark trusted optional tools as ambient and can declare generic command candidates for fallback launch forms such as local package runners.\n\nWhen your config is not in the default location, pass the global `--config <path>` flag before `completions` so sync uses the same file."
)]
pub struct CompletionsCli {
    #[command(subcommand)]
    cmd: CompletionsCmd,
}

#[derive(clap::Subcommand, Debug)]
enum CompletionsCmd {
    /// Probe providers and write managed completion payloads.
    Sync(CompletionsSyncCli),
    /// Install the legacy binary-owned bootstrap for Zsh or PowerShell.
    Install(CompletionsInstallCli),
    /// Emit read-only shell init code for the active managed completion snapshot.
    Init(CompletionsInitCli),
    /// Inspect the active managed completion snapshot.
    Status(CompletionsStatusCli),
}

#[derive(clap::Args, Debug)]
#[command(
    about = "Probe completion-capable tools and write managed completion files.",
    long_about = "Probe completion-capable tools and write managed completion files.",
    after_help = "Managed completion sync starts from the repo catalog, then additively merges user config from `[[completions.tools]]` in the active update-all config file.\n\nBeginner authoring loop:\n  1. `update-all config init`\n  2. Add one `[[completions.tools]]` entry\n  3. `update-all config validate --strict`\n  4. `update-all completions sync --providers <provider>`\n  5. Source fresh output from `update-all completions init <shell>` at every shell startup. Do not paste the emitted line into a startup file: it names one immutable snapshot. Supported values are `bash`, `zsh`, `fish`, `elvish`, and `powershell`.\n\nThe explicit `--apply --shell <shell>` bridge is legacy compatibility wiring for Zsh and PowerShell only. If you keep your config somewhere else, use `update-all --config /path/to/config.toml completions sync ...`."
)]
struct CompletionsSyncCli {
    #[arg(
        long = "providers",
        help = "Comma-separated providers to probe (for example: npm,path,pipx,uv,go)"
    )]
    providers: String,

    #[arg(
        long = "discover",
        default_value_t = false,
        help = "Discover provider tools from the local machine instead of only the registry"
    )]
    discover: bool,

    #[arg(
        long = "report",
        default_value = "compact",
        help = "Choose completion sync reporting style"
    )]
    report: String,

    #[arg(
        long = "catalog",
        help = "Path to the managed completion catalog JSON used as the baseline tool list"
    )]
    catalog: Option<PathBuf>,

    #[arg(long = "registry", help = "Path to the completion audit registry JSON")]
    registry: Option<PathBuf>,

    #[arg(
        long = "rc-root",
        help = "Legacy shell rc root where managed completions and bootstrap files are written"
    )]
    rc_root: Option<PathBuf>,

    #[arg(
        long = "managed-root",
        help = "Absolute public root where immutable managed completion snapshots are published"
    )]
    managed_root: Option<PathBuf>,

    #[arg(
        long = "powershell-root",
        help = "PowerShell runtime root containing the modules directory"
    )]
    powershell_root: Option<PathBuf>,

    #[arg(
        long = "apply",
        default_value_t = false,
        help = "Explicitly run legacy Zsh or PowerShell bootstrap wiring and apply/audit"
    )]
    apply: bool,

    #[arg(
        long = "shell",
        action = clap::ArgAction::Append,
        help = "Completion shell to publish; repeat, configure a default list, or use 'all' alone"
    )]
    shell: Vec<String>,

    #[arg(
        long = "audit",
        default_value = "off",
        help = "Audit mode to use after --apply"
    )]
    audit: String,

    #[arg(
        long = "audit-command",
        help = "Exact absolute executable used by the explicit legacy audit bridge"
    )]
    audit_command: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
#[command(about = "Install the legacy binary-owned bootstrap for Zsh or PowerShell.")]
struct CompletionsInstallCli {
    #[arg(
        long = "shell",
        default_value = "zsh",
        help = "Shell bootstrap target to install"
    )]
    shell: String,

    #[arg(
        long = "rc-root",
        help = "Shell rc root where the binary-owned completion bootstrap is written"
    )]
    rc_root: PathBuf,

    #[arg(
        long = "powershell-root",
        help = "PowerShell runtime root containing the modules directory"
    )]
    powershell_root: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
#[command(
    about = "Emit read-only shell init code for the active managed completion snapshot.",
    after_help = "Source fresh output from this command at every shell startup. Do not paste the emitted line into a startup file: it names one immutable snapshot. Use the same managed root as `completions sync`."
)]
struct CompletionsInitCli {
    #[arg(value_name = "SHELL")]
    shell: String,

    #[arg(
        long = "managed-root",
        help = "Absolute public root where immutable managed completion snapshots are published"
    )]
    managed_root: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
#[command(about = "Inspect the active managed completion snapshot.")]
struct CompletionsStatusCli {
    #[arg(long = "json", default_value_t = false)]
    json: bool,

    #[arg(
        long = "managed-root",
        help = "Absolute public root where immutable managed completion snapshots are published"
    )]
    managed_root: Option<PathBuf>,
}

impl CompletionsCli {
    pub fn run(self, default_path: Option<PathBuf>) -> Result<()> {
        match self.cmd {
            CompletionsCmd::Sync(cli) => {
                let defaults = resolve_completion_paths();
                let audit_mode = cli.audit.trim().to_ascii_lowercase();
                if cli.rc_root.is_some() && cli.managed_root.is_some() {
                    bail!("--rc-root and --managed-root are mutually exclusive");
                }
                if cli.apply && cli.rc_root.is_none() {
                    bail!("--apply requires an explicit --rc-root compatibility target");
                }
                if !cli.apply
                    && (cli.powershell_root.is_some()
                        || cli.audit_command.is_some()
                        || cli.registry.is_some()
                        || audit_mode != "off")
                {
                    bail!(
                        "--powershell-root, --registry, --audit, and --audit-command require --apply"
                    );
                }
                if cli.apply && !matches!(audit_mode.as_str(), "off" | "fast" | "strict") {
                    bail!("invalid --audit '{}': expected off|fast|strict", cli.audit);
                }
                if cli.apply && audit_mode != "off" {
                    let audit_command = cli.audit_command.as_deref().context(
                        "--audit fast|strict requires an exact absolute --audit-command",
                    )?;
                    crate::completions::validate_exact_audit_command(audit_command)?;
                }
                let managed_root = if let Some(rc_root) = cli.rc_root.as_deref() {
                    if !rc_root.is_absolute() {
                        bail!("--rc-root must be absolute: {}", rc_root.display());
                    }
                    rc_root.join("shell/completions/.update-all-state")
                } else {
                    resolve_managed_completion_root(cli.managed_root, &defaults)?
                };
                let catalog_path = cli.catalog.unwrap_or_else(|| {
                    env::var("UPDATE_ALL_COMPLETION_CATALOG")
                        .ok()
                        .filter(|path| !path.trim().is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| managed_root.join("cache/managed-tools.json"))
                });
                let registry_path = cli.registry.unwrap_or_else(|| {
                    env::var("UPDATE_ALL_COMPLETION_REGISTRY")
                        .ok()
                        .filter(|path| !path.trim().is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| managed_root.join("cache/audit-registry.json"))
                });
                let runtime_config = load_runtime_config(default_path.clone())?;
                let shells = crate::completions::resolve_completion_shells(
                    &cli.shell,
                    &runtime_config.completions.shells,
                )?;
                if cli.apply && shells.len() != 1 {
                    bail!("--apply requires exactly one --shell target");
                }
                let rc_root = cli.rc_root.clone();
                let providers = cli.providers.clone();
                let res = crate::completions::completion_sync(CompletionSyncArgs {
                    providers_csv: providers.clone(),
                    discover: cli.discover,
                    report: cli.report,
                    catalog_path,
                    config_path: default_path,
                    rc_root: rc_root.clone(),
                    managed_root,
                    shells: shells.clone(),
                    progress_cb: None,
                })?;

                for line in &res.events {
                    crate::ua_outln!("{line}");
                }
                crate::ua_outln!("completion_outcome={}", res.outcome.as_str());

                let mut install_changed = false;
                if cli.apply {
                    let rc_root = rc_root
                        .clone()
                        .context("--apply requires an explicit --rc-root")?;
                    let shell = shells[0].as_event_name().to_string();
                    let powershell_root = cli
                        .powershell_root
                        .clone()
                        .or(defaults.powershell_root.clone());
                    let install = crate::completions::completion_install(
                        crate::completions::CompletionInstallArgs {
                            shell: shell.clone(),
                            rc_root: rc_root.clone(),
                            powershell_root: powershell_root.clone(),
                        },
                    )?;
                    install_changed = install.changed;
                    for line in &install.events {
                        crate::ua_outln!("{line}");
                    }
                    let managed_catalog = if audit_mode == "off" {
                        None
                    } else {
                        Some(write_completion_apply_managed_catalog(
                            &res.effective_catalog,
                            &providers,
                        )?)
                    };
                    let applied = crate::completions::completion_apply(
                        crate::completions::CompletionApplyArgs {
                            shell,
                            rc_root,
                            powershell_root,
                            registry_path,
                            managed_catalog_path: managed_catalog
                                .as_ref()
                                .map(|catalog| catalog.path().to_path_buf()),
                            discover: cli.discover,
                            audit_mode,
                            audit_command: cli.audit_command,
                        },
                    )?;
                    for line in applied.events {
                        crate::ua_outln!("{line}");
                    }
                }
                if !crate::util::cancel::is_cancel_requested() {
                    crate::ua_outln!("{}", res.result_footer(install_changed));
                }
            }
            CompletionsCmd::Install(cli) => {
                let defaults = resolve_completion_paths();
                let install = crate::completions::completion_install(
                    crate::completions::CompletionInstallArgs {
                        shell: cli.shell,
                        rc_root: cli.rc_root,
                        powershell_root: cli.powershell_root.or(defaults.powershell_root),
                    },
                )?;
                for line in install.events {
                    crate::ua_outln!("{line}");
                }
            }
            CompletionsCmd::Init(cli) => {
                let defaults = resolve_completion_paths();
                let root = resolve_managed_completion_root(cli.managed_root, &defaults)?;
                let init = crate::completions::completion_init(&cli.shell, root)?;
                crate::ua_out!("{}", init.shell_code);
            }
            CompletionsCmd::Status(cli) => {
                let defaults = resolve_completion_paths();
                let root = resolve_managed_completion_root(cli.managed_root, &defaults)?;
                let status = crate::completions::completion_status(root)?;
                if cli.json {
                    crate::ua_outln!("{}", serde_json::to_string_pretty(&status.status)?);
                } else {
                    crate::ua_outln!("managed_root={}", status.status.root.display());
                    crate::ua_outln!(
                        "current_snapshot={}",
                        status
                            .status
                            .current_snapshot
                            .as_deref()
                            .unwrap_or("<none>")
                    );
                    crate::ua_outln!(
                        "available_shells={}",
                        if status.status.available_shells.is_empty() {
                            "<none>".to_string()
                        } else {
                            status.status.available_shells.join(",")
                        }
                    );
                    crate::ua_outln!("active_bindings={}", status.status.active_bindings.len());
                    for binding in &status.status.active_bindings {
                        crate::ua_outln!(
                            "binding={}:{} provider={} executable={} classification={}",
                            binding.shell,
                            binding.command,
                            binding.provider,
                            binding.executable.display(),
                            binding.classification.as_deref().unwrap_or("unknown")
                        );
                    }
                    crate::ua_outln!(
                        "historical_snapshots={}",
                        status.status.historical_snapshots.len()
                    );
                    for snapshot in &status.status.historical_snapshots {
                        crate::ua_outln!(
                            "historical_snapshot={} modified_unix_ms={} bytes={} healthy={} issue={}",
                            snapshot.snapshot,
                            snapshot
                                .modified_unix_ms
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "unknown".to_string()),
                            snapshot.bytes,
                            snapshot.healthy,
                            snapshot.issue.as_deref().unwrap_or("-")
                        );
                    }
                    crate::ua_outln!("issues={}", status.status.issues.len());
                    for issue in &status.status.issues {
                        crate::ua_outln!(
                            "issue={}:{} outcome={} reason={}",
                            issue.provider,
                            issue.command,
                            issue.outcome,
                            issue.reason.as_deref().unwrap_or("-")
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(clap::Args, Debug)]
struct CommonUpdateCli {
    #[command(subcommand)]
    command: CommonUpdateCommand,
}

#[derive(clap::Subcommand, Debug)]
enum CommonUpdateCommand {
    /// Observe local installation state without network, repair or initialization.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Refresh authenticated release metadata without downloading or installing artifacts.
    Check {
        #[arg(long)]
        json: bool,
    },
    /// Opt this product into its authenticated managed installation.
    Install(CommonUpdateMutationCli),
    /// Apply an authenticated release to the existing managed installation.
    Apply(CommonUpdateMutationCli),
    /// Activate only the authenticated receipt-owned previous version, without network.
    Rollback {
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args, Debug)]
struct CommonUpdateMutationCli {
    #[arg(long)]
    json: bool,
    /// Use authenticated local candidate evidence and payloads only.
    #[arg(long)]
    offline: bool,
}

impl CommonUpdateCli {
    fn run(self) -> Result<()> {
        let (json, operation, result) = match self.command {
            CommonUpdateCommand::Status { json } => {
                (json, "status", crate::release::common_status()?)
            }
            CommonUpdateCommand::Check { json } => (json, "check", crate::release::common_check()?),
            CommonUpdateCommand::Install(cli) => (
                cli.json,
                "install",
                crate::release::common_install(cli.offline)?,
            ),
            CommonUpdateCommand::Apply(cli) => (
                cli.json,
                "apply",
                crate::release::common_apply(cli.offline)?,
            ),
            CommonUpdateCommand::Rollback { json } => {
                (json, "rollback", crate::release::common_rollback()?)
            }
        };
        if json {
            crate::ua_outln!("{}", serde_json::to_string(&result)?);
        } else {
            crate::ua_outln!("update-all update {operation}: {:?}", result.outcome);
            if result.operation == dev_tools_product::CommonOperation::UpdateStatus {
                use dev_tools_product::{CacheFreshness, InstallationState};

                if let Some(state) = result.installation_state {
                    let state = match state {
                        InstallationState::Managed => "managed",
                        InstallationState::External => "external",
                        InstallationState::Absent => "absent",
                        InstallationState::Unknown => "unknown",
                        InstallationState::NotApplicable => "not applicable",
                    };
                    crate::ua_outln!("Installation: {state}");
                }
                if let Some(version) = &result.installed_version {
                    crate::ua_outln!("Installed version: {version}");
                }
                if let Some(freshness) = result.cache_freshness {
                    let evidence = match freshness {
                        CacheFreshness::Fresh => "fresh",
                        CacheFreshness::Expired => "expired",
                        CacheFreshness::Absent => "not cached",
                        CacheFreshness::NotApplicable => "not applicable",
                    };
                    crate::ua_outln!("Release evidence: {evidence}");
                }
                if let Some(version) = &result.available_version {
                    crate::ua_outln!("Cached release: {version}");
                }
            }
            if let Some(kind) = result.error_kind {
                crate::ua_errln!("update {operation} failed: {kind:?}");
            }
        }
        if result.exit_code != 0 {
            return Err(crate::CommonOperationExit(result.exit_code).into());
        }
        Ok(())
    }
}

// ---- `update-all self ...` ---------------------------------------------------

#[derive(clap::Args, Debug)]
#[command(about = "Install and update update-all from authenticated releases.")]
pub struct SelfCli {
    #[command(subcommand)]
    cmd: SelfCmd,
}

#[derive(clap::Subcommand, Debug)]
enum SelfCmd {
    /// Install the latest authenticated stable release.
    Install(SelfOutputCli),
    /// Show local activation and retained rollback state without network access.
    Status(SelfOutputCli),
    /// Authenticate the latest stable release metadata without installing it.
    Check(SelfOutputCli),
    /// Download, verify, and atomically activate the latest stable release.
    Update(SelfOutputCli),
    /// Atomically reactivate the retained previous version.
    Rollback(SelfOutputCli),
}

#[derive(clap::Args, Debug)]
struct SelfOutputCli {
    #[arg(long = "json", default_value_t = false)]
    json: bool,
}

impl SelfCli {
    fn run_with_default_path(self, _default_path: Option<PathBuf>) -> Result<()> {
        match self.cmd {
            SelfCmd::Install(cli) => emit_release_result(
                crate::release::install(crate::release::Product::UpdateAll)?,
                cli.json,
            ),
            SelfCmd::Status(cli) => {
                let status = legacy_release_status(crate::release::Product::UpdateAll)?;
                if cli.json {
                    crate::ua_outln!("{}", serde_json::to_string_pretty(&status)?);
                } else {
                    crate::ua_outln!("Managed installation: {}", status.managed);
                    crate::ua_outln!(
                        "Installed version: {}",
                        status.installed_version.as_deref().unwrap_or("<unmanaged>")
                    );
                    crate::ua_outln!("Engine version: {}", status.engine_version);
                    crate::ua_outln!(
                        "Rollback version: {}",
                        status.previous_version.as_deref().unwrap_or("<none>")
                    );
                }
            }
            SelfCmd::Check(cli) => {
                let check = crate::release::check(crate::release::Product::UpdateAll)?;
                if cli.json {
                    crate::ua_outln!("{}", serde_json::to_string_pretty(&check)?);
                } else if check.update_available {
                    crate::ua_outln!(
                        "Update available: {} -> {} ({})",
                        check.installed_version.as_deref().unwrap_or("<unmanaged>"),
                        check.latest_version,
                        check.target
                    );
                } else {
                    crate::ua_outln!(
                        "Latest authenticated release is installed: {}",
                        check.latest_version
                    );
                }
            }
            SelfCmd::Update(cli) => emit_release_result(
                crate::release::update(crate::release::Product::UpdateAll)?,
                cli.json,
            ),
            SelfCmd::Rollback(cli) => emit_release_result(
                crate::release::rollback(crate::release::Product::UpdateAll)?,
                cli.json,
            ),
        }
        Ok(())
    }
}

fn legacy_release_status(product: crate::release::Product) -> Result<crate::release::Status> {
    crate::release::status(product).inspect_err(|error| {
        // The common exit marker suppresses main's diagnostics. Unlike the
        // canonical command, a failed legacy status has not emitted a result.
        if error.downcast_ref::<crate::CommonOperationExit>().is_some() {
            crate::ua_errln!(
                "release status failed; use update-all update status --json for details"
            );
        }
    })
}

fn emit_release_result(result: crate::release::Activation, json: bool) {
    if json {
        crate::ua_outln!(
            "{}",
            serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_string())
        );
    } else if result.changed {
        crate::ua_outln!(
            "Activated {} {} at {}",
            product_name(result.product),
            result.version.as_deref().unwrap_or("<unknown>"),
            result
                .path
                .as_ref()
                .map_or_else(|| "<none>".to_string(), |path| path.display().to_string())
        );
    } else {
        crate::ua_outln!(
            "{}: {}{}",
            product_name(result.product),
            result.outcome,
            result
                .version
                .as_deref()
                .map_or_else(String::new, |version| format!(" ({version})"))
        );
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ProductName {
    UpdateAll,
    DevCache,
    SyncConfigs,
    SkillsSync,
}

impl From<ProductName> for crate::release::Product {
    fn from(value: ProductName) -> Self {
        match value {
            ProductName::UpdateAll => Self::UpdateAll,
            ProductName::DevCache => Self::DevCache,
            ProductName::SyncConfigs => Self::SyncConfigs,
            ProductName::SkillsSync => Self::SkillsSync,
        }
    }
}

fn product_name(product: crate::release::Product) -> &'static str {
    product.id()
}

#[derive(clap::Args, Debug)]
#[command(about = "Install and update products through shared authenticated manifests.")]
struct ProductCli {
    #[command(subcommand)]
    cmd: ProductCmd,
}

#[derive(clap::Subcommand, Debug)]
enum ProductCmd {
    /// Install the latest stable release or an explicit authenticated offline bundle.
    Install(ProductActivationCli),
    /// Show local product activation state without network access.
    Status(ProductOutputCli),
    /// Authenticate the latest stable metadata without installing it.
    Check(ProductOutputCli),
    /// Update or install the latest stable release or an explicit authenticated offline bundle.
    Update(ProductActivationCli),
    /// Update only when the product command is already installed.
    UpdateIfInstalled(ProductOutputCli),
    /// Atomically reactivate the retained previous version.
    Rollback(ProductOutputCli),
    /// Authenticate and retain a historical native artifact without activation.
    Retain(ProductRetentionCli),
}

#[derive(clap::Args, Debug)]
struct ProductRetentionCli {
    #[command(flatten)]
    output: ProductOutputCli,
    /// Absolute path to the CURRENT accepted signed root document.
    #[arg(long, value_name = "ABS")]
    root_document: PathBuf,
    /// Absolute path to the original source-bound historical product manifest.
    #[arg(long, value_name = "ABS")]
    manifest: PathBuf,
    /// Absolute path to the native artifact authenticated by the manifest.
    #[arg(long, value_name = "ABS")]
    artifact: PathBuf,
}

#[derive(clap::Args, Debug)]
struct ProductOutputCli {
    #[arg(value_enum)]
    product: ProductName,
    #[arg(long = "json", default_value_t = false)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct ProductActivationCli {
    #[command(flatten)]
    output: ProductOutputCli,
    /// Use only the supplied signed bundle, without network access.
    #[arg(long, requires_all = ["root_document", "manifest", "artifact"])]
    offline: bool,
    /// Absolute path to the signed root document.
    #[arg(long, value_name = "ABS", requires = "offline")]
    root_document: Option<PathBuf>,
    /// Absolute path to the source-bound stable product-v2 manifest.
    #[arg(long, value_name = "ABS", requires = "offline")]
    manifest: Option<PathBuf>,
    /// Absolute path to the native artifact authenticated by the manifest.
    #[arg(long, value_name = "ABS", requires = "offline")]
    artifact: Option<PathBuf>,
}

impl ProductActivationCli {
    fn run(
        self,
        online: fn(crate::release::Product) -> Result<crate::release::Activation>,
    ) -> Result<()> {
        let product = self.output.product.into();
        let result = match (
            self.offline,
            self.root_document,
            self.manifest,
            self.artifact,
        ) {
            (false, None, None, None) => online(product)?,
            (true, Some(root_document), Some(manifest), Some(artifact)) => {
                crate::release::install_offline(
                    product,
                    &crate::release::OfflineBundlePaths {
                        root_document,
                        manifest,
                        artifact,
                    },
                )?
            }
            _ => bail!(
                "offline bundle intake requires --offline, --root-document, --manifest and --artifact together"
            ),
        };
        emit_release_result(result, self.output.json);
        Ok(())
    }
}

impl ProductCli {
    fn run(self) -> Result<()> {
        match self.cmd {
            ProductCmd::Install(cli) => cli.run(crate::release::install)?,
            ProductCmd::Status(cli) => {
                let status = legacy_release_status(cli.product.into())?;
                if cli.json {
                    crate::ua_outln!("{}", serde_json::to_string_pretty(&status)?);
                } else {
                    crate::ua_outln!(
                        "{} managed={} active={}",
                        product_name(status.product),
                        status.managed,
                        status.installed_version.as_deref().unwrap_or("<none>")
                    );
                }
            }
            ProductCmd::Check(cli) => {
                let check = crate::release::check(cli.product.into())?;
                if cli.json {
                    crate::ua_outln!("{}", serde_json::to_string_pretty(&check)?);
                } else {
                    crate::ua_outln!(
                        "{} latest={} update_available={}",
                        product_name(check.product),
                        check.latest_version,
                        check.update_available
                    );
                }
            }
            ProductCmd::Update(cli) => cli.run(crate::release::update)?,
            ProductCmd::UpdateIfInstalled(cli) => emit_release_result(
                crate::release::update_if_installed(cli.product.into())?,
                cli.json,
            ),
            ProductCmd::Rollback(cli) => {
                emit_release_result(crate::release::rollback(cli.product.into())?, cli.json)
            }
            ProductCmd::Retain(cli) => {
                let result = crate::release::retain_offline(
                    cli.output.product.into(),
                    &crate::release::OfflineBundlePaths {
                        root_document: cli.root_document,
                        manifest: cli.manifest,
                        artifact: cli.artifact,
                    },
                );
                if cli.output.json {
                    crate::ua_outln!("{}", serde_json::to_string(&result)?);
                } else {
                    crate::ua_outln!("{} product retain: {}", result.product, result.outcome);
                    if let Some(kind) = result.error_kind {
                        crate::ua_errln!("retention failed: {kind:?}");
                    }
                }
                if result.exit_code != 0 {
                    return Err(crate::CommonOperationExit(i32::from(result.exit_code)).into());
                }
            }
        }
        Ok(())
    }
}

// ---- `update-all config ...` -------------------------------------------------

#[derive(clap::Args, Debug)]
#[command(about = "Create and validate update-all configuration.")]
pub struct ConfigCli {
    #[command(subcommand)]
    cmd: ConfigCmd,
}

#[derive(clap::Subcommand, Debug)]
enum ConfigCmd {
    /// Write a starter configuration.
    Init(ConfigInitCli),
    /// Validate the selected configuration and external catalogs.
    Validate(ConfigValidateCli),
}

#[derive(clap::Args, Debug)]
struct ConfigInitCli {
    #[arg(long = "path")]
    path: Option<PathBuf>,

    #[arg(long = "force", default_value_t = false)]
    force: bool,
}

#[derive(clap::Args, Debug)]
struct ConfigValidateCli {
    #[arg(long = "path")]
    path: Option<PathBuf>,

    #[arg(long = "strict", default_value_t = false)]
    strict: bool,
}

impl ConfigCli {
    pub fn run_with_default_path(self, default_path: Option<PathBuf>) -> Result<()> {
        match self.cmd {
            ConfigCmd::Init(cli) => {
                let path = init_config_file(cli.path.or(default_path), cli.force)?;
                crate::ua_outln!("Wrote config: {}", path.display());
            }
            ConfigCmd::Validate(cli) => {
                let report = validate_config(cli.path.or(default_path), cli.strict)
                    .map_err(|error| crate::InvalidPlan(format!("{error:#}")))?;
                match report.path {
                    Some(path) => crate::ua_outln!("Config OK: {}", path.display()),
                    None => {
                        crate::ua_outln!("Config OK: no config file found, defaults will be used")
                    }
                }
                for warning in report.warnings {
                    crate::ua_errln!("warning: {warning}");
                }
            }
        }
        Ok(())
    }
}

// ---- `update-all list ...` ---------------------------------------------------

#[derive(clap::Args, Debug)]
#[command(
    about = "Print detected built-in updater tasks for the current host.",
    long_about = "Print detected built-in updater tasks for the current host.\n\nDetection is host-aware and only includes locally available built-ins. This includes npm-adjacent tools such as `skills` when they are directly executable or locally resolvable via `npx --no-install skills`."
)]
pub struct ListCli {
    #[arg(
        long = "detected",
        default_value_t = true,
        help = "Show detected built-in updater tasks for this host"
    )]
    detected: bool,

    #[arg(
        long = "json",
        default_value_t = false,
        help = "Emit machine-readable JSON"
    )]
    json: bool,
}

impl ListCli {
    pub fn run(self) -> Result<()> {
        let host_os = HostOs::current();
        let mut rows: Vec<(String, String)> = Vec::new();

        if self.detected {
            for task in detected_builtin_tasks(host_os)? {
                rows.push((task.id, format!("{} ({})", task.label, task.category)));
            }
        }

        rows.sort_by(|a, b| a.0.cmp(&b.0));

        if self.json {
            let payload: Vec<serde_json::Value> = rows
                .iter()
                .map(|(id, label)| {
                    serde_json::json!({
                        "id": id,
                        "label": label,
                        "host_os": host_os.as_str()
                    })
                })
                .collect();
            crate::ua_outln!("{}", serde_json::to_string_pretty(&payload)?);
            return Ok(());
        }

        crate::ua_outln!("Host OS: {}", host_os.as_str());
        if rows.is_empty() {
            crate::ua_outln!("No updaters detected.");
        } else {
            for (id, label) in rows {
                crate::ua_outln!("{id}: {label}");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/cli_release.rs"]
mod tests;
