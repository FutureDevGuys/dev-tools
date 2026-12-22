//! The command line, including the commands every Dev Tools product shares.

use crate::{
    config::{self, Ports},
    failure::{Failure, Result},
    guard::{names, Guard},
    ruleset,
};
use clap::{CommandFactory, Parser, Subcommand};
use dev_tools_completion::Shell;
use dev_tools_installation::{write_atomic_document, DocumentAuthority};
use dev_tools_product::{BuildInfo, CommonOperation, OperationOutcome, OperationResult, ProductId};
use serde::Serialize;
use std::{ffi::OsString, io::Write, path::Path, path::PathBuf, process::ExitCode};

const NAME: &str = "port-guard";
const STARTER: &str = include_str!("../assets/starter.toml");
const UNIT: &str = include_str!("../assets/port-guard.service.in");
const NFTABLES_DROP_IN: &str = include_str!("../assets/nftables-drop-in.conf.in");
/// Only root can replace files there, which a program that root runs needs.
const INSTALLED: &str = "/usr/local/bin/port-guard";
const CONFIG: &str = "/etc/port-guard.d";
const STATE: &str = "/var/lib/port-guard";

/// Limit chosen ports to approved devices, whatever other firewall tools do.
#[derive(Parser)]
#[command(name = NAME, version, arg_required_else_help = true)]
struct Cli {
    /// Directory holding the configuration
    #[arg(long, global = true, value_name = "DIR", default_value = CONFIG, value_parser = plain_path)]
    config: PathBuf,
    /// Directory recording what was loaded
    #[arg(long, global = true, value_name = "DIR", default_value = STATE, value_parser = plain_path)]
    state: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a starter configuration to fill in
    Init,
    /// Load the guard, unless it is already up to date
    Apply {
        /// Fail unless the configuration guards these: 443/tcp or 5000-5010/udp
        #[arg(value_name = "PORT", value_parser = ports)]
        needed: Vec<Ports>,
    },
    /// Fail unless the guard is loaded and unchanged
    Verify {
        /// Also fail unless the configuration guards these: 443/tcp or 5000-5010/udp
        #[arg(value_name = "PORT", value_parser = ports)]
        needed: Vec<Ports>,
    },
    /// Show each service, who may reach it and how much was blocked
    Status,
    /// Print the firewall rules without loading them
    Render,
    /// Unload the guard, which leaves every guarded port unprotected
    Remove,
    /// Print the systemd unit that loads the guard at startup
    Unit {
        /// Print the addition for nftables.service instead
        #[arg(long)]
        nftables: bool,
        /// Where port-guard is installed
        #[arg(long, value_name = "PATH", default_value = INSTALLED, value_parser = plain_path)]
        executable: PathBuf,
    },
    /// Check the configuration and the live firewall without changing anything
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Describe this build
    BuildInfo {
        #[arg(long, required = true)]
        json: bool,
    },
    /// Print a shell completion script
    Completion { shell: Shell },
}

/// Runs the command line. The first argument is the program's own name.
pub fn main_entry(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    match run(&Cli::parse_from(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("{NAME}: {failure}");
            let code = failure.classify().0.code();
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}

fn run(cli: &Cli) -> Result<()> {
    let guard = || Guard::open(&cli.config, &cli.state);
    match &cli.command {
        Command::Init => init(&cli.config),
        Command::Apply { needed } => print(&Guard::apply(&cli.config, &cli.state, needed)?),
        Command::Verify { needed } => guard()?.verify(needed).map(drop),
        Command::Status => print(&guard()?.status()?),
        Command::Render => print(&ruleset::render(&config::load(&cli.config)?, &cli.state)),
        Command::Remove => {
            guard()?.remove()?;
            print("Nothing is guarded now.\n")
        }
        Command::Unit {
            nftables,
            executable,
        } => {
            let unit = if *nftables { NFTABLES_DROP_IN } else { UNIT };
            print(&fill_in(unit, executable, &cli.config, &cli.state))
        }
        Command::Doctor { json } => doctor(&Guard::inspect(&cli.config, &cli.state), *json),
        Command::BuildInfo { .. } => build_info(),
        Command::Completion { shell } => {
            let script = dev_tools_completion::render(*shell, Cli::command(), NAME)
                .map_err(|error| Failure::Operation(error.to_string()))?;
            print(&String::from_utf8_lossy(&script))
        }
    }
}

/// The unit must use the same configuration and state as the command that printed it.
fn fill_in(unit: &str, executable: &Path, config: &Path, state: &Path) -> String {
    let [executable, config, state] =
        [executable, config, state].map(|path| path.display().to_string());
    let mut apply = executable.clone();
    for (option, chosen, usual) in [("--config", &config, CONFIG), ("--state", &state, STATE)] {
        if chosen != usual {
            apply += &format!(" {option} {chosen}");
        }
    }
    unit.replace("@PATHS@", &format!("{config} {executable} {state}"))
        .replace("@APPLY@", &(apply + " apply"))
}

/// Never replaces a file, so it is safe to run again.
fn init(directory: &Path) -> Result<()> {
    let path = directory.join("port-guard.toml");
    let shown = path.display();
    let authority = DocumentAuthority {
        owner_uid: rustix::process::geteuid().as_raw(),
        mode: 0o600,
        limit: 1 << 20,
    };
    write_atomic_document(&path, STARTER.as_bytes(), &authority, None)
        .map_err(|error| Failure::Operation(format!("cannot write {shown}: {error:#}")))?;
    print(&format!(
        "Wrote {shown}. Fill it in, then run port-guard apply.\n"
    ))
}

fn doctor(guard: &Guard, json: bool) -> Result<()> {
    #[derive(Serialize)]
    struct Report<'a> {
        #[serde(flatten)]
        common: OperationResult,
        healthy: bool,
        services: Vec<&'a str>,
    }
    let inspection = guard.verify(&[]);
    let doctor = CommonOperation::Doctor;
    let common = match &inspection {
        Ok(_) => OperationResult::completed(product()?, doctor, OperationOutcome::Completed, false),
        Err(failure) => {
            let (category, outcome, kind) = failure.classify();
            OperationResult::failed(product()?, doctor, outcome, category, kind)
        }
    }
    .map_err(|error| Failure::Operation(error.to_string()))?;
    let services = inspection.as_ref().map(names).unwrap_or_default();
    if json {
        print_json(&Report {
            common,
            healthy: inspection.is_ok(),
            services,
        })?;
    } else if inspection.is_ok() {
        print(&format!("Healthy. Guarding {}.\n", services.join(", ")))?;
    }
    inspection.map(drop)
}

fn build_info() -> Result<()> {
    let info = BuildInfo::from_build_values(
        product()?,
        env!("CARGO_PKG_VERSION"),
        option_env!("DEV_TOOLS_GIT_COMMIT"),
        option_env!("DEV_TOOLS_GIT_DIRTY"),
        option_env!("DEV_TOOLS_BUILD_TARGET"),
        option_env!("DEV_TOOLS_BUILD_PROFILE"),
        option_env!("DEV_TOOLS_BUILD_UNIX"),
    )
    .map_err(|error| Failure::Operation(error.to_string()))?;
    print_json(&info)
}

fn product() -> Result<ProductId> {
    ProductId::parse(NAME).map_err(|error| Failure::Operation(error.to_string()))
}

fn print_json(value: &impl Serialize) -> Result<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| Failure::Operation(error.to_string()))?;
    print(&(text + "\n"))
}

/// Unlike print!, reports a closed pipe instead of panicking.
fn print(text: &str) -> Result<()> {
    std::io::stdout()
        .write_all(text.as_bytes())
        .map_err(|error| Failure::Operation(format!("cannot write output: {error}")))
}

fn ports(text: &str) -> std::result::Result<Ports, String> {
    Ports::try_from(text.to_owned())
}

/// Paths end up in a systemd unit and in the firewall table's comment, where spaces,
/// quotes and percent signs have a meaning and length is limited.
fn plain_path(text: &str) -> std::result::Result<PathBuf, String> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"/._+-".contains(&byte);
    if text.starts_with('/') && text.len() <= 90 && text.bytes().all(plain) {
        Ok(text.into())
    } else {
        Err("use an absolute path of up to 90 letters, digits and / . _ + -".to_owned())
    }
}
