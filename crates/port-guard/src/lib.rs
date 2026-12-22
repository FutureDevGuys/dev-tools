//! Limits chosen ports to approved devices, whatever other firewall tools do.
//!
//! The command line is the whole interface: see `docs/port-guard.md`.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod cli;
#[cfg(target_os = "linux")]
mod config;
#[cfg(target_os = "linux")]
mod failure;
#[cfg(target_os = "linux")]
mod guard;
#[cfg(target_os = "linux")]
mod nft;
#[cfg(target_os = "linux")]
mod ruleset;

#[cfg(target_os = "linux")]
pub use cli::main_entry;

/// Runs the command line. The first argument is the program's own name.
#[cfg(not(target_os = "linux"))]
pub fn main_entry(_: impl IntoIterator<Item = std::ffi::OsString>) -> std::process::ExitCode {
    eprintln!("port-guard: only Linux is supported");
    std::process::ExitCode::from(3)
}
