#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    port_guard::main_entry(std::env::args_os())
}
