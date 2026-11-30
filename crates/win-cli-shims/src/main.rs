#![cfg(windows)]

use std::process::ExitCode;

use mimalloc::MiMalloc;
use win_cli_shims::run_from_args;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> ExitCode {
    if let Err(err) = run_from_args(std::env::args_os()) {
        eprintln!("wt error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
