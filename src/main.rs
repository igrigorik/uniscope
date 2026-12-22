//! The `uniscope` binary. Command definitions and dispatch live in `cli`.

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
