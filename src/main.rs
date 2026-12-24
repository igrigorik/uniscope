//! The `uniscope` binary. Command definitions and dispatch live in `cli`.

mod cli;

use std::process::ExitCode;

/// Exit status for a closed stdout (128 + SIGPIPE), what a shell reports for a
/// process killed by SIGPIPE.
const EXIT_STDOUT_CLOSED: i32 = 141;

/// Make `uniscope ... | head` exit quietly.
///
/// Rust ignores SIGPIPE, so a write to a closed stdout returns `EPIPE`, and
/// `println!` turns that into a panic. The release profile sets
/// `panic = "abort"`, so the panic ends in SIGABRT, a "failed printing to
/// stdout" message and (where core dumps are enabled) a core file of the whole
/// heap. Restoring the default SIGPIPE action would also kill the process on a
/// reset controller connection, so only the stdout panic is intercepted here;
/// every other panic goes to the previous hook and still aborts.
fn exit_quietly_on_closed_stdout() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let text = info.to_string();
        if text.contains("failed printing to stdout") && text.contains("Broken pipe") {
            std::process::exit(EXIT_STDOUT_CLOSED);
        }
        previous(info);
    }));
}

fn main() -> ExitCode {
    exit_quietly_on_closed_stdout();
    cli::run()
}
