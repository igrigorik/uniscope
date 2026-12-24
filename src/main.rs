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
fn is_stdout_broken_pipe_panic(text: &str) -> bool {
    if !text.contains("failed printing to stdout") {
        return false;
    }
    // Unix formats EPIPE as "Broken pipe (os error 32)" (localized messages
    // still carry "(os error 32)"). Windows formats a closed pipe as
    // ERROR_NO_DATA (232, "The pipe is being closed.") or ERROR_BROKEN_PIPE
    // (109, "The pipe has been ended."). Keep other write errors (e.g. ENOSPC)
    // on the normal panic path.
    #[cfg(windows)]
    {
        text.contains("(os error 232)")
            || text.contains("(os error 109)")
            || text.contains("The pipe is being closed")
            || text.contains("The pipe has been ended")
    }
    #[cfg(not(windows))]
    {
        text.contains("Broken pipe") || text.contains("(os error 32)")
    }
}

fn exit_quietly_on_closed_stdout() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if is_stdout_broken_pipe_panic(&info.to_string()) {
            std::process::exit(EXIT_STDOUT_CLOSED);
        }
        previous(info);
    }));
}

fn main() -> ExitCode {
    exit_quietly_on_closed_stdout();
    cli::run()
}

#[cfg(test)]
mod tests {
    use super::is_stdout_broken_pipe_panic;

    #[test]
    fn broken_pipe_classifier_matches_platform_errors_and_rejects_other_panics() {
        #[cfg(not(windows))]
        {
            assert!(is_stdout_broken_pipe_panic(
                "failed printing to stdout: Broken pipe (os error 32)"
            ));
            assert!(is_stdout_broken_pipe_panic(
                "failed printing to stdout: Datenübergabe unterbrochen (os error 32)"
            ));
        }
        #[cfg(windows)]
        {
            assert!(is_stdout_broken_pipe_panic(
                "failed printing to stdout: The pipe is being closed. (os error 232)"
            ));
            assert!(is_stdout_broken_pipe_panic(
                "failed printing to stdout: The pipe has been ended. (os error 109)"
            ));
        }
        // Negative controls (Rule 2a): disk full and non-stdout panics must NOT
        // be swallowed as closed-stdout exits.
        assert!(!is_stdout_broken_pipe_panic(
            "failed printing to stdout: No space left on device (os error 28)"
        ));
        assert!(!is_stdout_broken_pipe_panic(
            "failed printing to stdout: There is not enough space on the disk. (os error 112)"
        ));
        assert!(!is_stdout_broken_pipe_panic(
            "socket write failed: Broken pipe (os error 32)"
        ));
    }
}
