//! A closed stdout (`uniscope ... | head`) ends the process quietly, not with
//! a panic, SIGABRT and a core dump.

use std::process::{Command, Stdio};

fn reader_closes_immediately(args: &[&str]) -> (std::process::ExitStatus, String) {
    let (reader, writer) = std::io::pipe().expect("create stdout pipe");
    // Drop the read end BEFORE spawning so the child's very first write to
    // stdout hits EPIPE / ERROR_NO_DATA deterministically with no timing race.
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_uniscope"))
        .args(args)
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .output()
        .expect("run uniscope");
    (
        out.status,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn closed_stdout_exits_quietly() {
    // Several commands that print a report without needing a log.
    for args in [
        &["config", "defaults"][..],
        &["check", "--list-rules"][..],
        &["skills", "show", "references/commands.md"][..],
    ] {
        let (status, stderr) = reader_closes_immediately(args);
        assert_eq!(
            status.code(),
            Some(141),
            "{args:?} must exit 141, got {status:?}"
        );
        assert!(
            stderr.is_empty(),
            "{args:?} wrote unexpected stderr on closed stdout:\n{stderr}"
        );
    }
}
