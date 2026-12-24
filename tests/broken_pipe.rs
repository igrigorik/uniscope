//! A closed stdout (`uniscope ... | head`) ends the process quietly, not with
//! a panic, SIGABRT and a core dump.

use std::process::{Command, Stdio};

fn reader_closes_immediately(args: &[&str]) -> (std::process::ExitStatus, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_uniscope"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn uniscope");
    // Drop the read end before the child writes: its first write gets EPIPE.
    drop(child.stdout.take());
    let out = child.wait_with_output().expect("wait");
    (
        out.status,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn closed_stdout_exits_quietly() {
    // Several commands that print a large report without needing a log.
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
            !stderr.contains("panicked"),
            "{args:?} printed a panic:\n{stderr}"
        );
    }
}
