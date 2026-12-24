//! Stamps the build's git revision into the binary, so every snapshot can say
//! which collector wrote it. The crate version alone cannot: it is the same
//! for every commit between two releases.
//!
//! Absence propagates: when the revision cannot be established, this emits
//! `unknown` rather than something that looks like a revision. `unknown` is a
//! fact; a wrong SHA is one that forensics would act on.
//!
//! One consequence worth knowing: `cargo package` and `cargo publish` verify
//! the crate from a copy under `target/package/`, which is not its own
//! repository, and that copy shares build output with the checkout. A local
//! build made right after packaging can therefore be stamped `unknown` until
//! a source file or the checked-out commit changes.

use std::path::Path;
use std::process::Command;

fn main() {
    // Cargo re-runs this script only when a listed path changes. Listing the
    // build inputs keeps the `-dirty` suffix current: an uncommitted edit
    // re-stamps the build.
    for path in [
        "build.rs",
        "Cargo.toml",
        "Cargo.lock",
        "src",
        "config",
        "skills",
    ] {
        rerun_if_changed(path);
    }
    println!("cargo:rustc-env=UNISCOPE_GIT_REV={}", revision());
    write_history_keys();
}

/// Generate `history_keys.rs`: every string literal in `src/` shaped like a
/// JSON object key. `Snapshot::load_for_history` keeps only these keys when it
/// parses an older snapshot, so a snapshot held for longitudinal rules costs a
/// fraction of the raw parsed response. The set over-approximates (any literal
/// qualifies, whatever it is used for) and is regenerated on every build, so a
/// rule that starts reading a new key keeps it without anyone editing a list.
/// The one thing it cannot see is a key assembled at runtime (`format!`);
/// `tests/history_slim.rs` pins that the slim and full loads agree.
fn write_history_keys() {
    fn walk(dir: &Path, out: &mut std::collections::BTreeSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs")
                && let Ok(text) = std::fs::read_to_string(&path)
            {
                let b = text.as_bytes();
                let key_byte = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.');
                for i in 0..b.len() {
                    if b[i] != b'"' {
                        continue;
                    }
                    let mut j = i + 1;
                    while j < b.len() && key_byte(b[j]) {
                        j += 1;
                    }
                    if j > i + 1 && j < b.len() && b[j] == b'"' {
                        // A dotted literal is a path (`reasons_bar_chart.phy_rate`):
                        // each segment is a key too.
                        for part in text[i + 1..j].split('.').filter(|p| !p.is_empty()) {
                            out.insert(part.to_string());
                        }
                        out.insert(text[i + 1..j].to_string());
                    }
                }
            }
        }
    }
    let mut keys = std::collections::BTreeSet::new();
    walk(Path::new("src"), &mut keys);
    let mut code = String::from("pub static HISTORY_KEYS: &[&str] = &[\n");
    for k in &keys {
        code.push_str(&format!("    {k:?},\n"));
    }
    code.push_str("];\n");
    if let Some(out) = std::env::var_os("OUT_DIR") {
        let _ = std::fs::write(Path::new(&out).join("history_keys.rs"), code);
    }
}

fn revision() -> String {
    // `git` searches parent directories for a repository. A copy of this
    // crate unpacked inside someone else's checkout (a vendored dependency, a
    // packaged copy, `cargo install` building under a git-managed directory)
    // must not be stamped with that repository's commit, so the work tree
    // root has to be this crate's own directory.
    let own_repository = match (git(&["rev-parse", "--show-toplevel"]), manifest_dir()) {
        (Some(top), Some(here)) => Path::new(&top).canonicalize().ok() == Some(here),
        _ => false,
    };
    if !own_repository {
        return "unknown".to_string();
    }

    // Re-stamp when the checked-out commit moves. Git is asked where these
    // files live because `.git` is a file, not a directory, in a linked work
    // tree, and refs there belong to the main repository.
    for name in ["HEAD", "refs", "packed-refs"] {
        if let Some(path) = git(&["rev-parse", "--git-path", name]) {
            rerun_if_changed(&path);
        }
    }

    let Some(sha) = git(&["rev-parse", "--short=12", "HEAD"]).filter(|s| !s.is_empty()) else {
        return "unknown".to_string();
    };
    match git(&["status", "--porcelain"]) {
        Some(changes) if changes.is_empty() => sha,
        Some(_) => format!("{sha}-dirty"),
        // The commit is known but the tree state is not; do not call it clean.
        None => format!("{sha}-unverified"),
    }
}

/// Cargo treats a listed path that does not exist as always changed, which
/// would re-run this script on every build, so only existing paths are listed.
fn rerun_if_changed(path: &str) {
    if Path::new(path).exists() {
        println!("cargo:rerun-if-changed={path}");
    }
}

fn manifest_dir() -> Option<std::path::PathBuf> {
    Path::new(&std::env::var_os("CARGO_MANIFEST_DIR")?)
        .canonicalize()
        .ok()
}

/// Trimmed stdout of a successful `git` call. An empty string is a valid
/// answer (a clean `status`), so emptiness is left to the caller.
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
}
