//! The read-only guard.
//!
//! The HTTP client this crate links can send any method. "Read-only by
//! construction" is therefore "read-only by discipline", and this test is the
//! discipline made checkable. What it establishes, exactly:
//!
//!   1. request builders for mutating methods, generic dispatchers (`.run(`,
//!      `.request(`, `http::Request`, `http::Method`), and module-level
//!      shorthand calls (`ureq::get(`, `ureq::delete(`, …) are named NOWHERE
//!      in `src/`;
//!   2. the ability to speak to the network at all (the HTTP client crate, raw
//!      sockets) is confined to `src/transport.rs`, and spawning a subprocess
//!      is confined to `src/cli/mod.rs` (the macOS keychain lookup); and
//!   3. inside `src/transport.rs`, every FIELD ACCESS of the wrapped client
//!      is one of the two allowed call forms — a GET, or the POST used for
//!      read queries. Any other call on it, and any by-reference escape
//!      through field access, is a violation.
//!
//! Limits, stated plainly. This is a substring scan, not a proof: a
//! destructuring binding of the client, or a method name assembled from
//! pieces, would evade it and is held out by review. It also cannot say that a
//! POST is a read; that rests on the closed `Endpoint` enum in `registry.rs`,
//! whose POST entries are the controller's paged query endpoints.
//!
//! The scanner is deliberately simple enough that naming a forbidden builder
//! in prose trips it, which is why every needle is assembled at runtime. It
//! ships with controls that MUST fire: a probe that cannot fail has not been
//! run.

use std::fs;
use std::path::{Path, PathBuf};

mod common;

/// Must not appear anywhere in `src/`.
fn forbidden_everywhere() -> Vec<String> {
    let mut needles: Vec<String> = [
        "put", "patch", "delete", "request", "execute", "head", "options", "trace", "run",
    ]
    .iter()
    .map(|verb| format!(".{verb}("))
    .collect();
    // Free-function shorthands bypass `self.client` and its read-only agent config.
    for verb in [
        "get", "post", "put", "patch", "delete", "head", "options", "trace", "connect",
    ] {
        needles.push(format!("{}::{verb}(", "ureq"));
    }
    // A method or hand-built request passed as a value reopens every verb at once.
    needles.push(format!("{}::Method", "reqwest"));
    needles.push(format!("{}::Method", "http"));
    needles.push(format!("{}::Request", "http"));
    needles
}

/// Network-capable tokens allowed ONLY in src/transport.rs.
fn confined_to_transport() -> Vec<String> {
    vec![
        format!("{}::", "ureq"),
        format!("{}::", "reqwest"),
        format!("{}::", "hyper"),
        format!("Tcp{}", "Stream"),
        format!("Udp{}", "Socket"),
        format!("tokio::{}", "net"),
    ]
}

/// Subprocess spawning is allowed ONLY in src/cli/mod.rs: a child process is
/// a network client by another name.
fn confined_to_cli_mod() -> Vec<String> {
    vec![format!("Command::{}(", "new")]
}

/// Within transport.rs, every occurrence of `.client` must be the head of one
/// of exactly these two call forms.
fn allowed_client_heads() -> Vec<String> {
    vec![
        format!(".client.{}(", "get"),
        format!(".client.{}(", "post"),
    ]
}

const CLIENT_NEEDLE: &str = ".client";

#[derive(Debug, PartialEq)]
struct Violation {
    file: String,
    token: String,
}

fn rust_sources(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).expect("readable source dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Every `.client` occurrence that is not an allowed call head, rendered with
/// enough trailing context to read the offense in the failure message.
fn disallowed_client_uses(text: &str) -> Vec<String> {
    let allowed = allowed_client_heads();
    let mut bad = Vec::new();
    let mut from = 0;
    while let Some(pos) = text[from..].find(CLIENT_NEEDLE) {
        let abs = from + pos;
        if !allowed.iter().any(|head| text[abs..].starts_with(head)) {
            let mut end = (abs + 32).min(text.len());
            while !text.is_char_boundary(end) {
                end += 1;
            }
            bad.push(text[abs..end].to_string());
        }
        from = abs + CLIENT_NEEDLE.len();
    }
    bad
}

fn scan(src_dir: &Path) -> Vec<Violation> {
    let mut violations = Vec::new();
    let mut flag = |file: &str, token: String| {
        violations.push(Violation {
            file: file.to_string(),
            token,
        });
    };
    for file in rust_sources(src_dir) {
        let text = fs::read_to_string(&file).expect("readable source file");
        let name = file
            .strip_prefix(src_dir)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        for token in forbidden_everywhere() {
            if text.contains(&token) {
                flag(&name, token);
            }
        }
        if name == "transport.rs" {
            for offense in disallowed_client_uses(&text) {
                flag(&name, offense);
            }
        } else {
            for token in confined_to_transport() {
                if text.contains(&token) {
                    flag(&name, token);
                }
            }
        }
        if name != "cli/mod.rs" {
            for token in confined_to_cli_mod() {
                if text.contains(&token) {
                    flag(&name, token);
                }
            }
        }
    }
    violations
}

fn crate_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn scratch_dir(label: &str) -> PathBuf {
    common::unique_scratch(&format!("guard-{label}"))
}

#[test]
fn src_tree_reaches_no_mutating_method() {
    let violations = scan(&crate_src());
    assert!(
        violations.is_empty(),
        "read-only guard tripped — a mutating builder, unconfined network capability, or non-read client use reached src/: {violations:?}"
    );
}

/// Control: a planted mutating builder must be detected. If this control ever
/// passes with an empty scan, the guard above is decorative.
#[test]
fn scanner_detects_a_planted_mutating_builder() {
    for verb in ["put", "patch", "delete"] {
        let dir = scratch_dir("mutator");
        let planted = format!("fn evil(c: &C, u: &str) {{ c.{verb}(u).call(); }}");
        fs::write(dir.join("planted.rs"), planted).expect("write planted file");

        let violations = scan(&dir);
        fs::remove_dir_all(&dir).ok();

        assert_eq!(
            violations,
            vec![Violation {
                file: "planted.rs".to_string(),
                token: format!(".{verb}("),
            }],
            "control failed: a planted {verb} builder was not detected"
        );
    }
}

/// Control: generic dispatchers (`Agent::run`, `http::Request`, `http::Method`)
/// and module-level shorthands (`ureq::delete(`) must be detected.
#[test]
fn scanner_detects_a_method_passed_as_a_value() {
    let dir = scratch_dir("generic");
    let planted = format!(
        "fn evil(c: &C) {{ let r = {}::Request::builder().method({}::Method::DELETE); c.{}(r); }}",
        "http", "http", "run"
    );
    fs::write(dir.join("transport.rs"), planted).expect("write");

    let violations = scan(&dir);
    fs::remove_dir_all(&dir).ok();

    let tokens: Vec<&str> = violations.iter().map(|v| v.token.as_str()).collect();
    assert!(
        tokens.contains(&format!(".{}(", "run").as_str())
            && tokens.contains(&format!("{}::Method", "http").as_str())
            && tokens.contains(&format!("{}::Request", "http").as_str()),
        "generic dispatcher not caught: {violations:?}"
    );

    // Module-level free functions must also be rejected even inside transport.rs.
    let dir = scratch_dir("freefn");
    let planted = format!("fn evil(u: &str) {{ {}::{}(u).call(); }}", "ureq", "delete");
    fs::write(dir.join("transport.rs"), planted).expect("write");

    let violations = scan(&dir);
    fs::remove_dir_all(&dir).ok();

    assert_eq!(
        violations,
        vec![Violation {
            file: "transport.rs".to_string(),
            token: format!("{}::{}(", "ureq", "delete"),
        }],
        "free-function shorthand not caught: {violations:?}"
    );
}

/// Control: network capability outside transport.rs must be flagged even for
/// a read — confinement is part of what the guard establishes.
#[test]
fn scanner_confines_network_capability_to_transport() {
    for planted in [
        format!(
            "fn f() {{ let c = {}::Agent::new_with_defaults(); }}",
            "ureq"
        ),
        format!("fn f() {{ let c = {}::Client::new(); }}", "reqwest"),
        format!(
            "fn f() {{ let s = std::net::Tcp{}::connect(\"h:80\"); }}",
            "Stream"
        ),
    ] {
        let dir = scratch_dir("confine");
        fs::write(dir.join("sneaky.rs"), planted).expect("write");

        let violations = scan(&dir);
        fs::remove_dir_all(&dir).ok();

        assert_eq!(
            violations.len(),
            1,
            "expected exactly one violation: {violations:?}"
        );
        assert_eq!(violations[0].file, "sneaky.rs");
    }
}

/// Control: spawning a subprocess anywhere but cli/mod.rs must be flagged.
#[test]
fn scanner_confines_subprocesses_to_cli_mod() {
    let dir = scratch_dir("spawn");
    let planted = format!(
        "fn f() {{ std::process::Command::{}(\"curl\").arg(\"-X\").spawn(); }}",
        "new"
    );
    fs::create_dir_all(dir.join("cli")).expect("mkdir");
    fs::write(dir.join("cli").join("collect.rs"), &planted).expect("write");
    fs::write(dir.join("cli").join("mod.rs"), &planted).expect("write");

    let violations = scan(&dir);
    fs::remove_dir_all(&dir).ok();

    assert_eq!(
        violations,
        vec![Violation {
            file: "cli/collect.rs".to_string(),
            token: format!("Command::{}(", "new"),
        }],
        "subprocess confinement: {violations:?}"
    );
}

/// Control: any other call on the wrapped client INSIDE transport.rs must be
/// flagged, including when the call is split across lines.
#[test]
fn scanner_detects_other_client_calls_inside_transport() {
    for planted in [
        "impl S { fn evil(&self, u: &str) { self.client.get_or_insert(u); } }".to_string(),
        "impl S { fn evil(&self, u: &str) { self\n.client\n.post(u); } }".to_string(),
        "impl S { fn evil(&self) -> String { format!(\"{:?}\", self.client) } }".to_string(),
    ] {
        let dir = scratch_dir("other");
        fs::write(dir.join("transport.rs"), &planted).expect("write");

        let violations = scan(&dir);
        fs::remove_dir_all(&dir).ok();

        assert_eq!(
            violations.len(),
            1,
            "not caught: {planted:?} -> {violations:?}"
        );
        assert!(
            violations[0].token.starts_with(CLIENT_NEEDLE),
            "unexpected token: {violations:?}"
        );
    }
}

/// Control: the client escaping by reference inside transport.rs must be
/// flagged — a leaked handle is every method at once.
#[test]
fn scanner_detects_client_escape_inside_transport() {
    let dir = scratch_dir("escape");
    fs::write(
        dir.join("transport.rs"),
        "impl S { fn leak(&self) -> &Agent { &self.client } }",
    )
    .expect("write");

    let violations = scan(&dir);
    fs::remove_dir_all(&dir).ok();

    assert_eq!(
        violations.len(),
        1,
        "client escape not caught: {violations:?}"
    );
}

/// Positive control: the two allowed forms alone must NOT be flagged — a
/// guard that cries on legal use gets deleted, which is worse than a hole.
#[test]
fn scanner_accepts_the_allowed_read_forms() {
    let dir = scratch_dir("allowed");
    let legal = format!(
        "impl S {{ fn ok(&self, u: &Uri) {{ self.client.{}(u); self.client.{}(u); }} }}",
        "get", "post"
    );
    fs::write(dir.join("transport.rs"), legal).expect("write");

    let violations = scan(&dir);
    fs::remove_dir_all(&dir).ok();

    assert!(
        violations.is_empty(),
        "legal read forms flagged: {violations:?}"
    );
}
