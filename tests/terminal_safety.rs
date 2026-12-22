//! Diagnostics reach the terminal only through `diag!`, and TTY progress
//! only through `src/cli/progress.rs`.
//!
//! `diag!` (in `src/cli/mod.rs`) escapes control and bidi characters and
//! indents continuation lines (unit-tested beside it). Error
//! text is assembled from controller responses, log contents and file names,
//! far from where it is printed, so the escaping is applied at the one place
//! every diagnostic passes through instead of at each call site.
//! `src/cli/progress.rs` is the sole other stderr writer and is restricted to
//! static/scalar public parameters (`&'static str`, `usize`, `bool`) behind an
//! `is_terminal()` gate. This test enforces both boundaries across `src/`.
//!
//! Scope: stderr only. Report bodies on stdout escape the individual strings
//! they interpolate; `tests/inspect_cli.rs`, `tests/attribution.rs` and
//! `tests/series_hourly.rs` cover those renderers.

use std::fs;
use std::path::{Path, PathBuf};

mod common;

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

/// `(file, line)` of every direct stderr write. The needles are assembled at
/// runtime so this file does not match itself if it is ever scanned.
fn direct_stderr_writes(src_dir: &Path) -> Vec<(String, usize)> {
    let needles = [
        format!("eprint{}!(", "ln"),
        format!("eprint{}(", "!"),
        format!("io::{}()", "stderr"),
    ];
    let mut hits = Vec::new();
    for file in rust_sources(src_dir) {
        let name = file
            .strip_prefix(src_dir)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(&file).expect("readable source file");
        for (idx, line) in text.lines().enumerate() {
            if needles.iter().any(|n| line.contains(n.as_str())) {
                hits.push((name.clone(), idx + 1));
            }
        }
    }
    hits
}

/// Audit `cli/progress.rs`'s non-test code: every `pub` function parameter
/// (excluding `&self` / `&mut self`) must belong to the strict allow-list of
/// static/scalar types (`&'static str`, `usize`, `bool`), and no `eprint*!`
/// macro may appear. Returns violations so the check ships with a failing
/// negative control.
fn progress_surface_violations(source: &str) -> Vec<String> {
    const ALLOWED_TYPES: [&str; 3] = ["&'static str", "usize", "bool"];
    let prod = source.split("#[cfg(test)]").next().unwrap_or(source);
    let stripped: String = prod
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");

    let mut violations = Vec::new();
    if stripped.contains(&format!("eprint{}!(", "ln"))
        || stripped.contains(&format!("eprint{}(", "!"))
    {
        violations.push("uses eprint*/eprintln! directly".to_string());
    }
    if !stripped.contains(".is_terminal()") {
        violations.push("missing .is_terminal() guard".to_string());
    }

    // Collect every `pub... fn <name>(<params>)` signature across line wraps.
    let bytes = stripped.as_bytes();
    let mut pos = 0;
    while let Some(rel) = stripped[pos..].find("pub") {
        let start = pos + rel;
        let prev_ident =
            start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        pos = start + 3;
        if prev_ident {
            continue;
        }
        // Check whether this `pub` / `pub(...)` introduces a `fn`.
        let rest = &stripped[pos..];
        let after_vis = if let Some(after_open) = rest.strip_prefix('(') {
            let Some(close) = after_open.find(')') else {
                continue;
            };
            &after_open[close + 1..]
        } else if rest.starts_with(char::is_whitespace) {
            rest
        } else {
            continue;
        };
        let after_ws = after_vis.trim_start();
        let Some(after_fn) = after_ws.strip_prefix("fn ") else {
            continue;
        };
        let Some(open_paren) = after_fn.find('(') else {
            continue;
        };
        let fn_name = after_fn[..open_paren].trim();
        let params_start = &after_fn[open_paren + 1..];
        let mut depth = 1usize;
        let mut close_idx = None;
        for (i, ch) in params_start.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close_idx) = close_idx else {
            violations.push(format!("unclosed parameter list on `{fn_name}`"));
            continue;
        };
        let params = &params_start[..close_idx];
        for raw_param in params.split(',') {
            let p = raw_param.trim();
            if p.is_empty() || matches!(p, "self" | "&self" | "&mut self" | "mut self") {
                continue;
            }
            let Some((_, ty)) = p.split_once(':') else {
                violations.push(format!("untyped param `{p}` on `{fn_name}`"));
                continue;
            };
            let normalized: String = ty.split_whitespace().collect::<Vec<_>>().join(" ");
            if !ALLOWED_TYPES.contains(&normalized.as_str()) {
                violations.push(format!(
                    "disallowed param type `{normalized}` on `pub fn {fn_name}`"
                ));
            }
        }
    }
    violations
}

#[test]
fn stderr_is_written_only_by_the_diag_macro() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let hits = direct_stderr_writes(&src);

    // 1. Every stderr write in `src/` must live strictly in `cli/mod.rs` (the
    //    single `diag!` macro) or `cli/progress.rs` (static-label TTY progress).
    let mod_hits: Vec<usize> = hits
        .iter()
        .filter(|(f, _)| f == "cli/mod.rs")
        .map(|(_, line)| *line)
        .collect();
    let progress_hits: Vec<usize> = hits
        .iter()
        .filter(|(f, _)| f == "cli/progress.rs")
        .map(|(_, line)| *line)
        .collect();
    let other_hits: Vec<&(String, usize)> = hits
        .iter()
        .filter(|(f, _)| f != "cli/mod.rs" && f != "cli/progress.rs")
        .collect();
    assert!(
        other_hits.is_empty(),
        "direct stderr writes outside `diag!` and `cli/progress.rs`: {other_hits:?}"
    );

    // 2. `cli/mod.rs` keeps its exact single stderr hit inside `diag!`, passing
    //    every message through `diag_text` -> `sanitize_terminal`.
    assert_eq!(
        mod_hits.len(),
        1,
        "expected exactly one stderr write in cli/mod.rs (`diag!`), found lines: {mod_hits:?}"
    );
    let mod_text = fs::read_to_string(src.join("cli").join("mod.rs")).unwrap();
    let diag_line = mod_text.lines().nth(mod_hits[0] - 1).unwrap();
    assert!(
        diag_line.contains("diag_text(&"),
        "the diag! stderr write does not escape its text: {diag_line}"
    );
    let body = mod_text
        .split("pub(crate) fn diag_text(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("diag_text is defined in cli/mod.rs");
    assert!(
        body.contains("sanitize_terminal"),
        "diag_text no longer escapes control characters: {body}"
    );

    // 3. `cli/progress.rs` checks `is_terminal()` and every `pub` method
    //    takes ONLY allow-listed static/scalar parameters (`&'static str`,
    //    `usize`, `bool`), so untrusted data cannot reach stderr there.
    assert!(
        !progress_hits.is_empty(),
        "expected stderr handle in cli/progress.rs"
    );
    let progress_text = fs::read_to_string(src.join("cli").join("progress.rs")).unwrap();
    let violations = progress_surface_violations(&progress_text);
    assert!(
        violations.is_empty(),
        "cli/progress.rs terminal-safety contract violated: {violations:?}"
    );
}

/// Control: the progress allow-list catches dynamic string parameters in every
/// spelling (including lifetime-elided `&'_ str`, `String`, and multi-line `impl Display`).
#[test]
fn progress_surface_guard_rejects_dynamic_parameters() {
    for bad in [
        "impl P { fn x() { std::io::stderr().is_terminal(); } pub(crate) fn phase(&self, label: &'_ str) {} }",
        "impl P { fn x() { std::io::stderr().is_terminal(); } pub(crate) fn phase(\n  &self,\n  label: impl std::fmt::Display,\n) {} }",
        "impl P { fn x() { std::io::stderr().is_terminal(); } pub fn msg(&self, s: String) {} }",
    ] {
        let v = progress_surface_violations(bad);
        assert!(
            !v.is_empty(),
            "control failed: dynamic progress param not caught: {bad}"
        );
    }
}

/// Control: the scan finds a planted write. Without this the test above
/// would pass on a tree it could not read.
#[test]
fn scan_detects_a_planted_stderr_write() {
    let dir = common::unique_scratch("stderr-scan");
    fs::create_dir_all(dir.join("cli")).unwrap();
    fs::write(
        dir.join("cli").join("planted.rs"),
        format!(
            "fn f(e: &str) {{\n    eprint{}!(\"uniscope: {{e}}\");\n}}\n",
            "ln"
        ),
    )
    .unwrap();
    fs::write(dir.join("clean.rs"), "fn g() { println!(\"report\"); }\n").unwrap();

    let hits = direct_stderr_writes(&dir);
    fs::remove_dir_all(&dir).ok();

    assert_eq!(hits, vec![("cli/planted.rs".to_string(), 2)]);
}
