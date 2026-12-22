//! `skills`: list, print, or install the bundled agent skill.
//!
//! The skill is a directory: `SKILL.md` and the reference pages it points
//! to. All of it is embedded in the binary, so an installed skill always
//! describes the binary that installed it.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Serialize;

use super::diag;
use super::{
    CatalogGroup, CatalogRow, SkillsAddArgs, SkillsArgs, SkillsCommand, SkillsListArgs,
    render_catalog,
};

/// The skill's entry point. Listed last in `BUNDLED_SKILL`.
const ENTRY: &str = "SKILL.md";

pub(crate) struct BundledSkillFile {
    pub(crate) path: &'static str,
    pub(crate) summary: &'static str,
    pub(crate) contents: &'static str,
}

/// Every file of `skills/uniscope/`, with path relative to the skill directory.
/// Paths use `/` on every platform.
///
/// `SKILL.md` is last because installation writes in this order: an
/// interrupted install then leaves reference pages nothing points to, never
/// an entry point whose pointers lead nowhere.
///
/// `tests/skill_bundle.rs` fails when this list and the directory differ.
pub(crate) const BUNDLED_SKILL: &[BundledSkillFile] = &[
    BundledSkillFile {
        path: "references/commands.md",
        summary: "every command, output format, label, and exit code",
        contents: include_str!("../../skills/uniscope/references/commands.md"),
    },
    BundledSkillFile {
        path: "references/config.md",
        summary: "controller, retention, quiet rules, and thresholds",
        contents: include_str!("../../skills/uniscope/references/config.md"),
    },
    BundledSkillFile {
        path: "references/experiments.md",
        summary: "predicting a change and grading it",
        contents: include_str!("../../skills/uniscope/references/experiments.md"),
    },
    BundledSkillFile {
        path: "references/operations.md",
        summary: "collecting, scheduling, doctor, prune, and macOS",
        contents: include_str!("../../skills/uniscope/references/operations.md"),
    },
    BundledSkillFile {
        path: "references/symptoms.md",
        summary: "symptom-to-command diagnostic chains",
        contents: include_str!("../../skills/uniscope/references/symptoms.md"),
    },
    BundledSkillFile {
        path: "references/rules/README.md",
        summary: "index of all 36 rules and why Wi-Fi defies intuition",
        contents: include_str!("../../skills/uniscope/references/rules/README.md"),
    },
    BundledSkillFile {
        path: "references/rules/governance.md",
        summary: "14 rules: channels, width, TX power, WLANs, DFS",
        contents: include_str!("../../skills/uniscope/references/rules/governance.md"),
    },
    BundledSkillFile {
        path: "references/rules/capacity.md",
        summary: "5 rules: channel overlap, neighbor CCI, airtime",
        contents: include_str!("../../skills/uniscope/references/rules/capacity.md"),
    },
    BundledSkillFile {
        path: "references/rules/coverage-throughput.md",
        summary: "4 rules: signal, PHY rate, client retries, coverage",
        contents: include_str!("../../skills/uniscope/references/rules/coverage-throughput.md"),
    },
    BundledSkillFile {
        path: "references/rules/roaming.md",
        summary: "3 rules: alternate AP, ping-pong, sticky roams",
        contents: include_str!("../../skills/uniscope/references/rules/roaming.md"),
    },
    BundledSkillFile {
        path: "references/rules/ap-health.md",
        summary: "9 rules: uplinks, PoE, port flaps, CPU, temp, mesh",
        contents: include_str!("../../skills/uniscope/references/rules/ap-health.md"),
    },
    BundledSkillFile {
        path: "references/rules/wan.md",
        summary: "1 rule: gateway WAN latency, drops, and failover",
        contents: include_str!("../../skills/uniscope/references/rules/wan.md"),
    },
    BundledSkillFile {
        path: ENTRY,
        summary: "judgment rules, triage sequence, and router",
        contents: include_str!("../../skills/uniscope/SKILL.md"),
    },
];

#[derive(Serialize)]
struct SkillsListEntryJson {
    path: &'static str,
    lines: usize,
    bytes: usize,
    summary: &'static str,
}

#[derive(Serialize)]
struct SkillsListJson {
    skill: &'static str,
    version: &'static str,
    files: Vec<SkillsListEntryJson>,
}

#[derive(Serialize)]
struct SkillsAddJson {
    ok: bool,
    skill: &'static str,
    version: &'static str,
    /// Where `SKILL.md` was written.
    installed_path: String,
    /// Every file written, relative to the skill directory.
    files: Vec<&'static str>,
    /// `~/.claude/skills/uniscope` when Claude Code is present: a symlink to
    /// the installed directory on Unix, a second copy of it on Windows.
    claude_link: Option<String>,
}

pub(crate) fn render_skills_catalog() -> String {
    let to_row = |f: &BundledSkillFile| CatalogRow {
        id: f.path,
        meta: format!("{:>3} lines", f.contents.lines().count()),
        detail: f.summary.to_string(),
        summary: None,
    };

    let entry_rows: Vec<CatalogRow<'_>> = BUNDLED_SKILL
        .iter()
        .filter(|f| f.path == ENTRY)
        .map(to_row)
        .collect();
    let ref_rows: Vec<CatalogRow<'_>> = BUNDLED_SKILL
        .iter()
        .filter(|f| f.path != ENTRY && !f.path.starts_with("references/rules/"))
        .map(to_row)
        .collect();
    let rule_rows: Vec<CatalogRow<'_>> = BUNDLED_SKILL
        .iter()
        .filter(|f| f.path.starts_with("references/rules/"))
        .map(to_row)
        .collect();

    let groups = [
        CatalogGroup {
            heading: "Entry Point",
            rows: entry_rows,
        },
        CatalogGroup {
            heading: "Reference Pages",
            rows: ref_rows,
        },
        CatalogGroup {
            heading: "Rule Explainers",
            rows: rule_rows,
        },
    ];
    let title = format!(
        "uniscope skills \u{2014} {} bundled files (v{})",
        BUNDLED_SKILL.len(),
        env!("CARGO_PKG_VERSION")
    );
    let footer = "\
Print one file with `uniscope skills show [FILE]`, explain one rule with
`uniscope check --explain <RULE>`, or install all files with `uniscope skills add`.";
    render_catalog(&title, &groups, footer)
}

/// Extract the ``## `<rule_id>` `` Markdown section from the embedded
/// `references/rules/*.md` chapters without duplicating a single byte in the binary.
pub(crate) fn find_rule_explainer(rule_id: &str) -> Option<&'static str> {
    let heading = format!("## `{rule_id}`");
    for f in BUNDLED_SKILL {
        if !f.path.starts_with("references/rules/") || f.path == "references/rules/README.md" {
            continue;
        }
        let text = f.contents;
        let start = if text.starts_with(&heading) && text[heading.len()..].starts_with(['\n', '\r'])
        {
            Some(0)
        } else {
            let needle_lf = format!("\n{heading}\n");
            let needle_crlf = format!("\n{heading}\r\n");
            text.find(&needle_lf)
                .or_else(|| text.find(&needle_crlf))
                .map(|idx| idx + 1)
        };
        if let Some(s) = start {
            let tail = &text[s..];
            let after_hdr = tail.find('\n').map_or(tail.len(), |i| i + 1);
            let end = tail[after_hdr..]
                .find("\n## ")
                .map_or(tail.len(), |rel| after_hdr + rel);
            return Some(tail[..end].trim_end());
        }
    }
    None
}

pub(crate) fn run(args: SkillsArgs) -> ExitCode {
    match args.command {
        SkillsCommand::List(list) => run_list(list),
        SkillsCommand::Show(show) => run_show(show.file.as_deref()),
        SkillsCommand::Add(add) => run_add(add),
    }
}

fn run_list(args: SkillsListArgs) -> ExitCode {
    if args.json {
        // Order entry point first, then references, matching `render_skills_catalog`.
        let ordered = BUNDLED_SKILL
            .iter()
            .filter(|f| f.path == ENTRY)
            .chain(BUNDLED_SKILL.iter().filter(|f| f.path != ENTRY));
        let payload = SkillsListJson {
            skill: "uniscope",
            version: env!("CARGO_PKG_VERSION"),
            files: ordered
                .map(|f| SkillsListEntryJson {
                    path: f.path,
                    lines: f.contents.lines().count(),
                    bytes: f.contents.len(),
                    summary: f.summary,
                })
                .collect(),
        };
        match serde_json::to_string_pretty(&payload) {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                diag!("uniscope: rendering: {e}");
                ExitCode::from(2)
            }
        }
    } else {
        print!("{}", render_skills_catalog());
        ExitCode::SUCCESS
    }
}

/// Print one bundled file. An agent that has the binary and not the
/// installed directory reads the reference pages this way.
fn run_show(file: Option<&str>) -> ExitCode {
    // A Windows user may type the separator their shell completes.
    let wanted = file.unwrap_or(ENTRY).replace('\\', "/");
    match BUNDLED_SKILL.iter().find(|f| f.path == wanted) {
        Some(f) => {
            print!("{}", f.contents);
            ExitCode::SUCCESS
        }
        None => {
            let names: Vec<&str> = BUNDLED_SKILL.iter().map(|f| f.path).collect();
            diag!(
                "uniscope: the bundled skill has no file {wanted:?}. It has: {}",
                names.join(", ")
            );
            ExitCode::from(2)
        }
    }
}

/// Write every bundled file under `skill_dir`, entry point last. Files
/// already there that the bundle does not name are left alone: the directory
/// may hold something the user put there.
fn write_bundle(skill_dir: &Path) -> Result<(), String> {
    for f in BUNDLED_SKILL {
        let dest = f
            .path
            .split('/')
            .fold(skill_dir.to_path_buf(), |path, part| path.join(part));
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        write_file_atomic(&dest, f.contents.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
    }
    Ok(())
}

fn run_add(args: SkillsAddArgs) -> ExitCode {
    let (target_dir, home_for_claude) = match args.dir {
        Some(dir) => (dir, None),
        None => match resolve_home_dir() {
            Ok(home) => (home.join(".agents").join("skills"), Some(home)),
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        },
    };

    let skill_dir = target_dir.join("uniscope");
    if let Err(e) = write_bundle(&skill_dir) {
        diag!("uniscope: {e}");
        return ExitCode::FAILURE;
    }
    let installed_path = skill_dir.join(ENTRY);

    let claude_link = match home_for_claude {
        Some(home) => match link_claude_skill(&home, &skill_dir) {
            Ok(link) => link,
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    if args.json {
        let payload = SkillsAddJson {
            ok: true,
            skill: "uniscope",
            version: env!("CARGO_PKG_VERSION"),
            installed_path: installed_path.display().to_string(),
            files: BUNDLED_SKILL.iter().map(|f| f.path).collect(),
            claude_link: claude_link.as_ref().map(|p| p.display().to_string()),
        };
        match serde_json::to_string_pretty(&payload) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                diag!("uniscope: json serialization failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "installed uniscope skill (v{}) -> {}",
            env!("CARGO_PKG_VERSION"),
            installed_path.display()
        );
        let listed: Vec<&str> = BUNDLED_SKILL
            .iter()
            .filter(|f| f.path == ENTRY)
            .chain(BUNDLED_SKILL.iter().filter(|f| f.path != ENTRY))
            .map(|f| f.path)
            .collect();
        let mut files_block = String::new();
        let prefix = format!("  {} file(s): ", BUNDLED_SKILL.len());
        let cont = " ".repeat(prefix.chars().count());
        uniscope::quiet::push_hanging_wrapped(
            &mut files_block,
            &prefix,
            &cont,
            &listed.join(", "),
            100,
        );
        print!("{files_block}");
        if let Some(link) = &claude_link {
            // Windows gets a copy: creating a symlink there needs a privilege
            // most accounts do not have.
            if cfg!(windows) {
                println!("copied claude skill            -> {}", link.display());
            } else {
                println!(
                    "linked claude skill            -> {} -> {}",
                    link.display(),
                    skill_dir.display()
                );
            }
        }
    }

    ExitCode::SUCCESS
}

/// Write `bytes` to `dest` via a sibling temporary file + fsync + rename so a
/// partial write never lands at `dest`.
fn write_file_atomic(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let parent = dest.parent().ok_or_else(|| {
        std::io::Error::new(ErrorKind::InvalidInput, "destination has no parent dir")
    })?;
    let file_name = dest.file_name().and_then(|n| n.to_str()).unwrap_or(ENTRY);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    Ok(())
}

/// Link `<home>/.claude/skills/uniscope` -> `<skill_dir>` when `<home>/.claude`
/// already exists. On Unix this creates (or refreshes) a symlink; on Windows it
/// writes a second copy of the skill under `<home>/.claude/skills/uniscope/`.
/// Either way the returned path is `<home>/.claude/skills/uniscope`.
///
/// Never deletes an unrelated non-symlink user directory.
fn link_claude_skill(home: &Path, skill_dir: &Path) -> Result<Option<PathBuf>, String> {
    let claude_dir = home.join(".claude");
    if !claude_dir.is_dir() {
        return Ok(None);
    }

    let claude_skills_dir = claude_dir.join("skills");
    fs::create_dir_all(&claude_skills_dir)
        .map_err(|e| format!("cannot create {}: {e}", claude_skills_dir.display()))?;

    let link_path = claude_skills_dir.join("uniscope");

    #[cfg(unix)]
    {
        match fs::symlink_metadata(&link_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    fs::remove_file(&link_path).map_err(|e| {
                        format!(
                            "cannot refresh existing symlink {}: {e}",
                            link_path.display()
                        )
                    })?;
                } else {
                    return Err(format!(
                        "refusing to overwrite existing non-symlink path at {}; remove or move it manually",
                        link_path.display()
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("cannot inspect {}: {e}", link_path.display()));
            }
        }

        std::os::unix::fs::symlink(skill_dir, &link_path).map_err(|e| {
            format!(
                "cannot symlink {} -> {}: {e}",
                link_path.display(),
                skill_dir.display()
            )
        })?;
        Ok(Some(link_path))
    }

    #[cfg(windows)]
    {
        let _ = skill_dir;
        match fs::symlink_metadata(&link_path) {
            Ok(meta) if !meta.is_dir() => {
                return Err(format!(
                    "refusing to overwrite existing non-directory path at {}; remove or move it manually",
                    link_path.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir_all(&link_path)
                    .map_err(|e| format!("cannot create {}: {e}", link_path.display()))?;
            }
            Err(e) => {
                return Err(format!("cannot inspect {}: {e}", link_path.display()));
            }
        }
        write_bundle(&link_path)?;
        Ok(Some(link_path))
    }
}

#[cfg(not(windows))]
fn resolve_home_dir() -> Result<PathBuf, String> {
    home_dir_from(std::env::var("HOME").ok())
}

#[cfg(windows)]
fn resolve_home_dir() -> Result<PathBuf, String> {
    home_dir_from_windows(
        std::env::var("USERPROFILE").ok(),
        std::env::var("HOME").ok(),
    )
}

#[cfg(not(windows))]
fn home_dir_from(home: Option<String>) -> Result<PathBuf, String> {
    match home.filter(|v| !v.is_empty()) {
        Some(home) => {
            if !Path::new(&home).is_absolute() {
                return Err(format!(
                    "HOME must be an absolute path (got {home:?}); pass --dir explicitly or set an absolute path"
                ));
            }
            Ok(PathBuf::from(home))
        }
        None => Err("HOME is not set; pass --dir explicitly".to_string()),
    }
}

#[cfg(windows)]
fn home_dir_from_windows(
    userprofile: Option<String>,
    home: Option<String>,
) -> Result<PathBuf, String> {
    for (var_name, val) in [("USERPROFILE", userprofile), ("HOME", home)] {
        if let Some(dir) = val.filter(|v| !v.is_empty()) {
            if !Path::new(&dir).is_absolute() {
                return Err(format!(
                    "{var_name} must be an absolute path (got {dir:?}); pass --dir explicitly or set an absolute path"
                ));
            }
            return Ok(PathBuf::from(dir));
        }
    }
    Err("neither USERPROFILE nor HOME is set; pass --dir explicitly".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn home_dir_rejects_relative_and_missing() {
        assert_eq!(
            home_dir_from(Some("/home/u".into())).unwrap(),
            PathBuf::from("/home/u")
        );
        let rel = home_dir_from(Some("relative/home".into())).unwrap_err();
        assert!(rel.contains("HOME") && rel.contains("absolute"), "{rel}");
        let missing = home_dir_from(None).unwrap_err();
        assert!(missing.contains("--dir"), "{missing}");
    }

    #[cfg(windows)]
    #[test]
    fn home_dir_rejects_relative_and_missing() {
        assert_eq!(
            home_dir_from_windows(Some(r"C:\Users\u".into()), None).unwrap(),
            PathBuf::from(r"C:\Users\u")
        );
        let rel = home_dir_from_windows(Some(r"relative\home".into()), None).unwrap_err();
        assert!(
            rel.contains("USERPROFILE") && rel.contains("absolute"),
            "{rel}"
        );
        let missing = home_dir_from_windows(None, None).unwrap_err();
        assert!(missing.contains("--dir"), "{missing}");
    }
}
