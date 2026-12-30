//! The agent skill as a directory: what is bundled, what it may contain, and
//! whether the documentation's links lead anywhere.
//!
//! `skills/uniscope/` is embedded in the binary and installed as a whole,
//! and its `references/` pages are also the user documentation. Three things
//! follow, and each is checked here.
//!
//! 1. The binary bundles exactly the files in that directory. The list in
//!    `src/cli/skills.rs` is written by hand, so a page added to the
//!    directory and not to the list would never be installed.
//! 2. No bundled file contains query mechanics: a controller endpoint path,
//!    or `jq`. An agent reading the skill should have no way to learn to go
//!    around the binary.
//! 3. Every relative link, in the skill and in the other documents, points
//!    at a file that exists and, where it names a heading, at a heading that
//!    exists. A link out of the skill directory would be dead once the skill
//!    is installed somewhere else, so there may be none.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

mod common;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn skill_dir() -> PathBuf {
    repo().join("skills").join("uniscope")
}

/// Every file under `dir`, as `/`-separated paths relative to it.
fn files_under(dir: &Path) -> BTreeSet<String> {
    fn walk(dir: &Path, base: &Path, found: &mut BTreeSet<String>) {
        for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                walk(&path, base, found);
            } else {
                let relative = path.strip_prefix(base).expect("under the base");
                let parts: Vec<_> = relative
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                found.insert(parts.join("/"));
            }
        }
    }
    let mut found = BTreeSet::new();
    walk(dir, dir, &mut found);
    found
}

/// `uniscope skills show [FILE]`: exit code, stdout, stderr.
fn show(file: Option<&str>) -> (Option<i32>, Vec<u8>, String) {
    let mut command = common::uniscope();
    command.args(["skills", "show"]);
    if let Some(file) = file {
        command.arg(file);
    }
    let out = command.output().expect("the binary runs");
    (
        out.status.code(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_binary_bundles_exactly_the_files_of_the_skill_directory() {
    let on_disk = files_under(&skill_dir());
    assert!(
        on_disk.contains("SKILL.md") && on_disk.iter().any(|f| f.starts_with("references/")),
        "the skill directory should hold SKILL.md and reference pages: {on_disk:?}"
    );

    // Every file in the directory is printed, byte for byte, by `skills show`.
    for name in &on_disk {
        let (code, stdout, stderr) = show(Some(name));
        assert_eq!(
            code,
            Some(0),
            "{name} is in skills/uniscope/ and the binary does not bundle it. Add it to \
             BUNDLED_SKILL in src/cli/skills.rs. stderr: {stderr}"
        );
        let expected = fs::read(skill_dir().join(name)).expect("readable");
        assert!(
            stdout == expected,
            "`skills show {name}` differs from the file"
        );
    }

    // And the binary bundles nothing else: an unknown name is refused, and
    // the refusal lists what there is.
    let (code, stdout, stderr) = show(Some("references/no-such-page.md"));
    assert_eq!(code, Some(2), "an unknown file should be refused");
    assert!(stdout.is_empty(), "a refusal prints nothing to stdout");
    let listed: BTreeSet<String> = stderr
        .split("It has: ")
        .nth(1)
        .unwrap_or_else(|| panic!("the refusal should list the files: {stderr}"))
        .trim()
        .split(", ")
        .map(str::to_string)
        .collect();
    assert_eq!(
        listed, on_disk,
        "the files the binary bundles are not the files in skills/uniscope/"
    );

    // With no argument it prints the entry point.
    let (code, stdout, _) = show(None);
    assert_eq!(code, Some(0));
    assert!(stdout == fs::read(skill_dir().join("SKILL.md")).expect("readable"));
}

/// What a bundled file may not contain, as `(line number, what)`.
fn mechanics_in(text: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        for path in ["api/s/", "v2/api/", "api/self/", "integration/v1/"] {
            if line.contains(path) {
                found.push((index + 1, "a controller endpoint path"));
            }
        }
        // `jq` as a word, in prose or in a command. The one allowed use is
        // the sentence that says the skill needs none.
        let mentions_jq = line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word == "jq");
        if mentions_jq && !line.contains("reaching for `jq`") {
            found.push((index + 1, "`jq`"));
        }
    }
    found
}

#[test]
fn no_bundled_file_teaches_a_way_around_the_binary() {
    for name in files_under(&skill_dir()) {
        let text = fs::read_to_string(skill_dir().join(&name)).expect("readable");
        let found = mechanics_in(&text);
        assert!(
            found.is_empty(),
            "skills/uniscope/{name} contains query mechanics: {found:?}"
        );
    }
}

#[test]
fn the_mechanics_check_can_fail() {
    assert_eq!(
        mechanics_in("Run `check`, then read the falsifier."),
        vec![]
    );
    assert_eq!(mechanics_in("ok\nGET api/s/default/stat/device").len(), 1);
    assert_eq!(mechanics_in("POST v2/api/site/x/system-log/all").len(), 1);
    assert_eq!(mechanics_in("GET integration/v1/sites").len(), 1);
    assert_eq!(
        mechanics_in("uniscope check --json | jq .findings").len(),
        1
    );
    assert_eq!(mechanics_in("pipe it through jq").len(), 1);
    // Not `jq`: a longer word that contains it.
    assert_eq!(mechanics_in("the jquery of it").len(), 0);
    // The skill's own sentence about not needing it.
    assert_eq!(
        mechanics_in("If you find yourself reaching for `jq`, stop.").len(),
        0
    );
}

/// GitHub's anchor for a heading: lower case, punctuation dropped, spaces
/// turned into hyphens.
fn anchor_of(heading: &str) -> String {
    heading
        .trim()
        .chars()
        .filter_map(|c| match c {
            c if c.is_alphanumeric() => Some(c.to_ascii_lowercase()),
            ' ' | '-' => Some('-'),
            '_' => Some('_'),
            _ => None,
        })
        .collect()
}

/// The anchors of every heading in a Markdown document, outside code fences.
/// An anchor already taken in the document gets `-1`, `-2`, … appended until
/// it is free, as GitHub does, so every heading has an anchor of its own.
fn anchors_in(text: &str) -> BTreeSet<String> {
    let mut fenced = false;
    let mut anchors = BTreeSet::new();
    for line in text.lines() {
        if line.starts_with("```") {
            fenced = !fenced;
        } else if !fenced && line.starts_with('#') {
            let base = anchor_of(line.trim_start_matches('#'));
            let mut anchor = base.clone();
            let mut n = 0;
            while anchors.contains(&anchor) {
                n += 1;
                anchor = format!("{base}-{n}");
            }
            anchors.insert(anchor);
        }
    }
    anchors
}

/// Every link target `](...)` or HTML `src="..."` / `srcset="..."` in a
/// document, outside code fences.
fn link_targets(text: &str) -> Vec<String> {
    let mut fenced = false;
    let mut targets = Vec::new();
    for line in text.lines() {
        if line.starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find("](") {
            rest = &rest[at + 2..];
            if let Some(end) = rest.find(')') {
                targets.push(rest[..end].to_string());
                rest = &rest[end..];
            }
        }
        for attr in ["src=\"", "srcset=\""] {
            let mut scan = line;
            while let Some(at) = scan.find(attr) {
                let prev = at
                    .checked_sub(1)
                    .and_then(|idx| scan.as_bytes().get(idx))
                    .copied();
                scan = &scan[at + attr.len()..];
                // Match standalone `src=` / `srcset=` attributes (preceded by whitespace).
                if !prev.is_some_and(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                if let Some(end) = scan.find('"') {
                    targets.push(scan[..end].to_string());
                    scan = &scan[end..];
                }
            }
        }
    }
    targets
}

/// Why a document's relative links are broken, if any are. `document` is the
/// path of the file; `must_stay_within`, when given, is a directory no link
/// may leave.
fn broken_links(document: &Path, text: &str, must_stay_within: Option<&Path>) -> Vec<String> {
    let mut broken = Vec::new();
    let here = document.parent().expect("a document has a directory");
    for target in link_targets(text) {
        if target.starts_with("http://") || target.starts_with("https://") {
            continue;
        }
        if target.starts_with("mailto:") {
            continue;
        }
        let (file, anchor) = match target.split_once('#') {
            Some((file, anchor)) => (file, Some(anchor)),
            None => (target.as_str(), None),
        };
        let destination = if file.is_empty() {
            document.to_path_buf()
        } else {
            file.split('/')
                .fold(here.to_path_buf(), |path, part| match part {
                    ".." => path.parent().map(Path::to_path_buf).unwrap_or(path),
                    "." | "" => path,
                    part => path.join(part),
                })
        };
        if let Some(within) = must_stay_within
            && !destination.starts_with(within)
        {
            broken.push(format!("{target}: leaves the skill directory"));
            continue;
        }
        if !destination.exists() {
            broken.push(format!("{target}: no such file"));
            continue;
        }
        if let Some(anchor) = anchor
            && destination.is_file()
        {
            let there = fs::read_to_string(&destination).expect("readable");
            if !anchors_in(&there).contains(anchor) {
                broken.push(format!("{target}: no heading with that anchor"));
            }
        }
    }
    broken
}

#[test]
fn every_relative_link_in_the_documentation_leads_somewhere() {
    let repo = repo();
    let mut documents = vec![
        repo.join("README.md"),
        repo.join("AGENTS.md"),
        repo.join("SECURITY.md"),
    ];
    for name in files_under(&repo.join("docs")) {
        if name.ends_with(".md") {
            documents.push(repo.join("docs").join(name));
        }
    }
    let skill = skill_dir();
    let mut problems = Vec::new();
    for document in &documents {
        let text = fs::read_to_string(document).expect("readable");
        for problem in broken_links(document, &text, None) {
            problems.push(format!("{}: {problem}", document.display()));
        }
    }
    // Inside the skill a link may not leave the directory: the skill is
    // installed elsewhere, without the rest of the repository.
    for name in files_under(&skill) {
        let document = name.split('/').fold(skill.clone(), |p, part| p.join(part));
        let text = fs::read_to_string(&document).expect("readable");
        for problem in broken_links(&document, &text, Some(&skill)) {
            problems.push(format!("skills/uniscope/{name}: {problem}"));
        }
    }
    assert!(
        problems.is_empty(),
        "broken links:\n{}",
        problems.join("\n")
    );
}

#[test]
fn the_link_check_can_fail() {
    let skill = skill_dir();
    let page = skill.join("references").join("commands.md");
    let none: Vec<String> = Vec::new();
    // Sound: a sibling page, a heading on it, the entry point one level up,
    // and a web address.
    let sound = "[a](config.md) [b](config.md#where-the-file-lives) [c](../SKILL.md) \
                 [d](https://example.invalid/x)";
    assert_eq!(broken_links(&page, sound, Some(&skill)), none);
    // A file that does not exist.
    assert_eq!(
        broken_links(&page, "[a](no-such-page.md)", Some(&skill)),
        vec!["no-such-page.md: no such file"]
    );
    // HTML <picture>/<source>/<img> asset paths are checked too.
    assert_eq!(
        broken_links(
            &repo().join("README.md"),
            "<picture><source srcset=\"docs/missing-dark.svg\"><img src=\"docs/missing.svg\"></picture>",
            None
        ),
        vec![
            "docs/missing.svg: no such file",
            "docs/missing-dark.svg: no such file"
        ]
    );
    // A heading that does not exist on a file that does.
    assert_eq!(
        broken_links(&page, "[a](config.md#no-such-heading)", Some(&skill)),
        vec!["config.md#no-such-heading: no heading with that anchor"]
    );
    // A link out of the skill directory, to a file that exists.
    assert_eq!(
        broken_links(&page, "[a](../../../README.md)", Some(&skill)),
        vec!["../../../README.md: leaves the skill directory"]
    );
    // The same link is fine from a document that is not part of the skill.
    assert_eq!(broken_links(&page, "[a](../../../README.md)", None), none);
    // A link inside a code fence is an example, not a link.
    assert_eq!(
        broken_links(&page, "```\n[a](no-such-page.md)\n```", Some(&skill)),
        none
    );
}

/// The README states how many rules there are. The binary is the authority.
#[test]
fn the_rule_count_the_readme_states_is_the_number_the_binary_lists() {
    let out = common::uniscope()
        .args(["check", "--list-rules"])
        .output()
        .expect("the binary runs");
    assert_eq!(out.status.code(), Some(0));
    let listing = String::from_utf8(out.stdout).expect("utf-8");
    // A rule line: two spaces, `family.name`, then what kind of rule it is.
    let rules = listing
        .lines()
        .filter(|line| {
            let mut words = line.split_whitespace();
            line.starts_with("  ")
                && words.next().is_some_and(|name| name.contains('.'))
                && words
                    .next()
                    .is_some_and(|kind| kind == "predicate" || kind == "measurement")
        })
        .count();
    assert!(rules > 10, "could not read the rule listing:\n{listing}");

    let readme = fs::read_to_string(repo().join("README.md")).expect("readable");
    let stated: Vec<&str> = readme
        .match_indices(" rules")
        .filter_map(|(at, _)| readme[..at].rsplit(' ').next())
        .filter(|word| word.chars().all(|c| c.is_ascii_digit()) && !word.is_empty())
        .collect();
    assert!(
        !stated.is_empty(),
        "README.md no longer states a rule count; drop this test or restore the count"
    );
    for count in stated {
        assert_eq!(
            count,
            rules.to_string(),
            "README.md says {count} rules; `check --list-rules` lists {rules}"
        );
    }
}

#[test]
fn a_repeated_heading_gets_a_numbered_anchor() {
    let anchors =
        anchors_in("# Example\n\ntext\n\n## Example\n\n```\n# Example\n```\n\n### Example\n");
    let expected: BTreeSet<String> = ["example", "example-1", "example-2"]
        .into_iter()
        .map(str::to_string)
        .collect();
    // Three headings, and the line inside the code fence is not one.
    assert_eq!(anchors, expected);

    // A heading whose own text is a numbered anchor that is already taken.
    let anchors = anchors_in("# Example\n# Example\n# Example 1\n");
    assert_eq!(anchors.len(), 3, "{anchors:?}");
    assert!(anchors.contains("example-1-1"), "{anchors:?}");
}

#[test]
fn headings_become_the_anchors_github_gives_them() {
    for (heading, anchor) in [
        (" Where the file lives", "where-the-file-lives"),
        (
            " `check`: findings, each with evidence and a falsifier",
            "check-findings-each-with-evidence-and-a-falsifier",
        ),
        (
            " `[[context]]` — what you know that the controller cannot",
            "context--what-you-know-that-the-controller-cannot",
        ),
        (" 3. Hand it to your agent", "3-hand-it-to-your-agent"),
    ] {
        assert_eq!(anchor_of(heading), anchor);
    }
}

#[test]
fn every_rule_in_catalog_has_a_complete_explainer_and_no_orphans_exist() {
    let catalog = uniscope::check::rule_catalog();
    let catalog_ids: BTreeSet<&str> = catalog.iter().map(|r| r.id).collect();
    assert!(!catalog_ids.is_empty());

    // 1. Every rule in `rule_catalog()` resolves via `uniscope check --explain <RULE>`
    //    and carries all three required template subsections, wrapped <= 100 cols on prose.
    for r in &catalog {
        let out = common::uniscope()
            .args(["check", "--explain", r.id])
            .output()
            .expect("binary runs");
        assert_eq!(
            out.status.code(),
            Some(0),
            "missing explainer for rule {}: {}",
            r.id,
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        let expected_hdr = format!("## `{}`", r.id);
        assert!(
            text.starts_with(&expected_hdr),
            "explainer for {} does not start with {expected_hdr:?}:\n{text}",
            r.id
        );
        for required in [
            "### What's going on",
            "### What `uniscope` checks",
            "### Best practice & how to reason about it",
        ] {
            assert!(
                text.contains(required),
                "explainer for {} is missing section {required:?}",
                r.id
            );
        }
        let mut in_fence = false;
        for (idx, line) in text.lines().enumerate() {
            if line.starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if !in_fence
                && !line.starts_with('#')
                && !line.starts_with('|')
                && !line.split_whitespace().all(|w| w.chars().count() > 80)
            {
                assert!(
                    line.chars().count() <= 100,
                    "explainer for {} line {} exceeds 100 cols ({}): {line:?}",
                    r.id,
                    idx + 1,
                    line.chars().count()
                );
            }
        }
    }

    // 2. Every `## \`<id>\`` heading in `skills/uniscope/references/rules/*.md` (excluding README)
    //    corresponds to an active rule in `rule_catalog()` (no stale/misspelled headings).
    let rules_dir = skill_dir().join("references").join("rules");
    let mut documented_ids = BTreeSet::new();
    for name in files_under(&rules_dir) {
        if name == "README.md" {
            continue;
        }
        let content = fs::read_to_string(rules_dir.join(&name)).expect("readable");
        let mut fenced = false;
        for line in content.lines() {
            if line.starts_with("```") {
                fenced = !fenced;
            } else if !fenced
                && let Some(rest) = line.strip_prefix("## `")
                && let Some(id) = rest.strip_suffix('`')
            {
                assert!(
                    catalog_ids.contains(id),
                    "orphaned/misspelled rule heading `## `{id}`` in skills/uniscope/references/rules/{name}"
                );
                assert!(
                    documented_ids.insert(id.to_string()),
                    "duplicate explainer heading for {id} in skills/uniscope/references/rules/{name}"
                );
            }
        }
    }
    assert_eq!(
        documented_ids.len(),
        catalog_ids.len(),
        "documented rule count != rule_catalog() count"
    );
}

fn find_unknown_doc_subcommands(markdown: &str, valid: &BTreeSet<&str>) -> Vec<(usize, String)> {
    let mut bad = Vec::new();
    let mut in_shell_fence = false;
    let mut in_other_fence = false;

    let check_invocation = |snippet: &str, line_no: usize, out: &mut Vec<(usize, String)>| {
        for seg in snippet.split([';', '|', '&', '\n']) {
            let words: Vec<&str> = seg.split_whitespace().collect();
            for (idx, &w) in words.iter().enumerate() {
                let is_bin = w == "uniscope" || w.ends_with("/uniscope");
                if !is_bin {
                    continue;
                }
                // Walk past global options (`--data-dir <DIR>`, `--site <SITE>`)
                // to check the first subcommand or top-level flag token.
                let mut j = idx + 1;
                while let Some(&tok) = words.get(j) {
                    if tok == "--data-dir" || tok == "--site" {
                        j += 2;
                        continue;
                    }
                    if tok.starts_with("--data-dir=") || tok.starts_with("--site=") {
                        j += 1;
                        continue;
                    }
                    if tok.starts_with('-') || tok.starts_with('<') || tok == "..." {
                        break;
                    }
                    let clean =
                        tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ')' | ':'));
                    if !clean.is_empty() && !valid.contains(clean) {
                        out.push((line_no, clean.to_string()));
                    }
                    break;
                }
            }
        }
    };

    for (i, line) in markdown.lines().enumerate() {
        let line_no = i + 1;
        if let Some(tag) = line.strip_prefix("```") {
            let lang = tag.trim();
            if in_shell_fence || in_other_fence {
                in_shell_fence = false;
                in_other_fence = false;
            } else if matches!(lang, "sh" | "bash" | "zsh" | "cron") {
                in_shell_fence = true;
            } else {
                in_other_fence = true;
            }
            continue;
        }
        if in_shell_fence {
            let trimmed = line.trim_start();
            if !trimmed.starts_with('#') {
                check_invocation(trimmed, line_no, &mut bad);
            }
            continue;
        }
        if in_other_fence {
            continue;
        }
        // Check inline code spans starting with `uniscope ...` (e.g. `` `uniscope log` ``).
        let mut rest = line;
        while let Some(open) = rest.find('`') {
            let after_open = &rest[open + 1..];
            let Some(close) = after_open.find('`') else {
                break;
            };
            let span = after_open[..close].trim();
            if span.starts_with("uniscope ") {
                check_invocation(span, line_no, &mut bad);
            }
            rest = &after_open[close + 1..];
        }
    }
    bad
}

#[test]
fn skill_version_matches_crate_and_docs_reference_only_real_subcommands() {
    // 1. `skills/uniscope/SKILL.md` frontmatter `version:` must stay in lockstep
    //    with `CARGO_PKG_VERSION` (mirroring `.github/workflows/release.yml` in `gate.sh`).
    let skill_md = fs::read_to_string(skill_dir().join("SKILL.md")).expect("readable");
    let frontmatter = skill_md
        .strip_prefix("---\n")
        .and_then(|s| s.split_once("\n---\n"))
        .map(|(fm, _)| fm)
        .expect("SKILL.md YAML frontmatter");
    let skill_version = frontmatter
        .lines()
        .find_map(|line| {
            line.strip_prefix("  version: \"")
                .and_then(|s| s.strip_suffix('"'))
        })
        .expect(
            "exact `  version: \"...\"` line in SKILL.md frontmatter (required by release.yml)",
        );
    assert_eq!(
        skill_version,
        env!("CARGO_PKG_VERSION"),
        "skills/uniscope/SKILL.md version ({skill_version:?}) != Cargo.toml ({:?})",
        env!("CARGO_PKG_VERSION")
    );

    // 2. Discover real top-level subcommands from `uniscope --help` and verify
    //    every shell block and inline `` `uniscope <subcommand>` `` span across
    //    `README.md`, `docs/`, and `skills/uniscope/`.
    let help_out = common::uniscope()
        .arg("--help")
        .output()
        .expect("binary runs");
    assert_eq!(help_out.status.code(), Some(0));
    let help_text = String::from_utf8(help_out.stdout).expect("utf-8");
    let valid_subcommands: BTreeSet<&str> = help_text
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("  uniscope ")?;
            let cmd = rest.split_whitespace().next()?;
            cmd.chars()
                .all(|c| c.is_ascii_lowercase() || c == '-')
                .then_some(cmd)
        })
        .collect();
    assert_eq!(
        valid_subcommands.len(),
        13,
        "expected 13 top-level subcommands from --help, got: {valid_subcommands:?}"
    );

    // Rule 2a negative control: planted fake subcommands (`uniscope log`,
    // `uniscope events`) MUST be caught in both inline spans and `sh` fences.
    let planted = "Check `uniscope log` first.\n```sh\nuniscope --data-dir /tmp events\n```\n";
    let caught = find_unknown_doc_subcommands(planted, &valid_subcommands);
    assert_eq!(
        caught,
        vec![(1, "log".to_string()), (3, "events".to_string())],
        "subcommand scanner failed negative control"
    );

    let mut docs = vec![
        repo().join("README.md"),
        repo().join("SECURITY.md"),
        repo().join("AGENTS.md"),
    ];
    for name in files_under(&repo().join("docs")) {
        if name.ends_with(".md") {
            docs.push(repo().join("docs").join(name));
        }
    }
    for name in files_under(&skill_dir()) {
        if name.ends_with(".md") {
            docs.push(skill_dir().join(name));
        }
    }
    for path in docs {
        let content = fs::read_to_string(&path).expect("readable");
        let bad = find_unknown_doc_subcommands(&content, &valid_subcommands);
        assert!(
            bad.is_empty(),
            "{}: unknown `uniscope` subcommand(s) referenced: {bad:?}",
            path.display()
        );
    }
}
