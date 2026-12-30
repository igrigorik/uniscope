//! End-to-end CLI contract tests for `uniscope skills` and `uniscope doctor`,
//! exercised against the real binary (`CARGO_BIN_EXE_uniscope`).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Map, Value, json};
use uniscope::log::{
    ControllerInfo, SCHEMA, Snapshot, SnapshotStore, config_projection, drift_basis, drift_hash,
};
use uniscope::ruleset::Ruleset;

mod common;

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(&format!("skills-doctor-{label}"))
}

fn bin() -> Command {
    common::uniscope()
}

fn append_snapshot(root: &Path, site: &str, at_ms: u64) {
    let rs = Ruleset::embedded().expect("shipped default parses");
    let responses = Map::new();
    let projection = config_projection(&responses, &rs);
    let snapshot = Snapshot {
        schema: SCHEMA,
        collector: env!("CARGO_PKG_VERSION").to_string(),
        controller: ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: site.to_string(),
            version: None,
        },
        collected_at_ms: Some(at_ms),
        duration_ms: 1,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(&rs),
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![],
        responses,
    };
    SnapshotStore::open(root, site)
        .unwrap()
        .append(&snapshot, &rs)
        .unwrap();
}

/// Every file under `dir` with its contents, keyed by `/`-separated path
/// relative to `dir`.
fn tree(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(dir: &Path, base: &Path, found: &mut std::collections::BTreeMap<String, Vec<u8>>) {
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
                found.insert(parts.join("/"), fs::read(&path).expect("readable"));
            }
        }
    }
    let mut found = std::collections::BTreeMap::new();
    walk(dir, dir, &mut found);
    found
}

/// The skill as it is in the repository: `SKILL.md` and its reference pages.
fn repo_skill() -> std::collections::BTreeMap<String, Vec<u8>> {
    let skill = tree(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("skills")
            .join("uniscope"),
    );
    assert!(
        skill.len() > 1 && skill.contains_key("SKILL.md"),
        "skills/uniscope/ should hold SKILL.md and reference pages"
    );
    skill
}

#[test]
fn skills_show_matches_bundled_skill_md_byte_for_byte() {
    let skill = repo_skill();

    let out = bin().args(["skills", "show"]).output().expect("runs");
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout == skill["SKILL.md"],
        "`uniscope skills show` must match skills/uniscope/SKILL.md byte-for-byte"
    );

    // A named page, in either spelling of the separator.
    for name in ["references/config.md", "references\\config.md"] {
        let out = bin().args(["skills", "show", name]).output().expect("runs");
        assert_eq!(out.status.code(), Some(0), "{name}");
        assert!(out.stdout == skill["references/config.md"], "{name}");
    }

    // A name the bundle does not have is refused, and nothing is printed.
    for name in ["references/missing.md", "../README.md", "/etc/passwd", ""] {
        let out = bin().args(["skills", "show", name]).output().expect("runs");
        assert_eq!(out.status.code(), Some(2), "{name:?} was not refused");
        assert!(out.stdout.is_empty(), "{name:?} printed something");
    }

    // `skills list` (human and `--json`) enumerates every bundled file and matches on-disk sizes.
    let list_human = bin().args(["skills", "list"]).output().expect("runs");
    assert_eq!(list_human.status.code(), Some(0));
    let human_text = String::from_utf8_lossy(&list_human.stdout);
    assert!(human_text.contains("Entry Point:"), "{human_text}");
    assert!(human_text.contains("Reference Pages:"), "{human_text}");
    for path in skill.keys() {
        assert!(
            human_text.contains(path),
            "missing {path} in:\n{human_text}"
        );
    }

    let list_json = bin()
        .args(["skills", "list", "--json"])
        .output()
        .expect("runs");
    assert_eq!(list_json.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&list_json.stdout).expect("valid json");
    assert_eq!(parsed["skill"], "uniscope");
    let files = parsed["files"].as_array().expect("files array");
    assert_eq!(files.len(), skill.len());
    assert_eq!(files[0]["path"], "SKILL.md");
    for item in files {
        let p = item["path"].as_str().unwrap();
        let expected_bytes = skill[p].len() as u64;
        assert_eq!(item["bytes"], expected_bytes, "byte mismatch for {p}");
        assert!(item["lines"].as_u64().unwrap() > 0, "0 lines for {p}");
    }
}

/// A new page is added and an old one is dropped between two versions. An
/// install over an older skill must leave the user's own files alone.
#[test]
fn skills_add_overwrites_its_own_files_and_leaves_others() {
    let dir = scratch("skills-add-over");
    let skill_dir = dir.join("uniscope");
    fs::create_dir_all(skill_dir.join("references")).unwrap();
    fs::write(skill_dir.join("SKILL.md"), "an older skill").unwrap();
    fs::write(skill_dir.join("references").join("config.md"), "older").unwrap();
    fs::write(skill_dir.join("notes.txt"), "mine").unwrap();

    let out = bin()
        .args(["skills", "add", "--dir"])
        .arg(&dir)
        .output()
        .expect("runs");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut installed = tree(&skill_dir);
    assert_eq!(
        installed.remove("notes.txt").as_deref(),
        Some(&b"mine"[..]),
        "a file the bundle does not name was touched"
    );
    assert!(
        installed == repo_skill(),
        "installing over an older skill did not leave the bundled files"
    );
    // No temporary file is left behind.
    assert!(
        !tree(&skill_dir).keys().any(|name| name.contains(".tmp-")),
        "a temporary file was left in the skill directory"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn skills_add_installs_into_home_without_and_with_claude_dir() {
    let skill = repo_skill();
    let expected = skill["SKILL.md"].clone();

    // 1. Throwaway HOME without `.claude/`
    let home_no_claude = scratch("home-no-claude");
    let out = bin()
        .args(["skills", "add", "--json"])
        .env("HOME", &home_no_claude)
        .env("USERPROFILE", &home_no_claude)
        .output()
        .expect("runs");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json_out: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let installed = home_no_claude
        .join(".agents")
        .join("skills")
        .join("uniscope")
        .join("SKILL.md");
    assert_eq!(json_out["ok"], true);
    assert_eq!(json_out["skill"], "uniscope");
    assert_eq!(json_out["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json_out["installed_path"], installed.display().to_string());
    assert!(
        json_out["claude_link"].is_null(),
        "must not link when ~/.claude is absent: {json_out}"
    );
    assert_eq!(fs::read(&installed).expect("installed file"), expected);
    // The whole skill is installed: the entry point and every reference page.
    assert!(
        tree(installed.parent().unwrap()) == skill,
        "the installed directory is not skills/uniscope/"
    );
    let listed: Vec<&str> = json_out["files"]
        .as_array()
        .expect("files is an array")
        .iter()
        .map(|f| f.as_str().expect("a file name"))
        .collect();
    assert_eq!(
        listed
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        skill.keys().map(String::as_str).collect(),
        "`files` does not list what was installed"
    );
    assert_eq!(
        listed.last(),
        Some(&"SKILL.md"),
        "the entry point is written last, so an interrupted install never leaves it pointing at missing pages"
    );
    assert!(
        !home_no_claude.join(".claude").exists(),
        "must not create ~/.claude when absent"
    );
    fs::remove_dir_all(&home_no_claude).ok();

    // 2. Throwaway HOME WITH `.claude/` present -> symlink created, idempotent re-run
    let home_with_claude = scratch("home-with-claude");
    fs::create_dir_all(home_with_claude.join(".claude")).unwrap();

    for attempt in 1..=2 {
        let out = bin()
            .args(["skills", "add", "--json"])
            .env("HOME", &home_with_claude)
            .env("USERPROFILE", &home_with_claude)
            .output()
            .expect("runs");
        assert_eq!(
            out.status.code(),
            Some(0),
            "attempt {attempt} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json_out: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        let installed = home_with_claude
            .join(".agents")
            .join("skills")
            .join("uniscope")
            .join("SKILL.md");
        assert_eq!(json_out["ok"], true);
        assert_eq!(json_out["installed_path"], installed.display().to_string());
        assert_eq!(fs::read(&installed).expect("installed file"), expected);

        let claude_skill = home_with_claude
            .join(".claude")
            .join("skills")
            .join("uniscope");
        #[cfg(unix)]
        {
            assert_eq!(json_out["claude_link"], claude_skill.display().to_string());
            let meta = fs::symlink_metadata(&claude_skill).expect("symlink exists");
            assert!(meta.file_type().is_symlink(), "expected symlink");
            assert_eq!(
                fs::read_link(&claude_skill).unwrap(),
                home_with_claude
                    .join(".agents")
                    .join("skills")
                    .join("uniscope")
            );
            assert_eq!(
                fs::read(claude_skill.join("SKILL.md")).expect("readable through symlink"),
                expected
            );
            assert!(
                tree(&claude_skill) == skill,
                "the reference pages are not reachable through the link"
            );
        }
        #[cfg(windows)]
        {
            // A copy, and the path reported is the directory, as on Unix.
            assert_eq!(json_out["claude_link"], claude_skill.display().to_string());
            assert!(
                fs::symlink_metadata(&claude_skill).unwrap().is_dir(),
                "expected a directory"
            );
            assert_eq!(
                fs::read(claude_skill.join("SKILL.md")).expect("copied file"),
                expected
            );
            assert!(
                tree(&claude_skill) == skill,
                "the copy under ~/.claude is not the whole skill"
            );
        }
    }

    // 3. Refuse to delete an unrelated non-symlink user directory at ~/.claude/skills/uniscope
    #[cfg(unix)]
    {
        let claude_skill = home_with_claude
            .join(".claude")
            .join("skills")
            .join("uniscope");
        fs::remove_file(&claude_skill).unwrap();
        fs::create_dir_all(&claude_skill).unwrap();
        let sentinel = claude_skill.join("user-notes.txt");
        fs::write(&sentinel, "do not delete").unwrap();

        let out = bin()
            .args(["skills", "add"])
            .env("HOME", &home_with_claude)
            .output()
            .expect("runs");
        assert_eq!(out.status.code(), Some(1));
        assert!(sentinel.exists(), "must never delete user directory");
    }

    fs::remove_dir_all(&home_with_claude).ok();
}

#[test]
fn doctor_offline_missing_log_warns_without_creating_dirs_and_never_leaks_key() {
    let dir = scratch("doctor-offline-empty");
    let non_existent_data_dir = dir.join("never-created");
    let secret_key = "super-secret-unifi-api-key-987654321";

    let out = bin()
        .args([
            "doctor",
            "--data-dir",
            non_existent_data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("UNIFI_API_KEY", secret_key)
        .env_remove("UNIFI_CONTROLLER")
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .output()
        .expect("runs");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert!(
        !non_existent_data_dir.exists(),
        "doctor must NEVER create --data-dir on disk"
    );
    assert!(
        !stdout.contains(secret_key) && !stderr.contains(secret_key),
        "API key leaked into output!"
    );

    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    assert_eq!(report["ok"], true);
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    let checks = report["checks"].as_array().expect("checks array");
    assert_eq!(
        checks.len(),
        3,
        "offline doctor emits config, credentials, log"
    );
    assert_eq!(checks[0]["name"], "config");
    assert_eq!(checks[0]["status"], "ok");
    assert_eq!(checks[1]["name"], "credentials");
    assert_eq!(checks[1]["status"], "ok");
    assert_eq!(checks[1]["details"]["source"], "env");
    assert_eq!(checks[2]["name"], "log");
    assert_eq!(checks[2]["status"], "warn");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn doctor_offline_populated_log_and_malformed_config() {
    let dir = scratch("doctor-offline-populated");
    let data_dir = dir.join("data");
    let at_ms = 1_770_000_000_000u64;
    append_snapshot(&data_dir, "default", at_ms);

    // Write a valid events/cursor.json so doctor reports cursor freshness.
    let events_dir = data_dir.join("sites").join("default").join("events");
    fs::create_dir_all(&events_dir).unwrap();
    fs::write(
        events_dir.join("cursor.json"),
        serde_json::to_string(&json!({
            "surface": "system_log_all",
            "high_water_ts_ms": at_ms,
            "ids_at_high_water": [],
            "last_synced_at_ms": at_ms,
        }))
        .unwrap(),
    )
    .unwrap();

    let secret_key = "canary-key-must-never-appear";
    let out = bin()
        .args(["doctor", "--data-dir", data_dir.to_str().unwrap(), "--json"])
        .env("UNIFI_API_KEY", secret_key)
        .env_remove("UNIFI_CONTROLLER")
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .output()
        .expect("runs");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert!(!stdout.contains(secret_key) && !stderr.contains(secret_key));

    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    assert_eq!(report["ok"], true);
    let log_check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "log")
        .expect("log check");
    assert_eq!(log_check["status"], "ok");
    assert_eq!(log_check["details"]["snapshots"], 1);
    assert_eq!(log_check["details"]["anomalies"], 0);
    assert_eq!(log_check["details"]["events_cursor_present"], true);
    assert!(log_check["details"]["newest_utc"].is_string());
    assert!(log_check["details"]["events_cursor_synced_utc"].is_string());

    // Gap-only + malformed active `events/all.jsonl` line must surface `1 gap(s)`
    // and downgrade `log` check from `ok` to `warn` rather than hiding feed damage!
    let ev_all = data_dir.join("sites/default/events/all.jsonl");
    fs::write(
        &ev_all,
        "{\"surface\":\"all\",\"gap\":{\"detected_at_ms\":1788000000000,\"from_ms\":1787900000000,\"to_ms\":1788000000000}}\n{corrupt_torn_line\n",
    )
    .unwrap();
    let torn_out = bin()
        .args(["doctor", "--data-dir", data_dir.to_str().unwrap(), "--json"])
        .env("UNIFI_API_KEY", secret_key)
        .env_remove("UNIFI_CONTROLLER")
        .output()
        .expect("runs");
    assert_eq!(torn_out.status.code(), Some(0));
    let torn_report: Value = serde_json::from_slice(&torn_out.stdout).expect("valid json");
    let torn_log = torn_report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "log")
        .expect("log check");
    assert_eq!(
        torn_log["status"], "warn",
        "damaged events/all.jsonl must warn in doctor: {torn_log}"
    );
    assert_eq!(torn_log["details"]["events_gaps"], 1);
    assert_eq!(torn_log["details"]["events_anomalies"], 1);
    assert!(
        torn_log["summary"]
            .as_str()
            .unwrap_or("")
            .contains("1 gap(s), 1 active-feed/archive-dir anomaly(s)"),
        "expected gap + anomaly counts in doctor summary: {torn_log}"
    );

    // Dangling `events/all.jsonl` symlink must surface `warn` (`unreadable`),
    // while removing `all.jsonl` restores `ok` (`stored all events: absent`).
    #[cfg(unix)]
    {
        fs::remove_file(&ev_all).unwrap();
        std::os::unix::fs::symlink(data_dir.join("does-not-exist"), &ev_all).unwrap();
        let sym_out = bin()
            .args(["doctor", "--data-dir", data_dir.to_str().unwrap(), "--json"])
            .env("UNIFI_API_KEY", secret_key)
            .env_remove("UNIFI_CONTROLLER")
            .output()
            .expect("runs");
        let sym_report: Value = serde_json::from_slice(&sym_out.stdout).expect("valid json");
        let sym_log = sym_report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "log")
            .expect("log check");
        assert_eq!(
            sym_log["status"], "warn",
            "dangling all.jsonl symlink reported ok: {sym_log}"
        );
        assert!(sym_log["details"]["events_error"].is_string(), "{sym_log}");

        fs::remove_file(&ev_all).unwrap();
        let abs_out = bin()
            .args(["doctor", "--data-dir", data_dir.to_str().unwrap(), "--json"])
            .env("UNIFI_API_KEY", secret_key)
            .env_remove("UNIFI_CONTROLLER")
            .output()
            .expect("runs");
        let abs_report: Value = serde_json::from_slice(&abs_out.stdout).expect("valid json");
        let abs_log = abs_report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "log")
            .expect("log check");
        assert_eq!(abs_log["status"], "ok", "{abs_log}");
        assert!(
            abs_log["summary"]
                .as_str()
                .unwrap_or("")
                .contains("stored all events: absent"),
            "{abs_log}"
        );
    }

    // Malformed --config -> exit 1 with config fail
    let bad_cfg = dir.join("bad.toml");
    fs::write(&bad_cfg, "[[context\nnot valid toml").unwrap();
    let bad_out = bin()
        .args([
            "doctor",
            "--config",
            bad_cfg.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("UNIFI_API_KEY", secret_key)
        .env_remove("UNIFI_CONTROLLER")
        .output()
        .expect("runs");
    assert_eq!(bad_out.status.code(), Some(1));
    let bad_report: Value = serde_json::from_slice(&bad_out.stdout).expect("valid json");
    assert_eq!(bad_report["ok"], false);
    assert_eq!(bad_report["checks"][0]["name"], "config");
    assert_eq!(bad_report["checks"][0]["status"], "fail");

    // Invalid CLI args -> exit 2
    let zero_timeout = bin()
        .args(["doctor", "--timeout-secs", "0"])
        .output()
        .expect("runs");
    assert_eq!(zero_timeout.status.code(), Some(2));

    let bad_platform = bin()
        .args(["doctor", "--platform", "bogus"])
        .output()
        .expect("runs");
    assert_eq!(bad_platform.status.code(), Some(2));

    fs::remove_dir_all(&dir).ok();
}

fn write_runs(data_dir: &Path, runs: &[(u64, &str, bool, Option<&str>)]) {
    let site_dir = data_dir.join("sites").join("default");
    fs::create_dir_all(&site_dir).unwrap();
    let lines: String = runs
        .iter()
        .map(|(ts, mode, ok, error)| {
            format!(
                "{}\n",
                json!({"ts_ms": ts, "mode": mode, "ok": ok, "error": error})
            )
        })
        .collect();
    fs::write(site_dir.join("collector_runs.jsonl"), lines).unwrap();
}

fn doctor_json(data_dir: &Path) -> (Option<i32>, Value) {
    let out = bin()
        .args(["doctor", "--data-dir", data_dir.to_str().unwrap(), "--json"])
        .env("UNIFI_API_KEY", "k")
        .output()
        .expect("runs");
    let report: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    (out.status.code(), report)
}

fn collector_check(report: &Value) -> Option<&Value> {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "collector")
}

/// A log can look healthy — snapshots present, nothing corrupt — while every
/// scheduled run has been failing. `doctor` reads the run record and says so.
#[test]
fn doctor_reports_a_collector_that_has_stopped_working() {
    let dir = scratch("doctor-collector");
    let data_dir = dir.join("data");
    let t0 = 1_770_000_000_000u64;
    let minute = 60_000u64;
    append_snapshot(&data_dir, "default", t0);

    // 1. No run record at all: the check is absent, not a guess.
    let (code, report) = doctor_json(&data_dir);
    assert_eq!(code, Some(0));
    assert!(collector_check(&report).is_none(), "{report}");

    // 2. Every recorded run succeeded.
    write_runs(
        &data_dir,
        &[
            (t0, "snapshot", true, None),
            (t0 + 5 * minute, "events", true, None),
        ],
    );
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("collector check");
    assert_eq!((code, &check["status"]), (Some(0), &json!("ok")), "{check}");
    assert_eq!(check["details"]["consecutive_failures"], 0);
    assert!(
        check["summary"]
            .as_str()
            .unwrap()
            .contains("last run ok at 2026-02-02T02:45:00Z (events)"),
        "{check}"
    );

    // 3. An earlier failure, since recovered: a warning, and still healthy.
    write_runs(
        &data_dir,
        &[
            (t0, "snapshot", true, None),
            (
                t0 + 5 * minute,
                "events",
                false,
                Some("HTTP 503 Service Unavailable"),
            ),
            (t0 + 10 * minute, "events", true, None),
        ],
    );
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("collector check");
    assert_eq!(
        (code, &check["status"]),
        (Some(0), &json!("warn")),
        "{check}"
    );
    assert_eq!(check["details"]["recent_failed"], 1);
    assert_eq!(report["ok"], true);

    // 4. The runs since the last success all failed: unhealthy, exit 1, and
    //    the summary says since when and what the last success was.
    write_runs(
        &data_dir,
        &[
            (t0, "snapshot", true, None),
            (
                t0 + 5 * minute,
                "events",
                false,
                Some("tcp connect error: No route to host"),
            ),
            (
                t0 + 10 * minute,
                "events",
                false,
                Some("tcp connect error: No route to host"),
            ),
            (
                t0 + 15 * minute,
                "snapshot",
                false,
                Some("tcp connect error: No route to host"),
            ),
        ],
    );
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("collector check");
    assert_eq!(
        (code, &check["status"]),
        (Some(1), &json!("fail")),
        "{check}"
    );
    assert_eq!(report["ok"], false);
    assert_eq!(check["details"]["consecutive_failures"], 3);
    assert_eq!(check["details"]["last_success_ms"], t0);
    let summary = check["summary"].as_str().unwrap();
    assert!(
        summary.contains("the last 3 collection run(s) failed, since 2026-02-02T02:45:00Z")
            && summary.contains("last success 2026-02-02T02:40:00Z")
            && summary.contains("No route to host"),
        "{summary}"
    );

    // 5. Read-only: doctor wrote nothing.
    let before = common::tree(&data_dir);
    doctor_json(&data_dir);
    assert_eq!(common::tree(&data_dir), before);
    fs::remove_dir_all(&dir).ok();
}

/// The run record mixes modes: an hourly snapshot and a five-minute event
/// sync share one file. A mode that fails every time must not be hidden by
/// another that keeps succeeding.
#[test]
fn doctor_does_not_let_one_mode_hide_another_that_keeps_failing() {
    let dir = scratch("doctor-modes");
    let data_dir = dir.join("data");
    let t0 = 1_770_000_000_000u64;
    let minute = 60_000u64;
    append_snapshot(&data_dir, "default", t0);
    let alternating = |snapshot_ok: bool| -> Vec<(u64, &'static str, bool, Option<&'static str>)> {
        (0..10u64)
            .map(|i| {
                if i % 2 == 0 {
                    let error = (!snapshot_ok).then_some("HTTP 401 Unauthorized");
                    (t0 + i * minute, "snapshot", snapshot_ok, error)
                } else {
                    (t0 + i * minute, "events", true, None)
                }
            })
            .collect()
    };

    // Every snapshot run failed; every event run, including the newest, was ok.
    write_runs(&data_dir, &alternating(false));
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("collector check");
    assert_eq!(
        (code, &check["status"]),
        (Some(1), &json!("fail")),
        "{check}"
    );
    let summary = check["summary"].as_str().unwrap();
    assert!(
        summary.contains("the last 5 `snapshot` run(s) failed, since 2026-02-02T02:40:00Z")
            && summary.contains("no successful `snapshot` run on record")
            && summary.contains("HTTP 401 Unauthorized"),
        "{summary}"
    );
    assert_eq!(check["details"]["consecutive_failures"], 0, "{check}");
    assert_eq!(
        check["details"]["failing_modes"],
        json!([{
            "mode": "snapshot",
            "consecutive_failures": 5,
            "since_ms": t0,
            "ever_succeeded": false,
            "last_success_ms": null,
            "last_error": "HTTP 401 Unauthorized",
        }]),
        "{check}"
    );

    // Control: the same ten runs with the snapshots succeeding are healthy.
    write_runs(&data_dir, &alternating(true));
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("collector check");
    assert_eq!((code, &check["status"]), (Some(0), &json!("ok")), "{check}");
    assert_eq!(check["details"]["failing_modes"], json!([]), "{check}");

    // One failed run of a mode, with other modes succeeding since, is a
    // warning that names the mode: one failure is not yet a pattern.
    write_runs(
        &data_dir,
        &[
            (t0, "snapshot", true, None),
            (
                t0 + minute,
                "snapshot",
                false,
                Some("HTTP 503 Service Unavailable"),
            ),
            (t0 + 2 * minute, "events", true, None),
        ],
    );
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("collector check");
    assert_eq!(
        (code, &check["status"]),
        (Some(0), &json!("warn")),
        "{check}"
    );
    let summary = check["summary"].as_str().unwrap();
    assert!(
        summary.contains("the last 1 `snapshot` run(s) failed, since 2026-02-02T02:41:00Z")
            && summary.contains("last successful `snapshot` run 2026-02-02T02:40:00Z"),
        "{summary}"
    );
    fs::remove_dir_all(&dir).ok();
}

/// A mode nobody runs any more must not keep `doctor` red, and a run that
/// collected more than a failed one did counts as that mode recovering.
#[test]
fn doctor_judges_modes_that_still_run_and_accepts_a_wider_success() {
    let dir = scratch("doctor-retired");
    let data_dir = dir.join("data");
    let t0 = 1_770_000_000_000u64;
    let minute = 60_000u64;
    append_snapshot(&data_dir, "default", t0);
    let status_of = |runs: &[(u64, &str, bool, Option<&str>)]| {
        write_runs(&data_dir, runs);
        let (code, report) = doctor_json(&data_dir);
        let check = collector_check(&report).expect("collector check").clone();
        (code, check["status"].as_str().unwrap().to_string(), check)
    };
    let then_ok = |mut runs: Vec<(u64, &'static str, bool, Option<&'static str>)>,
                   mode: &'static str,
                   count: u64| {
        let start = runs.len() as u64;
        for i in 0..count {
            runs.push((t0 + (start + i) * minute, mode, true, None));
        }
        runs
    };
    let two_failures =
        |mode: &'static str| -> Vec<(u64, &'static str, bool, Option<&'static str>)> {
            vec![
                (t0, mode, false, Some("HTTP 503 Service Unavailable")),
                (
                    t0 + minute,
                    mode,
                    false,
                    Some("HTTP 503 Service Unavailable"),
                ),
            ]
        };

    // Two failed manual runs, then enough other runs that the mode is no
    // longer among the recent ones: history, not the collector's health.
    let (code, status, check) = status_of(&then_ok(two_failures("client_events"), "events", 60));
    assert_eq!((code, status.as_str()), (Some(0), "ok"), "{check}");
    assert_eq!(check["details"]["failing_modes"], json!([]), "{check}");

    // Control: the same two failures with only a few runs since are still
    // inside the window, and are reported.
    let (code, status, check) = status_of(&then_ok(two_failures("client_events"), "events", 5));
    assert_eq!((code, status.as_str()), (Some(1), "fail"), "{check}");

    // A later run that collected the failed mode and more, and succeeded,
    // shows the mode works again.
    let (code, status, check) = status_of(&then_ok(two_failures("snapshot"), "snapshot+events", 3));
    assert_eq!((code, status.as_str()), (Some(0), "warn"), "{check}");
    assert_eq!(check["details"]["failing_modes"], json!([]), "{check}");

    // Control: a success that did not include the failed mode proves nothing
    // about it, and neither does a narrower one.
    let (code, status, check) = status_of(&then_ok(two_failures("snapshot"), "events", 3));
    assert_eq!((code, status.as_str()), (Some(1), "fail"), "{check}");
    let (code, status, check) = status_of(&then_ok(two_failures("snapshot+events"), "snapshot", 3));
    assert_eq!((code, status.as_str()), (Some(1), "fail"), "{check}");
    fs::remove_dir_all(&dir).ok();
}

/// A run record written before errors were stripped of the API key can still
/// hold it. `doctor` quotes that text, in a report people paste into issues.
#[test]
fn doctor_does_not_repeat_an_api_key_found_in_the_run_record() {
    let dir = scratch("doctor-stored-key");
    let data_dir = dir.join("data");
    let t0 = 1_770_000_000_000u64;
    let key = "CANARYstoredkey0123456789";
    append_snapshot(&data_dir, "default", t0);
    let error = format!("site resolution: controller has 2 sites: a ({key}), b (x)");
    write_runs(&data_dir, &[(t0, "snapshot", false, Some(error.as_str()))]);
    let run = |json: bool, key: &str| {
        let mut cmd = bin();
        cmd.args(["doctor", "--data-dir", data_dir.to_str().unwrap()]);
        if json {
            cmd.arg("--json");
        }
        let out = cmd.env("UNIFI_API_KEY", key).output().expect("runs");
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr)
    };

    for json in [false, true] {
        let text = run(json, key);
        assert!(!text.contains(key), "json={json}: {text}");
        // The failure is still reported, with the key's place marked.
        assert!(
            text.contains("controller has 2 sites"),
            "json={json}: {text}"
        );
        assert!(text.contains("<api-key>"), "json={json}: {text}");
    }
    // Control: with a different key in use, the stored text is not this
    // process's secret and is shown as it is.
    let text = run(true, "some-other-key-0000");
    assert!(text.contains(key), "{text}");
    fs::remove_dir_all(&dir).ok();
}

/// A line in the run record that cannot be read is a run whose outcome is
/// unknown. It must not be passed over on the way to "ok".
#[test]
fn doctor_does_not_call_an_unreadable_run_record_healthy() {
    let dir = scratch("doctor-torn");
    let data_dir = dir.join("data");
    let t0 = 1_770_000_000_000u64;
    append_snapshot(&data_dir, "default", t0);
    let record = data_dir.join("sites/default/collector_runs.jsonl");
    let good = json!({"ts_ms": t0, "mode": "snapshot", "ok": true, "error": null}).to_string();
    let human = |data_dir: &Path| {
        let out = bin()
            .args(["doctor", "--data-dir", data_dir.to_str().unwrap()])
            .env("UNIFI_API_KEY", "k")
            .output()
            .expect("runs");
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    // A good run followed by a torn line.
    fs::write(&record, format!("{good}\n{{torn\n")).unwrap();
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("collector check");
    assert_eq!(
        (code, &check["status"]),
        (Some(0), &json!("warn")),
        "{check}"
    );
    let summary = check["summary"].as_str().unwrap();
    assert!(
        summary.contains("1 line(s) in the run record could not be read"),
        "{summary}"
    );
    assert_eq!(check["details"]["unparsable_lines"], 1);
    // The human report says it too, not only the JSON details.
    let text = human(&data_dir);
    assert!(
        text.contains("[WARN] collector") && text.contains("could not be read"),
        "{text}"
    );

    // Nothing readable at all: the check is present and fails, not absent.
    fs::write(&record, "{torn\n").unwrap();
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("a corrupt record is not no record");
    assert_eq!(
        (code, &check["status"]),
        (Some(1), &json!("fail")),
        "{check}"
    );
    assert!(
        check["summary"]
            .as_str()
            .unwrap()
            .contains("none of its 1 line(s) could be read"),
        "{check}"
    );

    // Controls: the good run alone is ok, and an empty file is no record.
    fs::write(&record, format!("{good}\n")).unwrap();
    let (code, report) = doctor_json(&data_dir);
    let check = collector_check(&report).expect("collector check");
    assert_eq!((code, &check["status"]), (Some(0), &json!("ok")), "{check}");
    fs::write(&record, "\n\n").unwrap();
    let (_, report) = doctor_json(&data_dir);
    assert!(collector_check(&report).is_none(), "{report}");
    fs::remove_dir_all(&dir).ok();
}

/// A scheduled job that cannot find its API key fails before any request. It
/// is recorded like any other failed run, so the collector's silence is
/// visible — but only under a site that already exists in the log.
#[test]
fn collect_records_a_run_that_could_not_find_its_api_key() {
    let dir = scratch("collect-no-key");
    let data_dir = dir.join("data");
    let run = |data_dir: &Path| {
        bin()
            .args(["collect", "--snapshot", "--controller", "https://192.0.2.1"])
            .args(["--data-dir", data_dir.to_str().unwrap()])
            // Empty, not unset: an unset key would fall through to the
            // developer's own macOS keychain.
            .env("UNIFI_API_KEY", "")
            .output()
            .expect("runs")
    };

    // No site in the log yet: refused, and nothing is created.
    let out = run(&data_dir);
    assert_eq!(out.status.code(), Some(2));
    assert!(!data_dir.exists(), "a run with no key created {data_dir:?}");

    // With an existing site, the failure is appended to its run record.
    append_snapshot(&data_dir, "default", 1_770_000_000_000);
    let out = run(&data_dir);
    assert_eq!(out.status.code(), Some(2));
    let runs = fs::read_to_string(
        data_dir
            .join("sites")
            .join("default")
            .join("collector_runs.jsonl"),
    )
    .expect("a run record was written");
    let record: Value = serde_json::from_str(runs.trim()).expect("one json line");
    assert_eq!(record["ok"], false);
    assert_eq!(record["mode"], "snapshot");
    assert!(
        record["error"].as_str().unwrap().contains("UNIFI_API_KEY"),
        "{record}"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn doctor_controller_loopback_success_http_guard_and_missing_key() {
    let dir = scratch("doctor-controller");
    let data_dir = dir.join("empty-data");
    let secret_key = "loopback-secret-key-xyzzy";

    // Start a single-request loopback HTTP server serving api/self/sites.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = r#"{"meta":{"rc":"ok"},"data":[{"name":"default","desc":"Home"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    // 1. --allow-insecure-http -> ok=true with resolved site "default"
    let ok_out = bin()
        .args([
            "doctor",
            "--controller",
            &format!("http://{addr}"),
            "--allow-insecure-http",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("UNIFI_API_KEY", secret_key)
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .output()
        .expect("runs");
    handle.join().unwrap();

    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    let ok_stderr = String::from_utf8_lossy(&ok_out.stderr);
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "stdout={ok_stdout}\nstderr={ok_stderr}"
    );
    assert!(!ok_stdout.contains(secret_key) && !ok_stderr.contains(secret_key));
    let report: Value = serde_json::from_str(&ok_stdout).expect("valid json");
    assert_eq!(report["ok"], true);
    let ctrl = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "controller")
        .expect("controller check");
    assert_eq!(ctrl["status"], "ok");
    assert_eq!(ctrl["details"]["site"], "default");
    assert!(
        ctrl["details"]["tls"]
            .as_str()
            .unwrap_or("")
            .contains("plaintext http"),
        "expected plaintext tls mode: {ctrl}"
    );

    // 2. Plaintext http:// WITHOUT --allow-insecure-http -> fail exit 1
    let no_http_out = bin()
        .args([
            "doctor",
            "--controller",
            &format!("http://{addr}"),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("UNIFI_API_KEY", secret_key)
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .output()
        .expect("runs");
    assert_eq!(no_http_out.status.code(), Some(1));
    let no_http_report: Value = serde_json::from_slice(&no_http_out.stdout).expect("valid json");
    assert_eq!(no_http_report["ok"], false);
    let ctrl_fail = no_http_report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "controller")
        .expect("controller check");
    assert_eq!(ctrl_fail["status"], "fail");
    assert!(
        ctrl_fail["summary"]
            .as_str()
            .unwrap_or("")
            .contains("--allow-insecure-http")
    );

    // 3. Missing/empty API key with --controller -> fail exit 1
    let no_key_out = bin()
        .args([
            "doctor",
            "--controller",
            &format!("http://{addr}"),
            "--allow-insecure-http",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("UNIFI_API_KEY", "")
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .output()
        .expect("runs");
    assert_eq!(no_key_out.status.code(), Some(1));
    let no_key_report: Value = serde_json::from_slice(&no_key_out.stdout).expect("valid json");
    assert_eq!(no_key_report["ok"], false);
    let cred_fail = no_key_report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "credentials")
        .expect("credentials check");
    assert_eq!(cred_fail["status"], "fail");
    let ctrl_skip = no_key_report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "controller")
        .expect("controller check");
    assert_eq!(ctrl_skip["status"], "fail");

    // 4. HTTP 401 on both api/self/sites and integration/v1/sites -> fail exit 1
    //    with site_auth_hint in summary and details.hint, while HTTP 404 on
    //    api/self/sites (negative control) makes 1 request only and gets no hint.
    for (status_line, expect_hint, expected_requests) in [
        ("HTTP/1.1 401 Unauthorized", true, 2usize),
        ("HTTP/1.1 404 Not Found", false, 1usize),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let status_owned = status_line.to_string();
        let handle = std::thread::spawn(move || {
            let mut count = 0usize;
            for _ in 0..expected_requests {
                if let Ok((mut stream, _)) = listener.accept() {
                    count += 1;
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let resp =
                        format!("{status_owned}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
            count
        });
        let probe_out = bin()
            .args([
                "doctor",
                "--controller",
                &format!("http://{addr}"),
                "--allow-insecure-http",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--json",
            ])
            .env("UNIFI_API_KEY", secret_key)
            .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
            .output()
            .expect("runs");
        assert_eq!(handle.join().unwrap(), expected_requests);
        assert_eq!(probe_out.status.code(), Some(1));
        let probe_stdout = String::from_utf8_lossy(&probe_out.stdout);
        assert!(!probe_stdout.contains(secret_key));
        let probe_report: Value = serde_json::from_str(&probe_stdout).expect("valid json");
        let ctrl_probe = probe_report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "controller")
            .expect("controller check");
        assert_eq!(ctrl_probe["status"], "fail");
        if expect_hint {
            let hint = ctrl_probe["details"]["hint"]
                .as_str()
                .expect("expected details.hint on 401");
            assert!(
                !hint.starts_with("hint:")
                    && hint.contains("View or Full")
                    && hint.contains("/integration/v1/sites"),
                "unexpected hint: {hint}"
            );
            let summary = ctrl_probe["summary"].as_str().unwrap_or("");
            assert!(
                summary.contains("View or Full") && !summary.contains("— hint:"),
                "unexpected summary: {summary}"
            );
        } else {
            assert!(
                ctrl_probe["details"].get("hint").is_none(),
                "404 control must not emit auth hint: {ctrl_probe}"
            );
            assert!(
                !ctrl_probe["summary"]
                    .as_str()
                    .unwrap_or("")
                    .contains("View or Full"),
                "404 control summary must not emit auth hint: {ctrl_probe}"
            );
        }
    }

    // 5. Fallback site discovery (`api/self/sites` 401 -> `integration/v1/sites` 200):
    //    `doctor --controller` must run a lightweight site-scoped classic probe
    //    (`stat/sysinfo`) before reporting `[OK]`, and must `[FAIL]` if classic
    //    reads are rejected (HTTP 401 or 200 with `meta.rc == "error"`).
    let integ_sites_body = br#"{"offset":0,"limit":200,"count":1,"totalCount":1,"data":[{"id":"88f7af54-98f8-306a-a1c7-c9349722b1f6","internalReference":"default","name":"Default"}]}"#.to_vec();
    let sysinfo_ok_body = br#"{"meta":{"rc":"ok"},"data":[{"version":"11.1.65"}]}"#.to_vec();
    let sysinfo_err_body =
        br#"{"meta":{"rc":"error","msg":"api.err.NoPermission"},"data":[]}"#.to_vec();

    // 5a. Fallback succeeds and classic `stat/sysinfo` returns 200 + ok -> [OK].
    {
        let integ = integ_sites_body.clone();
        let sysinfo = sysinfo_ok_body.clone();
        let (base, seen) = common::fake_controller(move |req| {
            if req.path.ends_with("/api/self/sites") {
                (401, Vec::new())
            } else if req.path.ends_with("/integration/v1/sites?limit=200") {
                (200, integ.clone())
            } else if req.path.ends_with("/api/s/default/stat/sysinfo") {
                (200, sysinfo.clone())
            } else {
                (404, Vec::new())
            }
        });
        let out = bin()
            .args([
                "doctor",
                "--controller",
                &base,
                "--allow-insecure-http",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--json",
            ])
            .env("UNIFI_API_KEY", secret_key)
            .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
            .output()
            .expect("runs");
        assert_eq!(out.status.code(), Some(0));
        let report: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        let ctrl = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "controller")
            .expect("controller check");
        assert_eq!(ctrl["status"], "ok", "{ctrl}");
        assert_eq!(ctrl["details"]["site"], "default");
        assert_eq!(ctrl["details"]["site_discovery"], "integration_sites");
        assert!(
            ctrl["summary"]
                .as_str()
                .unwrap_or("")
                .contains("discovery=integration/v1"),
            "{ctrl}"
        );
        let paths: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.path.clone())
            .collect();
        assert_eq!(
            paths,
            [
                "/proxy/network/api/self/sites",
                "/proxy/network/integration/v1/sites?limit=200",
                "/proxy/network/api/s/default/stat/sysinfo",
            ]
        );
    }

    // 5b. Fallback succeeds, but site-scoped classic `stat/sysinfo` fails (401,
    //     200 with meta.rc="error", or 200 missing a countable `data` array) ->
    //     [FAIL], emitting the auth hint only for auth/permission rejections.
    let sysinfo_nodata_body = br#"{"meta":{"rc":"ok"}}"#.to_vec();
    for (sysinfo_status, sysinfo_body, expect_auth_hint) in [
        (401u16, Vec::new(), true),
        (200u16, sysinfo_err_body, true),
        (200u16, sysinfo_nodata_body, false),
    ] {
        let integ = integ_sites_body.clone();
        let body_clone = sysinfo_body.clone();
        let (base, _) = common::fake_controller(move |req| {
            if req.path.ends_with("/api/self/sites") {
                (401, Vec::new())
            } else if req.path.ends_with("/integration/v1/sites?limit=200") {
                (200, integ.clone())
            } else if req.path.ends_with("/api/s/default/stat/sysinfo") {
                (sysinfo_status, body_clone.clone())
            } else {
                (404, Vec::new())
            }
        });
        let out = bin()
            .args([
                "doctor",
                "--controller",
                &base,
                "--allow-insecure-http",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--json",
            ])
            .env("UNIFI_API_KEY", secret_key)
            .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
            .output()
            .expect("runs");
        assert_eq!(out.status.code(), Some(1));
        let report: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        let ctrl = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "controller")
            .expect("controller check");
        assert_eq!(ctrl["status"], "fail", "{ctrl}");
        assert_eq!(ctrl["details"]["site_discovery"], "integration_sites");
        if expect_auth_hint {
            let hint = ctrl["details"]["hint"]
                .as_str()
                .expect("expected hint when classic probe is rejected");
            assert!(hint.contains("stat/sysinfo"), "{hint}");
        } else {
            assert!(
                ctrl["details"].get("hint").is_none(),
                "non-auth malformed sysinfo must not emit auth hint: {ctrl}"
            );
            assert!(
                ctrl["summary"]
                    .as_str()
                    .unwrap_or("")
                    .contains("no countable data array"),
                "{ctrl}"
            );
        }
    }

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn collect_prints_plaintext_http_tls_warning_for_allow_insecure_http() {
    let dir = scratch("collect-http-warn");
    let data_dir = dir.join("data");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        // Answer both self/sites and the integration/v1/sites fallback with 401
        // so collect exits quickly after printing the TLS diagnostic line.
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp =
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });

    let out = bin()
        .args([
            "collect",
            "--snapshot",
            "--controller",
            &format!("HTTP://{addr}"),
            "--allow-insecure-http",
            "--platform",
            "classic",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("UNIFI_API_KEY", "test-plaintext-warn-key")
        .output()
        .expect("runs");
    handle.join().ok();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("tls: none (plaintext http"),
        "expected plaintext HTTP TLS warning on stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("hint: HTTP 401/403 on site discovery") && stderr.contains("View or Full"),
        "expected site_auth_hint on 401 stderr, got: {stderr}"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn config_path_defaults_and_init_workflow() {
    let dir = scratch("config-cli");
    let xdg = dir.join("xdg");
    let expected_path = xdg.join("uniscope").join("config.toml");

    // 1. `config defaults` matches the embedded default ruleset byte-for-byte.
    let defaults_out = bin().args(["config", "defaults"]).output().expect("runs");
    assert_eq!(defaults_out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(defaults_out.stdout).unwrap(),
        uniscope::ruleset::EMBEDDED_DEFAULT
    );

    // 2. `config path` reports the resolved path without creating any directories.
    let path_out = bin()
        .args(["config", "path"])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("runs");
    assert_eq!(path_out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(path_out.stdout).unwrap().trim(),
        expected_path.to_string_lossy()
    );
    assert!(!xdg.exists(), "`config path` must not create directories");

    // 3. `config init` rejects plaintext http:// and embedded credentials before writing.
    for bad in ["http://192.0.2.1", "https://admin:hunter2@192.0.2.1"] {
        let out = bin()
            .args(["config", "init", "--controller", bad])
            .env("XDG_CONFIG_HOME", &xdg)
            .output()
            .expect("runs");
        assert_eq!(out.status.code(), Some(2), "accepted bad url {bad}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("hunter2") && !stderr.contains("admin"),
            "credentials leaked in stderr: {stderr}"
        );
        assert!(
            !expected_path.exists(),
            "rejected init must not create config file"
        );
    }

    // 3b. `config init` rejects invalid non-URL fields via round-trip Ruleset validation
    //     before touching disk (`--timeout-secs 0`, blank `--profile`, control chars in `--site`).
    for bad_args in [
        vec!["config", "init", "--timeout-secs", "0"],
        vec!["config", "init", "--profile", "   "],
        vec!["config", "init", "--site", "bad\nline"],
    ] {
        let out = bin()
            .args(&bad_args)
            .env("XDG_CONFIG_HOME", &xdg)
            .output()
            .expect("runs");
        assert_eq!(out.status.code(), Some(2), "accepted invalid {bad_args:?}");
        assert!(
            !expected_path.exists(),
            "rejected init ({bad_args:?}) must not write config file"
        );
    }

    // 4. `config init` writes a valid empty starter when no controller flags are given.
    let empty_init = bin()
        .args(["config", "init"])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("runs");
    assert_eq!(
        empty_init.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&empty_init.stderr)
    );
    assert!(expected_path.is_file());
    let loaded_empty = uniscope::ruleset::Ruleset::load(Some(&expected_path)).unwrap();
    assert_eq!(loaded_empty.controller, Default::default());

    // 5. Re-running without --force refuses to overwrite.
    let refuse = bin()
        .args(["config", "init", "--controller", "https://192.0.2.1"])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("runs");
    assert_eq!(refuse.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&refuse.stderr).contains("--force"),
        "{}",
        String::from_utf8_lossy(&refuse.stderr)
    );

    // 6. --force overwrites with populated [controller] that loads cleanly.
    let populated = bin()
        .args([
            "config",
            "init",
            "--force",
            "--controller",
            "https://192.0.2.1:8443",
            "--tls-insecure",
            "--platform",
            "classic",
            "--timeout-secs",
            "15",
            "--profile",
            "lab",
            "--site",
            "default",
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("runs");
    assert_eq!(
        populated.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&populated.stderr)
    );
    let loaded = uniscope::ruleset::Ruleset::load(Some(&expected_path)).unwrap();
    assert_eq!(
        loaded.controller.url.as_deref(),
        Some("https://192.0.2.1:8443")
    );
    assert_eq!(loaded.controller.tls_insecure, Some(true));
    assert_eq!(loaded.controller.platform.as_deref(), Some("classic"));
    assert_eq!(loaded.controller.timeout_secs, Some(15));
    assert_eq!(loaded.controller.profile.as_deref(), Some("lab"));
    assert_eq!(loaded.controller.site.as_deref(), Some("default"));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn controller_config_drives_collect_doctor_probe_and_multi_site_defaults() {
    let dir = scratch("controller-cfg");
    let xdg = dir.join("xdg");
    let data_dir = dir.join("data");
    append_snapshot(&data_dir, "site-a", 1_770_000_000_000);
    append_snapshot(&data_dir, "site-b", 1_770_003_600_000);

    // Reserve an unused loopback port so HTTPS probes fail fast without
    // touching the network.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let configured_url = format!("https://127.0.0.1:{closed_port}");

    let init = bin()
        .args([
            "config",
            "init",
            "--controller",
            &configured_url,
            "--tls-insecure",
            "--platform",
            "classic",
            "--timeout-secs",
            "1",
            "--site",
            "site-b",
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("runs");
    assert_eq!(init.status.code(), Some(0));

    // 1. Bare `doctor` stays 100% OFFLINE even when `[controller].url` is set,
    //    including when `UNIFI_CONTROLLER=""`, and resolves `[controller].site`.
    for env_ctrl in [None, Some("")] {
        let mut cmd = bin();
        cmd.args(["doctor", "--data-dir", data_dir.to_str().unwrap(), "--json"])
            .env("XDG_CONFIG_HOME", &xdg)
            .env("UNIFI_API_KEY", "test-key-01234567");
        match env_ctrl {
            Some(v) => {
                cmd.env("UNIFI_CONTROLLER", v);
            }
            None => {
                cmd.env_remove("UNIFI_CONTROLLER");
            }
        }
        let out = cmd.output().expect("runs");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            report["checks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["name"] != "controller"),
            "bare doctor must stay offline: {report}"
        );
        let log_check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "log")
            .unwrap();
        assert!(
            log_check["summary"].as_str().unwrap().contains("site-b"),
            "doctor must honor [controller].site: {log_check}"
        );
    }

    // 2. Bare `doctor --controller` (no URL arg) probes `[controller].url` with
    //    `[controller].tls_insecure = true`.
    let probe = bin()
        .args([
            "doctor",
            "--controller",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .env("UNIFI_API_KEY", "test-key-01234567")
        .env_remove("UNIFI_CONTROLLER")
        .output()
        .expect("runs");
    assert_eq!(probe.status.code(), Some(1));
    let probe_report: Value = serde_json::from_slice(&probe.stdout).unwrap();
    let ctrl_check = probe_report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "controller")
        .expect("bare --controller must trigger controller check");
    assert_eq!(ctrl_check["status"], "fail");
    assert_eq!(ctrl_check["details"]["tls"], "danger-accept-invalid");
    assert_eq!(
        ctrl_check["details"]["controller"],
        format!("{configured_url}/")
    );

    // 2b. Bare `doctor --controller` with `UNIFI_CONTROLLER`, explicit `doctor --controller <URL>`,
    //     and `doctor` with `UNIFI_CONTROLLER` alone all override `[controller].url` and NEVER
    //     silently inherit `[controller].tls_insecure = true`.
    let env_url = format!("https://127.0.0.1:{closed_port}/env-override");
    let explicit_url = format!("https://127.0.0.1:{closed_port}/cli-override");
    for (label, extra_args, env_val, expected_url) in [
        (
            "bare --controller + env",
            vec!["--controller"],
            Some(env_url.as_str()),
            env_url.as_str(),
        ),
        (
            "explicit --controller <URL>",
            vec!["--controller", explicit_url.as_str()],
            None,
            explicit_url.as_str(),
        ),
        (
            "env only (no --controller)",
            vec![],
            Some(env_url.as_str()),
            env_url.as_str(),
        ),
    ] {
        let mut cmd = bin();
        cmd.arg("doctor")
            .args(&extra_args)
            .args(["--data-dir", data_dir.to_str().unwrap(), "--json"])
            .env("XDG_CONFIG_HOME", &xdg)
            .env("UNIFI_API_KEY", "test-key-01234567");
        match env_val {
            Some(v) => {
                cmd.env("UNIFI_CONTROLLER", v);
            }
            None => {
                cmd.env_remove("UNIFI_CONTROLLER");
            }
        }
        let out = cmd.output().expect("runs");
        assert_eq!(out.status.code(), Some(1), "{label}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let ctrl = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "controller")
            .unwrap_or_else(|| panic!("{label}: missing controller check: {report}"));
        assert_eq!(ctrl["details"]["controller"], expected_url, "{label}");
        assert_eq!(
            ctrl["details"]["tls"], "verify",
            "{label}: overriding URL must not silently inherit [controller].tls_insecure"
        );
    }

    // 3. Bare `doctor --controller` with NO configured URL fails cleanly with guidance.
    let uncfg = bin()
        .args([
            "doctor",
            "--controller",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .env("UNIFI_API_KEY", "test-key-01234567")
        .env_remove("UNIFI_CONTROLLER")
        .output()
        .expect("runs");
    assert_eq!(uncfg.status.code(), Some(1));
    let uncfg_report: Value = serde_json::from_slice(&uncfg.stdout).unwrap();
    let uncfg_ctrl = uncfg_report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "controller")
        .unwrap();
    assert!(
        uncfg_ctrl["summary"]
            .as_str()
            .unwrap()
            .contains("config init"),
        "{uncfg_ctrl}"
    );

    // 4. `collect --snapshot` with no `--controller` reads `[controller]` from config.toml
    //    (printing `tls: danger-accept-invalid`), and fails with exit 2 when unconfigured.
    let col_cfg = bin()
        .args([
            "collect",
            "--snapshot",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .env("UNIFI_API_KEY", "test-key-01234567")
        .env_remove("UNIFI_CONTROLLER")
        .output()
        .expect("runs");
    assert_eq!(col_cfg.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&col_cfg.stderr).contains("tls: danger-accept-invalid"),
        "{}",
        String::from_utf8_lossy(&col_cfg.stderr)
    );

    let col_missing = bin()
        .args([
            "collect",
            "--snapshot",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .env("UNIFI_API_KEY", "test-key-01234567")
        .env_remove("UNIFI_CONTROLLER")
        .output()
        .expect("runs");
    assert_eq!(col_missing.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&col_missing.stderr).contains("config init"),
        "{}",
        String::from_utf8_lossy(&col_missing.stderr)
    );

    // 4b. Explicit CLI `--controller` and `UNIFI_CONTROLLER` override `[controller].url`,
    //     and do NOT inherit `[controller].tls_insecure = true` for another host;
    //     empty `UNIFI_CONTROLLER=""` falls back to `[controller].url`.
    let cli_override = bin()
        .args([
            "collect",
            "--snapshot",
            "--controller",
            &env_url,
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .env("UNIFI_API_KEY", "test-key-01234567")
        .env_remove("UNIFI_CONTROLLER")
        .output()
        .expect("runs");
    assert_eq!(cli_override.status.code(), Some(1));
    let cli_stderr = String::from_utf8_lossy(&cli_override.stderr);
    assert!(
        cli_stderr.contains("tls: verify"),
        "CLI --controller override must not inherit [controller].tls_insecure: {cli_stderr}"
    );

    let env_override = bin()
        .args([
            "collect",
            "--snapshot",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .env("UNIFI_API_KEY", "test-key-01234567")
        .env("UNIFI_CONTROLLER", &env_url)
        .output()
        .expect("runs");
    assert_eq!(env_override.status.code(), Some(1));
    let env_stderr = String::from_utf8_lossy(&env_override.stderr);
    assert!(
        env_stderr.contains("tls: verify"),
        "UNIFI_CONTROLLER override must not inherit [controller].tls_insecure: {env_stderr}"
    );

    let empty_env_fallback = bin()
        .args([
            "collect",
            "--snapshot",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .env("UNIFI_API_KEY", "test-key-01234567")
        .env("UNIFI_CONTROLLER", "")
        .output()
        .expect("runs");
    assert_eq!(empty_env_fallback.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&empty_env_fallback.stderr).contains("tls: danger-accept-invalid"),
        "empty UNIFI_CONTROLLER must fall back to [controller].url"
    );

    // Live loopback control: CLI `--controller` actually wins over closed `[controller].url`.
    let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = live_listener.local_addr().unwrap();
    let live_handle = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = live_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp =
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });
    let live_override = bin()
        .args([
            "collect",
            "--snapshot",
            "--controller",
            &format!("http://{live_addr}"),
            "--allow-insecure-http",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .env("UNIFI_API_KEY", "test-key-01234567")
        .env_remove("UNIFI_CONTROLLER")
        .output()
        .expect("runs");
    live_handle.join().ok();
    assert_eq!(live_override.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&live_override.stderr).contains("HTTP 401 Unauthorized"),
        "expected CLI --controller to reach live loopback instead of [controller].url: {}",
        String::from_utf8_lossy(&live_override.stderr)
    );

    // 5. Multi-site offline commands (`check`, `inspect`) honor `[controller].site`
    //    when `--site` is omitted, and explicit `--site` overrides it.
    let inspect_default = bin()
        .args([
            "inspect",
            "radios",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("runs");
    assert_eq!(
        inspect_default.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&inspect_default.stderr)
    );
    let inspect_json: Value = serde_json::from_slice(&inspect_default.stdout).unwrap();
    assert_eq!(inspect_json["site"], "site-b");

    let inspect_override = bin()
        .args([
            "--site",
            "site-a",
            "inspect",
            "radios",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("runs");
    assert_eq!(inspect_override.status.code(), Some(0));
    let inspect_ov_json: Value = serde_json::from_slice(&inspect_override.stdout).unwrap();
    assert_eq!(inspect_ov_json["site"], "site-a");

    let check_default = bin()
        .args(["check", "--data-dir", data_dir.to_str().unwrap(), "--json"])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("runs");
    assert!(
        matches!(check_default.status.code(), Some(0 | 1)),
        "expected check to resolve site-b from [controller].site: {}",
        String::from_utf8_lossy(&check_default.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check_default.stdout).unwrap();
    assert_eq!(
        check_json["snapshot"]["collected_at_ms"],
        json!(1_770_003_600_000u64)
    );

    // Control: without [controller].site, check refuses to guess between two sites.
    let check_ambig = bin()
        .args(["check", "--data-dir", data_dir.to_str().unwrap(), "--json"])
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .output()
        .expect("runs");
    assert_eq!(check_ambig.status.code(), Some(2));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn collect_json_emits_structured_summary_on_success_and_runtime_failure_without_leaking_key() {
    let dir = scratch("collect-json");
    let data_dir = dir.join("data");
    let secret_key = "CANARYcollectjsonkey987654";

    // 1. Runtime failure (`exit 1`) with `--json`: emits structured `ok: false` JSON on stdout
    //    and scrubs any echoed API key from `errors`.
    let fail_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fail_addr = fail_listener.local_addr().unwrap();
    let key_copy = secret_key.to_string();
    let fail_handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = fail_listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = format!(
                "{{\"data\":[{{\"name\":\"site-{key_copy}\",\"desc\":\"bad\"}},{{\"name\":\"other\",\"desc\":\"b\"}}]}}"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    let fail_out = bin()
        .args([
            "collect",
            "--snapshot",
            "--json",
            "--controller",
            &format!("http://{fail_addr}"),
            "--allow-insecure-http",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .env("UNIFI_API_KEY", secret_key)
        .output()
        .expect("runs");
    fail_handle.join().ok();
    assert_eq!(fail_out.status.code(), Some(1));
    let fail_stdout = String::from_utf8_lossy(&fail_out.stdout);
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        !fail_stdout.contains(secret_key) && !fail_stderr.contains(secret_key),
        "API key leaked into collect --json output: stdout={fail_stdout} stderr={fail_stderr}"
    );
    let fail_json: Value = serde_json::from_str(&fail_stdout).expect("valid JSON on exit 1");
    assert_eq!(fail_json["schema"], 1);
    assert_eq!(fail_json["ok"], false);
    assert_eq!(fail_json["mode"], "snapshot");
    assert!(
        fail_json["errors"][0]
            .as_str()
            .unwrap()
            .contains("<api-key>"),
        "{fail_json}"
    );

    // 2. Success (`exit 0`) with `--snapshot --json`: emits structured `ok: true` summary with
    //    snapshot stamp, hash, and endpoint counts.
    let ok_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ok_addr = ok_listener.local_addr().unwrap();
    let ok_handle = std::thread::spawn(move || {
        // Accept requests until client finishes snapshot plan (~10 endpoints).
        while let Ok((mut stream, _)) = ok_listener.accept() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("/api/self/sites") {
                r#"{"meta":{"rc":"ok"},"data":[{"name":"default","desc":"Default"}]}"#
            } else if req.contains("/v2/api/") {
                r#"[]"#
            } else {
                r#"{"meta":{"rc":"ok"},"data":[]}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            if req.contains("/shutdown-sentinel") {
                break;
            }
        }
    });
    let ok_out = bin()
        .args([
            "collect",
            "--snapshot",
            "--json",
            "--controller",
            &format!("http://{ok_addr}"),
            "--allow-insecure-http",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .env("XDG_CONFIG_HOME", dir.join("empty-xdg"))
        .env("UNIFI_API_KEY", secret_key)
        .output()
        .expect("runs");
    // Unblock listener accept loop cleanly.
    if let Ok(mut s) = std::net::TcpStream::connect(ok_addr) {
        let _ = s.write_all(b"GET /shutdown-sentinel HTTP/1.1\r\n\r\n");
    }
    ok_handle.join().ok();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).expect("valid JSON on exit 0");
    assert_eq!(ok_json["schema"], 1);
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["site"], "default");
    assert_eq!(ok_json["mode"], "snapshot");
    assert!(ok_json["snapshot"]["stamp"].is_string(), "{ok_json}");
    assert!(
        ok_json["snapshot"]["ok_endpoints"].as_u64().unwrap() >= 1,
        "{ok_json}"
    );
    assert_eq!(ok_json["errors"], json!([]));

    // 3. Argument refusal (`exit 2`) keeps stdout empty even with `--json`.
    let arg_err = bin().args(["collect", "--json"]).output().expect("runs");
    assert_eq!(arg_err.status.code(), Some(2));
    assert!(arg_err.stdout.is_empty());

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn doctor_json_reports_per_mode_summaries_when_healthy_and_across_high_frequency_runs() {
    let dir = scratch("doctor-modes");
    let data_dir = dir.join("data");
    let t0 = 1_770_000_000_000u64;
    let minute = 60_000u64;
    append_snapshot(&data_dir, "default", t0);

    // 1. Healthy site where 60 `events` runs push the earlier `snapshot` run out
    // of the global 50-run `recent` slice. `details.modes` must still carry both.
    let mut runs: Vec<(u64, &str, bool, Option<&str>)> = vec![(t0, "snapshot", true, None)];
    for i in 1..=60u64 {
        runs.push((t0 + i * minute, "events", true, None));
    }
    write_runs(&data_dir, &runs);
    let out = bin()
        .args(["doctor", "--json", "--data-dir", data_dir.to_str().unwrap()])
        .env("UNIFI_API_KEY", "test-key")
        .output()
        .expect("runs");
    assert_eq!(out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    let collector = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "collector")
        .expect("collector check");
    assert_eq!(collector["status"], "ok");
    let modes = &collector["details"]["modes"];
    assert_eq!(modes["snapshot"]["recorded_runs"], 1);
    assert_eq!(modes["snapshot"]["recent_runs"], 1);
    assert_eq!(modes["snapshot"]["recent_failed"], 0);
    assert_eq!(modes["snapshot"]["consecutive_failures"], 0);
    assert_eq!(modes["snapshot"]["last_run_ms"], t0);
    assert_eq!(modes["snapshot"]["last_run_ok"], true);
    assert_eq!(modes["snapshot"]["ever_succeeded"], true);
    assert_eq!(modes["snapshot"]["last_success_ms"], t0);
    assert!(modes["snapshot"]["last_error"].is_null());

    assert_eq!(modes["events"]["recorded_runs"], 60);
    assert_eq!(modes["events"]["recent_runs"], 50);
    assert_eq!(modes["events"]["recent_failed"], 0);
    assert_eq!(modes["events"]["consecutive_failures"], 0);
    assert_eq!(modes["events"]["last_run_ms"], t0 + 60 * minute);
    assert_eq!(modes["events"]["last_run_ok"], true);

    // 2. Two `snapshot` failures while `events` keeps succeeding: per-mode
    // summaries distinguish failing `snapshot` from healthy `events`.
    let fail_runs = vec![
        (t0, "snapshot", true, None),
        (t0 + minute, "snapshot", false, Some("HTTP 502")),
        (t0 + 2 * minute, "snapshot", false, Some("HTTP 503")),
        (t0 + 3 * minute, "events", true, None),
    ];
    write_runs(&data_dir, &fail_runs);
    let out2 = bin()
        .args(["doctor", "--json", "--data-dir", data_dir.to_str().unwrap()])
        .env("UNIFI_API_KEY", "test-key")
        .output()
        .expect("runs");
    assert_eq!(out2.status.code(), Some(1));
    let report2: Value = serde_json::from_slice(&out2.stdout).expect("json");
    let c2 = report2["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "collector")
        .unwrap();
    assert_eq!(
        c2["details"]["modes"]["snapshot"]["consecutive_failures"],
        2
    );
    assert_eq!(c2["details"]["modes"]["snapshot"]["recent_failed"], 2);
    assert_eq!(c2["details"]["modes"]["snapshot"]["last_run_ok"], false);
    assert_eq!(c2["details"]["modes"]["snapshot"]["last_success_ms"], t0);
    assert_eq!(c2["details"]["modes"]["snapshot"]["last_error"], "HTTP 503");
    assert_eq!(c2["details"]["modes"]["events"]["consecutive_failures"], 0);
    assert_eq!(c2["details"]["modes"]["events"]["last_run_ok"], true);
    assert!(c2["details"]["modes"]["events"]["last_error"].is_null());

    // 3. A wider `snapshot+events` success clears `snapshot`'s `consecutive_failures`
    // and advances its `last_success_ms` while `last_run_ok` stays faithful to the
    // exact `snapshot` run, and a never-succeeded mode keeps `ever_succeeded: false`
    // with `last_success_ms: null`.
    let mut covered = fail_runs;
    covered.push((t0 + 4 * minute, "snapshot+events", true, None));
    covered.push((t0 + 5 * minute, "backfill", false, Some("HTTP 500")));
    write_runs(&data_dir, &covered);
    let out3 = bin()
        .args(["doctor", "--json", "--data-dir", data_dir.to_str().unwrap()])
        .env("UNIFI_API_KEY", "test-key")
        .output()
        .expect("runs");
    assert_eq!(out3.status.code(), Some(1));
    let report3: Value = serde_json::from_slice(&out3.stdout).expect("json");
    let c3 = report3["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "collector")
        .unwrap();
    assert_eq!(
        c3["details"]["modes"]["snapshot"]["consecutive_failures"],
        0
    );
    assert_eq!(c3["details"]["modes"]["snapshot"]["last_run_ok"], false);
    assert_eq!(
        c3["details"]["modes"]["snapshot"]["last_success_ms"],
        t0 + 4 * minute
    );
    assert!(c3["details"]["modes"]["snapshot"]["last_error"].is_null());
    assert_eq!(c3["details"]["modes"]["backfill"]["ever_succeeded"], false);
    assert!(c3["details"]["modes"]["backfill"]["last_success_ms"].is_null());
    assert_eq!(c3["details"]["modes"]["backfill"]["recent_failed"], 1);

    fs::remove_dir_all(&dir).ok();
}
