//! `doctor`: read-only health check of ruleset config, credentials, local log,
//! and optional live controller reachability.
//!
//! Guarantees:
//! - NEVER creates directories on disk.
//! - Does not repeat the API key it was given: every check's summary and
//!   details pass through `without_api_key`, within that function's stated
//!   limits (a key under eight bytes, or a re-encoded copy, is not
//!   recognized). Check names and statuses are not rewritten.
//! - NEVER mutates the controller (all HTTP strictly via `ReadOnlySession`).

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};
use uniscope::collect::resolve_site;
use uniscope::events::EventStore;
use uniscope::log::{SnapshotStore, iso_stamp};
use uniscope::quiet::{fmt_utc_ms, sanitize_terminal};
use uniscope::transport::{
    ControllerAccess, Platform, ReadOnlySession, TlsPolicy, controller_base_url,
};

use super::corpus::SnapshotCorpus;
use super::diag;
use super::{
    ApiKeySource, DoctorArgs, GlobalArgs, default_data_dir, load_ruleset,
    resolve_api_key_with_source,
};

#[derive(Serialize)]
struct DoctorCheck {
    name: &'static str,
    status: &'static str,
    summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<Value>,
}

#[derive(Serialize)]
struct DoctorReport {
    ok: bool,
    version: &'static str,
    checks: Vec<DoctorCheck>,
}

pub(crate) fn run(args: DoctorArgs, global: GlobalArgs) -> ExitCode {
    let mut checks = Vec::with_capacity(5);

    // 1. config
    let (config_check, loaded_ruleset) = check_config(args.cfg.config.clone());
    checks.push(config_check);

    let ctrl = loaded_ruleset.as_ref().map(|r| &r.controller);
    let conn = match args.conn.resolve(ctrl) {
        Ok(c) => c,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let effective_global = GlobalArgs {
        site: global
            .site
            .clone()
            .or_else(|| ctrl.and_then(|c| c.site.clone())),
        data_dir: global.data_dir.clone(),
    };

    // Determine whether a live controller probe was requested, preserving
    // strict precedence: CLI `--controller <URL>` > `UNIFI_CONTROLLER` > `[controller].url`.
    // Bare `--controller` (`Some("")`) checks `UNIFI_CONTROLLER` first, then `[controller].url`.
    // Omitting `--controller` stays offline unless `UNIFI_CONTROLLER` is set and non-empty.
    let env_controller = std::env::var("UNIFI_CONTROLLER")
        .ok()
        .filter(|s| !s.is_empty());
    let controller_probe: Option<Result<(&str, bool), &'static str>> = match args
        .controller
        .as_deref()
    {
        Some("") => Some(match env_controller.as_deref() {
            Some(url) => Ok((url, false)),
            None => ctrl
                .and_then(|c| c.url.as_deref())
                .map(|u| (u, true))
                .ok_or(
                    "no controller URL configured (pass --controller <URL>, set UNIFI_CONTROLLER, \
                     or run `uniscope config init --controller <URL>`)",
                ),
        }),
        Some(explicit) => Some(Ok((explicit, false))),
        None => env_controller.as_deref().map(|u| Ok((u, false))),
    };

    // 2. credentials (holds key in memory only for optional controller probe; never printed)
    let (cred_check, resolved_key) = check_credentials(&conn.profile, controller_probe.is_some());
    checks.push(cred_check);

    // 3. log (strictly read-only; never creates directories)
    checks.push(check_log(&effective_global, loaded_ruleset.as_ref()));

    // 4. collector: did the most recent `collect` runs succeed? Absent when
    //    no run has been recorded, which the log check already covers.
    if let Some(check) = check_collector_runs(&effective_global) {
        checks.push(check);
    }

    // 5. controller (only when --controller / non-empty UNIFI_CONTROLLER is supplied)
    if let Some(probe) = controller_probe {
        match probe {
            Ok((raw_url, used_config_url)) => {
                let tls_insecure = args.conn.tls_insecure(used_config_url, ctrl);
                checks.push(check_controller(
                    raw_url,
                    conn.platform,
                    conn.timeout_secs,
                    tls_insecure,
                    args.conn.allow_insecure_http,
                    resolved_key,
                    effective_global.site.as_deref(),
                ));
            }
            Err(msg) => checks.push(DoctorCheck {
                name: "controller",
                status: "fail",
                summary: msg.to_string(),
                details: None,
            }),
        }
    }

    // This report is pasted into issues, and it quotes text that came from a
    // controller or from files written earlier: site names, and errors stored
    // in the run record. Any of it can hold the API key this run was given.
    // Check names and statuses are this program's own words and are left
    // alone: rewriting one that happened to equal the key would announce it.
    for check in &mut checks {
        check.summary = super::without_api_key(&check.summary);
        if let Some(details) = &mut check.details {
            strip_api_key(details);
        }
    }

    let ok = checks.iter().all(|c| c.status != "fail");
    let report = DoctorReport {
        ok,
        version: env!("CARGO_PKG_VERSION"),
        checks,
    };

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                diag!("uniscope: json serialization failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("uniscope doctor (v{})", report.version);
        for c in &report.checks {
            let badge = match c.status {
                "ok" => "[OK]  ",
                "warn" => "[WARN]",
                _ => "[FAIL]",
            };
            // Summaries carry site names and descriptions from the controller
            // and directory names from disk.
            println!(
                "  {badge} {:<11}  {}",
                c.name,
                sanitize_terminal(&c.summary)
            );
        }
    }

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Replace the API key in every string of a JSON value, keys included.
fn strip_api_key(value: &mut Value) {
    match value {
        Value::String(text) => *text = super::without_api_key(text),
        Value::Array(items) => items.iter_mut().for_each(strip_api_key),
        Value::Object(map) => {
            let entries = std::mem::take(map);
            for (key, mut item) in entries {
                strip_api_key(&mut item);
                map.insert(super::without_api_key(&key), item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn check_config(
    explicit: Option<std::path::PathBuf>,
) -> (DoctorCheck, Option<uniscope::ruleset::Ruleset>) {
    match load_ruleset(explicit) {
        Ok(ruleset) => {
            let source = ruleset.source.to_string();
            let fingerprint = ruleset.fingerprint().to_string();
            (
                DoctorCheck {
                    name: "config",
                    status: "ok",
                    summary: format!("{fingerprint} ({source})"),
                    details: Some(json!({
                        "source": source,
                        "fingerprint": fingerprint,
                    })),
                },
                Some(ruleset),
            )
        }
        Err(e) => (
            DoctorCheck {
                name: "config",
                status: "fail",
                summary: e,
                details: None,
            },
            None,
        ),
    }
}

fn check_credentials(
    profile: &str,
    required_for_controller: bool,
) -> (DoctorCheck, Option<String>) {
    match resolve_api_key_with_source(profile) {
        Ok((key, source)) => {
            let source_label = match source {
                ApiKeySource::Env => "env",
                ApiKeySource::Keychain => "keychain",
            };
            (
                DoctorCheck {
                    name: "credentials",
                    status: "ok",
                    summary: format!("available ({source_label}, profile={profile})"),
                    details: Some(json!({
                        "source": source_label,
                        "profile": profile,
                    })),
                },
                Some(key),
            )
        }
        Err(e) => (
            DoctorCheck {
                name: "credentials",
                status: if required_for_controller {
                    "fail"
                } else {
                    "warn"
                },
                summary: e,
                details: Some(json!({
                    "profile": profile,
                })),
            },
            None,
        ),
    }
}

fn check_log(global: &GlobalArgs, ruleset: Option<&uniscope::ruleset::Ruleset>) -> DoctorCheck {
    let data_dir = match global
        .data_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_data_dir)
    {
        Ok(d) => d,
        Err(e) => {
            return DoctorCheck {
                name: "log",
                status: "fail",
                summary: e,
                details: None,
            };
        }
    };

    let sites_dir = data_dir.join("sites");
    let entries = match fs::read_dir(&sites_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return DoctorCheck {
                name: "log",
                status: "warn",
                summary: format!(
                    "no snapshots collected yet at {} — run `uniscope config init --controller \
                     https://<host>` (once), then `uniscope collect --snapshot --events`",
                    data_dir.display()
                ),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                    "sites": [],
                    "snapshots": 0,
                })),
            };
        }
        Err(e) => {
            return DoctorCheck {
                name: "log",
                status: "fail",
                summary: format!("cannot read {}: {e}", sites_dir.display()),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                })),
            };
        }
    };

    let mut sites = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                return DoctorCheck {
                    name: "log",
                    status: "fail",
                    summary: format!("reading {}: {e}", sites_dir.display()),
                    details: Some(json!({
                        "data_dir": data_dir.display().to_string(),
                    })),
                };
            }
        };
        if entry.path().is_dir() {
            sites.push(entry.file_name().to_string_lossy().to_string());
        }
    }
    sites.sort();

    if sites.is_empty() {
        return DoctorCheck {
            name: "log",
            status: "warn",
            summary: format!(
                "no sites in {} yet — run `uniscope config init --controller https://<host>` \
                 (once), then `uniscope collect --snapshot --events`",
                data_dir.display()
            ),
            details: Some(json!({
                "data_dir": data_dir.display().to_string(),
                "sites": [],
                "snapshots": 0,
            })),
        };
    }

    let site = match global.site.as_deref() {
        Some(want) => match sites.iter().find(|s| s.as_str() == want) {
            Some(found) => found.clone(),
            None => {
                return DoctorCheck {
                    name: "log",
                    status: "fail",
                    summary: format!("no logged site {want:?}; have: {}", sites.join(", ")),
                    details: Some(json!({
                        "data_dir": data_dir.display().to_string(),
                        "sites": sites,
                    })),
                };
            }
        },
        None => match sites.as_slice() {
            [only] => only.clone(),
            many => {
                // Even with multiple sites, surface any un-migrated, future-schema,
                // or outdated-scrub site rather than hiding it behind a generic note.
                if let Some(rs) = ruleset {
                    let mut failing = Vec::new();
                    let mut outdated = Vec::new();
                    for s in many {
                        let sdir = sites_dir.join(s);
                        match uniscope::log::inspect_site_store_state(&sdir, rs) {
                            uniscope::log::SiteStoreState::RequiresMigrate { reason } => {
                                failing.push(format!("{s}: {reason}"));
                            }
                            uniscope::log::SiteStoreState::FromTheFuture { found, supported } => {
                                failing.push(format!(
                                    "{s}: store uses schema {found} (supported: {supported})"
                                ));
                            }
                            uniscope::log::SiteStoreState::ScrubOutdated { stamp, .. } => {
                                outdated.push(format!("{s} ({})", stamp.scrub_fingerprint));
                            }
                            _ => {}
                        }
                    }
                    if !failing.is_empty() {
                        return DoctorCheck {
                            name: "log",
                            status: "fail",
                            summary: failing.join("; "),
                            details: Some(json!({
                                "data_dir": data_dir.display().to_string(),
                                "sites": many,
                            })),
                        };
                    }
                    if !outdated.is_empty() {
                        return DoctorCheck {
                            name: "log",
                            status: "warn",
                            summary: format!(
                                "multiple logged sites ({}); scrub policy outdated on [{}] — \
                                 run `uniscope migrate` (or pass --site to inspect one)",
                                many.join(", "),
                                outdated.join(", ")
                            ),
                            details: Some(json!({
                                "data_dir": data_dir.display().to_string(),
                                "sites": many,
                                "scrub_outdated_sites": outdated,
                            })),
                        };
                    }
                }
                return DoctorCheck {
                    name: "log",
                    status: "warn",
                    summary: format!(
                        "multiple logged sites ({}); pass --site to inspect one",
                        many.join(", ")
                    ),
                    details: Some(json!({
                        "data_dir": data_dir.display().to_string(),
                        "sites": many,
                    })),
                };
            }
        },
    };

    inspect_site_log(&data_dir, &site, &sites, ruleset)
}

/// How many of the most recent runs the collector check looks at.
const RECENT_RUNS: usize = 50;

/// Whether recent `collect` runs succeeded, from the run record each one
/// appends. A log can look healthy — snapshots present, nothing corrupt —
/// while every scheduled run has been failing for a day, so this is checked
/// separately from the log itself.
///
/// Reports when the last run happened and does not judge whether that is
/// recent enough: the schedule belongs to cron, not to this tool.
fn check_collector_runs(global: &GlobalArgs) -> Option<DoctorCheck> {
    let data_dir = global
        .data_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_data_dir)
        .ok()?;
    let site = super::resolve_logged_site(&data_dir, global.site.as_deref()).ok()?;
    let site_dir = data_dir.join("sites").join(&site);
    let (runs, unparsable) = match uniscope::events::read_collector_runs(&site_dir) {
        Ok(read) => read,
        Err(e) => {
            return Some(DoctorCheck {
                name: "collector",
                status: "fail",
                summary: format!("site {site}: cannot read the collector run record: {e}"),
                details: None,
            });
        }
    };
    let Some(newest) = runs.last() else {
        // A record with lines and no readable run is damaged, which is not
        // the same as there being no record.
        return (unparsable > 0).then(|| DoctorCheck {
            name: "collector",
            status: "fail",
            summary: format!(
                "site {site}: the collector run record exists but none of its {unparsable} \
                 line(s) could be read, so whether collection is working is unknown"
            ),
            details: Some(json!({ "site": site, "unparsable_lines": unparsable })),
        });
    };
    let at = |ts: Option<u64>| ts.map_or_else(|| "an unknown time".to_string(), fmt_utc_ms);
    let recent = &runs[runs.len().saturating_sub(RECENT_RUNS)..];
    let failed_recent = recent.iter().filter(|r| !r.ok).count();
    // Failures since the last success of any mode, newest first.
    let streak: Vec<_> = runs.iter().rev().take_while(|r| !r.ok).collect();
    let last_success = runs.iter().rev().find(|r| r.ok);

    // The same question per mode. An hourly snapshot and a five-minute event
    // sync share this record, so a mode that fails every time sits between
    // successes of the other and never forms a streak of its own above.
    //
    // Only modes seen among the recent runs are judged. The record does not
    // say what is scheduled, so a mode that has not run lately may have been
    // retired, and a failed manual run from months ago must not keep this
    // check red. The cost: a mode that runs less often than once in
    // `RECENT_RUNS` runs is judged only just after it ran. `check` reports a
    // stale log on its own, whatever the mode.
    let mut modes: Vec<&str> = Vec::new();
    for run in recent {
        if !modes.contains(&run.mode.as_str()) {
            modes.push(run.mode.as_str());
        }
    }
    // A successful run that collected everything a mode does, and possibly
    // more, shows that the mode works: `snapshot+events` succeeding clears a
    // failed `snapshot`. A failed wider run says nothing about which part
    // failed, so it counts only against its own mode.
    let covers = |wider: &str, mode: &str| {
        mode.split('+')
            .all(|part| wider.split('+').any(|have| have == part))
    };
    // Per-mode breakdown across every distinct mode recorded in `runs` (not
    // only modes seen in `recent`), so a low-frequency `snapshot` schedule
    // remains visible even when high-frequency `events` syncs fill `recent`.
    let all_modes: std::collections::BTreeSet<&str> =
        runs.iter().map(|r| r.mode.as_str()).collect();
    let mode_summaries: std::collections::BTreeMap<&str, ModeSummary<'_>> = all_modes
        .into_iter()
        .map(|mode| {
            let exact: Vec<_> = runs.iter().filter(|r| r.mode == mode).collect();
            let recent_exact = &exact[exact.len().saturating_sub(RECENT_RUNS)..];
            let recent_failed = recent_exact.iter().filter(|r| !r.ok).count();
            let newest_exact = exact.last().expect("mode came from runs");
            let of_mode = || {
                runs.iter()
                    .rev()
                    .filter(move |r| r.mode == mode || (r.ok && covers(&r.mode, mode)))
            };
            let failed: Vec<_> = of_mode().take_while(|r| !r.ok).collect();
            let last_ok = of_mode().find(|r| r.ok);
            (
                mode,
                ModeSummary {
                    recorded_runs: exact.len(),
                    recent_runs: recent_exact.len(),
                    recent_failed,
                    consecutive_failures: failed.len(),
                    last_run_ms: newest_exact.ts_ms,
                    last_run_ok: newest_exact.ok,
                    ever_succeeded: last_ok.is_some(),
                    last_success_ms: last_ok.and_then(|r| r.ts_ms),
                    last_error: failed.first().and_then(|r| r.error.as_deref()),
                },
            )
        })
        .collect();

    let failing_modes: Vec<FailingMode<'_>> = modes
        .into_iter()
        .filter_map(|mode| {
            let of_mode = || {
                runs.iter()
                    .rev()
                    .filter(move |r| r.mode == mode || (r.ok && covers(&r.mode, mode)))
            };
            let failed: Vec<_> = of_mode().take_while(|r| !r.ok).collect();
            let oldest = failed.last()?;
            let last_success = of_mode().find(|r| r.ok);
            Some(FailingMode {
                mode,
                consecutive_failures: failed.len(),
                since_ms: oldest.ts_ms,
                ever_succeeded: last_success.is_some(),
                last_success_ms: last_success.and_then(|r| r.ts_ms),
                last_error: failed.first().and_then(|r| r.error.as_deref()),
            })
        })
        .collect();
    // Modes the overall streak does not already account for: some of their
    // failures are older than a success of another mode.
    let hidden_modes: Vec<&FailingMode<'_>> = failing_modes
        .iter()
        .filter(|m| m.consecutive_failures > streak.iter().filter(|r| r.mode == m.mode).count())
        .collect();

    let mut parts: Vec<String> = Vec::new();
    if let Some(oldest_failure) = streak.last() {
        let since = match last_success {
            Some(ok) => format!("last success {}", at(ok.ts_ms)),
            None => "no successful run on record".to_string(),
        };
        parts.push(format!(
            "the last {} collection run(s) failed, since {} ({since}); last error: {}",
            streak.len(),
            at(oldest_failure.ts_ms),
            newest.error.as_deref().unwrap_or("(none recorded)")
        ));
    } else {
        parts.push(format!(
            "last run ok at {} ({}); {} of the last {} run(s) failed",
            at(newest.ts_ms),
            newest.mode,
            if failed_recent == 0 {
                "none".to_string()
            } else {
                failed_recent.to_string()
            },
            recent.len()
        ));
    }
    for m in &hidden_modes {
        let since = if m.ever_succeeded {
            format!("last successful `{}` run {}", m.mode, at(m.last_success_ms))
        } else {
            format!("no successful `{}` run on record", m.mode)
        };
        parts.push(format!(
            "the last {} `{}` run(s) failed, since {} ({since}); last error: {}",
            m.consecutive_failures,
            m.mode,
            at(m.since_ms),
            m.last_error.unwrap_or("(none recorded)")
        ));
    }
    if unparsable > 0 {
        parts.push(format!(
            "{unparsable} line(s) in the run record could not be read, so the outcome of the \
             run(s) they recorded is unknown"
        ));
    }

    // Failing: the newest run failed, or some mode has failed at least twice
    // running with no success since. A single failed run of one mode, with
    // others succeeding after it, is a warning: one failure is not a pattern.
    let stopped = !streak.is_empty() || hidden_modes.iter().any(|m| m.consecutive_failures >= 2);
    let status = if stopped {
        parts.push(
            "If `collect` works when you run it by hand, the scheduler's environment differs: \
             PATH, the API key, a locked keychain, or on macOS the Local Network permission, \
             which is tied to the installed binary and can be lost when it is replaced"
                .to_string(),
        );
        "fail"
    } else if failed_recent > 0 || !failing_modes.is_empty() || unparsable > 0 {
        "warn"
    } else {
        "ok"
    };
    Some(DoctorCheck {
        name: "collector",
        status,
        summary: format!("site {site}: {}", parts.join(". ")),
        details: Some(json!({
            "site": site,
            "recorded_runs": runs.len(),
            "recent_runs": recent.len(),
            "recent_failed": failed_recent,
            "consecutive_failures": streak.len(),
            "failing_modes": failing_modes,
            "modes": mode_summaries,
            "last_run_ms": newest.ts_ms,
            "last_run_ok": newest.ok,
            "last_success_ms": last_success.and_then(|r| r.ts_ms),
            "last_error": streak.first().and_then(|r| r.error.clone()),
            "unparsable_lines": unparsable,
        })),
    })
}

/// Per-mode collector health summary emitted under `details.modes.<mode>`.
#[derive(serde::Serialize)]
struct ModeSummary<'a> {
    recorded_runs: usize,
    recent_runs: usize,
    recent_failed: usize,
    consecutive_failures: usize,
    last_run_ms: Option<u64>,
    last_run_ok: bool,
    ever_succeeded: bool,
    last_success_ms: Option<u64>,
    last_error: Option<&'a str>,
}

/// A collection mode whose newest run failed.
#[derive(serde::Serialize)]
struct FailingMode<'a> {
    mode: &'a str,
    /// Runs of this mode that failed since its last success.
    consecutive_failures: usize,
    since_ms: Option<u64>,
    /// Separate from the time below: a success recorded without a clock has
    /// no timestamp, and that is not the same as never having succeeded.
    ever_succeeded: bool,
    last_success_ms: Option<u64>,
    last_error: Option<&'a str>,
}

fn inspect_site_log(
    data_dir: &Path,
    site: &str,
    all_sites: &[String],
    ruleset: Option<&uniscope::ruleset::Ruleset>,
) -> DoctorCheck {
    let default_rules;
    let active_rules = match ruleset {
        Some(rs) => rs,
        None => {
            default_rules =
                uniscope::ruleset::Ruleset::embedded().expect("embedded default ruleset parses");
            &default_rules
        }
    };
    let site_dir = data_dir.join("sites").join(site);
    let _shared_lock = match uniscope::log::SiteLock::acquire_shared_if_exists(&site_dir) {
        Ok(lock) => lock,
        Err(e) => {
            return DoctorCheck {
                name: "log",
                status: "fail",
                summary: format!("site {site}: acquiring shared site lock: {e}"),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                    "site": site,
                    "sites": all_sites,
                })),
            };
        }
    };
    let store_state = uniscope::log::inspect_site_store_state(&site_dir, active_rules);
    let store = match SnapshotStore::open_readonly(data_dir, site) {
        Ok(s) => s,
        Err(e) => {
            return DoctorCheck {
                name: "log",
                status: "fail",
                summary: format!("site {site}: {e}"),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                    "site": site,
                    "sites": all_sites,
                })),
            };
        }
    };

    let listing = match store.list() {
        Ok(l) => l,
        Err(e) => {
            return DoctorCheck {
                name: "log",
                status: "fail",
                summary: format!("site {site}: {e}"),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                    "site": site,
                    "sites": all_sites,
                })),
            };
        }
    };

    let snapshot_count = listing.snapshots.len();
    let anomaly_count = listing.anomalies.len();
    let events_dir = data_dir.join("sites").join(site).join("events");
    let cursor_path = events_dir.join("cursor.json");
    let cursor_present = cursor_path.is_file();
    let cursor_synced_ms = EventStore::read_cursor_stamp(data_dir, site);
    let cursor_synced_utc = cursor_synced_ms.map(iso_stamp);
    let cursor_desc = match (&cursor_synced_utc, cursor_present) {
        (Some(ts), _) => ts.as_str(),
        (None, true) => "unreadable",
        (None, false) => "absent",
    };
    let feed_res = uniscope::events::summarize_all_feed(&events_dir);
    let mut events_oldest_utc: Option<String> = None;
    let mut events_newest_utc: Option<String> = None;
    let mut events_gaps: Option<usize> = None;
    let mut events_anomalies: Option<usize> = None;
    let mut events_error: Option<String> = None;
    let mut feed_warn = cursor_present && cursor_synced_utc.is_none();

    let events_desc = match feed_res {
        Ok(None) => format!("stored all events: absent, last polled: {cursor_desc}"),
        Ok(Some(sum)) => {
            events_oldest_utc = sum.oldest_event_ms.map(iso_stamp);
            events_newest_utc = sum.newest_event_ms.map(iso_stamp);
            events_gaps = Some(sum.gaps);
            events_anomalies = Some(sum.anomalies);
            if sum.anomalies > 0 {
                feed_warn = true;
            }
            let span = match (&events_oldest_utc, &events_newest_utc) {
                (Some(oldest), Some(newest)) => format!("{oldest} .. {newest}"),
                _ => "none".to_string(),
            };
            let anom_note = if sum.anomalies > 0 {
                format!(", {} active-feed/archive-dir anomaly(s)", sum.anomalies)
            } else {
                String::new()
            };
            format!(
                "stored all events: {span}, {} gap(s){anom_note}, last polled: {cursor_desc}",
                sum.gaps
            )
        }
        Err(err) => {
            feed_warn = true;
            events_error = Some(err.clone());
            format!("stored all events: unreadable ({err}), last polled: {cursor_desc}")
        }
    };

    match store_state {
        uniscope::log::SiteStoreState::FromTheFuture { found, supported } => {
            return DoctorCheck {
                name: "log",
                status: "fail",
                summary: format!(
                    "site {site}: store uses schema {found} (newer than supported {supported}); \
                     upgrade uniscope"
                ),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                    "site": site,
                    "sites": all_sites,
                    "store_schema": found,
                    "supported_schema": supported,
                })),
            };
        }
        uniscope::log::SiteStoreState::RequiresMigrate { reason } => {
            return DoctorCheck {
                name: "log",
                status: "fail",
                summary: format!(
                    "site {site}: {reason} ({snapshot_count} snapshot(s), {events_desc})"
                ),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                    "site": site,
                    "sites": all_sites,
                    "requires_migrate": true,
                    "snapshots": snapshot_count,
                    "anomalies": anomaly_count,
                    "events_cursor_present": cursor_present,
                    "events_cursor_synced_utc": cursor_synced_utc,
                    "events_oldest_utc": events_oldest_utc,
                    "events_newest_utc": events_newest_utc,
                    "events_gaps": events_gaps,
                    "events_anomalies": events_anomalies,
                    "events_error": events_error,
                })),
            };
        }
        uniscope::log::SiteStoreState::Empty
        | uniscope::log::SiteStoreState::Current(_)
        | uniscope::log::SiteStoreState::ScrubOutdated { .. } => {}
    }

    let scrub_outdated_note = match &store_state {
        uniscope::log::SiteStoreState::ScrubOutdated {
            stamp,
            current_scrub_fingerprint,
        } => Some(format!(
            "store scrub policy {} predates active {current_scrub_fingerprint} — \
             run `uniscope migrate` to purge newly matched fields from disk",
            stamp.scrub_fingerprint
        )),
        _ => None,
    };

    if snapshot_count == 0 {
        if let Some(note) = scrub_outdated_note {
            return DoctorCheck {
                name: "log",
                status: "warn",
                summary: format!(
                    "site {site}: 0 snapshots collected yet ({anomaly_count} snapshot anomaly(s), \
                     {events_desc}); {note}"
                ),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                    "site": site,
                    "sites": all_sites,
                    "snapshots": 0,
                    "anomalies": anomaly_count,
                    "scrub_outdated": true,
                    "events_cursor_present": cursor_present,
                    "events_cursor_synced_utc": cursor_synced_utc,
                    "events_oldest_utc": events_oldest_utc,
                    "events_newest_utc": events_newest_utc,
                    "events_gaps": events_gaps,
                    "events_anomalies": events_anomalies,
                    "events_error": events_error,
                })),
            };
        }
        return DoctorCheck {
            name: "log",
            status: "warn",
            summary: format!(
                "site {site}: 0 snapshots collected yet ({anomaly_count} snapshot anomaly(s), \
                 {events_desc}) — run `uniscope config init --controller https://<host>` (once), \
                 then `uniscope collect --snapshot --events`"
            ),
            details: Some(json!({
                "data_dir": data_dir.display().to_string(),
                "site": site,
                "sites": all_sites,
                "snapshots": 0,
                "anomalies": anomaly_count,
                "events_cursor_present": cursor_present,
                "events_cursor_synced_utc": cursor_synced_utc,
                "events_oldest_utc": events_oldest_utc,
                "events_newest_utc": events_newest_utc,
                "events_gaps": events_gaps,
                "events_anomalies": events_anomalies,
                "events_error": events_error,
            })),
        };
    }

    match SnapshotCorpus::load_newest(data_dir, site) {
        Ok(newest) => {
            let newest_stamp = newest.latest.as_ref().map(|(r, _)| r.stamp.clone());
            let newest_utc = newest
                .latest
                .as_ref()
                .and_then(|(_, s)| s.collected_at_ms)
                .map(iso_stamp);
            let newest_display = newest_utc
                .as_deref()
                .or(newest_stamp.as_deref())
                .unwrap_or("unknown");

            let canary_hits: Vec<String> = newest
                .latest
                .as_ref()
                .map(|(_, s)| {
                    // Inspect what is physically stored on disk under `active_rules`
                    // classification (including user `also_telemetry`/`also_config`
                    // overlays) WITHOUT re-running `[capture]` scrub filtering.
                    let disk_proj =
                        uniscope::log::config_projection_unscrubbed(&s.responses, active_rules);
                    uniscope::scrub::find_opaque_canary_hits(&disk_proj, active_rules)
                        .into_iter()
                        .map(|(surf, p)| format!("{surf}[*].{p}"))
                        .collect()
                })
                .unwrap_or_default();

            let mut extra_notes = Vec::new();
            if let Some(note) = &scrub_outdated_note {
                extra_notes.push(note.clone());
            }
            if !canary_hits.is_empty() {
                extra_notes.push(format!(
                    "opaque token-shaped value(s) in stored config ({}) — add to \
                     [capture].scrub and run `uniscope migrate` if secret",
                    canary_hits.join(", ")
                ));
            }

            let status = if anomaly_count > 0 || feed_warn || !extra_notes.is_empty() {
                "warn"
            } else {
                "ok"
            };
            let suffix = if extra_notes.is_empty() {
                String::new()
            } else {
                format!("; {}", extra_notes.join("; "))
            };
            DoctorCheck {
                name: "log",
                status,
                summary: format!(
                    "site {site}: {snapshot_count} snapshot(s), newest {newest_display} \
                     ({anomaly_count} snapshot anomaly(s), {events_desc}){suffix}"
                ),
                details: Some(json!({
                    "data_dir": data_dir.display().to_string(),
                    "site": site,
                    "sites": all_sites,
                    "snapshots": snapshot_count,
                    "newest_stamp": newest_stamp,
                    "newest_utc": newest_utc,
                    "anomalies": anomaly_count,
                    "scrub_outdated": scrub_outdated_note.is_some(),
                    "canary_opaque_paths": canary_hits,
                    "events_cursor_present": cursor_present,
                    "events_cursor_synced_utc": cursor_synced_utc,
                    "events_oldest_utc": events_oldest_utc,
                    "events_newest_utc": events_newest_utc,
                    "events_gaps": events_gaps,
                    "events_anomalies": events_anomalies,
                    "events_error": events_error,
                })),
            }
        }
        Err(e) => DoctorCheck {
            name: "log",
            status: "fail",
            summary: format!("site {site}: newest snapshot unreadable: {e}"),
            details: Some(json!({
                "data_dir": data_dir.display().to_string(),
                "site": site,
                "sites": all_sites,
                "snapshots": snapshot_count,
                "anomalies": anomaly_count,
                "events_cursor_present": cursor_present,
                "events_cursor_synced_utc": cursor_synced_utc,
            })),
        },
    }
}

fn check_controller(
    raw_url: &str,
    platform: Platform,
    timeout_secs: u64,
    tls_insecure: bool,
    allow_insecure_http: bool,
    api_key: Option<String>,
    requested_site: Option<&str>,
) -> DoctorCheck {
    // A rejected URL is never echoed: it is the one most likely to hold a
    // password, and this report is routinely pasted into issues.
    let base_url = match controller_base_url(raw_url, allow_insecure_http) {
        Ok(u) => u,
        Err(e) => {
            return DoctorCheck {
                name: "controller",
                status: "fail",
                summary: e,
                details: None,
            };
        }
    };

    let base_url_str = base_url.to_string();

    let Some(api_key) = api_key else {
        return DoctorCheck {
            name: "controller",
            status: "fail",
            summary: "skipped: no API key available (see credentials check)".to_string(),
            details: Some(json!({
                "controller": base_url_str,
            })),
        };
    };

    let tls = if tls_insecure {
        TlsPolicy::DangerAcceptInvalid
    } else {
        TlsPolicy::Verify
    };
    let access = ControllerAccess {
        base_url: base_url.clone(),
        api_key,
        tls,
        timeout: Duration::from_secs(timeout_secs),
        platform,
    };

    let session = match ReadOnlySession::connect(&access) {
        Ok(s) => s,
        Err(e) => {
            return DoctorCheck {
                name: "controller",
                status: "fail",
                summary: format!("connect: {e}"),
                details: Some(json!({
                    "controller": base_url_str,
                })),
            };
        }
    };

    let tls_mode = if base_url
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("http"))
    {
        "none (plaintext http — --allow-insecure-http)".to_string()
    } else {
        session.tls().to_string()
    };

    match resolve_site(&session, requested_site) {
        Ok((site, sites_ok)) => {
            if super::without_api_key(site.as_str()) != site.as_str() {
                return DoctorCheck {
                    name: "controller",
                    status: "fail",
                    summary: "site resolution: the controller reported a site whose name contains \
                              this API key; refusing to use it in a request path"
                        .to_string(),
                    details: Some(json!({
                        "controller": base_url_str,
                        "tls": tls_mode,
                    })),
                };
            }

            let used_fallback =
                sites_ok.endpoint == uniscope::registry::Endpoint::IntegrationSites.name();
            if used_fallback {
                // Site discovery only succeeded via `/integration/v1/sites`
                // after `api/self/sites` returned 401/403. Verify one
                // lightweight site-scoped classic read (`stat/sysinfo`) before
                // reporting `[OK]` so an Integration-API-only key cannot pass
                // `doctor` and then fail every telemetry surface in `collect`.
                if let Err(probe_err) = probe_classic_site_access(&session, &site) {
                    let hint_body = super::classic_probe_auth_hint(&probe_err)
                        .map(|h| h.strip_prefix("hint: ").unwrap_or(h));
                    let prefix = format!(
                        "site={} discovered via integration/v1/sites, but site-scoped classic probe ({}) failed: {probe_err}",
                        site.as_str(),
                        uniscope::registry::Endpoint::StatSysinfo.name()
                    );
                    let summary = match hint_body {
                        Some(h) => format!("{prefix} — {h}"),
                        None => prefix,
                    };
                    let mut details = json!({
                        "controller": base_url_str,
                        "site": site.as_str(),
                        "site_discovery": sites_ok.endpoint,
                        "tls": tls_mode,
                    });
                    if let Some(h) = hint_body
                        && let Some(obj) = details.as_object_mut()
                    {
                        obj.insert("hint".to_string(), Value::String(h.to_string()));
                    }
                    return DoctorCheck {
                        name: "controller",
                        status: "fail",
                        summary,
                        details: Some(details),
                    };
                }
            }

            let summary = if used_fallback {
                format!(
                    "reachable; site={} · discovery=integration/v1 · tls={tls_mode}",
                    site.as_str()
                )
            } else {
                format!("reachable; site={} · tls={tls_mode}", site.as_str())
            };
            let mut details = json!({
                "controller": base_url_str,
                "site": site.as_str(),
                "tls": tls_mode,
            });
            if used_fallback && let Some(obj) = details.as_object_mut() {
                obj.insert(
                    "site_discovery".to_string(),
                    Value::String(sites_ok.endpoint.to_string()),
                );
            }
            DoctorCheck {
                name: "controller",
                status: "ok",
                summary,
                details: Some(details),
            }
        }
        Err(e) => {
            let err_str = e.to_string();
            let hint_body =
                super::site_auth_hint(&err_str).map(|h| h.strip_prefix("hint: ").unwrap_or(h));
            let summary = match hint_body {
                Some(h) => format!("{err_str} — {h}"),
                None => err_str,
            };
            let mut details = json!({
                "controller": base_url_str,
                "tls": tls_mode,
            });
            if let Some(h) = hint_body
                && let Some(obj) = details.as_object_mut()
            {
                obj.insert("hint".to_string(), Value::String(h.to_string()));
            }
            DoctorCheck {
                name: "controller",
                status: "fail",
                summary,
                details: Some(details),
            }
        }
    }
}

/// Lightweight site-scoped classic probe used by `doctor --controller` when
/// site discovery had to fall back to `integration/v1/sites`.
///
/// Inspects only HTTP status, `meta.rc`, and countable `data` array presence —
/// never `meta.msg` or raw body text — so an error body cannot reflect secrets.
fn probe_classic_site_access(
    session: &ReadOnlySession,
    site: &uniscope::types::Site,
) -> Result<(), String> {
    let ok = session
        .fetch(&uniscope::registry::Endpoint::StatSysinfo, site, None)
        .map_err(|fail| fail.error)?;
    if ok
        .body
        .get("meta")
        .and_then(|m| m.get("rc"))
        .and_then(Value::as_str)
        == Some("error")
    {
        return Err("classic API returned meta.rc = \"error\"".to_string());
    }
    if ok.rows.is_none() {
        return Err("classic API response had no countable data array".to_string());
    }
    Ok(())
}
