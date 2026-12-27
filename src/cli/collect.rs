//! `collect`: read the controller and append to the local log.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use serde::Serialize;
use uniscope::collect::{collect_snapshot_for_site, resolve_site};
use uniscope::events::{
    CollectorRun, EventStore, SyncReport, append_collector_run, backfill_endpoints, sync_plan,
};
use uniscope::transport::{ControllerAccess, ReadOnlySession, TlsPolicy, controller_base_url};
use uniscope::types::{Mac, now_unix_millis};

use super::diag;
use super::{CollectArgs, GlobalArgs, default_data_dir, load_ruleset, resolve_api_key};

const COLLECT_JSON_SCHEMA: u32 = 1;

#[derive(Serialize)]
struct CollectJsonReport {
    schema: u32,
    ok: bool,
    site: Option<String>,
    mode: String,
    tls: String,
    ruleset_fingerprint: String,
    snapshot: Option<SnapshotJsonSummary>,
    events: Option<SyncJsonSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    field_detail: Vec<FieldDetailJsonSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_events: Option<ClientEventsJsonSummary>,
    errors: Vec<String>,
}

#[derive(Serialize)]
struct SnapshotJsonSummary {
    stamp: String,
    integrity_hash: String,
    duration_ms: u64,
    ok_endpoints: usize,
    total_endpoints: usize,
    failed_endpoints: Vec<String>,
}

#[derive(Serialize)]
struct GapJsonSummary {
    from_ms: u64,
    to_ms: Option<u64>,
}

#[derive(Serialize)]
struct SyncJsonSummary {
    appended: usize,
    pages_fetched: u64,
    floor_reached: bool,
    new_high_water_ts_ms: Option<u64>,
    gap: Option<GapJsonSummary>,
    tail_anomalies: usize,
    stale_temp_files: usize,
}

impl From<&SyncReport> for SyncJsonSummary {
    fn from(r: &SyncReport) -> Self {
        Self {
            appended: r.appended,
            pages_fetched: r.pages_fetched,
            floor_reached: r.floor_reached,
            new_high_water_ts_ms: r.new_high_water_ts_ms,
            gap: r.gap.as_ref().map(|g| GapJsonSummary {
                from_ms: g.from_ms,
                to_ms: g.to_ms,
            }),
            tail_anomalies: r.tail_anomalies,
            stale_temp_files: r.stale_temp_files,
        }
    }
}

#[derive(Serialize)]
struct FieldDetailJsonSummary {
    surface: String,
    appended: usize,
    pages_fetched: u64,
    floor_reached: bool,
}

#[derive(Serialize)]
struct ClientEventsJsonSummary {
    mac: String,
    appended: usize,
    pages_fetched: u64,
    floor_reached: bool,
}

fn emit_collect_json(report: &CollectJsonReport) -> Result<(), String> {
    let text = serde_json::to_string_pretty(report).map_err(|e| format!("rendering: {e}"))?;
    println!("{text}");
    Ok(())
}

fn format_mode(args: &CollectArgs, has_client_events: bool) -> String {
    let mut parts = Vec::new();
    if args.snapshot {
        parts.push("snapshot");
    }
    if args.events {
        parts.push("events");
    }
    if args.backfill {
        parts.push("backfill");
    }
    if has_client_events {
        parts.push("client_events");
    }
    parts.join("+")
}

fn record_run(site_dir: &Path, mode: &str, ok: bool, error: Option<String>) {
    let run = CollectorRun {
        ts_ms: now_unix_millis(),
        mode: mode.to_string(),
        ok,
        // `check` and `doctor` quote this text back: strip both the active API
        // key and any Layer-3 secret shapes (PEM, URL userinfo, JWTs).
        error: error.map(|e| {
            let no_key = super::without_api_key(&e);
            uniscope::scrub::scrub_free_text(&no_key).unwrap_or(no_key)
        }),
    };
    if let Err(e) = append_collector_run(site_dir, &run) {
        diag!("note: could not append collector_runs.jsonl: {e}");
    }
}

fn record_pre_site_failure(
    data_dir: &Path,
    requested_site: Option<&str>,
    mode: &str,
    error: String,
) {
    // Only record under an ALREADY-EXISTING logged site directory:
    // - When `--site` is omitted on a single-site deployment (the common cron
    //   invocation), `resolve_logged_site` locates that site so controller
    //   outages are visible to `check`.
    // - When `--site <DisplayName>` is passed and does not match an existing
    //   internal-name directory, refuse rather than creating a phantom site dir.
    if let Ok(existing_site) = super::resolve_logged_site(data_dir, requested_site) {
        let site_dir = data_dir.join("sites").join(existing_site);
        record_run(&site_dir, mode, false, Some(error));
    }
}

/// Exit contract for `collect`:
/// - `0`: an artifact was written (endpoint failures are recorded INSIDE it — a
///   degraded controller is data, not a crash, and cron must not page on a
///   transient blip the log already captured);
/// - `1`: runtime connect/collect failure where nothing was written;
/// - `2`: could not run — bad arguments, invalid `--controller` URL,
///   unparseable ruleset, missing API key, or missing `data_dir`.
pub(crate) fn run(args: CollectArgs, global: GlobalArgs) -> ExitCode {
    let ruleset = match load_ruleset(args.cfg.config.clone()) {
        Ok(r) => r,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let conn = match args.conn.resolve(Some(&ruleset.controller)) {
        Ok(c) => c,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let client_events_mac = match args.client_events.as_deref() {
        Some(raw) => match Mac::parse(raw) {
            Ok(mac) => Some(mac),
            Err(e) => {
                diag!("uniscope: --client-events: {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    if !args.snapshot && !args.events && !args.backfill && client_events_mac.is_none() {
        diag!("uniscope: pass --snapshot, --events, --backfill, and/or --client-events <MAC>.");
        return ExitCode::from(2);
    }

    let (raw_controller, used_config_url) =
        match args.controller.as_deref().filter(|s| !s.is_empty()) {
            Some(explicit) => (explicit, false),
            None => match ruleset.controller.url.as_deref() {
                Some(cfg_url) => (cfg_url, true),
                None => {
                    diag!(
                        "uniscope: missing controller URL (pass --controller <URL>, set \
                         UNIFI_CONTROLLER, or run `uniscope config init --controller <URL>`)"
                    );
                    return ExitCode::from(2);
                }
            },
        };
    let base_url = match controller_base_url(raw_controller, args.conn.allow_insecure_http) {
        Ok(u) => u,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let data_dir = match global
        .data_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_data_dir)
    {
        Ok(d) => d,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let requested_site = global
        .site
        .as_deref()
        .or(ruleset.controller.site.as_deref());
    let mode = format_mode(&args, client_events_mac.is_some());
    let api_key = match resolve_api_key(&conn.profile) {
        Ok(k) => k,
        Err(e) => {
            // A scheduled job that cannot reach its key (an unset variable, a
            // locked keychain) fails here on every tick. Record it, so that
            // `check` and `doctor` can see a collector that has stopped.
            diag!("uniscope: {e}");
            record_pre_site_failure(&data_dir, requested_site, &mode, e);
            return ExitCode::from(2);
        }
    };
    let tls_insecure = args
        .conn
        .tls_insecure(used_config_url, Some(&ruleset.controller));
    let tls = if tls_insecure {
        TlsPolicy::DangerAcceptInvalid
    } else {
        TlsPolicy::Verify
    };

    let access = ControllerAccess {
        base_url: base_url.clone(),
        api_key,
        tls,
        timeout: Duration::from_secs(conn.timeout_secs),
        platform: conn.platform,
    };

    let is_http = base_url
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("http"));
    let tls_label = if is_http {
        "none (plaintext http — --allow-insecure-http)".to_string()
    } else {
        tls.to_string()
    };
    let ruleset_fp = ruleset.fingerprint().to_string();

    let session = match ReadOnlySession::connect(&access) {
        Ok(s) => s,
        Err(e) => {
            let msg = super::without_api_key(&format!("connect: {e}"));
            diag!("uniscope: {msg}");
            record_pre_site_failure(&data_dir, requested_site, &mode, msg.clone());
            if args.json
                && let Err(re) = emit_collect_json(&CollectJsonReport {
                    schema: COLLECT_JSON_SCHEMA,
                    ok: false,
                    site: None,
                    mode,
                    tls: tls_label,
                    ruleset_fingerprint: ruleset_fp,
                    snapshot: None,
                    events: None,
                    field_detail: Vec::new(),
                    client_events: None,
                    errors: vec![msg],
                })
            {
                diag!("uniscope: {re}");
                return ExitCode::from(2);
            }
            return ExitCode::FAILURE;
        }
    };
    // The effective TLS mode is printed on every run, so whoever reads this
    // line knows whether verification was off or TLS was bypassed entirely.
    diag!("tls: {tls_label}");
    // The ruleset in force is operator-visible on every collect, for the same
    // reason the TLS mode is: you should never have to guess which rules
    // produced the artifact you are about to trust.
    diag!("ruleset: {} ({})", ruleset_fp, ruleset.source);

    // Resolve the target site ONCE (I12) and reuse it across snapshot, events,
    // backfill, and client-events so combined runs do not repeat list_sites().
    let (site, sites_ok) = match resolve_site(&session, requested_site) {
        Ok(resolved) => resolved,
        Err(e) => {
            let msg = super::without_api_key(&e.to_string());
            diag!("uniscope: {msg}");
            if let Some(hint) = super::local_network_hint(&msg, cfg!(target_os = "macos")) {
                diag!("{hint}");
            }
            if let Some(hint) = super::site_auth_hint(&msg) {
                diag!("{hint}");
            }
            record_pre_site_failure(&data_dir, requested_site, &mode, msg.clone());
            if args.json
                && let Err(re) = emit_collect_json(&CollectJsonReport {
                    schema: COLLECT_JSON_SCHEMA,
                    ok: false,
                    site: None,
                    mode,
                    tls: tls_label,
                    ruleset_fingerprint: ruleset_fp,
                    snapshot: None,
                    events: None,
                    field_detail: Vec::new(),
                    client_events: None,
                    errors: vec![msg],
                })
            {
                diag!("uniscope: {re}");
                return ExitCode::from(2);
            }
            return ExitCode::FAILURE;
        }
    };

    // A site name becomes a directory name and part of every request path.
    // One that contains the API key would write the key into both, where no
    // later step can take it out again.
    if super::without_api_key(site.as_str()) != site.as_str() {
        let msg = "site resolution: the controller reported a site whose name contains this \
                   API key; refusing to use it as a directory name"
            .to_string();
        diag!("uniscope: {msg}");
        record_pre_site_failure(&data_dir, requested_site, &mode, msg.clone());
        if args.json
            && let Err(re) = emit_collect_json(&CollectJsonReport {
                schema: COLLECT_JSON_SCHEMA,
                ok: false,
                site: None,
                mode,
                tls: tls_label,
                ruleset_fingerprint: ruleset_fp,
                snapshot: None,
                events: None,
                field_detail: Vec::new(),
                client_events: None,
                errors: vec![msg],
            })
        {
            diag!("uniscope: {re}");
            return ExitCode::from(2);
        }
        return ExitCode::FAILURE;
    }

    let site_dir = data_dir.join("sites").join(site.as_str());
    match uniscope::log::inspect_site_store_state(&site_dir, &ruleset) {
        uniscope::log::SiteStoreState::FromTheFuture { found, supported } => {
            let msg = format!(
                "site {} uses store schema {found}, which is newer than supported {supported}; \
                 upgrade uniscope before collecting into this store",
                site.as_str()
            );
            diag!("uniscope: {msg}");
            if args.json
                && let Err(re) = emit_collect_json(&CollectJsonReport {
                    schema: COLLECT_JSON_SCHEMA,
                    ok: false,
                    site: Some(site.as_str().to_string()),
                    mode,
                    tls: tls_label,
                    ruleset_fingerprint: ruleset_fp,
                    snapshot: None,
                    events: None,
                    field_detail: Vec::new(),
                    client_events: None,
                    errors: vec![msg],
                })
            {
                diag!("uniscope: {re}");
                return ExitCode::from(2);
            }
            return ExitCode::from(2);
        }
        uniscope::log::SiteStoreState::RequiresMigrate { reason } => {
            diag!(
                "warning: site {}: {reason} (collecting clean schema {} artifacts in the meantime)",
                site.as_str(),
                uniscope::log::SCHEMA
            );
        }
        uniscope::log::SiteStoreState::Empty
        | uniscope::log::SiteStoreState::Current(_)
        | uniscope::log::SiteStoreState::ScrubOutdated { .. } => {}
    }

    let mut errors: Vec<String> = Vec::new();
    let mut snapshot_json: Option<SnapshotJsonSummary> = None;
    let mut events_json: Option<SyncJsonSummary> = None;
    let mut field_detail_json: Vec<FieldDetailJsonSummary> = Vec::new();
    let mut client_events_json: Option<ClientEventsJsonSummary> = None;

    if args.snapshot {
        let base_url_str = base_url.to_string();
        match collect_snapshot_for_site(
            &session,
            &base_url_str,
            &site,
            Some(sites_ok),
            &data_dir,
            now_unix_millis(),
            &ruleset,
        ) {
            Ok(report) => {
                if args.json {
                    snapshot_json = Some(SnapshotJsonSummary {
                        stamp: report.written.stamp.clone(),
                        integrity_hash: report.written.integrity_hash.clone(),
                        duration_ms: report.duration_ms,
                        ok_endpoints: report.ok_endpoints,
                        total_endpoints: report.total_endpoints,
                        failed_endpoints: report.failed_endpoints.clone(),
                    });
                } else {
                    println!(
                        "snapshot {}  ·  {}  ·  {:.1}s  ·  {}/{} endpoints ok",
                        report.written.stamp,
                        report.written.integrity_hash,
                        report.duration_ms as f64 / 1000.0,
                        report.ok_endpoints,
                        report.total_endpoints,
                    );
                }
                if !report.failed_endpoints.is_empty() {
                    diag!(
                        "failed (recorded in the snapshot's reachability matrix): {}",
                        report.failed_endpoints.join(", ")
                    );
                }
            }
            Err(e) => {
                let msg = super::without_api_key(&format!("collect --snapshot: {e}"));
                diag!("uniscope: {msg}");
                errors.push(msg);
            }
        }
    }

    let plan = sync_plan(args.events, args.backfill);
    let needs_event_store =
        plan.all_feed || plan.field_detail_sidecars || client_events_mac.is_some();
    let event_store = if needs_event_store {
        match EventStore::open(&data_dir, site.as_str()) {
            Ok(store) => Some(store),
            Err(e) => {
                let msg = super::without_api_key(&format!("event store: {e}"));
                diag!("uniscope: {msg}");
                errors.push(msg);
                None
            }
        }
    } else {
        None
    };

    if plan.all_feed
        && let Some(store) = event_store.as_ref()
    {
        match uniscope::events::sync_events_with_ruleset(
            &session,
            &site,
            store,
            now_unix_millis(),
            &ruleset,
        ) {
            Ok(report) => {
                if args.json {
                    events_json = Some(SyncJsonSummary::from(&report));
                } else {
                    println!(
                        "events synced  ·  {} appended  ·  {} page(s){}{}",
                        report.appended,
                        report.pages_fetched,
                        match &report.gap {
                            Some(g) => format!(
                                "  ·  GAP recorded [{} … {}]",
                                g.from_ms,
                                g.to_ms.map_or("feed empty".to_string(), |t| t.to_string())
                            ),
                            None => String::new(),
                        },
                        match (report.tail_anomalies, report.stale_temp_files) {
                            (0, 0) => String::new(),
                            (a, t) => format!(
                                "  ·  crash evidence: {a} malformed line(s), {t} stale temp file(s)"
                            ),
                        },
                    );
                }
            }
            Err(e) => {
                let msg = super::without_api_key(&format!("collect --events: {e}"));
                diag!("uniscope: {msg}");
                errors.push(msg);
            }
        }
    }

    if plan.field_detail_sidecars
        && let Some(store) = event_store.as_ref()
    {
        // The field-detail sidecars: admin-activity carries the `updates[]`
        // field diffs that give a change its actor, device-alert is the
        // AttributedToDevice source.
        for endpoint in backfill_endpoints() {
            match uniscope::events::backfill_category_with_ruleset(
                &session,
                &site,
                store,
                &endpoint,
                now_unix_millis(),
                &ruleset,
            ) {
                Ok(report) => {
                    if args.json {
                        field_detail_json.push(FieldDetailJsonSummary {
                            surface: endpoint.name().to_string(),
                            appended: report.appended,
                            pages_fetched: report.pages_fetched,
                            floor_reached: report.floor_reached,
                        });
                    } else {
                        // A sync ends one of two ways: at the oldest record the
                        // controller still holds, or at the newest record the
                        // previous sync already stored. Hitting the page limit is
                        // neither; that is an error, reported below.
                        println!(
                            "field detail {}  ·  {} appended  ·  {} page(s)  ·  {}",
                            endpoint.name(),
                            report.appended,
                            report.pages_fetched,
                            if report.floor_reached {
                                "read back to the oldest record the controller holds"
                            } else {
                                "caught up to the previous sync"
                            }
                        );
                    }
                }
                Err(e) => {
                    let msg = super::without_api_key(&format!(
                        "collect field detail ({}): {e}",
                        endpoint.name()
                    ));
                    diag!("uniscope: {msg}");
                    errors.push(msg);
                }
            }
        }
    }

    if let Some(mac) = client_events_mac
        && let Some(store) = event_store.as_ref()
    {
        match uniscope::events::sync_client_connection_with_ruleset(
            &session,
            &site,
            store,
            &mac,
            now_unix_millis(),
            &ruleset,
        ) {
            Ok(report) => {
                if args.json {
                    client_events_json = Some(ClientEventsJsonSummary {
                        mac: mac.to_string(),
                        appended: report.appended,
                        pages_fetched: report.pages_fetched,
                        floor_reached: report.floor_reached,
                    });
                } else {
                    println!(
                        "client events {}  ·  {} appended  ·  {} page(s)",
                        mac, report.appended, report.pages_fetched
                    );
                }
            }
            Err(e) => {
                let msg = super::without_api_key(&format!("collect --client-events {mac}: {e}"));
                diag!("uniscope: {msg}");
                errors.push(msg);
            }
        }
    }

    let ok = errors.is_empty();
    let error_summary = if ok { None } else { Some(errors.join("; ")) };
    record_run(&site_dir, &mode, ok, error_summary);

    if args.json
        && let Err(re) = emit_collect_json(&CollectJsonReport {
            schema: COLLECT_JSON_SCHEMA,
            ok,
            site: Some(site.as_str().to_string()),
            mode,
            tls: tls_label,
            ruleset_fingerprint: ruleset_fp,
            snapshot: snapshot_json,
            events: events_json,
            field_detail: field_detail_json,
            client_events: client_events_json,
            errors,
        })
    {
        diag!("uniscope: {re}");
        return ExitCode::from(2);
    }

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_pre_site_failure_logs_to_existing_single_site_and_never_creates_phantom_dir() {
        let dir = std::env::temp_dir().join(format!(
            "uniscope-presite-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let default_site = dir.join("sites").join("default");
        std::fs::create_dir_all(&default_site).unwrap();

        // 1. Omitted `--site` on a single-site store records into the existing site.
        record_pre_site_failure(&dir, None, "events", "connection refused".to_string());
        let (runs, skipped) = uniscope::events::read_collector_runs(&default_site).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(runs.len(), 1);
        assert!(!runs[0].ok);
        assert_eq!(runs[0].error.as_deref(), Some("connection refused"));

        // 2. Unknown display name `--site Home` must NOT create a phantom `sites/Home` directory.
        record_pre_site_failure(&dir, Some("Home"), "events", "timeout".to_string());
        assert!(
            !dir.join("sites").join("Home").exists(),
            "record_pre_site_failure created a phantom site directory for unverified --site"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
