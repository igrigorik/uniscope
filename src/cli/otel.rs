//! `uniscope otel push`: export metrics (newest snapshot, findings, collector
//! health) and UniFi events as OTLP/HTTP JSON to a collector.
//!
//! Offline with respect to the controller; it reads the log, like `check`. The
//! findings come from the same evaluation `check` uses, over `--check-window`,
//! so a dashboard cannot disagree with `check --since`. A failed push exits 1
//! and leaves its state untouched, so the next run retries; run it as its own
//! unit after `collect`, never as part of it.

use std::io::{BufRead, BufReader};
use std::process::ExitCode;

use uniscope::otel::{self, MetricsInput, Target};

use super::check::evaluate_report;
use super::corpus::{LoadMode, SnapshotCorpus};
use super::{GlobalArgs, OtelArgs, OtelWhat, Progress, SiteContext, diag, parse_duration_ms};

const STATE_FILE: &str = "otel_state.json";
const LOG_BATCH: usize = 500;

#[derive(Default)]
struct State {
    last_snapshot: Option<String>,
    log_hw_ms: u64,
}

fn read_state(site_dir: &std::path::Path) -> State {
    let v: serde_json::Value = std::fs::read_to_string(site_dir.join(STATE_FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    State {
        last_snapshot: v
            .get("last_snapshot")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        log_hw_ms: v
            .get("log_hw_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    }
}

fn write_state(site_dir: &std::path::Path, s: &State) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = site_dir.join(format!("{STATE_FILE}.tmp"));
    let body = serde_json::json!({"last_snapshot": s.last_snapshot, "log_hw_ms": s.log_hw_ms});
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(body.to_string().as_bytes())?;
    f.sync_all()?;
    std::fs::rename(tmp, site_dir.join(STATE_FILE))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub(crate) fn run(args: OtelArgs, global: GlobalArgs) -> ExitCode {
    let OtelWhat::Push(args) = args.what;
    let Some(endpoint) = args
        .endpoint
        .clone()
        .or_else(|| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok())
        .filter(|e| !e.is_empty())
    else {
        diag!("uniscope: no collector: pass --endpoint or set OTEL_EXPORTER_OTLP_ENDPOINT");
        return ExitCode::from(2);
    };
    let Some(window_ms) = parse_duration_ms(&args.check_window) else {
        diag!(
            "uniscope: --check-window {:?}: use forms like 24h or 7d",
            args.check_window
        );
        return ExitCode::from(2);
    };
    let SiteContext {
        data_dir,
        ruleset,
        site,
        site_dir,
    } = match SiteContext::resolve(&global, args.cfg.config.clone()) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };
    let target = Target {
        endpoint,
        site_label: args.site_label.clone().unwrap_or_else(|| site.clone()),
        controller_name: args.controller_name.clone(),
        log_stream: args.log_stream.clone(),
    };
    let mut state = read_state(&site_dir);
    let mut failed = false;

    if args.wants_metrics() {
        match push_metrics(
            &args, &target, &data_dir, &site, &site_dir, &ruleset, window_ms, &mut state,
        ) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                diag!("uniscope: otel metrics: {e}");
                failed = true;
            }
        }
    }
    if args.wants_logs() {
        match push_logs(&args, &target, &site_dir, &mut state) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                diag!("uniscope: otel logs: {e}");
                failed = true;
            }
        }
    }
    if !args.dry_run
        && let Err(e) = write_state(&site_dir, &state)
    {
        diag!("uniscope: could not write {STATE_FILE}: {e}");
        failed = true;
    }
    ExitCode::from(u8::from(failed))
}

#[allow(clippy::too_many_arguments)]
fn push_metrics(
    args: &super::OtelPushArgs,
    target: &Target,
    data_dir: &std::path::Path,
    site: &str,
    site_dir: &std::path::Path,
    ruleset: &uniscope::ruleset::Ruleset,
    window_ms: u64,
    state: &mut State,
) -> Result<String, String> {
    // Cheap staleness check before decompressing anything.
    let store =
        uniscope::log::SnapshotStore::open_readonly(data_dir, site).map_err(|e| e.to_string())?;
    let newest_stamp = store
        .list()
        .map_err(|e| e.to_string())?
        .snapshots
        .into_iter()
        .map(|r| r.stamp)
        .max();
    if newest_stamp.is_some() && newest_stamp == state.last_snapshot && !args.force {
        return Ok(format!(
            "metrics: snapshot {} already pushed",
            newest_stamp.unwrap_or_default()
        ));
    }

    let progress = Progress::new("loading snapshots", false);
    let frames = uniscope::frame::FrameStore::new();
    let corpus = SnapshotCorpus::load_since_with_progress(
        data_dir,
        site,
        Some(window_ms),
        &progress,
        LoadMode::Frames(&frames),
    )
    .map_err(|e| e.to_string())?;
    let unreadable: Vec<String> = corpus
        .unreadable
        .iter()
        .map(|(r, e)| format!("{}: {e}", r.stamp))
        .collect();
    let Some((latest, snapshot)) = corpus.loaded.last() else {
        return Err("no readable snapshot".into());
    };
    let Some(collected_at_ms) = snapshot.collected_at_ms else {
        return Err("newest snapshot has no clock".into());
    };
    let report = evaluate_report(
        &corpus,
        &unreadable,
        ruleset,
        site_dir,
        Some(window_ms),
        None,
        &progress,
        &frames,
    );

    let r = &snapshot.responses;
    let radios = uniscope::fields::radios(r).unwrap_or_default();
    let devices = uniscope::fields::devices(r).unwrap_or_default();
    let clients = uniscope::fields::clients(r).unwrap_or_default();
    let health = uniscope::fields::health(r);
    let device_names = uniscope::fields::device_display_names(r);
    let runs = uniscope::events::read_collector_runs(site_dir)
        .map(|(runs, _)| runs)
        .unwrap_or_default();
    let recent = &runs[runs.len().saturating_sub(100)..];
    let snapshot_count = store.list().map(|l| l.snapshots.len()).unwrap_or(0);

    let payload = otel::metrics_payload(
        &MetricsInput {
            collected_at_ms,
            radios: &radios,
            devices: &devices,
            clients: &clients,
            device_names: &device_names,
            health: health.as_ref(),
            report: &report,
            runs: recent,
            now_ms: now_ms(),
            snapshot_count,
        },
        target,
    );
    let points = payload.to_string().matches("\"timeUnixNano\"").count();
    if args.dry_run {
        return Ok(format!(
            "metrics: dry run, {points} points for snapshot {}",
            latest.stamp
        ));
    }
    otel::post(target, "/v1/metrics", &payload, &[])?;
    state.last_snapshot = Some(latest.stamp.clone());
    Ok(format!(
        "metrics: pushed snapshot {} ({points} points)",
        latest.stamp
    ))
}

fn push_logs(
    args: &super::OtelPushArgs,
    target: &Target,
    site_dir: &std::path::Path,
    state: &mut State,
) -> Result<String, String> {
    let path = site_dir.join("events").join("all.jsonl");
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok("logs: no event store".into());
        }
        Err(e) => return Err(e.to_string()),
    };
    let hw = if args.force { 0 } else { state.log_hw_ms };
    let mut newest = hw;
    let mut sent = 0usize;
    let mut batch: Vec<(u64, serde_json::Value)> = Vec::new();
    let flush =
        |batch: &mut Vec<(u64, serde_json::Value)>, sent: &mut usize| -> Result<(), String> {
            if batch.is_empty() {
                return Ok(());
            }
            batch.sort_by_key(|(ts, _)| *ts);
            let records: Vec<_> = batch.iter().map(|(_, r)| r.clone()).collect();
            let n = records.len();
            if !args.dry_run {
                let body = otel::logs_payload(records, target);
                otel::post(
                    target,
                    "/v1/logs",
                    &body,
                    &[("stream-name", target.log_stream.as_str())],
                )?;
            }
            *sent += n;
            batch.clear();
            Ok(())
        };
    // Lines are not ordered by time; remember the high-water mark only after
    // every batch above it was accepted.
    let mut max_ts = hw;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let (Some(ts), Some(rec)) = (
            v.get("ts_ms").and_then(serde_json::Value::as_u64),
            v.get("record"),
        ) else {
            continue;
        };
        if ts <= hw {
            continue;
        }
        max_ts = max_ts.max(ts);
        if let Some(record) = otel::log_record(ts, rec) {
            batch.push((ts, record));
            if batch.len() >= LOG_BATCH {
                flush(&mut batch, &mut sent)?;
            }
        }
    }
    flush(&mut batch, &mut sent)?;
    newest = newest.max(max_ts);
    if !args.dry_run {
        state.log_hw_ms = newest;
    }
    Ok(if sent == 0 {
        "logs: nothing new".to_string()
    } else {
        format!(
            "logs: pushed {sent} events (newest ts {newest}) to stream {}",
            target.log_stream
        )
    })
}
