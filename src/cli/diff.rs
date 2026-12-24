//! `diff`: endpoint net config difference between two snapshots, with attribution.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

use uniscope::log::{Snapshot, SnapshotMeta, SnapshotRef, SnapshotStore, StoreError};

use super::diag;
use super::{DiffArgs, GlobalArgs, SiteContext, parse_duration_ms};

fn sort_metas(metas: &mut [(SnapshotRef, SnapshotMeta)]) {
    // Sort by authoritative body clock (`None` first, then `Some` ascending),
    // matching `SnapshotCorpus` ordering without decompressing every artifact.
    metas.sort_by(|(a_ref, a), (b_ref, b)| {
        a.collected_at_ms
            .cmp(&b.collected_at_ms)
            .then_with(|| a_ref.stamp.cmp(&b_ref.stamp))
            .then_with(|| a_ref.integrity_hash.cmp(&b_ref.integrity_hash))
    });
}

fn load_and_refresh(
    entry: &mut (SnapshotRef, SnapshotMeta),
    store: &SnapshotStore,
    loaded: &mut HashMap<PathBuf, Snapshot>,
) -> Result<(), StoreError> {
    if !loaded.contains_key(&entry.0.path) {
        let snapshot = store.load(&entry.0)?;
        entry.1.collected_at_ms = snapshot.collected_at_ms;
        loaded.insert(entry.0.path.clone(), snapshot);
    }
    Ok(())
}

/// When multiple snapshots share a `stamp` (or the same UTC second), cached
/// `index.json` sub-second millisecond offsets could swap their order. Load
/// every candidate sharing that stamp/second from disk so authoritative body
/// `collected_at_ms` governs selection.
fn resolve_same_stamp_ties(
    metas: &mut [(SnapshotRef, SnapshotMeta)],
    stamp: &str,
    utc_sec: Option<u64>,
    store: &SnapshotStore,
    loaded: &mut HashMap<PathBuf, Snapshot>,
) -> Result<bool, StoreError> {
    let matching: Vec<usize> = metas
        .iter()
        .enumerate()
        .filter(|(_, (r, m))| {
            r.stamp == stamp
                || (utc_sec.is_some() && m.collected_at_ms.map(|ms| ms / 1000) == utc_sec)
        })
        .map(|(i, _)| i)
        .collect();
    if matching.len() <= 1 {
        return Ok(false);
    }
    let mut refreshed = false;
    for idx in matching {
        let was_cached = loaded.contains_key(&metas[idx].0.path);
        load_and_refresh(&mut metas[idx], store, loaded)?;
        if !was_cached {
            refreshed = true;
        }
    }
    Ok(refreshed)
}

/// Exit contract for `diff` (output contract v1): 0 = ran, no config
/// changes between the chosen pair; 1 = changes present (the tripwire
/// semantics: a config delta is always notable); 2 = could not run (fewer
/// than two snapshots, bad --since, unreadable artifacts). Surface notes
/// do not affect the exit code.
pub(crate) fn run(args: DiffArgs, global: GlobalArgs) -> ExitCode {
    let SiteContext {
        data_dir,
        ruleset,
        site,
        site_dir,
    } = match SiteContext::resolve(&global, args.cfg.config) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };
    let store = match SnapshotStore::open_readonly(&data_dir, &site) {
        Ok(s) => s,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let (entries, _anomalies) = match store.list_meta() {
        Ok(res) => res,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let total = entries.len();
    if total < 2 {
        diag!(
            "uniscope: diff needs two snapshots; the log has {total} — let `collect` run again first"
        );
        return ExitCode::from(2);
    }
    let mut metas: Vec<(SnapshotRef, SnapshotMeta)> = Vec::with_capacity(total);
    for (reference, meta) in entries {
        match meta {
            Ok(m) => metas.push((reference, m)),
            Err(error) => {
                diag!("uniscope: {error}");
                return ExitCode::from(2);
            }
        }
    }

    sort_metas(&mut metas);
    let mut loaded: HashMap<PathBuf, Snapshot> = HashMap::new();

    // Resolve any same-second tie at the target position from authoritative
    // snapshot bodies so tampered sub-second offsets in `index.json` cannot
    // flip which snapshot is newest.
    let target_stamp = metas
        .last()
        .expect("total >= 2 and none unreadable")
        .0
        .stamp
        .clone();
    let target_sec = metas
        .last()
        .expect("total >= 2 and none unreadable")
        .1
        .collected_at_ms
        .map(|ms| ms / 1000);
    match resolve_same_stamp_ties(&mut metas, &target_stamp, target_sec, &store, &mut loaded) {
        Ok(true) => sort_metas(&mut metas),
        Ok(false) => {}
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    }

    let last_idx = metas.len() - 1;

    // Baseline: previous snapshot by default; with --since, the newest one at
    // least that much older than the target. Refuse if the log does not reach
    // the requested horizon rather than silently answering a shorter question.
    let baseline_idx = match &args.since {
        None => {
            // A clockless artifact cannot be placed on the time axis: it could
            // be newer than the newest clocked snapshot, so "latest pair" is
            // not well-defined while one exists in the log.
            if let Some((clockless_ref, _)) = metas
                .iter()
                .find(|(_, meta)| meta.collected_at_ms.is_none())
            {
                diag!(
                    "uniscope: snapshot {} has no clock reading and cannot anchor a diff; \
                     pick a clocked baseline via --since or collect again with a working clock",
                    clockless_ref.stamp
                );
                return ExitCode::from(2);
            }
            let prev_idx = last_idx - 1;
            let prev_stamp = metas[prev_idx].0.stamp.clone();
            let prev_sec = metas[prev_idx].1.collected_at_ms.map(|ms| ms / 1000);
            match resolve_same_stamp_ties(
                &mut metas[..last_idx],
                &prev_stamp,
                prev_sec,
                &store,
                &mut loaded,
            ) {
                Ok(true) => sort_metas(&mut metas[..last_idx]),
                Ok(false) => {}
                Err(e) => {
                    diag!("uniscope: {e}");
                    return ExitCode::from(2);
                }
            }
            prev_idx
        }
        Some(spec) => {
            let Some(dur_ms) = parse_duration_ms(spec) else {
                diag!("uniscope: --since {spec:?}: use forms like 7d or 36h");
                return ExitCode::from(2);
            };
            if metas[last_idx].1.collected_at_ms.is_none() {
                diag!(
                    "uniscope: the target snapshot has no clock reading; --since cannot \
                     order against it — collect again with a working clock"
                );
                return ExitCode::from(2);
            }
            // Load the target snapshot now so `--since` compares against the
            // authoritative body clock, not a sub-second `index.json` value.
            if let Err(e) = load_and_refresh(&mut metas[last_idx], &store, &mut loaded) {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
            let Some(target_at) = metas[last_idx].1.collected_at_ms else {
                diag!(
                    "uniscope: the target snapshot has no clock reading; --since cannot \
                     order against it — collect again with a working clock"
                );
                return ExitCode::from(2);
            };
            // Candidates in the exact boundary UTC second `cutoff_ms / 1000`
            // have eligibility that depends on sub-second milliseconds; load
            // them from disk so `index.json` cannot flip eligibility across
            // the horizon.
            if let Some(cutoff_ms) = target_at.checked_sub(dur_ms) {
                let cutoff_sec = cutoff_ms / 1000;
                let mut boundary_refreshed = false;
                for entry in &mut metas[..last_idx] {
                    if entry.1.collected_at_ms.map(|ms| ms / 1000) == Some(cutoff_sec) {
                        let was_cached = loaded.contains_key(&entry.0.path);
                        if let Err(e) = load_and_refresh(entry, &store, &mut loaded) {
                            diag!("uniscope: {e}");
                            return ExitCode::from(2);
                        }
                        if !was_cached {
                            boundary_refreshed = true;
                        }
                    }
                }
                if boundary_refreshed {
                    sort_metas(&mut metas[..last_idx]);
                }
            }
            for (cand_ref, cand_meta) in &metas[..last_idx] {
                if cand_meta.collected_at_ms.is_none() {
                    diag!(
                        "note: skipping clockless snapshot {} — unorderable for --since",
                        cand_ref.stamp
                    );
                }
            }
            // Scan old→new (by body clock) for the newest baseline whose age
            // meets the horizon. Compare the age directly: saturating a cutoff
            // at epoch zero can make an impossible horizon appear satisfiable.
            // Clockless artifacts cannot establish an age.
            let pick_newest_eligible = |candidates: &[(SnapshotRef, SnapshotMeta)]| {
                let mut chosen: Option<usize> = None;
                let mut oldest_clocked_at: Option<u64> = None;
                for (i, (_, cand_meta)) in candidates.iter().enumerate() {
                    if let Some(at) = cand_meta.collected_at_ms {
                        oldest_clocked_at = Some(oldest_clocked_at.map_or(at, |old| old.min(at)));
                        if target_at.checked_sub(at).is_some_and(|age| age >= dur_ms) {
                            chosen = Some(i);
                        }
                    }
                }
                (chosen, oldest_clocked_at)
            };
            let (mut chosen, mut oldest_clocked_at) = pick_newest_eligible(&metas[..last_idx]);
            if let Some(idx) = chosen {
                let chosen_stamp = metas[idx].0.stamp.clone();
                let chosen_sec = metas[idx].1.collected_at_ms.map(|ms| ms / 1000);
                match resolve_same_stamp_ties(
                    &mut metas[..last_idx],
                    &chosen_stamp,
                    chosen_sec,
                    &store,
                    &mut loaded,
                ) {
                    Ok(true) => {
                        sort_metas(&mut metas[..last_idx]);
                        let (new_chosen, new_oldest) = pick_newest_eligible(&metas[..last_idx]);
                        chosen = new_chosen;
                        oldest_clocked_at = new_oldest;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        diag!("uniscope: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            match chosen {
                Some(idx) => idx,
                None => {
                    let available = oldest_clocked_at.map_or_else(
                        || "no clocked baseline is available".to_string(),
                        |oldest| {
                            format!(
                                "the oldest clocked baseline is only {} older",
                                uniscope::quiet::fmt_span_ms(target_at.saturating_sub(oldest))
                            )
                        },
                    );
                    diag!(
                        "uniscope: --since {spec:?} requires a baseline at least that old, \
                         but {available}; refusing to answer a shorter question"
                    );
                    return ExitCode::from(2);
                }
            }
        }
    };

    // Lazy load: decompress and verify ONLY the selected snapshots (reusing
    // any already loaded during tie/boundary resolution).
    if let Err(e) = load_and_refresh(&mut metas[baseline_idx], &store, &mut loaded) {
        diag!("uniscope: {e}");
        return ExitCode::from(2);
    }
    if let Err(e) = load_and_refresh(&mut metas[last_idx], &store, &mut loaded) {
        diag!("uniscope: {e}");
        return ExitCode::from(2);
    }
    let baseline_ref = &metas[baseline_idx].0;
    let target_ref = &metas[last_idx].0;
    let baseline = loaded
        .remove(&baseline_ref.path)
        .expect("baseline loaded above");
    let target = loaded
        .remove(&target_ref.path)
        .expect("target loaded above");

    let (changes, mut surface_notes) = uniscope::diff::diff_snapshots(&baseline, &target, &ruleset);

    // Attribute and corroborate. The window is the pair's wall-clock span;
    // both ends are guaranteed Some by the clockless refusals above.
    let (Some(window_start), Some(window_end)) = (baseline.collected_at_ms, target.collected_at_ms)
    else {
        diag!(
            "uniscope: the chosen baseline has no clock reading and cannot anchor a diff; \
             pick another pair"
        );
        return ExitCode::from(2);
    };
    let (predictions, skipped) =
        match uniscope::attribute::read_ledger(&site_dir.join("ledger.jsonl")) {
            Ok(p) => p,
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        };
    if skipped > 0 {
        diag!("note: {skipped} ledger line(s) not understood by this reader — skipped");
    }
    let events_dir = site_dir.join("events");
    let read_all = || -> Result<(Vec<uniscope::events::StreamLine>, usize), String> {
        let (lines, anomalies) = uniscope::events::read_all_feed_for_window(
            &events_dir,
            window_start.min(window_end),
            window_start.max(window_end),
            uniscope::attribute::CLOCK_SKEW_TOLERANCE_MS,
        )
        .map_err(|e| e.to_string())?;
        if anomalies > 0 {
            diag!(
                "note: {anomalies} malformed line(s) or unrecognized archive(s) under {} (crash evidence, skipped)",
                events_dir.display()
            );
        }
        Ok((lines, anomalies))
    };
    let read =
        |path: std::path::PathBuf| -> Result<(Vec<uniscope::events::StreamLine>, usize), String> {
            let (lines, anomalies) =
                uniscope::events::read_stream(&path).map_err(|e| e.to_string())?;
            if anomalies > 0 {
                diag!(
                    "note: {anomalies} malformed line(s) in {} (crash evidence, skipped)",
                    path.display()
                );
            }
            Ok((lines, anomalies))
        };
    // Sidecar surface NAMES are derived from the same list `collect --events`
    // syncs, not spelled again here, so the collector and the reader cannot
    // disagree about the set: the destructure below fails to build if the
    // set gains or loses a member. The path SHAPE is still spelled twice
    // (here and `EventStore::backfill_path`), and nothing but a test catches
    // a change to that layout.
    let sidecar = |ep: &uniscope::registry::Endpoint| {
        events_dir
            .join("backfill")
            .join(format!("{}.jsonl", ep.name()))
    };
    let [admin_ep, alert_ep] = uniscope::events::backfill_endpoints();
    // Hold a shared site lock (when `.lock` exists) across reading the event
    // streams and their cursor/sidecar stamps so a concurrent `collect` cannot
    // expose a torn old-feed + new-cursor view.
    let evidence = {
        let _event_lock = match uniscope::log::SiteLock::acquire_shared_if_exists(&site_dir) {
            Ok(lock) => lock,
            Err(e) => {
                diag!("uniscope: acquiring shared site lock: {e}");
                return ExitCode::from(2);
            }
        };
        match (
            read_all(),
            read(sidecar(&admin_ep)),
            read(sidecar(&alert_ep)),
        ) {
            (
                Ok((all_feed, all_feed_anomalies)),
                Ok((admin_activity, admin_activity_anomalies)),
                Ok((device_alert, _device_alert_anomalies)),
            ) => uniscope::attribute::EventEvidence {
                all_feed,
                admin_activity,
                device_alert,
                // The ASK, from the sidecar's own stamp — not inferred from the
                // rows, which cannot record a sync that found nothing new.
                // Non-creating read: `EventStore::open` would create the events
                // directory, and a read verb must not write to the store.
                admin_activity_synced_at_ms: uniscope::events::EventStore::read_sidecar_stamp(
                    &data_dir,
                    &site,
                    admin_ep.name(),
                ),
                // Same lesson, the surface it was never applied to: the `all`
                // feed's ask lives in cursor.json, and the rows cannot record a
                // poll that found nothing.
                all_feed_synced_at_ms: uniscope::events::EventStore::read_cursor_stamp(
                    &data_dir, &site,
                ),
                all_feed_anomalies,
                admin_activity_anomalies,
            },
            (a, b, c) => {
                for r in [a.err(), b.err(), c.err()].into_iter().flatten() {
                    diag!("uniscope: {r}");
                }
                return ExitCode::from(2);
            }
        }
    };
    let window = uniscope::attribute::Window {
        start_ms: window_start,
        end_ms: window_end,
    };
    let attributed = uniscope::attribute::attribute(changes, &predictions, &evidence, window);

    // A controller upgrade between the two snapshots explains a whole class of
    // otherwise-mysterious changes: the application decides which fields it
    // serves, so an upgrade flips presence on fields nobody configured. Stated
    // as a NOTE, never as an attribution — co-occurrence is not causation, and
    // the tool's own verdict on those changes stays UNATTRIBUTED.
    match (
        baseline.controller.version.as_deref(),
        target.controller.version.as_deref(),
    ) {
        (Some(a), Some(b)) if a != b => surface_notes.push(format!(
            "the controller's application version changed in this window: {a} → {b}. An upgrade \
             changes which fields the controller SERVES, so some changes below may be presence \
             flips rather than configuration edits — this is context, not attribution"
        )),
        (None, _) | (_, None) => surface_notes.push(
            "one or both snapshots record no controller version (stat/sysinfo absent or older \
             than that field), so a version change in this window cannot be ruled out"
                .to_string(),
        ),
        _ => {}
    }

    let mut attributed = attributed;
    // `window_end` is the target snapshot's own collection clock, already
    // proven present above (a clockless target refuses rather than anchoring a
    // temporal claim). Expiry is judged against it, never against today.
    let unmatched =
        uniscope::attribute::apply_operator_rules(&mut attributed, &ruleset, window_end);

    let report = uniscope::attribute::AttributedDiffReport {
        schema: uniscope::diff::DIFF_SCHEMA,
        baseline: uniscope::diff::DiffAnchor {
            stamp: baseline_ref.stamp.clone(),
            integrity_hash: baseline_ref.integrity_hash.clone(),
            collected_at_ms: baseline.collected_at_ms,
        },
        target: uniscope::diff::DiffAnchor {
            stamp: target_ref.stamp.clone(),
            integrity_hash: target_ref.integrity_hash.clone(),
            collected_at_ms: target.collected_at_ms,
        },
        changes: attributed,
        surface_notes,
    };

    let correlations = if args.with_metrics {
        let plan = uniscope::attribute::CorrelationPlan::new(&report.changes, window);
        let mut acc = uniscope::attribute::CorrelationAccumulator::new(&plan);
        let progress = super::Progress::new("loading snapshots", !args.json);
        let summary = match super::corpus::SnapshotCorpus::stream_mapped_since_with_progress(
            &data_dir,
            &site,
            None,
            false,
            &uniscope::attribute::CorrelationPlan::needed_surface,
            &progress,
            &|reference, snapshot, _is_newest| {
                let input = uniscope::series::SeriesInput::of(&reference, &snapshot);
                plan.extract_snapshot(&input)
            },
            |batch| {
                for extract in batch {
                    acc.push(extract);
                }
            },
        ) {
            Ok(s) => {
                progress.finish();
                s
            }
            Err(e) => {
                progress.finish();
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        };
        for anomaly in &summary.anomalies {
            diag!(
                "note: {} — {}",
                uniscope::quiet::sanitize_terminal(&anomaly.path.display().to_string()),
                anomaly.reason
            );
        }
        for (r, e) in &summary.unreadable {
            diag!(
                "note: unreadable snapshot {} excluded from --with-metrics: {e}",
                r.stamp
            );
        }
        Some(acc.finish())
    } else {
        None
    };

    if args.json {
        let rendered = if let Some(correlations) = correlations.as_ref() {
            #[derive(serde::Serialize)]
            struct DiffMetricCorrelation<'a> {
                change_index: usize,
                surface: &'a str,
                entity: Option<&'a str>,
                path: &'a str,
                deltas: &'a [uniscope::attribute::MetricDelta],
            }
            #[derive(serde::Serialize)]
            struct AttributedDiffReportWithMetrics<'a> {
                #[serde(flatten)]
                report: &'a uniscope::attribute::AttributedDiffReport,
                metric_correlations: Vec<DiffMetricCorrelation<'a>>,
            }
            let metric_correlations = correlations
                .iter()
                .map(|(idx, deltas)| {
                    let c = &report.changes[*idx].change;
                    DiffMetricCorrelation {
                        change_index: *idx,
                        surface: &c.surface,
                        entity: c.entity.as_deref(),
                        path: &c.path,
                        deltas: deltas.as_slice(),
                    }
                })
                .collect();
            serde_json::to_string_pretty(&AttributedDiffReportWithMetrics {
                report: &report,
                metric_correlations,
            })
        } else {
            serde_json::to_string_pretty(&report)
        };
        match rendered {
            Ok(json) => println!("{json}"),
            Err(e) => {
                diag!("uniscope: rendering: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        let rendered = match correlations.as_ref() {
            Some(corr) => uniscope::attribute::render_human_with_metrics(&report, args.all, corr),
            None => uniscope::attribute::render_human_with(&report, args.all),
        };
        print!("{rendered}");
        // A rule the operator wrote that matched nothing is reported whether or
        // not anything was muted: this is the arm that catches the typo, the
        // missing `stat_device[*].` prefix, and the mute gone stale after a
        // rename. It needs no table and knows nothing about Wi-Fi.
        if !unmatched.is_empty() {
            diag!("");
            diag!(
                "note: {} of your {} quiet rule(s) matched nothing in this comparison: {}",
                unmatched.len(),
                ruleset.quiet.len(),
                unmatched
                    .iter()
                    .map(|m| format!("{m:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    // Quiet changes do not drive the exit code: a mute is the operator saying
    // "do not page me about this", and a cron job that keeps exiting 1 over a
    // silenced field is the nag they asked us to stop. The change is still in
    // the JSON, still in the drift hash, still in the log.
    if report.changes.iter().all(|c| c.quiet) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
