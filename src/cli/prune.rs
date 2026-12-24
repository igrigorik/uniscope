//! `prune`: explicit, log-anchored local retention with safety rails (I31).
//!
//! `collect` never deletes data. `prune` defaults to a read-only dry run unless
//! `--apply` is passed, anchors age cutoffs on the newest readable clocked
//! snapshot rather than the host wall clock, always retains at least the two
//! newest readable clocked snapshots, verifies candidate archives on disk so
//! post-write corrupted evidence is never auto-deleted, leaves clockless and
//! `.tmp-*` anomaly files untouched, protects `ledger.jsonl` prediction windows
//! unless `--allow-ledger-loss` is given, and removes only verified monthly
//! event archives (`events/archive/YYYY-MM.jsonl.zst`) whose entire UTC month
//! precedes the cutoff.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::process::ExitCode;

use serde::Serialize;
use uniscope::attribute::{Prediction, read_ledger};
use uniscope::events::{
    EventArchiveRef, SyncError, list_event_archives, remove_event_archives_with_lock,
    verify_event_archive,
};
use uniscope::log::{SiteLock, SnapshotMeta, SnapshotRef, SnapshotStore};
use uniscope::quiet::{fmt_utc_ms, sanitize_terminal};

use super::corpus::{LoadMode, load_many};
use super::diag;
use super::{GlobalArgs, Progress, PruneArgs, SiteContext, parse_duration_ms};

const PRUNE_SCHEMA: u32 = 1;

/// Minimum readable clocked snapshots unconditionally retained so `diff` and
/// `history` never lose their two-snapshot floor on a paused log.
const MIN_RETAINED_CLOCKED_SNAPSHOTS: usize = 2;

/// Vendor hourly reports (`stat/report/hourly.ap` and `hourly.user`) carry 24-25
/// 1-hour buckets per snapshot (Measured in `tests/fixtures/`), and `series`
/// selects the latest sighting of each bucket. Keeping 26 hours past
/// `deadline_ms` preserves the settled values of every bucket whose start falls
/// inside `(recorded_at_ms, deadline_ms]`.
const VENDOR_BUCKET_SETTLE_LOOKAHEAD_MS: u64 = 26 * 3_600_000;

#[derive(Debug, Clone)]
pub(crate) struct ClockedCandidate {
    pub(crate) reference: SnapshotRef,
    pub(crate) meta: SnapshotMeta,
    pub(crate) collected_at_ms: u64,
    pub(crate) size_bytes: u64,
}

#[derive(Debug, Default)]
pub(crate) struct SnapshotPrunePlan {
    pub(crate) anchor_ms: Option<u64>,
    pub(crate) cutoff_ms: Option<u64>,
    pub(crate) to_delete: Vec<ClockedCandidate>,
    pub(crate) bytes_to_delete: u64,
    pub(crate) kept_within_window: usize,
    pub(crate) protected_min_floor: usize,
    pub(crate) protected_ledger: usize,
    pub(crate) protected_transitions: usize,
}

/// Pure planner over ascending-sorted readable clocked snapshots.
///
/// `ledger_predictions` is `Some(&[...])` when ledger protection is active and
/// `None` when `--allow-ledger-loss` disables it.
pub(crate) fn plan_snapshot_prune(
    clocked: &[ClockedCandidate],
    retention_ms: u64,
    keep_transitions: bool,
    ledger_predictions: Option<&[Prediction]>,
) -> SnapshotPrunePlan {
    let n = clocked.len();
    if n == 0 {
        return SnapshotPrunePlan::default();
    }

    let anchor_ms = clocked[n - 1].collected_at_ms;
    let cutoff_ms = anchor_ms.saturating_sub(retention_ms);

    let min_floor_start = n.saturating_sub(MIN_RETAINED_CLOCKED_SNAPSHOTS);

    let mut ledger_set = BTreeSet::new();
    if let Some(preds) = ledger_predictions {
        for p in preds {
            let start_ms = p.recorded_at_ms;
            let claim_end = p.claim_valid_ms.map(|cv| start_ms.saturating_add(cv));
            let deadline_end = p.expects.as_ref().map(|e| {
                e.deadline_ms
                    .saturating_add(VENDOR_BUCKET_SETTLE_LOOKAHEAD_MS)
            });
            let raw_end_ms = if claim_end.is_none() && deadline_end.is_none() {
                // Hand-edited authorship claim with no expiry (`attribute.rs`):
                // unbounded claim window.
                u64::MAX
            } else {
                deadline_end
                    .unwrap_or(start_ms)
                    .max(claim_end.unwrap_or(start_ms))
            };

            let mut baseline_idx: Option<usize> = None;
            let mut post_deadline_idx: Option<usize> = None;
            let mut post_claim_idx: Option<usize> = None;
            for (i, c) in clocked.iter().enumerate() {
                if c.collected_at_ms <= start_ms {
                    baseline_idx = Some(i);
                }
                if let Some(exp) = &p.expects
                    && post_deadline_idx.is_none()
                    && c.collected_at_ms >= exp.deadline_ms
                {
                    post_deadline_idx = Some(i);
                }
                if let Some(c_end) = claim_end
                    && post_claim_idx.is_none()
                    && c.collected_at_ms >= c_end
                {
                    post_claim_idx = Some(i);
                }
                if c.collected_at_ms >= start_ms && c.collected_at_ms <= raw_end_ms {
                    ledger_set.insert(i);
                }
            }
            if let Some(i) = baseline_idx {
                ledger_set.insert(i);
            }
            if let Some(i) = post_deadline_idx {
                ledger_set.insert(i);
            }
            if let Some(i) = post_claim_idx {
                ledger_set.insert(i);
            }
        }
    }

    let mut transition_set = BTreeSet::new();
    if keep_transitions {
        transition_set.insert(0);
        for i in 1..n {
            if clocked[i - 1].meta.drift_hash != clocked[i].meta.drift_hash
                || clocked[i - 1].meta.controller_version != clocked[i].meta.controller_version
            {
                transition_set.insert(i - 1);
                transition_set.insert(i);
            }
        }
    }

    let mut plan = SnapshotPrunePlan {
        anchor_ms: Some(anchor_ms),
        cutoff_ms: Some(cutoff_ms),
        ..SnapshotPrunePlan::default()
    };

    for (i, candidate) in clocked.iter().enumerate() {
        if candidate.collected_at_ms >= cutoff_ms {
            plan.kept_within_window += 1;
        } else if i >= min_floor_start {
            plan.protected_min_floor += 1;
        } else if ledger_set.contains(&i) {
            plan.protected_ledger += 1;
        } else if transition_set.contains(&i) {
            plan.protected_transitions += 1;
        } else {
            plan.bytes_to_delete = plan.bytes_to_delete.saturating_add(candidate.size_bytes);
            plan.to_delete.push(candidate.clone());
        }
    }

    plan
}

#[derive(Serialize)]
struct PruneReport {
    schema: u32,
    applied: bool,
    site: String,
    anchor_ms: Option<u64>,
    snapshots: SnapshotPruneReport,
    events: EventPruneReport,
    notes: Vec<String>,
}

#[derive(Serialize)]
struct SnapshotPruneReport {
    retention: String,
    retention_ms: u64,
    cutoff_ms: Option<u64>,
    total_clocked: usize,
    eligible_to_delete: usize,
    deleted: usize,
    bytes: u64,
    bytes_deleted: u64,
    oldest_delete_stamp: Option<String>,
    newest_delete_stamp: Option<String>,
    kept_within_window: usize,
    protected_min_floor: usize,
    protected_ledger: usize,
    protected_transitions: usize,
    clockless_kept: usize,
    unreadable_kept: usize,
    anomalies_kept: usize,
}

#[derive(Serialize)]
struct EventPruneReport {
    retention: String,
    retention_ms: u64,
    cutoff_ms: Option<u64>,
    total_archives: usize,
    eligible_to_delete: usize,
    deleted: usize,
    bytes: u64,
    bytes_deleted: u64,
    oldest_delete_month: Option<String>,
    newest_delete_month: Option<String>,
    kept_archives: usize,
    unreadable_kept: usize,
    anomalies_kept: usize,
}

pub(crate) fn run(args: PruneArgs, global: GlobalArgs) -> ExitCode {
    let override_window = match args.older_than.as_deref() {
        None => None,
        Some(spec) => match parse_duration_ms(spec) {
            None => {
                diag!("uniscope: --older-than {spec:?}: use forms like 365d or 72h");
                return ExitCode::from(2);
            }
            Some(0) => {
                diag!("uniscope: --older-than must be at least 1h; got {spec:?}");
                return ExitCode::from(2);
            }
            Some(ms) => Some((spec.to_string(), ms)),
        },
    };

    let SiteContext {
        data_dir,
        ruleset,
        site,
        site_dir,
    } = match SiteContext::resolve(&global, args.cfg.config) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };

    let (snap_spec, snap_ms) = match &override_window {
        Some((spec, ms)) => (spec.clone(), *ms),
        None => (
            ruleset.retention.snapshots_spec().to_string(),
            ruleset.retention.snapshots_ms(),
        ),
    };
    let (ev_spec, ev_ms) = match &override_window {
        Some((spec, ms)) => (spec.clone(), *ms),
        None => (
            ruleset.retention.events_spec().to_string(),
            ruleset.retention.events_ms(),
        ),
    };

    let lock = if args.apply {
        match SiteLock::acquire(&site_dir) {
            Ok(l) => Some(l),
            Err(e) => {
                diag!("uniscope: locking {}: {e}", site_dir.display());
                return ExitCode::from(2);
            }
        }
    } else {
        match SiteLock::acquire_shared_if_exists(&site_dir) {
            Ok(l) => l,
            Err(e) => {
                diag!("uniscope: locking {}: {e}", site_dir.display());
                return ExitCode::from(2);
            }
        }
    };

    let ledger_path = site_dir.join("ledger.jsonl");
    let mut notes = Vec::new();
    let ledger_predictions = match fs::metadata(&ledger_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // Confirm no broken symlink sits at `ledger.jsonl`: a dangling
            // symlink is evidence of a broken ledger path, not clean absence.
            match fs::symlink_metadata(&ledger_path) {
                Err(se) if se.kind() == ErrorKind::NotFound => Some(Vec::new()),
                Ok(_) if args.allow_ledger_loss => {
                    notes.push(
                        "--allow-ledger-loss: ledger prediction window protection disabled"
                            .to_string(),
                    );
                    None
                }
                Ok(_) => {
                    diag!(
                        "uniscope: ledger.jsonl is a broken symlink — refusing to prune while \
                         prediction windows cannot be verified (pass --allow-ledger-loss to override)"
                    );
                    return ExitCode::from(2);
                }
                Err(se) if args.allow_ledger_loss => {
                    let _ = se;
                    notes.push(
                        "--allow-ledger-loss: ledger prediction window protection disabled"
                            .to_string(),
                    );
                    None
                }
                Err(se) => {
                    diag!(
                        "uniscope: ledger metadata unreadable ({se}) — refusing to prune without \
                         knowing prediction windows (pass --allow-ledger-loss to override)"
                    );
                    return ExitCode::from(2);
                }
            }
        }
        Err(e) => {
            if args.allow_ledger_loss {
                notes.push(
                    "--allow-ledger-loss: ledger prediction window protection disabled".to_string(),
                );
                None
            } else {
                diag!(
                    "uniscope: ledger metadata unreadable ({e}) — refusing to prune without \
                     knowing prediction windows (pass --allow-ledger-loss to override)"
                );
                return ExitCode::from(2);
            }
        }
        Ok(_) if args.allow_ledger_loss => {
            notes.push(
                "--allow-ledger-loss: ledger prediction window protection disabled".to_string(),
            );
            None
        }
        Ok(_) => match read_ledger(&ledger_path) {
            Ok((preds, 0)) => Some(preds),
            Ok((_, skipped)) => {
                diag!(
                    "uniscope: ledger.jsonl has {skipped} unparseable line(s) — refusing to \
                     prune while prediction windows cannot be verified (pass --allow-ledger-loss \
                     to override)"
                );
                return ExitCode::from(2);
            }
            Err(e) => {
                diag!(
                    "uniscope: {e} — refusing to prune without knowing prediction windows \
                     (pass --allow-ledger-loss to override)"
                );
                return ExitCode::from(2);
            }
        },
    };

    let store = match SnapshotStore::open_readonly(&data_dir, &site) {
        Ok(s) => s,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let (meta_listing, anomalies) = match store.list_meta() {
        Ok(res) => res,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };

    let mut all_valid_meta = Vec::with_capacity(meta_listing.len());
    let mut clocked = Vec::with_capacity(meta_listing.len());
    let mut clockless_kept = 0usize;
    let mut unreadable_kept = 0usize;

    for (reference, meta_res) in meta_listing {
        match meta_res {
            Ok(meta) => {
                if let Some(collected_at_ms) = meta.collected_at_ms {
                    let size_bytes = fs::metadata(&reference.path).map(|m| m.len()).unwrap_or(0);
                    all_valid_meta.push(meta.clone());
                    clocked.push(ClockedCandidate {
                        reference,
                        meta,
                        collected_at_ms,
                        size_bytes,
                    });
                } else {
                    all_valid_meta.push(meta);
                    clockless_kept += 1;
                }
            }
            Err(_) => {
                unreadable_kept += 1;
            }
        }
    }

    clocked.sort_by(|a, b| {
        a.collected_at_ms
            .cmp(&b.collected_at_ms)
            .then_with(|| a.reference.stamp.cmp(&b.reference.stamp))
            .then_with(|| a.reference.integrity_hash.cmp(&b.reference.integrity_hash))
    });

    // Step 1: Verify the newest `MIN_RETAINED_CLOCKED_SNAPSHOTS` clocked
    // snapshots on disk (`store.load`) BEFORE computing `anchor_ms`, `cutoff_ms`,
    // and the 2-snapshot floor, so post-write bit-rot behind `index.json` can
    // never anchor the cutoff or occupy a floor slot (I31).
    let mut verified_filenames: HashSet<String> = HashSet::new();
    let mut corrupt_filenames: HashSet<String> = HashSet::new();
    let mut verified_tail = 0usize;
    let mut tail_idx = clocked.len();
    while tail_idx > 0 && verified_tail < MIN_RETAINED_CLOCKED_SNAPSHOTS {
        tail_idx -= 1;
        if store.load(&clocked[tail_idx].reference).is_ok() {
            verified_filenames.insert(clocked[tail_idx].meta.filename.clone());
            verified_tail += 1;
        } else {
            let bad = clocked.remove(tail_idx);
            corrupt_filenames.insert(bad.meta.filename);
            unreadable_kept += 1;
        }
    }

    // Step 2: Verify every snapshot strictly older than `cutoff_ms` in parallel
    // BEFORE planning. Because corrupt `< cutoff_ms` entries are removed from
    // `clocked` up front, `plan_snapshot_prune` never deletes a corrupt archive
    // AND never picks a corrupt `< cutoff_ms` archive as a ledger baseline,
    // straddle target, or `--keep-transitions` milestone in place of its
    // healthy neighbor (I31).
    if let Some(anchor) = clocked.last().map(|c| c.collected_at_ms) {
        let prelim_cutoff = anchor.saturating_sub(snap_ms);
        let to_verify_refs: Vec<SnapshotRef> = clocked
            .iter()
            .filter(|c| {
                c.collected_at_ms < prelim_cutoff && !verified_filenames.contains(&c.meta.filename)
            })
            .map(|c| c.reference.clone())
            .collect();
        if !to_verify_refs.is_empty() {
            let progress = Progress::new("verifying snapshots", !args.json);
            let results = load_many(&store, to_verify_refs, &progress, LoadMode::Full);
            progress.finish();
            for (r, res) in results {
                let fname = r
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if res.is_ok() {
                    verified_filenames.insert(fname);
                } else {
                    corrupt_filenames.insert(fname);
                    unreadable_kept += 1;
                }
            }
            if !corrupt_filenames.is_empty() {
                clocked.retain(|c| !corrupt_filenames.contains(&c.meta.filename));
            }
        }

        // When `--keep-transitions` is active and `< cutoff_ms` snapshots exist,
        // verify the first `>= cutoff_ms` boundary snapshot (walking forward on
        // corruption) so a post-write corrupted boundary file cannot mask a
        // transition between the last `< cutoff_ms` snapshot and the first
        // readable `>= cutoff_ms` snapshot.
        if args.keep_transitions {
            loop {
                let Some(first_kept_idx) = clocked
                    .iter()
                    .position(|c| c.collected_at_ms >= prelim_cutoff)
                else {
                    break;
                };
                if first_kept_idx == 0
                    || verified_filenames.contains(&clocked[first_kept_idx].meta.filename)
                {
                    break;
                }
                if store.load(&clocked[first_kept_idx].reference).is_ok() {
                    verified_filenames.insert(clocked[first_kept_idx].meta.filename.clone());
                    break;
                } else {
                    let bad = clocked.remove(first_kept_idx);
                    corrupt_filenames.insert(bad.meta.filename);
                    unreadable_kept += 1;
                }
            }
        }
    }

    // If a ledger prediction's baseline sits `>= cutoff_ms` on a post-write
    // corrupted snapshot, verify any unverified `>= cutoff_ms` baseline
    // candidates too so the planner falls back to the last healthy `< cutoff_ms`
    // snapshot rather than deleting it.
    if let Some(preds) = ledger_predictions.as_deref()
        && !preds.is_empty()
    {
        loop {
            let mut suspect_idx: Option<usize> = None;
            for p in preds {
                if let Some(i) = clocked
                    .iter()
                    .rposition(|c| c.collected_at_ms <= p.recorded_at_ms)
                    && !verified_filenames.contains(&clocked[i].meta.filename)
                {
                    suspect_idx = Some(i);
                    break;
                }
            }
            let Some(i) = suspect_idx else { break };
            if store.load(&clocked[i].reference).is_ok() {
                verified_filenames.insert(clocked[i].meta.filename.clone());
            } else {
                let bad = clocked.remove(i);
                corrupt_filenames.insert(bad.meta.filename);
                unreadable_kept += 1;
            }
        }
    }

    let snap_plan = plan_snapshot_prune(
        &clocked,
        snap_ms,
        args.keep_transitions,
        ledger_predictions.as_deref(),
    );

    if !corrupt_filenames.is_empty() {
        all_valid_meta.retain(|m| !corrupt_filenames.contains(&m.filename));
    }
    let total_readable_clocked = clocked.len();

    if clockless_kept > 0 {
        notes.push(format!(
            "kept {clockless_kept} clock-unavailable snapshot(s) (age is undefined)"
        ));
    }
    if unreadable_kept > 0 {
        notes.push(format!(
            "kept {unreadable_kept} unreadable snapshot(s) (tamper/corruption evidence is never auto-deleted)"
        ));
    }
    if !anomalies.is_empty() {
        notes.push(format!(
            "kept {} anomaly file(s) in snapshots/ (torn-write/foreign-file evidence)",
            anomalies.len()
        ));
    }
    if !snap_plan.to_delete.is_empty()
        && (snap_plan.protected_transitions > 0 || snap_plan.protected_ledger > 0)
        && let Some(cutoff_ms) = snap_plan.cutoff_ms
    {
        notes.push(format!(
            "retained snapshot(s) older than {} alongside deleted ones — full-log intervals before \
             that cutoff reflect pruned history, not collector outages (use `check --since` for \
             recent cadence)",
            fmt_utc_ms(cutoff_ms)
        ));
    }

    let events_dir = site_dir.join("events");
    let ev_listing = match list_event_archives(&events_dir) {
        Ok(l) => l,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let ev_cutoff_ms = snap_plan.anchor_ms.map(|a| a.saturating_sub(ev_ms));
    let mut ev_to_delete: Vec<(EventArchiveRef, u64)> = Vec::new();
    let mut ev_bytes_to_delete = 0u64;
    let mut ev_kept_archives = 0usize;
    let mut ev_unreadable_kept = 0usize;
    for arch in ev_listing.archives {
        if let Some(cutoff) = ev_cutoff_ms
            && arch.end_exclusive_ms <= cutoff
        {
            if verify_event_archive(&arch).is_ok() {
                let sz = fs::metadata(&arch.path).map(|m| m.len()).unwrap_or(0);
                ev_bytes_to_delete = ev_bytes_to_delete.saturating_add(sz);
                ev_to_delete.push((arch, sz));
            } else {
                ev_unreadable_kept += 1;
            }
        } else {
            ev_kept_archives += 1;
        }
    }
    let total_readable_archives = ev_kept_archives.saturating_add(ev_to_delete.len());
    if ev_unreadable_kept > 0 {
        notes.push(format!(
            "kept {ev_unreadable_kept} unreadable monthly event archive(s) (tamper/corruption evidence is never auto-deleted)"
        ));
    }
    if !ev_listing.anomalies.is_empty() {
        notes.push(format!(
            "kept {} anomaly file(s) in events/archive/ (torn-write/foreign-file evidence)",
            ev_listing.anomalies.len()
        ));
    }

    let mut deleted_snapshots = 0usize;
    let mut bytes_deleted = 0u64;
    let mut apply_err: Option<(SnapshotRef, uniscope::log::StoreError)> = None;
    let mut index_heal_err: Option<uniscope::log::StoreError> = None;
    let mut ev_deleted = 0usize;
    let mut ev_bytes_deleted = 0u64;
    let mut ev_apply_err: Option<(EventArchiveRef, SyncError)> = None;
    if args.apply {
        let exclusive_lock = lock.as_ref().expect("args.apply acquires SiteLock");
        if !snap_plan.to_delete.is_empty() {
            let refs_to_delete: Vec<SnapshotRef> = snap_plan
                .to_delete
                .iter()
                .map(|c| c.reference.clone())
                .collect();
            let (removed, err) =
                store.remove_snapshots_with_lock(exclusive_lock, &refs_to_delete, &all_valid_meta);
            deleted_snapshots = removed;
            bytes_deleted = snap_plan
                .to_delete
                .iter()
                .take(removed)
                .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));
            apply_err = err;
        } else if !corrupt_filenames.is_empty()
            && let Err(e) = store.rewrite_index_with_lock(exclusive_lock, &all_valid_meta)
        {
            index_heal_err = Some(e);
        }

        if !ev_to_delete.is_empty() {
            let arch_refs: Vec<EventArchiveRef> =
                ev_to_delete.iter().map(|(a, _)| a.clone()).collect();
            let (removed, err) =
                remove_event_archives_with_lock(&events_dir, exclusive_lock, &arch_refs);
            ev_deleted = removed;
            ev_bytes_deleted = ev_to_delete
                .iter()
                .take(removed)
                .fold(0u64, |acc, (_, sz)| acc.saturating_add(*sz));
            ev_apply_err = err;
        }
    }

    let oldest_delete_stamp = snap_plan
        .to_delete
        .first()
        .map(|c| c.reference.stamp.clone());
    let newest_delete_stamp = snap_plan
        .to_delete
        .last()
        .map(|c| c.reference.stamp.clone());
    let oldest_delete_month = ev_to_delete.first().map(|(a, _)| a.month_label.clone());
    let newest_delete_month = ev_to_delete.last().map(|(a, _)| a.month_label.clone());

    let report = PruneReport {
        schema: PRUNE_SCHEMA,
        applied: args.apply,
        site: site.clone(),
        anchor_ms: snap_plan.anchor_ms,
        snapshots: SnapshotPruneReport {
            retention: snap_spec,
            retention_ms: snap_ms,
            cutoff_ms: snap_plan.cutoff_ms,
            total_clocked: total_readable_clocked,
            eligible_to_delete: snap_plan.to_delete.len(),
            deleted: deleted_snapshots,
            bytes: snap_plan.bytes_to_delete,
            bytes_deleted,
            oldest_delete_stamp,
            newest_delete_stamp,
            kept_within_window: snap_plan.kept_within_window,
            protected_min_floor: snap_plan.protected_min_floor,
            protected_ledger: snap_plan.protected_ledger,
            protected_transitions: snap_plan.protected_transitions,
            clockless_kept,
            unreadable_kept,
            anomalies_kept: anomalies.len(),
        },
        events: EventPruneReport {
            retention: ev_spec,
            retention_ms: ev_ms,
            cutoff_ms: ev_cutoff_ms,
            total_archives: total_readable_archives,
            eligible_to_delete: ev_to_delete.len(),
            deleted: ev_deleted,
            bytes: ev_bytes_to_delete,
            bytes_deleted: ev_bytes_deleted,
            oldest_delete_month,
            newest_delete_month,
            kept_archives: ev_kept_archives,
            unreadable_kept: ev_unreadable_kept,
            anomalies_kept: ev_listing.anomalies.len(),
        },
        notes,
    };

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                diag!("uniscope: rendering: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        print_human(&report);
    }

    if let Some((failed_ref, err)) = apply_err {
        diag!("uniscope: failed while pruning {}: {err}", failed_ref.stamp);
        return ExitCode::FAILURE;
    }
    if let Some(err) = index_heal_err {
        diag!("uniscope: failed while updating snapshot index: {err}");
        return ExitCode::FAILURE;
    }
    if let Some((failed_arch, err)) = ev_apply_err {
        diag!(
            "uniscope: failed while pruning event archive {}: {err}",
            failed_arch.month_label
        );
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

fn print_human(report: &PruneReport) {
    let mode_banner = if report.applied {
        "prune (applied)"
    } else {
        "prune (dry run — pass --apply to delete)"
    };
    println!("{mode_banner}");
    println!("  site:       {}", sanitize_terminal(&report.site));
    match report.anchor_ms {
        Some(anchor) => println!(
            "  anchor:     {}  (newest clocked snapshot)",
            fmt_utc_ms(anchor)
        ),
        None => println!("  anchor:     none (no clocked snapshots in log)"),
    }

    let s = &report.snapshots;
    match s.cutoff_ms {
        Some(cutoff) => println!(
            "  snapshots:  cutoff < {}  (retention {})",
            fmt_utc_ms(cutoff),
            sanitize_terminal(&s.retention)
        ),
        None => println!(
            "  snapshots:  retention {}  (no clocked anchor)",
            sanitize_terminal(&s.retention)
        ),
    }

    if report.applied {
        let kept_after_apply = s.total_clocked.saturating_sub(s.deleted);
        println!(
            "              deleted {} of {} clocked snapshot(s) ({}); {} kept",
            s.deleted,
            s.total_clocked,
            fmt_bytes(s.bytes_deleted),
            kept_after_apply
        );
    } else {
        let planned_kept = s.total_clocked.saturating_sub(s.eligible_to_delete);
        println!(
            "              {} of {} clocked snapshot(s) eligible to delete ({}); {} kept",
            s.eligible_to_delete,
            s.total_clocked,
            fmt_bytes(s.bytes),
            planned_kept
        );
    }

    if let (Some(oldest), Some(newest)) = (&s.oldest_delete_stamp, &s.newest_delete_stamp) {
        println!(
            "              span: {} .. {}",
            sanitize_terminal(oldest),
            sanitize_terminal(newest)
        );
    }
    if s.protected_min_floor > 0 {
        println!(
            "              protected: {} by 2-snapshot floor",
            s.protected_min_floor
        );
    }
    if s.protected_ledger > 0 {
        println!(
            "              protected: {} by ledger.jsonl prediction window(s)",
            s.protected_ledger
        );
    }
    if s.protected_transitions > 0 {
        println!(
            "              protected: {} by --keep-transitions",
            s.protected_transitions
        );
    }

    let e = &report.events;
    match e.cutoff_ms {
        Some(cutoff) => println!(
            "  events:     cutoff < {}  (retention {})",
            fmt_utc_ms(cutoff),
            sanitize_terminal(&e.retention)
        ),
        None => println!(
            "  events:     retention {}  (no clocked anchor)",
            sanitize_terminal(&e.retention)
        ),
    }
    if report.applied {
        let kept_after_apply = e.total_archives.saturating_sub(e.deleted);
        println!(
            "              deleted {} of {} monthly archive(s) ({}); {} kept (active stream kept)",
            e.deleted,
            e.total_archives,
            fmt_bytes(e.bytes_deleted),
            kept_after_apply
        );
    } else {
        let planned_kept = e.total_archives.saturating_sub(e.eligible_to_delete);
        println!(
            "              {} of {} monthly archive(s) eligible to delete ({}); {} kept (active stream kept)",
            e.eligible_to_delete,
            e.total_archives,
            fmt_bytes(e.bytes),
            planned_kept
        );
    }
    if let (Some(oldest), Some(newest)) = (&e.oldest_delete_month, &e.newest_delete_month) {
        println!(
            "              months: {} .. {}",
            sanitize_terminal(oldest),
            sanitize_terminal(newest)
        );
    }

    for note in &report.notes {
        println!("  note:       {}", sanitize_terminal(note));
    }
}

pub(crate) fn fmt_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", b / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", b / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uniscope::attribute::{Coverage, Expectation, Prediction};
    use uniscope::log::{SnapshotMeta, SnapshotRef, iso_stamp};

    use super::*;

    fn cand(hour: u64, drift: &str, ver: Option<&str>) -> ClockedCandidate {
        let ms = 1_750_000_000_000 + hour * 3_600_000;
        let stamp = iso_stamp(ms);
        let hash = format!("{hour:012x}");
        let filename = format!("{stamp}-{hash}.json.zst");
        ClockedCandidate {
            reference: SnapshotRef {
                path: PathBuf::from(&filename),
                stamp: stamp.clone(),
                integrity_hash: hash.clone(),
            },
            meta: SnapshotMeta {
                filename,
                stamp,
                integrity_hash: hash,
                schema: 5,
                collected_at_ms: Some(ms),
                drift_hash: drift.to_string(),
                controller_version: ver.map(str::to_string),
            },
            collected_at_ms: ms,
            size_bytes: 1000,
        }
    }

    #[test]
    fn min_floor_always_keeps_two_newest_snapshots_even_past_cutoff() {
        let items = vec![
            cand(0, "d1", Some("10.0")),
            cand(10, "d1", Some("10.0")),
            cand(20, "d1", Some("10.0")),
            cand(30, "d1", Some("10.0")),
        ];
        let plan = plan_snapshot_prune(&items, 3_600_000, false, Some(&[]));
        assert_eq!(plan.kept_within_window, 1);
        assert_eq!(plan.protected_min_floor, 1);
        assert_eq!(plan.to_delete.len(), 2);
        assert_eq!(plan.bytes_to_delete, 2000);
        assert_eq!(plan.to_delete[0].collected_at_ms, items[0].collected_at_ms);
        assert_eq!(plan.to_delete[1].collected_at_ms, items[1].collected_at_ms);
    }

    #[test]
    fn ledger_protects_baseline_window_lookahead_and_gap_straddling_snapshots() {
        // Hours 0..=42, then a >26h outage jumping from h42 -> h80 -> h90, then
        // h120 & h121 as recent floor/anchor.
        let mut items: Vec<ClockedCandidate> =
            (0..=42).map(|h| cand(h, "d1", Some("10.0"))).collect();
        items.push(cand(80, "d1", Some("10.0")));
        items.push(cand(90, "d1", Some("10.0")));
        items.push(cand(120, "d1", Some("10.0")));
        items.push(cand(121, "d1", Some("10.0")));

        // Prediction 1: recorded between h5 and h6, due at h8 -> protects
        // baseline h5 and settle lookahead through h34 (8 + 26 = 34).
        let pred1 = Prediction {
            id: "pred-1".into(),
            recorded_at_ms: items[5].collected_at_ms + 100,
            claim_valid_ms: Some(3 * 3_600_000),
            covers: vec![Coverage {
                surface: "stat_device".into(),
                path: "radio_table[wifi0].channel".into(),
                entity: None,
            }],
            hypothesis: Some("test".into()),
            expects: Some(Expectation {
                metric: "ap.tx_retry_pct".into(),
                subject: "02:00:00:00:00:01".into(),
                stat: "median".into(),
                below: Some(10.0),
                above: None,
                min_samples: 2,
                deadline_ms: items[8].collected_at_ms,
                baseline: None,
            }),
            control_of: None,
        };

        // Prediction 2 (gap-straddling deadline > 26h): recorded at h40,
        // `claim_valid_ms = 1h` (so `post_claim_idx` lands on h41, NOT h80),
        // due at h45, next snapshot after outage is h80 (> 45 + 26 = 71).
        // `post_deadline_idx` alone protects h80 while allowing h90 to delete.
        let pred2 = Prediction {
            id: "pred-2".into(),
            recorded_at_ms: items[40].collected_at_ms,
            claim_valid_ms: Some(3_600_000),
            covers: vec![Coverage {
                surface: "stat_device".into(),
                path: "radio_table[wifi0].channel".into(),
                entity: None,
            }],
            hypothesis: Some("gap straddle".into()),
            expects: Some(Expectation {
                metric: "ap.tx_retry_pct".into(),
                subject: "02:00:00:00:00:01".into(),
                stat: "median".into(),
                below: Some(10.0),
                above: None,
                min_samples: 2,
                deadline_ms: 1_750_000_000_000 + 45 * 3_600_000,
                baseline: None,
            }),
            control_of: None,
        };

        let preds = [pred1, pred2];
        let protected = plan_snapshot_prune(&items, 3_600_000, false, Some(&preds));
        // Protected: h5..=h34 (30) + h40..=h42 (3) + h80 (1, via post_deadline_idx) = 34.
        assert_eq!(protected.protected_ledger, 34);
        // Deleted: h0..=h4 (5) + h35..=h39 (5) + h90 (1) = 11.
        assert_eq!(protected.to_delete.len(), 11);
        assert!(
            !protected
                .to_delete
                .iter()
                .any(|c| c.collected_at_ms == cand(80, "d1", Some("10.0")).collected_at_ms),
            "post_deadline_idx must protect h80 across >26h outage"
        );

        let unprotected = plan_snapshot_prune(&items, 3_600_000, false, None);
        assert_eq!(unprotected.protected_ledger, 0);
        assert_eq!(unprotected.to_delete.len(), 45);
    }

    #[test]
    fn ledger_protects_claim_only_gap_straddle_and_unbounded_claims() {
        let items = vec![
            cand(0, "d1", Some("10.0")),
            cand(5, "d1", Some("10.0")),  // recorded_at_ms
            cand(20, "d1", Some("10.0")), // first snapshot after claim_valid_ms (h8)
            cand(30, "d1", Some("10.0")), // eligible unless unbounded
            cand(50, "d1", Some("10.0")), // floor
            cand(51, "d1", Some("10.0")), // anchor
        ];

        // Finite authorship-only claim (claim_valid_ms = 3h -> ends h8, next snapshot is h20):
        // protects h5 and h20 (`post_claim_idx`), deletes h0 and h30.
        let finite_claim = Prediction {
            id: "claim-finite".into(),
            recorded_at_ms: items[1].collected_at_ms,
            claim_valid_ms: Some(3 * 3_600_000),
            covers: vec![],
            hypothesis: None,
            expects: None,
            control_of: None,
        };
        let plan = plan_snapshot_prune(
            &items,
            3_600_000,
            false,
            Some(std::slice::from_ref(&finite_claim)),
        );
        assert_eq!(plan.protected_ledger, 2); // h5 and h20
        assert_eq!(plan.to_delete.len(), 2); // h0 and h30

        // Unbounded hand-edited claim (`claim_valid_ms: None && expects: None`):
        // protects everything from h5 onward, deleting only h0.
        let unbounded_claim = Prediction {
            id: "claim-unbounded".into(),
            recorded_at_ms: items[1].collected_at_ms,
            claim_valid_ms: None,
            covers: vec![],
            hypothesis: None,
            expects: None,
            control_of: None,
        };
        let plan_unbounded = plan_snapshot_prune(
            &items,
            3_600_000,
            false,
            Some(std::slice::from_ref(&unbounded_claim)),
        );
        assert_eq!(plan_unbounded.protected_ledger, 3); // h5, h20, h30
        assert_eq!(plan_unbounded.to_delete.len(), 1); // h0 only
    }

    #[test]
    fn keep_transitions_preserves_origin_drift_and_version_pairs() {
        let items = vec![
            cand(0, "d1", Some("10.0")),
            cand(1, "d1", Some("10.0")),
            cand(2, "d1", Some("10.0")),
            cand(3, "d2", Some("10.0")),
            cand(4, "d2", Some("10.0")),
            cand(5, "d2", Some("10.1")),
            cand(6, "d2", Some("10.1")),
            cand(10, "d2", Some("10.1")),
            cand(11, "d2", Some("10.1")),
        ];
        let plan = plan_snapshot_prune(&items, 3_600_000, true, Some(&[]));
        assert_eq!(plan.protected_transitions, 5);
        assert_eq!(plan.to_delete.len(), 2);
    }
}
