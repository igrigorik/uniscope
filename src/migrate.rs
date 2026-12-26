//! Idempotent store convergence (`uniscope migrate`).
//!
//! Brings one or more site directories forward to [`crate::log::SCHEMA`] and
//! the active `[capture]` scrub policy without step-by-step per-version transformers:
//! every loadable snapshot (`1..=SCHEMA`), active/archived/backfill event
//! stream, and `collector_runs.jsonl` record is passed through the current
//! scrubber, verified in `<site_dir>/.migrate-staging/`, swapped into place
//! using two-phase crash-recovery markers while holding `<site_dir>/.lock`,
//! and stamped in `<site_dir>/store.json`. `ledger.jsonl` and sync cursors
//! remain intact.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::events::{
    COLLECTOR_RUNS_FILE, CollectorRun, Cursor, EventArchiveRef, StreamLine, decompress_archive,
    list_event_archives, verify_event_archive,
};
use crate::log::{
    AnomalyKind, MAX_SNAPSHOT_DECOMPRESSED_BYTES, MIGRATE_CLEANING_MARKER, MIGRATE_SWAPPING_MARKER,
    SCHEMA, STORE_STAMP_FILENAME, SiteLock, SiteStoreState, SnapshotMeta, SnapshotRef,
    SnapshotStore, StoreStamp, config_projection, drift_basis, drift_hash, ensure_private_dir,
    hex_sha256_prefix12, inspect_site_store_state, iso_stamp, next_tmp_nonce,
    set_private_file_perms, validate_site_name, write_atomic_fsync, write_store_stamp,
};
use crate::ruleset::Ruleset;
use crate::scrub::{
    has_secret_content, scrub_event_record_for_surface, scrub_free_text, scrub_snapshot_responses,
};

pub const MIGRATE_SCHEMA: u32 = 1;

const MAX_MIGRATE_WORKERS: usize = 8;
const CORRUPT_LINE_SENTINEL: &str = "{\"uniscope_corrupt_line_scrubbed\":true}";
const PREV_STORE_STAMP_BACKUP: &str = ".migrate-prev-store.json";

#[derive(Debug, Clone, Serialize)]
pub struct MigrateReport {
    pub schema: u32,
    pub dry_run: bool,
    pub target_schema: u32,
    pub scrub_fingerprint: String,
    pub sites: Vec<SiteMigrateReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteMigrateReport {
    pub site: String,
    pub prior_schema: Option<u32>,
    pub prior_scrub_fingerprint: Option<String>,
    pub snapshots_total: usize,
    pub snapshots_rewritten: usize,
    pub event_records_total: usize,
    pub event_records_scrubbed: usize,
    pub archives_total: usize,
    pub archives_rewritten: usize,
    pub collector_runs_scrubbed: usize,
    pub temp_files_cleaned: usize,
    pub withheld_paths: BTreeMap<String, Vec<String>>,
    pub duration_ms: u64,
}

/// Discover site directories to migrate: either `[explicit_site]` or every
/// directory under `<data_dir>/sites/`.
pub fn resolve_sites_to_migrate(
    data_dir: &Path,
    explicit_site: Option<&str>,
) -> Result<Vec<String>, String> {
    let sites_dir = data_dir.join("sites");
    if let Some(want) = explicit_site {
        validate_site_name(want)?;
        let target = sites_dir.join(want);
        if !target.is_dir() {
            return Err(format!(
                "no logged site {want:?} under {}",
                sites_dir.display()
            ));
        }
        return Ok(vec![want.to_string()]);
    }

    let entries = match fs::read_dir(&sites_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "no sites directory at {} — nothing to migrate",
                sites_dir.display()
            ));
        }
        Err(e) => return Err(format!("reading {}: {e}", sites_dir.display())),
    };

    let mut sites = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("reading {}: {e}", sites_dir.display()))?;
        if entry.path().is_dir() {
            let name = entry.file_name().to_string_lossy().to_string();
            validate_site_name(&name)?;
            sites.push(name);
        }
    }
    sites.sort();
    if sites.is_empty() {
        return Err(format!(
            "no sites under {} — nothing to migrate",
            sites_dir.display()
        ));
    }
    Ok(sites)
}

/// Migrate one site directory under exclusive [`SiteLock`].
///
/// With `dry_run == true`, validates every snapshot, event stream, and monthly
/// archive and computes exact rewrite/withheld counts without writing staged
/// artifacts or modifying the store.
pub fn migrate_site(
    data_dir: &Path,
    site: &str,
    ruleset: &Ruleset,
    dry_run: bool,
) -> Result<SiteMigrateReport, String> {
    validate_site_name(site)?;
    let started = Instant::now();
    let site_dir = data_dir.join("sites").join(site);
    if !site_dir.is_dir() {
        return Err(format!(
            "site directory {} does not exist",
            site_dir.display()
        ));
    }

    let _lock = if dry_run {
        SiteLock::acquire_shared_if_exists(&site_dir)
            .map_err(|e| format!("acquiring shared site lock for {site}: {e}"))?
    } else {
        Some(
            SiteLock::acquire(&site_dir)
                .map_err(|e| format!("acquiring exclusive site lock for {site}: {e}"))?,
        )
    };

    recover_or_refuse_interrupted_swap(&site_dir, dry_run)
        .map_err(|e| format!("site {site}: {e}"))?;

    let (prior_schema, prior_scrub_fp) = match inspect_site_store_state(&site_dir, ruleset) {
        SiteStoreState::FromTheFuture { found, supported } => {
            return Err(format!(
                "site {site}: store uses schema {found}, which is newer than supported \
                 {supported}; upgrade uniscope"
            ));
        }
        SiteStoreState::Current(st) => (Some(st.schema), Some(st.scrub_fingerprint)),
        SiteStoreState::ScrubOutdated { stamp, .. } => {
            (Some(stamp.schema), Some(stamp.scrub_fingerprint))
        }
        SiteStoreState::RequiresMigrate { .. } | SiteStoreState::Empty => {
            let existing_stamp = fs::read(site_dir.join(STORE_STAMP_FILENAME))
                .ok()
                .and_then(|b| serde_json::from_slice::<StoreStamp>(&b).ok());
            (
                existing_stamp.as_ref().map(|s| s.schema),
                existing_stamp.map(|s| s.scrub_fingerprint),
            )
        }
    };

    let staging_root = site_dir.join(".migrate-staging");
    let staging_site_dir = staging_root.join("sites").join(site);
    if !dry_run {
        if staging_root.exists() {
            fs::remove_dir_all(&staging_root)
                .map_err(|e| format!("cleaning stale {}: {e}", staging_root.display()))?;
        }
        ensure_private_dir(&staging_site_dir)
            .map_err(|e| format!("creating {}: {e}", staging_site_dir.display()))?;
    }

    let result = stage_site_migration(
        &site_dir,
        data_dir,
        site,
        &staging_root,
        &staging_site_dir,
        ruleset,
        dry_run,
    );
    let mut staged = match result {
        Ok(s) => s,
        Err(e) => {
            if !dry_run {
                let _ = fs::remove_dir_all(&staging_root);
            }
            return Err(format!("site {site}: {e}"));
        }
    };

    if !dry_run {
        let root_cleaned = commit_staged_site(
            &site_dir,
            &staging_root,
            &staging_site_dir,
            &staged,
            ruleset,
        )
        .map_err(|e| format!("site {site}: {e}"))?;
        staged.temp_files_cleaned += root_cleaned;
    } else {
        staged.temp_files_cleaned += count_site_root_temp_files(&site_dir)?;
    }

    Ok(SiteMigrateReport {
        site: site.to_string(),
        prior_schema,
        prior_scrub_fingerprint: prior_scrub_fp,
        snapshots_total: staged.snapshots_total,
        snapshots_rewritten: staged.snapshots_rewritten,
        event_records_total: staged.event_records_total,
        event_records_scrubbed: staged.event_records_scrubbed,
        archives_total: staged.archives_total,
        archives_rewritten: staged.archives_rewritten,
        collector_runs_scrubbed: staged.collector_runs_scrubbed,
        temp_files_cleaned: staged.temp_files_cleaned,
        withheld_paths: staged
            .withheld_paths
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

struct StagedSummary {
    has_snapshots_dir: bool,
    has_events_dir: bool,
    has_collector_runs: bool,
    snapshots_total: usize,
    snapshots_rewritten: usize,
    event_records_total: usize,
    event_records_scrubbed: usize,
    archives_total: usize,
    archives_rewritten: usize,
    collector_runs_scrubbed: usize,
    temp_files_cleaned: usize,
    withheld_paths: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Serialize, Deserialize)]
struct PrevStampRecord {
    present: bool,
    bytes: Vec<u8>,
}

fn fsync_dir_if_unix(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        fs::File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|e| format!("fsync {}: {e}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Restart-safe two-phase crash recovery:
/// - Phase A (`MIGRATE_SWAPPING_MARKER` present): swap had not yet committed
///   `store.json`; `.migrate-bak` is authoritative, and `prev_stamp` is kept on
///   disk until `store.json` is restored AND `MIGRATE_SWAPPING_MARKER` is
///   removed so an interruption mid-recovery is idempotent on retry.
/// - Phase B (`MIGRATE_CLEANING_MARKER` present): `store.json` and all staged
///   targets were already committed and directory-fsynced; remaining
///   `.migrate-bak` backups are removed strictly.
/// - Unmarked `.migrate-bak`: if `target` is absent, restore `bak -> target`;
///   if BOTH `target` and `bak` exist without `MIGRATE_CLEANING_MARKER`, fail
///   closed rather than guessing which directory holds history.
fn recover_or_refuse_interrupted_swap(site_dir: &Path, dry_run: bool) -> Result<(), String> {
    let swapping = site_dir.join(MIGRATE_SWAPPING_MARKER);
    let cleaning = site_dir.join(MIGRATE_CLEANING_MARKER);
    let prev_stamp = site_dir.join(PREV_STORE_STAMP_BACKUP);

    let any_bak = ["snapshots", "events", COLLECTOR_RUNS_FILE]
        .iter()
        .any(|name| site_dir.join(format!("{name}.migrate-bak")).exists());

    if !swapping.exists() && !cleaning.exists() && !any_bak {
        return Ok(());
    }

    if dry_run {
        return Err(
            "previous migration was interrupted mid-swap; re-run `uniscope migrate` without \
             `--dry-run` to complete recovery"
                .to_string(),
        );
    }

    if cleaning.exists() {
        fsync_dir_if_unix(site_dir)?;
        for name in ["snapshots", "events", COLLECTOR_RUNS_FILE] {
            let bak = site_dir.join(format!("{name}.migrate-bak"));
            remove_path_strict(&bak)?;
        }
        remove_path_strict(&prev_stamp)?;
        remove_path_strict(&swapping)?;
        remove_path_strict(&cleaning)?;
        fsync_dir_if_unix(site_dir)?;
        return Ok(());
    }

    if swapping.exists() {
        for name in ["snapshots", "events", COLLECTOR_RUNS_FILE] {
            let target = site_dir.join(name);
            let bak = site_dir.join(format!("{name}.migrate-bak"));
            if bak.exists() {
                remove_path_strict(&target)?;
                fs::rename(&bak, &target).map_err(|e| {
                    format!(
                        "restoring pre-swap backup {} -> {}: {e}",
                        bak.display(),
                        target.display()
                    )
                })?;
            }
        }
        let live_stamp = site_dir.join(STORE_STAMP_FILENAME);
        if prev_stamp.exists() {
            let rec_bytes = fs::read(&prev_stamp)
                .map_err(|e| format!("reading {}: {e}", prev_stamp.display()))?;
            let rec: PrevStampRecord = serde_json::from_slice(&rec_bytes)
                .map_err(|e| format!("parsing {}: {e}", prev_stamp.display()))?;
            if rec.present {
                // Write from `rec.bytes` without consuming `prev_stamp` yet so
                // a crash before `swapping` removal remains restart-safe.
                let nonce = next_tmp_nonce();
                let tmp =
                    site_dir.join(format!(".tmp-restore-store-{}-{nonce}", std::process::id()));
                write_atomic_fsync(&tmp, &live_stamp, site_dir, &rec.bytes)
                    .map_err(|e| format!("restoring {}: {e}", live_stamp.display()))?;
            } else {
                remove_path_strict(&live_stamp)?;
            }
        }
        fsync_dir_if_unix(site_dir)?;
        remove_path_strict(&swapping)?;
        remove_path_strict(&prev_stamp)?;
        fsync_dir_if_unix(site_dir)?;
        return Ok(());
    }

    // Unmarked `.migrate-bak` (e.g. crash before marker removal on an earlier build).
    for name in ["snapshots", "events", COLLECTOR_RUNS_FILE] {
        let target = site_dir.join(name);
        let bak = site_dir.join(format!("{name}.migrate-bak"));
        if !bak.exists() {
            continue;
        }
        if !target.exists() {
            fs::rename(&bak, &target).map_err(|e| {
                format!(
                    "recovering interrupted swap {} -> {}: {e}",
                    bak.display(),
                    target.display()
                )
            })?;
        } else {
            return Err(format!(
                "ambiguous interrupted state: both {} and {} exist without a commit marker — \
                 refusing to discard either copy automatically",
                target.display(),
                bak.display()
            ));
        }
    }
    Ok(())
}

fn remove_path_strict(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                fs::remove_dir_all(path).map_err(|e| format!("removing {}: {e}", path.display()))
            } else {
                fs::remove_file(path).map_err(|e| format!("removing {}: {e}", path.display()))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("inspecting {}: {e}", path.display())),
    }
}

fn count_site_root_temp_files(site_dir: &Path) -> Result<usize, String> {
    let mut count = 0usize;
    for entry in
        fs::read_dir(site_dir).map_err(|e| format!("reading {}: {e}", site_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("reading {}: {e}", site_dir.display()))?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(".tmp-") {
            count += 1;
        }
    }
    Ok(count)
}

fn expect_dir_or_absent(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing to migrate symlink {}", path.display()))
        }
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(format!(
            "expected {} to be a directory, found non-directory entry",
            path.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("inspecting {}: {e}", path.display())),
    }
}

fn expect_file_or_absent(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing to migrate symlink {}", path.display()))
        }
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(format!(
            "expected {} to be a regular file, found non-file entry",
            path.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("inspecting {}: {e}", path.display())),
    }
}

fn stage_site_migration(
    site_dir: &Path,
    data_dir: &Path,
    site: &str,
    staging_root: &Path,
    staging_site_dir: &Path,
    ruleset: &Ruleset,
    dry_run: bool,
) -> Result<StagedSummary, String> {
    let mut summary = StagedSummary {
        has_snapshots_dir: expect_dir_or_absent(&site_dir.join("snapshots"))?,
        has_events_dir: expect_dir_or_absent(&site_dir.join("events"))?,
        has_collector_runs: expect_file_or_absent(&site_dir.join(COLLECTOR_RUNS_FILE))?,
        snapshots_total: 0,
        snapshots_rewritten: 0,
        event_records_total: 0,
        event_records_scrubbed: 0,
        archives_total: 0,
        archives_rewritten: 0,
        collector_runs_scrubbed: 0,
        temp_files_cleaned: 0,
        withheld_paths: BTreeMap::new(),
    };

    if summary.has_snapshots_dir {
        stage_snapshots(
            data_dir,
            site,
            staging_root,
            &staging_site_dir.join("snapshots"),
            ruleset,
            dry_run,
            &mut summary,
        )?;
    }

    if summary.has_events_dir {
        stage_events(
            &site_dir.join("events"),
            &staging_site_dir.join("events"),
            ruleset,
            dry_run,
            &mut summary,
        )?;
    }

    if summary.has_collector_runs {
        stage_collector_runs(
            &site_dir.join(COLLECTOR_RUNS_FILE),
            &staging_site_dir.join(COLLECTOR_RUNS_FILE),
            dry_run,
            &mut summary,
        )?;
    }

    Ok(summary)
}

struct SnapshotWorkerOut {
    meta: SnapshotMeta,
    rewritten: bool,
    withheld: BTreeMap<String, Vec<String>>,
}

fn stage_snapshots(
    data_dir: &Path,
    site: &str,
    staging_root: &Path,
    staged_snaps_dir: &Path,
    ruleset: &Ruleset,
    dry_run: bool,
    summary: &mut StagedSummary,
) -> Result<(), String> {
    let store = SnapshotStore::open_readonly(data_dir, site).map_err(|e| e.to_string())?;
    let listing = store.list().map_err(|e| e.to_string())?;

    for anomaly in &listing.anomalies {
        match anomaly.kind {
            AnomalyKind::TornWriteTemp => summary.temp_files_cleaned += 1,
            AnomalyKind::Unrecognized => {
                return Err(format!(
                    "refusing to migrate over unrecognized file {} ({})",
                    anomaly.path.display(),
                    anomaly.reason
                ));
            }
        }
    }

    if !dry_run {
        ensure_private_dir(staged_snaps_dir)
            .map_err(|e| format!("creating {}: {e}", staged_snaps_dir.display()))?;
    }
    let staged_store = (!dry_run)
        .then(|| SnapshotStore::open_readonly(staging_root, site))
        .transpose()
        .map_err(|e| e.to_string())?;

    let refs = listing.snapshots;
    for r in &refs {
        let _ = expect_file_or_absent(&r.path)?;
    }
    summary.snapshots_total = refs.len();
    if refs.is_empty() {
        if !dry_run {
            SnapshotStore::write_index_entries_to(staged_snaps_dir, Vec::new())
                .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_MIGRATE_WORKERS)
        .min(refs.len());
    let next_idx = AtomicUsize::new(0);
    let mut results: Vec<Option<Result<SnapshotWorkerOut, String>>> =
        (0..refs.len()).map(|_| None).collect();

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let next_idx = &next_idx;
                let refs = &refs;
                let store = &store;
                let staged_store = staged_store.as_ref();
                scope.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some(reference) = refs.get(idx) else {
                            break;
                        };
                        let res = migrate_one_snapshot(
                            store,
                            staged_store,
                            reference,
                            staged_snaps_dir,
                            ruleset,
                            dry_run,
                        );
                        local.push((idx, res));
                    }
                    local
                })
            })
            .collect();

        for h in handles {
            for (idx, res) in h.join().expect("snapshot migrate worker panicked") {
                results[idx] = Some(res);
            }
        }
    });

    let mut metas = Vec::with_capacity(refs.len());
    let mut seen_files = BTreeSet::new();
    for opt in results {
        let out = opt.expect("worker slot populated")?;
        if out.rewritten {
            summary.snapshots_rewritten += 1;
        }
        for (surf, paths) in out.withheld {
            summary
                .withheld_paths
                .entry(surf)
                .or_default()
                .extend(paths);
        }
        if seen_files.insert((out.meta.filename.clone(), out.meta.integrity_hash.clone())) {
            metas.push(out.meta);
        }
    }

    if !dry_run {
        metas.sort_by(|a, b| a.filename.cmp(&b.filename));
        SnapshotStore::write_index_entries_to(staged_snaps_dir, metas)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn migrate_one_snapshot(
    store: &SnapshotStore,
    staged_store: Option<&SnapshotStore>,
    reference: &SnapshotRef,
    staged_snaps_dir: &Path,
    ruleset: &Ruleset,
    dry_run: bool,
) -> Result<SnapshotWorkerOut, String> {
    let mut snap = store
        .load_for_migrate(reference)
        .map_err(|e| format!("{}: {e}", reference.path.display()))?;
    let expected_stamp = snap
        .collected_at_ms
        .map(iso_stamp)
        .unwrap_or_else(|| "clock-unavailable".to_string());
    if reference.stamp != expected_stamp {
        return Err(format!(
            "{}: filename stamp {:?} disagrees with body clock {:?}",
            reference.path.display(),
            reference.stamp,
            expected_stamp
        ));
    }

    let old_schema = snap.schema;
    let newly_withheld = scrub_snapshot_responses(&mut snap.responses, ruleset);
    for (surf, paths) in &newly_withheld {
        let slot = snap.withheld.entry(surf.clone()).or_default();
        for p in paths {
            if !slot.contains(p) {
                slot.push(p.clone());
            }
        }
        slot.sort();
    }
    // Re-derive `controller.version` after scrubbing `responses` so omitting
    // `stat_sysinfo[*].version` removes it from headers and `index.json` too.
    snap.controller.version = crate::fields::controller_version(&snap.responses);
    snap.schema = SCHEMA;
    let proj = config_projection(&snap.responses, ruleset);
    snap.drift_hash = drift_hash(&proj);
    snap.drift_basis = drift_basis(ruleset);

    let bytes =
        serde_json::to_vec(&snap).map_err(|e| format!("serializing {}: {e}", reference.stamp))?;
    if bytes.len() > MAX_SNAPSHOT_DECOMPRESSED_BYTES {
        return Err(format!(
            "{}: migrated payload size ({} bytes) exceeds limit of {MAX_SNAPSHOT_DECOMPRESSED_BYTES} bytes",
            reference.stamp,
            bytes.len()
        ));
    }
    let integrity_hash = hex_sha256_prefix12(&bytes);
    let final_name = format!("{}-{integrity_hash}.json.zst", reference.stamp);
    let rewritten = old_schema != SCHEMA || integrity_hash != reference.integrity_hash;
    let new_ref = SnapshotRef {
        path: staged_snaps_dir.join(&final_name),
        stamp: reference.stamp.clone(),
        integrity_hash,
    };

    if !dry_run {
        let payload = if rewritten {
            zstd::encode_all(bytes.as_slice(), 0)
                .map_err(|e| format!("compressing {final_name}: {e}"))?
        } else {
            fs::read(&reference.path)
                .map_err(|e| format!("reading {}: {e}", reference.path.display()))?
        };
        let nonce = next_tmp_nonce();
        let tmp = staged_snaps_dir.join(format!(
            ".tmp-mig-{}-{nonce}-{}",
            std::process::id(),
            new_ref.integrity_hash
        ));
        write_atomic_fsync(&tmp, &new_ref.path, staged_snaps_dir, &payload)
            .map_err(|e| format!("writing {final_name}: {e}"))?;

        // Verify the staged artifact on disk through the normal `SCHEMA = 6`
        // reader before swapping (decompress + SHA-256 integrity + full parse).
        if let Some(verifier) = staged_store {
            verifier
                .load(&new_ref)
                .map_err(|e| format!("verifying staged {final_name}: {e}"))?;
        }
    }

    let meta = SnapshotMeta::from_snapshot(&new_ref, &snap);
    Ok(SnapshotWorkerOut {
        meta,
        rewritten,
        withheld: snap.withheld,
    })
}

/// Process raw byte-delimited JSONL lines so a crash mid-UTF-8-codepoint
/// replaces the torn line with [`CORRUPT_LINE_SENTINEL`] (preserving the exact
/// anomaly count per Rule 3a) rather than aborting the whole store purge.
fn scrub_stream_bytes(
    default_surface: &str,
    raw_bytes: &[u8],
    ruleset: &Ruleset,
) -> Result<(String, usize, usize, bool), String> {
    let mut out = String::with_capacity(raw_bytes.len());
    let mut records_total = 0usize;
    let mut records_scrubbed = 0usize;
    let mut changed = false;

    for raw_line in raw_bytes.split(|&b| b == b'\n') {
        let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if raw_line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(raw_line) else {
            changed = true;
            out.push_str(CORRUPT_LINE_SENTINEL);
            out.push('\n');
            continue;
        };
        let trimmed = line_str.trim();
        match serde_json::from_str::<StreamLine>(trimmed) {
            Ok(StreamLine::Event {
                surface,
                synced_at_ms,
                id,
                ts_ms,
                mut record,
            }) => {
                if has_secret_content(&id)
                    || record
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(has_secret_content)
                    || record
                        .get("_id")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(has_secret_content)
                {
                    return Err(
                        "event stream contains a secret-shaped event `id`; refusing to copy into header"
                            .to_string(),
                    );
                }
                records_total += 1;
                let eff_surface = if surface.is_empty() {
                    default_surface
                } else {
                    surface.as_str()
                };
                let hits = scrub_event_record_for_surface(eff_surface, &mut record, ruleset);
                if hits > 0 {
                    records_scrubbed += 1;
                    changed = true;
                }
                let rewritten = serde_json::to_string(&StreamLine::Event {
                    surface,
                    synced_at_ms,
                    id,
                    ts_ms,
                    record,
                })
                .map_err(|e| format!("serializing event line: {e}"))?;
                if rewritten != trimmed {
                    changed = true;
                }
                out.push_str(&rewritten);
                out.push('\n');
            }
            Ok(gap @ StreamLine::Gap { .. }) => {
                let rewritten = serde_json::to_string(&gap)
                    .map_err(|e| format!("serializing gap line: {e}"))?;
                out.push_str(&rewritten);
                out.push('\n');
            }
            Err(_) => {
                if trimmed != CORRUPT_LINE_SENTINEL {
                    changed = true;
                }
                out.push_str(CORRUPT_LINE_SENTINEL);
                out.push('\n');
            }
        }
    }

    Ok((out, records_total, records_scrubbed, changed))
}

fn stage_events(
    events_dir: &Path,
    staged_events_dir: &Path,
    ruleset: &Ruleset,
    dry_run: bool,
    summary: &mut StagedSummary,
) -> Result<(), String> {
    if !dry_run {
        ensure_private_dir(staged_events_dir)
            .map_err(|e| format!("creating {}: {e}", staged_events_dir.display()))?;
    }

    for entry in
        fs::read_dir(events_dir).map_err(|e| format!("reading {}: {e}", events_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("reading {}: {e}", events_dir.display()))?;
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        if name.starts_with(".tmp-") {
            summary.temp_files_cleaned += 1;
            continue;
        }
        match name.as_ref() {
            "all.jsonl" | "cursor.json" => {
                let _ = expect_file_or_absent(&entry.path())?;
            }
            "archive" | "backfill" => {
                let _ = expect_dir_or_absent(&entry.path())?;
            }
            other => {
                return Err(format!(
                    "refusing to migrate over unrecognized entry {other:?} in {}",
                    events_dir.display()
                ));
            }
        }
    }

    // 1. `events/all.jsonl`
    let feed_path = events_dir.join("all.jsonl");
    if expect_file_or_absent(&feed_path)? {
        let raw =
            fs::read(&feed_path).map_err(|e| format!("reading {}: {e}", feed_path.display()))?;
        let (scrubbed, total, hit_records, _) =
            scrub_stream_bytes("system_log_all", &raw, ruleset)?;
        summary.event_records_total += total;
        summary.event_records_scrubbed += hit_records;
        if !dry_run {
            let nonce = next_tmp_nonce();
            let tmp = staged_events_dir.join(format!(".tmp-all-{}-{nonce}", std::process::id()));
            write_atomic_fsync(
                &tmp,
                &staged_events_dir.join("all.jsonl"),
                staged_events_dir,
                scrubbed.as_bytes(),
            )
            .map_err(|e| format!("writing staged all.jsonl: {e}"))?;
        }
    }

    // 2. `events/cursor.json` (validate well-formed JSON and secret-free IDs before copying)
    let cursor_path = events_dir.join("cursor.json");
    if expect_file_or_absent(&cursor_path)? {
        let bytes = fs::read(&cursor_path)
            .map_err(|e| format!("reading {}: {e}", cursor_path.display()))?;
        let cur: Cursor = serde_json::from_slice(&bytes)
            .map_err(|e| format!("corrupt {}: {e}", cursor_path.display()))?;
        if cur
            .ids_at_high_water
            .iter()
            .any(|id| has_secret_content(id))
        {
            return Err(format!(
                "{}: high-water cursor contains secret-shaped event id",
                cursor_path.display()
            ));
        }
        if !dry_run {
            let nonce = next_tmp_nonce();
            let tmp = staged_events_dir.join(format!(".tmp-cursor-{}-{nonce}", std::process::id()));
            write_atomic_fsync(
                &tmp,
                &staged_events_dir.join("cursor.json"),
                staged_events_dir,
                &bytes,
            )
            .map_err(|e| format!("writing staged cursor.json: {e}"))?;
        }
    }

    // 3. `events/archive/*.jsonl.zst`
    let archive_dir = events_dir.join("archive");
    if archive_dir.is_dir() {
        let listing = list_event_archives(events_dir).map_err(|e| e.to_string())?;
        for anomaly in &listing.anomalies {
            match anomaly.kind {
                AnomalyKind::TornWriteTemp => summary.temp_files_cleaned += 1,
                AnomalyKind::Unrecognized => {
                    return Err(format!(
                        "refusing to migrate over unrecognized archive {} ({})",
                        anomaly.path.display(),
                        anomaly.reason
                    ));
                }
            }
        }
        summary.archives_total = listing.archives.len();
        let staged_archive_dir = staged_events_dir.join("archive");
        if !dry_run {
            ensure_private_dir(&staged_archive_dir)
                .map_err(|e| format!("creating {}: {e}", staged_archive_dir.display()))?;
        }
        for arch in &listing.archives {
            verify_event_archive(arch).map_err(|e| e.to_string())?;
            let decompressed = decompress_archive(&arch.path).map_err(|e| e.to_string())?;
            let (scrubbed, total, hit_records, changed) =
                scrub_stream_bytes("system_log_all", &decompressed, ruleset)?;
            summary.event_records_total += total;
            summary.event_records_scrubbed += hit_records;
            if changed {
                summary.archives_rewritten += 1;
            }
            if !dry_run {
                let file_name = arch
                    .path
                    .file_name()
                    .ok_or_else(|| format!("archive {} has no file name", arch.path.display()))?;
                let dest = staged_archive_dir.join(file_name);
                let payload = if changed {
                    zstd::encode_all(scrubbed.as_bytes(), 0)
                        .map_err(|e| format!("compressing {}: {e}", dest.display()))?
                } else {
                    fs::read(&arch.path)
                        .map_err(|e| format!("reading {}: {e}", arch.path.display()))?
                };
                let nonce = next_tmp_nonce();
                let tmp =
                    staged_archive_dir.join(format!(".tmp-arch-{}-{nonce}", std::process::id()));
                write_atomic_fsync(&tmp, &dest, &staged_archive_dir, &payload)
                    .map_err(|e| format!("writing {}: {e}", dest.display()))?;
                verify_event_archive(&EventArchiveRef {
                    path: dest,
                    year: arch.year,
                    month: arch.month,
                    month_label: arch.month_label.clone(),
                    start_ms: arch.start_ms,
                    end_exclusive_ms: arch.end_exclusive_ms,
                })
                .map_err(|e| e.to_string())?;
            }
        }
    }

    // 4. `events/backfill/*`
    let backfill_dir = events_dir.join("backfill");
    if backfill_dir.is_dir() {
        let staged_backfill_dir = staged_events_dir.join("backfill");
        if !dry_run {
            ensure_private_dir(&staged_backfill_dir)
                .map_err(|e| format!("creating {}: {e}", staged_backfill_dir.display()))?;
        }
        let mut entries: Vec<_> = fs::read_dir(&backfill_dir)
            .map_err(|e| format!("reading {}: {e}", backfill_dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("reading {}: {e}", backfill_dir.display()))?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let path = entry.path();
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if name.starts_with(".tmp-") {
                summary.temp_files_cleaned += 1;
                continue;
            }
            if let Some(stem) = name.strip_suffix(".jsonl")
                && expect_file_or_absent(&path)?
            {
                let raw =
                    fs::read(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
                let (scrubbed, total, hit_records, _) = scrub_stream_bytes(stem, &raw, ruleset)?;
                summary.event_records_total += total;
                summary.event_records_scrubbed += hit_records;
                if !dry_run {
                    let nonce = next_tmp_nonce();
                    let tmp =
                        staged_backfill_dir.join(format!(".tmp-bf-{}-{nonce}", std::process::id()));
                    write_atomic_fsync(
                        &tmp,
                        &staged_backfill_dir.join(name.as_ref()),
                        &staged_backfill_dir,
                        scrubbed.as_bytes(),
                    )
                    .map_err(|e| format!("writing staged {name}: {e}"))?;
                }
            } else if name.ends_with(".synced.json") && expect_file_or_absent(&path)? {
                let bytes =
                    fs::read(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
                let val: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("corrupt {}: {e}", path.display()))?;
                if val
                    .get("ids_at_high_water")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .any(has_secret_content)
                {
                    return Err(format!(
                        "{}: sidecar cursor contains secret-shaped event id",
                        path.display()
                    ));
                }
                if !dry_run {
                    let nonce = next_tmp_nonce();
                    let tmp = staged_backfill_dir
                        .join(format!(".tmp-sync-{}-{nonce}", std::process::id()));
                    write_atomic_fsync(
                        &tmp,
                        &staged_backfill_dir.join(name.as_ref()),
                        &staged_backfill_dir,
                        &bytes,
                    )
                    .map_err(|e| format!("writing staged {name}: {e}"))?;
                }
            } else {
                return Err(format!(
                    "refusing to migrate over unrecognized backfill entry {}",
                    path.display()
                ));
            }
        }
    }

    Ok(())
}

fn stage_collector_runs(
    runs_path: &Path,
    staged_runs_path: &Path,
    dry_run: bool,
    summary: &mut StagedSummary,
) -> Result<(), String> {
    let raw = fs::read(runs_path).map_err(|e| format!("reading {}: {e}", runs_path.display()))?;
    let mut out = String::new();
    for raw_line in raw.split(|&b| b == b'\n') {
        let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if raw_line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(raw_line) else {
            summary.collector_runs_scrubbed += 1;
            out.push_str(CORRUPT_LINE_SENTINEL);
            out.push('\n');
            continue;
        };
        let trimmed = line_str.trim();
        match serde_json::from_str::<CollectorRun>(trimmed) {
            Ok(mut rec) => {
                if let Some(err) = rec.error.as_deref()
                    && let Some(redacted) = scrub_free_text(err)
                {
                    rec.error = Some(redacted);
                    summary.collector_runs_scrubbed += 1;
                }
                let serialized = serde_json::to_string(&rec)
                    .map_err(|e| format!("serializing collector run: {e}"))?;
                out.push_str(&serialized);
                out.push('\n');
            }
            Err(_) => {
                if trimmed != CORRUPT_LINE_SENTINEL {
                    summary.collector_runs_scrubbed += 1;
                }
                out.push_str(CORRUPT_LINE_SENTINEL);
                out.push('\n');
            }
        }
    }

    if !dry_run {
        let parent = staged_runs_path
            .parent()
            .ok_or_else(|| "staged runs path missing parent".to_string())?;
        let nonce = next_tmp_nonce();
        let tmp = parent.join(format!(".tmp-runs-{}-{nonce}", std::process::id()));
        write_atomic_fsync(&tmp, staged_runs_path, parent, out.as_bytes())
            .map_err(|e| format!("writing {}: {e}", staged_runs_path.display()))?;
        set_private_file_perms(staged_runs_path)
            .map_err(|e| format!("setting perms on {}: {e}", staged_runs_path.display()))?;
    }
    Ok(())
}

fn commit_staged_site(
    site_dir: &Path,
    staging_root: &Path,
    staging_site_dir: &Path,
    staged: &StagedSummary,
    ruleset: &Ruleset,
) -> Result<usize, String> {
    // Clean stale root-level `.tmp-*` files strictly before cutover.
    let mut root_cleaned = 0usize;
    for entry in
        fs::read_dir(site_dir).map_err(|e| format!("reading {}: {e}", site_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("reading {}: {e}", site_dir.display()))?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(".tmp-") {
            remove_path_strict(&entry.path())?;
            root_cleaned += 1;
        }
    }

    let swapping = site_dir.join(MIGRATE_SWAPPING_MARKER);
    let cleaning = site_dir.join(MIGRATE_CLEANING_MARKER);
    let live_stamp = site_dir.join(STORE_STAMP_FILENAME);
    let prev_stamp = site_dir.join(PREV_STORE_STAMP_BACKUP);

    // Record explicit pre-swap `store.json` state (`present: true|false`) so
    // Phase A recovery is restart-safe even if interrupted mid-restore.
    let prev_rec = if live_stamp.exists() {
        let prev_bytes =
            fs::read(&live_stamp).map_err(|e| format!("reading {}: {e}", live_stamp.display()))?;
        PrevStampRecord {
            present: true,
            bytes: prev_bytes,
        }
    } else {
        PrevStampRecord {
            present: false,
            bytes: Vec::new(),
        }
    };
    let prev_rec_bytes = serde_json::to_vec(&prev_rec)
        .map_err(|e| format!("serializing {}: {e}", prev_stamp.display()))?;
    let nonce = next_tmp_nonce();
    let tmp = site_dir.join(format!(".tmp-prev-store-{}-{nonce}", std::process::id()));
    write_atomic_fsync(&tmp, &prev_stamp, site_dir, &prev_rec_bytes)
        .map_err(|e| format!("saving {}: {e}", prev_stamp.display()))?;

    // Phase A marker: `.migrate-bak` is authoritative until `store.json` commits.
    let nonce = next_tmp_nonce();
    let tmp_swap = site_dir.join(format!(".tmp-swap-marker-{}-{nonce}", std::process::id()));
    write_atomic_fsync(&tmp_swap, &swapping, site_dir, b"swapping\n")
        .map_err(|e| format!("writing {}: {e}", swapping.display()))?;

    let mut swapped: Vec<(&'static str, bool)> = Vec::new();
    let targets = [
        ("snapshots", staged.has_snapshots_dir),
        ("events", staged.has_events_dir),
        (COLLECTOR_RUNS_FILE, staged.has_collector_runs),
    ];

    for (name, present) in targets {
        if !present {
            continue;
        }
        let live = site_dir.join(name);
        let bak = site_dir.join(format!("{name}.migrate-bak"));
        let staged_item = staging_site_dir.join(name);
        let had_live = live.exists();
        if had_live && let Err(e) = fs::rename(&live, &bak) {
            rollback_swapped(
                site_dir,
                &swapped,
                &prev_rec,
                &prev_stamp,
                &live_stamp,
                &swapping,
            );
            return Err(format!("moving {} to backup: {e}", live.display()));
        }
        if let Err(e) = fs::rename(&staged_item, &live) {
            let mut rb_ok = true;
            if had_live && fs::rename(&bak, &live).is_err() {
                rb_ok = false;
            }
            if rb_ok {
                rollback_swapped(
                    site_dir,
                    &swapped,
                    &prev_rec,
                    &prev_stamp,
                    &live_stamp,
                    &swapping,
                );
            }
            return Err(format!("activating staged {name}: {e}"));
        }
        swapped.push((name, had_live));
    }

    // Commit `store.json`.
    if let Err(e) = write_store_stamp(
        site_dir,
        &StoreStamp {
            schema: SCHEMA,
            scrub_fingerprint: ruleset.scrub_fingerprint().to_string(),
        },
    ) {
        rollback_swapped(
            site_dir,
            &swapped,
            &prev_rec,
            &prev_stamp,
            &live_stamp,
            &swapping,
        );
        return Err(format!("writing store.json: {e}"));
    }

    // Phase B transition: `store.json` and all staged targets are committed;
    // atomically flip `.migrate-swapping` -> `.migrate-cleaning` and fsync
    // `site_dir` BEFORE deleting any `.migrate-bak` backup!
    fs::rename(&swapping, &cleaning)
        .map_err(|e| format!("advancing swap marker to cleaning: {e}"))?;
    fsync_dir_if_unix(site_dir)?;

    for (name, had_live) in &swapped {
        if *had_live {
            let bak = site_dir.join(format!("{name}.migrate-bak"));
            remove_path_strict(&bak)?;
        }
    }
    remove_path_strict(&prev_stamp)?;
    remove_path_strict(staging_root)?;
    remove_path_strict(&cleaning)?;
    fsync_dir_if_unix(site_dir)?;

    Ok(root_cleaned)
}

/// Best-effort rollback on mid-swap error: removes Phase A markers ONLY when
/// every swapped target and `store.json` restored without error; otherwise
/// leaves `swapping` and `prev_stamp` intact for next-run Phase A recovery.
fn rollback_swapped(
    site_dir: &Path,
    swapped: &[(&'static str, bool)],
    prev_rec: &PrevStampRecord,
    prev_stamp: &Path,
    live_stamp: &Path,
    swapping: &Path,
) {
    let mut all_ok = true;
    for &(name, had_live) in swapped.iter().rev() {
        let live = site_dir.join(name);
        let bak = site_dir.join(format!("{name}.migrate-bak"));
        if had_live && !bak.exists() {
            all_ok = false;
            continue;
        }
        if remove_path_strict(&live).is_err() {
            all_ok = false;
            continue;
        }
        if had_live && fs::rename(&bak, &live).is_err() {
            all_ok = false;
        }
    }
    if prev_rec.present {
        let nonce = next_tmp_nonce();
        let tmp = site_dir.join(format!(".tmp-rb-store-{}-{nonce}", std::process::id()));
        if write_atomic_fsync(&tmp, live_stamp, site_dir, &prev_rec.bytes).is_err() {
            all_ok = false;
        }
    } else if remove_path_strict(live_stamp).is_err() {
        all_ok = false;
    }
    if all_ok {
        let _ = remove_path_strict(swapping);
        let _ = remove_path_strict(prev_stamp);
        let _ = fsync_dir_if_unix(site_dir);
    }
}
