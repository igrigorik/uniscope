//! Shared read-only snapshot corpus loader for the local reader verbs.
//!
//! All six read verbs (`check`, `diff`, `history`, `series`, `predict`, `grade`)
//! inspect the same site snapshot directory. Opening it through
//! `SnapshotStore::open_readonly` guarantees that inspecting an empty or
//! incomplete site directory never creates `snapshots/` on disk, and sorting
//! once by the authoritative body clock keeps every verb on the same timeline.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use uniscope::log::{Anomaly, Snapshot, SnapshotRef, SnapshotStore, StoreError};

use super::Progress;

/// Maximum worker threads used for parallel snapshot decompression, hashing,
/// and JSON parsing. Capped so large logs saturate CPU cores without
/// multiplying peak decompressed buffer memory on high-core hosts.
const MAX_LOAD_WORKERS: usize = 8;

/// Verify `refs` in parallel using scoped worker threads, dropping each parsed
/// `Snapshot` immediately inside its worker so verifying hundreds of snapshots
/// during `prune` never holds parsed JSON trees in memory.
pub(crate) fn verify_many(
    store: &SnapshotStore,
    refs: Vec<SnapshotRef>,
    progress: &Progress,
) -> Vec<(SnapshotRef, bool)> {
    let total = refs.len();
    if total == 0 {
        return Vec::new();
    }
    if total == 1 {
        let mut iter = refs.into_iter();
        let reference = iter.next().expect("checked total == 1");
        let ok = store.load(&reference).is_ok();
        return vec![(reference, ok)];
    }

    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_LOAD_WORKERS)
        .min(total);
    let next_idx = AtomicUsize::new(0);
    let done_count = AtomicUsize::new(0);
    progress.set_total(total);

    let mut slots: Vec<Option<bool>> = vec![None; total];

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let i = next_idx.fetch_add(1, AtomicOrdering::Relaxed);
                        let Some(reference) = refs.get(i) else { break };
                        let ok = store.load(reference).is_ok();
                        let done = done_count.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                        progress.update(done);
                        local.push((i, ok));
                    }
                    local
                })
            })
            .collect();

        for handle in handles {
            for (i, ok) in handle.join().expect("snapshot verifier worker panicked") {
                slots[i] = Some(ok);
            }
        }
    });

    refs.into_iter()
        .zip(slots)
        .map(|(r, ok)| (r, ok.expect("every snapshot slot was populated")))
        .collect()
}

/// Parse a snapshot filename's UTC second stamp (`YYYY-MM-DDTHH-MM-SSZ`) into
/// Unix epoch seconds. Returns `None` for `"clock-unavailable"` or any
/// non-standard stamp so callers always fall back to reading the artifact body.
fn parse_iso_stamp_secs(stamp: &str) -> Option<u64> {
    let b = stamp.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b'-'
        || b[16] != b'-'
        || b[19] != b'Z'
    {
        return None;
    }
    let y: i64 = stamp[0..4].parse().ok()?;
    let m: u32 = stamp[5..7].parse().ok()?;
    let d: u32 = stamp[8..10].parse().ok()?;
    let hh: u64 = stamp[11..13].parse().ok()?;
    let mm: u64 = stamp[14..16].parse().ok()?;
    let ss: u64 = stamp[17..19].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh >= 24 || mm >= 60 || ss >= 60 {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse (`days_from_civil`), valid for
    // proleptic Gregorian dates >= 1970-01-01.
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = (y_adj - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hh * 3_600 + mm * 60 + ss)?;
    // Verify round-trip against canonical formatting (rejects Feb 30, etc.).
    if uniscope::log::iso_stamp(secs.checked_mul(1000)?) != stamp {
        return None;
    }
    Some(secs)
}

/// Body-clock ordering for loaded snapshots.
///
/// Artifact filenames have second precision, so their hash suffix decides
/// filename order for snapshots taken in the same second. The body clock is
/// authoritative; `None` (clockless) sorts before `Some(_)`.
pub(crate) fn compare_loaded_snapshots(
    (a_ref, a): &(SnapshotRef, Snapshot),
    (b_ref, b): &(SnapshotRef, Snapshot),
) -> Ordering {
    a.collected_at_ms
        .cmp(&b.collected_at_ms)
        .then_with(|| a_ref.stamp.cmp(&b_ref.stamp))
        .then_with(|| a_ref.integrity_hash.cmp(&b_ref.integrity_hash))
}

/// Entry point for bounded streaming and newest-snapshot reads over a site's
/// snapshot store without mutating the filesystem or retaining full log trees.
pub(crate) struct SnapshotCorpus;

/// Summary returned after streaming one site's snapshot store in bounded
/// chronological batches.
pub(crate) struct StreamSummary {
    pub total_loaded: usize,
    pub unreadable: Vec<(SnapshotRef, StoreError)>,
    pub anomalies: Vec<Anomaly>,
    pub excluded_before_since: usize,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SnapshotSortKey {
    collected_at_ms: Option<u64>,
    stamp: String,
    integrity_hash: String,
}

/// The result of loading ONLY the newest snapshot from one site's store.
pub(crate) struct NewestSnapshot {
    pub latest: Option<(SnapshotRef, Snapshot)>,
    pub anomalies: Vec<Anomaly>,
    pub total_listed: usize,
}

impl SnapshotCorpus {
    /// Load ONLY the newest snapshot directly via filename UTC second stamps
    /// (O(1) decompression regardless of log size or `index.json` presence),
    /// resolving same-second ties from disk so authoritative body clocks govern
    /// selection.
    ///
    /// Returns `Err` if the newest snapshot (or any same-second tie candidate
    /// at the newest position) is unreadable.
    pub(crate) fn load_newest(data_dir: &Path, site: &str) -> Result<NewestSnapshot, StoreError> {
        let site_dir = data_dir.join("sites").join(site);
        let _lock = uniscope::log::SiteLock::acquire_shared_if_exists(&site_dir)
            .map_err(|e| StoreError::Io(format!("acquiring shared site lock: {e}")))?;
        let store = SnapshotStore::open_readonly(data_dir, site)?;
        let listing = store.list()?;
        let total_listed = listing.snapshots.len();
        if listing.snapshots.is_empty() {
            return Ok(NewestSnapshot {
                latest: None,
                anomalies: listing.anomalies,
                total_listed: 0,
            });
        }

        let mut max_sec: Option<u64> = None;
        for r in &listing.snapshots {
            if let Some(sec) = parse_iso_stamp_secs(&r.stamp) {
                max_sec = Some(max_sec.map_or(sec, |prev| prev.max(sec)));
            }
        }

        let candidates: Vec<SnapshotRef> = match max_sec {
            Some(sec) => listing
                .snapshots
                .into_iter()
                .filter(|r| parse_iso_stamp_secs(&r.stamp) == Some(sec))
                .collect(),
            None => listing.snapshots,
        };

        let mut loaded = Vec::with_capacity(candidates.len());
        for r in candidates {
            let snap = store.load(&r)?;
            loaded.push((r, snap));
        }
        loaded.sort_by(compare_loaded_snapshots);
        Ok(NewestSnapshot {
            latest: loaded.pop(),
            anomalies: listing.anomalies,
            total_listed,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stream_mapped_since_with_progress<T, Keep, MapSnap, OnBatch>(
        data_dir: &Path,
        site: &str,
        since_ms: Option<u64>,
        full_newest: bool,
        keep_response: &Keep,
        progress: &Progress,
        map_snap: &MapSnap,
        mut on_batch: OnBatch,
    ) -> Result<StreamSummary, StoreError>
    where
        T: Send,
        Keep: Fn(&str) -> bool + Sync,
        MapSnap: Fn(SnapshotRef, Snapshot, bool) -> T + Sync,
        OnBatch: FnMut(Vec<T>),
    {
        let site_dir = data_dir.join("sites").join(site);
        let _lock = uniscope::log::SiteLock::acquire_shared_if_exists(&site_dir)
            .map_err(|e| StoreError::Io(format!("acquiring shared site lock: {e}")))?;
        let store = SnapshotStore::open_readonly(data_dir, site)?;
        let listing = store.list()?;

        // Sort candidate refs by filename UTC second (None = clockless first),
        // matching `compare_loaded_snapshots` coarse order.
        let mut refs_with_sec: Vec<(SnapshotRef, Option<u64>)> = listing
            .snapshots
            .into_iter()
            .map(|r| {
                let sec = parse_iso_stamp_secs(&r.stamp);
                (r, sec)
            })
            .collect();
        refs_with_sec.sort_by(|(ar, a_sec), (br, b_sec)| {
            a_sec
                .cmp(b_sec)
                .then_with(|| ar.stamp.cmp(&br.stamp))
                .then_with(|| ar.integrity_hash.cmp(&br.integrity_hash))
        });

        let mut disk_cache: HashMap<PathBuf, Result<Snapshot, StoreError>> = HashMap::new();
        let mut anchor_ms: Option<u64> = None;
        let mut newest_path: Option<PathBuf> = None;

        // Walk distinct filename-second groups from newest to oldest when we
        // need `--since`'s authoritative anchor clock and/or a guaranteed full
        // load of the newest readable snapshot.
        if since_ms.is_some() || full_newest {
            let mut idx = refs_with_sec.len();
            while idx > 0 {
                let sec = refs_with_sec[idx - 1].1;
                if !full_newest && sec.is_none() {
                    break;
                }
                let mut group_start = idx - 1;
                while group_start > 0 && refs_with_sec[group_start - 1].1 == sec {
                    group_start -= 1;
                }
                let mut group_max_ms: Option<u64> = None;
                let mut group_best: Option<(SnapshotSortKey, PathBuf)> = None;
                for (r, _) in &refs_with_sec[group_start..idx] {
                    let res = store.load(r);
                    if let Ok(ref snap) = res {
                        if let Some(ms) = snap.collected_at_ms {
                            group_max_ms = Some(group_max_ms.map_or(ms, |prev| prev.max(ms)));
                        }
                        let key = SnapshotSortKey {
                            collected_at_ms: snap.collected_at_ms,
                            stamp: r.stamp.clone(),
                            integrity_hash: r.integrity_hash.clone(),
                        };
                        if group_best
                            .as_ref()
                            .is_none_or(|(best_key, _)| key > *best_key)
                        {
                            group_best = Some((key, r.path.clone()));
                        }
                    }
                    disk_cache.insert(r.path.clone(), res);
                }
                if anchor_ms.is_none() && group_max_ms.is_some() {
                    anchor_ms = group_max_ms;
                }
                if newest_path.is_none()
                    && let Some((_, best_path)) = group_best
                {
                    newest_path = Some(best_path);
                }
                // Stop once every required resolution (`anchor_ms` for `--since`,
                // `newest_path` for `full_newest`) has succeeded.
                let anchor_done = since_ms.is_none() || anchor_ms.is_some() || sec.is_none();
                let newest_done = !full_newest || newest_path.is_some();
                if anchor_done && newest_done {
                    break;
                }
                idx = group_start;
            }
        }

        let cutoff_ms = since_ms.and_then(|dur| anchor_ms.map(|a| a.saturating_sub(dur)));
        let cutoff_sec = cutoff_ms.map(|ms| ms / 1000);

        let mut unreadable = Vec::new();
        let mut excluded_before_since = 0usize;

        // Partition surviving refs into contiguous UTC-second groups so no
        // same-second tie is ever split across two batches.
        let mut sec_groups: Vec<Vec<SnapshotRef>> = Vec::new();
        let mut cur_sec: Option<Option<u64>> = None;
        for (reference, stamp_sec) in refs_with_sec {
            if let (Some(c_sec), Some(sec)) = (cutoff_sec, stamp_sec)
                && sec < c_sec
            {
                if let Some(Err(err)) = disk_cache.remove(&reference.path) {
                    unreadable.push((reference, err));
                } else {
                    excluded_before_since += 1;
                }
                continue;
            }
            if cur_sec == Some(stamp_sec) {
                sec_groups
                    .last_mut()
                    .expect("current second group exists")
                    .push(reference);
            } else {
                cur_sec = Some(stamp_sec);
                sec_groups.push(vec![reference]);
            }
        }

        // Pack whole second groups into batches of ~MAX_LOAD_WORKERS snapshots.
        let mut batches: Vec<Vec<SnapshotRef>> = Vec::new();
        let mut current_batch: Vec<SnapshotRef> = Vec::new();
        for group in sec_groups {
            if !current_batch.is_empty() && current_batch.len() + group.len() > MAX_LOAD_WORKERS {
                batches.push(std::mem::take(&mut current_batch));
            }
            current_batch.extend(group);
        }
        if !current_batch.is_empty() {
            batches.push(current_batch);
        }

        let total_candidates: usize = batches.iter().map(Vec::len).sum();
        let done_count = AtomicUsize::new(0);
        if total_candidates > 1 {
            progress.set_total(total_candidates);
        }

        enum WorkerItem<T> {
            Loaded(SnapshotSortKey, T),
            Excluded,
            Unreadable(SnapshotRef, StoreError),
        }

        let mut total_loaded = 0usize;
        let newest_path_ref = newest_path.as_deref();

        for batch_refs in batches {
            type BatchEntry = (SnapshotRef, Option<Result<Snapshot, StoreError>>);
            // Pull any pre-loaded full snapshots for this batch out of
            // `disk_cache` before spawning workers.
            let batch_items: Vec<BatchEntry> = batch_refs
                .into_iter()
                .map(|r| {
                    let cached = disk_cache.remove(&r.path);
                    (r, cached)
                })
                .collect();

            let batch_len = batch_items.len();
            let workers = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1)
                .min(MAX_LOAD_WORKERS)
                .min(batch_len.max(1));

            let mut slots: Vec<Option<WorkerItem<T>>> = (0..batch_len).map(|_| None).collect();

            let process_one = |reference: SnapshotRef,
                               cached: Option<Result<Snapshot, StoreError>>|
             -> WorkerItem<T> {
                let is_newest = newest_path_ref == Some(reference.path.as_path());
                let res = match cached {
                    Some(Ok(mut snap)) => {
                        if !is_newest {
                            snap.responses.retain(|k, _| keep_response(k));
                        }
                        Ok(snap)
                    }
                    Some(Err(err)) => Err(err),
                    None if is_newest => store.load(&reference),
                    None => store.load_filtered(&reference, keep_response),
                };
                let done = done_count.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                if total_candidates > 1 {
                    progress.update(done);
                }
                match res {
                    Ok(snap) => {
                        if let (Some(c_ms), Some(actual_ms)) = (cutoff_ms, snap.collected_at_ms)
                            && actual_ms < c_ms
                        {
                            return WorkerItem::Excluded;
                        }
                        let sort_key = SnapshotSortKey {
                            collected_at_ms: snap.collected_at_ms,
                            stamp: reference.stamp.clone(),
                            integrity_hash: reference.integrity_hash.clone(),
                        };
                        let mapped = map_snap(reference, snap, is_newest);
                        WorkerItem::Loaded(sort_key, mapped)
                    }
                    Err(err) => WorkerItem::Unreadable(reference, err),
                }
            };

            if workers <= 1 {
                for (i, (reference, cached)) in batch_items.into_iter().enumerate() {
                    slots[i] = Some(process_one(reference, cached));
                }
            } else {
                let next_idx = AtomicUsize::new(0);
                // Move items into mutex-guarded cells indexed by atomic counter.
                let opt_items: Vec<std::sync::Mutex<Option<BatchEntry>>> = batch_items
                    .into_iter()
                    .map(|item| std::sync::Mutex::new(Some(item)))
                    .collect();
                let opt_slice = &opt_items;
                std::thread::scope(|scope| {
                    let handles: Vec<_> = (0..workers)
                        .map(|_| {
                            scope.spawn(|| {
                                let mut local = Vec::new();
                                loop {
                                    let i = next_idx.fetch_add(1, AtomicOrdering::Relaxed);
                                    let Some(cell) = opt_slice.get(i) else { break };
                                    let (reference, cached) = cell
                                        .lock()
                                        .expect("batch cell lock poisoned")
                                        .take()
                                        .expect("each index claimed once");
                                    local.push((i, process_one(reference, cached)));
                                }
                                local
                            })
                        })
                        .collect();
                    for handle in handles {
                        for (i, item) in handle.join().expect("snapshot stream worker panicked") {
                            slots[i] = Some(item);
                        }
                    }
                });
            }

            let mut loaded_batch: Vec<(SnapshotSortKey, T)> = Vec::with_capacity(batch_len);
            for slot in slots {
                match slot.expect("every batch slot populated") {
                    WorkerItem::Loaded(key, item) => loaded_batch.push((key, item)),
                    WorkerItem::Excluded => excluded_before_since += 1,
                    WorkerItem::Unreadable(r, e) => unreadable.push((r, e)),
                }
            }
            loaded_batch.sort_by(|(ka, _), (kb, _)| ka.cmp(kb));
            total_loaded += loaded_batch.len();
            if !loaded_batch.is_empty() {
                on_batch(loaded_batch.into_iter().map(|(_, item)| item).collect());
            }
        }

        // Preserve deterministic filename order on `unreadable` (mirroring `load_many`).
        unreadable.sort_by(|(a, _), (b, _)| a.path.cmp(&b.path));

        Ok(StreamSummary {
            total_loaded,
            unreadable,
            anomalies: listing.anomalies,
            excluded_before_since,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use uniscope::log::{ControllerInfo, SCHEMA, config_projection, drift_basis, drift_hash};
    use uniscope::ruleset::Ruleset;

    fn write_snap(store: &SnapshotStore, ruleset: &Ruleset, at_ms: u64) -> SnapshotRef {
        let mut responses = serde_json::Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({"meta": {"rc": "ok"}, "data": []}),
        );
        let proj = config_projection(&responses, ruleset);
        let snap = Snapshot {
            schema: SCHEMA,
            collector: "test".to_string(),
            controller: ControllerInfo {
                base_url: "https://192.0.2.1".to_string(),
                site_internal_name: "default".to_string(),
                version: None,
            },
            collected_at_ms: Some(at_ms),
            duration_ms: 1,
            drift_hash: drift_hash(&proj),
            drift_basis: drift_basis(ruleset),
            withheld: std::collections::BTreeMap::new(),
            fetches: Vec::new(),
            responses,
        };
        store.append(&snap, ruleset).unwrap()
    }

    #[test]
    fn parallel_corpus_load_preserves_deterministic_order_and_unreadable_entries() {
        let dir = std::env::temp_dir().join(format!(
            "uniscope-par-corpus-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ruleset = Ruleset::embedded().unwrap();
        let store = SnapshotStore::open(&dir, "default").unwrap();

        let progress = Progress::new("loading snapshots", false);
        let stream_all = |since: Option<u64>| {
            let mut times = Vec::new();
            let summary = SnapshotCorpus::stream_mapped_since_with_progress(
                &dir,
                "default",
                since,
                false,
                &|_| true,
                &progress,
                &|_r, snap, _n| snap.collected_at_ms,
                |batch| times.extend(batch),
            )
            .unwrap();
            (summary, times)
        };

        // Empty store.
        let (empty, empty_times) = stream_all(None);
        assert!(empty_times.is_empty() && empty.unreadable.is_empty());

        // Single-snapshot fast path.
        let base = 1_780_000_000_000u64;
        write_snap(&store, &ruleset, base);
        let (_, one_times) = stream_all(None);
        assert_eq!(one_times.len(), 1);

        // Multi-snapshot parallel path (12 total, 2 corrupted in the middle).
        let mut corrupt_stamps = Vec::new();
        for i in 1..12u64 {
            let r = write_snap(&store, &ruleset, base + i * 3_600_000);
            if i == 3 || i == 8 {
                std::fs::write(&r.path, b"corrupt-zstd-bytes").unwrap();
                corrupt_stamps.push(r.stamp);
            }
        }

        let (summary, times) = stream_all(None);
        assert_eq!(summary.total_loaded, 10);
        let mut sorted = times.clone();
        sorted.sort();
        assert_eq!(
            times, sorted,
            "loaded snapshots must stay sorted by body clock"
        );

        let bad_stamps: Vec<String> = summary
            .unreadable
            .iter()
            .map(|(r, _)| r.stamp.clone())
            .collect();
        assert_eq!(
            bad_stamps, corrupt_stamps,
            "unreadable snapshots must stay in deterministic filename order"
        );

        // Verify --since exercises parallel streaming and excludes older files.
        let (recent, recent_times) = stream_all(Some(5 * 3_600_000));
        assert_eq!(recent.excluded_before_since, 6);
        assert_eq!(recent_times.len(), 5); // hours 6, 7, 9, 10, 11
        assert_eq!(recent.unreadable.len(), 1); // hour 8

        // Verify verify_many flags the exact same corrupt snapshots without holding JSON.
        let listing = store.list().unwrap();
        let verified = verify_many(&store, listing.snapshots, &progress);
        let bad_verified: Vec<String> = verified
            .into_iter()
            .filter_map(|(r, ok)| (!ok).then_some(r.stamp))
            .collect();
        assert_eq!(bad_verified, corrupt_stamps);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stream_mapped_preserves_order_ties_since_and_full_newest_fallback() {
        let dir = std::env::temp_dir().join(format!(
            "uniscope-stream-corpus-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ruleset = Ruleset::embedded().unwrap();
        let store = SnapshotStore::open(&dir, "default").unwrap();

        let write_rich = |at_ms: Option<u64>, tag: &str| {
            let mut responses = serde_json::Map::new();
            responses.insert("stat_device".into(), json!({"data": [{"tag": tag}]}));
            responses.insert("stat_rogueap".into(), json!({"data": [{"tag": tag}]}));
            let proj = config_projection(&responses, &ruleset);
            let snap = Snapshot {
                schema: SCHEMA,
                collector: "test".to_string(),
                controller: ControllerInfo {
                    base_url: "https://192.0.2.1".to_string(),
                    site_internal_name: "default".to_string(),
                    version: None,
                },
                collected_at_ms: at_ms,
                duration_ms: 1,
                drift_hash: drift_hash(&proj),
                drift_basis: drift_basis(&ruleset),
                withheld: std::collections::BTreeMap::new(),
                fetches: Vec::new(),
                responses,
            };
            store.append(&snap, &ruleset).unwrap()
        };

        let base = 1_780_000_000_000u64;
        // Clockless snapshot (must sort first).
        write_rich(None, "clockless");
        // 10 hourly snapshots + same-second millisecond tie at hour 9.
        for i in 0..9u64 {
            write_rich(Some(base + i * 3_600_000), &format!("h{i}"));
        }
        write_rich(Some(base + 9 * 3_600_000 + 800), "h9-late");
        write_rich(Some(base + 9 * 3_600_000 + 100), "h9-early");
        // Trailing corrupt newest snapshot: full_newest must fall back to h9-late!
        let corrupt_newest = write_rich(Some(base + 10 * 3_600_000), "h10-corrupt");
        std::fs::write(&corrupt_newest.path, b"corrupt").unwrap();

        let progress = Progress::new("streaming", false);
        let mut seen: Vec<(Option<u64>, bool, bool)> = Vec::new();
        let summary = SnapshotCorpus::stream_mapped_since_with_progress(
            &dir,
            "default",
            None,
            true,
            &|name| name == "stat_device",
            &progress,
            &|_r, snap, is_newest| {
                (
                    snap.collected_at_ms,
                    is_newest,
                    snap.responses.contains_key("stat_rogueap"),
                )
            },
            |batch| seen.extend(batch),
        )
        .unwrap();

        assert_eq!(summary.total_loaded, 12);
        assert_eq!(summary.unreadable.len(), 1);
        // Clockless sorts first, then strictly ascending body clock across same-second ties.
        let times: Vec<Option<u64>> = seen.iter().map(|(t, _, _)| *t).collect();
        assert_eq!(times[0], None);
        let mut sorted = times.clone();
        sorted.sort();
        assert_eq!(times, sorted);
        // ONLY the fallback newest readable snapshot (`h9-late`) is full-loaded (has stat_rogueap).
        let newest_flags: Vec<(bool, bool)> = seen.iter().map(|(_, n, r)| (*n, *r)).collect();
        assert_eq!(
            newest_flags.iter().filter(|(n, _)| *n).count(),
            1,
            "exactly one snapshot must be marked newest"
        );
        assert_eq!(
            newest_flags.last(),
            Some(&(true, true)),
            "fallback newest readable snapshot must carry full responses: {newest_flags:?}"
        );
        assert!(
            newest_flags[..newest_flags.len() - 1]
                .iter()
                .all(|&(n, r)| !n && !r),
            "older snapshots must be filtered: {newest_flags:?}"
        );

        // Sub-second `--since` boundary exclusion: anchor is `h9-late` (base + 9h + 800ms);
        // with `since = 3h`, `cutoff_ms = base + 6h + 800ms` (boundary second = base + 6h).
        // Add two snapshots in that exact boundary second straddling `cutoff_ms`:
        // `.200` (< cutoff_ms -> excluded by body clock) and `.900` (>= cutoff_ms -> kept).
        let boundary_sec_ms = base + 6 * 3_600_000;
        write_rich(Some(boundary_sec_ms + 200), "h6-before-cutoff");
        write_rich(Some(boundary_sec_ms + 900), "h6-after-cutoff");
        let mut since_times: Vec<Option<u64>> = Vec::new();
        let since_summary = SnapshotCorpus::stream_mapped_since_with_progress(
            &dir,
            "default",
            Some(3 * 3_600_000),
            true,
            &|name| name == "stat_device",
            &progress,
            &|_r, snap, _is_newest| snap.collected_at_ms,
            |batch| since_times.extend(batch),
        )
        .unwrap();
        // Excluded: h0..h5 (6 by filename second) + h6 (.000) + h6-before-cutoff (.200) = 8!
        assert_eq!(since_summary.excluded_before_since, 8);
        assert!(
            !since_times.contains(&Some(boundary_sec_ms + 200)),
            "boundary-second snapshot below cutoff_ms leaked into --since: {since_times:?}"
        );
        assert!(
            since_times.contains(&Some(boundary_sec_ms + 900)),
            "boundary-second snapshot at/above cutoff_ms was dropped: {since_times:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
