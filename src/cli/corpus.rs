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

/// What a loader keeps of each snapshot.
#[derive(Clone, Copy)]
pub(crate) enum LoadMode<'a> {
    /// Everything, parsed.
    Full,
    /// Longitudinal readers only: each snapshot is decoded into a
    /// `HistoryFrame` (kept in the store, by integrity hash) and its parsed
    /// responses dropped; the newest keeps its full responses too.
    Frames(&'a uniscope::frame::FrameStore),
    /// Only the config projection and `get_setting` (`uniscope::history::reduce_to_projection`).
    Projected(
        &'a uniscope::ruleset::Ruleset,
        &'a uniscope::history::ProjectionInterner,
    ),
}

/// Load `refs` in parallel using scoped worker threads while preserving exact
/// input order in the returned vector (so both `loaded` and `unreadable`
/// lists stay deterministic regardless of thread scheduling).
pub(crate) fn load_many(
    store: &SnapshotStore,
    refs: Vec<SnapshotRef>,
    progress: &Progress,
    mode: LoadMode<'_>,
) -> Vec<(SnapshotRef, Result<Snapshot, StoreError>)> {
    let load_one = |reference: &SnapshotRef| match mode {
        LoadMode::Full => store.load(reference),
        LoadMode::Frames(frames) => store.load_for_history(reference).map(|mut snapshot| {
            frames.insert(
                &reference.integrity_hash,
                uniscope::frame::HistoryFrame::from_responses_scoped(
                    &snapshot.responses,
                    frames.scope,
                ),
            );
            snapshot.responses = serde_json::Map::new();
            snapshot
        }),
        LoadMode::Projected(ruleset, interner) => store.load(reference).map(|mut snapshot| {
            uniscope::history::reduce_to_projection(&mut snapshot, ruleset, interner);
            snapshot
        }),
    };
    let total = refs.len();
    if total == 0 {
        return Vec::new();
    }
    if total == 1 {
        let mut iter = refs.into_iter();
        let reference = iter.next().expect("checked total == 1");
        let res = load_one(&reference);
        return vec![(reference, res)];
    }

    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_LOAD_WORKERS)
        .min(total);
    let next_idx = AtomicUsize::new(0);
    let done_count = AtomicUsize::new(0);
    progress.set_total(total);

    let mut slots: Vec<Option<Result<Snapshot, StoreError>>> = (0..total).map(|_| None).collect();

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let i = next_idx.fetch_add(1, AtomicOrdering::Relaxed);
                        let Some(reference) = refs.get(i) else { break };
                        let res = load_one(reference);
                        let done = done_count.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                        progress.update(done);
                        local.push((i, res));
                    }
                    local
                })
            })
            .collect();

        for handle in handles {
            for (i, res) in handle.join().expect("snapshot loader worker panicked") {
                slots[i] = Some(res);
            }
        }
    });

    refs.into_iter()
        .zip(slots)
        .map(|(r, res)| (r, res.expect("every snapshot slot was populated")))
        .collect()
}

/// A slim-loaded corpus keeps older snapshots reduced to what the longitudinal
/// readers consult (`uniscope::slim`); the newest one feeds the predicates and
/// the evidence renderers, so it is read again in full. An unreadable newest
/// is reported like any other unreadable archive.
fn restore_newest_in_full(
    store: &SnapshotStore,
    loaded: &mut Vec<(SnapshotRef, Snapshot)>,
    unreadable: &mut Vec<(SnapshotRef, StoreError)>,
) {
    let Some((reference, _)) = loaded.last() else {
        return;
    };
    match store.load(reference) {
        Ok(full) => {
            if let Some(last) = loaded.last_mut() {
                last.1 = full;
            }
        }
        Err(err) => {
            if let Some((reference, _)) = loaded.pop() {
                unreadable.push((reference, err));
            }
        }
    }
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

/// The result of listing and loading one site's snapshot store without mutating
/// the filesystem.
pub(crate) struct SnapshotCorpus {
    pub loaded: Vec<(SnapshotRef, Snapshot)>,
    pub unreadable: Vec<(SnapshotRef, StoreError)>,
    pub anomalies: Vec<Anomaly>,
    pub excluded_before_since: usize,
}

/// The result of loading ONLY the newest snapshot from one site's store.
pub(crate) struct NewestSnapshot {
    pub latest: Option<(SnapshotRef, Snapshot)>,
    pub anomalies: Vec<Anomaly>,
    pub total_listed: usize,
}

impl SnapshotCorpus {
    pub(crate) fn load(
        data_dir: &Path,
        site: &str,
        show_progress: bool,
    ) -> Result<Self, StoreError> {
        let progress = Progress::new("loading snapshots", show_progress);
        let result = Self::load_with_progress(data_dir, site, &progress, LoadMode::Full);
        progress.finish();
        result
    }

    /// [`Self::load`] for the longitudinal readers: every snapshot is decoded into
    /// a frame in `frames` and dropped, except the newest, which is kept in full.
    pub(crate) fn load_framed(
        data_dir: &Path,
        site: &str,
        show_progress: bool,
        frames: &uniscope::frame::FrameStore,
    ) -> Result<Self, StoreError> {
        let progress = Progress::new("loading snapshots", show_progress);
        let result = Self::load_with_progress(data_dir, site, &progress, LoadMode::Frames(frames));
        progress.finish();
        result
    }

    pub(crate) fn load_with_progress(
        data_dir: &Path,
        site: &str,
        progress: &Progress,
        mode: LoadMode<'_>,
    ) -> Result<Self, StoreError> {
        let store = SnapshotStore::open_readonly(data_dir, site)?;
        let listing = store.list()?;
        let mut loaded = Vec::with_capacity(listing.snapshots.len());
        let mut unreadable = Vec::new();
        for (reference, res) in load_many(&store, listing.snapshots, progress, mode) {
            match res {
                Ok(snapshot) => loaded.push((reference, snapshot)),
                Err(error) => unreadable.push((reference, error)),
            }
        }
        loaded.sort_by(compare_loaded_snapshots);
        if matches!(mode, LoadMode::Frames(_)) {
            restore_newest_in_full(&store, &mut loaded, &mut unreadable);
        }
        Ok(Self {
            loaded,
            unreadable,
            anomalies: listing.anomalies,
            excluded_before_since: 0,
        })
    }

    /// Load snapshots within `since_ms` of the newest clocked snapshot using
    /// immutable filename UTC second stamps so older `.json.zst` files are
    /// never opened or decompressed — even when `snapshots/index.json` is
    /// absent (e.g. stores populated by earlier collector builds).
    ///
    /// Same-second ties at the anchor and candidates in the exact boundary UTC
    /// second (`cutoff_ms / 1000`) are loaded from disk so authoritative body
    /// clocks govern selection (100% cache-neutral).
    ///
    /// When `since_ms` is `None`, delegates to [`Self::load_with_progress`] for
    /// identical behavior.
    pub(crate) fn load_since_with_progress(
        data_dir: &Path,
        site: &str,
        since_ms: Option<u64>,
        progress: &Progress,
        mode: LoadMode<'_>,
    ) -> Result<Self, StoreError> {
        let Some(dur_ms) = since_ms else {
            return Self::load_with_progress(data_dir, site, progress, mode);
        };
        let store = SnapshotStore::open_readonly(data_dir, site)?;
        let listing = store.list()?;

        // Sort candidate refs by parsed filename UTC second (None = clockless
        // first), so walking backwards inspects only the newest second group to
        // find the authoritative anchor clock.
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

        // Walk distinct clocked filename seconds from newest to oldest until we
        // find at least one readable clocked snapshot to anchor the window.
        let mut idx = refs_with_sec.len();
        while idx > 0 {
            let Some(sec) = refs_with_sec[idx - 1].1 else {
                break;
            };
            let mut group_start = idx - 1;
            while group_start > 0 && refs_with_sec[group_start - 1].1 == Some(sec) {
                group_start -= 1;
            }
            let mut group_max_ms: Option<u64> = None;
            for (r, _) in &refs_with_sec[group_start..idx] {
                let res = store.load(r);
                if let Ok(ref snap) = res
                    && let Some(ms) = snap.collected_at_ms
                {
                    group_max_ms = Some(group_max_ms.map_or(ms, |prev| prev.max(ms)));
                }
                disk_cache.insert(r.path.clone(), res);
            }
            if group_max_ms.is_some() {
                anchor_ms = group_max_ms;
                break;
            }
            idx = group_start;
        }

        let mut loaded = Vec::new();
        let mut unreadable = Vec::new();
        let mut excluded_before_since = 0usize;

        let cutoff_ms = anchor_ms.map(|anchor| anchor.saturating_sub(dur_ms));
        let cutoff_sec = cutoff_ms.map(|ms| ms / 1000);

        let mut ordered_candidates: Vec<Option<(SnapshotRef, Result<Snapshot, StoreError>)>> =
            Vec::new();
        let mut to_load_slots: Vec<usize> = Vec::new();
        let mut to_load_refs: Vec<SnapshotRef> = Vec::new();

        for (reference, stamp_sec) in refs_with_sec {
            // Any clocked filename strictly older than `cutoff_sec` cannot have
            // `collected_at_ms >= cutoff_ms` (its body clock shares the
            // filename UTC second, enforced on write).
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
            if let Some(cached) = disk_cache.remove(&reference.path) {
                ordered_candidates.push(Some((reference, cached)));
            } else {
                to_load_slots.push(ordered_candidates.len());
                to_load_refs.push(reference);
                ordered_candidates.push(None);
            }
        }

        for (slot, loaded_item) in
            to_load_slots
                .into_iter()
                .zip(load_many(&store, to_load_refs, progress, mode))
        {
            ordered_candidates[slot] = Some(loaded_item);
        }

        for entry in ordered_candidates {
            let (reference, res) = entry.expect("every candidate produced a load result");
            match res {
                Ok(s) => {
                    if let (Some(c_ms), Some(actual_ms)) = (cutoff_ms, s.collected_at_ms)
                        && actual_ms < c_ms
                    {
                        excluded_before_since += 1;
                        continue;
                    }
                    loaded.push((reference, s));
                }
                Err(err) => unreadable.push((reference, err)),
            }
        }

        loaded.sort_by(compare_loaded_snapshots);
        if let LoadMode::Projected(ruleset, interner) = mode {
            // Snapshots read while anchoring the window were loaded in full.
            for (_, snapshot) in &mut loaded {
                uniscope::history::reduce_to_projection(snapshot, ruleset, interner);
            }
        }
        if matches!(mode, LoadMode::Frames(_)) {
            restore_newest_in_full(&store, &mut loaded, &mut unreadable);
        }
        Ok(Self {
            loaded,
            unreadable,
            anomalies: listing.anomalies,
            excluded_before_since,
        })
    }

    /// Load ONLY the newest snapshot directly via filename UTC second stamps
    /// (O(1) decompression regardless of log size or `index.json` presence),
    /// resolving same-second ties from disk so authoritative body clocks govern
    /// selection.
    ///
    /// Returns `Err` if the newest snapshot (or any same-second tie candidate
    /// at the newest position) is unreadable.
    pub(crate) fn load_newest(data_dir: &Path, site: &str) -> Result<NewestSnapshot, StoreError> {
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

    pub(crate) fn total_snapshots(&self) -> usize {
        self.loaded.len() + self.unreadable.len() + self.excluded_before_since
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

        // Empty store.
        let empty = SnapshotCorpus::load(&dir, "default", false).unwrap();
        assert!(empty.loaded.is_empty() && empty.unreadable.is_empty());

        // Single-snapshot fast path.
        let base = 1_780_000_000_000u64;
        write_snap(&store, &ruleset, base);
        let one = SnapshotCorpus::load(&dir, "default", false).unwrap();
        assert_eq!(one.loaded.len(), 1);

        // Multi-snapshot parallel path (12 total, 2 corrupted in the middle).
        let mut corrupt_stamps = Vec::new();
        for i in 1..12u64 {
            let r = write_snap(&store, &ruleset, base + i * 3_600_000);
            if i == 3 || i == 8 {
                std::fs::write(&r.path, b"corrupt-zstd-bytes").unwrap();
                corrupt_stamps.push(r.stamp);
            }
        }

        let corpus = SnapshotCorpus::load(&dir, "default", false).unwrap();
        assert_eq!(corpus.loaded.len(), 10);
        let times: Vec<Option<u64>> = corpus
            .loaded
            .iter()
            .map(|(_, s)| s.collected_at_ms)
            .collect();
        let mut sorted = times.clone();
        sorted.sort();
        assert_eq!(
            times, sorted,
            "loaded snapshots must stay sorted by body clock"
        );

        let bad_stamps: Vec<String> = corpus
            .unreadable
            .iter()
            .map(|(r, _)| r.stamp.clone())
            .collect();
        assert_eq!(
            bad_stamps, corrupt_stamps,
            "unreadable snapshots must stay in deterministic filename order"
        );

        // Verify load_since exercises parallel load and excludes older files.
        let progress = Progress::new("loading snapshots", false);
        let recent = SnapshotCorpus::load_since_with_progress(
            &dir,
            "default",
            Some(5 * 3_600_000),
            &progress,
            LoadMode::Full,
        )
        .unwrap();
        assert_eq!(recent.excluded_before_since, 6);
        assert_eq!(recent.loaded.len(), 5); // hours 6, 7, 9, 10, 11
        assert_eq!(recent.unreadable.len(), 1); // hour 8

        std::fs::remove_dir_all(&dir).ok();
    }
}
