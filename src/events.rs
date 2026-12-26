//! `collect --events` — cursor-walked sync of the site-wide `system-log/all`
//! feed (one surface, one cursor).
//!
//! Epistemic ground rules, all load-bearing:
//! - **Ids are per-surface artifacts, not identities** (Measured):
//!   the same event carries sibling ObjectIds in different views, so dedupe
//!   by id is valid WITHIN this surface only and surfaces are never merged.
//! - **A gap is a record, not a silence** (I19a): when the oldest event the
//!   controller will return is newer than our cursor, retention ate the
//!   interval and a `Gap` line is written into the stream itself. No rule may
//!   treat that interval as observed.
//! - **All-or-nothing appends**: a fetch failure or an unparseable record
//!   aborts the sync BEFORE anything is appended — a partial batch would be a
//!   stream that lies about its own coverage. Re-running after a failure is
//!   safe by construction (id dedupe against the file tail).
//! - **A torn tail line is evidence, permanently**: if the process died
//!   mid-append, the file ends without a newline. The next append terminates
//!   the torn line (making it a forever-visible malformed line the reader
//!   reports) and never rewrites it — append-only means the crash stays on
//!   the record (rule 3a: silence is not absence).
//!
//! Ordering assumptions, stated exactly: intra-page order is NOT assumed —
//! every row is classified against the cursor independently. ACROSS pages,
//! non-increasing timestamps are assumed (Sourced: a live paging session
//! walked six days newest-first; no `all` capture exists in the committed
//! corpus). The stop rule leans on that assumption only this far: paging
//! stops after a row STRICTLY older than the high water, because under
//! non-increasing pages no later page can carry the boundary millisecond
//! again. Tie order within a millisecond is NOT assumed at all — boundary
//! ties are collected until a strictly-older row or the floor. Falsifier: if
//! a controller ever pages oldest-first, incremental sync degrades to
//! `appended = 0` on every run.

use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::collect::Fetcher;
use crate::registry::Endpoint;
use crate::types::{Mac, Site};

/// Rows per page. 100 keeps a first-run backfill to a handful of requests
/// without leaning on the controller.
const PAGE_SIZE: u64 = 100;

/// Hard ceiling on pages per sync: a pager that hasn't found the cursor or
/// the floor after this many pages is treated as broken rather than looped
/// on. 10k pages × 100 rows is far beyond any observed retention.
const MAX_PAGES: u64 = 10_000;

/// Maximum uncompressed size accepted when reading a monthly event archive
/// (`events/archive/YYYY-MM.jsonl.zst`). Measured on one 4-AP deployment:
/// 65 days of `events/all.jsonl` is 71.5 MiB raw (2.8 MiB `.zst`), so one
/// month is ~33 MiB raw; 512 MiB gives >15x headroom while bounding memory
/// against corrupt or adversarial frames.
pub const MAX_EVENT_ARCHIVE_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

/// Grace period past the end of UTC month `YYYY-MM` before `collect --events`
/// rolls that month's `StreamLine::Event` rows into
/// `events/archive/YYYY-MM.jsonl.zst` (Assumed: 48 hours ensures cursor
/// high-water marks sit well inside the new month and avoids midnight boundary
/// ties on the 1st of the month).
pub const ARCHIVE_GRACE_MS: u64 = 48 * 3_600_000;

/// Lightweight header struct: validates the required event/gap fields without
/// allocating a JSON `Value` DOM for `record` (which must be present and
/// non-null on event lines).
#[derive(Deserialize)]
struct StreamLineHead {
    #[allow(dead_code)]
    surface: String,
    synced_at_ms: Option<u64>,
    id: Option<String>,
    ts_ms: Option<u64>,
    record: Option<serde::de::IgnoredAny>,
    gap: Option<Gap>,
}

/// Epoch milliseconds at `YYYY-MM-01T00:00:00.000Z` via inverse civil calendar
/// arithmetic (Howard Hinnant's `days_from_civil`, exact pair to
/// [`crate::quiet::date_of_ms`]). Accepts `1970..=10000` so `9999-12` can
/// compute its exclusive upper bound `10000-01`.
pub fn month_start_ms(year: u32, month: u8) -> Option<u64> {
    if !(1970..=10_000).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days).ok()?.checked_mul(86_400_000)
}

pub fn next_month(year: u32, month: u8) -> (u32, u8) {
    if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    }
}

/// Parse an archive filename `YYYY-MM.jsonl.zst` (`1970..=9999`, `01..=12`).
pub fn parse_archive_filename(name: &str) -> Option<(u32, u8)> {
    let (year, month) = name.strip_suffix(".jsonl.zst")?.split_once('-')?;
    // Integer parsing accepts a leading '+'. Require the writer's exact
    // ASCII-digit YYYY-MM spelling for archive retention and pruning (I31).
    if year.len() != 4
        || month.len() != 2
        || !year.bytes().all(|b| b.is_ascii_digit())
        || !month.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let year: u32 = year.parse().ok()?;
    let month: u8 = month.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    Some((year, month))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventArchiveRef {
    pub path: PathBuf,
    pub year: u32,
    pub month: u8,
    pub month_label: String,
    pub start_ms: u64,
    pub end_exclusive_ms: u64,
}

#[derive(Debug, Default)]
pub struct EventArchiveListing {
    pub archives: Vec<EventArchiveRef>,
    pub anomalies: Vec<crate::log::Anomaly>,
}

/// List closed monthly event archives under `<events_dir>/archive/` without
/// creating directories on disk.
pub fn list_event_archives(events_dir: &Path) -> Result<EventArchiveListing, SyncError> {
    let archive_dir = events_dir.join("archive");
    let entries = match fs::read_dir(&archive_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(EventArchiveListing::default());
        }
        Err(e) => return Err(SyncError::Io(e.to_string())),
    };
    let mut listing = EventArchiveListing::default();
    for entry in entries {
        let path = entry.map_err(|e| SyncError::Io(e.to_string()))?.path();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.starts_with(".tmp-") {
            listing.anomalies.push(crate::log::Anomaly {
                path,
                kind: crate::log::AnomalyKind::TornWriteTemp,
                reason: "leftover temp file in events/archive — evidence of a torn write"
                    .to_string(),
            });
            continue;
        }
        match parse_archive_filename(&name) {
            Some((year, month)) => {
                let (ny, nm) = next_month(year, month);
                let (Some(start_ms), Some(end_exclusive_ms)) =
                    (month_start_ms(year, month), month_start_ms(ny, nm))
                else {
                    listing.anomalies.push(crate::log::Anomaly {
                        path,
                        kind: crate::log::AnomalyKind::Unrecognized,
                        reason: "unrecognized file in events/archive directory".to_string(),
                    });
                    continue;
                };
                listing.archives.push(EventArchiveRef {
                    path,
                    year,
                    month,
                    month_label: format!("{year:04}-{month:02}"),
                    start_ms,
                    end_exclusive_ms,
                });
            }
            None => listing.anomalies.push(crate::log::Anomaly {
                path,
                kind: crate::log::AnomalyKind::Unrecognized,
                reason: "unrecognized file in events/archive directory".to_string(),
            }),
        }
    }
    listing
        .archives
        .sort_by(|a, b| (a.year, a.month, &a.path).cmp(&(b.year, b.month, &b.path)));
    listing.anomalies.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(listing)
}

pub(crate) fn decompress_archive(path: &Path) -> Result<Vec<u8>, SyncError> {
    let compressed =
        fs::read(path).map_err(|e| SyncError::Io(format!("{}: {e}", path.display())))?;
    crate::log::decompress_bounded(&compressed, MAX_EVENT_ARCHIVE_DECOMPRESSED_BYTES)
        .map_err(|e| SyncError::Io(format!("{}: {e}", path.display())))
}

/// Verify an archive on disk before `prune` reports or deletes it: must
/// decompress within bounds, be non-empty (`archive_closed_months` never writes
/// an empty archive), and hold only well-formed `StreamLine::Event` rows
/// belonging to its declared UTC month (I31).
pub fn verify_event_archive(archive: &EventArchiveRef) -> Result<(), SyncError> {
    let bytes = decompress_archive(&archive.path)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| SyncError::Io(format!("{}: invalid UTF-8 ({e})", archive.path.display())))?;
    let mut row_count = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<StreamLineHead>(trimmed) {
            Ok(StreamLineHead {
                id: Some(_),
                ts_ms: Some(ts),
                record: Some(_),
                gap: None,
                ..
            }) if ts >= archive.start_ms && ts < archive.end_exclusive_ms => {
                row_count += 1;
            }
            _ => {
                return Err(SyncError::Io(format!(
                    "{}: malformed or out-of-month record inside archive",
                    archive.path.display()
                )));
            }
        }
    }
    if row_count == 0 {
        return Err(SyncError::Io(format!(
            "{}: empty monthly archive",
            archive.path.display()
        )));
    }
    Ok(())
}

/// Remove verified monthly event archives under an already-held exclusive
/// [`crate::log::SiteLock`] (I31).
pub fn remove_event_archives_with_lock(
    events_dir: &Path,
    lock: &crate::log::SiteLock,
    to_remove: &[EventArchiveRef],
) -> (usize, Option<(EventArchiveRef, SyncError)>) {
    if !lock.is_exclusive() {
        return match to_remove.first() {
            Some(first) => (
                0,
                Some((
                    first.clone(),
                    SyncError::Io("exclusive SiteLock required to remove event archives".into()),
                )),
            ),
            None => (0, None),
        };
    }
    if to_remove.is_empty() {
        return (0, None);
    }
    let mut removed = 0usize;
    let mut first_err = None;
    for arch in to_remove {
        match fs::remove_file(&arch.path) {
            Ok(()) => removed += 1,
            Err(e) => {
                first_err = Some((arch.clone(), SyncError::Io(e.to_string())));
                break;
            }
        }
    }
    if removed > 0 {
        #[cfg(unix)]
        if let Err(e) = fs::File::open(events_dir.join("archive")).and_then(|d| d.sync_all())
            && first_err.is_none()
            && let Some(last) = to_remove.get(removed - 1)
        {
            first_err = Some((last.clone(), SyncError::Io(e.to_string())));
        }
        #[cfg(not(unix))]
        let _ = events_dir;
    }
    (removed, first_err)
}

/// High-water mark for the one feed. `ids_at_high_water` disambiguates
/// multiple events sharing the boundary millisecond.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cursor {
    pub surface: String,
    pub high_water_ts_ms: u64,
    pub ids_at_high_water: Vec<String>,
    /// `None` ⇐ clock unavailable at sync time (rule 3).
    pub last_synced_at_ms: Option<u64>,
}

/// One line of `events/all.jsonl`. `id`/`ts_ms` are hoisted from the record
/// for cheap tail scans; `record` itself is the vendor's row verbatim
/// (nothing reshapes it).
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StreamLine {
    Event {
        surface: String,
        /// `None` ⇐ clock unavailable when this sync ran (rule 3).
        synced_at_ms: Option<u64>,
        id: String,
        ts_ms: u64,
        record: Value,
    },
    Gap {
        surface: String,
        gap: Gap,
    },
}

/// How far our own collection of one sidecar surface reaches. `None` for the
/// clock being unavailable when the sync ran (rule 3: absence propagates rather
/// than defaulting to an instant we cannot vouch for).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SidecarStamp {
    pub surface: String,
    pub last_synced_at_ms: Option<u64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: optional cursor on older stamp files
    pub high_water_ts_ms: Option<u64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: optional cursor on older stamp files
    pub ids_at_high_water: Vec<String>,
}

/// A retention hole, written into the stream where the missing interval
/// belongs. `to_ms: None` means the feed came back entirely empty — nothing
/// the controller still holds bounds the hole from above.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Gap {
    pub from_ms: u64,
    pub to_ms: Option<u64>,
    /// `None` ⇐ clock unavailable when the gap was detected (rule 3).
    pub detected_at_ms: Option<u64>,
}

#[derive(Debug, Default)]
struct TailScan {
    ids: Vec<String>,
    anomalies: usize,
    last_gap: Option<Gap>,
    min_event_ts: Option<u64>,
}

#[derive(Debug)]
pub enum SyncError {
    Io(String),
    /// The feed fetch failed; nothing was appended (all-or-nothing).
    Fetch(String),
    /// The response shape defied row extraction; nothing was appended.
    Shape(String),
    /// A row lacked a usable id or timestamp. Guessing identity would poison
    /// dedupe forever, so the sync aborts with the row's position.
    UnparseableRecord {
        page: u64,
        index: usize,
        why: String,
    },
    /// Pages stopped yielding unseen rows without reaching cursor or floor —
    /// a stuck pager looped on forever is worse than a loud stop (2a spirit).
    PagerNotAdvancing {
        page: u64,
    },
    /// Page budget exhausted; same posture as PagerNotAdvancing.
    PageBudgetExhausted {
        pages: u64,
    },
    CursorCorrupt(String),
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncError::Io(e) => write!(f, "event store I/O: {e}"),
            SyncError::Fetch(e) => write!(f, "feed fetch failed, nothing appended: {e}"),
            SyncError::Shape(e) => write!(f, "feed response shape: {e}"),
            SyncError::UnparseableRecord { page, index, why } => write!(
                f,
                "row {index} on page {page} is unparseable ({why}); aborting without append — \
                 guessed identities would poison dedupe forever"
            ),
            SyncError::PagerNotAdvancing { page } => write!(
                f,
                "page {page} yielded no unseen rows before cursor or floor; pager appears stuck"
            ),
            SyncError::PageBudgetExhausted { pages } => write!(
                f,
                "no cursor or floor after {pages} pages; refusing to loop on a bottomless feed"
            ),
            SyncError::CursorCorrupt(e) => write!(f, "cursor file unreadable: {e}"),
        }
    }
}

impl std::error::Error for SyncError {}

/// What one sync did — stable fields, output contract.
#[derive(Debug)]
pub struct SyncReport {
    pub appended: usize,
    pub pages_fetched: u64,
    /// The retention gap DETECTED on this run — reported every run it remains
    /// true. The in-file record is deduplicated instead (an unchanged gap is
    /// written once, not per cron tick), so `gap: Some` does not imply a line
    /// was appended this run.
    pub gap: Option<Gap>,
    /// True when the controller's floor (empty page) was reached — always
    /// true on first run, true later only when retention outran the cursor.
    pub floor_reached: bool,
    pub new_high_water_ts_ms: Option<u64>,
    /// Malformed lines encountered while scanning the existing stream tail —
    /// torn-write evidence, reported every time it is seen (rule 3a).
    pub tail_anomalies: usize,
    /// Leftover `.tmp-*` files in the events directory — evidence of a crash
    /// inside a cursor write, reported like the snapshot store reports its
    /// torn temp files (rule 3a; posture consistency).
    pub stale_temp_files: usize,
}

pub struct EventStore {
    dir: PathBuf,
}

impl EventStore {
    /// `<root>/sites/<site>/events/`.
    pub fn open(root: &Path, site_internal_name: &str) -> Result<Self, SyncError> {
        crate::log::validate_site_name(site_internal_name).map_err(SyncError::Io)?;
        let site_dir = root.join("sites").join(site_internal_name);
        crate::log::check_no_interrupted_migration(&site_dir).map_err(SyncError::Io)?;
        let dir = site_dir.join("events");
        crate::log::ensure_private_dir(&site_dir).map_err(|e| SyncError::Io(e.to_string()))?;
        crate::log::ensure_private_dir(&dir).map_err(|e| SyncError::Io(e.to_string()))?;
        Ok(EventStore { dir })
    }

    pub fn feed_path(&self) -> PathBuf {
        self.dir.join("all.jsonl")
    }

    fn site_dir(&self) -> &Path {
        self.dir.parent().unwrap_or(&self.dir)
    }

    /// Sidecar paths for a site's event dir WITHOUT opening a store, so read
    /// verbs do not create directories as a side effect.
    pub fn sidecar_paths(
        data_dir: &std::path::Path,
        site: &str,
        surface: &str,
    ) -> (PathBuf, PathBuf) {
        let backfill = data_dir
            .join("sites")
            .join(site)
            .join("events")
            .join("backfill");
        (
            backfill.join(format!("{surface}.jsonl")),
            backfill.join(format!("{surface}.synced.json")),
        )
    }

    /// Read a sidecar stamp without opening a store. Same absence semantics as
    /// the method: `None` means we do not know, never "no coverage measured".
    pub fn read_sidecar_stamp(
        data_dir: &std::path::Path,
        site: &str,
        surface: &str,
    ) -> Option<u64> {
        let (_, stamp) = Self::sidecar_paths(data_dir, site, surface);
        serde_json::from_str::<SidecarStamp>(&fs::read_to_string(stamp).ok()?)
            .ok()?
            .last_synced_at_ms
    }

    /// The `all` feed's ask-time from `cursor.json`, without opening the store.
    ///
    /// Non-creating, same reason as `read_sidecar_stamp`: `EventStore::open`
    /// creates the events directory, and a read verb must not write to the
    /// store just by asking a question.
    ///
    /// Attribution reads the ask time from here rather than inferring it from
    /// row stamps, which cannot see a sync that appended nothing.
    pub fn read_cursor_stamp(data_dir: &std::path::Path, site: &str) -> Option<u64> {
        let path = data_dir
            .join("sites")
            .join(site)
            .join("events")
            .join("cursor.json");
        serde_json::from_str::<Cursor>(&fs::read_to_string(path).ok()?)
            .ok()?
            .last_synced_at_ms
    }

    /// Per-surface backfill file, under `events/backfill/`.
    pub fn backfill_path(&self, surface: &str) -> PathBuf {
        self.dir.join("backfill").join(format!("{surface}.jsonl"))
    }

    fn cursor_path(&self) -> PathBuf {
        self.dir.join("cursor.json")
    }

    /// Per-sidecar record of when we last ASKED the controller for a surface.
    ///
    /// Separate from the surface's own `.jsonl` because a sync that finds
    /// nothing new appends nothing — so the rows cannot record the ask.
    /// Coverage is a property of when we asked, not of what came back: a
    /// sidecar that holds one row after five polls is covered through the
    /// fifth poll, and reading its newest row as the edge of coverage would
    /// name a remedy (re-sync) that changes no bytes.
    fn sidecar_stamp_path(&self, surface: &str) -> PathBuf {
        self.dir
            .join("backfill")
            .join(format!("{surface}.synced.json"))
    }

    /// Load the full sidecar stamp (ask time + optional high-water cursor).
    fn load_sidecar_stamp_full(&self, surface: &str) -> Option<SidecarStamp> {
        let text = fs::read_to_string(self.sidecar_stamp_path(surface)).ok()?;
        let mut stamp = serde_json::from_str::<SidecarStamp>(&text).ok()?;
        stamp
            .ids_at_high_water
            .retain(|id| !crate::scrub::has_secret_content(id));
        Some(stamp)
    }

    /// When we last completed a sync of `surface`. `None` = never, or the stamp
    /// is unreadable — both mean "we do not know", never "we have coverage".
    pub fn load_sidecar_stamp(&self, surface: &str) -> Option<u64> {
        self.load_sidecar_stamp_full(surface)?.last_synced_at_ms
    }

    /// Written after a COMPLETED sync, appended-to or not. Atomic rename, same
    /// as the cursor: a torn stamp would claim coverage we do not have.
    fn write_sidecar_stamp(
        &self,
        surface: &str,
        at_ms: Option<u64>,
        high_water_ts_ms: Option<u64>,
        ids_at_high_water: Vec<String>,
    ) -> Result<(), SyncError> {
        // The temp file lands in events/backfill/, which `stale_temp_files` also
        // scans.
        let stamp = SidecarStamp {
            surface: surface.to_string(),
            last_synced_at_ms: at_ms,
            high_water_ts_ms,
            ids_at_high_water,
        };
        let bytes = serde_json::to_vec_pretty(&stamp).map_err(|e| SyncError::Io(e.to_string()))?;
        let dir = self.dir.join("backfill");
        crate::log::ensure_private_dir(&dir).map_err(|e| SyncError::Io(e.to_string()))?;
        let tmp = dir.join(format!(
            ".tmp-stamp-{}-{}-{}",
            surface,
            std::process::id(),
            crate::log::next_tmp_nonce()
        ));
        crate::log::write_atomic_fsync(&tmp, &self.sidecar_stamp_path(surface), &dir, &bytes)
            .map_err(|e| SyncError::Io(e.to_string()))?;
        Ok(())
    }

    pub fn load_cursor(&self) -> Result<Option<Cursor>, SyncError> {
        match fs::read_to_string(self.cursor_path()) {
            Ok(text) => {
                let cur: Cursor = serde_json::from_str(&text)
                    // A corrupt cursor is a loud stop, not a silent restart-from-
                    // scratch: restarting would re-append the whole feed history.
                    .map_err(|e| SyncError::CursorCorrupt(e.to_string()))?;
                if cur
                    .ids_at_high_water
                    .iter()
                    .any(|id| crate::scrub::has_secret_content(id))
                {
                    return Err(SyncError::CursorCorrupt(
                        "cursor high-water id contains secret-shaped material".to_string(),
                    ));
                }
                Ok(Some(cur))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SyncError::Io(e.to_string())),
        }
    }

    fn write_cursor(&self, cursor: &Cursor) -> Result<(), SyncError> {
        let bytes = serde_json::to_vec_pretty(cursor).map_err(|e| SyncError::Io(e.to_string()))?;
        let tmp = self.dir.join(format!(
            ".tmp-cursor-{}-{}",
            std::process::id(),
            crate::log::next_tmp_nonce()
        ));
        crate::log::write_atomic_fsync(&tmp, &self.cursor_path(), &self.dir, &bytes)
            .map_err(|e| SyncError::Io(e.to_string()))?;
        Ok(())
    }

    /// Scan the existing stream for (a) event ids at or above `min_ts` — the
    /// crash-recovery dedupe set, (b) malformed lines, which are reported,
    /// never repaired (they are torn-write evidence), and (c) the LAST gap
    /// line, so an unchanged still-true gap is not re-appended every run —
    /// one fact, one record; 288 copies a day at cron cadence is noise, not
    /// evidence. `min_ts: None` scans every id (first-run crash recovery: no
    /// cursor exists yet, so any line in the file is a candidate duplicate).
    fn scan_tail(&self, min_ts: Option<u64>) -> Result<TailScan, SyncError> {
        let mut scan = self.scan_file_tail(&self.feed_path(), min_ts)?;
        // On normal incremental syncs `min_ts` is at least `ARCHIVE_GRACE_MS`
        // past every archived month's `end_exclusive_ms`, so zero archives
        // match here (`O(1)`). If `cursor.json` is absent (`min_ts: None`) or
        // predates an archived month's end, scan matching archives so crash
        // recovery never re-appends already-archived event ids.
        let archive_listing = list_event_archives(&self.dir)?;
        for arch in &archive_listing.archives {
            if min_ts.is_none_or(|min| arch.end_exclusive_ms > min) {
                let bytes = decompress_archive(&arch.path)?;
                let text = std::str::from_utf8(&bytes).map_err(|e| {
                    SyncError::Io(format!("{}: invalid UTF-8 ({e})", arch.path.display()))
                })?;
                for line in text.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<StreamLineHead>(line) {
                        Ok(StreamLineHead {
                            id: Some(id),
                            ts_ms: Some(ts_ms),
                            record: Some(_),
                            gap: None,
                            ..
                        }) => {
                            if min_ts.is_none_or(|min| ts_ms >= min) {
                                scan.ids.push(id);
                            }
                        }
                        _ => scan.anomalies += 1,
                    }
                }
            }
        }
        Ok(scan)
    }

    /// Same scan over an arbitrary stream file (backfill surfaces reuse the
    /// exact dedupe/anomaly discipline the main feed gets). Uses a lightweight
    /// header struct so `record` is validated syntactically via `IgnoredAny`
    /// without allocating a full JSON DOM tree for every historical event.
    fn scan_file_tail(&self, path: &Path, min_ts: Option<u64>) -> Result<TailScan, SyncError> {
        let mut scan = TailScan::default();
        let file = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(scan),
            Err(e) => return Err(SyncError::Io(e.to_string())),
        };
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|e| SyncError::Io(e.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<StreamLineHead>(&line) {
                Ok(StreamLineHead {
                    id: Some(id),
                    ts_ms: Some(ts_ms),
                    record: Some(_),
                    gap: None,
                    ..
                }) => {
                    scan.min_event_ts =
                        Some(scan.min_event_ts.map_or(ts_ms, |prev| prev.min(ts_ms)));
                    if min_ts.is_none_or(|min| ts_ms >= min) {
                        scan.ids.push(id);
                    }
                }
                Ok(StreamLineHead {
                    id: None,
                    ts_ms: None,
                    record: None,
                    gap: Some(gap),
                    ..
                }) => scan.last_gap = Some(gap),
                _ => scan.anomalies += 1, // torn/foreign line: counted, kept
            }
        }
        Ok(scan)
    }

    /// Roll well-formed `StreamLine::Event` rows from UTC months whose end lies
    /// at least [`ARCHIVE_GRACE_MS`] behind `high_water_ts_ms` out of
    /// `events/all.jsonl` into `events/archive/YYYY-MM.jsonl.zst`.
    ///
    /// Lossless and crash-safe under `lock`:
    /// - Every `Gap` record and every malformed/torn line stays in
    ///   `events/all.jsonl` permanently so readers skipping old monthly
    ///   archives (or `prune` deleting expired archives) never lose `Gap`
    ///   coverage holes or crash evidence (I19a, Rule 3a).
    /// - Each monthly `.jsonl.zst` archive is idempotently merged by event `id`
    ///   (recovering cleanly if a prior rollover crashed before rewriting
    ///   `all.jsonl`), verified by bounded decompression, and atomically
    ///   written + fsynced BEFORE `all.jsonl` is atomically rewritten.
    pub fn archive_closed_months(
        &self,
        lock: &crate::log::SiteLock,
        high_water_ts_ms: u64,
    ) -> Result<usize, SyncError> {
        if !lock.is_exclusive() {
            return Err(SyncError::Io(
                "exclusive SiteLock required to archive closed event months".into(),
            ));
        }
        let feed_path = self.feed_path();
        let file = match fs::File::open(&feed_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(SyncError::Io(e.to_string())),
        };

        type ArchivedEventLine = (u64, String, String);
        let mut by_month: std::collections::BTreeMap<(u32, u8), Vec<ArchivedEventLine>> =
            std::collections::BTreeMap::new();
        let mut retained_active: Vec<String> = Vec::new();
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut raw_line = String::new();
        loop {
            raw_line.clear();
            let n = reader
                .read_line(&mut raw_line)
                .map_err(|e| SyncError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            let trimmed = raw_line.trim_end_matches(['\r', '\n']);
            if trimmed.trim().is_empty() {
                continue;
            }
            let archived_ym = match serde_json::from_str::<StreamLineHead>(trimmed) {
                Ok(StreamLineHead {
                    id: Some(id),
                    ts_ms: Some(ts_ms),
                    record: Some(_),
                    gap: None,
                    ..
                }) => {
                    let (y, m, _) = crate::quiet::date_of_ms(ts_ms);
                    let (ny, nm) = next_month(y, m);
                    if (1970..=9999).contains(&y)
                        && let Some(end_ms) = month_start_ms(ny, nm)
                        && high_water_ts_ms >= end_ms.saturating_add(ARCHIVE_GRACE_MS)
                    {
                        Some(((y, m), ts_ms, id))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some((ym, ts_ms, id)) = archived_ym {
                by_month
                    .entry(ym)
                    .or_default()
                    .push((ts_ms, id, trimmed.to_string()));
            } else {
                retained_active.push(trimmed.to_string());
            }
        }

        if by_month.is_empty() {
            return Ok(0);
        }

        let archive_dir = self.dir.join("archive");
        crate::log::ensure_private_dir(&archive_dir).map_err(|e| SyncError::Io(e.to_string()))?;
        let archived_months = by_month.len();

        for ((year, month), new_rows) in by_month {
            let archive_path = archive_dir.join(format!("{year:04}-{month:02}.jsonl.zst"));
            let mut merged: Vec<(u64, String, String)> = Vec::new();
            let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

            match fs::read(&archive_path) {
                Ok(existing_compressed) => {
                    let existing_bytes = crate::log::decompress_bounded(
                        &existing_compressed,
                        MAX_EVENT_ARCHIVE_DECOMPRESSED_BYTES,
                    )
                    .map_err(|e| SyncError::Io(format!("{}: {e}", archive_path.display())))?;
                    let existing_text = std::str::from_utf8(&existing_bytes).map_err(|e| {
                        SyncError::Io(format!("{}: invalid UTF-8 ({e})", archive_path.display()))
                    })?;
                    for line in existing_text.lines() {
                        let t = line.trim();
                        if t.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<StreamLineHead>(t) {
                            Ok(StreamLineHead {
                                id: Some(id),
                                ts_ms: Some(ts_ms),
                                record: Some(_),
                                gap: None,
                                ..
                            }) => {
                                if seen_ids.insert(id.clone()) {
                                    merged.push((ts_ms, id, t.to_string()));
                                }
                            }
                            _ => {
                                return Err(SyncError::Io(format!(
                                    "{}: refusing to overwrite existing archive containing malformed line",
                                    archive_path.display()
                                )));
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(SyncError::Io(e.to_string())),
            }

            for (ts_ms, id, line) in new_rows {
                if seen_ids.insert(id.clone()) {
                    merged.push((ts_ms, id, line));
                }
            }
            merged.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));

            let mut payload = String::new();
            for (_, _, line) in &merged {
                payload.push_str(line);
                payload.push('\n');
            }
            let compressed = zstd::encode_all(payload.as_bytes(), 0)
                .map_err(|e| SyncError::Io(e.to_string()))?;
            let roundtrip =
                crate::log::decompress_bounded(&compressed, MAX_EVENT_ARCHIVE_DECOMPRESSED_BYTES)
                    .map_err(|e| SyncError::Io(format!("archive roundtrip check failed: {e}")))?;
            if roundtrip.len() != payload.len() {
                return Err(SyncError::Io(
                    "archive roundtrip byte length mismatch".into(),
                ));
            }
            let tmp_arch = archive_dir.join(format!(
                ".tmp-archive-{year:04}-{month:02}-{}-{}",
                std::process::id(),
                crate::log::next_tmp_nonce()
            ));
            crate::log::write_atomic_fsync(&tmp_arch, &archive_path, &archive_dir, &compressed)
                .map_err(|e| SyncError::Io(e.to_string()))?;
        }

        let mut active_payload = String::new();
        for line in &retained_active {
            active_payload.push_str(line);
            active_payload.push('\n');
        }
        let tmp_feed = self.dir.join(format!(
            ".tmp-all-{}-{}",
            std::process::id(),
            crate::log::next_tmp_nonce()
        ));
        crate::log::write_atomic_fsync(&tmp_feed, &feed_path, &self.dir, active_payload.as_bytes())
            .map_err(|e| SyncError::Io(e.to_string()))?;

        Ok(archived_months)
    }

    /// Count `.tmp-*` leftovers — crash evidence in the cursor, sidecar-stamp,
    /// and monthly-archive write paths.
    fn stale_temp_files(&self) -> Result<usize, SyncError> {
        let mut count = 0;
        for dir in [
            self.dir.clone(),
            self.dir.join("backfill"),
            self.dir.join("archive"),
        ] {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                // backfill/ need not exist yet; absent is not an error here, and
                // it is not evidence of anything either.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SyncError::Io(e.to_string())),
            };
            for entry in entries {
                let entry = entry.map_err(|e| SyncError::Io(e.to_string()))?;
                if entry.file_name().to_string_lossy().starts_with(".tmp-") {
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Append pre-serialized lines in one buffered write. If the existing
    /// file ends mid-line (crash evidence), a newline terminates the torn
    /// line first — the malformed fragment stays visible forever.
    fn append_lines(&self, lines: &[String]) -> Result<(), SyncError> {
        self.append_lines_to(&self.feed_path(), lines)
    }

    fn append_lines_to(&self, path: &Path, lines: &[String]) -> Result<(), SyncError> {
        if let Some(parent) = path.parent() {
            crate::log::ensure_private_dir(parent).map_err(|e| SyncError::Io(e.to_string()))?;
        }
        let needs_terminator =
            file_needs_newline_terminator(path).map_err(|e| SyncError::Io(e.to_string()))?;
        let mut buffer = String::new();
        if needs_terminator {
            buffer.push('\n');
        }
        for line in lines {
            buffer.push_str(line);
            buffer.push('\n');
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| SyncError::Io(e.to_string()))?;
        crate::log::set_private_file_perms(path).map_err(|e| SyncError::Io(e.to_string()))?;
        file.write_all(buffer.as_bytes())
            .map_err(|e| SyncError::Io(e.to_string()))?;
        file.sync_all().map_err(|e| SyncError::Io(e.to_string()))?;
        Ok(())
    }
}

/// O(1) check whether an existing append-only JSONL file ends without `\n`
/// (torn-write evidence). Returns `Ok(false)` when absent or empty.
pub(crate) fn file_needs_newline_terminator(path: &Path) -> std::io::Result<bool> {
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if file.metadata()?.len() == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

/// Read every well-formed line of a stream file (the all feed or a backfill
/// surface) for consumers like attribution. Malformed lines are COUNTED and
/// skipped — they are torn-write evidence the sync layer already reports;
/// a reader that crashed on them would make crash evidence into a denial of
/// service against the whole log.
/// Result of a fast pre-filtered streaming scan over an event JSONL file.
#[derive(Debug, Default)]
pub struct FilteredEventStream {
    pub events: Vec<StreamLine>,
    pub gaps: usize,
    pub anomalies: usize,
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    let first_lo = n[0].to_ascii_lowercase();
    let first_hi = n[0].to_ascii_uppercase();
    let limit = h.len() - n.len();
    let mut i = 0;
    while i <= limit {
        let b = h[i];
        if (b == first_lo || b == first_hi) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
        i += 1;
    }
    false
}

/// Stream an event JSONL file via `BufReader`, validating every non-empty line
/// syntactically via a lightweight header struct (so torn/malformed lines
/// truncated before `"key"` are ALWAYS counted in `anomalies`) while only
/// materializing full `StreamLine` DOMs for lines containing `"\"gap\""` or any
/// substring in `key_substrings` (ASCII case-insensitive).
///
/// Returns an empty `Ok(FilteredEventStream::default())` when `path` does not
/// exist. Matched `StreamLine::Event` entries are filtered by
/// `after_ts_ms.is_none_or(|min| ts_ms >= min)`.
pub fn scan_filtered_events(
    path: &Path,
    key_substrings: &[&str],
    after_ts_ms: Option<u64>,
) -> Result<FilteredEventStream, String> {
    let mut out = FilteredEventStream::default();
    let mut seen_ids = std::collections::HashSet::new();
    scan_filtered_file_into(path, key_substrings, after_ts_ms, &mut seen_ids, &mut out)?;
    Ok(out)
}

fn scan_filtered_trimmed_line(
    trimmed: &str,
    key_substrings: &[&str],
    after_ts_ms: Option<u64>,
    seen_ids: &mut std::collections::HashSet<String>,
    out: &mut FilteredEventStream,
) {
    if trimmed.is_empty() {
        return;
    }
    let matches = trimmed.contains("\"gap\"")
        || key_substrings
            .iter()
            .any(|needle| contains_ascii_case_insensitive(trimmed, needle));
    if !matches {
        match serde_json::from_str::<StreamLineHead>(trimmed) {
            Ok(StreamLineHead {
                id: Some(_),
                ts_ms: Some(_),
                record: Some(_),
                gap: None,
                ..
            }) => {}
            Ok(StreamLineHead {
                id: None,
                ts_ms: None,
                record: None,
                gap: Some(_),
                ..
            }) => {
                out.gaps += 1;
            }
            _ => {
                out.anomalies += 1;
            }
        }
        return;
    }
    match serde_json::from_str::<StreamLine>(trimmed) {
        Ok(StreamLine::Gap { .. }) => {
            out.gaps += 1;
        }
        Ok(ev @ StreamLine::Event { ts_ms, .. }) => {
            if let StreamLine::Event { id, .. } = &ev
                && !seen_ids.insert(id.clone())
            {
                return;
            }
            if after_ts_ms.is_none_or(|min| ts_ms >= min) {
                out.events.push(ev);
            }
        }
        Err(_) => {
            out.anomalies += 1;
        }
    }
}

fn scan_filtered_file_into(
    path: &Path,
    key_substrings: &[&str],
    after_ts_ms: Option<u64>,
    seen_ids: &mut std::collections::HashSet<String>,
    out: &mut FilteredEventStream,
) -> Result<(), String> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        scan_filtered_trimmed_line(line.trim(), key_substrings, after_ts_ms, seen_ids, out);
    }
    Ok(())
}

/// Bounds, gap count, and anomaly count of `<events_dir>` (`archive/*.jsonl.zst`
/// plus `all.jsonl`), computed without materializing `record` DOMs or
/// decompressing intermediate archives.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AllFeedSummary {
    pub oldest_event_ms: Option<u64>,
    pub newest_event_ms: Option<u64>,
    pub gaps: usize,
    pub anomalies: usize,
}

/// Read-only summary of `<events_dir>` for `doctor` and `check` corpus headers.
/// Returns `Ok(None)` when no event feed or archive exists on disk.
pub fn summarize_all_feed(events_dir: &Path) -> Result<Option<AllFeedSummary>, String> {
    if !has_all_feed_on_disk(events_dir) {
        return Ok(None);
    }
    let listing = list_event_archives(events_dir).map_err(|e| e.to_string())?;
    let mut out = AllFeedSummary::default();
    for anomaly in &listing.anomalies {
        if anomaly.kind == crate::log::AnomalyKind::Unrecognized {
            out.anomalies += 1;
        }
    }

    let first_ts_in_archive =
        |arch: &EventArchiveRef, newest: bool| -> Result<Option<u64>, String> {
            let bytes = decompress_archive(&arch.path).map_err(|e| e.to_string())?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|e| format!("{}: invalid UTF-8 ({e})", arch.path.display()))?;
            let mut found: Option<u64> = None;
            for raw in text.lines() {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(StreamLineHead {
                    id: Some(_),
                    ts_ms: Some(ts),
                    record: Some(_),
                    gap: None,
                    ..
                }) = serde_json::from_str::<StreamLineHead>(trimmed)
                {
                    if !newest {
                        return Ok(Some(ts));
                    }
                    found = Some(found.map_or(ts, |prev| prev.max(ts)));
                }
            }
            Ok(found)
        };

    for arch in &listing.archives {
        if let Some(ts) = first_ts_in_archive(arch, false)? {
            out.oldest_event_ms = Some(ts);
            break;
        }
    }

    let all_path = events_dir.join("all.jsonl");
    match fs::File::open(&all_path) {
        Ok(file) => {
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<StreamLineHead>(trimmed) {
                    Ok(StreamLineHead {
                        id: Some(_),
                        ts_ms: Some(ts),
                        record: Some(_),
                        gap: None,
                        ..
                    }) => {
                        out.oldest_event_ms =
                            Some(out.oldest_event_ms.map_or(ts, |prev| prev.min(ts)));
                        out.newest_event_ms =
                            Some(out.newest_event_ms.map_or(ts, |prev| prev.max(ts)));
                    }
                    Ok(StreamLineHead {
                        id: None,
                        ts_ms: None,
                        record: None,
                        gap: Some(_),
                        ..
                    }) => {
                        out.gaps += 1;
                    }
                    _ => {
                        out.anomalies += 1;
                    }
                }
            }
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && fs::symlink_metadata(&all_path).is_err() => {}
        Err(e) => return Err(e.to_string()),
    }

    if out.newest_event_ms.is_none() {
        for arch in listing.archives.iter().rev() {
            if let Some(ts) = first_ts_in_archive(arch, true)? {
                out.newest_event_ms = Some(ts);
                break;
            }
        }
    }

    Ok(Some(out))
}

/// True when `<events_dir>` has an `all.jsonl` entry (including broken symlinks
/// so `Err` surfaces), at least one `YYYY-MM.jsonl.zst` archive, an
/// unrecognized file in `archive/`, or an unreadable `archive/` directory.
///
/// Temp-only `.tmp-*` leftovers in `archive/` with no `all.jsonl` return `false`
/// so `check` reports event rules as `Indeterminate` rather than silently clean
/// (Rule 3a).
pub fn has_all_feed_on_disk(events_dir: &Path) -> bool {
    if fs::symlink_metadata(events_dir.join("all.jsonl")).is_ok() {
        return true;
    }
    match list_event_archives(events_dir) {
        Ok(listing) => {
            !listing.archives.is_empty()
                || listing
                    .anomalies
                    .iter()
                    .any(|a| a.kind == crate::log::AnomalyKind::Unrecognized)
        }
        Err(_) => true,
    }
}

/// Pre-filtered scan across `<events_dir>/archive/YYYY-MM.jsonl.zst` (skipping
/// closed UTC months strictly older than `after_ts_ms`) followed by active
/// `<events_dir>/all.jsonl` (which always carries `Gap`s and crash evidence).
pub fn scan_filtered_all_feed(
    events_dir: &Path,
    key_substrings: &[&str],
    after_ts_ms: Option<u64>,
) -> Result<FilteredEventStream, String> {
    let listing = list_event_archives(events_dir).map_err(|e| e.to_string())?;
    let mut out = FilteredEventStream::default();
    for anomaly in &listing.anomalies {
        if anomaly.kind == crate::log::AnomalyKind::Unrecognized {
            out.anomalies += 1;
        }
    }
    let mut seen_ids = std::collections::HashSet::new();
    for arch in &listing.archives {
        if after_ts_ms.is_none_or(|min| arch.end_exclusive_ms > min) {
            let bytes = decompress_archive(&arch.path).map_err(|e| e.to_string())?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|e| format!("{}: invalid UTF-8 ({e})", arch.path.display()))?;
            for line in text.lines() {
                scan_filtered_trimmed_line(
                    line.trim(),
                    key_substrings,
                    after_ts_ms,
                    &mut seen_ids,
                    &mut out,
                );
            }
        }
    }
    scan_filtered_file_into(
        &events_dir.join("all.jsonl"),
        key_substrings,
        after_ts_ms,
        &mut seen_ids,
        &mut out,
    )?;
    Ok(out)
}

/// Inclusive or strictly exclusive lower timestamp bound for [`read_all_feed_since`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLowerBound {
    /// Keep events with `ts_ms >= bound`.
    Inclusive(u64),
    /// Keep events with `ts_ms > bound` (cursor-friendly).
    Exclusive(u64),
}

impl EventLowerBound {
    fn matches_ts(self, ts_ms: u64) -> bool {
        match self {
            Self::Inclusive(m) => ts_ms >= m,
            Self::Exclusive(m) => ts_ms > m,
        }
    }

    fn archive_overlaps(self, end_exclusive_ms: u64) -> bool {
        match self {
            Self::Inclusive(m) => end_exclusive_ms > m,
            Self::Exclusive(m) => m.checked_add(1).is_some_and(|next| end_exclusive_ms > next),
        }
    }

    fn gap_overlaps(self, gap: &Gap) -> bool {
        match self {
            Self::Inclusive(m) => gap.to_ms.is_none_or(|to| to >= m) || gap.from_ms >= m,
            Self::Exclusive(m) => gap.to_ms.is_none_or(|to| to > m) || gap.from_ms > m,
        }
    }
}

/// One deduplicated event row loaded by [`read_all_feed_since`].
#[derive(Debug, Clone)]
pub struct InspectedEvent {
    pub id: String,
    pub ts_ms: u64,
    pub synced_at_ms: Option<u64>,
    pub record: Value,
}

/// Result of reading `<events_dir>/archive/*.jsonl.zst` + `all.jsonl` for
/// offline inspection (`inspect events`).
#[derive(Debug, Default)]
pub struct InspectedEventFeed {
    pub events: Vec<InspectedEvent>,
    pub gaps: Vec<Gap>,
    pub anomalies: usize,
    pub archives_read: usize,
    pub oldest_ts_ms: Option<u64>,
    pub newest_ts_ms: Option<u64>,
}

/// Read stored events and overlapping [`Gap`] markers across
/// `<events_dir>/archive/YYYY-MM.jsonl.zst` and `<events_dir>/all.jsonl`.
///
/// Closed UTC month archives whose exclusive end lies at or before `lower_bound`
/// are skipped without decompression. Duplicate event IDs across archive and
/// active-log boundaries are deduplicated (I18 / I31), and malformed lines or
/// unrecognized files in `archive/` are counted in `anomalies` rather than
/// silently ignored (Rule 3a).
pub fn read_all_feed_since(
    events_dir: &Path,
    lower_bound: Option<EventLowerBound>,
) -> Result<InspectedEventFeed, String> {
    let listing = list_event_archives(events_dir).map_err(|e| e.to_string())?;
    let mut out = InspectedEventFeed::default();
    for anomaly in &listing.anomalies {
        if anomaly.kind == crate::log::AnomalyKind::Unrecognized {
            out.anomalies += 1;
        }
    }

    let mut seen_ids = std::collections::HashSet::new();
    let mut process_line = |trimmed: &str| {
        if trimmed.is_empty() {
            return;
        }
        match serde_json::from_str::<StreamLineHead>(trimmed) {
            Ok(StreamLineHead {
                id: Some(_),
                ts_ms: Some(ts_ms),
                record: Some(_),
                gap: None,
                ..
            }) => {
                if !lower_bound.is_none_or(|b| b.matches_ts(ts_ms)) {
                    return;
                }
                match serde_json::from_str::<StreamLine>(trimmed) {
                    Ok(StreamLine::Event {
                        id,
                        ts_ms,
                        synced_at_ms,
                        record,
                        ..
                    }) => {
                        if seen_ids.insert(id.clone()) {
                            out.oldest_ts_ms =
                                Some(out.oldest_ts_ms.map_or(ts_ms, |prev| prev.min(ts_ms)));
                            out.newest_ts_ms =
                                Some(out.newest_ts_ms.map_or(ts_ms, |prev| prev.max(ts_ms)));
                            out.events.push(InspectedEvent {
                                id,
                                ts_ms,
                                synced_at_ms,
                                record,
                            });
                        }
                    }
                    _ => out.anomalies += 1,
                }
            }
            Ok(StreamLineHead {
                id: None,
                ts_ms: None,
                record: None,
                gap: Some(gap),
                ..
            }) => {
                if lower_bound.is_none_or(|b| b.gap_overlaps(&gap)) {
                    out.gaps.push(gap);
                }
            }
            _ => out.anomalies += 1,
        }
    };

    for arch in &listing.archives {
        if lower_bound.is_none_or(|b| b.archive_overlaps(arch.end_exclusive_ms)) {
            let bytes = decompress_archive(&arch.path).map_err(|e| e.to_string())?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|e| format!("{}: invalid UTF-8 ({e})", arch.path.display()))?;
            out.archives_read += 1;
            for line in text.lines() {
                process_line(line.trim());
            }
        }
    }

    let all_path = events_dir.join("all.jsonl");
    match fs::File::open(&all_path) {
        Ok(file) => {
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                process_line(line.trim());
            }
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && fs::symlink_metadata(&all_path).is_err() => {}
        Err(e) => return Err(format!("{}: {e}", all_path.display())),
    }

    Ok(out)
}

/// Window-scoped reader over `<events_dir>/archive/*.jsonl.zst` + `all.jsonl`
/// for `diff` attribution (`crate::attribute::feed_state_over` and
/// `feed_has_admin_plane_rows`).
///
/// - `feed_has_admin_plane_rows` inspects `record` ONLY on events inside
///   `[window_start_ms - skew_ms, window_end_ms + skew_ms]`, so full
///   `StreamLine::Event` DOMs are materialized only in that span.
/// - `feed_state_over` inspects `Gap`s, `anomalies`, `oldest_event <= window_start_ms`,
///   and `newest_sync >= window_end_ms`. All `Gap`s and active anomalies stay in
///   `all.jsonl` (`archive_closed_months` never moves them). This reader scans
///   every archive overlapping `[search_start, search_end]`, walks earliest
///   archive(s) until `oldest_event` (`min_ts_witness`) is established, scans
///   `all.jsonl`, and — only if `newest_sync` has not yet reached
///   `window_end_ms` — walks remaining unread archives newest-first until
///   `newest_sync >= window_end_ms` is established (or all archives are checked).
///   Skipped intermediate archives are deliberately not decompressed.
pub fn read_all_feed_for_window(
    events_dir: &Path,
    window_start_ms: u64,
    window_end_ms: u64,
    skew_ms: u64,
) -> Result<(Vec<StreamLine>, usize), SyncError> {
    let search_start = window_start_ms.saturating_sub(skew_ms);
    let search_end = window_end_ms.saturating_add(skew_ms);
    let listing = list_event_archives(events_dir)?;

    struct WindowFeedAcc {
        search_start: u64,
        search_end: u64,
        lines: Vec<StreamLine>,
        in_window_ids: std::collections::HashSet<String>,
        seen_ids: std::collections::HashSet<String>,
        anomalies: usize,
        min_ts_witness: Option<(u64, Option<u64>, String)>,
        max_sync_witness: Option<(u64, u64, String)>,
    }

    impl WindowFeedAcc {
        fn process_line(&mut self, trimmed: &str) {
            if trimmed.is_empty() {
                return;
            }
            match serde_json::from_str::<StreamLineHead>(trimmed) {
                Ok(StreamLineHead {
                    id: Some(id),
                    ts_ms: Some(ts_ms),
                    synced_at_ms,
                    record: Some(_),
                    gap: None,
                    ..
                }) => {
                    if !self.seen_ids.insert(id.clone()) {
                        return;
                    }
                    if self
                        .min_ts_witness
                        .as_ref()
                        .is_none_or(|(min, _, _)| ts_ms < *min)
                    {
                        self.min_ts_witness = Some((ts_ms, synced_at_ms, id.clone()));
                    }
                    if let Some(s) = synced_at_ms
                        && self
                            .max_sync_witness
                            .as_ref()
                            .is_none_or(|(max, _, _)| s > *max)
                    {
                        self.max_sync_witness = Some((s, ts_ms, id.clone()));
                    }
                    if ts_ms >= self.search_start && ts_ms <= self.search_end {
                        match serde_json::from_str::<StreamLine>(trimmed) {
                            Ok(ev) => {
                                self.in_window_ids.insert(id);
                                self.lines.push(ev);
                            }
                            Err(_) => self.anomalies += 1,
                        }
                    }
                }
                Ok(StreamLineHead {
                    id: None,
                    ts_ms: None,
                    record: None,
                    gap: Some(gap),
                    surface,
                    ..
                }) => {
                    self.lines.push(StreamLine::Gap { surface, gap });
                }
                _ => self.anomalies += 1,
            }
        }
    }

    let mut acc = WindowFeedAcc {
        search_start,
        search_end,
        lines: Vec::new(),
        in_window_ids: std::collections::HashSet::new(),
        seen_ids: std::collections::HashSet::new(),
        anomalies: listing
            .anomalies
            .iter()
            .filter(|a| a.kind == crate::log::AnomalyKind::Unrecognized)
            .count(),
        min_ts_witness: None,
        max_sync_witness: None,
    };

    let n_arch = listing.archives.len();
    let mut arch_was_read = vec![false; n_arch];
    for (idx, arch) in listing.archives.iter().enumerate() {
        let overlaps = arch.end_exclusive_ms > search_start && arch.start_ms <= search_end;
        if overlaps || acc.min_ts_witness.is_none() {
            arch_was_read[idx] = true;
            let bytes = decompress_archive(&arch.path)?;
            let text = std::str::from_utf8(&bytes).map_err(|e| {
                SyncError::Io(format!("{}: invalid UTF-8 ({e})", arch.path.display()))
            })?;
            for line in text.lines() {
                acc.process_line(line.trim());
            }
        }
    }

    match fs::File::open(events_dir.join("all.jsonl")) {
        Ok(file) => {
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut buf = String::new();
            loop {
                buf.clear();
                let n = reader
                    .read_line(&mut buf)
                    .map_err(|e| SyncError::Io(e.to_string()))?;
                if n == 0 {
                    break;
                }
                acc.process_line(buf.trim());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(SyncError::Io(e.to_string())),
    }

    // Only walk remaining unread archives newest-first when `all.jsonl` +
    // overlapping archives have not already established a sync timestamp
    // covering `window_end_ms` (e.g., if later syncs ran clockless with
    // `synced_at_ms: None`).
    for (idx, arch) in listing.archives.iter().enumerate().rev() {
        if acc
            .max_sync_witness
            .as_ref()
            .is_some_and(|(s, _, _)| *s >= window_end_ms)
        {
            break;
        }
        if !arch_was_read[idx] {
            let bytes = decompress_archive(&arch.path)?;
            let text = std::str::from_utf8(&bytes).map_err(|e| {
                SyncError::Io(format!("{}: invalid UTF-8 ({e})", arch.path.display()))
            })?;
            for line in text.lines() {
                acc.process_line(line.trim());
            }
        }
    }

    let mut min_witness_id: Option<String> = None;
    if let Some((ts_ms, synced_at_ms, id)) = acc.min_ts_witness
        && !acc.in_window_ids.contains(&id)
    {
        min_witness_id = Some(id.clone());
        acc.lines.push(StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms,
            id,
            ts_ms,
            record: Value::Null,
        });
    }
    if let Some((synced_ms, ts_ms, id)) = acc.max_sync_witness
        && !acc.in_window_ids.contains(&id)
        && min_witness_id.as_deref() != Some(id.as_str())
    {
        acc.lines.push(StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(synced_ms),
            id,
            ts_ms,
            record: Value::Null,
        });
    }

    Ok((acc.lines, acc.anomalies))
}

pub fn read_stream(path: &Path) -> Result<(Vec<StreamLine>, usize), SyncError> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(e) => return Err(SyncError::Io(e.to_string())),
    };
    let mut lines = Vec::new();
    let mut anomalies = 0;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| SyncError::Io(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<StreamLine>(&line) {
            Ok(parsed) => lines.push(parsed),
            Err(_) => anomalies += 1,
        }
    }
    Ok((lines, anomalies))
}

/// Which surfaces a `collect` invocation must touch.
///
/// A function rather than inline flags so that it can be tested: `--events`
/// means "sync the event log", attribution reads three surfaces, so
/// `--events` must refresh all three. Cadence is the operator's choice;
/// completeness is not (I23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncPlan {
    /// Restates `--events`, and kept anyway: the point of this type is that
    /// `collect` reads its surface decisions from ONE place, and an arm that
    /// lives elsewhere is an arm that can drift again.
    pub all_feed: bool,
    pub field_detail_sidecars: bool,
}

pub fn sync_plan(events: bool, backfill: bool) -> SyncPlan {
    SyncPlan {
        all_feed: events,
        // `--backfill` alone is the narrower manual catch-up; `--events`
        // ALWAYS implies the sidecars, because a log where `diff` silently
        // loses its actor names must not be reachable by any flag combination.
        field_detail_sidecars: events || backfill,
    }
}

/// The field-detail surfaces, spelled once. `collect` syncs exactly these and
/// `diff` derives its sidecar filenames from them, so the collector and the
/// reader cannot disagree about the set.
///
/// `admin-activity` is the only carrier of `updates[]` field diffs (Measured:
/// the all feed carries the actor and a join key, not the diffs), and the
/// controller keeps roughly four weeks of it. `device-alert` carries
/// device-plane events. `client-connection` needs a per-MAC path and stays an
/// on-demand query.
///
/// The fixed-size array is deliberate: `diff` destructures it, so gaining or
/// losing a member is a compile error rather than a silent behaviour change.
pub fn backfill_endpoints() -> [Endpoint; 2] {
    [
        Endpoint::SystemLogAdminActivity,
        Endpoint::SystemLogDeviceAlert,
    ]
}

/// One backfill run over one category: page newest-first until a row strictly
/// older than the sidecar's high-water mark (when one is recorded in
/// `SidecarStamp`) or until the controller's floor (empty page), dedupe by id
/// against the category's own file (ids are per-surface artifacts — NEVER
/// checked against `all.jsonl` or any other surface), append ascending, and
/// persist the updated high-water cursor in the sidecar stamp.
pub fn backfill_category<F: Fetcher>(
    fetcher: &F,
    site: &Site,
    store: &EventStore,
    endpoint: &Endpoint,
    now_ms: Option<u64>,
) -> Result<SyncReport, SyncError> {
    let default_rules =
        crate::ruleset::Ruleset::embedded().expect("embedded default ruleset parses");
    backfill_category_with_ruleset(fetcher, site, store, endpoint, now_ms, &default_rules)
}

/// Ruleset-aware backfill category sync so `[capture].scrub` rules apply to live
/// sidecar event capture.
pub fn backfill_category_with_ruleset<F: Fetcher>(
    fetcher: &F,
    site: &Site,
    store: &EventStore,
    endpoint: &Endpoint,
    now_ms: Option<u64>,
    ruleset: &crate::ruleset::Ruleset,
) -> Result<SyncReport, SyncError> {
    let _lock = crate::log::SiteLock::acquire(store.site_dir())
        .map_err(|e| SyncError::Io(e.to_string()))?;
    crate::log::check_no_interrupted_migration(store.site_dir()).map_err(SyncError::Io)?;
    let was_empty = !crate::log::site_has_data_artifacts(store.site_dir());
    crate::log::mark_store_mixed_before_write(store.site_dir(), ruleset.scrub_fingerprint())
        .map_err(|e| SyncError::Io(e.to_string()))?;
    let surface = endpoint.name();
    let path = store.backfill_path(surface);
    let prev_hw: Option<(u64, Vec<String>)> = store
        .load_sidecar_stamp_full(surface)
        .and_then(|s| s.high_water_ts_ms.map(|hw| (hw, s.ids_at_high_water)));

    let mut fresh: Vec<(u64, String, Value)> = Vec::new();
    let mut seen_this_run: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut saw_at_or_below_hw = false;
    let mut saw_strictly_below_hw = false;
    let mut floor_reached = false;
    let mut oldest_seen: Option<u64> = None;
    let mut pages_fetched = 0u64;

    for page_number in 0..MAX_PAGES {
        let body = json!({ "pageNumber": page_number, "pageSize": PAGE_SIZE });
        let result = fetcher.fetch(endpoint, site, Some(&body));
        pages_fetched += 1;
        let ok = match result {
            Ok(ok) => ok,
            Err(fail) => return Err(SyncError::Fetch(fail.error)),
        };
        let rows = match ok.body.get("data").and_then(Value::as_array) {
            Some(rows) => rows,
            None => {
                return Err(SyncError::Shape(format!(
                    "{surface} page {page_number} has no `data` array"
                )));
            }
        };
        if rows.is_empty() {
            floor_reached = true;
            break;
        }
        let mut advanced = false;
        for (index, row) in rows.iter().enumerate() {
            let (ts, id) = identity_of(row).map_err(|why| SyncError::UnparseableRecord {
                page: page_number,
                index,
                why,
            })?;
            oldest_seen = Some(oldest_seen.map_or(ts, |o| o.min(ts)));
            if !seen_this_run.insert(id.clone()) {
                continue;
            }
            advanced = true;
            match &prev_hw {
                Some((hw_ts, hw_ids))
                    if ts < *hw_ts || (ts == *hw_ts && hw_ids.iter().any(|i| i == &id)) =>
                {
                    saw_at_or_below_hw = true;
                    if ts < *hw_ts {
                        saw_strictly_below_hw = true;
                    }
                }
                _ => {
                    let mut scrubbed = row.clone();
                    crate::scrub::scrub_event_record_for_surface(surface, &mut scrubbed, ruleset);
                    fresh.push((ts, id, scrubbed));
                }
            }
        }
        if saw_strictly_below_hw {
            break; // whole page classified first; same-ms ties are exhausted
        }
        if !advanced {
            return Err(SyncError::PagerNotAdvancing { page: page_number });
        }
    }
    if !saw_strictly_below_hw && !floor_reached {
        return Err(SyncError::PageBudgetExhausted {
            pages: pages_fetched,
        });
    }

    // Retention gap (I19a): when a prior sidecar cursor existed, the controller
    // hit its floor, and nothing at or below the cursor appeared, retention
    // pruned the interval between our cursor and the oldest surviving row (or
    // the entire sidecar). Record the hole into the sidecar stream so
    // `field_detail_covers` refuses to assert `VendorSilentOnField` across it.
    let gap = match (&prev_hw, saw_at_or_below_hw, floor_reached) {
        (Some((hw_ts, _)), false, true) => Some(Gap {
            from_ms: *hw_ts,
            to_ms: oldest_seen,
            detected_at_ms: now_ms,
        }),
        _ => None,
    };

    // Advance the high water over everything CLASSIFIED fresh before tail
    // dedupe (same crash-recovery discipline as `sync_events`).
    let classified_high_water = fresh.iter().map(|(ts, _, _)| *ts).max();
    let ids_at_classified_high_water: Vec<String> = match classified_high_water {
        Some(hw) => fresh
            .iter()
            .filter(|(ts, _, _)| *ts == hw)
            .map(|(_, id, _)| id.clone())
            .collect(),
        None => Vec::new(),
    };

    // Dedupe against this surface's own file (at or above prior high water, or
    // whole file when no cursor exists yet), then append oldest-first.
    let tail = store.scan_file_tail(&path, prev_hw.as_ref().map(|(hw, _)| *hw))?;
    if !tail.ids.is_empty() {
        let tail_ids: std::collections::HashSet<&str> =
            tail.ids.iter().map(String::as_str).collect();
        fresh.retain(|(_, id, _)| !tail_ids.contains(id.as_str()));
    }
    let gap_to_append = gap.clone().filter(|g| {
        tail.last_gap
            .as_ref()
            .is_none_or(|last| (last.from_ms, last.to_ms) != (g.from_ms, g.to_ms))
    });
    fresh.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));

    let mut lines = Vec::with_capacity(fresh.len() + usize::from(gap_to_append.is_some()));
    if let Some(g) = &gap_to_append {
        lines.push(
            serde_json::to_string(&StreamLine::Gap {
                surface: surface.to_string(),
                gap: g.clone(),
            })
            .map_err(|e| SyncError::Io(e.to_string()))?,
        );
    }
    for (ts, id, record) in &fresh {
        lines.push(
            serde_json::to_string(&StreamLine::Event {
                surface: surface.to_string(),
                synced_at_ms: now_ms,
                id: id.clone(),
                ts_ms: *ts,
                record: record.clone(),
            })
            .map_err(|e| SyncError::Io(e.to_string()))?,
        );
    }
    if !lines.is_empty() {
        store.append_lines_to(&path, &lines)?;
    }

    let (next_hw_ts, next_hw_ids) = match (&prev_hw, classified_high_water) {
        (Some((old_hw, old_ids)), Some(hw)) if hw == *old_hw => {
            let mut ids = old_ids.clone();
            for id in ids_at_classified_high_water {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            (Some(hw), ids)
        }
        (_, Some(hw)) => (Some(hw), ids_at_classified_high_water),
        (Some((old_hw, old_ids)), None) => (Some(*old_hw), old_ids.clone()),
        (None, None) => (None, Vec::new()),
    };

    // Record the ASK and updated high-water cursor, whether or not anything
    // arrived.
    store.write_sidecar_stamp(surface, now_ms, next_hw_ts, next_hw_ids)?;
    crate::log::init_store_stamp_after_first_write(
        store.site_dir(),
        was_empty,
        ruleset.scrub_fingerprint(),
    )
    .map_err(|e| SyncError::Io(e.to_string()))?;

    Ok(SyncReport {
        appended: fresh.len(),
        pages_fetched,
        gap,
        floor_reached,
        new_high_water_ts_ms: next_hw_ts,
        tail_anomalies: tail.anomalies,
        // Measured, not assumed (rule 3: a hardcoded zero would be a
        // non-measurement wearing a number). Covers both the events dir and
        // backfill/, so the stamp writer's temp files count too.
        stale_temp_files: store.stale_temp_files()?,
    })
}

/// Filename for the append-only collector run ledger under `<site_dir>/`.
pub const COLLECTOR_RUNS_FILE: &str = "collector_runs.jsonl";

/// One `collect` invocation outcome, recorded append-only so `check` can
/// detect recurring transport or auth failures that leave no snapshot artifact
/// behind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectorRun {
    /// Wall-clock unix milliseconds when the run finished (`None` ⇐ clock
    /// unavailable, rule 3).
    pub ts_ms: Option<u64>,
    /// Requested modes joined with `+`, e.g. `"snapshot"` or `"snapshot+events"`.
    pub mode: String,
    pub ok: bool,
    pub error: Option<String>,
}

/// Append one [`CollectorRun`] to `<site_dir>/collector_runs.jsonl` under
/// [`crate::log::SiteLock`], enforcing `0600` file permissions, O(1) tail
/// newline termination (preserving torn-write evidence), and `fsync`.
pub fn append_collector_run(site_dir: &Path, run: &CollectorRun) -> Result<(), String> {
    crate::log::ensure_private_dir(site_dir).map_err(|e| e.to_string())?;
    let _lock = crate::log::SiteLock::acquire(site_dir).map_err(|e| e.to_string())?;
    crate::log::check_no_interrupted_migration(site_dir)?;
    let path = site_dir.join(COLLECTOR_RUNS_FILE);
    let line = serde_json::to_string(run).map_err(|e| e.to_string())?;
    let needs_terminator = file_needs_newline_terminator(&path).map_err(|e| e.to_string())?;
    let mut buffer = String::with_capacity(line.len() + 2);
    if needs_terminator {
        buffer.push('\n');
    }
    buffer.push_str(&line);
    buffer.push('\n');
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    crate::log::set_private_file_perms(&path).map_err(|e| e.to_string())?;
    file.write_all(buffer.as_bytes())
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

/// Read all recorded [`CollectorRun`] entries from
/// `<site_dir>/collector_runs.jsonl` without creating any directories or files.
/// A missing file returns `Ok((Vec::new(), 0))`. Malformed non-empty lines are
/// counted and returned rather than aborting (rule 3a: torn-write evidence).
pub fn read_collector_runs(site_dir: &Path) -> Result<(Vec<CollectorRun>, usize), String> {
    let path = site_dir.join(COLLECTOR_RUNS_FILE);
    let file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(e) => return Err(e.to_string()),
    };
    let mut runs = Vec::new();
    let mut unparsable = 0usize;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<CollectorRun>(&line) {
            Ok(run) => runs.push(run),
            Err(_) => unparsable += 1,
        }
    }
    Ok((runs, unparsable))
}

/// Canonical backfill surface identifier for a client's connection log:
/// `client_connection_<12hex>` (lowercase, colons stripped).
pub fn client_connection_surface(mac: &Mac) -> String {
    let hex: String = mac.as_str().chars().filter(|c| *c != ':').collect();
    format!("client_connection_{hex}")
}

/// On-demand per-client connection log sync (`Endpoint::SystemLogClientConnection`).
///
/// Fetches the V2 bare JSON array for `mac`, validates every row before
/// writing (all-or-nothing), deduplicates against
/// `events/backfill/client_connection_<12hex>.jsonl` under `SiteLock`, appends
/// ascending with `fsync`, and updates its sidecar stamp.
pub fn sync_client_connection<F: Fetcher>(
    fetcher: &F,
    site: &Site,
    store: &EventStore,
    mac: &Mac,
    now_ms: Option<u64>,
) -> Result<SyncReport, SyncError> {
    let default_rules =
        crate::ruleset::Ruleset::embedded().expect("embedded default ruleset parses");
    sync_client_connection_with_ruleset(fetcher, site, store, mac, now_ms, &default_rules)
}

/// Ruleset-aware per-client connection log sync.
pub fn sync_client_connection_with_ruleset<F: Fetcher>(
    fetcher: &F,
    site: &Site,
    store: &EventStore,
    mac: &Mac,
    now_ms: Option<u64>,
    ruleset: &crate::ruleset::Ruleset,
) -> Result<SyncReport, SyncError> {
    let _lock = crate::log::SiteLock::acquire(store.site_dir())
        .map_err(|e| SyncError::Io(e.to_string()))?;
    crate::log::check_no_interrupted_migration(store.site_dir()).map_err(SyncError::Io)?;
    let was_empty = !crate::log::site_has_data_artifacts(store.site_dir());
    crate::log::mark_store_mixed_before_write(store.site_dir(), ruleset.scrub_fingerprint())
        .map_err(|e| SyncError::Io(e.to_string()))?;
    let surface = client_connection_surface(mac);
    let path = store.backfill_path(&surface);
    let endpoint = Endpoint::SystemLogClientConnection { mac: mac.clone() };

    let ok = match fetcher.fetch(&endpoint, site, None) {
        Ok(ok) => ok,
        Err(fail) => return Err(SyncError::Fetch(fail.error)),
    };
    let rows = match ok.body.as_array() {
        Some(rows) => rows,
        None => {
            return Err(SyncError::Shape(format!(
                "{surface} response is not a bare JSON array"
            )));
        }
    };

    let mut fresh: Vec<(u64, String, Value)> = Vec::new();
    let mut seen_this_run: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (index, row) in rows.iter().enumerate() {
        let (ts, id) = identity_of(row).map_err(|why| SyncError::UnparseableRecord {
            page: 0,
            index,
            why,
        })?;
        if !seen_this_run.insert(id.clone()) {
            continue;
        }
        let mut scrubbed = row.clone();
        crate::scrub::scrub_event_record_for_surface(
            "system_log_client_connection",
            &mut scrubbed,
            ruleset,
        );
        fresh.push((ts, id, scrubbed));
    }

    let classified_high_water = fresh.iter().map(|(ts, _, _)| *ts).max();
    let ids_at_classified_high_water: Vec<String> = match classified_high_water {
        Some(hw) => fresh
            .iter()
            .filter(|(ts, _, _)| *ts == hw)
            .map(|(_, id, _)| id.clone())
            .collect(),
        None => Vec::new(),
    };

    let tail = store.scan_file_tail(&path, None)?;
    if !tail.ids.is_empty() {
        let tail_ids: std::collections::HashSet<&str> =
            tail.ids.iter().map(String::as_str).collect();
        fresh.retain(|(_, id, _)| !tail_ids.contains(id.as_str()));
    }
    fresh.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));

    let mut lines = Vec::with_capacity(fresh.len());
    for (ts, id, record) in &fresh {
        lines.push(
            serde_json::to_string(&StreamLine::Event {
                surface: surface.clone(),
                synced_at_ms: now_ms,
                id: id.clone(),
                ts_ms: *ts,
                record: record.clone(),
            })
            .map_err(|e| SyncError::Io(e.to_string()))?,
        );
    }
    if !lines.is_empty() {
        store.append_lines_to(&path, &lines)?;
    }

    let prev_hw = store
        .load_sidecar_stamp_full(&surface)
        .and_then(|s| s.high_water_ts_ms.map(|hw| (hw, s.ids_at_high_water)));
    let (next_hw_ts, next_hw_ids) = match (&prev_hw, classified_high_water) {
        (Some((old_hw, old_ids)), Some(hw)) if hw == *old_hw => {
            let mut ids = old_ids.clone();
            for id in ids_at_classified_high_water {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            (Some(hw), ids)
        }
        (Some((old_hw, old_ids)), Some(hw)) if hw < *old_hw => (Some(*old_hw), old_ids.clone()),
        (_, Some(hw)) => (Some(hw), ids_at_classified_high_water),
        (Some((old_hw, old_ids)), None) => (Some(*old_hw), old_ids.clone()),
        (None, None) => (None, Vec::new()),
    };
    store.write_sidecar_stamp(&surface, now_ms, next_hw_ts, next_hw_ids)?;
    crate::log::init_store_stamp_after_first_write(
        store.site_dir(),
        was_empty,
        ruleset.scrub_fingerprint(),
    )
    .map_err(|e| SyncError::Io(e.to_string()))?;

    Ok(SyncReport {
        appended: fresh.len(),
        pages_fetched: 1,
        gap: None,
        floor_reached: true,
        new_high_water_ts_ms: next_hw_ts,
        tail_anomalies: tail.anomalies,
        stale_temp_files: store.stale_temp_files()?,
    })
}

/// Extract (timestamp, id) from a vendor row. Evidence, graded per key:
/// top-level `id` + integer-ms `timestamp` is Measured twice over — 12/12
/// rows of the committed roams fixture, and 4,225/4,225 rows of the first
/// live `all` sync (2026-08-29; zero `_id`, zero gaps). The `_id` fallback
/// remains ASSUMED and dormant (v1-envelope naming convention; no observed
/// row exhibits it); when both keys exist, `id` wins, deliberately. On any
/// shape neither key covers, this function fails LOUDLY rather than
/// guessing.
fn identity_of(row: &Value) -> Result<(u64, String), String> {
    let id = row
        .get("id")
        .or_else(|| row.get("_id"))
        .and_then(Value::as_str)
        .ok_or("no string `id` or `_id`")?
        .to_string();
    if crate::scrub::has_secret_content(&id) {
        return Err("event `id` contains secret-shaped material; refusing to persist in stream header or cursor".to_string());
    }
    let ts = row
        .get("timestamp")
        .and_then(Value::as_u64)
        .ok_or("no numeric `timestamp`")?;
    Ok((ts, id))
}

/// Is this row at or below the high-water mark (already synced)?
fn already_synced(cursor: &Cursor, ts: u64, id: &str) -> bool {
    ts < cursor.high_water_ts_ms
        || (ts == cursor.high_water_ts_ms && cursor.ids_at_high_water.iter().any(|i| i == id))
}

/// Sync the `all` feed once. Newest-first paging until a row at or below the
/// cursor appears or the floor (empty page) is reached; every row classified
/// independently of intra-page order; the whole batch appended ascending in
/// one write, then the cursor advanced — crash between the two is recovered
/// by the tail-id dedupe on the next run.
pub fn sync_events<F: Fetcher>(
    fetcher: &F,
    site: &Site,
    store: &EventStore,
    now_ms: Option<u64>,
) -> Result<SyncReport, SyncError> {
    let default_rules =
        crate::ruleset::Ruleset::embedded().expect("embedded default ruleset parses");
    sync_events_with_ruleset(fetcher, site, store, now_ms, &default_rules)
}

/// Ruleset-aware site event feed sync.
pub fn sync_events_with_ruleset<F: Fetcher>(
    fetcher: &F,
    site: &Site,
    store: &EventStore,
    now_ms: Option<u64>,
    ruleset: &crate::ruleset::Ruleset,
) -> Result<SyncReport, SyncError> {
    let _lock = crate::log::SiteLock::acquire(store.site_dir())
        .map_err(|e| SyncError::Io(e.to_string()))?;
    crate::log::check_no_interrupted_migration(store.site_dir()).map_err(SyncError::Io)?;
    let was_empty = !crate::log::site_has_data_artifacts(store.site_dir());
    crate::log::mark_store_mixed_before_write(store.site_dir(), ruleset.scrub_fingerprint())
        .map_err(|e| SyncError::Io(e.to_string()))?;
    let cursor = store.load_cursor()?;

    let mut fresh: Vec<(u64, String, Value)> = Vec::new();
    let mut seen_this_run: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Two flags where one "crossed" flag would lose events: CONTINUITY
    // (any row at-or-below the high
    // water — kills the Gap condition) and STOP (a row STRICTLY below — only
    // then can no later page carry boundary-millisecond ties). Stopping on
    // mere continuity silently drops a same-millisecond event that the
    // vendor ordered onto the next page; stopping only on strictly-older
    // while gap-checking on strictly-older would invent a Gap whenever the
    // boundary row is the oldest the controller retains.
    let mut saw_at_or_below_hw = false;
    let mut saw_strictly_below_hw = false;
    let mut floor_reached = false;
    let mut oldest_seen: Option<u64> = None;
    let mut pages_fetched = 0u64;

    for page_number in 0..MAX_PAGES {
        let body = json!({ "pageNumber": page_number, "pageSize": PAGE_SIZE });
        let result = fetcher.fetch(&Endpoint::SystemLogAll, site, Some(&body));
        pages_fetched += 1;

        let ok = match result {
            Ok(ok) => ok,
            Err(fail) => return Err(SyncError::Fetch(fail.error)),
        };
        let rows = match ok.body.get("data").and_then(Value::as_array) {
            Some(rows) => rows,
            None => {
                return Err(SyncError::Shape(format!(
                    "page {page_number} has no `data` array — cannot distinguish rows from noise"
                )));
            }
        };
        if rows.is_empty() {
            floor_reached = true;
            break;
        }

        let mut advanced = false;
        for (index, row) in rows.iter().enumerate() {
            let (ts, id) = identity_of(row).map_err(|why| SyncError::UnparseableRecord {
                page: page_number,
                index,
                why,
            })?;
            oldest_seen = Some(oldest_seen.map_or(ts, |o| o.min(ts)));
            if !seen_this_run.insert(id.clone()) {
                continue; // page-overlap duplicate within this run
            }
            advanced = true;
            match &cursor {
                Some(c) if already_synced(c, ts, &id) => {
                    saw_at_or_below_hw = true;
                    if ts < c.high_water_ts_ms {
                        saw_strictly_below_hw = true;
                    }
                }
                _ => {
                    let mut scrubbed = row.clone();
                    crate::scrub::scrub_event_record_for_surface(
                        "system_log_all",
                        &mut scrubbed,
                        ruleset,
                    );
                    fresh.push((ts, id, scrubbed));
                }
            }
        }
        if saw_strictly_below_hw {
            break; // the whole page was classified first; ties are exhausted
        }
        if !advanced {
            return Err(SyncError::PagerNotAdvancing { page: page_number });
        }
    }
    if !saw_strictly_below_hw && !floor_reached {
        return Err(SyncError::PageBudgetExhausted {
            pages: pages_fetched,
        });
    }

    // Retention gap (I19a): we had a cursor, we hit the floor, and nothing at
    // or below the cursor ever appeared — the interval between the cursor and
    // the oldest surviving event (or the whole feed) was pruned. Continuity
    // is `saw_at_or_below_hw`: a boundary-millisecond row alone proves the
    // stream still reaches our cursor, so it must suppress the Gap even
    // though it never triggers the strictly-older stop.
    let gap = match (&cursor, saw_at_or_below_hw, floor_reached) {
        (Some(c), false, true) => Some(Gap {
            from_ms: c.high_water_ts_ms,
            to_ms: oldest_seen, // None ⇐ the feed came back entirely empty
            detected_at_ms: now_ms,
        }),
        _ => None,
    };

    // The cursor advances over everything CLASSIFIED fresh, not merely what
    // survives dedupe below: a row dropped by the tail scan is already
    // durable in the file (that is why it was dropped), so it counts toward
    // the high water. Without this, a crash-recovered run would repair the
    // stream but leave the cursor stale forever
    // (`crash_between_append_and_cursor_does_not_duplicate`).
    let classified_high_water = fresh.iter().map(|(ts, _, _)| *ts).max();
    let ids_at_classified_high_water: Vec<String> = match classified_high_water {
        Some(hw) => fresh
            .iter()
            .filter(|(ts, _, _)| *ts == hw)
            .map(|(_, id, _)| id.clone())
            .collect(),
        None => Vec::new(),
    };

    // Crash recovery: drop anything already in the file tail (append happened,
    // cursor write didn't). First run scans the whole file for the same reason.
    let tail = store.scan_tail(cursor.as_ref().map(|c| c.high_water_ts_ms))?;
    if !tail.ids.is_empty() {
        let tail_ids: std::collections::HashSet<&str> =
            tail.ids.iter().map(String::as_str).collect();
        fresh.retain(|(_, id, _)| !tail_ids.contains(id.as_str()));
    }

    // A gap identical to the last recorded one (same interval) is already on
    // the record; re-appending it every cron tick would bury evidence in
    // repetition. A DIFFERENT interval is a new fact and is written.
    let gap_to_append = gap.clone().filter(|g| {
        tail.last_gap
            .as_ref()
            .is_none_or(|last| (last.from_ms, last.to_ms) != (g.from_ms, g.to_ms))
    });

    // Oldest-first on disk: ascending timestamp, id as a total tiebreaker.
    fresh.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));

    let mut lines = Vec::with_capacity(fresh.len() + 1);
    if let Some(g) = &gap_to_append {
        lines.push(
            serde_json::to_string(&StreamLine::Gap {
                surface: "all".to_string(),
                gap: g.clone(),
            })
            .map_err(|e| SyncError::Io(e.to_string()))?,
        );
    }
    for (ts, id, record) in &fresh {
        lines.push(
            serde_json::to_string(&StreamLine::Event {
                surface: "all".to_string(),
                synced_at_ms: now_ms,
                id: id.clone(),
                ts_ms: *ts,
                record: record.clone(),
            })
            .map_err(|e| SyncError::Io(e.to_string()))?,
        );
    }
    if !lines.is_empty() {
        store.append_lines(&lines)?;
    }

    // Advance the cursor only after the append is durable. When new events
    // arrive at the exact prior high-water millisecond (a same-ms tie with no
    // strictly newer event), UNION the prior ids at that millisecond instead of
    // overwriting them — dropping prior ids lets already-synced ties re-enter
    // `fresh` and ping-pong on subsequent ticks.
    let next_cursor = match (&cursor, classified_high_water) {
        (Some(old), Some(hw)) if hw == old.high_water_ts_ms => {
            let mut ids = old.ids_at_high_water.clone();
            for id in ids_at_classified_high_water {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            Some(Cursor {
                surface: "all".to_string(),
                high_water_ts_ms: hw,
                ids_at_high_water: ids,
                last_synced_at_ms: now_ms,
            })
        }
        (_, Some(hw)) => Some(Cursor {
            surface: "all".to_string(),
            high_water_ts_ms: hw,
            ids_at_high_water: ids_at_classified_high_water,
            last_synced_at_ms: now_ms,
        }),
        (Some(old), None) => Some(Cursor {
            last_synced_at_ms: now_ms,
            ..old.clone()
        }),
        (None, None) => None, // first run, empty feed: nothing to remember yet
    };
    if let Some(c) = &next_cursor {
        store.write_cursor(c)?;
        let earliest_active = match (tail.min_event_ts, fresh.first().map(|(ts, _, _)| *ts)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some(min_ts) = earliest_active {
            let (y, m, _) = crate::quiet::date_of_ms(min_ts);
            let (ny, nm) = next_month(y, m);
            if (1970..=9999).contains(&y)
                && let Some(end_ms) = month_start_ms(ny, nm)
                && c.high_water_ts_ms >= end_ms.saturating_add(ARCHIVE_GRACE_MS)
            {
                store.archive_closed_months(&_lock, c.high_water_ts_ms)?;
            }
        }
    }
    crate::log::init_store_stamp_after_first_write(
        store.site_dir(),
        was_empty,
        ruleset.scrub_fingerprint(),
    )
    .map_err(|e| SyncError::Io(e.to_string()))?;

    Ok(SyncReport {
        appended: fresh.len(),
        pages_fetched,
        gap,
        floor_reached,
        new_high_water_ts_ms: next_cursor.map(|c| c.high_water_ts_ms),
        tail_anomalies: tail.anomalies,
        stale_temp_files: store.stale_temp_files()?,
    })
}
