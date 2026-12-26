//! The append-only snapshot store — the raw layer everything else reads.
//!
//! A snapshot is one self-describing artifact: schema version, collector
//! version, controller identity, the reachability matrix (I9), and every raw
//! response verbatim. It is written atomically
//! (temp file + rename in the same directory, so a torn write is impossible),
//! compressed with zstd, and never modified afterwards: this module exposes
//! append and read, and nothing else (I1).
//!
//! Two hashes, because one would be asked to do two jobs:
//! - the **integrity hash** (filename) covers the exact pre-compression
//!   serialization, truncated to 48 bits — corruption evidence (not
//!   tamper-proofing), verified on every load; corruption of the compressed
//!   frame itself fails loudly as a zstd error instead;
//! - the **drift hash** (header) covers only the *config projection*, so an
//!   unchanged configuration yields an identical drift hash while telemetry
//!   churns freely. The classifier is the vendor's own config/telemetry
//!   naming split (`radio_table` vs `radio_table_stats`, `rest/*` vs
//!   `stat/*`); its enumeration below is bound to the registry through
//!   `Endpoint::is_config` — an exhaustive match the compiler forces every
//!   new variant through — plus the binding test that forces projection
//!   coverage for anything declared config. Wording deliberate: the chain is
//!   compiler-then-test, not this file's own discipline.
//!
//! Durability caveat, stated plainly: the write path fsyncs the file and the
//! directory, but macOS fsync does not guarantee platter durability without
//! F_FULLFSYNC — a power cut immediately after `append` returns can lose the
//! (complete, uncorrupted) newest artifact. Lost is not torn: the store never
//! exposes a partial file, and a lost snapshot degrades resolution, never
//! correctness.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::ruleset::Ruleset;

/// Current artifact schema. Readers reject anything newer OR pre-v6 unscrubbed
/// schemas (I8 / I21a): run `uniscope migrate` to upgrade legacy stores.
pub const SCHEMA: u32 = 6;

/// Maximum decompressed snapshot payload size (128 MiB). Caps memory usage so
/// corrupted or hostile zstd frames (decompression bombs) fail loudly instead
/// of exhausting RAM.
pub const MAX_SNAPSHOT_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;

/// Decompress a zstd frame with a strict upper bound on output size. Reads at
/// most `max_bytes + 1` bytes through a streaming decoder so a decompression
/// bomb fails loudly with [`StoreError::Io`] instead of exhausting RAM.
pub fn decompress_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, StoreError> {
    use std::io::Read;

    let decoder =
        zstd::stream::read::Decoder::new(compressed).map_err(|e| StoreError::Io(e.to_string()))?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut limited = decoder.take(limit);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| StoreError::Io(e.to_string()))?;
    if out.len() > max_bytes {
        return Err(StoreError::Io(format!(
            "decompressed size exceeds limit of {max_bytes} bytes"
        )));
    }
    Ok(out)
}
// SCHEMA history. A bump marks a change to persisted artifact or projection
// semantics; normal readers require SCHEMA (6), while `uniscope migrate`
// loads 1–6 via `SnapshotStore::load_for_migrate` and upgrades in place:
//   5 → 6  omit credential fields before hashing/compression and record
//          per-surface `withheld` paths (I21a); clean break requiring
//          `uniscope migrate` on legacy stores.
//   4 → 5  nested arrays are sorted by the same row key `diff` joins on
//          (I24). Before, a reordered nested array keyed by something other
//          than `name` moved the drift hash while `diff` reported nothing.
//   3 → 4  classification became nested: `port_table` is configuration
//          with reading leaves, so the projection recurses.
//   2 → 3  classification moved out of the binary into the ruleset and
//          `stat_device` became exclude-mode. Each snapshot records its
//          ruleset fingerprint in `drift_basis` from here on.
//   1 → 2  nested named arrays are sorted by name.

/// One snapshot artifact. Everything needed to interpret it five years from
/// now, with no code available, is inside it.
#[derive(Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    /// Which collector wrote this artifact: crate version plus the git revision
    /// it was built from, e.g. `1.0.0+g814d7c2f1a3b`, or `+gunknown` when
    /// the build could not identify itself.
    ///
    /// The revision half is load-bearing and the crate version half is not:
    /// the crate version is the same for every commit between two releases, so
    /// on its own it cannot tell a stale collector from a current one. A stamp
    /// that never varies is worse than no stamp: it looks like a check is
    /// available.
    ///
    /// It answers "WHICH binary wrote this", definitively and always. It does
    /// NOT answer "does the difference matter" — two revisions differ on every
    /// commit, including ones that change nothing a snapshot can see. That
    /// question belongs to `governance.collector_behind_binary`, which compares
    /// the recorded surface set against the planned one and names what is
    /// missing. Neither subsumes the other: this catches drift the endpoint set
    /// is blind to (a rule change, a parser fix), and the endpoint set catches
    /// consequence this cannot express.
    pub collector: String,
    pub controller: ControllerInfo,
    /// Local wall-clock when collection started. `None` ⇐ clock unavailable —
    /// recorded as absent, never coalesced (rule 3).
    pub collected_at_ms: Option<u64>,
    /// Bare u64 on purpose, unlike the wall-clock fields: durations come from
    /// the monotonic clock, which cannot fail the way wall time can.
    pub duration_ms: u64,
    /// Hex sha256 over the canonicalized config projection. Comparable
    /// between snapshots of the same schema version; a serializer change that
    /// could alter canonical bytes must bump SCHEMA.
    pub drift_hash: String,
    /// What fed the drift hash, spelled out so the artifact explains itself.
    pub drift_basis: Vec<String>,
    /// Per-surface deduplicated paths omitted at capture by `[capture]` scrub rules (I21a).
    /// Empty `{}` when nothing matched — distinct from an unscrubbed pre-v6
    /// artifact, which lacks this field and carries `schema < 6`.
    pub withheld: BTreeMap<String, Vec<String>>,
    /// The reachability matrix (I9): completeness is data, not metadata.
    pub fetches: Vec<FetchRecord>,
    /// Retained responses (I21/I21a), keyed by registry endpoint name. Key
    /// order and body key order are preserved on round-trip (serde_json
    /// preserve_order).
    pub responses: Map<String, Value>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ControllerInfo {
    pub base_url: String,
    /// The controller-internal site name, resolved per I12.
    pub site_internal_name: String,
    /// Controller/network application version when known.
    pub version: Option<String>,
}

/// One row of the reachability matrix. A snapshot with three failed endpoints
/// is a valid snapshot that says so (I9); zero rows is a recorded fact
/// distinct from failure and from health (I10).
#[derive(Debug, Serialize, Deserialize)]
pub struct FetchRecord {
    pub endpoint: String,
    pub method: String,
    pub path: String,
    #[serde(flatten)]
    pub outcome: FetchOutcome,
    /// `None` ⇐ the exchange never happened (skipped or refused pre-I/O) —
    /// a non-measurement is recorded as absent, never as a plausible 0
    /// (rule 3).
    pub latency_ms: Option<u64>,
    /// `None` ⇐ clock unavailable at fetch time (rule 3).
    pub fetched_at_ms: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum FetchOutcome {
    /// The endpoint answered. `rows: Some(0)` means "answered with nothing" —
    /// a different fact from `Failed` and from "healthy" (I10). `rows: None`
    /// means the response shape defied counting; the verbatim body remains.
    Ok { envelope: String, rows: Option<u64> },
    /// The exchange failed. The error text is data; `collect` records it and
    /// keeps going.
    Failed { error: String },
}

/// Errors from the store. Deliberately small: the store appends and reads.
#[derive(Debug)]
pub enum StoreError {
    Io(String),
    /// Persisted bytes do not hash to the filename's integrity hash.
    IntegrityMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
    /// The snapshot's `drift_hash` header does not match a recompute over its
    /// own `responses` — refused at write time (a durable lie is worse than a
    /// loud error).
    DriftHashInconsistent {
        header: String,
        recomputed: String,
    },
    /// Artifact schema is newer than this reader understands (I8).
    SchemaFromTheFuture {
        found: u32,
        supported: u32,
    },
    /// Artifact predates the `SCHEMA = 6` credential-scrubbing cutover (I21a).
    LegacySchemaRequiresMigrate {
        found: u32,
        required: u32,
    },
    /// Site internal name contains path-traversal or separator characters.
    InvalidSite(String),
    Parse(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "store I/O: {e}"),
            StoreError::IntegrityMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch for {}: filename says {expected}, bytes hash to {actual}",
                path.display()
            ),
            StoreError::SchemaFromTheFuture { found, supported } => write!(
                f,
                "snapshot schema {found} is newer than supported {supported}; refusing to guess"
            ),
            StoreError::LegacySchemaRequiresMigrate { found, required } => write!(
                f,
                "snapshot uses legacy unscrubbed schema {found} (required: {required}); \
                 run `uniscope migrate` (or `uniscope migrate --dry-run` to preview)"
            ),
            StoreError::DriftHashInconsistent { header, recomputed } => write!(
                f,
                "drift hash header {header} does not match recompute {recomputed}; refusing to persist a lying header"
            ),
            StoreError::InvalidSite(msg) => f.write_str(msg),
            StoreError::Parse(e) => write!(f, "snapshot parse: {e}"),
        }
    }
}

/// Reject site names that could escape `<root>/sites/<site>/` on disk or alter
/// a controller request path. The grammar lives on [`crate::types::Site`].
pub fn validate_site_name(name: &str) -> Result<(), String> {
    crate::types::Site::resolved(name).map(|_| ())
}

/// Create `path` (and parents) and restrict the leaf directory to `0700` on
/// Unix, because L0 snapshots store verbatim `rest_wlanconf` and `stat_device`
/// payloads containing wireless keys.
pub(crate) fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Restrict a newly written store file to `0600` on Unix.
pub(crate) fn set_private_file_perms(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

static TMP_NONCE: AtomicU64 = AtomicU64::new(0);

/// Process-local monotonic nonce for temporary filenames so concurrent threads
/// in one process never collide on a temp path.
pub(crate) fn next_tmp_nonce() -> u64 {
    TMP_NONCE.fetch_add(1, Ordering::Relaxed)
}

/// Advisory exclusive lock for one site directory (`<site_dir>/.lock`).
///
/// Uses Rust 1.94's standard library `File::lock()` so overlapping cron runs
/// serialize writes to snapshots, event streams, sidecars, and the ledger
/// without duplicate batches or TOCTOU tail races. Dropping `SiteLock` closes
/// the descriptor and releases the OS lock cleanly.
pub struct SiteLock {
    #[allow(dead_code)]
    file: fs::File,
    exclusive: bool,
}

impl SiteLock {
    pub fn acquire(site_dir: &Path) -> std::io::Result<Self> {
        ensure_private_dir(site_dir)?;
        let lock_path = site_dir.join(".lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        set_private_file_perms(&lock_path)?;
        file.lock()?;
        Ok(SiteLock {
            file,
            exclusive: true,
        })
    }

    /// Acquire a shared (reader) lock on `<site_dir>/.lock` ONLY when the lock
    /// file already exists. Returns `Ok(None)` when absent so read-only verbs
    /// never create `.lock` or parent directories on disk.
    pub fn acquire_shared_if_exists(site_dir: &Path) -> std::io::Result<Option<Self>> {
        let lock_path = site_dir.join(".lock");
        let file = match fs::File::open(&lock_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        file.lock_shared()?;
        Ok(Some(SiteLock {
            file,
            exclusive: false,
        }))
    }

    pub fn is_exclusive(&self) -> bool {
        self.exclusive
    }
}

/// Write `bytes` to `tmp` with `0600` perms, `fsync` the file, atomically
/// rename onto `dest`, and `fsync` `parent_dir`.
pub(crate) fn write_atomic_fsync(
    tmp: &Path,
    dest: &Path,
    parent_dir: &Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    {
        let mut f = fs::File::create(tmp)?;
        // Restrict permissions BEFORE moving into place so no window exists
        // where secret-bearing artifacts are readable by other local users.
        set_private_file_perms(tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(tmp, dest)?;
    // On POSIX, fsync the parent directory so the rename itself survives a
    // crash — and if the directory cannot be opened for syncing, that is an
    // error, not a shrug. On Windows, `File::open` on a directory fails with
    // `ERROR_ACCESS_DENIED` (os error 5) because Win32 requires
    // `FILE_FLAG_BACKUP_SEMANTICS` and NTFS journals directory metadata updates
    // on rename.
    #[cfg(unix)]
    fs::File::open(parent_dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = parent_dir;
    Ok(())
}

const INDEX_FILENAME: &str = "index.json";
const INDEX_SCHEMA: u32 = 1;

/// Filename for the site-level store schema and capture-scrub floor stamp.
pub const STORE_STAMP_FILENAME: &str = "store.json";

/// Site-wide floor stamp (`<site_dir>/store.json`) recording the minimum
/// snapshot schema and capture-scrub fingerprint guaranteed across every
/// persisted snapshot and event file in `<site_dir>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStamp {
    pub schema: u32,
    pub scrub_fingerprint: String,
}

/// Evaluated migration/scrub status of one `<site_dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteStoreState {
    /// No snapshots or event streams exist yet (fresh Day-0 directory).
    Empty,
    /// Store stamp matches `SCHEMA` and the active ruleset's `scrub_fingerprint`.
    Current(StoreStamp),
    /// Store is at `SCHEMA`, while `scrub_fingerprint` predates the active
    /// binary or `[capture].scrub` config (Tier 2: read verbs work, `doctor` warns).
    ScrubOutdated {
        stamp: StoreStamp,
        current_scrub_fingerprint: String,
    },
    /// Store holds pre-v6 or unstamped artifacts (Tier 1: `doctor` fails and
    /// read verbs refuse until `uniscope migrate` runs).
    RequiresMigrate { reason: String },
    /// Store stamp declares a future `SCHEMA` newer than this binary.
    FromTheFuture { found: u32, supported: u32 },
}

pub const MIGRATE_SWAPPING_MARKER: &str = ".migrate-swapping";
pub const MIGRATE_CLEANING_MARKER: &str = ".migrate-cleaning";

/// Refuse opening a site store for writes when an earlier `uniscope migrate`
/// was interrupted mid-swap or mid-cleanup — before creating `snapshots/` or
/// `events/` directories that would obscure `.migrate-bak` recovery.
pub fn check_no_interrupted_migration(site_dir: &Path) -> Result<(), String> {
    if site_dir.join(MIGRATE_SWAPPING_MARKER).exists()
        || site_dir.join(MIGRATE_CLEANING_MARKER).exists()
    {
        return Err(
            "previous migration was interrupted; run `uniscope migrate` to complete recovery"
                .to_string(),
        );
    }
    for bak in [
        "snapshots.migrate-bak",
        "events.migrate-bak",
        "collector_runs.jsonl.migrate-bak",
    ] {
        if site_dir.join(bak).exists() {
            return Err(format!(
                "previous migration left {bak}; run `uniscope migrate` to complete recovery"
            ));
        }
    }
    Ok(())
}

/// True when `<site_dir>` already contains any snapshot, event stream/archive/
/// sidecar, collector-run log, or `.tmp-*` crash artifact — or when directory
/// enumeration fails for any reason other than `NotFound` (fail closed).
pub fn site_has_data_artifacts(site_dir: &Path) -> bool {
    match fs::read_dir(site_dir) {
        Ok(entries) => {
            for entry in entries {
                let Ok(entry) = entry else { return true };
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if s == "collector_runs.jsonl" || s.starts_with(".tmp-") {
                    return true;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    }

    let snaps_dir = site_dir.join("snapshots");
    match fs::read_dir(&snaps_dir) {
        Ok(entries) => {
            for entry in entries {
                let Ok(entry) = entry else { return true };
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if s.ends_with(".json.zst") || s.starts_with(".tmp-") {
                    return true;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }

    let events_dir = site_dir.join("events");
    if events_dir.join("all.jsonl").is_file() {
        return true;
    }
    for sub in ["events", "events/archive", "events/backfill"] {
        match fs::read_dir(site_dir.join(sub)) {
            Ok(entries) => {
                for entry in entries {
                    let Ok(entry) = entry else { return true };
                    let name = entry.file_name();
                    let s = name.to_string_lossy();
                    if s.ends_with(".zst") || s.ends_with(".jsonl") || s.starts_with(".tmp-") {
                        return true;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}

/// Atomically write `<site_dir>/store.json` with `0600` permissions.
pub fn write_store_stamp(site_dir: &Path, stamp: &StoreStamp) -> std::io::Result<()> {
    ensure_private_dir(site_dir)?;
    let mut bytes = serde_json::to_vec_pretty(stamp).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    let nonce = next_tmp_nonce();
    let tmp = site_dir.join(format!(".tmp-store-{}-{nonce}", std::process::id()));
    let dest = site_dir.join(STORE_STAMP_FILENAME);
    write_atomic_fsync(&tmp, &dest, site_dir, &bytes)
}

/// Before persisting an artifact onto an already-stamped site, durably mark
/// `store.json` as `"mixed"` if `existing.scrub_fingerprint != scrub_fingerprint`
/// so a crash after the artifact write (before post-write bookkeeping) can
/// never leave B's bytes under A's `"Current"` stamp.
pub(crate) fn mark_store_mixed_before_write(
    site_dir: &Path,
    scrub_fingerprint: &str,
) -> std::io::Result<()> {
    let dest = site_dir.join(STORE_STAMP_FILENAME);
    match fs::read(&dest) {
        Ok(bytes) => {
            if let Ok(existing) = serde_json::from_slice::<StoreStamp>(&bytes)
                && existing.schema == SCHEMA
                && existing.scrub_fingerprint != scrub_fingerprint
                && existing.scrub_fingerprint != "mixed"
            {
                write_store_stamp(
                    site_dir,
                    &StoreStamp {
                        schema: SCHEMA,
                        scrub_fingerprint: "mixed".to_string(),
                    },
                )?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Initialize `<site_dir>/store.json` AFTER the first durable write into a
/// brand-new empty site directory (`was_empty == true`). Never stamps a
/// pre-existing legacy directory (`was_empty == false`).
pub(crate) fn init_store_stamp_after_first_write(
    site_dir: &Path,
    was_empty: bool,
    scrub_fingerprint: &str,
) -> std::io::Result<()> {
    // Only stamp if the site was empty before this run AND at least one durable
    // artifact now exists on disk (an empty event poll with 0 rows writes no
    // artifact and leaves the directory uninitialized).
    if !was_empty || !site_has_data_artifacts(site_dir) {
        return Ok(());
    }
    let dest = site_dir.join(STORE_STAMP_FILENAME);
    if dest.exists() {
        return Ok(());
    }
    write_store_stamp(
        site_dir,
        &StoreStamp {
            schema: SCHEMA,
            scrub_fingerprint: scrub_fingerprint.to_string(),
        },
    )
}

/// Inspect `<site_dir>` without creating files or directories.
pub fn inspect_site_store_state(site_dir: &Path, ruleset: &Ruleset) -> SiteStoreState {
    if let Err(msg) = check_no_interrupted_migration(site_dir) {
        return SiteStoreState::RequiresMigrate { reason: msg };
    }
    let stamp_path = site_dir.join(STORE_STAMP_FILENAME);
    match fs::read(&stamp_path) {
        Ok(bytes) => match serde_json::from_slice::<StoreStamp>(&bytes) {
            Ok(stamp) if stamp.schema > SCHEMA => SiteStoreState::FromTheFuture {
                found: stamp.schema,
                supported: SCHEMA,
            },
            Ok(stamp) if stamp.schema < SCHEMA => SiteStoreState::RequiresMigrate {
                reason: format!(
                    "store uses legacy schema {} (current: {SCHEMA}); run `uniscope migrate` \
                     (or `uniscope migrate --dry-run` to preview)",
                    stamp.schema
                ),
            },
            Ok(stamp) => {
                let current_fp = ruleset.scrub_fingerprint();
                if stamp.scrub_fingerprint != current_fp {
                    SiteStoreState::ScrubOutdated {
                        stamp,
                        current_scrub_fingerprint: current_fp.to_string(),
                    }
                } else {
                    SiteStoreState::Current(stamp)
                }
            }
            Err(_) => SiteStoreState::RequiresMigrate {
                reason: "store.json is unreadable or malformed; run `uniscope migrate` \
                         (or `uniscope migrate --dry-run` to preview)"
                    .to_string(),
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if site_has_data_artifacts(site_dir) {
                SiteStoreState::RequiresMigrate {
                    reason: format!(
                        "store predates schema {SCHEMA} credential scrubbing; run `uniscope migrate` \
                         (or `uniscope migrate --dry-run` to preview)"
                    ),
                }
            } else {
                SiteStoreState::Empty
            }
        }
        Err(e) => SiteStoreState::RequiresMigrate {
            reason: format!("cannot read {}: {e}", stamp_path.display()),
        },
    }
}

/// Strictly derived, disposable metadata for one snapshot artifact.
///
/// Cached in `snapshots/index.json` so read verbs like `diff` can resolve
/// target and baseline selection without decompressing every `.json.zst` file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub filename: String,
    pub stamp: String,
    pub integrity_hash: String,
    pub schema: u32,
    pub collected_at_ms: Option<u64>,
    pub drift_hash: String,
    pub controller_version: Option<String>,
}

impl SnapshotMeta {
    pub fn from_snapshot(reference: &SnapshotRef, snapshot: &Snapshot) -> Self {
        let filename = reference
            .path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| {
                format!("{}-{}.json.zst", reference.stamp, reference.integrity_hash)
            });
        SnapshotMeta {
            filename,
            stamp: reference.stamp.clone(),
            integrity_hash: reference.integrity_hash.clone(),
            schema: snapshot.schema,
            collected_at_ms: snapshot.collected_at_ms,
            drift_hash: snapshot.drift_hash.clone(),
            controller_version: snapshot.controller.version.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotIndex {
    schema: u32,
    entries: Vec<SnapshotMeta>,
}

/// Result of `SnapshotStore::list_meta`: each listed snapshot paired with its
/// derived metadata (or load error on fallback), plus directory anomalies.
pub type MetaListing = (
    Vec<(SnapshotRef, Result<SnapshotMeta, StoreError>)>,
    Vec<Anomaly>,
);

impl std::error::Error for StoreError {}

/// A snapshot known to the store: enough to load and verify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRef {
    pub path: PathBuf,
    /// Filename timestamp component (informational; the artifact's
    /// `collected_at_ms` is authoritative). Snapshots written under an
    /// unavailable clock carry the literal stamp `clock-unavailable` and
    /// sort apart from dated names — self-labeled, not hidden.
    pub stamp: String,
    pub integrity_hash: String,
}

/// Anything in the snapshots directory that is not a well-formed snapshot
/// file. Reported, never silently skipped: a leftover temp file is *evidence
/// of a torn write*, and silence is not absence (rule 3a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anomaly {
    pub path: PathBuf,
    /// Machine-matchable kind (output contract); `reason` is for humans.
    pub kind: AnomalyKind,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyKind {
    /// A `.tmp-` leftover: a write started and never renamed.
    TornWriteTemp,
    /// A file this store did not write and cannot interpret.
    Unrecognized,
}

#[derive(Debug)]
pub struct Listing {
    /// Sorted by filename: chronological for dated stamps; `clock-unavailable`
    /// stamps sort apart and are self-labeled rather than interleaved.
    pub snapshots: Vec<SnapshotRef>,
    pub anomalies: Vec<Anomaly>,
}

pub struct SnapshotStore {
    dir: PathBuf,
}

impl SnapshotStore {
    /// Open (creating if needed) the snapshot directory for one site.
    /// Layout: `<root>/sites/<site_internal_name>/snapshots/`.
    pub fn open(root: &Path, site_internal_name: &str) -> Result<Self, StoreError> {
        validate_site_name(site_internal_name).map_err(StoreError::InvalidSite)?;
        let site_dir = root.join("sites").join(site_internal_name);
        check_no_interrupted_migration(&site_dir).map_err(StoreError::Io)?;
        let dir = site_dir.join("snapshots");
        ensure_private_dir(&site_dir).map_err(|e| StoreError::Io(e.to_string()))?;
        ensure_private_dir(&dir).map_err(|e| StoreError::Io(e.to_string()))?;
        Ok(SnapshotStore { dir })
    }

    /// Open a site's snapshot directory WITHOUT creating directories on disk.
    /// Read verbs use this so inspecting an empty or non-existent store never
    /// leaves behind newly created directories.
    pub fn open_readonly(root: &Path, site_internal_name: &str) -> Result<Self, StoreError> {
        validate_site_name(site_internal_name).map_err(StoreError::InvalidSite)?;
        let dir = root
            .join("sites")
            .join(site_internal_name)
            .join("snapshots");
        Ok(SnapshotStore { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn site_dir(&self) -> &Path {
        self.dir.parent().unwrap_or(&self.dir)
    }

    /// Append one snapshot: serialize, hash the exact bytes, compress, write
    /// to a temp file in the same directory, rename, fsync the directory.
    /// Rename is atomic on the same filesystem, so a reader never observes a
    /// partial artifact (I1); a crash leaves only a `.tmp-` file, which
    /// `list()` reports as the torn-write evidence it is.
    ///
    /// The writer refuses a lying header: `drift_hash` is recomputed from
    /// `responses` and must match, so a collect bug cannot persist a wrong
    /// value the integrity hash would then faithfully protect forever.
    /// (Load does NOT recheck: the classifier may evolve across SCHEMA
    /// versions, and historical artifacts hash by their own era's rules.)
    pub fn append(
        &self,
        snapshot: &Snapshot,
        ruleset: &Ruleset,
    ) -> Result<SnapshotRef, StoreError> {
        let recomputed = drift_hash(&config_projection(&snapshot.responses, ruleset));
        if recomputed != snapshot.drift_hash {
            return Err(StoreError::DriftHashInconsistent {
                header: snapshot.drift_hash.clone(),
                recomputed,
            });
        }
        let bytes = serde_json::to_vec(snapshot).map_err(|e| StoreError::Parse(e.to_string()))?;
        let integrity_hash = hex(&Sha256::digest(&bytes))[..12].to_string();
        let stamp = match snapshot.collected_at_ms {
            Some(ms) => iso_stamp(ms),
            // Rule 3: an unavailable clock is named, not defaulted to 1970.
            None => "clock-unavailable".to_string(),
        };
        let final_name = format!("{stamp}-{integrity_hash}.json.zst");
        let final_path = self.dir.join(&final_name);

        let compressed =
            zstd::encode_all(bytes.as_slice(), 0).map_err(|e| StoreError::Io(e.to_string()))?;

        let _lock =
            SiteLock::acquire(self.site_dir()).map_err(|e| StoreError::Io(e.to_string()))?;
        check_no_interrupted_migration(self.site_dir()).map_err(StoreError::Io)?;
        let was_empty = !site_has_data_artifacts(self.site_dir());
        if snapshot.schema == SCHEMA {
            mark_store_mixed_before_write(self.site_dir(), ruleset.scrub_fingerprint())
                .map_err(|e| StoreError::Io(e.to_string()))?;
        }
        let nonce = next_tmp_nonce();
        let tmp_path = self.dir.join(format!(
            ".tmp-{}-{nonce}-{integrity_hash}",
            std::process::id()
        ));
        write_atomic_fsync(&tmp_path, &final_path, &self.dir, &compressed)
            .map_err(|e| StoreError::Io(e.to_string()))?;

        let reference = SnapshotRef {
            path: final_path,
            stamp,
            integrity_hash,
        };
        let meta = SnapshotMeta::from_snapshot(&reference, snapshot);
        self.upsert_index_entry(meta)?;
        if snapshot.schema == SCHEMA {
            init_store_stamp_after_first_write(
                self.site_dir(),
                was_empty,
                ruleset.scrub_fingerprint(),
            )
            .map_err(|e| StoreError::Io(e.to_string()))?;
        }

        Ok(reference)
    }

    fn read_index_entries(&self) -> Vec<SnapshotMeta> {
        let index_path = self.dir.join(INDEX_FILENAME);
        let Ok(bytes) = fs::read(&index_path) else {
            return Vec::new();
        };
        match serde_json::from_slice::<SnapshotIndex>(&bytes) {
            Ok(index) if index.schema == INDEX_SCHEMA => index.entries,
            _ => Vec::new(),
        }
    }

    fn read_index_map(&self) -> HashMap<(String, String), SnapshotMeta> {
        self.read_index_entries()
            .into_iter()
            .map(|entry| {
                (
                    (entry.filename.clone(), entry.integrity_hash.clone()),
                    entry,
                )
            })
            .collect()
    }

    pub(crate) fn write_index_entries_to(
        dir: &Path,
        entries: Vec<SnapshotMeta>,
    ) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(&SnapshotIndex {
            schema: INDEX_SCHEMA,
            entries,
        })
        .map_err(|e| StoreError::Parse(e.to_string()))?;
        let nonce = next_tmp_nonce();
        let tmp_path = dir.join(format!(".tmp-index-{}-{nonce}", std::process::id()));
        write_atomic_fsync(&tmp_path, &dir.join(INDEX_FILENAME), dir, &bytes)
            .map_err(|e| StoreError::Io(e.to_string()))?;
        Ok(())
    }

    fn write_index_entries(&self, entries: Vec<SnapshotMeta>) -> Result<(), StoreError> {
        Self::write_index_entries_to(&self.dir, entries)
    }

    fn load_metas_parallel(
        &self,
        refs_to_load: &[&SnapshotRef],
    ) -> Vec<Result<SnapshotMeta, StoreError>> {
        const MAX_META_WORKERS: usize = 8;
        let total = refs_to_load.len();
        if total == 0 {
            return Vec::new();
        }
        if total == 1 {
            let r = refs_to_load[0];
            return vec![
                self.load(r)
                    .map(|snap| SnapshotMeta::from_snapshot(r, &snap)),
            ];
        }

        use std::sync::atomic::{AtomicUsize, Ordering};
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(MAX_META_WORKERS)
            .min(total);
        let next_pos = AtomicUsize::new(0);
        let mut results: Vec<Option<Result<SnapshotMeta, StoreError>>> =
            (0..total).map(|_| None).collect();

        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut local: Vec<(usize, Result<SnapshotMeta, StoreError>)> = Vec::new();
                        loop {
                            let pos = next_pos.fetch_add(1, Ordering::Relaxed);
                            let Some(&r) = refs_to_load.get(pos) else {
                                break;
                            };
                            let res = self
                                .load(r)
                                .map(|snap| SnapshotMeta::from_snapshot(r, &snap));
                            local.push((pos, res));
                        }
                        local
                    })
                })
                .collect();

            for handle in handles {
                for (pos, res) in handle.join().expect("list_meta worker panicked") {
                    results[pos] = Some(res);
                }
            }
        });

        results
            .into_iter()
            .map(|res| res.expect("every uncached slot populated"))
            .collect()
    }

    fn upsert_index_entry(&self, meta: SnapshotMeta) -> Result<(), StoreError> {
        let mut entries = self.read_index_entries();
        if let Some(existing) = entries.iter_mut().find(|e| e.filename == meta.filename) {
            *existing = meta;
        } else {
            entries.push(meta);
        }

        let listing = self.list()?;
        let known: std::collections::HashSet<(String, String)> = entries
            .iter()
            .map(|e| (e.filename.clone(), e.integrity_hash.clone()))
            .collect();
        let missing_refs: Vec<&SnapshotRef> = listing
            .snapshots
            .iter()
            .filter(|r| {
                let fname = r
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                !known.contains(&(fname, r.integrity_hash.clone()))
            })
            .collect();

        if !missing_refs.is_empty() {
            // Backfill ONLY unindexed historical snapshots in parallel without
            // re-decompressing already-indexed entries or the newly written
            // `meta` (ignoring unreadable historical files so old bit-rot never
            // blocks new collection).
            entries.extend(
                self.load_metas_parallel(&missing_refs)
                    .into_iter()
                    .flatten(),
            );
            entries.sort_by(|a, b| a.filename.cmp(&b.filename));
        }

        self.write_index_entries(entries)
    }

    /// Atomically rewrite `index.json` under an already-held exclusive
    /// [`SiteLock`] (used when `prune --apply` heals stale entries for
    /// corrupted archives even if zero files were unlinked).
    pub fn rewrite_index_with_lock(
        &self,
        lock: &SiteLock,
        valid_meta: &[SnapshotMeta],
    ) -> Result<(), StoreError> {
        if !lock.is_exclusive() {
            return Err(StoreError::Io(
                "exclusive SiteLock required to rewrite snapshot index".into(),
            ));
        }
        if !self.dir.is_dir() {
            return Ok(());
        }
        self.write_index_entries(valid_meta.to_vec())
    }

    /// Remove specific snapshot files under an already-held exclusive [`SiteLock`]
    /// and atomically rewrite `index.json` to retain every `all_valid_meta`
    /// entry whose file was not removed (I31).
    ///
    /// Stops at the first unlink error while still syncing the directory and
    /// updating `index.json` for any files already removed, so partial progress
    /// never leaves `index.json` claiming deleted files exist.
    pub fn remove_snapshots_with_lock(
        &self,
        lock: &SiteLock,
        to_remove: &[SnapshotRef],
        all_valid_meta: &[SnapshotMeta],
    ) -> (usize, Option<(SnapshotRef, StoreError)>) {
        if !lock.is_exclusive() {
            return match to_remove.first() {
                Some(first) => (
                    0,
                    Some((
                        first.clone(),
                        StoreError::Io("exclusive SiteLock required to remove snapshots".into()),
                    )),
                ),
                None => (0, None),
            };
        }
        if to_remove.is_empty() {
            return (0, None);
        }
        let mut removed_filenames: std::collections::HashSet<String> =
            std::collections::HashSet::with_capacity(to_remove.len());
        let mut removed_count = 0usize;
        let mut first_err: Option<(SnapshotRef, StoreError)> = None;

        for r in to_remove {
            match fs::remove_file(&r.path) {
                Ok(()) => {
                    removed_count += 1;
                    if let Some(name) = r.path.file_name() {
                        removed_filenames.insert(name.to_string_lossy().to_string());
                    }
                }
                Err(e) => {
                    first_err = Some((r.clone(), StoreError::Io(e.to_string())));
                    break;
                }
            }
        }

        if removed_count > 0 {
            #[cfg(unix)]
            if let Err(e) = fs::File::open(&self.dir).and_then(|d| d.sync_all())
                && first_err.is_none()
                && let Some(last) = to_remove.get(removed_count - 1)
            {
                first_err = Some((last.clone(), StoreError::Io(e.to_string())));
            }

            let remaining: Vec<SnapshotMeta> = all_valid_meta
                .iter()
                .filter(|m| !removed_filenames.contains(&m.filename))
                .cloned()
                .collect();
            if let Err(e) = self.write_index_entries(remaining)
                && first_err.is_none()
                && let Some(last) = to_remove.get(removed_count - 1)
            {
                first_err = Some((last.clone(), e));
            }
        }

        (removed_count, first_err)
    }

    /// List snapshots and anomalies. Anomalies (temp leftovers, unparseable
    /// names) are first-class output: a gap in what we expected to find is a
    /// written record, never an assumed quiet interval.
    pub fn list(&self) -> Result<Listing, StoreError> {
        let mut snapshots = Vec::new();
        let mut anomalies = Vec::new();
        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Listing {
                    snapshots,
                    anomalies,
                });
            }
            Err(e) => return Err(StoreError::Io(e.to_string())),
        };
        for entry in entries {
            let path = entry.map_err(|e| StoreError::Io(e.to_string()))?.path();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name == INDEX_FILENAME && fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            if name.starts_with(".tmp-") {
                anomalies.push(Anomaly {
                    path,
                    kind: AnomalyKind::TornWriteTemp,
                    reason: "leftover temp file — evidence of a torn write".to_string(),
                });
                continue;
            }
            match parse_snapshot_name(&name) {
                Some((stamp, integrity_hash)) => snapshots.push(SnapshotRef {
                    path,
                    stamp,
                    integrity_hash,
                }),
                None => anomalies.push(Anomaly {
                    path,
                    kind: AnomalyKind::Unrecognized,
                    reason: "unrecognized file in snapshots directory".to_string(),
                }),
            }
        }
        snapshots.sort_by(|a, b| a.path.cmp(&b.path));
        anomalies.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Listing {
            snapshots,
            anomalies,
        })
    }

    /// List snapshots with derived metadata, using `index.json` when present
    /// and valid so cached artifacts are not decompressed or parsed. Any
    /// uncached, corrupt, or missing entries fall back transparently to
    /// parallel `load()` across bounded scoped threads without mutating disk
    /// (safe on `open_readonly`).
    pub fn list_meta(&self) -> Result<MetaListing, StoreError> {
        let listing = self.list()?;
        let cached = self.read_index_map();
        let mut slots: Vec<(SnapshotRef, Option<Result<SnapshotMeta, StoreError>>)> =
            Vec::with_capacity(listing.snapshots.len());
        let mut uncached_indices: Vec<usize> = Vec::new();

        for reference in listing.snapshots {
            let filename = reference
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            match cached.get(&(filename, reference.integrity_hash.clone())) {
                Some(entry)
                    if entry.stamp == reference.stamp
                        && entry.schema == SCHEMA
                        && entry
                            .collected_at_ms
                            .map(iso_stamp)
                            .as_deref()
                            .unwrap_or("clock-unavailable")
                            == reference.stamp =>
                {
                    slots.push((reference, Some(Ok(entry.clone()))));
                }
                _ => {
                    uncached_indices.push(slots.len());
                    slots.push((reference, None));
                }
            }
        }

        if !uncached_indices.is_empty() {
            let refs_to_load: Vec<&SnapshotRef> =
                uncached_indices.iter().map(|&idx| &slots[idx].0).collect();
            let loaded = self.load_metas_parallel(&refs_to_load);
            for (idx, res) in uncached_indices.into_iter().zip(loaded) {
                slots[idx].1 = Some(res);
            }
        }

        let out = slots
            .into_iter()
            .map(|(r, res)| (r, res.expect("every snapshot meta slot populated")))
            .collect();
        Ok((out, listing.anomalies))
    }

    fn read_verified_bytes(&self, snapshot: &SnapshotRef) -> Result<Vec<u8>, StoreError> {
        let compressed = fs::read(&snapshot.path).map_err(|e| StoreError::Io(e.to_string()))?;
        let bytes = decompress_bounded(&compressed, MAX_SNAPSHOT_DECOMPRESSED_BYTES)?;
        let actual = hex(&Sha256::digest(&bytes))[..12].to_string();
        if actual != snapshot.integrity_hash {
            return Err(StoreError::IntegrityMismatch {
                path: snapshot.path.clone(),
                expected: snapshot.integrity_hash.clone(),
                actual,
            });
        }
        Ok(bytes)
    }

    fn finish_load(
        bytes: &[u8],
        parsed: Result<Snapshot, serde_json::Error>,
    ) -> Result<Snapshot, StoreError> {
        // Single-pass parse on the happy path: check schema before returning,
        // and only run `SchemaProbe` on parse failure so a future artifact
        // whose renamed/missing fields fail to deserialize still reports
        // `SchemaFromTheFuture` instead of `Parse` (I8).
        match parsed {
            Ok(snap) if snap.schema > SCHEMA => Err(StoreError::SchemaFromTheFuture {
                found: snap.schema,
                supported: SCHEMA,
            }),
            Ok(snap) if snap.schema < SCHEMA => Err(StoreError::LegacySchemaRequiresMigrate {
                found: snap.schema,
                required: SCHEMA,
            }),
            Ok(snap) => Ok(snap),
            Err(parse_err) => {
                if let Ok(probe) = serde_json::from_slice::<SchemaProbe>(bytes) {
                    if probe.schema > SCHEMA {
                        return Err(StoreError::SchemaFromTheFuture {
                            found: probe.schema,
                            supported: SCHEMA,
                        });
                    }
                    if probe.schema < SCHEMA {
                        return Err(StoreError::LegacySchemaRequiresMigrate {
                            found: probe.schema,
                            required: SCHEMA,
                        });
                    }
                }
                Err(StoreError::Parse(parse_err.to_string()))
            }
        }
    }

    /// Load a snapshot of schema `1..=SCHEMA` strictly for `uniscope migrate`.
    ///
    /// Verifies the integrity hash, rejects `schema == 0` or `schema > SCHEMA`,
    /// and decodes legacy `1..=5` artifacts (which lack `withheld`) cleanly.
    pub fn load_for_migrate(&self, snapshot: &SnapshotRef) -> Result<Snapshot, StoreError> {
        let bytes = self.read_verified_bytes(snapshot)?;
        match serde_json::from_slice::<MigrateWireSnapshot>(&bytes) {
            Ok(parsed) if parsed.schema > SCHEMA => Err(StoreError::SchemaFromTheFuture {
                found: parsed.schema,
                supported: SCHEMA,
            }),
            Ok(parsed) if parsed.schema == 0 => Err(StoreError::Parse(
                "snapshot schema 0 is invalid".to_string(),
            )),
            Ok(parsed) => Ok(Snapshot {
                schema: parsed.schema,
                collector: parsed.collector,
                controller: parsed.controller,
                collected_at_ms: parsed.collected_at_ms,
                duration_ms: parsed.duration_ms,
                drift_hash: parsed.drift_hash,
                drift_basis: parsed.drift_basis,
                withheld: parsed.withheld.unwrap_or_default(),
                fetches: parsed.fetches,
                responses: parsed.responses,
            }),
            Err(parse_err) => {
                if let Ok(probe) = serde_json::from_slice::<SchemaProbe>(&bytes)
                    && probe.schema > SCHEMA
                {
                    return Err(StoreError::SchemaFromTheFuture {
                        found: probe.schema,
                        supported: SCHEMA,
                    });
                }
                Err(StoreError::Parse(parse_err.to_string()))
            }
        }
    }

    /// Load one snapshot: decompress, verify the integrity hash against the
    /// exact bytes, gate on schema (I8), parse.
    pub fn load(&self, snapshot: &SnapshotRef) -> Result<Snapshot, StoreError> {
        let bytes = self.read_verified_bytes(snapshot)?;
        Self::finish_load(&bytes, serde_json::from_slice::<Snapshot>(&bytes))
    }

    /// Load one snapshot while skipping `responses` entries that fail
    /// `keep_response`, avoiding `serde_json::Value` tree allocation for
    /// unneeded surfaces (e.g. `stat_rogueap` during longitudinal `check`, or
    /// telemetry surfaces during `history`).
    ///
    /// Integrity verification (SHA-256 over the full decompressed bytes) and
    /// schema gating (I8) are identical to [`Self::load`]. The returned
    /// `Snapshot` intentionally carries ONLY the kept response surfaces and
    /// must not be handed to callers expecting unkept surfaces.
    pub fn load_filtered<F>(
        &self,
        snapshot: &SnapshotRef,
        keep_response: F,
    ) -> Result<Snapshot, StoreError>
    where
        F: Fn(&str) -> bool,
    {
        let bytes = self.read_verified_bytes(snapshot)?;
        let mut de = serde_json::Deserializer::from_slice(&bytes);
        let parsed = serde::de::DeserializeSeed::deserialize(
            FilteredSnapshotSeed {
                keep: &keep_response,
            },
            &mut de,
        )
        .and_then(|snap| de.end().map(|()| snap));
        Self::finish_load(&bytes, parsed)
    }
}

struct FilteredSnapshotSeed<'a, F> {
    keep: &'a F,
}

impl<'de, F: Fn(&str) -> bool> serde::de::DeserializeSeed<'de> for FilteredSnapshotSeed<'_, F> {
    type Value = Snapshot;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        struct SnapshotVisitor<'a, F> {
            keep: &'a F,
        }

        impl<'de, F: Fn(&str) -> bool> serde::de::Visitor<'de> for SnapshotVisitor<'_, F> {
            type Value = Snapshot;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a Snapshot JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error as _;
                let mut schema = None;
                let mut collector = None;
                let mut controller = None;
                let mut collected_at_ms: Option<Option<u64>> = None;
                let mut duration_ms = None;
                let mut drift_hash = None;
                let mut drift_basis = None;
                let mut withheld = None;
                let mut fetches = None;
                let mut responses = None;

                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "schema" => {
                            if schema.is_some() {
                                return Err(A::Error::duplicate_field("schema"));
                            }
                            schema = Some(map.next_value()?);
                        }
                        "collector" => {
                            if collector.is_some() {
                                return Err(A::Error::duplicate_field("collector"));
                            }
                            collector = Some(map.next_value()?);
                        }
                        "controller" => {
                            if controller.is_some() {
                                return Err(A::Error::duplicate_field("controller"));
                            }
                            controller = Some(map.next_value()?);
                        }
                        "collected_at_ms" => {
                            if collected_at_ms.is_some() {
                                return Err(A::Error::duplicate_field("collected_at_ms"));
                            }
                            collected_at_ms = Some(map.next_value()?);
                        }
                        "duration_ms" => {
                            if duration_ms.is_some() {
                                return Err(A::Error::duplicate_field("duration_ms"));
                            }
                            duration_ms = Some(map.next_value()?);
                        }
                        "drift_hash" => {
                            if drift_hash.is_some() {
                                return Err(A::Error::duplicate_field("drift_hash"));
                            }
                            drift_hash = Some(map.next_value()?);
                        }
                        "drift_basis" => {
                            if drift_basis.is_some() {
                                return Err(A::Error::duplicate_field("drift_basis"));
                            }
                            drift_basis = Some(map.next_value()?);
                        }
                        "withheld" => {
                            if withheld.is_some() {
                                return Err(A::Error::duplicate_field("withheld"));
                            }
                            withheld = Some(map.next_value()?);
                        }
                        "fetches" => {
                            if fetches.is_some() {
                                return Err(A::Error::duplicate_field("fetches"));
                            }
                            fetches = Some(map.next_value()?);
                        }
                        "responses" => {
                            if responses.is_some() {
                                return Err(A::Error::duplicate_field("responses"));
                            }
                            responses = Some(
                                map.next_value_seed(FilteredResponsesSeed { keep: self.keep })?,
                            );
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(Snapshot {
                    schema: schema.ok_or_else(|| A::Error::missing_field("schema"))?,
                    collector: collector.ok_or_else(|| A::Error::missing_field("collector"))?,
                    controller: controller.ok_or_else(|| A::Error::missing_field("controller"))?,
                    collected_at_ms: collected_at_ms.unwrap_or(None),
                    duration_ms: duration_ms
                        .ok_or_else(|| A::Error::missing_field("duration_ms"))?,
                    drift_hash: drift_hash.ok_or_else(|| A::Error::missing_field("drift_hash"))?,
                    drift_basis: drift_basis
                        .ok_or_else(|| A::Error::missing_field("drift_basis"))?,
                    withheld: withheld.ok_or_else(|| A::Error::missing_field("withheld"))?,
                    fetches: fetches.ok_or_else(|| A::Error::missing_field("fetches"))?,
                    responses: responses.ok_or_else(|| A::Error::missing_field("responses"))?,
                })
            }
        }

        deserializer.deserialize_map(SnapshotVisitor { keep: self.keep })
    }
}

struct FilteredResponsesSeed<'a, F> {
    keep: &'a F,
}

impl<'de, F: Fn(&str) -> bool> serde::de::DeserializeSeed<'de> for FilteredResponsesSeed<'_, F> {
    type Value = Map<String, Value>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        struct ResponsesVisitor<'a, F> {
            keep: &'a F,
        }

        impl<'de, F: Fn(&str) -> bool> serde::de::Visitor<'de> for ResponsesVisitor<'_, F> {
            type Value = Map<String, Value>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a Snapshot responses map")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Map::new();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if (self.keep)(key.as_ref()) {
                        let val: Value = map.next_value()?;
                        out.insert(key.into_owned(), val);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(out)
            }
        }

        deserializer.deserialize_map(ResponsesVisitor { keep: self.keep })
    }
}

#[derive(Deserialize)]
struct MigrateWireSnapshot {
    schema: u32,
    collector: String,
    controller: ControllerInfo,
    collected_at_ms: Option<u64>,
    duration_ms: u64,
    drift_hash: String,
    drift_basis: Vec<String>,
    withheld: Option<BTreeMap<String, Vec<String>>>,
    fetches: Vec<FetchRecord>,
    responses: Map<String, Value>,
}

#[derive(Deserialize)]
struct SchemaProbe {
    schema: u32,
}

/// Split a snapshot filename into `(stamp, integrity_hash)`.
///
/// Only the two stamp shapes this store writes are accepted. The stamp is
/// printed by every verb and is not covered by the integrity hash, so a file
/// renamed to carry anything else — terminal escapes included — is not listed
/// as a snapshot at all.
fn parse_snapshot_name(name: &str) -> Option<(String, String)> {
    let rest = name.strip_suffix(".json.zst")?;
    let (stamp, hash) = rest.rsplit_once('-')?;
    let hash_ok = hash.len() == 12 && hash.chars().all(|c| c.is_ascii_hexdigit());
    (hash_ok && is_snapshot_stamp(stamp)).then(|| (stamp.to_string(), hash.to_string()))
}

/// `YYYY-MM-DDTHH-MM-SSZ` as written by [`iso_stamp`], or the literal used
/// when the clock was unavailable at collection time.
fn is_snapshot_stamp(stamp: &str) -> bool {
    const SHAPE: &[u8] = b"dddd-dd-ddTdd-dd-ddZ";
    stamp == "clock-unavailable"
        || (stamp.len() == SHAPE.len()
            && stamp.bytes().zip(SHAPE).all(|(got, want)| match want {
                b'd' => got.is_ascii_digit(),
                literal => got == *literal,
            }))
}

// ---------------------------------------------------------------------------
// The config projection — the drift hash's input, and the diff's domain.
// ---------------------------------------------------------------------------

/// Human-readable description of what fed the drift hash, embedded in every
/// snapshot so the artifact explains its own fingerprint. Delegated wholly to
/// the ruleset: it owns the classification, so it owns the description, and
/// there is exactly one place that can drift.
///
/// The FIRST line is the ruleset fingerprint — a drift hash computed under one
/// ruleset is not comparable to one computed under another, and this is how a
/// reader (or a future `diff`) can tell which was in force. The lines that
/// follow name the ACTUAL telemetry patterns rather than counting them:
/// a snapshot read years from now with no code available must still be
/// interpretable, and "47 patterns" is not.
pub fn drift_basis(ruleset: &Ruleset) -> Vec<String> {
    ruleset.basis_lines()
}

/// Build the config projection from raw responses, under a ruleset.
///
/// The classifier lives in the ruleset, not in this file: each
/// config-bearing surface declares a mode and, for exclude-mode, the telemetry
/// patterns to drop. Rows are keyed by the vendor field the ruleset names, and
/// sorted by it (with canonical bytes as a total tiebreaker) so vendor-side
/// array order cannot move the hash.
///
/// Absence propagates (rules 3/3a): an endpoint MISSING from `responses`
/// contributes no key — hashing differently from one that answered with zero
/// rows (`[]`). "Couldn't check" and "checked and empty" stay distinct;
/// the regression test is `absent_endpoint_is_not_empty_endpoint`. A body
/// whose shape defies row extraction is projected verbatim — shape-honest,
/// still hashable.
///
/// Capture scrubbing (I21a) omits credential fields before hashing, and this
/// projection re-applies the active `[capture]` scrub policy idempotently on read so
/// newly added `[capture].scrub` patterns hide matched fields immediately even
/// before `uniscope migrate` rewrites older `SCHEMA = 6` files. Output
/// redaction remains independent as a report-time backstop.
pub fn config_projection(responses: &Map<String, Value>, ruleset: &Ruleset) -> Value {
    config_projection_inner(responses, ruleset, true)
}

/// Config projection using `ruleset.classify` WITHOUT re-applying `[capture]`
/// scrub filtering, used by `uniscope doctor` to inspect what is physically stored
/// on disk under the active classification.
pub fn config_projection_unscrubbed(responses: &Map<String, Value>, ruleset: &Ruleset) -> Value {
    config_projection_inner(responses, ruleset, false)
}

fn config_projection_inner(
    responses: &Map<String, Value>,
    ruleset: &Ruleset,
    apply_scrub: bool,
) -> Value {
    let mut projection = Map::new();

    for (surface, rule) in &ruleset.classify {
        let Some(body) = responses.get(surface) else {
            continue; // absent stays absent — no key, no invented emptiness
        };
        let projected = match data_rows(body) {
            Some(rows) => {
                let mut picked: Vec<Value> = rows
                    .iter()
                    .map(|row| {
                        // Scrub BEFORE `project_row` so telemetry exclusions on
                        // nested row identities (e.g. `radio_table[*].name`)
                        // never alter path addressing relative to capture time:
                        // `config_projection(scrub(resp)) == config_projection(resp)`.
                        let mut p = if apply_scrub {
                            let mut clean = row.clone();
                            crate::scrub::scrub_projected_surface(surface, &mut clean, ruleset);
                            project_row(surface, &clean, rule, ruleset)
                        } else {
                            project_row(surface, row, rule, ruleset)
                        };
                        normalize_nested_keyed_arrays(&mut p);
                        p
                    })
                    .collect();
                sort_rows(&mut picked, &rule.row_key);
                Value::Array(picked)
            }
            None => {
                let mut raw = body.clone(); // shape defied rows: verbatim, not guessed
                if apply_scrub {
                    crate::scrub::scrub_projected_surface(surface, &mut raw, ruleset);
                }
                raw
            }
        };
        projection.insert(surface.clone(), projected);
    }

    Value::Object(projection)
}

/// Keep the config fields of one row. Absent stays absent: no default is
/// invented for a field the vendor did not send (I2 / rule 3).
fn project_row(
    surface: &str,
    row: &Value,
    rule: &crate::ruleset::SurfaceRule,
    ruleset: &Ruleset,
) -> Value {
    match rule.mode {
        crate::ruleset::Mode::All => row.clone(),
        crate::ruleset::Mode::Exclude => match row.as_object() {
            None => row.clone(),
            Some(fields) => {
                let mut kept = Map::new();
                for (field, value) in fields {
                    if !ruleset.is_config_path(surface, field) {
                        continue;
                    }
                    // Recurse: a field can be config as a whole while some of
                    // its LEAVES are readings. `port_table` is the measured
                    // case — the same object carries `poe_mode` and `name`
                    // alongside `rx_bytes` and `poe_current`, and excluding it
                    // wholesale left per-port configuration invisible. A
                    // controller upgrade renamed port 5 on two APs and this
                    // tool said nothing (Measured 2026-08-30T11:07Z).
                    kept.insert(
                        field.clone(),
                        project_nested(surface, field, value, ruleset),
                    );
                }
                Value::Object(kept)
            }
        },
    }
}

/// Drop telemetry leaves from inside a kept config field.
///
/// Paths are built in the vendor's own indexed spelling (I18a) so a ruleset
/// pattern reads like the report line it silences. Arrays of objects are indexed
/// by a STABLE identity, never by a mutable label: keying `port_table` by `name`
/// would render the one change we most want to see — a port rename — as a
/// remove plus an add on two different keys.
fn project_nested(surface: &str, prefix: &str, value: &Value, ruleset: &Ruleset) -> Value {
    match value {
        Value::Object(fields) => {
            let mut kept = Map::new();
            for (k, v) in fields {
                let path = format!("{prefix}.{k}");
                if ruleset.is_config_path(surface, &path) {
                    kept.insert(k.clone(), project_nested(surface, &path, v, ruleset));
                }
            }
            Value::Object(kept)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| {
                    let path = match nested_row_key(item) {
                        Some(id) => format!("{prefix}[{id}]"),
                        // No stable identity: the whole element is compared as
                        // one value rather than inventing an index for it.
                        None => return item.clone(),
                    };
                    project_nested(surface, &path, item, ruleset)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Stable identity for a nested array element, in preference order.
///
/// `port_idx` leads because it is the switch-port identity that survives a
/// rename; `name` is LAST because on `port_table` it is precisely the mutable
/// field. Shared with the diff so the projection and the report agree on what a
/// row is: keying by `name` in the diff while the projection keyed by
/// `port_idx` would mis-join ports against each other and turn one rename into
/// 22 spurious changes (Measured).
pub fn nested_row_key(item: &Value) -> Option<String> {
    let obj = item.as_object()?;
    for key in ["port_idx", "ifname", "_id", "mac", "key", "name"] {
        // CONTINUE, not return: the key to use is the first that is USABLE,
        // not the first that is PRESENT. A null `port_idx` must not discard a
        // perfectly good `ifname` sitting beside it; that would send the whole
        // array down the unkeyed path — verbatim into the drift hash on the
        // projection side, and one giant whole-array change on the diff side.
        match obj.get(key) {
            Some(Value::String(s)) if !s.is_empty() => return Some(s.clone()),
            Some(Value::Number(n)) => return Some(n.to_string()),
            _ => continue,
        }
    }
    None
}

/// Hex sha256 of the canonicalized (recursively key-sorted, compact)
/// rendering of the projection.
pub fn drift_hash(projection: &Value) -> String {
    let mut canonical = Vec::new();
    write_canonical(projection, &mut canonical);
    hex(&Sha256::digest(&canonical))
}

/// Rows of a v1/v2-paged body (`{"data": […]}`), or of a bare array.
fn data_rows(body: &Value) -> Option<&Vec<Value>> {
    match body {
        Value::Object(m) => m.get("data")?.as_array(),
        Value::Array(a) => Some(a),
        _ => None,
    }
}

fn str_key(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// Total, deterministic row order: vendor id first, canonical bytes as the
/// tiebreaker — so rows MISSING their id still sort stably instead of
/// re-exposing vendor array order through an empty-string key.
fn sort_rows(rows: &mut [Value], key: &str) {
    rows.sort_by_key(|row| {
        let mut canonical = Vec::new();
        write_canonical(row, &mut canonical);
        (str_key(row, key), canonical)
    });
}

/// True iff every row in a nested array carries a usable `nested_row_key` AND
/// all keys are unique across the array. Shared by `normalize_nested_keyed_arrays`
/// (drift hash) and `diff::{diff_object, walk_paths}` so both instruments agree
/// on exactly which nested arrays are order-independent vs order-sensitive (I24).
pub fn rows_have_unique_identity(rows: &[Value]) -> bool {
    if rows.is_empty() {
        return false;
    }
    let mut seen = std::collections::BTreeSet::new();
    rows.iter().all(|r| match nested_row_key(r) {
        Some(k) => seen.insert(k),
        None => false,
    })
}

/// Normalize vendor array order INSIDE rows: any nested array whose elements
/// have unique stable identity (`rows_have_unique_identity`, using
/// `nested_row_key`) sorts deterministically by `(nested_row_key, canonical)`.
/// Arrays lacking unique identity keep their order so drift hash and `diff`
/// (which falls back to whole-array comparison) never disagree (I24).
fn normalize_nested_keyed_arrays(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (_, child) in m.iter_mut() {
                normalize_nested_keyed_arrays(child);
            }
        }
        Value::Array(rows) => {
            for row in rows.iter_mut() {
                normalize_nested_keyed_arrays(row);
            }
            if rows_have_unique_identity(rows) {
                rows.sort_by_key(|r| {
                    let mut canonical = Vec::new();
                    write_canonical(r, &mut canonical);
                    (nested_row_key(r).unwrap_or_default(), canonical)
                });
            }
        }
        _ => {}
    }
}

/// Canonical JSON writer: object keys sorted recursively, arrays in order,
/// compact separators, serde_json's scalar formatting. Used ONLY for hashing;
/// stored artifacts remain verbatim.
fn write_canonical(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Object(m) => {
            out.push(b'{');
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(
                    serde_json::to_string(k)
                        .expect("string serializes")
                        .as_bytes(),
                );
                out.push(b':');
                write_canonical(&m[*k], out);
            }
            out.push(b'}');
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out);
            }
            out.push(b']');
        }
        scalar => out.extend_from_slice(
            serde_json::to_string(scalar)
                .expect("scalar serializes")
                .as_bytes(),
        ),
    }
}

pub(crate) fn hex_sha256_prefix12(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))[..12].to_string()
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Filename-safe UTC stamp (`2026-08-25T03-00-12Z`) from unix millis.
pub fn iso_stamp(unix_ms: u64) -> String {
    let (year, month, d) = crate::quiet::date_of_ms(unix_ms);
    let rem = (unix_ms / 1000) % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    format!("{year:04}-{month:02}-{d:02}T{h:02}-{m:02}-{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_names_accept_only_the_stamps_this_store_writes() {
        let hash = "0123456789ab";
        let ok = |stamp: &str| parse_snapshot_name(&format!("{stamp}-{hash}.json.zst")).is_some();
        assert!(ok(&iso_stamp(1_788_064_369_856)));
        assert!(ok("clock-unavailable"));
        // Controls: anything else is not a snapshot, whatever its hash says.
        for stamp in [
            "\u{1b}[31mFORGED\u{1b}[0m",
            "2026-08-30T04-32-49Z\nextra",
            "2026-08-30T04:32:49Z",
            "2026-08-30T04-32-49",
            "\u{202e}2026-08-30T04-32-49Z",
            "",
        ] {
            assert!(!ok(stamp), "accepted stamp {stamp:?}");
        }
        assert!(parse_snapshot_name("2026-08-30T04-32-49Z-0123456789zz.json.zst").is_none());
    }

    #[test]
    fn iso_stamp_known_values() {
        assert_eq!(iso_stamp(0), "1970-01-01T00-00-00Z");
        // Measured: `date -u -r 1787972412` → 2026-08-29T03:00:12Z.
        assert_eq!(iso_stamp(1_787_972_412_000), "2026-08-29T03-00-12Z");
        // Leap-year boundary.
        assert_eq!(iso_stamp(1_709_164_800_000), "2024-02-29T00-00-00Z");
    }

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let v: Value = serde_json::from_str(r#"{"z":1,"a":{"y":[3,2],"b":null}}"#).unwrap();
        let mut out = Vec::new();
        write_canonical(&v, &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"{"a":{"b":null,"y":[3,2]},"z":1}"#
        );
    }

    #[test]
    fn snapshot_filename_parses_and_rejects() {
        assert_eq!(
            parse_snapshot_name("2026-08-25T03-00-12Z-abcdef012345.json.zst"),
            Some((
                "2026-08-25T03-00-12Z".to_string(),
                "abcdef012345".to_string()
            ))
        );
        assert_eq!(parse_snapshot_name("notes.txt"), None);
        assert_eq!(parse_snapshot_name("x-shorthash.json.zst"), None);
    }

    #[test]
    fn decompress_bounded_rejects_oversized_frames_and_accepts_exact_limit() {
        let raw = vec![0u8; 65_536];
        let zstd_bytes = zstd::encode_all(raw.as_slice(), 0).unwrap();

        let err = decompress_bounded(&zstd_bytes, 4096).unwrap_err();
        match err {
            StoreError::Io(msg) => {
                assert!(
                    msg.contains("decompressed size exceeds limit"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected StoreError::Io, got {other:?}"),
        }

        // Exact off-by-one boundary must fail too.
        assert!(matches!(
            decompress_bounded(&zstd_bytes, 65_535),
            Err(StoreError::Io(_))
        ));

        // Exact limit succeeds and returns the exact uncompressed bytes.
        let decoded = decompress_bounded(&zstd_bytes, 65_536).unwrap();
        assert_eq!(decoded, raw);
    }
}
