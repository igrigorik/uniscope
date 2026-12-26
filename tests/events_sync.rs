//! Offline tests for the event feed sync. Pages here are SYNTHETIC
//! (labeled): no `all` capture exists in the committed corpus, so these pin
//! OUR cursor/gap/dedupe mechanics against the shape measured for v2
//! system-log POST categories (`{"data":[...]}` paged, newest-first).
//!
//! Covered offline: resumable sync (interrupt/restart without dupes or
//! skips), and "prune past the cursor and confirm a Gap record appears" — an
//! event stream that silently loses an interval is worse than no event
//! stream.

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use uniscope::collect::Fetcher;
use uniscope::events::{Cursor, EventStore, StreamLine, SyncError, sync_events};
use uniscope::registry::Endpoint;
use uniscope::transport::{FetchFailure, FetchOk, FetchResult};
use uniscope::types::Site;

mod common;

/// A pager over a fixed newest-first row list, sliced into pages the way the
/// controller would. Panics on any non-feed endpoint so a test cannot
/// silently wander (2a spirit).
struct MockPager {
    /// Newest-first, like the controller returns.
    rows: Vec<Value>,
    page_size: usize,
    /// When set, every page returns page 0's slice — the stuck-pager fault.
    stuck: bool,
    /// When set, the feed fetch itself fails.
    fail: Option<String>,
}

impl MockPager {
    fn new(rows: Vec<Value>) -> Self {
        MockPager {
            rows,
            page_size: 3, // small pages force multi-page paths in every test
            stuck: false,
            fail: None,
        }
    }
}

fn event(ts: u64, id: &str, key: &str) -> Value {
    json!({ "id": id, "timestamp": ts, "key": key })
}

impl Fetcher for MockPager {
    fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
        assert!(
            matches!(endpoint, Endpoint::SystemLogAll),
            "event sync must only touch the all feed, got {}",
            endpoint.name()
        );
        if let Some(error) = &self.fail {
            Err(Box::new(FetchFailure {
                endpoint: endpoint.name(),
                method: endpoint.method(),
                path: endpoint.path(site),
                latency_ms: Some(1),
                fetched_at_ms: Some(1),
                error: error.clone(),
            }))
        } else {
            let requested = body
                .and_then(|b| b.get("pageNumber"))
                .and_then(Value::as_u64)
                .expect("sync always sends pageNumber") as usize;
            let page = if self.stuck { 0 } else { requested };
            let start = page * self.page_size;
            let slice: Vec<Value> = self
                .rows
                .iter()
                .skip(start)
                .take(self.page_size)
                .cloned()
                .collect();
            Ok(Box::new(FetchOk {
                endpoint: endpoint.name(),
                method: endpoint.method(),
                path: endpoint.path(site),
                envelope: endpoint.envelope(),
                rows: Some(slice.len() as u64),
                latency_ms: Some(1),
                fetched_at_ms: Some(1),
                body: json!({ "data": slice, "totalElements": self.rows.len() }),
            }))
        }
    }

    fn list_sites(&self) -> FetchResult {
        panic!("event sync must never list sites");
    }
}

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

fn read_lines(store: &EventStore) -> Vec<StreamLine> {
    fs::read_to_string(store.feed_path())
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("well-formed line"))
        .collect()
}

fn event_ids(lines: &[StreamLine]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| match l {
            StreamLine::Event { id, .. } => Some(id.clone()),
            StreamLine::Gap { .. } => None,
        })
        .collect()
}

#[test]
fn first_run_pages_to_floor_and_appends_ascending() {
    // Newest-first from the controller; oldest-first on disk.
    let pager = MockPager::new(vec![
        event(500, "e5", "CLIENT_ROAMED_2"),
        event(400, "e4", "ADMIN_ACCESS"),
        event(300, "e3", "AP_CHANGED_CHANNELS"),
        event(200, "e2", "MADE_CHANGES_ONE_SETTING_OBJECT"),
        event(100, "e1", "FIRMWARE_UPDATED_V2"),
    ]);
    let dir = scratch("firstrun");
    let store = EventStore::open(&dir, "s").unwrap();
    let report = sync_events(&pager, &Site::resolved("s").unwrap(), &store, Some(1_000)).unwrap();

    assert_eq!(report.appended, 5);
    assert!(report.floor_reached);
    assert!(report.gap.is_none(), "first run has nothing to gap against");
    assert_eq!(report.new_high_water_ts_ms, Some(500));

    let lines = read_lines(&store);
    assert_eq!(event_ids(&lines), vec!["e1", "e2", "e3", "e4", "e5"]);

    let cursor = store.load_cursor().unwrap().unwrap();
    assert_eq!(cursor.high_water_ts_ms, 500);
    assert_eq!(cursor.ids_at_high_water, vec!["e5"]);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn incremental_sync_appends_only_new_and_is_idempotent() {
    // Interrupt/restart with no duplicates and no skips.
    let old_rows = vec![
        event(300, "e3", "k"),
        event(200, "e2", "k"),
        event(100, "e1", "k"),
    ];
    let dir = scratch("incremental");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    sync_events(&MockPager::new(old_rows.clone()), &site, &store, Some(1)).unwrap();

    // Two new events arrive on top; one boundary event shares ts=300.
    let mut newer = vec![
        event(600, "e6", "k"),
        event(300, "e3b", "k"), // same millisecond as the high water, new id
    ];
    newer.extend(old_rows.clone());
    let report = sync_events(&MockPager::new(newer.clone()), &site, &store, Some(2)).unwrap();
    assert_eq!(report.appended, 2);
    assert!(report.gap.is_none());

    let ids = event_ids(&read_lines(&store));
    assert_eq!(ids, vec!["e1", "e2", "e3", "e3b", "e6"]);

    // Re-run with nothing new: zero appended, file unchanged.
    let report = sync_events(&MockPager::new(newer), &site, &store, Some(3)).unwrap();
    assert_eq!(report.appended, 0);
    assert_eq!(event_ids(&read_lines(&store)).len(), 5);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn pruned_past_cursor_writes_a_gap_record() {
    // Retention ate the interval between our cursor and the
    // oldest surviving event — the stream must say so, in-band.
    let dir = scratch("gap");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    sync_events(
        &MockPager::new(vec![event(200, "e2", "k"), event(100, "e1", "k")]),
        &site,
        &store,
        Some(1),
    )
    .unwrap();

    // Controller now retains only events strictly newer than the cursor.
    let pruned = MockPager::new(vec![event(900, "e9", "k"), event(800, "e8", "k")]);
    let report = sync_events(&pruned, &site, &store, Some(2)).unwrap();

    let gap = report.gap.expect("gap must be detected");
    assert_eq!(gap.from_ms, 200);
    assert_eq!(gap.to_ms, Some(800));

    let lines = read_lines(&store);
    let gaps: Vec<_> = lines
        .iter()
        .filter(|l| matches!(l, StreamLine::Gap { .. }))
        .collect();
    assert_eq!(gaps.len(), 1, "exactly one gap record in the stream");
    assert_eq!(event_ids(&lines), vec!["e1", "e2", "e8", "e9"]);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn empty_feed_with_cursor_is_an_unbounded_gap() {
    let dir = scratch("emptygap");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    sync_events(
        &MockPager::new(vec![event(100, "e1", "k")]),
        &site,
        &store,
        Some(1),
    )
    .unwrap();

    let report = sync_events(&MockPager::new(vec![]), &site, &store, Some(2)).unwrap();
    let gap = report.gap.expect("empty feed after a cursor is a gap");
    assert_eq!(gap.from_ms, 100);
    assert_eq!(gap.to_ms, None, "nothing bounds the hole from above");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn crash_between_append_and_cursor_does_not_duplicate() {
    // Simulate the crash window: first sync appended and advanced; then the
    // cursor is rolled back by hand (as if the cursor write never landed).
    // The next sync must re-classify those rows as fresh but drop them via
    // the tail-id dedupe — no duplicate lines, cursor repaired.
    let rows = vec![
        event(300, "e3", "k"),
        event(200, "e2", "k"),
        event(100, "e1", "k"),
    ];
    let dir = scratch("crash");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    sync_events(&MockPager::new(rows.clone()), &site, &store, Some(1)).unwrap();
    // Roll the cursor back to ts=100 (pretend the last write died).
    let stale = Cursor {
        surface: "all".to_string(),
        high_water_ts_ms: 100,
        ids_at_high_water: vec!["e1".to_string()],
        last_synced_at_ms: Some(1),
    };
    let cursor_path = store.feed_path().with_file_name("cursor.json");
    fs::write(&cursor_path, serde_json::to_vec(&stale).unwrap()).unwrap();

    let report = sync_events(&MockPager::new(rows), &site, &store, Some(2)).unwrap();
    assert_eq!(report.appended, 0, "tail dedupe must drop re-fetched rows");
    assert_eq!(event_ids(&read_lines(&store)), vec!["e1", "e2", "e3"]);
    assert_eq!(store.load_cursor().unwrap().unwrap().high_water_ts_ms, 300);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn unparseable_record_aborts_without_append() {
    let dir = scratch("badrow");
    let store = EventStore::open(&dir, "s").unwrap();
    let pager = MockPager::new(vec![
        event(200, "e2", "k"),
        json!({ "timestamp": 150, "note": "no id at all" }),
    ]);
    let err = sync_events(&pager, &Site::resolved("s").unwrap(), &store, Some(1)).unwrap_err();
    assert!(
        matches!(err, SyncError::UnparseableRecord { .. }),
        "got: {err}"
    );
    assert!(
        !store.feed_path().exists(),
        "nothing may be appended on abort"
    );
    assert!(store.load_cursor().unwrap().is_none());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn fetch_failure_aborts_without_append() {
    let dir = scratch("fetchfail");
    let store = EventStore::open(&dir, "s").unwrap();
    let mut pager = MockPager::new(vec![event(100, "e1", "k")]);
    pager.fail = Some("connection reset".to_string());
    let err = sync_events(&pager, &Site::resolved("s").unwrap(), &store, Some(1)).unwrap_err();
    assert!(matches!(err, SyncError::Fetch(_)), "got: {err}");
    assert!(!store.feed_path().exists());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn stuck_pager_is_detected_not_looped_on() {
    // Same page forever: after the first pass every row is already seen, so
    // the sync must stop loudly instead of spinning to the page budget.
    let mut pager = MockPager::new(vec![
        event(300, "e3", "k"),
        event(200, "e2", "k"),
        event(100, "e1", "k"),
    ]);
    pager.stuck = true;
    let dir = scratch("stuck");
    let store = EventStore::open(&dir, "s").unwrap();
    let err = sync_events(&pager, &Site::resolved("s").unwrap(), &store, Some(1)).unwrap_err();
    assert!(
        matches!(err, SyncError::PagerNotAdvancing { .. }),
        "got: {err}"
    );
    assert!(!store.feed_path().exists());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn torn_tail_line_is_terminated_and_reported_never_rewritten() {
    let dir = scratch("torntail");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    sync_events(
        &MockPager::new(vec![event(100, "e1", "k")]),
        &site,
        &store,
        Some(1),
    )
    .unwrap();

    // Crash mid-append: the file ends without a newline, mid-JSON.
    let mut bytes = fs::read(store.feed_path()).unwrap();
    bytes.extend_from_slice(br#"{"surface":"all","synced_at_ms":2,"id":"e-torn"#);
    fs::write(store.feed_path(), &bytes).unwrap();

    let report = sync_events(
        &MockPager::new(vec![event(200, "e2", "k"), event(100, "e1", "k")]),
        &site,
        &store,
        Some(3),
    )
    .unwrap();
    assert_eq!(report.appended, 1);
    assert_eq!(report.tail_anomalies, 1, "the torn line is reported");

    // The torn fragment survives as its own (malformed) line — permanent
    // crash evidence — and the new event parses cleanly after it.
    let raw = fs::read_to_string(store.feed_path()).unwrap();
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[1].starts_with(r#"{"surface":"all","synced_at_ms":2,"id":"e-torn"#));
    assert!(serde_json::from_str::<StreamLine>(lines[1]).is_err());
    assert!(serde_json::from_str::<StreamLine>(lines[2]).is_ok());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn boundary_tie_on_the_next_page_is_not_lost() {
    // Cursor hw=300 with ids=[e3]; the vendor orders a second ts=300 event AFTER e3, landing on
    // the NEXT page. A stop rule that breaks on mere cursor contact never
    // fetches page 1 and loses e3b forever. Page size is 3, so the feed
    // splits [e6,e5,e3 | e3b,e2].
    let dir = scratch("boundarytie");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    sync_events(
        &MockPager::new(vec![event(300, "e3", "k"), event(200, "e2", "k")]),
        &site,
        &store,
        Some(1),
    )
    .unwrap();

    let report = sync_events(
        &MockPager::new(vec![
            event(600, "e6", "k"),
            event(500, "e5", "k"),
            event(300, "e3", "k"),
            event(300, "e3b", "k"),
            event(200, "e2", "k"),
        ]),
        &site,
        &store,
        Some(2),
    )
    .unwrap();

    assert_eq!(report.appended, 3, "e3b on the tie boundary must be kept");
    assert!(report.gap.is_none());
    assert_eq!(
        event_ids(&read_lines(&store)),
        vec!["e2", "e3", "e3b", "e5", "e6"]
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn boundary_row_as_oldest_retained_is_not_a_false_gap() {
    // The other half of the boundary rule: when the boundary event IS the oldest thing
    // the controller still retains, paging reaches the floor without ever
    // seeing a strictly-older row — and that must NOT be called a gap,
    // because the boundary row itself proves continuity with the cursor.
    let dir = scratch("falsegap");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    sync_events(
        &MockPager::new(vec![event(300, "e3", "k")]),
        &site,
        &store,
        Some(1),
    )
    .unwrap();

    let report = sync_events(
        &MockPager::new(vec![
            event(900, "e9", "k"),
            event(800, "e8", "k"),
            event(300, "e3", "k"), // oldest retained == our boundary
        ]),
        &site,
        &store,
        Some(2),
    )
    .unwrap();

    assert!(
        report.gap.is_none(),
        "boundary continuity misread as retention gap: {:?}",
        report.gap
    );
    assert_eq!(report.appended, 2);
    assert_eq!(event_ids(&read_lines(&store)), vec!["e3", "e8", "e9"]);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_unchanged_gap_is_recorded_once_not_per_run() {
    // One fact, one record: a persistently empty feed at cron cadence must
    // not bury the stream in identical Gap lines (288/day at 5-minute cron).
    let dir = scratch("gaponce");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    sync_events(
        &MockPager::new(vec![event(100, "e1", "k")]),
        &site,
        &store,
        Some(1),
    )
    .unwrap();

    for run in 2..5u64 {
        let report = sync_events(&MockPager::new(vec![]), &site, &store, Some(run)).unwrap();
        assert!(report.gap.is_some(), "the fact is still reported per run");
    }
    let lines = read_lines(&store);
    let gaps: Vec<_> = lines
        .iter()
        .filter_map(|l| match l {
            StreamLine::Gap { gap, .. } => Some(gap.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(gaps.len(), 1, "identical gap must be recorded exactly once");
    assert_eq!(gaps[0].from_ms, 100);
    assert_eq!(gaps[0].to_ms, None, "the to:None wire case, in-file");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn corrupt_cursor_is_a_loud_stop_not_a_silent_restart() {
    // A silent restart-from-scratch would re-append the whole feed history;
    // refusing is the only honest move (the operator inspects, not the code).
    let dir = scratch("corruptcursor");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    sync_events(
        &MockPager::new(vec![event(100, "e1", "k")]),
        &site,
        &store,
        Some(1),
    )
    .unwrap();

    let cursor_path = store.feed_path().with_file_name("cursor.json");
    fs::write(&cursor_path, b"{ not json").unwrap();

    let err = sync_events(
        &MockPager::new(vec![event(200, "e2", "k"), event(100, "e1", "k")]),
        &site,
        &store,
        Some(2),
    )
    .unwrap_err();
    assert!(matches!(err, SyncError::CursorCorrupt(_)), "got: {err}");
    assert_eq!(
        event_ids(&read_lines(&store)),
        vec!["e1"],
        "nothing may be appended under a corrupt cursor"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn first_run_crash_recovery_scans_the_whole_file() {
    // Crash after the very first append, before the first cursor write: no
    // cursor exists, but the file does. The next run must dedupe against the
    // ENTIRE file and then write the cursor it never got to write.
    let rows = vec![event(300, "e3", "k"), event(200, "e2", "k")];
    let dir = scratch("firstcrash");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    sync_events(&MockPager::new(rows.clone()), &site, &store, Some(1)).unwrap();
    // Erase the cursor: the exact post-crash state.
    fs::remove_file(store.feed_path().with_file_name("cursor.json")).unwrap();

    let report = sync_events(&MockPager::new(rows), &site, &store, Some(2)).unwrap();
    assert_eq!(report.appended, 0, "whole-file dedupe must drop everything");
    assert_eq!(event_ids(&read_lines(&store)), vec!["e2", "e3"]);
    assert_eq!(store.load_cursor().unwrap().unwrap().high_water_ts_ms, 300);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn stale_cursor_temp_files_are_reported_as_crash_evidence() {
    // Posture consistency with the snapshot store: a leftover .tmp- file in
    // the events dir is a crash inside a cursor write, and it is reported,
    // not silently ignored (rule 3a).
    let dir = scratch("staletmp");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    fs::write(
        store.feed_path().with_file_name(".tmp-cursor-4242"),
        b"partial",
    )
    .unwrap();

    let report = sync_events(
        &MockPager::new(vec![event(100, "e1", "k")]),
        &site,
        &store,
        Some(1),
    )
    .unwrap();
    assert_eq!(report.stale_temp_files, 1);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn read_stream_counts_malformed_and_tolerates_missing() {
    // the shared reader — NotFound is empty (not an error), malformed
    // lines are counted and skipped (crash evidence must not DoS readers),
    // well-formed lines parse.
    use uniscope::events::read_stream;
    let dir = scratch("readstream");
    let missing = read_stream(&dir.join("nope.jsonl")).unwrap();
    assert_eq!((missing.0.len(), missing.1), (0, 0));

    let path = dir.join("mixed.jsonl");
    let good = serde_json::to_string(&StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(2),
        id: "e1".to_string(),
        ts_ms: 1,
        record: json!({"id": "e1", "timestamp": 1}),
    })
    .unwrap();
    fs::write(&path, format!("{good}\n{{torn line\n\n{good}\n")).unwrap();
    let (lines, anomalies) = read_stream(&path).unwrap();
    assert_eq!(lines.len(), 2);
    assert_eq!(anomalies, 1);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn same_millisecond_incremental_tie_preserves_prior_high_water_ids() {
    // Regression: when a later sync receives a new event at the exact prior
    // high-water millisecond (with no strictly newer event), the cursor must
    // UNION prior ids_at_high_water rather than overwriting them. Otherwise a
    // subsequent tick re-classifies the earlier tie id as fresh and ping-pongs
    // cursor state forever.
    let dir = scratch("samemstie");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    let r1 = sync_events(
        &MockPager::new(vec![event(300, "e3a", "k"), event(100, "e1", "k")]),
        &site,
        &store,
        Some(1_000),
    )
    .unwrap();
    assert_eq!(r1.appended, 2);

    // Second tick: e3b arrives at the exact same millisecond (300) while e3a is
    // still returned on the feed.
    let feed = vec![
        event(300, "e3b", "k"),
        event(300, "e3a", "k"),
        event(100, "e1", "k"),
    ];
    let r2 = sync_events(&MockPager::new(feed.clone()), &site, &store, Some(2_000)).unwrap();
    assert_eq!(r2.appended, 1);
    let cursor = store.load_cursor().unwrap().expect("cursor written");
    assert_eq!(cursor.high_water_ts_ms, 300);
    assert!(
        cursor.ids_at_high_water.contains(&"e3a".to_string())
            && cursor.ids_at_high_water.contains(&"e3b".to_string()),
        "cursor dropped prior high-water tie id: {:?}",
        cursor.ids_at_high_water
    );

    // Third tick with the identical feed: must append 0 and keep BOTH ids in
    // the cursor (no ping-pong even if the file tail had been rotated/pruned).
    let r3 = sync_events(&MockPager::new(feed), &site, &store, Some(3_000)).unwrap();
    assert_eq!(r3.appended, 0);
    let cursor3 = store.load_cursor().unwrap().expect("cursor written");
    assert!(
        cursor3.ids_at_high_water.contains(&"e3a".to_string())
            && cursor3.ids_at_high_water.contains(&"e3b".to_string()),
        "cursor lost tie id on steady-state re-sync: {:?}",
        cursor3.ids_at_high_water
    );
    assert_eq!(event_ids(&read_lines(&store)), vec!["e1", "e3a", "e3b"]);

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn tail_scan_counts_event_line_missing_record_as_anomaly() {
    let dir = scratch("missingrecord");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    // Valid JSON, but missing the required `record` field of StreamLine::Event.
    fs::write(
        store.feed_path(),
        "{\"surface\":\"all\",\"synced_at_ms\":1,\"id\":\"e1\",\"ts_ms\":100}\n",
    )
    .unwrap();
    let r = sync_events(
        &MockPager::new(vec![event(100, "e1", "k")]),
        &site,
        &store,
        Some(1_000),
    )
    .unwrap();
    assert_eq!(
        r.tail_anomalies, 1,
        "line missing `record` was accepted as a valid event in tail scan"
    );
    assert_eq!(
        r.appended, 1,
        "malformed line missing `record` must not suppress appending the real event"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn sync_client_connection_fetches_bare_array_appends_ascending_and_deduplicates() {
    use uniscope::events::{client_connection_surface, read_stream, sync_client_connection};
    use uniscope::types::Mac;

    struct ClientConnMock {
        expected_mac: Mac,
        body: Value,
    }

    impl Fetcher for ClientConnMock {
        fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
            assert!(
                body.is_none(),
                "SystemLogClientConnection is a GET and must pass body = None"
            );
            match endpoint {
                Endpoint::SystemLogClientConnection { mac } => {
                    assert_eq!(mac, &self.expected_mac);
                }
                other => panic!("unexpected endpoint {}", other.name()),
            }
            Ok(Box::new(FetchOk {
                endpoint: endpoint.name(),
                method: endpoint.method(),
                path: endpoint.path(site),
                envelope: endpoint.envelope(),
                rows: self.body.as_array().map(|a| a.len() as u64),
                latency_ms: Some(3),
                fetched_at_ms: Some(1_000),
                body: self.body.clone(),
            }))
        }

        fn list_sites(&self) -> FetchResult {
            panic!("sync_client_connection must never list sites");
        }
    }

    let mac = Mac::parse("AA-BB-CC-DD-EE-FF").unwrap();
    let expected_surface = client_connection_surface(&mac);
    assert_eq!(expected_surface, "client_connection_aabbccddeeff");

    let dir = scratch("client-conn");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    // Controller returns V2 bare array newest-first (plus an in-batch duplicate).
    let rows = json!([
        {"id": "c3", "timestamp": 3_000, "key": "CLIENT_ROAMED_2"},
        {"id": "c1", "timestamp": 1_000, "key": "CLIENT_CONNECTED"},
        {"id": "c2", "timestamp": 2_000, "key": "CLIENT_ROAMED_2"},
        {"id": "c2", "timestamp": 2_000, "key": "CLIENT_ROAMED_2"}
    ]);
    let mock = ClientConnMock {
        expected_mac: mac.clone(),
        body: rows.clone(),
    };

    let r1 = sync_client_connection(&mock, &site, &store, &mac, Some(10_000)).unwrap();
    assert_eq!(r1.appended, 3);
    assert_eq!(r1.pages_fetched, 1);
    assert!(r1.floor_reached);
    assert_eq!(r1.new_high_water_ts_ms, Some(3_000));

    let expected_path = dir
        .join("sites")
        .join("s")
        .join("events")
        .join("backfill")
        .join("client_connection_aabbccddeeff.jsonl");
    assert!(
        expected_path.exists(),
        "expected backfill file at {}",
        expected_path.display()
    );
    let (lines, anomalies) = read_stream(&expected_path).unwrap();
    assert_eq!(anomalies, 0);
    assert_eq!(event_ids(&lines), vec!["c1", "c2", "c3"]);
    assert_eq!(
        store.load_sidecar_stamp(&expected_surface),
        Some(10_000),
        "sidecar stamp must record last_synced_at_ms"
    );

    // Re-run with the same rows plus one newer row: existing 3 deduplicate, only c4 appends.
    let mock2 = ClientConnMock {
        expected_mac: mac.clone(),
        body: json!([
            {"id": "c4", "timestamp": 4_000, "key": "CLIENT_DISCONNECTED"},
            {"id": "c3", "timestamp": 3_000, "key": "CLIENT_ROAMED_2"},
            {"id": "c2", "timestamp": 2_000, "key": "CLIENT_ROAMED_2"},
            {"id": "c1", "timestamp": 1_000, "key": "CLIENT_CONNECTED"}
        ]),
    };
    let r2 = sync_client_connection(&mock2, &site, &store, &mac, Some(20_000)).unwrap();
    assert_eq!(r2.appended, 1);
    assert_eq!(r2.new_high_water_ts_ms, Some(4_000));
    let (lines2, _) = read_stream(&expected_path).unwrap();
    assert_eq!(event_ids(&lines2), vec!["c1", "c2", "c3", "c4"]);
    assert_eq!(store.load_sidecar_stamp(&expected_surface), Some(20_000));

    // Re-run with exact same payload: zero appended (idempotent).
    let r3 = sync_client_connection(&mock2, &site, &store, &mac, Some(30_000)).unwrap();
    assert_eq!(r3.appended, 0);
    assert_eq!(store.load_sidecar_stamp(&expected_surface), Some(30_000));

    // Non-array shape aborts with SyncError::Shape without touching the file.
    let bad_shape = ClientConnMock {
        expected_mac: mac.clone(),
        body: json!({"data": []}),
    };
    let err = sync_client_connection(&bad_shape, &site, &store, &mac, Some(40_000)).unwrap_err();
    assert!(matches!(err, SyncError::Shape(_)), "got {err}");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn collector_runs_append_read_missing_and_torn_line_discipline() {
    use uniscope::events::{
        COLLECTOR_RUNS_FILE, CollectorRun, append_collector_run, read_collector_runs,
    };

    let dir = scratch("collector-runs");
    let site_dir = dir.join("sites").join("default");

    // Missing file returns empty without creating directories.
    let (runs, unparsable) = read_collector_runs(&site_dir).unwrap();
    assert!(runs.is_empty());
    assert_eq!(unparsable, 0);
    assert!(
        !site_dir.exists(),
        "read_collector_runs must stay read-only"
    );

    let run1 = CollectorRun {
        ts_ms: Some(1_000),
        mode: "snapshot".to_string(),
        ok: true,
        error: None,
    };
    append_collector_run(&site_dir, &run1).unwrap();

    // Plant a torn tail line without a trailing newline (crash evidence).
    let path = site_dir.join(COLLECTOR_RUNS_FILE);
    let mut raw = fs::read(&path).unwrap();
    raw.extend_from_slice(br#"{"ts_ms":1500,"mode":"snapshot"#);
    fs::write(&path, &raw).unwrap();

    let run2 = CollectorRun {
        ts_ms: Some(2_000),
        mode: "snapshot+events".to_string(),
        ok: false,
        error: Some("HTTP 503 Service Unavailable".to_string()),
    };
    append_collector_run(&site_dir, &run2).unwrap();

    let (loaded, bad) = read_collector_runs(&site_dir).unwrap();
    assert_eq!(loaded, vec![run1, run2]);
    assert_eq!(bad, 1, "torn tail line must survive and be counted");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn scan_filtered_events_filters_keys_timestamps_gaps_anomalies_and_missing_file() {
    use uniscope::events::{Gap, StreamLine, scan_filtered_events};

    let dir = scratch("scan-filtered-events");
    let path = dir.join("all.jsonl");

    // Missing file returns empty Ok without error.
    let missing = scan_filtered_events(&path, &["RADAR", "DFS"], None).unwrap();
    assert!(missing.events.is_empty());
    assert_eq!(missing.gaps, 0);
    assert_eq!(missing.anomalies, 0);

    let ev_noise = serde_json::to_string(&StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(10_000),
        id: "e-noise".to_string(),
        ts_ms: 5_000,
        record: json!({"id": "e-noise", "timestamp": 5_000, "key": "CLIENT_CONNECTED"}),
    })
    .unwrap();
    let ev_radar_old = serde_json::to_string(&StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(10_000),
        id: "e-radar-old".to_string(),
        ts_ms: 1_000,
        record: json!({"id": "e-radar-old", "timestamp": 1_000, "key": "AP_DETECTED_RADAR_V2"}),
    })
    .unwrap();
    let ev_dfs_new = serde_json::to_string(&StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(10_000),
        id: "e-dfs-new".to_string(),
        ts_ms: 3_000,
        record: json!({"id": "e-dfs-new", "timestamp": 3_000, "key": "evt_ap_dfs_vacate"}),
    })
    .unwrap();
    let gap_line = serde_json::to_string(&StreamLine::Gap {
        surface: "all".to_string(),
        gap: Gap {
            from_ms: 1_500,
            to_ms: Some(2_500),
            detected_at_ms: Some(10_000),
        },
    })
    .unwrap();
    let bad_matched = r#"{"surface":"all","id":"broken","key":"RADAR_CORRUPT"#;
    let bad_unmatched = r#"{"surface":"all","id":"broken","key":"CLIENT_ROAM"#;
    let bad_truncated_no_key = r#"{"surface":"all","id":"trunc"#;

    let content = format!(
        "{ev_noise}\n\n{ev_radar_old}\n{gap_line}\n{ev_dfs_new}\n{bad_matched}\n{bad_unmatched}\n{bad_truncated_no_key}\n"
    );
    fs::write(&path, content).unwrap();

    // Without after_ts_ms: gets both matched events, counts gap, and counts ALL
    // malformed lines (including unmatched and truncated lines lacking any key substring).
    let all = scan_filtered_events(&path, &["RADAR", "DFS"], None).unwrap();
    assert_eq!(event_ids(&all.events), vec!["e-radar-old", "e-dfs-new"]);
    assert_eq!(all.gaps, 1);
    assert_eq!(
        all.anomalies, 3,
        "every malformed non-empty line (matched, unmatched, or truncated without key) must be counted in anomalies"
    );

    // With after_ts_ms = Some(2_000): drops e-radar-old (1_000), keeps e-dfs-new (3_000).
    let recent = scan_filtered_events(&path, &["RADAR", "DFS"], Some(2_000)).unwrap();
    assert_eq!(event_ids(&recent.events), vec!["e-dfs-new"]);
    assert_eq!(recent.gaps, 1);
    assert_eq!(recent.anomalies, 3);

    // Exact boundary: after_ts_ms == ts_ms is inclusive.
    let exact = scan_filtered_events(&path, &["RADAR", "DFS"], Some(3_000)).unwrap();
    assert_eq!(event_ids(&exact.events), vec!["e-dfs-new"]);

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn month_start_ms_round_trips_civil_dates_across_leap_and_century_years() {
    use uniscope::events::{month_start_ms, next_month, parse_archive_filename};
    use uniscope::quiet::date_of_ms;

    assert_eq!(month_start_ms(1970, 1), Some(0));
    assert_eq!(month_start_ms(1969, 12), None);
    assert_eq!(month_start_ms(2026, 0), None);
    assert_eq!(month_start_ms(2026, 13), None);
    assert!(month_start_ms(10_000, 1).is_some());

    for y in 1970..=2105 {
        for m in 1..=12 {
            let ms = month_start_ms(y, m).unwrap();
            assert_eq!(date_of_ms(ms), (y, m, 1), "mismatch at {y}-{m:02}");
            let (ny, nm) = next_month(y, m);
            let next_ms = month_start_ms(ny, nm).unwrap();
            assert!(next_ms > ms);
            let (_, prev_m, prev_d) = date_of_ms(next_ms - 1);
            assert_eq!(prev_m, m);
            if m == 2 {
                let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
                assert_eq!(prev_d, if leap { 29 } else { 28 });
            }
        }
    }

    assert_eq!(
        parse_archive_filename("2026-10.jsonl.zst"),
        Some((2026, 10))
    );
    assert_eq!(parse_archive_filename("1970-01.jsonl.zst"), Some((1970, 1)));
    assert_eq!(
        parse_archive_filename("9999-12.jsonl.zst"),
        Some((9999, 12))
    );
    for bad in [
        "1969-12.jsonl.zst",
        "+999-01.jsonl.zst",
        "2026-00.jsonl.zst",
        "2026-+1.jsonl.zst",
        "2026-13.jsonl.zst",
        "2026-1.jsonl.zst",
        "2026-10.jsonl",
        "../2026-10.jsonl.zst",
    ] {
        assert_eq!(parse_archive_filename(bad), None, "{bad} must be rejected");
    }
}

#[test]
fn monthly_rollover_respects_48h_grace_keeps_gaps_and_anomalies_and_recovers_crashes() {
    use uniscope::events::{
        ARCHIVE_GRACE_MS, Gap, StreamLine, has_all_feed_on_disk, list_event_archives,
        month_start_ms, read_all_feed_for_window, scan_filtered_all_feed,
    };
    use uniscope::log::SiteLock;

    let dir = scratch("monthly-rollover");
    let site = Site::resolved("default").unwrap();
    let store = EventStore::open(&dir, site.as_str()).unwrap();
    let site_dir = dir.join("sites").join("default");
    let events_dir = site_dir.join("events");

    let jan_ts = month_start_ms(2026, 1).unwrap() + 86_400_000; // 2026-01-02
    let feb_ts = month_start_ms(2026, 2).unwrap() + 86_400_000; // 2026-02-02
    let mar_1_ts = month_start_ms(2026, 3).unwrap() + 12 * 3_600_000; // 2026-03-01T12:00Z (< 48h grace for Feb!)
    let mar_3_ts = month_start_ms(2026, 3).unwrap() + ARCHIVE_GRACE_MS + 3_600_000; // >= 48h grace for Feb!

    // Seed Jan + Feb + early-Mar events on first run: Jan is > 48h closed so
    // `2026-01.jsonl.zst` rolls immediately, while Feb (< 48h closed at Mar 1 12:00Z)
    // MUST stay in `all.jsonl`!
    let mock1 = MockPager::new(vec![
        event(mar_1_ts, "ev-mar1", "CLIENT_ROAMED_2"),
        event(feb_ts, "ev-feb", "AP_DETECTED_RADAR_V2"),
        event(jan_ts, "ev-jan", "NETWORK_WAN_FAILED"),
    ]);
    let r1 = sync_events(&mock1, &site, &store, Some(mar_1_ts + 1_000)).unwrap();
    assert_eq!(r1.appended, 3);

    let listing1 = list_event_archives(&events_dir).unwrap();
    assert_eq!(
        listing1
            .archives
            .iter()
            .map(|a| a.month_label.as_str())
            .collect::<Vec<_>>(),
        vec!["2026-01"],
        "only 2026-01 should roll at 2026-03-01T12:00Z; 2026-02 is inside the 48h grace window"
    );

    // Plant a `Gap` line and a malformed crash-evidence line into `all.jsonl`
    // alongside `ev-feb` and `ev-mar1`, then advance past the 48h March grace!
    let gap_str = serde_json::to_string(&StreamLine::Gap {
        surface: "all".to_string(),
        gap: Gap {
            from_ms: jan_ts + 100,
            to_ms: Some(jan_ts + 200),
            detected_at_ms: Some(mar_1_ts),
        },
    })
    .unwrap();
    let mut active_raw = fs::read_to_string(store.feed_path()).unwrap();
    active_raw.push_str(&gap_str);
    active_raw.push('\n');
    active_raw.push_str("{torn-crash-fragment\n");
    fs::write(store.feed_path(), active_raw).unwrap();

    // Shared SiteLock must be rejected by `archive_closed_months`.
    {
        let shared = SiteLock::acquire_shared_if_exists(&site_dir)
            .unwrap()
            .unwrap();
        assert!(store.archive_closed_months(&shared, mar_3_ts).is_err());
    }

    let mock2 = MockPager::new(vec![
        event(mar_3_ts, "ev-mar3", "MADE_CHANGES_DEVICE"),
        event(mar_1_ts, "ev-mar1", "CLIENT_ROAMED_2"),
    ]);
    let r2 = sync_events(&mock2, &site, &store, Some(mar_3_ts + 1_000)).unwrap();
    assert_eq!(r2.appended, 1);
    assert_eq!(r2.tail_anomalies, 1);

    let listing2 = list_event_archives(&events_dir).unwrap();
    assert_eq!(
        listing2
            .archives
            .iter()
            .map(|a| a.month_label.as_str())
            .collect::<Vec<_>>(),
        vec!["2026-01", "2026-02"],
        "2026-02 must roll once cursor reaches 48h into March"
    );

    // Active `all.jsonl` still preserves the `Gap` and the malformed line, and no longer holds `ev-feb`.
    let active_after = fs::read_to_string(store.feed_path()).unwrap();
    assert!(!active_after.contains("ev-feb"));
    assert!(active_after.contains("\"gap\""));
    assert!(active_after.contains("{torn-crash-fragment"));
    assert!(has_all_feed_on_disk(&events_dir));

    // Simulate a mid-rollover crash (where `ev-feb` was archived into `2026-02.jsonl.zst`
    // AND still present in `all.jsonl`): readers must deduplicate by `id`!
    let feb_dup = serde_json::to_string(&StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(mar_1_ts + 1_000),
        id: "ev-feb".to_string(),
        ts_ms: feb_ts,
        record: json!({"id": "ev-feb", "timestamp": feb_ts, "key": "AP_DETECTED_RADAR_V2"}),
    })
    .unwrap();
    fs::write(store.feed_path(), format!("{feb_dup}\n{active_after}")).unwrap();

    let full_scan = scan_filtered_all_feed(
        &events_dir,
        &["RADAR", "CLIENT_ROAMED_2", "WAN_FAILED"],
        None,
    )
    .unwrap();
    assert_eq!(
        event_ids(&full_scan.events),
        vec!["ev-jan", "ev-feb", "ev-mar1"],
        "mid-rollover duplicate id must be deduplicated across archive + active feed"
    );
    assert_eq!(full_scan.gaps, 1);
    assert_eq!(full_scan.anomalies, 1);

    // Windowed `--since` scan (`after_ts_ms` in March) skips Jan & Feb archives
    // while still reporting the `Gap` and anomaly preserved in `all.jsonl`!
    let recent_scan = scan_filtered_all_feed(
        &events_dir,
        &["RADAR", "CLIENT_ROAMED_2", "WAN_FAILED"],
        Some(month_start_ms(2026, 3).unwrap()),
    )
    .unwrap();
    assert_eq!(event_ids(&recent_scan.events), vec!["ev-mar1"]);
    assert_eq!(recent_scan.gaps, 1);
    assert_eq!(recent_scan.anomalies, 1);

    // Next sync cleanly heals the mid-rollover duplicate out of `all.jsonl`,
    // and deleting `cursor.json` (`scan_tail(None)`) still deduplicates against
    // `2026-01.jsonl.zst` + `2026-02.jsonl.zst` so nothing is re-appended!
    fs::remove_file(events_dir.join("cursor.json")).unwrap();
    let mock3 = MockPager::new(vec![
        event(mar_3_ts, "ev-mar3", "MADE_CHANGES_DEVICE"),
        event(mar_1_ts, "ev-mar1", "CLIENT_ROAMED_2"),
        event(feb_ts, "ev-feb", "AP_DETECTED_RADAR_V2"),
        event(jan_ts, "ev-jan", "NETWORK_WAN_FAILED"),
    ]);
    let r3 = sync_events(&mock3, &site, &store, Some(mar_3_ts + 2_000)).unwrap();
    assert_eq!(
        r3.appended, 0,
        "crash recovery without cursor.json must deduplicate against archived months"
    );
    assert!(
        !fs::read_to_string(store.feed_path())
            .unwrap()
            .contains("ev-feb"),
        "idempotent re-archive must clean mid-rollover duplicate from all.jsonl"
    );

    // `read_all_feed_for_window` over `[mar_3_ts - 60_000, mar_3_ts + 500]`
    // (`synced_at_ms = mar_3_ts + 1_000 >= window_end_ms`) preserves
    // `oldest_event` (`jan_ts` witness from `2026-01.jsonl.zst`), `Gap`s,
    // `anomalies`, and in-window `ev-mar3` while skipping `2026-02.jsonl.zst`;
    // when `window_end_ms` exceeds `all.jsonl`'s `synced_at_ms`, the newest-first
    // archive fallback inspects `2026-02.jsonl.zst` and surfaces any corruption!
    let saved_feb = fs::read(events_dir.join("archive").join("2026-02.jsonl.zst")).unwrap();
    fs::write(
        events_dir.join("archive").join("2026-02.jsonl.zst"),
        b"skipped-middle-month",
    )
    .unwrap();
    let (win_lines, win_anoms) =
        read_all_feed_for_window(&events_dir, mar_3_ts - 60_000, mar_3_ts + 500, 5_000).unwrap();
    assert!(
        read_all_feed_for_window(&events_dir, mar_3_ts - 60_000, mar_3_ts + 60_000, 5_000).is_err(),
        "when all.jsonl sync does not cover window_end_ms, last_arch fallback must run and fail closed on corruption"
    );
    assert_eq!(win_anoms, 1);
    let min_ts = win_lines
        .iter()
        .filter_map(|l| match l {
            StreamLine::Event { ts_ms, .. } => Some(*ts_ms),
            _ => None,
        })
        .min();
    assert_eq!(
        min_ts,
        Some(jan_ts),
        "global oldest_event witness must come from 2026-01"
    );
    assert!(win_lines.iter().any(|l| matches!(l, StreamLine::Event { id, record, .. } if id == "ev-mar3" && record.is_object())));
    assert!(
        win_lines
            .iter()
            .any(|l| matches!(l, StreamLine::Gap { .. }))
    );
    fs::write(
        events_dir.join("archive").join("2026-02.jsonl.zst"),
        saved_feb,
    )
    .unwrap();

    // Out-of-window `max_sync_witness` (`ev-mar3` in `all.jsonl` synced at `mar_3_ts + 1_000`)
    // MUST be emitted when reading a historical January window (`[jan_ts + 10_000, jan_ts + 20_000]`)
    // so `feed_state_over` establishes `newest_sync >= window_end_ms` without `cursor.json`!
    let (jan_win_lines, _) =
        read_all_feed_for_window(&events_dir, jan_ts + 10_000, jan_ts + 20_000, 5_000).unwrap();
    let max_sync = jan_win_lines
        .iter()
        .filter_map(|l| match l {
            StreamLine::Event { synced_at_ms, .. } => *synced_at_ms,
            _ => None,
        })
        .max();
    assert_eq!(
        max_sync,
        Some(mar_3_ts + 1_000),
        "out-of-window max_sync_witness must travel with historical window reads"
    );

    // Unrecognized file in `events/archive/` increments `anomalies` in `scan_filtered_all_feed`,
    // `.tmp-*` inside `events/archive/` increments `stale_temp_files` in `SyncReport`, and a
    // corrupt in-range archive fails `scan_filtered_all_feed` loudly (`Err`).
    fs::write(events_dir.join("archive").join("foreign.txt"), b"x").unwrap();
    fs::write(events_dir.join("archive").join(".tmp-leftover"), b"x").unwrap();
    let anom_scan = scan_filtered_all_feed(&events_dir, &["RADAR"], None).unwrap();
    assert_eq!(
        anom_scan.anomalies, 2,
        "1 malformed line in all.jsonl + 1 unrecognized file in events/archive/"
    );
    let r4 = sync_events(&mock2, &site, &store, Some(mar_3_ts + 3_000)).unwrap();
    assert_eq!(
        r4.stale_temp_files, 1,
        ".tmp-* in events/archive/ must be counted in stale_temp_files"
    );
    fs::write(
        events_dir.join("archive").join("2026-02.jsonl.zst"),
        b"corrupt-in-range",
    )
    .unwrap();
    assert!(
        scan_filtered_all_feed(&events_dir, &["RADAR"], None).is_err(),
        "corrupt in-range archive must fail scan_filtered_all_feed loudly"
    );

    // Temp-only `events/archive/.tmp-*` with no `all.jsonl` and no valid/unrecognized
    // archive files must report `has_all_feed_on_disk == false` so `check` stays
    // `Indeterminate` rather than silently clean (Rule 3a).
    let tmp_only_dir = scratch("tmp-only-archive").join("events");
    fs::create_dir_all(tmp_only_dir.join("archive")).unwrap();
    fs::write(tmp_only_dir.join("archive").join(".tmp-crash"), b"partial").unwrap();
    assert!(
        !has_all_feed_on_disk(&tmp_only_dir),
        "temp-only events/archive/ without all.jsonl must not claim a feed exists"
    );
    fs::write(tmp_only_dir.join("archive").join("unrecognized.bin"), b"x").unwrap();
    assert!(
        has_all_feed_on_disk(&tmp_only_dir),
        "unrecognized file in events/archive/ must enter reader to report anomaly"
    );
    fs::remove_dir_all(tmp_only_dir.parent().unwrap()).ok();

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn read_all_feed_for_window_walks_past_empty_head_and_clockless_tail_archives() {
    use uniscope::events::{month_start_ms, read_all_feed_for_window};

    let dir = scratch("window-feed-multi-archive");
    let events_dir = dir.join("events");
    let archive_dir = events_dir.join("archive");
    fs::create_dir_all(&archive_dir).unwrap();

    let write_arch = |name: &str, lines: &[StreamLine]| {
        let mut payload = String::new();
        for l in lines {
            payload.push_str(&serde_json::to_string(l).unwrap());
            payload.push('\n');
        }
        fs::write(
            archive_dir.join(name),
            zstd::encode_all(payload.as_bytes(), 0).unwrap(),
        )
        .unwrap();
    };

    let feb_ts = month_start_ms(2026, 2).unwrap() + 100_000;
    let apr_ts = month_start_ms(2026, 4).unwrap() + 100_000;
    let may_ts = month_start_ms(2026, 5).unwrap() + 100_000;

    // `2026-01`: empty -> `min_ts_witness.is_none()` must advance to `2026-02`.
    write_arch("2026-01.jsonl.zst", &[]);
    // `2026-02`: establishes `min_ts_witness = feb_ts`, clockless sync (`None`).
    write_arch(
        "2026-02.jsonl.zst",
        &[StreamLine::Event {
            surface: "all".into(),
            synced_at_ms: None,
            id: "e-feb".into(),
            ts_ms: feb_ts,
            record: json!({"id": "e-feb", "timestamp": feb_ts, "key": "CLIENT_ROAMED_2"}),
        }],
    );
    // `2026-03`: unread older intermediate archive with corrupt bytes — MUST be
    // skipped when querying Feb because `.rev()` finds `synced_at_ms` in `2026-04`
    // before reaching `2026-03`.
    fs::write(archive_dir.join("2026-03.jsonl.zst"), b"corrupt-skip-me").unwrap();
    // `2026-04`: carries `synced_at_ms = Some(apr_ts + 5_000)`.
    write_arch(
        "2026-04.jsonl.zst",
        &[StreamLine::Event {
            surface: "all".into(),
            synced_at_ms: Some(apr_ts + 5_000),
            id: "e-apr".into(),
            ts_ms: apr_ts,
            record: json!({"id": "e-apr", "timestamp": apr_ts, "key": "CLIENT_ROAMED_2"}),
        }],
    );
    // `2026-05`: newest archive, clockless (`synced_at_ms: None`) -> `.rev()` must
    // walk past `2026-05` into `2026-04`!
    write_arch(
        "2026-05.jsonl.zst",
        &[StreamLine::Event {
            surface: "all".into(),
            synced_at_ms: None,
            id: "e-may".into(),
            ts_ms: may_ts,
            record: json!({"id": "e-may", "timestamp": may_ts, "key": "CLIENT_ROAMED_2"}),
        }],
    );

    // 1. Query in Feb (`[feb_ts + 10_000, feb_ts + 20_000]`): `.rev()` walks past
    //    clockless `2026-05` to `2026-04` (`synced_at_ms >= window_end`) and stops
    //    before corrupt `2026-03`!
    let (feb_lines, feb_anoms) =
        read_all_feed_for_window(&events_dir, feb_ts + 10_000, feb_ts + 20_000, 5_000).unwrap();
    assert_eq!(feb_anoms, 0);
    let max_sync = feb_lines
        .iter()
        .filter_map(|l| match l {
            StreamLine::Event { synced_at_ms, .. } => *synced_at_ms,
            _ => None,
        })
        .max();
    assert_eq!(max_sync, Some(apr_ts + 5_000));

    // 2. Query in Apr (`[apr_ts + 1_000, apr_ts + 2_000]`): `idx == 0` (`2026-01`)
    //    is empty, so `min_ts_witness.is_none()` advances to `2026-02` (`feb_ts`)
    //    and skips corrupt `2026-03`!
    let (apr_lines, _) =
        read_all_feed_for_window(&events_dir, apr_ts + 1_000, apr_ts + 2_000, 500).unwrap();
    let min_ts = apr_lines
        .iter()
        .filter_map(|l| match l {
            StreamLine::Event { ts_ms, .. } => Some(*ts_ms),
            _ => None,
        })
        .min();
    assert_eq!(min_ts, Some(feb_ts));

    // 3. `summarize_all_feed` establishes `oldest_event_ms` from `2026-02`
    //    (skipping empty `2026-01` and unread middle `2026-03`) and falls back
    //    to newest archive `2026-05` (`may_ts`) when `all.jsonl` is absent;
    //    then when active `all.jsonl` carries a newer event + a Gap, both update!
    let summary = uniscope::events::summarize_all_feed(&events_dir)
        .unwrap()
        .expect("feed exists");
    assert_eq!(summary.oldest_event_ms, Some(feb_ts));
    assert_eq!(summary.newest_event_ms, Some(may_ts));
    assert_eq!(summary.gaps, 0);

    let jun_ts = may_ts + 30 * 86_400_000;
    let active_lines = [
        serde_json::to_string(&StreamLine::Gap {
            surface: "all".into(),
            gap: uniscope::events::Gap {
                detected_at_ms: Some(jun_ts),
                from_ms: may_ts + 1,
                to_ms: Some(jun_ts - 1),
            },
        })
        .unwrap(),
        serde_json::to_string(&StreamLine::Event {
            surface: "all".into(),
            synced_at_ms: Some(jun_ts + 1_000),
            id: "e-jun".into(),
            ts_ms: jun_ts,
            record: json!({"id": "e-jun", "timestamp": jun_ts, "key": "CLIENT_ROAMED_2"}),
        })
        .unwrap(),
    ];
    fs::write(
        events_dir.join("all.jsonl"),
        format!("{}\n", active_lines.join("\n")),
    )
    .unwrap();
    let summary_with_active = uniscope::events::summarize_all_feed(&events_dir)
        .unwrap()
        .expect("feed exists");
    assert_eq!(summary_with_active.oldest_event_ms, Some(feb_ts));
    assert_eq!(summary_with_active.newest_event_ms, Some(jun_ts));
    assert_eq!(summary_with_active.gaps, 1);

    let gap_only_dir = dir.join("gap-only");
    fs::create_dir_all(&gap_only_dir).unwrap();
    fs::write(
        gap_only_dir.join("all.jsonl"),
        format!("{}\n", active_lines[0]),
    )
    .unwrap();
    let gap_only_sum = uniscope::events::summarize_all_feed(&gap_only_dir)
        .unwrap()
        .expect("gap-only feed exists");
    assert_eq!(gap_only_sum.oldest_event_ms, None);
    assert_eq!(gap_only_sum.newest_event_ms, None);
    assert_eq!(gap_only_sum.gaps, 1);

    assert_eq!(
        uniscope::events::summarize_all_feed(&dir.join("absent")).unwrap(),
        None
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn read_all_feed_since_respects_bounds_archive_skip_dedupe_and_gaps() {
    let dir = scratch("read-all-feed-since");
    let events_dir = dir.join("events");
    let archive_dir = events_dir.join("archive");
    fs::create_dir_all(&archive_dir).unwrap();

    let feb_ts = 1_770_000_000_000u64; // 2026-02
    let jun_ts = 1_780_500_000_000u64; // 2026-06
    let feb_line = json!({
        "surface": "all",
        "id": "e-feb",
        "ts_ms": feb_ts,
        "synced_at_ms": feb_ts,
        "record": {"key": "A"}
    });
    let jun_line = json!({
        "surface": "all",
        "id": "e-jun",
        "ts_ms": jun_ts,
        "synced_at_ms": jun_ts,
        "record": {"key": "B"}
    });
    let feb_zst = zstd::stream::encode_all(format!("{feb_line}\n").as_bytes(), 3).unwrap();
    fs::write(archive_dir.join("2026-02.jsonl.zst"), feb_zst).unwrap();
    fs::write(
        events_dir.join("all.jsonl"),
        format!(
            "{jun_line}\n{jun_line}\n{}\n",
            json!({"surface": "all", "gap": {"from_ms": jun_ts + 1, "to_ms": Value::Null, "detected_at_ms": jun_ts + 2}})
        ),
    )
    .unwrap();

    let all = uniscope::events::read_all_feed_since(&events_dir, None).unwrap();
    assert_eq!(all.archives_read, 1);
    assert_eq!(all.events.len(), 2);
    assert_eq!(all.gaps.len(), 1);
    assert_eq!(all.oldest_ts_ms, Some(feb_ts));
    assert_eq!(all.newest_ts_ms, Some(jun_ts));

    let inc = uniscope::events::read_all_feed_since(
        &events_dir,
        Some(uniscope::events::EventLowerBound::Inclusive(jun_ts)),
    )
    .unwrap();
    assert_eq!(inc.archives_read, 0);
    assert_eq!(inc.events.len(), 1);
    assert_eq!(inc.events[0].id, "e-jun");

    let exc = uniscope::events::read_all_feed_since(
        &events_dir,
        Some(uniscope::events::EventLowerBound::Exclusive(jun_ts)),
    )
    .unwrap();
    assert_eq!(exc.archives_read, 0);
    assert_eq!(exc.events.len(), 0);
    assert_eq!(exc.gaps.len(), 1);

    let max_exc = uniscope::events::read_all_feed_since(
        &events_dir,
        Some(uniscope::events::EventLowerBound::Exclusive(u64::MAX)),
    )
    .unwrap();
    assert_eq!(max_exc.archives_read, 0);
    assert_eq!(max_exc.events.len(), 0);
    assert_eq!(max_exc.gaps.len(), 1);

    fs::remove_dir_all(&dir).ok();
}
