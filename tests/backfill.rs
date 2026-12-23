//! Contract tests for per-category backfill and the I21 get/setting
//! projection. Pages and settings bodies are SYNTHETIC (labeled): no
//! admin-activity or get/setting capture exists in the committed corpus —
//! shapes are Sourced from records read on a live controller.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use uniscope::collect::{Fetcher, project_setting_body};
use uniscope::events::{EventStore, StreamLine, backfill_category, backfill_endpoints};
use uniscope::registry::Endpoint;
use uniscope::ruleset::Ruleset;
use uniscope::transport::{FetchFailure, FetchOk, FetchResult};
use uniscope::types::Site;

mod common;

/// Pager keyed by endpoint name; panics on anything unlisted (2a spirit).
struct MockCategoryPager {
    rows_by_endpoint: HashMap<&'static str, Vec<Value>>,
    page_size: usize,
    fail: Option<String>,
}

fn event(ts: u64, id: &str, key: &str) -> Value {
    json!({ "id": id, "timestamp": ts, "key": key })
}

impl Fetcher for MockCategoryPager {
    fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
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
            let rows = self
                .rows_by_endpoint
                .get(endpoint.name())
                .unwrap_or_else(|| panic!("mock has no rows for {}", endpoint.name()));
            let page = body
                .and_then(|b| b.get("pageNumber"))
                .and_then(Value::as_u64)
                .expect("backfill always sends pageNumber") as usize;
            let slice: Vec<Value> = rows
                .iter()
                .skip(page * self.page_size)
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
                body: json!({ "data": slice }),
            }))
        }
    }

    fn list_sites(&self) -> FetchResult {
        panic!("backfill must never list sites");
    }
}

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

fn read_surface(store: &EventStore, surface: &str) -> Vec<StreamLine> {
    fs::read_to_string(store.backfill_path(surface))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("well-formed line"))
        .collect()
}

#[test]
fn sidecars_discard_opaque_updates_without_inventing_partial_matches() {
    let dir = scratch("minimal-backfill");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    for endpoint in backfill_endpoints() {
        let row = json!({"id":"e1", "timestamp":100, "key":"MADE_CHANGES_ONE_SETTING_OBJECT",
        "updates":[
            {"property_path":"x_passphrase", "old_value":"OMIT", "new_value":"OMIT"},
            {"property_path":"enabled", "new_value":{"password":"OMIT"}},
            {"property_path":"unknown", "new_value":"OMIT"}, {"old_value":"OMIT"},
            {"property_path":"radio_table[wifi0].channel", "old_value":6, "new_value":11, "extra":"OMIT"}
        ]});
        let pager = MockCategoryPager {
            rows_by_endpoint: HashMap::from([(endpoint.name(), vec![row])]),
            page_size: 3,
            fail: None,
        };
        backfill_category(&pager, &site, &store, &endpoint, Some(1000)).unwrap();
        let text = fs::read_to_string(store.backfill_path(endpoint.name())).unwrap();
        assert!(!text.contains("OMIT"));
        let line: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(line["record"]["uniscope_updates_withheld"], true);
        assert_eq!(
            line["record"]["updates"],
            json!([{"property_path":"radio_table[wifi0].channel", "old_value":6, "new_value":11}])
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backfill_set_is_the_decided_two_categories() {
    let names: Vec<&str> = backfill_endpoints().iter().map(|e| e.name()).collect();
    assert_eq!(
        names,
        vec!["system_log_admin_activity", "system_log_device_alert"]
    );
}

#[test]
fn backfill_pages_to_floor_appends_ascending_and_reruns_are_noops() {
    let pager = MockCategoryPager {
        rows_by_endpoint: HashMap::from([(
            "system_log_admin_activity",
            vec![
                event(400, "a4", "MADE_CHANGES_ONE_SETTING_OBJECT"),
                event(300, "a3", "ADMIN_ACCESS"),
                event(200, "a2", "ADMIN_ACCESS"),
                event(100, "a1", "MADE_CHANGES_MULTIPLE_SETTING_OBJECTS"),
            ],
        )]),
        page_size: 3,
        fail: None,
    };
    let dir = scratch("floor");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    let endpoint = Endpoint::SystemLogAdminActivity;

    let report = backfill_category(&pager, &site, &store, &endpoint, Some(1)).unwrap();
    assert_eq!(report.appended, 4);
    assert!(report.floor_reached);
    assert!(report.gap.is_none(), "backfill makes no continuity claims");

    let lines = read_surface(&store, "system_log_admin_activity");
    let ids: Vec<String> = lines
        .iter()
        .filter_map(|l| match l {
            StreamLine::Event { id, surface, .. } => {
                assert_eq!(surface, "system_log_admin_activity", "provenance per line");
                Some(id.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(ids, vec!["a1", "a2", "a3", "a4"], "oldest-first on disk");

    // Re-run: id-dedupe against the surface's own file → zero appended.
    let report = backfill_category(&pager, &site, &store, &endpoint, Some(2)).unwrap();
    assert_eq!(report.appended, 0);
    assert_eq!(read_surface(&store, "system_log_admin_activity").len(), 4);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn backfill_never_touches_the_all_feed_or_other_surfaces() {
    // Ids are per-surface artifacts: the same id existing in the
    // all feed must NOT suppress a backfill append, and backfill must write
    // only its own file.
    let dir = scratch("isolation");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();

    // Seed the all feed with an id that collides with a backfill row's id.
    fs::write(
        store.feed_path(),
        serde_json::to_string(&StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(1),
            id: "shared-id".to_string(),
            ts_ms: 100,
            record: json!({"id": "shared-id", "timestamp": 100}),
        })
        .unwrap()
            + "\n",
    )
    .unwrap();

    let pager = MockCategoryPager {
        rows_by_endpoint: HashMap::from([(
            "system_log_device_alert",
            vec![event(100, "shared-id", "AP_CHANGED_CHANNELS")],
        )]),
        page_size: 10,
        fail: None,
    };
    let report = backfill_category(
        &pager,
        &site,
        &store,
        &Endpoint::SystemLogDeviceAlert,
        Some(2),
    )
    .unwrap();
    assert_eq!(
        report.appended, 1,
        "an id in the all feed must not suppress a different surface's row"
    );
    assert_eq!(
        fs::read_to_string(store.feed_path())
            .unwrap()
            .lines()
            .count(),
        1,
        "the all feed is untouched by backfill"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn backfill_failure_aborts_without_append() {
    let pager = MockCategoryPager {
        rows_by_endpoint: HashMap::new(),
        page_size: 10,
        fail: Some("connection reset".to_string()),
    };
    let dir = scratch("fail");
    let store = EventStore::open(&dir, "s").unwrap();
    let err = backfill_category(
        &pager,
        &Site::resolved("s").unwrap(),
        &store,
        &Endpoint::SystemLogAdminActivity,
        Some(1),
    )
    .unwrap_err();
    assert!(err.to_string().contains("nothing appended"), "{err}");
    assert!(!store.backfill_path("system_log_admin_activity").exists());
    fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// I21 projection
// ---------------------------------------------------------------------------

/// SYNTHETIC settings body (labeled): radio_ai shape from a real record;
/// the secret-bearing sibling is the planted control.
fn settings_body() -> Value {
    json!({
        "meta": {"rc": "ok"},
        "data": [
            {"key": "radio_ai", "enabled": true, "auto_enabled": false,
             "cron_expr": "0 3 * * *", "ht_modes_ng": ["20"]},
            {"key": "connectivity", "x_mesh_psk": "SUPER-SECRET-PSK", "x_mesh_essid": "hidden-mesh"},
            {"key": "mgmt", "x_ssh_password": "also-secret"},
            {"no_key_field": true}
        ]
    })
}

#[test]
fn projection_keeps_allowlist_verbatim_and_names_every_drop() {
    let projected = project_setting_body(&settings_body()).unwrap();

    let kept = projected["data"].as_array().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0]["key"], "radio_ai");
    assert_eq!(kept[0]["cron_expr"], "0 3 * * *", "kept rows are verbatim");

    let meta = &projected["uniscope_projection"];
    assert_eq!(meta["invariant"], "I21");
    assert_eq!(meta["source_rows"], 4);
    let dropped: Vec<&str> = meta["dropped_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(dropped, vec!["(unkeyed row)", "connectivity", "mgmt"]);

    // The planted secrets must be GONE from the entire serialized artifact
    // (2a: the control that must fail if projection ever leaks).
    let serialized = serde_json::to_string(&projected).unwrap();
    for secret in [
        "SUPER-SECRET-PSK",
        "hidden-mesh",
        "also-secret",
        "x_mesh_psk",
    ] {
        assert!(
            !serialized.contains(secret),
            "secret {secret:?} survived the projection"
        );
    }
}

#[test]
fn unprojectable_shape_yields_none_so_the_caller_withholds_the_body() {
    assert!(project_setting_body(&json!("not an envelope")).is_none());
    assert!(project_setting_body(&json!({"meta": {}, "data": "not an array"})).is_none());
}

#[test]
fn collect_stores_only_the_projection_never_the_raw_settings() {
    // End-to-end through collect: the mock returns the secret-bearing raw
    // body; the persisted snapshot must contain the projection only.
    use uniscope::collect::collect_snapshot;
    use uniscope::log::SnapshotStore;

    struct SettingsFetcher;
    impl Fetcher for SettingsFetcher {
        fn fetch(&self, endpoint: &Endpoint, site: &Site, _body: Option<&Value>) -> FetchResult {
            let body = if matches!(endpoint, Endpoint::GetSetting) {
                settings_body()
            } else {
                json!({"meta": {"rc": "ok"}, "data": []})
            };
            Ok(Box::new(FetchOk {
                endpoint: endpoint.name(),
                method: endpoint.method(),
                path: endpoint.path(site),
                envelope: endpoint.envelope(),
                rows: Some(0),
                latency_ms: Some(1),
                fetched_at_ms: Some(1),
                body,
            }))
        }

        fn list_sites(&self) -> FetchResult {
            Ok(Box::new(FetchOk {
                endpoint: Endpoint::SelfSites.name(),
                method: Endpoint::SelfSites.method(),
                envelope: Endpoint::SelfSites.envelope(),
                path: Endpoint::SelfSites.path(&Site::pre_resolution()),
                rows: Some(1),
                latency_ms: Some(1),
                fetched_at_ms: Some(1),
                body: json!({"meta": {}, "data": [{"name": "default", "desc": "Home"}]}),
            }))
        }
    }

    let dir = scratch("collectproj");
    collect_snapshot(
        &SettingsFetcher,
        "https://192.0.2.1",
        None,
        &dir,
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();

    let store = SnapshotStore::open(&dir, "default").unwrap();
    let written = &store.list().unwrap().snapshots[0];
    // Byte-level assertion over the persisted artifact: no secret survives.
    let bytes = zstd::decode_all(fs::read(&written.path).unwrap().as_slice()).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    for secret in ["SUPER-SECRET-PSK", "hidden-mesh", "also-secret"] {
        assert!(!text.contains(secret), "{secret:?} reached the log");
    }
    assert!(text.contains("uniscope_projection"));
    assert!(text.contains("radio_ai"));
    fs::remove_dir_all(&dir).ok();
}

/// `diff` reads three event surfaces as evidence; `collect --events` must sync
/// all three. If collect refreshed only the all feed, field-level attribution
/// would silently decay while every command reported success.
///
/// The decision lives in `events::sync_plan` so that a test can see it, and
/// this is the assertion that fails if it regresses.
#[test]
fn collect_events_always_syncs_the_field_detail_sidecars() {
    use uniscope::events::sync_plan;

    // The invariant: --events implies the sidecars. This is the one that broke.
    let events_only = sync_plan(true, false);
    assert!(events_only.all_feed);
    assert!(
        events_only.field_detail_sidecars,
        "collect --events must refresh the field-detail sidecars; without them \
         `diff` loses its actor names and says so only obliquely"
    );

    // --backfill alone stays the narrower manual catch-up.
    let backfill_only = sync_plan(false, true);
    assert!(!backfill_only.all_feed);
    assert!(backfill_only.field_detail_sidecars);

    // Sensitivity control (2a): the plan must be able to say NO, or the
    // assertions above hold for a struct that is simply always true.
    let neither = sync_plan(false, false);
    assert!(!neither.all_feed);
    assert!(!neither.field_detail_sidecars);
}

/// `sync_plan` deciding correctly is useless if `collect` stops consulting it.
///
/// Moving the DECISION into `sync_plan` covers one half; this covers the
/// WIRING half, with the same technique the read-only guard uses. Its limit:
/// it proves the token appears in non-comment source, not that the branch
/// does the right thing.
#[test]
fn collect_consults_every_arm_of_the_sync_plan() {
    // Comment lines are stripped first, so a comment that merely mentions
    // `plan.field_detail_sidecars` cannot satisfy the check.
    let raw = fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("cli")
            .join("collect.rs"),
    )
    .unwrap();
    let main_rs: String = raw
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for arm in ["plan.all_feed", "plan.field_detail_sidecars"] {
        assert!(
            main_rs.contains(arm),
            "collect no longer consults {arm}; the sync plan can decide correctly \
             and be ignored, which is exactly how the sidecars went stale"
        );
    }
    // Sensitivity control (2a): the scan must be able to come back negative.
    assert!(
        !main_rs.contains("plan.surface_that_does_not_exist"),
        "the scan reports arms that are not there"
    );
}

/// Every field-detail surface `attribute` reads must be one `collect` syncs.
///
/// The surface-NAME set is already pinned exactly by
/// `backfill_set_is_the_decided_two_categories` above, and adding a member to
/// `backfill_endpoints()` is caught by the compiler where `diff` destructures
/// it. What this adds is the negative control and the registry agreement — a
/// new evidence field on `EventEvidence` is NOT caught here, which is a real
/// residual rather than a claim of coverage.
#[test]
fn field_detail_surfaces_are_non_config_event_surfaces() {
    for ep in uniscope::events::backfill_endpoints() {
        assert!(!ep.is_config(), "{} declared config", ep.name());
        assert!(
            ep.name().starts_with("system_log_"),
            "{} is not a system-log surface",
            ep.name()
        );
    }
}

/// The stamp that makes "coverage" mean what attribution claims. A sync that
/// finds nothing new appends no row, so the rows cannot record the ask: a
/// sidecar can hold ONE `synced_at_ms` after five or more polls, and reading
/// that as coverage would end it hours early.
#[test]
fn a_completed_sync_records_the_ask_even_when_nothing_arrives() {
    let dir = common::unique_scratch("sidecarstamp");
    let store = EventStore::open(&dir, "default").unwrap();
    let surface = "system_log_admin_activity";
    assert_eq!(
        store.load_sidecar_stamp(surface),
        None,
        "no stamp before any sync — absence, not zero"
    );

    let pager = MockCategoryPager {
        rows_by_endpoint: HashMap::from([("system_log_admin_activity", vec![])]),
        page_size: 3,
        fail: None,
    };
    let report = backfill_category(
        &pager,
        &Site::resolved("default").unwrap(),
        &store,
        &Endpoint::SystemLogAdminActivity,
        Some(9_000),
    )
    .expect("an empty backfill is a successful sync, not an error");
    assert_eq!(report.appended, 0, "premise: nothing arrived");
    assert_eq!(
        store.load_sidecar_stamp(surface),
        Some(9_000),
        "a sync that found nothing must still record that we asked"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn backfill_uses_sidecar_cursor_to_stop_early_and_preserves_same_ms_ties() {
    let dir = scratch("cursor-backfill");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    let endpoint = Endpoint::SystemLogAdminActivity;

    // 8 historical events across 3 pages of size 3 (+ 1 empty floor page = 4 pages).
    let initial_rows = vec![
        event(800, "a8", "MADE_CHANGES_ONE_SETTING_OBJECT"),
        event(700, "a7", "ADMIN_ACCESS"),
        event(600, "a6", "ADMIN_ACCESS"),
        event(500, "a5", "ADMIN_ACCESS"),
        event(400, "a4", "ADMIN_ACCESS"),
        event(300, "a3", "ADMIN_ACCESS"),
        event(200, "a2", "ADMIN_ACCESS"),
        event(100, "a1", "ADMIN_ACCESS"),
    ];
    let pager1 = MockCategoryPager {
        rows_by_endpoint: HashMap::from([("system_log_admin_activity", initial_rows.clone())]),
        page_size: 3,
        fail: None,
    };
    let r1 = backfill_category(&pager1, &site, &store, &endpoint, Some(10_000)).unwrap();
    assert_eq!(r1.appended, 8);
    assert_eq!(r1.pages_fetched, 4, "first run pages to floor");
    assert!(r1.floor_reached);
    assert_eq!(r1.new_high_water_ts_ms, Some(800));

    // Second run: 2 strictly newer events on page 0 + 1 same-ms tie at ts=800
    // pushed onto page 1 (across the page_size=3 boundary!).
    // Page 0: [a10(1000), a9(900), a8(800)] — no row < 800 yet -> fetches page 1
    // Page 1: [a8b(800), a7(700), a6(600)] — collects cross-page tie a8b, sees a7 < 800, stops!
    // Total pages fetched = 2, strictly fewer than the 4+ pages of a full-floor re-crawl.
    let mut run2_rows = vec![
        event(1000, "a10", "MADE_CHANGES_ONE_SETTING_OBJECT"),
        event(900, "a9", "MADE_CHANGES_ONE_SETTING_OBJECT"),
        event(800, "a8", "MADE_CHANGES_ONE_SETTING_OBJECT"),
        event(800, "a8b", "MADE_CHANGES_ONE_SETTING_OBJECT"),
    ];
    run2_rows.extend(initial_rows[1..].iter().cloned());
    let pager2 = MockCategoryPager {
        rows_by_endpoint: HashMap::from([("system_log_admin_activity", run2_rows.clone())]),
        page_size: 3,
        fail: None,
    };
    let r2 = backfill_category(&pager2, &site, &store, &endpoint, Some(20_000)).unwrap();
    assert_eq!(
        r2.appended, 3,
        "must append a10, a9, and cross-page same-ms tie a8b"
    );
    assert_eq!(
        r2.pages_fetched, 2,
        "must stop once a row strictly older than 800 is seen (strictly fewer than full floor)"
    );
    assert!(!r2.floor_reached);
    assert_eq!(r2.new_high_water_ts_ms, Some(1000));

    // Third run: another same-ms tie at ts=1000 (no strictly newer event) ->
    // unions ids_at_high_water so fourth run appends 0.
    let mut run3_rows = vec![
        event(1000, "a10b", "MADE_CHANGES_ONE_SETTING_OBJECT"),
        event(1000, "a10", "MADE_CHANGES_ONE_SETTING_OBJECT"),
        event(900, "a9", "MADE_CHANGES_ONE_SETTING_OBJECT"),
        event(800, "a8b", "MADE_CHANGES_ONE_SETTING_OBJECT"),
    ];
    run3_rows.extend(initial_rows.iter().cloned());
    let pager3 = MockCategoryPager {
        rows_by_endpoint: HashMap::from([("system_log_admin_activity", run3_rows.clone())]),
        page_size: 3,
        fail: None,
    };
    let r3 = backfill_category(&pager3, &site, &store, &endpoint, Some(30_000)).unwrap();
    assert_eq!(r3.appended, 1);
    assert_eq!(r3.pages_fetched, 1, "ts=900 on page 0 stops immediately");
    assert_eq!(r3.new_high_water_ts_ms, Some(1000));

    // Fourth run: nothing new -> appends 0, stops on page 0.
    let r4 = backfill_category(&pager3, &site, &store, &endpoint, Some(40_000)).unwrap();
    assert_eq!(r4.appended, 0);
    assert_eq!(r4.pages_fetched, 1);

    let ids: Vec<String> = read_surface(&store, "system_log_admin_activity")
        .into_iter()
        .filter_map(|l| match l {
            StreamLine::Event { id, .. } => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(
        ids,
        vec![
            "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a8b", "a9", "a10", "a10b"
        ]
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn legacy_sidecar_stamp_without_cursor_deserializes_and_falls_back_to_full_paging() {
    let dir = scratch("legacy-stamp");
    let store = EventStore::open(&dir, "s").unwrap();
    let surface = "system_log_admin_activity";
    let (_, stamp_path) = EventStore::sidecar_paths(&dir, "s", surface);
    fs::create_dir_all(stamp_path.parent().unwrap()).unwrap();

    // Older stamp format lacking `high_water_ts_ms` and `ids_at_high_water`.
    fs::write(
        &stamp_path,
        r#"{"surface":"system_log_admin_activity","last_synced_at_ms":5000}"#,
    )
    .unwrap();

    assert_eq!(
        EventStore::read_sidecar_stamp(&dir, "s", surface),
        Some(5_000)
    );
    assert_eq!(store.load_sidecar_stamp(surface), Some(5_000));

    let rows = vec![
        event(400, "a4", "ADMIN_ACCESS"),
        event(300, "a3", "ADMIN_ACCESS"),
        event(200, "a2", "ADMIN_ACCESS"),
        event(100, "a1", "ADMIN_ACCESS"),
    ];
    let pager = MockCategoryPager {
        rows_by_endpoint: HashMap::from([(surface, rows)]),
        page_size: 2,
        fail: None,
    };
    let report = backfill_category(
        &pager,
        &Site::resolved("s").unwrap(),
        &store,
        &Endpoint::SystemLogAdminActivity,
        Some(6_000),
    )
    .unwrap();
    assert_eq!(report.appended, 4);
    assert!(
        report.floor_reached,
        "legacy stamp without cursor pages to floor"
    );
    assert_eq!(report.pages_fetched, 3);
    assert_eq!(report.new_high_water_ts_ms, Some(400));

    // Stamp is now upgraded with high_water_ts_ms so the next run stops early.
    let report2 = backfill_category(
        &pager,
        &Site::resolved("s").unwrap(),
        &store,
        &Endpoint::SystemLogAdminActivity,
        Some(7_000),
    )
    .unwrap();
    assert_eq!(report2.appended, 0);
    assert_eq!(report2.pages_fetched, 1);
    assert!(!report2.floor_reached);

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn backfill_writes_gap_record_when_retention_prunes_past_sidecar_cursor() {
    use uniscope::attribute::{Corroboration, EventEvidence, Window, attribute};
    use uniscope::diff::ChangeEvent;
    use uniscope::events::{Gap, read_stream};

    let dir = scratch("sidecar-retention-gap");
    let store = EventStore::open(&dir, "s").unwrap();
    let site = Site::resolved("s").unwrap();
    let endpoint = Endpoint::SystemLogAdminActivity;
    let surface = endpoint.name();

    // 1. Initial sync: rows up to ts=1000 (including ts=0 so floor coverage
    //    satisfies `1500.saturating_sub(CLOCK_SKEW_TOLERANCE_MS) == 0`).
    let pager1 = MockCategoryPager {
        rows_by_endpoint: HashMap::from([(
            surface,
            vec![
                event(1_000, "a2", "MADE_CHANGES_ONE_SETTING_OBJECT"),
                event(0, "a1", "MADE_CHANGES_ONE_SETTING_OBJECT"),
            ],
        )]),
        page_size: 2,
        fail: None,
    };
    let r1 = backfill_category(&pager1, &site, &store, &endpoint, Some(2_000)).unwrap();
    assert_eq!(r1.appended, 2);
    assert!(r1.floor_reached);
    assert!(
        r1.gap.is_none(),
        "first run has no prior cursor to gap against"
    );
    assert_eq!(r1.new_high_water_ts_ms, Some(1_000));

    // 2. Retention prunes everything <= 1000; next sync hits floor at ts=5000.
    let pager2 = MockCategoryPager {
        rows_by_endpoint: HashMap::from([(
            surface,
            vec![
                event(6_000, "a4", "MADE_CHANGES_ONE_SETTING_OBJECT"),
                event(5_000, "a3", "MADE_CHANGES_ONE_SETTING_OBJECT"),
            ],
        )]),
        page_size: 2,
        fail: None,
    };
    let r2 = backfill_category(&pager2, &site, &store, &endpoint, Some(20_000)).unwrap();
    assert!(r2.floor_reached);
    assert_eq!(r2.appended, 2);
    let expected_gap = Gap {
        from_ms: 1_000,
        to_ms: Some(5_000),
        detected_at_ms: Some(20_000),
    };
    assert_eq!(r2.gap.as_ref(), Some(&expected_gap));

    let (sidecar_lines, anomalies) = read_stream(&store.backfill_path(surface)).unwrap();
    assert_eq!(anomalies, 0);
    assert!(
        sidecar_lines.iter().any(|line| matches!(
            line,
            StreamLine::Gap { surface: s, gap } if s == surface && gap == &expected_gap
        )),
        "sidecar stream missing expected Gap record: {sidecar_lines:#?}"
    );

    // 3. Attribution over [1500, 4500]: all.jsonl has an admin-plane row in the
    //    window, sidecar ask is fresh (20_000 >= 4500 + 5000), and oldest row
    //    reaches 0 — ONLY the recorded Gap [1000, 5000] should withhold
    //    VendorSilentOnField.
    let window = Window {
        start_ms: 1_500,
        end_ms: 4_500,
    };
    let change = ChangeEvent {
        surface: "stat_device".to_string(),
        entity: Some("ap-1".to_string()),
        entity_key: Some("aa:bb:cc:dd:ee:01".to_string()),
        path: "radio_table[wifi0].channel".to_string(),
        from: Some(json!(11)),
        to: Some(json!(6)),
    };
    let make_all_feed = || {
        vec![
            StreamLine::Event {
                surface: "all".to_string(),
                synced_at_ms: Some(20_000),
                id: "all-1".to_string(),
                ts_ms: 0,
                record: json!({"id": "all-1", "timestamp": 0, "key": "CLIENT_ROAMED_2"}),
            },
            StreamLine::Event {
                surface: "all".to_string(),
                synced_at_ms: Some(20_000),
                id: "all-mc".to_string(),
                ts_ms: 3_000,
                record: json!({
                    "id": "all-mc",
                    "timestamp": 3_000,
                    "key": "MADE_CHANGES_ONE_SETTING_OBJECT",
                    "parameters": {"ADMIN": "admin"}
                }),
            },
            StreamLine::Event {
                surface: "all".to_string(),
                synced_at_ms: Some(20_000),
                id: "all-2".to_string(),
                ts_ms: 6_000,
                record: json!({"id": "all-2", "timestamp": 6_000, "key": "CLIENT_ROAMED_2"}),
            },
        ]
    };

    let evidence_with_gap = EventEvidence {
        all_feed: make_all_feed(),
        admin_activity: sidecar_lines,
        device_alert: vec![],
        admin_activity_synced_at_ms: store.load_sidecar_stamp(surface),
        all_feed_synced_at_ms: Some(20_000),
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
    };
    let out = attribute(vec![change.clone()], &[], &evidence_with_gap, window);
    match &out[0].corroboration {
        Corroboration::FieldCoverageStale { reason, .. } => {
            assert!(
                reason.contains("recorded a hole"),
                "expected Gap reason, got: {reason}"
            );
        }
        other => panic!("Gap in sidecar must withhold VendorSilentOnField, got {other:?}"),
    }
    assert!(!out[0].unlogged);

    // Sensitivity control (rule 2a): removing ONLY the Gap line from the exact
    // same sidecar lines causes VendorSilentOnField to fire.
    let (reloaded, _) = read_stream(&store.backfill_path(surface)).unwrap();
    let without_gap: Vec<StreamLine> = reloaded
        .into_iter()
        .filter(|l| !matches!(l, StreamLine::Gap { .. }))
        .collect();
    let evidence_without_gap = EventEvidence {
        all_feed: make_all_feed(),
        admin_activity: without_gap,
        device_alert: vec![],
        admin_activity_synced_at_ms: store.load_sidecar_stamp(surface),
        all_feed_synced_at_ms: Some(20_000),
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
    };
    let control = attribute(vec![change], &[], &evidence_without_gap, window);
    assert!(
        matches!(
            control[0].corroboration,
            Corroboration::VendorSilentOnField { .. }
        ),
        "control failed: without the Gap line, VendorSilentOnField must fire, got {:?}",
        control[0].corroboration
    );

    // 4. Deduplication check: if subsequent runs repeatedly see an empty floor
    //    past hw=6000, the Gap is reported every run but written ONCE on disk.
    let empty_pager = MockCategoryPager {
        rows_by_endpoint: HashMap::from([(surface, vec![])]),
        page_size: 2,
        fail: None,
    };
    let r3 = backfill_category(&empty_pager, &site, &store, &endpoint, Some(25_000)).unwrap();
    let r4 = backfill_category(&empty_pager, &site, &store, &endpoint, Some(30_000)).unwrap();
    assert_eq!(
        r3.gap,
        Some(Gap {
            from_ms: 6_000,
            to_ms: None,
            detected_at_ms: Some(25_000)
        })
    );
    assert_eq!(
        r4.gap,
        Some(Gap {
            from_ms: 6_000,
            to_ms: None,
            detected_at_ms: Some(30_000)
        })
    );
    let (final_lines, _) = read_stream(&store.backfill_path(surface)).unwrap();
    let open_ended_gaps = final_lines
        .iter()
        .filter(|l| {
            matches!(
                l,
                StreamLine::Gap {
                    gap: Gap {
                        from_ms: 6_000,
                        to_ms: None,
                        ..
                    },
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        open_ended_gaps, 1,
        "repeated identical sidecar gap must be deduplicated on disk"
    );

    // 5. Recovery after empty retention floor: when fresh retained events later
    //    arrive at ts=50_000 and ts=70_000, backfill_category appends the
    //    finite closing Gap(6_000, Some(50_000)) + events. The historical log
    //    stays append-only (both Gap lines remain on disk), windows crossing
    //    the original hole OR touching it within skew tolerance still refuse,
    //    AND a later cleanly covered window regains VendorSilentOnField!
    let recovered_pager = MockCategoryPager {
        rows_by_endpoint: HashMap::from([(
            surface,
            vec![
                event(70_000, "r2", "MADE_CHANGES_ONE_SETTING_OBJECT"),
                event(50_000, "r1", "MADE_CHANGES_ONE_SETTING_OBJECT"),
            ],
        )]),
        page_size: 2,
        fail: None,
    };
    let r5 = backfill_category(&recovered_pager, &site, &store, &endpoint, Some(90_000)).unwrap();
    assert_eq!(
        r5.gap,
        Some(Gap {
            from_ms: 6_000,
            to_ms: Some(50_000),
            detected_at_ms: Some(90_000),
        })
    );
    assert_eq!(r5.new_high_water_ts_ms, Some(70_000));
    let recovered_synced_at = store.load_sidecar_stamp(surface);
    assert_eq!(recovered_synced_at, Some(90_000));

    let make_recovered_ev = |win_start: u64, win_end: u64| {
        let (recovered_lines, recovered_anomalies) =
            read_stream(&store.backfill_path(surface)).unwrap();
        assert_eq!(recovered_anomalies, 0);
        EventEvidence {
            all_feed: vec![
                StreamLine::Event {
                    surface: "all".to_string(),
                    synced_at_ms: Some(90_000),
                    id: "all-before".to_string(),
                    ts_ms: win_start - 10_000,
                    record: json!({"id": "all-before", "timestamp": win_start - 10_000, "key": "CLIENT_ROAMED_2"}),
                },
                StreamLine::Event {
                    surface: "all".to_string(),
                    synced_at_ms: Some(90_000),
                    id: "all-mc".to_string(),
                    ts_ms: (win_start + win_end) / 2,
                    record: json!({
                        "id": "all-mc",
                        "timestamp": (win_start + win_end) / 2,
                        "key": "MADE_CHANGES_ONE_SETTING",
                        "parameters": {"ADMIN": "admin"}
                    }),
                },
                StreamLine::Event {
                    surface: "all".to_string(),
                    synced_at_ms: Some(90_000),
                    id: "all-after".to_string(),
                    ts_ms: win_end + 10_000,
                    record: json!({"id": "all-after", "timestamp": win_end + 10_000, "key": "CLIENT_ROAMED_2"}),
                },
            ],
            admin_activity: recovered_lines,
            device_alert: vec![],
            admin_activity_synced_at_ms: recovered_synced_at,
            all_feed_synced_at_ms: Some(90_000),
            all_feed_anomalies: 0,
            admin_activity_anomalies: 0,
        }
    };

    // 5a. Window crossing the original hole [10_000 .. 55_000] MUST STILL REFUSE.
    let change_old = ChangeEvent {
        surface: "stat_device".to_string(),
        entity: Some("AP".to_string()),
        entity_key: Some("02:00:00:00:00:01".to_string()),
        path: "radio_table[wifi0].channel".to_string(),
        from: Some(json!(6)),
        to: Some(json!(11)),
    };
    let old_out = attribute(
        vec![change_old.clone()],
        &[],
        &make_recovered_ev(10_000, 55_000),
        Window {
            start_ms: 10_000,
            end_ms: 55_000,
        },
    );
    assert!(
        matches!(
            old_out[0].corroboration,
            Corroboration::FieldCoverageStale { .. }
        ),
        "window crossing original hole must remain FieldCoverageStale after recovery, got {:?}",
        old_out[0].corroboration
    );

    // 5b. Window starting within CLOCK_SKEW_TOLERANCE_MS (5_000ms) of the
    //     hole's upper bound [52_000 .. 65_000] MUST STILL REFUSE because its
    //     skew-widened search reaches into [6_000 .. 50_000].
    let skew_out = attribute(
        vec![change_old.clone()],
        &[],
        &make_recovered_ev(52_000, 65_000),
        Window {
            start_ms: 52_000,
            end_ms: 65_000,
        },
    );
    assert!(
        matches!(
            skew_out[0].corroboration,
            Corroboration::FieldCoverageStale { .. }
        ),
        "window whose skew margin touches the hole must remain FieldCoverageStale, got {:?}",
        skew_out[0].corroboration
    );

    // 5c. Later window cleanly after the closed hole + skew margin
    //     [60_000 .. 75_000] (synced at 90_000 >= 75_000 + 5_000) REGAINS
    //     VendorSilentOnField!
    let fresh_out = attribute(
        vec![change_old],
        &[],
        &make_recovered_ev(60_000, 75_000),
        Window {
            start_ms: 60_000,
            end_ms: 75_000,
        },
    );
    assert!(
        matches!(
            fresh_out[0].corroboration,
            Corroboration::VendorSilentOnField { .. }
        ),
        "later cleanly covered window must regain VendorSilentOnField after empty-floor recovery, got {:?}",
        fresh_out[0].corroboration
    );

    fs::remove_dir_all(&dir).ok();
}
