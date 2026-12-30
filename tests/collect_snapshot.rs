//! Offline tests for `collect --snapshot` — the whole pipeline driven through
//! a mock Fetcher with canned results, no controller anywhere. This is the
//! fixture-level analog of killing the network mid-collect:
//! failures must produce a valid artifact that records them (I9), and site
//! resolution must be the only path to a Site (I12).
//!
//! The self/sites body shape is SYNTHETIC here (labeled per rule 8): the
//! shape is Sourced from community UniFi clients. These tests pin OUR handling
//! of that shape, not the vendor's contract.

use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{Value, json};
use uniscope::collect::{
    CollectError, Fetcher, choose_site, collect_snapshot, parse_sites, snapshot_plan,
};
use uniscope::log::{FetchOutcome, SnapshotStore};
use uniscope::registry::Endpoint;
use uniscope::ruleset::Ruleset;
use uniscope::transport::{FetchFailure, FetchOk, FetchResult};
use uniscope::types::Site;

mod common;

/// Canned outcome per endpoint name; anything unlisted fails loudly so a test
/// cannot silently exercise fewer endpoints than it believes (rule 2a spirit).
struct MockFetcher {
    sites_body: Value,
    outcomes: HashMap<&'static str, Result<Value, String>>,
}

impl MockFetcher {
    fn ok(endpoint: &Endpoint, site: &Site, body: Value) -> FetchResult {
        Ok(Box::new(FetchOk {
            endpoint: endpoint.name(),
            method: endpoint.method(),
            path: endpoint.path(site),
            envelope: endpoint.envelope(),
            rows: body
                .get("data")
                .and_then(Value::as_array)
                .map(|a| a.len() as u64),
            latency_ms: Some(5),
            fetched_at_ms: Some(1_787_972_412_000),
            body,
        }))
    }

    fn fail(endpoint: &Endpoint, site: &Site, error: &str) -> FetchResult {
        Err(Box::new(FetchFailure {
            endpoint: endpoint.name(),
            method: endpoint.method(),
            path: endpoint.path(site),
            latency_ms: Some(2),
            fetched_at_ms: Some(1_787_972_412_000),
            error: error.to_string(),
        }))
    }
}

impl Fetcher for MockFetcher {
    fn fetch(&self, endpoint: &Endpoint, site: &Site, _body: Option<&Value>) -> FetchResult {
        let canned = self
            .outcomes
            .get(endpoint.name())
            .unwrap_or_else(|| panic!("mock has no canned outcome for {}", endpoint.name()));
        match canned {
            Ok(body) => Self::ok(endpoint, site, body.clone()),
            Err(e) => Self::fail(endpoint, site, e),
        }
    }

    fn list_sites(&self) -> FetchResult {
        Self::ok(
            &Endpoint::SelfSites,
            &Site::pre_resolution(),
            self.sites_body.clone(),
        )
    }
}

fn single_site_body() -> Value {
    json!({"meta": {"rc": "ok"}, "data": [
        {"name": "default", "desc": "Home"}
    ]})
}

fn all_ok_fetcher() -> MockFetcher {
    let empty = || json!({"meta": {"rc": "ok"}, "data": []});
    let mut outcomes: HashMap<&'static str, Result<Value, String>> = HashMap::new();
    for name in [
        "stat_device",
        "stat_sta",
        "stat_health",
        "stat_rogueap",
        "rest_wlanconf",
        "rest_networkconf",
        "get_setting",
        "stat_sysinfo",
        "report_hourly_ap",
        "report_hourly_user",
    ] {
        outcomes.insert(name, Ok(empty()));
    }
    MockFetcher {
        sites_body: single_site_body(),
        outcomes,
    }
}

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

#[test]
fn happy_path_writes_a_loadable_snapshot() {
    let dir = scratch("happy");
    let report = collect_snapshot(
        &all_ok_fetcher(),
        "https://192.0.2.1",
        None,
        &dir,
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();

    // self_sites + 8 plan GETs + both hourly surfaces = 11, all ok.
    assert_eq!(report.ok_endpoints, 11);
    assert_eq!(report.total_endpoints, 11);
    assert!(report.failed_endpoints.is_empty());
    assert_eq!(report.site, "default");

    let store = SnapshotStore::open(&dir, "default").unwrap();
    let listing = store.list().unwrap();
    assert_eq!(listing.snapshots.len(), 1);
    assert!(listing.anomalies.is_empty());
    let snapshot = store.load(&listing.snapshots[0]).unwrap();
    assert_eq!(snapshot.fetches.len(), 11);
    assert!(snapshot.responses.contains_key("stat_device"));
    assert!(snapshot.responses.contains_key("self_sites"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn endpoint_failure_is_recorded_not_fatal() {
    // The offline analog of "kill the network mid-collect": a failing
    // endpoint lands in the reachability matrix, its key is ABSENT from
    // responses (not empty — rules 3/3a), and the artifact is valid.
    let mut fetcher = all_ok_fetcher();
    fetcher
        .outcomes
        .insert("stat_sta", Err("connection reset by peer".to_string()));
    fetcher.outcomes.insert(
        "rest_wlanconf",
        Err("HTTP 401 api.err.LoginRequired".to_string()),
    );

    let dir = scratch("failures");
    let report = collect_snapshot(
        &fetcher,
        "https://192.0.2.1",
        None,
        &dir,
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();

    assert_eq!(report.ok_endpoints, 9);
    assert_eq!(report.total_endpoints, 11);
    assert_eq!(
        report.failed_endpoints,
        vec!["stat_sta".to_string(), "rest_wlanconf".to_string()]
    );

    let store = SnapshotStore::open(&dir, "default").unwrap();
    let snapshot = store.load(&store.list().unwrap().snapshots[0]).unwrap();
    let failed: Vec<&str> = snapshot
        .fetches
        .iter()
        .filter(|f| matches!(f.outcome, FetchOutcome::Failed { .. }))
        .map(|f| f.endpoint.as_str())
        .collect();
    assert_eq!(failed, vec!["stat_sta", "rest_wlanconf"]);
    assert!(!snapshot.responses.contains_key("stat_sta"));
    assert!(!snapshot.responses.contains_key("rest_wlanconf"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn multi_site_without_choice_refuses_to_guess() {
    let mut fetcher = all_ok_fetcher();
    fetcher.sites_body = json!({"meta": {"rc": "ok"}, "data": [
        {"name": "default", "desc": "Home"},
        {"name": "site0002", "desc": "Second Site"}
    ]});

    let dir = scratch("multisite");
    let err = collect_snapshot(
        &fetcher,
        "https://192.0.2.1",
        None,
        &dir,
        &Ruleset::embedded().unwrap(),
    )
    .unwrap_err();
    match err {
        CollectError::SiteResolution(msg) => {
            assert!(msg.contains("default (Home)"), "{msg}");
            assert!(msg.contains("site0002 (Second Site)"), "{msg}");
        }
        other => panic!("expected SiteResolution, got {other:?}"),
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn display_name_resolves_to_internal_name() {
    // I12: the operator may say "Second Site"; every request path must carry the
    // controller's internal name.
    let mut fetcher = all_ok_fetcher();
    fetcher.sites_body = json!({"meta": {"rc": "ok"}, "data": [
        {"name": "default", "desc": "Home"},
        {"name": "site0002", "desc": "Second Site"}
    ]});

    let dir = scratch("displayname");
    let report = collect_snapshot(
        &fetcher,
        "https://192.0.2.1",
        Some("Second Site"),
        &dir,
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();
    assert_eq!(report.site, "site0002");

    let store = SnapshotStore::open(&dir, "site0002").unwrap();
    let snapshot = store.load(&store.list().unwrap().snapshots[0]).unwrap();
    for fetch in snapshot
        .fetches
        .iter()
        .filter(|f| f.endpoint != "self_sites")
    {
        assert!(
            fetch.path.contains("site0002"),
            "path {} does not carry the internal name",
            fetch.path
        );
        assert!(
            !fetch.path.contains("Second Site"),
            "path {} carries the display name",
            fetch.path
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn parse_sites_requires_names() {
    let ok = parse_sites(&single_site_body()).unwrap();
    assert_eq!(ok[0].internal_name, "default");
    assert_eq!(ok[0].description.as_deref(), Some("Home"));

    let nameless = json!({"meta": {}, "data": [{"desc": "no name field"}]});
    let err = parse_sites(&nameless).unwrap_err();
    assert!(err.contains("row 0"), "{err}");

    let shapeless = json!(["not", "an", "envelope"]);
    assert!(parse_sites(&shapeless).is_err());
}

#[test]
fn choose_site_never_guesses() {
    let entries = parse_sites(&json!({"data": [
        {"name": "a", "desc": "Alpha"},
        {"name": "b", "desc": "Beta"}
    ]}))
    .unwrap();
    assert_eq!(
        choose_site(&entries, Some("a")).unwrap(),
        Site::resolved("a").unwrap()
    );
    assert_eq!(
        choose_site(&entries, Some("Beta")).unwrap(),
        Site::resolved("b").unwrap()
    );
    assert!(choose_site(&entries, Some("nope")).is_err());
    assert!(choose_site(&entries, None).is_err()); // two sites, no request
    assert!(choose_site(&[], None).is_err()); // no sites at all
}

#[test]
fn hourly_report_is_skipped_without_a_clock() {
    // Rule 3: no clock, no fabricated report window. The plan simply lacks
    // the endpoint; collect_snapshot records the skip as a Failed fetch.
    let with_clock = snapshot_plan(Some(1_787_972_412_000));
    let without_clock = snapshot_plan(None);
    assert!(
        with_clock
            .iter()
            .any(|(e, _)| matches!(e, Endpoint::ReportHourlyAp))
    );
    assert!(
        !without_clock
            .iter()
            .any(|(e, _)| matches!(e, Endpoint::ReportHourlyAp))
    );
    // And the window is [now-24h, now], not an invented shape.
    let (_, body) = with_clock
        .iter()
        .find(|(e, _)| matches!(e, Endpoint::ReportHourlyAp))
        .unwrap();
    let body = body.as_ref().unwrap();
    assert_eq!(body["end"], 1_787_972_412_000_u64);
    assert_eq!(body["start"], 1_787_972_412_000_u64 - 24 * 3600 * 1000);
}

#[test]
fn ambiguous_site_request_is_refused_not_first_matched() {
    // Two sites sharing a display name: first-match would be a guess wearing
    // a green checkmark. The refusal must name the collision and steer to
    // internal names.
    let entries = parse_sites(&json!({"data": [
        {"name": "s1", "desc": "Office"},
        {"name": "s2", "desc": "Office"}
    ]}))
    .unwrap();
    let err = choose_site(&entries, Some("Office")).unwrap_err();
    assert!(err.contains("ambiguous"), "{err}");
    assert!(err.contains("s1") && err.contains("s2"), "{err}");
    assert!(err.contains("internal name"), "{err}");
}

#[test]
fn no_clock_skips_hourly_with_a_recorded_reason() {
    // Rule 3, end to end through the injected-clock seam: collected_at_ms =
    // None must (a) skip the hourly report, (b) record the skip as a Failed
    // fetch with the reason and latency None (nothing happened, nothing
    // measured), (c) still produce a loadable artifact with a
    // clock-unavailable stamp.
    let mut fetcher = all_ok_fetcher();
    // Both hourly surfaces need a real clock for their window; the mock panics
    // if either is queried, which is how this test proves they were skipped.
    fetcher.outcomes.remove("report_hourly_ap");
    fetcher.outcomes.remove("report_hourly_user");

    let dir = scratch("noclock");
    let report = uniscope::collect::collect_snapshot_at(
        &fetcher,
        "https://192.0.2.1",
        None,
        &dir,
        None,
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();

    assert_eq!(report.written.stamp, "clock-unavailable");
    assert_eq!(
        report.failed_endpoints,
        vec![
            "report_hourly_ap".to_string(),
            "report_hourly_user".to_string()
        ]
    );
    assert_eq!(report.total_endpoints, 11); // 8 fetched + 2 recorded skips

    let store = SnapshotStore::open(&dir, "default").unwrap();
    let snapshot = store.load(&store.list().unwrap().snapshots[0]).unwrap();
    let skip = snapshot
        .fetches
        .iter()
        .find(|f| f.endpoint == "report_hourly_ap")
        .expect("skip record present");
    // ...and the per-client axis is skipped for the same reason, not silently.
    assert!(
        snapshot
            .fetches
            .iter()
            .any(|f| f.endpoint == "report_hourly_user"
                && matches!(&f.outcome, FetchOutcome::Failed { error }
                    if error.contains("wall clock unavailable"))),
        "the per-client hourly surface was skipped without a recorded reason"
    );
    match &skip.outcome {
        FetchOutcome::Failed { error } => {
            assert!(error.contains("wall clock unavailable"), "{error}")
        }
        other => panic!("expected Failed skip record, got {other:?}"),
    }
    assert_eq!(skip.latency_ms, None);
    assert_eq!(skip.fetched_at_ms, None);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn snapshot_plan_is_bound_to_the_registry_declaration() {
    // Both directions of the in_snapshot_plan() binding: everything declared
    // in-plan appears in the plan (with a clock), and nothing undeclared
    // sneaks in. The compiler forces new variants through the declaration;
    // this test forces the plan to honor it.
    let mac = uniscope::types::Mac::parse("aa:bb:cc:dd:ee:ff").unwrap();
    let all = [
        Endpoint::SelfSites,
        Endpoint::StatDevice,
        Endpoint::StatSta,
        Endpoint::StatHealth,
        Endpoint::StatRogueAp,
        Endpoint::RestWlanConf,
        Endpoint::RestNetworkConf,
        Endpoint::GetSetting,
        Endpoint::StatSysinfo,
        Endpoint::ReportHourlyAp,
        Endpoint::ReportHourlyUser,
        Endpoint::SystemLogAll,
        Endpoint::SystemLogAdminActivity,
        Endpoint::SystemLogDeviceAlert,
        Endpoint::SystemLogClientConnection { mac },
    ];
    let declared: Vec<&str> = all
        .iter()
        .filter(|e| e.in_snapshot_plan())
        .map(|e| e.name())
        .collect();
    let planned: Vec<&str> = snapshot_plan(Some(1_787_972_412_000))
        .iter()
        .map(|(e, _)| e.name())
        .collect();
    assert_eq!(
        declared, planned,
        "snapshot_plan and in_snapshot_plan() disagree"
    );
}

/// The controller's own application version lands in the snapshot HEADER, not
/// just in a response body — because an upgrade changes which fields the
/// controller serves, and one such upgrade manufactured three of the four
/// changes in the window that surfaced the MIGRATION finding.
///
/// `None` when stat/sysinfo did not answer: a header must not claim a version it
/// did not read (rule 3). This is NOT device firmware, which lives per-device.
#[test]
fn the_controllers_own_version_reaches_the_snapshot_header() {
    let mut fetcher = all_ok_fetcher();
    fetcher.outcomes.insert(
        "stat_sysinfo",
        Ok(json!({"meta": {"rc": "ok"}, "data": [{
            "version": "10.6.101", "previous_version": "10.5.67",
            "name": "Console Gateway One"
        }]})),
    );
    let dir = scratch("sysinfo");
    uniscope::collect::collect_snapshot_at(
        &fetcher,
        "https://192.0.2.1",
        None,
        &dir,
        Some(1_788_064_000_000),
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let snapshot = store.load(&store.list().unwrap().snapshots[0]).unwrap();
    assert_eq!(snapshot.controller.version.as_deref(), Some("10.6.101"));

    // ...and absence propagates rather than defaulting to a string.
    let mut blind = all_ok_fetcher();
    blind.outcomes.insert(
        "stat_sysinfo",
        Ok(json!({"meta": {"rc": "ok"}, "data": []})),
    );
    let dir2 = scratch("sysinfoblind");
    uniscope::collect::collect_snapshot_at(
        &blind,
        "https://192.0.2.1",
        None,
        &dir2,
        Some(1_788_064_000_000),
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();
    let store2 = SnapshotStore::open(&dir2, "default").unwrap();
    let s2 = store2.load(&store2.list().unwrap().snapshots[0]).unwrap();
    assert_eq!(
        s2.controller.version, None,
        "the header claimed a version it never read"
    );
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}

/// The collector stamp must actually VARY between builds, or it is a check that
/// looks available and is not. The crate version alone is the same for every
/// commit between two releases, so snapshots written by a stale binary would be
/// indistinguishable from a current binary's by their own version field.
#[test]
fn the_collector_stamp_identifies_the_build_and_not_just_the_crate() {
    let id = uniscope::collector_id();
    assert!(
        id.starts_with(env!("CARGO_PKG_VERSION")),
        "the crate version must still be readable: {id}"
    );
    let rev = id
        .split("+g")
        .nth(1)
        .unwrap_or_else(|| panic!("no revision segment in {id:?}"));
    assert!(!rev.is_empty());
    // Absence propagates: a build that cannot identify itself says so rather
    // than emitting a plausible-looking SHA that forensics would act on.
    if rev == "unknown" {
        return;
    }
    // A real revision is hex, optionally marked dirty. Pinned because "0000000"
    // or the crate version leaking through here would both be silent failures.
    let core = rev.strip_suffix("-dirty").unwrap_or(rev);
    assert!(
        core.len() >= 7 && core.chars().all(|c| c.is_ascii_hexdigit()),
        "revision segment is not a git sha: {rev:?}"
    );
    assert_ne!(core.trim_matches('0'), "", "a zero sha is not an identity");
    assert!(!id.contains("+gv"), "{id}");
}

/// ...and it reaches the artifact, which is the only place it matters.
#[test]
fn the_stamp_lands_in_the_snapshot_header() {
    let dir = scratch("stamp");
    uniscope::collect::collect_snapshot_at(
        &all_ok_fetcher(),
        "https://192.0.2.1",
        None,
        &dir,
        Some(1_788_064_000_000),
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let snapshot = store.load(&store.list().unwrap().snapshots[0]).unwrap();
    assert_eq!(snapshot.collector, uniscope::collector_id());
    assert!(snapshot.collector.contains("+g"), "{}", snapshot.collector);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn collect_strips_url_userinfo_before_persisting_base_url() {
    for raw in [
        "https://admin:supersecret@192.0.2.1:8443",
        "https://:supersecret@192.0.2.1:8443",
    ] {
        let dir = scratch("url-userinfo");
        uniscope::collect::collect_snapshot_at(
            &all_ok_fetcher(),
            raw,
            None,
            &dir,
            Some(1_788_064_000_000),
            &Ruleset::embedded().unwrap(),
        )
        .unwrap();
        let store = SnapshotStore::open_readonly(&dir, "default").unwrap();
        let snapshot = store.load(&store.list().unwrap().snapshots[0]).unwrap();
        assert_eq!(snapshot.controller.base_url, "https://192.0.2.1:8443");
        assert!(
            !snapshot.controller.base_url.contains("supersecret")
                && !snapshot.controller.base_url.contains("admin"),
            "credentials leaked into persisted base_url for {raw}: {}",
            snapshot.controller.base_url
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[test]
fn report_hourly_ap_receives_discovered_ap_macs_and_omits_them_when_stat_device_fails() {
    use std::sync::Mutex;

    struct BodyCaptureFetcher {
        stat_device: Result<Value, String>,
        captured_bodies: Mutex<HashMap<&'static str, Option<Value>>>,
    }

    impl Fetcher for BodyCaptureFetcher {
        fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
            self.captured_bodies
                .lock()
                .unwrap()
                .insert(endpoint.name(), body.cloned());
            if matches!(endpoint, Endpoint::StatDevice) {
                match &self.stat_device {
                    Ok(v) => MockFetcher::ok(endpoint, site, v.clone()),
                    Err(e) => MockFetcher::fail(endpoint, site, e),
                }
            } else {
                MockFetcher::ok(endpoint, site, json!({"meta": {"rc": "ok"}, "data": []}))
            }
        }

        fn list_sites(&self) -> FetchResult {
            MockFetcher::ok(
                &Endpoint::SelfSites,
                &Site::pre_resolution(),
                single_site_body(),
            )
        }
    }

    // Case 1: StatDevice returns APs (both type == "uap" and a gateway row with
    // a non-empty radio_table), a switch (excluded), duplicates, and mixed MAC
    // formatting. ReportHourlyAp must receive normalized, deduplicated, sorted MACs.
    let stat_device_body = json!({"meta": {"rc": "ok"}, "data": [
        {"mac": "AA-BB-CC-DD-EE-02", "type": "uap", "radio_table": [{"name": "wifi0"}]},
        {"mac": "aa:bb:cc:dd:ee:02", "type": "uap"}, // duplicate in different spelling
        {"mac": "AABBCCDDEE01", "type": "class-1", "radio_table": [{"name": "wifi0"}]}, // non-uap with radio_table
        {"mac": "aa:bb:cc:dd:ee:03", "type": "uap", "radio_table": []}, // uap with empty radio_table still included
        {"mac": "aa:bb:cc:dd:ee:99", "type": "usw", "radio_table": []}, // switch: excluded
        {"mac": "aa:bb:cc:dd:ee:98", "type": "ugw"}, // gateway without radio_table: excluded
        {"mac": "not-a-mac", "type": "uap"} // unparseable MAC: skipped cleanly
    ]});
    let fetcher = BodyCaptureFetcher {
        stat_device: Ok(stat_device_body),
        captured_bodies: Mutex::new(HashMap::new()),
    };
    let dir = scratch("ap-macs-ok");
    uniscope::collect::collect_snapshot_at(
        &fetcher,
        "https://192.0.2.1",
        None,
        &dir,
        Some(1_788_064_000_000),
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();
    {
        let captured = fetcher.captured_bodies.lock().unwrap();
        let hourly_body = captured
            .get("report_hourly_ap")
            .expect("report_hourly_ap fetched")
            .as_ref()
            .expect("POST body present");
        assert_eq!(
            hourly_body["macs"],
            json!([
                "aa:bb:cc:dd:ee:01",
                "aa:bb:cc:dd:ee:02",
                "aa:bb:cc:dd:ee:03"
            ]),
            "ReportHourlyAp POST body must include normalized, deduplicated, sorted AP MACs"
        );
    }
    std::fs::remove_dir_all(&dir).ok();

    // Case 2: StatDevice fails -> ReportHourlyAp falls back cleanly to unfiltered body (no "macs" key).
    let failing = BodyCaptureFetcher {
        stat_device: Err("connection timed out".to_string()),
        captured_bodies: Mutex::new(HashMap::new()),
    };
    let dir2 = scratch("ap-macs-fail");
    let report = uniscope::collect::collect_snapshot_at(
        &failing,
        "https://192.0.2.1",
        None,
        &dir2,
        Some(1_788_064_000_000),
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();
    assert_eq!(report.failed_endpoints, vec!["stat_device".to_string()]);
    let captured2 = failing.captured_bodies.lock().unwrap();
    let hourly_body2 = captured2
        .get("report_hourly_ap")
        .expect("report_hourly_ap still fetched when stat_device fails")
        .as_ref()
        .expect("POST body present");
    assert!(
        hourly_body2.get("macs").is_none(),
        "ReportHourlyAp must omit `macs` when StatDevice fails: {hourly_body2}"
    );
    std::fs::remove_dir_all(&dir2).ok();
}

#[test]
fn bounded_concurrency_preserves_plan_order_caps_in_flight_at_four_and_enforces_i21() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    struct State {
        list_sites_calls: usize,
        stat_device_done: bool,
        phase2_saw_stat_device_done: bool,
        in_flight: usize,
        max_in_flight: usize,
    }

    struct ConcurrencyFetcher {
        state: Arc<Mutex<State>>,
    }

    impl Fetcher for ConcurrencyFetcher {
        fn fetch(&self, endpoint: &Endpoint, site: &Site, _body: Option<&Value>) -> FetchResult {
            {
                let mut st = self.state.lock().unwrap();
                if !matches!(endpoint, Endpoint::StatDevice) && !st.stat_device_done {
                    st.phase2_saw_stat_device_done = false;
                }
                st.in_flight += 1;
                if st.in_flight > st.max_in_flight {
                    st.max_in_flight = st.in_flight;
                }
            }

            // Varying delays force overlap across the 4 worker threads and make
            // later endpoints complete BEFORE earlier ones, proving exact plan
            // order is preserved without deadlocking if concurrency regresses.
            let delay_ms: u64 = match endpoint {
                Endpoint::StatDevice => 5,
                Endpoint::StatSta => 60,
                Endpoint::StatHealth => 45,
                Endpoint::StatRogueAp => 35,
                Endpoint::RestWlanConf => 10,
                Endpoint::RestNetworkConf => 40,
                Endpoint::GetSetting => 20,
                Endpoint::StatSysinfo => 10,
                Endpoint::ReportHourlyAp => 25,
                Endpoint::ReportHourlyUser => 10,
                _ => 10,
            };
            std::thread::sleep(Duration::from_millis(delay_ms));

            {
                let mut st = self.state.lock().unwrap();
                st.in_flight -= 1;
                if matches!(endpoint, Endpoint::StatDevice) {
                    st.stat_device_done = true;
                }
            }

            let body = match endpoint {
                Endpoint::GetSetting => json!({
                    "meta": {"rc": "ok"},
                    "data": [
                        {"key": "radio_ai", "enabled": true},
                        {"key": "connectivity", "x_mesh_essid_psk": "TOP-SECRET-PSK"}
                    ]
                }),
                Endpoint::StatDevice => json!({
                    "meta": {"rc": "ok"},
                    "data": [{"mac": "aa:bb:cc:dd:ee:01", "type": "uap"}]
                }),
                _ => json!({"meta": {"rc": "ok"}, "data": []}),
            };
            MockFetcher::ok(endpoint, site, body)
        }

        fn list_sites(&self) -> FetchResult {
            self.state.lock().unwrap().list_sites_calls += 1;
            MockFetcher::ok(
                &Endpoint::SelfSites,
                &Site::pre_resolution(),
                single_site_body(),
            )
        }
    }

    let state = Arc::new(Mutex::new(State {
        list_sites_calls: 0,
        stat_device_done: false,
        phase2_saw_stat_device_done: true,
        in_flight: 0,
        max_in_flight: 0,
    }));
    let fetcher = ConcurrencyFetcher {
        state: Arc::clone(&state),
    };

    let dir = scratch("bounded-concurrency");
    let (site, sites_ok) = uniscope::collect::resolve_site(&fetcher, None).unwrap();
    let report = uniscope::collect::collect_snapshot_for_site(
        &fetcher,
        "https://192.0.2.1",
        &site,
        Some(sites_ok),
        &dir,
        Some(1_788_064_000_000),
        &Ruleset::embedded().unwrap(),
    )
    .unwrap();

    let st = state.lock().unwrap();
    assert_eq!(st.list_sites_calls, 1, "list_sites must be called once");
    assert!(
        st.phase2_saw_stat_device_done,
        "StatDevice must finish before phase 2 begins"
    );
    assert!(
        st.max_in_flight >= 2,
        "expected concurrent phase 2 fetches, got max_in_flight={}",
        st.max_in_flight
    );
    assert!(
        st.max_in_flight <= 4,
        "concurrency exceeded cap of 4: max_in_flight={}",
        st.max_in_flight
    );
    assert_eq!(report.ok_endpoints, 11);

    // Exact plan order preserved in snapshot.fetches despite out-of-order completions.
    let store = SnapshotStore::open_readonly(&dir, "default").unwrap();
    let snapshot = store.load(&store.list().unwrap().snapshots[0]).unwrap();
    let recorded_order: Vec<&str> = snapshot
        .fetches
        .iter()
        .map(|f| f.endpoint.as_str())
        .collect();
    let mut expected_order = vec!["self_sites"];
    expected_order.extend(
        snapshot_plan(Some(1_788_064_000_000))
            .iter()
            .map(|(e, _)| e.name()),
    );
    assert_eq!(recorded_order, expected_order);

    // I21 projection enforced: radio_ai kept, secret dropped and never written to disk.
    let setting = snapshot
        .responses
        .get("get_setting")
        .expect("projected get_setting present");
    let rendered = serde_json::to_string(setting).unwrap();
    assert!(rendered.contains("radio_ai"));
    assert!(
        !rendered.contains("TOP-SECRET-PSK"),
        "raw secret leaked through concurrent fetch path: {rendered}"
    );
    assert_eq!(
        setting["uniscope_projection"]["dropped_keys"],
        json!(["connectivity"])
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn project_setting_body_fails_closed_on_meta_keys_while_preserving_string_rc() {
    use uniscope::collect::project_setting_body;

    // String meta.rc survives; unexpected meta keys (including secrets) are stripped.
    let body = json!({
        "meta": {
            "rc": "ok",
            "secret_token": "META-SECRET-VALUE",
            "extra": {"nested_secret": "SHOULD-NOT-SURVIVE"}
        },
        "data": [
            {"key": "radio_ai", "enabled": true}
        ]
    });
    let projected = project_setting_body(&body).unwrap();
    assert_eq!(projected["meta"], json!({"rc": "ok"}));
    let serialized = serde_json::to_string(&projected).unwrap();
    for forbidden in [
        "secret_token",
        "META-SECRET-VALUE",
        "nested_secret",
        "SHOULD-NOT-SURVIVE",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "unexpected meta key leaked through I21 projection: {serialized}"
        );
    }

    // Non-string meta.rc or non-object meta must be dropped completely.
    let non_string_rc = json!({
        "meta": {"rc": {"leaked": "SECRET-OBJ"}, "secret_token": "ALSO-SECRET"},
        "data": []
    });
    let proj_non_str = project_setting_body(&non_string_rc).unwrap();
    assert!(proj_non_str.get("meta").is_none(), "{proj_non_str}");
    assert!(
        !serde_json::to_string(&proj_non_str)
            .unwrap()
            .contains("SECRET")
    );

    let string_meta = json!({
        "meta": "RAW-META-SECRET",
        "data": []
    });
    let proj_str = project_setting_body(&string_meta).unwrap();
    assert!(proj_str.get("meta").is_none(), "{proj_str}");
    assert!(
        !serde_json::to_string(&proj_str)
            .unwrap()
            .contains("RAW-META-SECRET")
    );
}

#[test]
fn parse_integration_sites_maps_internal_reference_and_refuses_truncation() {
    use uniscope::collect::parse_integration_sites;

    // `internalReference` is the classic site slug; `name` is the human label;
    // `id` is the Integration UUID and must never be used as the site slug.
    let body = json!({
        "offset": 0,
        "limit": 200,
        "count": 2,
        "totalCount": 2,
        "data": [
            {"id": "88f7af54-98f8-306a-a1c7-c9349722b1f6", "internalReference": "default", "name": "Home Network"},
            {"id": "11111111-2222-3333-4444-555555555555", "internalReference": "cabin", "name": "Cabin"}
        ]
    });
    let entries = parse_integration_sites(&body).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].internal_name, "default");
    assert_eq!(entries[0].description.as_deref(), Some("Home Network"));
    assert_eq!(entries[1].internal_name, "cabin");
    assert_eq!(entries[1].description.as_deref(), Some("Cabin"));
    assert_eq!(
        choose_site(&entries, Some("Home Network")).unwrap(),
        Site::resolved("default").unwrap()
    );

    // Missing `internalReference` must fail loudly (never fall back to `name` or `id`).
    let missing_ref = json!({
        "offset": 0,
        "limit": 200,
        "count": 1,
        "totalCount": 1,
        "data": [{"id": "88f7af54-98f8-306a-a1c7-c9349722b1f6", "name": "Default"}]
    });
    let err = parse_integration_sites(&missing_ref).unwrap_err();
    assert!(err.contains("internalReference"), "{err}");

    // Truncated page (`data.len() < totalCount`) must fail closed (I12 / Rule 3a).
    let truncated = json!({
        "offset": 0,
        "limit": 200,
        "count": 1,
        "totalCount": 2,
        "data": [{"id": "88f7af54-98f8-306a-a1c7-c9349722b1f6", "internalReference": "default", "name": "Default"}]
    });
    let err = parse_integration_sites(&truncated).unwrap_err();
    assert!(err.contains("1 of 2") && err.contains("truncated"), "{err}");

    // Non-zero offset must fail closed too.
    let shifted = json!({
        "offset": 1,
        "limit": 200,
        "count": 1,
        "totalCount": 1,
        "data": [{"id": "88f7af54-98f8-306a-a1c7-c9349722b1f6", "internalReference": "default", "name": "Default"}]
    });
    let err = parse_integration_sites(&shifted).unwrap_err();
    assert!(
        err.contains("offset 1") && err.contains("truncated"),
        "{err}"
    );

    // Invalid totalCount type fails closed rather than silently bypassing truncation check.
    let bad_total = json!({
        "offset": 0,
        "totalCount": "many",
        "data": [{"internalReference": "default", "name": "Default"}]
    });
    assert!(parse_integration_sites(&bad_total).is_err());
}

#[test]
fn resolve_site_falls_back_to_integration_sites_only_on_401_or_403() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use uniscope::collect::resolve_site;

    struct FallbackFetcher {
        primary_err: String,
        fallback: Result<Value, String>,
        fallback_calls: AtomicUsize,
    }

    impl Fetcher for FallbackFetcher {
        fn fetch(&self, endpoint: &Endpoint, site: &Site, _body: Option<&Value>) -> FetchResult {
            assert_eq!(endpoint, &Endpoint::IntegrationSites);
            self.fallback_calls.fetch_add(1, Ordering::SeqCst);
            match &self.fallback {
                Ok(body) => MockFetcher::ok(endpoint, site, body.clone()),
                Err(e) => MockFetcher::fail(endpoint, site, e),
            }
        }

        fn list_sites(&self) -> FetchResult {
            MockFetcher::fail(
                &Endpoint::SelfSites,
                &Site::pre_resolution(),
                &self.primary_err,
            )
        }
    }

    let integ_ok = json!({
        "offset": 0,
        "limit": 200,
        "count": 1,
        "totalCount": 1,
        "data": [{"id": "88f7af54-98f8-306a-a1c7-c9349722b1f6", "internalReference": "default", "name": "Default"}]
    });

    // 1. Positive controls: HTTP 401 and HTTP 403 on api/self/sites fall back to integration/v1/sites.
    for primary_err in ["HTTP 401 Unauthorized", "HTTP 403 Forbidden"] {
        let f = FallbackFetcher {
            primary_err: primary_err.to_string(),
            fallback: Ok(integ_ok.clone()),
            fallback_calls: AtomicUsize::new(0),
        };
        let (site, ok) = resolve_site(&f, None).expect("fallback must resolve site");
        assert_eq!(site.as_str(), "default");
        assert_eq!(ok.endpoint, "integration_sites");
        assert_eq!(f.fallback_calls.load(Ordering::SeqCst), 1);
    }

    // 2. Double failure preserves the primary HTTP 401/403 status alongside the fallback error.
    let double_fail = FallbackFetcher {
        primary_err: "HTTP 401 Unauthorized".to_string(),
        fallback: Err("HTTP 404 Not Found".to_string()),
        fallback_calls: AtomicUsize::new(0),
    };
    let err = resolve_site(&double_fail, None).unwrap_err().to_string();
    assert!(
        err.contains("HTTP 401 Unauthorized") && err.contains("HTTP 404 Not Found"),
        "{err}"
    );
    assert_eq!(double_fail.fallback_calls.load(Ordering::SeqCst), 1);

    // 3. Negative controls (Rule 2a): non-auth errors (404, 500, transport) must NOT trigger fallback.
    for non_auth in [
        "HTTP 404 Not Found",
        "HTTP 500 Internal Server Error",
        "I/O error: No route to host (os error 65)",
    ] {
        let f = FallbackFetcher {
            primary_err: non_auth.to_string(),
            fallback: Ok(integ_ok.clone()),
            fallback_calls: AtomicUsize::new(0),
        };
        let err = resolve_site(&f, None).unwrap_err().to_string();
        assert!(err.contains(non_auth), "{err}");
        assert_eq!(
            f.fallback_calls.load(Ordering::SeqCst),
            0,
            "non-auth error {non_auth:?} must not trigger integration/v1/sites fallback"
        );
    }
}

#[test]
fn snapshot_collected_via_integration_sites_fallback_records_zero_failures_and_passes_coverage() {
    struct FallbackSnapshotFetcher {
        inner: MockFetcher,
    }

    impl Fetcher for FallbackSnapshotFetcher {
        fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
            if endpoint == &Endpoint::IntegrationSites {
                MockFetcher::ok(
                    endpoint,
                    site,
                    json!({
                        "offset": 0,
                        "limit": 200,
                        "count": 1,
                        "totalCount": 1,
                        "data": [{"id": "88f7af54-98f8-306a-a1c7-c9349722b1f6", "internalReference": "default", "name": "Home"}]
                    }),
                )
            } else {
                self.inner.fetch(endpoint, site, body)
            }
        }

        fn list_sites(&self) -> FetchResult {
            MockFetcher::fail(
                &Endpoint::SelfSites,
                &Site::pre_resolution(),
                "HTTP 401 Unauthorized",
            )
        }
    }

    let dir = scratch("fallback-snapshot");
    let fetcher = FallbackSnapshotFetcher {
        inner: all_ok_fetcher(),
    };
    let report = collect_snapshot(
        &fetcher,
        "https://192.0.2.1",
        None,
        &dir,
        &Ruleset::embedded().unwrap(),
    )
    .expect("snapshot via integration/v1/sites fallback must succeed");

    assert_eq!(report.site, "default");
    assert!(
        report.failed_endpoints.is_empty(),
        "fallback resolution must not record chronic self_sites failures: {:?}",
        report.failed_endpoints
    );
    assert_eq!(report.ok_endpoints, 11);
    assert_eq!(report.total_endpoints, 11);

    let store = SnapshotStore::open(&dir, "default").unwrap();
    let listing = store.list().unwrap();
    assert_eq!(listing.snapshots.len(), 1);
    assert!(listing.anomalies.is_empty());
    let snap = store.load(&listing.snapshots[0]).unwrap();
    assert!(snap.responses.contains_key("integration_sites"));
    assert!(!snap.responses.contains_key("self_sites"));
    assert!(
        uniscope::check::collector_coverage(&snap).is_none(),
        "snapshot collected via integration_sites must pass collector_coverage"
    );
    std::fs::remove_dir_all(&dir).ok();
}
