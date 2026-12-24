//! `Snapshot::load_for_history` (older snapshots, reduced to what the
//! longitudinal readers consult) must not change what `check` and `series`
//! report. Built from the committed captures, so a rule that starts reading a
//! key the reduction drops fails here.

use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use uniscope::log::{
    ControllerInfo, FetchOutcome, FetchRecord, SCHEMA, Snapshot, SnapshotStore, config_projection,
    drift_basis, drift_hash,
};
use uniscope::ruleset::Ruleset;
use uniscope::series::SeriesInput;

mod common;

fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    serde_json::from_str(&fs::read_to_string(path).expect("fixture")).expect("json")
}

fn wrapped(v: Value) -> Value {
    if v.is_array() { json!({"data": v}) } else { v }
}

#[test]
fn slim_history_gives_the_same_report_and_smaller_responses() {
    let root = common::unique_scratch("history-slim");
    let rs = Ruleset::embedded().expect("shipped default parses");
    let store = SnapshotStore::open(&root, "default").unwrap();
    let start_ms: u64 = 1_787_972_412_000;
    for hour in 0..6u64 {
        let at = start_ms + hour * 3_600_000;
        let mut responses = Map::new();
        responses.insert("stat_device".into(), fixture("raw.json"));
        responses.insert("stat_sta".into(), fixture("sta.json"));
        responses.insert("stat_health".into(), wrapped(fixture("health.json")));
        responses.insert("stat_rogueap".into(), fixture("rogue.json"));
        responses.insert("rest_wlanconf".into(), fixture("wlan.json"));
        responses.insert("report_hourly_ap".into(), fixture("rpt.json"));
        let projection = config_projection(&responses, &rs);
        let snapshot = Snapshot {
            schema: SCHEMA,
            collector: env!("CARGO_PKG_VERSION").to_string(),
            controller: ControllerInfo {
                base_url: "https://192.0.2.1".into(),
                site_internal_name: "default".into(),
                version: None,
            },
            collected_at_ms: Some(at),
            duration_ms: 1,
            drift_hash: drift_hash(&projection),
            drift_basis: drift_basis(&rs),
            fetches: uniscope::collect::snapshot_plan(Some(0))
                .into_iter()
                .map(|(e, _)| FetchRecord {
                    endpoint: e.name().to_string(),
                    method: "GET".into(),
                    path: format!("api/s/default/{}", e.name()),
                    outcome: FetchOutcome::Ok {
                        envelope: "v1_meta_data".into(),
                        rows: Some(1),
                    },
                    latency_ms: Some(1),
                    fetched_at_ms: Some(at),
                })
                .collect(),
            responses,
        };
        store.append(&snapshot, &rs).unwrap();
    }

    let listing = store.list().unwrap();
    let refs = listing.snapshots;
    assert_eq!(refs.len(), 6);
    let full: Vec<Snapshot> = refs.iter().map(|r| store.load(r).unwrap()).collect();
    let mut slim: Vec<Snapshot> = refs
        .iter()
        .map(|r| store.load_for_history(r).unwrap())
        .collect();
    // What the loaders do: decode a frame, drop the parsed responses, keep the
    // newest in full.
    let frames: Vec<uniscope::frame::HistoryFrame> = slim
        .iter()
        .map(|s| uniscope::frame::HistoryFrame::from_responses(&s.responses))
        .collect();
    let slim_bytes: usize = slim
        .iter()
        .map(|s| serde_json::to_string(&s.responses).unwrap().len())
        .sum();
    for s in &mut slim {
        s.responses = Map::new();
    }
    let last = slim.len() - 1;
    slim[last] = store.load(&refs[last]).unwrap();

    let full_bytes: usize = full
        .iter()
        .map(|s| serde_json::to_string(&s.responses).unwrap().len())
        .sum();
    assert!(
        slim_bytes < full_bytes / 2,
        "slim history should drop the neighbor and config surfaces: {slim_bytes} vs {full_bytes}"
    );

    let report = |snaps: &[Snapshot], framed: bool| {
        let inputs: Vec<SeriesInput> = refs
            .iter()
            .zip(snaps)
            .zip(&frames)
            .map(|((r, s), f)| SeriesInput::of_framed(r, s, framed.then_some(f)))
            .collect();
        let r = uniscope::check::run_rules_over_log(&inputs, &rs);
        serde_json::to_string(&r).unwrap()
    };
    let (a, b) = (report(&full, false), report(&slim, true));
    assert!(a.len() > 1000, "the capture should produce a real report");
    assert_eq!(a, b, "slim history changed the check report");

    for metric in [
        "radio.airtime_not_self_pct",
        "device.cpu_pct",
        "client.tx_retry_pct",
        "ap.tx_retry_pct",
    ] {
        let series = |snaps: &[Snapshot], framed: bool| {
            let inputs: Vec<SeriesInput> = refs
                .iter()
                .zip(snaps)
                .zip(&frames)
                .map(|((r, s), f)| SeriesInput::of_framed(r, s, framed.then_some(f)))
                .collect();
            uniscope::series::subjects(&full, metric)
                .iter()
                .map(|subject| {
                    format!(
                        "{:?}",
                        uniscope::series::build_named_from(&inputs, subject, metric)
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            series(&full, false),
            series(&slim, true),
            "series {metric} changed"
        );
    }
}

/// `history` over snapshots reduced to compressed, shared projections must be
/// the history over the originals.
#[test]
fn history_over_reduced_snapshots_is_the_same_history() {
    let root = common::unique_scratch("history-reduced");
    let rs = Ruleset::embedded().expect("shipped default parses");
    let store = SnapshotStore::open(&root, "default").unwrap();
    let start_ms: u64 = 1_787_972_412_000;
    for hour in 0..8u64 {
        let at = start_ms + hour * 3_600_000;
        let mut wlan = fixture("wlan.json");
        // A setting that moves, moves back, and moves again.
        wlan["data"][0]["name"] = json!(if hour % 3 == 1 { "guest-b" } else { "guest-a" });
        let mut responses = Map::new();
        responses.insert("stat_device".into(), fixture("raw.json"));
        responses.insert("rest_wlanconf".into(), wlan);
        let projection = config_projection(&responses, &rs);
        let snapshot = Snapshot {
            schema: SCHEMA,
            collector: env!("CARGO_PKG_VERSION").to_string(),
            controller: ControllerInfo {
                base_url: "https://192.0.2.1".into(),
                site_internal_name: "default".into(),
                version: None,
            },
            collected_at_ms: Some(at),
            duration_ms: 1,
            drift_hash: drift_hash(&projection),
            drift_basis: drift_basis(&rs),
            fetches: Vec::new(),
            responses,
        };
        store.append(&snapshot, &rs).unwrap();
    }
    let refs = store.list().unwrap().snapshots;
    let load = |reduce: Option<&uniscope::history::ProjectionInterner>| -> Vec<(u64, Snapshot)> {
        let mut out: Vec<(u64, Snapshot)> = refs
            .iter()
            .map(|r| {
                let mut s = store.load(r).unwrap();
                if let Some(interner) = reduce {
                    uniscope::history::reduce_to_projection(&mut s, &rs, interner);
                }
                (s.collected_at_ms.unwrap(), s)
            })
            .collect();
        out.sort_by_key(|(at, _)| *at);
        out
    };
    let full = load(None);
    let interner = uniscope::history::ProjectionInterner::new();
    let reduced = load(Some(&interner));
    let a = format!("{:?}", uniscope::history::build(&full, &rs));
    let b = format!(
        "{:?}",
        uniscope::history::build_interned(&reduced, &rs, Some(&interner))
    );
    assert!(
        a.contains("guest-b"),
        "the fixture should produce a moved setting"
    );
    assert_eq!(a, b);
}
