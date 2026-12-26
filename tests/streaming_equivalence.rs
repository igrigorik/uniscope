//! Equivalence and negative-control tests for the streaming corpus accumulators
//! (`SeriesAccumulator`, `HistoryAccumulator`, `CheckAccumulator`, and
//! `SnapshotStore::load_filtered`).

use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use uniscope::check::{CheckAccumulator, CheckPlan, run_rules_over_log};
use uniscope::history::{self, HistoryAccumulator, project_snapshot};
use uniscope::log::{
    ControllerInfo, SCHEMA, Snapshot, SnapshotStore, config_projection, drift_basis, drift_hash,
};
use uniscope::ruleset::Ruleset;
use uniscope::series::{
    SeriesAccumulator, SeriesInput, all_specs, build_from, extract_metric_rows,
};

mod common;

const HR: u64 = 3_600_000;

fn fixture(name: &str) -> Value {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    serde_json::from_str(&fs::read_to_string(root.join(name)).unwrap()).unwrap()
}

fn make_snapshot(
    responses: Map<String, Value>,
    at_ms: Option<u64>,
    version: Option<&str>,
) -> Snapshot {
    let rs = Ruleset::embedded().unwrap();
    let proj = config_projection(&responses, &rs);
    Snapshot {
        schema: SCHEMA,
        collector: env!("CARGO_PKG_VERSION").to_string(),
        controller: ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "default".to_string(),
            version: version.map(str::to_string),
        },
        collected_at_ms: at_ms,
        duration_ms: 42,
        drift_hash: drift_hash(&proj),
        drift_basis: drift_basis(&rs),
        withheld: std::collections::BTreeMap::new(),
        fetches: Vec::new(),
        responses,
    }
}

/// Across 14 distinct evolving snapshots (past the 8- and 12-sample rule floors),
/// streaming `CheckAccumulator` over `SnapshotStore::load_filtered` (with only
/// the newest snapshot loaded full) must produce byte-identical `CheckReport`
/// JSON to loading every snapshot full, and every registered `MetricSpec` must
/// match `build_from` identically.
#[test]
fn streaming_check_and_all_ten_series_metrics_match_full_load_past_sample_floors() {
    let dir = common::unique_scratch("streaming-eq-check");
    let rs = Ruleset::embedded().unwrap();
    let store = SnapshotStore::open(&dir, "default").unwrap();

    let raw_dev = fixture("raw.json");
    let raw_sta = fixture("sta.json");
    let raw_rogue = fixture("rogue.json");
    let raw_wlan = fixture("wlan.json");
    let raw_health = fixture("health.json");
    let raw_rpt = fixture("rpt.json");

    let ap_mac = raw_dev["data"][0]["mac"].as_str().unwrap().to_string();
    let base_ms = 1_780_000_000_000u64;

    let mut refs = Vec::new();
    for i in 0..14u64 {
        let at_ms = base_ms + i * HR;
        let mut dev = raw_dev.clone();
        // Push CPU sharply higher in the newest 3 snapshots so the 12-sample
        // self-relative CPU rule crosses its threshold (not just Indeterminate).
        let cpu = if i >= 11 {
            68.0
        } else {
            15.0 + (i as f64) * 0.5
        };
        dev["data"][0]["system-stats"]["cpu"] = json!(format!("{cpu:.1}"));
        // Simulate an uptime drop (reboot) at snapshot 7 and a temperature jump.
        dev["data"][0]["uptime"] = json!(if i < 7 {
            50_000 + i * 3600
        } else {
            1200 + (i - 7) * 3600
        });
        dev["data"][0]["has_temperature"] = json!(true);
        dev["data"][0]["general_temperature"] = json!(if i >= 11 { 88.0 } else { 52.0 });

        let mut sta = raw_sta.clone();
        if let Some(arr) = sta["data"].as_array_mut() {
            for (idx, row) in arr.iter_mut().enumerate() {
                if idx == 0 {
                    row["is_wired"] = json!(false);
                    row["rx_rate"] = json!(1000);
                    row["wifi_tx_retries_percentage"] = json!(35.0);
                    row["signal"] = json!(-78);
                    row["ap_mac"] = json!(ap_mac);
                }
            }
        }

        let mut responses = Map::new();
        responses.insert("stat_device".into(), dev);
        responses.insert("stat_sta".into(), sta);
        responses.insert("stat_rogueap".into(), raw_rogue.clone());
        responses.insert("rest_wlanconf".into(), raw_wlan.clone());
        responses.insert("stat_health".into(), raw_health.clone());
        responses.insert("report_hourly_ap".into(), raw_rpt.clone());
        responses.insert(
            "report_hourly_user".into(),
            json!({"data": [{"user": "02:00:00:00:aa:01", "time": at_ms - HR, "signal": -79.0}]}),
        );
        let snap = make_snapshot(responses, Some(at_ms), Some("10.0.162"));
        refs.push(store.append(&snap, &rs).unwrap());
    }

    // 1. Baseline: full load of all 14 snapshots.
    let full_snaps: Vec<Snapshot> = refs.iter().map(|r| store.load(r).unwrap()).collect();
    let full_inputs: Vec<SeriesInput> = refs
        .iter()
        .zip(full_snaps.iter())
        .map(|(r, s)| SeriesInput::of(r, s))
        .collect();
    let full_report = run_rules_over_log(&full_inputs, &rs);
    let full_json = serde_json::to_string_pretty(&full_report).unwrap();
    assert!(
        full_report
            .findings
            .iter()
            .any(|f| f.rule == "ap_health.cpu_elevated_above_baseline"),
        "test fixture must exercise 12-sample longitudinal rules past Indeterminate"
    );

    // 2. Streaming path: filtered load on older 13 snapshots, full load ONLY on newest.
    let plan = CheckPlan::new(None);
    let needed = plan.needed_surfaces();
    let mut acc = CheckAccumulator::new(plan.clone());
    let mut newest_full: Option<Snapshot> = None;
    for (idx, r) in refs.iter().enumerate() {
        let is_newest = idx + 1 == refs.len();
        let snap = if is_newest {
            store.load(r).unwrap()
        } else {
            store
                .load_filtered(r, |name| needed.contains(name))
                .unwrap()
        };
        let input = SeriesInput::of(r, &snap);
        acc.push(plan.extract_snapshot(&input));
        if is_newest {
            newest_full = Some(snap);
        }
    }
    let newest_snap = newest_full.unwrap();
    let stream_report = acc.finish(
        &refs.last().unwrap().stamp,
        &newest_snap.responses,
        newest_snap.collected_at_ms,
        &rs,
    );
    let stream_json = serde_json::to_string_pretty(&stream_report).unwrap();
    assert_eq!(
        stream_json, full_json,
        "streaming filtered CheckAccumulator diverged from full-loaded run_rules_over_log"
    );

    // 3. Negative control (Rule 2a): dropping a required historical surface
    //    (`stat_device`) MUST cause the streaming report to diverge.
    let mut broken_acc = CheckAccumulator::new(plan.clone());
    for (idx, r) in refs.iter().enumerate() {
        let is_newest = idx + 1 == refs.len();
        let snap = if is_newest {
            store.load(r).unwrap()
        } else {
            store
                .load_filtered(r, |name| needed.contains(name) && name != "stat_device")
                .unwrap()
        };
        let input = SeriesInput::of(r, &snap);
        broken_acc.push(plan.extract_snapshot(&input));
    }
    let broken_report = broken_acc.finish(
        &refs.last().unwrap().stamp,
        &newest_snap.responses,
        newest_snap.collected_at_ms,
        &rs,
    );
    assert_ne!(
        serde_json::to_string_pretty(&broken_report).unwrap(),
        full_json,
        "negative control failed: dropping stat_device from history did not alter report"
    );

    // 4. All 10 MetricSpecs: streaming SeriesAccumulator over single-surface
    //    `load_filtered` must match `build_from` over full snapshots identically.
    assert_eq!(all_specs().len(), 10);
    for &spec in all_specs() {
        let mut s_acc = SeriesAccumulator::new(spec);
        for r in &refs {
            let snap = store.load_filtered(r, |name| name == spec.surface).unwrap();
            let input = SeriesInput::of(r, &snap);
            s_acc.push_extracted(extract_metric_rows(&input, spec));
        }
        let subjects: Vec<String> = s_acc.subjects().into_iter().map(str::to_string).collect();
        for subject in subjects.iter().take(5) {
            let got = serde_json::to_value(s_acc.build(subject)).unwrap();
            let want = serde_json::to_value(build_from(&full_inputs, subject, spec)).unwrap();
            assert_eq!(
                got, want,
                "SeriesAccumulator diverged from build_from on {} for {}",
                spec.name, subject
            );
        }
    }

    fs::remove_dir_all(&dir).ok();
}

/// Streaming `HistoryAccumulator` over `load_filtered` (classified surfaces
/// only) must match `history::build` across distinct projections, surface
/// lapses, entity lapses, renames, key reordering, anonymous rows, and
/// `get_setting.uniscope_projection` metadata movement.
#[test]
fn streaming_history_accumulator_matches_build_across_lapses_renames_and_metadata_moves() {
    let dir = common::unique_scratch("streaming-eq-history");
    let rs = Ruleset::embedded().unwrap();
    let store = SnapshotStore::open(&dir, "default").unwrap();

    let base_ms = 1_780_000_000_000u64;
    let mut full_pairs: Vec<(u64, Snapshot)> = Vec::new();
    let mut refs = Vec::new();

    for i in 0..10u64 {
        let at_ms = base_ms + i * HR;
        let mut responses = Map::new();
        // Include a non-config surface to confirm `load_filtered` skips it cleanly.
        responses.insert(
            "stat_rogueap".into(),
            json!({"data": [{"ap_mac": "02:00:00:00:00:01"}]}),
        );

        // Surface lapse on rest_wlanconf at snapshot 4.
        if i != 4 {
            let wlan_rows = match i {
                0 | 1 => json!([
                    {"_id": "w1", "name": "Home", "dtim_ng": 1},
                    {"ssid": "Anon", "enabled": true}
                ]),
                2 => json!([
                    // Reordered keys on anonymous row (I24: zero transition) + rename on w1
                    {"_id": "w1", "name": "Home-Renamed", "dtim_ng": 1},
                    {"enabled": true, "ssid": "Anon"}
                ]),
                3 => json!([
                    {"_id": "w1", "name": "Home-Renamed", "dtim_ng": 1},
                    {"ssid": "Anon", "enabled": false}
                ]),
                5 => json!([
                    // Surface returns with dtim_ng changed across lapse
                    {"_id": "w1", "name": "Home-Renamed", "dtim_ng": 3}
                ]),
                // Entity lapse on w1 at snapshot 6, returns at 7 with new field `vlan`
                6 => json!([]),
                7 | 8 => json!([{"_id": "w1", "name": "Home-Renamed", "dtim_ng": 3, "vlan": 20}]),
                _ => json!([{"_id": "w1", "name": "Home-Renamed", "dtim_ng": 3, "vlan": 30}]),
            };
            responses.insert("rest_wlanconf".into(), json!({"data": wlan_rows}));
        }

        // `get_setting.uniscope_projection` metadata movement at snapshot 8.
        let dropped = if i >= 8 {
            json!(["mgmt", "new_obj"])
        } else {
            json!(["mgmt"])
        };
        responses.insert(
            "get_setting".into(),
            json!({
                "meta": {"rc": "ok"},
                "data": [{"key": "radio_ai", "enabled": false}],
                "uniscope_projection": {"allowlist": ["radio_ai"], "dropped_keys": dropped}
            }),
        );

        let ver = if i < 5 {
            Some("10.0.160")
        } else {
            Some("10.0.162")
        };
        let snap = make_snapshot(responses, Some(at_ms), ver);
        refs.push(store.append(&snap, &rs).unwrap());
        full_pairs.push((at_ms, snap));
    }

    let expected = history::build(&full_pairs, &rs);

    let mut acc = HistoryAccumulator::new(&rs);
    for r in &refs {
        let snap = store
            .load_filtered(r, |name| rs.classify.contains_key(name))
            .unwrap();
        assert!(
            !snap.responses.contains_key("stat_rogueap"),
            "non-config surface must be skipped during history streaming"
        );
        acc.push(project_snapshot(snap.collected_at_ms.unwrap(), &snap, &rs));
    }
    let streamed = acc.finish();

    assert_eq!(
        serde_json::to_value(&streamed).unwrap(),
        serde_json::to_value(&expected).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&streamed.stable).unwrap(),
        serde_json::to_value(&expected.stable).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&streamed.baselines).unwrap(),
        serde_json::to_value(&expected.baselines).unwrap()
    );
    assert!(
        streamed
            .notes
            .iter()
            .any(|n| n.contains("projection metadata moved")),
        "expected I21 projection metadata movement note: {:?}",
        streamed.notes
    );

    fs::remove_dir_all(&dir).ok();
}
