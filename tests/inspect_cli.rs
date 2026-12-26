//! End-to-end CLI contract tests for `uniscope inspect`, exercised against
//! the real binary (`CARGO_BIN_EXE_uniscope`).

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use uniscope::log::{
    ControllerInfo, SCHEMA, Snapshot, SnapshotStore, config_projection, drift_basis, drift_hash,
};
use uniscope::ruleset::Ruleset;

mod common;

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(&format!("inspect-{label}"))
}

fn append_snapshot(root: &Path, site: &str, responses: Map<String, Value>, at_ms: u64) {
    let rs = Ruleset::embedded().expect("shipped default parses");
    let projection = config_projection(&responses, &rs);
    let snapshot = Snapshot {
        schema: SCHEMA,
        collector: env!("CARGO_PKG_VERSION").to_string(),
        controller: ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: site.to_string(),
            version: None,
        },
        collected_at_ms: Some(at_ms),
        duration_ms: 1,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(&rs),
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![],
        responses,
    };
    SnapshotStore::open(root, site)
        .unwrap()
        .append(&snapshot, &rs)
        .unwrap();
}

fn fixture_all_surfaces() -> Map<String, Value> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut m = Map::new();
    for (endpoint, file) in [
        ("stat_device", "raw.json"),
        ("stat_rogueap", "rogue.json"),
        ("rest_wlanconf", "wlan.json"),
        ("stat_sta", "sta.json"),
        ("stat_health", "health.json"),
    ] {
        let body: Value =
            serde_json::from_str(&fs::read_to_string(root.join(file)).unwrap()).unwrap();
        m.insert(endpoint.to_string(), body);
    }
    m
}

fn run_inspect(root: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = common::uniscope()
        .arg("inspect")
        .args(args)
        .arg("--data-dir")
        .arg(root)
        .output()
        .expect("binary runs");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn all_six_views_render_in_human_and_json_modes() {
    let dir = scratch("all-views");
    append_snapshot(&dir, "default", fixture_all_surfaces(), 1_787_972_412_000);

    // 1. radios
    let (code, stdout, stderr) = run_inspect(&dir, &["radios", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["view"], "radios");
    assert_eq!(v["surface_absent"], false);
    assert_eq!(v["total_rows"], 8);
    assert_eq!(v["rows"].as_array().unwrap().len(), 8);
    assert!(
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["uplink_type"] == "wireless" && r["uplink_ap_mac"] == "02:00:00:00:06:e9"),
        "expected wireless mesh child row to expose uplink_ap_mac in radios JSON"
    );
    assert!(
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["uplink_type"] == "wire" && r.get("uplink_ap_mac") == Some(&Value::Null)),
        "expected wired AP row to carry explicit uplink_ap_mac: null key in radios JSON"
    );
    assert!(v["snapshot_stamp"].is_string());
    assert!(v["integrity_hash"].is_string());
    assert_eq!(v["collected_at_ms"], 1_787_972_412_000_u64);

    let (code, stdout, stderr) = run_inspect(&dir, &["radios"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("view: radios"));
    assert!(stdout.contains("DEVICE"));

    // 2. neighbors: sorted by strongest signal descending, overlap computed.
    let (code, stdout, stderr) = run_inspect(&dir, &["neighbors", "--json", "--limit", "5"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["view"], "neighbors");
    assert_eq!(v["surface_absent"], false);
    assert_eq!(v["total_rows"], 294);
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    let signals: Vec<f64> = rows
        .iter()
        .map(|r| r["signal_dbm"].as_f64().unwrap())
        .collect();
    for pair in signals.windows(2) {
        assert!(
            pair[0] >= pair[1],
            "neighbors must sort by strongest signal descending: {signals:?}"
        );
    }
    for row in rows {
        assert!(
            row.get("age_secs").is_none(),
            "inspect neighbors JSON must not publish frozen vendor age as age_secs: {row}"
        );
        assert!(
            row["last_seen_secs"].is_u64(),
            "missing last_seen_secs: {row}"
        );
        assert!(
            row.get("seen_ago_secs").is_some(),
            "missing seen_ago_secs slot: {row}"
        );
    }

    let (code, stdout, stderr) = run_inspect(&dir, &["neighbors", "--limit", "3"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("HEARD_BY"));
    assert!(stdout.contains("showing 3 of 294 row(s)"));

    // 3. wlans
    let (code, stdout, stderr) = run_inspect(&dir, &["wlans", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["view"], "wlans");
    assert_eq!(v["surface_absent"], false);
    assert_eq!(v["total_rows"], 1);
    assert_eq!(v["rows"][0]["name"], "ssid-2");
    assert!(!stdout.contains("x_passphrase"));

    let (code, stdout, stderr) = run_inspect(&dir, &["wlans"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("ssid-2"));

    // 4. ports
    let (code, stdout, stderr) = run_inspect(&dir, &["ports", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["view"], "ports");
    assert_eq!(v["surface_absent"], false);
    assert!(v["total_rows"].as_u64().unwrap() > 0);

    let (code, stdout, stderr) = run_inspect(&dir, &["ports", "--limit", "4"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("PORT_NAME"));
    assert!(stdout.contains("STP_CHG"));

    // 5. clients
    let (code, stdout, stderr) = run_inspect(&dir, &["clients", "--json", "--limit", "10"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["view"], "clients");
    assert_eq!(v["surface_absent"], false);
    assert_eq!(v["total_rows"], 71);
    assert_eq!(v["rows"].as_array().unwrap().len(), 10);

    let (code, stdout, stderr) = run_inspect(&dir, &["clients", "--limit", "5"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("TX_MBPS"));
    assert!(stdout.contains("showing 5 of 71 row(s)"));

    // 6. wan
    let (code, stdout, stderr) = run_inspect(&dir, &["wan", "--json", "--limit", "2"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["view"], "wan");
    assert_eq!(v["surface_absent"], false);
    assert_eq!(v["health"]["wan"]["status"], "ok");
    assert_eq!(v["health"]["wan"]["total_monitors"], 3);
    assert_eq!(v["health"]["wan"]["monitors"].as_array().unwrap().len(), 2);

    let (code, stdout, stderr) = run_inspect(&dir, &["wan"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("wan:  status=ok"));
    assert!(stdout.contains("ping.ui.com"));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn filters_device_band_and_neighbor_overlap_work_accurately() {
    let dir = scratch("filters-overlap");
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:aa:11",
            "name": "Living Room AP",
            "model": "AP-Pro",
            "radio_table": [
                {"name": "wifi0", "radio": "ng", "channel": 1, "ht": 20},
                {"name": "wifi1", "radio": "na", "channel": 36, "ht": 80}
            ],
            "radio_table_stats": [
                {"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20},
                {"name": "wifi1", "radio": "na", "channel": 36, "bw": 80}
            ],
            "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
        }]}),
    );
    responses.insert(
        "stat_rogueap".to_string(),
        json!({"data": [
            {
                "ap_mac": "02:00:00:00:aa:11",
                "bssid": "02:00:00:00:bb:01",
                "essid": "overlap-5g",
                "radio": "na",
                "channel": 44,
                "bw": 40,
                "signal": -62,
                "rssi": 33
            },
            {
                "ap_mac": "02:00:00:00:aa:11",
                "bssid": "02:00:00:00:bb:02",
                "essid": "clean-5g",
                "radio": "na",
                "channel": 52,
                "bw": 80,
                "signal": -55,
                "rssi": 40
            },
            {
                "ap_mac": "02:00:00:00:aa:11",
                "bssid": "02:00:00:00:bb:03",
                "essid": "other-2g",
                "radio": "ng",
                "channel": 6,
                "bw": 20,
                "signal": -70,
                "rssi": 25
            }
        ]}),
    );
    responses.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [
            {"_id": "1", "name": "corp", "wlan_bands": ["2g", "5g"], "x_passphrase": "SHOULD_NEVER_APPEAR"},
            {"_id": "2", "name": "six-only", "wlan_bands": ["6g"], "x_iapp_key": "SECRET_IAPP_KEY"}
        ]}),
    );
    append_snapshot(&dir, "default", responses, 1_787_972_412_000);

    // Neighbors filtered by --device (MAC with dashes & uppercase) and --band na.
    let (code, stdout, stderr) = run_inspect(
        &dir,
        &[
            "neighbors",
            "--device",
            "02-00-00-00-AA-11",
            "--band",
            "na",
            "--json",
        ],
    );
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    // Strongest first: clean-5g (-55) then overlap-5g (-62).
    assert_eq!(rows[0]["essid"], "clean-5g");
    assert_eq!(rows[0]["overlaps_ap_radio"], false);
    assert_eq!(rows[1]["essid"], "overlap-5g");
    assert_eq!(rows[1]["overlaps_ap_radio"], true);

    // Filter by case-insensitive device name on radios.
    let (code, stdout, stderr) = run_inspect(
        &dir,
        &[
            "radios",
            "--device",
            "living room ap",
            "--band",
            "ng",
            "--json",
        ],
    );
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["total_rows"], 1);
    assert_eq!(v["rows"][0]["band"], "ng");

    // WLANs filtered by --band 6e and secret non-exposure in both modes.
    let (code, stdout, stderr) = run_inspect(&dir, &["wlans", "--band", "6e", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["total_rows"], 1);
    assert_eq!(v["rows"][0]["name"], "six-only");
    assert!(!stdout.contains("SHOULD_NEVER_APPEAR"));
    assert!(!stdout.contains("SECRET_IAPP_KEY"));

    let (code, stdout, _) = run_inspect(&dir, &["wlans"]);
    assert_eq!(code, Some(0));
    assert!(!stdout.contains("SHOULD_NEVER_APPEAR"));
    assert!(!stdout.contains("SECRET_IAPP_KEY"));

    // Invalid --band exits 2.
    let (code, _, stderr) = run_inspect(&dir, &["radios", "--band", "9g"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("--band"));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn ports_view_names_devices_that_reported_no_port_table() {
    let dir = scratch("ports-absent-table");
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": "02:00:00:00:d1:01", "name": "sw-with-ports",
             "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]},
            {"mac": "02:00:00:00:d1:02", "name": "ap-empty-table", "port_table": []},
            {"mac": "02:00:00:00:d1:03", "name": "sw-no-table"}
        ]}),
    );
    append_snapshot(&dir, "default", responses, 1_787_972_412_000);

    let (code, stdout, stderr) = run_inspect(&dir, &["ports", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["total_rows"], 1);
    assert_eq!(
        v["devices_without_port_table"],
        json!([{"mac": "02:00:00:00:d1:03", "name": "sw-no-table"}]),
        "an empty table is not an absent one"
    );

    let (code, stdout, stderr) = run_inspect(&dir, &["ports"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("1 device(s) reported no port_table") && stdout.contains("sw-no-table"),
        "{stdout}"
    );
    assert!(!stdout.contains("ap-empty-table"), "{stdout}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn human_output_escapes_terminal_controls_and_marks_absent_surfaces() {
    let dir = scratch("sanitize-and-absent");
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:cc:01",
            "name": "\x1b[31mEVIL\x1b[0m\nAP",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6, "ht": 20}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}]
        }]}),
    );
    append_snapshot(&dir, "default", responses, 1_787_972_412_000);

    // Terminal control escape in human output.
    let (code, stdout, stderr) = run_inspect(&dir, &["radios"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        !stdout.contains('\x1b'),
        "raw ESC byte leaked into human output: {stdout:?}"
    );
    assert!(
        stdout.contains("\\x1b[31mEVIL"),
        "expected escaped control sequence: {stdout:?}"
    );

    // Absent surface (stat_rogueap not present) reports surface_absent: true in JSON and message in human.
    let (code, stdout, stderr) = run_inspect(&dir, &["neighbors", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["surface_absent"], true);
    assert_eq!(v["total_rows"], 0);
    assert_eq!(v["rows"].as_array().unwrap().len(), 0);

    let (code, stdout, stderr) = run_inspect(&dir, &["wan", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["surface_absent"], true);
    assert!(v["health"].is_null());

    let (code, stdout, _) = run_inspect(&dir, &["neighbors"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("surface absent"));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn empty_data_dir_exits_two_without_creating_directories() {
    let dir = scratch("empty-readonly");
    let site_dir = dir.join("sites").join("default");
    fs::create_dir_all(&site_dir).unwrap();

    let (code, _, stderr) = run_inspect(&dir, &["radios"]);
    assert_eq!(code, Some(2), "empty site must exit 2: {stderr}");
    assert!(
        !site_dir.join("snapshots").exists(),
        "inspect must be strictly read-only and never create snapshots/"
    );

    // Completely missing data-dir also exits 2 without creating it.
    let missing = dir.join("does-not-exist");
    let (code, _, _) = run_inspect(&missing, &["radios"]);
    assert_eq!(code, Some(2));
    assert!(
        !missing.exists(),
        "inspect must not create missing data-dir"
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn inspect_wlans_shows_roam_asst_and_disambiguates_duplicate_ap_names() {
    let dir = scratch("roam-asst-and-dup-names");
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:e7:9b:e8",
                "name": "AP IW",
                "model": "AP-IW",
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 36, "ht": 80}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36, "bw": 80}],
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
            },
            {
                "mac": "02:00:00:f4:a2:e9",
                "name": "AP IW",
                "model": "AP-IW",
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 149, "ht": 80}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 149, "bw": 80}],
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
            },
            {
                "mac": "02:00:00:11:22:33",
                "name": "Living Room",
                "model": "AP-Pro",
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 44, "ht": 80}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 80}],
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 2500}]
            }
        ]}),
    );
    responses.insert(
        "stat_rogueap".to_string(),
        json!({"data": [
            {
                "ap_mac": "02:00:00:e7:9b:e8",
                "bssid": "02:00:00:aa:00:01",
                "essid": "nb-a",
                "radio": "na",
                "channel": 36,
                "bw": 80,
                "signal": -60,
                "rssi": 35
            },
            {
                "ap_mac": "02:00:00:f4:a2:e9",
                "bssid": "02:00:00:aa:00:02",
                "essid": "nb-b",
                "radio": "na",
                "channel": 149,
                "bw": 80,
                "signal": -65,
                "rssi": 30
            },
            {
                "ap_mac": "02:00:00:11:22:33",
                "bssid": "02:00:00:aa:00:03",
                "essid": "nb-c",
                "radio": "na",
                "channel": 44,
                "bw": 80,
                "signal": -70,
                "rssi": 25
            }
        ]}),
    );
    responses.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:cc:00:01",
                "name": "laptop-a",
                "is_wired": false,
                "ap_mac": "02:00:00:e7:9b:e8",
                "radio": "na",
                "channel": 36,
                "signal": -68,
                "rssi": 27
            },
            {
                "mac": "02:00:00:cc:00:02",
                "name": "laptop-b",
                "is_wired": false,
                "ap_mac": "02:00:00:f4:a2:e9",
                "radio": "na",
                "channel": 149,
                "signal": -62,
                "rssi": 33
            },
            {
                "mac": "02:00:00:cc:00:03",
                "name": "phone-c",
                "is_wired": false,
                "ap_mac": "02:00:00:11:22:33",
                "radio": "na",
                "channel": 44,
                "signal": -58,
                "rssi": 37
            }
        ]}),
    );
    responses.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [
            {
                "_id": "w1",
                "name": "corp-na",
                "enabled": true,
                "wlan_bands": ["2g", "5g"],
                "roaming_assistant_ng_enabled": false,
                "roaming_assistant_na_enabled": true,
                "roaming_assistant_na_rssi": -75
            },
            {
                "_id": "w2",
                "name": "corp-both",
                "enabled": true,
                "wlan_bands": ["2g", "5g"],
                "roaming_assistant_ng_enabled": true,
                "roaming_assistant_ng_rssi": -70,
                "roaming_assistant_na_enabled": true,
                "roaming_assistant_na_rssi": -75
            },
            {
                "_id": "w3",
                "name": "corp-off",
                "enabled": true,
                "wlan_bands": ["2g", "5g"],
                "roaming_assistant_ng_enabled": false,
                "roaming_assistant_na_enabled": false
            },
            {
                "_id": "w4",
                "name": "corp-absent",
                "enabled": true,
                "wlan_bands": ["2g", "5g"]
            }
        ]}),
    );
    append_snapshot(&dir, "default", responses, 1_787_972_412_000);

    // 1. Human `inspect wlans` shows ROAM_ASST column with active bands, off, and -.
    let (code, stdout, stderr) = run_inspect(&dir, &["wlans"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("ROAM_ASST"), "{stdout}");
    let line_for = |name: &str| {
        stdout
            .lines()
            .find(|l| l.starts_with(name))
            .unwrap_or_else(|| panic!("missing row for {name} in:\n{stdout}"))
    };
    assert!(line_for("corp-na").contains("na:-75"), "{stdout}");
    assert!(line_for("corp-both").contains("ng:-70,na:-75"), "{stdout}");
    assert!(line_for("corp-off").trim_end().ends_with("off"), "{stdout}");
    assert!(
        line_for("corp-absent").trim_end().ends_with('-'),
        "{stdout}"
    );

    // 2. Duplicate display names get MAC last-3-octets suffix in neighbors, ports, clients;
    //    unique display name (`Living Room`) does not.
    for view in ["neighbors", "ports", "clients"] {
        let (code, out, err) = run_inspect(&dir, &[view]);
        assert_eq!(code, Some(0), "view={view}: {err}");
        assert!(
            out.contains("AP IW (e7:9b:e8)"),
            "view={view} missing first disambiguated AP:\n{out}"
        );
        assert!(
            out.contains("AP IW (f4:a2:e9)"),
            "view={view} missing second disambiguated AP:\n{out}"
        );
        assert!(
            out.contains("Living Room") && !out.contains("Living Room (11:22:33)"),
            "view={view} must not suffix unique device name:\n{out}"
        );
    }

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn inspect_refuses_inapplicable_flags_unknown_devices_and_honors_config_path() {
    let dir = scratch("rule2a-and-config");
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:aa:01",
                "name": "Office AP",
                "model": "AP-Pro",
                "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6, "ht": 20}],
                "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}],
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
            },
            {
                "mac": "02:00:00:00:aa:02",
                "name": "Core Switch",
                "model": "USW-24",
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
            }
        ]}),
    );
    responses.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [{"_id": "w1", "name": "corp", "enabled": true, "wlan_bands": ["2g", "5g"]}]}),
    );
    responses.insert("stat_sta".to_string(), json!({"data": []}));
    responses.insert("stat_rogueap".to_string(), json!({"data": []}));
    responses.insert(
        "stat_health".to_string(),
        json!({"data": [{"subsystem": "wan", "status": "ok"}]}),
    );
    append_snapshot(&dir, "site-a", responses.clone(), 1_787_972_412_000);
    append_snapshot(&dir, "site-b", responses, 1_787_972_412_000);

    // 1. Inapplicable flags must exit 2 with empty stdout in both human and JSON modes.
    for args in [
        &["wlans", "--device", "Office AP", "--site", "site-a"][..],
        &[
            "wlans",
            "--device",
            "Office AP",
            "--json",
            "--site",
            "site-a",
        ][..],
        &["wan", "--device", "Office AP", "--site", "site-a"][..],
        &["wan", "--band", "na", "--site", "site-a"][..],
        &["ports", "--band", "na", "--site", "site-a"][..],
        &["ports", "--band", "na", "--json", "--site", "site-a"][..],
    ] {
        let (code, stdout, stderr) = run_inspect(&dir, args);
        assert_eq!(
            code,
            Some(2),
            "inapplicable flag was silently ignored for {args:?}: {stderr}"
        );
        assert!(
            stdout.is_empty(),
            "refusal must not emit partial table/JSON on stdout for {args:?}: {stdout}"
        );
        assert!(stderr.contains("does not apply"), "{stderr}");
    }

    // 2. Unknown --device exits 2 and names known devices rather than printing 0 matching rows.
    for view in ["radios", "neighbors", "ports", "clients"] {
        for extra in [&[][..], &["--json"][..]] {
            let mut argv = vec![view, "--device", "Ofice AP", "--site", "site-a"];
            argv.extend_from_slice(extra);
            let (code, stdout, stderr) = run_inspect(&dir, &argv);
            assert_eq!(
                code,
                Some(2),
                "typo --device accepted on {argv:?}: {stdout}"
            );
            assert!(stdout.is_empty(), "{stdout}");
            assert!(
                stderr.contains("unknown --device")
                    && stderr.contains("Office AP")
                    && stderr.contains("Core Switch"),
                "{stderr}"
            );
        }
    }

    // 3. Positive controls: a known switch with 0 radios (`Core Switch`) and a known AP on
    //    an unpopulated band (`Office AP --band 6e`) genuinely have 0 matching rows -> exit 0.
    let (code, stdout, stderr) = run_inspect(
        &dir,
        &["radios", "--device", "Core Switch", "--site", "site-a"],
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("0 matching radio(s)"), "{stdout}");

    let (code, stdout, stderr) = run_inspect(
        &dir,
        &[
            "radios",
            "--device",
            "Office AP",
            "--band",
            "6e",
            "--json",
            "--site",
            "site-a",
        ],
    );
    assert_eq!(code, Some(0), "{stderr}");
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["total_rows"], 0);

    // 4. `--config <PATH>` selects `[controller].site` on a multi-site store when `--site` is omitted.
    let cfg_path = dir.join("custom-config.toml");
    fs::write(&cfg_path, "[controller]\nsite = \"site-b\"\n").unwrap();
    let (code, stdout, stderr) = run_inspect(
        &dir,
        &["radios", "--config", cfg_path.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, Some(0), "{stderr}");
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["site"], "site-b");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn inspect_dynamically_aligns_long_names_and_deduplicates_matching_header_timestamp() {
    let dir = scratch("dynamic-table-and-header");
    let long_ap = "Upstairs Living Room Ceiling AP"; // 31 chars (> old 18-char fixed width)
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:aa:01",
                "name": long_ap,
                "model": "AP-Pro",
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 36, "ht": 80}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36, "bw": 80}]
            },
            {
                "mac": "02:00:00:00:aa:02",
                "name": "Den",
                "model": "AP-Pro",
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 149, "ht": 80}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 149, "bw": 80}]
            }
        ]}),
    );
    // 1_788_238_800_000 == 2026-09-01T05:00:00Z -> matches stamp `2026-09-01T05-00-00Z`.
    append_snapshot(&dir, "default", responses.clone(), 1_788_238_800_000);

    let (code, stdout, stderr) = run_inspect(&dir, &["radios"]);
    assert_eq!(code, Some(0), "{stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines[0].contains("snapshot 2026-09-01T05-00-00Z")
            && !lines[0].contains("2026-09-01T05:00:00Z"),
        "header printed duplicate timestamp when body clock matched filename stamp: {}",
        lines[0]
    );
    // MAC column must start at the exact same character index on header, short-name row, and 31-char row.
    let hdr_mac_col = lines[1].find("MAC").unwrap();
    let den_mac_col = lines[2].find("02:00:00:00:aa:02").unwrap();
    let long_mac_col = lines[3].find("02:00:00:00:aa:01").unwrap();
    assert_eq!(hdr_mac_col, den_mac_col, "short row misaligned:\n{stdout}");
    assert_eq!(
        hdr_mac_col, long_mac_col,
        "31-char device name jagged subsequent columns:\n{stdout}"
    );

    // Clockless snapshot explicitly prints `clockless` in the header.
    let dir_clockless = scratch("header-clockless");
    let rs = Ruleset::embedded().unwrap();
    let proj = config_projection(&responses, &rs);
    let clockless = Snapshot {
        schema: SCHEMA,
        collector: env!("CARGO_PKG_VERSION").to_string(),
        controller: ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "default".to_string(),
            version: None,
        },
        collected_at_ms: None,
        duration_ms: 1,
        drift_hash: drift_hash(&proj),
        drift_basis: drift_basis(&rs),
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![],
        responses,
    };
    SnapshotStore::open(&dir_clockless, "default")
        .unwrap()
        .append(&clockless, &rs)
        .unwrap();
    let (code_cl, out_cl, err_cl) = run_inspect(&dir_clockless, &["radios"]);
    assert_eq!(code_cl, Some(0), "{err_cl}");
    assert!(
        out_cl.lines().next().unwrap().contains("clockless"),
        "{out_cl}"
    );

    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&dir_clockless).ok();
}

#[test]
fn inspect_ports_and_clients_surface_peer_oui_and_switch_port_joins() {
    let dir = scratch("peer-oui-join");
    let sw_mac = "02:00:00:00:bb:01";
    let ap_mac = "02:00:00:00:bb:02";
    let ap2_mac = "02:00:00:00:bb:03";
    let hue_mac = "02:00:00:00:cc:11";
    let mismatched_mac = "02:00:00:00:cc:12";
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": sw_mac,
                "name": "Core Switch",
                "model": "US8P60",
                "uplink": {"type": "wire", "up": true, "speed": 1000, "max_speed": 1000},
                "port_table": [
                    {"port_idx": 2, "name": "Port 2", "up": true, "speed": 100},
                    {"port_idx": 3, "name": "Port 3", "up": true, "speed": 1000},
                    {"port_idx": 4, "name": "Port 4", "up": true, "speed": 1000},
                    {"port_idx": 5, "name": "Port 5", "up": true, "speed": 1000},
                    {"port_idx": 6, "name": "Port 6", "up": true, "speed": 1000}
                ],
                // Absent `is_wired` on LLDP row must NOT be assumed wired (Rule 3).
                "lldp_table": [
                    {"local_port_idx": 3, "chassis_id": "02:00:00:00:dd:99"}
                ]
            },
            {
                "mac": ap_mac,
                "name": "Hallway U7",
                "model": "U7-Pro",
                "uplink": {
                    "type": "wire",
                    "up": true,
                    "speed": 1000,
                    "max_speed": 2500,
                    "uplink_mac": sw_mac,
                    "uplink_remote_port": 4,
                    "port_idx": 1
                },
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
            },
            {
                "mac": ap2_mac,
                "name": "Hallway U7",
                "model": "U7-Pro",
                "uplink": {
                    "type": "wire",
                    "up": true,
                    "speed": 1000,
                    "max_speed": 2500,
                    "uplink_mac": sw_mac,
                    "uplink_remote_port": 6,
                    "port_idx": 1
                },
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
            }
        ]}),
    );
    responses.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {
                "mac": hue_mac,
                "hostname": "hue-bridge",
                "oui": "Philips Lighting BV",
                "is_wired": true,
                // Stale `ap_mac` residue on a wired client must not override `sw_mac` in display or filter.
                "ap_mac": ap_mac,
                "sw_mac": sw_mac,
                "sw_port": 2,
                "wired_rate_mbps": 100
            },
            {
                // Conflicting `sw_mac = sw_mac` (no `sw_port`) vs `last_uplink_mac = ap_mac, remote_port = 3`
                // must NOT invent `Core Switch#3`!
                "mac": mismatched_mac,
                "hostname": "roamed-wired",
                "is_wired": true,
                "sw_mac": sw_mac,
                "last_uplink_mac": ap_mac,
                "last_uplink_remote_port": 3
            },
            {
                // Blank `sw_mac = "   "` must treat direct attachment as absent and fall back cleanly
                // to `(last_uplink_mac, last_uplink_remote_port)` -> `Core Switch#5`.
                "mac": "02:00:00:00:cc:13",
                "hostname": "fallback-wired",
                "is_wired": true,
                "sw_mac": "   ",
                "last_uplink_mac": sw_mac,
                "last_uplink_remote_port": 5
            }
        ]}),
    );
    append_snapshot(&dir, "default", responses, 1_788_238_800_000);

    // 1. `inspect ports` shows wired client (`hue-bridge [Philips Lighting BV]`) on Port 2
    //    and downstream AP (`Hallway U7 (U7-Pro)`) on Port 4, while Port 3 stays `-` (neither
    //    unverified `is_wired: null` LLDP nor cross-switch `last_uplink_remote_port = 3` attaches!).
    let (code_p, out_p, err_p) = run_inspect(&dir, &["ports"]);
    assert_eq!(code_p, Some(0), "{err_p}");
    assert!(
        out_p.contains("PEER")
            && out_p.contains("hue-bridge [Philips Lighting BV]")
            && out_p.contains("Hallway U7 (00:bb:02) (U7-Pro)")
            && out_p.contains("Hallway U7 (00:bb:03) (U7-Pro)")
            && out_p.contains("Core Switch (US8P60)")
            && out_p.contains("fallback-wired")
            && !out_p.contains("02:00:00:00:dd:99")
            && !out_p.contains("roamed-wired"),
        "unexpected PEER joins in:\n{out_p}"
    );

    // 2. `inspect clients --device "Core Switch"` resolves wired clients on that switch,
    //    showing `Core Switch#2` and `Core Switch#5` (never stale `Hallway U7`, never fabricated `Core Switch#3`).
    let (code_c, out_c, err_c) = run_inspect(&dir, &["clients", "--device", "Core Switch"]);
    assert_eq!(code_c, Some(0), "{err_c}");
    assert!(
        out_c.contains("Core Switch#2")
            && out_c.contains("Core Switch#5")
            && out_c.contains("Philips Lighting BV")
            && !out_c.contains("Core Switch#3")
            && !out_c.contains("Hallway U7"),
        "missing/mismatched switch#port or OUI in:\n{out_c}"
    );

    // Stale `ap_mac` on wired `hue-bridge` does NOT appear under `--device "Hallway U7"`.
    let (code_ap, out_ap, err_ap) =
        run_inspect(&dir, &["clients", "--device", "Hallway U7", "--json"]);
    assert_eq!(code_ap, Some(0), "{err_ap}");
    let parsed_ap: Value = serde_json::from_str(&out_ap).unwrap();
    assert_eq!(parsed_ap["total_rows"], 0);

    // 3. `inspect clients --json` carries `oui`, `sw_mac`, `sw_name`, `sw_port`, `wired_rate_mbps`.
    let (code_j, out_j, err_j) =
        run_inspect(&dir, &["clients", "--device", "Core Switch", "--json"]);
    assert_eq!(code_j, Some(0), "{err_j}");
    let parsed: Value = serde_json::from_str(&out_j).unwrap();
    let row = parsed["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["mac"] == hue_mac)
        .unwrap();
    assert_eq!(row["oui"], "Philips Lighting BV");
    assert_eq!(row["sw_mac"], sw_mac);
    assert_eq!(row["sw_name"], "Core Switch");
    assert_eq!(row["sw_port"], 2);
    assert_eq!(row["wired_rate_mbps"], 100);

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn inspect_all_bundles_all_six_views_matches_individual_json_and_marks_partial_absence() {
    let dir = scratch("inspect-all");
    let full_responses = fixture_all_surfaces();
    append_snapshot(&dir, "default", full_responses.clone(), 1_787_500_000_000);

    let (code, all_out, all_err) = run_inspect(&dir, &["all", "--json"]);
    assert_eq!(code, Some(0), "stderr: {all_err}");
    let all_json: Value = serde_json::from_str(&all_out).expect("valid JSON");
    assert_eq!(all_json["schema"], 1);
    assert_eq!(all_json["view"], "all");
    assert_eq!(all_json["site"], "default");
    assert_eq!(all_json["collected_at_ms"], 1_787_500_000_000u64);

    // Every bundled section matches the corresponding individual `inspect <view> --json`
    // payload field-for-field.
    for view in ["radios", "neighbors", "wlans", "ports", "clients", "wan"] {
        let (vcode, vout, verr) = run_inspect(&dir, &[view, "--json"]);
        assert_eq!(vcode, Some(0), "view {view}: {verr}");
        let vjson: Value = serde_json::from_str(&vout).expect("valid JSON");
        let sec = &all_json[view];
        assert_eq!(
            sec["surface_absent"], vjson["surface_absent"],
            "view {view}"
        );
        assert_eq!(sec["total_rows"], vjson["total_rows"], "view {view}");
        if view == "wan" {
            assert_eq!(sec["health"], vjson["health"], "view {view}");
        } else {
            assert_eq!(sec["rows"], vjson["rows"], "view {view}");
        }
        if view == "ports" {
            assert_eq!(
                sec["devices_without_port_table"],
                vjson["devices_without_port_table"]
            );
        }
    }

    // `--limit 1` caps rows per section while keeping `total_rows` truthful.
    let (lcode, lout, lerr) = run_inspect(&dir, &["all", "--limit", "1", "--json"]);
    assert_eq!(lcode, Some(0), "{lerr}");
    let ljson: Value = serde_json::from_str(&lout).expect("valid JSON");
    assert_eq!(ljson["radios"]["rows"].as_array().unwrap().len(), 1);
    assert!(ljson["radios"]["total_rows"].as_u64().unwrap() > 1);
    assert_eq!(ljson["clients"]["rows"].as_array().unwrap().len(), 1);

    // Human mode renders one header plus all six section banners.
    let (hcode, hout, herr) = run_inspect(&dir, &["all", "--limit", "1"]);
    assert_eq!(hcode, Some(0), "{herr}");
    assert!(hout.contains("view: all"), "{hout}");
    for banner in [
        "=== radios ===",
        "=== neighbors ===",
        "=== wlans ===",
        "=== ports ===",
        "=== clients ===",
        "=== wan ===",
    ] {
        assert!(hout.contains(banner), "missing {banner} in:\n{hout}");
    }

    // Inapplicable flags on `all` and snapshot views exit 2 without stdout.
    for bad_args in [
        vec!["all", "--device", "device-1"],
        vec!["all", "--band", "na"],
        vec!["all", "--since", "24h"],
        vec!["all", "--after-ms", "1000"],
        vec!["radios", "--since", "24h"],
        vec!["radios", "--after-ms", "1000"],
    ] {
        let (bcode, bout, berr) = run_inspect(&dir, &bad_args);
        assert_eq!(bcode, Some(2), "args {bad_args:?}: {berr}");
        assert!(bout.is_empty(), "args {bad_args:?}: {bout}");
    }

    // Partial snapshot: absent `stat_rogueap` + `stat_health` mark ONLY those
    // sections absent while present surfaces remain populated (Rule 3 / 3a).
    let partial_dir = scratch("inspect-all-partial");
    let mut partial = full_responses;
    partial.remove("stat_rogueap");
    partial.remove("stat_health");
    append_snapshot(&partial_dir, "default", partial, 1_787_500_000_000);
    let (pcode, pout, perr) = run_inspect(&partial_dir, &["all", "--json"]);
    assert_eq!(pcode, Some(0), "{perr}");
    let pjson: Value = serde_json::from_str(&pout).expect("valid JSON");
    assert_eq!(pjson["radios"]["surface_absent"], false);
    assert!(pjson["radios"]["total_rows"].as_u64().unwrap() > 0);
    assert_eq!(pjson["neighbors"]["surface_absent"], true);
    assert_eq!(pjson["neighbors"]["total_rows"], 0);
    assert_eq!(pjson["neighbors"]["rows"], json!([]));
    assert_eq!(pjson["wan"]["surface_absent"], true);
    assert!(pjson["wan"]["health"].is_null());

    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&partial_dir).ok();
}

#[test]
fn inspect_events_reads_archives_and_active_feed_filters_windows_and_preserves_gaps_and_hygiene() {
    let dir = scratch("inspect-events");
    let site_dir = dir.join("sites").join("default");
    let events_dir = site_dir.join("events");
    let archive_dir = events_dir.join("archive");
    fs::create_dir_all(&archive_dir).unwrap();

    // 1. Events-only site with NO snapshots and NO `all.jsonl` yet -> surface_absent=true.
    let (acode, aout, aerr) = run_inspect(&dir, &["events", "--json"]);
    assert_eq!(acode, Some(0), "{aerr}");
    let ajson: Value = serde_json::from_str(&aout).expect("valid JSON");
    assert_eq!(ajson["surface_absent"], true);
    assert_eq!(ajson["total_rows"], 0);
    assert_eq!(ajson["rows"], json!([]));

    // 2. Populate closed July 2026 archive (`2026-07.jsonl.zst`) + active August `all.jsonl`.
    // Include:
    // - archived event in July
    // - boundary duplicate ID present in both archive and active feed (must dedupe!)
    // - active roam event with template parameters + unreferenced secret key + control chars
    // - closed older gap + open recent gap + malformed line + unrecognized archive file
    let jul_ts = 1_784_000_000_000u64; // 2026-07-14T03:33:20Z
    let aug_old_ts = 1_786_000_000_000u64; // 2026-08-06T07:06:40Z
    let aug_new_ts = 1_786_100_000_000u64; // 2026-08-07T10:53:20Z (~27.8h later)
    let poll_ts = aug_new_ts + 2 * 3_600_000; // polled 2h AFTER newest event

    let jul_event = json!({
        "surface": "all",
        "id": "ev-jul-1",
        "ts_ms": jul_ts,
        "synced_at_ms": jul_ts + 1000,
        "record": {
            "id": "ev-jul-1",
            "key": "EVT_AP_Restarted",
            "category": "SYSTEM",
            "severity": "MEDIUM",
            "title_raw": "AP Restarted",
            "message_raw": "{DEVICE} restarted unexpectedly",
            "parameters": {
                "DEVICE": {"id": "02:00:00:00:01:e8", "name": "Office AP"}
            }
        }
    });
    let dup_event = json!({
        "surface": "all",
        "id": "ev-dup-1",
        "ts_ms": aug_old_ts,
        "synced_at_ms": aug_old_ts + 1000,
        "record": {
            "id": "ev-dup-1",
            "key": "WAN_LATENCY",
            "category": "INTERNET",
            "severity": "HIGH",
            "title_raw": "High Latency",
            "message_raw": "High latency on {DEVICE} ({MISSING_PARAM})",
            "parameters": {
                "DEVICE": {"id": "02:00:00:00:09:01", "name": "Gateway"}
            }
        }
    });
    let roam_event = json!({
        "surface": "all",
        "id": "ev-roam-1",
        "ts_ms": aug_new_ts,
        "synced_at_ms": poll_ts,
        "record": {
            "id": "ev-roam-1",
            "key": "CLIENT_ROAMED_2",
            "category": "CLIENT",
            "severity": "LOW",
            "target": "CLIENT",
            "message_raw": "{CLIENT} roamed from {DEVICE_FROM} to {DEVICE_TO}",
            "parameters": {
                "CLIENT": {"id": "02:00:00:00:18:6a", "name": "bad\x1b[31mclient"},
                "DEVICE_FROM": {"id": "02:00:00:00:04:a2", "name": "AP-A"},
                "DEVICE_TO": {"id": "02:00:00:00:01:e8", "name": "AP-B"},
                "WLAN": {"id": "w1", "name": "HomeWifi"},
                "x_passphrase": {"name": "TOPSECRET_PSK_NEVER_ECHO"}
            }
        }
    });
    let old_gap = json!({
        "surface": "all",
        "gap": {"from_ms": jul_ts + 10, "to_ms": jul_ts + 20, "detected_at_ms": jul_ts + 30}
    });
    let recent_gap = json!({
        "surface": "all",
        "gap": {"from_ms": aug_new_ts + 10, "to_ms": Value::Null, "detected_at_ms": poll_ts}
    });

    let jul_bytes = format!("{jul_event}\n{dup_event}\n");
    let compressed = zstd::stream::encode_all(jul_bytes.as_bytes(), 3).unwrap();
    fs::write(archive_dir.join("2026-07.jsonl.zst"), compressed).unwrap();
    // Unrecognized file in archive/ must count toward `anomalies`.
    fs::write(archive_dir.join("stray.bin"), b"junk").unwrap();

    fs::write(
        events_dir.join("all.jsonl"),
        format!("{dup_event}\n{old_gap}\n{{corrupt json\n{roam_event}\n{recent_gap}\n"),
    )
    .unwrap();
    fs::write(
        events_dir.join("cursor.json"),
        json!({
            "surface": "all",
            "high_water_ts_ms": aug_new_ts,
            "ids_at_high_water": ["ev-roam-1"],
            "last_synced_at_ms": poll_ts
        })
        .to_string(),
    )
    .unwrap();

    // Pre-v6 / unstamped event artifacts must be refused by the SCHEMA 6 gate.
    let (ucode, uout, uerr) = run_inspect(&dir, &["events", "--json"]);
    assert_eq!(ucode, Some(2), "expected schema gate refusal: {uerr}");
    assert!(uout.is_empty(), "{uout}");
    assert!(uerr.contains("migrate"), "{uerr}");

    // Stamp the site store at current SCHEMA so read verbs accept it.
    let rs = Ruleset::embedded().expect("shipped default parses");
    uniscope::log::write_store_stamp(
        &site_dir,
        &uniscope::log::StoreStamp {
            schema: SCHEMA,
            scrub_fingerprint: rs.scrub_fingerprint().to_string(),
        },
    )
    .unwrap();

    // Unfiltered read spans archive + active, deduplicates `ev-dup-1`, sorts newest-first,
    // preserves both gaps and both anomalies (malformed line + stray archive file),
    // renders templates without echoing unreferenced secrets.
    let (code, out, err) = run_inspect(&dir, &["events", "--json"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        !out.contains("TOPSECRET_PSK_NEVER_ECHO"),
        "secret parameter leaked:\n{out}"
    );
    let parsed: Value = serde_json::from_str(&out).expect("valid JSON");
    assert_eq!(parsed["surface_absent"], false);
    assert_eq!(parsed["archives_read"], 1);
    assert_eq!(parsed["anomalies"], 2);
    assert_eq!(parsed["gaps"].as_array().unwrap().len(), 2);
    assert_eq!(parsed["total_rows"], 3);
    assert_eq!(parsed["oldest_ts_ms"], jul_ts);
    assert_eq!(parsed["newest_ts_ms"], aug_new_ts);
    assert_eq!(parsed["last_polled_ms"], poll_ts);
    let rows = parsed["rows"].as_array().unwrap();
    assert_eq!(rows[0]["id"], "ev-roam-1");
    assert_eq!(rows[0]["device_from"], "AP-A");
    assert_eq!(rows[0]["device_to"], "AP-B");
    assert_eq!(rows[0]["client_mac"], "02:00:00:00:18:6a");
    assert_eq!(rows[0]["wlan"], "HomeWifi");
    assert_eq!(rows[1]["id"], "ev-dup-1");
    assert_eq!(
        rows[1]["message"],
        "High latency on Gateway ({MISSING_PARAM})"
    );
    assert_eq!(rows[2]["id"], "ev-jul-1");
    assert_eq!(rows[2]["device"], "Office AP");
    assert_eq!(rows[2]["device_mac"], "02:00:00:00:01:e8");

    // `--since 3h` anchors on `poll_ts` (2h after `aug_new_ts`), keeping ONLY `ev-roam-1`
    // and skipping the July archive (`archives_read == 0`)!
    let (scode, sout, serr) = run_inspect(&dir, &["events", "--since", "3h", "--json"]);
    assert_eq!(scode, Some(0), "{serr}");
    let sjson: Value = serde_json::from_str(&sout).expect("valid JSON");
    assert_eq!(sjson["anchor_ms"], poll_ts);
    assert_eq!(sjson["archives_read"], 0);
    assert_eq!(sjson["total_rows"], 1);
    assert_eq!(sjson["rows"][0]["id"], "ev-roam-1");
    // Only the recent open gap overlaps `[poll_ts - 3h, +inf)`.
    assert_eq!(sjson["gaps"].as_array().unwrap().len(), 1);
    assert!(sjson["gaps"][0]["to_ms"].is_null());

    // `--since 1h` anchored on `poll_ts` (2h after newest event) returns 0 events
    // (quiet window since last event, NOT mis-anchored on stale event time!).
    let (qcode, qout, qerr) = run_inspect(&dir, &["events", "--since", "1h", "--json"]);
    assert_eq!(qcode, Some(0), "{qerr}");
    let qjson: Value = serde_json::from_str(&qout).expect("valid JSON");
    assert_eq!(qjson["total_rows"], 0);

    // `--after-ms <aug_old_ts>` strictly excludes `aug_old_ts` and returns only `ev-roam-1`.
    let after_str = aug_old_ts.to_string();
    let (fcode, fout, ferr) = run_inspect(&dir, &["events", "--after-ms", &after_str, "--json"]);
    assert_eq!(fcode, Some(0), "{ferr}");
    let fjson: Value = serde_json::from_str(&fout).expect("valid JSON");
    assert_eq!(fjson["archives_read"], 0);
    assert_eq!(fjson["total_rows"], 1);
    assert_eq!(fjson["rows"][0]["id"], "ev-roam-1");

    // Human mode prints gaps + anomalies + escapes ANSI control sequences.
    let (hcode, hout, herr) = run_inspect(&dir, &["events", "--limit", "2"]);
    assert_eq!(hcode, Some(0), "{herr}");
    assert!(!hout.contains('\x1b'), "ANSI escape leaked:\n{hout}");
    assert!(hout.contains("2 gap(s), 2 anomaly(s)"), "{hout}");
    assert!(hout.contains("gap:"), "{hout}");
    assert!(hout.contains("showing 2 of 3 event(s)"), "{hout}");

    // Bad flag combinations exit 2 without stdout.
    for bad_args in [
        vec!["events", "--since", "24h", "--after-ms", "1000"],
        vec!["events", "--since", "notaduration"],
        vec!["events", "--device", "Office AP"],
        vec!["events", "--band", "na"],
    ] {
        let (bcode, bout, berr) = run_inspect(&dir, &bad_args);
        assert_eq!(bcode, Some(2), "args {bad_args:?}: {berr}");
        assert!(bout.is_empty(), "args {bad_args:?}: {bout}");
    }

    fs::remove_dir_all(&dir).ok();
}
