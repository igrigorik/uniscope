//! Contract tests for the typed decode, pinned against the REAL committed
//! corpus (fixtures over intuition). Synthetic rows are labeled.
//!
//! The corpus counts asserted here are the regression guards for I2: if a
//! future decode change coalesces an absence or defaults a zero, one of these
//! goes red.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use uniscope::fields::{
    ChannelSetting, RadioStats, client_display_names, clients, controller_version,
    device_display_names, radios,
};
use uniscope::types::{Db, Dbm, Mbps, Percent};

mod common;

/// Devices of the committed corpus, by role. The corpus names no products, so
/// tests pick a device by its (synthetic) MAC.
const MESH_CHILD: &str = "02:00:00:00:07:93";
const WIRED_AP: &str = "02:00:00:00:04:a2";

fn fixture_responses() -> Map<String, Value> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut m = Map::new();
    for (endpoint, file) in [("stat_device", "raw.json"), ("stat_sta", "sta.json")] {
        let body: Value =
            serde_json::from_str(&fs::read_to_string(root.join(file)).unwrap()).unwrap();
        m.insert(endpoint.to_string(), body);
    }
    m
}

#[test]
fn absent_endpoint_decodes_to_none_not_empty() {
    // Couldn't check ≠ checked-and-found-nothing (rules 3/3a), at the decode
    // boundary: rules map this None to Indeterminate (I15).
    let empty = Map::new();
    assert!(radios(&empty).is_none());
    assert!(clients(&empty).is_none());
}

#[test]
fn corpus_yields_eight_radios_all_paired() {
    let radios = radios(&fixture_responses()).unwrap();
    assert_eq!(radios.len(), 8, "the corpus has 8 radios across 4 APs");
    for r in &radios {
        assert!(r.config.is_some(), "{:?} lost its config side", r.device);
        assert!(r.stats.is_some(), "{:?} lost its stats side", r.device);
    }
    // Join key is the device MAC: two distinct APs share the redacted NAME
    // "device-1" (Measured), and a name-keyed join would merge their radios.
    let device1_macs: std::collections::HashSet<&str> = radios
        .iter()
        .filter(|r| r.device.name.as_deref() == Some("device-1"))
        .map(|r| r.device.mac.as_str())
        .collect();
    assert_eq!(
        device1_macs.len(),
        2,
        "the name-collision pair must remain two devices"
    );
}

#[test]
fn channel_setting_preserves_the_number_vs_auto_distinction() {
    // THE highest-signal fact in the API: exactly one radio in
    // the corpus is controller-owned ("auto"), seven are pinned.
    let radios = radios(&fixture_responses()).unwrap();
    let mut pinned = Vec::new();
    let mut auto = 0;
    for r in &radios {
        match r.config.as_ref().unwrap().channel.as_ref().unwrap() {
            ChannelSetting::Pinned(c) => pinned.push(*c),
            ChannelSetting::Auto => auto += 1,
            ChannelSetting::Unrecognized(s) => panic!("unrecognized channel {s:?} in corpus"),
        }
    }
    pinned.sort_unstable();
    assert_eq!(auto, 1, "corpus has exactly one auto radio (device-6 na)");
    assert_eq!(pinned, vec![1, 6, 11, 11, 44, 149, 157]);
}

#[test]
fn min_rssi_absence_is_band_structured_and_residue_is_carried() {
    // Corpus count: min_rssi absent on all ng radios, present on all na —
    // structured absence from config history, NOT a device capability table.
    // And the values persist while min_rssi_enabled is false everywhere
    // (config residue): a rule reading the value without the flag would
    // report a kick threshold that is not in force.
    let radios = radios(&fixture_responses()).unwrap();
    for r in &radios {
        let cfg = r.config.as_ref().unwrap();
        match cfg.band.as_deref() {
            Some("ng") => assert_eq!(cfg.min_rssi, None, "ng radio grew a min_rssi"),
            Some("na") => {
                assert!(cfg.min_rssi.is_some(), "na radio lost its min_rssi residue");
                assert_eq!(cfg.min_rssi_enabled, Some(false), "corpus has none enabled");
            }
            other => panic!("unexpected band {other:?}"),
        }
    }
}

#[test]
fn measured_zero_survives_as_zero_not_absence() {
    // The `jq // 0` lesson with numbers: cu_self_rx is LEGITIMATELY zero
    // on exactly 6 of 8 radios. Zero is a measurement; None is an absence;
    // the corpus exhibits both sides of the line for tx via nonzero values.
    let radios = radios(&fixture_responses()).unwrap();
    let zeros = radios
        .iter()
        .filter(|r| r.stats.as_ref().unwrap().cu_self_rx == Some(Percent::new(0.0)))
        .count();
    assert_eq!(zeros, 6, "corpus count: cu_self_rx == Some(0.0) on 6 of 8");
    let full_triples = radios
        .iter()
        .filter(|r| {
            let s = r.stats.as_ref().unwrap();
            s.cu_total.is_some() && s.cu_self_rx.is_some() && s.cu_self_tx.is_some()
        })
        .count();
    assert_eq!(
        full_triples, 8,
        "the RF core is dense: all radios carry the triple"
    );
}

#[test]
fn airtime_not_self_derives_from_corpus_values() {
    // Hand-computed from the fixture (rule 6): device-3 ng is 40−0−3 = 37 —
    // the README's own headline number — and device-6 ng is 22−16−4 = 2.
    let radios = radios(&fixture_responses()).unwrap();
    let mut derived: Vec<f64> = radios
        .iter()
        .filter_map(|r| r.stats.as_ref().unwrap().airtime_not_self())
        .map(|p| p.value())
        .collect();
    derived.sort_by(f64::total_cmp);
    assert_eq!(derived.len(), 8, "all corpus radios derive cleanly");
    assert_eq!(derived, vec![2.0, 3.0, 7.0, 7.0, 11.0, 13.0, 23.0, 37.0]);
}

#[test]
fn impossible_arithmetic_yields_none_never_a_clamp() {
    // I6a on a SYNTHETIC row (labeled): three independently-rounded percents
    // can sum past the total; the residual is refused, not clamped to 0.
    let negative: RadioStats = stats_row(json!({
        "name": "wifi0", "radio": "ng",
        "cu_total": 10, "cu_self_rx": 8, "cu_self_tx": 5
    }));
    assert_eq!(
        negative.airtime_not_self(),
        None,
        "negative residual must refuse"
    );

    let missing_component: RadioStats = stats_row(json!({
        "name": "wifi0", "radio": "ng", "cu_total": 40, "cu_self_tx": 3
    }));
    assert_eq!(
        missing_component.airtime_not_self(),
        None,
        "absent input propagates"
    );

    let exact_zero: RadioStats = stats_row(json!({
        "name": "wifi0", "radio": "ng",
        "cu_total": 10, "cu_self_rx": 7, "cu_self_tx": 3
    }));
    assert_eq!(
        exact_zero.airtime_not_self(),
        Some(Percent::new(0.0)),
        "a true zero residual is a measurement, not an error"
    );
}

/// Decode one synthetic stats row through the real path (via a one-device
/// wrapper), so synthetic tests exercise production decode, not a test fork.
fn stats_row(row: Value) -> RadioStats {
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{"mac": "02:00:00:00:00:01", "radio_table_stats": [row]}]}),
    );
    let mut rs = radios(&responses).unwrap();
    rs.remove(0).stats.unwrap()
}

#[test]
fn unpaired_sides_survive_as_half_radios() {
    // SYNTHETIC (labeled): a config with no stats (radio down) and stats with
    // no config (schema drift) are both facts — neither side is invented.
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:02",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6}],
            "radio_table_stats": [{"name": "wifi9", "radio": "na", "channel": 44}]
        }]}),
    );
    let rs = radios(&responses).unwrap();
    assert_eq!(rs.len(), 2);
    assert!(rs[0].config.is_some() && rs[0].stats.is_none());
    assert!(rs[1].config.is_none() && rs[1].stats.is_some());
}

#[test]
fn wired_clients_lack_rf_fields_wireless_carry_them() {
    // Exactly 5 wired clients, whose RF absence is structured (is_wired),
    // not a measurement dropout.
    let clients = clients(&fixture_responses()).unwrap();
    assert_eq!(clients.len(), 71, "corpus client count");
    let wired: Vec<_> = clients
        .iter()
        .filter(|c| c.is_wired == Some(true))
        .collect();
    assert_eq!(wired.len(), 5);
    for c in &wired {
        assert_eq!(c.signal, None);
        assert_eq!(c.rssi, None);
        assert_eq!(c.tx_rate, None);
        assert_eq!(c.ap_mac, None);
    }
    let with_signal = clients.iter().filter(|c| c.signal.is_some()).count();
    assert_eq!(with_signal, 66, "every wireless client reports signal");
}

#[test]
fn units_carry_their_wire_conventions() {
    let clients = clients(&fixture_responses()).unwrap();
    // kbps→Mbps: the corpus contains the 5.5 Mbps CCK rate (Measured
    // magnitudes 5500…1080900 kbps).
    let min_tx = clients
        .iter()
        .filter_map(|c| c.tx_rate)
        .min_by(|a, b| a.value().total_cmp(&b.value()))
        .unwrap();
    assert_eq!(min_tx, Mbps::from_kbps(5500.0));
    assert_eq!(min_tx.value(), 5.5);
    // signal is negative dBm; rssi is positive dB — on the SAME client.
    let sample = clients.iter().find(|c| c.signal.is_some()).unwrap();
    assert!(sample.signal.unwrap().value() < 0.0);
    assert!(sample.rssi.unwrap().value() > 0.0);
    // assoc_time is epoch SECONDS (ten digits), typed so it cannot be read
    // as milliseconds.
    let t = sample.assoc_time.unwrap();
    assert!(
        t.0 > 1_500_000_000 && t.0 < 3_000_000_000,
        "seconds, not ms: {}",
        t.0
    );
}

#[test]
fn dbm_minus_dbm_is_db() {
    // I3's load-bearing operation: the sticky-client delta is a ratio.
    let better = Dbm::new(-45.0);
    let current = Dbm::new(-71.0);
    let delta: Db = better - current;
    assert_eq!(delta, Db::new(26.0));
    // Dbm + Dbm does not compile — enforced by the compile_fail doctest on
    // types::Dbm, which runs under `cargo test` as a doc-test.
}

#[test]
fn serde_default_is_banned_in_src_and_tests() {
    // I2: defaulting a missing MEASUREMENT to zero is the exact lie T3 exists
    // to prevent. The decode layer cannot express it (manual extraction), and
    // this scan keeps it out of every serde-deriving struct too.
    //
    // Narrow, deliberate escape: user CONFIG deserialization is not
    // measurement — "the operator listed no telemetry patterns" is honestly an
    // empty vec, and there is no absent-vs-zero fact to destroy. So a
    // `serde(default...)` line is permitted IFF it carries the marker
    // `CONFIG-DEFAULT-OK` ON THAT LINE. Not in the comment above it: a marked
    // block would leak permission to a following unrelated default. The
    // scanner enforces that no default is SILENT; whether a given exemption is
    // legitimate is a human judgment, not something this scanner can decide.
    for root in ["src", "tests"] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(root);
        let violations = scan_for_serde_default(&dir);
        assert!(
            violations.is_empty(),
            "unmarked serde default attribute reached {root}/: {violations:?}"
        );
    }
}

#[test]
fn serde_default_scanner_detects_planted_violations_in_known_spellings() {
    // 2a: a probe that cannot fail has not been run — and a control that
    // plants only the easy spelling certifies a narrower probe than claimed.
    // Four spellings: bare, pathed, trailing-attrs, and NON-LEADING (an
    // attribute list is order-insensitive, so `rename, default` is legal and
    // a leading-prefix needle misses it).
    let dir = scratch_dir("serdedefault");
    fs::write(
        dir.join("bare.rs"),
        format!("struct S {{ #[{}({})] cu_total: f64 }}", "serde", "default"),
    )
    .unwrap();
    fs::write(
        dir.join("pathed.rs"),
        format!(
            "struct S {{ #[{}({} = \"zero\")] cu: f64 }}",
            "serde", "default"
        ),
    )
    .unwrap();
    fs::write(
        dir.join("trailing.rs"),
        format!(
            "struct S {{ #[{}({}, rename = \"cu\")] cu: f64 }}",
            "serde", "default"
        ),
    )
    .unwrap();
    fs::write(
        dir.join("nonleading.rs"),
        format!(
            "struct S {{ #[{}(rename = \"cu\", {})] cu: f64 }}",
            "serde", "default"
        ),
    )
    .unwrap();
    let violations = scan_for_serde_default(&dir);
    fs::remove_dir_all(&dir).ok();
    assert_eq!(
        violations.len(),
        4,
        "control failed: all four spellings must be seen, got {violations:?}"
    );
}

#[test]
fn serde_default_marker_permits_config_defaults_only_when_written_down() {
    // The escape hatch must WORK (marked line passes) and must be NARROW.
    // Both directions, because an escape hatch nobody verified is a hole.
    let dir = scratch_dir("serdemarker");
    fs::write(
        dir.join("marked_same_line.rs"),
        format!(
            "struct S {{ #[{}({})] telemetry: Vec<String> }} // CONFIG-DEFAULT-OK: user config",
            "serde", "default"
        ),
    )
    .unwrap();
    assert!(
        scan_for_serde_default(&dir).is_empty(),
        "marker did not permit a written-down config default"
    );

    // A legitimate marked comment block followed by an UNRELATED measurement
    // default must be refused. A "marker anywhere in the block above" rule
    // would turn one justified exemption into a licence for its neighbours.
    fs::write(
        dir.join("marker_above_unrelated_default.rs"),
        format!(
            "// CONFIG-DEFAULT-OK: user config, not a measurement\n// (a real, multi-line justification)\nstruct S {{ #[{}({})] cu_total: f64 }}",
            "serde", "default"
        ),
    )
    .unwrap();
    // ...and the plain unmarked case, so the count below is unambiguous.
    fs::write(
        dir.join("unmarked.rs"),
        format!(
            "struct S {{ #[{}({})] cu_self_rx: f64 }}",
            "serde", "default"
        ),
    )
    .unwrap();
    let violations = scan_for_serde_default(&dir);
    fs::remove_dir_all(&dir).ok();
    assert_eq!(
        violations.len(),
        2,
        "a marker must apply only to the line it sits on: {violations:?}"
    );
}

fn scratch_dir(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

/// Flag every `serde(default...)` that is not explicitly justified on its own
/// line.
///
/// KNOWN RESIDUAL EVASIONS, documented rather than hidden:
///   1. A multi-line attribute splits the conjunction across lines — the
///      opener on one line and the banned token on the next — and passes.
///   2. The same token nested inside a `cfg_attr` wrapper passes.
///   3. A CONTAINER-level attribute (on the struct rather than the field)
///      carries one marker but covers every field. None exists in this tree
///      today; the scanner cannot bound its blast radius, so a reader must.
///
/// Each is a line-oriented scanner's limit, not a claim of completeness. A
/// syn-based check would close all three and costs a parser dependency; the
/// tradeoff is recorded here so the next person chooses deliberately.
fn scan_for_serde_default(dir: &Path) -> Vec<String> {
    let attr_open = format!("#[{}(", "serde");
    let token = concat!("def", "ault"); // split so this file cannot trip itself
    let marker = concat!("CONFIG-DEFAULT", "-OK");
    let mut violations = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = fs::read_to_string(&path).unwrap();
                for (i, line) in text.lines().enumerate() {
                    // The marker must be on the ATTRIBUTE LINE. Honouring the
                    // contiguous comment block above would let any nearby marked
                    // comment leak permission to a following unrelated default.
                    // The prose reason can still live above; only the token has to
                    // sit where it applies.
                    if line.contains(&attr_open) && line.contains(token) && !line.contains(marker) {
                        violations.push(format!("{}:{}", path.to_string_lossy(), i + 1));
                    }
                }
            }
        }
    }
    violations
}

#[test]
fn l1_mac_fields_and_display_names_normalize_mac_spellings() {
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({
            "data": [
                {
                    "mac": "AA-BB-CC-DD-EE-FF",
                    "name": "Office AP",
                    "radio_table": [{"name": "wifi0", "radio": "na", "channel": 44}]
                },
                {
                    "mac": "11:22:33:44:55:66",
                    "name": ""
                }
            ]
        }),
    );
    responses.insert(
        "stat_sta".to_string(),
        json!({
            "data": [
                {
                    "mac": "DE-AD-BE-EF-00-01",
                    "ap_mac": "AA-BB-CC-DD-EE-FF",
                    "name": "Work Laptop",
                    "hostname": "laptop-dhcp"
                },
                {
                    "mac": "DE:AD:BE:EF:00:02",
                    "ap_mac": "AABBCCDDEEFF",
                    "name": "?",
                    "hostname": "sensor-1"
                },
                {
                    "mac": "DEADBEEF0003",
                    "hostname": "?"
                }
            ]
        }),
    );

    let decoded_radios = radios(&responses).unwrap();
    assert_eq!(decoded_radios.len(), 1);
    assert_eq!(decoded_radios[0].device.mac, "aa:bb:cc:dd:ee:ff");

    let decoded_clients = clients(&responses).unwrap();
    assert_eq!(decoded_clients.len(), 3);
    assert_eq!(decoded_clients[0].mac.as_deref(), Some("de:ad:be:ef:00:01"));
    assert_eq!(
        decoded_clients[0].ap_mac.as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        decoded_clients[1].ap_mac.as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(decoded_clients[2].mac.as_deref(), Some("de:ad:be:ef:00:03"));

    let dev_names = device_display_names(&responses);
    assert_eq!(
        dev_names.get("aa:bb:cc:dd:ee:ff").map(String::as_str),
        Some("Office AP")
    );
    assert!(
        !dev_names.contains_key("11:22:33:44:55:66"),
        "empty device name must not be emitted"
    );

    let sta_names = client_display_names(&responses);
    assert_eq!(
        sta_names.get("de:ad:be:ef:00:01").map(String::as_str),
        Some("Work Laptop")
    );
    assert_eq!(
        sta_names.get("de:ad:be:ef:00:02").map(String::as_str),
        Some("sensor-1"),
        "placeholder '?' in name should fall through to hostname"
    );
    assert!(
        !sta_names.contains_key("de:ad:be:ef:00:03"),
        "placeholder '?' hostname must be skipped"
    );
}

#[test]
fn controller_version_decodes_sysinfo_honestly() {
    // Absent surface -> None.
    assert_eq!(controller_version(&Map::new()), None);

    // Empty data array -> None.
    let mut empty_data = Map::new();
    empty_data.insert("stat_sysinfo".to_string(), json!({ "data": [] }));
    assert_eq!(controller_version(&empty_data), None);

    // Empty version string -> None.
    let mut empty_ver = Map::new();
    empty_ver.insert(
        "stat_sysinfo".to_string(),
        json!({ "data": [{ "version": "" }] }),
    );
    assert_eq!(controller_version(&empty_ver), None);

    // Valid version string -> Some.
    let mut ok = Map::new();
    ok.insert(
        "stat_sysinfo".to_string(),
        json!({ "data": [{ "version": "10.6.101" }] }),
    );
    assert_eq!(controller_version(&ok).as_deref(), Some("10.6.101"));
}

#[test]
fn devices_decodes_uplink_uptime_and_port_table_from_corpus() {
    assert_eq!(uniscope::fields::devices(&Map::new()), None);

    let responses = fixture_responses();
    let devs = uniscope::fields::devices(&responses).expect("stat_device present");
    assert_eq!(devs.len(), 7, "corpus holds 7 devices");

    // The wireless mesh child has a wireless uplink and no wired speeds.
    let mesh = devs
        .iter()
        .find(|d| d.mac == "02:00:00:00:07:93")
        .expect("mesh child present");
    // The corpus carries model labels, not product names.
    assert_eq!(mesh.model.as_deref(), Some("model-14"));
    assert_eq!(mesh.device_type.as_deref(), Some("uap"));
    assert_eq!(mesh.state, Some(1));
    assert_eq!(mesh.uplink_type.as_deref(), Some("wireless"));
    assert_eq!(mesh.uplink_up, Some(true));
    assert_eq!(mesh.uplink_speed_mbps, None);
    assert_eq!(mesh.uplink_max_speed_mbps, None);
    assert!(mesh.uptime_secs.is_some());

    // All 6 wired devices carry state == 1, uplink.up == true, speed == 1000, and max_speed == 1000.
    let wired: Vec<_> = devs
        .iter()
        .filter(|d| d.uplink_type.as_deref() == Some("wire"))
        .collect();
    assert_eq!(wired.len(), 6);
    for d in wired {
        assert_eq!(d.state, Some(1), "{}", d.mac);
        assert_eq!(d.uplink_up, Some(true), "{}", d.mac);
        assert_eq!(d.uplink_speed_mbps, Some(1000), "{}", d.mac);
        assert_eq!(d.uplink_max_speed_mbps, Some(1000), "{}", d.mac);
        assert!(d.uptime_secs.is_some(), "{}", d.mac);
    }

    // The gateway's down port reports speed: 10 while an access point's reports speed: 0 —
    // both survive verbatim with `up: Some(false)`.
    let gateway = devs
        .iter()
        .find(|d| d.mac == "02:00:00:00:03:c2")
        .expect("gateway present");
    let gateway_p2 = gateway
        .ports
        .iter()
        .flatten()
        .find(|p| p.port_idx == Some(2))
        .expect("gateway port 2");
    assert_eq!(gateway_p2.up, Some(false));
    assert_eq!(gateway_p2.speed_mbps, Some(10));

    let ap = devs
        .iter()
        .find(|d| d.mac == "02:00:00:00:06:e9")
        .expect("access point present");
    let ap_p1 = ap
        .ports
        .iter()
        .flatten()
        .find(|p| p.port_idx == Some(1))
        .expect("access point port 1");
    assert_eq!(ap_p1.up, Some(false));
    assert_eq!(ap_p1.speed_mbps, Some(0));
}

#[test]
fn vaps_decodes_corpus_anomalies_sentinel_and_negative_dns_latency() {
    assert_eq!(uniscope::fields::vaps(&Map::new()), None);

    let responses = fixture_responses();
    let vaps = uniscope::fields::vaps(&responses).expect("stat_device present");
    assert_eq!(vaps.len(), 8, "corpus has 8 VAP rows across 4 APs");

    // every corpus VAP carries a present, unique BSSID.
    assert!(
        vaps.iter().all(|v| v.bssid.is_some()),
        "all 8 corpus VAPs must decode bssid"
    );
    let unique_bssids: std::collections::BTreeSet<&str> =
        vaps.iter().filter_map(|v| v.bssid.as_deref()).collect();
    assert_eq!(
        unique_bssids.len(),
        8,
        "all 8 corpus VAP BSSIDs must be unique"
    );

    // The mesh child's wifi1 (num_sta == 0): empty-VAP all-1s anomalies sentinel,
    // dns_avg_latency == -1 -> None, wifi_tx_latency_mov absent -> None.
    let mesh_wifi1 = vaps
        .iter()
        .find(|v| v.device.mac == MESH_CHILD && v.radio_name.as_deref() == Some("wifi1"))
        .expect("mesh child wifi1 present");
    assert_eq!(mesh_wifi1.num_sta, Some(0));
    assert_eq!(
        mesh_wifi1
            .anomalies_bar_chart
            .as_ref()
            .expect("anomalies_bar_chart present")
            .len(),
        16
    );
    assert!(mesh_wifi1.anomalies_is_empty_vap_sentinel());
    assert_eq!(mesh_wifi1.dns_avg_latency_ms, None);
    assert_eq!(mesh_wifi1.tx_latency, None);

    // None of the other 7 VAPs trigger the empty-VAP sentinel.
    assert_eq!(
        vaps.iter()
            .filter(|v| v.anomalies_is_empty_vap_sentinel())
            .count(),
        1
    );

    // The mesh child's wifi0: dns_avg_latency == -1 -> None; wifi_tx_latency_mov raw untyped counters.
    let mesh_wifi0 = vaps
        .iter()
        .find(|v| v.device.mac == MESH_CHILD && v.radio_name.as_deref() == Some("wifi0"))
        .expect("mesh child wifi0 present");
    assert_eq!(mesh_wifi0.dns_avg_latency_ms, None);
    let u7_tx = mesh_wifi0
        .tx_latency
        .as_ref()
        .expect("mesh child wifi0 carries wifi_tx_latency_mov");
    assert_eq!(u7_tx.avg, Some(927));
    assert_eq!(u7_tx.min, Some(315));
    assert_eq!(u7_tx.max, Some(5068));

    // A wired access point's wifi1: dns_avg_latency == 4, tx_latency present, reasons_bar_chart["wifi_retries"] == 1.
    let wired_wifi1 = vaps
        .iter()
        .find(|v| v.device.mac == WIRED_AP && v.radio_name.as_deref() == Some("wifi1"))
        .expect("wired access point wifi1 present");
    assert_eq!(wired_wifi1.dns_avg_latency_ms, Some(4));
    assert!(wired_wifi1.tx_latency.is_some());
    assert_eq!(
        wired_wifi1
            .reasons_bar_chart
            .as_ref()
            .expect("reasons_bar_chart present")
            .get("wifi_retries"),
        Some(&1)
    );

    // The same access point's wifi0: negative sentinel dns_avg_latency == -1 decodes to None.
    let wired_wifi0 = vaps
        .iter()
        .find(|v| v.device.mac == WIRED_AP && v.radio_name.as_deref() == Some("wifi0"))
        .expect("wired access point wifi0 present");
    assert_eq!(wired_wifi0.dns_avg_latency_ms, None);

    // Absent/null chart -> None, empty `{}` -> Some({}),
    // and single-key `{"high_wifi_retries": 1}` with `num_sta: 0` is NOT a sentinel.
    let mut synth = Map::new();
    synth.insert(
        "stat_device".to_string(),
        serde_json::json!({"data": [{
            "mac": "02:00:00:00:aa:bb",
            "vap_table": [
                {
                    "bssid": "02:00:00:00:aa:b1",
                    "num_sta": 0,
                    "reasons_bar_chart": null,
                    "anomalies_bar_chart": {"high_wifi_retries": 1}
                },
                {
                    "bssid": "02:00:00:00:aa:b2",
                    "num_sta": 0,
                    "reasons_bar_chart": {},
                    "anomalies_bar_chart": {"high_wifi_retries": 1, "weak_signal": 1}
                }
            ]
        }]}),
    );
    let synth_vaps = uniscope::fields::vaps(&synth).expect("stat_device present");
    assert_eq!(synth_vaps.len(), 2);
    assert_eq!(synth_vaps[0].reasons_bar_chart, None);
    assert!(
        !synth_vaps[0].anomalies_is_empty_vap_sentinel(),
        "single-key anomalies_bar_chart must NOT trigger empty-VAP sentinel"
    );
    assert_eq!(
        synth_vaps[1].reasons_bar_chart,
        Some(std::collections::BTreeMap::new()),
        "empty object decodes to Some({{}}), distinct from absent/null None"
    );
    assert!(
        synth_vaps[1].anomalies_is_empty_vap_sentinel(),
        ">= 2 all-1s keys with num_sta == 0 triggers empty-VAP sentinel"
    );
}

#[test]
fn neighbor_wlan_and_health_decoders_pin_against_the_corpus() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut responses = fixture_responses();
    for (endpoint, file) in [
        ("stat_rogueap", "rogue.json"),
        ("rest_wlanconf", "wlan.json"),
        ("stat_health", "health.json"),
    ] {
        let body: Value =
            serde_json::from_str(&fs::read_to_string(root.join(file)).unwrap()).unwrap();
        responses.insert(endpoint.to_string(), body);
    }

    // Absent surfaces decode to None (rules 3/3a).
    let empty = Map::new();
    assert!(uniscope::fields::neighbors(&empty).is_none());
    assert!(uniscope::fields::wlans(&empty).is_none());
    assert!(uniscope::fields::health(&empty).is_none());

    // 1. stat_rogueap -> neighbors(): 294 rows, snr is Db (positive), signal is Dbm (negative).
    let nbs = uniscope::fields::neighbors(&responses).expect("stat_rogueap present");
    assert_eq!(nbs.len(), 294, "rogue.json has 294 neighbor sightings");
    let first = &nbs[0];
    assert_eq!(first.ap_mac, "02:00:00:00:04:a2");
    assert_eq!(first.bssid.as_deref(), Some("02:00:00:00:61:09"));
    assert_eq!(first.band.as_deref(), Some("ng"));
    assert_eq!(first.channel, Some(11));
    assert_eq!(first.width_mhz, Some(20));
    assert_eq!(first.signal, Some(Dbm::new(-84.0)));
    assert_eq!(first.noise, Some(Dbm::new(-96.0)));
    let snr: Option<Db> = first.snr;
    assert_eq!(snr, Some(Db::new(12.0)));
    assert_eq!(first.last_seen_secs, Some(1_787_416_279));
    // Every row in the committed rogue.json fixture carries last_seen (even when
    // vendor `age` is frozen at report_time - last_seen <= 29s).
    assert!(nbs.iter().all(|n| n.last_seen_secs.is_some()));

    // neighbor_seen_ago_secs: boundaries, NTP skew tolerance, clockless, behind-clock, overflow.
    assert_eq!(
        uniscope::fields::neighbor_seen_ago_secs(Some(1_000), Some(1_000_000)),
        Some(0)
    );
    assert_eq!(
        uniscope::fields::neighbor_seen_ago_secs(Some(1_000), Some(1_300_000)),
        Some(300)
    );
    assert_eq!(
        uniscope::fields::neighbor_seen_ago_secs(Some(1_000), Some(1_301_000)),
        Some(301)
    );
    // Minor forward NTP skew (<= 5s) resolves to 0s; larger skew fails closed to None (I6a).
    assert_eq!(
        uniscope::fields::neighbor_seen_ago_secs(Some(1_005), Some(1_000_000)),
        Some(0)
    );
    assert_eq!(
        uniscope::fields::neighbor_seen_ago_secs(Some(1_006), Some(1_000_000)),
        None
    );
    assert_eq!(
        uniscope::fields::neighbor_seen_ago_secs(None, Some(1_000_000)),
        None
    );
    assert_eq!(
        uniscope::fields::neighbor_seen_ago_secs(Some(1_000), None),
        None
    );
    assert_eq!(
        uniscope::fields::neighbor_seen_ago_secs(Some(u64::MAX), Some(1_000_000)),
        None
    );

    // 2. rest_wlanconf -> wlans(): secret-free projection never exposes x_passphrase.
    let wlan_rows = uniscope::fields::wlans(&responses).expect("rest_wlanconf present");
    assert_eq!(wlan_rows.len(), 1);
    let w = &wlan_rows[0];
    assert_eq!(w.name.as_deref(), Some("ssid-2"));
    assert_eq!(w.enabled, Some(true));
    assert_eq!(w.wlan_band.as_deref(), Some("both"));
    assert_eq!(
        w.wlan_bands.as_deref(),
        Some(&["2g".to_string(), "5g".to_string()][..])
    );
    assert_eq!(w.dtim_ng, Some(1));
    assert_eq!(w.dtim_na, Some(3));
    assert_eq!(w.bss_transition, Some(true));
    assert_eq!(w.rrm_enabled, Some(false));
    assert_eq!(w.fast_roaming_enabled, Some(true));
    assert_eq!(w.pmf_mode.as_deref(), Some("disabled"));
    assert_eq!(w.wpa_mode.as_deref(), Some("wpa2"));

    // Synthetic control: even when a real-looking secret is in x_passphrase / x_iapp_key,
    // WlanConfig never stores or prints it (Rule 6a).
    let mut secret_map = Map::new();
    secret_map.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [{
            "_id": "w1",
            "name": "corp",
            "x_passphrase": "TOP_SECRET_PASSPHRASE_999",
            "x_iapp_key": "TOP_SECRET_IAPP_KEY_888",
            "private_preshared_keys": [{"password": "TOP_SECRET_PPSK_777"}]
        }]}),
    );
    let secret_wlans = uniscope::fields::wlans(&secret_map).unwrap();
    let dbg = format!("{secret_wlans:?}");
    assert!(!dbg.contains("TOP_SECRET_PASSPHRASE_999"));
    assert!(!dbg.contains("TOP_SECRET_IAPP_KEY_888"));
    assert!(!dbg.contains("TOP_SECRET_PPSK_777"));

    // 3. stat_health -> health(): decodes health.json array shape with extra fallback.
    let h = uniscope::fields::health(&responses).expect("stat_health present");
    assert_eq!(h.wan_status.as_deref(), Some("ok"));
    assert_eq!(h.wan_availability_pct, Some(Percent::new(100.0)));
    assert_eq!(h.wan_latency_avg_ms, Some(1.0));
    assert_eq!(h.wan_time_period_secs, Some(86400));
    assert_eq!(h.wan_monitors.len(), 3);
    assert_eq!(h.wan_monitors[0].target.as_deref(), Some("ping.ui.com"));
    assert_eq!(h.wan_monitors[1].target.as_deref(), Some("1.1.1.1"));
    assert_eq!(h.wan_monitors[2].target.as_deref(), Some("8.8.8.8"));
    assert_eq!(h.www_status.as_deref(), Some("ok"));
    assert_eq!(h.www_latency_ms, Some(1.0));
    assert_eq!(h.wlan_status.as_deref(), Some("ok"));
    assert_eq!(h.lan_status.as_deref(), Some("ok"));

    // 4. DeviceHealth.uplink_rssi_db (Db, not Dbm) and PortLink.stp_state_changes.
    let devs = uniscope::fields::devices(&responses).expect("stat_device present");
    let mesh = devs
        .iter()
        .find(|d| d.mac == "02:00:00:00:07:93")
        .expect("mesh child present");
    let uplink_rssi: Option<Db> = mesh.uplink_rssi_db;
    assert_eq!(uplink_rssi, Some(Db::new(28.0)));

    let sw = devs
        .iter()
        .find(|d| d.mac == "02:00:00:00:05:3e")
        .expect("switch present");
    let sw_ports = sw.ports.as_ref().expect("switch reports a port_table");
    assert_eq!(sw_ports[0].stp_state_changes, Some(7));
    assert_eq!(sw_ports[1].stp_state_changes, Some(3));

    // STP change counts are a total only when every spanning-tree instance
    // contributed. A partial sum that later becomes complete would read as
    // transitions that never happened, so any gap makes the total unknown.
    let mut mst_map = Map::new();
    mst_map.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:aa:01",
                "port_table": [
                    {"port_idx": 1, "stp_state_change_count": [
                        {"change_count": 4, "mst": 0},
                        {"change_count": 9, "mst": 1}
                    ]},
                    {"port_idx": 2, "stp_state_change_count": []},
                    {"port_idx": 3, "stp_state_change_count": [
                        {"change_count": 10, "mst": 0},
                        {"change_count": null, "mst": 1}
                    ]},
                    {"port_idx": 4, "stp_state_change_count": [
                        {"change_count": 10, "mst": 0},
                        {"mst": 1}
                    ]},
                    {"port_idx": 5, "stp_state_change_count": [
                        {"change_count": u64::MAX, "mst": 0},
                        {"change_count": 1, "mst": 1}
                    ]},
                    {"port_idx": 6, "stp_state_change_count": [{"change_count": 0, "mst": 0}]},
                    {"port_idx": 7}
                ]
            },
            // `port_table` present and empty, and absent altogether, are two
            // different observations (the corpus has access points with `[]`).
            {"mac": "02:00:00:00:aa:02", "port_table": []},
            {"mac": "02:00:00:00:aa:03"},
            {"mac": "02:00:00:00:aa:04", "port_table": null}
        ]}),
    );
    let mst_devs = uniscope::fields::devices(&mst_map).unwrap();
    let stp: Vec<Option<u64>> = mst_devs[0]
        .ports
        .as_ref()
        .unwrap()
        .iter()
        .map(|p| p.stp_state_changes)
        .collect();
    assert_eq!(
        stp,
        [Some(13), None, None, None, None, Some(0), None],
        "complete, empty, null entry, missing entry, overflow, single zero, key absent"
    );
    assert_eq!(mst_devs[1].ports.as_deref(), Some(&[][..]));
    assert!(
        mst_devs[2].ports.is_none(),
        "absent port_table decoded as a value"
    );
    assert!(
        mst_devs[3].ports.is_none(),
        "null port_table decoded as a value"
    );

    // The corpus itself exhibits the empty-table state.
    let empty_tables = devs
        .iter()
        .filter(|d| d.ports.as_ref().is_some_and(Vec::is_empty))
        .count();
    assert_eq!(empty_tables, 2, "fixture APs with `port_table: []`");
    assert!(devs.iter().all(|d| d.ports.is_some()));

    // 5. Extended ClientRf fields from sta.json.
    let sta_rows = clients(&responses).expect("stat_sta present");
    let c = sta_rows
        .iter()
        .find(|c| c.mac.as_deref() == Some("02:00:00:00:55:73"))
        .expect("client 02:00:00:00:55:73 present");
    assert_eq!(c.nss, Some(1));
    assert_eq!(c.wifi_tx_retries_pct, Some(Percent::new(35.6)));
    assert_eq!(c.roam_count, Some(1));
    assert_eq!(c.powersave_enabled, Some(true));
}

#[test]
fn channel_freq_ranges_and_spectral_overlap_cover_2g_5g_6g() {
    use uniscope::fields::{channel_freq_range_mhz, ranges_overlap};

    // 5 GHz: ch 36@80 (5170..5250) overlaps ch 44@40 (5210..5250) and NOT ch 52@80 (5250..5330).
    let ch36_80 = channel_freq_range_mhz(Some("na"), 36, 80).unwrap();
    let ch44_40 = channel_freq_range_mhz(Some("na"), 44, 40).unwrap();
    let ch52_80 = channel_freq_range_mhz(Some("na"), 52, 80).unwrap();
    assert_eq!(ch36_80, (5170, 5250));
    assert_eq!(ch44_40, (5210, 5250));
    assert_eq!(ch52_80, (5250, 5330));
    assert!(ranges_overlap(ch36_80, ch44_40));
    assert!(
        !ranges_overlap(ch36_80, ch52_80),
        "adjacent blocks sharing only edge 5250 MHz must not overlap"
    );

    // 2.4 GHz: ch 1@20 (2402..2422) does NOT overlap ch 6@20 (2427..2447);
    // ch 1@40 (2402..2442) DOES overlap ch 6@20 (2427..2447).
    let ch1_20 = channel_freq_range_mhz(Some("ng"), 1, 20).unwrap();
    let ch6_20 = channel_freq_range_mhz(Some("ng"), 6, 20).unwrap();
    let ch1_40 = channel_freq_range_mhz(Some("ng"), 1, 40).unwrap();
    assert_eq!(ch1_20, (2402, 2422));
    assert_eq!(ch6_20, (2427, 2447));
    assert_eq!(ch1_40, (2402, 2442));
    assert!(!ranges_overlap(ch1_20, ch6_20));
    assert!(ranges_overlap(ch1_40, ch6_20));

    // 6 GHz: ch 1@80 (5945..6025) overlaps ch 5@20 (5965..5985) and NOT ch 17@80 (6025..6105).
    let g6_ch1_80 = channel_freq_range_mhz(Some("6e"), 1, 80).unwrap();
    let g6_ch5_20 = channel_freq_range_mhz(Some("6e"), 5, 20).unwrap();
    let g6_ch17_80 = channel_freq_range_mhz(Some("6e"), 17, 80).unwrap();
    assert_eq!(g6_ch1_80, (5945, 6025));
    assert_eq!(g6_ch5_20, (5965, 5985));
    assert_eq!(g6_ch17_80, (6025, 6105));
    assert!(ranges_overlap(g6_ch1_80, g6_ch5_20));
    assert!(!ranges_overlap(g6_ch1_80, g6_ch17_80));

    // Invalid inputs return None rather than fabricating a range (at ALL widths).
    assert_eq!(channel_freq_range_mhz(Some("na"), 37, 20), None);
    assert_eq!(channel_freq_range_mhz(Some("na"), 37, 40), None);
    assert_eq!(channel_freq_range_mhz(Some("na"), 38, 80), None);
    assert_eq!(channel_freq_range_mhz(Some("na"), 50, 160), None);
    assert_eq!(channel_freq_range_mhz(Some("ng"), 1, 80), None);
    assert_eq!(channel_freq_range_mhz(Some("6e"), 3, 20), None);
    assert_eq!(channel_freq_range_mhz(Some("unknown"), 36, 20), None);
}

#[test]
fn a_channel_range_is_a_legal_channelization_or_nothing() {
    use uniscope::fields::{channel_freq_range_mhz as range, channel_freq_range_mhz_resolved};
    let resolved = |band, ch, bw, cf| channel_freq_range_mhz_resolved(band, ch, bw, cf, None);

    // A channel number does not name a band: 1 and 149 exist at 6 GHz too.
    // Without a band, only a centre frequency can place the channel.
    assert_eq!(range(None, 1, 20), None);
    assert_eq!(range(None, 149, 20), None);
    assert_eq!(resolved(None, 1, 20, Some(2412)), Some((2402, 2422)));
    assert_eq!(resolved(None, 1, 20, Some(5955)), Some((5945, 5965)));
    assert_eq!(resolved(None, 149, 20, Some(5745)), Some((5735, 5755)));
    assert_eq!(resolved(None, 149, 20, Some(6695)), Some((6685, 6705)));
    assert_eq!(resolved(None, 1, 20, Some(900)), None);

    // A centre frequency that is not the centre of a legal channelization for
    // this channel and width is a contradiction, and is refused.
    for (band, ch, bw, cf) in [
        ("ng", 14, 40, 2484), // channel 14 is 20 MHz only
        ("ng", 6, 40, 2437),  // a 40 MHz channel is never centred on its primary
        ("ng", 6, 20, 2462),  // the centre of channel 11
        ("ng", 12, 40, 2477), // the secondary channel would be 16
        ("na", 36, 80, 5999), // outside the band
        ("na", 36, 80, 5290), // the centre of the next block
        ("6e", 1, 320, 5955), // would extend below the band
    ] {
        assert_eq!(
            resolved(Some(band), ch, bw, Some(cf)),
            None,
            "{band} ch {ch} @ {bw} MHz with centre {cf}"
        );
    }
    // A centre near the top of `u32` must not wrap into a match: doubling
    // 2_147_486_085 overflows to 4874, which is 2427 + 2447.
    for cf in [2_147_486_085, u32::MAX, u32::MAX / 2 + 1, 0] {
        assert_eq!(resolved(Some("ng"), 6, 20, Some(cf)), None, "centre {cf}");
        assert_eq!(resolved(None, 6, 20, Some(cf)), None, "centre {cf}");
    }
    // Controls: the same channels with a centre that fits.
    assert_eq!(resolved(Some("ng"), 14, 20, Some(2484)), Some((2474, 2494)));
    assert_eq!(resolved(Some("ng"), 6, 40, Some(2427)), Some((2407, 2447)));
    assert_eq!(resolved(Some("ng"), 12, 40, Some(2457)), Some((2437, 2477)));
    assert_eq!(resolved(Some("na"), 36, 80, Some(5210)), Some((5170, 5250)));
    assert_eq!(resolved(Some("na"), 48, 80, Some(5210)), Some((5170, 5250)));
    assert_eq!(
        resolved(Some("na"), 36, 160, Some(5250)),
        Some((5170, 5330))
    );
    assert_eq!(resolved(Some("6e"), 1, 320, Some(6105)), Some((5945, 6265)));

    // 2.4 GHz at 40 MHz: one legal side at the band edges, two in the middle.
    assert_eq!(range(Some("ng"), 1, 40), Some((2402, 2442)));
    assert_eq!(range(Some("ng"), 13, 40), Some((2442, 2482)));
    assert_eq!(range(Some("ng"), 5, 40), None);
    assert_eq!(range(Some("ng"), 9, 40), None);
    assert_eq!(range(Some("ng"), 14, 20), Some((2474, 2494)));
    // `extchannel` cannot select a side that does not exist.
    assert_eq!(
        channel_freq_range_mhz_resolved(Some("ng"), 12, 40, None, Some(1)),
        None
    );

    // 6 GHz: channel 2 is a 20 MHz channel below the main raster; the last
    // channels of the band have no wider channel to belong to.
    assert_eq!(range(Some("6e"), 2, 20), Some((5925, 5945)));
    assert_eq!(resolved(Some("6e"), 2, 20, Some(5935)), Some((5925, 5945)));
    assert_eq!(range(Some("6e"), 2, 40), None);
    assert_eq!(range(Some("6e"), 233, 20), Some((7105, 7125)));
    assert_eq!(range(Some("6e"), 233, 40), None);
    assert_eq!(range(Some("6e"), 229, 40), Some((7065, 7105)));
    assert_eq!(range(Some("6e"), 225, 80), None);
    assert_eq!(range(Some("6e"), 221, 80), Some((6985, 7065)));
    assert_eq!(range(Some("6e"), 221, 160), Some((6905, 7065)));
    // 320 MHz: a primary in one plan only resolves; one in both does not.
    assert_eq!(range(Some("6e"), 1, 320), Some((5945, 6265)));
    assert_eq!(range(Some("6e"), 37, 320), None);
    assert_eq!(
        resolved(Some("6e"), 37, 320, Some(6265)),
        Some((6105, 6425))
    );
    assert_eq!(range(Some("6e"), 193, 320), Some((6745, 7065)));
    assert_eq!(range(Some("6e"), 225, 320), None);

    // 5 GHz channels that are easy to lose from a table: 144 bonds at 40 and
    // 80 MHz but belongs to no 160 MHz channel, and 165..=177 bond all the
    // way up.
    assert_eq!(range(Some("na"), 144, 20), Some((5710, 5730)));
    assert_eq!(range(Some("na"), 144, 40), Some((5690, 5730)));
    assert_eq!(range(Some("na"), 144, 80), Some((5650, 5730)));
    assert_eq!(range(Some("na"), 144, 160), None);
    assert_eq!(range(Some("na"), 132, 160), None);
    assert_eq!(range(Some("na"), 165, 20), Some((5815, 5835)));
    assert_eq!(range(Some("na"), 165, 40), Some((5815, 5855)));
    assert_eq!(range(Some("na"), 165, 80), Some((5815, 5895)));
    assert_eq!(range(Some("na"), 165, 160), Some((5735, 5895)));
    assert_eq!(range(Some("na"), 149, 160), Some((5735, 5895)));
    assert_eq!(range(Some("na"), 177, 20), Some((5875, 5895)));
    assert_eq!(range(Some("na"), 177, 40), Some((5855, 5895)));
    assert_eq!(range(Some("na"), 64, 160), Some((5170, 5330)));
    assert_eq!(range(Some("na"), 128, 160), Some((5490, 5650)));
    assert_eq!(range(Some("na"), 68, 20), None);
    assert_eq!(range(Some("na"), 181, 20), None);

    // How many primary channels resolve at each width, counted independently
    // of the table: a channel missing from it changes a number here.
    let resolvable = |band: &str, bw: u32| {
        (0..=300u32)
            .filter(|&ch| {
                [None, Some(1), Some(-1)].into_iter().any(|ext| {
                    channel_freq_range_mhz_resolved(Some(band), ch, bw, None, ext).is_some()
                })
            })
            .count()
    };
    for (band, expected) in [
        // 1..=14 at 20 MHz; 1..=13 at 40 MHz once `extchannel` picks a side.
        ("ng", [14, 13, 0, 0, 0]),
        // 28 channels; all in a 40 MHz pair; all in an 80 MHz block; 144 and
        // the three below it (132, 136, 140) have no 160 MHz block.
        ("na", [28, 28, 28, 24, 0]),
        // 59 on the raster plus channel 2; 58, 56, 56 and 48 of them bond.
        // At 320 MHz only primaries in one plan resolve without a centre:
        // the first eight and the last eight of the 48.
        ("6e", [60, 58, 56, 56, 16]),
    ] {
        for (bw, want) in [20u32, 40, 80, 160, 320].into_iter().zip(expected) {
            assert_eq!(resolvable(band, bw), want, "{band} @ {bw} MHz");
        }
    }

    // Every range returned contains its primary 20 MHz channel, has exactly
    // the width asked for, and stays inside its band.
    for (band, channels, band_lo, band_hi) in [
        ("ng", 1..=14u32, 2400, 2495),
        ("na", 36..=177, 5170, 5895),
        ("6e", 1..=233, 5925, 7125),
    ] {
        for ch in channels {
            let Some((p_lo, p_hi)) = range(Some(band), ch, 20) else {
                continue;
            };
            for bw in [20u32, 40, 80, 160, 320] {
                for ext in [None, Some(1), Some(-1)] {
                    let Some((lo, hi)) =
                        channel_freq_range_mhz_resolved(Some(band), ch, bw, None, ext)
                    else {
                        continue;
                    };
                    assert_eq!(hi - lo, bw, "{band} ch {ch} @ {bw}");
                    assert!(lo <= p_lo && p_hi <= hi, "{band} ch {ch} @ {bw}");
                    assert!(band_lo <= lo && hi <= band_hi, "{band} ch {ch} @ {bw}");
                    // The range's own centre is accepted back.
                    assert_eq!(
                        resolved(Some(band), ch, bw, Some((lo + hi) / 2)),
                        Some((lo, hi))
                    );
                }
            }
        }
    }
}

#[test]
fn channel_freq_range_resolved_handles_2g_ht40_ambiguity_and_6g_320_mhz() {
    use uniscope::fields::{channel_freq_range_mhz, channel_freq_range_mhz_resolved};

    // 2.4 GHz ch 5..=9 @ 40 MHz is ambiguous without extchannel or center_freq_mhz -> None.
    assert_eq!(channel_freq_range_mhz(Some("ng"), 6, 40), None);
    assert_eq!(
        channel_freq_range_mhz_resolved(Some("ng"), 6, 40, None, None),
        None
    );
    // Disambiguated via extchannel = +1 (ch 6 center 2437 -> 2427..2467) vs -1 (2407..2447).
    assert_eq!(
        channel_freq_range_mhz_resolved(Some("ng"), 6, 40, None, Some(1)),
        Some((2427, 2467))
    );
    assert_eq!(
        channel_freq_range_mhz_resolved(Some("ng"), 6, 40, None, Some(-1)),
        Some((2407, 2447))
    );
    // Disambiguated via explicit center_freq_mhz (e.g. 2447 MHz @ 40 MHz -> 2427..2467).
    assert_eq!(
        channel_freq_range_mhz_resolved(Some("ng"), 6, 40, Some(2447), None),
        Some((2427, 2467))
    );

    // 6 GHz 320 MHz requires center_freq_mhz (returns None without it rather than guessing 320-1 vs 320-2).
    assert_eq!(
        channel_freq_range_mhz_resolved(Some("6e"), 37, 320, None, None),
        None
    );
    assert_eq!(
        channel_freq_range_mhz_resolved(Some("6e"), 37, 320, Some(6105), None),
        Some((5945, 6265))
    );
    // Contradictory vendor row where center_freq does not contain primary 20 MHz
    // channel (measured on live stat/rogueap when a hotspot hops channels:
    // channel=6 [2437 MHz] paired with stale center_freq=2462 [ch 11]) -> None!
    assert_eq!(
        channel_freq_range_mhz_resolved(Some("ng"), 6, 20, Some(2462), None),
        None
    );
}

#[test]
fn health_returns_none_on_empty_array_and_all_null_rows() {
    use uniscope::fields::health;

    let mut empty = Map::new();
    empty.insert("stat_health".to_string(), json!({"data": []}));
    assert_eq!(
        health(&empty),
        None,
        "stat/health with empty data array must decode to None, not empty HealthSummary"
    );

    let mut all_null = Map::new();
    all_null.insert(
        "stat_health".to_string(),
        json!({"data": [
            {"subsystem": "wan", "status": null, "num_disconnected": null},
            {"subsystem": "www", "latency": null, "drops": null},
            {"subsystem": "wlan", "num_disconnected": null},
            {"subsystem": "lan", "num_disconnected": null}
        ]}),
    );
    assert_eq!(
        health(&all_null),
        None,
        "stat/health with all-null subsystem rows must decode to None"
    );
}
