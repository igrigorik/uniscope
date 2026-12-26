//! Store contract tests:
//! round-trip byte identity, torn writes reported as evidence, integrity
//! verification on load, schema-future rejection (I8), and the two-hash
//! split — drift hash stable under telemetry churn, moved by config change,
//! insensitive to vendor-side array reordering.
//!
//! The stat/device body used here is the COMMITTED FIXTURE (`raw.json`),
//! not a synthetic sketch: the drift-hash claims are tested against the
//! real shape they must survive (AGENTS.md rule 6).

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uniscope::log::{
    AnomalyKind, FetchOutcome, FetchRecord, SCHEMA, Snapshot, SnapshotStore, config_projection,
    drift_basis, drift_hash,
};
use uniscope::registry::Endpoint;
use uniscope::ruleset::Ruleset;

mod common;

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn rules() -> Ruleset {
    Ruleset::embedded().expect("shipped default parses")
}

fn snapshot_with(responses: Map<String, Value>) -> Snapshot {
    let projection = config_projection(&responses, &rules());
    Snapshot {
        schema: SCHEMA,
        collector: env!("CARGO_PKG_VERSION").to_string(),
        controller: uniscope::log::ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "sitetest-canary-x7".to_string(),
            version: None,
        },
        collected_at_ms: Some(1_787_972_412_000),
        duration_ms: 1234,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(&rules()),
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![FetchRecord {
            endpoint: "stat_device".to_string(),
            method: "GET".to_string(),
            path: "api/s/sitetest-canary-x7/stat/device".to_string(),
            outcome: FetchOutcome::Ok {
                envelope: "v1_meta_data".to_string(),
                rows: Some(7),
            },
            latency_ms: Some(42),
            fetched_at_ms: Some(1_787_972_412_100),
        }],
        responses,
    }
}

fn device_responses() -> Map<String, Value> {
    let mut responses = Map::new();
    responses.insert("stat_device".to_string(), fixture("raw.json"));
    responses.insert("rest_wlanconf".to_string(), fixture("wlan.json"));
    responses
}

fn write_raw_artifact(store: &SnapshotStore, stamp: &str, value: &Value) {
    let bytes = serde_json::to_vec(value).unwrap();
    let mut integrity_hash = String::with_capacity(12);
    for byte in Sha256::digest(&bytes).iter().take(6) {
        write!(&mut integrity_hash, "{byte:02x}").unwrap();
    }
    let path = store
        .dir()
        .join(format!("{stamp}-{integrity_hash}.json.zst"));
    fs::write(path, zstd::encode_all(bytes.as_slice(), 0).unwrap()).unwrap();
}

fn historical_snapshot_wire(schema: u32, at_ms: u64) -> Value {
    json!({
        "schema": schema,
        "collector": "0.1.0-alpha",
        "controller": {
            "base_url": "https://192.0.2.1",
            "site_internal_name": "historical",
            "version": null
        },
        "collected_at_ms": at_ms,
        "duration_ms": 17,
        "drift_hash": format!("schema-{schema}-era-specific"),
        "drift_basis": [format!("historical schema {schema} basis")],
        "fetches": [{
            "endpoint": "stat_device",
            "method": "GET",
            "path": "api/s/historical/stat/device",
            "outcome": "ok",
            "envelope": "v1_meta_data",
            "rows": 0,
            "latency_ms": 42,
            "fetched_at_ms": at_ms + 1
        }],
        "responses": {"stat_device": {"data": []}}
    })
}

/// The stamp is printed by every verb and is not covered by the integrity
/// hash. A snapshot renamed to carry a hostile stamp must therefore stop being
/// a snapshot — and must be reported as an anomaly, not skipped in silence.
#[test]
fn a_renamed_snapshot_with_a_foreign_stamp_is_an_anomaly_not_a_snapshot() {
    let dir = scratch("foreign-stamp");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let wire = historical_snapshot_wire(5, 1_788_064_369_856);
    write_raw_artifact(&store, &uniscope::log::iso_stamp(1_788_064_369_856), &wire);
    // Stamps every platform can store as a filename: printable text in the
    // wrong shape.
    let mut foreign = vec!["FORGED", "2026-08-30", "2026-08-30T04-32-49"];
    // Windows rejects control bytes and colons in filenames, so those two
    // shapes can only be planted on Unix.
    if cfg!(unix) {
        foreign.extend(["\u{1b}[31mFORGED\u{1b}[0m", "2026-08-30T04:32:49Z"]);
    }
    for stamp in &foreign {
        write_raw_artifact(&store, stamp, &wire);
    }

    let listing = store.list().unwrap();
    assert_eq!(
        listing.snapshots.len(),
        1,
        "only the store-shaped name is a snapshot: {:?}",
        listing.snapshots
    );
    assert_eq!(listing.snapshots[0].stamp, "2026-08-30T04-32-49Z");
    assert_eq!(listing.anomalies.len(), foreign.len());
    assert!(
        listing
            .anomalies
            .iter()
            .all(|a| a.kind == AnomalyKind::Unrecognized)
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn historical_schema_1_through_5_refuse_normal_load_and_load_for_migrate() {
    // Clean break (SCHEMA = 6): normal readers refuse pre-v6 unscrubbed
    // snapshots with `LegacySchemaRequiresMigrate`, while `load_for_migrate`
    // loads historical schemas 1–5 with their original headers intact so
    // `uniscope migrate` can upgrade them in place.
    let dir = scratch("historical-schemas");
    let store = SnapshotStore::open(&dir, "historical").unwrap();
    for schema in [1, 2, 3, 4, 5] {
        let at_ms = schema as u64 * 1_000;
        write_raw_artifact(
            &store,
            &uniscope::log::iso_stamp(at_ms),
            &historical_snapshot_wire(schema, at_ms),
        );
    }

    let listing = store.list().unwrap();
    assert!(listing.anomalies.is_empty(), "{:#?}", listing.anomalies);
    assert_eq!(listing.snapshots.len(), 5);
    for (idx, snap_ref) in listing.snapshots.iter().enumerate() {
        let expected_schema = (idx + 1) as u32;
        let err = store.load(snap_ref).unwrap_err();
        assert!(
            matches!(
                err,
                uniscope::log::StoreError::LegacySchemaRequiresMigrate {
                    found,
                    required
                } if found == expected_schema && required == SCHEMA
            ),
            "expected LegacySchemaRequiresMigrate for schema {expected_schema}, got: {err}"
        );

        let migrated_input = store.load_for_migrate(snap_ref).unwrap();
        assert_eq!(migrated_input.schema, expected_schema);
        assert_eq!(
            migrated_input.drift_hash,
            format!("schema-{expected_schema}-era-specific"),
            "load_for_migrate reinterpreted an historical drift hash"
        );
        assert_eq!(migrated_input.fetches[0].latency_ms, Some(42));
        assert_eq!(migrated_input.responses["stat_device"]["data"], json!([]));
    }

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn round_trip_preserves_bytes_exactly() {
    // Serialize → deserialize → serialize unchanged. Key order
    // in vendor bodies is part of "verbatim" (preserve_order is load-bearing).
    let dir = scratch("roundtrip");
    let store = SnapshotStore::open(&dir, "sitetest-canary-x7").unwrap();
    let written = store
        .append(&snapshot_with(device_responses()), &rules())
        .unwrap();

    let compressed = fs::read(&written.path).unwrap();
    let original_bytes = zstd::decode_all(compressed.as_slice()).unwrap();

    let loaded = store.load(&written).unwrap();
    let reserialized = serde_json::to_vec(&loaded).unwrap();
    assert_eq!(
        original_bytes, reserialized,
        "round-trip altered the artifact bytes"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn vendor_key_order_survives_persistence_byte_for_byte() {
    // A serialize-fixpoint round-trip cannot detect key-order loss (both
    // sides would sort identically), and the redacted fixtures happen to be
    // alphabetically keyed — so this test plants deliberately DESCENDING keys
    // and asserts their byte positions in the persisted artifact. If
    // preserve_order is ever dropped, serde_json sorts these and this fails.
    let mut responses = Map::new();
    responses.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [{"z_last": 1, "m_mid": {"z_inner": 2, "a_inner": 3}, "a_first": 4}], "meta": {"rc": "ok"}}),
    );
    let dir = scratch("keyorder");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let written = store.append(&snapshot_with(responses), &rules()).unwrap();

    let bytes = zstd::decode_all(fs::read(&written.path).unwrap().as_slice()).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let pos = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("{needle} missing from artifact"))
    };
    assert!(
        pos("z_last") < pos("m_mid") && pos("m_mid") < pos("a_first"),
        "vendor top-level key order was not preserved"
    );
    assert!(
        pos("z_inner") < pos("a_inner"),
        "vendor nested key order was not preserved"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn absent_endpoint_is_not_empty_endpoint() {
    // An endpoint MISSING from responses must hash differently from one
    // that answered `{"data":[]}`. "Couldn't check" and "checked and empty"
    // are different facts (rule 3a).
    let mut absent = Map::new();
    absent.insert(
        "rest_networkconf".to_string(),
        json!({"data": [], "meta": {}}),
    );

    let mut empty = absent.clone();
    empty.insert("rest_wlanconf".to_string(), json!({"data": [], "meta": {}}));

    let h_absent = drift_hash(&config_projection(&absent, &rules()));
    let h_empty = drift_hash(&config_projection(&empty, &rules()));
    assert_ne!(
        h_absent, h_empty,
        "endpoint-absent and endpoint-empty collapsed into one drift hash"
    );

    // And an unparseable body is a third distinct fact, projected verbatim.
    let mut odd = absent.clone();
    odd.insert("rest_wlanconf".to_string(), json!("not an envelope"));
    let h_odd = drift_hash(&config_projection(&odd, &rules()));
    assert_ne!(h_odd, h_absent);
    assert_ne!(h_odd, h_empty);
}

#[test]
fn every_config_endpoint_is_classified_by_the_shipped_ruleset() {
    // `Endpoint::is_config` is an exhaustive
    // match, so a NEW registry variant does not compile until it declares
    // whether it carries config; this test then requires the SHIPPED RULESET
    // to say how to classify anything declared config. A new config surface
    // therefore cannot land silently unclassified — it fails here until
    // config/default.toml gains a section.
    let rs = rules();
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
        .filter(|e| e.is_config())
        .map(|e| e.name())
        .collect();
    assert!(!declared.is_empty(), "registry lost all config surfaces");
    for name in &declared {
        assert!(
            rs.surface(name).is_some(),
            "registry declares {name} config but the shipped ruleset does not classify it"
        );
    }
    // Sensitivity control (2a): the binding must be able to fail, and it must
    // fail on the PROJECTION, not on a map lookup nobody populated. Plant an
    // unclassified surface in real responses and require it to be ignored —
    // asserting `surface("rest_futureconf").is_none()` instead would be
    // a lookup that cannot fail for the reason that matters.
    let mut responses = Map::new();
    responses.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [{"_id": "w1", "name": "known", "enabled": true}]}),
    );
    responses.insert(
        "rest_futureconf".to_string(),
        json!({"data": [{"_id": "f1", "name": "unclassified", "enabled": true}]}),
    );
    let projected = config_projection(&responses, &rs);
    assert!(
        projected.get("rest_wlanconf").is_some(),
        "the classified surface vanished, so the control proves nothing"
    );
    assert!(
        projected.get("rest_futureconf").is_none(),
        "an unclassified surface reached the config projection and the drift hash"
    );
    // And a non-config endpoint must NOT be classified.
    assert!(rs.surface("stat_sta").is_none());
}

#[test]
fn idless_rows_hash_order_insensitively() {
    // rows MISSING their vendor
    // id must still hash independent of vendor array order — the canonical-
    // bytes tiebreaker, proven by feeding the same id-less rows both ways.
    let a = json!({"name": "alpha", "enabled": true});
    let b = json!({"name": "beta", "enabled": false});

    let mut forward = Map::new();
    forward.insert("rest_wlanconf".to_string(), json!({"data": [a, b]}));
    let mut reverse = Map::new();
    reverse.insert("rest_wlanconf".to_string(), json!({"data": [b, a]}));

    assert_eq!(
        drift_hash(&config_projection(&forward, &rules())),
        drift_hash(&config_projection(&reverse, &rules())),
        "id-less rows re-exposed vendor array order in the drift hash"
    );
}

#[test]
fn corruption_is_detected_on_load() {
    // The integrity hash covers the exact persisted bytes; a flipped byte in
    // the decompressed payload must be a loud error, never a quiet parse.
    let dir = scratch("corrupt");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let written = store
        .append(&snapshot_with(device_responses()), &rules())
        .unwrap();

    let compressed = fs::read(&written.path).unwrap();
    let mut bytes = zstd::decode_all(compressed.as_slice()).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] = bytes[mid].wrapping_add(1);
    fs::write(
        &written.path,
        zstd::encode_all(bytes.as_slice(), 0).unwrap(),
    )
    .unwrap();

    let err = store.load(&written).unwrap_err();
    assert!(
        err.to_string().contains("integrity mismatch"),
        "expected integrity failure, got: {err}"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn torn_write_leftovers_are_reported_not_skipped() {
    // Silence is not absence (rule 3a): a .tmp- leftover is torn-write
    // evidence and must surface in the listing, as must files the store
    // never wrote.
    let dir = scratch("torn");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    store
        .append(&snapshot_with(device_responses()), &rules())
        .unwrap();
    fs::write(store.dir().join(".tmp-999-deadbeef0000"), b"partial").unwrap();
    fs::write(store.dir().join("notes.txt"), b"who put this here").unwrap();

    let listing = store.list().unwrap();
    assert_eq!(listing.snapshots.len(), 1);
    assert_eq!(listing.anomalies.len(), 2);
    let kinds: Vec<AnomalyKind> = listing.anomalies.iter().map(|a| a.kind).collect();
    assert!(kinds.contains(&AnomalyKind::TornWriteTemp));
    assert!(kinds.contains(&AnomalyKind::Unrecognized));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn clock_unavailable_gets_a_named_stamp_not_1970() {
    // Rule 3: an unavailable clock is a named absence. The filename must say
    // so — never a fabricated epoch date.
    let mut snapshot = snapshot_with(device_responses());
    snapshot.collected_at_ms = None;
    let dir = scratch("noclock");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let written = store.append(&snapshot, &rules()).unwrap();
    assert_eq!(written.stamp, "clock-unavailable");
    assert!(!written.stamp.contains("1970"));
    // And it is still a first-class, loadable snapshot.
    let loaded = store.load(&written).unwrap();
    assert_eq!(loaded.collected_at_ms, None);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn store_refuses_a_lying_drift_header() {
    // The writer recomputes: a collect bug cannot persist a wrong drift hash
    // for the integrity hash to then protect forever.
    let mut snapshot = snapshot_with(device_responses());
    snapshot.drift_hash = "0000000000000000".to_string();
    let dir = scratch("lyingheader");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let err = store.append(&snapshot, &rules()).unwrap_err();
    assert!(
        err.to_string().contains("lying header"),
        "expected drift-header refusal, got: {err}"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn schema_from_the_future_is_rejected() {
    // I8: readers reject futures they don't understand — no best-effort parse.
    // Written through the store itself so the integrity gate passes and the
    // schema gate is the one that fires (each gate tested in isolation).
    let mut future_snapshot = snapshot_with(device_responses());
    future_snapshot.schema = SCHEMA + 1;

    let dir = scratch("future");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let written = store.append(&future_snapshot, &rules()).unwrap();
    let err = store.load(&written).unwrap_err();
    assert!(
        matches!(
            err,
            uniscope::log::StoreError::SchemaFromTheFuture {
                found,
                supported
            } if found == SCHEMA + 1 && supported == SCHEMA
        ),
        "expected SchemaFromTheFuture for SCHEMA + 1 with normal fields, got: {err}"
    );

    // A future schema whose changed/renamed fields fail full `Snapshot`
    // deserialization must STILL report `SchemaFromTheFuture`, not `Parse`.
    write_raw_artifact(
        &store,
        "2026-08-29T03-00-13Z",
        &json!({"schema": SCHEMA + 1}),
    );
    let listing = store.list().unwrap();
    let minimal_ref = listing
        .snapshots
        .iter()
        .find(|r| r.stamp == "2026-08-29T03-00-13Z")
        .expect("raw future artifact listed");
    let err = store.load(minimal_ref).unwrap_err();
    assert!(
        matches!(
            err,
            uniscope::log::StoreError::SchemaFromTheFuture {
                found,
                supported
            } if found == SCHEMA + 1 && supported == SCHEMA
        ),
        "expected SchemaFromTheFuture for SCHEMA + 1 with missing fields, got: {err}"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn drift_hash_ignores_telemetry_and_sees_config() {
    // The two-hash split doing its job, against the real
    // fixture corpus:
    //   telemetry churn (radio_table_stats, counters) → drift hash STABLE;
    //   config change (radio_table channel)           → drift hash MOVES.
    let base = device_responses();
    let baseline = drift_hash(&config_projection(&base, &rules()));

    // Telemetry-only mutation: bump cu_total on every radio_table_stats row.
    let mut telemetry = base.clone();
    let devices = telemetry
        .get_mut("stat_device")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .expect("fixture has data rows");
    let mut stats_mutated = 0;
    for device in devices.iter_mut() {
        if let Some(stats) = device
            .get_mut("radio_table_stats")
            .and_then(Value::as_array_mut)
        {
            for radio in stats {
                radio["cu_total"] = json!(99);
                stats_mutated += 1;
            }
        }
    }
    assert!(
        stats_mutated > 0,
        "fixture lost radio_table_stats — test is vacuous"
    );
    assert_eq!(
        drift_hash(&config_projection(&telemetry, &rules())),
        baseline,
        "telemetry churn moved the drift hash — the config projection leaks telemetry"
    );

    // Config mutation: change one radio_table channel.
    let mut config = base.clone();
    let devices = config
        .get_mut("stat_device")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap();
    let mut config_mutated = false;
    for device in devices.iter_mut() {
        if let Some(radios) = device.get_mut("radio_table").and_then(Value::as_array_mut)
            && let Some(radio) = radios.first_mut()
        {
            radio["channel"] = json!(161);
            config_mutated = true;
            break;
        }
    }
    assert!(config_mutated, "fixture lost radio_table — test is vacuous");
    assert_ne!(
        drift_hash(&config_projection(&config, &rules())),
        baseline,
        "a radio_table channel change did not move the drift hash"
    );
}

#[test]
fn drift_hash_is_insensitive_to_vendor_array_order() {
    // The projection sorts entities by vendor id, so a controller returning
    // devices in a different order cannot fake a config change.
    let base = device_responses();
    let baseline = drift_hash(&config_projection(&base, &rules()));

    let mut shuffled = base.clone();
    let devices = shuffled
        .get_mut("stat_device")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap();
    assert!(devices.len() >= 2, "need at least two devices to reorder");
    devices.reverse();
    assert_eq!(
        drift_hash(&config_projection(&shuffled, &rules())),
        baseline,
        "vendor-side array reordering moved the drift hash"
    );
}

#[test]
fn reachability_matrix_round_trips_all_three_outcomes() {
    // I9/I10: a snapshot with failures is a valid snapshot that says so, and
    // Ok{rows:0} survives persistence as a fact distinct from Failed.
    let mut responses = Map::new();
    responses.insert("rest_wlanconf".to_string(), fixture("wlan.json"));
    let mut snapshot = snapshot_with(responses);
    snapshot.fetches.push(FetchRecord {
        endpoint: "stat_sta".to_string(),
        method: "GET".to_string(),
        path: "api/s/sitetest-canary-x7/stat/sta".to_string(),
        outcome: FetchOutcome::Failed {
            error: "connection refused".to_string(),
        },
        latency_ms: Some(3),
        fetched_at_ms: Some(1_787_972_412_200),
    });
    snapshot.fetches.push(FetchRecord {
        endpoint: "stat_rogueap".to_string(),
        method: "GET".to_string(),
        path: "api/s/sitetest-canary-x7/stat/rogueap".to_string(),
        outcome: FetchOutcome::Ok {
            envelope: "v1_meta_data".to_string(),
            rows: Some(0), // answered with nothing — a fact, not a failure
        },
        latency_ms: Some(9),
        fetched_at_ms: Some(1_787_972_412_300),
    });

    let dir = scratch("failed");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let written = store.append(&snapshot, &rules()).unwrap();
    let loaded = store.load(&written).unwrap();
    assert_eq!(loaded.fetches.len(), 3);
    assert!(matches!(
        loaded.fetches[1].outcome,
        FetchOutcome::Failed { .. }
    ));
    assert!(matches!(
        loaded.fetches[2].outcome,
        FetchOutcome::Ok { rows: Some(0), .. }
    ));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn site_name_validation_blocks_path_traversal_and_readonly_never_creates_dirs() {
    let dir = scratch("site-validation");
    for bad in ["", ".", "..", "../escape", "a/b", "a\\b", "bad\0name"] {
        let err = SnapshotStore::open(&dir, bad).err().unwrap();
        assert!(
            matches!(err, uniscope::log::StoreError::InvalidSite(_)),
            "SnapshotStore::open accepted bad site {bad:?}"
        );
        let msg = err.to_string();
        assert_eq!(
            msg.matches("invalid site name").count(),
            1,
            "InvalidSite double-wrapped error text: {msg}"
        );
        assert!(
            matches!(
                SnapshotStore::open_readonly(&dir, bad),
                Err(uniscope::log::StoreError::InvalidSite(_))
            ),
            "SnapshotStore::open_readonly accepted bad site {bad:?}"
        );
        assert!(
            uniscope::events::EventStore::open(&dir, bad).is_err(),
            "EventStore::open accepted bad site {bad:?}"
        );
    }

    // Read-only open on a non-existent site must NOT create directories, and
    // list() returns an empty listing cleanly.
    let ro = SnapshotStore::open_readonly(&dir, "valid-site").unwrap();
    assert!(
        !ro.dir().exists(),
        "open_readonly created directory {}",
        ro.dir().display()
    );
    let listing = ro.list().unwrap();
    assert!(listing.snapshots.is_empty() && listing.anomalies.is_empty());
    assert!(
        !ro.dir().exists(),
        "list() created directory {}",
        ro.dir().display()
    );

    // Written snapshots and directories carry owner-only Unix permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let rw = SnapshotStore::open(&dir, "valid-site").unwrap();
        let dir_mode = fs::metadata(rw.dir()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "snapshots dir mode was {dir_mode:o}");
        let mut responses = Map::new();
        responses.insert("stat_device".to_string(), fixture("raw.json"));
        let written = rw.append(&snapshot_with(responses), &rules()).unwrap();
        let file_mode = fs::metadata(&written.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "snapshot file mode was {file_mode:o}");
    }
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn snapshot_index_is_written_ignored_by_list_and_falls_back_when_deleted_or_corrupt() {
    let dir = scratch("snapshot-index");
    let store = SnapshotStore::open(&dir, "s").unwrap();

    let mut snap1 = snapshot_with(device_responses());
    snap1.collected_at_ms = Some(1_787_972_412_000);
    snap1.controller.version = Some("9.1.120".to_string());
    let ref1 = store.append(&snap1, &rules()).unwrap();

    let mut snap2 = snapshot_with(device_responses());
    snap2.collected_at_ms = Some(1_787_976_012_000);
    snap2.controller.version = Some("9.1.121".to_string());
    let ref2 = store.append(&snap2, &rules()).unwrap();

    let index_path = store.dir().join("index.json");
    assert!(index_path.exists(), "append() must maintain index.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&index_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "index.json mode was {mode:o}");
    }

    // list() must NEVER flag index.json as an Anomaly.
    let listing = store.list().unwrap();
    assert_eq!(listing.snapshots.len(), 2);
    assert!(
        listing.anomalies.is_empty(),
        "index.json was flagged as anomaly: {:#?}",
        listing.anomalies
    );

    // list_meta() returns accurate metadata from index.json.
    let (metas, anomalies) = store.list_meta().unwrap();
    assert!(anomalies.is_empty());
    assert_eq!(metas.len(), 2);
    let m1 = metas[0].1.as_ref().unwrap();
    let m2 = metas[1].1.as_ref().unwrap();
    assert_eq!(m1.stamp, ref1.stamp);
    assert_eq!(m1.integrity_hash, ref1.integrity_hash);
    assert_eq!(m1.schema, SCHEMA);
    assert_eq!(m1.collected_at_ms, Some(1_787_972_412_000));
    assert_eq!(m1.drift_hash, snap1.drift_hash);
    assert_eq!(m1.controller_version.as_deref(), Some("9.1.120"));
    assert_eq!(m2.stamp, ref2.stamp);
    assert_eq!(m2.collected_at_ms, Some(1_787_976_012_000));
    assert_eq!(m2.controller_version.as_deref(), Some("9.1.121"));

    // Prove list_meta() actually uses index.json without decompressing:
    // corrupt snap1's .json.zst bytes on disk while leaving index.json intact.
    let saved_snap1_bytes = fs::read(&ref1.path).unwrap();
    fs::write(&ref1.path, b"not-zstd-corrupt-bytes").unwrap();
    let (cached_metas, _) = store.list_meta().unwrap();
    assert_eq!(
        cached_metas[0].1.as_ref().unwrap().collected_at_ms,
        Some(1_787_972_412_000),
        "list_meta() decompressed a cached snapshot instead of reading index.json"
    );
    // Restore snap1 so fallback tests below can read it.
    fs::write(&ref1.path, saved_snap1_bytes).unwrap();

    // Tampering with cached entry's `stamp` or setting `schema > SCHEMA` must
    // cause list_meta() to reject the stale/invalid cache entry and fall back
    // to reading the real snapshot from disk.
    let mut index_val: Value = serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    index_val["entries"][0]["stamp"] = json!("tampered-stamp");
    index_val["entries"][1]["schema"] = json!(SCHEMA + 1);
    fs::write(&index_path, serde_json::to_vec(&index_val).unwrap()).unwrap();
    let (revalidated, _) = store.list_meta().unwrap();
    assert_eq!(
        revalidated[0].1.as_ref().unwrap().stamp,
        ref1.stamp,
        "list_meta() accepted a cached entry with mismatched stamp"
    );
    assert_eq!(
        revalidated[1].1.as_ref().unwrap().schema,
        SCHEMA,
        "list_meta() accepted a cached entry with future schema"
    );

    // Corrupting index.json transparently falls back to reading .json.zst
    // without error and without mutating disk on open_readonly.
    fs::write(&index_path, b"{corrupt json").unwrap();
    let ro = SnapshotStore::open_readonly(&dir, "s").unwrap();
    let (fallback_metas, anomalies) = ro.list_meta().unwrap();
    assert!(anomalies.is_empty());
    assert_eq!(fallback_metas.len(), 2);
    assert_eq!(
        fallback_metas[0].1.as_ref().unwrap().collected_at_ms,
        Some(1_787_972_412_000)
    );
    assert_eq!(
        fallback_metas[1]
            .1
            .as_ref()
            .unwrap()
            .controller_version
            .as_deref(),
        Some("9.1.121")
    );
    assert_eq!(
        fs::read(&index_path).unwrap(),
        b"{corrupt json",
        "read-only list_meta() must not mutate index.json"
    );

    // Deleting index.json transparently falls back to reading .json.zst and
    // does not recreate index.json on read-only open.
    fs::remove_file(&index_path).unwrap();
    let (deleted_metas, anomalies) = ro.list_meta().unwrap();
    assert!(anomalies.is_empty());
    assert_eq!(deleted_metas.len(), 2);
    assert_eq!(
        deleted_metas[1].1.as_ref().unwrap().collected_at_ms,
        Some(1_787_976_012_000)
    );
    assert!(
        !index_path.exists(),
        "read-only list_meta() must not recreate index.json"
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn site_lock_serializes_concurrent_appends_cleanly() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let dir = scratch("concurrent-append");
    let _store = SnapshotStore::open(&dir, "s").unwrap();
    let threads = 6usize;
    let barrier = Arc::new(Barrier::new(threads));

    let handles: Vec<_> = (0..threads)
        .map(|i| {
            let dir = dir.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let store = SnapshotStore::open(&dir, "s").unwrap();
                let mut snap = snapshot_with(device_responses());
                snap.collected_at_ms = Some(1_787_972_412_000 + (i as u64) * 1_000);
                barrier.wait();
                store.append(&snap, &rules()).unwrap()
            })
        })
        .collect();

    for h in handles {
        h.join().expect("append thread panicked");
    }

    let store = SnapshotStore::open_readonly(&dir, "s").unwrap();
    let listing = store.list().unwrap();
    assert_eq!(listing.snapshots.len(), threads);
    assert!(
        listing.anomalies.is_empty(),
        "concurrent appends left anomalies: {:#?}",
        listing.anomalies
    );
    // Every appended snapshot must also be present in index.json (serialized
    // under SiteLock so no read-modify-write update was lost).
    let index_text = fs::read_to_string(store.dir().join("index.json")).unwrap();
    let index_val: Value = serde_json::from_str(&index_text).unwrap();
    assert_eq!(
        index_val["entries"].as_array().unwrap().len(),
        threads,
        "concurrent appends lost an index.json entry"
    );

    // Verify SiteLock file exists with 0600 permissions on Unix.
    let lock_path = dir.join("sites").join("s").join(".lock");
    assert!(lock_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".lock file mode was {mode:o}");
    }

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn list_meta_rejects_tampered_collected_at_ms_disagreeing_with_filename_stamp() {
    let dir = scratch("index-tampered-clock");
    let store = SnapshotStore::open(&dir, "s").unwrap();

    let mut snap1 = snapshot_with(device_responses());
    snap1.collected_at_ms = Some(1_787_972_412_250);
    let ref1 = store.append(&snap1, &rules()).unwrap();

    let mut snap2 = snapshot_with(device_responses());
    snap2.collected_at_ms = None;
    let ref2 = store.append(&snap2, &rules()).unwrap();
    assert_eq!(ref2.stamp, "clock-unavailable");

    let index_path = store.dir().join("index.json");
    let mut index_val: Value = serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    // Tamper snap1's cached collected_at_ms to a DIFFERENT UTC second (+1000ms)
    // and tamper snap2's cached collected_at_ms from null to a clocked value.
    for entry in index_val["entries"].as_array_mut().unwrap() {
        if entry["integrity_hash"] == ref1.integrity_hash {
            entry["collected_at_ms"] = json!(1_787_972_413_250u64);
        } else if entry["integrity_hash"] == ref2.integrity_hash {
            entry["collected_at_ms"] = json!(1_787_972_412_000u64);
        }
    }
    fs::write(&index_path, serde_json::to_vec(&index_val).unwrap()).unwrap();

    let (metas, anomalies) = store.list_meta().unwrap();
    assert!(anomalies.is_empty());
    assert_eq!(metas.len(), 2);

    let m1 = metas
        .iter()
        .find(|(r, _)| r.integrity_hash == ref1.integrity_hash)
        .unwrap()
        .1
        .as_ref()
        .unwrap();
    let m2 = metas
        .iter()
        .find(|(r, _)| r.integrity_hash == ref2.integrity_hash)
        .unwrap()
        .1
        .as_ref()
        .unwrap();
    assert_eq!(
        m1.collected_at_ms,
        Some(1_787_972_412_250),
        "list_meta() accepted cached collected_at_ms from a different UTC second than filename stamp"
    );
    assert_eq!(
        m2.collected_at_ms, None,
        "list_meta() accepted cached clocked value for a clock-unavailable filename stamp"
    );

    // Also test flipping a clocked snapshot's cached collected_at_ms to null.
    for entry in index_val["entries"].as_array_mut().unwrap() {
        if entry["integrity_hash"] == ref1.integrity_hash {
            entry["collected_at_ms"] = Value::Null;
        }
    }
    fs::write(&index_path, serde_json::to_vec(&index_val).unwrap()).unwrap();
    let (metas2, _) = store.list_meta().unwrap();
    let m1_again = metas2
        .iter()
        .find(|(r, _)| r.integrity_hash == ref1.integrity_hash)
        .unwrap()
        .1
        .as_ref()
        .unwrap();
    assert_eq!(
        m1_again.collected_at_ms,
        Some(1_787_972_412_250),
        "list_meta() accepted cached null collected_at_ms for a dated filename stamp"
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn site_lock_shared_if_exists_never_creates_files_and_serializes_with_exclusive() {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    use uniscope::log::SiteLock;

    let dir = scratch("shared-lock");
    let site_dir = dir.join("sites").join("default");
    assert!(!site_dir.exists());

    // Absent site_dir: returns Ok(None) and creates nothing.
    assert!(
        SiteLock::acquire_shared_if_exists(&site_dir)
            .unwrap()
            .is_none()
    );
    assert!(!site_dir.exists(), "shared lock must not create site_dir");

    // Existing site_dir without .lock: returns Ok(None) and creates no .lock.
    fs::create_dir_all(&site_dir).unwrap();
    assert!(
        SiteLock::acquire_shared_if_exists(&site_dir)
            .unwrap()
            .is_none()
    );
    assert!(
        !site_dir.join(".lock").exists(),
        "shared lock must not create .lock on read-only paths"
    );

    // Once an exclusive lock exists, a shared reader blocks until the writer
    // drops the exclusive lock.
    let exclusive = SiteLock::acquire(&site_dir).unwrap();
    assert!(site_dir.join(".lock").exists());

    let (tx, rx) = mpsc::channel();
    let reader_site = site_dir.clone();
    let reader = thread::spawn(move || {
        let shared = SiteLock::acquire_shared_if_exists(&reader_site).unwrap();
        assert!(
            shared.is_some(),
            "expected Some(SiteLock) once .lock exists"
        );
        tx.send(()).unwrap();
    });

    assert!(
        rx.recv_timeout(Duration::from_millis(80)).is_err(),
        "shared lock acquired while exclusive lock was still held"
    );
    drop(exclusive);
    rx.recv_timeout(Duration::from_secs(5))
        .expect("shared lock should succeed after exclusive lock drops");
    reader.join().unwrap();

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn list_meta_parallel_fallback_preserves_order_and_append_backfills_missing_index_entries() {
    let dir = scratch("list-meta-parallel-backfill");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let rs = rules();

    for i in 0..12u64 {
        let mut snap = snapshot_with(device_responses());
        snap.collected_at_ms = Some(1_787_972_412_000 + i * 3_600_000);
        snap.controller.version = Some(format!("10.0.{i}"));
        store.append(&snap, &rs).unwrap();
    }

    // Plant one unreadable file (unindexed) and delete `index.json` so `list_meta`
    // exercises the multi-worker parallel fallback across all 13 files!
    let corrupt_path = store
        .dir()
        .join("2025-01-01T00-00-00Z-deadbeefcafe.json.zst");
    fs::write(&corrupt_path, b"not-zstd").unwrap();
    let index_path = store.dir().join("index.json");
    fs::remove_file(&index_path).unwrap();

    let ro = SnapshotStore::open_readonly(&dir, "s").unwrap();
    let (metas, anomalies) = ro.list_meta().unwrap();
    assert!(anomalies.is_empty());
    assert!(!index_path.exists(), "list_meta must never mutate disk");
    assert_eq!(metas.len(), 13);
    assert!(
        metas[0].1.is_err(),
        "2025 corrupt file sorts first and errors"
    );
    let versions: Vec<String> = metas[1..]
        .iter()
        .map(|(_, r)| r.as_ref().unwrap().controller_version.clone().unwrap())
        .collect();
    let expected: Vec<String> = (0..12).map(|i| format!("10.0.{i}")).collect();
    assert_eq!(
        versions, expected,
        "parallel list_meta must preserve exact order"
    );

    // Appending one more snapshot self-heals `index.json` by backfilling all 12
    // prior valid snapshots + the new 13th snapshot while skipping the corrupt file!
    let mut snap12 = snapshot_with(device_responses());
    snap12.collected_at_ms = Some(1_787_972_412_000 + 12 * 3_600_000);
    snap12.controller.version = Some("10.0.12".to_string());
    store.append(&snap12, &rs).unwrap();

    let index_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    assert_eq!(
        index_val["entries"].as_array().unwrap().len(),
        13,
        "append must backfill all 12 prior valid snapshots plus the new one while skipping corrupt"
    );

    // Steady-state fast path: already-indexed entries in `index.json` must NOT be
    // re-decompressed or duplicated on subsequent `append` calls (even while an
    // unindexed corrupt file remains on disk!). Corrupting an already-indexed
    // file's `.json.zst` payload and appending `snap13` must keep all 14 entries
    // without duplicates.
    let indexed_first_path = store.list().unwrap().snapshots[1].path.clone();
    fs::write(&indexed_first_path, b"corrupted-after-indexing").unwrap();

    let mut snap13 = snapshot_with(device_responses());
    snap13.collected_at_ms = Some(1_787_972_412_000 + 13 * 3_600_000);
    snap13.controller.version = Some("10.0.13".to_string());
    store.append(&snap13, &rs).unwrap();

    let index_val2: serde_json::Value =
        serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    assert_eq!(
        index_val2["entries"].as_array().unwrap().len(),
        14,
        "steady-state append must preserve already-indexed entries without duplicates or re-reading them"
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn load_filtered_keeps_selected_surfaces_and_preserves_integrity_and_schema_gates() {
    let dir = scratch("load-filtered");
    let rs = rules();
    let store = SnapshotStore::open(&dir, "s").unwrap();

    let mut responses = Map::new();
    responses.insert(
        "stat_device".into(),
        json!({"data": [{"mac": "02:00:00:00:00:01"}]}),
    );
    responses.insert(
        "stat_rogueap".into(),
        json!({"data": [{"ap_mac": "02:00:00:00:00:01"}]}),
    );
    responses.insert(
        "rest_wlanconf".into(),
        json!({"data": [{"_id": "w1", "name": "Home"}]}),
    );
    let full_snap = snapshot_with(responses);
    let snap_ref = store.append(&full_snap, &rs).unwrap();

    // Filtered load retains only the kept surface while preserving header fields.
    let kept = store
        .load_filtered(&snap_ref, |name| name == "stat_device")
        .unwrap();
    assert_eq!(kept.schema, full_snap.schema);
    assert_eq!(kept.collected_at_ms, full_snap.collected_at_ms);
    assert_eq!(kept.drift_hash, full_snap.drift_hash);
    assert_eq!(
        kept.responses.keys().collect::<Vec<_>>(),
        vec!["stat_device"]
    );
    assert_eq!(
        kept.responses["stat_device"],
        full_snap.responses["stat_device"]
    );

    // Negative control: keeping everything matches full load identically.
    let all = store.load_filtered(&snap_ref, |_| true).unwrap();
    assert_eq!(all.responses, full_snap.responses);

    // Integrity mismatch on disk still fails even when every response is skipped.
    let saved = fs::read(&snap_ref.path).unwrap();
    let mut tampered = full_snap;
    tampered.collector = "tampered".to_string();
    let tampered_zst =
        zstd::encode_all(serde_json::to_vec(&tampered).unwrap().as_slice(), 0).unwrap();
    fs::write(&snap_ref.path, tampered_zst).unwrap();
    assert!(matches!(
        store.load_filtered(&snap_ref, |_| false),
        Err(uniscope::log::StoreError::IntegrityMismatch { .. })
    ));

    // Future schema still reports SchemaFromTheFuture (I8).
    let future_bytes = serde_json::to_vec(&json!({
        "schema": SCHEMA + 1,
        "unknown_future_shape": true
    }))
    .unwrap();
    let future_hash = format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(&future_bytes)
    )[..12]
        .to_string();
    let future_path = dir
        .join("sites/s/snapshots")
        .join(format!("2026-08-29T03-00-12Z-{future_hash}.json.zst"));
    fs::write(
        &future_path,
        zstd::encode_all(future_bytes.as_slice(), 0).unwrap(),
    )
    .unwrap();
    let future_ref = uniscope::log::SnapshotRef {
        path: future_path,
        stamp: "2026-08-29T03-00-12Z".to_string(),
        integrity_hash: future_hash,
    };
    assert!(matches!(
        store.load_filtered(&future_ref, |_| false),
        Err(uniscope::log::StoreError::SchemaFromTheFuture { .. })
    ));

    fs::write(&snap_ref.path, saved).unwrap();
    fs::remove_dir_all(&dir).ok();
}
