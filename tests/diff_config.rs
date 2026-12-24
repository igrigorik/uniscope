//! Contract tests for `diff`. The committed corpus is the anti-noise
//! fixture: a whole-snapshot naive diff is ~100% telemetry noise, so the
//! flagship assertion is that telemetry churn produces ZERO changes, while a
//! single channel pin produces exactly one event with the vendor's spelling.

use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use uniscope::diff::diff_snapshots;
use uniscope::log::{
    ControllerInfo, SCHEMA, Snapshot, SnapshotStore, config_projection, drift_basis, drift_hash,
};
use uniscope::ruleset::Ruleset;

mod common;

fn fixture(name: &str) -> Value {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    serde_json::from_str(&fs::read_to_string(root.join(name)).unwrap()).unwrap()
}

fn rules() -> Ruleset {
    Ruleset::embedded().expect("shipped default parses")
}

fn snapshot_of(responses: Map<String, Value>, at_ms: u64) -> Snapshot {
    let projection = config_projection(&responses, &rules());
    Snapshot {
        schema: SCHEMA,
        collector: env!("CARGO_PKG_VERSION").to_string(),
        controller: ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "s".to_string(),
            version: None,
        },
        collected_at_ms: Some(at_ms),
        duration_ms: 1,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(&rules()),
        fetches: vec![],
        responses,
    }
}

fn corpus_responses() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("stat_device".to_string(), fixture("raw.json"));
    m.insert("rest_wlanconf".to_string(), fixture("wlan.json"));
    m
}

#[test]
fn telemetry_churn_produces_zero_changes() {
    // The anti-noise contract, on real data: mutate every cu_total and every
    // client counter's host object — none of it is config; diff must be
    // silent.
    let base = corpus_responses();
    let mut churned = base.clone();
    let devices = churned
        .get_mut("stat_device")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap();
    let mut mutated = 0;
    for d in devices.iter_mut() {
        if let Some(stats) = d.get_mut("radio_table_stats").and_then(Value::as_array_mut) {
            for r in stats {
                r["cu_total"] = json!(77);
                mutated += 1;
            }
        }
        d["uptime"] = json!(1);
    }
    assert!(mutated > 0, "vacuous churn");

    let (changes, notes) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(churned, 2000),
        &rules(),
    );
    assert!(
        changes.is_empty(),
        "telemetry leaked into diff: {changes:#?}"
    );
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn one_channel_pin_is_one_event_in_vendor_spelling() {
    // One channel pin: radio_table[wifi0].channel 11 → 3 on one device.
    let base = corpus_responses();
    let mut changed = base.clone();
    let devices = changed
        .get_mut("stat_device")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap();
    let mut target_mac = String::new();
    'outer: for d in devices.iter_mut() {
        if let Some(radios) = d.get_mut("radio_table").and_then(Value::as_array_mut) {
            for r in radios {
                if r["channel"] == json!(11) {
                    r["channel"] = json!(3);
                    target_mac = d["mac"].as_str().unwrap().to_string();
                    break 'outer;
                }
            }
        }
    }
    assert!(!target_mac.is_empty(), "no ch11 radio found — vacuous");

    let (changes, _) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(changed, 2000),
        &rules(),
    );
    assert_eq!(changes.len(), 1, "{changes:#?}");
    let c = &changes[0];
    assert_eq!(c.surface, "stat_device");
    assert_eq!(
        c.path, "radio_table[wifi0].channel",
        "vendor spelling (I18a)"
    );
    assert_eq!(c.from, Some(json!(11)));
    assert_eq!(c.to, Some(json!(3)));
}

#[test]
fn wlanconf_field_change_uses_the_bare_vendor_path() {
    // A real admin-activity sample: minrate_ng_data_rate_kbps 1000 → 6000. wlanconf
    // property paths are bare field names in admin-activity — ours match.
    let base = corpus_responses();
    let mut changed = base.clone();
    let before = base["rest_wlanconf"]["data"][0]["minrate_ng_data_rate_kbps"].clone();
    // Vacuity guard: the fixture already holds the post-change value (6000),
    // so assigning 6000 again would be a no-op and the test would assert on
    // nothing. Derive a value that cannot equal the current one.
    let target_rate = before.as_u64().expect("numeric in fixture") + 1000;
    let rows = changed
        .get_mut("rest_wlanconf")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap();
    rows[0]["minrate_ng_data_rate_kbps"] = json!(target_rate);

    let (changes, _) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(changed, 2000),
        &rules(),
    );
    assert_eq!(changes.len(), 1, "{changes:#?}");
    assert_eq!(changes[0].surface, "rest_wlanconf");
    assert_eq!(changes[0].path, "minrate_ng_data_rate_kbps");
    assert_eq!(changes[0].from, Some(before));
    assert_eq!(changes[0].to, Some(json!(target_rate)));
}

#[test]
fn secret_convention_values_are_redacted_but_the_change_is_reported() {
    let mut base = corpus_responses();
    let mut changed = base.clone();
    base.get_mut("rest_wlanconf").unwrap()["data"][0]["x_passphrase"] = json!("old-secret");
    changed.get_mut("rest_wlanconf").unwrap()["data"][0]["x_passphrase"] = json!("new-secret");

    let (changes, _) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(changed, 2000),
        &rules(),
    );
    assert_eq!(changes.len(), 1);
    let serialized = serde_json::to_string(&changes).unwrap();
    assert!(
        !serialized.contains("old-secret") && !serialized.contains("new-secret"),
        "secret values leaked into the report: {serialized}"
    );
    assert!(
        changes[0].path.contains("x_passphrase"),
        "the CHANGE is the signal"
    );
    assert_eq!(
        changes[0].to,
        Some(json!("<redacted: secret value changed>"))
    );
}

/// The surface the safety claim is actually about. Exclude-mode classification
/// made the WHOLE device object configuration, which newly admits vendor
/// secret fields that do NOT carry the `x_` prefix — `syslog_key` (64 hex
/// chars, present on 7 of 7 live devices) and `guest_token` (32 chars, 5 of 7).
/// A redactor that is an inclusion list of two prefixes would print both in
/// plaintext into `--json`: the classifier fails toward "configuration",
/// so the redactor has to fail toward "withheld".
#[test]
fn device_secrets_without_the_x_prefix_are_redacted_too() {
    // `guest_token` rotates automatically on AP reboot/SSID reprovision so the
    // shipped ruleset classifies it as telemetry; test both shipped config
    // fields (`syslog_key`, `provision_token`) and `guest_token` when opted
    // back into config via `also_config`.
    let mut base_check = corpus_responses();
    let mut changed_check = base_check.clone();
    base_check.get_mut("stat_device").unwrap()["data"][0]["guest_token"] = json!("old-token-value");
    changed_check.get_mut("stat_device").unwrap()["data"][0]["guest_token"] =
        json!("new-token-value");
    let (default_changes, _) = diff_snapshots(
        &snapshot_of(base_check, 1000),
        &snapshot_of(changed_check, 2000),
        &rules(),
    );
    assert!(
        !default_changes.iter().any(|c| c.path == "guest_token"),
        "ephemeral guest_token rotation should be classified as telemetry by default"
    );

    let guest_cfg_rules = Ruleset::parse_overlay_str(
        "[classify.stat_device]\nalso_telemetry = []\nalso_config = [\"guest_token\"]\n",
        "test-overlay",
    )
    .unwrap();
    let cases = [
        ("syslog_key", "0".repeat(64), "1".repeat(64), rules()),
        (
            "provision_token",
            "old-prov-token".to_string(),
            "new-prov-token".to_string(),
            rules(),
        ),
        (
            "guest_token",
            "old-token-value".to_string(),
            "new-token-value".to_string(),
            guest_cfg_rules,
        ),
    ];
    for (field, old, new, active_rules) in cases {
        let mut base = corpus_responses();
        let mut changed = base.clone();
        base.get_mut("stat_device").unwrap()["data"][0][field] = json!(old);
        changed.get_mut("stat_device").unwrap()["data"][0][field] = json!(new);

        let (changes, _) = diff_snapshots(
            &snapshot_of(base, 1000),
            &snapshot_of(changed, 2000),
            &active_rules,
        );
        let serialized = serde_json::to_string(&changes).unwrap();
        assert!(
            !serialized.contains(&old) && !serialized.contains(&new),
            "{field} value leaked into the report: {serialized}"
        );
        // ...and the CHANGE is still reported. Withholding the value must not
        // become withholding the fact, or a key rotation goes unrecorded.
        assert!(
            changes.iter().any(|c| c.path == field),
            "{field} change was suppressed entirely, not just its value"
        );
    }
}

/// The name-independent arm, which is the one that survives a vendor field we
/// have never seen: an exhaustive redactor over an unversioned vendor
/// object is a standing leak the moment the vendor adds a key (I21).
#[test]
fn a_long_opaque_value_is_withheld_even_under_an_innocent_field_name() {
    let mut base = corpus_responses();
    let mut changed = base.clone();
    let (old, new) = ("a".repeat(64), "b".repeat(64));
    base.get_mut("stat_device").unwrap()["data"][0]["vendor_surprise_2027"] = json!(old);
    changed.get_mut("stat_device").unwrap()["data"][0]["vendor_surprise_2027"] = json!(new);

    let (changes, _) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(changed, 2000),
        &rules(),
    );
    let serialized = serde_json::to_string(&changes).unwrap();
    assert!(
        !serialized.contains(&old) && !serialized.contains(&new),
        "an unnamed opaque secret leaked: {serialized}"
    );
    // Negative control: the backstop must not swallow values a reader needs.
    // An object id is 24 hex chars and must stay VISIBLE.
    let mut b2 = corpus_responses();
    let mut c2 = b2.clone();
    b2.get_mut("stat_device").unwrap()["data"][0]["mgmt_network_id"] =
        json!("65a1b2c3d4e5f60718293160");
    c2.get_mut("stat_device").unwrap()["data"][0]["mgmt_network_id"] =
        json!("65a1b2c3d4e5f60718293999");
    let (visible, _) = diff_snapshots(&snapshot_of(b2, 1000), &snapshot_of(c2, 2000), &rules());
    let vs = serde_json::to_string(&visible).unwrap();
    assert!(
        vs.contains("65a1b2c3d4e5f60718293999"),
        "the backstop redacted an object id the operator needs to read: {vs}"
    );
}

#[test]
fn added_row_is_one_event_without_echoing_contents() {
    let base = corpus_responses();
    let mut changed = base.clone();
    changed
        .get_mut("rest_wlanconf")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap()
        .push(
            json!({"_id": "new-wlan-id", "name": "guest-net", "x_passphrase": "brand-new-secret"}),
        );

    let (changes, _) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(changed, 2000),
        &rules(),
    );
    assert_eq!(changes.len(), 1, "{changes:#?}");
    assert_eq!(changes[0].path, "(object added)");
    assert_eq!(changes[0].entity.as_deref(), Some("guest-net"));
    let serialized = serde_json::to_string(&changes).unwrap();
    assert!(
        !serialized.contains("brand-new-secret"),
        "an add-event exists to say THAT it appeared, not to echo it"
    );
}

#[test]
fn absent_endpoint_is_a_note_never_a_deletion_pile() {
    // Rules 3/3a at the diff layer: a failed fetch is not a config wipe.
    let base = corpus_responses();
    let mut degraded = base.clone();
    degraded.remove("stat_device");

    let (changes, notes) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(degraded, 2000),
        &rules(),
    );
    assert!(
        changes.is_empty(),
        "endpoint absence spelled as deletions: {changes:#?}"
    );
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("NOT a config deletion"), "{}", notes[0]);
}

#[test]
fn radio_ai_flip_is_visible_the_landmine_data_path() {
    // The optimizer-state data path, proven at the diff layer:
    // auto_enabled false → true inside the I21 projection.
    let setting = |auto: bool| {
        json!({
            "uniscope_projection": {"invariant": "I21", "allowlist": ["radio_ai"],
                                         "dropped_keys": ["connectivity"], "source_rows": 2},
            "data": [{"key": "radio_ai", "enabled": true, "auto_enabled": auto}],
            "meta": {"rc": "ok"}
        })
    };
    let mut base = corpus_responses();
    base.insert("get_setting".to_string(), setting(false));
    let mut flipped = corpus_responses();
    flipped.insert("get_setting".to_string(), setting(true));

    let (changes, _) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(flipped, 2000),
        &rules(),
    );
    assert_eq!(changes.len(), 1, "{changes:#?}");
    assert_eq!(changes[0].surface, "get_setting");
    assert_eq!(changes[0].entity.as_deref(), Some("radio_ai"));
    assert_eq!(changes[0].path, "auto_enabled");
    assert_eq!(changes[0].from, Some(json!(false)));
    assert_eq!(changes[0].to, Some(json!(true)));
}

#[test]
fn diff_cli_exit_codes_and_baseline_selection() {
    let dir = common::unique_scratch("diffcli");
    let store = SnapshotStore::open(&dir, "default").unwrap();

    // Three snapshots: t0 baseline, t0+1h identical (no change), t0+2h with a
    // channel pin. --since 90m must select t0 as baseline, not t0+1h.
    // Epoch-adjacent body clocks also prove that an oversized horizon cannot
    // become satisfiable through saturating subtraction.
    let t0 = 0u64;
    let base = corpus_responses();
    store
        .append(&snapshot_of(base.clone(), t0), &rules())
        .unwrap();
    store
        .append(&snapshot_of(base.clone(), t0 + 3_600_000), &rules())
        .unwrap();
    let mut changed = base.clone();
    changed
        .get_mut("stat_device")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap()
        .iter_mut()
        .for_each(|d| {
            if let Some(radios) = d.get_mut("radio_table").and_then(Value::as_array_mut) {
                for r in radios {
                    if r["channel"] == json!(6) {
                        r["channel"] = json!(1);
                    }
                }
            }
        });
    store
        .append(&snapshot_of(changed, t0 + 7_200_000), &rules())
        .unwrap();

    let run = |extra: &[&str]| {
        let out = common::uniscope()
            .args(["diff", "--data-dir"])
            .arg(&dir)
            .args(extra)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    // Default pair (t0+1h vs t0+2h): the pin is visible → exit 1.
    let (code, stdout, _) = run(&["--json"]);
    assert_eq!(code, Some(1));
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["schema"], 1);
    assert_eq!(report["changes"].as_array().unwrap().len(), 1);
    assert!(report["baseline"]["stamp"].is_string());
    assert_eq!(report["baseline"]["collected_at_ms"], t0 + 3_600_000);

    // --since 90m: baseline must be t0 (the newest snapshot ≥90m older).
    let (code, stdout, _) = run(&["--json", "--since", "90m"]);
    assert_eq!(code, Some(2), "90m is not a valid unit (d/h only)");
    assert!(stdout.is_empty());
    // Both earlier artifacts are at least 1h old; the newer eligible one wins.
    let (code, stdout, _) = run(&["--json", "--since", "1h"]);
    assert_eq!(code, Some(1));
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["baseline"]["collected_at_ms"], t0 + 3_600_000);

    let (code, stdout, _) = run(&["--json", "--since", "2h"]);
    assert_eq!(code, Some(1));
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["baseline"]["collected_at_ms"], t0);

    // A horizon the log does not reach must refuse, never answer a shorter
    // question by silently substituting the oldest artifact.
    let (code, stdout, stderr) = run(&["--json", "--since", "3h"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.is_empty(), "refusal leaked a report: {stdout}");
    assert!(
        stderr.contains("3h") && stderr.contains("2h00m"),
        "{stderr}"
    );
    let (code, stdout, stderr) = run(&["--since", "3h"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.is_empty(), "refusal leaked a report: {stdout}");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn nested_radio_reorder_moves_neither_hash_nor_diff() {
    // A vendor-side reorder INSIDE radio_table must not move the drift hash
    // while the diff — name-keyed — correctly says zero: that would be a
    // hash-moves/diff-silent contradiction. With nested normalization
    // neither instrument sees array order.
    let base = corpus_responses();
    let mut reordered = base.clone();
    let devices = reordered
        .get_mut("stat_device")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap();
    let mut flipped = 0;
    for d in devices.iter_mut() {
        if let Some(radios) = d.get_mut("radio_table").and_then(Value::as_array_mut)
            && radios.len() >= 2
        {
            radios.reverse();
            flipped += 1;
        }
    }
    assert!(flipped > 0, "vacuous reorder");

    let h1 = drift_hash(&config_projection(&base, &rules()));
    let h2 = drift_hash(&config_projection(&reordered, &rules()));
    assert_eq!(h1, h2, "nested array order moved the drift hash");

    let (changes, notes) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(reordered, 2000),
        &rules(),
    );
    assert!(changes.is_empty(), "{changes:#?}");
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn identical_pair_exits_zero_and_clockless_target_is_refused() {
    // The exit-0 leg of the contract, through the real binary; and a
    // clockless newest snapshot must refuse (exit 2), never anchor a
    // temporal claim filename-sorted into the wrong order.
    let dir = common::unique_scratch("diffzero");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let base = corpus_responses();
    store
        .append(&snapshot_of(base.clone(), 1_787_972_412_000), &rules())
        .unwrap();
    store
        .append(&snapshot_of(base.clone(), 1_787_976_012_000), &rules())
        .unwrap();

    let run = |extra: &[&str]| {
        let out = common::uniscope()
            .args(["diff", "--data-dir"])
            .arg(&dir)
            .args(extra)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let (code, _) = run(&[]);
    assert_eq!(code, Some(0), "identical pair must exit 0");

    // Multibyte --since must be a clean refusal, not a panic.
    let (code, stderr) = run(&["--since", "7μ"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("7μ"), "{stderr}");

    // Clockless newest snapshot: refused with the reason.
    let mut clockless = snapshot_of(base, 9);
    clockless.collected_at_ms = None;
    store.append(&clockless, &rules()).unwrap();
    let (code, stderr) = run(&[]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("no clock reading"), "{stderr}");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn projection_metadata_movement_is_a_note() {
    // the wrapper-note path, tested. dropped_keys changing (vendor added
    // a settings object) is a note about inventory, not a field change.
    let setting = |dropped: Vec<&str>| {
        json!({
            "uniscope_projection": {"invariant": "I21", "allowlist": ["radio_ai"],
                                         "dropped_keys": dropped, "source_rows": dropped.len() + 1},
            "data": [{"key": "radio_ai", "enabled": true}],
            "meta": {"rc": "ok"}
        })
    };
    let mut base = corpus_responses();
    base.insert("get_setting".to_string(), setting(vec!["connectivity"]));
    let mut grown = corpus_responses();
    grown.insert(
        "get_setting".to_string(),
        setting(vec!["connectivity", "brand_new_vendor_thing"]),
    );

    let (changes, notes) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(grown, 2000),
        &rules(),
    );
    assert!(changes.is_empty(), "{changes:#?}");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains("projection metadata moved"),
        "{}",
        notes[0]
    );
}

#[test]
fn shape_defying_surface_is_a_note_not_silence_or_deletions() {
    // A config surface whose body defies row extraction is projected
    // verbatim; the diff must say so as a note — never compare nothing
    // silently (hash moves, diff mute) and never spell couldn't-parse as a
    // pile of "(object removed)" events.
    let base = corpus_responses();
    let mut mangled = base.clone();
    mangled.insert("rest_wlanconf".to_string(), json!("not an envelope"));

    let (changes, notes) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(mangled, 2000),
        &rules(),
    );
    assert!(
        !changes.iter().any(|c| c.path.contains("removed")),
        "couldn't-parse spelled as deletions: {changes:#?}"
    );
    assert!(changes.is_empty(), "{changes:#?}");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains("shape defied row extraction"),
        "{}",
        notes[0]
    );
}

#[test]
fn identity_less_rows_compare_by_content_without_publishing_a_key() {
    // Synthetic rows with none of the vendor's identity fields.
    let snapshot = |row: Value, time| {
        let mut responses = Map::new();
        responses.insert("rest_wlanconf".into(), json!({"data": [row]}));
        snapshot_of(responses, time)
    };
    let old = snapshot(
        json!({"enabled": true, "x_passphrase": "anonymous-secret", "options": {"a": 1, "b": 2}}),
        1000,
    );
    let reordered = snapshot(
        json!({"options": {"b": 2, "a": 1}, "x_passphrase": "anonymous-secret", "enabled": true}),
        2000,
    );
    assert_eq!(old.drift_hash, reordered.drift_hash);
    let (changes, notes) = diff_snapshots(&old, &reordered, &rules());
    assert!(changes.is_empty(), "{changes:?}");
    assert!(notes.is_empty(), "{notes:?}");

    // A real edit still yields removal plus addition. Neither row has a
    // stable entity key, so the join must stay internal and never echo row contents.
    let changed = snapshot(
        json!({"enabled": false, "x_passphrase": "anonymous-secret", "options": {"a": 1, "b": 2}}),
        3000,
    );
    assert_ne!(old.drift_hash, changed.drift_hash);
    let (changes, _) = diff_snapshots(&old, &changed, &rules());
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0].path, "(object removed)");
    assert_eq!(changes[1].path, "(object added)");
    assert!(changes.iter().all(|c| c.entity_key.is_none()));
    let serialized = serde_json::to_string(&changes).unwrap();
    assert!(
        !serialized.contains("anonymous-secret"),
        "anonymous add/remove must not leak row contents through entity_key: {serialized}"
    );
}

/// `row_key` is documented as the field that joins rows across
/// snapshots, and the diff ignored it — joining on a hardcoded list of vendor
/// spellings instead. A user-declared surface keyed on anything else rendered
/// every field edit as `(object removed)` + `(object added)` on an
/// `(identity-less row)`.
///
/// Invisible on the shipped config, because all four shipped surfaces happen to
/// use keys in the fallback list. That coincidence is what makes this the kind
/// of bug that waits for someone else's config file.
#[test]
fn a_user_declared_row_key_actually_joins_rows() {
    let dir = common::unique_scratch("ud-rowkey");
    let cfg = dir.join("config.toml");
    fs::write(
        &cfg,
        "[classify.rest_gadgetconf]\nmode = \"all\"\nrow_key = \"serial\"\n",
    )
    .unwrap();
    let ruleset = Ruleset::load(Some(&cfg)).unwrap();

    let row =
        |power: i64| json!({"data": [{"serial": "SN-001", "label": "gadget", "power": power}]});
    let mut base = corpus_responses();
    let mut changed = base.clone();
    base.insert("rest_gadgetconf".to_string(), row(10));
    changed.insert("rest_gadgetconf".to_string(), row(20));

    let (changes, _) = diff_snapshots(
        &snapshot_of(base, 1000),
        &snapshot_of(changed, 2000),
        &ruleset,
    );
    fs::remove_dir_all(&dir).ok();

    let gadget: Vec<_> = changes
        .iter()
        .filter(|c| c.surface == "rest_gadgetconf")
        .collect();
    assert_eq!(
        gadget.len(),
        1,
        "expected ONE field edit, got {gadget:?} — a remove+add pair means the join failed"
    );
    assert_eq!(gadget[0].path, "power");
    assert_eq!(gadget[0].from, Some(json!(10)));
    assert_eq!(gadget[0].to, Some(json!(20)));
}

/// `diff` reads the sidecar stamp to decide whether it may accuse the vendor
/// of silence; if that wiring is severed the tool permanently reports
/// `FieldCoverageStale` and advises `collect --events` forever.
///
/// This drives the REAL BINARY over a store with a real stamp on disk, so the
/// wiring is exercised rather than described.
#[test]
fn diff_reads_the_sidecar_stamp_from_disk() {
    let dir = common::unique_scratch("stampwiring");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let t0 = 1_787_972_412_000u64;

    // Two snapshots with one config change between them.
    let base = corpus_responses();
    let mut changed = base.clone();
    changed.get_mut("rest_wlanconf").unwrap()["data"][0]["channel"] = json!(11);
    store.append(&snapshot_of(base, t0), &rules()).unwrap();
    store
        .append(&snapshot_of(changed, t0 + 3_600_000), &rules())
        .unwrap();

    // An all-feed with a gap-free admin-plane row in the window, so corroboration
    // reaches the coverage fork at all.
    let events = dir.join("sites").join("default").join("events");
    fs::create_dir_all(events.join("backfill")).unwrap();
    let line = |ts: u64, id: &str, body: &str| {
        format!(
            "{{\"surface\":\"all\",\"synced_at_ms\":{},\"id\":\"{id}\",\"ts_ms\":{ts},\"record\":{body}}}\n",
            t0 + 7_200_000
        )
    };
    let mut feed = String::new();
    feed.push_str(&line(
        t0 - 1_000,
        "before",
        "{\"id\":\"before\",\"timestamp\":0,\"key\":\"CLIENT_ROAMED_2\"}",
    ));
    feed.push_str(&line(
        t0 + 1_800_000,
        "mc",
        "{\"id\":\"mc\",\"timestamp\":0,\"key\":\"MADE_CHANGES_ONE_SETTING\",\"parameters\":{\"ADMIN\":\"admin\"}}",
    ));
    feed.push_str(&line(
        t0 + 5_000_000,
        "after",
        "{\"id\":\"after\",\"timestamp\":0,\"key\":\"CLIENT_ROAMED_2\"}",
    ));
    fs::write(events.join("all.jsonl"), feed).unwrap();

    // A sidecar reaching back before the window, naming an unrelated field.
    fs::write(
        events.join("backfill").join("system_log_admin_activity.jsonl"),
        format!(
            "{{\"surface\":\"system_log_admin_activity\",\"synced_at_ms\":1,\"id\":\"aa\",\"ts_ms\":{},\"record\":{{\"id\":\"aa\",\"timestamp\":0,\"key\":\"MADE_CHANGES_ONE_SETTING\",\"admin\":{{\"name\":\"admin\"}},\"updates\":[{{\"property_path\":\"unrelated\",\"type\":\"UPDATE\"}}]}}}}\n",
            t0 - 100_000
        ),
    )
    .unwrap();

    let run = || {
        let out = common::uniscope()
            .args(["diff", "--data-dir", dir.to_str().unwrap(), "--json"])
            .output()
            .expect("binary runs");
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    // No stamp on disk: coverage is unknown, so the vendor must NOT be accused.
    let without = run();
    assert!(
        without.contains("field_coverage_stale"),
        "with no stamp the tool must withhold: {without}"
    );
    assert!(!without.contains("vendor_silent_on_field"), "{without}");

    // Now write a stamp past the window's widened end. Same bytes everywhere
    // else — only the recorded ASK changes — and the verdict must flip.
    fs::write(
        events
            .join("backfill")
            .join("system_log_admin_activity.synced.json"),
        format!(
            "{{\"surface\":\"system_log_admin_activity\",\"last_synced_at_ms\":{}}}",
            t0 + 7_200_000
        ),
    )
    .unwrap();
    let with = run();
    assert!(
        with.contains("vendor_silent_on_field"),
        "diff is not reading the sidecar stamp from disk: {with}"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn diff_with_index_loads_only_selected_two_snapshots_and_refuses_corrupt_selected() {
    let dir = common::unique_scratch("difflazy");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let t0 = 1_787_972_412_000u64;

    let base = corpus_responses();
    let mut changed = base.clone();
    changed
        .get_mut("stat_device")
        .and_then(|v| v.get_mut("data"))
        .and_then(Value::as_array_mut)
        .unwrap()
        .iter_mut()
        .for_each(|d| {
            if let Some(radios) = d.get_mut("radio_table").and_then(Value::as_array_mut) {
                for r in radios {
                    if r["channel"] == json!(6) {
                        r["channel"] = json!(1);
                    }
                }
            }
        });

    store
        .append(&snapshot_of(base.clone(), t0), &rules())
        .unwrap();
    let middle_ref = store
        .append(&snapshot_of(base.clone(), t0 + 3_600_000), &rules())
        .unwrap();
    store
        .append(&snapshot_of(changed, t0 + 7_200_000), &rules())
        .unwrap();

    // Corrupt the MIDDLE snapshot's .json.zst while leaving index.json intact.
    fs::write(&middle_ref.path, b"corrupted-zstd-frame").unwrap();

    let run = |extra: &[&str]| {
        let out = common::uniscope()
            .args(["diff", "--data-dir"])
            .arg(&dir)
            .args(extra)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    // `--since 2h` selects t0 and t0+2h; because index.json supplies all clocks,
    // the corrupted middle snapshot is NEVER loaded and diff succeeds (exit 1).
    let (code, stdout, stderr) = run(&["--json", "--since", "2h"]);
    assert_eq!(
        code,
        Some(1),
        "lazy diff should skip corrupt middle: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["baseline"]["collected_at_ms"], t0);
    assert_eq!(report["target"]["collected_at_ms"], t0 + 7_200_000);
    assert_eq!(report["changes"].as_array().unwrap().len(), 1);

    // Default `diff` selects the corrupted middle snapshot as baseline -> MUST refuse exit 2!
    let (code, stdout, stderr) = run(&["--json"]);
    assert_eq!(
        code,
        Some(2),
        "corrupt selected baseline must refuse: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.is_empty());

    // Remove index.json: now `diff --since 2h` must scan .json.zst files to
    // determine clocks, hits the corrupted middle snapshot, and refuses exit 2.
    fs::remove_file(store.dir().join("index.json")).unwrap();
    let (code, stdout, stderr) = run(&["--json", "--since", "2h"]);
    assert_eq!(
        code,
        Some(2),
        "without index.json, unreadable snapshot makes ordering ambiguous and must refuse: {stderr}"
    );
    assert!(stdout.is_empty());

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn diff_with_metrics_joins_before_after_series_and_labels_causality_honestly() {
    let dir = common::unique_scratch("diff-with-metrics");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let mac = "aa:bb:cc:dd:ee:01";
    let hour: u64 = 3_600_000;
    // Exact hour-aligned base timestamp.
    let h0: u64 = 1_699_999_200_000;
    let h1 = h0 + hour;
    let h2 = h0 + 2 * hour;
    let h3 = h0 + 3 * hour;
    let h4 = h0 + 4 * hour;
    let h5 = h0 + 5 * hour;

    let make_snap = |at_ms: u64, channel: u64, cpu: &str, buckets: Vec<(u64, f64)>| {
        let mut responses = Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({
                "meta": {"rc": "ok"},
                "data": [{
                    "mac": mac,
                    "name": "ap-a",
                    "type": "uap",
                    "system-stats": {"cpu": cpu},
                    "radio_table": [{
                        "name": "wifi0",
                        "radio": "ng",
                        "channel": channel
                    }]
                }]
            }),
        );
        let rows: Vec<Value> = buckets
            .into_iter()
            .map(|(t, pct)| {
                json!({
                    "ap": mac,
                    "time": t,
                    "wifi_tx_attempts": 1000.0,
                    "tx_retries": pct * 10.0
                })
            })
            .collect();
        responses.insert(
            "report_hourly_ap".to_string(),
            json!({"meta": {"rc": "ok"}, "data": rows}),
        );
        snapshot_of(responses, at_ms)
    };

    // Baseline at h2 (ch 11) with 2 settled pre-change buckets: h0 (10%), h1 (20%) -> median 15.0%.
    // Transition at h3 (ch 6) with spanning bucket h2 (99% — must be excluded from both sides!).
    // Target at h5 (ch 6) with 2 settled post-change buckets: h3 (4%), h4 (6%) -> median 5.0%.
    store
        .append(
            &make_snap(h2, 11, "10.0", vec![(h0, 10.0), (h1, 20.0)]),
            &rules(),
        )
        .unwrap();
    store
        .append(
            &make_snap(h3, 6, "30.0", vec![(h0, 10.0), (h1, 20.0), (h2, 99.0)]),
            &rules(),
        )
        .unwrap();
    store
        .append(
            &make_snap(
                h5,
                6,
                "32.0",
                vec![(h0, 10.0), (h1, 20.0), (h2, 99.0), (h3, 4.0), (h4, 6.0)],
            ),
            &rules(),
        )
        .unwrap();

    let run = |extra: &[&str]| {
        let out = common::uniscope()
            .args(["diff", "--data-dir"])
            .arg(&dir)
            .args(extra)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    // 1. Unattributed channel change: JSON + human output carry exact before/after
    //    median delta (15.0 -> 5.0, delta -10.0%) and "correlational only".
    let (code, stdout, stderr) = run(&["--since", "3h", "--with-metrics", "--json"]);
    assert_eq!(code, Some(1), "stderr={stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    let corrs = report["metric_correlations"].as_array().unwrap();
    assert_eq!(corrs.len(), 1, "expected 1 correlated change: {corrs:#?}");
    let retry_delta = corrs[0]["deltas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["metric"] == "ap.tx_retry_pct")
        .expect("ap.tx_retry_pct delta present");
    assert_eq!(retry_delta["before_samples"], 2);
    assert_eq!(retry_delta["after_samples"], 2);
    assert!((retry_delta["before_median"].as_f64().unwrap() - 15.0).abs() < 1e-6);
    assert!((retry_delta["after_median"].as_f64().unwrap() - 5.0).abs() < 1e-6);
    assert!((retry_delta["delta"].as_f64().unwrap() - (-10.0)).abs() < 1e-6);
    assert!(
        retry_delta["basis"]
            .as_str()
            .unwrap()
            .contains("correlational only"),
        "unattributed change must be labeled correlational only: {}",
        retry_delta["basis"]
    );

    let (code_h, human, stderr_h) = run(&["--since", "3h", "--with-metrics"]);
    assert_eq!(code_h, Some(1), "stderr={stderr_h}");
    assert!(
        human.contains("├─ ap.tx_retry_pct (aa:bb:cc:dd:ee:01): 15.0 -> 5.0% (delta -10.0%; 2 before vs 2 after)"),
        "human output missing expected metric delta line:\n{human}"
    );
    assert!(
        human.contains("└─ correlational only"),
        "human output missing correlational basis:\n{human}"
    );

    // 2. Attributed change: pre-committed prediction in ledger.jsonl cites
    //    `attributed to <pred_id>` instead of `correlational only`.
    let ledger_path = dir.join("sites").join("s").join("ledger.jsonl");
    let pred = uniscope::attribute::Prediction {
        id: "pred-ch6".to_string(),
        recorded_at_ms: h2,
        claim_valid_ms: Some(12 * hour),
        covers: vec![uniscope::attribute::Coverage {
            surface: "stat_device".to_string(),
            path: "radio_table[wifi0].channel".to_string(),
            entity: Some(mac.to_string()),
        }],
        hypothesis: Some("ch 6 reduces retries".to_string()),
        expects: None,
        control_of: None,
    };
    uniscope::attribute::append_prediction(&ledger_path, &pred).unwrap();

    let (code_a, stdout_a, stderr_a) = run(&["--since", "3h", "--with-metrics", "--json"]);
    assert_eq!(code_a, Some(1), "stderr={stderr_a}");
    let report_a: Value = serde_json::from_str(&stdout_a).unwrap();
    let basis_a = report_a["metric_correlations"][0]["deltas"][0]["basis"]
        .as_str()
        .unwrap();
    assert!(
        basis_a.contains("attributed to pred-ch6") && !basis_a.contains("correlational only"),
        "attributed change should cite prediction id, got: {basis_a}"
    );

    fs::remove_dir_all(&dir).ok();

    // 3. Anti-acceptance: < 2 points on either side produces NO fabricated correlation.
    let sparse_dir = common::unique_scratch("diff-with-metrics-sparse");
    let sparse_store = SnapshotStore::open(&sparse_dir, "s").unwrap();
    sparse_store
        .append(&make_snap(h2, 11, "10.0", vec![(h1, 20.0)]), &rules())
        .unwrap();
    sparse_store
        .append(
            &make_snap(h3, 6, "30.0", vec![(h1, 20.0), (h2, 15.0)]),
            &rules(),
        )
        .unwrap();
    sparse_store
        .append(
            &make_snap(h4, 6, "32.0", vec![(h1, 20.0), (h2, 15.0), (h3, 5.0)]),
            &rules(),
        )
        .unwrap();

    let out_sparse = common::uniscope()
        .args([
            "diff",
            "--data-dir",
            sparse_dir.to_str().unwrap(),
            "--since",
            "2h",
            "--with-metrics",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_sparse.status.code(), Some(1));
    let sparse_report: Value = serde_json::from_slice(&out_sparse.stdout).unwrap();
    assert_eq!(
        sparse_report["metric_correlations"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "< 2 points on either side must NOT fabricate any metric correlation: {sparse_report:#?}"
    );
    fs::remove_dir_all(&sparse_dir).ok();
}

#[test]
fn diff_selection_is_cache_neutral_under_valid_tampered_and_missing_index() {
    let dir = common::unique_scratch("diff-cache-neutral");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let t0 = 1_787_972_412_000u64;
    let t1 = t0 + 3_600_000 + 100; // same UTC second as t2, 100ms
    let t2 = t0 + 3_600_000 + 900; // same UTC second as t1, 900ms

    let make_channel = |ch: u64| {
        let mut resp = corpus_responses();
        resp.get_mut("rest_wlanconf").unwrap()["data"][0]["channel"] = json!(ch);
        resp
    };
    let ref0 = store
        .append(&snapshot_of(make_channel(11), t0), &rules())
        .unwrap();
    let ref1 = store
        .append(&snapshot_of(make_channel(6), t1), &rules())
        .unwrap();
    let ref2 = store
        .append(&snapshot_of(make_channel(1), t2), &rules())
        .unwrap();
    assert_eq!(
        ref1.stamp, ref2.stamp,
        "premise: ref1 and ref2 must collide on the exact same UTC second stamp"
    );

    let run = |extra: &[&str]| {
        let out = common::uniscope()
            .args(["diff", "--data-dir"])
            .arg(&dir)
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };

    // 1. Valid index.json
    let valid_default = run(&["--json"]);
    let valid_since = run(&["--json", "--since", "1h"]);
    assert_eq!(valid_default["baseline"]["collected_at_ms"], t1);
    assert_eq!(
        valid_default["baseline"]["integrity_hash"],
        ref1.integrity_hash
    );
    assert_eq!(valid_default["target"]["collected_at_ms"], t2);
    assert_eq!(
        valid_default["target"]["integrity_hash"],
        ref2.integrity_hash
    );
    assert_eq!(valid_since["baseline"]["collected_at_ms"], t0);
    assert_eq!(
        valid_since["baseline"]["integrity_hash"],
        ref0.integrity_hash
    );
    assert_eq!(valid_since["target"]["collected_at_ms"], t2);
    assert_eq!(valid_since["target"]["integrity_hash"], ref2.integrity_hash);

    // 2. Tamper index.json: swap sub-second `collected_at_ms` between ref1 and
    //    ref2 AND move ref0's `collected_at_ms` to a WRONG UTC second (newer
    //    than ref1/ref2!).
    let index_path = store.dir().join("index.json");
    let mut index_val: Value = serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    for entry in index_val["entries"].as_array_mut().unwrap() {
        let hash = entry["integrity_hash"].as_str().unwrap();
        if hash == ref0.integrity_hash {
            entry["collected_at_ms"] = json!(t2 + 60_000);
        } else if hash == ref1.integrity_hash {
            entry["collected_at_ms"] = json!(t2);
        } else if hash == ref2.integrity_hash {
            entry["collected_at_ms"] = json!(t1);
        }
    }
    fs::write(&index_path, serde_json::to_vec(&index_val).unwrap()).unwrap();

    let tampered_default = run(&["--json"]);
    let tampered_since = run(&["--json", "--since", "1h"]);
    assert_eq!(
        tampered_default, valid_default,
        "tampered index.json changed default diff selection"
    );
    assert_eq!(
        tampered_since, valid_since,
        "tampered index.json changed --since diff selection"
    );

    // 3. Deleted index.json
    fs::remove_file(&index_path).unwrap();
    let missing_default = run(&["--json"]);
    let missing_since = run(&["--json", "--since", "1h"]);
    assert_eq!(
        missing_default, valid_default,
        "missing index.json produced a different default diff selection"
    );
    assert_eq!(
        missing_since, valid_since,
        "missing index.json produced a different --since diff selection"
    );

    fs::remove_dir_all(&dir).ok();

    // 4. Sub-second `--since` horizon boundary tampering (unique stamps, no
    //    same-second collision): S_mid is 3_599_600ms (< 1h) before S_target,
    //    tampered in index.json to claim 3_600_900ms (>= 1h) before S_target.
    let dir2 = common::unique_scratch("diff-since-subsec-boundary");
    let store2 = SnapshotStore::open(&dir2, "default").unwrap();
    let b_old = t0; // 2h before target
    let b_mid = t0 + 3_600_000 + 600; // 3_599_600ms (< 1h) before target
    let b_target = t0 + 7_200_000 + 200;

    let r_old = store2
        .append(&snapshot_of(make_channel(11), b_old), &rules())
        .unwrap();
    let r_mid = store2
        .append(&snapshot_of(make_channel(6), b_mid), &rules())
        .unwrap();
    let r_target = store2
        .append(&snapshot_of(make_channel(1), b_target), &rules())
        .unwrap();

    let run2 = || {
        let out = common::uniscope()
            .args(["diff", "--data-dir"])
            .arg(&dir2)
            .args(["--json", "--since", "1h"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };

    let valid_b = run2();
    assert_eq!(valid_b["baseline"]["integrity_hash"], r_old.integrity_hash);

    let index2 = store2.dir().join("index.json");
    let mut iv2: Value = serde_json::from_slice(&fs::read(&index2).unwrap()).unwrap();
    for entry in iv2["entries"].as_array_mut().unwrap() {
        let hash = entry["integrity_hash"].as_str().unwrap();
        if hash == r_mid.integrity_hash {
            // Same UTC second as b_mid, tampered to .000ms.
            entry["collected_at_ms"] = json!(t0 + 3_600_000);
        } else if hash == r_target.integrity_hash {
            // Same UTC second as b_target, tampered to .900ms.
            entry["collected_at_ms"] = json!(t0 + 7_200_000 + 900);
        }
    }
    fs::write(&index2, serde_json::to_vec(&iv2).unwrap()).unwrap();
    assert_eq!(
        run2(),
        valid_b,
        "sub-second boundary tampering in index.json flipped --since selection"
    );

    fs::remove_file(&index2).unwrap();
    assert_eq!(run2(), valid_b);

    fs::remove_dir_all(&dir2).ok();
}

#[test]
fn diff_cli_withholds_accusations_when_event_files_have_malformed_lines() {
    let dir = common::unique_scratch("diff-malformed-events");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let t0 = 1_787_972_412_000u64;
    let t1 = t0 + 3_600_000;

    let base = corpus_responses();
    let mut changed = base.clone();
    changed.get_mut("rest_wlanconf").unwrap()["data"][0]["channel"] = json!(11);
    store.append(&snapshot_of(base, t0), &rules()).unwrap();
    store.append(&snapshot_of(changed, t1), &rules()).unwrap();

    let events = dir.join("sites").join("default").join("events");
    fs::create_dir_all(events.join("backfill")).unwrap();
    let make_line = |ts: u64, id: &str, body: &str| {
        format!(
            "{{\"surface\":\"all\",\"synced_at_ms\":{},\"id\":\"{id}\",\"ts_ms\":{ts},\"record\":{body}}}\n",
            t1 + 60_000
        )
    };
    let clean_silent_feed = format!(
        "{}{}",
        make_line(
            t0 - 1_000,
            "before",
            "{\"id\":\"before\",\"timestamp\":0,\"key\":\"CLIENT_ROAMED_2\"}"
        ),
        make_line(
            t1 + 1_000,
            "after",
            "{\"id\":\"after\",\"timestamp\":0,\"key\":\"CLIENT_ROAMED_2\"}"
        )
    );
    fs::write(events.join("all.jsonl"), &clean_silent_feed).unwrap();

    let run = || {
        let out = common::uniscope()
            .args(["diff", "--data-dir", dir.to_str().unwrap(), "--json"])
            .output()
            .expect("binary runs");
        assert_eq!(out.status.code(), Some(1));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };

    // 1. Control: clean silent all.jsonl -> unlogged == true.
    let clean_report = run();
    assert_eq!(clean_report["changes"][0]["unlogged"], json!(true));
    assert_eq!(
        clean_report["changes"][0]["corroboration"]["kind"],
        "no_event_in_window"
    );

    // Append a torn malformed line to all.jsonl -> must withhold UNLOGGED!
    fs::write(
        events.join("all.jsonl"),
        format!("{clean_silent_feed}{{\"torn_line"),
    )
    .unwrap();
    let damaged_all = run();
    assert_eq!(damaged_all["changes"][0]["unlogged"], json!(false));
    assert_eq!(
        damaged_all["changes"][0]["corroboration"]["kind"],
        "events_unavailable"
    );

    // 2. Clean all.jsonl with MADE_CHANGES + clean covering admin-activity ->
    //    vendor_silent_on_field; then add a malformed line to admin-activity ->
    //    must withhold vendor_silent_on_field as field_coverage_stale!
    let admin_feed = format!(
        "{}{}",
        clean_silent_feed,
        make_line(
            t0 + 1_800_000,
            "mc",
            "{\"id\":\"mc\",\"timestamp\":0,\"key\":\"MADE_CHANGES_ONE_SETTING\",\"parameters\":{\"ADMIN\":\"admin\"}}"
        )
    );
    fs::write(events.join("all.jsonl"), &admin_feed).unwrap();
    let clean_sidecar = format!(
        "{{\"surface\":\"system_log_admin_activity\",\"synced_at_ms\":1,\"id\":\"aa\",\"ts_ms\":{},\"record\":{{\"id\":\"aa\",\"timestamp\":0,\"key\":\"MADE_CHANGES_ONE_SETTING\",\"admin\":{{\"name\":\"admin\"}},\"updates\":[{{\"property_path\":\"unrelated\",\"type\":\"UPDATE\"}}]}}}}\n",
        t0 - 100_000
    );
    let sidecar_path = events
        .join("backfill")
        .join("system_log_admin_activity.jsonl");
    fs::write(&sidecar_path, &clean_sidecar).unwrap();
    fs::write(
        events
            .join("backfill")
            .join("system_log_admin_activity.synced.json"),
        format!(
            "{{\"surface\":\"system_log_admin_activity\",\"last_synced_at_ms\":{}}}",
            t1 + 60_000
        ),
    )
    .unwrap();

    let clean_vendor = run();
    assert_eq!(
        clean_vendor["changes"][0]["corroboration"]["kind"],
        "vendor_silent_on_field"
    );

    fs::write(&sidecar_path, format!("{clean_sidecar}{{\"torn_admin")).unwrap();
    let damaged_admin = run();
    assert_eq!(
        damaged_admin["changes"][0]["corroboration"]["kind"],
        "field_coverage_stale"
    );
    assert_eq!(damaged_admin["changes"][0]["unlogged"], json!(false));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn diff_cli_acquires_shared_site_lock_across_event_reads() {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    use uniscope::log::SiteLock;

    let dir = common::unique_scratch("diff-shared-lock");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let t0 = 1_787_972_412_000u64;
    let t1 = t0 + 3_600_000;

    let mut base = Map::new();
    base.insert(
        "rest_wlanconf".to_string(),
        json!({"meta": {"rc": "ok"}, "data": [{"_id": "w1", "name": "home", "channel": 6}]}),
    );
    let mut changed = Map::new();
    changed.insert(
        "rest_wlanconf".to_string(),
        json!({"meta": {"rc": "ok"}, "data": [{"_id": "w1", "name": "home", "channel": 11}]}),
    );
    store.append(&snapshot_of(base, t0), &rules()).unwrap();
    store.append(&snapshot_of(changed, t1), &rules()).unwrap();

    let site_dir = dir.join("sites").join("default");
    let events = site_dir.join("events");
    fs::create_dir_all(&events).unwrap();

    // Warm up the freshly-built binary once before timing so macOS first-exec
    // verification cannot mask a missing lock behind cold-start latency.
    let _ = common::uniscope().arg("--version").output();

    // Hold the exclusive site lock (as a concurrent `collect` does) BEFORE
    // spawning `diff`. Only write `all.jsonl` + `cursor.json` while holding the
    // exclusive lock, then release it.
    let exclusive = SiteLock::acquire(&site_dir).unwrap();

    let (tx, rx) = mpsc::channel();
    let child_dir = dir.clone();
    let handle = thread::spawn(move || {
        let out = common::uniscope()
            .args(["diff", "--data-dir", child_dir.to_str().unwrap(), "--json"])
            .output()
            .expect("binary runs");
        tx.send(out).unwrap();
    });

    assert!(
        rx.recv_timeout(Duration::from_millis(600)).is_err(),
        "diff completed while exclusive SiteLock was still held"
    );

    let feed = format!(
        "{{\"surface\":\"all\",\"synced_at_ms\":{},\"id\":\"before\",\"ts_ms\":{},\"record\":{{\"id\":\"before\",\"timestamp\":{},\"key\":\"CLIENT_ROAMED_2\"}}}}\n",
        t0,
        t0 - 1_000,
        t0 - 1_000
    );
    fs::write(events.join("all.jsonl"), feed).unwrap();
    fs::write(
        events.join("cursor.json"),
        format!(
            "{{\"surface\":\"all\",\"high_water_ts_ms\":{},\"ids_at_high_water\":[\"before\"],\"last_synced_at_ms\":{}}}",
            t0 - 1_000,
            t1 + 60_000
        ),
    )
    .unwrap();
    drop(exclusive);

    let out = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("diff should complete once exclusive lock drops");
    handle.join().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["changes"][0]["corroboration"]["kind"], "no_event_in_window",
        "diff did not observe coherent post-lock feed + cursor: {report:#?}"
    );
    assert_eq!(report["changes"][0]["unlogged"], json!(true));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn diff_with_metrics_attaches_uplink_speed_delta_for_wired_devices() {
    let dir = common::unique_scratch("diff-with-metrics-uplink-speed");
    let store = SnapshotStore::open(&dir, "s").unwrap();
    let mac = "aa:bb:cc:dd:ee:42";
    let hour: u64 = 3_600_000;
    let h0: u64 = 1_700_000_000_000;

    let make_snap = |at_ms: u64, channel: u64, speed: u64| {
        let mut responses = Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({
                "meta": {"rc": "ok"},
                "data": [{
                    "mac": mac,
                    "name": "ap-wired",
                    "type": "uap",
                    "uplink": {"type": "wire", "up": true, "speed": speed},
                    "radio_table": [{
                        "name": "wifi0",
                        "radio": "ng",
                        "channel": channel
                    }]
                }]
            }),
        );
        snapshot_of(responses, at_ms)
    };

    // 2 pre-change snapshots at 1000 Mbps (h0, h1), then config change at h2 with 2 post-change
    // snapshots at 100 Mbps (h2, h3).
    store.append(&make_snap(h0, 11, 1000), &rules()).unwrap();
    store
        .append(&make_snap(h0 + hour, 11, 1000), &rules())
        .unwrap();
    store
        .append(&make_snap(h0 + 2 * hour, 6, 100), &rules())
        .unwrap();
    store
        .append(&make_snap(h0 + 3 * hour, 6, 100), &rules())
        .unwrap();

    let out_json = common::uniscope()
        .args([
            "diff",
            "--data-dir",
            dir.to_str().unwrap(),
            "--since",
            "3h",
            "--with-metrics",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_json.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let report: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    let corrs = report["metric_correlations"].as_array().unwrap();
    assert_eq!(corrs.len(), 1, "expected 1 correlated change: {corrs:#?}");
    let uplink_delta = corrs[0]["deltas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["metric"] == "device.uplink_speed_mbps")
        .expect("device.uplink_speed_mbps delta must be attached");
    assert_eq!(uplink_delta["before_samples"], 2);
    assert_eq!(uplink_delta["after_samples"], 2);
    assert!((uplink_delta["before_median"].as_f64().unwrap() - 1000.0).abs() < 1e-6);
    assert!((uplink_delta["after_median"].as_f64().unwrap() - 100.0).abs() < 1e-6);
    assert!((uplink_delta["delta"].as_f64().unwrap() - (-900.0)).abs() < 1e-6);
    assert_eq!(uplink_delta["unit"], " Mbps");
    assert!(
        uplink_delta["basis"]
            .as_str()
            .unwrap()
            .contains("correlational only"),
        "unattributed uplink delta must be labeled correlational only: {}",
        uplink_delta["basis"]
    );

    let out_human = common::uniscope()
        .args([
            "diff",
            "--data-dir",
            dir.to_str().unwrap(),
            "--since",
            "3h",
            "--with-metrics",
        ])
        .output()
        .unwrap();
    assert_eq!(out_human.status.code(), Some(1));
    let human = String::from_utf8_lossy(&out_human.stdout);
    assert!(
        human.contains("├─ device.uplink_speed_mbps (aa:bb:cc:dd:ee:42): 1000.0 -> 100.0 Mbps (delta -900.0 Mbps; 2 before vs 2 after)"),
        "human output missing expected uplink speed delta:\n{human}"
    );

    fs::remove_dir_all(&dir).ok();
}
