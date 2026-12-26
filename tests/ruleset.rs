//! Contract tests for the user-editable ruleset.
//!
//! The headline test is `console_put_fields_are_no_longer_invisible` — the
//! regression for the coverage gap measured live on 2026-08-30, when a console
//! rename moved ten device fields (eleven leaves, of which the vendor's own
//! log named six) and `diff` reported one. Shaped from the real captured
//! payload (field names and ABSENT→value transitions verbatim), which no
//! committed fixture contains, so it is labeled synthetic per rule 8.

use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use uniscope::diff::diff_snapshots;
use uniscope::log::{ControllerInfo, SCHEMA, Snapshot, config_projection, drift_basis, drift_hash};
use uniscope::ruleset::Ruleset;

mod common;

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

fn snapshot_of(responses: Map<String, Value>, rs: &Ruleset) -> Snapshot {
    let projection = config_projection(&responses, rs);
    Snapshot {
        schema: SCHEMA,
        collector: env!("CARGO_PKG_VERSION").to_string(),
        controller: ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "s".to_string(),
            version: None,
        },
        collected_at_ms: Some(1_788_064_000_000),
        duration_ms: 1,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(rs),
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![],
        responses,
    }
}

/// SYNTHETIC (labeled), shaped from the real 2026-08-30 console write.
fn device(extra: Value) -> Map<String, Value> {
    let mut base = json!({
        "mac": "02:00:00:00:79:3e",
        "model": "SW8P60",
        "name": "Switch A",
        "radio_table": [],
        "port_overrides": [{"port_idx": 1, "poe_mode": "auto", "name": "uplink"}],
        // telemetry that churns every capture — must never reach the diff
        "uptime": 3_924_926u64,
        "bytes": 14_700_365_389u64,
        "last_seen": 1_788_064_006u64,
        "radio_table_stats": [{"name": "wifi0", "cu_total": 40}],
        "port_table": [{"port_idx": 1, "rx_bytes": 1}],
        "user-num_sta": 4,
        "sys_stats": {"loadavg_1": "2.06"},
    });
    if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    let mut m = Map::new();
    m.insert("stat_device".to_string(), json!({"data": [base]}));
    m
}

#[test]
fn console_put_fields_are_no_longer_invisible() {
    // THE REGRESSION. Measured 2026-08-30: renaming a device in the console
    // sends a whole-object PUT; the controller moved `name` and nine more
    // fields, and a hand-picked projection (mac/model/name/radio_table)
    // would report ONE of them. Under the shipped exclude-mode ruleset all
    // of them are configuration, so all of them are nameable.
    let rs = Ruleset::embedded().unwrap();
    let before = device(json!({}));
    let after = device(json!({
        "name": "Switch A m1",
        "led_override": "on",
        "led_override_color": "#0000ff",
        "led_override_color_brightness": 100,
        "mgmt_network_id": "65a1b2c3d4e5f60718293160",
        "config_network": {"type": "dhcp", "bonding_enabled": false},
        // two the vendor's own admin-activity did NOT log (measured) — the
        // config plane sees them anyway, which is T4a's whole point.
        "snmp_contact": "",
        "snmp_location": "",
    }));

    let (changes, notes) = diff_snapshots(&snapshot_of(before, &rs), &snapshot_of(after, &rs), &rs);
    let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
    for expected in [
        "name",
        "led_override",
        "led_override_color",
        "led_override_color_brightness",
        "mgmt_network_id",
        "snmp_contact",
        "snmp_location",
    ] {
        assert!(
            paths.contains(&expected),
            "{expected} still invisible to diff; got {paths:?}"
        );
    }
    // config_network is a nested object: reported at the leaf that moved.
    assert!(
        paths.iter().any(|p| p.starts_with("config_network")),
        "config_network change missed: {paths:?}"
    );
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn telemetry_churn_is_still_silent_under_exclude_mode() {
    // The other half of the contract: flipping to exclude-mode must NOT turn
    // the diff into a firehose. Every churning field measured on the live
    // controller stays out.
    let rs = Ruleset::embedded().unwrap();
    let before = device(json!({}));
    let after = device(json!({
        "uptime": 3_925_329u64,
        "bytes": 14_707_167_331u64,
        "last_seen": 1_788_064_409u64,
        "radio_table_stats": [{"name": "wifi0", "cu_total": 99}],
        "port_table": [{"port_idx": 1, "rx_bytes": 22222}],
        "user-num_sta": 7,
        "sys_stats": {"loadavg_1": "1.97"},
        "next_interval": 30,
        "state": 5,
        "provisioned_at": 1_788_064_409u64,
        "cfgversion": "a1b2c3d4e5f60718",
        "watched": true,
    }));
    let (changes, _) = diff_snapshots(&snapshot_of(before, &rs), &snapshot_of(after, &rs), &rs);
    assert!(
        changes.is_empty(),
        "telemetry leaked into the diff under exclude-mode: {changes:#?}"
    );
}

#[test]
fn port_config_is_covered_and_port_readings_are_not() {
    // Port overrides live in `port_overrides`; `port_table` is config WITH
    // reading leaves inside it and is tested separately. This test pins
    // `port_overrides` coverage.
    // The field NAMES are confirmed in unpoller's struct; the config/telemetry
    // split is OUR reading, since their model makes no such distinction. This
    // test proves the MECHANISM (a declared config field survives, a declared
    // reading is dropped) on a synthetic non-empty `port_overrides`. It does
    // NOT prove the classification is right for real hardware: `port_overrides`
    // is absent on 6 of 7 live devices and empty on the seventh, so the corpus
    // contains zero instances of the store this decision relies on.
    let rs = Ruleset::embedded().unwrap();
    let before = device(json!({}));
    let after = device(json!({
        "port_overrides": [{"port_idx": 1, "poe_mode": "off", "name": "uplink"}],
    }));
    let (changes, _) = diff_snapshots(&snapshot_of(before, &rs), &snapshot_of(after, &rs), &rs);
    assert_eq!(changes.len(), 1, "{changes:#?}");
    assert!(
        changes[0].path.contains("poe_mode"),
        "expected the PoE mode change, got {}",
        changes[0].path
    );
}

#[test]
fn overlay_extends_removes_and_replaces_without_copying_ours() {
    let dir = scratch("overlay");

    // also_telemetry EXTENDS the shipped list.
    let p = dir.join("extend.toml");
    fs::write(
        &p,
        r#"
        [classify.stat_device]
        mode = "exclude"
        row_key = "mac"
        also_telemetry = ["snmp_contact"]
        "#,
    )
    .unwrap();
    let rs = Ruleset::load(Some(&p)).unwrap();
    assert!(!rs.is_config_path("stat_device", "snmp_contact"));
    assert!(!rs.is_config_path("stat_device", "uptime"), "ours survived");
    assert!(rs.is_config_path("stat_device", "name"), "ours survived");

    // also_config REMOVES from the shipped list — "treat it as config again".
    let p = dir.join("remove.toml");
    fs::write(
        &p,
        r#"
        [classify.stat_device]
        mode = "exclude"
        row_key = "mac"
        also_config = ["port_table"]
        "#,
    )
    .unwrap();
    let rs = Ruleset::load(Some(&p)).unwrap();
    assert!(rs.is_config_path("stat_device", "port_table"));
    assert!(!rs.is_config_path("stat_device", "uptime"), "ours survived");

    // An explicit telemetry list REPLACES ours (wholesale escape hatch).
    let p = dir.join("replace.toml");
    fs::write(
        &p,
        r#"
        [classify.stat_device]
        mode = "exclude"
        row_key = "mac"
        telemetry = ["only_this"]
        "#,
    )
    .unwrap();
    let rs = Ruleset::load(Some(&p)).unwrap();
    assert!(!rs.is_config_path("stat_device", "only_this"));
    assert!(
        rs.is_config_path("stat_device", "uptime"),
        "explicit list should replace ours entirely"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn user_rules_land_after_ours_so_last_match_wins_favors_the_operator() {
    let dir = scratch("order");
    let p = dir.join("rules.toml");
    fs::write(
        &p,
        r#"
        [[quiet]]
        match = "stat_device[*].led_override*"
        why = "LED noise"

        [[quiet]]
        match = "stat_device[*].led_override_color"
        quiet = false
        why = "…except the colour, which I do care about"

        [[context]]
        match = "02:00:00:00:79:3e"
        text = "Closet switch, zero wireless clients."
        accepted = true
        "#,
    )
    .unwrap();
    let rs = Ruleset::load(Some(&p)).unwrap();
    assert_eq!(rs.quiet.len(), 2);
    assert!(rs.quiet[0].quiet);
    assert!(!rs.quiet[1].quiet, "quiet = false must parse as un-mute");
    assert_eq!(rs.quiet[1].match_, "stat_device[*].led_override_color");
    assert_eq!(rs.context.len(), 1);
    assert!(rs.context[0].accepted);
    assert!(rs.context[0].text.as_deref().unwrap().contains("Closet"));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn missing_config_is_fine_but_a_broken_one_is_fatal() {
    // Zero-config is the normal case. But silently ignoring a file the
    // operator believes is in force would be the tool lying about what it
    // watches, so a malformed overlay must fail loudly.
    let dir = scratch("broken");
    let absent = dir.join("nope.toml");
    let rs = Ruleset::load(Some(&absent)).expect("a missing overlay is not an error");
    assert_eq!(rs.source, "embedded default");

    let bad = dir.join("bad.toml");
    fs::write(&bad, "[classify.stat_device]\nmode = \"nonsense\"\n").unwrap();
    let err = Ruleset::load(Some(&bad)).unwrap_err().to_string();
    assert!(err.contains("bad.toml"), "{err}");
    fs::remove_dir_all(&dir).ok();
}

/// The failure this whole layer exists to prevent, applied to itself. A typo'd
/// key that the tool accepts and ignores is the tool lying about what it
/// watches — and it lies in the most expensive direction, because the operator
/// believes a field is being watched (or muted) when it is not.
#[test]
fn a_typo_in_the_overlay_is_fatal_not_ignored() {
    let dir = scratch("unknownkeys");
    for (label, body) in [
        // Misspelled key inside a known section.
        (
            "typo_key.toml",
            "[classify.stat_device]\nmode = \"exclude\"\nrow_key = \"mac\"\nalso_telemtry = [\"snmp_contact\"]\n",
        ),
        // Misspelled section name.
        ("typo_section.toml", "[[quiett]]\nmatch = \"x\"\n"),
        // A plausible-but-wrong key an operator would reasonably try.
        (
            "wrong_key.toml",
            "[[quiet]]\nmatch = \"x\"\nreason = \"why not\"\n",
        ),
    ] {
        let path = dir.join(label);
        fs::write(&path, body).unwrap();
        let err = Ruleset::load(Some(&path));
        assert!(
            err.is_err(),
            "{label} was accepted silently; the operator would believe it took effect"
        );
    }
    fs::remove_dir_all(&dir).ok();
}

/// `expires` exists so a mute cannot rot into permanent blindness. An
/// unparseable date would be read downstream as "no expiry", which is that
/// exact rot — so it is rejected at load, where it is cheapest to notice.
#[test]
fn an_unparseable_expiry_is_rejected_at_load() {
    let dir = scratch("expiry");
    let bad = dir.join("bad_date.toml");
    fs::write(
        &bad,
        "[[quiet]]\nmatch = \"stat_device[*].led_override*\"\nexpires = \"next tuesday\"\n",
    )
    .unwrap();
    let err = Ruleset::load(Some(&bad)).unwrap_err().to_string();
    assert!(err.contains("YYYY-MM-DD"), "{err}");

    // Control: the shape it documents must actually be accepted, or the check
    // is just a ban.
    let good = dir.join("good_date.toml");
    fs::write(
        &good,
        "[[quiet]]\nmatch = \"stat_device[*].led_override*\"\nexpires = \"2027-01-01\"\n",
    )
    .unwrap();
    let rs = Ruleset::load(Some(&good)).expect("a well-formed expiry must load");
    assert_eq!(
        rs.quiet.last().unwrap().expires.as_deref(),
        Some("2027-01-01")
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn every_snapshot_records_which_ruleset_produced_its_drift_hash() {
    // Provenance, not constraint: a drift hash computed under one ruleset is
    // not comparable to one computed under another, and the artifact must say
    // which was in force. First basis line, stable prefix, so a future diff
    // can detect a cross-ruleset comparison instead of silently making one.
    let rs = Ruleset::embedded().unwrap();
    let snap = snapshot_of(device(json!({})), &rs);
    assert!(
        snap.drift_basis[0].starts_with("ruleset: "),
        "{:?}",
        snap.drift_basis
    );
    assert!(snap.drift_basis[0].contains(rs.fingerprint()));
    assert!(snap.drift_basis[0].contains("embedded default"));
    // And the fingerprint moves when the rules do.
    let dir = scratch("fp");
    let p = dir.join("c.toml");
    fs::write(&p, "[[quiet]]\nmatch = \"x\"\n").unwrap();
    let rs2 = Ruleset::load(Some(&p)).unwrap();
    assert_ne!(rs.fingerprint(), rs2.fingerprint());
    let snap2 = snapshot_of(device(json!({})), &rs2);
    assert_ne!(snap.drift_basis[0], snap2.drift_basis[0]);
    fs::remove_dir_all(&dir).ok();
}

/// `startup_timestamp` is a derived boot epoch that jittered
/// 1780368050 → 1780368056 on a live AP — six seconds of drift in
/// something that is definitionally not a setting. Classified as
/// configuration, it would fire `UNLOGGED`.
///
/// The general lesson, and the reason this test names the whole family rather
/// than one field: an exclusion list's entire risk profile is that the shipped
/// list is incomplete, and the cost of incompleteness is a FALSE ACCUSATION,
/// not a missed change. So every field that is definitionally a reading gets
/// pinned here as it is found.
#[test]
fn reading_shaped_device_fields_never_reach_a_report() {
    let rs = Ruleset::embedded().unwrap();
    for field in [
        "startup_timestamp",
        "num_mobile",
        "num_desktop",
        "num_handheld",
        "min_inform_interval_seconds",
        "known_cfgversion",
        "ipv4_lease_expiration_timestamp_seconds",
        // Fifth pass. These four are inform-session clocks that reset when the
        // CONTROLLER restarts while device `uptime` keeps climbing — found
        // structurally (all four only ever increase across the corpus), not by
        // the quiet-window method, which is biased against exactly the fields
        // that move during interesting events. One controller migration
        // produced 25 of that window's 35 lines from these four alone, drowning
        // the one real finding rather than hiding it: the optimizer's own enable
        // switch flipping with no human actor.
        "connected_at",
        "disconnected_at",
        "start_connected_millis",
        "start_disconnected_millis",
        "local_config_changed",
        // Vendor ruleset/engine version reports: a download, not a decision.
        "ids_ips_signature",
        "suricata_version",
        // All three speedtest fields, ENUMERATED rather than globbed: a
        // wildcard over a vendor namespace would swallow a future
        // operator-settable sibling silently, which is the failure direction
        // exclude-mode exists to avoid. The narrower `speedtest-status` had
        // missed the other two.
        "speedtest-status",
        "speedtest-status-saved",
        "speedtest-pending-interfaces",
    ] {
        assert!(
            !rs.is_config_path("stat_device", field),
            "{field} is config-classified and will fire UNLOGGED when it moves"
        );
    }
    // Control: the same call must be able to answer yes, or the loop above is
    // asserting against a function that always returns false.
    assert!(rs.is_config_path("stat_device", "name"));

    // And the conservative direction is held: these are KEPT as configuration
    // even though the vendor's own change log never named them. Four of them
    // (`snmp_contact`, `snmp_location`, `ether_lighting`, `stp_priority`) moved
    // during the CONSOLE WRITE rather than the migration, which is the stronger
    // evidence — they are 4 of the 5 fields the vendor omitted from a write it
    // did record. Classifying config-shaped fields as
    // telemetry to quiet the output is the failure this list must not have.
    for field in [
        "x_inform_authkey",
        "wlangroup_id_na",
        "wlangroup_id_ng",
        "snmp_contact",
        "snmp_location",
        "ether_lighting",
        "stp_priority",
    ] {
        assert!(
            rs.is_config_path("stat_device", field),
            "{field} was demoted to telemetry; the vendor omitting it from its own \
             change log is not evidence that it is a reading"
        );
    }
}

/// The name-independent redaction arm must recurse: a secret nested inside a
/// benign-named object or array must not print in clear. Not hypothetical: a
/// controller materialized `ether_lighting` as a fresh object during a
/// console save, so "the vendor adds an object containing a key" is a
/// measured shape, not a thought experiment.
#[test]
fn a_secret_nested_under_an_innocent_name_is_still_withheld() {
    let rs = Ruleset::embedded().unwrap();
    let secret = "b".repeat(64);
    // Inside an object.
    assert!(rs.must_redact(
        "vendor_meta",
        Some(&json!({"note": "harmless", "auth_blob": secret}))
    ));
    // Inside an array of objects.
    assert!(rs.must_redact(
        "creds_list",
        Some(&json!([{"id": 1}, {"auth_blob": secret}]))
    ));
    // Control: a container with nothing secret in it stays visible, or this
    // check has just become "redact every object".
    assert!(!rs.must_redact(
        "config_network",
        Some(&json!({"ip": "192.0.2.10", "type": "dhcp", "bonding_enabled": false}))
    ));
}

/// `opaque_min_len` was a defaulted field, so serde filled it in
/// for any overlay that mentioned `[output]` at all — meaning a user who wrote
/// ONLY `redact = [...]`, extending coverage, silently reset the floor. Absence
/// has to propagate here for exactly the reason it propagates in measurements.
#[test]
fn extending_redaction_does_not_silently_reset_the_floor() {
    let dir = scratch("outputoverlay");
    let path = dir.join("extend.toml");
    fs::write(&path, "[output]\nredact = [\"my_own_secret\"]\n").unwrap();
    let rs = Ruleset::load(Some(&path)).unwrap();

    let shipped = Ruleset::embedded().unwrap();
    assert_eq!(
        rs.output.opaque_floor(),
        shipped.output.opaque_floor(),
        "an [output] section that never mentioned the floor moved it"
    );
    assert!(rs.must_redact("my_own_secret", Some(&json!("anything"))));
    // ...and an explicit floor IS honored, or the fix above is just a ban.
    let explicit = dir.join("explicit.toml");
    fs::write(&explicit, "[output]\nopaque_min_len = 16\n").unwrap();
    let rs2 = Ruleset::load(Some(&explicit)).unwrap();
    assert_eq!(rs2.output.opaque_floor(), 16);
    fs::remove_dir_all(&dir).ok();
}

/// A controller upgrade renamed port 5 on two APs (Measured
/// 2026-08-30T11:07Z). With `port_table` excluded wholesale `diff` reports
/// nothing: it is one object carrying `poe_mode`/`name`/`enable` alongside
/// `rx_bytes`/`poe_current`, and the classification problem recurses exactly
/// one level.
///
/// Payload shaped from the real capture (rule 8: synthetic, labeled).
#[test]
fn per_port_configuration_is_visible_and_per_port_counters_are_not() {
    let rs = Ruleset::embedded().unwrap();

    // Config-shaped leaves survive...
    for leaf in [
        "port_table[*].name",
        "port_table[*].poe_mode",
        "port_table[*].enable",
        "port_table[*].op_mode",
        "port_table[*].poe_enable",
        "port_table[*].dot1x_mode",
    ] {
        let path = leaf.replace("[*]", "[5]");
        assert!(
            rs.is_config_path("stat_device", &path),
            "{path} is per-port CONFIG and must be visible"
        );
    }
    // ...and reading leaves in the same object do not.
    for leaf in [
        "port_table[5].rx_bytes",
        "port_table[5].tx_bytes",
        "port_table[5].poe_current",
        "port_table[5].poe_power",
        "port_table[5].rx_rate",
        "port_table[5].last_connection",
        "port_table[5].mac_table_count",
        "port_table[5].satisfaction",
    ] {
        assert!(
            !rs.is_config_path("stat_device", leaf),
            "{leaf} is a per-port reading and would be diff noise every hour"
        );
    }
}

/// End to end: the rename must render as ONE field edit, not a remove plus an
/// add. Keying nested arrays by `name` — the mutable label — would mis-join
/// ports against each other and turn this single rename into 22 spurious
/// changes. `port_idx` is the identity that survives the very change we are
/// trying to see.
#[test]
fn a_port_rename_is_one_edit_because_rows_key_on_port_idx() {
    let rs = Ruleset::embedded().unwrap();
    let port = |idx: u64, name: &str, rx: u64| {
        json!({"port_idx": idx, "name": name, "enable": true, "poe_mode": "auto",
               "rx_bytes": rx, "poe_current": 120})
    };
    let before = device(json!({"port_table": [port(1, "Uplink", 10), port(5, "Data", 10)]}));
    let after = device(json!({
        "port_table": [port(1, "Uplink", 999), port(5, "PoE In + Data", 999)]
    }));

    let (changes, _) = diff_snapshots(&snapshot_of(before, &rs), &snapshot_of(after, &rs), &rs);
    let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["port_table[5].name"],
        "expected exactly the rename; got {paths:?}"
    );
    assert_eq!(changes[0].from, Some(json!("Data")));
    assert_eq!(changes[0].to, Some(json!("PoE In + Data")));
}

/// The failure direction, held one level down. A vendor field nobody has listed
/// is CONFIG, so a new nested counter arrives as visible noise rather than
/// silently vanishing — and an explicit path list is why. Leaf-name matching at
/// any depth would have been shorter and would decide these cases invisibly.
#[test]
fn an_unlisted_nested_field_is_config_not_silence() {
    let rs = Ruleset::embedded().unwrap();
    assert!(rs.is_config_path("stat_device", "port_table[5].vendor_surprise_2027"));
    // Control: the same call must be able to answer no.
    assert!(!rs.is_config_path("stat_device", "port_table[5].rx_bytes"));
}

/// I24: a moved drift hash implies a nameable diff and vice versa, for
/// same-era artifacts — which requires everything feeding the hash to be
/// canonicalized under a TOTAL order.
///
/// Sorting nested arrays by `name` with no tiebreaker is only a PARTIAL
/// order, and two access points in the corpus carry 3 to 4 ports named "Data".
/// A vendor reordering of same-named rows would then move the hash while
/// the diff, which joins on `port_idx` and is order-blind, reported nothing
/// at all.
#[test]
fn reordering_same_named_nested_rows_does_not_move_the_drift_hash() {
    let rs = Ruleset::embedded().unwrap();
    // Three ports sharing one name, differing in a config leaf — the real shape
    // on both of them.
    let port = |idx: u64, poe: &str| json!({"port_idx": idx, "name": "Data", "poe_mode": poe, "rx_bytes": 1});
    let forward = device(json!({"port_table": [port(4, "auto"), port(5, "off"), port(6, "auto")]}));
    let reverse = device(json!({"port_table": [port(6, "auto"), port(5, "off"), port(4, "auto")]}));

    let hash_of = |resp| drift_hash(&config_projection(&resp, &rs));
    assert_eq!(
        hash_of(forward.clone()),
        hash_of(reverse.clone()),
        "vendor array order reached the drift hash; an unchanged configuration \
         must produce an identical hash"
    );
    // The diff must agree, or the two instruments disagree about the same fact.
    let (changes, notes) =
        diff_snapshots(&snapshot_of(forward, &rs), &snapshot_of(reverse, &rs), &rs);
    assert!(changes.is_empty(), "{changes:?}");
    assert!(notes.is_empty(), "{notes:?}");

    // Control: a REAL config change on a same-named row must still move both.
    let mut changed = device(json!({
        "port_table": [port(4, "auto"), port(5, "auto"), port(6, "auto")]
    }));
    let base = device(json!({"port_table": [port(4, "auto"), port(5, "off"), port(6, "auto")]}));
    assert_ne!(hash_of(base.clone()), hash_of(changed.clone()));
    let (real, _) = diff_snapshots(
        &snapshot_of(base, &rs),
        &snapshot_of(std::mem::take(&mut changed), &rs),
        &rs,
    );
    assert_eq!(
        real.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
        vec!["port_table[5].poe_mode"]
    );
}

/// Duplicate nested identities must not be JOINED. Joining them has two
/// failure modes: a real `poe_mode` change on the first of two rows sharing
/// `port_idx` goes silent while the drift hash moves, and adding a
/// duplicate-keyed row produces a rename that never happened. Stating a
/// falsehood about the network is worse than staying quiet, so the array
/// falls back to a whole-value comparison — loud, and honest about what it
/// does not know.
#[test]
fn duplicate_nested_identities_fall_back_instead_of_mis_joining() {
    let rs = Ruleset::embedded().unwrap();
    let dup = |poe: &str| {
        json!({"port_table": [
            {"port_idx": 1, "name": "A", "poe_mode": poe},
            {"port_idx": 1, "name": "B", "poe_mode": "auto"}
        ]})
    };
    let (changes, _) = diff_snapshots(
        &snapshot_of(device(dup("off")), &rs),
        &snapshot_of(device(dup("auto")), &rs),
        &rs,
    );
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(
        changes[0].path, "port_table",
        "a colliding key must not produce a per-row path it cannot justify"
    );
    // Control: unique keys DO join per row, or the fallback above is just a ban.
    let uniq = |poe: &str| {
        json!({"port_table": [
            {"port_idx": 1, "name": "A", "poe_mode": poe},
            {"port_idx": 2, "name": "B", "poe_mode": "auto"}
        ]})
    };
    let (joined, _) = diff_snapshots(
        &snapshot_of(device(uniq("off")), &rs),
        &snapshot_of(device(uniq("auto")), &rs),
        &rs,
    );
    assert_eq!(joined[0].path, "port_table[1].poe_mode");
}

/// A nested row whose FIRST preference key is unusable must fall through to the
/// next one, not abandon identity entirely. Returning on the first key that
/// is PRESENT rather than usable would let a null `port_idx` discard a good
/// `ifname` beside it — sending the whole array unfiltered into the drift
/// hash and dumping every counter into one diff line.
#[test]
fn an_unusable_first_key_falls_through_to_the_next() {
    let rs = Ruleset::embedded().unwrap();
    let row = |rx: u64| {
        json!({"port_table": [
            {"port_idx": Value::Null, "ifname": "eth3", "poe_mode": "auto", "rx_bytes": rx}
        ]})
    };
    // Counters churn; config does not. The hash must hold.
    let hash_of = |resp| drift_hash(&config_projection(&resp, &rs));
    assert_eq!(
        hash_of(device(row(1))),
        hash_of(device(row(999_999))),
        "an unkeyed row re-admitted counters into the drift hash"
    );
    let (changes, _) = diff_snapshots(
        &snapshot_of(device(row(1)), &rs),
        &snapshot_of(device(row(999_999)), &rs),
        &rs,
    );
    assert!(changes.is_empty(), "{changes:?}");
}

/// A short secret nested inside an unkeyed whole-array dump. The path is bare,
/// so no path segment matches; the value is short, so the shape arm cannot see
/// it. Measured leaking verbatim — and the field name is the vendor's own
/// convention, already on the shipped redact list.
#[test]
fn a_secret_inside_a_whole_array_dump_is_still_withheld() {
    let rs = Ruleset::embedded().unwrap();
    // 1. Credential keys (`x_authkey`) inside an unkeyed array are omitted by
    //    `[scrub]` before projection, so rotating `x_authkey` alone emits nothing.
    let cred_blob = |k: &str| json!({"lldp_table": [{"chassis_id": "aa", "x_authkey": k}]});
    let (cred_changes, _) = diff_snapshots(
        &snapshot_of(device(cred_blob("hunter3")), &rs),
        &snapshot_of(device(cred_blob("hunter4")), &rs),
        &rs,
    );
    assert!(cred_changes.is_empty(), "{cred_changes:?}");

    // 2. Non-scrubbed `[output].redact` keys (`wireguard_public_key` matching
    //    `*key*`) inside an unkeyed whole-array dump are still caught by
    //    `value_has_secret_key` at report time.
    let out_blob =
        |k: &str| json!({"lldp_table": [{"chassis_id": "aa", "wireguard_public_key": k}]});
    let (changes, _) = diff_snapshots(
        &snapshot_of(device(out_blob("pub-one")), &rs),
        &snapshot_of(device(out_blob("pub-two")), &rs),
        &rs,
    );
    let rendered = serde_json::to_string(&changes).unwrap();
    assert!(
        !rendered.contains("pub-one") && !rendered.contains("pub-two"),
        "a `[output].redact`-matched key leaked from a whole-array dump: {rendered}"
    );
    assert!(!changes.is_empty());

    // 3. Control: a benign blob is untouched.
    let (benign, _) = diff_snapshots(
        &snapshot_of(device(json!({"lldp_table": [{"chassis_id": "aa"}]})), &rs),
        &snapshot_of(device(json!({"lldp_table": [{"chassis_id": "bb"}]})), &rs),
        &rs,
    );
    assert!(
        serde_json::to_string(&benign).unwrap().contains("bb"),
        "redaction swallowed a value with no secret in it"
    );
}

/// Readings must not draw `⚠ UNLOGGED` — the tool's strongest statement —
/// for doing what readings do.
///
/// Measured: with these unlisted, `diff --since 24h` reported 7 config
/// changes of which ALL SEVEN were telemetry: three APs stamping two RF-scan
/// clocks once a day, plus a monotonic packet-drop counter (`tx_dropped`,
/// the twin of `rx_dropped`).
#[test]
fn readings_that_fired_unlogged_are_classified_as_telemetry() {
    let rs = Ruleset::embedded().expect("shipped default parses");
    let device = json!({
        "mac": "aa:bb:cc:dd:ee:01", "type": "uap", "name": "ap",
        // The three that fired, plus Network 11.x operational link-state and
        // wireless-mesh runtime observation fields.
        "spectrum_scan_timestamp": 1788256859225i64,
        "quick_scan_state": {"in_progress": false, "started_at_ms": 1788256841090i64},
        "observed_radio_channels": {"na": {"channel": 44, "width": 80, "changed_at": 1795512899743i64}},
        "parent_device": {"mac": "02:00:00:00:00:99", "name": "U6 Pro"},
        "last_uplink": {"type": "wireless", "uplink_mac": "02:00:00:00:00:99"},
        "uplink_ap_mac": "02:00:00:00:00:99",
        "uplink_bssid": "02:00:00:00:00:9a",
        "vwire_vap_table": [{"state": "RUN", "radio": "na"}],
        "missed_inform_interval": true,
        "last_config_applied_successfully": true,
        "wan_magic_subscription": {"update_time": 1795779575000i64},
        "port_table": [{"port_idx": 1, "tx_dropped": 3519, "rx_dropped": 12,
                        "up": true, "full_duplex": true,
                        "flowctrl_rx": true, "flowctrl_tx": true,
                        "stp_edge_port": true,
                        "stp_edge_transition_time": 1794483964i64,
                        "stp_edge_transition_timestamp": "2026-11-12T03:46:04",
                        // THE CONTROLS: real knobs on the same row (`poe_mode`,
                        // `autoneg`, `enable`, `name`) must survive!
                        "poe_mode": "auto", "autoneg": true, "enable": true, "name": "Data"}],
    });
    let mut responses = serde_json::Map::new();
    responses.insert("stat_device".to_string(), json!({"data": [device]}));

    let paths = uniscope::diff::claimable_paths(&responses, &rs);
    let has = |p: &str| paths.iter().any(|(_, path)| path == p);

    for reading in [
        "spectrum_scan_timestamp",
        "quick_scan_state.started_at_ms",
        "quick_scan_state.in_progress",
        "observed_radio_channels.na.channel",
        "parent_device.mac",
        "last_uplink.uplink_mac",
        "uplink_ap_mac",
        "uplink_bssid",
        "vwire_vap_table",
        "missed_inform_interval",
        "last_config_applied_successfully",
        "wan_magic_subscription.update_time",
        "port_table[1].tx_dropped",
        "port_table[1].rx_dropped",
        "port_table[1].up",
        "port_table[1].full_duplex",
        "port_table[1].flowctrl_rx",
        "port_table[1].flowctrl_tx",
        "port_table[1].stp_edge_port",
        "port_table[1].stp_edge_transition_time",
        "port_table[1].stp_edge_transition_timestamp",
    ] {
        assert!(
            !has(reading),
            "{reading} is still treated as configuration and will draw UNLOGGED"
        );
    }
    // Controls: the knobs on the same row and surface must survive.
    assert!(has("port_table[1].poe_mode"), "the PoE knob was suppressed");
    assert!(has("port_table[1].autoneg"), "autoneg knob was suppressed");
    assert!(has("port_table[1].enable"), "enable knob was suppressed");
    assert!(has("port_table[1].name"), "the port label was suppressed");
    assert!(has("name"), "the device name was suppressed");
}

#[test]
fn i24_nameless_keyed_nested_arrays_and_duplicate_key_arrays_agree_between_hash_diff_and_paths() {
    let rs = Ruleset::embedded().unwrap();
    let hash_of = |resp| drift_hash(&config_projection(&resp, &rs));

    // 1. Nested array keyed by `port_idx` with NO `name` field: reordering must
    //    move NEITHER drift_hash NOR diff.
    let p_a = json!({"port_idx": 1, "poe_mode": "auto"});
    let p_b = json!({"port_idx": 2, "poe_mode": "off"});
    let fwd = device(json!({"port_table": [p_a.clone(), p_b.clone()]}));
    let rev = device(json!({"port_table": [p_b, p_a]}));
    assert_eq!(
        hash_of(fwd.clone()),
        hash_of(rev.clone()),
        "nameless keyed nested array reorder moved drift_hash (I24)"
    );
    let (changes, _) = diff_snapshots(&snapshot_of(fwd, &rs), &snapshot_of(rev, &rs), &rs);
    assert!(
        changes.is_empty(),
        "diff saw change on reorder: {changes:?}"
    );

    // 2. Duplicate-key nested array WITH `name` fields: diff compares
    //    order-sensitively as whole array, so drift_hash MUST also move on
    //    reorder (I24) AND claimable_paths MUST NOT emit per-row `[1]` paths!
    let d1 = json!({"port_idx": 1, "name": "A", "poe_mode": "auto"});
    let d2 = json!({"port_idx": 1, "name": "B", "poe_mode": "off"});
    let dup_fwd = device(json!({"port_table": [d1.clone(), d2.clone()]}));
    let dup_rev = device(json!({"port_table": [d2, d1]}));
    assert_ne!(
        hash_of(dup_fwd.clone()),
        hash_of(dup_rev.clone()),
        "duplicate-key array reorder was silent in drift_hash while diff reports a whole-array change (I24)"
    );
    let (dup_changes, _) = diff_snapshots(
        &snapshot_of(dup_fwd.clone(), &rs),
        &snapshot_of(dup_rev, &rs),
        &rs,
    );
    assert_eq!(dup_changes.len(), 1);
    assert_eq!(dup_changes[0].path, "port_table");

    let paths = uniscope::diff::claimable_paths(&dup_fwd, &rs);
    assert!(
        paths
            .iter()
            .any(|(s, p)| s == "stat_device" && p == "port_table"),
        "whole-array path missing from claimable_paths"
    );
    assert!(
        !paths
            .iter()
            .any(|(s, p)| s == "stat_device" && p.starts_with("port_table[")),
        "duplicate-key array emitted unclaimable per-row paths: {paths:?}"
    );
}

#[test]
fn delta_only_classify_overlay_empty_reset_dedup_and_new_surface_work() {
    let dir = scratch("overlay-delta");
    let base = Ruleset::embedded().unwrap();

    // 1. Delta-only overlay omits `mode` and `row_key`, inheriting shipped defaults.
    let p_delta = dir.join("delta.toml");
    fs::write(
        &p_delta,
        "[classify.stat_device]\nalso_telemetry = [\"snmp_contact\"]\n",
    )
    .unwrap();
    let rs_delta = Ruleset::load(Some(&p_delta)).unwrap();
    assert!(!rs_delta.is_config_path("stat_device", "snmp_contact"));
    assert!(!rs_delta.is_config_path("stat_device", "uptime"));
    assert!(rs_delta.is_config_path("stat_device", "name"));

    // 2. Duplicate also_telemetry entry must NOT shift the fingerprint.
    let p_dup = dir.join("dup.toml");
    fs::write(
        &p_dup,
        "[classify.stat_device]\nalso_telemetry = [\"uptime\"]\n",
    )
    .unwrap();
    let rs_dup = Ruleset::load(Some(&p_dup)).unwrap();
    assert_eq!(
        rs_dup.fingerprint(),
        base.fingerprint(),
        "duplicate also_telemetry shifted fingerprint"
    );

    // 3. Explicit `telemetry = []` CLEARS shipped telemetry rather than inheriting.
    let p_clear = dir.join("clear.toml");
    fs::write(&p_clear, "[classify.stat_device]\ntelemetry = []\n").unwrap();
    let rs_clear = Ruleset::load(Some(&p_clear)).unwrap();
    assert!(
        rs_clear.is_config_path("stat_device", "uptime"),
        "explicit telemetry = [] failed to clear shipped telemetry"
    );

    // 4. Brand-new surface applies also_telemetry/also_config and requires mode+row_key.
    let p_new_ok = dir.join("new_ok.toml");
    fs::write(
        &p_new_ok,
        "[classify.custom_surface]\nmode = \"exclude\"\nrow_key = \"id\"\nalso_telemetry = [\"a\", \"b\"]\nalso_config = [\"b\"]\n",
    )
    .unwrap();
    let rs_new = Ruleset::load(Some(&p_new_ok)).unwrap();
    assert!(!rs_new.is_config_path("custom_surface", "a"));
    assert!(rs_new.is_config_path("custom_surface", "b"));

    let p_new_bad = dir.join("new_bad.toml");
    fs::write(
        &p_new_bad,
        "[classify.custom_surface]\nalso_telemetry = [\"a\"]\n",
    )
    .unwrap();
    assert!(
        Ruleset::load(Some(&p_new_bad)).is_err(),
        "new surface missing mode/row_key must be rejected"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn ruleset_validation_rejects_bad_thresholds_calendar_dates_control_chars_and_catches_jwts() {
    let dir = scratch("validate-strict");
    let check_err = |name: &str, body: &str| {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "{name} should have been rejected:\n{body}"
        );
    };

    // Out-of-range and non-finite thresholds across all knobs.
    check_err("nan_retry.toml", "[thresholds]\nap_retry_pct = nan\n");
    check_err("hi_retry.toml", "[thresholds]\nap_retry_pct = 101.0\n");
    check_err("neg_retry.toml", "[thresholds]\nap_retry_pct = -0.1\n");
    check_err("inf_sig.toml", "[thresholds]\nclient_signal_dbm = inf\n");
    check_err(
        "neg_delta.toml",
        "[thresholds]\nroaming_signal_delta_db = -1.0\n",
    );
    check_err("zero_kbps.toml", "[thresholds]\nlegacy_rate_kbps = 0.0\n");
    check_err("pct_share.toml", "[thresholds]\nlegacy_rate_share = 80.0\n");
    check_err("zero_share.toml", "[thresholds]\nlegacy_rate_share = 0.0\n");
    check_err("zero_floor.toml", "[output]\nopaque_min_len = 0\n");

    // Carriage return and ANSI escape in operator prose.
    check_err(
        "cr_why.toml",
        "[[quiet]]\nmatch = \"x\"\nwhy = \"line\\rforged\"\n",
    );
    check_err(
        "ansi_text.toml",
        "[[context]]\nmatch = \"x\"\ntext = \"hi \\u001b[31mred\"\n",
    );

    // Real calendar date validation (Feb 31, Apr 31, non-leap Feb 29, and
    // century non-leap 1900-02-29 rejected; leap 2024-02-29 and 2000-02-29 accepted).
    check_err(
        "feb31.toml",
        "[[quiet]]\nmatch = \"x\"\nexpires = \"2026-02-31\"\n",
    );
    check_err(
        "apr31.toml",
        "[[quiet]]\nmatch = \"x\"\nexpires = \"2026-04-31\"\n",
    );
    check_err(
        "nonleap29.toml",
        "[[quiet]]\nmatch = \"x\"\nexpires = \"2026-02-29\"\n",
    );
    check_err(
        "century1900.toml",
        "[[quiet]]\nmatch = \"x\"\nexpires = \"1900-02-29\"\n",
    );
    for valid_leap in ["2024-02-29", "2000-02-29"] {
        let p_leap = dir.join(format!("leap-{valid_leap}.toml"));
        fs::write(
            &p_leap,
            format!("[[quiet]]\nmatch = \"x\"\nexpires = \"{valid_leap}\"\n"),
        )
        .unwrap();
        assert!(
            Ruleset::load(Some(&p_leap)).is_ok(),
            "valid leap date {valid_leap} was rejected"
        );
    }

    // JWT-shaped bearer token is caught by the name-independent opaque backstop,
    // while scheme-less paths, long hostnames, and 4-segment dotted strings survive.
    let rs = Ruleset::embedded().unwrap();
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    assert!(
        rs.must_redact("innocent_field", Some(&json!(jwt))),
        "JWT evaded the opaque redaction backstop"
    );
    let path_like = "download.ui.com/unifi/firmware/U7PG2/bin-image-1234567890";
    assert!(
        !rs.must_redact("innocent_field", Some(&json!(path_like))),
        "scheme-less path was falsely redacted as a JWT"
    );
    let four_segments = format!("{jwt}.extra");
    assert!(
        !rs.must_redact("innocent_field", Some(&json!(four_segments))),
        "4-segment dotted string should not match 3-segment JWT rule"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn port_speed_is_classified_as_telemetry_and_cpu_threshold_is_validated() {
    let rs = Ruleset::embedded().unwrap();
    assert!(
        !rs.is_config_path("stat_device", "port_table[2].speed"),
        "port_table[*].speed must be telemetry so link renegotiations stop firing UNLOGGED"
    );
    // Diff of a port speed renegotiation produces zero config changes, while a
    // real port knob (`poe_mode`) still shows up.
    let before = device(json!({
        "port_table": [{"port_idx": 2, "name": "Port 2", "speed": 1000, "poe_mode": "auto"}]
    }));
    let speed_changed = device(json!({
        "port_table": [{"port_idx": 2, "name": "Port 2", "speed": 100, "poe_mode": "auto"}]
    }));
    let (changes, _) = diff_snapshots(
        &snapshot_of(before.clone(), &rs),
        &snapshot_of(speed_changed, &rs),
        &rs,
    );
    assert!(
        changes.is_empty(),
        "port_table[*].speed change leaked into config diff: {changes:?}"
    );
    let poe_changed = device(json!({
        "port_table": [{"port_idx": 2, "name": "Port 2", "speed": 1000, "poe_mode": "off"}]
    }));
    let (poe_diff, _) = diff_snapshots(
        &snapshot_of(before, &rs),
        &snapshot_of(poe_changed, &rs),
        &rs,
    );
    assert_eq!(
        poe_diff.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
        vec!["port_table[2].poe_mode"]
    );

    // Network 11.x wireless mesh parent `downlink_table`, `pathmon.targets`,
    // and port flap/satisfaction counters are telemetry, while `pathmon.interval`
    // and `pathmon.ema_samples` stay classified as configuration.
    for tel_path in [
        "downlink_table",
        "pathmon.targets",
        "port_table[2].link_down_count",
        "port_table[2].stp_state_change_count",
        "port_table[2].satisfaction_reason",
        "disconnection_reason",
        "dns_shield_server_list_hash",
        "last_downtime_stats",
    ] {
        assert!(
            !rs.is_config_path("stat_device", tel_path),
            "{tel_path} must be classified as telemetry"
        );
    }
    for cfg_path in ["pathmon.interval", "pathmon.ema_samples"] {
        assert!(
            rs.is_config_path("stat_device", cfg_path),
            "{cfg_path} must remain classified as configuration"
        );
    }
    let mesh_before = device(json!({
        "downlink_table": [{"mac": "02:00:00:00:00:04", "rx_bytes": 100}],
        "pathmon": {"interval": 5, "ema_samples": 10, "targets": [{"latency_us": 120}]},
        "port_table": [{"port_idx": 2, "name": "Port 2", "link_down_count": 1, "stp_state_change_count": 2, "satisfaction_reason": 0}],
        "disconnection_reason": "MISSED_INFORM",
        "dns_shield_server_list_hash": "hash-a",
        "last_downtime_stats": {"WAN": 0}
    }));
    let mesh_telemetry_moved = device(json!({
        "downlink_table": [{"mac": "02:00:00:00:00:04", "rx_bytes": 999}],
        "pathmon": {"interval": 5, "ema_samples": 10, "targets": [{"latency_us": 450}]},
        "port_table": [{"port_idx": 2, "name": "Port 2", "link_down_count": 3, "stp_state_change_count": 4, "satisfaction_reason": 1}],
        "dns_shield_server_list_hash": "hash-b"
    }));
    let (tel_changes, _) = diff_snapshots(
        &snapshot_of(mesh_before.clone(), &rs),
        &snapshot_of(mesh_telemetry_moved, &rs),
        &rs,
    );
    assert!(
        tel_changes.is_empty(),
        "Network 11.x telemetry churn leaked into config diff: {tel_changes:?}"
    );
    let mesh_cfg_moved = device(json!({
        "downlink_table": [{"mac": "02:00:00:00:00:04", "rx_bytes": 999}],
        "pathmon": {"interval": 10, "ema_samples": 10, "targets": [{"latency_us": 450}]},
        "port_table": [{"port_idx": 2, "name": "Port 2", "link_down_count": 3, "stp_state_change_count": 4, "satisfaction_reason": 1}],
        "dns_shield_server_list_hash": "hash-b"
    }));
    let (cfg_changes, _) = diff_snapshots(
        &snapshot_of(mesh_before, &rs),
        &snapshot_of(mesh_cfg_moved, &rs),
        &rs,
    );
    assert_eq!(
        cfg_changes
            .iter()
            .map(|c| c.path.as_str())
            .collect::<Vec<_>>(),
        vec!["pathmon.interval"]
    );

    // cpu_baseline_delta_pct validation: (0, 100] and finite.
    let dir = common::unique_scratch("cpudelta_val");
    for (name, bad) in [
        ("zero.toml", "[thresholds]\ncpu_baseline_delta_pct = 0.0\n"),
        ("neg.toml", "[thresholds]\ncpu_baseline_delta_pct = -5.0\n"),
        (
            "high.toml",
            "[thresholds]\ncpu_baseline_delta_pct = 100.1\n",
        ),
        ("nan.toml", "[thresholds]\ncpu_baseline_delta_pct = nan\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid cpu_baseline_delta_pct in {name} should have been rejected"
        );
    }
    let omit_path = dir.join("omit.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.cpu_baseline_delta_pct(),
        25.0,
        "omitting cpu_baseline_delta_pct in an overlay must preserve shipped 25.0, not reset to fallback 35.0"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn airtime_not_self_pct_threshold_validation_overlay_and_fingerprint() {
    let dir = common::unique_scratch("airtime_pct_val");
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.airtime_not_self_pct(), 40.0);

    // Reject nan, inf, < 0, > 100.
    for (name, bad) in [
        ("nan.toml", "[thresholds]\nairtime_not_self_pct = nan\n"),
        ("inf.toml", "[thresholds]\nairtime_not_self_pct = inf\n"),
        ("neg.toml", "[thresholds]\nairtime_not_self_pct = -1.0\n"),
        ("high.toml", "[thresholds]\nairtime_not_self_pct = 101.0\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid airtime_not_self_pct in {name} should have been rejected"
        );
    }

    // Accept exact boundaries 0.0 and 100.0.
    for (name, val) in [("zero.toml", 0.0), ("hundred.toml", 100.0)] {
        let p = dir.join(name);
        fs::write(&p, format!("[thresholds]\nairtime_not_self_pct = {val}\n")).unwrap();
        let rs = Ruleset::load(Some(&p)).unwrap();
        assert_eq!(rs.thresholds.airtime_not_self_pct(), val);
    }

    // Overlay omitting airtime_not_self_pct must preserve shipped 40.0 (not reset to fallback 60.0).
    let omit_path = dir.join("omit_airtime.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.airtime_not_self_pct(),
        40.0,
        "omitting airtime_not_self_pct must preserve shipped 40.0, not reset to fallback 60.0"
    );

    // Overlay setting airtime_not_self_pct preserves sibling thresholds and shifts fingerprint.
    let set_path = dir.join("set_airtime.toml");
    fs::write(&set_path, "[thresholds]\nairtime_not_self_pct = 50.0\n").unwrap();
    let moved = Ruleset::load(Some(&set_path)).unwrap();
    assert_eq!(moved.thresholds.airtime_not_self_pct(), 50.0);
    assert_eq!(moved.thresholds.ap_retry_pct(), 10.0);
    assert_eq!(moved.thresholds.cpu_baseline_delta_pct(), 25.0);
    assert_ne!(
        base.fingerprint(),
        moved.fingerprint(),
        "moving airtime_not_self_pct must shift the ruleset fingerprint"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("airtime_not_self_pct = 50")),
        "airtime_not_self_pct must appear in basis_lines: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn band_power_delta_db_threshold_validation_overlay_and_fingerprint() {
    let dir = common::unique_scratch("band_power_delta_val");
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.band_power_delta_db(), 6.0);

    // Reject nan, inf, < 0, > 30.
    for (name, bad) in [
        ("nan.toml", "[thresholds]\nband_power_delta_db = nan\n"),
        ("inf.toml", "[thresholds]\nband_power_delta_db = inf\n"),
        ("neg.toml", "[thresholds]\nband_power_delta_db = -0.5\n"),
        ("high.toml", "[thresholds]\nband_power_delta_db = 30.5\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid band_power_delta_db in {name} should have been rejected"
        );
    }

    // Accept exact boundaries 0.0 and 30.0.
    for (name, val) in [("zero.toml", 0.0), ("thirty.toml", 30.0)] {
        let p = dir.join(name);
        fs::write(&p, format!("[thresholds]\nband_power_delta_db = {val}\n")).unwrap();
        let rs = Ruleset::load(Some(&p)).unwrap();
        assert_eq!(rs.thresholds.band_power_delta_db(), val);
    }

    // Overlay omitting band_power_delta_db preserves shipped 6.0 (not fallback 3.0).
    let omit_path = dir.join("omit_band_delta.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.band_power_delta_db(),
        6.0,
        "omitting band_power_delta_db must preserve shipped 6.0, not reset to fallback"
    );

    // Overlay setting band_power_delta_db preserves siblings and shifts fingerprint.
    let set_path = dir.join("set_band_delta.toml");
    fs::write(&set_path, "[thresholds]\nband_power_delta_db = 9.0\n").unwrap();
    let moved = Ruleset::load(Some(&set_path)).unwrap();
    assert_eq!(moved.thresholds.band_power_delta_db(), 9.0);
    assert_eq!(moved.thresholds.neighbor_cci_dbm(), -72.0);
    assert_ne!(
        base.fingerprint(),
        moved.fingerprint(),
        "moving band_power_delta_db must shift the ruleset fingerprint"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("band_power_delta_db = 9")),
        "band_power_delta_db must appear in basis_lines: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn neighbor_cci_dbm_threshold_validation_overlay_and_fingerprint() {
    let dir = common::unique_scratch("neighbor_cci_val");
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.neighbor_cci_dbm(), -72.0);

    // Reject nan, inf, < -95, > -30.
    for (name, bad) in [
        ("nan.toml", "[thresholds]\nneighbor_cci_dbm = nan\n"),
        ("inf.toml", "[thresholds]\nneighbor_cci_dbm = inf\n"),
        ("low.toml", "[thresholds]\nneighbor_cci_dbm = -96.0\n"),
        ("high.toml", "[thresholds]\nneighbor_cci_dbm = -29.0\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid neighbor_cci_dbm in {name} should have been rejected"
        );
    }

    // Accept exact boundaries -95.0 and -30.0.
    for (name, val) in [("low_bound.toml", -95.0), ("high_bound.toml", -30.0)] {
        let p = dir.join(name);
        fs::write(&p, format!("[thresholds]\nneighbor_cci_dbm = {val}\n")).unwrap();
        let rs = Ruleset::load(Some(&p)).unwrap();
        assert_eq!(rs.thresholds.neighbor_cci_dbm(), val);
    }

    // Overlay omitting neighbor_cci_dbm preserves shipped -72.0 (not fallback -65.0).
    let omit_path = dir.join("omit_cci.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.neighbor_cci_dbm(),
        -72.0,
        "omitting neighbor_cci_dbm must preserve shipped -72.0, not reset to fallback"
    );

    // Overlay setting neighbor_cci_dbm preserves siblings and shifts fingerprint.
    let set_path = dir.join("set_cci.toml");
    fs::write(&set_path, "[thresholds]\nneighbor_cci_dbm = -68.0\n").unwrap();
    let moved = Ruleset::load(Some(&set_path)).unwrap();
    assert_eq!(moved.thresholds.neighbor_cci_dbm(), -68.0);
    assert_eq!(moved.thresholds.band_power_delta_db(), 6.0);
    assert_ne!(
        base.fingerprint(),
        moved.fingerprint(),
        "moving neighbor_cci_dbm must shift the ruleset fingerprint"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("neighbor_cci_dbm = -68")),
        "neighbor_cci_dbm must appear in basis_lines: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn roam_ping_pong_count_threshold_validation_overlay_and_fingerprint() {
    let dir = common::unique_scratch("roam_ping_pong_val");
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.roam_ping_pong_count(), 4);

    // Reject < 2, > 100, negative, and non-integer float.
    for (name, bad) in [
        ("zero.toml", "[thresholds]\nroam_ping_pong_count = 0\n"),
        ("one.toml", "[thresholds]\nroam_ping_pong_count = 1\n"),
        ("high.toml", "[thresholds]\nroam_ping_pong_count = 101\n"),
        ("neg.toml", "[thresholds]\nroam_ping_pong_count = -2\n"),
        ("float.toml", "[thresholds]\nroam_ping_pong_count = 4.5\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid roam_ping_pong_count in {name} should have been rejected"
        );
    }

    // Accept exact boundaries 2 and 100.
    for (name, val) in [("low_bound.toml", 2u64), ("high_bound.toml", 100u64)] {
        let p = dir.join(name);
        fs::write(&p, format!("[thresholds]\nroam_ping_pong_count = {val}\n")).unwrap();
        let rs = Ruleset::load(Some(&p)).unwrap();
        assert_eq!(rs.thresholds.roam_ping_pong_count(), val);
    }

    // Overlay omitting roam_ping_pong_count preserves shipped 4 (not fallback 6).
    let omit_path = dir.join("omit_pp.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.roam_ping_pong_count(),
        4,
        "omitting roam_ping_pong_count must preserve shipped 4, not reset to fallback 6"
    );

    // Overlay setting roam_ping_pong_count preserves siblings and shifts fingerprint.
    let set_path = dir.join("set_pp.toml");
    fs::write(&set_path, "[thresholds]\nroam_ping_pong_count = 8\n").unwrap();
    let moved = Ruleset::load(Some(&set_path)).unwrap();
    assert_eq!(moved.thresholds.roam_ping_pong_count(), 8);
    assert_eq!(moved.thresholds.client_tx_retry_pct(), 20.0);
    assert_ne!(
        base.fingerprint(),
        moved.fingerprint(),
        "moving roam_ping_pong_count must shift the ruleset fingerprint"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("roam_ping_pong_count = 8")),
        "roam_ping_pong_count must appear in basis_lines: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn client_tx_retry_pct_threshold_validation_overlay_and_fingerprint() {
    let dir = common::unique_scratch("client_tx_retry_val");
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.client_tx_retry_pct(), 20.0);

    // Reject nan, inf, < 1.0, > 100.0.
    for (name, bad) in [
        ("nan.toml", "[thresholds]\nclient_tx_retry_pct = nan\n"),
        ("inf.toml", "[thresholds]\nclient_tx_retry_pct = inf\n"),
        ("zero.toml", "[thresholds]\nclient_tx_retry_pct = 0.0\n"),
        ("low.toml", "[thresholds]\nclient_tx_retry_pct = 0.5\n"),
        ("high.toml", "[thresholds]\nclient_tx_retry_pct = 100.5\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid client_tx_retry_pct in {name} should have been rejected"
        );
    }

    // Accept exact boundaries 1.0 and 100.0.
    for (name, val) in [("low_bound.toml", 1.0), ("high_bound.toml", 100.0)] {
        let p = dir.join(name);
        fs::write(&p, format!("[thresholds]\nclient_tx_retry_pct = {val}\n")).unwrap();
        let rs = Ruleset::load(Some(&p)).unwrap();
        assert_eq!(rs.thresholds.client_tx_retry_pct(), val);
    }

    // Overlay omitting client_tx_retry_pct preserves shipped 20.0 (not fallback 30.0).
    let omit_path = dir.join("omit_ctr.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.client_tx_retry_pct(),
        20.0,
        "omitting client_tx_retry_pct must preserve shipped 20.0, not reset to fallback 30.0"
    );

    // Overlay setting client_tx_retry_pct preserves siblings and shifts fingerprint.
    let set_path = dir.join("set_ctr.toml");
    fs::write(&set_path, "[thresholds]\nclient_tx_retry_pct = 25.0\n").unwrap();
    let moved = Ruleset::load(Some(&set_path)).unwrap();
    assert_eq!(moved.thresholds.client_tx_retry_pct(), 25.0);
    assert_eq!(moved.thresholds.roam_ping_pong_count(), 4);
    assert_ne!(
        base.fingerprint(),
        moved.fingerprint(),
        "moving client_tx_retry_pct must shift the ruleset fingerprint"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("client_tx_retry_pct = 25")),
        "client_tx_retry_pct must appear in basis_lines: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn mesh_min_snr_db_threshold_validation_overlay_and_fingerprint() {
    let dir = common::unique_scratch("mesh_min_snr_val");
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.mesh_min_snr_db(), 20.0);

    // Reject nan, inf, -inf, < 5.0, > 50.0.
    for (name, bad) in [
        ("nan.toml", "[thresholds]\nmesh_min_snr_db = nan\n"),
        ("inf.toml", "[thresholds]\nmesh_min_snr_db = inf\n"),
        ("ninf.toml", "[thresholds]\nmesh_min_snr_db = -inf\n"),
        ("low.toml", "[thresholds]\nmesh_min_snr_db = 4.9\n"),
        ("high.toml", "[thresholds]\nmesh_min_snr_db = 50.1\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid mesh_min_snr_db in {name} should have been rejected"
        );
    }

    // Accept exact boundaries 5.0 and 50.0.
    for (name, val) in [("low_bound.toml", 5.0), ("high_bound.toml", 50.0)] {
        let p = dir.join(name);
        fs::write(&p, format!("[thresholds]\nmesh_min_snr_db = {val}\n")).unwrap();
        let rs = Ruleset::load(Some(&p)).unwrap();
        assert_eq!(rs.thresholds.mesh_min_snr_db(), val);
    }

    // Overlay omitting mesh_min_snr_db preserves shipped 20.0 (not fallback 15.0).
    let omit_path = dir.join("omit_mesh_snr.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.mesh_min_snr_db(),
        20.0,
        "omitting mesh_min_snr_db must preserve shipped 20.0, not reset to fallback 15.0"
    );

    // Overlay setting mesh_min_snr_db preserves siblings and shifts fingerprint.
    let set_path = dir.join("set_mesh_snr.toml");
    fs::write(&set_path, "[thresholds]\nmesh_min_snr_db = 25.0\n").unwrap();
    let moved = Ruleset::load(Some(&set_path)).unwrap();
    assert_eq!(moved.thresholds.mesh_min_snr_db(), 25.0);
    assert_eq!(moved.thresholds.device_temp_warn_c(), 85.0);
    assert_eq!(moved.thresholds.wan_latency_ms(), 50.0);
    assert_ne!(
        base.fingerprint(),
        moved.fingerprint(),
        "moving mesh_min_snr_db must shift the ruleset fingerprint"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("mesh_min_snr_db = 25")),
        "mesh_min_snr_db must appear in basis_lines: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn device_temp_warn_c_threshold_validation_overlay_and_fingerprint() {
    let dir = common::unique_scratch("device_temp_warn_val");
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.device_temp_warn_c(), 85.0);

    // Reject nan, inf, -inf, < 50.0, > 110.0.
    for (name, bad) in [
        ("nan.toml", "[thresholds]\ndevice_temp_warn_c = nan\n"),
        ("inf.toml", "[thresholds]\ndevice_temp_warn_c = inf\n"),
        ("ninf.toml", "[thresholds]\ndevice_temp_warn_c = -inf\n"),
        ("low.toml", "[thresholds]\ndevice_temp_warn_c = 49.9\n"),
        ("high.toml", "[thresholds]\ndevice_temp_warn_c = 110.1\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid device_temp_warn_c in {name} should have been rejected"
        );
    }

    // Accept exact boundaries 50.0 and 110.0.
    for (name, val) in [("low_bound.toml", 50.0), ("high_bound.toml", 110.0)] {
        let p = dir.join(name);
        fs::write(&p, format!("[thresholds]\ndevice_temp_warn_c = {val}\n")).unwrap();
        let rs = Ruleset::load(Some(&p)).unwrap();
        assert_eq!(rs.thresholds.device_temp_warn_c(), val);
    }

    // Overlay omitting device_temp_warn_c preserves shipped 85.0 (not fallback 90.0).
    let omit_path = dir.join("omit_temp.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.device_temp_warn_c(),
        85.0,
        "omitting device_temp_warn_c must preserve shipped 85.0, not reset to fallback 90.0"
    );

    // Overlay setting device_temp_warn_c preserves siblings and shifts fingerprint.
    let set_path = dir.join("set_temp.toml");
    fs::write(&set_path, "[thresholds]\ndevice_temp_warn_c = 80.0\n").unwrap();
    let moved = Ruleset::load(Some(&set_path)).unwrap();
    assert_eq!(moved.thresholds.device_temp_warn_c(), 80.0);
    assert_eq!(moved.thresholds.mesh_min_snr_db(), 20.0);
    assert_eq!(moved.thresholds.wan_latency_ms(), 50.0);
    assert_ne!(
        base.fingerprint(),
        moved.fingerprint(),
        "moving device_temp_warn_c must shift the ruleset fingerprint"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("device_temp_warn_c = 80")),
        "device_temp_warn_c must appear in basis_lines: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn wan_latency_ms_threshold_validation_overlay_and_fingerprint() {
    let dir = common::unique_scratch("wan_latency_val");
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.wan_latency_ms(), 50.0);

    // Reject nan, inf, -inf, < 5.0, > 2000.0.
    for (name, bad) in [
        ("nan.toml", "[thresholds]\nwan_latency_ms = nan\n"),
        ("inf.toml", "[thresholds]\nwan_latency_ms = inf\n"),
        ("ninf.toml", "[thresholds]\nwan_latency_ms = -inf\n"),
        ("low.toml", "[thresholds]\nwan_latency_ms = 4.9\n"),
        ("high.toml", "[thresholds]\nwan_latency_ms = 2000.1\n"),
    ] {
        let p = dir.join(name);
        fs::write(&p, bad).unwrap();
        assert!(
            Ruleset::load(Some(&p)).is_err(),
            "invalid wan_latency_ms in {name} should have been rejected"
        );
    }

    // Accept exact boundaries 5.0 and 2000.0.
    for (name, val) in [("low_bound.toml", 5.0), ("high_bound.toml", 2000.0)] {
        let p = dir.join(name);
        fs::write(&p, format!("[thresholds]\nwan_latency_ms = {val}\n")).unwrap();
        let rs = Ruleset::load(Some(&p)).unwrap();
        assert_eq!(rs.thresholds.wan_latency_ms(), val);
    }

    // Overlay omitting wan_latency_ms preserves shipped 50.0 (not fallback 100.0).
    let omit_path = dir.join("omit_wan_lat.toml");
    fs::write(&omit_path, "[thresholds]\nap_retry_pct = 15.0\n").unwrap();
    let omitted = Ruleset::load(Some(&omit_path)).unwrap();
    assert_eq!(
        omitted.thresholds.wan_latency_ms(),
        50.0,
        "omitting wan_latency_ms must preserve shipped 50.0, not reset to fallback 100.0"
    );

    // Overlay setting wan_latency_ms preserves siblings and shifts fingerprint.
    let set_path = dir.join("set_wan_lat.toml");
    fs::write(&set_path, "[thresholds]\nwan_latency_ms = 75.0\n").unwrap();
    let moved = Ruleset::load(Some(&set_path)).unwrap();
    assert_eq!(moved.thresholds.wan_latency_ms(), 75.0);
    assert_eq!(moved.thresholds.mesh_min_snr_db(), 20.0);
    assert_eq!(moved.thresholds.device_temp_warn_c(), 85.0);
    assert_ne!(
        base.fingerprint(),
        moved.fingerprint(),
        "moving wan_latency_ms must shift the ruleset fingerprint"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("wan_latency_ms = 75")),
        "wan_latency_ms must appear in basis_lines: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn controller_config_validates_strictly_forbids_secrets_and_never_moves_fingerprint() {
    let base = Ruleset::embedded().unwrap();

    // Valid [controller] loads cleanly and leaves the ruleset fingerprint untouched.
    let valid = r#"
[controller]
url = "https://192.0.2.1:8443"
platform = "classic"
tls_insecure = true
timeout_secs = 45
profile = "lab"
site = "Home Office"
"#;
    let rs = Ruleset::parse_overlay_str(valid, "valid.toml").unwrap();
    assert_eq!(rs.controller.url.as_deref(), Some("https://192.0.2.1:8443"));
    assert_eq!(rs.controller.platform.as_deref(), Some("classic"));
    assert_eq!(rs.controller.tls_insecure, Some(true));
    assert_eq!(rs.controller.timeout_secs, Some(45));
    assert_eq!(rs.controller.profile.as_deref(), Some("lab"));
    assert_eq!(rs.controller.site.as_deref(), Some("Home Office"));
    assert_eq!(
        rs.fingerprint(),
        base.fingerprint(),
        "[controller] settings must never alter ruleset fingerprint or drift_basis"
    );

    // Secrets (`api_key`), plaintext HTTP toggle (`allow_insecure_http`), and
    // invalid values must all be rejected loudly without echoing credentials.
    for (label, bad_toml, expected_substr) in [
        (
            "api_key forbidden",
            "[controller]\napi_key = \"super-secret\"\n",
            "unknown field",
        ),
        (
            "allow_insecure_http forbidden",
            "[controller]\nallow_insecure_http = true\n",
            "unknown field",
        ),
        (
            "plaintext http url refused",
            "[controller]\nurl = \"http://192.0.2.1\"\n",
            "--allow-insecure-http",
        ),
        (
            "url credentials refused",
            "[controller]\nurl = \"https://admin:hunter2@192.0.2.1\"\n",
            "credentials",
        ),
        (
            "url query refused",
            "[controller]\nurl = \"https://192.0.2.1/?x=1\"\n",
            "query",
        ),
        (
            "bad platform",
            "[controller]\nplatform = \"cloud\"\n",
            "controller.platform",
        ),
        (
            "zero timeout",
            "[controller]\ntimeout_secs = 0\n",
            "timeout_secs",
        ),
        (
            "blank profile",
            "[controller]\nprofile = \"   \"\n",
            "controller.profile",
        ),
        (
            "control char in site",
            "[controller]\nsite = \"home\\nforged\"\n",
            "control characters",
        ),
    ] {
        let err = Ruleset::parse_overlay_str(bad_toml, label)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(expected_substr),
            "{label}: expected {expected_substr:?}, got: {err}"
        );
        assert!(
            !err.contains("hunter2") && !err.contains("admin") && !err.contains("super-secret"),
            "{label}: secret leaked in error: {err}"
        );
    }
}

#[test]
fn retention_config_validates_merges_and_never_moves_fingerprint() {
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.retention.snapshots_spec(), "365d");
    assert_eq!(base.retention.events_spec(), "365d");
    assert_eq!(base.retention.snapshots_ms(), 365 * 86_400_000);
    assert_eq!(base.retention.events_ms(), 365 * 86_400_000);

    // Empty `[retention]` inherits shipped `365d` defaults (I26).
    let inherited =
        Ruleset::parse_overlay_str("[retention]\n", "empty.toml").expect("empty [retention]");
    assert_eq!(inherited.retention.snapshots_spec(), "365d");
    assert_eq!(inherited.retention.events_spec(), "365d");
    assert_eq!(inherited.fingerprint(), base.fingerprint());

    // Partial overlays override only the named key (I26) and never move fingerprint.
    let partial_snaps =
        Ruleset::parse_overlay_str("[retention]\nsnapshots = \"90d\"\n", "partial_s.toml")
            .expect("[retention] must parse");
    assert_eq!(partial_snaps.retention.snapshots_spec(), "90d");
    assert_eq!(partial_snaps.retention.events_spec(), "365d");
    assert_eq!(partial_snaps.retention.snapshots_ms(), 90 * 86_400_000);
    assert_eq!(
        partial_snaps.fingerprint(),
        base.fingerprint(),
        "[retention] must never move Ruleset::fingerprint"
    );

    let partial_events =
        Ruleset::parse_overlay_str("[retention]\nevents = \"180d\"\n", "partial_e.toml")
            .expect("[retention] must parse");
    assert_eq!(partial_events.retention.snapshots_spec(), "365d");
    assert_eq!(partial_events.retention.events_spec(), "180d");
    assert_eq!(partial_events.retention.events_ms(), 180 * 86_400_000);
    assert_eq!(partial_events.fingerprint(), base.fingerprint());

    let hours = Ruleset::parse_overlay_str(
        "[retention]\nsnapshots = \"720h\"\nevents = \"48h\"\n",
        "hours.toml",
    )
    .unwrap();
    assert_eq!(hours.retention.snapshots_ms(), 720 * 3_600_000);
    assert_eq!(hours.retention.events_ms(), 48 * 3_600_000);
    assert_eq!(hours.fingerprint(), base.fingerprint());

    for (label, bad_toml, expected_substr) in [
        (
            "unknown key",
            "[retention]\nauto_delete = true\n",
            "unknown field",
        ),
        (
            "zero days",
            "[retention]\nsnapshots = \"0d\"\n",
            "at least 1h",
        ),
        (
            "zero hours events",
            "[retention]\nevents = \"0h\"\n",
            "at least 1h",
        ),
        (
            "bad unit",
            "[retention]\nsnapshots = \"30m\"\n",
            "retention.snapshots",
        ),
        (
            "empty string events",
            "[retention]\nevents = \"\"\n",
            "retention.events",
        ),
    ] {
        let err = Ruleset::parse_overlay_str(bad_toml, label)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(expected_substr),
            "{label}: expected {expected_substr:?}, got: {err}"
        );
    }
}

#[test]
fn capture_scrub_config_is_additive_isolated_from_thresholds_and_guards_identity_keys() {
    let base = Ruleset::embedded().unwrap();
    assert!(base.capture.scrub.is_empty());

    // Threshold, mute, context, and classify edits must NEVER move `scrub_fingerprint`
    // (otherwise routine config tweaks would nag the operator to run `migrate`).
    let non_scrub = Ruleset::parse_overlay_str(
        r#"
[thresholds]
ap_retry_pct = 15.0
[[quiet]]
match = "stat_device[*].led_override*"
[[context]]
match = "02:00:00:00:00:01"
text = "garage AP"
[classify.stat_device]
also_telemetry = ["custom_counter"]
"#,
        "non_scrub.toml",
    )
    .unwrap();
    assert_eq!(
        non_scrub.scrub_fingerprint(),
        base.scrub_fingerprint(),
        "non-scrub edits moved scrub_fingerprint"
    );
    assert_ne!(non_scrub.fingerprint(), base.fingerprint());

    // `[capture].scrub` moves both `scrub_fingerprint` and `fingerprint`, and appears in `basis_lines`.
    let scrubbed = Ruleset::parse_overlay_str(
        "[capture]\nscrub = [\"stat_health[*].isp_name\", \"snmp_*\"]\n",
        "scrub.toml",
    )
    .unwrap();
    assert_ne!(scrubbed.scrub_fingerprint(), base.scrub_fingerprint());
    assert_ne!(scrubbed.fingerprint(), base.fingerprint());
    assert!(
        scrubbed
            .basis_lines()
            .iter()
            .any(|l| l.contains("capture scrub:") && l.contains("stat_health[*].isp_name")),
        "scrub basis missing: {:?}",
        scrubbed.basis_lines()
    );

    // Structural identity keys and typo'd surfaces fail loudly at load.
    for bad in [
        "[capture]\nscrub = [\"*id*\"]\n",
        "[capture]\nscrub = [\"stat_device[*].mac\"]\n",
        "[capture]\nscrub = [\"stat_devce[*].snmp_contact\"]\n",
        "[capture]\nvalues = [\"literal-secret\"]\n",
    ] {
        assert!(
            Ruleset::parse_overlay_str(bad, "bad_capture.toml").is_err(),
            "expected invalid [capture] overlay to fail: {bad}"
        );
    }
}
